# 1. Invariants and how the kernel enforces them

Epic A turns the pinned kernel (Linux v7.1, `8cd9520d35a6`) into the reference that the rest of the pipeline is
measured against: an inventory of every sched_ext kfunc (`catalog/kfuncs.csv`), a catalog of invariants written as
machine-readable obligations (`catalog/invariants/I1-I3.yaml`, contract `contracts/catalog.schema.json`), and a
manual ground-truth table (`catalog/ground_truth.csv`) that Epic D scores the checkers against. Every `file:line`
below is at that commit; `ext.c` is `kernel/sched/ext.c` and `ext_idle.c` is `kernel/sched/ext_idle.c`.

## 1.1 Scope

**Inventory (A1).** `catalog/scripts/inventory.py` reads `kernel/sched/` from the pinned commit's Git objects (not
the working tree), collects every `BTF_KFUNCS_START ... BTF_ID_FLAGS ... BTF_KFUNCS_END` block and matches each
entry to its `__bpf_kfunc` definition. It refuses to write if the tree's HEAD is not `/KERNEL_COMMIT` or if
`kernel/sched/` has local changes, so the CSV cannot silently drift from the pin. Output is sorted, so reruns are
byte-identical. On v7.1 it finds 66 set entries (52 in `ext.c`, 14 in `ext_idle.c`), that is **59 kfuncs in 7 BTF
sets**; seven kfuncs are in two sets (`scx_bpf_dsq_move*` in dispatch and unlocked, the three select_cpu kfuncs in
select_cpu and unlocked).

| Set | Entries | Callable from |
|---|---|---|
| `scx_kfunc_ids_any` | 30 | any SCX callback, TRACING, SYSCALL |
| `scx_kfunc_ids_idle` | 11 | any SCX callback, TRACING, SYSCALL |
| `scx_kfunc_ids_dispatch` | 9 | `ops.dispatch` |
| `scx_kfunc_ids_unlocked` | 8 | sleepable / unlocked ops (`init_task`, `dump`, cgroup ops, `init`, `exit`, ...), SYSCALL |
| `scx_kfunc_ids_enqueue_dispatch` | 4 | `select_cpu`, `enqueue`, `dispatch` |
| `scx_kfunc_ids_select_cpu` | 3 | `select_cpu`, `enqueue`, SYSCALL |
| `scx_kfunc_ids_cpu_release` | 1 | `cpu_release` |

Which kfunc may be called from where is decided at **load time**. The sets are registered per program type
(ext.c:9936-9951, ext_idle.c:1515-1519) with `.filter = scx_kfunc_context_filter` (ext.c:9860), which allows a
context-sensitive set only for the callbacks enabled in `scx_kf_allow_flags[]` (ext.c:9828). The run-time
`kf_mask` check of older kernels no longer exists in v7.1.

**Why shared-state writes.** Because the verifier already enforces the calling context for every kfunc, a rule
that only restates it says nothing about what happens once the call is accepted. The catalog therefore states
invariants about **writes to state that other CPUs also see**: DSQ lists and counters, `p->scx.ops_state`,
`p->scx.holding_cpu`, `rq->scx` fields and the kick cpumasks. There are three families:

* **I1, locking:** the write happens with the lock that protects that state held.
* **I2, ownership and state transitions:** the writer owns the task at that point, and ownership fields change
  only along legal edges.
* **I3, CPU / affinity / argument checks:** a CPU number, DSQ id or flag word from the BPF scheduler is validated
  on every path before the write that depends on it.

The calling-context facts are kept, but only as supporting `entry_state` (the locks held when a callback starts),
which seeds the lockset analysis of Epic C.

## 1.2 The catalog contract

The full contract is in `catalog/README.md`; this section gives the parts the rest of the report relies on.

**Rules and obligations.** A family (`I1`, `I2`, `I3`) holds rules (`I1.local_dsq.rq_lock`, ...). A rule's content
is a list of **obligations**. Each one binds one access (`struct`, `fields`, `op` = `write` / `atomic` / `read`, and
the object `instance` as a C expression) to:

* `sites`: the lines that perform the store itself, not the calls leading to it (`dsq->nr` is stored in
  `dsq_inc_nr` / `dsq_dec_nr`, ext.c:1370 / 1408);
* `requires`: lock instances (`dst_rq`, `&dsq->lock`, in the site function's scope, so a callback rq, `task_rq(p)` and
  a foreign rq are never interchangeable) and predicates with their `on_failure` (`return`, `fallback`, `continue`,
  `error`);
* an optional `when` (a consumer that cannot resolve it reports UNKNOWN);
* `paths`: concrete call chains from a root kfunc, with the locks held at each step;
* `basis` with `evidence`: `checked` (lockdep assertion or a production check that stops the access on every path),
  `documented` (a kernel comment, or a detection-only check), `observed` (the lock is taken, no rule is stated),
  `hypothesis` (draft rules only). Checkers compile only `checked` and `documented`.

A rule is `source_verified` when every cited line was checked at the pinned commit; that does not by itself make the
requirement established, which is what `basis` is for.

**Roles.** `protection` rules carry obligations. `entry_state` rules (I1 only) carry no objects and no obligations,
only allowed contexts and the locks held at callback entry; they are never compiled into a field-protection policy.

**Detection is not enforcement.** `enforcement.expected` counts only checks that are active on a production kernel
and stop the violation:

| Mechanism | Counts as |
|---|---|
| `kfunc_set`, `verifier` | static |
| `lock`, `atomic`, `guard`, `scx_error` | runtime |
| `warn` (`WARN_ON*()`) | nothing: it prints and the access proceeds; a WARN followed by a `return` is listed as `guard` + `warn` |
| `lockdep` (`lockdep_assert_*()`) | nothing: compiled only with `CONFIG_LOCKDEP` |

At evidence level the same split is `runtime_check` (stops the access: `scx_error()` or WARN followed by a `return`,
or `BUG`) versus `warn_only` (a WARN, or an `scx_error()` without a return, after which the access still runs in the
current call). `warn_only` can back `documented`, never `checked`. An `scx_error()` that returns before the access
counts as a run-time mechanism. One that only reports is still listed as `scx_error`, so that a failing test can be
matched to it, but it is not counted as enforcement: it ejects the BPF scheduler later, but the access in this call
still happens.

**Path-scoped predicates** (`paths[].requires`, #73). When each caller of a shared helper does its own check, the
check belongs to one path, not to the helper. The I3 `migrate_task_cpu` obligation writes `p->thread_info.cpu` in
`__set_task_cpu` (sched.h:2318), and its three callers check `task_can_run_on_remote_rq()` differently:
`move_task_between_dsqs` falls back to the global DSQ (ext.c:2471-2475), `consume_dispatch_q` skips the task
(2548), `dispatch_to_local_dsq` falls back and returns (2601-2605). Each path carries its predicate with an
`evaluated_at` step on that path, before the access. `tools/validate_contracts.py` checks these constraints and
the rest of the contract in CI.

**When a predicate holds.** A check is *historical*: it holds for an access when, on every path from the root, the
check runs at `evaluated_at`, takes its success branch, and the checked value is the one used at the access. The
catalog does not claim that the predicate is still true at the access. For a by-value CPU argument checked against
boot-time constants this makes no difference. For mutable state it does: the built-in idle static key checked by the
idle kfuncs can be switched off between the check and the store (scheduler disable), and the rule's notes say so.
An obligation applies to a root that reaches its `evaluated_at` function, not to every root in the rule's
`applies_to`. When the checks for a shared site live in different functions per root, the catalog uses one rule per
check function: `I3.idle.cpu_arg` (`scx_bpf_test_and_clear_cpu_idle`, checks at ext_idle.c:1272 / 1275) and
`I3.idle.prev_cpu` (the three select_cpu kfuncs, checks at 920 / 923 in `select_cpu_from_kfunc`) clear the same idle
mask bits (ext_idle.c:103 / 105 / 109).

| Family | Rules (verified / draft) | Content |
|---|---|---|
| I1 | 20 (19 / 1) | 7 protection rules, 13 entry-state rules covering all 59 kfuncs |
| I2 | 6 (5 / 1) | DSQ membership, `ops_state`, `holding_cpu`, `scx_dsq_move` re-check, task lifecycle |
| I3 | 9 (8 / 1) | CPU arguments (kick / cpuperf, idle `cpu_arg` and select_cpu `prev_cpu`), idle masks, remote local DSQ affinity, DSQ ids, vtime ordering, `enq_flags` |

## 1.3 What the kernel enforces, and how

| Family | Production enforcement | Detection only | Not enforced |
|---|---|---|---|
| I1 | DSQ / rq locks taken on the path; atomics on `ops_state`; guard + `scx_error` | `lockdep_assert_*` | `p->scx.slice` / `dsq_vtime` setters (draft) |
| I2 | `try_cmpxchg` claims, QSEQ compare, `holding_cpu` re-check under the new lock, `BUG` | WARN on double enqueue, on a non-NONE `ops_state`, on bad lifecycle edges | lifecycle edges (WARN, then written) |
| I3 | `ops_cpu_valid()` / DSQ lookup + `scx_error` with return or fallback | `scx_error` without return (KICK_IDLE flags, FIFO/PRIQ mixing) | `prev_cpu` vs `p->cpus_ptr` with a BPF mask (draft) |

### I1: locking

A non-local DSQ is protected by its own `dsq->lock`, a local DSQ by the lock of the rq that owns it, `rq->scx` fields
by that rq's lock, and `p->scx.ops_state` only by atomics.

* **`I1.local_dsq.rq_lock`.** `move_local_task_to_local_dsq` links the task into the destination local DSQ
  (ext.c:2262 / 2264), increments `nr` (via `dsq_inc_nr` at 2266) and sets `p->scx.dsq` (2267). It asserts both the
  source DSQ lock and the destination rq lock (2256-2257), but those are lockdep assertions. In production the
  protection is that both callers already hold the locks: `consume_dispatch_q` takes `dsq->lock` (2525) while the rq
  of `balance_one` is held (asserted at 2890).
* **`I1.rq_scx.rq_lock`** for `scx_bpf_cpuperf_set`. If the caller already holds an rq and it is not the target, the
  kfunc raises `scx_error` and returns (9444-9446); if it holds none, it takes the target rq lock itself (9453-9454)
  before writing `rq->scx.cpuperf_target` (9458). This is a run-time guard plus lock.

### I2: ownership and state transitions

`p->scx.ops_state` is the hand-off token between the core and the BPF scheduler (NONE, QUEUEING, QUEUED,
DISPATCHING, plus a queue sequence number, QSEQ). `p->scx.holding_cpu` names the CPU that is moving a task between
rqs, and `p->scx.flags & SCX_TASK_STATE_MASK` is the lifecycle state.

* **`I2.ops_state.transitions`.** A dispatch claims a task by `try_cmpxchg` QUEUED → DISPATCHING (ext.c:2724), after
  checking that the QSEQ recorded at insert time (8145) still matches (2708-2709); a stale entry is dropped. A
  dequeue claims it with its own `try_cmpxchg` QUEUED → NONE (2109). Owners give the task back with release stores
  (1643, 2622). States that cannot occur under the rq lock are `BUG()` (2093, 2128). This is enforced in production.
* **`I2.task_state.transitions`.** `scx_set_task_state()` (719-757) computes whether the edge is legal, but an
  illegal edge only triggers `WARN_ONCE` (752-753) and the new state is written anyway (755-756). The rule is
  therefore `expected: none` with mechanisms `[none, warn]`; the real protection is in the callers.

### I3: CPU, affinity and argument checks

`ops_cpu_valid()` (ext.c:1098-1106) accepts a CPU if `0 <= cpu < nr_cpu_ids && cpu_possible(cpu)` (1083-1086) and
otherwise raises `scx_error`. A guard can dominate the write in three shapes: early return, a branch whose
then-block contains the write, and a fallback that replaces the argument and still writes.

* **`I3.cpu_arg.kick_cpu`** (early return): see the worked example in 1.4.
* **`I3.dsq_id.dispatch_target`** (fallback). `find_dsq_for_dispatch` validates a `SCX_DSQ_LOCAL_ON` CPU (1747) and
  a user DSQ id (1758). On failure it raises `scx_error` and returns the global DSQ (1748, 1759-1760), so the task is
  still enqueued, on another object.
* **`I3.enq_flags.dsq_insert`** (early return). Internal flags are rejected with `scx_error` and `return false`
  (8109-8111).

No I3 check is static: the verifier does not see CPU or DSQ-id values.

## 1.4 Worked examples

### `scx_bpf_dsq_move_to_local___v2` (I1 + I2)

The kfunc is in the dispatch set only. It is called from `ops.dispatch`, which runs with the current CPU's rq held.

```
balance_one(rq)               2890 lockdep_assert_rq_held(rq)                           held {rq}
  scx_dispatch_sched          2844 SCX_CALL_OP(dispatch, rq) -> BPF -> kfunc
scx_bpf_dsq_move_to_local___v2(dsq_id, enq_flags)   8512
  8525 scx_vet_enq_flags                       I3: bad flags -> scx_error + return false
  8530 flush_dispatch_buf -> 2757 finish_dispatch
       2708 QSEQ matches?   else drop          I2
       2724 try_cmpxchg QUEUED -> DISPATCHING  I2: claim
       2746 dispatch_enqueue(non-local)        I1: 1529 lock dsq, writes, unlock; 1643 release NONE
  8532 find_user_dsq                           I3: unknown id -> scx_error + return false (8534-8535)
  8538 consume_dispatch_q
       2525 raw_spin_lock(&dsq->lock)                                                 held {rq, dsq}
       same rq: 2542 task_unlink_from_dsq; 2543 move_local_task_to_local_dsq (asserts 2256-2257)
       remote:  2430 unlock this rq                                                   held {dsq}
                2415 unlink; 2416 holding_cpu = cpu; 2418 unlock dsq; 2419 lock src_rq  held {src_rq}
                2422 re-check holding_cpu; move_remote_task_to_local_dsq: 2292 set_task_cpu,
                2294-2295 switch to dst_rq; 2304 extra_enq_flags                          held {dst_rq}
```

Every protected write on this path has its lock held. The interesting step is the remote branch: there the DSQ
unlink (2415) runs with **only** the DSQ lock, because the local rq was dropped at 2430, and ownership then passes
from `dsq->lock` to `holding_cpu` (2416) and to the source rq lock (2419). If a concurrent dequeue wins in between,
it resets `holding_cpu` and the re-check at 2422 fails, which the catalog lists as a valid outcome, not a violation.
The I1 obligations on this path are `nonlocal_dsq.dsq_lock`, `local_dsq.rq_lock`, `rq_scx.rq_lock` and
`ops_state.atomic`; the I2 ones are `ops_state.transitions` and `holding_cpu.handoff`.

### `scx_bpf_kick_cpu` (I3)

```
scx_bpf_kick_cpu(cpu, flags)                    8945
  8951-8952 if (sch) scx_kick_cpu(sch, cpu, flags)
scx_kick_cpu                                    8881
  8886 if (!ops_cpu_valid(sch, cpu, NULL))      GUARD (scx_error at 1103)
  8887     return;                              EXIT
  8889-8891 local_irq_save; this_rq = this_rq()
  8899 bypassing -> goto out                    skips the writes
  SCX_KICK_IDLE: 8909-8910 PREEMPT|WAIT -> scx_error, no return
                 8915 idle kick not needed -> goto out
                 8919 cpumask_set_cpu(cpu, this_rq->scx.cpus_to_kick_if_idle)   WRITE
  else:          8921 cpus_to_kick, 8924 cpus_to_preempt, 8926 cpus_to_wait      WRITE
  8929 irq_work_queue
```

Every path from the entry to the writes at 8919-8926 passes the guard at 8886, whose false edge leaves the function
at 8887; the other exits before the writes (8899, 8915) skip them. The written masks belong to the calling CPU's
rq, indexed by the validated `cpu`; irqs are off and the bitmap operations are atomic, so no rq lock is required.
The flag check at 8909-8910 is a guard that does not dominate anything: it reports and falls through.

## 1.5 Ground truth (A7)

`catalog/ground_truth.csv` is generated by `catalog/scripts/ground_truth.py` from `kfuncs.csv`, the three catalog
files and a small hand-written `ground_truth_manual.csv` (extra call edges, deferred effects, gaps). A CI test fails
if the committed table differs from the generator output. Each row has `level`, `kfunc`, `invariant`, `rule_id`,
`rule_status`, `verdict` (`holds` / `unknown` / `not_applicable`), `expected` (static / runtime / static+runtime /
none / unknown / n/a), `mechanisms` and `evidence` (`file:line`).

* **family** rows: one per (kfunc, family), 59 x 3 = 177, the unit Epic D joins findings on;
* **rule** rows: one per catalog rule and kfunc in its `applies_to` (131), built from the obligations that actually
  reach that kfunc, not from the rule-level union;
* **gap** rows: 10 accesses seen in the source that no rule covers yet.

The table has 318 rows and cites 186 distinct `file:line` references, each checked at the pinned commit. Counts of
the family rows by `expected`, on the final catalogs (main with #74 and #94):

| Family | static | runtime | static+runtime | unknown | n/a | holds |
|---|---|---|---|---|---|---|
| I1 | 42 | 0 | 15 | 2 | 0 | 57 |
| I2 | 0 | 8 | 0 | 4 | 47 | 8 |
| I3 | 0 | 15 | 0 | 4 | 40 | 15 |

Every kfunc is statically context-checked. The 15 `static+runtime` I1 rows are the kfuncs whose own path takes or
checks a lock (`dsq_move*`, `dsq_move_to_local*`, `cpuperf_set`, the select_cpu kfuncs) or aborts on a violation
(`dsq_insert*` commit guards, `locked_rq`, `dump_bstr`, `task_cgroup`). The eight runtime I2 rows are the four
`scx_bpf_dsq_insert*` kfuncs (ownership gate and direct-dispatch request, `I2.ops_state.transitions`) and
`scx_bpf_dsq_move{,_vtime}` / `scx_bpf_dsq_move_to_local{,___v2}`. Family `mechanisms` list only what counts plus
detection-only `warn` / `lockdep`: `warn` appears in 12 family rows (I1 / I2 / I3: 4 / 8 / 0) and `lockdep` in 15
(11 / 4 / 0), always next to a mechanism that counts. An `scx_error` that only reports (no return before the
access, e.g. the FIFO/PRIQ mixing checks at 1564 / 1589) stays on its rule row with a note and is not a family
mechanism. Rule rows split into 122 verified and 9 draft; the drafts are `unknown` and excluded from scoring.

**Unknown pairs.** A pair with a remaining gap row is `unknown` at family level even when some rules hold: the
holding rule rows keep their facts, but the pair is not complete, so it is not a definite oracle. The 10 `unknown`
family rows are exactly the 10 gap rows:

* I1 (2): `scx_bpf_reenqueue_local` (`reenq_local()` with the rq lock only lockdep-asserted, ext.c:8738) and
  `scx_bpf_destroy_dsq` (`dsq->id` written under `dsq->lock`, 4659 / 4677).
* I2 (4): `scx_bpf_reenqueue_local` (dequeue and re-enqueue), `scx_bpf_destroy_dsq` (refuses a non-empty DSQ,
  4661-4664), `scx_bpf_task_set_slice` / `_dsq_vtime` (authority check at 8851 / 8874).
* I3 (4): `scx_bpf_create_dsq` (node and built-in id), `scx_bpf_destroy_dsq` (an unknown id is ignored, 4655-4657)
  and the two `*_cpu_node` idle kfuncs (`validate_node()`).

A gap row is dropped only when every line it cites lies inside a site that the kfunc reaches in a verified rule; the
four `scx_bpf_dsq_insert*` I2 gaps also cited checks (8115-8117, 1779-1788), so they were removed by hand once #74's
`I2.ops_state.transitions` covered those checks and the 1793 / 1794 stores.

## 1.6 Kernel findings

These are observations from reading the v7.1 source; each is a test candidate for Epic D, not a demonstrated bug.

**Checks that detect but do not prevent.**

| Location | Check | What happens after it fires |
|---|---|---|
| `dispatch_enqueue` ext.c:1524-1526 | task already on a DSQ | WARN, then the task is linked again |
| `do_enqueue_task` 1941-1942 | `ops_state` is NONE before enqueue | WARN, then QUEUEING is stored |
| `scx_set_task_state` 752-756 | lifecycle edge is legal | WARN, then the state is written |
| `direct_dispatch` 1851-1854 | unexpected `ops_state` | WARN, then NONE is forced |
| `scx_kick_cpu` 8909-8910 | no PREEMPT/WAIT with KICK_IDLE | `scx_error`, then the kick is still recorded (8919) |
| `dispatch_enqueue` 1562-1564, 1588-1590 | no FIFO/PRIQ mixing on one DSQ | `scx_error`, then the task is inserted |

In the `scx_error` cases the error only schedules the ejection of the BPF scheduler: it does not prevent or undo the
write in the current call. Whether the written state is later reset (for example when tasks are moved back to the
fair class on disable) is a separate per-site property that the catalog does not claim. In the WARN cases nothing
undoes the write.

**Other weak spots.**

* `ops_cpu_valid()` accepts possible but offline CPUs (1083-1086). `scx_bpf_kick_cpu`, `scx_bpf_cpuperf_set` and
  `scx_bpf_test_and_clear_cpu_idle` then act on that CPU; for dispatch, an offline rq is caught later and only
  counted as an event (2368-2371).
* With a BPF-supplied mask, the single-CPU path of the select_cpu kfuncs tests `prev_cpu` against that mask only,
  not against `p->cpus_ptr` (ext_idle.c:959), and clears its idle bit (960).
* `scx_bpf_task_set_slice` / `_dsq_vtime` write `p->scx.slice` / `dsq_vtime` (ext.c:8854, 8877) under RCU and an
  authority check (8851, 8874), with no lock.
* In its remote branch, `move_task_between_dsqs` drops the source DSQ lock (2494) while the task is still linked on
  that DSQ; `deactivate_task` (2291) removes it later. A concurrent `consume_dispatch_q` on the same DSQ must then
  lose through the `holding_cpu` protocol; this needs a stress test.
* `scx_fork` / `scx_post_fork` change the lifecycle state (3774-3790) without the rq lock, relying on the task not yet
  being visible, and `scx_set_task_state()` asserts no lock.
* `scx_bpf_dsq_insert*` accept any DSQ id; a bad id fails only later, in `find_dsq_for_dispatch` (1747-1760), with a
  fallback to the global DSQ.
* `scx_dsq_move` infers that it holds the current rq from `SCX_RQ_IN_BALANCE` (8389), which is correct only while
  `ops.dispatch` is its only rq-locked caller. Similarly, `scx_bpf_cpuperf_set` called from a TRACING program while
  the core holds an rq outside an SCX op sees no tracked locked rq and calls `rq_lock_irqsave()` (9453-9454) on a
  CPU whose rq may already be held.

## 1.7 Limitations

- **Indirect reachability stays UNKNOWN.** Some I2 accesses (`ops_dequeue` 2083 / 2109, `scx_set_task_state`
  755-756) are reached from a kfunc only through a `sched_class` method pointer (for example `deactivate_task` →
  `p->sched_class->dequeue_task` → `dequeue_task_scx` → `ops_dequeue`). Paths are chains of direct calls and the call
  graph does not resolve indirect calls, so these obligations are kept but marked as not reachable by direct calls,
  and a checker that starts from kfunc roots reports them UNKNOWN rather than skipping them.
- **One kernel version.** Every rule, line number and count is for v7.1. sched_ext changes quickly (renames in v6.13,
  `___v2` kfuncs in v6.19 and v7.1, removal of the run-time `kf_mask`), so a new pin means regenerating the inventory
  and re-verifying every cited line. The validator checks the pin but does not re-read the kernel source, so stale
  line numbers are caught only by review.
- **Manual catalog.** The obligations, their sites and paths are written by hand from the source; review rounds
  repeatedly found sites attributed to the wrong line or field. The cost grows with every new kfunc, and the catalog
  covers the paths that were inspected, not necessarily all of them (on an unlisted path only the obligation-level
  `requires` applies).
- **Draft rules.** Three rules (one per family) are hypotheses with `expected: none`. They mark open questions for
  testing and are excluded from the ground truth's scoring.
