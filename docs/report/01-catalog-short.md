# Invariants and how the kernel enforces them

*Short version for the final report (about 1.5 pages). The full chapter, with every cited line, is
`docs/report/01-catalog.md`. Every `file:line` is at Linux v7.1 `8cd9520d35a6`; `ext.c` is
`kernel/sched/ext.c`.*

**Inventory.** `catalog/scripts/inventory.py` reads the BTF kfunc sets from the pinned commit's Git objects and
refuses to run on a tree that differs from the pin. v7.1 exports **59 kfuncs in 7 BTF sets** (66 set entries: seven
kfuncs are in two sets). Where a kfunc may be called from is decided at **load time**: each set is registered with
`scx_kfunc_context_filter` (ext.c:9860), and the run-time `kf_mask` check of older kernels no longer exists.

**What the catalog states.** Because the verifier already enforces the calling context, the catalog states what
must hold *after* a call is accepted, for **writes to state that other CPUs also see** (DSQ lists and counters,
`p->scx.ops_state`, `p->scx.holding_cpu`, `rq->scx` fields, kick cpumasks). There are three families:

* **I1, locking:** the write happens with the lock that protects that state held (a DSQ's own lock, the owning rq's
  lock for a local DSQ and `rq->scx`, atomics for `ops_state`);
* **I2, ownership and state transitions:** the writer owns the task, and ownership fields change only along legal
  edges (`ops_state` NONE / QUEUEING / QUEUED / DISPATCHING with a queue sequence number, `holding_cpu`);
* **I3, argument checks:** a CPU number, DSQ id or flag word from the BPF scheduler is validated on every path
  before the write that depends on it.

The catalog (`catalog/invariants/I1-I3.yaml`) has **35 rules (32 source-verified, 3 draft hypotheses) and 100
obligations**. An obligation binds one access (structure, fields, read / write / atomic, object instance) to its
exact store sites, the locks and predicates it requires (with where each check is evaluated and what happens when
it fails), the evidence, and example call paths from a kfunc. A predicate holds *historically*: it is checked and
passes on every path before the access, without the claim that it is still true at the access. A schema and a
validator check this contract in CI, including that a path ends at a declared site and that a check comes before
the access.

**How the kernel enforces it.**

| Family | Prevents the violation | Only detects it |
|---|---|---|
| I1 | locks taken on the kfunc's path; atomics; guard + `scx_error` | `lockdep_assert_*` |
| I2 | `try_cmpxchg` claims, queue-sequence compare, `holding_cpu` re-check, `BUG` | WARN on bad edges, then the write |
| I3 | `ops_cpu_valid()` / DSQ lookup + `scx_error`, then return or fallback | `scx_error` without return |

Example: `scx_bpf_kick_cpu` validates the CPU with `ops_cpu_valid()` at ext.c:8886 and returns at 8887. Every
path to the kick-mask writes (8919-8926) passes that guard. The `KICK_IDLE` + `PREEMPT|WAIT` check at 8909-8910
also raises `scx_error`, but it does not return, so the kick is still recorded. That is detection, not prevention.

**Ground truth.** `catalog/ground_truth.csv` is generated from the catalog and a small hand-written file (call
edges, deferred effects, gaps); CI fails if it drifts. It has **318 rows**: one per kfunc and family (177, the unit
Epic D scores on), 131 rule rows and 10 gap rows. It cites 186 kernel lines, each checked at the pin.

| Family | static | static+runtime | runtime | unknown | n/a |
|---|---|---|---|---|---|
| I1 | 42 | 15 | 0 | 2 | 0 |
| I2 | 0 | 0 | 8 | 4 | 47 |
| I3 | 0 | 0 | 15 | 4 | 40 |

The family verdicts are **80 holds, 10 unknown and 87 not applicable**. Calling context is always enforced
statically. The 15 `static+runtime` I1 kfuncs also take or check a lock on their own path, or abort on a context
violation. No I3 check is static: the verifier never sees CPU or DSQ-id values. A pair is `unknown` when its
kfunc still performs an access that no rule covers (a gap row): its holding rules keep their facts, but the pair
is not a complete oracle and is excluded from scoring, like the draft rules.

**Findings.** Several checks detect but do not prevent: a WARN followed by the write (double enqueue
ext.c:1524-1526, lifecycle edges 752-756), or an `scx_error` after which the write still happens in the current
call (kick flags 8909-8910, FIFO/PRIQ mixing 1562-1564). The `scx_error` only schedules the ejection of the BPF
scheduler. `ops_cpu_valid()` accepts possible but offline CPUs (1083-1086). With a BPF-supplied mask, the select_cpu
kfuncs test `prev_cpu` against that mask only, not against `p->cpus_ptr` (ext_idle.c:959). These are test
candidates, not demonstrated bugs.

**Limitations.** Accesses reached only through indirect calls (`sched_class` methods) stay UNKNOWN, because paths
are chains of direct calls. Every rule and line is for v7.1 only, and a new kernel means re-verifying every cited
line. The catalog is written by hand and covers the paths that were inspected. An I4 family for value ranges and
flag combinations (slice / vtime ranges, `SCX_KICK_*` combinations, the `scx_bpf_create_dsq` node argument) is
future work.
