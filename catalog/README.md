# Epic A - kfunc inventory & invariant catalog

Owner: Person A · Contract: `contracts/catalog.schema.json`

| File | Task | Content |
|---|---|---|
| `kfuncs.csv` | A1 | every sched_ext kfunc: name, kfunc set, BTF flags, file:line |
| `scripts/inventory.py` | A1 | regenerates `kfuncs.csv` from the pinned kernel |
| `invariants/I1.yaml` | A3 | locking requirements for protected scheduler-state writes (+ supporting entry state) |
| `invariants/I2.yaml` | A4 | task / DSQ ownership and valid state transitions |
| `invariants/I3.yaml` | A5 | CPU / affinity checks before scheduling-state modifications |
| `invariants/I4.yaml` | A6 (stretch) | value ranges & flag combinations |
| `ground_truth.csv` | A7 | manual oracle: kfunc x invariant -> holds? enforced how/where? |

## Catalog contract

A catalog file has `kernel_version` (must equal the call graph's), `kernel_commit` (full
40-hex commit the references were checked against; **required as soon as one rule is
`source_verified`**, and it must equal `/KERNEL_COMMIT`, the commit of the tag in
`/KERNEL_VERSION`: these two files are the single source of truth for the pin) and `invariants`: one entry per invariant
**family**, each holding its concrete **rules**. This is the shape the checker runner
(`checker/runner.py`) expects: plug-ins register under the family id (`register("I1", fn)`)
and findings carry it in `invariant`.

Family entry (`invariants[]`):

| Field | Req. | Meaning |
|---|---|---|
| `id` | yes | `I1` locking of protected writes, `I2` ownership / state transitions, `I3` CPU / affinity checks, `I4` value ranges. Unique across `invariants/*.yaml`. Registered checker name and findings `invariant`. |
| `title`, `description` | yes | One-line statement of the family; scope and conventions shared by its rules. |
| `category` | yes | `context_locking`, `ownership_state`, `argument_validity`, `value_range`. |
| `rules` | yes | Non-empty list of rules (below). |

Rule (`invariants[].rules[]`):

| Field | Req. | Meaning |
|---|---|---|
| `id` | yes | `<family>.<slug>[.<slug>]`, lower_snake slugs, e.g. `I1.local_dsq.rq_lock`; must start with the enclosing family id; unique across `invariants/*.yaml`. Finer key for `ground_truth.csv` and finding evidence. |
| `title`, `description` | yes | One-line statement; precise prose incl. exceptions. |
| `category` | yes | Same as the family's. |
| `status` | yes | `draft` or `source_verified`: every cited source observation was checked at `kernel_commit`. It does **not** by itself make a proposed requirement established; that is each obligation's `basis`. A `source_verified` rule cannot contain a `hypothesis` obligation. |
| `role` | no | `protection`: the rule's content is its `obligations` (at least one). `entry_state`: supporting calling-context / callback-entry facts only (`objects: []`, `access: none`, no obligations); never compiled into a field-protection policy. Omitted: generic rule (I2 transitions, I3 predicates). |
| `objects` | yes | `[{struct, fields, access?}]`; `struct.field` equals a call-graph fieldref. Summary of the state the rule is about; every obligation's access must be listed here. |
| `access` | yes | `read`, `write`, `rw`, `none`. |
| `requires` | yes | Rule-level context: `contexts` (one BTF set: {`kfunc_sets` (exactly one), `callbacks`, `program_types`}, conjunctive) **or** `contexts_any_of` (two or more alternative contexts, one per set: the call is allowed if any one alternative allows it; alternatives are never combined); `locks` [{`lock`, `instance`?, `state`, `where`: callback_entry / access_site, `callbacks`?}] = entry facts and kfunc-wide conditions, never field protection; `predicates` [{`expr`, `captures`?, `evaluated_at`?, `checked_by`, `on_failure`}]; `transitions` [{`from`, `to`, `op`, `lock`?, `sites`?}]. |
| `obligations` | no | Field-to-requirement bindings, see below. |
| `applies_to` | yes | Root kfunc names, or `["*"]`. Root applicability only; the transitive write sites are in the obligations. In `invariants/*.yaml` every name (and every obligation `paths[].root`) must be a `name` in `kfuncs.csv`. |
| `enforcement` | yes | `expected`, `mechanisms`, `sites`; see "Enforcement semantics". |
| `references` | yes | `[{file, line?, end_line?, symbol?, note?}]`, paths relative to the kernel tree. |
| `notes` | no | Caveats, open questions. |

### Obligations

An obligation binds **one access** to **what protects it**, at named source sites:

```yaml
obligations:
  - id: dst_local_dsq                       # unique in the rule; key "<rule id>/<id>"
    access: {struct: scx_dispatch_q, fields: [list], op: write, instance: dst_dsq}
    sites: [{function: move_local_task_to_local_dsq, file: kernel/sched/ext.c, line: 2262, end_line: 2264}]
    when: "..."                             # optional applicability condition
    requires:
      locks: [{lock: rq, instance: dst_rq, state: held, mode: exclusive}]
      predicates: [{expr: ..., captures: [...], on_failure: return}]
    basis: checked                          # checked | documented | observed | hypothesis
    evidence: [{kind: lockdep_assert, file: kernel/sched/ext.c, line: 2257}]
    paths:                                  # optional concrete call paths from a root kfunc
      - root: scx_bpf_dsq_move_to_local___v2
        entry: [{function: balance_one, file: kernel/sched/ext.c, line: 2890}]
        steps:
          - {function: consume_dispatch_q, file: kernel/sched/ext.c, line: 2543,
             call: "move_local_task_to_local_dsq(sch, p, enq_flags, dsq, rq)",
             held: [{lock: rq, instance: rq}, {lock: dsq, instance: dsq}]}
```

* `access.instance` and every lock `instance` are C expressions in the scope of **each**
  site function, so a lock is bound to the same object the access names (callback rq,
  `task_rq(p)`, a foreign rq and a DSQ lock are never interchangeable). Different variable
  names at different sites mean separate obligations.
* `sites` are the lines that perform the access, not the calls leading to it: `dsq->nr` is stored
  in `dsq_inc_nr` / `dsq_dec_nr` (1370 / 1408), so those are its sites and the caller goes in `paths`.
* `op`: `write` (store, RMW, list / rbtree update), `atomic` (atomic_* / cmpxchg; does not
  inherit plain-write rules, may carry `ordering`: relaxed / acquire / release / full), `read`.
  `requires` may be omitted only for an atomic with `ordering`.
* All locks and predicates in one obligation, and all obligations on the same access, are
  conjunctive. A consumer that cannot resolve `when` reports UNKNOWN.
* `basis` says why it is a requirement and must be backed by `evidence` of a matching kind:
  `checked` (lockdep_assert / runtime_check on every path),
  `documented` (kernel_comment or warn_only),
  `observed` (acquired_on_path / lockdep_assert, but the kernel states no rule),
  `hypothesis` (draft rules only). Epic C should compile only `checked` / `documented`.
* Evidence kinds for checks: `runtime_check` is a production check that **stops the access**
  on failure (`scx_error()` / WARN followed by a `return`, or `BUG`). `warn_only` is
  **detection only**: a WARN, or an `scx_error()` report, that does not stop the access (no
  return, so the access still runs in the current call). It can back `documented`, never
  `checked`.
* `paths[].steps[].held` lists the tracked locks held at that line (instances in that
  function's scope); the last step lies within a declared site (function, file, line range).

#### When a predicate holds

A predicate with `evaluated_at` and `on_failure` holds for an access when, on every path from
the root to the access, the check runs at `evaluated_at`, takes its success branch, and the value
it checked is the value used at the access (through `captures`). The check is historical: the
catalog does not claim that the predicate is still true at the access. When the checked state
can change in between (e.g. the built-in idle static key in `I3.idle.cpu_arg`), say so in the
rule's `notes`; a checker reports the check as established and the window as a limitation.

An obligation applies to a root when the root is in the rule's `applies_to` and reaches the
obligation's `evaluated_at` function, and from there the site. `paths` are example routes, not
a complete list, so they do not decide applicability. When the checks for one shared site sit in
different functions per root, use one rule per check function so that `applies_to` is exact
(`I3.idle.cpu_arg` / `I3.idle.prev_cpu`), or path-scoped predicates (below).

#### Path-scoped predicates (`paths[].requires`)

Obligation-level `requires` is global: it must hold on every path to the sites, and its
expressions are in the site function's scope. When each caller of a shared helper does its
own check, with its own variables or its own `on_failure`, that check belongs to one path.
Put it in that path's optional `requires.predicates` (same predicate shape, `evaluated_at`
required): "on this path, these predicates hold before the site". Example: I3
`migrate_task_cpu` writes `p->thread_info.cpu` in `__set_task_cpu` (sched.h 2318), and each
of the three callers checks `task_can_run_on_remote_rq()` itself:

```yaml
- id: migrate_task_cpu
  access: {struct: task_struct, fields: [thread_info.cpu], op: write, instance: p}
  sites: [{function: __set_task_cpu, file: kernel/sched/sched.h, line: 2318}]
  basis: checked
  evidence: [...]
  paths:
    - root: scx_bpf_dsq_move
      steps:
        - {function: scx_dsq_move, file: kernel/sched/ext.c, line: 8423, held: [...]}
        - {function: move_task_between_dsqs, file: kernel/sched/ext.c, line: 2495, held: [...]}
        - ...
        - {function: __set_task_cpu, file: kernel/sched/sched.h, line: 2318, held: [...]}
      requires:
        predicates:
          - expr: "task_can_run_on_remote_rq(sch, p, dst_rq, true)"
            evaluated_at: {function: move_task_between_dsqs, file: kernel/sched/ext.c, line: 2471}
            on_failure: fallback
    - root: scx_bpf_dsq_move_to_local___v2
      steps:
        - {function: consume_dispatch_q, file: kernel/sched/ext.c, line: 2549, held: [...]}
        - ...
      requires:
        predicates:
          - expr: "task_can_run_on_remote_rq(sch, p, rq, false)"
            evaluated_at: {function: consume_dispatch_q, file: kernel/sched/ext.c, line: 2548}
            on_failure: continue
    # finish_dispatch -> dispatch_to_local_dsq: guard at 2601, on_failure: fallback
```

* A path predicate's `expr` and `captures` are in the scope of its `evaluated_at` function,
  which must be a step of **that** path (the obligation's other sites do not count; the last
  step is the access), ending at or before that step's line (2471 < 2495, 2548 < 2549).
  Lines are compared only within one frame. A function that occurs more than once on the
  path is rejected as ambiguous. Captures must be taken before the evaluation: in an entry
  frame at or before its line, in an earlier step at or before that step's line, or in the
  evaluating step at or before `evaluated_at`.
* Path predicates add to the obligation-level `requires`; they never replace it. An
  obligation may omit `requires` only if every path has its own (or it is an ordered
  atomic). `basis` / `evidence` rules are unchanged: they cover the obligation as a whole.
* `paths` are the inspected paths, not necessarily all of them. On a path not listed, only
  the obligation-level `requires` applies; if it has none, a consumer reports UNKNOWN.
* Consumers that ignore `paths[].requires` keep the previous (global) semantics.

Vocabulary is shared with `checker/context.py` (C2): `kfunc_sets` are the BTF set names its
`KfuncGroup`s map to (`scx_kfunc_ids_enqueue_dispatch` = `ENQUEUE`, ...), `callbacks` are
`ops.<name>` (accepted by `get_context()`), and lock kinds follow the call-graph / C2
vocabulary: `rq`, `task_rq`, `dsq`, `pi_lock`, `scx_dump_lock` and pseudo-locks
`irqs_disabled`, `preempt_disabled`, `rcu_read`. In rule-level `requires.locks`, `rq` without
`instance` is the rq the callback was invoked with (C2's "callback's rq"). `not_held` at
`callback_entry` states the documented precondition of the cited call sites, not an
object-specific absence fact for every ambient lock.
`kernel_version`: a real catalog file (`invariants/*.yaml`) carries the tag it was derived
from (`v7.1`, the course kernel), which must equal `/KERNEL_VERSION`; its `kernel_commit` must
equal `/KERNEL_COMMIT`. The validator reads both files and fails with a clear message if
either is missing or malformed; no commit is hard-coded in the tools.
`contracts/fixtures/catalog.example.yaml` is illustrative and is paired with the call-graph
fixture by the checker tests, so it carries the call-graph fixture's `kernel_version` (`"v7.1"`;
`tools/validate_contracts.py` checks that the two match) and must change in the same PR as that
fixture. Its `kernel_commit` must equal `/KERNEL_COMMIT`, like every catalog file.

### Enforcement semantics

`enforcement.expected` describes checks that are active on a **production** kernel and stop
the violation:

| Mechanism | Kind | Counts toward `expected` |
|---|---|---|
| `kfunc_set`, `verifier` | load / verify time | `static` |
| `lock`, `scx_error`, `guard`, `atomic`, `kf_mask` (absent in v7.1) | every kernel at run time | `runtime` |
| `warn` | `WARN_ON*()`: detects the violation but lets the access proceed | nothing: a WARN that stops the access is listed as `guard` + `warn` |
| `lockdep` | `lockdep_assert_*()`, only with `CONFIG_LOCKDEP` (debug kernels) | nothing: it is listed for completeness but never makes a rule `runtime` |
| `none` | not enforced | only with, and required by, `expected: none` |
| `unknown` | not determined | anything except `expected: none` |

`scx_error` is a `runtime` mechanism at rule level even when the reporting site has no
`return`: `scx_error()` ejects the BPF scheduler, so the violation cannot persist. Whether the
access at that site still proceeds is recorded per obligation, by its evidence kind
(`runtime_check` if a return stops it, `warn_only` if it does not).

So `static` needs a static mechanism and no production run-time one, `runtime` the reverse,
`static+runtime` both, and `none` neither (`[none]`, optionally plus `lockdep` and/or `warn`; never with
`unknown`, since "not enforced" and "not determined" are different conclusions). A rule whose
only run-time check is a lockdep assertion or a WARN is therefore `static`, or `none` if nothing
else checks it.

`tools/validate_contracts.py` additionally checks: rule id starts with the family id; rule
category = family category; `end_line >= line` everywhere; family and rule ids unique within
and across `invariants/*.yaml`; `applies_to: ["*"]` is not mixed with names; `expected` agrees
with `mechanisms` as in the table above; real catalogs match `/KERNEL_VERSION` and
`/KERNEL_COMMIT`, and catalog fixtures match the call-graph fixture's `kernel_version` (and
`/KERNEL_COMMIT` if they carry the pinned tag); in real catalogs every `applies_to` name and
`paths[].root` is a kfunc in `kfuncs.csv`; role constraints; obligation ids unique per rule,
accesses listed in `objects`, `ordering` only on atomics, `basis` backed by evidence, no
`hypothesis` in a `source_verified` rule; path-scoped predicates evaluated in one step of their own
path, before that step's line, with captures taken earlier on the path; and the
mechanism enum equals the findings schema's.
Errors are reported as `FAIL <file>: $.json.path: message`. Negative tests:
`python -m unittest discover -s tools/tests` (run in CI).

All `invariants/*.yaml` files must validate against the catalog schema (CI checks this).
Starting point: `contracts/fixtures/catalog.example.yaml`.

## kfunc inventory (`kfuncs.csv`)

Pinned kernel: the tag in `/KERNEL_VERSION` (currently **v7.1**) and its full
commit SHA in `/KERNEL_COMMIT`. Every line number in `kfuncs.csv` refers to that
commit. v7.1 is the course kernel: the TA asked the team to use the course
kernel, and v7.1 was confirmed as that kernel on 2026-11-23, so the pin is
final, not provisional. To change the pin, update both files (`git -C ~/linux rev-parse <tag>^{commit}` gives the SHA),
check out the new tag and regenerate.

### Regenerating

```sh
cd ~/linux && git checkout v7.1          # must be the commit in KERNEL_COMMIT
cd <scx-analyzer>
python3 catalog/scripts/inventory.py     # kernel tree: $KERNEL_SRC, else ~/linux
# or: python3 catalog/scripts/inventory.py --kernel-src /path/to/linux [--output -]
```

Python 3 stdlib only. The script scans every `*.c`/`*.h` under `kernel/sched/`
in the pinned commit's Git tree (read from Git objects, so untracked or ignored
files on disk are not scanned) for `BTF_KFUNCS_START(set) ... BTF_ID_FLAGS(func, name, flags) ... BTF_KFUNCS_END(set)`
blocks and for `__bpf_kfunc` definitions and prints per-set counts to stderr.
Output is sorted by `(name, kfunc_set)`, so reruns are byte-identical.

It fails without writing anything if a set entry has no `__bpf_kfunc`
definition under `kernel/sched/`, if the kernel tree's HEAD is not the
`KERNEL_COMMIT` commit, if the `KERNEL_VERSION` tag points elsewhere in that
tree, or if `kernel/sched/` has local changes or `git status` cannot check
for them. For an exploratory run against another tree, pass
`--allow-kernel-mismatch` (and `--output -` or another path, so the pinned CSV
is not overwritten); the problems become warnings and every `*.c`/`*.h` on disk
is scanned.

Tests: `python3 -m unittest discover -s catalog/scripts -p 'test_*.py'`.

Sanity check: `grep -c '^BTF_ID_FLAGS(func' kernel/sched/ext.c kernel/sched/ext_idle.c`
gives 52 + 14 = 66, equal to the number of CSV rows.

### Columns

| Column | Meaning |
|---|---|
| `name` | kfunc symbol as registered in BTF |
| `kfunc_set` | BTF id set (`scx_kfunc_ids_*`); a kfunc in several sets has one row per set |
| `flags` | `KF_*` flags from `BTF_ID_FLAGS`, `\|`-separated, empty if none |
| `config` | enclosing `#ifdef` condition of the set entry, empty if unconditional |
| `def_location` | `file:line` of the `__bpf_kfunc` definition (line of `__bpf_kfunc`) |
| `set_entry_location` | `file:line` of the `BTF_ID_FLAGS` entry |

### v7.1 summary

66 rows, 59 unique kfuncs, 7 sets. Only `kernel/sched/ext.c` and
`kernel/sched/ext_idle.c` contain kfunc sets in v7.1.

| Set (file) | Rows | Registered for prog types | Callable from (SCX struct_ops callbacks) |
|---|---|---|---|
| `scx_kfunc_ids_enqueue_dispatch` (ext.c) | 4 | STRUCT_OPS | `select_cpu`, `enqueue`, `dispatch` |
| `scx_kfunc_ids_dispatch` (ext.c) | 9 | STRUCT_OPS | `dispatch` |
| `scx_kfunc_ids_cpu_release` (ext.c) | 1 | STRUCT_OPS | `cpu_release` |
| `scx_kfunc_ids_unlocked` (ext.c) | 8 | STRUCT_OPS, SYSCALL | `init_task`, `dump`, `cgroup_{init,exit,prep_move,cancel_move,set_weight,set_bandwidth,set_idle}` (with `CONFIG_EXT_GROUP_SCHED`), `sub_attach`, `sub_detach`, `cpu_online`, `cpu_offline`, `init`, `exit` |
| `scx_kfunc_ids_select_cpu` (ext_idle.c) | 3 | STRUCT_OPS, SYSCALL | `select_cpu`, `enqueue` |
| `scx_kfunc_ids_idle` (ext_idle.c) | 11 | STRUCT_OPS, TRACING, SYSCALL | any SCX callback |
| `scx_kfunc_ids_any` (ext.c) | 30 | STRUCT_OPS, TRACING, SYSCALL | any SCX callback |

How this is enforced (v7.1): sets are registered with `register_btf_kfunc_id_set()`
in `scx_init()` (ext.c) and `scx_idle_init()` (ext_idle.c). Every set carries
`.filter = scx_kfunc_context_filter` (ext.c), which decides at verify time:

- kfunc not in any SCX set: allowed (the filter does not govern it);
- `BPF_PROG_TYPE_SYSCALL`: `unlocked`, `select_cpu`, `idle`, `any` allowed;
- other non-STRUCT_OPS types (TRACING): only `any` and `idle`;
- STRUCT_OPS for a struct other than `sched_ext_ops`: all SCX kfuncs rejected;
- `sched_ext_ops` callbacks: `any`/`idle` always allowed; context-sensitive sets
  are allowed per callback through the `scx_kf_allow_flags[]` table
  (`SCX_KF_ALLOW_{UNLOCKED,CPU_RELEASE,DISPATCH,ENQUEUE,SELECT_CPU}`), which is
  what the last column above is derived from. Callbacks not in the table
  (e.g. `running`, `stopping`, `tick`, `enable`) only get `any`/`idle`.

Kfuncs in several sets: `scx_bpf_dsq_move{,_vtime,_set_slice,_set_vtime}`
(dispatch + unlocked) and `__scx_bpf_select_cpu_and`, `scx_bpf_select_cpu_and`,
`scx_bpf_select_cpu_dfl` (select_cpu + unlocked; the unlocked entries live in
ext.c while the definitions and the select_cpu set are in ext_idle.c).

Config-dependent entries: `scx_bpf_sub_dispatch` (`CONFIG_EXT_SUB_SCHED`),
`scx_bpf_task_cgroup` (`CONFIG_CGROUP_SCHED`).

`KF_IMPLICIT_ARGS` marks kfuncs whose trailing `const struct bpf_prog_aux *aux`
parameter is supplied by the verifier and hidden from the BPF-side prototype.

### Naming drift (read before comparing with older docs/papers/schedulers)

From `tools/sched_ext/include/scx/compat.bpf.h` and the `COMPAT:` comments in
the kernel at v7.1:

- **v6.13**: `scx_bpf_dispatch[_vtime]()` -> `scx_bpf_dsq_insert[_vtime]()`;
  `scx_bpf_consume()` -> `scx_bpf_dsq_move_to_local()`;
  `scx_bpf_dispatch[_vtime]_from_dsq[_set_slice|_set_vtime]()` ->
  `scx_bpf_dsq_move[_vtime|_set_slice|_set_vtime]()`. None of the old
  `scx_bpf_dispatch*`/`scx_bpf_consume` names exist in v7.1
  (`scx_bpf_dispatch_nr_slots` and `scx_bpf_dispatch_cancel` were never renamed).
- **v6.19**: `scx_bpf_dsq_insert()` returns `bool`; the kernel symbol is
  `scx_bpf_dsq_insert___v2`, the old void `scx_bpf_dsq_insert` is kept as COMPAT
  ("removed in v6.23").
- **v6.19**: argument-packing variants `__scx_bpf_dsq_insert_vtime` and
  `__scx_bpf_select_cpu_and` (args struct, BPF parameter limit); the unpacked
  `scx_bpf_dsq_insert_vtime` / `scx_bpf_select_cpu_and` are COMPAT
  ("removed in v6.23" / "v6.22").
- **v6.19**: `scx_bpf_reenqueue_local___v2` (void, callable anywhere, in `any`);
  the original `scx_bpf_reenqueue_local` (u32, `cpu_release` only) is kept.
  **v6.20**: `scx_bpf_dsq_reenq()` generalises both.
- **v6.18/v6.19**: `scx_bpf_cpu_rq()` is deprecated (runtime warning); use
  `scx_bpf_locked_rq()` or `scx_bpf_cpu_curr()`. `scx_bpf_dsq_peek()` added;
  `scx_bpf_task_set_slice()` / `scx_bpf_task_set_dsq_vtime()` replace direct
  writes to `p->scx.slice` / `p->scx.dsq_vtime` (now deprecated).
- **v7.1**: `scx_bpf_dsq_move_to_local___v2(dsq_id, enq_flags)`; the
  one-argument `scx_bpf_dsq_move_to_local` stays as COMPAT. New
  `scx_bpf_sub_dispatch()` (sub-schedulers).
- Mainline went v6.19 -> v7.0, so the COMPAT symbols marked "removed in
  v6.22/v6.23" are all still present in v7.1. `___v2`/`__`-prefixed names and
  their COMPAT twins are distinct BTF kfuncs (distinct rows).
- Calling-context restrictions are enforced at verify time by
  `scx_kfunc_context_filter()` + `scx_kf_allow_flags[]`; the runtime
  `scx_kf_allowed()` / `current->scx.kf_mask` checks of older kernels no longer
  exist in v7.1. Keep this in mind for invariant I1.
