# 2. Call-graph extraction

Epic B turns the pinned kernel (Linux v7.1, `8cd9520d35a6`) into the annotated call graph that the checkers
(Epic C) analyse: one node per kernel function reachable from a sched_ext kfunc, with the scheduler-state fields
it reads and writes and an ordered list of locking, assertion, error and guard events. The contract is
`contracts/callgraph.schema.json`; the reference output is `extractor/out/v7.1.callgraph.json`.

## 2.1 Pipeline

```
kernel tree ──build_kernel_ir.sh──► build_policy.ll, core.ll ──scxa extract──► callgraph.json ──scxa dot──► DOT/SVG
 (pinned)     clang -O2 + DWARF       (ext.c, ext_idle.c, core.c)    (Python, no LLVM bindings)
```

**IR build (B2).** `extractor/build_kernel_ir.sh` exports the pinned commit from the kernel repository's object store
(`git archive`) into a fresh snapshot, so local edits, files hidden from `git status` and edited build helpers cannot
reach the build, and builds that snapshot. It configures it with
`defconfig`, the upstream sched_ext selftest fragment and the options of Epic D's test VM (sched_ext, BTF,
lockdep, plus `SCHED_CORE`), runs `make prepare` and only the two Kbuild `.ll` targets. It writes a manifest
(kernel commit, clang version, `.config` hash, IR hashes) that is committed next to the reference graph. Building the IR takes about
30 s on 4 cores instead of a full kernel build. We keep the kernel's normal `-O2`: lowering the optimisation level
breaks the kernel's compile-time assertions, and the optimised IR is what actually runs. DWARF debug info is the
key input. It gives source lines, struct member names and, through `inlinedAt`, the functions that were inlined.

**Extraction (B3–B7).** A small Python reader parses the textual IR (functions, metadata, struct types, module
asm). We chose this over an LLVM pass because the team's tooling is Python, the IR text is stable enough for the
few constructs we need, and it keeps the extractor runnable without an LLVM development install.

## 2.2 Design choices

**Roots.** The extractor reads the kfunc list from `catalog/kfuncs.csv` (A1) or, without it, from the
`__BTF_ID__` entries that `BTF_KFUNCS_START/BTF_ID_FLAGS` leave in the IR. Both give the same 59 kfuncs in 7 sets.

**Inlining.** At `-O2` most static helpers have no body of their own (for example `mark_direct_dispatch`).
Every instruction's `DILocation` chain says which function the code belongs to and where that function was
inlined, so each inline expansion becomes a call edge at the call-site line. The inlined instructions are
attributed to the helper, so the graph follows the source structure, not the optimiser's. Copies of a helper
(several inline expansions, out-of-line bodies in both modules) are merged into one node, and optimizer
suffixes such as `.constprop.0` are mapped back to the source name.

**Library code and macros.** Inlined code from generic headers (`include/`, `arch/`: `list_add`, `atomic_*`,
`cpumask_set_cpu`, ...) and the lock/assert wrappers of `kernel/sched/sched.h` (`rq_lock*`,
`lockdep_assert_rq_held`, `class_*lock*` guards), together with the sched.h helpers they inline, are folded into
their caller at the call-site line. The SCHED_CORE retry inside `raw_spin_rq_lock_nested()` (unlock and relock
when the rq's lock pointer changed) counts as one acquisition. Their
memory accesses and lock operations become events of the scheduler function that used them, which is the level
at which the invariants are stated. Macros such as `scx_error()`, `WARN_ON_ONCE()`, `lockdep_assert_held()` and
`guard(...)` have no frame of their own and are recognised by what they expand to: a call to `scx_exit()` with an
`SCX_EXIT_ERROR` kind, a `ud2` + `__bug_table` asm, `lock_is_held_type()` followed by a comparison with 0
(held) or 1 (not held) inside a `lockdep_assert*()`, and the out-of-line `_raw_spin_*` / `raw_spin_rq_*` /
`_task_rq_lock` calls. `lockdep_is_held()` outside an assertion (one side of the `||` in
`rcu_dereference_protected()`) is not an assertion. The wrapper names are matched on the lock word, so
`rq_clock*()` stays an ordinary callee.

**Fields (B5).** A pointer is resolved to a root struct and byte offset (struct GEPs with offsets from the IR
type layout, byte GEPs, typed debug values, loads of pointer fields, and `container_of` both as a negative
offset and in clang's folded form, but only from a tracked struct, since the only tracked container of an
untracked type is not necessarily the real one). Debug values written as `%x - N` (`DW_OP_minus`, used for
`list_for_each_entry()` cursors) are typed at offset N. The member name then comes from DWARF. The computed IR layout equals the
DWARF offsets for every tracked struct. Fields are named by the outermost tracked struct (`task_struct.scx.slice`,
`rq.scx.nr_immed`) and stop at generic containers (`list_head`, `rb_node`, atomics, locks, `cpumask`). A pointer
`phi`/`select` is followed only when every input resolves to the same place.

**Events (B6).** Events are ordered by source line and column (then IR position). This is program order for
straight-line code but is not a control-flow graph; that limit is stated in the contract so that consumers
treat ordering across branches as unknown. Lock events carry a class token (`rq`, `dsq`, `pi_lock`, or a global
name), taken from the struct that declares the lock member, and `expr`, the argument as written in the source
(`&dsq->lock`, `dst_rq`), so that C can bind a token to a specific instance. Under `CONFIG_SCHED_CORE`,
`raw_spin_rq_unlock()` unlocks through `rq_lockp()`, which picks one of two locks; the enclosing rq wrapper still
makes it an `rq` unlock. Writes and atomics also carry `expr`, the object written (`p`, `dsq`, `this_rq()`), and
an `op` read from the source (`or` for `|=`, `andnot`, `inc`, `dec`, `list_add`, ...). Calls to the out-of-line
`rb_erase()`/`rb_insert_color()` count as writes of the node and root they are given. Guards combine the IR and the source. A conditional branch on a line `if (cond)` is a guard
when its branch ends in `return` (`error` if it also calls `scx_error`/WARN), `goto`/`break`/`continue`, or a
single assignment without `else` (`fallback`). A `goto` to a later label that is followed only by straight-line
cleanup up to the end of the function (`goto out;` before `out: local_irq_restore(flags); }`) is a `return` (23 of
the guards on v7.1); any other `goto`, such as `goto retry;`, is `continue`. Because a branch often sits in inlined callee code
(`if (!ops_cpu_valid(...)) return;`), the enclosing call-site lines are checked too. Stores the optimizer merged
into a line-0 location are placed on the source lines that assign the field, matched by its path below the
root struct (`->scx.flags`, not any `->flags`). Events inside a guard's branch (the unlock and calls before an
early `return`, for example) are listed just before the guard with its condition in `cond`, so a consumer that
follows the guard's continuation does not see them on the fall-through path. Every other branch carries its
condition as well: an event inside the then-branch of any `if` gets its condition, one inside the else-branch its
negation `!(cond)`, joined with `&&` from the outermost `if` inward (`!(enq_flags & SCX_ENQ_DSQ_PRIQ) && enq_flags &
(SCX_ENQ_HEAD | SCX_ENQ_PREEMPT)` for the head insert in `dispatch_enqueue`). Branches are read from the source by
line and column, so on `} else if (d) {` a `guard()` unlock at the brace stays in the then-branch while evaluating
`d` falls under `!(cond)`. On v7.1, 282 non-guard events carry a `cond`, up from 79 when only guards' branches
were marked; the `nr_immed--` under `if (p->scx.flags & SCX_TASK_IMMED)` and the `cpuperf_target` write under
`if (ops_cpu_valid(...))` used to look unconditional.

**Indirect calls (B7).** Calls through function pointers are never dropped. They are named by the slot they
load from: `ops.<op>` for `SCX_CALL_OP*` into the BPF scheduler (`ops.enqueue` at ext.c:1948, `ops.dispatch` at
2840/2844), `sched_class.<method>` for scheduling-class methods, `<struct>.<member>` otherwise (`<anon>.<member>` for an
unnamed struct). They are not
resolved to implementations: BPF ops are not in the kernel image, and a `sched_class` method may belong to any
class.

**Depth and boundaries (B4).** Only functions defined in the sched_ext files, `sched.h` and
`include/linux/sched/ext.h` are expanded by default. Anything else (for example `set_task_cpu` in
`core.c`) is a `boundary` node with its file and line but no body, and functions only declared in the IR are
`external`. `--expand GLOB` widens the scope (`--expand kernel/sched/core.c`) and `--depth N` caps the call
depth (default 12, never reached with the default scope). Calls to code that cannot touch scheduler state
(lockdep bookkeeping, RCU read-side bookkeeping, tracepoints, printk, sanitizers) are left out entirely, so the
graph is not dominated by debugging infrastructure. Lockdep *assertions* are kept.

## 2.3 Results and scalability

All runs read the same IR (157k + 88k lines of `.ll`) and use about 160 MB of memory. Times vary by about 40% between
machines and runs (the same code took 6.3-6.8 s on another session); the node and event counts do not.

| Scope | Time | Nodes (kfunc / internal / boundary / external) | Edges | Events | Max depth |
|---|---|---|---|---|---|
| default | 9.9 s | 199 (59 / 98 / 10 / 32) | 367 | 840 | 5 |
| `--expand kernel/sched/core.c` | 8.3 s | 219 (59 / 120 / 7 / 33) | 406 | 923 | 7 |
| everything in the IR | 9.3 s | 233 (59 / 139 / 0 / 35) | 435 | 980 | 10 |

Most of the time is parsing; graph construction is linear in the IR size, so analysing more of the kernel
mainly costs building more `.ll` files. With the default scope the graph contains 202 guards, 22 lock and
30 unlock events, 24 lockdep assertions, 44 `scx_error` and 36 WARN sites, 98 writes and 17 atomic operations
on 45 distinct scheduler-state fields, and 5 indirect calls (all `SCX_CALL_OP` into BPF or `cpufreq` hooks).

**Validation.** The hand-written fixture (`contracts/fixtures/callgraph.example.json`) was written from the v7.1
source independently of the extractor. It covers 27 of the 199 nodes (the paths of `scx_bpf_dsq_insert`,
`scx_bpf_dsq_move_to_local` and `scx_bpf_kick_cpu`). Of its 108 facts (28 call edges, 18 written fields and 62
non-call events), the extractor reproduces 103 with the same line. This measures agreement on that sample, not
recall over the whole graph. All five misses are the `scx_dispatch_q.list` write in `task_unlink_from_dsq` and
`move_local_task_to_local_dsq`: `list_del_init()` writes the list head through the neighbour pointers loaded from
the task's list node, and the `list_add()`/`list_add_tail()` pair is merged into a store through a pointer `phi`
of the head and a neighbour, so the extractor cannot tell which struct is hit. In addition the tests check, on the real IR, that every callee has a
`call` event and every written field a `write`/`atomic` event, as the contract requires. They also check that
known facts are present: the dsq lock in `consume_dispatch_q`, the `dsq`/`rq` assertions in
`move_local_task_to_local_dsq`, the `ops_cpu_valid` guard in `scx_kick_cpu`, and `rq.scx.nr_immed` through
`container_of`.

## 2.4 Limitations

- **No control-flow graph.** Events are ordered and every `if`/`else` branch is marked through `cond`, but
  `switch` cases, `?:`, loop bodies and `&&`/`||` short-circuits inside one statement are not: an event there
  has only the conditions of its enclosing `if`s. `cond` is the source text at the branch, so a variable changed
  before the event is not tracked. Consumers must not assume an event without `cond` happens on every path.
- **Aliasing.** Accesses through pointers whose type is lost (list neighbours, `phi`/`select` of pointers,
  pointers returned by out-of-line calls) are not attributed to a field. Bitfield storage is not attributed.
- **Guards from source text.** The guard `action` is read from the source of the `if` and, for a `goto`, of the
  code after its label. A label followed by more control flow is reported as `continue` even if every path then
  returns, and conditions computed by `switch` are not guards.
- **Merged copies.** All inline expansions of a helper share one node, so a helper specialised differently in two
  callers shows the union of its events.
- **Scope.** Only `build_policy.c` (sched_ext, idle) and `core.c` are compiled to IR. Calls into the rest of the
  kernel are `external` leaves, and indirect calls are named but not resolved.
- **x86-64 only.** Atomic and WARN detection rely on x86 inline asm, and the layout code assumes the x86-64 data
  layout.
- **Toolchain and config.** Inlining at `-O2` decides which helpers are nodes (`cpu_rq()`, for example, is never
  one), and Kconfig decides which code exists. Another clang version or config can give a slightly different
  graph. The reference graph's `generator` names the clang version and `.config` hash, and
  `extractor/out/v7.1.ir-manifest.txt` records the build, so a regenerated graph can be checked for comparability.
- **Source-level `expr`.** The object of a write is its source spelling. A local alias (`this_scx->cpus_to_kick`)
  is not followed back to the struct that owns it.
