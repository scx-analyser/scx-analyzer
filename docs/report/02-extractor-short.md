# Call-graph extraction

*Short version for the final report (about 1.5 pages). The full chapter, with every design choice and limit, is
`docs/report/02-extractor.md`. Every number is for Linux v7.1 `8cd9520d35a6`, built with clang 18.1.3.*

**What it produces.** Epic B turns the pinned kernel into the graph that the checkers (Epic C) analyse: one node
per kernel function reachable from a sched_ext kfunc, the scheduler-state fields that function reads and writes,
and an ordered list of locking, assertion, error and guard events. The contract is
`contracts/callgraph.schema.json`; the reference output `extractor/out/v7.1.callgraph.json` is regenerated
byte for byte by `scxa extract`.

**Pipeline.** `build_kernel_ir.sh` exports the pinned commit with `git archive`, so local edits cannot reach the
build, configures it like Epic D's test VM (sched_ext, BTF, lockdep, `SCHED_CORE`) and builds only the two Kbuild
`.ll` targets that contain `ext.c`, `ext_idle.c` and `core.c` (about 30 s on 4 cores). A manifest records the
kernel commit, the clang version and the hashes of `.config` and the IR. The extractor is plain Python that reads
the textual IR; it needs no LLVM bindings. We keep the kernel's normal `-O2`, because that is the code that runs,
and use DWARF debug info to map it back to the source.

**Key design choices.**

* **Inlining.** At `-O2` most static helpers have no body of their own. Each instruction's debug location says
  which function it came from and where that function was inlined, so every inline expansion becomes a call edge
  at its call-site line, and the graph follows the source rather than the optimiser.
* **Folding.** Generic header code (`list_add`, `atomic_*`, `cpumask_set_cpu`) and the lock and assert wrappers
  of `sched.h` are folded into their caller, because the invariants are stated at the level of the scheduler
  function. Macros with no frame of their own are recognised by what they expand to: `scx_error()` is a call to
  `scx_exit()` with `SCX_EXIT_ERROR`, a WARN is a `ud2` with a `__bug_table` entry, and `lockdep_assert_held()`
  is `lock_is_held_type()` compared with 0.
* **Fields.** A pointer is resolved to a tracked struct and byte offset (struct GEPs, `container_of`, loads of
  pointer fields, typed debug values), and the member name comes from DWARF: `task_struct.scx.slice`,
  `rq.scx.nr_immed`. Unknown pointers are left unattributed rather than guessed.
* **Events.** Events are ordered by source line and column. A lock event carries its class (`rq`, `dsq`,
  `pi_lock`) and its source argument (`&dsq->lock`, `dst_rq`), so C can bind it to an instance. A write carries
  its object and operation (`or`, `inc`, `list_add`). A conditional branch on an `if` line is a **guard** when
  its branch returns, raises `scx_error`, jumps out or assigns a fallback. Guards in inlined callees
  (`if (!ops_cpu_valid(...)) return;`) and on jump-label `asm goto` branches are recovered too. The events inside
  a guard's branch are moved before it and carry its `cond`, so a checker following the fall-through path does not
  see them. Every other event inside an `if` or `else` branch carries the condition under which it runs (`c`, or
  `!(c)` in the else-branch, joined with `&&` for nested branches).
* **Indirect calls and scope.** Calls through function pointers are kept and named by their slot (`ops.enqueue`,
  `sched_class.<method>`) but not resolved, since BPF ops are not in the kernel image. Functions outside the
  sched_ext files are `boundary` nodes with no body; `--expand` widens the scope.

**Results.**

| Scope | Time | Nodes (kfunc / internal / boundary / external) | Edges | Events |
|---|---|---|---|---|
| default | 9.9 s | 199 (59 / 98 / 10 / 32) | 367 | 840 |
| `--expand kernel/sched/core.c` | 8.3 s | 219 (59 / 120 / 7 / 33) | 406 | 923 |
| everything in the IR | 9.3 s | 233 (59 / 139 / 0 / 35) | 435 | 980 |

Most of the time is parsing, and graph construction is linear in the IR size, so covering more of the kernel
mainly costs compiling more `.ll` files. The default graph has 202 guards (15 on jump-label branches), 22 locks,
30 unlocks, 24 lockdep assertions, 44 `scx_error` and 36 WARN sites, 98 writes and 17 atomics on 45 scheduler-state
fields, and 5 indirect calls. 282 further events carry the condition of the branches they are in.

**Validation.** A hand-written fixture, built from the source independently of the extractor, covers 27 nodes on
the paths of `scx_bpf_dsq_insert`, `scx_bpf_dsq_move_to_local` and `scx_bpf_kick_cpu`. The extractor reproduces
103 of its 108 facts on the same line. All five misses are `scx_dispatch_q.list` writes through list-neighbour
pointers. This is agreement on a sample, not recall over the whole graph. Tests on the real IR also check that
every callee has a `call` event, that every written field has a `write` or `atomic` event, and that known facts
are present (the dsq lock in `consume_dispatch_q`, the `ops_cpu_valid` guard in `scx_kick_cpu`, the
`nr_immed` write through `container_of`, the jump-label guard in `scx_bpf_test_and_clear_cpu_idle`).

**Limitations.** There is no control-flow graph: `if`/`else` branches are marked through `cond`, but `switch`
cases, `?:` and loop bodies are not. Consumers must not assume that an event without `cond` happens on every path. Accesses through pointers whose type is lost (list neighbours, pointer `phi`s, call results) are
not attributed. All inline copies of a helper share one node and show the union of their events. Atomic and WARN
detection relies on x86-64 inline asm. The graph depends on the clang version and the Kconfig, which the
manifest records so that a regenerated graph can be checked for comparability.
