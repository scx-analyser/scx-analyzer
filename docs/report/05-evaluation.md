# Evaluating the tool

Chapter 04 scores the tool against the ground truth. This chapter asks four further questions. How much of the
ground truth does the tool decide on its own, and what blocks the rest? Does the classifier notice when its inputs
are wrong? Does the extractor work on kernels it was not built from? Do the behaviours we predicted from the source
actually happen?

**Sections 1 and 2 are results of main** at `3668793`, which includes the family classifier (#108), its admission
path (#109), the IR proofs (#104, #105, #114) and the versioned D7 report (#115). The inputs are:
- the call graph after #113;
- the pinned v7.1 IR built with clang 18.1.3;
- the pinned v7.1 source tree (`8cd9520d`).

Scripts and raw results are in [`validation/evaluation/`](../../validation/evaluation/). Each JSON records how it
was produced: the repository HEAD and its parents, and the sha256 of every input. Those inputs are the call graph,
catalog, ground truth, `checker/family.py`, the IR files and `.config`, and the pinned sources, including
`kernel/bpf/verifier.c`, `btf.c` and `include/linux/btf.h`, which the classifier now also checks.

**Chapter 04 and this chapter agree.** Chapter 04 is generated from C's artifact-backed `checker.execute` report
on main `b684a3b` (#115, `validation/scoring/inputs/family-execution-b684a3b.json`, sha256 `957b1407…`). #116 makes
it the canonical input. The D7 scorer admits a family result only when it recomputes the same result from the pinned
v7.1 sources and IR (#109); with #116 it refuses to write a report without them. Rerunning `checker.execute` reproduces that
JSON byte for byte. The scorer (`results.py --source-dir SRC --build-dir BUILD`) then gives the numbers below, which
are also those of section 1, where `coverage.py` reaches the same 27 pairs independently:

| Measure | Value |
|---|---|
| Coverage of `holds` pairs | 27/80 (34%) |
| Family results not in the ground truth | 0 |
| Mechanism precision | 56/56 |
| Mechanism recall | 56/56 |
| Static/runtime class agreement | 27/27 |
| Fail tests whose mechanism the tool reports | 4/23 |
| Safety verdicts decided | 0 (all stay `unknown`) |

## 1. What is automated, and what blocks the rest

[`coverage.py`](../../validation/evaluation/coverage.py) runs the classifier on the 80 (kfunc, family) pairs the
ground truth marks `holds`. For every pair it does not admit, the script reads the classifier's own state at the
point where it gives up (applicable rules, rule gaps, call-graph audit) and groups the pairs by that reason.

| Family | `holds` pairs | Automated | Wrong | Not covered |
|---|---|---|---|---|
| I1 locking | 57 | 24 | 0 | 33 |
| I2 ownership | 8 | 0 | 0 | 8 |
| I3 arguments | 15 | 3 | 0 | 12 |
| **All** | **80** | **27** | **0** | **53** |

**Wrong** counts pairs the tool admitted that the ground truth does not mark `holds`; there are none. Of the 27
automated pairs:
- 23 are I1 pairs enforced statically: BTF kfunc sets plus the verifier, with a call path that has no shared writes,
  locks or indirect calls;
- 1 is static+runtime: `scx_bpf_locked_rq` I1, whose "no rq locked" error is proved from the IR;
- 3 are I3 pairs whose runtime CPU check is proved from the IR: `scx_bpf_kick_cpu`, `scx_bpf_cpuperf_set` and
  `scx_bpf_test_and_clear_cpu_idle` (#104).

| Family | Blocker | Pairs | What would unblock it |
|---|---|---|---|
| I1 | Writes, locks or lock assertions on the call path with no per-kfunc IR proof | 13 | Per-kfunc IR proofs that the writes are safe |
| I1 | A source-verified protection rule applies: lock obligations on written fields are not checked at family level | 9 | Lockset analysis per written field (C3/C6), admitted per obligation |
| I1 | An entry-state condition the static context model cannot prove | 8 | A C2 model of callback-entry lock state and runtime predicates |
| I1 | Only a `draft` rule applies (`I1.task_slice_vtime.unlocked_writers`: `scx_bpf_task_set_slice`, `scx_bpf_task_set_dsq_vtime`) | 2 | Finishing the rule in the catalog |
| I1 | Indirect calls (ops callbacks) on the call path (`scx_bpf_sub_dispatch`) | 1 | Resolving ops callbacks |
| I2 | No family-level checker for ownership | 8 | An I2 family checker; #103 starts on the dispatch CAS |
| I3 | No IR proof for the argument check (`dsq_id`, `enq_flags`, affinity, `prev_cpu`) | 10 | Per-check IR proofs; #105's `prev_cpu` proof is not yet used at family level |
| I3 | An applicable rule is still `draft` (`I3.idle.kfunc_allowed_mask`) | 2 | Finishing the rule in the catalog |

A pair goes in the first group that applies. The four `dsq_insert` pairs are also under the draft rule, but they
are counted under protection, because their source-verified `I1.dsq_insert.commit_guards` rule would still block them.

The 8 entry-state pairs fall into two kinds:
- **Runtime predicates (5 pairs):** `kf_tasks`, `in_select_cpu`, the locked rq and the dump CPU, for
  `scx_bpf_select_cpu_and`/`dfl`, `__scx_bpf_select_cpu_and`, `scx_bpf_dump_bstr` and `scx_bpf_task_cgroup`.
  `scx_bpf_dump_bstr` and `scx_bpf_task_cgroup` also have a `callbacks_mismatch` gap: the callbacks the catalog lists
  do not match the ones the classifier derives.
- **The rq lock at callback entry (3 pairs):** `scx_bpf_create_dsq`, `scx_bpf_dsq_move_set_slice` and
  `scx_bpf_dsq_move_set_vtime` require the rq lock to be `not_held` when the callback is entered. C2 cannot prove
  that for unlocked callbacks such as `ops.init_task` or `ops.cgroup_init`.

The first version of the classifier (#108 at `9de1286e`) admitted these 3, together with `scx_bpf_dispatch_cancel` I1
and `scx_bpf_kick_cpu` I1 (now under "writes on the call path"). The merged version requires both `held` and
`not_held` entry-lock proofs and checks every shared write uniformly. That stricter version drops those 5 pairs:
32 → 27.

Of the 53 missing pairs:
- 19 need field-level proofs: 9 I1 lock proofs and 10 I3 argument proofs;
- 13 need per-kfunc IR proofs of their call-path effects;
- 8 need an I2 checker;
- 8 need entry-state reasoning;
- 4 need a draft rule finished;
- 1 needs ops callbacks resolved.

In each case the tool reports nothing rather than guessing.

## 2. Mutation test: does the classifier notice wrong inputs?

[`mutation_test.py`](../../validation/evaluation/mutation_test.py) changes one input at a time and re-runs the classifier:
- the call graph, as if the extractor had a bug;
- the catalog, as if a rule were wrong;
- the pinned C source, as if the kernel were different;
- the LLVM IR, as if the compiled code were different.

Each mutant names the pairs it should make the classifier drop. IR and source inputs are hash-pinned, so every
mutated IR or source file is first rejected outright ("pinned … hash mismatch"); that run is recorded. The scored run
redirects the hash check to the mutated bytes inside the test process only, so the semantic checks decide. A mutant
whose target pair is not admitted on main scores `n/a`.

| Id | Input | Mutation | Expected to drop | Result |
|---|---|---|---|---|
| N1 | graph | reorder nodes (neutral control) | nothing | unchanged ✓ |
| N2 | IR | add an unused function (neutral control) | nothing | unchanged ✓ |
| G1 | graph | add a shared-state write to `scx_bpf_now` | `scx_bpf_now` I1 | caught |
| G2 | graph | add an indirect call | `scx_bpf_now` I1 | caught |
| G3 | graph | add a call into a boundary function | `scx_bpf_now` I1 | caught |
| G4 | graph | add an rq lock acquisition | `scx_bpf_now` I1 | caught |
| G5 | graph | drop the node's events (incomplete extraction) | `scx_bpf_now` I1 | caught |
| G6 | graph | write event without the matching `writes` entry | `scx_bpf_now` I1 | caught |
| C1 | catalog | mark `I1.any.context` draft | its 16 pairs | caught (16) |
| C2 | catalog | allow the dispatch-only kfuncs in `ops.enqueue` | `dispatch_nr_slots` I1 | caught |
| S1 | source | drop `KF_SLEEPABLE` from `scx_bpf_create_dsq` | `create_dsq` I1 (not admitted) | n/a |
| S2 | source | register `scx_bpf_kick_cpu` in the dispatch set | `kick_cpu` I1 (not admitted) | n/a |
| I1 | IR | kick_cpu: skip the CPU range check | `kick_cpu` I3 | caught |
| I2 | IR | kick_cpu: invert the range check | `kick_cpu` I3 | caught |
| I3 | IR | kick_cpu: make a kick-mask `lock btsq` non-atomic | `kick_cpu` I1 (not admitted) | n/a |
| I4 | IR | cpuperf_set: skip the CPU range check | `cpuperf_set` I3 | caught |
| I5 | IR | test_and_clear_cpu_idle: skip the CPU range check | its I3 | caught |
| I6 | IR | locked_rq: skip the "no rq locked" check | `locked_rq` I1 | caught |
| I7 | IR | locked_rq: invert that check | `locked_rq` I1 | caught |

**All 14 applicable targeted mutants are caught. Both controls are unchanged, and no mutant added a pair.**

The three `n/a` mutants still fail closed, even though their target pair is gone:
- S1 and S2 drop the three I3 IR pairs, because those proofs re-check the source.
- I3 drops `kick_cpu` I3, because both `kick_cpu` checks verify the same function.

The first version of the classifier missed two mutants:
- **I7:** a `locked_rq` guard inverted so that the error fires when a rq *is* locked.
- **G6:** a `write` event without its `writes` entry.

Both were fixed before #108 merged. The `locked_rq` IR check now verifies the polarity of the null test, and the
call-graph audit reads write and atomic events as well as `writes`.

## 3. Other kernel versions

The extractor was run on v7.0 and v7.3 while preparing #111, to test it on code it was not built from.
[`cross-version.json`](../../validation/evaluation/cross-version.json) records, for each run:
- the extractor commit (#111 head `0721966`);
- each tree's kernel commit, clang version and IR digests;
- the sha256 of each graph (the graphs themselves are not committed).

| Kernel | Roots | Nodes (internal) | Events | Guards |
|---|---|---|---|---|
| v7.0 | 56 | 173 (81) | 657 | 164 |
| v7.1 (pin) | 59 | 199 (98) | 840 | 202 |
| v7.3, 58 shared kfuncs | 58 | 236 (133) | 1022 | 250 |
| v7.3, all kfuncs | 77 | 284 (160) | 1250 | 321 |

Three things broke and are fixed in #111. The serious one: v7.3 split sched_ext into `kernel/sched/ext/*.c`, and
the extractor **silently** produced a graph of boundary nodes with no guards. It now finds both layouts and refuses
instead of writing such a graph.

The v7.3 graph also shows real drift that a v7.1-pinned proof must not assume. The `scx_bpf_kick_cpu` CPU check
moved into the caller as a "call only if valid" branch, and the kick masks moved to per-CPU scheduler state that
the extractor does not resolve. The classifier pins v7.1 by hash and refuses other kernels, so it fails closed there.

## 4. Behaviour tests: do the predictions hold in a real kernel?

Two predictions from reading the source were turned into self-checking VM tests (#110). Each test does the call,
counts what happens, and fails with "not observed" or "unexpected" unless the prediction held:
- **`scx_bpf_select_cpu_and` on a pinned task** returns a CPU outside the task's affinity and clears that CPU's idle
  bit. The pinned branch checks only the BPF-supplied mask. The test passes in CI (job 150884309058); in a local
  diagnostic run of the same test, with its counters printed, all 13 of 13 probes showed the behaviour. A BPF
  scheduler only reaches this branch from `ops.enqueue()` or from an unlocked context, because the core never calls
  `ops.select_cpu()` for a pinned task.
- **`scx_bpf_kick_cpu(offline CPU, PREEMPT|WAIT)`** passes validation with no error and does not stall: the
  deferred kick skips offline CPUs.

A third prediction could not be shown. A `SCX_DSQ_LOCAL_ON` insert to an offline CPU should be counted as
`DISPATCH_LOCAL_DSQ_OFFLINE` and fall back to the global DSQ. But once a CPU is offline, cpuset removes it from
every user task's mask, so the affinity check fails first. The offline branch guards a hotplug race, not a case a
scheduler can aim at.
