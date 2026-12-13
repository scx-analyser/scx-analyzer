# Evaluating the tool

Chapter 04 scores the tool against the ground truth. This chapter asks four further questions. How much of the
ground truth does the tool decide on its own, and what blocks the rest? Does the classifier notice when its inputs
are wrong? Does the extractor work on kernels it was not built from? Do the behaviours we predicted from the source
actually happen?

**Sections 1 and 2 are a candidate run, not results of main.** The family classifier they exercise (#108) and the
IR proofs for idle SMT (#104) and `prev_cpu` (#105) are still open pull requests. The run used main at `a1a0ef7` with
these exact heads merged locally (merge commit `b9ad753`, not pushed):

| PR | Head |
|---|---|
| #104 | `a982f5d58382ae1703b8521631f4dacb70689e75` |
| #105 | `ddb775381644ab5c7652bc4bbe1eed9ee2023bce` |
| #108 | `9de1286ea7b44ffa8013955ec7c3a82c4d159a2c` |

Its other inputs were the pinned v7.1 IR built with clang 18.1.3 and the pinned sources. The numbers in chapter 04
(0 of 80 family pairs automated on main) stand until those PRs merge. If their heads change, sections 1 and 2 must be
re-run.

The scripts need `checker/family.py`, so they only run on a checkout that contains #108. Scripts and raw results are
in [`validation/evaluation/`](../../validation/evaluation/). Each JSON records how it was produced: the repository
HEAD and its parents, the PR heads (checked to be ancestors of HEAD), and the sha256 of the call graph, catalog,
ground truth, IR files and pinned sources.

## 1. What is automated, and what blocks the rest

[`coverage.py`](../../validation/evaluation/coverage.py) runs the classifier on the 80 (kfunc, family) pairs the
ground truth marks `holds`. For every pair it does not admit, the script reads the classifier's own state at the
point where it gives up (applicable rules, rule gaps, call-graph audit) and groups the pairs by that reason.

| Family | `holds` pairs | Automated | Wrong | Not covered |
|---|---|---|---|---|
| I1 locking | 57 | 29 | 0 | 28 |
| I2 ownership | 8 | 0 | 0 | 8 |
| I3 arguments | 15 | 3 | 0 | 12 |
| **All** | **80** | **32** | **0** | **48** |

**Wrong** counts pairs the tool admitted that the ground truth does not mark `holds`; there are none. Of the 32
automated pairs, 28 are enforced statically (BTF kfunc sets + verifier). For 25 of those the call-path audit alone is
enough; the other 3 (`scx_bpf_create_dsq`, `scx_bpf_dispatch_cancel`, `scx_bpf_kick_cpu` I1) also need an IR proof that
their writes are safe. The remaining 4 rest on a runtime guard proved from the IR: `scx_bpf_kick_cpu` I3,
`scx_bpf_cpuperf_set` I3, `scx_bpf_test_and_clear_cpu_idle` I3, and `scx_bpf_locked_rq` I1 (static+runtime).

| Family | Blocker | Pairs | What would unblock it |
|---|---|---|---|
| I1 | Writes, locks or lock assertions on the call path with no per-kfunc IR proof | 11 | More per-kfunc IR proofs, like the kick_cpu one |
| I1 | A source-verified protection rule applies: lock obligations on written fields are not checked at family level | 9 | Lockset analysis per written field (C3/C6), admitted per obligation |
| I1 | A runtime entry-state predicate the static model cannot express (`kf_tasks`, `in_select_cpu`, locked rq, the dump CPU) | 5 | A runtime-predicate model in C2; for `scx_bpf_dump_bstr` and `scx_bpf_task_cgroup`, also fixing their callback lists |
| I1 | Only a `draft` rule applies (`I1.task_slice_vtime.unlocked_writers`: `scx_bpf_task_set_slice`, `scx_bpf_task_set_dsq_vtime`) | 2 | Finishing the rule in the catalog |
| I1 | Indirect calls (ops callbacks) on the call path (`scx_bpf_sub_dispatch`) | 1 | Resolving ops callbacks |
| I2 | No family-level checker for ownership | 8 | An I2 family checker; #103 starts on the dispatch CAS |
| I3 | No IR proof for the argument check (`dsq_id`, `enq_flags`, affinity, `prev_cpu`) | 10 | Per-check IR proofs; #105's `prev_cpu` proof exists but is not yet used at family level |
| I3 | An applicable rule is still `draft` (`I3.idle.kfunc_allowed_mask`) | 2 | Finishing the rule in the catalog |

A pair goes in the first group that applies. The four `dsq_insert` pairs are also under the draft rule, but they
are counted under protection because their source-verified `I1.dsq_insert.commit_guards` rule would still block them.

Two predicate pairs have a second gap. For `scx_bpf_dump_bstr` and `scx_bpf_task_cgroup`, the callbacks the
catalog lists do not match the ones the classifier derives (`callbacks_mismatch`), so a predicate model alone
would not admit them.

Of the 48 missing pairs:
- 19 need field-level proofs: 9 I1 lock proofs and 10 I3 argument proofs;
- 11 need per-kfunc IR proofs of their call-path effects;
- 8 need an I2 checker;
- 5 need runtime predicates;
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
redirects the hash check to the mutated bytes inside the test process only, so the semantic checks decide.

| Id | Input | Mutation | Expected to drop | Result |
|---|---|---|---|---|
| N1 | graph | reorder nodes (neutral control) | nothing | unchanged ✓ |
| N2 | IR | add an unused function (neutral control) | nothing | unchanged ✓ |
| G1 | graph | add a shared-state write to `scx_bpf_now` | `scx_bpf_now` I1 | caught |
| G2 | graph | add an indirect call | `scx_bpf_now` I1 | caught |
| G3 | graph | add a call into a boundary function | `scx_bpf_now` I1 | caught |
| G4 | graph | add an rq lock acquisition | `scx_bpf_now` I1 | caught |
| G5 | graph | drop the node's events (incomplete extraction) | `scx_bpf_now` I1 | caught |
| G6 | graph | write event without the matching `writes` entry | `scx_bpf_now` I1 | **missed** |
| C1 | catalog | mark `I1.any.context` draft | its 17 pairs | caught (17) |
| C2 | catalog | allow the dispatch-only kfuncs in `ops.enqueue` | 2 pairs | caught |
| S1 | source | drop `KF_SLEEPABLE` from `scx_bpf_create_dsq` | `create_dsq` I1 | caught |
| S2 | source | register `scx_bpf_kick_cpu` in the dispatch set | `kick_cpu` I1 | caught |
| I1 | IR | kick_cpu: skip the CPU range check | `kick_cpu` I3 | caught |
| I2 | IR | kick_cpu: invert the range check | `kick_cpu` I3 | caught |
| I3 | IR | kick_cpu: make a kick-mask `lock btsq` non-atomic | `kick_cpu` I1 | caught |
| I4 | IR | cpuperf_set: skip the CPU range check | `cpuperf_set` I3 | caught |
| I5 | IR | test_and_clear_cpu_idle: skip the CPU range check | its I3 | caught |
| I6 | IR | locked_rq: skip the "no rq locked" check | `locked_rq` I1 | caught |
| I7 | IR | locked_rq: invert that check | `locked_rq` I1 | **missed** |

**15 of the 17 targeted mutants are caught. Both controls are unchanged, and no mutant added a pair.**

Some mutants drop more than their target, because one IR check backs more than one pair:
- S1 and S2 also drop the three I3 IR pairs, because those proofs re-check the source too.
- I1 and I2 also drop `kick_cpu` I1, and I3 also drops `kick_cpu` I3. Both `kick_cpu` pairs rest on the same proof
  of the function. The two misses are real weaknesses in #108:
- **I7:** the `locked_rq` IR check confirms that the guard and the `scx_error` call exist, but not which branch reaches
  the error. A guard that fires in the wrong case still passes.
- **G6:** the call-graph audit reads a node's `writes` list but not its `write` events. A graph where the two disagree
  (which the contract forbids, but nothing enforces) hides the write.

Neither changes today's 32 pairs, because the real inputs are consistent. Both are cheap to fix: compare the error
block with the branch's false/true edge, and audit write events as well as `writes`.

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
