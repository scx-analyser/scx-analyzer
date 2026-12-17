# Scientific review of the D9 report draft (PR #119)

Reviewer stance: a systems researcher who has not seen the talk, checking each important
claim against code, pinned source, canonical artifacts and fresh test runs. Date 2026-12-16.
Base revision: `origin/main` = `f5b419de` (unchanged since the first draft); kernel v7.1
`8cd9520d35a6`. Status values: **fixed** means corrected on this branch after independent
verification; **open** means it needs a team decision. Entries marked
**[superseded]** are kept for the audit trail; §11–§12 give their final state.

## 1. Rubric alignment

| Objective (weight) | Where the paper shows it | Assessment |
|---|---|---|
| Manual identification of three invariants (50%) | §3: three families with definitions, the five-level terminology, one example per family, detection vs prevention (`kick_cpu`), construction method, Table 1 | Met. The reader can follow it without the repository. Strength: exact store sites and failure behavior. Weakness: the catalog and reference come from the same authors (stated in §7.4). |
| Recursive program analysis and verification mechanisms (30%) | §4 (recursive extraction from all 59 roots, inlining reconstruction), §5 (C1–C10), §6 (proof argument) | Met for mechanism recovery. Verification is partial and §6 and §9 say so. |
| Apply to all kfuncs and explain results (20%) | §7: all 177 pairs processed; 27/80 classified; every uncovered pair attributed to a recorded blocker (Table 2, verified against `coverage.json`); new "Why I2 is 0/8" paragraph | Met. A one-sentence map from sections to objectives was added to the introduction. |

## 2. Critical findings

**CR1. Graph regeneration was not reproducible as documented (fixed in the paper; guide open).**
**[superseded]** The guide was fixed in #120. `--depth 12` turned out to be the default and is not a condition (§11).
The paper said the published graph "regenerates byte for byte" and that `scxa extract
--no-build` regenerates it from the released IR. Running exactly that on the verified release
(`ir-v7.1-8cd9520`, SHA-256 `831db4a9…`, all four inner hashes match the manifest) gives
**121 nodes / 184 events**, not 199 / 840. On Windows, adding `--kernel` does not help, and adding
`--depth 12` does not either.
- *Cause.* The IR records sources as `src/kernel/sched/ext.c` under the original build directory
  `/tmp/claude-0/…/irb2`. Without that path, every sched_ext function becomes a boundary node.
- *Verification.* An audit-only wrapper maps that recorded path to the pinned LF tree (`ext.c`
  `a2c72d91…`, `ext_idle.c` `6da814d9…`) without touching the IR or the analysis. With
  `--depth 12`, it regenerates `extractor/out/v7.1.callgraph.json` **byte-identically** (canonical
  `b3015633…`, 199 nodes, 840 events). The manifests of the release and of the published graph are
  identical. The wrapper is in the reviewer's scratch directory and is not committed.
- *Fix.* §4 and §8 now state both conditions (`--depth 12` and mapping of the recorded build path). **[superseded]** Only the source-root condition is real (§11).
- *Open.* `docs/reproduce-checker.md` §3 and `extractor/README.md` still give `--no-build`
  without these conditions. This is owned by Epic B (Haytam). Options: document the condition (doc-only),
  or add a path-prefix option after the deadline.

**CR2. The C8 correctness paragraph misdescribed the producer (fixed).**
The draft said C8 "relies on the semantics of one instruction rather than on reachability", placed
the CAS in `finish_dispatch`, and listed two guards. `checker/i2_atomic_ir.py:187-193` applies the
same edge-removal test to **three** success edges: QUEUED state, QSEQ equality and scheduler
identity (`%15 == %sch`). The CAS physically lives in `flush_dispatch_buf`, where `finish_dispatch`
is inlined (25 blocks, 38 edges). §6 now says this. The conditional implication itself is
correct: `lock cmpxchgq` succeeds iff memory equals `%14`, `(%14 & -4) == %6`, and the state switch
selects QUEUED (`i2_atomic_ir.py:78-82, 151-154`).

## 3. Major findings

**MA1. P4 overstated access-inventory completeness (fixed).** `cpuperf_ir.py:137-157` collects
every instruction that `FieldResolver` attributes to `rq.scx.cpuperf_target`, or that is a store at
line 9458, in the root function. It also requires each branch of the lock-acquisition split to reach a
store. It does not inventory writes inside callees (`cpufreq_update_util`), whose effects are only
recorded as unresolved (`:171-184`). P4 and P5 are now stated with this scope.

**MA2. P2 polarity evidence was vague (fixed).** Polarity comes from matching exact IR forms
(`icmp sgt %cpu,-1`, `icmp ugt nr_cpu_ids,%cpu`, `select`, `btq` on `__cpu_possible_mask`, `icmp eq
…,0`) bound to source line 9436, with a fixed success index (`cpuperf_ir.py:104-116, 158-168`).
Inversion mutants exist for `kick_cpu` (I2) and `locked_rq` (I7), not for CPUperf (only "skip", I4).
The text now says this.

**MA3. The I2 0/8 explanation was too thin (fixed; needs owner review).** A new paragraph in §7.2
separates the manual protocol, the C5 model, the single C8 IR witness and the missing premises. Those
premises are: producer-to-consumer path and buffer coherence (`scx_dsq_insert_commit` 8143-8145 only
buffers from `ops.dispatch`, and calls `mark_direct_dispatch` from enqueue/select_cpu; verified in
pinned `ext.c`), task lifetime, concurrent-dequeue interference, and the `holding_cpu` handoff across an
rq-lock switch (2415-2422). The Table 2 wording now matches `coverage.json` (`blocker: no_checker`
for all 8 I2 pairs).

**MA4. The scorer reproduction claim was imprecise (fixed).** "Identical content" is replaced by the
exact result. On Windows the regenerated `04-results.md` equals the committed blob on every line
except line 5. That line differs in path separators and in two input hashes of the CRLF checkout
(`c48eb706…`, `42e70583…`). The LF-normalized inputs hash to the committed `957b1407…` and `01361aa4…`.
This is **not** a byte-identical reproduction, and the paper no longer implies it is.

**MA5. 103/108 is not computed by a committed script (fixed: criterion stated; open: script).**
Recount from `contracts/fixtures/callgraph.example.json` against the published graph:
- matching on line plus callee or field: **103/108**, with five misses, all `scx_dispatch_q.list`
  writes. This matches the chapter.
- matching on op as well: 102/108. The extra miss is `first_task` at 1664, which is `write_once` in the
  graph and `rcu_assign` in the fixture.
The paper now states the matching criterion. Suggestion for Haytam: commit the comparison script.

**MA6. Decorative references (fixed).** SLAM and Coccinelle supported no claim and were removed.
All 13 remaining papers were checked online, and DOIs or pages were added where the source lists them.
All 6 documentation URLs return HTTP 200. The citation for the 37-callback count was moved: that count
comes from the pinned source, not from the documentation.

**MA7. Contributions inferred from authorship (partly resolved).** **[superseded]** All four members confirmed their lines in #119 (§12). Adem approved Section 3 and
the Epic A line, including the slides credit, in the PR #119 review, and Adem's I3 wording
suggestion is applied. The replay-run credit (Othmane) and the Epic B/D lines still come from PR and
commit authorship only; they are marked with a TODO comment in `conclusion.tex`. The author order now follows the presented
slides: Abdelbaki, Kasbane Haytam, Abous, Housni.

## 4. Minor findings

| Id | Finding | Status |
|---|---|---|
| mi1 | Paper size: changed to A4 (0.75 in side and 1 in top/bottom margins, unchanged 10 pt font). Still 8 pages including references. | fixed |
| mi2 | No sentence mapped the paper to the three grading objectives. | fixed (§1) |
| mi3 | Figure 1 orientation: a horizontal `figure*` would use about the same area and push text. The vertical version is legible at column width. Kept. | decided |
| mi4 | Remaining layout warning: one 0.5 pt overfull box (invisible). One font substitution (italic small caps). No undefined references. | accepted |
| mi5 | Cross-version (v7.0/v7.3) and behavior-test claims rest on `05-evaluation.md` and `cross-version.json` hashes. The graphs are not committed, so they were not re-run. | stated as chapter-sourced in the claim audit |
| mi6 | The prospective-replay and frozen-prediction claims (C2) rest on `03-tool.md` §3.9 and CI artifacts. They were not re-run. | claim audit |
| mi7 | "Othmane Housni" is written in normal case; the slides use "HOUSNI". | **[superseded]** "Othmane HOUSNI" used, as Othmane requested |

## 5. Distinctions checked throughout the paper

All present and consistent after the fixes:
- enforcement classification vs safety verdicts (abstract, §1, §5, §9; Table 3: 0 of 177 verdicts)
- conditional mechanism precision/recall vs coverage (Table 3 caption, §7.3)
- structural prefixes vs executions (§6)
- fixture agreement vs global extraction accuracy (§7.3)
- runtime test outcomes vs causal attribution (4/23 and `kick_cpu_idle_preempt`)
- mutation robustness vs soundness
- shared specification vs independent ground truth (§7.4)
- IR configuration vs harness configuration (§7.4)
- historical vs persistent truth (§3, §5, §6)

## 6. Tests executed for this review (actual runs, 2026-12-16)

Environment: fresh venv, Python 3.13.7, installed from `checker/requirements.txt` (`jsonschema` 4.26.0,
`PyYAML` 6.0.5, `pyelftools` 0.33). Release IR SHA-256 `831db4a9…`, inner files matching the manifest.
Authenticated captures `4c9ec3ab…` (run 48583129528) and `28737109…` (run 47705550842). Historical BPF
objects match their expected `c6bcdf58…` and `33a089d8…`.

| Suite | Without artifacts (first draft run, Python 3.11) | With verified artifacts (this review, Python 3.13) |
|---|---|---|
| `checker/tests` | 828 run: 735 pass, 93 skipped | **828 pass, 0 skipped, 0 failures** |
| `validation/scoring` | 19 run: 18 pass, 1 skipped | **19 pass, 0 skipped** (`SCXA_SOURCE_DIR`/`SCXA_BUILD_DIR` set) |
| `tools/tests` | 151 pass | 151 pass |
| `extractor/tests` | 129 run: 90 pass, 39 skipped (no IR) | With IR, no path mapping: 21 fail/error (all source-path related, see CR1). With the audit-only mapping: 113 pass, 12 skipped (build script needs bash and git), 4 fail that the mapping harness itself causes (3 subtests of the replaced `infer_kernel_root`, 1 CLI subprocess that does not inherit the patch). |
| contracts | 7 files, 0 failed | — |

The 93 checker skips by reason, and what they need:
- 28: received reference IR, source and I3 catalog (`SCXA_IDLE_*`). Covers the idle historical producer.
- 26: original IR plus six CPUperf sources (`SCXA_CPUPERF_SOURCE`). Covers the CPUperf witness.
- 15 + 10: original pinned IR and source (`SCXA_IDLE_*`, `SCXA_I2_*`). Covers the SMT, `prev_cpu` and C8 producers.
- 6 + 4: `test_family.py`, which needs `../pinned-linux-v7.1-combined` and `../idle-guard-real-ir`
  beside the repository. Covers the C7 family classifier and D7 inputs.
- 2 + 2: captured BPF objects or archive plus pyelftools. Covers the context binary path.

All of them were retrievable locally from hash-verified artifacts. None required changing checker code.

## 7. Unresolved questions for the team

1. Haytam: fix `reproduce-checker.md` and `extractor/README.md` for graph regeneration (CR1), and
   optionally commit the fixture comparison script (MA5)?
2. Haytam and Othmane: confirm your contributions paragraphs (Adem has confirmed). Othmane: the replay run.
3. Othmane (D9 owner): accept A4 and the "Why I2 is 0/8" paragraph?
4. Adem: confirm the I2 protocol facts in the new paragraph (8143-8145, 2415-2422, direct-dispatch path). Adem's approval predates this paragraph.

## 8. Submission blockers

- Team review and approval of PR #119. It is not to be merged without the D9 owner's agreement.
- Owner confirmations (§7 items 2–4).
- A decision on CR1's guide text. The paper is already correct, but the guide it cites is not.
- A final tag of the submitted commit, and the ZIP or link, on Dec 18.

## 9. Optional improvements

- An official path-prefix option in `scxa extract` (implementation; after the deadline).
- Run the 12 Linux-only build-script tests on Linux CI.
- A CPUperf inversion mutant to complement I4.

## 10. Final-phase corrections and verification (2026-12-16, later)

**Precision corrections applied to the paper**, each checked against code or source:

| Issue | Evidence | Change |
|---|---|---|
| C8 reachability scope | `i2_atomic_ir.py:51-93`: `_cfg()` builds the full `flush_dispatch_buf` CFG (25 blocks, 38 edges) and analyzes a single-entry copy without the two edges leaving `finish_dispatch.exit` (to `for.body` and `for.end`): 25 blocks, 36 edges, recomputed from the release IR | §6 states both graphs, that the loop may process a different entry, that reachability is per entry, and that the three checks are historical (no persistence of scheduler identity, lifetime or buffer coherence at or after the CAS) |
| Getter kfuncs | Many of the 59 kfuncs only read state (e.g. cpumask getters) | Abstract, §1 and §10 no longer say every kfunc modifies shared state |
| Why optimized IR | — | The "-O0 studies code that never runs" claim is replaced by what optimized IR exposes for the selected build |
| Verifier and values | The verifier tracks scalar ranges | §2 says it does not enforce the sched_ext-specific validity predicates (possible CPU, existing DSQ id) |
| SSA vs kernel state | The CPUperf possible-mask test reads `__cpu_possible_mask` | §6 separates immutable SSA identity of `%cpu` from persistence of the mask predicate |
| "Sound abstention" | Soundness is not formally established | Replaced |
| Mutation wording | `mutation-results.json` | "withdraws exactly the classifications whose evidence was invalidated" |
| "About a third" | 27/80 | Now explicitly refers to the 80 reference `holds` pairs |
| Premise scope | — | P1–P5 are stated for the supported historical producers only |
| Internal jargon | — | Epic letters and "D7" removed from the narrative (epics remain only in Team Contributions) |

**CR1 resolved (documentation only, PR #120 for Haytam's review, not merged).** **[superseded in part]** #120 was approved by Haytam; the `--depth 12` condition below is withdrawn (§11). The release IR
records its source root as an absolute POSIX path ending in `/src`. A symlink at that path does
**not** work, because `DebugInfo` resolves it. A real copy of the pinned tree at that path, plus
`--depth 12`, regenerates the graph. Verified on GitHub Actions `ubuntu-latest` (run 49879343299,
throwaway branch deleted afterwards), from a clean checkout of `main` and with no test harness:

- release `831db4a9…` OK; `ext.c` `a2c72d91…` OK
- 199 nodes, 367 edges, 840 events
- canonical JSON `b3015633…` equal; file SHA-256 `78654a87…` equal (`cmp`: byte-identical)
- **extractor suite on the real IR: 129 tests, OK.** This is the genuine extractor result.

The earlier Windows run with the audit-only mapping (113 pass, 12 skipped, 4 fail) is
superseded. Those 4 failures came from the temporary harness and are **not** counted as
extractor results. On a Windows `autocrlf` checkout, the committed graph has CRLF endings
(file SHA-256 `f597dc10…`), so only the canonical digest is comparable there.

**Analyzer revision.** `checker/`, `extractor/`, `catalog/`, `contracts/`, `scxa` and `tools/`
are identical between the evaluated revision `b684a3b` and the final head. Later changes are
evaluation artifacts and scripts under `validation/`, plus two scorer hardening commits
(refusing to run without pinned artifacts; making `b684a3b` canonical). Re-scoring with the
final scorer reproduced the committed table.

## 11. D9 owner review (Othmane, PR #119 at `c374d2d5`): all items verified and fixed

| Item | Verification | Fix |
|---|---|---|
| Must 1: C9 is not only scoped | `checker/family.py:1345-1370` admits `scx_bpf_test_and_clear_cpu_idle` I3 only if `idle_smt_ir` establishes both SMT proofs; all three obligations are discharged | §5.1 lists C9 as required by C7 for that pair; only C8 and C10 remain scoped; §6 "Idle mask" adds 103/105 |
| Must 2: `--` printed as `-` | PDF text showed `-depth 12`, `-no-build` | Commands use `-{}-` or `\path{}`; PDF text now shows `--no-build`, `--source-dir` |
| 3: "classified by exit reason" | `validation/harness/harness.py:116-128` uses the verifier log for load failures and dmesg for `scx_error`, lockdep and WARN | "classified from the verifier log and the kernel log" |
| 4: who calls `flush_dispatch_buf` | Pinned `ext.c`: callers at 2848 (core dispatch loop) and 8530 (`scx_bpf_dsq_move_to_local___v2`) | Wording updated |
| 5: `--depth 12` | `extractor/scxa_extract/graph.py:70`: `DEFAULT_MAX_DEPTH = 12` | **Correction:** depth was never a separate condition. Our earlier runs changed depth and path mapping together. The only real condition is placing the pinned tree at the recorded source root. Paper, README and PR #120 updated; the CR1 and §10 statements about `--depth 12` above are superseded |
| 6: "one guard on an immutable argument" | The idle pair also needs `check_builtin_idle_enabled` (a mutable static key) | "a few dominating guards" |
| Epic D line, name | Owner's statement | "the results chapter" added; "Othmane HOUSNI" used, as Othmane requested |

## 12. Final state (2026-12-17)

- **Approvals at `c6200c5`:** Adem (re-approved), Kasbane Haytam (sections 4 and 7, contributions) and Othmane (D9 owner) approved #119. Haytam approved #120 and independently reproduced the byte-identical regeneration.
- **Final text-only changes after those approvals:**
  - Othmane's pre-submission list: README confirmation line, TODO removed, §10 RQ1 wording, the condition restored on the 828-test claim, and the behaviour-test sentence brought back in §7.1.
  - Haytam's contributions wording.
  - §3 "a callback's rq need not be `task_rq(p)`".
  - §6 guarantee limited to the analyzed scope, including C10's direct path only.
  - Table 2 separates "no family-level proof" from "no IR evidence" (`prev_cpu` has scoped C10 witnesses).
  - Section 5 heading shortened; Figure 2 branch labels added; breakable long identifiers.
- **Superseded findings:** CR1's `--depth 12` condition, MA7, mi7 (marked above). The remaining open items in §7–§8 were resolved by the reviews and merges recorded here.
