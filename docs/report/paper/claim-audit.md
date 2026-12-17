# Claim-to-evidence audit (report.tex)

Every quantitative or technical claim in the paper, with the source used and how it was
checked on 2026-12-16. Main revision: `origin/main` = `f5b419de` (#107 merge). Kernel: v7.1
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. "Recomputed" means re-derived by a script from
the committed artifact, not copied from a chapter.

## Catalog and reference (Section 3, Table 1)

| Claim | Source | Check |
|---|---|---|
| 59 kfuncs, 7 BTF sets, 66 set entries | `catalog/kfuncs.csv` | Recomputed: 66 rows, 7 distinct `kfunc_set` values |
| 35 rules (I1 20, I2 6, I3 9), 32 source-verified, 3 draft | `catalog/invariants/I{1,2,3}.yaml` | Recomputed from `status` fields; drafts are `I1.task_slice_vtime.unlocked_writers`, `I2.task_state.serialization`, `I3.idle.kfunc_allowed_mask` |
| 100 obligations (I1 26, I2 30, I3 44) | same | Recomputed |
| 22 protection, 13 entry-state rules (all entry-state rules in I1) | same (`role`) | Recomputed |
| 318 reference rows: 177 family, 131 rule, 10 gap | `catalog/ground_truth.csv` (`level`) | Recomputed |
| 186 distinct cited lines | `docs/report/01-catalog.md` §1.5 | Taken from the chapter (generator output), not re-derived |
| 80 holds / 10 unknown / 87 n/a; per-family class split (42 S, 15 S+R / 8 R / 15 R) | `ground_truth.csv` family rows | Recomputed |
| Line numbers 2256-2267, 2525, 2708-2709, 2724, 752-756, 8886-8887, 8909-8910, 8919-8926, 1562-1564, 9436, 9444-9446, 9453, 9458 | pinned `ext.c` (SHA-256 `a2c72d91…`, matches `checker/family.py` pin) | Spot-checked 8880-8930, 9420-9465, 1515-1530, 2690-2735 against the pinned file; the rest from the source-verified catalog |

## Extractor (Section 4)

| Claim | Source | Check |
|---|---|---|
| 199 nodes (59/98/10/32), 367 call edges, 840 events | `extractor/out/v7.1.callgraph.json` | Recomputed |
| 202 guards, 98 writes, 17 atomics, 22 locks, 30 unlocks, 24 asserts, 44 errors, 36 WARNs | same | Recomputed by event kind |
| 45 written fields | graph `writes` and write/atomic events | Recomputed: 45 distinct |
| Byte-for-byte regeneration from the release IR | `scxa extract --no-build` (default depth 12) on the hash-verified release, with the pinned tree at the IR's recorded source root (procedure in `extractor/README.md`, PR #120) | Verified on `ubuntu-latest`, run 49879343299: 199/367/840, canonical `b3015633…`, file `78654a87…`, byte-identical; extractor suite 129/129 OK |
| About 10 s extraction time | `02-extractor-short.md` | Chapter (local runs: about 10 s) |
| clang 18.1.3, `-O2`, x86-64, NR_CPUS=64 | `extractor/out/v7.1.ir-manifest.txt`, `checker/README-cpuperf-ir.md` | Read |
| 103/108 fixture facts, 27 nodes, all misses are DSQ list neighbor writes | `contracts/fixtures/callgraph.example.json` vs graph | Recomputed: 103/108 when matching on line plus callee or field (102/108 if op names must match too); the 5 misses are `scx_dispatch_q.list` writes |

## Checker (Sections 5 and 6)

| Claim | Source | Check |
|---|---|---|
| 37 callbacks | `family-execution-b684a3b.json` `source_policy_callbacks` (37 entries); `checker/context.py` | Recomputed |
| 29 analyzer invocations; 6,667 routing rows, 5,986 not applicable | `validation/scoring/inputs/family-execution-b684a3b.json` (`analyzer_invocations`, `scopes`, `accounting`) | Recomputed |
| Admission recomputes and rejects serialized flags | `validation/scoring/results.py`, `docs/reproduce-checker.md` §0 | Re-ran the scorer (see below) |
| Edge-removal reachability test; failure successor cannot reach; block removal for SSA dominance | `checker/idle_ir.py:82,273-280`, `cpuperf_ir.py:102,161-168`, `kick_cpu_ir.py:330-348` | Code read |
| CPUperf: 36 blocks / 57 edges; stores #142 (40 prefixes), #198 (5) | execution JSON `proofs.cpuperf`; `checker/README-cpuperf-ir.md` | Recomputed from JSON |
| Idle: 28 blocks, 105 prefixes, checks `check_builtin_idle_enabled` + 2x `ops_cpu_valid`, `ext_idle.c:109` | `proofs.idle` | Recomputed |
| kick_cpu: 4 obligations, 34 blocks | `proofs.kick_cpu` | Recomputed |
| C8: full CFG 25 blocks / 38 edges; proof scope 25 / 36 (exit edges of `finish_dispatch.exit` removed); conditional implication; 6 named gaps | `i2_conditional_scopes[0]`; `i2_atomic_ir._cfg` run on the release IR | Recomputed |
| C9: SMT writes at ext_idle.c:103/105, plain writes; required by C7 for the idle I3 pair | `proofs.idle_smt_*`; `checker/family.py:1345-1370` | Recomputed / code read |
| C10: 9 scopes (3 kfuncs x 3 obligations), direct path only, `scx_select_cpu_dfl` excluded | `proofs.prev_cpu:*` (9 keys), limitations field | Recomputed |
| Two frozen context predictions confirmed by replay | `docs/report/03-tool.md` §3.9 (#92 verification) | Chapter |
| An earlier classifier admitted 32 pairs; stricter version removed 5 | `docs/report/05-evaluation.md` §1 | Chapter |

## Evaluation (Section 7, Tables 2-3)

| Claim | Source | Check |
|---|---|---|
| 27/80; I1 24/57, I2 0/8, I3 3/15; 23 S, 1 S+R, 3 R; 0 wrong | `validation/evaluation/coverage.json`, `docs/report/04-results.md` | Recomputed (`admitted` 27, `wrong` []) |
| Blocker counts 13/9/8/2/1, 8, 10/2 | `05-evaluation.md` §1 (from `coverage.py`) | Chapter, consistent with `coverage.json` |
| Mechanism precision and recall 56/56; class agreement 27/27; 4/23; 23/23; 44/44 | `04-results.md` Scores | Re-ran `results.py --source-dir --build-dir` on the pinned sources and IR in a fresh worktree: content identical to canonical (only the header line differs, because of Windows paths and CRLF checkout hashes) |
| 56 = 46 + 4 + 6 | Per-pair mechanisms in `04-results.md` | Hand-counted |
| 44 tests: 21 ok, 19 runtime_error, 4 verifier_reject; 10 kfuncs; 17 pairs | `validation/scoring/inputs/outcomes.jsonl` | Recomputed |
| kick_cpu_idle_preempt fails with "PREEMPT/WAIT cannot be used with SCX_KICK_IDLE" | `outcomes.jsonl` | Read |
| 19 mutants; 14 caught, 2 unchanged, 3 n/a; caught mutants drop exactly the expected pairs; n/a mutants still drop pairs | `validation/evaluation/mutation-results.json` | Recomputed (`dropped == expected_drop`) |
| v7.3 split layout, silent empty graph, kick_cpu check moved | `05-evaluation.md` §3, `cross-version.json` | Chapter |
| Behavior test (select_cpu_and outside affinity), paper §7.1 | `05-evaluation.md` §4, `validation/tests/behaviour/` | Chapter (CI job cited there; not re-run) |
| Checker 828/828 pass, 0 skipped; scoring 19/19; tools 151/151; contracts 7/0 | Local runs on the worktree with the verified IR, sources and captures (Python 3.13.7 venv) | Run 2026-12-16; details in `scientific-review.md` §6 |

## Reproducibility (Section 8)

| Claim | Source | Check |
|---|---|---|
| IR release `ir-v7.1-8cd9520`, asset 2,736,316 B, SHA-256 `831db4a9…` | `gh release view`; `03-tool.md` §3.9 | Asset name/size checked with `gh`; hash from chapter |
| Graph `b3015633…`, catalogs `31dcbd99…`, execution `957b1407…` | `reproduce-checker.md` §0, execution JSON | JSON fields match |
| 11 pinned source files | `reproduce-checker.md` §0 | Read |
| Replay reproduced 44 labels | `03-tool.md` §3.9 | Chapter |

## Bibliography

All 13 papers were checked online (publisher, DBLP, or author/conference pages) for
authors, title, venue and year; pages and DOIs are given only where a source lists them.
SLAM and Coccinelle were removed as decorative. The 6 documentation URLs return HTTP 200
(checked 2026-12-16).

## Claims deliberately not made

- No family safety verdict, and no "proven safe" kfunc. All 177 tool verdicts are `unknown`.
- No global recall: 56/56 is conditional on the 27 covered pairs.
- No I2 coverage: 0/8, and C8 is conditional.
- Routing rows are not presented as coverage.
- The test VM and the analysis IR are described as different builds.
- The reference and the checker are described as sharing one specification.
