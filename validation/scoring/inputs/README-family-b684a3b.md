# Artifact-backed family evaluation at b684a3b

`family-execution-b684a3b.json` is a **new versioned result**, computed from main
`b684a3b57af30d6a5dc6865848c16e2f55f003fe`. It does not replace the
f196750d scoped handoff, frozen BPF predictions, harness outcomes or the canonical
`docs/report/04-results.md`. Its SHA-256 is
`957b14078d4c9c10099b54545fffa9e4c20b9caef17be57620b4a1290f868b21`.
The corresponding versioned score report is
`docs/report/04-results-b684a3b.md` (SHA-256
`f3585ea97ad8548475514199865acca05999baa59b3109a60e44eaa2354aca74`
for the committed LF Git blob. It records repository-relative POSIX paths and
the LF Git-blob digest of `catalog/ground_truth.csv` (`01361aa4d0ec…`). On
Windows, `core.autocrlf` may change working-tree bytes; compare the committed
Git blob when checking the recorded report identity.

The kernel source is Linux v7.1 commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. Required IR release:
[`ir-v7.1-8cd9520`](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520).
The source root must contain all files checked by `checker.family.POLICY_SOURCES`
and the historical/atomic producers. The build root contains `.config`,
`ir-manifest.txt`, `kernel/sched/build_policy.ll` and `kernel/sched/core.ll`.
The graph canonical digest is
`b30156338411ece16b0a087817a71f434fc313c6ec86cf6e5674292b01f7ce63`;
the combined catalog canonical digest is
`31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba`.

Run from a clean checkout of the analyzer revision, with Python 3.12+ and
`checker/requirements.txt` installed. Use fresh output paths; `checker.execute`
will not overwrite a report.

```sh
mkdir -p .dist/repro-b684a3b
python -m checker.execute \
  --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml \
  --catalog catalog/invariants/I2.yaml \
  --catalog catalog/invariants/I3.yaml \
  --source-dir "$PINNED_V71_SOURCE" \
  --idle-build "$PINNED_V71_IR_BUILD" --idle-source "$PINNED_V71_SOURCE" \
  --i2-build "$PINNED_V71_IR_BUILD" --i2-source "$PINNED_V71_SOURCE" \
  --output .dist/repro-b684a3b/execution.json
# Exit 3 is expected: unresolved scopes remain.
python validation/scoring/results.py \
  --findings .dist/repro-b684a3b/execution.json \
  --source-dir "$PINNED_V71_SOURCE" --build-dir "$PINNED_V71_IR_BUILD" \
  -o .dist/repro-b684a3b/04-results.md
```

This context-free run has 29 analyzer invocation records, 14 flat UNKNOWN
findings, six scored scoped diagnostic pairs and 6,667 applicability-routing
rows. C8's conditional CAS implication is present; no real C5 path is admitted.
C7 classifies enforcement for 27/80 manual-oracle HOLDS families (I1 24/57,
I2 0/8, I3 3/15). All family **safety verdicts** remain UNKNOWN. The recorded
harness matches 44/44 expectations. Among classified pairs, mechanism precision
and recall are each 56/56 and enforcement-class agreement is 27/27; the tool
reports the failure mechanism for 4/23 failed tests. These are covered-pair
measures, not kernel-wide accuracy. The authenticated BPF context experiment is
separate and is not rerun by these commands.
