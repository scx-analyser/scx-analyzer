# Real-access integration audit and opt-in I1 slice

This bridge connects a real catalog/event binding to C1, C3 and C6. It emits
**one UNKNOWN finding**, not a proof or a complete I1 assessment. Importing the
module registers nothing. The normal C1 CLI is unchanged. This branch is
stacked on C6 #77 (`629a339978a8b579c43e663e934f02c3164c81fe`); that dependency
must be reviewed/merged before retargeting this focused PR to main. No C5, C6,
M1, catalog, shared contract or extractor branch is changed.

Audit baseline: main `543d6cdee1bb70debd9fc60614643708312d4746`, Linux v7.1
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. A matching metadata pin does not
authenticate the extraction, configuration or source build.

## Component readiness

| Component | Available input/output | Remaining boundary |
|---|---|---|
| C1, merged | Real schema-valid graph/catalog; explicitly registered `check(graph, catalog) -> list[Finding]` | Default registry empty; no safety inference from an empty list |
| C2, merged | Provisional source facts for 37 callbacks, program types/groups and object-specific lock preconditions | Needs the actual attachment/callback/config and object bindings; permissions are not field-protection invariants or runtime lock observations |
| C3 `lockset.py`, merged | Ordered real events plus an explicit protection policy; conditional lockset/access results | CFG/completeness, conditional acquisitions, aliases, entry locks, effects and cleanup need independent evidence; export UNKNOWN |
| C4 `guards.py`, merged | Explicit I3 policies plus typed guard/CFG/dominance/stability models | Current real-source demo is a hand-reviewed projection; no automatic certified B8-to-model producer; GuardPolicy currently accepts I3 IDs only |
| C5 #78, `813a35b` | Explicit state/identity/policy/path models; I2 descriptive catalog bindings | B8 is not a producer of its cmpxchg outcomes, ownership, synchronization, CFG or alias models; exports UNKNOWN; no registration |
| C6 #77, `629a339` | Exact access-bound subjects, requirements, observations and coverage | Existing C2/C3/C4 adapters remain UNVERIFIED; no independently reviewed ANALYSIS producer, no catalog calling-context subject; no registration |

The user-facing C3/C4 numbering follows the repository: locksets are C3,
guards are C4. D4 runtime outcomes remain independent observations, not static
proof inputs. Nothing in this bridge reads runtime outcomes or the A7 oracle.

## First trace: cpuperf_target

The only configured scope is:

```text
scx_bpf_cpuperf_set
 -> I1.rq_scx.rq_lock / cpuperf_target
 -> kernel/sched/ext.c:9458
 -> write rq.scx.cpuperf_target, expression rq
 -> C3 unverified candidate analysis
 -> C6 UNKNOWN
 -> findings JSON
 -> D6/D7 diagnostic comparison
```

In main's B8 graph, event index **12** is the exact write. The implementation
derives the index from the supplied graph; it does not hard-code an array index.
The current catalog also uses instance `rq`. This lexical match does not prove
the semantic relationship between `rq`, `cpu_rq(cpu)` and captured `locked_rq`.

Pinned source: ext.c:9436 checks CPU validity; 9437 captures `scx_locked_rq()` and
binds `rq = cpu_rq(cpu)`; 9444-9446 reports/returns for the wrong locked rq;
9453-9455 conditionally acquires/updates the target rq; 9458 writes; 9461-9462
conditionally releases. The lock event at 9454 in B8 does **not** carry that
enclosing condition. Treating it as unconditional would be unsound.

The catalog's lock and captured predicate remain separate conjuncts. Rule-wide
preconditions also remain unmet, rather than disappearing during obligation
binding. C4 cannot consume this I1 predicate without a reviewed interface change;
the bridge does not invent an I3 alias for it or infer termination from error names.

## What the bridge actually does

`register_cpuperf()` explicitly installs the I1 plugin. `check_cpuperf()` validates
both shared contracts and the repository/version/full-commit pins, checks rule
applicability, and binds the exact field/kind/function/file/line/obligation.
Missing or ambiguous events emit a declared-but-unassessed UNKNOWN record.
Missing configured roots/rules/obligations or changed policy sites are explicit
input errors. No obligation silently disappears.

For an eligible checked/documented obligation, the symbolic required lock is
named by its exact requirement ID. **No extracted lock token is bound to it**,
and no entry lock is supplied. C3 receives false completeness/linearity flags,
no control annotations and a deterministic depth/work budget (8/2000). Its
root-selected analysis view preserves every node/event; original and view
fingerprints are both recorded. A second matching field write disables policy
compilation because C3 policies are function/field scoped, not exact-site scoped.
Draft, illustrative, conditional, merely observed or alias-unresolved catalog
policies are not compiled into C3 policies.

C3 observations and unsupported predicate observations are UNKNOWN/UNVERIFIED.
C6 receives no complete paths, complete requirements, excluded alternatives,
configuration digest, trusted assumptions or ANALYSIS assurance. Matching
catalog expectations are stored separately and never become observations.
Every exported verdict, class and enforcement value is UNKNOWN. A defensive
check rejects any accidental definite C6 export at this boundary.

Evidence records rule/obligation IDs, actual event/index/expression, the full
pin, canonical SHA-256 graph and catalog digests, candidate path scope, C3 work/
conditions and the complete C6 result. These digests identify bytes/objects;
they do not certify the producer. The graph's short configuration token is not
expanded into an invented full configuration digest.

## Commands and exit codes

```text
python -m checker.access_bridge --callgraph extractor/out/v7.1.callgraph.json --catalog catalog/invariants/I1.yaml -o findings.bridge.json
python -m unittest discover -s checker/tests -p test_access_bridge.py -v
```

Exit **3** means a valid scoped UNKNOWN report, **2** an input/error failure.
The C1 `python -m checker check` command keeps its existing behavior and empty
default registry. Programmatic users explicitly call `register_cpuperf()` then
the existing `runner.check()`. Duplicate I1 registrations remain errors.

Observed on the unchanged main B8 artifact: one finding for
`scx_bpf_cpuperf_set / I1`, with `verdict=unknown`, `static_or_runtime=unknown`,
`enforcement=[unknown]`. Event 12 is assessed by C3 as UNKNOWN, with no observed
held lock. Canonical graph SHA-256:
`8bfaf07f5d32e1a4e02f750e2b4efa595601e9d3e1f61c15e38027a3f6d08171`.
The regenerated graph published in #79 has fingerprint
`577411fc93a876a14cbc09d1eacbdf214ee4a8ff2dca21520eac48339546ac56`;
the selected event is unchanged, and the adapter recomputes its binding.

B8 is on main, but absent from this stacked C6 base. Use a published artifact
without editing it, or test in a disposable integration with current main.
The optional `SCXA_REAL_GRAPH` test input points to that exact published file;
the real-artifact regression explicitly skips if it is unavailable. Other unit
inputs are labeled synthetic API regressions and never count as extraction or
kernel proofs.

## Validation and diagnostic scoring

On this C6-based branch, with the published graph supplied through
`SCXA_REAL_GRAPH`: 25 focused bridge tests, 477 full checker tests, 56 tools
tests, 19 inventory tests and five contract inputs pass. In a disposable
integration with current main: 518 checker tests and six contract inputs pass
(tools/inventory remain 56/19).

A separate, conflict-free temporary integration includes C5 #78, A2 #73,
I2 #74, I3 #56, B6 #79, A7 #72 and D6/D7 #80 at the audited heads:
597 checker, 141 tools, 19 inventory, six D7 and 11 harness unit tests pass;
seven contract inputs validate. Only the temporary A7 CSV is regenerated.
C1/C2 CLI and C3-C6 synthetic/source demos run; those source demos remain
manually modeled demonstrations, not independent kernel tests. No LLVM build,
BPF/VM execution or new extractor run is performed.

Using actual CLI outputs as D7 inputs, the normal C1 baseline has zero tool
pairs; this bridge has one UNKNOWN pair. Both have diagnostic coverage 0/82,
mechanism TP/FP/FN 0/0/0 and no decided verdict/class comparisons. The unchanged
confusion table is expected: D7 already treats absent findings as UNKNOWN.
The 82-family denominator comes from the regenerated, still-blocked A7 oracle
and is not a validated performance score.

For reproduction **in that disposable integration only**:

```text
python -m checker check --callgraph extractor/out/v7.1.callgraph.json --catalog catalog/invariants/I1.yaml -o baseline.json
python -m checker.access_bridge --callgraph extractor/out/v7.1.callgraph.json -o bridge.json
python validation/scoring/results.py --findings baseline.json --ground-truth catalog/ground_truth.csv -o baseline-report.md
python validation/scoring/results.py --findings bridge.json --ground-truth catalog/ground_truth.csv -o bridge-report.md
```

No D runtime outcomes were supplied in the audit; the harness checks were unit
tests. This bridge does not implement or modify the D6/D7 scorer.

## Missing producer contract and next small PRs

1. **Reviewed evidence producer for this one access.** Accept the original graph
   digest, full source pin, authenticated full config/build digests, exact
   rule/obligation/access/event and object IDs. Produce located branch/call/exit
   identities, successful-acquisition semantics, preserved aliases/effects and
   path/requirement coverage, tied to those same identities. Return gaps for
   unresolved data. Required tests: both conditional lock branches, wrong rq,
   caller-held versus missing rq lock, opaque calls, cleanup, source/config/pin
   mismatch, stale fingerprint and conditional acquisition. Do not obtain
   `Assurance.ANALYSIS` from a JSON boolean or a hand-provided attestation.
2. **C3/C4-to-C6 producer adapter.** Add exact-site/object/mode policy support
   and an I1 predicate interface (or a reviewed combined lock/predicate producer),
   preserving all conjuncts and rule-wide preconditions. Accept ANALYSIS only
   from the independently reviewed producer above. Add catalog-backed C2 context
   subjects separately; do not fabricate writes for permission rules.
3. **C7/D7 scope-aware aggregation.** Keep one-access results apart from whole
   root/family results. Join rule IDs and obligations before aggregation, preserve
   missing/UNKNOWN rows, and compare mechanism sets only after aligning
   preventive versus diagnostic semantics. Correct/review A7 #72 before scoring.

Pending #73/#74/#56/#79 can be tested in disposable integrations; they are not
silently merged into this branch. #72 still labels some incomplete families
definitely and suppresses gaps on partial overlaps. #80 currently scores only
family `(kfunc, invariant)` joins. Its output is therefore **diagnostic only**:
one UNKNOWN bridge finding cannot discharge a family oracle, and improved
findings count is not improved verified enforcement coverage.
