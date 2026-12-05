# C6 enforcement classifier (#37)

C6 classifies evidence for **one root, one rule and one exact access**, keeping
all matching obligation conjuncts. Its result is `static`, `runtime`,
`static+runtime`, `none`, or `unknown`. It does not discover mechanisms, run a
verifier, prove an invariant, or register a C1 plugin. No shared schema changes.

Catalog **expectation**, analysis **observation**, and the resulting
**classification** remain separate in typed objects and JSON output.
`enforcement.expected` never chooses the answer. A catalog containing
`source_verified`, `runtime` or `none` supplies no observed enforcement proof.

The implemented access-scoped classifier is ready for review as a C6 M2
foundation. Catalog-backed calling-context subjects and production analyzer
integration remain incomplete: current adapters supply unverified candidates,
and no trusted production evidence producer is connected. Acceptance of this
foundation does not complete #37, end-to-end enforcement verification or kernel
safety. Normal review and CI gates apply.

## API and trust boundary

```python
from checker.enforcement import bind_catalog, classify

subject = bind_catalog(catalog, root, rule_id, exact_access_site, provenance)
result = classify(subject, callgraph=graph)  # UNKNOWN: no evidence/coverage
finding = result.to_finding()               # unchanged C1 Finding dictionary
```

The full API is
`classify(subject, observations=(), *, callgraph, coverage=None) -> Result`.

- `Subject` binds root/family/rule, site, all requirements, provenance and a
  separate `Expectation`. It describes one access, not an entire rule/family.
- `AccessSite` fixes function, relative source file, positive line, event index,
  exact field, object expression and access kind. No aliases are inferred.
- `Requirement` keeps obligation ID, stable conjunct ID, exact condition
  descriptor and kind: context, lock, predicate or atomic semantics. Lock
  mode/instance/state and predicate captures survive catalog binding.
- `Provenance` carries kernel version, full commit, canonical graph SHA-256 and
  configuration SHA-256. Pins must match the repository AND C2's v7.1 boundary.
  Missing required metadata is an error; missing graph/config digests yield
  UNKNOWN. Matching hashes do not authenticate a build.
- `ExecutionPath` binds a path ID to functions and exact caller event indices.
  Recorded direct calls/edges must agree. Connectivity is only a consistency
  check, never proof of feasibility, dominance or completeness.
- `Observation` binds the full subject fingerprint, requirement, path, exact
  site/object/provenance, mechanism, fact, semantic basis and pinned source
  references. Conflicting or rebound observations are rejected.
- `Coverage` binds the same subject/provenance and declares complete feasible
  paths, complete conjuncts and the reviewed alternative inventory. Missing
  coverage, gaps or assumptions prevent a definite result.

**C6 is a trusted Python-producer interface, not a proof certificate checker.**
`Assurance.ANALYSIS` means an independently reviewed producer has established
source/configuration fidelity, applicability, path feasibility, bindings,
requirements and the claimed mechanisms/absence. C6 checks the bindings and
combination logic; it cannot independently prove that the producer is truthful.
There is no JSON/CLI loader that upgrades an annotation's verified flag to
this assurance, no signature/authentication system and **no such production
producer is currently connected**. Do not assign ANALYSIS to manual annotations
or raw C2/C3/C4 results. This boundary remains an integration requirement.

MANUAL and UNVERIFIED observations/coverage stay UNKNOWN even with completeness
flags set. SYNTHETIC assurance requires an explicitly illustrative graph and
classifies only model premises. Illustrative graphs cannot become verified
analysis by selecting ANALYSIS.

## Combination semantics

For **every requirement on every feasible access-reaching path**, C6 separately
determines whether static and runtime prevention is established, excluded, or
unknown.

| Mechanism | Required positive evidence |
|---|---|
| `kfunc_set`, `verifier` | Verified registration AND actual calling context, applicable to a context requirement; membership alone is insufficient. |
| `lock` | The required specific object's lock/state/mode established at the access. An entry assertion or another rq's lock is insufficient. |
| `guard` | The exact predicate dominates the access with correct polarity, failure semantics and stability. |
| `atomic` | Required atomic semantics/order/transition established. Atomic syntax alone proves nothing. |
| `scx_error` | Verified failure-path prevention of this access. Reporting followed by continuation is insufficient. |
| `warn`, `lockdep` | Detection only. A stopping check needs separate guard/prevention evidence. |
| `kf_mask` | Unsupported on this pinned source; an observation yields UNKNOWN. |

Requirement kinds cannot substitute for each other: context permission does not
discharge a field lock, a held lock does not prove CPU validity, and an atomic
update does not prove ordinary lock ownership. The narrow supported positive
combinations are context with static registration/verifier or runtime guard/
error prevention; lock with definite ownership; predicate with guard/error
prevention; atomic semantics with the verified atomic mechanism. Other evidence
remains UNKNOWN rather than inventing a bridge between different properties.

One established applicable mechanism proves presence in its phase, even when
other alternatives **in that same phase** remain unresolved. Absence is stronger:
every supported alternative in the phase needs verified exclusion and exhaustive
alternative coverage. A missing event is never exclusion. An unresolved other
phase prevents an exact static-only/runtime-only/both result.

Once all cells are known:

- All conjuncts/paths protected: contributors determine static/runtime/both.
  Different conjuncts may require different phases; hybrid enforcement does
  not mean each phase independently protects every conjunct.
- Every preventive alternative excluded for every conjunct/path: `none`.
- Some conjuncts/paths protected and others unprotected: `unknown`, with a
  partial-protection reason. C6 does not give that mixture a complete-rule label.

The supported taxonomy is two static and four runtime mechanisms above.
Unmodeled relevant mechanisms/conditions must be coverage gaps, not silently
excluded from an exhaustive inventory.

## Catalog and existing analyzer integration

`bind_catalog()` uses the **real A2 schema** and retains all matching obligations
of the selected rule for the actual field/kind/site/object. Locks, predicates
and atomic ordering stay separate conjuncts. Overlapping sites with unresolved
object aliases add UNKNOWN blockers. Draft/illustrative catalogs, hypotheses,
merely observed requirements and unresolved `when` applicability retain blockers.
No matching obligation is an error. Supporting `role: entry_state` rules cannot
become field-protection policies. Catalog labels are not authenticated evidence.

If an exact graph event's source expression differs from the bound catalog
instance, C6 records `access_object_alias_unresolved` and returns UNKNOWN. It
neither proves equivalence nor treats spelling alone as an identity contradiction.
For I1 `immed_count`, the catalog instance is
`container_of(dsq, struct rq, scx.local_dsq)`, while the writes at
`dsq_inc_nr:1394` and `dsq_dec_nr:1417` use the local name `rq` (assigned at pinned
ext.c:1389/1411). No alias-proof input is implemented. Complete coverage flags or
ANALYSIS assurance cannot discharge this gap. Wrong fields, kinds, source sites,
typed observation bindings, provenance and graph fingerprints remain hard errors.
The regression projections are labelled manual; full published-graph compatibility
is tested separately without asserting CFG, aliases or source completeness.

**Catalog calling-context coverage is not implemented.** `bind_catalog()` creates
lock, predicate and atomic requirements only. The current I1 static/static+runtime
rules are entry-state rules without access obligations, so this helper rejects
them. C7/D cannot yet obtain catalog-backed C6 records for those calling-context
or verifier-rejection pairs. A dedicated root/callback/program-type subject and
binding adapter are needed, with registration and source/configuration evidence;
entry facts must stay separate from field-protection obligations. That adapter
and the trusted ANALYSIS producer remain open #37 work. Synthetic CONTEXT tests
demonstrate combination logic only and do not fill this integration gap.

Scope excludes other rules, other accesses and the whole family. C7 must
aggregate those separately without losing missing records, conjuncts, uncertainty
or detection-only distinctions. Rule-level callback facts are not automatically
compiled into access-site requirements.

### C7 comparison with A7: scope before labels

The [A2 follow-up #73](https://github.com/scx-analyser/scx-analyzer/pull/73)
distinguishes **rule-level response** from **prevention of a specific access**.
At rule level, `scx_error` counts as runtime because it ejects the scheduler,
even when the current write proceeds. At site level, a non-stopping report is
`warn_only` evidence, not `runtime_check`. C6 requires `Basis.PREVENTS_ACCESS`
for an established `scx_error` observation. A report with `Basis.CONTINUES`
cannot establish prevention and stays UNKNOWN unless other independent evidence
resolves the applicable mechanism alternatives. This is intentional; a rule's
catalog `expected: runtime` does not supply that missing evidence.

For example, I3.dsq_id.vtime_ordering's FIFO/PRIQ mixing reports at pinned
ext.c:1562-1565 and 1588-1590 do not return before insertion continues. The
[A7 table #72](https://github.com/scx-analyser/scx-analyzer/pull/72) retains
rule-level runtime/mechanism information, with notes about continued insertion
and deferred core execution. Its current vtime rows also cover the separate
builtin-DSQ guard. Neither that broader row nor its `scx_error` label proves
prevention at a particular mixing-check access. C6 may classify a site as runtime
only if applicable preventive evidence is established there; it must not copy
the rule-level label or infer `none` from a continued report alone.

C7 should:

1. Join by `(kfunc, invariant, rule_id)` using `result.subject.root`, `.family`
   and `.rule_id` (or `evidence[0].c6.subject` in a Finding). Then align exact
   obligation/conjunct, access site, object, feasible paths and source/configuration
   provenance. A matching row key alone does not align these scopes. A7 family
   rows and rule rows are broader than one C6 access; deferred core paths also
   need their own evidence. Never compare an access classification directly to
   the broader `expected` label as a pass/fail test.
2. Keep the rule expectation, site prevention result and diagnostic observations
   in separate columns. Report insufficient or incomparable scope as UNKNOWN /
   an explicit scope difference. Require complete applicable accesses, paths and
   conjuncts before any rule aggregation; do not drop missing records or treat
   an A7 `holds` row as proof for C6.
3. After aligning scope and meaning, compare **mechanism sets**, retaining
   `warn` and `lockdep` separately as detection-only observations. Neither counts
   as production prevention, including lockdep assertions on debug builds. For
   preventive comparison remove those two from catalog/A7 mechanisms; e.g.
   `lock|lockdep|scx_error` normalizes to `{lock, scx_error}`. This filtering alone
   does not resolve rule-level versus site-level `scx_error` semantics.
4. Ignore array/token order: A7 serializes in schema enum order while C6 uses
   lexicographic `sorted()` order. Positive `Result.mechanisms` contains
   established STATIC/RUNTIME contributors, not diagnostic mechanisms; `none`
   and `unknown` are explicit result sentinels otherwise. Preserve those
   sentinels: an empty set after filtering WARN/lockdep does not establish
   exhaustive absence, `none`, or equality with UNKNOWN.

This is C7 integration guidance, not an implementation of aggregation or a
change to the classifier/API. C6's WARN/lockdep and continued-scx_error behavior
is already covered by its existing tests.

For example, merged `I1.rq_scx.rq_lock/cpuperf_target` at ext.c:9458 binds both
the exact rq lock and the captured `locked_rq` predicate. Neither C3's lock
assessment nor C2's callback permission alone establishes both.

`enforcement_inputs.py` reuses C2 `ExecutionContext`/`GroupPermission`, C3
`AnalysisResult` and C4 `AnalysisResult`. Candidate adapters preserve model
assessment details but **always emit UNKNOWN, UNVERIFIED observations**. C3
lacks certified field-object/configuration binding; C4 depends on manual CFG,
stability and binding inputs; C2 does not prove context-to-access protection.
No analyzer is reimplemented or automatically invoked.

Opaque/indirect calls, missing event coverage, unordered access metadata,
recursive paths, missing located direct calls and reported budget gaps remain
UNKNOWN. C6 does not infer CFG from ordering or termination from error names.

## Output contract

`Result.to_dict()`/`to_json()` produce deterministic snapshots of expectation,
observations, scope/provenance, coverage and reasons. Enums reject boolean
conversion; models are immutable.

`to_finding()` validates against the unchanged findings schema. Family ID is the
finding's invariant; rule/obligation/site IDs stay in evidence. **The invariant
verdict is always UNKNOWN**: enforcement classification does not prove safety
or a concrete counterexample.

Only an ANALYSIS-assured result exports a definite `static_or_runtime` and its
preventive `enforcement` mechanisms. Synthetic/manual/unverified results export
UNKNOWN there, preserving model classification inside evidence. WARN/lockdep
observations remain evidence rather than preventive enforcement. Exhaustively
proved `none` does not automatically become `violated`.

## Source examples and validation

Reference: **v7.1, 8cd9520d35a6c38db6567e97dd93b1f11f185dc6**. No pin changes
or reuse of these facts on other kernels.

Source inspected at that exact commit:

- ext.c:9815-9850: `SCX_KF_ALLOW_*` / `scx_kf_allow_flags`.
- ext.c:9852-9917: `scx_kfunc_context_filter`, explicitly verifier-time.
  Registrations at 9936-9956, plus ext_idle.c's idle/select_cpu registrations.
  Old `scx_kf_allowed` wording in #37 is not runtime evidence: that name is
  absent from both inspected source files.
- ext.c:8886-8887: `scx_kick_cpu` returns on failed `ops_cpu_valid`.
  The normal kick-mask update is at 8921; root-to-helper call is at 8952.

```text
python -m checker.enforcement_demo
python -m checker.enforcement_demo --source-example
python -m unittest discover -s checker/tests -p test_enforcement.py -v
python -m unittest discover -s checker/tests -v
python -m unittest discover -s tools/tests -v
python -m unittest discover -s catalog/scripts -p "test_*.py" -v
python tools/validate_contracts.py
python -m checker check
git diff --check
```

The first demo shows synthetic static/runtime/both/none/unknown premise tables;
production exports remain UNKNOWN. The second is a **manual incomplete source
projection**, not Epic B extraction or a full CFG. It reports UNKNOWN with
configuration, opaque-helper, manual-coverage and absent reviewed I3-policy
blockers. Source line order is not its proof. Demo exit 0 means it printed,
not that it proved safety. C1's CLI/empty-registry notice are unchanged.

Positive tests use synthetic trusted-producer doubles, not kernel proofs.
Real end-to-end classification still needs reviewed Epic B effects/CFG/aliases/
completeness and source/config verification, resolved I3 policies where relevant,
an independently reviewed analysis producer and C7 aggregation. D runtime
observations remain separate from static-analysis evidence.
