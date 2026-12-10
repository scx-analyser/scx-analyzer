# Explicit scoped execution

`python -m checker.execute` is an opt-in entry point. Importing it or using the
ordinary C1 CLI changes no registry behavior. In a fresh process it installs one
dispatcher for each supplied I1/I2/I3 catalog family, rejects an existing registry, validates source pins
and merges distinct family catalogs. Outputs include exact graph/catalog
fingerprints, scoped findings, analyzer invocations and separate scope accounting.
Missing family catalogs are listed explicitly, never invented or called not-applicable.

```sh
python -m checker.execute --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml --catalog catalog/invariants/I2.yaml \
  --catalog /path/reviewed-I3.yaml --idle-build /path/original-ir-build \
  --idle-source /path/pinned-source --output execution.json
```

I1 invokes #83's existing CPUperf bridge when installed and applicable. I3
invokes #90's existing IR producer and C6 adapter when installed and supplied
with the original supported inputs. These PRs are optional dependencies: their
implementation is not copied into this PR. Input hashes identify data; the
entry point confers no assurance or new proof authority. Re-run against a final
catalog/regenerated graph to obtain new fingerprints and source-site bindings.

I2 reports unsupported scopes separately: C5 requires verified event paths,
object/lock identities, initial ownership and QSEQ/branch outcomes. B8 alone
does not provide these. No empty C5 model is executed or counted as analysis.
Context #84 composition is pending; it must join the I1 dispatcher rather than
register a second I1 checker. This entry point neither authenticates captures
nor replays D3 programs.

Statuses are unsupported, applicability_unresolved, analyzed_unresolved,
analyzed_historical and not_applicable_to_rule. The last is solely explicit rule
root applicability, never whole-family nonapplicability. Each root/rule has one
row per obligation, or exactly one row with `obligation: null` when it has none.
Null-obligation rows retain requirement facets such as `requires.contexts`;
they do not invent memory accesses or execute #84. Wildcard applicability is
handled identically for both row types. Duplicate subjects are rejected.

Rule applicability alone does not establish obligation applicability. Without
independent root/evaluated-at/access reachability evidence, obligation rows
start as applicability_unresolved. Optional catalog paths and unordered graph
edges do not prove applicability or exclusion. An unavailable analyzer retains
this uncertainty; it is not counted as executed analysis. A producer-established
historical scope records established applicability separately. An executed
analysis with unresolved evidence remains analyzed_unresolved, retaining its
applicability uncertainty. Applicable rule-level scopes with no admitted
producer are unsupported. Outside-rule, unresolved applicability, unsupported,
and actually analyzed rows are separate accounting categories, not experimental
coverage. Supporting callback source-policy queries are not actual
program/callback attachment analysis. Optional analyzers absent from the checkout
produce explicit unsupported accounting; zero findings cannot mean safety.

Both positive historical witnesses and remaining aggregate enforcement gaps
are retained. Flat findings remain scoped UNKNOWN; no individual result becomes
family HOLDS, preventive enforcement or D7 accuracy. Catalog expectations are
not copied into observed mechanisms.

Exit 3 means execution completed with unresolved/unsupported scope. Exit 2
means invalid inputs, duplicate registration or output collision. Outputs are
exclusive, deterministic UTF-8 JSON. No default auto-registration, workflow,
shared schema or analyzer implementation changes are included.

Tests: `python -m unittest checker.tests.test_execute -v`. Disposable combination
with #83/#90/#56 exercises real C3/C4/C6 execution and validates the resulting
findings. This is integration routing, not completion of C7 or validated D7.
