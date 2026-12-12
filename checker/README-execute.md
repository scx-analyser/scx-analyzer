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

I1 invokes the merged CPUperf bridge when applicable. I3 invokes the merged
historical IR producer and C6 adapter with the original supported inputs.
With the pinned SMT-enabled IR, I3 also checks the two branch-specific
`scx_idle_cpus.smt` writes at ext_idle.c:103 and :105. These are separate
plain writes under one idle root: the analysis verifies their historical
built-in-idle and CPU-validity checks, CPU/mask SSA, and exact branch conditions.
It does not claim atomic SMT writes, persistent mask truth, complete family
enforcement or a D7 verdict. Missing or changed evidence stays UNKNOWN.
The `I3.idle.prev_cpu` profile additionally recomputes the three physical
idle-mask writes reached by the **direct** `select_cpu_from_kfunc()` continuation
at ext_idle.c:960 for each of its three catalog roots. The bounded IR proof
checks the passed `prev_cpu` value, both historical guards and their return
branches, the exact three-way migration switch, SMT conditions and target
addresses. The separate `scx_select_cpu_dfl()` call can choose another CPU;
its paths remain unresolved. These nine scoped witnesses therefore remain
UNKNOWN for aggregate enforcement and do not establish an I3 family verdict.
Missing components in a partial deployment still fail conservatively; there is
no fallback that manufactures a producer. Input hashes identify data; the
entry point confers no assurance or new proof authority. Re-run against a final
catalog/regenerated graph to obtain new fingerprints and source-site bindings.

I2 reports unsupported scopes separately: C5 requires verified event paths,
object/lock identities, initial ownership and QSEQ/branch outcomes. B8 alone
does not provide these. With the original pinned IR and source, paired
`--i2-build BUILD --i2-source SOURCE` opt into a bounded analysis of the
`finish_dispatch` atomic claim. The `i2_conditional_scopes` record proves a
symbolic implication at CAS success: the full prior word was QUEUED with the
entry's encoded QSEQ, and the replacement is DISPATCHING with QSEQ cleared.
It does not assert that a particular CAS succeeded, that buffer publication
was coherent, or that task lifetime and ownership were proved. The associated
accounting row is `analyzed_conditional`; no C5 ModeledPath, flat finding or
family verdict is produced. Missing or changed IR/source/configuration/catalog
evidence gives an explicit unresolved record. No empty C5 model is executed.
Binary context analysis joins the same I1 dispatcher. Supply paired
`--context-ci-run RUN --context-ci-artifact ARTIFACT` and repeat
`--context-program OBJECT PROGRAM`. The entry point calls the production
`acquire_ci_build` interface, then public `select_context_call` to resolve the
actual target before choosing its catalog root. No caller credential, prediction
JSON, expected outcome or verifier log substitutes for admission. It never
replays programs. Build identity and booted replay identity remain distinct.

Program-specific context accounting is separate from rule routing. An explicit
outside-rule target stays outside applicability and does not stop another valid
program; unsupported selection or an absent graph root stays unresolved. Hard
ELF/build contradictions still fail. Only analyzed subjects annotate applicable
null-obligation routing rows; those rows do not establish all programs or facets.

Statuses are unsupported, applicability_unresolved, analyzed_unresolved,
analyzed_historical, analyzed_conditional and not_applicable_to_rule. The last is solely explicit rule
root applicability, never whole-family nonapplicability. Each root/rule has one
row per obligation, or exactly one row with `obligation: null` when it has none.
Null-obligation rows retain requirement facets such as `requires.contexts`;
they do not invent memory accesses or imply program execution. Wildcard applicability is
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

`semantic_inventory` lists only the historical and conditional producers that
actually ran, keyed by exact root, rule and obligation. It retains CPUperf's
two physical store IDs when that pinned IR proof succeeds. Its established
historical/runtime guard field is an obligation-site observation, not a
complete C6 classification. It is not derived from routing-row counts and is
not a D7 family input. A future obligation-level scorer would need its own
reviewed inventory and provenance checks; the existing 0/80 family denominator
is unchanged.

Exit 3 means execution completed with unresolved/unsupported scope. Exit 2
means invalid inputs, duplicate registration or output collision. Outputs are
exclusive, deterministic UTF-8 JSON, serialized before opening the output so
serialization failure creates no partial file. Schema errors show a concise JSON
path. All current executions leave unassessed scopes/flat UNKNOWN findings, so
the CLI conservatively retains exit 3; no completed whole-family state or safety
success exit is introduced by routing cleanup.

Tests: `python -m unittest checker.tests.test_execute checker.tests.test_execute_context checker.tests.test_post_merge_cli -v`.
Actual original-IR and admitted-build executions retain their own input identities.
Integration routing is not completion of C7 or validated D7.
