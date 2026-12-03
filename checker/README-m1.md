# M1: integration readiness preflight

As inspected on 2026-12-03, C1/C2/C3/C4, A1/A2/I1/I2 and B1 (#62) are merged.
Real Epic B extraction is published in open B8 [PR #69](https://github.com/scx-analyser/scx-analyzer/pull/69).
M1 accepts that graph under B1's contract and reports available inputs and
missing semantic evidence. **It does not perform end-to-end verification.**

`checker.m1` calls no analyzer and registers no plugin. Valid inputs always
produce six UNKNOWN readiness records and exit **3 (blocked)**. Matching source
headers or a sidecar cannot change that. C1 and shared schemas are unchanged.

The **preflight foundation is ready for review and merge** within this scope:
real-input compatibility, strict structural bindings and explicit UNKNOWN
coverage. Accepting this foundation does not complete semantic verification or
full M2 integration. The blocked report describes missing analysis evidence,
independently of PR review readiness. Normal review and CI gates still apply.

## Published extraction inspected

Latest B8 #69 head inspected: `289e1781ec8249f2e5b8563be1939b3f80bc1989`.
Its graph is byte-identical to the previously inspected producer
`bff5441e77515e28460f482f8b683a7cbc3e3671`; both digests below are unchanged.
`extractor/out/v7.1.callgraph.json` has 59 roots and 199 nodes, and validates
against the merged callgraph schema. Its raw-file SHA-256 is
`2f0a0bfa07f576be71128e620108394d129d43e537edde7034a91c153ba1f10c`;
its canonical graph fingerprint (defined below) is
`8bfaf07f5d32e1a4e02f750e2b4efa595601e9d3e1f61c15e38027a3f6d08171`.

All requested roots are expanded kfunc nodes with located calls and events:

| Root | Recorded shared-state access examples | Current catalog binding |
|---|---|---|
| `scx_bpf_kick_cpu` | `scx_kick_cpu`: `rq.scx.cpus_to_*`, ext.c:8919/8921/8924/8926, atomic, expression `this_rq` | Merged I1 supplies entry context only; I3 is not merged. |
| `scx_bpf_cpuperf_set` | `rq.scx.cpuperf_target`, ext.c:9458, write, expression `rq` | Exact structural match to `I1.rq_scx.rq_lock/cpuperf_target`; applicability and protection remain unproved. |
| `scx_bpf_test_and_clear_cpu_idle` | `scx_idle_test_and_clear_cpu`: idle-mask events, ext_idle.c:103/105/109 | Merged I1 supplies entry context only; I3 is not merged. |

These are **extracted claims**, not independently reconstructed source semantics.
The idle SMT event at 103 is classified as `write`; the event at 105 is
`atomic/rmw`. M1 reports these labels verbatim and does not resolve outstanding
B5/I3 classification questions. Conditional acquisitions/releases and branch
outcomes cannot be proved from this stream.

The adjacent published `v7.1.ir-manifest.txt` records clang 18.1.3, configuration
SHA-256 `eff72ca65cb9d386713c2a4fc5a3b16e764c1f2fcf96593cec17269f126ceae4`
and two IR digests. M1 does not ingest/authenticate that manifest, rebuild the
kernel or verify source/configuration fidelity. A missing configuration digest
**input** does not mean no manifest has been published.

## Provenance and inputs

`preflight(callgraph=None, sidecar=None, *, catalogs=None) -> dict` reads
`KERNEL_VERSION` and `KERNEL_COMMIT` on each call. Both graph fields must match:
currently `v7.1` and full commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. Missing commits, abbreviated SHAs,
other versions (including TBD) and mismatches are errors. Pin files are unchanged.
Matching these strings does not verify how extraction ran.

- **Graph:** unchanged B1 `contracts/callgraph.schema.json`. No default graph
  is loaded. Declared roots must exist as nodes. Absent requested roots keep
  their UNKNOWN records. Illustrative inputs stay explicitly flagged.
- **Catalogs:** available merged `catalog/invariants/I1.yaml` and `I3.yaml` by
  default; I3 is currently absent. Optional `catalogs=[...]` or repeated M1-only
  `--catalog FILE` arguments accept explicit documents. Every document must pass
  the shared schema and match both repository pins. Duplicate family/rule/
  obligation identities and wrong rule-family prefixes are rejected. This does
  not replace Epic A's semantic validator or authenticate catalog claims.
- **Sidecar:** optional checker-owned `m1-sidecar.schema.json`, separate from
  extraction. This proposed site inventory is not an executable proof/CFG
  format. A sidecar without its exact graph is rejected.

The sidecar fixes `format: scxa.m1.sidecar.v1` and
`origin: hand_reviewed_source_annotations`. It binds the kernel version/full
commit, generator and graph fingerprint. `extraction_claim` records the
repository, full **producer** revision, HTTPS URL and optional configuration
digest. Producer revision and kernel commit differ. All claims stay unauthenticated.

The fingerprint is SHA-256 of UTF-8 canonical JSON:
`json.dumps(graph, sort_keys=True, separators=(",", ":"), allow_nan=False)`.
This matches C4 and retains array order. A stale fingerprint is an error;
a matching fingerprint does not prove extraction correctness.

Each proposed site must match:

- An available non-illustrative, `source_verified`, `role: protection` rule,
  its `applies_to` root and one non-hypothesis obligation. Draft/entry-state
  rules cannot become access obligations. Status labels are still untrusted.
- A graph function reachable through recorded direct call edges with matching
  call events. This is reported connectivity, not a feasible execution,
  argument-binding or dominance proof. Adjacency alone and indirect calls do
  not supply a sidecar binding.
- Exact event index, function/file/line, field, write/atomic kind and object
  expression, plus the obligation's field/kind/instance and site range. No
  expression normalization or alias inference occurs. Missing expressions or
  another rq/DSQ instance are rejected.
- A covering reference in the same function/file with relative POSIX paths.

Duplicates are rejected. Different events/objects and conjunctive obligations
stay separate; a range needs one binding per relevant event. Integral JSON
indices such as `0.0` work without changing input; fractional/bool indices fail.
Unknown keys at every sidecar level reject injected CFG/proof/completeness/
trust/runtime flags. Structurally consistent annotations never become trusted.

## Output and exit codes

The `scxa.m1.preflight.v1` wrapper contains:

- `status: blocked`, `analysis_performed: false`, `analyzers_called: []`.
- Repository pins and supplied headers/claims, with matching metadata separate
  from false source/publication/configuration verification.
- Three coverage rows with requested-root presence, reported graph reachability,
  raw located accesses, event counts, opaque/missing functions, indirect calls,
  unsequenced calls and unordered field metadata. These are not executed paths
  or completeness attestations. Cycles are visited once.
- Catalog candidates and declared obligation IDs, plus exact recorded-site
  matches where available. Candidates do not establish applicability: `when`,
  captures, predicates, locks and all conjuncts still need semantic translation.
- `static_findings`: the real shared findings envelope, with **six UNKNOWN**
  records (I1 and I3 for each root). Each retains `record_kind: requested_coverage`,
  `applicability: unknown`, blockers and false trust/analysis/runtime flags when
  exported alone. No access assessment or invented call path is attached. With
  no graph the version is `unknown` and `callgraph` is absent; otherwise it holds
  the canonical digest. These are not production-plugin findings.
- Sidecar counts with `semantics_evaluated: false`; runtime results excluded.

Exit **3** means a valid blocked report; **2** means invalid input, with concise
errors/JSON paths. No positive semantic exit exists. No input reports
`extraction_input_missing`, not absence of published Epic B work. Empty C1
plugin findings do not prove safety.

## Remaining handoff requirements

- **Epic B / Haytam:** B2 #63 is approved by `housss77` at `3f011ee`, but not
  merged. B5 #66 and B6 #67 still have requested changes; B8 #69 remains
  published but unmerged on its stacked base. Resolve those reviews and finish
  the B merge chain for semantic integration. Supply
  accurately classified located ordered effects, explicit opaque/indirect
  boundaries, branch outcomes/joins/exits/cleanup, argument/object relationships,
  extraction limits and build/configuration provenance. Array or line order
  cannot prove dominance, conditional acquisition success or release coverage.
  Expressions alone do not establish aliases across scopes.
- **Epic A / Adenis:** resolve I3 #56 correctness blockers and review exact
  field/site/object obligations. Entry permissions and callback locks are
  supporting context, not graded shared-state protection requirements. Draft
  hypotheses and observations alone must not become mandatory policies.
  WARN-only detection is not prevention.
- **Epic C / Houssam:** review catalog-to-policy translation and graph-bound
  evidence. C2 needs actual callback/program type/configuration and identities.
  C3 needs justified entry state, object-specific locks/modes, complete effects/
  exit joins and `ControlSemantics`. C4 needs predicates, polarity, argument
  bindings/stability and reviewed per-access dominance. Branched functions must
  not be labelled linear. C3's function/field policy must not widen a site rule.
  Module-specific C2/C3/C4 types differ; preserve provenance, budgets and UNKNOWN.
- **Epic D / Othmane:** keep D4 runtime observations independent. A future join
  needs root/family/rule and kernel/configuration/scenario identity. Runtime
  `ok` is not static safety; a runtime error does not prove all writes prevented.
  M1 neither downloads nor ingests D4 observations.

The first genuine verdict needs one reviewed applicable obligation and a
correctly extracted, identity-bound access path with sufficient branch/effect/
provenance evidence, then explicit analyzer dispatch and faithful aggregation.
The current 9458 I1 match is a binding candidate, not that proof. Full end-to-end
semantic integration remains blocked. These are follow-up requirements for
genuine analyzer verdicts and full M2 integration, separate from acceptance of
PR #61's preflight foundation. No kernel-safety claim follows from merging it.

## Commands and regression data

Python 3.12+ and `checker/requirements.txt` suffice:

```text
python -m checker.m1
python -m checker.m1 --callgraph path/to/published-v7.1.callgraph.json
python -m checker.m1 --callgraph graph.json --sidecar sites.json --catalog catalog.yaml
python -m unittest discover -s checker/tests -p test_m1.py -v
python -m unittest discover -s checker/tests -v
python -m unittest discover -s catalog/scripts -p "test_*.py" -v
python -m unittest discover -s tools/tests -v
python tools/validate_contracts.py
python -m checker check
git diff --check
```

No-input and full published-graph runs exit 3 with six UNKNOWN findings and zero
analyzer calls. The latter identifies all three expanded roots and recorded
sites above, retaining opaque/CFG/alias/provenance and adapter blockers.
Wrong/missing commits exit 2 without a report.

`tests/data/m1-b8-projection.json` is a **labelled regression projection**, not
an original/full extractor artifact: five nodes copied verbatim from the
original producer `bff5441e77515e28460f482f8b683a7cbc3e3671`, three roots, omitted
destinations still referenced. Its wrapper retains that historical revision and
the unchanged raw/canonical digests. It adds no events, source
annotations or completeness claims. The full unmodified artifact is separately
tested in a disposable integration copy. Other tests use visibly invented
`synthetic.c` data; even adversarial `source_verified` labels stay untrusted.
Host tests establish preflight behavior, not Linux runtime safety.
