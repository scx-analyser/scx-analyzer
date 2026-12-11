# One real I3 historical-check analysis

This opt-in C4 producer recomputes a bounded CFG/SSA proof from the received
Linux v7.1 IR. It covers exactly:

- root `scx_bpf_test_and_clear_cpu_idle`;
- rule `I3.idle.cpu_arg`, obligation `test_and_clear` in #56;
- one physical inlined `scx_idle_test_and_clear_cpu` atomic at
  `kernel/sched/ext_idle.c:109`, field `scx_idle_cpus.cpu`, object `idle_cpus`;
- both predicates `ops_cpu_valid(sch, cpu, NULL)` and
  `check_builtin_idle_enabled(sch)`.

It does not modify existing C4 predicate semantics, register a checker on
import, or treat source order/B8 textual conditions as dominance evidence.

## Historical validation is distinct from persistent truth

[Adenis's clarified policy, recorded on #35](https://github.com/scx-analyser/scx-analyzer/issues/35#issuecomment-7464673405):
`evaluated_at` with `on_failure: return` means every access-reaching path passes
the check successfully, with the checked value used at the access. For this
obligation it does not mean the underlying mutable predicate stays true.

The producer uses the explicit `Semantics.HISTORICAL` domain.
`Semantics.PERSISTENT` retains the historical witnesses but reports persistent
protection UNKNOWN. An earlier static-key check does not prove the key stays
enabled: the enable/disable paths can change it. No synchronization, race
freedom, absence of TOCTOU, or kernel vulnerability is established here.

## Recomputed proof

`analyze(build_dir, source_dir, catalog, graph) -> HistoricalResult` validates
the reference inputs, invokes existing B6 IR/debug/field readers, and then:

1. Consumes complete `callbr` records from the merged extractor parser, preserving
   successor/debug suffixes. Its guard-shape recognizer is reused after the stricter
   pinned-lowering check; no source condition is accepted as a CFG proof.
2. Builds a CFG from `br`, the supported x86 jump-label `callbr` lowering and
   `ret`. Unsupported/missing terminators, destinations, cycles in the access
   prefix, or budget exhaustion fail closed. Arbitrary asm goto is unsupported.
3. Locates the exact physical atomic through its inline source frames and
   confirms the locked bit RMW/CPU field with `FieldResolver`.
4. Derives jump-label polarity from the pinned source policy: a false static
   key's `static_branch_likely` negates `arch_static_branch_jump`; the latter's
   fallthrough is false and indirect destination true. Destination names are
   not the justification.
5. Matches the CPU lower/upper range conjunction and possible-mask bit test
   through actual SSA definitions. For every successful edge, removes it and
   proves the atomic becomes unreachable. Independently checks that each
   failure successor cannot reach the atomic and returns false through the
   actual return phi/RCU cleanup. `scx_exit`, WARN and assertions are not exits
   merely because of their names.
6. Checks scheduler argument/debug bindings; the checked root CPU must be the
   zext used by both the possible-bit test and final atomic. Traverses the
   actual selected-mask SSA definition slice, including NUMA/global selection.
   The supported compiled layout distinguishes CPU field zero from SMT field
   one. Unresolved mask origins or aliases fail closed.
7. Inspects all intervening effects. In this scope there are only recognized
   jump-label branches, SMT-field accesses and LLVM debug/assume intrinsics.
   An added opaque call or unsupported store/assembly prevents the proof.

CFG traversal shares a deterministic global work budget. Structural paths
overapproximate feasible execution: no test outcome or assumed branch
feasibility selects a path. The count of 105 prefixes is neither an experimental
sample size nor a kernel coverage metric. Unexpected shapes yield UNKNOWN;
there is no attempt to build a general LLVM alias/CFG engine.

## Provenance and trust boundary

Reference: full kernel commit `8cd9520d35a6c38db6567e97dd93b1f11f185dc6`.
The original manifest bytes must match the published manifest identity and its
repository reference (allowing Git's Windows text checkout conversion only for
that reference). Both IR files and `.config` must match their manifest SHA-256.
Four source-policy files are checked against exact pinned source SHA-256 and
the IR's DIFile MD5 records. Compiler metadata/configuration are also checked.

Supported input identities:

| Input | SHA-256 |
|---|---|
| build_policy.ll | b459386730dcc4fe370dc577b8ba0bd607d8a810ff66b32a745f26450ac6ba6f |
| core.ll | 414f274a03fadabca98d47a3516934c2abfdd7a7922c9ae720adce92d6bd06ab |
| .config | eff72ca65cb9d386713c2a4fc5a3b16e764c1f2fcf96593cec17269f126ceae4 |

This profile is clang 18.1.3, x86-64, NR_CPUS=64, SMT/NUMA/JUMP_LABEL enabled.
It intentionally rejects other builds until their lowering is reviewed.
It does not hardcode a positive result: branches, edge cuts, SSA and effects
are recomputed on each accepted input. Raw IR/config are not committed.

The producer association remains Haytam's original-build attestation plus
published byte identities, **not cryptographic producer authentication or an
independent rebuild**. A hash identifies data; it cannot confer trust. No
`ANALYSIS`, completeness or exclusion flag is accepted. JSON reports cannot be
loaded as credentials. The C6 adapter accepts only an unmodified result issued
in the current Python process and checks graph/catalog identities again.

## Applicability and the pending catalog split

The root must be in the rule's `applies_to`. Actual CFG/debug locations establish
root → `evaluated_at` → access reachability for each same-site obligation.
This is applicability metadata, distinct from universal successful checking.
Optional `paths` entries do not prove applicability or exclusion.

Both target checks are independently established. The older unsplit catalog also has
`select_cpu_prev` at the same helper access. Its evaluation is not in the
supported physical prefix, but unexpanded pre-check calls prevent a closed
reachability exclusion. It therefore remains UNKNOWN and its requirement is
retained in C6. Absence from inline ancestry alone does not exclude it. The
producer can exclude an absent evaluation only in a closed, call-free prefix.

Catalog follow-up #94 separates `I3.idle.cpu_arg` / `I3.idle.prev_cpu` with exact
root applicability. Both this split and an explicit old-unsplit fixture are
tested; the target predicates/sites are unchanged. New or unsupported matching
obligations cannot silently disappear. Explicit catalog `captures` require a
separate snapshot-binding proof and are unsupported here. The graph's root
source file must also match the physical IR instance.

## C6 and C1

`idle_enforcement.integrate(result, catalog, graph)` is optional and depends on
#77; it does not copy or modify that PR. It binds all applicable/uncertain
same-site requirements, retains both target conjuncts and supplies two explicit
GUARD/ESTABLISHED observations with the IR witnesses.

Those observations retain `UNVERIFIED` C6 producer assurance pending independent
review/admission. The adapter never assigns `ANALYSIS` or asserts complete
feasible-path coverage. C6's aggregate classification also requires the static
phase to be resolved for each conjunct/path. This producer establishes no
verifier/kfunc-set exclusions: permissions alone do not constrain the dynamic
CPU argument, and no reviewed static-mechanism inventory is supplied.

Consequently **aggregate enforcement remains UNKNOWN**. The useful positive
result is separately exported as `historical_check: established` and
`runtime_guard_protection: established_in_exact_IR`; it is not discarded or
represented as an observed kernel experiment. Static alternatives, foreign
applicability and producer admission are explicit remaining gates.

`checker_factory(result)` is an explicit C1 callable; callers may register it
under I3. Imports register nothing. Its flat shared-schema finding keeps
verdict/enforcement/static_or_runtime UNKNOWN and embeds the scoped positive
proof. No single access result becomes whole-family HOLDS or a D7 family score.

## Reproduction

Run from this checkout with the reviewed I3 catalog (unsplit or #94).
The received source directory contains the four files in `idle_ir.SOURCES`.

```sh
python -m checker.idle_ir \
  --build-dir /path/idle-guard-real-ir --source-dir /path/pinned-source \
  --catalog /path/I3.yaml --output idle-historical.json
# Invoke the merged C6 adapter, retaining aggregate UNKNOWN:
python -m checker.idle_ir \
  --build-dir /path/idle-guard-real-ir --source-dir /path/pinned-source \
  --catalog /path/I3.yaml --c6 --output idle-c6.json
```

Exit 3 retains the unresolved aggregate classification, even with a successful
historical proof. Malformed CLI files/arguments or output collisions exit 2.
Malformed schema inputs report a concise JSON path without a traceback.
Missing/changed analysis inputs and unsupported policy/graph bindings are
explicitly UNKNOWN with reasons (exit 3). Output files are exclusive.

```sh
SCXA_IDLE_IR_BUILD=/path/idle-guard-real-ir \
SCXA_IDLE_SOURCE=/path/pinned-source SCXA_IDLE_CATALOG=/path/I3.yaml \
  python -m unittest checker.tests.test_idle_ir -v
python -m unittest discover -s checker/tests -v
python tools/validate_contracts.py
```

Actual-IR tests are labelled and skip without those local files. Mutations are
counterfactual negative controls, not new real-kernel extractions or executions.
CI's small graph tests are synthetic controls. There is no VM/build/replay or
D7 experiment, and no modification to #77/#78/#83/#84 or D-owned workflows.
