# Bounded I1 context predictions (Issue #37)

Stacked on C6 #77, reviewed head `629a339`. This adds a separate context path,
not a memory-access subject. It covers only `requires.contexts` in
`I1.dispatch_only.context` for the two registered
`scx_bpf_dsq_move_to_local` / `scx_bpf_dsq_move_to_local___v2` targets.
No field access, held lock, whole-I1 verdict, production analyzer registration,
or D7 coverage claim follows. The pinned reference is Linux v7.1 commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6` only.

## Implemented path

- `context_binary.extract_program(path, program)`: pyelftools reads an ELF64
  little-endian BPF program, instruction bytes, extern relocations, declarative
  struct_ops map relocations and the map variable's DWARF type/member. Extern
  DWARF prototypes are diagnostic extraction facts. No C source/header,
  expectation, outcome or verifier log is read.
- `decode_btf`: offline `bpftool -j btf dump file ... format raw` on a byte
  snapshot, for both the object and raw kernel BTF. BTF JSON alone is not trusted
  build evidence. This deliberately reuses a decoder rather than writing a
  general-purpose BTF binary parser. bpftool and pyelftools are trusted tooling.
- `predict_context`: binds the catalog facet, checks ELF/DWARF against BTF
  DATASEC/VAR/member identity, derives the kernel callback index/offset from
  kernel BTF, and interprets a small forward-only instruction subset to resolve
  the reachable weak kfunc call. Loads produce unknown values; supported extern
  calls clobber r0-r5. Unknown branches, cycles, unsupported opcodes/relocations,
  opaque calls and exhausted global instruction budget cannot produce a
  definite result. This is not general BPF verification or kernel CFG analysis.
- C2 supplies source-policy permissions with explicit enum comparisons.
  Membership completeness is internal to the two pinned targets. Registration
  (`kfunc_set`) and final callback filtering (`verifier`) are separate facts.
  The initial st_ops-unset filter pass is not the final permission decision.
- C6's `Classification` / `Mechanism` types are reused in a separate typed
  `ContextPrediction`. Existing memory `Subject`, `bind_catalog` and candidate
  `observe_context` are unchanged. No assurance/completeness flag is accepted.

`ProgramCall` identifies object/program/section/instruction/extern relocation;
`KernelTarget` retains resolved name/BTF ID/prototype/BTF digest;
`CallerContext` retains program type, SCX type ID, callback, kernel member
index/offset and sleepable section flag. `ContextSubject` binds these to the
rule/facet, full source pin, catalog digest and checked build provenance.
The negative case uses the **intended pre-load member binding**, not a
successful attachment. It is expected never to attach.
The sleepable field describes the program section, not KF_SLEEPABLE/KF_RCU
registration flags; those and other verifier obligations remain unassessed.

## Weak symbols and prototypes

Pinned libbpf.c:5720-5742 and 8677-8748 strip the **last** `X___Y` flavor before
lookup, then check the local/kernel FUNC_PROTO using relo_core.c:145-223.
Thus extern `...___v2` does not by itself select kernel `...___v2`:
it looks up the unflavored name. An incompatible weak prototype becomes unset,
allowing the v1 choice. A missing target remains unresolved because module
fallback is not implemented. Unknown compatibility is not treated as absence.
The old-consume fallback is unsupported for this catalog subject.

The compatibility subset follows libbpf, not strict C equivalence: ordinary
integer width/signedness do not cause incompatibility; arity and type kinds do.
Unsupported kinds stay UNKNOWN. Kernel member offsets are never copied from
object offsets, and object instruction coordinates are not verifier-log indices.

## Real extraction versus model and authenticated prediction

There are three distinct outputs:

1. **Real-object extraction:** retained D3 objects from Actions run
   [47509180880](https://github.com/scx-analyser/scx-analyzer/actions/runs/47509180880)
   independently yield:

   | Program | Map member / object offset | v2 / v1 / old call byte offsets |
   |---|---|---|
   | `t_enqueue` | `t_ops.enqueue` / 8 | 192 / 240 / 264 |
   | `t_dispatch` | `t_ops.dispatch` / 24 | 40 / 88 / 112 |

   DWARF declares two v2 arguments and one v1 argument in both objects. These
   are unresolved ELF calls, not resolved kernel IDs or permission results.
2. **Conditional model:** synthetic decoded BTF fixtures exercise dispatch
   ALLOWED and enqueue DENIED, weak alternatives and malformed/unsupported
   cases. Offline raw BTF may also produce `model_permission`. Neither a fixture
   nor an unauthenticated local BTF/config manifest grants a real `permission`:
   that remains UNKNOWN. Synthetic tests are not kernel experiments.
3. **Authenticated scoped prediction:** `acquire_ci_build` checks the GitHub
   run/artifact association, archive digest, exact reviewed workflow/producer
   sources, full pin, raw config/BTF and object/loader digests. Only this
   credential can admit the independently computed model result as the real
   scoped `permission` and STATIC context-gate classification. It never reads
   raw logs/outcomes. In particular, the harness's success/failure and the
   overall run conclusion are NOT decision inputs; raw collection must succeed.

Missing BTF or association yields explicit gaps and exit 3. Contradictory pins,
target identities or digests are errors (exit 2). A complete admitted scoped
prediction exits 0, including DENIED: that means the analyzer completed, not
that the program passed verification. ALLOWED means only this permission facet
permits the call. Other verifier checks and other programs remain unassessed.

## Missing evidence and D-owned collection

The inspected historical bundles contain no same-build raw kernel BTF or
authenticated capture manifest. No real permission has been predicted here.
Local bpftool is also unavailable in the Windows review environment; ELF/DWARF
steps run, BTF-dependent real steps stop explicitly. No new kernel/LLVM build,
VM execution or D3 experiment was performed for this implementation.

`context_build.collect` uses an **already built** x86-64 kernel, boots it once
with existing vng, and requires exact raw guest BTF and notes equality with
built vmlinux. It captures config, image/notes/BTF hashes, libbpf/loader hashes
and the actual compiled program-object hashes. It performs no compilation.
Local capture output is not authenticated merely by these hashes.

`checker/context-ci-workflow.yml` is an **inactive proposed producer template**,
not an installed workflow. It adds raw capture with `if: always()` to the
existing D3 job and retains the existing artifact upload. Othmane must review
and publish that exact workflow/collector combination in coordination with D.
The collector's real guest BTF/notes equality check is unit-tested with mocks
but has not been exercised on a running kernel here. Failure publishes no
successful manifest. A different workflow/producer revision fails closed until
reviewed; manual JSON or `trusted=true` cannot substitute for it.
The authenticated route trusts reviewed main and its build environment; it
accepts push/workflow_dispatch runs on main and checks main ancestry. Arbitrary
dispatch branches cannot grant producer trust, even with matching file hashes.
It is a trusted-builder boundary, not independent reproduction of kernel text.
Installed Python, gh, bpftool and reviewed producer code are part of that trust
boundary; this is not a sandbox against malicious Python extensions.
PR merge revisions need a separate reviewed association profile. Installing
the template retains D's normal build job; this implementation dispatches none.

No full kernel LLVM IR, CPUperf locks/CFG, unrelated object aliases, or
B8/guest configuration equality is required. B8 is only a C1 root envelope.
After the template has published a bundle, use the **exact objects in that
bundle**, not silently recompiled substitutes. The original harness compiles
before running; follow the compile/freeze/guest-only sequence in the prepared
execution checklist for a new prospective experiment. The published familiar
pair is development/regression material, not a blind performance holdout.

## Commands

```sh
python -m pip install -r checker/requirements.txt
# Install bpftool through the prepared Linux environment, not a custom decoder.

# Raw extraction now; exit 3 without kernel evidence (report is still written).
python -m checker.context_subject --object /path/case-a.bpf.o \
  --program t_enqueue --root scx_bpf_dsq_move_to_local --output enqueue-extraction.json

# After D publishes the reviewed capture artifact:
python -m checker.context_subject --object /path/case-a.bpf.o \
  --program t_enqueue --root scx_bpf_dsq_move_to_local \
  --ci-run RUN_ID --ci-artifact ARTIFACT_ID --output enqueue-prediction.json
python -m checker.context_subject --object /path/case-b.bpf.o \
  --program t_dispatch --root scx_bpf_dsq_move_to_local \
  --ci-run RUN_ID --ci-artifact ARTIFACT_ID --output dispatch-prediction.json
sha256sum /path/case-{a,b}.bpf.o *-prediction.json

python -m unittest checker.tests.test_context_subject checker.tests.test_context_build -v
SCXA_CONTEXT_OBJECTS=/path/to/neutral-D3-objects \
  python -m unittest checker.tests.test_context_real_objects -v
```

Output files are created exclusively: an existing frozen prediction is never
overwritten. Freeze inputs/predictions before the new pair execution; use raw
verifier logs only afterward to validate the intended rejection and the
accepted control. A legacy-only reason substring may not match a versioned
target; preserve that discrepancy for D rather than changing the prediction.

## C1 and downstream scope

`checker_factory((prediction, ...))` returns C1's unchanged
`check(graph, catalog) -> list[Finding]`. A caller explicitly registers it with
`register('I1', callback)`; importing modules registers nothing. If composing
with #83, use one explicitly configured I1 dispatcher; duplicate registrations
still fail. Graph pins/root identities and the prediction's catalog digest are
checked. No graph events are used as calling-context proof.
Multiple program subjects for the same root are retained as separate evidence
entries in one neutral root/family row, avoiding duplicate D7 family join keys.

The explicit context report contains scoped permission/classification.
The schema-compatible finding stores it in evidence while keeping flat
`verdict`, `static_or_runtime` and `enforcement` UNKNOWN. Until C7/D supports a
rule/facet/program/callback join, no family HOLDS/VIOLATED or D7 enforcement
score may be inferred. Do not tune this output to A7. This PR does not complete
C6/C7/D7 or establish a graded shared-state memory invariant.
