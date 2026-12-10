# Bounded I1 context predictions (Issue #37)

Stacked on C6 #77 at `629a339`. This separate context subject covers only
`I1.dispatch_only.context / requires.contexts`, for the two registered
`scx_bpf_dsq_move_to_local` / `scx_bpf_dsq_move_to_local___v2` targets.
It creates no memory access, held-lock fact, whole-I1 verdict or D7 score.
Reference: Linux v7.1 `8cd9520d35a6c38db6567e97dd93b1f11f185dc6` only.

## Binary and source-policy analysis

- `context_binary.extract_program`: pyelftools derives program instructions,
  extern and struct_ops relocations, map identity and DWARF member/prototypes
  from ELF64 little-endian BPF bytes. No source expectation or verifier log is
  read. Missing pyelftools gives an actionable dependency error; pure model
  modules remain importable.
- `decode_btf`: bpftool decodes a byte snapshot of the object/raw kernel BTF.
  Its output is bound to those bytes. This reuses a decoder, not a new general
  binary parser. Installed Python, gh, bpftool and pyelftools are trusted tools.
- `_caller` cross-checks ELF/DWARF with object BTF DATASEC/VAR/member and the
  kernel callback prototype/index/offset. Only the supported STRUCT_OPS section
  profile is admitted, including through programmatic APIs. The rejected
  program uses an independently derived intended pre-load member; it need not
  attach successfully to make this context prediction.
- The bounded forward interpreter resolves reachable weak extern calls using
  pinned libbpf flavor/prototype semantics. Unknown branches, aliases, opaque
  calls, cycles, unsupported opcodes/relocations and exhausted budgets remain
  UNKNOWN. It is not whole-program BPF verification.
- C2 supplies source-policy permissions. Registration availability (`kfunc_set`)
  and final callback filtering (`verifier`) are distinct. The st_ops-unset
  initial verifier pass is not the final callback decision. Sleepable sections,
  KF_RCU and other verifier obligations remain separate/unassessed here.

`ProgramCall`, `KernelTarget`, `CallerContext` and `ContextSubject` retain the
program/instruction/relocation, resolved BTF target, program type/member, rule,
facet, source pin and provenance. C6 memory subjects and adapters are unchanged.
Imports register no plugin and no assurance/completeness flag is accepted.

## Resolution semantics

Pinned libbpf.c:5720-5742 and 8677-8748 strip the **last** `X___Y` flavor,
then use prototype compatibility from relo_core.c:145-223. An extern spelled
`...___v2` therefore looks up the unflavored kernel name; its two-argument
prototype can be incompatible with that one-argument function. If weak, it
remains unset and the v1 branch can be selected. `...___v2___compat` is the
spelling that preserves `...___v2` as the essential name. Unknown compatibility
never becomes absence. Module lookup and old-consume fallback are unsupported.

Ordinary integer width/signedness are not strict C-type comparisons in this
libbpf subset; arity and type kinds matter. Unsupported kinds remain UNKNOWN.
No BTF ID or selected kernel target is inferred from the C wrapper name.
Resolve from actual instructions/relocations and matching BTF **before** choosing
the catalog root. A contradictory `--root ...___v2` remains an error (exit 2),
now naming the actual resolved target; it must not silently rebind the request.

## D-owned build artifact contract

[D capture #89](https://github.com/scx-analyser/scx-analyzer/pull/89) owns
`.github/workflows/validation-vm.yml` and `validation/vm/capture.py`.
C consumes its separate `kernel-build` ZIP, format `scxa-kernel-build-v1`:

```text
manifest.json
bzImage
kernel.btf             # raw vmlinux .BTF
notes                  # raw vmlinux .notes
config
System.map
loader
libbpf.a
objects/*.bpf.o
```

The manifest carries kernel version/full commit/release, checked-out repository
commit, run ID, image name, toolchain identities and a SHA-256/size record for
every payload. C validates the format, inventory, canonical paths, duplicate
keys/members, member types, bounded sizes, all file hashes/sizes, required
x86-64 SCX/BPF/BTF configuration and the pinned in-tree libbpf 1.8 profile.
No archive paths are extracted by the consumer. Unknown/malformed evidence
fails closed. Matching hashes alone grant no producer trust.

`inspect_archive(bytes) -> BuildArtifact` supplies validated **untrusted** files
for offline/PR analysis. It cannot be passed as a `KernelBuild` credential.

`acquire_ci_build(run_id, artifact_id) -> KernelBuild` independently queries
authenticated github.com Actions metadata and requires:

1. The expected repository and head repository, completed push/workflow_dispatch
   on main, the expected workflow path and a matching Actions workflow ID/path.
2. The artifact's ID/name, repository IDs, run ID, head SHA/branch, expiry and
   creation time consistent with the current run attempt.
3. Exact run revision within a captured trusted-main ancestry snapshot; kernel
   pin files read at that revision agree with C2's source boundary.
4. The downloaded ZIP matches the Actions API SHA-256, its manifest repository
   commit/run ID match the authenticated run, and every required file passes
   the same bundle checks.
5. Actual kernel BTF decoding. Each prediction re-extracts the archived ELF and
   re-decodes object BTF; supplied digest fields cannot replace these checks.

There is **no workflow/harness byte-for-byte comparison, job/step-name check,
outcome/log parsing or overall run-conclusion requirement**. A completed failed
run may supply a complete build artifact; missing/partial capture cannot.
Future main workflow/harness changes do not require a C-side source copy.
The obsolete C capture collector and inactive workflow template are removed.
C neither compiles a kernel nor invokes vng.

This is a trusted-main builder boundary, not independent reproduction of its
source-to-binary/link process. A PR artifact is **never** a trusted-main
credential. Merging #89 does not retroactively authenticate its PR capture;
a subsequent main push/dispatch capture is needed for production predictions.

## Build identity is separate from replay identity

The artifact binds an intended image/BTF/config/object/loader/library build.
`BuildProvenance.runtime_kernel_verification` is `not_performed`: C does not
claim that a replay has booted that image, or that guest BTF/notes/config and
the attached translated program match it. D owns the future replay and attached
program-dump protocols. No fresh execution is performed by these APIs.

Authenticated build permission is a scoped prediction for that build and
intended callback, not observed whole-program acceptance or attachment. The
positive experiment must later attach successfully; a rejection must later be
checked against its intended reason. Raw observations are comparison-only and
must follow frozen predictions. No full LLVM IR, CPUperf CFG/locks or B8/guest
configuration equality is needed for this calling-context facet.

## Actual first capture and conditional results

The first artifact is from PR #89, run **47694857135**, artifact **16007183088**.
Its API/ZIP SHA-256 is
`f169ceb8da43843b8dde603de8ba91a3dfa8f5187dacc4a19d3ba7b98f4c81d5`.
All 51 payload hashes/sizes validate. The manifest identifies PR checkout merge
`1a0166d14760bfa97a6118e32bc639309d583de2`, whose parents are the run's main
base and PR head. It is not a trusted-main run.

Using the actual compiled objects and raw BTF, with an official bpftool 7.8.1
offline decoder, independent resolution selects **scx_bpf_dsq_move_to_local**,
BTF ID **109858**, prototype **54639**, for both programs. The ID is derived,
not the historical 109854. The resolved struct_ops members come from binary data:

| Program | Member / kernel offset | Conditional C2 permission | Authenticated permission |
|---|---|---|---|
| t_enqueue | enqueue / 8 | DENIED | UNKNOWN |
| t_dispatch | dispatch / 24 | ALLOWED | UNKNOWN |

The actual-object SHA-256 values are respectively
`c6bcdf58e623415a46990528f248aaa6210c7c0480cc5f9a6d047f594e95cdc9` and
`33a089d833718f808d81279c29c456a0af82322c6c7722c88235c344bbb68151`.
Raw kernel BTF SHA-256:
`478357e14bf279412df3cdd191629e97ce697d20b7d282618190256c7efaa87c`.
The original extern call offsets remain 192/240/264 (enqueue) and 40/88/112
(dispatch). These were measured; the consumer does not require historical IDs
or object hashes. No D3 outcome, verifier log, attachment or replay determined
these predictions. The trusted-main API independently rejects this PR run.

## Commands and tests

```sh
python -m pip install -r checker/requirements.txt
# Supply the exact archived object, selected by its manifest record.
# Conditional PR/offline mode: validates the bundle, never grants trust (exit 3).
python -m checker.context_subject --object program-a.bpf.o --program t_enqueue \
  --root scx_bpf_dsq_move_to_local --kernel-artifact kernel-build.zip \
  --output enqueue-conditional.json

# Future trusted-main capture: installed bpftool required; no custom decoder.
python -m checker.context_subject --object program-a.bpf.o --program t_enqueue \
  --root scx_bpf_dsq_move_to_local --ci-run MAIN_RUN_ID --ci-artifact ARTIFACT_ID \
  --output enqueue-prediction.json

python -m unittest checker.tests.test_context_subject checker.tests.test_context_build -v
SCXA_CONTEXT_ARTIFACT=/path/kernel-build.zip \
  python -m unittest checker.tests.test_context_real_objects -v
python -m unittest discover -s checker/tests -v
```

`--kernel-btf` remains conditional-only. A custom offline `--bpftool` path may
be used for decoding but cannot supply production credentials. Artifact-backed
real-object tests use hashes from the supplied manifest, not pinned historical
values; the separate retained-object option remains `SCXA_CONTEXT_OBJECTS`.
Without artifacts those tests explicitly skip. CI installs requirements and
pins pyelftools 0.32 in the minimum-dependency job.

Output files are created exclusively. Exit 3 means UNKNOWN/untrusted or missing
evidence; exit 2 means contradictory/malformed inputs. Exit 0 requires an
authenticated completed scoped prediction, including DENIED. Freeze before
prospective execution and never overwrite to match observed outcomes. The
familiar pair is development material, not a blind performance holdout.

## C1/C6 and downstream scope

`checker_factory((prediction, ...))` returns C1's existing
`check(graph, catalog) -> list[Finding]`; callers register it explicitly. C1 is
only the pinned root envelope, not binary calling-context evidence. Catalog
digests are checked and multiple programs remain separate evidence entries in
one neutral root/family row. `checker.execute` composes context and CPUperf within
one explicit I1 dispatcher; duplicate registration still fails. The standalone
context module does not import or invoke the access bridge.

Explicit reports keep the scoped permission/classification. Flat findings keep
verdict, static_or_runtime and enforcement UNKNOWN, including when an admitted
context prediction is STATIC. C7/D needs a rule/facet/program/callback join;
one context result cannot become a whole-family score or memory protection
claim. This does not complete C6/C7/D7 or a graded shared-state invariant.

## Target selection and manifest evolution

`select_context_call(program, object_btf, kernel_btf, budget=4096)` is the public
bounded weak-extern selector. It returns the selected instruction byte offset
and resolved target (or None), all resolution records, and gaps. It resolves a
target before catalog-root selection; it does not authenticate BTF or predict
permission by itself. The existing internal interpreter and libbpf semantics are
unchanged. Unsupported choices stay unresolved; contradictory inputs still fail.

D owns `scxa-kernel-build-v1`. Its nine top-level fields and exact hashed/sized
payload inventory remain strict. Additional inventoried source files (as in #92)
do not grant trust or imply that C analyzes their contents. A format change needs
an explicit version and coordinated D/C consumer review; unknown versions/fields
fail closed. A new libbpf or kernel-release profile also needs source-semantics
review before support is added, even if the manifest syntax is unchanged.
Never relax repository/workflow/run/artifact association, main ancestry, archive
digest, pin/configuration or per-file checks to admit a future producer.

This contract is coordinated on #92; neither workflow bytes nor local harness
copies are pinned by C. Matching hashes identify data, not an authenticated
producer or a runtime-verified booted kernel. GitHub metadata JSON is decoded as
UTF-8 independently of the host locale; admission semantics are unchanged.
