# 3. Invariant checking and enforcement classification

Epic C consumes the catalog of Chapter 1 and the call graph of Chapter 2. Its job is to connect a specific
scheduler-state access to its required conditions, propagate evidence through the kfunc's callees, and describe
which enforcement mechanisms are established. A calling-context permission is a supporting fact, not proof of
a shared-state invariant. Conversely, an unproved condition is not automatically a Linux violation.

All source-backed policies below are scoped to Linux v7.1, full commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. We do not assume that they transfer to another kernel or configuration.
`ext.c` means `kernel/sched/ext.c`. This chapter is a **draft with a reproduction snapshot of December 10, 2026**;
implementation status and prospective experimental results are deliberately separate. It follows the catalog
chapter proposed in [#82](https://github.com/scx-analyser/scx-analyzer/pull/82) and the existing
[extractor chapter](02-extractor.md); it describes the consumer algorithms rather than restating those producers.

## 3.1 Architecture and implementation status

```
catalog obligations + extracted graph
              │
              ▼
   C1 contract-checked evaluation engine
              │ explicitly installed checker
              ├── C2: callback/program-type/group facts
              ├── C3: object-specific locksets
              ├── C4: guard predicates and control flow
              └── C5: task/DSQ ownership and state transitions
                         │ scoped evidence, including gaps
                         ▼
              C6 enforcement classification
                         │ loss-aware output adapter
                         ▼
              findings JSON → C7 / Epic D comparison
```

The diagram describes interfaces, not an assertion that every arrow has an automatic production evidence
producer. In particular, the published graph does not supply the complete CFG, object aliases or ownership
outcomes required by all the analyses.

| Component | Implementation | Status in the pinned main snapshot |
|---|---|---|
| C1 | `checker/runner.py`, `checkers/__init__.py`, `__main__.py` | merged; schema-checked engine and CLI |
| C2 | `checker/context.py` | merged; source-backed facts for 37 callbacks |
| C3 | `checker/lock_policy.py`, `lockset.py` | merged; interprocedural model |
| C4 | `checker/guards.py` | merged; bounded guard/control-flow model |
| C5 | `checker/state_policy.py`, `state_transitions.py` | merged #78, `813a35b`; no admitted real path |
| C6 | `checker/enforcement.py`, `enforcement_inputs.py` | merged #77, `629a339`; scoped classification |
| Real-access bridge | `checker/access_bridge.py` | merged #83, `5572c75`; CPUperf remains UNKNOWN |
| Binary context subject | `context_binary.py`, `context_subject.py`, `context_build.py` | merged #84, `3fe1f9cf`; explicit build admission |
| Historical IR producer | `idle_ir.py`, `idle_enforcement.py` | merged #90, `29165795`; historical checks distinct from aggregate UNKNOWN |
| Scoped dispatcher | `execute.py` | merged #91/#93, `fa32339b` / `103b1d76`; one dispatcher per family |

**C1.** The public contract remains `check(callgraph: dict, catalog: dict) -> list[Finding]`. The runner validates
the input schemas, version agreement, root existence, checker identity and the actual output envelope. Catalog
semantic validation, such as source/path endpoint consistency, is performed separately by
`tools/validate_contracts.py`; a valid schema does not establish a kernel fact.

The plugin registry has one explicitly registered callable per invariant family and rejects duplicate
registrations. Imports do not install C3–C6 semantic policies. The normal CLI's empty registry therefore yields
an empty findings list with a notice, not a successful safety assessment. The scoped adapters are opt-in.

**Completion criteria.** [Epic C #13](https://github.com/scx-analyser/scx-analyzer/issues/13) requires I1–I3
checkers to run on the full graph and emit per-kfunc HOLDS / VIOLATED / UNKNOWN findings with evidence and
enforcement classes. That end-to-end criterion is **not yet met**: the merged components are analysis
foundations with bounded real-input slices. Engines and bridges are merged, but admitted real I2 paths
and complete family-wide evaluation remain missing. Schema-valid output and the 37-callback inventory do not satisfy that full-graph criterion by themselves.
[C7 #38](https://github.com/scx-analyser/scx-analyzer/issues/38) additionally requires a precision pass against
Epic D's comparison. This chapter supplies its requested `03-tool.md` documentation; the comparison and
measured false-positive/false-negative work remain pending. Neither issue is considered complete here.

The original epic groups WARN and lockdep under runtime checks. The reviewed catalog and classifier make
a finer distinction: record those diagnostics, but do not count them as production prevention of an access.
This preserves the observed mechanism without confusing when it runs with what it enforces.

## 3.2 Evidence contracts and UNKNOWN

Every analysis separates three inputs:

* **Obligation:** which root, function, field, operation, object and source site requires which condition.
* **Observed or modeled fact:** what the available producer establishes about that condition on a path.
* **Coverage:** which paths, conjuncts, configurations and mechanism alternatives have actually been assessed.

A catalog's `source_verified` status means its references were reviewed. It does not authenticate an extractor
run or establish that a particular program satisfies the obligation. Likewise, callback-entry locks are not
automatically access-site requirements. The catalog's `when`, captures and object instances must survive
translation; an unresolved applicability condition remains UNKNOWN.

The analyses retain the full kernel commit, source locations, root/call path and relevant graph fingerprint.
Configuration and build identity are additionally necessary for build-specific claims. A digest identifies
bytes; it does not authenticate their producer. C6's typed Python interface trusts an independently reviewed
producer. Assigning an assurance enum or setting a completeness flag is not independent evidence.

UNKNOWN has several concrete causes: unsupported control flow, absent events, an opaque callee, unresolved
aliasing, a budget cut, an unverified model premise or missing build provenance. These causes are retained in
the evidence. Hard contradictions such as a wrong kernel pin, wrong field or an event rebound to another
source line are rejected rather than silently accepted as the requested subject.

The output also distinguishes **conditional model conclusions** from **exported kernel findings**. A synthetic
path can have a protected access or an illegal state transition under its explicit premises. That is useful
for testing transfer functions, but neither result is a verified Linux execution. Current C3–C5 adapters retain
these details while exporting UNKNOWN. C6 keeps the invariant verdict UNKNOWN even when a sufficiently
supported scoped enforcement class can be represented. A single access never becomes a whole-family verdict.

## 3.3 Calling context, locksets and guards

### C2: calling-context facts

`context.py` models the 37 callback declarations of the pinned `sched_ext_ops`, including recognized callbacks
without a row in `scx_kf_allow_flags[]`. It separates callback permissions, BPF program-type registrations,
BTF flags and entry-lock facts. A recognized callback with no allow-table bits is different from an
unrecognized callback.

Permissions come from the registered BTF sets and `scx_kfunc_context_filter()`; callback bits are in
`scx_kf_allow_flags[]` (ext.c:9828–9850), with registrations at 9936–9951 and ext_idle.c:1515–1519. These are
version-specific source facts, not the older `scx_kf_allowed()` runtime-mask model. Multi-set membership is
alternative permission, not an AND of all sets or a Cartesian product of unrelated callback/program pairs:

```
permission(target memberships, caller):
    check source pin and caller/program context
    query registration and filtering for each membership
    if an applicable alternative is ALLOWED: return ALLOWED
    if membership inventory is complete and all alternatives are DENIED: return DENIED
    return UNKNOWN
```

The special ANY, IDLE and UNLOCKED groups retain their actual registration/filtering rules. KF_RCU or
KF_SLEEPABLE does not imply a held spinlock. Lock facts record object identity, mode, configuration conditions,
source references and verification status. For example, a callback's rq and a target task's rq cannot be
substituted without an alias proof. A source-backed entry precondition is not a runtime observation, and a
lockdep assertion is not an acquisition. Unknown lock facts are never treated as definitely absent.

### C3: lockset propagation

C3 uses an immutable mapping from explicit `LockIdentity` values to
`{KNOWN_HELD, KNOWN_NOT_HELD, UNKNOWN}`. Missing entries are UNKNOWN. A protection policy is separate from
the engine and binds a function, field and access kind to a required lock identity. Multiple applicable
requirements are conjunctive. Atomic and ordinary-write policies are distinct.

| Ordered event | Abstract effect |
|---|---|
| unconditional successful lock | mark that specific lock held |
| unlock | mark that lock not held |
| assert_held / assert_not_held | assess a precondition; never change ownership as an acquisition/release would |
| write / atomic | assess only the explicit policy for that access kind and object binding |
| confirmed direct call | pass entry state to the callee, then propagate its conservative exit state |
| opaque/indirect call, unsupported conditional operation | invalidate relevant certainty and record a gap |

Sequencing uses call events, not `node.writes` or the unordered callee list. Call events and edges are indexed
per function visit to avoid repeated metadata scans. Analysis remains context-sensitive to the entry lockset;
there is no universal callee lockset reused across callers. Recursion, depth and a deterministic global work
budget bound the traversal. Budget exhaustion yields UNKNOWN rather than a partially explored proof.

Reviewed control annotations distinguish nonterminating diagnostics from returning branches. A WARN with
verified fallthrough does not erase an otherwise justified lock fact; an unannotated diagnostic does not get
this treatment automatically. For an immediate-return guard, the engine records the returning state separately
and analyzes the continuation. Function exits join **per lock**:

```
visit(function, entry):
    state = copy(entry); exits = []
    interpret ordered events, recursing only through confirmed calls
    for each reviewed immediate-return branch:
        exits += conservative_cleanup(branch_state)
        continue with the independent fallthrough state
    exits += conservative_cleanup(final_state)
    return join_per_lock(exits)  # unanimous HELD/NOT_HELD, otherwise UNKNOWN
```

This preserves a caller-held lock when every feasible callee exit preserves it. Conversely, a lock acquired
inside the callee is not allowed to escape as HELD merely because the stream lacks an unlock: kernel
`guard()`/`scoped_guard()` cleanup may release it. Unresolved cleanup or handoff leaves the affected exit fact
UNKNOWN. Entry facts and different rq/DSQ identities remain separate throughout.

An access is PROTECTED only when every required lock is definitely held under the model. A definitely missing
lock can be UNPROTECTED under a complete model; missing evidence alone cannot establish that counterexample.
The findings adapter exports UNKNOWN and does not invent enforcement from those model labels.

### C4: predicate propagation

C4 represents a predicate with explicit argument/object identities and a three-valued fact
`{TRUE, FALSE, UNKNOWN}`. `GuardSemantics`, `ControlEdge`, function models and preservation evidence are separate
from the extracted events. A textual condition or increasing source line is insufficient to establish dominance.

For a verified `if (!valid(cpu)) return`, the continuing branch establishes validity with the correct polarity.
The returning branch does not continue to the write. At joins, only unanimous facts survive. Writes and calls
invalidate predicates unless their effects and any required stability are justified. A `scx_error()` or WARN
name does not imply termination. Missing policy functions are rejected, and configured obligations that are
not reached or assessed receive explicit UNKNOWN coverage rather than disappearing.

```
transfer_guard(state, reviewed_branch):
    split according to the predicate's verified polarity
    evaluate feasible successors with separate states
    keep only facts that agree at a join
    before an access, require its exact predicate/object binding
    if CFG, preservation or reachability is unresolved: record UNKNOWN
```

A narrow `DominanceEvidence` model can establish a local guard/access relationship while retaining global
gaps. The source demo projects `scx_bpf_kick_cpu -> scx_kick_cpu`, including the CPU-validity return at
8886–8887 and the atomic `this_rq->scx.cpus_to_kick` write at 8921. Its CFG edges, argument bindings and
preservation/stability assumptions are hand-reviewed inputs; the functions remain nonlinear. The target CPU
and calling rq are distinct objects. This demonstrates the algorithm on one source relation, not automatic
certified extraction or kernel-wide I3 enforcement. Its exported findings remain UNKNOWN.

## 3.4 C5: ownership and state transitions

C5 separates the source policy in `state_policy.py` from traversal of explicit paths in `state_transitions.py`.
The model keeps task, rq, DSQ and CPU identities distinct, uses C3's lock types where suitable, and reports
`valid_under_model`, `invalid_under_model`, `source_recovery_not_normal_transition`, or `unknown` per operation.

**ops_state.** `OpsWord` separates the low two state bits from the unshifted QSEQ and records word width.
Set, release-store, acquire-read and compare/exchange have different semantics. A CAS attempt grants no claim;
success and failure need separate evidenced outcomes. `finish_dispatch:2724–2725` requires the buffered QSEQ
snapshot, whereas `ops_dequeue:2109–2110` uses its own rq/custody/read preconditions, not that dispatch snapshot.
Release/acquire synchronization is established in the model only with an explicit matching read-from relation.
The engine does not implement LKMM or infer a concurrent execution from source ordering.

```
apply_transition(task, operation):
    match exact function/site/primitive and known full word
    check task/rq identity, ownership and applicable QSEQ rule
    if cmpxchg:
        require explicit outcome and expected/actual-word evidence
        failure grants no ownership; success applies the matching policy edge
    if any premise is unresolved: return UNKNOWN
    update only this task's modeled state and handoff evidence
```

The normal policy includes NONE → QUEUEING, QUEUEING → QUEUED, dispatch/dequeue claims, and release to NONE.
It also includes the legal NONE → NONE releases at `dispatch_enqueue:1643` and `dispatch_to_local_dsq:2622`.
The first can follow direct dispatch from `select_cpu`, which bypasses the QUEUEING store. Deferred-local
dispatch can reach the second before switching rq locks. Both require the separately modeled path/object
premises and exact task-rq protection; they are not permission for arbitrary self-stores. WARN-and-reset
recovery is kept separate from normal state-machine edges.

**DSQ membership and handoff.** Linkage nodes, priority-tree membership, `p->scx.dsq` and counts are separate
facts. A temporary unlink with a retained source-DSQ pointer can be legal; requiring NULL in every relink
would reject real source behavior. Local rq locks and nonlocal DSQ locks are not interchangeable. Buffered
insertion, later dispatch claim, `holding_cpu` publication, rq-lock switch and ownership recheck are separate
steps. A release is not collapsed into a completed ownership transfer.

The per-rq `ddsp_deferred_locals` staging list is not a DSQ. General staging-list link/unlink analysis remains
unsupported instead of being mislabeled as DSQ membership. Catalog bindings preserve notes and exact sites
but do not interpret a “no direct-call path” note as permission to skip an indirectly reachable obligation.
Indirect scheduler-hook reachability remains unproved unless separately modeled. The C5 export is always
UNKNOWN; current B8 events do not supply its complete path/outcome/ownership evidence.

## 3.5 C6: classifying enforcement without copying expectations

C6 has three separate typed concepts: the catalog `Expectation`, scoped `Observation`s, and a `Result`.
An access `Subject` binds one root/rule/site/object and all applicable requirement conjuncts. Observations
add exact path, mechanism, semantic basis and provenance. Coverage binds the same subject and records whether
paths, requirements and relevant alternatives were exhausted.

For every requirement on every feasible access-reaching path, the classifier evaluates static and runtime
phases separately:

```
phase(requirement, path, alternatives):
    if an applicable mechanism has independently established positive evidence: ESTABLISHED
    else if every alternative is exhaustively excluded with reviewed coverage: EXCLUDED
    else: UNKNOWN

classify(subject):
    reject contradictory pins, sites, objects or subject/path bindings
    evaluate both phases for every requirement × path
    if coverage/gaps/assurance or any required phase remains unresolved: UNKNOWN
    if all alternatives are excluded everywhere: NONE
    if only some requirement/path cells are protected: UNKNOWN
    otherwise: STATIC, RUNTIME or BOTH according to established contributors
```

BOTH can describe different phases protecting different conjuncts; it does not mean that each phase
independently proves every conjunct. Mechanisms are compared as sets, not by display order.

| Mechanism | Evidence needed for a preventive classification |
|---|---|
| kfunc_set / verifier | applicable registration and actual caller-context/filter evidence |
| lock | the required lock instance, state and mode at the access |
| guard | exact predicate, polarity, dominance and stability |
| atomic | required ordering/transition semantics, not atomic syntax alone |
| scx_error | failure behavior that prevents this protected access |
| warn / lockdep | detection only; not preventive evidence by themselves |

The distinction is observable in v7.1: `scx_error` at 1564 or 1589 reports FIFO/PRIQ mixing but does not stop
the current mutation. The separate builtin-DSQ branch at 1541–1552 changes flags and avoids a PRIQ insertion.
Neither a common function name nor rule-wide enforcement metadata is enough to interchange these cases.
Likewise, a context permission cannot discharge a field lock and atomic syntax cannot discharge an unrelated
predicate. Empty observations are UNKNOWN, never proof of NONE.

Chapter 1 also describes `scx_error` at rule level, where ejecting a faulty scheduler can count as runtime
enforcement even though the current access proceeds. C6's access subject asks the narrower prevention question.
C7 must align those scopes before treating a label difference as a false positive or false negative; the
mechanism's name alone does not resolve it.

General model adapters do not automatically certify ANALYSIS evidence. The memory-subject interface is a
trusted Python-producer boundary, not a proof checker or an authentication system. The bounded historical
IR producer adds real witnesses while aggregate producer admission and static alternatives remain unresolved.
Synthetic positive classifications exercise combination logic only; manual annotations do not acquire
real-analysis assurance through flags.

## 3.6 Published inputs and what a clean clone actually executes

The reproduction snapshot is main `064a16e8b1714a1b065084c09715b55741e67e66`,
after the I2 follow-up #74. The kernel pin is v7.1,
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. C1–C6, the access/context bridges,
bounded historical producer and explicit dispatcher are merged. This does not
establish complete real paths or whole-family verdicts for all three invariants.

The published reference graph has 825 events / 187 guards, canonical SHA-256
`577411fc93a876a14cbc09d1eacbdf214ee4a8ff2dca21520eac48339546ac56`.
The combined I1/I2/I3 catalog digest is
`d261e9d27c48f82899fc9d8ef5ef131b4bc26942975dff5872697165cfa749aa`.
Canonical digests describe parsed data; file SHA-256 separately identifies bytes.
Neither authenticates a producer by itself.

A fresh clone, fresh Python environment and only the documented requirements
can validate contracts, inspect C2's source table, render the committed graph,
run synthetic/hand-annotated demonstrations and execute the bundled CPUperf
access bridge. They do not contain the raw IR or authenticated kernel-build
payloads needed for the other real-input scopes.

The new artifact-free audit executed:

```sh
python -m checker.execute --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml --catalog catalog/invariants/I2.yaml \
  --catalog catalog/invariants/I3.yaml --output .dist/scoped-clean.json
```

It returned exit 3, invoked **I1.access_bridge once**, and emitted **one UNKNOWN
finding** for CPUperf. It did not execute binary context analysis or historical
idle analysis. The 6,667 routing rows comprise 5,974 outside rule, 515 unresolved
applicability, 177 unsupported and one analyzed/unresolved scope. These counts
are not proof coverage. C5 has zero admitted real paths.

The default `python -m checker check` remains a separate framework CLI: exit 0,
zero installed semantic plugins, empty findings and a no-safety-claim notice.
M1 similarly remains preflight: six flat UNKNOWN findings, three root coverage
entries and `analysis_performed: false`; it is not semantic execution.

## 3.7 Versioned real-input records: keep code, data and builds separate

Existing records were preserved rather than relabeled as newly executed results:

| Record | Analyzer code | Graph/catalog data | Observed scope |
|---|---|---|---|
| Fully supplied published-main execution | main 57160a3585c66b9fc4b92a229af222ecb8a4b349 | that published main | four semantic subjects, eight invocation records, 6077 routing rows, two context predictions, three flat UNKNOWNs |
| Clean-clone audit with no external inputs | main 064a16e8b1714a1b065084c09715b55741e67e66 | same published main | one bridge invocation, one UNKNOWN, 6667 routing rows; no context/IR execution |
| Complete-input compatibility run | proposed #95 cd6ff0a81bc805e3379435554f9f81b5640ad69b | published main 064a16e8 | four subjects/eight invocations/two context predictions/three flat UNKNOWNs, 6667 routing rows |

The third row uses published input data but **pending analyzer code**. It is not
presented as an execution of pure published main. Its report SHA-256 is
`c09dfedd23c86b6ea91a89aea81d06b68581c1a01c9b88815ae5d3808a7b76ba`.
The earlier fully supplied main-571 record has graph digest `577411fc...`,
catalog digest `f8f6e83ca240f4d3d5963cb0392565dbdb615077352c8e645187ab36645d2dff`
and report SHA-256
`30f96ca2e26b094d5dbcb83e24159d8157a1c922d8c827584bdf40210877db4e`.
Do not replace these digests when later catalogs or graphs change.

**Authenticated context predictions.** The original run is 47705550842,
artifact 16011662453, built at repository commit
`74febc6f16afe3eed5072a7d00212013eafd1779`. Original archive SHA-256 is
`28737109cdd42f62ad860024dbe2ff4999ee64c9594ddab9f8a0b1f11350f264`.
Real ELF/DWARF/BTF resolution selects `scx_bpf_dsq_move_to_local` for each
program in that particular build; the target is not selected from wrapper names
or historical verifier logs. Registration is available to the STRUCT_OPS
profile, while the final context filter gives enqueue **DENIED** and dispatch
**ALLOWED**, both scoped **STATIC** enforcement predictions.

The immutable enqueue/dispatch prediction SHA-256 values are
`4d3948fba72766aa9c7d7ed4f75384054fdae32c8f5a101d402bce6702bf3fb2`
and `dda70a1c0406668d49224992310037de8528071bc8122799d35971fbe615ca46`.
A provenance qualification: these original frozen files do not embed the analyzer
Git commit. Their unchanged #84 audit attribution is external; the separate
published-main reproduction record is explicitly versioned in the table above.
This does not change build admission or justify retroactively editing a receipt.
A new valid run may have a different catalog or trusted-main snapshot and hence
a different report hash. The old records remain unchanged. Permission is not
whole-program verifier acceptance, successful attachment or memory protection.
This old capture cannot be used with a swapped loader/source inventory for #92
replay. No fresh replay outcome is reported here.

**Historical idle witness.** The real received-IR producer covers
`scx_bpf_test_and_clear_cpu_idle / I3.idle.cpu_arg / test_and_clear`, one physical
CPU-mask atomic in `scx_idle_test_and_clear_cpu`, ext_idle.c:109. It recomputes a
28-block CFG and 105 structural access-reaching prefixes, successful built-in-idle
and CPU-validity branches, failure returns, checked CPU/bit-index identity and
selected scheduler/mask bindings. Structural prefixes are not runtime samples.
Source order or textual B8 guards are not used as dominance evidence.

Both historical predicates are established for the exact supported IR. Persistent
mutable static-key truth remains UNKNOWN. C6's static alternatives and aggregate
producer/path admission remain unresolved; aggregate enforcement is UNKNOWN,
without an ANALYSIS assurance upgrade. The positive witnesses are nevertheless
retained. The IR profile is clang 18.1.3, x86-64, NR_CPUS=64, SMT/NUMA/JUMP_LABEL
enabled, with configuration SHA-256
`eff72ca65cb9d386713c2a4fc5a3b16e764c1f2fcf96593cec17269f126ceae4`.
The D3 capture has a different configuration, `a8e6103fb47e12704ec6d108e271ff4c24b7f282557009985f29ecaecbedd2f7`;
they share a source pin, not one unified experimental build.

Haytam independently reproduced the original 38 historical-analysis regression
tests, including 27 actual-artifact cases, in his
[#90 review](https://github.com/scx-analyser/scx-analyzer/pull/90#pullrequestreview-6267376802).
That is independent implementation/evidence reproduction, not 38 kernel runs
or a reproduction of later #95 changes. Source-to-IR association is attested
and byte-checked, not authenticated by an independent rebuild.

**Unresolved scope.** CPUperf retains missing lock/alias/call-effect and path
premises. C5's local CAS evidence does not establish mandatory task/CPU identity,
QSEQ snapshot coherence, ownership/interference and complete path bindings.
No successful CAS is invented to instantiate a real model: real C5 execution
remains zero. Conditional model validity is not a Linux safety verdict.

Pending #94 and Haytam's ec9b0964 graph have separate compatibility records
(840 events / 202 guards; graph digest
`5b7d43a8d0563b981bf51ca37963dc6e10aa9522d1d2e10112914ba3994be4f9`).
They are excluded from the published-main result rows. #94's exact-root split
removes a foreign idle scope but does not settle aggregate enforcement. Under
#95, reconstructing an unsplit fixture from the new predicates/routes is a
**synthetic applicability control**, not an exact historical pre-split catalog.
The approved #95 head is preserved; this terminology does not change its results.

## 3.8 Reproduction, validation and artifact handoff

The [portable reproduction guide](../reproduce-checker.md) provides exact venv,
dependency, self-contained model/reference-graph, authenticated-context and
historical-IR commands without the author's Windows paths or private helper
worktrees. Raw kernel/IR artifacts and credentials are not committed.

The December 10 clean-clone audit used a new GitHub clone at 064a16e8 and a fresh
isolated Python 3.13.7 environment. Installing only checker/requirements.txt and
`pip check` passed (jsonschema 4.26.0, PyYAML 6.0.4, pyelftools 0.33). All **22
documented-command smoke checks** returned expected codes. Contracts checked
7 files/0 failures. Models and reference-graph inspection ran without external
inputs; `extract --no-build` correctly returned 2 for missing IR. No full existing
regression suite, kernel/IR build or VM experiment was repeated for this audit.
These are reproducibility/implementation checks, not measured kernel performance.

The local DEMO.ps1/package is a presentation recording aid, not a clean-clone
installer: it relies on ignored worktrees, artifacts and old frozen records.
The portable guide uses the public Python CLIs and newly created relative output
directories instead. Default C1 accepts one catalog; scoped execution explicitly
merges repeated complete envelopes. Scoped outputs are exclusive; create their
parents and use fresh filenames. Model-demo exit 0 and unresolved-analysis exit
3 are both distinguished from safety verdicts.

For context reproduction, the retained Actions artifact is available as checked
on December 10 and reports expiry March 6, 2027. Production use still requires
authenticated live Actions association, trusted-main ancestry and every payload
check; a local archive alone cannot grant trust. Complete replay needs a new
post-#92 trusted-main capture and D's runtime identity evidence.

For historical analysis, the original checksum-indexed IR/source bundle exists
locally, SHA-256
`cd35a2fc2d7f08b08f9594a726105a292eb38a549bb89ae37c888d17e86d7e30`,
but no durable public download location is recorded. Publication/access of those
exact bytes is a submission-reproducibility gate owned jointly with Epic B.
Archived-IR extractor regeneration also needs appropriate original source-path
relocation; an audit-only mapper is not silently treated as a shipped CLI.
The bounded historical checker has its own supported source mapping and checks.

D6 receives the exact `scoped_findings` envelope. Program predictions and
historical witnesses remain alongside it in the richer execution report. Neither
two STATIC context subjects nor one historical witness becomes whole-family HOLDS.
No expected catalog mechanism is copied into the tool's observed classification.

**[Prospective D3 results placeholder.]** After #92 owner merge and new capture:
authenticate, independently resolve, freeze all input/prediction hashes, then
hand the exact capture to D for same-build replay. Check booted BTF/notes,
translated targets, intended rejection reason and successful positive attachment.
No such outcome is filled in from old logs or expected test headers.

**[Final D7 evaluation placeholder.]** Publish the final reviewed catalog/graph,
regenerate/review A7 and align the subject join before evaluation. UNKNOWN truth,
reporting-only diagnostics and program/access/family scopes must remain distinct.
No precision/recall or family safety result is reported before that work executes.
December 10 is the internal experimental target; official slides are due
December 14, presentations December 15–16, and final submission December 18.
