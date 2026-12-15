# 3. Invariant checking and enforcement classification

Epic C consumes the catalog of Chapter 1 and the call graph of Chapter 2. Its job is to connect a specific
scheduler-state access to its required conditions, propagate evidence through the kfunc's callees, and describe
which enforcement mechanisms are established. A calling-context permission is a supporting fact, not proof of
a shared-state invariant. Conversely, an unproved condition is not automatically a Linux violation.

All source-backed policies below are scoped to Linux v7.1, full commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. We do not assume that they transfer to another kernel or configuration.
`ext.c` means `kernel/sched/ext.c`. This chapter is a **draft with preserved reproduction snapshots and December 10–12, 2026 updates in sections 3.9–3.10**;
implementation status and prospective experimental results are deliberately separate. It follows the catalog
chapter proposed in [#82](https://github.com/scx-analyser/scx-analyzer/pull/82) and the existing
[extractor chapter](02-extractor.md); it describes the consumer algorithms rather than restating those producers.

## 3.0 Final integrated result (December 13–14)

The historical development snapshots in sections 3.1–3.10 retain their original identities; **this section is the current integrated result**. Main `b684a3b57af30d6a5dc6865848c16e2f55f003fe` includes C7 (#108), deterministic D7 family-result admission (#109), C8 (#103), C9 (#104) and C10 (#105/#114). The committed context-free artifact-backed execution, including the C8 producer, is `validation/scoring/inputs/family-execution-b684a3b.json` (Git-blob SHA-256 `957b14078d4c9c10099b54545fffa9e4c20b9caef17be57620b4a1290f868b21`, #115). The merged versioned report (`docs/report/04-results-b684a3b.md`, #115) and canonical `docs/report/04-results.md` (#116) have committed Git-blob SHA-256 `f3585ea97ad8548475514199865acca05999baa59b3109a60e44eaa2354aca74`; line endings and path rendering can alter checkout bytes without altering metrics. It uses Linux v7.1 commit `8cd9520d35a6c38db6567e97dd93b1f11f185dc6`, the original LLVM IR and configuration, the published graph (canonical SHA-256 `b30156338411ece16b0a087817a71f434fc313c6ec86cf6e5674292b01f7ce63`) and the final I1/I2/I3 catalogs (combined canonical SHA-256 `31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba`). Exact file hashes and commands are in `docs/reproduce-checker.md`.

C7 discharges the complete applicable rule inventory and classifies **27/80** manual-oracle HOLDS families: I1 24/57, I2 0/8 and I3 3/15. The I1 results include 23 static and one static+runtime class; the three I3 results are runtime. This is **enforcement classification, not invariant safety**: every family safety verdict remains UNKNOWN. D7 admits only family results deterministically recomputed against the pinned source, configuration, IR, graph and catalog. A serialized coverage flag or scoped finding cannot grant family status. The current run has 29 analyzer invocations, 14 flat UNKNOWN findings, six scored scoped diagnostic pairs and 6,667 applicability-routing rows. Routing rows and structural-prefix counts are not semantic coverage.

On the 27 classified pairs, mechanism precision and recall are each **56/56**, and enforcement-class agreement is **27/27**. The recorded harness matches **44/44** expectations; the manual oracle lists the failure mechanism for **23/23** failed tests, while the tool reports it for **4/23**. Decided safety-verdict agreement is undefined (0/0), not zero accuracy. The C8 successful-CAS witness remains conditional; no real I2/C5 path is fully admitted. C9's two SMT writes and C10's nine direct `prev_cpu` scopes establish historical predicates only. C10 does not borrow evidence for the indirect selector, which can choose another CPU. Neither historical checks nor context permission predicts persistent truth, locking safety, task ownership or whole-program verifier acceptance.

The pinned policy-source SHA-256 values are `ext.c` `a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0`, `ext_idle.c` `6da814d949fc9bb01665503ffed3338a3c2ea5178cea29969543182e801a27a7`, and `ext_internal.h` `4e77613b6c407dc27970319163903491ba6c6ff881ce65b06520ec029940116c` (alongside `verifier.c`, `btf.c`, `btf.h`, and the five additional headers checked by the IR producers; see `docs/reproduce-checker.md` section 0). These are checked by `checker/family.py`; older preparation notes with different prefixes must not be used as source identities. In Chapter 5's mutation evaluation (`docs/report/05-evaluation.md`, #112/#117), all 14 active targeted mutants are caught and both neutral controls remain unchanged; S1, S2 and I3 are inapplicable (`n/a`) because their declared target pairs (`scx_bpf_create_dsq` I1 and `scx_bpf_kick_cpu` I1) are excluded from the hardened 27-pair baseline.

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

At the time of that record, the third row used published data but **then-pending analyzer code**. It is not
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

Before publication, #94 and Haytam's ec9b0964 graph had separate compatibility records
(840 events / 202 guards; graph digest
`5b7d43a8d0563b981bf51ca37963dc6e10aa9522d1d2e10112914ba3994be4f9`).
Those earlier compatibility runs remain separate from the later published-main executions. #94's exact-root split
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

The older pre-#92 context artifact was available at the December 10 audit and
reported expiry March 6, 2027. It remains a separate control. The newer capture
and verified prospective replay are recorded in section 3.9. Production admission
still requires live authenticated Actions association, trusted-main ancestry and
every payload check; archived bytes alone do not grant new producer trust.

For historical analysis, the original checksum-indexed IR/source bundle exists
locally, SHA-256
`cd35a2fc2d7f08b08f9594a726105a292eb38a549bb89ae37c888d17e86d7e30`,
as a preserved legacy bundle. A verified original four-file IR release is now
available (section 3.9); it has a different archive hash and does not bundle
source files or catalog/graph snapshots.
Archived-IR extractor regeneration also needs appropriate original source-path
relocation; an audit-only mapper is not silently treated as a shipped CLI.
The bounded historical checker has its own supported source mapping and checks.

D6 receives the exact `scoped_findings` envelope. Program predictions and
historical witnesses remain alongside it in the richer execution report. Neither
two STATIC context subjects nor one historical witness becomes whole-family HOLDS.
No expected catalog mechanism is copied into the tool's observed classification.

**Prospective D3 result:** the capture, immutable prediction freeze and later
same-build replay have now been independently verified (section 3.9). That
section preserves earlier capture-time observations separately and states the
selected permission scope; no outcome is filled in from expected test headers.

Historical scoped-only evaluation (December 12): #72 merged at 98835bc, #80 at 2281d2e and #99 at
f196750d. At that snapshot, `scoped-findings-f196750d.json` was scored into
`04-results.md` in #101: four scoped diagnostic pairs, 0/80 family classification
coverage, 44/44 tests matching their expectation, 23/23 fail tests whose mechanism
the ground truth lists, and 0/23 whose mechanism the tool reports. Precision,
recall and decided agreement remained undefined, with zero real C5 paths admitted.
That scoped-only handoff is preserved unchanged; the current canonical 27/80
evaluation in `04-results.md` is recorded in section 3.0 (#115/#116).
December 10 was the internal experimental target; official slides are due
December 14, presentations December 15–16, and final submission December 18.

## 3.9 Final published-input execution and experimental boundaries

The integrated execution now uses **exact clean main
`d1e4e5f9a0dd1d56d916fe34d5306ddf85b9d1bd`**, after #94. It includes #95
(merge `3ab2ff0d7bdd746af92573df4dec79b92aef363f`), #96
(`1aa8b78386af2a7739ff56717b90bb57cd13cf27`), #92
(`a0425324a0c9cb55b5d9337aae47ae902ac182f8`) and #97
(`228db23dde481d5e2e6bb44e7959f7577b9c41fa`). Earlier tables remain records
of their original code/data; merging code does not relabel candidate executions.

| Final execution identity | Value |
|---|---|
| Graph canonical SHA-256 | 5b7d43a8d0563b981bf51ca37963dc6e10aa9522d1d2e10112914ba3994be4f9 |
| Combined I1/I2/I3 catalog SHA-256 | 31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba |
| Execution report SHA-256 | 0d0f08e7bf6c8568e3c92038b6d4fa0639a04b397e5b6c69c893e451043f0615 |
| Exact scoped_findings envelope SHA-256 | 75790dc389c87f40702dcfe81639b4b00b9de9230a1ada08ffaf46cd829aacd8 |

The graph has 840 events / 202 guards; event ordering is not CFG dominance.
Both graph and catalog digests **exactly match the previously tested pending
combination**. Accounting and invocation order also match. New report bytes bind
published analyzer code and the newer authenticated capture, so they are not
expected to equal the older compatibility report. Original files are preserved.

The existing programmatic `checker.execute.execute` ran available analyzers with
original release IR, pinned source policy, final catalogs/graph and actual
production admission of run 48583129528 / artifact 16425801557. The A7 table and
runtime outcomes are not analyzer inputs. No kernel build or VM was launched.

| Semantic subject | Actual scoped result | Boundary |
|---|---|---|
| t_enqueue / I1.dispatch_only.context | DENIED / STATIC | Program/member permission, not whole-program verification |
| t_dispatch / I1.dispatch_only.context | ALLOWED / STATIC | Same narrow permission facet |
| scx_bpf_cpuperf_set / cpuperf_target | UNKNOWN | Lock/alias/CFG/effects and other premises unresolved |
| idle test_and_clear at ext_idle.c:109 | Both historical checks established | Persistent mutable truth and aggregate C6 UNKNOWN |

There are **four semantic subjects and eight invocation records**: two target
resolutions, two context predictions, their C1 adapter, the I1 access bridge,
the I3 historical producer and I3 C6 classification. Extraction/adaptation calls
are not independent proofs. Exactly one dispatcher is installed per family.
The flat envelope has **three UNKNOWN findings**, retaining scoped evidence.
The two program-context subjects share one root-level flat record, without
becoming an I1 HOLDS or STATIC family classification.

Routing remains **6,667 rows**: 5,986 outside rule applicability, 502 applicability
unresolved, 177 unsupported, one analyzed/historical and one analyzed/unresolved.
Context accounting separately records two analyzed_scoped subjects. These are
routing statuses, **not proof coverage**. C5 executes **zero real paths**: I2 has
1,544 outside-rule and 226 applicability-unresolved rows, no admitted state model.
No CAS success, QSEQ coherence, task/rq identity or interference premise is made up.

The exact-root #94 split leaves only test_and_clear applicable to the idle root;
no select_cpu_prev requirement leaks into that subject. Both historical predicate
conjuncts remain: built-in-idle checking and CPU validity (range and possible-CPU
branches). The producer recomputes 28 blocks / 105 structural prefixes from actual
IR, not graph ordering. Those prefixes are not runtime samples. C6's unresolved
static alternatives and producer/path admission still block aggregate RUNTIME;
positive historical witnesses remain visible without an assurance upgrade.

### Frozen predictions versus experimental observations

Capture run **48583129528**, artifact **16425801557**, was produced at a0425324.
Its 31,405,402-byte archive SHA-256 is
`4c9ec3ab939a90c9ef4d4af785da78ce92f4fe5934d0d3251a4f5218419f0237`.
Production admission verifies repository/workflow/run/artifact association,
trusted-main ancestry, source/config pin, libbpf 1.8 and all 95 payload hashes/sizes.
The IR and D3 artifacts have distinct configurations/builds; a common source pin
is not a unified kernel experiment.

The original independent predictions were frozen at clean analyzer revision
`228db23dde481d5e2e6bb44e7959f7577b9c41fa`, **before any outcome inspection**:

| Program | Frozen prediction | Immutable prediction SHA-256 |
|---|---|---|
| t_enqueue | DENIED / STATIC | 9225f8c24f93755b4d989b2cb188852e9d7fb26fc3590d959326b1c1dc04fe3f |
| t_dispatch | ALLOWED / STATIC | 69d7620ea91dd3b096534d6a0f005f80fe90d4f68b2ccf787fd86e088ada52d2 |

The final integrated run independently resolves each target and agrees on the
program, member, object, target and permission/classification. It does not rewrite
these older predictions or claim byte equality despite different code/catalog/
trusted-main provenance. Freeze-index SHA-256 remains
`6ad60a1ecb35fbf9ff73b260e5711dd65b5331cb183d1b32e2a3aaa0265af652`.

**Retrospective capture-time validation, inspected after freezing.** Artifact
16425183450 records the intended enqueue rejection (“calling kernel function
scx_bpf_dsq_move_to_local is not allowed”), loader rc 2. Dispatch attached,
enabled the scheduler and supplied a complete translated dump selecting the
predicted target. Independent CALL decoding at index 7 (src_reg 2, signed
immediate -1394848) matches the captured System.map-relative function address.
Objects/loader and recorded booted BTF/notes match the capture. Both outcome rows
have `replay: null`: observations were generated before our freeze and inspected
after it. They are retrospective consistency, not prospective replay success.
No target absence is inferred from a rejected program's missing dump.

**Prospective same-build replay, independently verified December 12.** D-owned
workflow_dispatch run **48971003505** at harness revision
`d1e4e5f9a0dd1d56d916fe34d5306ddf85b9d1bd` replays the original capture above.
Its harness-results artifact is **16615682200**, **50,060 bytes**, archive SHA-256
`62883c63756f4251104d9d752b776899c2410d8b8268c6a3023ce8157f1ce663`.
GitHub run/artifact association, trusted-main ancestry, capture download identity,
skipped rebuild steps and the exact replay harness were independently checked.
All 95 captured payload hashes/sizes, 44 captured sources against producer Git
blobs, original objects/loader and all replay object/source metadata agree.
Recorded guest BTF/notes match the authenticated capture in all 44 records.

The original freeze at **December 10 18:11:15 UTC**, with public hashed handoff
at **18:12:41 UTC**, precedes replay creation **December 12 11:53:05 UTC**.
All 14 frozen payload hashes and receipt hashes remain unchanged. Enqueue again
rejects specifically because calling scx_bpf_dsq_move_to_local is not allowed.
Dispatch attaches, enables the scheduler and supplies a complete translated dump.
Independent instruction decoding resolves CALL index7/src_reg2/signed immediate
-1394848 through captured System.map to scx_bpf_dsq_move_to_local, BTF109854.

This establishes **2/2 prospective same-build consistency on the selected frozen
calling-permission predictions**. It is not generalization accuracy, blind
unseen-case evaluation, whole-program acceptance prediction or family-I1 proof.
The broader replay preserves **44/44 outcome labels**, booted identities, dump
statuses and kfunc sets; it is not 44 analyzer predictions. There are 40 complete
dumps and four absent after rejection. All 216 translated kfunc targets were
independently checked against captured System.map and freshly decoded kernel BTF.

The records are **not byte-identical**: seven diagnostic strings vary with CPU,
task or flag values, including the permitted FIFO-versus-PRIQ first-error branch
of the PID-parity mixed-mode test. Thirty-seven records have identical non-replay
fields. Both raw versions and all seven differences remain in the separately
versioned prospective comparison. The original capture-time observations above
retain replay:null and remain retrospective; they are not overwritten.

[Independent verification and provenance](https://github.com/scx-analyser/scx-analyzer/pull/92#issuecomment-7651438762)
records the exact comparison. Frozen-input receipt SHA-256 is
`879a5b2998fc492d54938a40f8565118e37d4b408486d436dcc44c2fd00bfe79`;
handoff receipt SHA-256 is
`ad3f036147d3b391d92b728b392f4dae1f9a3fb86194d82c34ce7b9c7082893a`.
No observation was fed back into the predictions or into family-level scoring.

### Reproduction and reference-oracle review

The verified [IR prerelease](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520)
contains scxa-v7.1-ir-artifacts.tar.gz, 2,736,316 bytes, SHA-256
`831db4a9ba94320c0aaad3463ce36bed5089239d21e930b42d325c99fced2b11`.
Both IR files/config/manifest match the original received inputs and pinned
manifest Git blob. The source files are separately hash-checked; hashes do not
authenticate an independently rebuilt IR producer. The portable guide documents
acquisition without personal paths. Haytam's independent 38-test reproduction
remains implementation validation, not 38 kernel experiments.

A7 #72 was independently approved at **fdaf5885efda75cbcd4f84e6636a1e03444fcd7e**:
CSV regeneration is deterministic and byte-identical to its Git blob, including
when using the final published catalogs. It has **318 rows** (177 family, 131
rule, 10 gap), **186 distinct cited source-reference strings**, and manual family
verdicts **80 holds / 10 unknown / 87 not_applicable**. CSV SHA-256 is
`01361aa4d0ec670461cc16f5e005ba211d78498c8aa67b09efe93443bb176940`.
Focused generator tests passed 23/23; seven contract inputs validate. Independent
partial/unreachable-site and reporting-only mechanism controls also pass.

The four dsq_insert I2 family changes reflect reviewed ownership/direct-dispatch
obligations, not C5 proof. Surviving gaps force UNKNOWN. These A7 values describe
a **manual source/catalog oracle**, not analyzer output or measured tool coverage.
D has the exact 106,742-byte scoped_findings envelope and its checksum, separately
from context predictions/historical witnesses. Do not promote those scopes to
family-level findings to match the oracle.

Historical scoped-only evaluation (December 12): #72 merged at 98835bc, #80 at 2281d2e and #99 at
f196750d. At that snapshot, `scoped-findings-f196750d.json` was scored into
`04-results.md` in #101: four scoped diagnostic pairs, 0/80 family classification
coverage, 44/44 tests matching their expectation, 23/23 fail tests whose mechanism
the ground truth lists, and 0/23 whose mechanism the tool reports. Precision,
recall and decided agreement remained undefined, with zero real C5 paths admitted.
That historical handoff is preserved unchanged; see section 3.0 and #115/#116 for
the current canonical 27/80 evaluation in `04-results.md`.


## 3.10 Preliminary D7 reproduction (December 11–12)

The then-pending D7 implementation **#80 at
`343bcfc7ebf341f0821588b96a9aab29a0eb5228`** was independently run against
reviewed A7 **#72 at `fdaf5885efda75cbcd4f84e6636a1e03444fcd7e`**.
This records the preliminary comparison. The same metric values now reproduce
with the merged oracle/scorer and four-diagnostic f196750d handoff in #101.
Neither scoring run is a new kernel experiment. The raw committed findings Git blob is byte-identical
to the section 3.9 handoff (SHA-256
`75790dc389c87f40702dcfe81639b4b00b9de9230a1ada08ffaf46cd829aacd8`).
Committed outcomes SHA-256 is
`2d8780320693f8322dfc3af949221d225286d825325bd6ca9bc08857487e037e`,
exactly matching harness-results artifact **16425183450**, main capture run
**48583129528**, producer **a0425324**. Git blobs, not newline-converted Windows
checkout bytes, identify these committed inputs.

All 44 rows' recorded booted BTF/notes and associated object/loader bytes were
checked against the authenticated kernel-build inventory. Expected outcomes,
metadata and reason substrings were independently rederived from captured test
sources, rather than trusting the `pass` flags. The saved outcomes consist of
21 `ok`, 19 `runtime_error` and four `verifier_reject` results. All rows have
`replay: null`: they remain retrospective capture-time observations, not the
prospective replay requested after independent prediction freezing.

| Preliminary measure | Reproduced value | Interpretation |
|---|---|---|
| Harness outcomes matching expected behavior and reason | 44/44 | Kernel harness validation; **not analyzer accuracy** |
| Failure-test mechanisms represented in the manual oracle | 23/23 | Oracle/test consistency; **not tool precision or recall** |
| Ground-truth holds families with a non-UNKNOWN tool family class | 0/80 | No decided family enforcement coverage |
| Verdict agreement with both sides decided | Undefined (0/0) | No comparable decided pair |
| Mechanism precision / recall on classified family pairs | Undefined (0/0) | No denominator; not zero accuracy |
| Static/runtime agreement on classified family pairs | Undefined (0/0) | No denominator |
| Failure-test mechanism labels in the flat tool envelope | 0/23 | Flat classifications remain UNKNOWN; this does not erase nested scoped evidence |

The scorer displays undefined ratios as `0/0 (-)`. Coverage 0/80 is a defined
coverage fraction, not a claim that 80 predictions were incorrect. The three
flat UNKNOWN records and absent records leave the 177 family pairs undecided;
the two scoped STATIC predictions and the positive historical witness stay
visible separately. No precision/recall is inferred for those different scopes.

Recorded-input scoring, seven contract inputs and all **14 scorer tests** passed
at the corrected #80 head (`343bcfc7`). Earlier `--run` smoke checks also succeeded,
but **`--run` without pinned artifacts was not a reproduction of section 3.9's complete execution**:
at #80 it supplied no IR or authenticated capture, invoked only the artifact-free I1
access bridge and emitted one flat UNKNOWN finding (after #109/#116, `results.py --run`
explicitly requires `--source-dir` and `--build-dir` and refuses to overwrite `04-results.md`
with 0/80). The saved `d1e4e5f` handoff instead contained the artifact-backed execution's
three flat records/four semantic subjects. Matching 0/80 totals did not make those
execution modes equivalent.

### Corrected scope admission and historical scoped-only baseline

The original positive-scope promotion reproducer exposed a correctness defect
in earlier #80 heads, not a new real analyzer classification. At reviewed
`343bcfc7`, the loader unconditionally kept every finding as a scoped
diagnostic: neither `family_verdicts_claimed` nor `accounting` granted family status.
Eight independent controls with empty, malformed, unknown-status, negative/zero
or incomplete accounting retained 0/80 family coverage and preserved the positive
scoped diagnostic. At that December 12 revision, no reviewed whole-family result
producer existed yet; deterministic artifact-backed family admission was later
added in #108/#109 and promoted to the canonical 27/80 report in #115/#116
(section 3.0). Verdict and enforcement classification remain separate; a `holds`
flag is never a shortcut.

The [historical correction approval](https://github.com/scx-analyser/scx-analyzer/pull/80#pullrequestreview-6312717919)
records the #80 correction and unchanged historical input bytes. In that December 12
scoped-only snapshot (#72 at `98835bc`, #80 at `2281d2e`, #99 at `f196750d`),
`scoped-findings-f196750d.json` was scored into `04-results.md` in #101: four
scoped diagnostic pairs, 0/80 family classification coverage, 44/44 tests matching
their expectation, 23/23 fail tests whose mechanism the ground truth lists, and
0/23 whose mechanism the tool reports, with precision, recall and decided agreement
undefined and zero real C5 paths admitted. Both historical scoped-only handoffs
remain preserved; the current canonical `04-results.md` is the 27/80 artifact-backed
evaluation in section 3.0 (#115/#116).


## Historical CPUperf scoped-only snapshot (December 12)

Implementation main: `f196750d4818c0cf262b4390478ce1c30c0f411a` (#99 regular merge). This section preserves the December 12 scoped-only CPUperf integration snapshot prior to C7 family classification (#108/#109/#115/#116). Exact artifact-backed execution at `f196750d` produced five semantic subjects, ten invocation records, four flat UNKNOWN findings, two historical scopes, 6,667 routing rows and 501 applicability-unresolved rows. C5 admitted zero real paths. Routing is accounting, not proof coverage.

CPUperf validates the historical `ops_cpu_valid(sch, cpu, NULL)` requirement at ext.c:9436 for both physical stores corresponding to ext.c:9458. The computed CFG has 36 blocks/57 edges; acquired-path store instruction 142 has 40 structural prefixes and caller-held instruction 198 has five. Both range and possible-mask success branches are necessary, failure successors cannot reach either store, and the checked immutable CPU SSA value derives both rq field addresses. No static-key value or scx_error termination is assumed. Persistent truth, locking, hidden accesses, interference and aggregate enforcement remain UNKNOWN.

The additional pinned sources are kernel/sched/sched.h, arch/x86/include/asm/bitops.h and include/linux/cpumask.h. Their exact SHA-256 identities are enforced by checker.cpuperf_ir.SOURCES; the union with idle_ir.SOURCES comprises seven files. Use the existing --idle-build/--idle-source execution options with the original release and this source union; see checker/README-cpuperf-ir.md. Exit 3 remains expected.

Graph canonical SHA-256: 5b7d43a8d0563b981bf51ca37963dc6e10aa9522d1d2e10112914ba3994be4f9. Combined catalog: 31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba. Execution: 4afd393ff4dc059d72ddd0e44349a18f9a6bf56f749a7d95c00be5a0a9050b85. New findings: 7252ec1bf71b3a72c9c11baa2fbce78558357bfb745862139ec94da16b962471.

[Exact versioned handoff and full provenance](https://github.com/scx-analyser/scx-analyzer/pull/80#issuecomment-7653108996). The old 75790dc3 findings and frozen predictions are preserved. Context permissions/targets and idle evidence are unchanged; reauthentication advances only the trusted-main ancestry anchor. No prospective replay was repeated.

In that December 12 scoped-only snapshot, the scorer and oracle reproduced 0/80 family classification coverage, four scoped diagnostic pairs, 44/44 recorded harness expectation matches, 23/23 fail tests whose mechanism the ground truth lists and 0/23 flat tool mechanisms, with undefined precision/agreement denominators. That four-diagnostic snapshot was scored into `04-results.md` from `scoped-findings-f196750d.json` in #101; both historical scoped-only handoffs (`75790dc3` and `7252ec1b`) remain preserved, while #115/#116 supersede `04-results.md` with the canonical 27/80 artifact-backed family evaluation (section 3.0).
