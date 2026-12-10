# 3. Invariant checking and enforcement classification

Epic C consumes the catalog of Chapter 1 and the call graph of Chapter 2. Its job is to connect a specific
scheduler-state access to its required conditions, propagate evidence through the kfunc's callees, and describe
which enforcement mechanisms are established. A calling-context permission is a supporting fact, not proof of
a shared-state invariant. Conversely, an unproved condition is not automatically a Linux violation.

All source-backed policies below are scoped to Linux v7.1, full commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. We do not assume that they transfer to another kernel or configuration.
`ext.c` means `kernel/sched/ext.c`. This chapter is a **draft with an implementation snapshot of December 6, 2026**;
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

| Component | Implementation | Status at the inspected heads |
|---|---|---|
| C1 | `checker/runner.py`, `checkers/__init__.py`, `__main__.py` | merged; schema-checked engine and CLI |
| C2 | `checker/context.py` | merged; source-backed context facts for 37 callbacks |
| C3 | `checker/lock_policy.py`, `lockset.py` | merged; interprocedural lockset foundation |
| C4 | `checker/guards.py` | merged; guard/control-flow foundation |
| C5 | `checker/state_policy.py`, `state_transitions.py` | pending [#78](https://github.com/scx-analyser/scx-analyzer/pull/78), `813a35b` |
| C6 | `checker/enforcement.py`, `enforcement_inputs.py` | pending [#77](https://github.com/scx-analyser/scx-analyzer/pull/77), `629a339` |
| Real-access bridge | `checker/access_bridge.py` | pending [#83](https://github.com/scx-analyser/scx-analyzer/pull/83), `5572c75`, stacked on #77 |
| Binary context subject | `context_binary.py`, `context_subject.py`, `context_build.py` | pending [#84](https://github.com/scx-analyser/scx-analyzer/pull/84), `07c9ad2`, stacked on #77 |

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
foundations, the access bridge is one UNKNOWN-only slice, and C5/C6 plus binary context integration remain
pending. Schema-valid output and the 37-callback inventory do not satisfy that full-graph criterion by themselves.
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

The existing C2/C3/C4 adapters produce unverified candidates, not independently certified ANALYSIS evidence.
The memory-subject interface is a trusted Python-producer boundary, not a proof checker or an authentication
system. Its production evidence producer is still missing. Synthetic positive classifications exercise
combination logic only, and manual annotations do not acquire real-analysis assurance through flags.

## 3.6 Two bounded integration slices

**Real access (#83).** The opt-in bridge binds `scx_bpf_cpuperf_set` to
`I1.rq_scx.rq_lock / cpuperf_target`, the extracted write of `rq.scx.cpuperf_target` at ext.c:9458, and object
expression `rq`. It checks the actual graph/catalog binding and feeds explicit policy/evidence candidates to
C3/C6. It does not treat the conditional acquisition at 9453–9455 as an unconditional lock. Captured
`locked_rq`, target-rq aliases, early-return paths, intervening effects and complete build/CFG evidence remain
unresolved. On the real B8 graph it emits **one UNKNOWN finding**, exit 3. This is a real-data integration
result, not a protected-access proof.

**Binary context (#84).** This independent subject covers only the `requires.contexts` facet of
`I1.dispatch_only.context`, for the two supported move-to-local roots. It does not invent a field access to
fit C6's memory subject. The pipeline is:

```
compiled BPF ELF → program/extern relocations/intended SCX member
                 → object and same-build kernel BTF/prototype matching
                 → bounded reachable-call/weak-alternative resolution
                 → C2 registration and final context-filter prediction
```

pyelftools supplies ELF/DWARF support and bpftool supplies BTF decoding. The engine checks the exact supported
STRUCT_OPS section, unique relocated `sched_ext_ops` member, object BTF DATASEC/VAR binding and compatible
kernel callback prototype. It derives kernel member offsets from kernel BTF. Extern flavor names and weak
compatibility alternatives are resolved using the supported libbpf prototype rules; a wrapper's C name does
not identify the selected kernel target. Unsupported instructions, relocations, prototypes, ambiguous targets
and exhausted instruction budgets remain UNKNOWN.

The retained real D3 objects from
[Actions run 47509180880](https://github.com/scx-analyser/scx-analyzer/actions/runs/47509180880) independently
yield these **object-side** facts:

| Program | Intended member / object byte offset | Alternative call byte offsets |
|---|---|---|
| t_enqueue | t_ops.enqueue / 8 | 192, 240, 264 |
| t_dispatch | t_ops.dispatch / 24 | 40, 88, 112 |

These offsets are not verifier-log instruction numbers. They identify unresolved extern alternatives, not a
selected kernel BTF ID. Synthetic BTF fixtures exercise enqueue DENIED and dispatch ALLOWED, but the real
objects have not yet produced authenticated real-kernel predictions. We do not hardcode a historical target ID
or assume that both objects resolve identically.

A definite real prediction requires the independently associated kernel build, raw BTF/configuration and
object/loader identities. #84's proposed CI producer checks the reviewed workflow/collector and artifact
association and re-derives facts from authenticated input bytes. It is an inactive collection template pending
Epic D coordination, not a change already made to the validation workflow. No matching authenticated D3
artifact was available for this report. The failed-load program's intended member is derived before load;
successful attachment is required only for the positive experiment, not as an input to its prediction.

The explicit context result separates registration permission (`kfunc_set`) from final callback filtering
(`verifier`). ALLOWED concerns only this permission facet, not whole-program verifier acceptance or memory
protection. The flat C1 adapter preserves the richer subject in evidence and leaves family verdict/class/
enforcement UNKNOWN. #83 and #84 must coexist under **one explicit I1 dispatcher**: two separate I1 registrations
are rejected. Composing the two neutral adapters does not justify unioning access/runtime and context/static
results into a whole-family BOTH label.

Catalog changes also invalidate bindings: the direct-dispatch obligation split in #81 changes the I1 catalog
digest even though the context facet and cpuperf obligation are unchanged. Reports bound to an older catalog
must be recomputed against the reviewed baseline; replacing their digest fields is not evidence preservation.

## 3.7 Implementation validation and prospective evaluation

We validate transfer functions, binding checks and loss-aware exports independently of verifier outcomes.
Synthetic tests cover positive, negative and missing-evidence cases: incorrect lock objects, disagreeing exits,
scoped cleanup, opaque calls, recursion and budgets; wrong guard polarity and stale predicates; failed CAS,
wrong QSEQ and legal relinks; mixed conjuncts; reporting-only diagnostics; and forged or mismatched provenance.
Real-object tests check extraction without reading expected outcomes or verifier logs.

**Known imprecision and corrected model errors.** These examples identify concrete precision work without
claiming measured false-positive or false-negative rates:

* B8's `expr: rq` at `dsq_inc_nr:1394` / `dsq_dec_nr:1417` does not by spelling alone establish the catalog's
  `container_of(dsq, struct rq, scx.local_dsq)` instance. C6 now records an unresolved alias and stays UNKNOWN
  instead of raising; resolving the alias still requires independent evidence.
* C5 originally omitted legal NONE → NONE releases at 1643 and 2622. The current pending policy includes both,
  with task-rq/QSEQ premises and regressions. Rejecting those legal model paths was a policy error, not a
  demonstrated kernel violation.
* A shorter guard candidate is `I3.idle.cpu_arg / test_and_clear`: source checks built-in idle tracking at
  ext_idle.c:1272–1273 and CPU validity at 1275–1276 before calling the helper whose CPU-mask update is at 109.
  Main's B8 graph records both check calls and the CPU-validity return guard, but not the built-in-idle return
  guard at 1272. The exact atomic event at 109 is present. A consumer still needs the missing branch/return-value
  relation, argument binding and helper preservation evidence; it cannot certify both predicate conjuncts from
  these events. This is incomplete analysis evidence, not an absent kernel check.

The published IR manifest contains configuration and IR hashes, but raw IR and a matching generated `.config`
were not available in the inspected local artifacts. The idle candidate does not require D3's BTF/attachment
evidence. It requires a reviewed producer for this bounded source/control-flow relation (or suitable existing
IR evidence), rather than another manually asserted completeness flag. No new definite shared-state result
is claimed from this inspection.

The December 6 disposable integration starts from main `543d6cd` and combines the exact pending catalog,
extractor and checker heads, including I1 split #81. The catalog/extractor/scoring inputs are
#73 `1a6cd3b`, #74 `f4df7ba`, #56 `d39e2b7`, #81 `2842eb1`, #72 `f2aa932`, #79 `a4294d4` and #80 `aab9f47`;
the C5/C6/bridge heads are listed in Section 3.1. These are recorded results from that integration, not test
counts for the documentation-only branch or proof that all dependencies are merged. Results:

| Check | Observed result |
|---|---|
| combined checker suite, including retained D3 ELF cases | 674 passed |
| tools tests, including stricter catalog endpoint checks | 148 passed |
| inventory tests | 19 passed |
| current D7 unit tests | 6 passed |
| shared contract validation | 7 inputs, 0 failures |
| C1 CLI | exit 0; no semantic plugins installed, zero findings |
| real B8 access bridge | exit 3; one UNKNOWN |
| M1 preflight on real B8 | exit 3; six UNKNOWN, analysis_performed false, no analyzers called |

These are implementation checks, not measured precision, recall, kernel coverage or runtime safety. The six
D7 tests passing do not resolve its independently reproduced truth-UNKNOWN scoring bug. A7 must be regenerated
against the final #73/#74/#56/#81 catalog baseline, and remaining UNKNOWN gaps must not be scored as decided
ground truth. Scope also matters: the context facet is compared with its rule/program/callback subject, not
the whole-I1 family oracle. Final mechanism scoring needs to retain reporting-versus-prevention semantics.

Reproduction commands in the integrated checkout are:

```sh
python -m unittest discover -s checker/tests -v
python -m unittest discover -s tools/tests -v
python -m unittest discover -s catalog/scripts -p 'test_*.py' -v
python tools/validate_contracts.py
python -m checker check
python -m checker.access_bridge
python -m checker.m1 --callgraph extractor/out/v7.1.callgraph.json
```

The optional real-object tests additionally require `SCXA_CONTEXT_OBJECTS` pointing to the retained objects.
No new kernel/LLVM build, VM, verifier load or attachment was performed for this validation. Historical D3
logs are not prediction inputs or prospective results.

**[D3 results placeholder.]** Record the authenticated build/image/config/BTF/loader/object identities, resolved
targets and frozen prediction hashes **before** fresh guest validation. Then report raw verifier diagnostics,
whether rejection is for the predicted context reason, and positive load/attachment/control behavior. Keep
historical, synthetic and prospective results in separate tables; ALLOWED alone predicts no whole-program
acceptance.

**[Final D7 evaluation placeholder.]** After reviewed oracle/scoring corrections and scope-aware C7/D integration,
report the exact oracle/catalog/graph revisions, scored subjects, unknown/unscored counts and agreed metrics.
No diagnostic coverage number is reported here as validated experimental performance.

The main limitations are the absence of automatic trusted CFG/alias/ownership producers for memory analysis,
incomplete interprocedural effects and concurrency reasoning, version/configuration-specific policies, and the
remaining authenticated-build dependency for the context experiment. The conservative outcome is to retain
these as explicit UNKNOWNs while exposing the facts that were actually derived. Passing model tests or a
schema is not completion of C6, C7, D7, or a proof of kernel-wide safety.
