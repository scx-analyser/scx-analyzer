# C5: I2 state-transition analysis foundation

C5 interprets **explicitly modeled paths**, with separate ops-state, DSQ and
ownership facts. It is not an automatic I2 checker or an end-to-end kernel proof.
C1's CLI and registry are unchanged. No production plugin is registered.

## API and result boundary

```python
from checker.state_policy import v71_policy
from checker.state_transitions import analyze, graph_digest

# graph: real callgraph contract; model: separately supplied typed Model.
result = analyze(graph, v71_policy(dsqs=dsq_specs), model,
                 catalog=i2_catalog, max_steps=10000)
model_json = result.to_json()
findings = result.to_findings()
```

`Model` binds to the canonical JSON SHA-256 of the exact graph, a configuration
fingerprint, and the source version/full commit. Each `ModeledPath` has an
explicit CPU, task/rq/DSQ identities, entry states, C3 `Lockset`, expanded call
frames, source-located `Step`s, and reviewed `FlowEdge`s. Inputs are copied or
immutable; paths never share mutable state. Invalid types, contradictory object
bindings, sites that contradict the graph, or incompatible provenance raise errors.
Missing evidence instead produces `unknown` assessments and explanatory gaps.

Per-access `Assessment` is `valid_under_model`, `invalid_under_model`,
`source_recovery_not_normal_transition`, or `unknown`. A valid operation says
nothing about other accesses, paths, catalog conjuncts, or the entire kfunc.
An invalid complete synthetic model is a model counterexample, not a reported
Linux bug. The schema-compatible adapter **always exports UNKNOWN** for both
verdict and enforcement, preserves model evidence, and retains unmodeled roots.
It cannot produce HOLDS/VIOLATED. Use C1's existing envelope for the returned
`list[Finding]`; `result.to_dict()` is the richer checker-owned inspection format.

## Ops-state and deferred dispatch

`OpsWord` separates low-two-bit `OpsState` from the **unshifted** QSEQ and records
32/64-bit width. Unknown QSEQ is `None`; it cannot be encoded as a known word.
`Fact`, `Claim`, `Assessment` and `OpsState` reject boolean conversion.

The provisional v7.1 policy distinguishes these normal source operations:

| Before -> after | Primitive | Function and ext.c lines | Additional premise |
| --- | --- | --- | --- |
| NONE -> QUEUEING | set | do_enqueue_task:1942 | exact task rq; new sequence; old full word zero |
| QUEUEING -> QUEUED | set_release | do_enqueue_task:1964 | same QSEQ; exact task rq |
| NONE -> NONE | set_release | dispatch_enqueue:1643; dispatch_to_local_dsq:2622 | direct/deferred-local dispatch; clear QSEQ; exact task rq |
| QUEUEING -> NONE | set_release | direct_dispatch:1849; dispatch_enqueue:1643 | clear QSEQ; exact task rq |
| QUEUED -> DISPATCHING | cmpxchg | finish_dispatch:2724-2725 | explicit success; expected full word; buffered QSEQ match; clears QSEQ |
| QUEUED -> NONE | cmpxchg | ops_dequeue:2109-2110 | custody and exact task rq; clear QSEQ; **no dispatch-buffer requirement** |
| DISPATCHING -> NONE | set_release | dispatch_enqueue:1643; dispatch_to_local_dsq:2622 | derived ownership; committed DSQ membership or published holding-CPU marker |

The select_cpu direct-dispatch route can remain NONE: `select_task_rq_scx:3353`
records `SCX_DSQ_LOCAL`, and `do_enqueue_task:1918-1919` jumps to `direct:1968`
before the QUEUEING store at 1942. `direct_dispatch:1868` passes
`SCX_ENQ_CLEAR_OPSS`, so `dispatch_enqueue:1643` releases NONE over NONE. The
source comment at 1639 mentions QUEUEING/DISPATCHING but does not enumerate this
legal route.

Deferred direct dispatch to another CPU's local DSQ also leaves the state NONE:
`direct_dispatch:1842-1843` accepts NONE, or 1849 clears QUEUEING after
`ops.enqueue()`. It queues `p` on its task rq's `ddsp_deferred_locals` at 1859.
`process_ddsp_deferred_locals:3985-3990` removes that entry and calls
`dispatch_to_local_dsq` with that rq locked. The same-rq route at 2597 and the
global-DSQ affinity fallback at 2604 reach the release at 1643. The lock-switching
route instead sets `holding_cpu` at 2619 and releases NONE over NONE at 2622,
before the possible rq switch at 2625-2628. On this deferred route, the held rq
is the task's rq (`locked_rq == rq == src_rq`); a lock on another rq does not
satisfy the policy. The source precondition is supported by the deferred-list
ownership and rq locking, including the explicit lock in `deferred_irq_workfn`
at 1139-1141, not by treating the lockdep assertion at 3969 as an acquisition.

Both NONE-to-NONE edges require these separately modeled object/entry/path
facts, QSEQ cleared and the specific task rq held. They do not permit arbitrary
self-stores or establish a legal entry state for every caller. In particular,
the `finish_dispatch` route still needs a derived DISPATCHING claim and its
DSQ/holding-CPU handoff evidence. The helper-store tests are explicit synthetic
models, not extracted executions of the complete deferred route.

`direct_dispatch:1852-1854` also WARNs and forces NONE for unexpected states.
The policy labels this recovery separately from normal transitions; WARN is not
prevention. An unmatched transition at a modeled closed-policy site is invalid
under that model. An unsupported site, primitive, policy or path is UNKNOWN.

A CAS attempt does not grant ownership. An explicit failed CAS preserves the
actual prior word and grants no new claim; an inconsistent failure against an
unchanged equal word is UNKNOWN. A successful dispatch CAS grants a claim only
when all modeled preconditions are established. Merely reading DISPATCHING or
asserting it on entry does not identify the owning CPU.

Buffer insertion captures a task/destination/QSEQ entry without changing
ops_state. The later finish_dispatch claim, holding_cpu publication, release,
rq-lock switch, CPU/task-rq revalidation and local insertion are separate steps.
Dropping a lock invalidates rq/holding-CPU observations. A matching explicit
recheck is required before the mover can clear its marker. A dequeue stealing
the marker is distinct from that mover continuation.

Release and acquire reads are distinguished from plain reads. A synchronization
record becomes true **under the model** only for an explicit matching read-from
link to a modeled release with no outstanding evidence gaps. This does not
implement LKMM or prove that a real concurrent execution reads that release.

## DSQ membership, protection and accounting

The model keeps `p->scx.dsq`, list linkage, priority linkage, and `dsq->nr`
separate. `None` linkage means unknown; an empty tuple means known empty. List
and priority nodes may both belong to the same DSQ, counted once. Membership in
two different DSQs is invalid under a complete model.

A nonlocal DSQ needs its specific DSQ lock; a local DSQ needs its owning rq's
specific lock. C3 `LockIdentity` and explicit lock-to-object bindings are reused.
Different rq/DSQ/task identities never alias by spelling or lock class.
Assertions check preconditions and never acquire locks. Missing identities or
aliases remain UNKNOWN; lockdep checks are not runtime ownership observations.

Fresh enqueue requires empty linkage and a NULL DSQ pointer. Legal relinking may
retain the source DSQ pointer after unlinking, then acquire the destination
membership and replace that pointer. Source and destination protectors remain
separate. Priority/list linkage, count updates and pointer commit are separate
operations, so temporary states are not mistaken for two ownerships.

Count checking requires an explicit closed-world scope containing every member;
a few extracted tasks cannot establish a DSQ's total count. Unfinished link/count
transactions create a scope gap. List primitives also affect neighboring nodes;
this foundation does not verify all neighboring-task identities or cursor paths.

Deferred-local linkage is outside the DSQ policy: `direct_dispatch:1859` adds
`p->scx.dsq_list.node` to `rq->scx.ddsp_deferred_locals`, and
`dispatch_dequeue:1681` removes it on cancellation;
`process_ddsp_deferred_locals:3985` removes it before processing. These are not
DSQ membership sites. Modeling them as DSQ link/unlink operations yields UNKNOWN;
deferred-list ownership and cancellation require a separate model.

## Control flow, provenance and trust

Every expanded frame must account for its recorded ordered events, including
explicitly skipped events on a selected branch. Exact adjacency edges and direct
call events, cleanup on return, branch outcomes, atomic results and object
bindings are independent inputs. Adjacency lists are never executed as ordered
calls. Unknown branches, indirect/opaque calls, absent bodies, recursion,
unsupported stack changes, unverified cleanup and budget exhaustion preserve
UNKNOWN. A guard needs a reviewed immediate-return decision; WARN/scx_error names
never imply termination. Callee-acquired locks cannot escape as definitely held
without verified release semantics. Paths are assessed separately, without an
implicit join or a claim that all feasible paths were enumerated.

`PathEvidence` flags are **caller-supplied model premises**, not a certificate
of extraction correctness or source verification. All flags, including explicit
interference accounting, are required for definite *model* results; assumptions,
gaps and missing configuration block those results. Metadata fingerprints only
bind bytes; they do not establish a trusted build or producer. This API has no
authenticated evidence importer. Even manually setting every flag never upgrades
exported kernel findings above UNKNOWN.

The deterministic `max_steps` budget limits semantic steps **per explicit path**;
remaining steps receive UNKNOWN records. Input validation and coverage reporting
still inspect the supplied model. No automatic path enumeration or summaries are
performed. Large explicit input still costs time proportional to its size.

## Source evidence and catalog integration

Only provisional Linux v7.1 commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6` is supported. C5 reads the repository
pins and rejects mismatching graph, model, policy, source-reference or catalog
versions/full commits. It does not change the course-kernel decision or pins.

Evidence was inspected at that exact commit, not inferred from the illustrative
fixture:

- [ext_internal.h:1303-1364](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext_internal.h#L1303): release/acquire comments, state constants, masks and QSEQ layout.
- [ext.c:1518-1662](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L1518): dispatch_enqueue and task_unlink_from_dsq; WARNs, nonlocal locking, list/priq stores, pointer commit and release. Count stores are dsq_inc_nr:1370 and dsq_dec_nr:1408.
- [ext.c:1818-1968](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L1818): task-rq locking context, direct dispatch, recovery and queueing publication. The select_cpu route skips QUEUEING; [3350-3353](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L3350) records a default direct dispatch. Deferred-local writes at 1859/1681 are not DSQ membership and remain unsupported.
- [ext.c:2083-2130](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L2083): ops_dequeue's acquire, independent custody and CAS conditions; BUG is a stop, not a safe recovery.
- [ext.c:2255-2267](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L2255): retained source pointer and local relink under specific source-DSQ/destination-rq preconditions.
- [ext.c:2414-2427](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L2414), [2619-2640](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L2619): holding_cpu claims, releasing DISPATCHING before locking rq, and ownership revalidation. dispatch_dequeue:1690/1713 may clear the marker.
- [ext.c:3965-3990](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L3965): processing deferred direct dispatch under its rq lock. NONE remains NONE through the 2622 release or the fallback via 2604 to 1643. This is distinct from a DISPATCHING handoff out of finish_dispatch.
- [ext.c:2695-2746](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L2695): finish_dispatch's captured-QSEQ guard, CAS and handoff.
- [ext.c:8143-8148](https://github.com/torvalds/linux/blob/8cd9520d35a6c38db6567e97dd93b1f11f185dc6/kernel/sched/ext.c#L8143): buffer snapshot, not an atomic ownership transfer.

`catalog_bindings()` matches I2 rules by applicable root plus exact struct/field,
access kind, instance and function/file/site range. It preserves rule/obligation
IDs, status, basis, `when`, obligation `note` and conjunctive `requires` without
compiling them into mandatory protection rules. `catalog_semantics_assessed` is always false.
The physical policy table independently checks the exact written field at a
source site. It supports both merged I2 IDs and #74's per-field splits; descriptive
broad ranges alone cannot validate a wrong field at that source line. Draft
serialization hypotheses are never installed as requirements. Textual reachability
notes pass through verbatim; they are not parsed as `core_only`, as proof of
reachability, or as proof that an obligation is irrelevant. In #74, `dequeue_claim`
and `waiter_acquire_dequeue` describe an indirect scheduler-hook route despite
having no direct-call path. That prose neither removes their descriptive bindings
nor establishes an analyzed path. Indirect reachability and its feasible effects
remain UNKNOWN unless separately modeled and evidenced; this engine does not
resolve indirect calls. Missing notes add no scope or reachability facts.

## Examples, validation and missing integration

```sh
python -m unittest checker.tests.test_state_transitions -v
python -m unittest discover -s checker/tests -v
python tools/validate_contracts.py
python -m checker check
python -m checker.state_transitions_demo
python -m checker.state_transitions_demo --source-example
```

The synthetic demo prints a valid release, successful dispatch claim, failed
claim with no ownership, invalid modeled transition, and incomplete UNKNOWN case.
Every exported verdict is UNKNOWN. `--source-example` is a **hand-copied,
incomplete single helper store** at do_enqueue_task:1964, explicitly not real
extraction, a complete helper CFG, or a kfunc execution trace. Its entry state,
QSEQ, lock, build configuration and full path remain unknown, so its assessment
and findings are UNKNOWN. Exit 0 means inspection output was printed.

Epic B must supply independently validated ordered events and exact sites,
values/masks/word widths, CAS outcomes, branch/return/cleanup edges, complete
callee effects, stable object bindings across frames, entry-state evidence,
configuration/build provenance and appropriate interference/read-from evidence.
A source line order or manually set completeness flag cannot substitute for CFG
or alias evidence. Merged Epic B output does not by itself establish the separate
path, identity and completeness evidence required by this model.

Epic A/#74 integration needs reviewed per-field site bindings and conjunctive
applicability/ownership semantics. A production adapter must assess every
applicable obligation and report missing coverage; this inspection helper does
not yet do so. Task lifecycle, cursor migration, full pointer-neighbor effects,
unbounded loops, all-path reachability and a complete concurrent memory model are
unsupported. Existing C2 callback permissions or entry locks alone cannot prove
these shared-state requirements. C6 classification and M1 preflight are independent
components and are neither imported nor modified here. No kernel runtime/LLVM/VM test or
whole-kernel safety claim is made by these demonstrations or unit tests.
