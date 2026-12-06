"""C5 synthetic model results and a manual, incomplete v7.1 helper projection."""
import argparse
from dataclasses import replace
import json

from .context import LockState, SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from .lock_policy import LockIdentity
from .lockset import AnalysisSite, Lockset
from .state_policy import (
    Fact, FieldSite, Identity, ObjectKind, OpsState, OpsWord, Pointer, Primitive,
    QseqRule, StatePolicy, Transition, v71_policy,
)
from .state_transitions import (
    Action, Binding, FlowEdge, EdgeKind, Model, ModeledPath, Origin, PathEvidence,
    Step, TaskState, analyze, graph_digest,
)


def synthetic_case(name, *, complete=True, failed=False, illegal=False):
    task = Identity(ObjectKind.TASK, "synthetic:task")
    rq = Identity(ObjectKind.RQ, "synthetic:rq")
    dsq = Identity(ObjectKind.DSQ, "synthetic:dsq")
    cpu = Identity(ObjectKind.CPU, "synthetic:cpu")
    lock = LockIdentity("synthetic.rq.lock")
    bindings = (Binding("p", task), Binding("rq", rq), Binding("dsq", dsq))
    events, steps = [], []

    def add(action, event, **kwargs):
        index = len(events)
        event = {**event, "line": index + 1}
        events.append(event)
        steps.append(Step(f"s{index}", AnalysisSite(name, (name,), name, "synthetic.c", index+1, index),
                          action, SourceReference("synthetic.c", name, index+1, index+1),
                          bindings, task=task, **kwargs))

    dispatch = "dispatch" in name
    entry = TaskState(task, OpsWord(OpsState.QUEUED if dispatch else OpsState.QUEUEING, 7),
                      rq, Pointer.null(), (), (), Pointer.null())
    if dispatch:
        add(Action.BUFFER, {"kind": "write", "field": "scx_dsp_ctx.buf", "expr": "ctx", "op": "set"},
            dsq=dsq, buffer_id="entry")
        if failed:
            add(Action.ACQUIRE, {"kind": "atomic", "field": "task_struct.scx.ops_state", "expr": "p", "op": "read_acquire"},
                primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 8))
        add(Action.OPS, {"kind": "atomic", "field": "task_struct.scx.ops_state", "expr": "p", "op": "cmpxchg"},
            primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 7),
            word=OpsWord(OpsState.DISPATCHING, 0), outcome=Fact.FALSE if failed else Fact.TRUE, buffer_id="entry")
    else:
        add(Action.OPS, {"kind": "atomic", "field": "task_struct.scx.ops_state", "expr": "p", "op": "set_release"},
            primitive=Primitive.RELEASE, word=OpsWord(OpsState.DISPATCHING if illegal else OpsState.QUEUED, 7))
    graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT, "illustrative": True,
             "generator": "C5 SYNTHETIC model, NOT extraction", "roots": [name], "nodes": {
                 name: {"kind": "kfunc", "file": "synthetic.c", "callees": [], "events": events}}}
    transitions = (
        Transition(OpsState.QUEUEING, OpsState.QUEUED, Primitive.RELEASE, name, 1, 10, QseqRule.PRESERVE, True),
        Transition(OpsState.QUEUED, OpsState.DISPATCHING, Primitive.CMPXCHG, name, 1, 10, QseqRule.DISPATCH),
    )
    policy = StatePolicy("I2.synthetic.demo", transitions,
        tuple(FieldSite(name, e["line"], e["line"], e["field"], e["kind"]) for e in events), synthetic=True)
    edges = tuple(FlowEdge(a.id, b.id, EdgeKind.NEXT, a.reference, True) for a, b in zip(steps, steps[1:]))
    path = ModeledPath("synthetic-path", name, cpu, tuple(steps), edges, (entry,),
        locks=Lockset.from_mapping({lock: LockState.KNOWN_HELD}), lock_objects=((lock, rq),),
        evidence=PathEvidence(Origin.SYNTHETIC, complete, complete, complete, complete,
                              interference_accounted=complete))
    return analyze(graph, policy, Model(graph_digest(graph), (path,), "0"*64))


def demo():
    cases = {"release": synthetic_case("demo_release"), "dispatch_success": synthetic_case("demo_dispatch"),
             "dispatch_failed": synthetic_case("demo_dispatch_failed", failed=True),
             "illegal": synthetic_case("demo_illegal", illegal=True),
             "unknown": synthetic_case("demo_unknown", complete=False)}
    return {"synthetic": True, "kernel_safety_claim": False, "cases": {
        name: {"assessments": [a.assessment for a in result.paths[0].accesses],
               "final_ops": (None if result.paths[0].tasks[0].ops is None else
                             result.paths[0].tasks[0].ops.state.name),
               "claim": result.paths[0].tasks[0].claim,
               "exported_verdicts": [f["verdict"] for f in result.to_findings()]}
        for name, result in cases.items()}}


def source_inputs():
    # This one located store is copied by HAND from the pinned source. The
    # caller path, incoming state/rq lock, actual QSEQ, CFG and build are unknown.
    function, file = "do_enqueue_task", "kernel/sched/ext.c"
    task = Identity(ObjectKind.TASK, "manual:symbolic_p")
    cpu = Identity(ObjectKind.CPU, "manual:unspecified_cpu")
    graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT, "illustrative": True,
             "generator": "C5 MANUAL INCOMPLETE source helper projection, NOT extraction",
             "roots": [function], "nodes": {function: {"kind": "internal", "file": file, "callees": [],
                 "events": [{"kind": "atomic", "field": "task_struct.scx.ops_state", "expr": "p",
                             "op": "set_release", "line": 1964}]}}}
    step = Step("release", AnalysisSite(function, (function,), function, file, 1964, 0), Action.OPS,
                SourceReference(file, function, 1960, 1964), (Binding("p", task),), task=task,
                primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, None))
    path = ModeledPath("manual-helper-only", function, cpu, (step,), (), (TaskState(task),),
        evidence=PathEvidence(Origin.REVIEWED, gaps=("full_kfunc_path_CFG_entry_state_and_QSEQ_missing",)))
    return graph, v71_policy(), Model(graph_digest(graph), (path,))


def source_demo():
    graph, policy, model = source_inputs()
    result = analyze(graph, policy, model)
    return {"manual_annotations": True, "kernel_safety_claim": False,
            "scope": "ONE helper store, not a kfunc execution trace or full helper CFG",
            "result": result.to_dict(), "findings": result.to_findings()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-example", action="store_true")
    args = parser.parse_args(argv)
    print(json.dumps(source_demo() if args.source_example else demo(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
