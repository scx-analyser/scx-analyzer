"""C5 synthetic closed-model tests. These are not kernel execution/proof tests."""
import copy
import json
import subprocess
import sys
import unittest
from dataclasses import replace
from types import ModuleType
from unittest.mock import patch

from checker.checkers import registered
from checker.context import LockState, SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from checker.lock_policy import LockIdentity
from checker.lockset import AnalysisSite, Lockset
from checker.runner import ROOT, load_data, validate
from checker.state_policy import (
    Assessment, DsqKind, DsqSpec, Fact, FieldSite, Identity, ObjectKind, OpsState, OpsWord,
    Pointer, Primitive, QseqRule, StatePolicy, Transition, catalog_bindings, v71_policy,
)
from checker.state_transitions import (
    Action, Binding, Claim, Decision, DsqState, EdgeKind, FlowEdge, Model, ModeledPath,
    Origin, PathEvidence, Step, TaskState, analyze, graph_digest,
)

P = Identity(ObjectKind.TASK, "synthetic:task0")
P2 = Identity(ObjectKind.TASK, "synthetic:task1")
RQ = Identity(ObjectKind.RQ, "synthetic:rq0")
RQ2 = Identity(ObjectKind.RQ, "synthetic:rq1")
D = Identity(ObjectKind.DSQ, "synthetic:dsq0")
LOCAL = Identity(ObjectKind.DSQ, "synthetic:local0")
OTHER = Identity(ObjectKind.DSQ, "synthetic:dsq_other")
CPU = Identity(ObjectKind.CPU, "synthetic:cpu0")
CPU2 = Identity(ObjectKind.CPU, "synthetic:cpu1")
L = LockIdentity("synthetic.rq0.lock")
L2 = LockIdentity("synthetic.rq1.lock")
DL = LockIdentity("synthetic.dsq0.lock")
DL2 = LockIdentity("synthetic.dsq_other.lock")
SPECS = (DsqSpec(D, DsqKind.NONLOCAL, DL), DsqSpec(LOCAL, DsqKind.LOCAL, L, RQ),
         DsqSpec(OTHER, DsqKind.NONLOCAL, DL2))
OBJECTS = ((L, RQ), (L2, RQ2), (DL, D), (DL2, OTHER))
BINDINGS = tuple(Binding(name, identity) for name, identity in
                 (("p", P), ("p2", P2), ("rq", RQ), ("rq2", RQ2), ("dsq", D),
                  ("local", LOCAL), ("other", OTHER), ("cpu", CPU), ("cpu2", CPU2)))


def task(ops=OpsWord(OpsState.NONE, 0), **kwargs):
    return TaskState(P, ops, RQ, Pointer.null(), (), (), Pointer.null(), **kwargs)


class Builder:
    def __init__(self, *, root="test_root", file="synthetic.c", entry=None, locks=None, dsqs=None):
        self.root, self.file = root, file
        self.graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT, "illustrative": True,
                      "generator": "C5 SYNTHETIC test model, not extraction", "roots": [root], "nodes": {}}
        self.steps = []
        self.entry = entry if entry is not None else task()
        self.locks = locks if locks is not None else Lockset.from_mapping(
            {L: LockState.KNOWN_HELD, L2: LockState.KNOWN_NOT_HELD,
             DL: LockState.KNOWN_HELD, DL2: LockState.KNOWN_NOT_HELD})
        self.dsqs = dsqs if dsqs is not None else tuple(DsqState(d, 0, True) for d in (D, LOCAL, OTHER))

    def add(self, action, *, function=None, path=None, line=None, event=None, **kwargs):
        function = function or self.root
        path = path or (self.root,)
        node = self.graph["nodes"].setdefault(function, {
            "kind": "kfunc" if function == self.root else "internal", "file": self.file, "events": [], "callees": []})
        line = line or len(node["events"]) + 1
        if event is None:
            if action == Action.OPS:
                event = {"kind": "atomic", "field": "task_struct.scx.ops_state",
                         "expr": "p", "op": kwargs["primitive"].value}
            elif action in (Action.ACQUIRE, Action.READ):
                event = {"kind": "atomic", "field": "task_struct.scx.ops_state", "expr": "p",
                         "op": "read_acquire" if action == Action.ACQUIRE else "read"}
            elif action == Action.BUFFER:
                event = {"kind": "write", "field": "scx_dsp_ctx.buf", "expr": "dspc", "op": "set"}
            elif action in (Action.LIST_LINK, Action.LIST_UNLINK):
                event = {"kind": "write", "field": "task_struct.scx.dsq_list.node", "expr": "p",
                         "op": "list_add" if action == Action.LIST_LINK else "list_del"}
            elif action in (Action.PRIQ_LINK, Action.PRIQ_UNLINK):
                event = {"kind": "write", "field": "task_struct.scx.dsq_priq", "expr": "p",
                         "op": "rb_insert" if action == Action.PRIQ_LINK else "rb_erase"}
            elif action == Action.POINTER:
                event = {"kind": "write", "field": "task_struct.scx.dsq", "expr": "p", "op": "set"}
            elif action == Action.COUNT:
                expression = {D: "dsq", LOCAL: "local", OTHER: "other"}[kwargs["dsq"]]
                event = {"kind": "write", "field": "scx_dispatch_q.nr", "expr": expression, "op": "write_once"}
            elif action in (Action.HOLDING, Action.CLAIM_DSQ, Action.STEAL):
                event = {"kind": "write", "field": "task_struct.scx.holding_cpu", "expr": "p", "op": "set"}
            elif action == Action.RECHECK:
                event = {"kind": "guard", "cond": "holding_cpu == cpu && task_rq == src_rq", "action": "return"}
            else:
                raise ValueError("test needs explicit control event")
        event = {**event, "line": line}
        index = len(node["events"])
        node["events"].append(event)
        if event["kind"] == "call":
            node["callees"].append({"kind": "direct", "target": event["target"], "line": line})
        if action in (Action.OPS, Action.ACQUIRE, Action.READ, Action.BUFFER, Action.LIST_LINK, Action.LIST_UNLINK,
                      Action.PRIQ_LINK, Action.PRIQ_UNLINK, Action.POINTER, Action.HOLDING, Action.RECHECK,
                      Action.CLAIM_DSQ, Action.STEAL):
            kwargs.setdefault("task", P)
        kwargs.setdefault("bindings", BINDINGS)
        step = Step("s"+str(len(self.steps)), AnalysisSite(self.root, path, function, self.file, line, index),
                    action, SourceReference(self.file, function, line, line), **kwargs)
        self.steps.append(step)
        return step

    def build(self, *, policy=None, evidence=None, config="a"*64):
        if policy is None:
            n, q, b, d = OpsState
            transitions = tuple(Transition(before, after, primitive, function, 1, 10000, qseq, rq, custody)
                for function in self.graph["nodes"] for before, after, primitive, qseq, rq, custody in (
                    (n, q, Primitive.SET, QseqRule.NEW, True, False),
                    (q, b, Primitive.RELEASE, QseqRule.PRESERVE, True, False),
                    (q, n, Primitive.RELEASE, QseqRule.CLEAR, True, False),
                    (b, d, Primitive.CMPXCHG, QseqRule.DISPATCH, False, False),
                    (b, n, Primitive.CMPXCHG, QseqRule.CLEAR, True, True),
                    (d, n, Primitive.RELEASE, QseqRule.CLEAR, False, False)))
            sites = {FieldSite(name, e["line"], e["line"], e["field"], e["kind"])
                     for name, node in self.graph["nodes"].items() for e in node["events"] if "field" in e}
            policy = StatePolicy("I2.synthetic.protocol", transitions, tuple(sorted(sites)), SPECS, synthetic=True)
        edges = []
        for a, b in zip(self.steps, self.steps[1:]):
            kind = (EdgeKind.NEXT if a.site.path == b.site.path else
                    EdgeKind.CALL if len(a.site.path) < len(b.site.path) else EdgeKind.RETURN)
            edges.append(FlowEdge(a.id, b.id, kind, a.reference, True))
        path = ModeledPath("path", self.root, CPU, tuple(self.steps), tuple(edges), (self.entry,), self.dsqs,
                           self.locks, OBJECTS,
                           evidence or PathEvidence(Origin.SYNTHETIC, True, True, True, True,
                                                    interference_accounted=True))
        return self.graph, policy, Model(graph_digest(self.graph), (path,), config)

    def run(self, **kwargs):
        graph, policy, model = self.build(**kwargs)
        return analyze(graph, policy, model)


def statuses(result):
    return [a.assessment for a in result.paths[0].accesses]


def dispatch_prefix(builder, *, outcome=Fact.TRUE, qseq=7, expected=None):
    builder.add(Action.BUFFER, dsq=D, buffer_id="entry")
    builder.add(Action.OPS, primitive=Primitive.CMPXCHG, outcome=outcome,
                expected=expected or OpsWord(OpsState.QUEUED, qseq),
                word=OpsWord(OpsState.DISPATCHING, 0), buffer_id="entry")


class OpsTests(unittest.TestCase):
    def test_state_bits_and_QSEQ_are_separate_for_both_word_sizes(self):
        for bits in (32, 64):
            for state in OpsState:
                word = OpsWord.decode((123 << 2) | int(state), bits=bits)
                self.assertEqual(state, word.state)
                self.assertEqual(123, word.qseq)
                self.assertEqual((123 << 2) | int(state), word.encode())
            self.assertEqual((1 << (bits-2))-1, OpsWord.decode((1 << bits)-1, bits=bits).qseq)

    def test_queueing_to_queued_uses_release_and_preserves_sequence(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 7)))
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 7))
        r = b.run()
        self.assertEqual([Assessment.VALID], statuses(r))
        self.assertEqual(OpsWord(OpsState.QUEUED, 7), r.paths[0].tasks[0].ops)

    def test_plain_set_is_not_a_release_and_wrong_qseq_is_detected(self):
        for primitive, qseq in ((Primitive.SET, 7), (Primitive.RELEASE, 8)):
            b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 7)))
            b.add(Action.OPS, primitive=primitive, word=OpsWord(OpsState.QUEUED, qseq))
            self.assertEqual(Assessment.INVALID, statuses(b.run())[0])

    def test_successful_cmpxchg_claim_clears_qseq(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b)
        r = b.run()
        self.assertEqual([Assessment.VALID, Assessment.VALID], statuses(r))
        self.assertEqual(Claim.OWNED, r.paths[0].tasks[0].claim)
        self.assertEqual(CPU, r.paths[0].tasks[0].claim_cpu)
        self.assertEqual(OpsWord(OpsState.DISPATCHING, 0), r.paths[0].tasks[0].ops)

    def test_buffered_insert_is_not_an_ownership_transfer(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        b.add(Action.BUFFER, dsq=D, buffer_id="entry")
        r = b.run()
        self.assertEqual(Claim.NONE, r.paths[0].tasks[0].claim)
        self.assertEqual(OpsWord(OpsState.QUEUED, 7), r.paths[0].tasks[0].ops)

    def test_failed_cmpxchg_preserves_word_and_never_claims(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b, outcome=Fact.FALSE, expected=OpsWord(OpsState.QUEUED, 7))
        # A strong CAS cannot fail against an unchanged matching word.
        r = b.run()
        self.assertEqual(Assessment.UNKNOWN, statuses(r)[-1])
        self.assertEqual(OpsWord(OpsState.QUEUED, 7), r.paths[0].tasks[0].ops)
        self.assertEqual(Claim.NONE, r.paths[0].tasks[0].claim)
        # A different actual word is a legal failed attempt (with dequeue's
        # independent full-word expected value and custody/rq preconditions).
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 8)))
        b.add(Action.OPS, primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 7),
              word=OpsWord(OpsState.NONE, 0), outcome=Fact.FALSE, custody=Fact.TRUE)
        r = b.run()
        self.assertEqual([Assessment.VALID], statuses(r))
        self.assertEqual(OpsWord(OpsState.QUEUED, 8), r.paths[0].tasks[0].ops)
        self.assertEqual(Claim.NONE, r.paths[0].tasks[0].claim)

    def test_unknown_cmpxchg_outcome_cannot_manufacture_claim(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b, outcome=Fact.UNKNOWN)
        r = b.run()
        self.assertEqual(Assessment.UNKNOWN, statuses(r)[-1])
        self.assertEqual(Claim.UNKNOWN, r.paths[0].tasks[0].claim)

    def test_wrong_dispatch_snapshot_does_not_prove_ownership(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        b.add(Action.BUFFER, dsq=D, buffer_id="entry")
        # A later atomic read observes a newer queue generation.
        b.add(Action.ACQUIRE, primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 8))
        b.add(Action.OPS, primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 8),
              word=OpsWord(OpsState.DISPATCHING, 0), outcome=Fact.TRUE, buffer_id="entry")
        r = b.run()
        self.assertEqual(Assessment.INVALID, statuses(r)[-1])
        self.assertNotEqual(Claim.OWNED, r.paths[0].tasks[0].claim)

    def test_dispatching_qseq_is_zero_not_preserved(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        b.add(Action.BUFFER, dsq=D, buffer_id="entry")
        b.add(Action.OPS, primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 7),
              word=OpsWord(OpsState.DISPATCHING, 7), outcome=Fact.TRUE, buffer_id="entry")
        r = b.run()
        self.assertEqual(Assessment.INVALID, statuses(r)[-1])
        self.assertNotEqual(Claim.OWNED, r.paths[0].tasks[0].claim)

    def test_dequeue_does_not_require_dispatch_buffer_snapshot(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 99)))
        b.add(Action.OPS, primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 99),
              word=OpsWord(OpsState.NONE, 0), outcome=Fact.TRUE, custody=Fact.TRUE)
        self.assertEqual([Assessment.VALID], statuses(b.run()))

    def test_dequeue_custody_is_a_real_separate_precondition(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 99)))
        b.add(Action.OPS, primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 99),
              word=OpsWord(OpsState.NONE, 0), outcome=Fact.TRUE)
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run()))

    def test_illegal_transition_is_detected_only_under_complete_model(self):
        b = Builder(entry=task())
        b.add(Action.OPS, primitive=Primitive.SET, word=OpsWord(OpsState.DISPATCHING, 0))
        self.assertEqual([Assessment.INVALID], statuses(b.run()))
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run(evidence=PathEvidence())))

    def test_release_acquire_requires_explicit_matching_read_from(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3)))
        release = b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3))
        b.add(Action.ACQUIRE, primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 3), read_from=release.id)
        b.add(Action.ACQUIRE, primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 3))
        r = b.run()
        self.assertEqual([Assessment.VALID]*3, statuses(r))
        self.assertEqual(Fact.TRUE, r.paths[0].synchronization[0]["release_acquire_under_model"])
        self.assertEqual(Fact.UNKNOWN, r.paths[0].synchronization[1]["release_acquire_under_model"])

    def test_reader_can_observe_unchanged_state(self):
        b = Builder(entry=task(OpsWord(OpsState.DISPATCHING, 0)))
        b.add(Action.ACQUIRE, primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.DISPATCHING, 0))
        self.assertEqual([Assessment.VALID], statuses(b.run()))

    def test_plain_read_never_establishes_acquire_synchronization(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3)))
        release = b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3))
        b.add(Action.READ, primitive=Primitive.READ, word=OpsWord(OpsState.QUEUED, 3), read_from=release.id)
        r = b.run()
        self.assertEqual([Assessment.VALID]*2, statuses(r))
        self.assertEqual(Fact.UNKNOWN, r.paths[0].synchronization[0]["release_acquire_under_model"])

    def test_unverified_path_cannot_establish_release_acquire_pairing(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 7)))
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 7))
        b.add(Action.ACQUIRE, primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 7), read_from="s0")
        result = b.run(evidence=PathEvidence())
        self.assertEqual(Fact.UNKNOWN, result.paths[0].synchronization[0]["release_acquire_under_model"])
        self.assertTrue(all(s == Assessment.UNKNOWN for s in statuses(result)))

    def test_dispatch_release_requires_actual_modeled_handoff(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b)
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        self.assertEqual(Assessment.INVALID, statuses(b.run())[-1])
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b)
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=1)
        b.add(Action.POINTER, dsq=D, pointer=Pointer.to(D))
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        self.assertEqual([Assessment.VALID]*6, statuses(b.run()))

    def test_word_widths_cannot_be_silently_mixed(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3, 32)))
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3, 64))
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run()))

    def test_v71_source_site_recovery_is_not_a_normal_edge(self):
        b = Builder(root="direct_dispatch", file="kernel/sched/ext.c",
                    entry=task(OpsWord(OpsState.QUEUED, 5)))
        b.add(Action.OPS, line=1854, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        r = b.run(policy=v71_policy(dsqs=SPECS))
        self.assertEqual([Assessment.RECOVERY], statuses(r))
        self.assertEqual("unknown", r.to_findings()[0]["verdict"])

    def test_unclaimed_dispatching_entry_is_not_this_CPUs_ownership(self):
        b = Builder(entry=task(OpsWord(OpsState.DISPATCHING, 0)))
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run()))

    def test_acquire_of_another_state_invalidates_prior_dispatch_claim(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b)
        b.add(Action.ACQUIRE, primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 8))
        b.add(Action.HOLDING, cpu=CPU)
        r = b.run()
        self.assertEqual(Assessment.UNKNOWN, statuses(r)[-1])
        self.assertNotEqual(Claim.OWNED, r.paths[0].tasks[0].claim)


class V71DispatchReleaseTests(unittest.TestCase):
    """Hand-modeled helper stores, not extracted select_cpu execution traces."""

    @staticmethod
    def release(entry=None, **kwargs):
        b = Builder(root="dispatch_enqueue", file="kernel/sched/ext.c", entry=entry, **kwargs)
        b.add(Action.OPS, line=1643, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        return b

    def test_select_cpu_direct_dispatch_none_to_none_is_valid(self):
        # ext.c:1918-1919 bypasses QUEUEING at 1942; 1968 -> 1868 -> 1643.
        result = self.release().run(policy=v71_policy(dsqs=SPECS))
        self.assertEqual([Assessment.VALID], statuses(result))
        self.assertEqual(OpsWord(OpsState.NONE, 0), result.paths[0].tasks[0].ops)
        self.assertNotEqual(Claim.OWNED, result.paths[0].tasks[0].claim)

    def test_queueing_to_none_release_remains_valid(self):
        b = self.release(task(OpsWord(OpsState.QUEUEING, 7)))
        self.assertEqual([Assessment.VALID], statuses(b.run(policy=v71_policy(dsqs=SPECS))))

    def test_dispatching_to_none_release_remains_valid_after_modeled_claim(self):
        # A synthetic driver derives ownership rather than asserting it on entry.
        # Only its helper-release edges come from v7.1; this is no kernel trace.
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)))
        dispatch_prefix(b)
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=1)
        b.add(Action.POINTER, dsq=D, pointer=Pointer.to(D))
        b.add(Action.CALL, event={"kind": "call", "target": "dispatch_enqueue"})
        b.add(Action.OPS, function="dispatch_enqueue", path=(b.root, "dispatch_enqueue"),
              line=1643, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        graph, policy, model = b.build()
        policy = replace(policy, transitions=tuple(t for t in policy.transitions
            if t.function != "dispatch_enqueue") + tuple(t for t in v71_policy().transitions
            if t.function == "dispatch_enqueue"))
        actual = statuses(analyze(graph, policy, model))
        self.assertEqual(Assessment.VALID, actual[-1])
        self.assertTrue(all(s == Assessment.VALID for s in actual))

    def test_new_edge_does_not_allow_other_states_sites_primitives_or_nonzero_qseq(self):
        cases = (
            (OpsState.QUEUED, "dispatch_enqueue", 1643, Primitive.RELEASE, 0),
            (OpsState.NONE, "direct_dispatch", 1849, Primitive.RELEASE, 0),
            (OpsState.NONE, "direct_dispatch", 1854, Primitive.RELEASE, 0),
            (OpsState.NONE, "do_enqueue_task", 1964, Primitive.RELEASE, 0),
            (OpsState.NONE, "dispatch_enqueue", 1643, Primitive.SET, 0),
            (OpsState.NONE, "dispatch_enqueue", 1643, Primitive.RELEASE, 9),
        )
        for before, function, line, primitive, qseq in cases:
            with self.subTest(before=before, function=function, line=line, primitive=primitive, qseq=qseq):
                b = Builder(root=function, file="kernel/sched/ext.c", entry=task(OpsWord(before, 0)))
                b.add(Action.OPS, line=line, primitive=primitive, word=OpsWord(OpsState.NONE, qseq))
                self.assertEqual([Assessment.INVALID], statuses(b.run(policy=v71_policy(dsqs=SPECS))))

    def test_missing_entry_lock_or_path_evidence_remains_unknown(self):
        for b, options in ((self.release(task(None)), {}),
                           (self.release(locks=Lockset()), {}),
                           (self.release(), {"evidence": PathEvidence()})):
            with self.subTest(entry=b.entry, locks=b.locks, options=options):
                self.assertEqual([Assessment.UNKNOWN], statuses(
                    b.run(policy=v71_policy(dsqs=SPECS), **options)))

    def test_none_release_requires_its_specific_task_rq(self):
        locks = Lockset.from_mapping({L: LockState.KNOWN_NOT_HELD, L2: LockState.KNOWN_HELD})
        self.assertEqual([Assessment.INVALID], statuses(
            self.release(locks=locks).run(policy=v71_policy(dsqs=SPECS))))

    def test_release_exports_remain_unknown_for_valid_invalid_and_unknown_models(self):
        for b in (self.release(), self.release(task(OpsWord(OpsState.QUEUED, 7))),
                  self.release(task(None)), self.release(locks=Lockset())):
            findings = b.run(policy=v71_policy(dsqs=SPECS)).to_findings()
            self.assertTrue(findings)
            for finding in findings:
                self.assertEqual("unknown", finding["verdict"])
                self.assertEqual("unknown", finding["static_or_runtime"])
                self.assertEqual(["unknown"], finding["enforcement"])

    def test_deferred_local_linkage_sites_remain_unknown(self):
        # These nodes belong to rq.scx.ddsp_deferred_locals, not a DSQ.
        for function, line, action in (("direct_dispatch", 1859, Action.LIST_LINK),
                                       ("dispatch_dequeue", 1681, Action.LIST_UNLINK),
                                       ("process_ddsp_deferred_locals", 3985, Action.LIST_UNLINK)):
            with self.subTest(function=function):
                b = Builder(root=function, file="kernel/sched/ext.c")
                b.add(action, line=line, dsq=LOCAL)
                self.assertEqual([Assessment.UNKNOWN], statuses(b.run(policy=v71_policy(dsqs=SPECS))))


class V71DeferredReleaseTests(unittest.TestCase):
    """Isolated modeled stores, not extracted deferred-dispatch executions."""

    @staticmethod
    def release(entry=None, *, line=2622, primitive=Primitive.RELEASE, qseq=0, **kwargs):
        b = Builder(root="dispatch_to_local_dsq", file="kernel/sched/ext.c", entry=entry, **kwargs)
        b.add(Action.OPS, line=line, primitive=primitive, word=OpsWord(OpsState.NONE, qseq))
        return b

    def test_deferred_none_to_none_release_is_valid_with_task_rq(self):
        # NONE survives 1842 (or the 1849 clear), deferred 1859 -> 3990 -> 2622.
        result = self.release().run(policy=v71_policy(dsqs=SPECS))
        self.assertEqual([Assessment.VALID], statuses(result))
        self.assertEqual(OpsWord(OpsState.NONE, 0), result.paths[0].tasks[0].ops)
        self.assertNotEqual(Claim.OWNED, result.paths[0].tasks[0].claim)

    def test_deferred_release_requires_its_specific_task_rq(self):
        locks = Lockset.from_mapping({L: LockState.KNOWN_NOT_HELD, L2: LockState.KNOWN_HELD})
        result = self.release(locks=locks).run(policy=v71_policy(dsqs=SPECS))
        self.assertEqual([Assessment.INVALID], statuses(result))
        self.assertIn("specific_task_rq_lock_required", result.paths[0].accesses[0].reasons)

    def test_deferred_release_with_missing_entry_lock_or_path_evidence_is_unknown(self):
        for b, options in ((self.release(task(None)), {}),
                           (self.release(locks=Lockset()), {}),
                           (self.release(), {"evidence": PathEvidence()})):
            with self.subTest(entry=b.entry, locks=b.locks, options=options):
                self.assertEqual([Assessment.UNKNOWN], statuses(
                    b.run(policy=v71_policy(dsqs=SPECS), **options)))

    def test_deferred_release_rejects_wrong_primitive_qseq_and_unsupported_state(self):
        for b in (self.release(primitive=Primitive.SET), self.release(qseq=9),
                  self.release(task(OpsWord(OpsState.QUEUEING, 7))),
                  self.release(task(OpsWord(OpsState.QUEUED, 7)))):
            with self.subTest(step=b.steps[0], entry=b.entry):
                self.assertEqual([Assessment.INVALID], statuses(b.run(policy=v71_policy(dsqs=SPECS))))

    def test_deferred_release_at_an_unsupported_site_remains_unknown(self):
        result = self.release(line=2623).run(policy=v71_policy(dsqs=SPECS))
        self.assertEqual([Assessment.UNKNOWN], statuses(result))

    def test_dispatching_release_keeps_derived_claim_and_handoff_requirements(self):
        # A synthetic driver derives ownership; only the helper's edges are v7.1.
        locks = Lockset.from_mapping({L: LockState.KNOWN_NOT_HELD, L2: LockState.KNOWN_HELD})
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)), locks=locks)
        dispatch_prefix(b)
        b.add(Action.CALL, event={"kind": "call", "target": "dispatch_to_local_dsq"})
        path = (b.root, "dispatch_to_local_dsq")
        b.add(Action.HOLDING, function="dispatch_to_local_dsq", path=path, line=2619, cpu=CPU)
        b.add(Action.OPS, function="dispatch_to_local_dsq", path=path, line=2622,
              primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        graph, policy, model = b.build()
        policy = replace(policy, transitions=tuple(t for t in policy.transitions
            if t.function != "dispatch_to_local_dsq") + tuple(t for t in v71_policy().transitions
            if t.function == "dispatch_to_local_dsq"))
        result = analyze(graph, policy, model)
        self.assertEqual([Assessment.VALID] * len(b.steps), statuses(result))
        self.assertEqual(Claim.RELEASED, result.paths[0].tasks[0].claim)

    def test_deferred_release_exports_only_unknown(self):
        for b in (self.release(), self.release(task(OpsWord(OpsState.QUEUED, 7))),
                  self.release(locks=Lockset())):
            findings = b.run(policy=v71_policy(dsqs=SPECS)).to_findings()
            self.assertTrue(findings)
            for finding in findings:
                self.assertEqual("unknown", finding["verdict"])
                self.assertEqual("unknown", finding["static_or_runtime"])
                self.assertEqual(["unknown"], finding["enforcement"])


class MembershipTests(unittest.TestCase):
    def test_fresh_enqueue_tracks_list_count_and_pointer_separately(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=1)
        b.add(Action.POINTER, dsq=D, pointer=Pointer.to(D))
        r = b.run()
        self.assertEqual([Assessment.VALID]*3, statuses(r))
        self.assertEqual(Pointer.to(D), r.paths[0].tasks[0].dsq)
        self.assertEqual((D,), r.paths[0].tasks[0].list_dsqs)
        self.assertFalse(r.paths[0].gaps)

    def test_priority_and_list_links_in_same_DSQ_are_legal_and_count_once(self):
        b = Builder()
        b.add(Action.PRIQ_LINK, dsq=D)
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=1)
        b.add(Action.POINTER, dsq=D, pointer=Pointer.to(D))
        r = b.run()
        self.assertEqual([Assessment.VALID]*4, statuses(r))
        self.assertEqual((D,), r.paths[0].tasks[0].priq_dsqs)
        self.assertEqual(1, next(d.count for d in r.paths[0].dsqs if d.identity == D))

    def test_valid_relink_retains_source_pointer_between_unlink_and_relink(self):
        initial = replace(task(), dsq=Pointer.to(D), list_dsqs=(D,))
        counts = (DsqState(D, 1, True), DsqState(LOCAL, 0, True))
        b = Builder(entry=initial, dsqs=counts)
        b.add(Action.LIST_UNLINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=-1)
        b.add(Action.LIST_LINK, dsq=LOCAL, source_dsq=D)
        b.add(Action.COUNT, dsq=LOCAL, delta=1)
        b.add(Action.POINTER, dsq=LOCAL, pointer=Pointer.to(LOCAL))
        r = b.run()
        self.assertEqual([Assessment.VALID]*5, statuses(r))
        self.assertEqual(Pointer.to(D), r.paths[0].accesses[0].after.dsq)
        self.assertEqual(Pointer.to(D), r.paths[0].accesses[2].after.dsq)
        self.assertEqual(Pointer.to(LOCAL), r.paths[0].tasks[0].dsq)
        self.assertFalse(r.paths[0].gaps)

    def test_unlink_keeps_pointer_until_explicit_clear(self):
        initial = replace(task(), dsq=Pointer.to(D), list_dsqs=(D,))
        b = Builder(entry=initial, dsqs=(DsqState(D, 1, True),))
        b.add(Action.LIST_UNLINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=-1)
        b.add(Action.POINTER, dsq=D, pointer=Pointer.null())
        r = b.run()
        self.assertEqual([Assessment.VALID]*3, statuses(r))
        self.assertEqual(Pointer.to(D), r.paths[0].accesses[0].after.dsq)
        self.assertEqual(Pointer.null(), r.paths[0].tasks[0].dsq)

    def test_simultaneous_membership_in_different_DSQS_is_invalid(self):
        initial = replace(task(), dsq=Pointer.to(D), list_dsqs=(D,))
        locks = Lockset.from_mapping({DL: LockState.KNOWN_HELD, DL2: LockState.KNOWN_HELD, L: LockState.KNOWN_HELD})
        b = Builder(entry=initial, locks=locks, dsqs=(DsqState(D, 1, True), DsqState(OTHER, 0, True)))
        b.add(Action.LIST_LINK, dsq=OTHER)
        r = b.run()
        self.assertEqual([Assessment.INVALID], statuses(r))
        self.assertEqual((D, OTHER), r.paths[0].tasks[0].list_dsqs)

    def test_local_and_nonlocal_need_the_correct_specific_protectors(self):
        for dsq, locks, expected in (
            (LOCAL, {L: LockState.KNOWN_HELD, DL: LockState.KNOWN_NOT_HELD}, Assessment.VALID),
            (LOCAL, {L: LockState.KNOWN_NOT_HELD, L2: LockState.KNOWN_HELD}, Assessment.INVALID),
            (D, {DL: LockState.KNOWN_NOT_HELD, L: LockState.KNOWN_HELD}, Assessment.INVALID),
            (D, {DL: LockState.KNOWN_HELD, L: LockState.KNOWN_NOT_HELD}, Assessment.VALID),
            (D, {}, Assessment.UNKNOWN),
        ):
            b = Builder(locks=Lockset.from_mapping(locks))
            b.add(Action.LIST_LINK, dsq=dsq)
            with self.subTest(dsq=dsq, locks=locks):
                self.assertEqual([expected], statuses(b.run()))

    def test_warn_does_not_prevent_a_bad_link_write(self):
        initial = replace(task(), dsq=Pointer.to(D), list_dsqs=(D,))
        b = Builder(entry=initial, dsqs=(DsqState(D, 1, True),))
        b.add(Action.DIAGNOSTIC, event={"kind": "warn", "msg": "already linked"}, decision=Decision.CONTINUE)
        b.add(Action.LIST_LINK, dsq=D)
        r = b.run()
        self.assertEqual(Assessment.INVALID, statuses(r)[-1])
        self.assertEqual((D, D), r.paths[0].tasks[0].list_dsqs)

    def test_count_requires_closed_world_and_cannot_be_assumed_from_link(self):
        b = Builder(dsqs=(DsqState(D, 20, False),))
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=1)
        self.assertEqual(Assessment.UNKNOWN, statuses(b.run())[-1])
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        r = b.run()
        self.assertIn("unfinished_membership_transaction_or_scope", r.paths[0].gaps)

    def test_pointer_cannot_be_committed_before_count_is_accounted(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.POINTER, dsq=D, pointer=Pointer.to(D))
        self.assertEqual(Assessment.INVALID, statuses(b.run())[-1])

    def test_unknown_linkage_is_not_empty_linkage(self):
        b = Builder(entry=replace(task(), list_dsqs=None))
        b.add(Action.LIST_LINK, dsq=D)
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run()))


class FlowAndProtocolTests(unittest.TestCase):
    def test_DSQ_holding_claim_requires_unlinked_retained_ownership(self):
        initial = replace(task(), dsq=Pointer.to(D), list_dsqs=(D,))
        b = Builder(entry=initial, dsqs=(DsqState(D, 1, True),))
        b.add(Action.LIST_UNLINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=-1)
        b.add(Action.CLAIM_DSQ, cpu=CPU, source_dsq=D)
        r = b.run()
        self.assertEqual([Assessment.VALID]*3, statuses(r))
        self.assertEqual(Pointer.to(CPU), r.paths[0].tasks[0].holding_cpu)
        self.assertNotEqual(Claim.OWNED, r.paths[0].tasks[0].claim)

    def test_false_recheck_does_not_grant_owned_handoff_continuation(self):
        initial = replace(task(), handoff_ready=Fact.TRUE, holding_cpu=Pointer.to(CPU2))
        b = Builder(entry=initial)
        b.add(Action.RECHECK, cpu=CPU, rq=RQ, observed_rq=RQ, pointer=Pointer.to(CPU2), outcome=Fact.FALSE)
        b.add(Action.HOLDING)
        r = b.run()
        self.assertEqual(Assessment.VALID, statuses(r)[0])
        self.assertEqual(Assessment.INVALID, statuses(r)[1])

    def test_success_recheck_needs_observed_rq_not_an_alias_guess(self):
        initial = replace(task(), handoff_ready=Fact.TRUE, holding_cpu=Pointer.to(CPU))
        b = Builder(entry=initial)
        b.add(Action.RECHECK, cpu=CPU, rq=RQ, observed_rq=RQ2, pointer=Pointer.to(CPU), outcome=Fact.TRUE)
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run()))

    def test_dequeue_can_steal_marker_but_mover_does_not_keep_owner_fact(self):
        initial = replace(task(), handoff_ready=Fact.TRUE, holding_cpu=Pointer.to(CPU))
        b = Builder(entry=initial)
        b.add(Action.STEAL)
        b.add(Action.RECHECK, cpu=CPU, rq=RQ, observed_rq=RQ, pointer=Pointer.null(), outcome=Fact.FALSE)
        r = b.run()
        self.assertEqual([Assessment.VALID]*2, statuses(r))
        self.assertEqual(Fact.FALSE, r.paths[0].tasks[0].handoff_verified)

    def test_deferred_dispatch_holding_cpu_release_recheck_and_local_handoff(self):
        locks = Lockset.from_mapping({L: LockState.KNOWN_NOT_HELD, L2: LockState.KNOWN_HELD, DL: LockState.KNOWN_HELD})
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)), locks=locks)
        dispatch_prefix(b)
        b.add(Action.HOLDING, cpu=CPU)
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.NONE, 0))
        b.add(Action.UNLOCK, lock=L2, event={"kind": "unlock", "lock": "rq", "expr": "rq2"})
        b.add(Action.LOCK, lock=L, event={"kind": "lock", "lock": "rq", "expr": "rq"})
        b.add(Action.RECHECK, cpu=CPU, rq=RQ, observed_rq=RQ, pointer=Pointer.to(CPU), outcome=Fact.TRUE)
        b.add(Action.HOLDING)
        b.add(Action.LIST_LINK, dsq=LOCAL)
        b.add(Action.COUNT, dsq=LOCAL, delta=1)
        b.add(Action.POINTER, dsq=LOCAL, pointer=Pointer.to(LOCAL))
        r = b.run()
        self.assertEqual([Assessment.VALID]*len(b.steps), statuses(r))
        final = r.paths[0].tasks[0]
        self.assertEqual(Claim.RELEASED, final.claim)
        self.assertEqual(Pointer.null(), final.holding_cpu)
        self.assertEqual(Pointer.to(LOCAL), final.dsq)

    def test_acquiring_task_rq_before_releasing_dispatching_is_invalid(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUED, 7)),
                    locks=Lockset.from_mapping({L: LockState.KNOWN_NOT_HELD}))
        dispatch_prefix(b)
        b.add(Action.LOCK, lock=L, event={"kind": "lock", "lock": "rq", "expr": "rq"})
        self.assertEqual(Assessment.INVALID, statuses(b.run())[-1])

    def test_conditional_unlock_needs_explicit_path_selection(self):
        for execute, conditional, expected in ((Fact.FALSE, Fact.FALSE, Assessment.VALID),
                                                (Fact.TRUE, Fact.TRUE, Assessment.INVALID),
                                                (Fact.TRUE, Fact.UNKNOWN, Assessment.UNKNOWN)):
            b = Builder()
            b.add(Action.LIST_LINK, dsq=D)
            b.add(Action.UNLOCK, lock=DL, execute=execute, conditional=conditional,
                  event={"kind": "unlock", "lock": "dsq", "expr": "dsq", "cond": "branch"})
            b.add(Action.COUNT, dsq=D, delta=1)
            with self.subTest(execute=execute, conditional=conditional):
                self.assertEqual(expected, statuses(b.run())[-1])

    def test_unknown_guard_warn_or_error_semantics_are_unknown(self):
        for action, event in ((Action.GUARD, {"kind": "guard", "cond": "x", "action": "return"}),
                              (Action.DIAGNOSTIC, {"kind": "error", "msg": "scx_error"}),
                              (Action.DIAGNOSTIC, {"kind": "warn", "msg": "WARN or BUG"})):
            b = Builder()
            b.add(action, event=event)
            b.add(Action.LIST_LINK, dsq=D)
            self.assertEqual(Assessment.UNKNOWN, statuses(b.run())[-1])

    def test_fallbacks_and_diagnostic_returns_never_fake_safe_termination(self):
        for action, event, decision in (
            (Action.GUARD, {"kind": "guard", "cond": "bad", "action": "fallback"}, Decision.CONTINUE),
            (Action.DIAGNOSTIC, {"kind": "error", "msg": "scx_error"}, Decision.RETURN),
            (Action.DIAGNOSTIC, {"kind": "warn", "msg": "WARN"}, Decision.RETURN),
        ):
            b = Builder()
            b.add(action, event=event, decision=decision)
            b.add(Action.LIST_LINK, dsq=D)
            self.assertEqual(Assessment.UNKNOWN, statuses(b.run())[-1])

    def test_skipping_an_unconditional_unlock_without_evidence_is_unknown(self):
        b = Builder()
        b.add(Action.UNLOCK, lock=DL, event={"kind": "unlock", "lock": "dsq", "expr": "dsq"}, execute=Fact.FALSE)
        b.add(Action.LIST_LINK, dsq=D)
        self.assertEqual(Assessment.UNKNOWN, statuses(b.run())[-1])

    def test_callee_return_preserves_caller_lock_without_acquisition(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3)))
        b.add(Action.CALL, event={"kind": "call", "target": "helper"})
        b.add(Action.GUARD, function="helper", path=("test_root", "helper"),
              event={"kind": "guard", "cond": "failure", "action": "return"}, decision=Decision.RETURN)
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3))
        r = b.run()
        self.assertEqual(Assessment.VALID, statuses(r)[-1])
        self.assertEqual(LockState.KNOWN_HELD, r.paths[0].locks.state(L))

    def test_unverified_return_cleanup_or_callee_acquisition_cannot_escape(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3)))
        b.add(Action.CALL, event={"kind": "call", "target": "helper"})
        b.add(Action.GUARD, function="helper", path=("test_root", "helper"),
              event={"kind": "guard", "cond": "failure", "action": "return"}, decision=Decision.RETURN)
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3))
        graph, policy, model = b.build()
        edges = tuple(replace(e, cleanup_accounted=False) if e.kind == EdgeKind.RETURN else e for e in model.paths[0].edges)
        model = replace(model, paths=(replace(model.paths[0], edges=edges),))
        self.assertEqual(Assessment.UNKNOWN, statuses(analyze(graph, policy, model))[-1])
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3)), locks=Lockset.from_mapping({L: LockState.KNOWN_NOT_HELD}))
        b.add(Action.CALL, event={"kind": "call", "target": "helper"})
        b.add(Action.LOCK, function="helper", path=("test_root", "helper"), lock=L,
              event={"kind": "lock", "lock": "rq", "expr": "rq"})
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3))
        self.assertEqual(Assessment.UNKNOWN, statuses(b.run())[-1])

    def test_assertions_never_acquire_locks(self):
        b = Builder(locks=Lockset())
        b.add(Action.ASSERT, lock=DL, event={"kind": "assert_held", "lock": "dsq", "expr": "dsq"})
        b.add(Action.LIST_LINK, dsq=D)
        r = b.run()
        self.assertEqual(Assessment.UNKNOWN, statuses(r)[-1])
        self.assertEqual(LockState.UNKNOWN, r.paths[0].locks.state(DL))

    def test_missing_callee_body_is_not_assumed_harmless(self):
        b = Builder()
        b.add(Action.CALL, event={"kind": "call", "target": "helper"})
        b.add(Action.LIST_LINK, dsq=D)
        b.graph["nodes"]["helper"] = {"kind": "internal", "file": "synthetic.c", "events": [], "callees": []}
        self.assertEqual(Assessment.UNKNOWN, statuses(b.run())[-1])

    def test_missing_event_and_boundary_never_become_success(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        graph, policy, model = b.build()
        for change in ("event", "boundary"):
            mutated = copy.deepcopy(graph)
            if change == "event":
                mutated["nodes"][b.root]["events"] = []
            else:
                mutated["nodes"][b.root]["kind"] = "boundary"
            result = analyze(mutated, policy, replace(model, graph_digest=graph_digest(mutated)))
            self.assertEqual([Assessment.UNKNOWN], statuses(result))

    def test_incomplete_cfg_or_unverified_alias_is_sticky_unknown(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        for evidence in (PathEvidence(), PathEvidence(Origin.SYNTHETIC, True, False, True, True),
                         PathEvidence(Origin.SYNTHETIC, True, True, False, True),
                         PathEvidence(Origin.SYNTHETIC, True, True, True, True, assumptions=("assumed rq",))):
            self.assertEqual([Assessment.UNKNOWN], statuses(b.run(evidence=evidence)))
        graph, policy, model = b.build()
        step = replace(model.paths[0].steps[0], bindings=())
        model = replace(model, paths=(replace(model.paths[0], steps=(step,)),))
        self.assertEqual([Assessment.UNKNOWN], statuses(analyze(graph, policy, model)))

    def test_interference_must_be_accounted_even_with_complete_event_flags(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        result = b.run(evidence=PathEvidence(Origin.REVIEWED, True, True, True, True))
        self.assertEqual([Assessment.UNKNOWN], statuses(result))
        self.assertIn("concurrent_interference_not_accounted", result.paths[0].gaps)

    def test_paths_have_independent_entry_states_and_budget_exhaustion_is_unknown(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        b.add(Action.COUNT, dsq=D, delta=1)
        graph, policy, model = b.build()
        first = model.paths[0]
        second = replace(first, id="second", locks=Lockset())
        result = analyze(graph, policy, replace(model, paths=(first, second)))
        self.assertEqual(Assessment.VALID, result.paths[0].accesses[0].assessment)
        self.assertEqual(Assessment.UNKNOWN, result.paths[1].accesses[0].assessment)
        limited = analyze(graph, policy, model, max_steps=1)
        self.assertEqual(Assessment.UNKNOWN, statuses(limited)[-1])
        self.assertIn("work_budget_exhausted", limited.paths[0].gaps)


class ContractsAndPolicyTests(unittest.TestCase):
    @staticmethod
    def updated_dequeue_catalog():
        # Reviewed #74 head 6dbc47a: project its two updated obligations onto
        # the real catalog so CI works before and after that PR merges.
        catalog = load_data(ROOT / "catalog/invariants/I2.yaml")
        rule = next(r for f in catalog["invariants"] for r in f["rules"]
                    if r["id"] == "I2.ops_state.transitions")
        notes = {
            "dequeue_claim": (
                "Not reachable from a kfunc root by direct calls: ops_dequeue() is called only from "
                "dequeue_task_scx() (2166) and set_next_task_scx() (2974), which are ext_sched_class hooks "
                "(.dequeue_task 4548, .set_next_task 4557). Through the indirect hook a kfunc does reach "
                "ops_dequeue(): scx_bpf_dsq_move_to_local -> consume_dispatch_q -> consume_remote_task 2433 "
                "-> move_remote_task_to_local_dsq -> deactivate_task 2291 -> dequeue_task (core.c 2197, "
                "p->sched_class->dequeue_task) -> dequeue_task_scx -> ops_dequeue 2166. p was on a DSQ "
                "there, so ops_state is NONE and 2109 is not taken (2083 is read, see waiter_acquire_dequeue). "
                "No path is listed: paths are direct-call chains, and this claim races with finish_dispatch "
                "(claim_qseq) outside any kfunc."),
            "waiter_acquire_dequeue": (
                "Not reachable from a kfunc root by direct calls: see dequeue_claim. 2083 is reached from a "
                "kfunc through the indirect sched_class->dequeue_task hook (scx_bpf_dsq_move_to_local -> ... "
                "-> deactivate_task 2291 -> dequeue_task_scx -> ops_dequeue 2166), where it reads NONE and "
                "the switch breaks. Only the acquire ordering is required; the read initializes opss and "
                "every state is then handled by the switch. Expected-accept case: the initial ops_dequeue read."),
        }
        dequeue = next(o for o in rule["obligations"] if o["id"] == "dequeue_claim")
        dequeue["note"] = notes["dequeue_claim"]
        # #74 split this read from wait_ops_state's acquire, with no predicate
        # requiring a successful read value or dispatch-buffer QSEQ match.
        rule["obligations"] = [o for o in rule["obligations"]
                               if o["id"] not in ("waiter_acquire", "waiter_acquire_dequeue")]
        rule["obligations"].append({
            "id": "waiter_acquire_dequeue",
            "access": {"struct": "task_struct", "fields": ["scx.ops_state"], "op": "atomic",
                       "ordering": "acquire", "instance": "p"},
            "sites": [{"function": "ops_dequeue", "file": "kernel/sched/ext.c", "line": 2083}],
            "basis": "documented",
            "evidence": [{"kind": "kernel_comment", "file": "kernel/sched/ext.c", "line": 2082,
                          "symbol": "ops_dequeue", "note": "acquire ensures that we see the preceding updates on QUEUED"}],
            "note": notes["waiter_acquire_dequeue"],
        })
        validate("catalog", catalog)
        return catalog, notes

    def test_updated_dequeue_notes_pass_through_without_reachability_inference(self):
        catalog, notes = self.updated_dequeue_catalog()
        for oid, line in (("dequeue_claim", 2109), ("waiter_acquire_dequeue", 2083)):
            bindings = catalog_bindings(catalog, root="scx_bpf_dsq_move_to_local", function="ops_dequeue",
                file="kernel/sched/ext.c", line=line, field="task_struct.scx.ops_state", kind="atomic", instance="p")
            binding = next(b for b in bindings if b["obligation_id"] == oid)
            self.assertEqual(notes[oid], binding["note"])
            self.assertFalse(binding["catalog_semantics_assessed"])
            self.assertNotIn("core_only", binding)
            self.assertNotIn("reachable", binding)
            self.assertNotIn("paths", binding)

    def test_absent_note_does_not_invent_scope_or_reachability(self):
        catalog, _ = self.updated_dequeue_catalog()
        for family in catalog["invariants"]:
            for rule in family["rules"]:
                for obligation in rule["obligations"]:
                    obligation.pop("note", None)
        bindings = catalog_bindings(catalog, root="scx_bpf_dsq_move_to_local", function="ops_dequeue",
            file="kernel/sched/ext.c", line=2109, field="task_struct.scx.ops_state", kind="atomic", instance="p")
        self.assertTrue(bindings)
        self.assertTrue(all(b.get("note") is None and "core_only" not in b for b in bindings))

    def test_indirect_dequeue_route_is_unknown_despite_descriptive_note(self):
        catalog, notes = self.updated_dequeue_catalog()
        b = Builder(root="scx_bpf_dsq_move_to_local", file="kernel/sched/ext.c",
                    entry=task(OpsWord(OpsState.QUEUED, 7)))
        # Synthetic abbreviated route, NOT a claimed extracted kernel path.
        b.add(Action.CALL, event={"kind": "call", "target": "ops_dequeue"})
        b.graph["nodes"][b.root]["callees"][0]["kind"] = "indirect"
        path = (b.root, "ops_dequeue")
        b.add(Action.ACQUIRE, function="ops_dequeue", path=path, line=2083,
              primitive=Primitive.ACQUIRE, word=OpsWord(OpsState.QUEUED, 7))
        b.add(Action.OPS, function="ops_dequeue", path=path, line=2109,
              primitive=Primitive.CMPXCHG, expected=OpsWord(OpsState.QUEUED, 7),
              word=OpsWord(OpsState.NONE, 0), outcome=Fact.TRUE, custody=Fact.TRUE)
        graph, policy, model = b.build(policy=v71_policy(dsqs=SPECS))
        result = analyze(graph, policy, model, catalog=catalog)
        self.assertIn("unresolved_direct_call", result.paths[0].gaps)
        for access, oid in zip(result.paths[0].accesses[1:], ("waiter_acquire_dequeue", "dequeue_claim")):
            self.assertEqual(Assessment.UNKNOWN, access.assessment)
            binding = next(c for c in access.catalog_bindings if c["obligation_id"] == oid)
            self.assertEqual(notes[oid], binding["note"])
            self.assertNotIn("core_only", binding)
        self.assertTrue(all(f["verdict"] == "unknown" and f["enforcement"] == ["unknown"]
                            for f in result.to_findings()))

    def test_draft_unsupported_policy_and_missing_config_are_unknown(self):
        b = Builder(entry=task(OpsWord(OpsState.QUEUEING, 3)))
        b.add(Action.OPS, primitive=Primitive.RELEASE, word=OpsWord(OpsState.QUEUED, 3))
        graph, policy, model = b.build()
        for changed in (replace(policy, draft=True), replace(policy, supported=False), replace(policy, transitions=())):
            self.assertEqual([Assessment.UNKNOWN], statuses(analyze(graph, changed, model)))
        self.assertEqual([Assessment.UNKNOWN], statuses(analyze(graph, policy, replace(model, config_digest=None))))

    def test_wrong_kernel_or_graph_provenance_is_rejected(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        graph, policy, model = b.build()
        for changed in (replace(model, source_commit="1"*40), replace(model, source_version="v7.2"),
                        replace(model, graph_digest="1"*64)):
            with self.assertRaises(ValueError):
                analyze(graph, policy, changed)
        with self.assertRaises(ValueError):
            analyze({**graph, "kernel_commit": "1"*40}, policy, model)
        with self.assertRaises(ValueError):
            analyze(graph, replace(policy, source_commit="1"*40), model)

    def test_exact_field_access_kind_source_line_and_object_binding(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        graph, policy, model = b.build()
        step = model.paths[0].steps[0]
        for altered in (replace(step, bindings=(Binding("p", P2), *BINDINGS[1:])),
                        replace(step, action=Action.POINTER, pointer=Pointer.to(D)),
                        replace(step, site=replace(step.site, line=99),
                                reference=SourceReference("synthetic.c", "test_root", 99, 99))):
            changed = replace(model, paths=(replace(model.paths[0], steps=(altered,)),))
            with self.assertRaises(ValueError):
                analyze(graph, policy, changed)

    def test_catalog_binding_preserves_ids_and_supports_split_obligations_without_cross_products(self):
        catalog = load_data(ROOT / "catalog/invariants/I2.yaml")
        root = "scx_bpf_dsq_move_to_local___v2"
        bound = catalog_bindings(catalog, root=root, function="move_local_task_to_local_dsq",
            file="kernel/sched/ext.c", line=2267, field="task_struct.scx.dsq", kind="write", instance="p")
        self.assertTrue({"relink_local", "relink_local_dsq"} & {b["obligation_id"] for b in bound})
        # A local copy with the #74 split's names and exact source pairs; this
        # tests interop, not an imported/modified Epic A catalog.
        updated = copy.deepcopy(catalog)
        for family in updated["invariants"]:
            for rule in family["rules"]:
                if rule["id"] == "I2.dsq_membership.single_dsq":
                    old = next((o for o in rule["obligations"] if o["id"] == "relink_local"), None)
                    if old is None:
                        continue  # #74 already merged: retain the reviewed split.
                    rule["obligations"].remove(old)
                    for name, field, line in (("relink_local_node", "scx.dsq_list.node", 2262),
                                              ("relink_local_dsq", "scx.dsq", 2267)):
                        new = copy.deepcopy(old)
                        new.update(id=name, access={**old["access"], "fields": [field]},
                                   sites=[{"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": line}])
                        rule["obligations"].append(new)
        bound = catalog_bindings(updated, root=root, function="move_local_task_to_local_dsq",
            file="kernel/sched/ext.c", line=2267, field="task_struct.scx.dsq", kind="write", instance="p")
        ids = {b["obligation_id"] for b in bound}
        self.assertIn("relink_local_dsq", ids)
        self.assertNotIn("relink_local_node", ids)
        self.assertTrue(all(b["catalog_semantics_assessed"] is False for b in bound))

    def test_source_policy_rejects_wrong_field_at_a_real_line(self):
        b = Builder(root="move_local_task_to_local_dsq", file="kernel/sched/ext.c")
        b.add(Action.POINTER, dsq=LOCAL, pointer=Pointer.to(LOCAL), line=2262)
        self.assertEqual([Assessment.UNKNOWN], statuses(b.run(policy=v71_policy(dsqs=SPECS))))

    def test_findings_stay_unknown_and_deterministic_without_mutating_inputs(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        graph, policy, model = b.build()
        original = copy.deepcopy((graph, policy, model))
        result = analyze(graph, policy, model)
        self.assertEqual(result.to_json(), analyze(graph, policy, model).to_json())
        self.assertEqual(original, (graph, policy, model))
        findings = result.to_findings()
        validate("findings", {"kernel_version": SOURCE_VERSION, "findings": findings})
        self.assertTrue(all(f["verdict"] == "unknown" and f["enforcement"] == ["unknown"] for f in findings))

    def test_empty_paths_keep_requested_root_unknown_coverage(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        graph, policy, model = b.build()
        findings = analyze(graph, policy, replace(model, paths=())).to_findings()
        self.assertEqual(["test_root"], [f["kfunc"] for f in findings])
        self.assertEqual("unknown", findings[0]["verdict"])

    def test_partially_modeled_roots_do_not_disappear(self):
        b = Builder()
        b.add(Action.LIST_LINK, dsq=D)
        graph, policy, model = b.build()
        graph["roots"].append("missing_model")
        graph["nodes"]["missing_model"] = {"kind": "kfunc", "callees": [], "events": []}
        result = analyze(graph, policy, replace(model, graph_digest=graph_digest(graph)))
        coverage = {f["kfunc"] for f in result.to_findings()}
        self.assertEqual({"test_root", "missing_model"}, coverage)

    def test_model_validation_and_boolean_guards(self):
        for state in OpsState:
            with self.assertRaises(TypeError):
                bool(state)
        for value in (Claim.OWNED, Fact.UNKNOWN, Pointer.null().state, Action.OPS, Assessment.VALID):
            with self.assertRaises(TypeError):
                bool(value)
        for fn in (lambda: OpsWord(0, 2), lambda: OpsWord(OpsState.QUEUED, True),
                   lambda: OpsWord(OpsState.QUEUED, 1 << 30, 32),
                   lambda: Identity(ObjectKind.TASK, "unknown"),
                   lambda: Pointer.to("rq"),
                   lambda: DsqSpec(LOCAL, DsqKind.LOCAL, L),
                   lambda: PathEvidence(origin="synthetic_model")):
            with self.assertRaises((ValueError, TypeError)):
                fn()

    def test_no_plugin_registration_or_dependency_on_C6_or_M1(self):
        watched = ("checker.enforcement", "checker.m1")
        # These optional modules need not exist on this branch. Also exercise
        # pre-existing module objects without creating a dependency on them.
        preloaded = {name: sys.modules.get(name, ModuleType(name)) for name in watched}
        for modules in ({}, preloaded):
            with self.subTest(preloaded=bool(modules)), patch.dict(sys.modules, modules):
                before_registry = registered()
                before_imports = {name: sys.modules[name] for name in watched if name in sys.modules}
                b = Builder()
                b.add(Action.LIST_LINK, dsq=D)
                b.run()
                after_imports = {name: sys.modules[name] for name in watched if name in sys.modules}
                self.assertEqual(before_registry, registered())
                self.assertEqual(before_imports, after_imports)

    def test_demos_are_explicit_models_and_export_unknown(self):
        from checker.state_transitions_demo import demo, source_demo
        synthetic = demo()
        self.assertTrue(synthetic["synthetic"])
        self.assertEqual(Claim.OWNED, synthetic["cases"]["dispatch_success"]["claim"])
        self.assertNotEqual(Claim.OWNED, synthetic["cases"]["dispatch_failed"]["claim"])
        self.assertEqual([Assessment.INVALID], synthetic["cases"]["illegal"]["assessments"])
        source = source_demo()
        self.assertTrue(source["manual_annotations"])
        self.assertFalse(source["kernel_safety_claim"])
        self.assertEqual("internal", source["findings"][0]["evidence"][0]["declared_root_kind"])
        self.assertTrue(all(f["verdict"] == "unknown" for f in source["findings"]))

    def test_demo_cli_portable_json(self):
        for args in ([], ["--source-example"]):
            result = subprocess.run([sys.executable, "-m", "checker.state_transitions_demo", *args],
                                    cwd=ROOT, capture_output=True, encoding="utf-8")
            self.assertEqual(0, result.returncode, result.stderr)
            data = json.loads(result.stdout)
            self.assertFalse(data["kernel_safety_claim"])


if __name__ == "__main__":
    unittest.main()
