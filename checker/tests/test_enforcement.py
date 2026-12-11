"""C6 contracts and adversarial premise tables, NOT Linux safety proofs.

ANALYSIS inputs below are synthetic doubles of a future trusted producer.
Current C2/C3/C4 and manual source examples never obtain that assurance.
"""
import copy
import itertools
import json
import subprocess
import sys
import unittest
from dataclasses import replace

from checker.checkers import registered
from checker.context import SOURCE_COMMIT, SOURCE_VERSION, SourceReference, KfuncGroup, get_context
from checker.enforcement import (
    AccessSite, Assurance, Basis, Classification, Coverage, ExecutionPath, Expectation,
    Fact, Mechanism, Observation, Provenance, Requirement, RequirementKind, Subject, bind_catalog,
    classify, graph_digest, subject_digest,
)
from checker.enforcement_inputs import observe_context, observe_guards, observe_lockset
from checker.runner import ROOT, load_data, validate


# Independent explicit list: no use of the implementation's phase sets/mapping.
ALTERNATIVES = (Mechanism.KFUNC_SET, Mechanism.VERIFIER, Mechanism.LOCK,
                Mechanism.GUARD, Mechanism.ATOMIC, Mechanism.SCX_ERROR)
BASES = {Mechanism.KFUNC_SET: Basis.CONTEXT_AND_REGISTRATION,
         Mechanism.VERIFIER: Basis.CONTEXT_AND_REGISTRATION,
         Mechanism.LOCK: Basis.DEFINITE_LOCK, Mechanism.GUARD: Basis.DOMINANCE,
         Mechanism.ATOMIC: Basis.ATOMIC_SEMANTICS, Mechanism.SCX_ERROR: Basis.PREVENTS_ACCESS}


def inputs(*, analysis=False, requirements=1, kind=RequirementKind.LOCK):
    graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT,
             "illustrative": not analysis, "generator": "SYNTHETIC C6 unit-test producer double",
             "roots": ["test_root"], "nodes": {"test_root": {
                 "kind": "kfunc", "file": "synthetic.c", "callees": [], "events": [
                     {"kind": "write", "field": "rq.synthetic", "expr": "synthetic:rq0", "line": 10}]}}}
    access_kind = "atomic" if kind == RequirementKind.ATOMIC else "write"
    if access_kind == "atomic":
        graph["nodes"]["test_root"]["events"][0].update(kind="atomic", op="set_release")
    source = Provenance(SOURCE_VERSION, SOURCE_COMMIT, graph_digest(graph), "a" * 64)
    site = AccessSite("test_root", "synthetic.c", 10, 0, "rq.synthetic", "synthetic:rq0", access_kind)
    subject = Subject("test_root", "I1", "I1.synthetic", site,
        tuple(Requirement(f"test/conjunct/{i}", "test", f"synthetic condition {i}",
                          kind if i % 2 == 0 else RequirementKind.CONTEXT) for i in range(requirements)),
        source, Expectation(Classification.RUNTIME, (Mechanism.LOCK,)))
    path = ExecutionPath("first", ("test_root",))
    assurance = Assurance.ANALYSIS if analysis else Assurance.SYNTHETIC
    coverage = Coverage(source, subject_digest(subject), (path,), assurance, True, True, True)
    return graph, subject, coverage


def observations(subject, coverage, positives=()):
    supported = {
        RequirementKind.CONTEXT: (Mechanism.KFUNC_SET, Mechanism.VERIFIER, Mechanism.GUARD, Mechanism.SCX_ERROR),
        RequirementKind.LOCK: (Mechanism.LOCK,),
        RequirementKind.PREDICATE: (Mechanism.GUARD, Mechanism.SCX_ERROR),
        RequirementKind.ATOMIC: (Mechanism.ATOMIC,),
    }
    return tuple(Observation(subject_digest(subject), requirement, path, subject.site,
        subject.provenance, mechanism,
        Fact.ESTABLISHED if mechanism in positives and mechanism in supported[requirement.kind] else Fact.EXCLUDED,
        BASES[mechanism] if mechanism in positives and mechanism in supported[requirement.kind] else Basis.EXHAUSTIVE_EXCLUSION, coverage.assurance,
        (SourceReference("synthetic.c", "test_root", 1, 10),), "Synthetic trusted premise, not source proof.")
        for requirement in subject.requirements for path in coverage.paths for mechanism in ALTERNATIVES)


def classify_inputs(positives=(), **kwargs):
    graph, subject, coverage = inputs(**kwargs)
    kinds = {Mechanism.KFUNC_SET: RequirementKind.CONTEXT, Mechanism.VERIFIER: RequirementKind.CONTEXT,
             Mechanism.LOCK: RequirementKind.LOCK, Mechanism.GUARD: RequirementKind.PREDICATE,
             Mechanism.SCX_ERROR: RequirementKind.PREDICATE, Mechanism.ATOMIC: RequirementKind.ATOMIC}
    selected = sorted({kinds[m] for m in positives}) or [RequirementKind.LOCK]
    if RequirementKind.ATOMIC in selected and subject.site.kind != "atomic":
        graph["nodes"]["test_root"]["events"][0].update(kind="atomic", op="set_release")
        subject = replace(subject, site=replace(subject.site, kind="atomic"),
                          provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
        coverage = replace(coverage, provenance=subject.provenance)
    subject = replace(subject, requirements=tuple(Requirement(f"test/{k.value}", "test", "synthetic "+k.value, k)
                                                 for k in selected))
    coverage = replace(coverage, subject_digest=subject_digest(subject))
    return classify(subject, observations(subject, coverage, positives), callgraph=graph, coverage=coverage)


class ClassificationTests(unittest.TestCase):
    def test_verified_static_only(self):
        result = classify_inputs((Mechanism.VERIFIER,), analysis=True)
        self.assertEqual(Classification.STATIC, result.classification)
        self.assertEqual("static", result.to_finding()["static_or_runtime"])
        self.assertEqual(["verifier"], result.to_finding()["enforcement"])
        self.assertEqual("unknown", result.to_finding()["verdict"])

    def test_verified_runtime_only(self):
        self.assertEqual(Classification.RUNTIME, classify_inputs((Mechanism.LOCK,)).classification)

    def test_verified_static_and_runtime(self):
        result = classify_inputs((Mechanism.KFUNC_SET, Mechanism.GUARD))
        self.assertEqual(Classification.BOTH, result.classification)
        self.assertEqual((Mechanism.GUARD, Mechanism.KFUNC_SET), result.mechanisms)

    def test_all_64_complete_mechanism_combinations_against_independent_truth_table(self):
        # Which phase contributes is fixed by the public contract, not enum names
        # returned by classify(). Every other mechanism is explicitly excluded.
        for bits in itertools.product((False, True), repeat=6):
            chosen = tuple(m for m, bit in zip(ALTERNATIVES, bits) if bit)
            expected = (Classification.BOTH if any(bits[:2]) and any(bits[2:]) else
                        Classification.STATIC if any(bits[:2]) else
                        Classification.RUNTIME if any(bits[2:]) else Classification.NONE)
            with self.subTest(bits=bits):
                self.assertEqual(expected, classify_inputs(chosen).classification)

    def test_no_evidence_never_becomes_none(self):
        graph, subject, coverage = inputs()
        for cov in (None, coverage):
            result = classify(subject, callgraph=graph, coverage=cov)
            self.assertEqual(Classification.UNKNOWN, result.classification)
            self.assertEqual(["unknown"], result.to_finding()["enforcement"])

    def test_exhaustively_excluded_mechanisms_can_be_none(self):
        result = classify_inputs(analysis=True)
        self.assertEqual(Classification.NONE, result.classification)
        self.assertEqual(["none"], result.to_finding()["enforcement"])
        self.assertEqual("none", result.to_finding()["static_or_runtime"])
        self.assertEqual("unknown", result.to_finding()["verdict"])

    def test_absence_requires_exhaustive_inventory_not_just_negative_records(self):
        graph, subject, coverage = inputs()
        evidence = observations(subject, coverage)
        coverage = replace(coverage, alternatives_complete=False)
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_unknown_other_phase_prevents_runtime_only_claim(self):
        graph, subject, coverage = inputs()
        evidence = tuple(o for o in observations(subject, coverage, (Mechanism.LOCK,))
                         if o.mechanism not in (Mechanism.KFUNC_SET, Mechanism.VERIFIER))
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_known_presence_does_not_require_excluding_alternatives_in_same_phase(self):
        graph, subject, coverage = inputs(kind=RequirementKind.PREDICATE)
        evidence = tuple(o for o in observations(subject, coverage, (Mechanism.GUARD,))
                         if o.mechanism in (Mechanism.GUARD, Mechanism.KFUNC_SET, Mechanism.VERIFIER))
        self.assertEqual(Classification.RUNTIME, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_warn_and_lockdep_never_count_as_prevention(self):
        graph, subject, coverage = inputs()
        for mechanism in (Mechanism.WARN, Mechanism.LOCKDEP):
            diagnostic = replace(observations(subject, coverage)[0], mechanism=mechanism,
                                 fact=Fact.ESTABLISHED, basis=Basis.DETECTION)
            result = classify(subject, (diagnostic,), callgraph=graph, coverage=coverage)
            self.assertEqual(Classification.UNKNOWN, result.classification)
            result = classify(subject, (*observations(subject, coverage), diagnostic), callgraph=graph, coverage=coverage)
            self.assertEqual(Classification.NONE, result.classification)
            self.assertEqual((Mechanism.NONE,), result.mechanisms)

    def test_scx_error_continuation_is_not_prevention(self):
        graph, subject, coverage = inputs(kind=RequirementKind.PREDICATE)
        evidence = tuple(replace(o, basis=Basis.CONTINUES) if o.mechanism == Mechanism.SCX_ERROR else o
                         for o in observations(subject, coverage, (Mechanism.SCX_ERROR,)))
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_scx_error_verified_early_return_can_prevent_the_exact_access(self):
        self.assertEqual(Classification.RUNTIME, classify_inputs((Mechanism.SCX_ERROR,)).classification)

    def test_unsupported_atomic_semantics_remain_unknown(self):
        graph, subject, coverage = inputs(kind=RequirementKind.ATOMIC)
        evidence = tuple(replace(o, basis=Basis.UNSUPPORTED) if o.mechanism == Mechanism.ATOMIC else o
                         for o in observations(subject, coverage, (Mechanism.ATOMIC,)))
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_atomic_proof_cannot_hide_unknown_opcode_or_plain_write(self):
        for operation in ("rmw", "unsupported", None, "plain-write"):
            graph, subject, coverage = inputs(kind=RequirementKind.ATOMIC)
            event = graph["nodes"]["test_root"]["events"][0]
            if operation == "plain-write":
                event["kind"] = "write"
                subject = replace(subject, site=replace(subject.site, kind="write"))
            elif operation is None:
                event.pop("op")
            else:
                event["op"] = operation
            subject = replace(subject, provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
            coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject))
            result = classify(subject, observations(subject, coverage, (Mechanism.ATOMIC,)), callgraph=graph, coverage=coverage)
            with self.subTest(operation=operation):
                self.assertEqual(Classification.UNKNOWN, result.classification)

    def test_static_requires_context_and_registration_not_just_set_membership(self):
        graph, subject, coverage = inputs(kind=RequirementKind.CONTEXT)
        evidence = tuple(replace(o, basis=Basis.UNSUPPORTED) if o.mechanism == Mechanism.KFUNC_SET else o
                         for o in observations(subject, coverage, (Mechanism.KFUNC_SET,)))
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_v71_legacy_kf_mask_is_unsupported_even_if_labelled_established(self):
        graph, subject, coverage = inputs()
        legacy = replace(observations(subject, coverage)[0], mechanism=Mechanism.KF_MASK, fact=Fact.ESTABLISHED)
        result = classify(subject, (*observations(subject, coverage), legacy), callgraph=graph, coverage=coverage)
        self.assertEqual(Classification.UNKNOWN, result.classification)
        self.assertIn("unsupported_mechanism:kf_mask", result.reasons)

    def test_context_permissions_never_discharge_a_field_lock_requirement(self):
        graph, subject, coverage = inputs(kind=RequirementKind.LOCK)
        evidence = tuple(replace(o, fact=Fact.ESTABLISHED, basis=Basis.CONTEXT_AND_REGISTRATION)
                         if o.mechanism == Mechanism.VERIFIER else o for o in observations(subject, coverage))
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_mechanism_for_a_different_requirement_kind_is_unsupported(self):
        for kind, mechanism in ((RequirementKind.PREDICATE, Mechanism.LOCK),
                                (RequirementKind.LOCK, Mechanism.ATOMIC),
                                (RequirementKind.ATOMIC, Mechanism.GUARD)):
            graph, subject, coverage = inputs(kind=kind)
            evidence = tuple(replace(o, fact=Fact.ESTABLISHED, basis=BASES[mechanism])
                             if o.mechanism == mechanism else o for o in observations(subject, coverage))
            with self.subTest(kind=kind, mechanism=mechanism):
                self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_none_and_unknown_labels_are_not_observed_mechanisms(self):
        graph, subject, coverage = inputs()
        for mechanism in (Mechanism.NONE, Mechanism.UNKNOWN):
            extra = replace(observations(subject, coverage)[0], mechanism=mechanism)
            self.assertEqual(Classification.UNKNOWN, classify(subject, (*observations(subject, coverage), extra),
                             callgraph=graph, coverage=coverage).classification)


class ScopeAndTrustTests(unittest.TestCase):
    def test_every_conjunct_requires_evidence(self):
        graph, subject, coverage = inputs(requirements=2)
        evidence = tuple(o for o in observations(subject, coverage, (Mechanism.LOCK,))
                         if o.requirement == subject.requirements[0])
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_mixed_static_and_runtime_conjuncts_contribute_to_complete_hybrid_enforcement(self):
        graph, subject, coverage = inputs(requirements=2)
        evidence = tuple(o for o in observations(subject, coverage, (Mechanism.LOCK,))
                         if o.requirement == subject.requirements[0]) + tuple(
            o for o in observations(subject, coverage, (Mechanism.VERIFIER,)) if o.requirement == subject.requirements[1])
        self.assertEqual(Classification.BOTH, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_protection_of_one_conjunct_cannot_hide_an_exhaustively_unenforced_conjunct(self):
        graph, subject, coverage = inputs(requirements=2)
        evidence = tuple(o for o in observations(subject, coverage, (Mechanism.LOCK,))
                         if o.requirement == subject.requirements[0]) + tuple(
            o for o in observations(subject, coverage) if o.requirement == subject.requirements[1])
        result = classify(subject, evidence, callgraph=graph, coverage=coverage)
        self.assertEqual(Classification.UNKNOWN, result.classification)
        self.assertIn("partially_protected_conjuncts_or_paths", result.reasons)

    def test_guard_on_only_one_possible_path_does_not_prove_enforcement(self):
        graph, subject, coverage = inputs(kind=RequirementKind.PREDICATE)
        second = ExecutionPath("second", ("test_root",))
        coverage = replace(coverage, paths=(*coverage.paths, second))
        evidence = tuple(o for o in observations(subject, coverage, (Mechanism.GUARD,)) if o.path.id == "first")
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_incomplete_cfg_or_budget_gap_never_produces_a_positive(self):
        graph, subject, coverage = inputs()
        for change in ({"paths_complete": False}, {"requirements_complete": False},
                       {"gaps": ("budget_exhausted",)}, {"gaps": ("incomplete_events",)},
                       {"assumptions": ("entry lock assumed",)}):
            changed = replace(coverage, **change)
            evidence = observations(subject, changed, (Mechanism.LOCK,))
            self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=changed).classification)

    def test_manual_or_unverified_inputs_cannot_be_promoted_by_completeness_flags(self):
        graph, subject, coverage = inputs(analysis=True)
        for assurance in (Assurance.MANUAL, Assurance.UNVERIFIED):
            changed = replace(coverage, assurance=assurance)
            self.assertEqual(Classification.UNKNOWN, classify(subject, observations(subject, changed, (Mechanism.LOCK,)),
                             callgraph=graph, coverage=changed).classification)

    def test_one_unverified_required_observation_is_not_trusted(self):
        graph, subject, coverage = inputs(analysis=True)
        evidence = tuple(replace(o, assurance=Assurance.MANUAL) if o.mechanism == Mechanism.LOCK else o
                         for o in observations(subject, coverage, (Mechanism.LOCK,)))
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_synthetic_classifications_export_only_unknown_production_enforcement(self):
        for mechanisms in ((), (Mechanism.LOCK,), (Mechanism.VERIFIER,), (Mechanism.LOCK, Mechanism.VERIFIER)):
            result = classify_inputs(mechanisms)
            finding = result.to_finding()
            self.assertEqual("unknown", finding["static_or_runtime"])
            self.assertEqual(["unknown"], finding["enforcement"])
            self.assertEqual(result.classification, finding["evidence"][0]["c6"]["classification"])

    def test_illustrative_graph_cannot_be_treated_as_verified_analysis(self):
        graph, subject, coverage = inputs()
        changed = replace(coverage, assurance=Assurance.ANALYSIS)
        result = classify(subject, observations(subject, changed, (Mechanism.LOCK,)), callgraph=graph, coverage=changed)
        self.assertEqual(Classification.UNKNOWN, result.classification)

    def test_synthetic_assurance_must_be_explicitly_labelled_in_graph(self):
        graph, subject, coverage = inputs(analysis=True)
        with self.assertRaisesRegex(ValueError, "illustrative"):
            classify(subject, callgraph=graph, coverage=replace(coverage, assurance=Assurance.SYNTHETIC))

    def test_source_and_configuration_mismatch_are_errors(self):
        graph, subject, coverage = inputs()
        for key, value in (("version", "v7.2"), ("commit", "b" * 40), ("config_digest", "b" * 64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                changed = replace(subject.provenance, **{key: value})
                classify(subject, callgraph=graph, coverage=replace(coverage, provenance=changed))
        for key, value in (("kernel_version", "v7.2"), ("kernel_commit", "b" * 40)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                classify(subject, callgraph={**graph, key: value}, coverage=coverage)
        del graph["kernel_commit"]
        with self.assertRaisesRegex(ValueError, "commit mismatch"):
            classify(subject, callgraph=graph, coverage=coverage)

    def test_missing_hashes_are_unknown_and_matching_hashes_alone_are_not_verified(self):
        graph, subject, coverage = inputs()
        for key in ("graph_digest", "config_digest"):
            source = replace(subject.provenance, **{key: None})
            changed = replace(subject, provenance=source)
            cov = replace(coverage, provenance=source, subject_digest=subject_digest(changed))
            result = classify(changed, observations(changed, cov, (Mechanism.LOCK,)), callgraph=graph, coverage=cov)
            self.assertEqual(Classification.UNKNOWN, result.classification)

    def test_observation_scope_object_criterion_and_path_cannot_be_rebound(self):
        graph, subject, coverage = inputs()
        item = observations(subject, coverage, (Mechanism.LOCK,))[2]
        for change in ({"site": replace(subject.site, object="synthetic:other_rq")},
                       {"requirement": replace(item.requirement, expression="lock on another DSQ")},
                       {"subject_digest": "b" * 64},
                       {"path": ExecutionPath("first", ("other_root",))}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                classify(subject, (replace(item, **change),), callgraph=graph, coverage=coverage)

    def test_coverage_cannot_be_reused_for_another_rule_or_requirement(self):
        graph, subject, coverage = inputs()
        for changed in (replace(subject, rule_id="I1.other"),
                        replace(subject, requirements=(replace(subject.requirements[0], expression="different condition"),))):
            with self.assertRaisesRegex(ValueError, "scope mismatch"):
                classify(changed, callgraph=graph, coverage=coverage)

    def test_reference_commit_and_missing_references_are_conservative(self):
        graph, subject, coverage = inputs()
        evidence = observations(subject, coverage, (Mechanism.LOCK,))
        wrong = replace(evidence[2], references=(SourceReference("synthetic.c", "test_root", 1, 10,
                                                                source_commit="b"*40),))
        with self.assertRaisesRegex(ValueError, "reference"):
            classify(subject, (wrong,), callgraph=graph, coverage=coverage)
        evidence = tuple(replace(o, references=()) if o.mechanism == Mechanism.LOCK else o for o in evidence)
        self.assertEqual(Classification.UNKNOWN, classify(subject, evidence, callgraph=graph, coverage=coverage).classification)

    def test_duplicate_conflicting_observations_are_rejected(self):
        graph, subject, coverage = inputs()
        item = observations(subject, coverage)[0]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            classify(subject, (item, replace(item, fact=Fact.ESTABLISHED)), callgraph=graph, coverage=coverage)

    def test_graph_event_site_contradictions_remain_errors(self):
        graph, subject, coverage = inputs()
        for key, value in (("field", "rq.wrong"), ("kind", "atomic"), ("line", 11), ("file", "wrong.c")):
            mutated = copy.deepcopy(graph)
            if key == "file":
                mutated["nodes"]["test_root"]["file"] = value
            else:
                mutated["nodes"]["test_root"]["events"][0][key] = value
            changed = replace(subject, provenance=replace(subject.provenance, graph_digest=graph_digest(mutated)))
            cov = replace(coverage, provenance=changed.provenance, subject_digest=subject_digest(changed))
            with self.subTest(key=key), self.assertRaises(ValueError):
                classify(changed, callgraph=mutated, coverage=cov)

    def test_unresolved_alias_blocks_every_definite_classification_despite_complete_evidence(self):
        # ANALYSIS is a synthetic producer double, not independently proved aliasing.
        cases = (((), 1, RequirementKind.LOCK, Classification.NONE),
                 ((Mechanism.LOCK,), 1, RequirementKind.LOCK, Classification.RUNTIME),
                 ((Mechanism.VERIFIER,), 1, RequirementKind.CONTEXT, Classification.STATIC),
                 ((Mechanism.LOCK, Mechanism.VERIFIER), 2, RequirementKind.LOCK, Classification.BOTH))
        for positives, count, kind, expected in cases:
            with self.subTest(expected=expected):
                graph, subject, coverage = inputs(analysis=True, requirements=count, kind=kind)
                baseline = classify(subject, observations(subject, coverage, positives),
                                    callgraph=graph, coverage=coverage)
                self.assertEqual(expected, baseline.classification)
                graph["nodes"]["test_root"]["events"][0]["expr"] = "synthetic:unresolved_rq"
                with self.assertRaisesRegex(ValueError, "fingerprint"):
                    classify(subject, callgraph=graph, coverage=coverage)
                subject = replace(subject, provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
                coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject))
                original = copy.deepcopy((graph, subject, coverage))
                result = classify(subject, observations(subject, coverage, positives),
                                  callgraph=graph, coverage=coverage)
                self.assertEqual(Classification.UNKNOWN, result.classification)
                self.assertIn("access_object_alias_unresolved", result.reasons)
                self.assertEqual((Mechanism.UNKNOWN,), result.mechanisms)
                self.assertEqual("unknown", result.to_finding()["static_or_runtime"])
                self.assertEqual("unknown", result.to_finding()["verdict"])
                self.assertEqual(original, (graph, subject, coverage))

    def test_wrong_access_function_still_raises(self):
        graph, subject, coverage = inputs(analysis=True)
        graph["nodes"]["other_helper"] = {**copy.deepcopy(graph["nodes"]["test_root"]), "kind": "internal"}
        subject = replace(subject, site=replace(subject.site, function="other_helper"),
                          provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
        coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject))
        with self.assertRaisesRegex(ValueError, "path does not connect"):
            classify(subject, callgraph=graph, coverage=coverage)

    def test_missing_object_missing_events_and_opaque_calls_are_unknown(self):
        for change in ("object", "events", "opaque", "unsequenced", "unordered"):
            graph, subject, coverage = inputs()
            node = graph["nodes"]["test_root"]
            if change == "object":
                del node["events"][0]["expr"]
            elif change == "events":
                node.pop("events")
            elif change == "opaque":
                node["callees"] = [{"kind": "direct", "target": "external", "line": 11}]
                graph["nodes"]["external"] = {"kind": "external", "callees": []}
            elif change == "unsequenced":
                node["events"].append({"kind": "call", "target": "missing", "line": 11})
            else:
                node["writes"] = ["rq.not_ordered"]
            source = replace(subject.provenance, graph_digest=graph_digest(graph))
            subject = replace(subject, provenance=source)
            coverage = replace(coverage, provenance=source, subject_digest=subject_digest(subject))
            self.assertEqual(Classification.UNKNOWN, classify(subject, observations(subject, coverage, (Mechanism.LOCK,)),
                             callgraph=graph, coverage=coverage).classification)

    def test_direct_calls_need_exact_recorded_source_sites(self):
        graph, subject, coverage = inputs()
        graph["nodes"]["helper"] = {**copy.deepcopy(graph["nodes"]["test_root"]), "kind": "internal"}
        graph["nodes"]["test_root"].update(events=[{"kind": "call", "target": "helper", "line": 2}],
                                           callees=[{"kind": "direct", "target": "helper", "line": 2}])
        subject = replace(subject, site=replace(subject.site, function="helper"),
                          provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
        coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject),
                           paths=(ExecutionPath("first", ("test_root", "helper"), (0,)),))
        result = classify(subject, observations(subject, coverage, (Mechanism.LOCK,)), callgraph=graph, coverage=coverage)
        self.assertEqual(Classification.RUNTIME, result.classification)
        for change in ("missing_line", "wrong_edge_line", "missing_source", "wrong_call_index", "missing_edge"):
            changed = copy.deepcopy(graph)
            cov = coverage
            node = changed["nodes"]["test_root"]
            if change == "missing_line":
                node["events"][0].pop("line")
            elif change == "wrong_edge_line":
                node["callees"][0]["line"] = 3
            elif change == "missing_source":
                node.pop("file")
            elif change == "wrong_call_index":
                cov = replace(cov, paths=(ExecutionPath("first", ("test_root", "helper"), (4,)),))
            else:
                node["callees"] = []
            bound = replace(subject, provenance=replace(subject.provenance, graph_digest=graph_digest(changed)))
            cov = replace(cov, provenance=bound.provenance, subject_digest=subject_digest(bound))
            with self.subTest(change=change):
                self.assertEqual(Classification.UNKNOWN, classify(bound, observations(bound, cov, (Mechanism.LOCK,)),
                                 callgraph=changed, coverage=cov).classification)

    def test_recursive_paths_remain_unknown(self):
        graph, subject, coverage = inputs()
        node = graph["nodes"]["test_root"]
        node["events"].append({"kind": "call", "target": "test_root", "line": 11})
        node["callees"] = [{"kind": "direct", "target": "test_root", "line": 11}]
        subject = replace(subject, provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
        coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject),
                           paths=(ExecutionPath("recursive", ("test_root", "test_root"), (1,)),))
        result = classify(subject, observations(subject, coverage, (Mechanism.LOCK,)), callgraph=graph, coverage=coverage)
        self.assertEqual(Classification.UNKNOWN, result.classification)
        self.assertIn("recursive_path_unsupported", result.reasons)

    def test_unsequenced_known_calls_and_nested_opaque_side_effects_stay_unknown(self):
        for change in ("unsequenced_edge", "nested_opaque"):
            graph, subject, coverage = inputs()
            node = graph["nodes"]["test_root"]
            node["callees"] = [{"kind": "direct", "target": "helper", "line": 2}]
            graph["nodes"]["helper"] = {"kind": "internal", "file": "synthetic.c", "events": [], "callees": []}
            if change == "nested_opaque":
                node["events"].append({"kind": "call", "target": "helper", "line": 2})
                graph["nodes"]["helper"].update(
                    events=[{"kind": "call", "target": "opaque", "line": 5}],
                    callees=[{"kind": "direct", "target": "opaque", "line": 5}])
                graph["nodes"]["opaque"] = {"kind": "boundary", "callees": []}
            subject = replace(subject, provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
            coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject))
            result = classify(subject, observations(subject, coverage, (Mechanism.LOCK,)), callgraph=graph, coverage=coverage)
            with self.subTest(change=change):
                self.assertEqual(Classification.UNKNOWN, result.classification)


class CatalogAndInteropTests(unittest.TestCase):
    def setUp(self):
        self.catalog = load_data(ROOT / "catalog/invariants/I1.yaml")
        self.site = AccessSite("scx_bpf_cpuperf_set", "kernel/sched/ext.c", 9458, 0,
                               "rq.scx.cpuperf_target", "rq")
        self.provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT)

    def bind(self, catalog=None, site=None):
        return bind_catalog(catalog or self.catalog, "scx_bpf_cpuperf_set", "I1.rq_scx.rq_lock",
                            site or self.site, self.provenance)

    def test_real_catalog_keeps_lock_and_snapshot_predicate_conjuncts(self):
        subject = self.bind()
        self.assertEqual({"cpuperf_target/locks/0", "cpuperf_target/predicates/0"},
                         {r.id for r in subject.requirements})
        lock = next(r for r in subject.requirements if "/locks/" in r.id)
        self.assertEqual({"lock": "rq", "instance": "rq", "state": "held"}, json.loads(lock.expression))
        predicate = next(r for r in subject.requirements if "/predicates/" in r.id)
        self.assertEqual("!locked_rq || rq == locked_rq", json.loads(predicate.expression)["expr"])

    def check_immed_count_alias(self, function, line, operation):
        # Manual isolated event projection, NOT an extracted or complete call path.
        root, file = "scx_bpf_dsq_move_to_local", "kernel/sched/ext.c"
        graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT,
                 "illustrative": True, "generator": "C6 MANUAL immed_count event projection; no CFG/call proof",
                 "roots": [root], "nodes": {
                     root: {"kind": "kfunc", "file": file, "events": [], "callees": []},
                     function: {"kind": "internal", "file": file, "callees": [], "events": [
                         {"kind": "write", "field": "rq.scx.nr_immed", "expr": "rq", "op": operation, "line": line}]}}}
        instance = "container_of(dsq, struct rq, scx.local_dsq)"
        site = AccessSite(function, file, line, 0, "rq.scx.nr_immed", instance)
        subject = bind_catalog(self.catalog, root, "I1.local_dsq.rq_lock", site,
                               Provenance(SOURCE_VERSION, SOURCE_COMMIT, graph_digest(graph)))
        self.assertEqual({"immed_count"}, {r.obligation_id for r in subject.requirements})
        self.assertTrue(all(json.loads(r.expression)["instance"] == instance for r in subject.requirements))
        result = classify(subject, callgraph=graph)
        self.assertEqual(Classification.UNKNOWN, result.classification)
        self.assertIn("access_object_alias_unresolved", result.reasons)
        self.assertEqual(instance, result.subject.site.object)
        self.assertEqual("rq", graph["nodes"][function]["events"][0]["expr"])
        finding = result.to_finding()
        self.assertEqual("unknown", finding["verdict"])
        self.assertEqual(["unknown"], finding["enforcement"])

    def test_immed_count_increment_alias_is_unknown(self):
        self.check_immed_count_alias("dsq_inc_nr", 1394, "inc")

    def test_immed_count_decrement_alias_is_unknown(self):
        self.check_immed_count_alias("dsq_dec_nr", 1417, "dec")

    def test_matching_obligations_remain_conjunctive(self):
        catalog = copy.deepcopy(self.catalog)
        rule = next(r for f in catalog["invariants"] for r in f["rules"] if r["id"] == "I1.rq_scx.rq_lock")
        extra = copy.deepcopy(rule["obligations"][0])
        extra["id"] = "additional"
        rule["obligations"].append(extra)
        subject = self.bind(catalog)
        self.assertEqual(4, len(subject.requirements))
        self.assertEqual({"additional", "cpuperf_target"}, {r.obligation_id for r in subject.requirements})

    def test_overlapping_catalog_site_with_unresolved_object_alias_stays_unknown(self):
        catalog = copy.deepcopy(self.catalog)
        rule = next(r for f in catalog["invariants"] for r in f["rules"] if r["id"] == "I1.rq_scx.rq_lock")
        extra = copy.deepcopy(rule["obligations"][0])
        extra["id"] = "unresolved_alias"
        extra["access"]["instance"] = "another_rq"
        rule["obligations"].append(extra)
        self.assertIn("catalog_object_alias_unresolved:unresolved_alias", self.bind(catalog).blockers)

    def test_draft_illustrative_hypothetical_observed_and_conditional_rules_keep_blockers(self):
        for change in ("draft", "illustrative", "hypothesis", "observed", "when"):
            catalog = copy.deepcopy(self.catalog)
            rule = next(r for f in catalog["invariants"] for r in f["rules"] if r["id"] == "I1.rq_scx.rq_lock")
            if change == "draft":
                rule["status"] = "draft"
            elif change == "illustrative":
                catalog["illustrative"] = True
            elif change == "when":
                rule["obligations"][0]["when"] = "unknown_case"
            else:
                rule["obligations"][0]["basis"] = change
            with self.subTest(change=change):
                self.assertTrue(self.bind(catalog).blockers)

    def test_wrong_binding_and_context_only_rule_are_rejected(self):
        for site in (replace(self.site, line=9459), replace(self.site, object="other_rq"),
                     replace(self.site, field="rq.scx.flags"), replace(self.site, kind="atomic")):
            with self.assertRaisesRegex(ValueError, "no explicit"):
                self.bind(site=site)
        with self.assertRaisesRegex(ValueError, "entry"):
            bind_catalog(self.catalog, "scx_bpf_cpuperf_set", "I1.any.context", self.site, self.provenance)

    def test_expected_none_does_not_control_observed_runtime_classification(self):
        graph, subject, coverage = inputs()
        subject = replace(subject, expectation=Expectation(Classification.NONE, (Mechanism.NONE,)))
        self.assertEqual(Classification.RUNTIME, classify(subject, observations(subject, coverage, (Mechanism.LOCK,)),
                         callgraph=graph, coverage=coverage).classification)

    def test_context_permission_is_only_an_unverified_candidate(self):
        graph, subject, coverage = inputs()
        execution = get_context("dispatch", source_version=SOURCE_VERSION)
        permission = next(p for p in execution.permissions if p.group == KfuncGroup.DISPATCH)
        candidate = observe_context(subject, subject.requirements[0], coverage.paths[0], execution, permission)
        self.assertEqual(Fact.UNKNOWN, candidate.fact)
        self.assertEqual(Assurance.UNVERIFIED, candidate.assurance)
        self.assertEqual(Classification.UNKNOWN, classify(subject, (candidate,), callgraph=graph, coverage=coverage).classification)

    def test_c3_protected_model_cannot_be_promoted(self):
        from checker.lock_policy import LockIdentity, ProtectionPolicy, ProtectionRule
        from checker.lockset import Provenance as C3Provenance, analyze
        graph, subject, coverage = inputs(analysis=True)  # Synthetic producer double, not extraction.
        graph["nodes"]["test_root"]["events"].insert(0, {"kind": "lock", "lock": "rq", "line": 9})
        subject = replace(subject, site=replace(subject.site, event_index=1),
                          provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
        coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject))
        identity = LockIdentity("synthetic.rq0.lock")
        result = analyze(graph, ProtectionPolicy((ProtectionRule("test_root", "rq.synthetic", identity),)),
            bindings={"test_root": {"rq": identity}}, provenance=C3Provenance(SOURCE_COMMIT, True, True, True))
        candidate = observe_lockset(subject, subject.requirements[0], coverage.paths[0], result)
        self.assertIn("protected", candidate[0].detail)
        self.assertEqual(Classification.UNKNOWN, classify(subject, candidate, callgraph=graph, coverage=coverage).classification)

    def test_c4_established_model_cannot_be_promoted(self):
        from checker.guards import FunctionModel, GuardPolicy, GuardSemantics, Model, Predicate, Source, Truth, BranchWhen, analyze
        from checker.guards import SourceReference as C4Reference
        graph, subject, coverage = inputs()
        graph["nodes"]["test_root"]["events"].insert(0,
            {"kind": "guard", "cond": "!valid", "action": "return", "line": 9})
        subject = replace(subject, family="I3", rule_id="I3.synthetic", site=replace(subject.site, event_index=1),
                          provenance=replace(subject.provenance, graph_digest=graph_digest(graph)))
        coverage = replace(coverage, provenance=subject.provenance, subject_digest=subject_digest(subject))
        ref = C4Reference("synthetic.c", "test_root", 1, 10)
        source = Source(SOURCE_VERSION, SOURCE_COMMIT)
        predicate = Predicate("valid", ("synthetic:rq0",))
        policy = GuardPolicy("I3.synthetic", "test_root", "test_root", "rq.synthetic", predicate, source, ref,
                             access_line=10, access_object="synthetic:rq0")
        guard = GuardSemantics("test_root", 0, predicate, "!valid", "return", Truth.FALSE,
                               BranchWhen.CONDITION_TRUE, True, ref)
        model = Model(source, graph_digest(graph), (FunctionModel("test_root", ref, True, True),), (guard,),
                      bindings_verified=True, synthetic=True)
        result = analyze(graph, (policy,), model=model)
        candidate = observe_guards(subject, subject.requirements[0], coverage.paths[0], result)
        self.assertIn("established", candidate[0].detail)
        self.assertEqual(Classification.UNKNOWN, classify(subject, candidate, callgraph=graph, coverage=coverage).classification)


class OutputAndValidationTests(unittest.TestCase):
    def test_deterministic_serialization_and_immutable_inputs(self):
        graph, subject, coverage = inputs(requirements=2)
        evidence = observations(subject, coverage, (Mechanism.LOCK,))
        original = copy.deepcopy((graph, subject, coverage, evidence))
        first = classify(subject, evidence, callgraph=graph, coverage=coverage)
        self.assertEqual(first.to_json(), classify(subject, tuple(reversed(evidence)), callgraph=graph, coverage=coverage).to_json())
        self.assertEqual(original, (graph, subject, coverage, evidence))
        self.assertEqual(first.to_dict(), json.loads(first.to_json()))

    def test_findings_schema_and_no_automatic_safety_verdict(self):
        for mechanisms in ((), (Mechanism.GUARD,), (Mechanism.VERIFIER,), (Mechanism.GUARD, Mechanism.VERIFIER)):
            result = classify_inputs(mechanisms, analysis=True)
            finding = result.to_finding()
            self.assertEqual("unknown", finding["verdict"])
            validate("findings", {"kernel_version": SOURCE_VERSION, "findings": [finding]})
            self.assertEqual(result.subject.rule_id, finding["evidence"][0]["c6"]["subject"]["rule_id"])

    def test_explicit_enums_never_use_truthiness(self):
        for enum in (Classification, Mechanism, Fact, Assurance, Basis, RequirementKind):
            for value in enum:
                with self.assertRaises(TypeError):
                    bool(value)

    def test_malformed_models_are_rejected(self):
        graph, subject, coverage = inputs()
        for fn in (lambda: Provenance(SOURCE_VERSION, SOURCE_COMMIT[:7]),
                   lambda: replace(subject.site, object=""),
                   lambda: replace(subject.site, object="UNKNOWN"),
                   lambda: replace(subject.site, event_index=True),
                   lambda: replace(subject.site, file="../ext.c"),
                   lambda: replace(coverage, paths_complete="yes"),
                   lambda: replace(coverage, assurance="verified_analysis"),
                   lambda: replace(subject, requirements=()),
                   lambda: replace(subject, requirements=subject.requirements*2),
                   lambda: replace(coverage, paths=coverage.paths*2),
                   lambda: classify(subject, [], callgraph=graph, coverage=coverage)):
            with self.assertRaises((ValueError, TypeError)):
                fn()

    def test_import_and_execution_do_not_register_a_plugin(self):
        before = registered()
        classify_inputs((Mechanism.LOCK,))
        self.assertEqual(before, registered())

    def test_demo_classifies_synthetic_premises_and_keeps_real_projection_unknown(self):
        from checker.enforcement_demo import demo, source_demo
        synthetic = demo()
        self.assertEqual("static", synthetic["cases"]["static"]["model_classification"])
        self.assertEqual("runtime", synthetic["cases"]["runtime"]["model_classification"])
        self.assertEqual("static+runtime", synthetic["cases"]["static+runtime"]["model_classification"])
        self.assertEqual("none", synthetic["cases"]["none"]["model_classification"])
        self.assertEqual("unknown", synthetic["cases"]["no-evidence"]["classification"])
        source = source_demo()
        self.assertTrue(source["manual_annotations"])
        self.assertFalse(source["kernel_safety_claim"])
        self.assertEqual("unknown", source["result"]["classification"])
        self.assertEqual("unknown", source["finding"]["static_or_runtime"])

    def test_demo_cli_is_portable_json_and_preserves_findings_contract(self):
        for args in ([], ["--source-example"]):
            r = subprocess.run([sys.executable, "-m", "checker.enforcement_demo", *args],
                               cwd=ROOT, capture_output=True, encoding="utf-8")
            self.assertEqual(0, r.returncode, r.stderr)
            data = json.loads(r.stdout)
            self.assertFalse(data["kernel_safety_claim"])
            if args:
                validate("findings", {"kernel_version": SOURCE_VERSION, "findings": [data["finding"]]})


if __name__ == "__main__":
    unittest.main()
