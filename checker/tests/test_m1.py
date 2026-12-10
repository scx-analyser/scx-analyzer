"""Handoff consistency tests; synthetic claims and a labelled published-data projection.

Neither input class provides a Linux safety proof.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import jsonschema

from checker.checkers import registered
from checker.m1 import SOURCE_COMMIT, SOURCE_VERSION, TARGET_ROOTS, graph_fingerprint, main, preflight
from checker.runner import ROOT, load_data, validate


def inputs():
    # Deliberately illustrative. The public root names exercise handoff routing;
    # synthetic.c and its invented event are NOT Linux source annotations.
    graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT, "generator": "synthetic contract test, not extraction",
             "illustrative": True, "roots": list(TARGET_ROOTS),
             "nodes": {r: {"kind": "kfunc", "file": "synthetic.c", "events": [], "callees": []}
                       for r in TARGET_ROOTS}}
    graph["nodes"][TARGET_ROOTS[0]]["events"] = [
        {"kind": "atomic", "field": "rq.synthetic_state", "op": "set_bit", "expr": "synthetic:rq0", "line": 7}]
    sidecar = {"format": "scxa.m1.sidecar.v1", "origin": "hand_reviewed_source_annotations",
               "source": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT},
               "graph_sha256": graph_fingerprint(graph),
               "extraction_claim": {"kind": "epic_b_extraction", "repository": "scx-analyser/scx-analyzer",
                   "revision": "0" * 40, "url": "https://example.invalid/not-a-published-artifact",
                   "generator": graph["generator"], "config_sha256": None},
               "sites": [{"root": TARGET_ROOTS[0], "rule_id": "I3.synthetic", "obligation_id": "synthetic",
                   "function": TARGET_ROOTS[0], "file": "synthetic.c", "line": 7, "event_index": 0,
                   "field": "rq.synthetic_state", "access_kind": "atomic", "object": "synthetic:rq0",
                   "reference": {"file": "synthetic.c", "symbol": TARGET_ROOTS[0], "line": 7, "end_line": 7}}]}
    return graph, sidecar


def synthetic_catalogs():
    # Adversarial source_verified LABEL for consistency tests, not a source
    # attestation. All sites and requirements here are invented test data.
    rule = {
        "id": "I3.synthetic", "title": "SYNTHETIC TEST ONLY",
        "description": "Invented requirement; never Linux source evidence.",
        "category": "argument_validity", "status": "source_verified", "role": "protection",
        "objects": [{"struct": "rq", "fields": ["synthetic_state"]}], "access": "write",
        "requires": {"predicates": [{"expr": "synthetic_condition"}]},
        "applies_to": [TARGET_ROOTS[0]],
        "enforcement": {"expected": "unknown", "mechanisms": ["unknown"]},
        "references": [{"file": "synthetic.c", "line": 7}],
        "obligations": [{
            "id": "synthetic", "access": {"struct": "rq", "fields": ["synthetic_state"],
                "op": "atomic", "instance": "synthetic:rq0"},
            "sites": [{"function": TARGET_ROOTS[0], "file": "synthetic.c", "line": 7}],
            "requires": {"predicates": [{"expr": "synthetic_condition"}]},
            "basis": "documented", "evidence": [{"kind": "kernel_comment", "file": "synthetic.c", "line": 7}],
        }],
    }
    return [{"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT, "invariants": [{
        "id": "I3", "title": "SYNTHETIC TEST ONLY", "description": "Untrusted claims for unit tests.",
        "category": "argument_validity", "rules": [rule],
    }]}]


class HandoffTests(unittest.TestCase):
    def test_missing_extraction_has_unknown_coverage_for_every_requested_root_and_family(self):
        report = preflight()
        self.assertEqual("blocked", report["status"])
        self.assertFalse(report["analysis_performed"])
        self.assertEqual([], report["analyzers_called"])
        self.assertFalse(report["annotations"]["provided"])
        self.assertEqual("unknown", report["static_findings"]["kernel_version"])
        rows = report["static_findings"]["findings"]
        self.assertEqual({(r, i) for r in TARGET_ROOTS for i in ("I1", "I3")},
                         {(f["kfunc"], f["invariant"]) for f in rows})
        self.assertTrue(all(f["verdict"] == "unknown" and "path" not in f for f in rows))
        self.assertTrue(all("extraction_input_missing" in c["blockers"] for c in report["coverage"]))
        validate("findings", report["static_findings"])

    def test_matching_sidecar_is_consistency_only_not_source_or_safety_verification(self):
        graph, sidecar = inputs()
        report = preflight(graph, sidecar, catalogs=synthetic_catalogs())
        self.assertEqual(1, report["annotations"]["site_bindings_checked"])
        self.assertFalse(report["annotations"]["semantics_evaluated"])
        self.assertFalse(report["extraction"]["publication_verified"])
        self.assertFalse(report["extraction"]["source_verified"])
        self.assertTrue(all(f["verdict"] == "unknown" for f in report["static_findings"]["findings"]))
        self.assertFalse(report["runtime_results"]["included"])
        self.assertTrue(all("illustrative_input" in c["blockers"] for c in report["coverage"]))
        evidence = report["static_findings"]["findings"][1]["evidence"][0]
        self.assertEqual(SOURCE_COMMIT, evidence["expected_kernel_commit"])
        self.assertEqual(graph_fingerprint(graph), evidence["graph_sha256"])
        self.assertEqual(sidecar["sites"], evidence["site_bindings"])

    def test_exported_envelope_preserves_exact_identities_unknown_applicability_and_trust(self):
        expected = {("scx_bpf_kick_cpu", "I1"), ("scx_bpf_kick_cpu", "I3"),
                    ("scx_bpf_cpuperf_set", "I1"), ("scx_bpf_cpuperf_set", "I3"),
                    ("scx_bpf_test_and_clear_cpu_idle", "I1"),
                    ("scx_bpf_test_and_clear_cpu_idle", "I3")}
        for args in ((), inputs()):
            envelope = json.loads(json.dumps(preflight(*args, catalogs=synthetic_catalogs())["static_findings"]))
            rows = envelope["findings"]
            self.assertEqual(6, len(rows))
            self.assertEqual(expected, {(f["kfunc"], f["invariant"]) for f in rows})
            for finding in rows:
                self.assertEqual("unknown", finding["verdict"])
                self.assertEqual(["unknown"], finding["enforcement"])
                self.assertEqual("unknown", finding["static_or_runtime"])
                self.assertNotIn("path", finding)
                evidence = finding["evidence"][0]
                self.assertEqual(finding["kfunc"], evidence["function"])
                self.assertEqual("requested_coverage", evidence["record_kind"])
                self.assertEqual("unknown", evidence["applicability"])
                for key in ("analysis_performed", "source_verified", "publication_verified",
                            "site_bindings_trusted", "runtime_results_included"):
                    self.assertIs(evidence[key], False)
                self.assertEqual("hand_reviewed_source_annotations" if args else None,
                                 evidence["annotation_origin"])
            validate("findings", envelope)

    def test_schema_valid_integral_json_index_does_not_crash_or_mutate_the_annotation(self):
        graph, sidecar = inputs()
        sidecar["sites"][0]["event_index"] = 0.0
        report = preflight(graph, sidecar, catalogs=synthetic_catalogs())
        self.assertEqual(1, report["annotations"]["site_bindings_checked"])
        self.assertIsInstance(sidecar["sites"][0]["event_index"], float)
        self.assertFalse(report["analysis_performed"])
        for index in (0.25, True):
            sidecar["sites"][0]["event_index"] = index
            with self.subTest(index=index), self.assertRaises(jsonschema.ValidationError):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_nested_trust_claims_are_rejected_at_every_sidecar_level(self):
        for location in ("top", "source", "extraction_claim", "site", "reference"):
            graph, sidecar = inputs()
            target = {"top": sidecar, "source": sidecar["source"],
                      "extraction_claim": sidecar["extraction_claim"], "site": sidecar["sites"][0],
                      "reference": sidecar["sites"][0]["reference"]}[location]
            target["source_verified"] = True
            with self.subTest(location=location), self.assertRaises(jsonschema.ValidationError):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_nonillustrative_label_and_config_hash_do_not_authenticate_publication(self):
        graph, sidecar = inputs()
        graph["illustrative"] = False  # Adversarial assertion, not real extraction.
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        sidecar["extraction_claim"]["config_sha256"] = "1" * 64
        report = preflight(graph, sidecar, catalogs=synthetic_catalogs())
        self.assertEqual("blocked", report["status"])
        self.assertTrue(all("extraction_publication_and_source_not_verified" in c["blockers"]
                            for c in report["coverage"]))

    def test_graph_without_sidecar_stays_unknown(self):
        graph, _ = inputs()
        report = preflight(graph)
        self.assertTrue(all("hand_reviewed_sidecar_missing" in c["blockers"] for c in report["coverage"]))

    def test_sidecar_without_graph_is_rejected(self):
        _, sidecar = inputs()
        with self.assertRaisesRegex(ValueError, "exact callgraph"):
            preflight(sidecar=sidecar)

    def test_partial_roots_do_not_disappear(self):
        graph, _ = inputs()
        graph["roots"] = [TARGET_ROOTS[0]]
        report = preflight(graph)
        self.assertEqual(6, len(report["static_findings"]["findings"]))
        self.assertEqual([True, False, False], [c["present_in_graph_roots"] for c in report["coverage"]])
        self.assertTrue(all("requested_root_not_extracted" in c["blockers"] for c in report["coverage"][1:]))

    def test_declared_missing_node_and_opaque_root_are_conservative(self):
        graph, _ = inputs()
        del graph["nodes"][TARGET_ROOTS[0]]
        with self.assertRaisesRegex(ValueError, "roots missing"):
            preflight(graph)
        graph, _ = inputs()
        graph["nodes"][TARGET_ROOTS[0]]["kind"] = "boundary"
        self.assertIn("requested_root_not_expanded_as_kfunc", preflight(graph)["coverage"][0]["blockers"])

    def test_stale_graph_fingerprint_and_generator_mismatch_are_rejected(self):
        graph, sidecar = inputs()
        graph["nodes"][TARGET_ROOTS[0]]["events"][0]["line"] = 8
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())
        graph, sidecar = inputs()
        sidecar["extraction_claim"]["generator"] = "different tool"
        with self.assertRaisesRegex(ValueError, "generator"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_source_version_and_full_commit_must_match_the_reference(self):
        graph, sidecar = inputs()
        graph["kernel_version"] = "TBD"
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())
        for change in ({"version": "v7.2"}, {"commit": "1" * 40}, {"commit": SOURCE_COMMIT[:7]}):
            graph, sidecar = inputs()
            sidecar["source"].update(change)
            with self.subTest(change=change), self.assertRaises((ValueError, jsonschema.ValidationError)):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_exact_event_site_and_source_reference_binding(self):
        for change in ({"function": "absent"}, {"file": "wrong.c"}, {"line": 8},
                       {"field": "rq.other"}, {"access_kind": "write"}, {"event_index": 9}):
            graph, sidecar = inputs()
            sidecar["sites"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())
        for change in ({"symbol": "other"}, {"end_line": 6}, {"file": "wrong.c"}):
            graph, sidecar = inputs()
            sidecar["sites"][0]["reference"].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "reference"):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_unordered_writes_cannot_supply_an_ordered_site(self):
        graph, sidecar = inputs()
        graph["nodes"][TARGET_ROOTS[0]]["events"] = []
        graph["nodes"][TARGET_ROOTS[0]]["writes"] = ["rq.synthetic_state"]
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        with self.assertRaisesRegex(ValueError, "unordered writes"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_site_existence_does_not_invent_reachability_or_aliases(self):
        graph, sidecar = inputs()
        graph["nodes"]["unreachable_helper"] = graph["nodes"][TARGET_ROOTS[0]]
        graph["nodes"][TARGET_ROOTS[0]] = {"kind": "kfunc", "events": [], "callees": []}
        sidecar["sites"][0]["function"] = "unreachable_helper"
        sidecar["sites"][0]["reference"]["symbol"] = "unreachable_helper"
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        with self.assertRaisesRegex(ValueError, "not reachable"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_empty_object_duplicate_sites_and_unbound_root_are_rejected(self):
        graph, sidecar = inputs()
        sidecar["sites"][0]["object"] = " "
        with self.assertRaises(jsonschema.ValidationError):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())
        graph, sidecar = inputs()
        sidecar["sites"].append(copy.deepcopy(sidecar["sites"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())
        graph, sidecar = inputs()
        graph["roots"] = [TARGET_ROOTS[1]]
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        with self.assertRaisesRegex(ValueError, "not a graph root"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_distinct_objects_and_conjunctive_obligations_are_not_merged(self):
        graph, sidecar = inputs()
        catalogs = synthetic_catalogs()
        other = copy.deepcopy(sidecar["sites"][0])
        other.update(object="synthetic:rq1", event_index=1, obligation_id="other_object")
        event = copy.deepcopy(graph["nodes"][TARGET_ROOTS[0]]["events"][0])
        event["expr"] = "synthetic:rq1"
        graph["nodes"][TARGET_ROOTS[0]]["events"].append(event)
        third = copy.deepcopy(sidecar["sites"][0])
        third["obligation_id"] = "other_requirement"
        obligations = catalogs[0]["invariants"][0]["rules"][0]["obligations"]
        for site in (other, third):
            obligation = copy.deepcopy(obligations[0])
            obligation["id"] = site["obligation_id"]
            obligation["access"]["instance"] = site["object"]
            obligations.append(obligation)
        sidecar["sites"].extend([other, third])
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        report = preflight(graph, sidecar, catalogs=catalogs)
        self.assertEqual(3, report["annotations"]["site_bindings_checked"])
        self.assertTrue(all(f["verdict"] == "unknown" for f in report["static_findings"]["findings"]))

    def test_runtime_data_proofs_and_completeness_flags_are_not_accepted_as_site_bindings(self):
        for key,value in (("runtime_results", [{"outcome": "runtime_error"}]),
                          ("bindings_verified", True), ("complete_events", True), ("cfg", [])):
            graph, sidecar = inputs()
            sidecar[key] = value
            with self.subTest(key=key), self.assertRaises(jsonschema.ValidationError):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())
        with self.assertRaises(jsonschema.ValidationError):
            preflight({"test": "D4", "outcome": "runtime_error", "pass": True})

    def test_source_paths_must_be_repository_relative(self):
        for file in ("/kernel/sched/ext.c", "../ext.c", "kernel/../ext.c", "C:/ext.c", "kernel\\ext.c"):
            graph, sidecar = inputs()
            graph["nodes"][TARGET_ROOTS[0]]["file"] = file
            sidecar["sites"][0]["file"] = sidecar["sites"][0]["reference"]["file"] = file
            sidecar["graph_sha256"] = graph_fingerprint(graph)
            with self.subTest(file=file), self.assertRaisesRegex(ValueError, "reference"):
                preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_fingerprint_is_canonical_and_inputs_and_output_are_independent(self):
        graph, sidecar = inputs()
        original = copy.deepcopy((graph, sidecar))
        report = preflight(graph, sidecar, catalogs=synthetic_catalogs())
        encoded = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), graph_fingerprint(graph))
        reordered = dict(reversed(list(graph.items())))
        self.assertEqual(report, preflight(reordered, sidecar, catalogs=synthetic_catalogs()))
        self.assertEqual(original, (graph, sidecar))
        sidecar["sites"][0]["object"] = "different"
        self.assertNotEqual(sidecar["sites"], report["static_findings"]["findings"][1]["evidence"][0]["site_bindings"])
        validate("findings", report["static_findings"])

    def test_import_and_preflight_do_not_register_semantic_checkers(self):
        before = registered()
        preflight(*inputs(), catalogs=synthetic_catalogs())
        self.assertEqual(before, registered())


class ProvenanceAndBindingTests(unittest.TestCase):
    def test_repository_pins_are_read_for_every_preflight_not_just_at_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "KERNEL_VERSION").write_text("# test pin\nv7.2\n", encoding="utf-8")
            (root / "KERNEL_COMMIT").write_text("2" * 40 + "\n", encoding="utf-8")
            graph, _ = inputs()
            with patch("checker.m1.ROOT", root):
                with self.assertRaisesRegex(ValueError, "version mismatch"):
                    preflight(graph, catalogs=[])
                graph.update(kernel_version="v7.2", kernel_commit="2" * 40)
                report = preflight(graph, catalogs=[])
                self.assertEqual({"version": "v7.2", "commit": "2" * 40}, report["expected_source"])
                (root / "KERNEL_COMMIT").write_text("TBD", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "full kernel commit"):
                    preflight(graph, catalogs=[])

    def test_graph_commit_is_mandatory_and_exact_even_for_matching_version(self):
        for value in (None, "1" * 40, SOURCE_COMMIT[:7]):
            graph, _ = inputs()
            if value is None:
                del graph["kernel_commit"]
            else:
                graph["kernel_commit"] = value
            with self.subTest(value=value), self.assertRaises((ValueError, jsonschema.ValidationError)):
                preflight(graph)
        graph, _ = inputs()
        report = preflight(graph)
        self.assertTrue(report["extraction"]["metadata_matches_repository_pin"])
        self.assertFalse(report["extraction"]["source_verified"])
        self.assertFalse(report["extraction"]["configuration_verified"])

    def test_catalog_version_and_full_commit_must_match_repository(self):
        for key, value in (("kernel_version", "v7.2"), ("kernel_commit", "2" * 40)):
            catalogs = synthetic_catalogs()
            catalogs[0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "catalog requires"):
                preflight(catalogs=catalogs)

    def test_catalog_duplicate_or_cross_family_identities_are_rejected(self):
        for change in ("family", "rule", "obligation", "prefix"):
            catalogs = synthetic_catalogs()
            family = catalogs[0]["invariants"][0]
            rule = family["rules"][0]
            if change == "family":
                catalogs[0]["invariants"].append(copy.deepcopy(family))
            elif change == "rule":
                family["rules"].append(copy.deepcopy(rule))
            elif change == "obligation":
                rule["obligations"].append(copy.deepcopy(rule["obligations"][0]))
            else:
                rule["id"] = "I1.wrong_family"
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "identity"):
                preflight(catalogs=catalogs)

    def test_unknown_catalog_rule_obligation_and_wrong_root_cannot_bind(self):
        for change in ("rule", "obligation", "root"):
            graph, sidecar = inputs()
            catalogs = synthetic_catalogs()
            if change == "rule":
                sidecar["sites"][0]["rule_id"] = "I3.typo"
            elif change == "obligation":
                sidecar["sites"][0]["obligation_id"] = "typo"
            else:
                catalogs[0]["invariants"][0]["rules"][0]["applies_to"] = [TARGET_ROOTS[1]]
            with self.subTest(change=change), self.assertRaises(ValueError):
                preflight(graph, sidecar, catalogs=catalogs)

    def test_catalog_binding_cannot_widen_field_site_kind_or_object(self):
        for change in ("field", "function", "file", "line", "kind", "object"):
            graph, sidecar = inputs()
            catalogs = synthetic_catalogs()
            obligation = catalogs[0]["invariants"][0]["rules"][0]["obligations"][0]
            if change == "field":
                obligation["access"]["fields"] = ["other_field"]
            elif change == "kind":
                obligation["access"]["op"] = "write"
            elif change == "object":
                obligation["access"]["instance"] = "synthetic:rq1"
            else:
                obligation["sites"][0][change] = {"function": "other", "file": "other.c", "line": 8}[change]
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "catalog field/site/access/object"):
                preflight(graph, sidecar, catalogs=catalogs)
        graph, sidecar = inputs()
        catalogs = synthetic_catalogs()
        site = catalogs[0]["invariants"][0]["rules"][0]["obligations"][0]["sites"][0]
        site.update(line=6, end_line=8)
        self.assertEqual(1, preflight(graph, sidecar, catalogs=catalogs)["annotations"]["site_bindings_checked"])
        site["end_line"] = 6
        with self.assertRaisesRegex(ValueError, "catalog field/site/access/object"):
            preflight(graph, sidecar, catalogs=catalogs)

    def test_drafts_hypotheses_entry_context_and_illustrative_catalogs_cannot_bind(self):
        for change in ("draft", "hypothesis", "entry_state", "illustrative"):
            graph, sidecar = inputs()
            catalogs = synthetic_catalogs()
            rule = catalogs[0]["invariants"][0]["rules"][0]
            if change == "draft":
                rule["status"] = "draft"
            elif change == "hypothesis":
                rule["obligations"][0]["basis"] = "hypothesis"
            elif change == "entry_state":
                rule["role"] = "entry_state"
            else:
                catalogs[0]["illustrative"] = True
            with self.subTest(change=change), self.assertRaises(ValueError):
                preflight(graph, sidecar, catalogs=catalogs)

    def test_unresolved_object_alias_cannot_supply_an_exact_site_binding(self):
        graph, sidecar = inputs()
        sidecar["sites"][0]["object"] = "synthetic:rq1"
        with self.assertRaisesRegex(ValueError, "unresolved aliases"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())
        graph["nodes"][TARGET_ROOTS[0]]["events"][0].pop("expr")
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        with self.assertRaisesRegex(ValueError, "unresolved aliases"):
            preflight(graph, sidecar, catalogs=synthetic_catalogs())

    def test_unordered_or_indirect_edges_cannot_establish_a_sidecar_path(self):
        for kind, recorded in (("direct", False), ("indirect", True), ("direct", True)):
            graph, sidecar = inputs()
            root = graph["nodes"][TARGET_ROOTS[0]]
            graph["nodes"]["helper"] = {**copy.deepcopy(root), "kind": "internal"}
            root["events"] = [{"kind": "call", "target": "helper", "line": 2}] if recorded else []
            root["callees"] = [{"target": "helper", "kind": kind, "line": 2}]
            sidecar["sites"][0]["function"] = sidecar["sites"][0]["reference"]["symbol"] = "helper"
            sidecar["graph_sha256"] = graph_fingerprint(graph)
            catalogs = synthetic_catalogs()
            catalogs[0]["invariants"][0]["rules"][0]["obligations"][0]["sites"][0]["function"] = "helper"
            with self.subTest(kind=kind, recorded=recorded):
                if kind == "direct" and recorded:
                    report = preflight(graph, sidecar, catalogs=catalogs)
                    self.assertFalse(report["analysis_performed"])
                    self.assertTrue(all("path" not in f for f in report["static_findings"]["findings"]))
                else:
                    with self.assertRaisesRegex(ValueError, "not reachable"):
                        preflight(graph, sidecar, catalogs=catalogs)

    def test_untrusted_config_hash_and_source_verified_labels_never_become_proof(self):
        graph, sidecar = inputs()
        graph["illustrative"] = False
        sidecar["graph_sha256"] = graph_fingerprint(graph)
        sidecar["extraction_claim"]["config_sha256"] = "e" * 64
        report = preflight(graph, sidecar, catalogs=synthetic_catalogs())
        for finding in report["static_findings"]["findings"]:
            self.assertEqual("unknown", finding["verdict"])
            evidence = finding["evidence"][0]
            for key in ("source_verified", "configuration_verified", "catalog_requirements_verified", "site_bindings_trusted"):
                self.assertIs(evidence[key], False)
        self.assertNotIn("configuration_digest_input_missing", report["coverage"][0]["blockers"])
        self.assertIn("configuration_provenance_not_verified", report["coverage"][0]["blockers"])


class PublishedGraphTests(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(Path(__file__).with_name("data").joinpath("m1-b8-projection.json").read_text(encoding="utf-8"))
        self.graph = self.fixture["graph"]
        # Explicit I1-only input tests missing-I3 behavior even after I3 merges.
        self.catalogs = [load_data(ROOT / "catalog/invariants/I1.yaml")]

    def test_published_projection_has_three_expanded_roots_and_real_recorded_sites(self):
        self.assertEqual("bff5441e77515e28460f482f8b683a7cbc3e3671", self.fixture["revision"])
        validate("callgraph", self.graph)
        report = preflight(self.graph, catalogs=self.catalogs)
        self.assertEqual([True, True, True], [r["present_in_graph_roots"] for r in report["coverage"]])
        for root in TARGET_ROOTS:
            self.assertEqual("kfunc", self.graph["nodes"][root]["kind"])
        expected = {
            ("scx_kick_cpu", "kernel/sched/ext.c", 8921, "rq.scx.cpus_to_kick", "atomic", "this_rq"),
            ("scx_bpf_cpuperf_set", "kernel/sched/ext.c", 9458, "rq.scx.cpuperf_target", "write", "rq"),
            ("scx_idle_test_and_clear_cpu", "kernel/sched/ext_idle.c", 109, "scx_idle_cpus.cpu", "atomic", "idle_cpus"),
        }
        recorded = {(a["function"], a["file"], a["line"], a["field"], a["kind"], a["object_expression"])
                    for row in report["coverage"] for a in row["input_facts"]["recorded_accesses"]}
        self.assertTrue(expected <= recorded)
        self.assertTrue(all(f["verdict"] == "unknown" for f in report["static_findings"]["findings"]))
        self.assertEqual([], report["analyzers_called"])

    def test_current_i1_identity_is_a_candidate_not_a_compiled_requirement(self):
        report = preflight(self.graph, catalogs=self.catalogs)
        rows = report["coverage"]
        cpuperf = next(c for c in rows[1]["catalog_candidates"]["I1"] if c["rule_id"] == "I1.rq_scx.rq_lock")
        self.assertEqual(["cpuperf_target"], [m["obligation_id"] for m in cpuperf["recorded_site_matches"]])
        self.assertEqual(9458, cpuperf["recorded_site_matches"][0]["line"])
        for row in (rows[0], rows[2]):
            self.assertTrue(all(c["catalog_role"] == "entry_state" for c in row["catalog_candidates"]["I1"]))
            self.assertTrue(all(not c["recorded_site_matches"] for c in row["catalog_candidates"]["I1"]))
        for finding in report["static_findings"]["findings"]:
            if finding["invariant"] == "I3":
                self.assertEqual([], finding["evidence"][0]["catalog_candidates"])
                self.assertIn("catalog_family_unavailable:I3", finding["evidence"][0]["blockers"])

    def test_missing_root_and_opaque_incomplete_events_keep_every_unknown_record(self):
        self.graph["roots"].remove(TARGET_ROOTS[2])
        self.graph["nodes"]["scx_kick_cpu"].pop("events")
        report = preflight(self.graph, catalogs=self.catalogs)
        self.assertEqual(6, len(report["static_findings"]["findings"]))
        self.assertIn("requested_root_not_extracted", report["coverage"][2]["blockers"])
        for row in report["coverage"][:2]:
            self.assertTrue(row["input_facts"]["opaque_or_missing_functions"])
            self.assertIn("opaque_or_missing_function_effects", row["blockers"])
        self.assertIn("ordered_events_missing", report["coverage"][0]["blockers"])
        self.assertTrue(all(f["verdict"] == "unknown" for f in report["static_findings"]["findings"]))

    def test_missing_object_expression_is_reported_not_filled_from_catalog(self):
        events = self.graph["nodes"][TARGET_ROOTS[1]]["events"]
        event = next(e for e in events if e.get("field") == "rq.scx.cpuperf_target")
        event.pop("expr")
        event["cond"] = "synthetic_unknown_branch"  # Explicitly synthetic mutation.
        report = preflight(self.graph, catalogs=self.catalogs)
        candidate = next(c for c in report["coverage"][1]["catalog_candidates"]["I1"] if c["rule_id"] == "I1.rq_scx.rq_lock")
        self.assertEqual([], candidate["recorded_site_matches"])
        access = next(a for a in report["coverage"][1]["input_facts"]["recorded_accesses"]
                      if a["field"] == "rq.scx.cpuperf_target")
        self.assertIsNone(access["object_expression"])
        self.assertEqual("synthetic_unknown_branch", access["condition"])

    def test_real_source_site_binding_checks_structure_without_trusting_annotations(self):
        events = self.graph["nodes"][TARGET_ROOTS[1]]["events"]
        index = next(i for i,e in enumerate(events) if e.get("field") == "rq.scx.cpuperf_target")
        _, sidecar = inputs()
        sidecar["graph_sha256"] = graph_fingerprint(self.graph)
        sidecar["extraction_claim"].update(revision=self.fixture["revision"],
            url="https://github.com/scx-analyser/scx-analyzer/pull/69", generator=self.graph["generator"])
        sidecar["sites"] = [{"root": TARGET_ROOTS[1], "rule_id": "I1.rq_scx.rq_lock",
            "obligation_id": "cpuperf_target", "function": TARGET_ROOTS[1], "file": "kernel/sched/ext.c",
            "line": 9458, "event_index": index, "field": "rq.scx.cpuperf_target", "access_kind": "write", "object": "rq",
            "reference": {"file": "kernel/sched/ext.c", "symbol": TARGET_ROOTS[1], "line": 9458, "end_line": 9458}}]
        report = preflight(self.graph, sidecar, catalogs=self.catalogs)
        self.assertEqual(1, report["annotations"]["site_bindings_checked"])
        self.assertFalse(report["extraction"]["publication_verified"])
        self.assertTrue(all(f["verdict"] == "unknown" for f in report["static_findings"]["findings"]))

    def test_published_data_output_is_deterministic_and_schema_valid(self):
        first = preflight(self.graph, catalogs=self.catalogs)
        self.graph["nodes"] = dict(reversed(list(self.graph["nodes"].items())))
        self.assertEqual(first, preflight(self.graph, catalogs=self.catalogs))
        validate("findings", first["static_findings"])


class CliTests(unittest.TestCase):
    def test_no_input_returns_blocked_json_without_using_illustrative_fixture(self):
        result = subprocess.run([sys.executable, "-m", "checker.m1"], cwd=ROOT,
                                capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(3, result.returncode)
        data = json.loads(result.stdout)
        self.assertIsNone(data["extraction"]["claim"])
        self.assertNotIn("callgraph", data["static_findings"])
        self.assertEqual("", result.stderr)

    def test_bad_json_missing_file_and_wrong_schema_have_concise_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "graph.json"
            for content in (None, "{", '{"kernel_version": "v7.1"}'):
                if content is not None:
                    path.write_text(content, encoding="utf-8")
                with self.subTest(content=content), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(2, main(["--callgraph", str(path)]))
                self.assertEqual("", out.getvalue())
                self.assertIn("scxa m1:", err.getvalue())
                self.assertNotIn('"$schema"', err.getvalue())

    def test_serialization_from_matching_files_remains_blocked(self):
        graph, sidecar = inputs()
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("graph.json", "sidecar.json", "catalog.json")]
            for path, data in zip(paths, (graph, sidecar, synthetic_catalogs()[0])):
                path.write_text(json.dumps(data), encoding="utf-8")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(3, main(["--callgraph", str(paths[0]), "--sidecar", str(paths[1]), "--catalog", str(paths[2])]))
        data = json.loads(out.getvalue())
        self.assertFalse(data["analysis_performed"])
        self.assertEqual(6, len(data["static_findings"]["findings"]))
        validate("findings", data["static_findings"])

    def test_wrong_version_and_contradictory_files_are_errors_not_successful_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            graph_path, sidecar_path = (Path(directory) / name for name in ("graph.json", "sidecar.json"))
            for case in ("version", "commit", "graph_commit", "missing_commit", "digest", "site"):
                graph, sidecar = inputs()
                if case == "version":
                    graph["kernel_version"] = "TBD"
                elif case == "commit":
                    sidecar["source"]["commit"] = "1" * 40
                elif case == "graph_commit":
                    graph["kernel_commit"] = "2" * 40
                elif case == "missing_commit":
                    del graph["kernel_commit"]
                elif case == "digest":
                    sidecar["graph_sha256"] = "1" * 64
                else:
                    sidecar["sites"][0]["field"] = "rq.wrong_field"
                graph_path.write_text(json.dumps(graph), encoding="utf-8")
                sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
                with self.subTest(case=case), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                    code = main(["--callgraph", str(graph_path), "--sidecar", str(sidecar_path)])
                self.assertEqual(2, code)
                self.assertEqual("", out.getvalue())
                self.assertIn("scxa m1:", err.getvalue())
                self.assertNotIn('"$schema"', err.getvalue())


if __name__ == "__main__":
    unittest.main()
