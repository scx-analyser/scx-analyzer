"""Adapter regressions, not a kernel proof. Synthetic inputs are labeled below."""
import copy
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import jsonschema

from checker import checkers
from checker.access_bridge import (
    FIELD, FILE, KFUNC, LINE, RULE, check_cpuperf, register_cpuperf,
)
from checker.enforcement import graph_digest
from checker.runner import ROOT, check, load_data, validate


def inputs():
    # A deliberately incomplete synthetic API fixture with pin metadata, not
    # extracted data or evidence that the named source function is linear.
    graph = {
        "kernel_version": "v7.1", "kernel_commit": "8cd9520d35a6c38db6567e97dd93b1f11f185dc6",
        "generator": "SYNTHETIC access-bridge API regression; not extraction",
        "roots": [KFUNC], "nodes": {KFUNC: {
            "kind": "kfunc", "file": FILE, "callees": [], "events": [
                {"kind": "write", "field": FIELD, "expr": "rq", "line": LINE}],
        }},
    }
    return graph, load_data(ROOT / "catalog/invariants/I1.yaml")


def configured(catalog):
    return next(r for f in catalog["invariants"] for r in f["rules"] if r["id"] == RULE)


def primary(catalog):
    return next(o for o in configured(catalog)["obligations"] if o["id"] == "cpuperf_target")


def trace(finding):
    return next(e["bridge"] for e in finding["evidence"] if "bridge" in e)


class AccessBridge(unittest.TestCase):
    def assert_unknown(self, finding):
        self.assertEqual((finding["verdict"], finding["static_or_runtime"], finding["enforcement"]),
                         ("unknown", "unknown", ["unknown"]))
        validate("findings", {"kernel_version": "v7.1", "findings": [finding]})

    def test_import_has_no_registration_effect(self):
        before = checkers.registered()
        importlib.reload(importlib.import_module("checker.access_bridge"))
        self.assertEqual(checkers.registered(), before)

    def test_explicit_registration_runs_through_real_C1_runner(self):
        graph, catalog = inputs()
        with patch.dict(checkers._REGISTRY, {}, clear=True):
            self.assertEqual(check(graph, catalog), [])
            register_cpuperf()
            self.assertEqual(set(checkers.registered()), {"I1"})
            findings = check(graph, catalog)
            self.assertEqual(len(findings), 1)
            self.assert_unknown(findings[0])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                register_cpuperf()

    def test_calls_C3_and_C6_without_promoting_assurance(self):
        graph, catalog = inputs()
        finding = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(finding)
        self.assertEqual(trace(finding)["analyzers_called"], ["C3.lockset.analyze", "C6.classify"])
        c6 = finding["evidence"][0]["c6"]
        self.assertEqual(c6["assurance"], "unverified")
        self.assertEqual(c6["coverage"]["assurance"], "unverified")
        self.assertFalse(c6["coverage"]["paths_complete"])
        self.assertFalse(c6["coverage"]["requirements_complete"])
        self.assertFalse(c6["coverage"]["alternatives_complete"])
        self.assertIsNone(c6["subject"]["provenance"]["config_digest"])
        self.assertTrue(all(o["fact"] == "unknown" and o["assurance"] == "unverified"
                            for o in c6["observations"]))

    def test_preserves_both_lock_and_predicate_conjuncts_and_rule_preconditions(self):
        finding = check_cpuperf(*inputs())[0]
        c6 = finding["evidence"][0]["c6"]
        self.assertEqual({r["id"] for r in c6["subject"]["requirements"]},
                         {"cpuperf_target/locks/0", "cpuperf_target/predicates/0"})
        self.assertIn("rule_level_preconditions_not_analyzed", c6["reasons"])
        self.assertIn("I1_predicate_producer_missing", c6["reasons"])

    def test_pins_and_fingerprints_both_inputs_and_retains_actual_event_index(self):
        graph, catalog = inputs()
        graph["nodes"][KFUNC]["events"].insert(0, {"kind": "warn", "line": 9432})
        finding = check_cpuperf(graph, catalog)[0]
        record = trace(finding)
        self.assertEqual(record["event_index"], 1)
        self.assertEqual(record["extracted_event"], graph["nodes"][KFUNC]["events"][1])
        self.assertEqual(record["graph_digest"], graph_digest(graph))
        self.assertEqual(record["catalog_digest"], graph_digest(catalog))
        self.assertEqual(record["analysis_view_roots"], [KFUNC])

    def test_changed_graph_recomputes_fingerprint_never_reuses_old_evidence(self):
        graph, catalog = inputs()
        first = trace(check_cpuperf(graph, catalog)[0])["graph_digest"]
        graph["generator"] += " changed"
        result = check_cpuperf(graph, catalog)[0]
        self.assertNotEqual(first, trace(result)["graph_digest"])
        self.assert_unknown(result)

    def test_input_objects_are_not_mutated_and_output_is_deterministic(self):
        graph, catalog = inputs()
        before = copy.deepcopy((graph, catalog))
        first = check_cpuperf(graph, catalog)
        self.assertEqual(first, check_cpuperf(graph, catalog))
        self.assertEqual((graph, catalog), before)

    def test_missing_or_wrong_full_provenance_is_rejected(self):
        for document in [0, 1]:
            for key, value in [("kernel_commit", None), ("kernel_commit", "0" * 40),
                               ("kernel_version", "v7.2")]:
                with self.subTest(document=document, key=key, value=value):
                    data = list(inputs())
                    if value is None:
                        data[document].pop(key)
                    else:
                        data[document][key] = value
                    with self.assertRaises((ValueError, jsonschema.ValidationError)):
                        check_cpuperf(*data)

    def test_missing_config_is_not_inferred_from_generator_string(self):
        graph, catalog = inputs()
        graph["generator"] += "; config sha256 eff72ca65cb9"
        result = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(result)
        self.assertIn("graph_or_configuration_provenance_missing", result["evidence"][0]["c6"]["reasons"])

    def test_missing_root_is_an_explicit_configuration_error(self):
        graph, catalog = inputs()
        graph["roots"] = []
        with self.assertRaisesRegex(ValueError, "configured root missing"):
            check_cpuperf(graph, catalog)

    def test_missing_access_still_reports_one_unknown_obligation(self):
        graph, catalog = inputs()
        del graph["nodes"][KFUNC]["events"]
        finding = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(finding)
        self.assertEqual(trace(finding)["analyzers_called"], [])
        self.assertNotIn("extracted_event", trace(finding))

    def test_wrong_site_kind_field_or_file_cannot_be_assessed_as_a_match(self):
        for key, value in [("line", LINE + 1), ("field", "rq.scx.flags"), ("kind", "atomic")]:
            with self.subTest(key=key):
                graph, catalog = inputs()
                graph["nodes"][KFUNC]["events"][0][key] = value
                result = check_cpuperf(graph, catalog)[0]
                self.assert_unknown(result)
                self.assertNotIn("event_index", trace(result))
        graph, catalog = inputs()
        graph["nodes"][KFUNC]["file"] = "kernel/sched/core.c"
        self.assertNotIn("event_index", trace(check_cpuperf(graph, catalog)[0]))

    def test_duplicate_access_event_is_unknown(self):
        graph, catalog = inputs()
        graph["nodes"][KFUNC]["events"] *= 2
        result = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(result)
        self.assertNotIn("event_index", trace(result))

    def test_function_scoped_policy_does_not_widen_to_another_write(self):
        graph, catalog = inputs()
        graph["nodes"][KFUNC]["events"].append(
            {"kind": "write", "field": FIELD, "expr": "different_rq", "line": 9460})
        result = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(result)
        self.assertEqual(trace(result)["analyzers_called"], ["C6.classify"])

    def test_spelling_mismatch_and_missing_expression_remain_unknown(self):
        for expr in [None, "another_rq"]:
            graph, catalog = inputs()
            event = graph["nodes"][KFUNC]["events"][0]
            if expr is None:
                del event["expr"]
            else:
                event["expr"] = expr
            result = check_cpuperf(graph, catalog)[0]
            self.assert_unknown(result)
            reasons = result["evidence"][0]["c6"]["reasons"]
            self.assertIn("access_object_binding_missing" if expr is None else "access_object_alias_unresolved", reasons)

    def test_apparent_lock_and_assertion_do_not_manufacture_ownership(self):
        graph, catalog = inputs()
        graph["nodes"][KFUNC]["events"][:0] = [
            {"kind": "assert_held", "lock": "rq", "expr": "rq", "line": 9449},
            {"kind": "lock", "lock": "rq", "expr": "rq", "line": 9454}]
        result = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(result)
        self.assertTrue(all(a["observed_lock"] == "unknown" for a in trace(result)["c3"]["accesses"]))

    def test_draft_observed_and_illustrative_policy_never_compile_C3(self):
        for variant in ["draft", "observed", "illustrative", "conditional"]:
            with self.subTest(variant=variant):
                graph, catalog = inputs()
                if variant == "draft":
                    configured(catalog)["status"] = "draft"
                elif variant == "observed":
                    primary(catalog)["basis"] = "observed"
                elif variant == "illustrative":
                    graph["illustrative"] = True
                else:
                    primary(catalog)["when"] = "unsupported condition"
                result = check_cpuperf(graph, catalog)[0]
                self.assert_unknown(result)
                self.assertEqual(trace(result)["analyzers_called"], ["C6.classify"])

    def test_catalog_expectation_is_not_observed_enforcement(self):
        for expected, mechanisms in [("static", ["verifier"]), ("runtime", ["lock"]),
                                      ("none", ["none"]), ("unknown", ["unknown"])]:
            graph, catalog = inputs()
            configured(catalog)["enforcement"].update(expected=expected, mechanisms=mechanisms)
            self.assert_unknown(check_cpuperf(graph, catalog)[0])

    def test_opaque_calls_and_recursion_have_no_definite_result(self):
        for target in ["opaque", KFUNC]:
            graph, catalog = inputs()
            graph["nodes"][KFUNC]["events"].insert(0, {"kind": "call", "target": target, "line": 9427})
            graph["nodes"][KFUNC]["callees"].append({"target": target, "kind": "direct", "line": 9427})
            if target != KFUNC:
                graph["nodes"][target] = {"kind": "external", "callees": []}
            self.assert_unknown(check_cpuperf(graph, catalog)[0])

    def test_budget_exhaustion_preserves_unknown_and_work_evidence(self):
        graph, catalog = inputs()
        graph["nodes"][KFUNC]["events"][:0] = [{"kind": "warn", "line": 9432}] * 2100
        result = check_cpuperf(graph, catalog)[0]
        self.assert_unknown(result)
        self.assertTrue(trace(result)["c3"]["work"]["exhausted"])
        self.assertIn("work_budget", trace(result)["c3"]["condition_codes"])

    def test_definite_classifier_export_is_rejected_at_bridge_boundary(self):
        result = Mock(reasons=(), to_finding=Mock(return_value={
            "verdict": "holds", "static_or_runtime": "runtime", "enforcement": ["lock"]}))
        with patch("checker.access_bridge.classify", return_value=result):
            with self.assertRaisesRegex(ValueError, "cannot export a definite"):
                check_cpuperf(*inputs())

    def test_normal_C1_cli_still_has_empty_registry(self):
        result = subprocess.run([sys.executable, "-m", "checker", "check"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["findings"], [])
        self.assertIn("no semantic checkers installed", result.stderr)

    def test_explicit_catalog_applicability_and_site_changes_are_errors(self):
        for variant in ["root", "rule", "obligation", "site"]:
            graph, catalog = inputs()
            if variant == "root":
                configured(catalog)["applies_to"].remove(KFUNC)
            elif variant == "rule":
                configured(catalog)["id"] = "I1.other.rule"
            elif variant == "obligation":
                primary(catalog)["id"] = "renamed_obligation"
            else:
                primary(catalog)["sites"][0]["line"] += 1
            with self.assertRaises(ValueError):
                check_cpuperf(graph, catalog)

    def test_cli_exit_3_and_invalid_provenance_exit_2(self):
        graph, catalog = inputs()
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            for name, data in [("graph.json", graph), ("catalog.json", catalog)]:
                (p / name).write_text(json.dumps(data), encoding="utf-8")
            cmd = [sys.executable, "-m", "checker.access_bridge", "--callgraph", str(p / "graph.json"),
                   "--catalog", str(p / "catalog.json"), "-o", str(p / "findings.json")]
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assert_unknown(json.loads((p / "findings.json").read_text())["findings"][0])
            graph["kernel_commit"] = "0" * 40
            (p / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("commit mismatch", result.stderr)

    def test_real_published_graph_when_available(self):
        path = Path(os.environ.get("SCXA_REAL_GRAPH", ROOT / "extractor/out/v7.1.callgraph.json"))
        if not path.is_file():
            self.skipTest("B8 artifact is on main, not the stacked C6 base; set SCXA_REAL_GRAPH")
        graph = load_data(path)
        result = check_cpuperf(graph, inputs()[1])[0]
        self.assert_unknown(result)
        binding = trace(result)
        self.assertEqual(binding["event_index"], 12)
        self.assertEqual(binding["extracted_event"], {
            "kind": "write", "field": FIELD, "op": "set", "cond": "ops_cpu_valid(sch, cpu, NULL)", "expr": "rq",
            "line": 9458})
        self.assertEqual(binding["analyzers_called"], ["C3.lockset.analyze", "C6.classify"])


if __name__ == "__main__":
    unittest.main()
