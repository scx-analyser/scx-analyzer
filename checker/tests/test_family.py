"""Unit and adversarial tests for sound family-level classification and kick_cpu IR proof."""
from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from checker import execute as execution
from checker import family as fam
from checker import kick_cpu_ir
from checker.context import SOURCE_COMMIT, SOURCE_VERSION
from checker.idle_ir import Semantics
from checker.runner import ROOT, load_data

LOCAL_SOURCE = ROOT.parent / "pinned-linux-v7.1-combined"
LOCAL_BUILD = ROOT.parent / "idle-guard-real-ir"
HAVE_PINNED_SOURCES = LOCAL_SOURCE.is_dir() and all(
    (LOCAL_SOURCE / rel).is_file() for rel in fam.POLICY_SOURCES
)
HAVE_PINNED_IR = HAVE_PINNED_SOURCES and LOCAL_BUILD.is_dir() and all(
    (LOCAL_BUILD / rel).is_file() for rel in fam.IR_ARTIFACTS
)


class FamilyVerificationAdversarialTests(unittest.TestCase):
    """Adversarial controls for verify_family_results() that require no external IR/source files."""

    def setUp(self):
        self.graph = load_data(ROOT / "extractor/out/v7.1.callgraph.json")
        self.parts = [load_data(ROOT / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)]
        self.catalog = execution.merge_catalogs(self.parts)

    def _synthetic_valid_report_for_nr_cpu_ids(self) -> dict:
        """Build a minimal structurally valid report for (scx_bpf_nr_cpu_ids, I1) to mutate in tests."""
        rules = fam._applicable_rules(self.catalog, "I1", "scx_bpf_nr_cpu_ids")
        rids = sorted(r["id"] for r in rules)
        rule_results = {}
        scopes = []
        for r in rules:
            mechs = ["verifier"] if r["id"] == "I1.bpf_spin_lock.no_calls" else ["kfunc_set", "verifier"]
            rule_results[r["id"]] = {"status": "discharged", "mechanisms": mechs, "obligations": {}, "gaps": []}
            scopes.append({
                "family": "I1", "root": "scx_bpf_nr_cpu_ids", "rule": r["id"], "obligation": None,
                "facets": [], "applicability": "rule_applicable", "status": "discharged",
                "reason": "test",
            })
        entry = {
            "kfunc": "scx_bpf_nr_cpu_ids",
            "invariant": "I1",
            "verdict": "unknown",
            "static_or_runtime": "static",
            "mechanisms": ["kfunc_set", "verifier"],
            "excluded_phases": ["runtime"],
            "applicable_rules": rids,
            "rule_results": rule_results,
            "unmodeled_writes": [],
            "unresolved_facets": [],
            "provenance": {
                "version": SOURCE_VERSION,
                "commit": SOURCE_COMMIT,
                "source_files": dict(fam.POLICY_SOURCES),
            },
            "evidence": [{"function": "scx_kfunc_ids_any", "file": "kernel/sched/ext.c", "line": 9784, "detail": "btf"}],
            "explanation": "synthetic structurally complete test fixture",
        }
        finding = fam._to_finding(entry)
        return {
            "format": "scxa.scoped-execution.v1",
            "source": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT},
            "graph_sha256": fam.graph_digest(self.graph),
            "catalog_sha256": fam.graph_digest(self.catalog),
            "scopes": scopes,
            "scoped_findings": {"kernel_version": SOURCE_VERSION, "findings": []},
            "family_results": [entry],
            "family_findings": {"kernel_version": SOURCE_VERSION, "findings": [finding]},
            "family_verdicts_claimed": False,
        }

    def test_valid_structural_entry_passes_verifier(self):
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        verified = fam.verify_family_results(rep, self.graph, self.catalog)
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["kfunc"], "scx_bpf_nr_cpu_ids")
        self.assertEqual(verified[0]["static_or_runtime"], "static")

    def test_omitted_applicable_rule_rejected(self):
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        entry = rep["family_results"][0]
        dropped = entry["applicable_rules"].pop()
        del entry["rule_results"][dropped]
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_missing_obligation_rejected(self):
        # Construct an I3 entry for scx_bpf_kick_cpu missing one of its 4 obligations.
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        obs = {oid: {"status": "discharged", "mechanisms": ["guard", "scx_error"], "gaps": []}
               for oid in ("kick", "kick_if_idle", "kick_preempt")}  # missing kick_wait!
        entry = {
            "kfunc": "scx_bpf_kick_cpu", "invariant": "I3", "verdict": "unknown",
            "static_or_runtime": "runtime", "mechanisms": ["guard", "scx_error"],
            "excluded_phases": ["static"], "applicable_rules": ["I3.cpu_arg.kick_cpu"],
            "rule_results": {"I3.cpu_arg.kick_cpu": {"status": "discharged", "mechanisms": ["guard", "scx_error"],
                                                     "obligations": obs, "gaps": []}},
            "unmodeled_writes": [], "unresolved_facets": [],
            "provenance": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT,
                           "source_files": dict(fam.POLICY_SOURCES), "ir_artifacts": dict(fam.IR_ARTIFACTS)},
            "evidence": [{"function": "scx_kick_cpu", "file": "kernel/sched/ext.c", "line": 8886, "detail": "ir"}],
            "explanation": "missing one obligation",
        }
        rep["family_results"] = [entry]
        rep["family_findings"]["findings"] = [fam._to_finding(entry)]
        rep["scopes"] = [
            {"family": "I3", "root": "scx_bpf_kick_cpu", "rule": "I3.cpu_arg.kick_cpu", "obligation": oid,
             "facets": [], "applicability": "established", "status": "discharged", "reason": "test"}
            for oid in ("kick", "kick_if_idle", "kick_preempt", "kick_wait")
        ]
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_unresolved_scope_row_blocks_admission(self):
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        rep["scopes"][0]["status"] = "unsupported"
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_tampered_source_or_graph_or_catalog_digest_rejected(self):
        for field in ("graph_sha256", "catalog_sha256"):
            rep = self._synthetic_valid_report_for_nr_cpu_ids()
            rep[field] = "0" * 64
            self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        rep["family_results"][0]["provenance"]["source_files"]["kernel/sched/ext.c"] = "0" * 64
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_i3_without_ir_artifacts_rejected(self):
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        entry = {
            "kfunc": "scx_bpf_cpuperf_set", "invariant": "I3", "verdict": "unknown",
            "static_or_runtime": "runtime", "mechanisms": ["guard", "scx_error"],
            "excluded_phases": ["static"], "applicable_rules": ["I3.cpu_arg.cpuperf_set"],
            "rule_results": {"I3.cpu_arg.cpuperf_set": {
                "status": "discharged", "mechanisms": ["guard", "scx_error"],
                "obligations": {"cpuperf_target": {"status": "discharged", "mechanisms": ["guard", "scx_error"], "gaps": []}},
                "gaps": [],
            }},
            "unmodeled_writes": [], "unresolved_facets": [],
            "provenance": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT, "source_files": dict(fam.POLICY_SOURCES)},
            "evidence": [{"function": "scx_bpf_cpuperf_set", "file": "kernel/sched/ext.c", "line": 9436, "detail": "no ir"}],
            "explanation": "missing ir provenance",
        }
        rep["family_results"] = [entry]
        rep["family_findings"]["findings"] = [fam._to_finding(entry)]
        rep["scopes"] = [{"family": "I3", "root": "scx_bpf_cpuperf_set", "rule": "I3.cpu_arg.cpuperf_set",
                          "obligation": "cpuperf_target", "status": "discharged"}]
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_forged_classification_not_matching_mechanisms_rejected(self):
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        rep["family_results"][0]["static_or_runtime"] = "static+runtime"
        rep["family_findings"]["findings"][0]["static_or_runtime"] = "static+runtime"
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_draft_rule_kfunc_rejected_by_verifier(self):
        # scx_bpf_task_set_slice has draft rule I1.task_slice_vtime.unlocked_writers.
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        rules = fam._applicable_rules(self.catalog, "I1", "scx_bpf_task_set_slice")
        rids = sorted(r["id"] for r in rules)
        rep["family_results"][0].update(
            kfunc="scx_bpf_task_set_slice",
            applicable_rules=rids,
            rule_results={rid: {"status": "discharged", "mechanisms": ["kfunc_set", "verifier"], "obligations": {}, "gaps": []} for rid in rids},
        )
        rep["family_findings"]["findings"][0]["kfunc"] = "scx_bpf_task_set_slice"
        rep["scopes"] = [{"family": "I1", "root": "scx_bpf_task_set_slice", "rule": rid, "obligation": None, "status": "discharged"} for rid in rids]
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])

    def test_unmodeled_writes_rejected(self):
        rep = self._synthetic_valid_report_for_nr_cpu_ids()
        rep["family_results"][0]["unmodeled_writes"] = ["rq.scx.flags"]
        self.assertEqual(fam.verify_family_results(rep, self.graph, self.catalog), [])


@unittest.skipUnless(HAVE_PINNED_SOURCES, "pinned v7.1 kernel sources unavailable")
class FamilySourcePolicyTests(unittest.TestCase):
    def setUp(self):
        self.graph = load_data(ROOT / "extractor/out/v7.1.callgraph.json")
        self.parts = [load_data(ROOT / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)]
        self.catalog = execution.merge_catalogs(self.parts)

    def test_tampered_source_file_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            for rel in fam.POLICY_SOURCES:
                out = dst / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                data = (LOCAL_SOURCE / rel).read_bytes()
                if rel == "kernel/sched/ext.c":
                    data += b"\n/* tampered */\n"
                out.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                fam.extract_source_policy(dst)

    def test_source_only_evaluates_readonly_i1_and_excludes_unknown_gaps(self):
        results, env = fam.evaluate_families(self.graph, self.catalog, source_dir=LOCAL_SOURCE)
        pairs = {(r["kfunc"], r["invariant"]): r for r in results}
        self.assertEqual(len(pairs), 25)
        self.assertIn(("scx_bpf_cpuperf_cap", "I1"), pairs)
        self.assertIn(("scx_bpf_nr_cpu_ids", "I1"), pairs)
        self.assertIn(("scx_bpf_dispatch_nr_slots", "I1"), pairs)
        # Ground-truth unknown gaps and draft/protection kfuncs must NEVER be claimed!
        for must_exclude in (
            ("scx_bpf_destroy_dsq", "I1"),
            ("scx_bpf_reenqueue_local", "I1"),
            ("scx_bpf_task_set_slice", "I1"),
            ("scx_bpf_task_set_dsq_vtime", "I1"),
            ("scx_bpf_cpuperf_set", "I1"),
            ("scx_bpf_create_dsq", "I1"),  # requires IR to verify private-alloc init writes
            ("scx_bpf_locked_rq", "I1"),   # requires IR to verify runtime guard + scx_error
        ):
            self.assertNotIn(must_exclude, pairs)

    def test_injected_write_in_callgraph_blocks_readonly_i1(self):
        mutated = copy.deepcopy(self.graph)
        mutated["nodes"]["scx_bpf_nr_cpu_ids"]["writes"] = ["rq.scx.flags"]
        results, _ = fam.evaluate_families(mutated, self.catalog, source_dir=LOCAL_SOURCE)
        self.assertNotIn(("scx_bpf_nr_cpu_ids", "I1"), {(r["kfunc"], r["invariant"]) for r in results})

    def test_catalog_expectation_is_never_copied(self):
        # Mutate enforcement.expected/mechanisms on I1.any.context to 'none': tool must still derive static!
        mutated_cat = copy.deepcopy(self.catalog)
        for inv in mutated_cat["invariants"]:
            if inv["id"] == "I1":
                for r in inv["rules"]:
                    if r["id"] == "I1.any.context":
                        r["enforcement"] = {"expected": "none", "mechanisms": ["none"]}
        results, _ = fam.evaluate_families(self.graph, mutated_cat, source_dir=LOCAL_SOURCE)
        by_pair = {(r["kfunc"], r["invariant"]): r for r in results}
        self.assertEqual(by_pair[("scx_bpf_nr_cpu_ids", "I1")]["static_or_runtime"], "static")
        self.assertEqual(by_pair[("scx_bpf_nr_cpu_ids", "I1")]["mechanisms"], ["kfunc_set", "verifier"])


@unittest.skipUnless(HAVE_PINNED_IR, "pinned v7.1 LLVM IR artifacts unavailable")
class FamilyPinnedIRAndExecutionTests(unittest.TestCase):
    def setUp(self):
        self.graph = load_data(ROOT / "extractor/out/v7.1.callgraph.json")
        self.parts = [load_data(ROOT / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)]
        self.catalog = execution.merge_catalogs(self.parts)

    def test_kick_cpu_ir_proves_all_four_obligations_and_rejects_persistent(self):
        res = kick_cpu_ir.analyze(LOCAL_BUILD, LOCAL_SOURCE, self.parts[2], self.graph)
        d = res.to_dict()
        self.assertEqual(d["historical_check"], "established")
        self.assertEqual(d["scx_error_on_failure"], "established")
        self.assertEqual(d["gaps"], [])
        self.assertEqual(sorted(d["proof"]["obligations"]), ["kick", "kick_if_idle", "kick_preempt", "kick_wait"])

        pers = kick_cpu_ir.analyze(LOCAL_BUILD, LOCAL_SOURCE, self.parts[2], self.graph, semantics=Semantics.PERSISTENT)
        self.assertIn("historical_validation_does_not_prove_persistent_truth", pers.to_dict()["gaps"])

    def test_end_to_end_execute_and_verify_family_results(self):
        with patch("checker.checkers._REGISTRY", {}):
            rep = execution.execute(
                self.graph, self.parts,
                idle_build=LOCAL_BUILD, idle_source=LOCAL_SOURCE, source_dir=LOCAL_SOURCE,
            )
        self.assertFalse(rep["family_verdicts_claimed"])
        verified = fam.verify_family_results(rep, self.graph, self.catalog)
        self.assertEqual(len(verified), len(rep["family_results"]))
        by_pair = {(f["kfunc"], f["invariant"]): f for f in verified}
        self.assertGreaterEqual(len(by_pair), 31)
        self.assertEqual(by_pair[("scx_bpf_create_dsq", "I1")]["static_or_runtime"], "static")
        self.assertEqual(by_pair[("scx_bpf_dispatch_cancel", "I1")]["static_or_runtime"], "static")
        self.assertEqual(by_pair[("scx_bpf_kick_cpu", "I1")]["static_or_runtime"], "static")
        self.assertEqual(by_pair[("scx_bpf_locked_rq", "I1")]["static_or_runtime"], "static+runtime")
        self.assertEqual(set(by_pair[("scx_bpf_locked_rq", "I1")]["enforcement"]),
                         {"guard", "kfunc_set", "scx_error", "verifier"})
        self.assertEqual(by_pair[("scx_bpf_cpuperf_set", "I3")]["static_or_runtime"], "runtime")
        self.assertEqual(set(by_pair[("scx_bpf_cpuperf_set", "I3")]["enforcement"]), {"guard", "scx_error"})
        self.assertEqual(by_pair[("scx_bpf_kick_cpu", "I3")]["static_or_runtime"], "runtime")
        self.assertEqual(set(by_pair[("scx_bpf_kick_cpu", "I3")]["enforcement"]), {"guard", "scx_error"})
        # Ground-truth unknown gaps and unproved families remain absent.
        self.assertNotIn(("scx_bpf_destroy_dsq", "I1"), by_pair)
        self.assertNotIn(("scx_bpf_reenqueue_local", "I1"), by_pair)
        self.assertNotIn(("scx_bpf_cpuperf_set", "I1"), by_pair)


if __name__ == "__main__":
    unittest.main()
