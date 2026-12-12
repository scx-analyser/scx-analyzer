import json
import tempfile
import unittest
from pathlib import Path

from results import HANDOFF, load_findings, merge, merge_class, score

F = lambda kf, inv, v, mech, sor="runtime": {"kfunc": kf, "invariant": inv, "verdict": v,
                                            "enforcement": mech, "static_or_runtime": sor}
G = lambda v, sor, mech: {"verdict": v, "static_or_runtime": sor, "mechanisms": set(mech), "notes": ""}


class Score(unittest.TestCase):
    def test_merge_is_conservative(self):
        m = merge([F("k", "I1", "holds", ["lock"]), F("k", "I1", "unknown", ["unknown"], "unknown")])
        self.assertEqual(m["k", "I1"]["verdict"], "unknown")
        self.assertEqual(m["k", "I1"]["mechanisms"], {"lock"})
        self.assertEqual(m["k", "I1"]["static_or_runtime"], "unknown")

    def test_merge_class_like_ground_truth(self):
        self.assertEqual(merge_class({"static", "runtime"}), "static+runtime")
        self.assertEqual(merge_class({"none", "runtime"}), "runtime")
        self.assertEqual(merge_class({"none"}), "none")

    def test_epic_c_findings_score_with_verdict_unknown(self):
        # C5/C6 classify enforcement but always report verdict unknown
        truth = {("k", "I1"): G("holds", "runtime", {"lock", "scx_error"}),
                 ("k", "I2"): G("not_applicable", "n/a", ())}
        tool = merge([F("k", "I1", "unknown", ["lock", "guard"])])
        tests = [{"test": "fail/I1_x.bpf.c", "kfunc": "k", "invariant": "I1", "expect": "runtime_error",
                  "outcome": "runtime_error", "pass": True}]
        s = score(tool, truth, tests)
        self.assertEqual(s["covered"], (1, 1))
        self.assertEqual(s["mech"], (1, 1, 1))  # lock / guard / scx_error
        self.assertEqual(s["sor"], (1, 1))
        self.assertEqual(s["agree"], (0, 0))
        self.assertEqual(s["confusion"]["holds", "unknown"], 1)
        self.assertEqual((s["tests"][0]["gt"], s["tests"][0]["tool"]), ("yes", "no"))
        self.assertEqual([m[3] for m in s["mismatches"]], ["enforcement"])

    def test_warn_and_lockdep_are_not_enforcement(self):
        truth = {("k", "I1"): G("holds", "static+runtime",
                                {"kfunc_set", "verifier", "scx_error", "guard", "warn", "lockdep"})}
        base = ["kfunc_set", "verifier", "scx_error", "guard"]
        plain = score(merge([F("k", "I1", "holds", base, "static+runtime")]), truth, [])
        extra = score(merge([F("k", "I1", "holds", base + ["warn", "lockdep"], "static+runtime")]), truth, [])
        self.assertEqual(plain["mech"], (4, 0, 0))
        self.assertEqual(plain["mech"], extra["mech"])
        self.assertEqual(plain["mismatches"], [])
        self.assertEqual((plain["detect"], extra["detect"]), ((0, 1), (1, 1)))

    def test_warn_outcome_matches_lockdep_site(self):
        truth = {("k", "I1"): G("holds", "runtime", {"lock", "lockdep"})}
        tests = [{"test": "fail/I1_y.bpf.c", "kfunc": "k", "invariant": "I1", "expect": "warn",
                  "outcome": "warn", "pass": True}]
        self.assertEqual(score({}, truth, tests)["tests"][0]["gt"], "yes")

    def test_truth_unknown_is_not_a_disagreement(self):
        # scx_bpf_destroy_dsq / I1 is unknown in the ground truth (an uncatalogued write is still a gap)
        truth = {("k", "I1"): G("unknown", "unknown", ())}
        for verdict in ("holds", "violated"):
            with self.subTest(tool=verdict):
                s = score(merge([F("k", "I1", verdict, ["kfunc_set", "verifier"], "static")]), truth, [])
                self.assertEqual(s["agree"], (0, 0))
                self.assertEqual(s["mismatches"], [])
                self.assertEqual([k for k, _ in s["open"]], [("k", "I1")])
                self.assertEqual(s["confusion"]["unknown", verdict], 1)

    def test_decided_verdicts_still_score(self):
        truth = {("a", "I1"): G("holds", "static", {"kfunc_set"}), ("b", "I1"): G("holds", "static", {"kfunc_set"})}
        s = score(merge([F("a", "I1", "holds", ["kfunc_set"], "static"),
                         F("b", "I1", "violated", ["kfunc_set"], "static")]), truth, [])
        self.assertEqual(s["agree"], (1, 2))
        self.assertEqual([(m[0], m[3]) for m in s["mismatches"]], [(("b", "I1"), "verdict")])
        self.assertEqual(s["open"], [])

    def test_unmatched_findings_are_reported(self):
        s = score(merge([F("typo", "I1", "holds", ["lock"])]), {("k", "I1"): G("holds", "runtime", {"lock"})}, [])
        self.assertEqual(s["unmatched"], [("typo", "I1")])


def write(d: str, data: dict) -> Path:
    p = Path(d) / "f.json"
    p.write_text(json.dumps(data))
    return p


def report(findings: list[dict], claimed: bool, accounting: dict, version: str = "7.1") -> dict:
    return {"format": "scxa.scoped-execution.v1", "family_verdicts_claimed": claimed, "accounting": accounting,
            "scoped_findings": {"kernel_version": version, "findings": findings}}


# one access of the pair classified, the rest of the family unassessed (an input control, not a kernel result)
ACCESS = {**F("k", "I1", "unknown", ["lock"]), "path": ["k", "access_1"],
          "explanation": "one access; other I1 requirements unassessed"}
TRUTH = {("k", "I1"): G("holds", "runtime", {"lock"})}


class Findings(unittest.TestCase):
    def family_coverage(self, data: dict) -> tuple:
        with tempfile.TemporaryDirectory() as d:
            tool, scoped, _ = load_findings(write(d, data))
        self.assertEqual(scoped["k", "I1"]["static_or_runtime"], "runtime")  # kept as a scoped diagnostic
        return score(tool, TRUTH, [])["covered"]

    def test_envelope_and_execution_report_load_the_same_findings(self):
        env = json.loads(HANDOFF.read_text())
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(load_findings(HANDOFF)[:2],
                             load_findings(write(d, report(env["findings"], False, {}, env["kernel_version"])))[:2])

    def test_single_positive_scope_is_not_family_coverage(self):
        # a bare envelope, like the handoff in scoring/inputs/, carries no scope
        self.assertEqual(self.family_coverage({"kernel_version": "7.1", "findings": [ACCESS]}), (0, 1))

    def test_two_positive_scopes_with_an_unresolved_obligation(self):
        two = [ACCESS, {**ACCESS, "path": ["k", "access_2"]}]
        self.assertEqual(self.family_coverage(report(two, True, {"analyzed": 2, "analyzed_unresolved": 1})), (0, 1))

    def test_positive_scoped_report_without_family_verdicts(self):
        self.assertEqual(self.family_coverage(report([ACCESS], False, {"analyzed": 1})), (0, 1))

    def test_a_claim_of_family_verdicts_is_not_trusted(self):
        # the report's own claim cannot show that no scope was left out
        for acc in ({}, [], None, {"unknown": 1}, {"mystery": 1}, {"analyzed": 0}, {"analyzed": -1}, {"analyzed": 1}):
            with self.subTest(accounting=acc):
                self.assertEqual(self.family_coverage(report([ACCESS], True, acc)), (0, 1))
        incomplete = {**report([ACCESS], True, {"analyzed": 1}),
                      "scopes": [{"family": "I1", "root": "k", "status": "applicability_unresolved"}]}
        self.assertEqual(self.family_coverage(incomplete), (0, 1))

    def test_invalid_findings_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(Exception):
                load_findings(write(d, {"kernel_version": "7.1", "findings": [{"kfunc": "k"}]}))

    def test_verified_family_results_admitted_while_scoped_stay_scoped(self):
        from checker.context import SOURCE_COMMIT, SOURCE_VERSION
        from checker.execute import merge_catalogs
        from checker import family as fam
        from checker.runner import ROOT, load_data

        graph = load_data(ROOT / "extractor/out/v7.1.callgraph.json")
        catalog = merge_catalogs([load_data(ROOT / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)])
        rules = fam._applicable_rules(catalog, "I1", "scx_bpf_nr_cpu_ids")
        rids = sorted(r["id"] for r in rules)
        rule_results = {
            r["id"]: {"status": "discharged",
                      "mechanisms": ["verifier"] if r["id"] == "I1.bpf_spin_lock.no_calls" else ["kfunc_set", "verifier"],
                      "obligations": {}, "gaps": []}
            for r in rules
        }
        scopes = [{"family": "I1", "root": "scx_bpf_nr_cpu_ids", "rule": rid, "obligation": None,
                   "status": "discharged"} for rid in rids]
        entry = {
            "kfunc": "scx_bpf_nr_cpu_ids", "invariant": "I1", "verdict": "unknown",
            "static_or_runtime": "static", "mechanisms": ["kfunc_set", "verifier"],
            "excluded_phases": ["runtime"], "applicable_rules": rids, "rule_results": rule_results,
            "unmodeled_writes": [], "unresolved_facets": [],
            "provenance": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT,
                           "source_files": dict(fam.POLICY_SOURCES)},
            "evidence": [{"function": "scx_kfunc_ids_any", "file": "kernel/sched/ext.c", "line": 9784, "detail": "btf"}],
            "explanation": "verified I1 family result",
        }
        rep = {
            "format": "scxa.scoped-execution.v1",
            "source": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT},
            "graph_sha256": fam.graph_digest(graph),
            "catalog_sha256": fam.graph_digest(catalog),
            "scopes": scopes,
            "accounting": {"discharged": len(scopes)},
            "scoped_findings": {"kernel_version": SOURCE_VERSION, "findings": [ACCESS]},
            "family_results": [entry],
            "family_findings": {"kernel_version": SOURCE_VERSION, "findings": [fam._to_finding(entry)]},
            "family_verdicts_claimed": False,
        }
        with tempfile.TemporaryDirectory() as d:
            tool, scoped, _ = load_findings(write(d, rep))
        self.assertEqual(set(tool), {("scx_bpf_nr_cpu_ids", "I1")})
        self.assertEqual(tool["scx_bpf_nr_cpu_ids", "I1"]["static_or_runtime"], "static")
        self.assertEqual(set(scoped), {("k", "I1")})  # scoped stays strictly scoped!

        # Tampering with applicable rules or scope status blocks admission completely.
        tampered = json.loads(json.dumps(rep))
        tampered["scopes"][0]["status"] = "unsupported"
        with tempfile.TemporaryDirectory() as d:
            tool_bad, _, _ = load_findings(write(d, tampered))
        self.assertEqual(tool_bad, {})


if __name__ == "__main__":
    unittest.main()
