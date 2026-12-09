"""Consistency checks on catalog/ground_truth.csv (A7).

Run: python -m unittest discover -s tools/tests
Standard library only; the regeneration check also needs PyYAML and is
skipped without it or without the input files.
"""
import csv
import importlib.util
import re
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GT = ROOT / "catalog/ground_truth.csv"
KFUNCS = ROOT / "catalog/kfuncs.csv"
INVARIANTS = ROOT / "catalog/invariants"
MANUAL = ROOT / "catalog/ground_truth_manual.csv"
GENERATOR = ROOT / "catalog/scripts/ground_truth.py"

COLUMNS = ["level", "kfunc", "invariant", "rule_id", "rule_status", "verdict",
           "expected", "mechanisms", "evidence", "notes"]
FAMILIES = ["I1", "I2", "I3"]
LEVELS = {"family", "rule", "gap"}
VERDICTS = {"holds", "violated", "unknown", "not_applicable"}
EXPECTED = {"static", "runtime", "static+runtime", "none", "unknown", "n/a"}
STATUSES = {"source_verified", "draft", ""}
# Same enum as contracts/findings.schema.json enforcement.
MECHANISMS = {"kfunc_set", "verifier", "kf_mask", "lock", "lockdep", "scx_error",
              "warn", "guard", "atomic", "none", "unknown"}
STATIC = {"kfunc_set", "verifier"}
# catalog/README.md "Enforcement semantics": warn and lockdep never count as runtime.
RUNTIME = {"kf_mask", "lock", "scx_error", "guard", "atomic"}
# Same text as REPORT_NOTE in catalog/scripts/ground_truth.py.
REPORT_NOTE = "scx_error only reports, the access still happens; not counted as enforcement"
N_KFUNCS = 59
EVIDENCE = re.compile(r"^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*:\d+(-\d+)?$")
RULE_ID = re.compile(r"^I[1-9][0-9]*(\.[a-z][a-z0-9_]*)+$")


def load():
    with GT.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        return reader.fieldnames, list(reader)


def mechs(row):
    return set(filter(None, row["mechanisms"].split("|")))


class GroundTruthTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.header, cls.rows = load()
        cls.kfuncs = {r["kfunc"] for r in cls.rows if r["kfunc"] != "*"}

    def test_header(self):
        self.assertEqual(self.header, COLUMNS)

    def test_all_kfuncs_present(self):
        self.assertEqual(len(self.kfuncs), N_KFUNCS)
        if KFUNCS.exists():
            with KFUNCS.open(newline="", encoding="utf-8") as fh:
                inventory = {r["name"] for r in csv.DictReader(fh)}
            self.assertEqual(self.kfuncs, inventory)

    def test_one_family_row_per_kfunc_and_invariant(self):
        fam = Counter((r["kfunc"], r["invariant"]) for r in self.rows if r["level"] == "family")
        for k in sorted(self.kfuncs):
            for f in FAMILIES:
                self.assertEqual(fam[(k, f)], 1, f"{k} x {f}")
        self.assertEqual(sum(fam.values()), N_KFUNCS * len(FAMILIES))

    def test_no_duplicate_rows(self):
        keys = Counter((r["level"], r["kfunc"], r["invariant"], r["rule_id"]) for r in self.rows)
        self.assertEqual([k for k, n in keys.items() if n > 1], [])

    def test_values_in_allowed_sets(self):
        for i, r in enumerate(self.rows, start=2):
            with self.subTest(line=i):
                self.assertIn(r["level"], LEVELS)
                self.assertIn(r["invariant"], FAMILIES)
                self.assertIn(r["verdict"], VERDICTS)
                self.assertIn(r["expected"], EXPECTED)
                self.assertIn(r["rule_status"], STATUSES)
                self.assertLessEqual(mechs(r), MECHANISMS)
                for ev in filter(None, r["evidence"].split(";")):
                    self.assertRegex(ev, EVIDENCE)
                if r["kfunc"] == "*":
                    self.assertEqual(r["level"], "rule")

    def test_rule_id_shape(self):
        for i, r in enumerate(self.rows, start=2):
            with self.subTest(line=i):
                if r["level"] == "rule":
                    self.assertRegex(r["rule_id"], RULE_ID)
                    self.assertTrue(r["rule_id"].startswith(r["invariant"] + "."))
                    self.assertIn(r["rule_status"], {"source_verified", "draft"})
                    self.assertTrue(r["evidence"] or r["rule_status"] == "draft")
                else:
                    self.assertEqual(r["rule_id"], "")
                    self.assertEqual(r["rule_status"], "")
                if r["level"] == "gap":
                    self.assertTrue(r["evidence"], "gap rows cite what was observed")
                    self.assertEqual(r["expected"], "unknown")

    def test_expected_matches_mechanisms(self):
        # Same semantics as contracts/catalog.schema.json enforcement.expected.
        for i, r in enumerate(self.rows, start=2):
            m, e = mechs(r), r["expected"]
            if r["level"] == "rule" and REPORT_NOTE in r["notes"]:
                m.discard("scx_error")  # a report without a return does not enforce
            with self.subTest(line=i, expected=e, mechanisms=sorted(m)):
                if e == "n/a":
                    self.assertEqual(r["verdict"], "not_applicable")
                    self.assertEqual(m, set())
                    continue
                self.assertNotEqual(r["verdict"], "not_applicable")
                self.assertTrue(m)
                if e == "unknown":
                    self.assertNotIn("none", m)
                    continue
                self.assertNotIn("unknown", m)
                if e == "none":
                    # Detection-only mechanisms (e.g. warn) may be listed next to none.
                    self.assertIn("none", m)
                    self.assertFalse(m & STATIC)
                    continue
                self.assertNotIn("none", m)
                self.assertEqual(bool(m & STATIC), e in {"static", "static+runtime"})
                self.assertEqual(bool(m & RUNTIME), e in {"runtime", "static+runtime"})

    def test_family_scx_error_only_when_a_rule_enforces_it(self):
        # D7 scores family mechanisms as prevention: a report-only scx_error stays on the rule row
        enforcing = {(r["kfunc"], r["invariant"]) for r in self.rows
                     if r["level"] == "rule" and r["verdict"] == "holds"
                     and "scx_error" in mechs(r) and REPORT_NOTE not in r["notes"]}
        for r in self.rows:
            if r["level"] == "family" and r["kfunc"] != "*" and "scx_error" in mechs(r):
                with self.subTest(pair=(r["kfunc"], r["invariant"])):
                    self.assertIn((r["kfunc"], r["invariant"]), enforcing)

    def test_warn_or_lockdep_alone_is_never_runtime(self):
        for i, r in enumerate(self.rows, start=2):
            m = mechs(r)
            if m and m <= {"warn", "lockdep", "none"}:
                with self.subTest(line=i):
                    self.assertEqual(r["expected"], "none")

    def test_family_rows_agree_with_rule_rows(self):
        verified = {(r["kfunc"], r["invariant"]) for r in self.rows
                    if r["level"] == "rule" and r["rule_status"] == "source_verified"}
        detail = {(r["kfunc"], r["invariant"]) for r in self.rows if r["level"] in {"rule", "gap"}}
        for r in self.rows:
            if r["level"] != "family":
                continue
            key = (r["kfunc"], r["invariant"])
            with self.subTest(pair=key):
                if r["verdict"] == "holds":
                    self.assertIn(key, verified)
                if r["expected"] == "n/a":
                    self.assertNotIn(key, detail)

    def test_rule_ids_exist_in_catalogs(self):
        files = sorted(INVARIANTS.glob("I*.yaml"))
        if not files:
            self.skipTest("catalog/invariants/*.yaml not on this branch yet")
        known = set()
        for f in files:
            known |= set(re.findall(r"^\s*-?\s*id:\s*(I[1-9][0-9]*(?:\.[a-z][a-z0-9_]*)+)\s*$",
                                    f.read_text(encoding="utf-8"), re.M))
        fams = {f.stem for f in files}
        for r in self.rows:
            if r["level"] == "rule" and r["invariant"] in fams:
                with self.subTest(rule=r["rule_id"]):
                    self.assertIn(r["rule_id"], known)


def load_generator(test):
    try:
        import yaml  # noqa: F401  (needed by the generator)
    except ImportError:
        test.skipTest("PyYAML not installed")
    spec = importlib.util.spec_from_file_location("ground_truth_gen", GENERATOR)
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    return gen


class GeneratorDerivation(unittest.TestCase):
    """generate() on a small synthetic catalog: per-kfunc rows come from obligations."""

    F = "kernel/sched/ext.c"

    def setUp(self):
        self.gen = load_generator(self)

    def site(self, fn, line):
        return {"function": fn, "file": self.F, "line": line}

    def ev(self, kind, line, end=None, symbol=None):
        e = {"kind": kind, "file": self.F, "line": line}
        if end:
            e["end_line"] = end
        if symbol:
            e["symbol"] = symbol
        return e

    def rule(self, obligations, applies_to, status="source_verified"):
        return {"id": "I1.test.rule", "status": status, "role": "protection",
                "obligations": obligations, "applies_to": applies_to,
                "enforcement": {"expected": "runtime",
                                "mechanisms": ["lock", "scx_error", "lockdep"],
                                "sites": [{"file": self.F, "line": 10, "end_line": 12}]}}

    def run_gen(self, rule, manual=(), family="I1"):
        kfuncs = {k: [{"name": k, "config": "", "kfunc_set": "s", "set_entry_location": ""}]
                  for k in ("kf_a", "kf_b")}
        rules = {f: [] for f in FAMILIES}
        rules[family] = [rule]
        base = dict.fromkeys(self.gen.MANUAL_COLUMNS, "")
        manual = [dict(base, **m) for m in manual]
        return [r for r in self.gen.generate(kfuncs, rules, manual) if r["invariant"] == family]

    def row(self, rows, level, kfunc):
        return next(r for r in rows if r["level"] == level and r["kfunc"] == kfunc)

    def two_obligations(self):
        own = {"id": "own", "access": {"op": "write"}, "sites": [self.site("kf_a", 20)],
               "evidence": [self.ev("runtime_check", 10, 12, "kf_a"),
                            self.ev("acquired_on_path", 15, symbol="kf_a")]}
        other = {"id": "other", "access": {"op": "write"}, "sites": [self.site("helper", 50)],
                 "evidence": [self.ev("acquired_on_path", 45, symbol="helper"),
                              self.ev("lockdep_assert", 99, symbol="unrelated")],
                 "paths": [{"root": "kf_b", "steps": [
                     {"function": "kf_b", "file": self.F, "line": 30, "call": "helper()"},
                     {"function": "helper", "file": self.F, "line": 50}]}]}
        return self.rule([own, other], ["kf_a", "kf_b"])

    def test_rule_row_takes_only_reached_obligations(self):
        rows = self.run_gen(self.two_obligations(),
                            [{"kind": "scx_error", "evidence": f"{self.F}:11"}])
        a, b = self.row(rows, "rule", "kf_a"), self.row(rows, "rule", "kf_b")
        self.assertEqual((a["expected"], a["mechanisms"]), ("runtime", "lock|scx_error|guard"))
        self.assertEqual(a["evidence"], f"{self.F}:10-12;{self.F}:15")
        # kf_b reaches only `other`: no scx_error, no evidence from kf_a or off-path symbols
        self.assertEqual((b["expected"], b["mechanisms"], b["evidence"]),
                         ("runtime", "lock", f"{self.F}:45"))
        self.assertEqual(self.row(rows, "family", "kf_b")["mechanisms"], "lock")

    def test_runtime_check_without_listed_scx_error_is_guard_only(self):
        rows = self.run_gen(self.two_obligations())
        self.assertEqual(self.row(rows, "rule", "kf_a")["mechanisms"], "lock|guard")

    def test_warn_only_obligation_is_not_runtime(self):
        obl = {"id": "w", "access": {"op": "write"}, "sites": [self.site("kf_a", 20)],
               "evidence": [self.ev("warn_only", 18, symbol="kf_a"),
                            self.ev("lockdep_assert", 17, symbol="kf_a")]}
        row = self.row(self.run_gen(self.rule([obl], ["kf_a"])), "rule", "kf_a")
        self.assertEqual((row["expected"], row["mechanisms"]), ("none", "lockdep|warn|none"))

    def test_unreached_rule_is_unknown(self):
        obl = {"id": "x", "access": {"op": "write"}, "sites": [self.site("elsewhere", 20)],
               "evidence": [self.ev("acquired_on_path", 15, symbol="elsewhere")]}
        rows = self.run_gen(self.rule([obl], ["kf_a"]))
        self.assertEqual(self.row(rows, "rule", "kf_a")["verdict"], "unknown")
        self.assertEqual(self.row(rows, "family", "kf_a")["verdict"], "unknown")

    def test_call_and_defer_edges(self):
        obl = {"id": "x", "access": {"op": "write"}, "sites": [self.site("later", 20)],
               "evidence": [self.ev("acquired_on_path", 15, symbol="later")]}
        manual = [{"kind": "call", "function": "kf_a -> mid", "evidence": f"{self.F}:1"},
                  {"kind": "defer", "function": "mid -> later", "evidence": f"{self.F}:2"}]
        row = self.row(self.run_gen(self.rule([obl], ["kf_a"]), manual), "rule", "kf_a")
        self.assertEqual(row["mechanisms"], "lock")
        self.assertIn("reached only after the kfunc returns", row["notes"])

    def gap(self, evidence):
        return {"kind": "gap", "kfunc": "kf_a", "invariant": "I1",
                "evidence": ";".join(f"{self.F}:{e}" for e in evidence), "notes": "seen"}

    def locked(self, *sites):
        return {"id": "x", "access": {"op": "write"}, "sites": list(sites),
                "evidence": [self.ev("acquired_on_path", 15, symbol="kf_a")]}

    def gap_rows(self, rows):
        return [r for r in rows if r["level"] == "gap"]

    def test_gap_row_dropped_once_a_rule_covers_its_write(self):
        rule = self.rule([self.locked(self.site("kf_a", 20))], ["kf_a"])
        rows = self.run_gen(rule, [self.gap(["20"])])
        self.assertFalse(self.gap_rows(rows))
        self.assertEqual(self.row(rows, "family", "kf_a")["verdict"], "holds")
        self.assertTrue(self.gap_rows(self.run_gen(rule, [self.gap(["30"])])))

    def test_gap_kept_when_only_one_of_its_writes_is_covered(self):
        rule = self.rule([self.locked(self.site("kf_a", 20))], ["kf_a"])
        self.assertTrue(self.gap_rows(self.run_gen(rule, [self.gap(["20", "30"])])))

    def test_gap_kept_when_it_only_overlaps_a_site(self):
        rule = self.rule([self.locked(self.site("kf_a", 20))], ["kf_a"])
        self.assertTrue(self.gap_rows(self.run_gen(rule, [self.gap(["19-21"])])))

    def test_gap_kept_at_an_unreached_site_of_a_reached_obligation(self):
        # kf_a reaches the obligation through its kf_a site; never_called is not on its graph
        rule = self.rule([self.locked(self.site("kf_a", 20), self.site("never_called", 30))],
                         ["kf_a"])
        self.assertTrue(self.gap_rows(self.run_gen(rule, [self.gap(["30"])])))

    def test_gap_keeps_the_family_unknown_next_to_a_holding_rule(self):
        # a verified rule holds for kf_a, but an uncovered protection access remains
        rule = self.rule([self.locked(self.site("kf_a", 20))], ["kf_a"])
        rows = self.run_gen(rule, [self.gap(["40"])])
        fam = self.row(rows, "family", "kf_a")
        self.assertEqual((fam["verdict"], fam["expected"], fam["mechanisms"]),
                         ("unknown", "unknown", "unknown"))
        self.assertIn("known from I1.test.rule", fam["notes"])
        rule_row = self.row(rows, "rule", "kf_a")
        self.assertEqual((rule_row["verdict"], rule_row["expected"], rule_row["mechanisms"]),
                         ("holds", "runtime", "lock"))

    def test_warn_only_with_a_listed_scx_error_is_a_report_not_a_warn(self):
        obl = {"id": "r", "access": {"op": "write"}, "sites": [self.site("kf_a", 20)],
               "evidence": [self.ev("warn_only", 17, 18, "kf_a")]}
        manual = [{"kind": "scx_error", "evidence": f"{self.F}:17"}]
        row = self.row(self.run_gen(self.rule([obl], ["kf_a"]), manual), "rule", "kf_a")
        self.assertEqual((row["expected"], row["mechanisms"]), ("none", "scx_error|none"))
        self.assertIn(self.gen.REPORT_NOTE, row["notes"])
        self.assertEqual(self.gen.REPORT_NOTE, REPORT_NOTE)
        # next to a real guard the row is runtime from the guard, still without a WARN
        obl["evidence"].append(self.ev("runtime_check", 10, 12, "kf_a"))
        rows = self.run_gen(self.rule([obl], ["kf_a"]), manual)
        row = self.row(rows, "rule", "kf_a")
        self.assertEqual((row["expected"], row["mechanisms"]), ("runtime", "scx_error|guard"))
        # the family row lists only what counts: the guard, not the reporting scx_error
        fam = self.row(rows, "family", "kf_a")
        self.assertEqual((fam["expected"], fam["mechanisms"]), ("runtime", "guard"))


class GroundTruthIsGenerated(unittest.TestCase):
    """The committed CSV must equal what catalog/scripts/ground_truth.py produces."""

    def test_csv_matches_generator(self):
        inputs = [KFUNCS, MANUAL] + [INVARIANTS / f"{f}.yaml" for f in FAMILIES]
        missing = [str(p.relative_to(ROOT)) for p in inputs if not p.exists()]
        if missing:
            self.skipTest("inputs not on this branch yet: " + ", ".join(missing))
        gen = load_generator(self)
        expected = gen.build(KFUNCS, INVARIANTS, MANUAL)
        self.assertEqual(GT.read_text(encoding="utf-8"), expected,
                         "catalog/ground_truth.csv is stale; run "
                         "python catalog/scripts/ground_truth.py")


if __name__ == "__main__":
    unittest.main()
