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
RUNTIME = {"kf_mask", "lock", "scx_error", "warn", "guard", "atomic"}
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
                if e in {"runtime", "static+runtime"}:
                    self.assertTrue(m & RUNTIME)
                else:
                    self.assertFalse(m & (RUNTIME - {"warn"}))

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


class GroundTruthIsGenerated(unittest.TestCase):
    """The committed CSV must equal what catalog/scripts/ground_truth.py produces."""

    def test_csv_matches_generator(self):
        try:
            import yaml  # noqa: F401  (needed by the generator)
        except ImportError:
            self.skipTest("PyYAML not installed")
        inputs = [KFUNCS, MANUAL] + [INVARIANTS / f"{f}.yaml" for f in FAMILIES]
        missing = [str(p.relative_to(ROOT)) for p in inputs if not p.exists()]
        if missing:
            self.skipTest("inputs not on this branch yet: " + ", ".join(missing))
        spec = importlib.util.spec_from_file_location("ground_truth_gen", GENERATOR)
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        expected = gen.build(KFUNCS, INVARIANTS, MANUAL)
        self.assertEqual(GT.read_text(encoding="utf-8"), expected,
                         "catalog/ground_truth.csv is stale; run "
                         "python catalog/scripts/ground_truth.py")


if __name__ == "__main__":
    unittest.main()
