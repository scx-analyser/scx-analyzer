"""Regression checks on catalog/invariants/I3.yaml (PR #56 review fixes).

Run: python -m unittest discover -s tools/tests
Set I3_YAML to check another copy of the catalog file.
"""
import os
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
I3 = Path(os.environ.get("I3_YAML", ROOT / "catalog/invariants/I3.yaml"))


def rules():
    data = yaml.safe_load(I3.read_text(encoding="utf-8"))
    return {r["id"]: r for fam in data["invariants"] for r in fam.get("rules", [])}


def pairs(rule):
    """(struct, field, function, line) for every field x site of every obligation."""
    out = set()
    for ob in rule.get("obligations", []):
        acc = ob["access"]
        for f in acc["fields"]:
            for s in ob["sites"]:
                out.add((acc["struct"], f, s["function"], s["line"]))
    return out


# ext.c v7.1 (8cd9520): one cpumask_set_cpu() per mask in scx_kick_cpu().
KICK_PAIRS = {
    ("rq", "scx.cpus_to_kick_if_idle", "scx_kick_cpu", 8919),
    ("rq", "scx.cpus_to_kick", "scx_kick_cpu", 8921),
    ("rq", "scx.cpus_to_preempt", "scx_kick_cpu", 8924),
    ("rq", "scx.cpus_to_wait", "scx_kick_cpu", 8926),
}

# Stores reached only after scx_dsq_insert_preamble() passes.
INSERT_PAIRS = {
    ("scx_dsp_ctx", "buf", "scx_dsq_insert_commit", 8143),
    ("scx_dsp_ctx", "cursor", "scx_dsq_insert_commit", 8143),
    ("task_struct", "scx.ddsp_dsq_id", "mark_direct_dispatch", 1793),
    ("task_struct", "scx.ddsp_enq_flags", "mark_direct_dispatch", 1793),
    ("task_struct", "scx.slice", "scx_bpf_dsq_insert___v2", 8208),
    ("task_struct", "scx.slice", "scx_bpf_dsq_insert___v2", 8210),
    ("task_struct", "scx.slice", "scx_dsq_insert_vtime", 8234),
    ("task_struct", "scx.slice", "scx_dsq_insert_vtime", 8236),
    ("task_struct", "scx.dsq_vtime", "scx_dsq_insert_vtime", 8238),
}


class I3KickMasks(unittest.TestCase):
    def test_one_mask_per_site(self):
        self.assertEqual(pairs(rules()["I3.cpu_arg.kick_cpu"]), KICK_PAIRS)


class I3EnqFlagsSites(unittest.TestCase):
    def test_field_site_pairs(self):
        self.assertEqual(pairs(rules()["I3.enq_flags.dsq_insert"]), INSERT_PAIRS)

    def test_every_object_field_is_bound(self):
        rule = rules()["I3.enq_flags.dsq_insert"]
        declared = {(o["struct"], f) for o in rule["objects"] for f in o["fields"]}
        bound = {(st, f) for st, f, _, _ in pairs(rule)}
        self.assertEqual(declared, bound)

    def test_both_checks_cover_each_record_write(self):
        obs = rules()["I3.enq_flags.dsq_insert"]["obligations"]
        for check in ("__SCX_ENQ_INTERNAL_MASK", "SCX_DSQ_LOCAL_ON"):
            for struct in ("scx_dsp_ctx", "task_struct"):
                with self.subTest(check=check, struct=struct):
                    self.assertTrue(any(
                        ob["access"]["struct"] == struct
                        and any(check in p["expr"] for p in ob["requires"]["predicates"])
                        for ob in obs))


class I3NoMixedMode(unittest.TestCase):
    def test_reporting_checks_are_warn_only(self):
        rule = rules()["I3.dsq_id.vtime_ordering"]
        ob = next(o for o in rule["obligations"] if o["id"] == "no_mixed_mode")
        self.assertEqual(ob["basis"], "documented")
        kinds = {(e["line"], e["end_line"]): e["kind"] for e in ob["evidence"]
                 if e["kind"] != "kernel_comment"}
        self.assertEqual(kinds, {(1562, 1565): "warn_only", (1588, 1590): "warn_only"})


if __name__ == "__main__":
    unittest.main()
