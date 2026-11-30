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


def guarded_by(rule, line):
    """Obligations of rule whose predicates include one evaluated at line."""
    return [ob for ob in rule["obligations"]
            if any(p.get("evaluated_at", {}).get("line") == line
                   for p in ob["requires"].get("predicates", []))]


def pairs_of(obs):
    return pairs({"obligations": obs})


def steps_of(ob):
    return [(s["function"], s["line"]) for p in ob.get("paths", []) for s in p["steps"]]


# dispatch_enqueue (ext.c v7.1): the mixing check of each branch and the
# stores that follow it. nr is stored in dsq_inc_nr (1370, called at 1613).
PRIQ_CHECK, FIFO_CHECK = 1562, 1588
PRIQ_WHEN, FIFO_WHEN = "enq_flags & SCX_ENQ_DSQ_PRIQ", "!(enq_flags & SCX_ENQ_DSQ_PRIQ)"
PRIQ_PAIRS = {
    ("scx_dispatch_q", "priq", "dispatch_enqueue", 1568),
    ("scx_dispatch_q", "list", "dispatch_enqueue", 1579),
    ("scx_dispatch_q", "list", "dispatch_enqueue", 1582),
    ("scx_dispatch_q", "first_task", "dispatch_enqueue", 1584),
    ("scx_dispatch_q", "seq", "dispatch_enqueue", 1610),
    ("scx_dispatch_q", "nr", "dsq_inc_nr", 1370),
}
FIFO_PAIRS = {
    ("scx_dispatch_q", "list", "dispatch_enqueue", 1593),
    ("scx_dispatch_q", "list", "dispatch_enqueue", 1603),
    ("scx_dispatch_q", "first_task", "dispatch_enqueue", 1596),
    ("scx_dispatch_q", "first_task", "dispatch_enqueue", 1605),
    ("scx_dispatch_q", "seq", "dispatch_enqueue", 1610),
    ("scx_dispatch_q", "nr", "dsq_inc_nr", 1370),
}
# task_unlink_from_dsq after the find_user_dsq() check at 8533; nr is stored
# in dsq_dec_nr (1408, called at 1658).
MOVE_TO_LOCAL_PAIRS = {
    ("scx_dispatch_q", "priq", "task_unlink_from_dsq", 1652),
    ("scx_dispatch_q", "list", "task_unlink_from_dsq", 1657),
    ("scx_dispatch_q", "nr", "dsq_dec_nr", 1408),
}


class I3NoMixedMode(unittest.TestCase):
    def setUp(self):
        self.rule = rules()["I3.dsq_id.vtime_ordering"]
        self.priq = guarded_by(self.rule, PRIQ_CHECK)
        self.fifo = guarded_by(self.rule, FIFO_CHECK)

    def test_branches_are_disjoint(self):
        # Predicates are conjunctive: a valid second PRIQ insert fails the FIFO
        # predicate and vice versa, so no obligation may carry both.
        self.assertTrue(self.priq and self.fifo)
        self.assertFalse({id(o) for o in self.priq} & {id(o) for o in self.fifo})
        for obs, when in ((self.priq, PRIQ_WHEN), (self.fifo, FIFO_WHEN)):
            for ob in obs:
                with self.subTest(ob=ob["id"]):
                    self.assertEqual(ob.get("when"), when)
                    self.assertEqual(len(ob["requires"]["predicates"]), 1)

    def test_field_site_pairs(self):
        self.assertEqual(pairs_of(self.priq), PRIQ_PAIRS)
        self.assertEqual(pairs_of(self.fifo), FIFO_PAIRS)

    def test_nr_paths_go_through_dispatch_enqueue(self):
        for ob in self.priq + self.fifo:
            if ob["access"]["fields"] == ["nr"]:
                with self.subTest(ob=ob["id"]):
                    self.assertIn(("dispatch_enqueue", 1613), steps_of(ob))
                    self.assertIn(("dsq_inc_nr", 1370), steps_of(ob))

    def test_reporting_checks_are_warn_only(self):
        for obs, rng in ((self.priq, (1562, 1565)), (self.fifo, (1588, 1590))):
            for ob in obs:
                with self.subTest(ob=ob["id"]):
                    self.assertEqual(ob["basis"], "documented")
                    kinds = {(e["line"], e["end_line"]): e["kind"] for e in ob["evidence"]
                             if e["kind"] != "kernel_comment"}
                    self.assertEqual(kinds, {rng: "warn_only"})

    def test_title_says_mixing_is_reported(self):
        # 1562-1565 / 1588-1590 call scx_error() without returning.
        self.assertNotIn("FIFO inserts are refused", self.rule["title"])
        self.assertIn("reported", self.rule["title"])


class I3IdleAccessKinds(unittest.TestCase):
    """scx_idle_test_and_clear_cpu (ext_idle.c v7.1): the SMT mask is cleared
    with plain bitmap stores (103 cpumask_andnot, 105 __cpumask_clear_cpu);
    only the CPU bit uses an atomic (109 cpumask_test_and_clear_cpu)."""

    EXPECTED = {("cpu", 109, "atomic"), ("smt", 103, "write"), ("smt", 105, "write")}

    def obligations(self):
        return rules()["I3.idle.cpu_arg"]["obligations"]

    def test_field_site_kind(self):
        # One set per guarded entry: scx_bpf_test_and_clear_cpu_idle (guard
        # 1275) and select_cpu_from_kfunc (guard 920).
        seen = {}
        for ob in self.obligations():
            guard = ob["requires"]["predicates"][0]["evaluated_at"]["line"]
            for f in ob["access"]["fields"]:
                for s in ob["sites"]:
                    self.assertEqual(s["function"], "scx_idle_test_and_clear_cpu")
                    self.assertNotIn("end_line", s)
                    seen.setdefault(guard, set()).add((f, s["line"], ob["access"]["op"]))
        self.assertEqual(seen, {1275: self.EXPECTED, 920: self.EXPECTED})

    def test_smt_writes_are_conditional(self):
        smt = [ob for ob in self.obligations() if ob["access"]["fields"] == ["smt"]]
        self.assertTrue(smt)
        for ob in smt:
            with self.subTest(ob=ob["id"]):
                when = ob.get("when", "")
                self.assertIn("CONFIG_SCHED_SMT", when)
                self.assertIn("sched_smt_active()", when)
                if ob["sites"][0]["line"] == 103:
                    self.assertIn("cpumask_intersects(smt, idle_smts)", when)
                    self.assertNotIn("!cpumask_intersects", when)
                else:
                    self.assertIn("!cpumask_intersects(smt, idle_smts)", when)
                    self.assertIn("cpumask_test_cpu(cpu, idle_smts)", when)


class I3DsqStoreSites(unittest.TestCase):
    def test_move_to_local_pairs(self):
        obs = guarded_by(rules()["I3.dsq_id.dispatch_target"], 8533)
        self.assertEqual(pairs_of(obs), MOVE_TO_LOCAL_PAIRS)
        nr = [ob for ob in obs if ob["access"]["fields"] == ["nr"]]
        self.assertTrue(nr)
        for ob in nr:
            self.assertIn(("task_unlink_from_dsq", 1658), steps_of(ob))
            self.assertIn(("dsq_dec_nr", 1408), steps_of(ob))


if __name__ == "__main__":
    unittest.main()
