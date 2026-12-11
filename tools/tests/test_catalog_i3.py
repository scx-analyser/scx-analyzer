"""Regression checks on catalog/invariants/I3.yaml (PR #56 review fixes).

Run: python -m unittest discover -s tools/tests
Set I3_YAML to check another copy of the catalog file.
"""
import os
import re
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
    ("task_struct", "scx.ddsp_enq_flags", "mark_direct_dispatch", 1794),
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
        return rules()["I3.idle.cpu_arg"]["obligations"] + rules()["I3.idle.prev_cpu"]["obligations"]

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

    def test_split_by_guard_function(self):
        # One rule per function that holds the checks, so applies_to is exact.
        split = {"I3.idle.cpu_arg": ("scx_bpf_test_and_clear_cpu_idle", {1275, 1272},
                                     ["scx_bpf_test_and_clear_cpu_idle"]),
                 "I3.idle.prev_cpu": ("select_cpu_from_kfunc", {920, 923},
                                      ["scx_bpf_select_cpu_dfl", "__scx_bpf_select_cpu_and",
                                       "scx_bpf_select_cpu_and"])}
        for rid, (guard_fn, lines, roots) in split.items():
            rule = rules()[rid]
            self.assertEqual(rule["applies_to"], roots)
            levels = [rule["requires"]] + [ob["requires"] for ob in rule["obligations"]]
            for req in levels:
                with self.subTest(rule=rid):
                    at = {(p["evaluated_at"]["function"], p["evaluated_at"]["line"])
                          for p in req["predicates"]}
                    self.assertEqual(at, {(guard_fn, n) for n in lines})
            for ob in rule["obligations"]:
                with self.subTest(rule=rid, ob=ob["id"]):
                    self.assertEqual({p["root"] for p in ob["paths"]}, set(roots))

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

    def test_local_on_pairs(self):
        # The LOCAL_ON target is a built-in DSQ: FIFO list stores only.
        obs = guarded_by(rules()["I3.dsq_id.dispatch_target"], 1747)
        self.assertEqual(pairs_of(obs), {
            ("scx_dispatch_q", "list", "dispatch_enqueue", 1593),
            ("scx_dispatch_q", "list", "dispatch_enqueue", 1603),
            ("scx_dispatch_q", "seq", "dispatch_enqueue", 1610),
            ("scx_dispatch_q", "nr", "dsq_inc_nr", 1370),
        })

    def test_user_dsq_pairs(self):
        obs = guarded_by(rules()["I3.dsq_id.dispatch_target"], 1758)
        self.assertEqual(pairs_of(obs), {
            ("scx_dispatch_q", "priq", "dispatch_enqueue", 1568),
            ("scx_dispatch_q", "list", "dispatch_enqueue", 1579),
            ("scx_dispatch_q", "list", "dispatch_enqueue", 1582),
            ("scx_dispatch_q", "list", "dispatch_enqueue", 1593),
            ("scx_dispatch_q", "list", "dispatch_enqueue", 1603),
            ("scx_dispatch_q", "seq", "dispatch_enqueue", 1610),
            ("scx_dispatch_q", "nr", "dsq_inc_nr", 1370),
        })
        priq = [ob for ob in obs if ob["access"]["fields"] == ["priq"]]
        self.assertTrue(all("SCX_ENQ_DSQ_PRIQ" in ob["when"] for ob in priq))


class I3AllSites(unittest.TestCase):
    """Every obligation site is the line of the store itself."""

    def all_obligations(self):
        return [(rid, ob) for rid, r in rules().items() for ob in r.get("obligations", [])]

    def test_sites_are_single_statements(self):
        # The only range is one multi-line statement (dspc->buf[dspc->cursor++] = {...}).
        for rid, ob in self.all_obligations():
            for s in ob["sites"]:
                if "end_line" in s:
                    with self.subTest(ob=f"{rid}/{ob['id']}"):
                        self.assertEqual((s["function"], s["line"], s["end_line"]),
                                         ("scx_dsq_insert_commit", 8143, 8148))

    def test_nr_stored_in_helpers(self):
        callers = {("dsq_inc_nr", 1370): ("dispatch_enqueue", 1613),
                   ("dsq_dec_nr", 1408): ("task_unlink_from_dsq", 1658)}
        for rid, ob in self.all_obligations():
            if ob["access"]["struct"] != "scx_dispatch_q" or "nr" not in ob["access"]["fields"]:
                continue
            with self.subTest(ob=f"{rid}/{ob['id']}"):
                self.assertEqual(ob["access"]["fields"], ["nr"])
                for s in ob["sites"]:
                    site = (s["function"], s["line"])
                    self.assertIn(site, callers)
                    self.assertIn(callers[site], steps_of(ob))

    def test_set_task_cpu_stores(self):
        obs = rules()["I3.affinity.remote_local_dsq"]["obligations"]
        self.assertEqual(pairs_of(obs), {
            ("task_struct", "thread_info.cpu", "__set_task_cpu", 2318),
            ("task_struct", "wake_cpu", "__set_task_cpu", 2319),
        })
        for ob in obs:
            with self.subTest(ob=ob["id"]):
                for p in ob["paths"]:
                    steps = [(s["function"], s["line"]) for s in p["steps"]]
                    self.assertIn(("move_remote_task_to_local_dsq", 2292), steps)
                    self.assertIn(("set_task_cpu", 3350), steps)

    def test_caller_checks_are_path_scoped(self):
        # Each caller of move_remote_task_to_local_dsq checks task_can_run_on_remote_rq()
        # itself (2471 / 2548 / 2601): one check per path, none at obligation level.
        for ob in rules()["I3.affinity.remote_local_dsq"]["obligations"]:
            if not ob["id"].startswith("migrate_task"):
                continue
            with self.subTest(ob=ob["id"]):
                self.assertNotIn("requires", ob)
                lines = set()
                for p in ob["paths"]:
                    preds = p["requires"]["predicates"]
                    self.assertEqual(len(preds), 1)
                    at = preds[0]["evaluated_at"]
                    self.assertIn(at["function"], {s["function"] for s in p["steps"]})
                    lines.add(at["line"])
                self.assertEqual(lines, {2471, 2548, 2601})

    def test_draft_idle_access_kinds(self):
        obs = rules()["I3.idle.kfunc_allowed_mask"]["obligations"]
        got = {(f, s["line"], ob["access"]["op"]) for ob in obs
               for f in ob["access"]["fields"] for s in ob["sites"]}
        self.assertEqual(got, I3IdleAccessKinds.EXPECTED)


# (function, line, struct.field) -> the event expr in the B8 reference graph
# (extractor/out/v7.1.callgraph.json on b/B8-cli-dot), which M1/C5/C6 match by
# exact text. ext_idle.c 103/105 have no expr there; the source uses idle_smts.
GRAPH_EXPR = {
    ("scx_kick_cpu", 8919, "rq.scx.cpus_to_kick_if_idle"): "this_rq",
    ("scx_kick_cpu", 8921, "rq.scx.cpus_to_kick"): "this_rq",
    ("scx_kick_cpu", 8924, "rq.scx.cpus_to_preempt"): "this_rq",
    ("scx_kick_cpu", 8926, "rq.scx.cpus_to_wait"): "this_rq",
    ("scx_bpf_cpuperf_set", 9458, "rq.scx.cpuperf_target"): "rq",
    ("scx_idle_test_and_clear_cpu", 109, "scx_idle_cpus.cpu"): "idle_cpus",
    ("scx_idle_test_and_clear_cpu", 103, "scx_idle_cpus.smt"): "idle_smts",
    ("scx_idle_test_and_clear_cpu", 105, "scx_idle_cpus.smt"): "idle_smts",
    ("dispatch_enqueue", 1568, "scx_dispatch_q.priq"): "dsq",
    ("dispatch_enqueue", 1582, "scx_dispatch_q.list"): "dsq",
    ("dispatch_enqueue", 1584, "scx_dispatch_q.first_task"): "dsq",
    ("dispatch_enqueue", 1593, "scx_dispatch_q.list"): "dsq",
    ("dispatch_enqueue", 1596, "scx_dispatch_q.first_task"): "dsq",
    ("dispatch_enqueue", 1603, "scx_dispatch_q.list"): "dsq",
    ("dispatch_enqueue", 1605, "scx_dispatch_q.first_task"): "dsq",
    ("dispatch_enqueue", 1610, "scx_dispatch_q.seq"): "dsq",
    ("dsq_inc_nr", 1370, "scx_dispatch_q.nr"): "dsq",
    ("dsq_dec_nr", 1408, "scx_dispatch_q.nr"): "dsq",
    ("task_unlink_from_dsq", 1652, "scx_dispatch_q.priq"): "dsq",
    ("mark_direct_dispatch", 1793, "task_struct.scx.ddsp_dsq_id"): "p",
    ("mark_direct_dispatch", 1794, "task_struct.scx.ddsp_enq_flags"): "p",
    ("scx_dsq_insert_commit", 8143, "scx_dsp_ctx.buf"): "dspc",
    ("scx_dsq_insert_commit", 8143, "scx_dsp_ctx.cursor"): "dspc",
    ("scx_bpf_dsq_insert___v2", 8208, "task_struct.scx.slice"): "p",
    ("scx_bpf_dsq_insert___v2", 8210, "task_struct.scx.slice"): "p",
    ("scx_dsq_insert_vtime", 8234, "task_struct.scx.slice"): "p",
    ("scx_dsq_insert_vtime", 8236, "task_struct.scx.slice"): "p",
    ("scx_dsq_insert_vtime", 8238, "task_struct.scx.dsq_vtime"): "p",
}


# Parameters and locals of each site function that has a `when` (v7.1).
SCOPE = {
    "scx_kick_cpu": {"sch", "cpu", "flags", "this_rq", "irq_flags"},
    "scx_idle_test_and_clear_cpu": {"cpu", "node", "idle_cpus", "smt", "idle_smts"},
    "__set_task_cpu": {"p", "cpu"},
    "dispatch_enqueue": {"sch", "rq", "dsq", "p", "enq_flags", "is_local", "rbp"},
    "dsq_inc_nr": {"dsq", "p", "enq_flags", "rq"},
    "task_unlink_from_dsq": {"p", "dsq", "first_task"},
    "scx_dsq_insert_commit": {"sch", "p", "dsq_id", "enq_flags", "dspc", "ddsp_task"},
    "mark_direct_dispatch": {"sch", "ddsp_task", "p", "dsq_id", "enq_flags"},
}
# Kernel functions and macros a `when` may call.
WHEN_CALLS = {"IS_ENABLED", "sched_smt_active", "cpumask_intersects", "cpumask_test_cpu"}


class I3WhenScope(unittest.TestCase):
    def test_when_names_are_in_site_scope(self):
        for rid, r in rules().items():
            for ob in r.get("obligations", []):
                if "when" not in ob:
                    continue
                # Identifiers that are not members (after -> or .) and not macros.
                names = {m.group(1) for m in re.finditer(r"(?<![>.\w])([A-Za-z_]\w*)", ob["when"])
                         if not m.group(1).isupper()} - WHEN_CALLS
                for s in ob["sites"]:
                    with self.subTest(ob=f"{rid}/{ob['id']}", site=s["function"]):
                        self.assertIn(s["function"], SCOPE)
                        self.assertLessEqual(names, SCOPE[s["function"]])

    def test_caller_conditions_are_predicates(self):
        # dsq_id is only in scope where the id is resolved: the LOCAL_ON and
        # user-id cases are part of the find_dsq_for_dispatch predicates.
        rule = rules()["I3.dsq_id.dispatch_target"]
        for line, cond in ((1747, "(dsq_id & SCX_DSQ_LOCAL_ON) != SCX_DSQ_LOCAL_ON ||"),
                           (1758, "dsq_id == SCX_DSQ_LOCAL ||")):
            obs = guarded_by(rule, line)
            self.assertTrue(obs)
            for ob in obs:
                with self.subTest(ob=ob["id"]):
                    pred = ob["requires"]["predicates"][0]
                    self.assertTrue(pred["expr"].startswith(cond))
                    self.assertEqual(pred["evaluated_at"]["function"], "find_dsq_for_dispatch")
                    self.assertIn("dsq_id", {c["var"] for c in pred["captures"]})


class I3ObjectsBound(unittest.TestCase):
    def test_every_object_field_is_bound(self):
        for rid, r in rules().items():
            with self.subTest(rule=rid):
                declared = {(o["struct"], f) for o in r["objects"] for f in o["fields"]}
                bound = {(st, f) for st, f, _, _ in pairs(r)}
                self.assertEqual(declared, bound)


class I3Instances(unittest.TestCase):
    def test_instance_is_the_site_expression(self):
        seen = set()
        for rid, r in rules().items():
            for ob in r.get("obligations", []):
                acc = ob["access"]
                for f in acc["fields"]:
                    for s in ob["sites"]:
                        key = (s["function"], s["line"], f"{acc['struct']}.{f}")
                        if key in GRAPH_EXPR:
                            seen.add(key)
                            with self.subTest(ob=f"{rid}/{ob['id']}", site=key):
                                self.assertEqual(acc["instance"], GRAPH_EXPR[key])
        self.assertIn(("scx_idle_test_and_clear_cpu", 109, "scx_idle_cpus.cpu"), seen)
        self.assertIn(("scx_dsq_insert_commit", 8143, "scx_dsp_ctx.buf"), seen)


if __name__ == "__main__":
    unittest.main()
