"""Regression checks on catalog/invariants/I2.yaml (#55 review fixes, #67 site split, #74 review).

Run: python -m unittest discover -s tools/tests
Set I2_YAML to check another copy of the catalog file.
"""
import os
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
I2 = Path(os.environ.get("I2_YAML", ROOT / "catalog/invariants/I2.yaml"))
HOLDING = "p->scx.holding_cpu == raw_smp_processor_id()"

# Edges accepted by the switch in scx_set_task_state() (ext.c:724-744).
TASK_STATE_EDGES = {
    ("SCX_TASK_NONE", "SCX_TASK_NONE"),
    ("SCX_TASK_INIT_BEGIN", "SCX_TASK_NONE"),
    ("SCX_TASK_INIT", "SCX_TASK_NONE"),
    ("SCX_TASK_READY", "SCX_TASK_NONE"),
    ("SCX_TASK_ENABLED", "SCX_TASK_NONE"),
    ("SCX_TASK_NONE", "SCX_TASK_INIT_BEGIN"),
    ("SCX_TASK_INIT_BEGIN", "SCX_TASK_INIT"),
    ("SCX_TASK_INIT", "SCX_TASK_READY"),
    ("SCX_TASK_ENABLED", "SCX_TASK_READY"),
    ("SCX_TASK_READY", "SCX_TASK_ENABLED"),
    ("SCX_TASK_NONE", "SCX_TASK_DEAD"),
    ("SCX_TASK_INIT_BEGIN", "SCX_TASK_DEAD"),
}


def rules():
    data = yaml.safe_load(I2.read_text(encoding="utf-8"))
    return {r["id"]: r for fam in data["invariants"] for r in fam.get("rules", [])}


def obligation(rule_id, ob_id):
    for ob in rules()[rule_id].get("obligations", []):
        if ob["id"] == ob_id:
            return ob
    raise AssertionError(f"{rule_id}/{ob_id} not found")


def site_functions(ob):
    return {s["function"] for s in ob["sites"]}


def exprs(ob):
    return [p["expr"] for p in (ob.get("requires") or {}).get("predicates", [])]


class I2RelinkPrecondition(unittest.TestCase):
    def test_link_once_covers_only_dispatch_enqueue(self):
        for ob_id in ("link_once_priq", "link_once_node", "link_once_dsq"):
            with self.subTest(obligation=ob_id):
                ob = obligation("I2.dsq_membership.single_dsq", ob_id)
                self.assertEqual(site_functions(ob), {"dispatch_enqueue"})
                self.assertTrue(any("!p->scx.dsq" in e for e in exprs(ob)))

    def test_deferred_locals_link_is_its_own_obligation(self):
        ob = obligation("I2.dsq_membership.single_dsq", "link_once_deferred_node")
        self.assertEqual({(s["function"], s["line"]) for s in ob["sites"]}, {("direct_dispatch", 1859)})
        pred = ob["requires"]["predicates"]
        self.assertEqual([p["evaluated_at"]["line"] for p in pred], [1858])
        self.assertEqual(exprs(ob), ["!p->scx.dsq && list_empty(&p->scx.dsq_list.node)"])
        self.assertNotIn(1858, [e["line"] for e in obligation("I2.dsq_membership.single_dsq", "link_once_node")["evidence"]])

    def test_relink_local_has_no_null_dsq_precondition(self):
        for ob_id in ("relink_local_node", "relink_local_dsq"):
            with self.subTest(obligation=ob_id):
                ob = obligation("I2.dsq_membership.single_dsq", ob_id)
                self.assertEqual(site_functions(ob), {"move_local_task_to_local_dsq"})
                for e in exprs(ob):
                    self.assertNotIn("!p->scx.dsq", e)
                self.assertTrue(any("p->scx.dsq == src_dsq" in e for e in exprs(ob)))

    def test_no_other_obligation_requires_null_dsq_at_relink(self):
        for rid, rule in rules().items():
            for ob in rule.get("obligations", []):
                if "move_local_task_to_local_dsq" in site_functions(ob):
                    with self.subTest(obligation=f"{rid}/{ob['id']}"):
                        self.assertFalse(any("!p->scx.dsq" in e for e in exprs(ob)))


class I2ReadObligations(unittest.TestCase):
    def test_waiter_acquire_requires_no_value(self):
        for ob_id in ("waiter_acquire", "waiter_acquire_dequeue"):
            with self.subTest(obligation=ob_id):
                ob = obligation("I2.ops_state.transitions", ob_id)
                self.assertEqual(exprs(ob), [])
                self.assertEqual(ob["access"].get("ordering"), "acquire")

    def test_revalidate_requires_only_the_lock(self):
        ob = obligation("I2.holding_cpu.handoff", "revalidate")
        self.assertEqual(ob["access"]["op"], "read")
        self.assertEqual(exprs(ob), [])
        locks = ob["requires"]["locks"]
        self.assertEqual([(l["lock"], l["instance"]) for l in locks], [("rq", "src_rq")])

    def test_success_condition_on_dependent_writes(self):
        for ob_id in ("owned_continuation", "release_same_rq"):
            with self.subTest(obligation=ob_id):
                ob = obligation("I2.holding_cpu.handoff", ob_id)
                self.assertEqual(ob["access"]["op"], "write")
                self.assertTrue(any(HOLDING in e for e in exprs(ob)))


class I2TaskStateEdges(unittest.TestCase):
    def test_table_is_exactly_the_accepted_edges(self):
        table = rules()["I2.task_state.transitions"]["requires"].get("transitions")
        if table is None:
            self.skipTest("no lifecycle edge table in I2.yaml")
        edges = [(t["from"], t["to"]) for t in table]
        self.assertEqual(len(edges), len(set(edges)), "duplicate edges")
        self.assertEqual(set(edges), TASK_STATE_EDGES)
        self.assertIn(("SCX_TASK_NONE", "SCX_TASK_NONE"), edges)
        self.assertIn(("SCX_TASK_ENABLED", "SCX_TASK_NONE"), edges)



class I2StoreSites(unittest.TestCase):
    def test_ownership_recheck_cites_stores_not_calls(self):
        expected = {
            "move_unlink_node": {"task_unlink_from_dsq"},
            "move_clear_dsq": {"dispatch_dequeue_locked"},
            "move_relink_node": {"move_local_task_to_local_dsq"},
            "move_relink_dsq": {"move_local_task_to_local_dsq"},
        }
        for ob_id, funcs in expected.items():
            with self.subTest(obligation=ob_id):
                ob = obligation("I2.dsq_move.ownership_recheck", ob_id)
                self.assertEqual(site_functions(ob), funcs)
                for path in ob["paths"]:
                    self.assertIn("move_task_between_dsqs", [s["function"] for s in path["steps"]])

    def test_nr_cited_at_write_once(self):
        ob = obligation("I2.dsq_membership.single_dsq", "nr_with_list")
        lines = {(s["function"], s["line"]) for s in ob["sites"]}
        self.assertIn(("dsq_inc_nr", 1370), lines)
        self.assertIn(("dsq_dec_nr", 1408), lines)
        self.assertEqual(ob["access"]["fields"], ["nr"])
        ends = {p["steps"][-1]["function"] for p in ob["paths"]}
        self.assertEqual(ends, {"dsq_inc_nr", "dsq_dec_nr"})

    def test_exit_release_has_both_direct_dispatch_stores(self):
        ob = obligation("I2.ops_state.transitions", "exit_release")
        lines = {s["line"] for s in ob["sites"] if s["function"] == "direct_dispatch"}
        self.assertEqual(lines, {1849, 1854})


# (struct, field, function, line) of each obligation split per field after the
# B6 review (#67). Every listed field is stored at every listed line on v7.1.
SPLIT_SITES = {
    ("I2.dsq_membership.single_dsq", "link_once_priq"): {
        ("task_struct", "scx.dsq_priq", "dispatch_enqueue", 1568)},
    ("I2.dsq_membership.single_dsq", "link_once_node"): {
        ("task_struct", "scx.dsq_list.node", "dispatch_enqueue", 1579),
        ("task_struct", "scx.dsq_list.node", "dispatch_enqueue", 1582),
        ("task_struct", "scx.dsq_list.node", "dispatch_enqueue", 1593),
        ("task_struct", "scx.dsq_list.node", "dispatch_enqueue", 1603)},
    ("I2.dsq_membership.single_dsq", "link_once_deferred_node"): {
        ("task_struct", "scx.dsq_list.node", "direct_dispatch", 1859)},
    ("I2.dsq_membership.single_dsq", "link_once_dsq"): {
        ("task_struct", "scx.dsq", "dispatch_enqueue", 1614)},
    ("I2.dsq_membership.single_dsq", "relink_local_node"): {
        ("task_struct", "scx.dsq_list.node", "move_local_task_to_local_dsq", 2262),
        ("task_struct", "scx.dsq_list.node", "move_local_task_to_local_dsq", 2264)},
    ("I2.dsq_membership.single_dsq", "relink_local_dsq"): {
        ("task_struct", "scx.dsq", "move_local_task_to_local_dsq", 2267)},
    ("I2.dsq_membership.single_dsq", "dsq_priq_link"): {
        ("scx_dispatch_q", "priq", "dispatch_enqueue", 1568),
        ("scx_dispatch_q", "priq", "task_unlink_from_dsq", 1652)},
    ("I2.dsq_membership.single_dsq", "dsq_list_link"): {
        ("scx_dispatch_q", "list", "dispatch_enqueue", 1579),
        ("scx_dispatch_q", "list", "dispatch_enqueue", 1582),
        ("scx_dispatch_q", "list", "dispatch_enqueue", 1593),
        ("scx_dispatch_q", "list", "dispatch_enqueue", 1603),
        ("scx_dispatch_q", "list", "task_unlink_from_dsq", 1657)},
    ("I2.dsq_move.ownership_recheck", "move_unlink_node"): {
        ("task_struct", "scx.dsq_list.node", "task_unlink_from_dsq", 1657)},
    ("I2.dsq_move.ownership_recheck", "move_clear_dsq"): {
        ("task_struct", "scx.dsq", "dispatch_dequeue_locked", 1732)},
    ("I2.dsq_move.ownership_recheck", "move_relink_node"): {
        ("task_struct", "scx.dsq_list.node", "move_local_task_to_local_dsq", 2262),
        ("task_struct", "scx.dsq_list.node", "move_local_task_to_local_dsq", 2264)},
    ("I2.dsq_move.ownership_recheck", "move_relink_dsq"): {
        ("task_struct", "scx.dsq", "move_local_task_to_local_dsq", 2267)},
}

# The task_struct field each of these lines stores. Before the split, sites at
# these lines listed both scx.dsq and scx.dsq_list.node (#67 review).
LINE_FIELD = {
    ("task_unlink_from_dsq", 1657): "scx.dsq_list.node",
    ("dispatch_dequeue_locked", 1732): "scx.dsq",
    ("move_local_task_to_local_dsq", 2262): "scx.dsq_list.node",
    ("move_local_task_to_local_dsq", 2264): "scx.dsq_list.node",
    ("move_local_task_to_local_dsq", 2267): "scx.dsq",
}

CORE_ONLY = "Not reachable from a kfunc root by direct calls"
CORE_ONLY_OBLIGATIONS = {
    ("I2.ops_state.transitions", "dequeue_claim"),
    ("I2.ops_state.transitions", "waiter_acquire_dequeue"),
    ("I2.task_state.transitions", "valid_edge"),
    ("I2.task_state.serialization", "rq_or_unpublished"),
}
CORE_ONLY_FUNCTIONS = {"ops_dequeue", "scx_set_task_state"}


def pairs(ob):
    acc = ob["access"]
    return {(acc["struct"], f, s["function"], s["line"]) for f in acc["fields"] for s in ob["sites"]}


def all_obligations():
    for rid, rule in rules().items():
        for ob in rule.get("obligations", []):
            yield rid, ob


class I2OneFieldSetPerSite(unittest.TestCase):
    def test_split_obligations_have_exact_pairs(self):
        for (rid, ob_id), expected in SPLIT_SITES.items():
            with self.subTest(obligation=f"{rid}/{ob_id}"):
                ob = obligation(rid, ob_id)
                self.assertEqual(pairs(ob), expected)
                for s in ob["sites"]:
                    self.assertNotIn("end_line", s, "a split site is one line")

    def test_reviewed_lines_list_only_the_field_they_store(self):
        seen = set()
        for rid, ob in all_obligations():
            if ob["access"]["struct"] != "task_struct":
                continue
            for s in ob["sites"]:
                lo, hi = s["line"], s.get("end_line", s["line"])
                for (fn, line), field in LINE_FIELD.items():
                    if s["function"] == fn and lo <= line <= hi:
                        seen.add((fn, line))
                        with self.subTest(obligation=f"{rid}/{ob['id']}", site=f"{fn}:{line}"):
                            self.assertEqual(ob["access"]["fields"], [field])
        self.assertEqual(seen, set(LINE_FIELD))

    def test_multi_field_obligations_are_gone(self):
        ids = {(rid, ob["id"]) for rid, ob in all_obligations()}
        for gone in (("I2.dsq_move.ownership_recheck", "move"),
                     ("I2.dsq_move.ownership_recheck", "move_relink"),
                     ("I2.dsq_membership.single_dsq", "link_once"),
                     ("I2.dsq_membership.single_dsq", "relink_local"),
                     ("I2.dsq_membership.single_dsq", "dsq_links")):
            self.assertNotIn(gone, ids)


class I2CoreOnlySites(unittest.TestCase):
    def test_core_only_obligations_are_marked_without_paths(self):
        for rid, ob_id in sorted(CORE_ONLY_OBLIGATIONS):
            with self.subTest(obligation=f"{rid}/{ob_id}"):
                ob = obligation(rid, ob_id)
                self.assertTrue(ob.get("note", "").startswith(CORE_ONLY))
                self.assertNotIn("paths", ob)
                self.assertLessEqual(site_functions(ob), CORE_ONLY_FUNCTIONS)

    def test_no_obligation_claims_core_only_reachability(self):
        for rid, ob in all_obligations():
            with self.subTest(obligation=f"{rid}/{ob['id']}"):
                self.assertNotIn("Reachable only from core", ob.get("note", ""))

    def test_ops_dequeue_notes_name_the_indirect_kfunc_path(self):
        # #74 review: 2083 is reached from scx_bpf_dsq_move_to_local through the
        # sched_class->dequeue_task hook; only 2109 is ruled out (ops_state NONE).
        for ob_id in ("dequeue_claim", "waiter_acquire_dequeue"):
            with self.subTest(obligation=ob_id):
                note = obligation("I2.ops_state.transitions", ob_id)["note"]
                for needle in ("scx_bpf_dsq_move_to_local", "deactivate_task 2291", "ops_dequeue 2166"):
                    self.assertIn(needle, note)
        # #74 review (6dbc47a): DSQ membership alone does not imply NONE; a non-local
        # insert drops dsq->lock (1635) before the NONE store (1643).
        for ob_id in ("dequeue_claim", "waiter_acquire_dequeue"):
            with self.subTest(obligation=ob_id):
                note = obligation("I2.ops_state.transitions", ob_id)["note"]
                for needle in ("1635", "1643", "DISPATCHING", "2127"):
                    self.assertIn(needle, note)
                self.assertNotIn("p was on a DSQ there, so ops_state is NONE", note)

    def test_core_only_functions_only_in_marked_obligations(self):
        for rid, ob in all_obligations():
            if site_functions(ob) & CORE_ONLY_FUNCTIONS:
                with self.subTest(obligation=f"{rid}/{ob['id']}"):
                    self.assertIn((rid, ob["id"]), CORE_ONLY_OBLIGATIONS)


INSERT_KFUNCS = {"scx_bpf_dsq_insert", "scx_bpf_dsq_insert___v2",
                 "scx_bpf_dsq_insert_vtime", "__scx_bpf_dsq_insert_vtime"}


REQUEST_STORES = [("direct_dispatch_request_dsq_id", "scx.ddsp_dsq_id", 1793),
                  ("direct_dispatch_request_enq_flags", "scx.ddsp_enq_flags", 1794)]


class I2DirectDispatchRequest(unittest.TestCase):
    def test_insert_kfuncs_apply_to_ops_state(self):
        rule = rules()["I2.ops_state.transitions"]
        self.assertLessEqual(INSERT_KFUNCS, set(rule["applies_to"]))
        self.assertIn("scx_error", rule["enforcement"]["mechanisms"])

    def test_request_store_guarded_on_the_kfunc_path(self):
        for ob_id, field, line in REQUEST_STORES:
            with self.subTest(obligation=ob_id):
                ob = obligation("I2.ops_state.transitions", ob_id)
                self.assertEqual(pairs(ob), {("task_struct", field, "mark_direct_dispatch", line)})
                preds = {p["expr"]: p for p in ob["requires"]["predicates"]}
                self.assertEqual(set(preds), {"scx_task_on_sched(sch, p)", "p == ddsp_task"})
                self.assertEqual(preds["p == ddsp_task"]["evaluated_at"]["line"], 1779)
                self.assertEqual(preds["scx_task_on_sched(sch, p)"]["evaluated_at"]["line"], 8115)
                self.assertTrue(all(p["on_failure"] == "return" for p in preds.values()))
                self.assertEqual(ob["basis"], "checked")
                roots = {path["root"] for path in ob["paths"]}
                self.assertLessEqual(roots, INSERT_KFUNCS)
                for path in ob["paths"]:
                    self.assertEqual([s["function"] for s in path["steps"]][-2:], ["scx_dsq_insert_commit", "mark_direct_dispatch"])

    def test_request_stores_are_one_field_per_line(self):
        # #74 review (6dbc47a): 1793 writes only ddsp_dsq_id, 1794 only ddsp_enq_flags.
        bound = set()
        for ob_id, _, _ in REQUEST_STORES:
            bound |= pairs(obligation("I2.ops_state.transitions", ob_id))
        self.assertNotIn(("task_struct", "scx.ddsp_enq_flags", "mark_direct_dispatch", 1793), bound)
        self.assertNotIn(("task_struct", "scx.ddsp_dsq_id", "mark_direct_dispatch", 1794), bound)
        for ob_id, _, line in REQUEST_STORES:
            for path in obligation("I2.ops_state.transitions", ob_id)["paths"]:
                self.assertEqual(path["steps"][-1]["line"], line)


class I2OpsStateTable(unittest.TestCase):
    def test_select_cpu_direct_dispatch_none_to_none(self):
        # #78 review: select_cpu direct dispatch stores NONE over NONE at dispatch_enqueue 1643.
        table = rules()["I2.ops_state.transitions"]["requires"]["transitions"]
        edge = [t for t in table if (t["from"], t["to"]) == ("SCX_OPSS_NONE", "SCX_OPSS_NONE")]
        self.assertEqual(len(edge), 1)
        # #74 review (30d388c): the deferred direct dispatch also stores NONE over NONE
        # (process_ddsp_deferred_locals 3990 -> dispatch_to_local_dsq 2622).
        self.assertEqual(set(edge[0]["sites"]), {"dispatch_enqueue", "dispatch_to_local_dsq"})
        self.assertEqual(edge[0]["lock"], "rq")
        notes = rules()["I2.ops_state.transitions"]["notes"]
        for needle in ("1918", "1942", "1859", "3978-3990", "2622"):
            self.assertIn(needle, notes)
        self.assertEqual(edge[0]["op"], "set_release")


class I2WarnOnlyEnforcement(unittest.TestCase):
    def test_task_state_is_not_runtime(self):
        enf = rules()["I2.task_state.transitions"]["enforcement"]
        self.assertEqual(enf["expected"], "none")
        self.assertEqual(sorted(enf["mechanisms"]), ["none", "warn"])


if __name__ == "__main__":
    unittest.main()
