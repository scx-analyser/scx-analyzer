"""Adversarial trust-boundary, I1 completeness, and kick_cpu IR mutation tests."""
from __future__ import annotations

import copy
from dataclasses import replace
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from extractor.scxa_extract.ir import Instruction, parse_module

from checker import execute as execution
from checker import family as fam
from checker import kick_cpu_ir
from checker.context import SOURCE_COMMIT, SOURCE_VERSION
from checker.idle_ir import Semantics, SourceDebug
from checker.runner import ROOT, load_data

LOCAL_SOURCE = ROOT.parent / "pinned-linux-v7.1-combined"
LOCAL_BUILD = ROOT.parent / "idle-guard-real-ir"
HAVE_PINNED_SOURCES = LOCAL_SOURCE.is_dir() and all(
    (LOCAL_SOURCE / rel).is_file() for rel in fam.POLICY_SOURCES
)
HAVE_PINNED_ARTIFACTS = HAVE_PINNED_SOURCES and LOCAL_BUILD.is_dir() and all(
    (LOCAL_BUILD / rel).is_file() for rel in fam.IR_ARTIFACTS
)


def _forged_cpuperf_i1_report(graph: dict, catalog: dict) -> dict:
    """Construct Othmane's structurally valid forged report for scx_bpf_cpuperf_set x I1."""
    rules = fam._applicable_rules(catalog, "I1", "scx_bpf_cpuperf_set")
    rids = sorted(r["id"] for r in rules)
    rule_results = {}
    for r in rules:
        obs = {o["id"]: {"status": "discharged", "mechanisms": ["lock"], "gaps": []}
               for o in r.get("obligations", [])}
        rule_results[r["id"]] = {"status": "discharged", "mechanisms": ["lock"], "obligations": obs, "gaps": []}
    scopes = []
    for fam_entry in catalog["invariants"]:
        for r in fam_entry["rules"]:
            for root in sorted(set(graph["roots"])):
                for ob in r.get("obligations") or [None]:
                    oid = ob["id"] if ob is not None else None
                    applies = root in r["applies_to"] or "*" in r["applies_to"]
                    is_target = (fam_entry["id"], root) == ("I1", "scx_bpf_cpuperf_set") and applies
                    scopes.append({
                        "family": fam_entry["id"], "root": root, "rule": r["id"], "obligation": oid,
                        "status": "discharged" if is_target else ("unsupported" if applies else "not_applicable_to_rule"),
                    })
    entry = {
        "kfunc": "scx_bpf_cpuperf_set",
        "invariant": "I1",
        "verdict": "holds",
        "static_or_runtime": "runtime",
        "mechanisms": ["lock"],
        "excluded_phases": ["static"],
        "applicable_rules": rids,
        "rule_results": rule_results,
        "unmodeled_writes": [],
        "unresolved_facets": [],
        "provenance": {
            "version": SOURCE_VERSION,
            "commit": SOURCE_COMMIT,
            "source_files": dict(fam.POLICY_SOURCES),
            "ir_artifacts": dict(fam.IR_ARTIFACTS),
        },
        "evidence": [{"function": "scx_bpf_cpuperf_set", "file": "kernel/sched/ext.c", "line": 9458, "detail": "forged"}],
        "explanation": "forged protection discharge",
    }
    return {
        "format": "scxa.scoped-execution.v1",
        "source": {"version": SOURCE_VERSION, "commit": SOURCE_COMMIT},
        "graph_sha256": fam.graph_digest(graph),
        "catalog_sha256": fam.graph_digest(catalog),
        "scopes": scopes,
        "scoped_findings": {"kernel_version": SOURCE_VERSION, "findings": []},
        "family_results": [entry],
        "family_findings": {"kernel_version": SOURCE_VERSION, "findings": [fam._to_finding(entry)]},
        "family_verdicts_claimed": False,
    }


class TrustBoundaryFailClosedTests(unittest.TestCase):
    """Tests that require no local kernel/IR artifacts and verify fail-closed admission."""

    def setUp(self):
        self.graph = load_data(ROOT / "extractor/out/v7.1.callgraph.json")
        self.parts = [load_data(ROOT / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)]
        self.catalog = execution.merge_catalogs(self.parts)

    def test_verify_family_results_fails_closed_without_artifacts(self):
        forged = _forged_cpuperf_i1_report(self.graph, self.catalog)
        self.assertEqual(fam.verify_family_results(forged, self.graph, self.catalog), [])
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(
                fam.verify_family_results(forged, self.graph, self.catalog, source_dir=Path(td), build_dir=Path(td)),
                [],
            )

    def test_execute_rejects_source_dir_without_idle_build(self):
        with patch("checker.checkers._REGISTRY", {}):
            with self.assertRaisesRegex(ValueError, "idle_build"):
                execution.execute(self.graph, self.parts, source_dir=Path("unused"))

    def test_callgraph_audit_rejects_write_event_missing_from_writes_mutant_g6(self):
        mutated = copy.deepcopy(self.graph)
        mutated["nodes"]["scx_bpf_now"]["events"].append(
            {"kind": "write", "field": "rq.scx.flags", "op": "set", "expr": "rq", "line": 9630}
        )
        audit = fam._reachable_callgraph_audit(mutated, "scx_bpf_now")
        self.assertIn("scx_bpf_now:writes_vs_events_mismatch", audit["inconsistent_metadata"])
        self.assertIn(("scx_bpf_now", "rq.scx.flags"), audit["writes"])


@unittest.skipUnless(HAVE_PINNED_SOURCES, "pinned v7.1 kernel sources unavailable")
class SourceAndVerifierSemanticsTests(unittest.TestCase):
    def setUp(self):
        self.policy = fam.extract_source_policy(LOCAL_SOURCE)
        self.enabled_all = frozenset({
            "CONFIG_SCHED_CLASS_EXT", "CONFIG_EXT_GROUP_SCHED",
            "CONFIG_EXT_SUB_SCHED", "CONFIG_CGROUP_SCHED",
        })

    def test_verifier_source_mutations_rejected(self):
        ver_c = (LOCAL_SOURCE / "kernel/bpf/verifier.c").read_text(encoding="utf-8")
        btf_c = (LOCAL_SOURCE / "kernel/bpf/btf.c").read_text(encoding="utf-8")
        btf_h = (LOCAL_SOURCE / "include/linux/btf.h").read_text(encoding="utf-8")

        # 1. Tamper KF_SLEEPABLE gate
        with self.assertRaisesRegex(ValueError, "KF_SLEEPABLE"):
            fam._verify_verifier_and_btf_sources(
                ver_c.replace("if (sleepable && !in_sleepable(env))", "if (false)"), btf_c, btf_h
            )
        # 2. Tamper active_locks spin-lock gate
        with self.assertRaisesRegex(ValueError, "active_locks"):
            fam._verify_verifier_and_btf_sources(
                ver_c.replace("if (env->cur_state->active_locks)", "if (0)"), btf_c, btf_h
            )
        # 3. Tamper kfunc_spin_allowed to admit an SCX kfunc or arbitrary expression
        with self.assertRaisesRegex(ValueError, "sched_ext|admits an SCX kfunc|unexpected clause"):
            fam._verify_verifier_and_btf_sources(
                ver_c.replace(
                    "is_bpf_stream_kfunc(btf_id);",
                    "is_bpf_stream_kfunc(btf_id) || btf_id == special_kfunc_list[KF_scx_bpf_kick_cpu];",
                ),
                btf_c, btf_h,
            )
        with self.assertRaisesRegex(ValueError, "unexpected clause"):
            fam._verify_verifier_and_btf_sources(
                ver_c.replace("is_bpf_stream_kfunc(btf_id);", "is_bpf_stream_kfunc(btf_id) || true;"),
                btf_c, btf_h,
            )
        # 4. Tamper check_kfunc_args scalar range logic
        with self.assertRaisesRegex(ValueError, "SCALAR_VALUE"):
            fam._verify_verifier_and_btf_sources(
                ver_c.replace("if (reg->type != SCALAR_VALUE)", "if (reg->smin_value < 0 || reg->type != SCALAR_VALUE)"),
                btf_c, btf_h,
            )

    def test_extra_registration_set_cannot_hide_in_single_context(self):
        ctx_spec = {
            "kfunc_sets": ["scx_kfunc_ids_dispatch"],
            "callbacks": ["ops.dispatch"],
            "program_types": ["BPF_PROG_TYPE_STRUCT_OPS"],
        }
        # Exact single set passes:
        ok, gaps = fam._verify_single_context(
            ctx_spec, {"scx_kfunc_ids_dispatch"}, self.policy, self.enabled_all,
        )
        self.assertTrue(ok, gaps)
        # Adding an extra active set (e.g., scx_kfunc_ids_any) MUST fail!
        ok_extra, gaps_extra = fam._verify_single_context(
            ctx_spec, {"scx_kfunc_ids_dispatch", "scx_kfunc_ids_any"}, self.policy, self.enabled_all,
        )
        self.assertFalse(ok_extra)
        self.assertTrue(any("exact_kfunc_set_mismatch" in g for g in gaps_extra))

    def test_config_dependent_kfunc_excluded_when_config_disabled(self):
        # scx_bpf_sub_dispatch is guarded by CONFIG_EXT_SUB_SCHED; scx_bpf_task_cgroup by CONFIG_CGROUP_SCHED.
        without_sub = self.enabled_all - {"CONFIG_EXT_SUB_SCHED"}
        without_cg = self.enabled_all - {"CONFIG_CGROUP_SCHED"}
        self.assertTrue(fam._active_registrations("scx_bpf_sub_dispatch", self.policy, self.enabled_all))
        self.assertEqual(fam._active_registrations("scx_bpf_sub_dispatch", self.policy, without_sub), ())
        self.assertTrue(fam._active_registrations("scx_bpf_task_cgroup", self.policy, self.enabled_all))
        self.assertEqual(fam._active_registrations("scx_bpf_task_cgroup", self.policy, without_cg), ())

    def test_verifier_scalar_exclusion_rejects_const_suffix_and_size_names(self):
        regs = self.policy.registrations["scx_bpf_cpuperf_set"]
        self.assertTrue(fam._verifier_excludes_static_scalar_check("scx_bpf_cpuperf_set", "cpu", {"s32"}, regs, self.policy))
        # Mutate parameter name to __k or rdonly_buf_size -> must reject static exclusion!
        for bad_name in ("cpu__k", "rdonly_buf_size", "rdwr_buf_size"):
            mut_pol = replace(self.policy, kfunc_params={**self.policy.kfunc_params, "scx_bpf_cpuperf_set": (("s32", bad_name),)})
            self.assertFalse(fam._verifier_excludes_static_scalar_check("scx_bpf_cpuperf_set", bad_name, {"s32"}, regs, mut_pol))


@unittest.skipUnless(HAVE_PINNED_ARTIFACTS, "pinned v7.1 sources and LLVM IR unavailable")
class ArtifactRecomputationAndMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = load_data(ROOT / "extractor/out/v7.1.callgraph.json")
        cls.parts = [load_data(ROOT / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)]
        cls.catalog = execution.merge_catalogs(cls.parts)
        cls.policy = fam.extract_source_policy(LOCAL_SOURCE)
        cls.module = parse_module(LOCAL_BUILD / "kernel/sched/build_policy.ll")
        cls.di = SourceDebug(cls.module, LOCAL_SOURCE)
        with patch("checker.checkers._REGISTRY", {}):
            cls.genuine_report = execution.execute(
                cls.graph, cls.parts,
                idle_build=LOCAL_BUILD, idle_source=LOCAL_SOURCE, source_dir=LOCAL_SOURCE,
            )

    def test_genuine_artifact_backed_report_accepted_and_conservatively_scoped(self):
        verified = fam.verify_family_results(
            self.genuine_report, self.graph, self.catalog,
            source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD,
        )
        self.assertTrue(verified)
        self.assertEqual(len(verified), len(self.genuine_report["family_results"]))
        by_pair = {(f["kfunc"], f["invariant"]): f for f in verified}

        # Verified positive examples across I1 static, I1 static+runtime, and I3 runtime:
        self.assertEqual(by_pair[("scx_bpf_nr_cpu_ids", "I1")]["static_or_runtime"], "static")
        self.assertEqual(by_pair[("scx_bpf_locked_rq", "I1")]["static_or_runtime"], "static+runtime")
        self.assertEqual(set(by_pair[("scx_bpf_locked_rq", "I1")]["enforcement"]),
                         {"guard", "kfunc_set", "scx_error", "verifier"})
        self.assertEqual(by_pair[("scx_bpf_cpuperf_set", "I3")]["static_or_runtime"], "runtime")
        self.assertEqual(by_pair[("scx_bpf_kick_cpu", "I3")]["static_or_runtime"], "runtime")

        # Must NOT admit unproved protection/draft/external-effect/not_held-unknown kfuncs:
        for excluded in (
            ("scx_bpf_cpuperf_set", "I1"),
            ("scx_bpf_create_dsq", "I1"),
            ("scx_bpf_dispatch_cancel", "I1"),
            ("scx_bpf_kick_cpu", "I1"),
            ("scx_bpf_dsq_move_set_slice", "I1"),
            ("scx_bpf_dsq_move_set_vtime", "I1"),
            ("scx_bpf_destroy_dsq", "I1"),
            ("scx_bpf_reenqueue_local", "I1"),
            ("scx_bpf_task_set_slice", "I1"),
        ):
            self.assertNotIn(excluded, by_pair)

    def test_adversarial_report_forgeries_all_rejected_by_recomputation(self):
        # 1. Othmane's forged scx_bpf_cpuperf_set x I1 report (even with real artifacts supplied!)
        forged_cpuperf = _forged_cpuperf_i1_report(self.graph, self.catalog)
        self.assertEqual(
            fam.verify_family_results(forged_cpuperf, self.graph, self.catalog,
                                      source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD),
            [],
        )
        # 2. Invented mechanism in an otherwise genuine report
        bad_mech = copy.deepcopy(self.genuine_report)
        bad_mech["family_results"][0]["mechanisms"] = ["kfunc_set", "lock", "verifier"]
        bad_mech["family_results"][0]["static_or_runtime"] = "static+runtime"
        bad_mech["family_findings"]["findings"][0]["enforcement"] = ["kfunc_set", "lock", "verifier"]
        bad_mech["family_findings"]["findings"][0]["static_or_runtime"] = "static+runtime"
        self.assertEqual(
            fam.verify_family_results(bad_mech, self.graph, self.catalog,
                                      source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD),
            [],
        )
        # 3. Forged verdict ('unknown' -> 'holds')
        bad_verdict = copy.deepcopy(self.genuine_report)
        bad_verdict["family_results"][0]["verdict"] = "holds"
        bad_verdict["family_findings"]["findings"][0]["verdict"] = "holds"
        self.assertEqual(
            fam.verify_family_results(bad_verdict, self.graph, self.catalog,
                                      source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD),
            [],
        )
        # 4. Fabricated evidence detail
        bad_ev = copy.deepcopy(self.genuine_report)
        bad_ev["family_findings"]["findings"][0]["evidence"][0]["detail"] = "fabricated evidence string"
        self.assertEqual(
            fam.verify_family_results(bad_ev, self.graph, self.catalog,
                                      source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD),
            [],
        )
        # 5. Omitted scope row
        bad_scopes = copy.deepcopy(self.genuine_report)
        bad_scopes["scopes"].pop()
        self.assertEqual(
            fam.verify_family_results(bad_scopes, self.graph, self.catalog,
                                      source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD),
            [],
        )

    def test_empty_callback_inventory_on_entry_lock_never_vacuously_discharges(self):
        mut_cat = copy.deepcopy(self.catalog)
        for inv in mut_cat["invariants"]:
            if inv["id"] == "I1":
                for r in inv["rules"]:
                    if r["id"] == "I1.any.context":
                        # I1.any.context has no explicit requires.contexts.callbacks;
                        # adding a callback_entry lock without callbacks must fail closed!
                        r["requires"]["locks"] = [{"lock": "rq", "state": "held", "where": "callback_entry"}]
        results, _ = fam.evaluate_families(
            self.graph, mut_cat, source_dir=LOCAL_SOURCE, build_dir=LOCAL_BUILD,
        )
        admitted_i1 = {r["kfunc"] for r in results if r["invariant"] == "I1"}
        self.assertNotIn("scx_bpf_nr_cpu_ids", admitted_i1)

    def test_locked_rq_branch_polarity_swap_rejected_mutant_i7(self):
        fn = self.module.functions["scx_bpf_locked_rq"]
        swapped_insts = []
        for inst in fn.instructions:
            frames = self.di.frames(inst.dbg) if inst.dbg else ()
            if inst.opcode == "br" and any(f.sub.name == "scx_bpf_locked_rq" and f.line == 9581 for f in frames):
                m = re.match(r"(br i1 %[\w.$-]+,\s*label )(%[\w.$-]+)(,\s*label )(%[\w.$-]+)(.*)", inst.text)
                self.assertIsNotNone(m)
                new_txt = f"{m.group(1)}{m.group(4)}{m.group(3)}{m.group(2)}{m.group(5)}"
                swapped_insts.append(replace(inst, text=new_txt))
            else:
                swapped_insts.append(inst)
        mut_fn = replace(fn, instructions=swapped_insts)
        mut_mod = replace(self.module, functions={**self.module.functions, "scx_bpf_locked_rq": mut_fn})
        ok, gaps, _ = fam._verify_locked_rq_ir(mut_mod, self.di)
        self.assertFalse(ok)
        self.assertIn("locked_rq_branch_polarity_inverted", gaps)

    def test_unattributed_ir_store_rejected_even_when_callgraph_writes_empty(self):
        fn = self.module.functions["scx_bpf_nr_cpu_ids"]
        injected = Instruction("store i32 0, ptr @nr_cpu_ids, align 4", None, None, fn.instructions[0].block)
        mut_fn = replace(fn, instructions=[injected, *fn.instructions])
        mut_mod = replace(self.module, functions={**self.module.functions, "scx_bpf_nr_cpu_ids": mut_fn})
        ok, gaps = fam._verify_ir_no_shared_state_writes(mut_mod, self.di, "scx_bpf_nr_cpu_ids", self.policy)
        self.assertFalse(ok)
        self.assertTrue(any("ir_unapproved_store" in g for g in gaps))

    def test_kick_cpu_ir_original_ir_adversarial_mutations(self):
        # Baseline succeeds:
        proof = kick_cpu_ir.derive(self.module, self.di)
        self.assertEqual(sorted(proof["obligations"]), ["kick", "kick_if_idle", "kick_preempt", "kick_wait"])

        helper = self.module.functions["scx_kick_cpu"]
        wrapper = self.module.functions["scx_bpf_kick_cpu"]

        def mutate_fn(target_fn, predicate, transform):
            hit = False
            out = []
            for inst in target_fn.instructions:
                if not hit and predicate(inst):
                    hit = True
                    out.append(replace(inst, text=transform(inst.text)))
                else:
                    out.append(inst)
            self.assertTrue(hit)
            return replace(target_fn, instructions=out)

        # 1. Wrong this_rq base pointer in kick_if_idle GEP (%13 target_rq instead of %5 this_rq)
        m1_helper = mutate_fn(
            helper,
            lambda i: i.result == "%cpus_to_kick_if_idle",
            lambda t: t.replace("ptr %5,", "ptr %13,"),
        )
        with self.assertRaisesRegex(ValueError, "wrong_this_rq_gep_binding"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_kick_cpu": m1_helper}), self.di)

        # 2. Wrong scheduler (%sch) identity in wrapper call to scx_kick_cpu
        m2_wrapper = mutate_fn(
            wrapper,
            lambda i: "@scx_kick_cpu(" in i.text,
            lambda t: t.replace("nonnull %call1,", "nonnull %aux,"),
        )
        with self.assertRaisesRegex(ValueError, "kick_wrapper_argument_or_sched_mismatch"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_bpf_kick_cpu": m2_wrapper}), self.di)

        # 3. Wrong scheduler (%sch) identity in ops_cpu_valid scx_exit
        m3_helper = mutate_fn(
            helper,
            lambda i: "@scx_exit(" in i.text and i.block == "ops_cpu_valid.exit",
            lambda t: t.replace("ptr noundef %sch,", "ptr noundef null,"),
        )
        with self.assertRaisesRegex(ValueError, "ops_cpu_valid_scx_error_missing_or_wrong_sch"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_kick_cpu": m3_helper}), self.di)

        # 4. Violate flag-dependent `when` condition (swap SCX_KICK_IDLE branch successors)
        m4_helper = mutate_fn(
            helper,
            lambda i: i.opcode == "br" and "label %if.else.i128, label %if.then20" in i.text,
            lambda t: t.replace("label %if.else.i128, label %if.then20", "label %if.then20, label %if.else.i128"),
        )
        with self.assertRaisesRegex(ValueError, "when_"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_kick_cpu": m4_helper}), self.di)

        # 5a. Redirect CPU_range failure branch away from ops_cpu_valid.exit scx_error
        m5a_helper = mutate_fn(
            helper,
            lambda i: i.block == "entry" and i.opcode == "br",
            lambda t: t.replace("label %ops_cpu_valid.exit", "label %cleanup80"),
        )
        with self.assertRaisesRegex(ValueError, "failure_branch_not_scx_error:CPU_range"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_kick_cpu": m5a_helper}), self.di)

        # 5b. Turn preventive ops_cpu_valid.exit scx_error into report-only continuation (with %conv hoisted to entry)
        conv_inst = next(i for i in helper.instructions if "zext nneg i32 %cpu to i64" in i.text)
        hoisted_insts = []
        for inst in helper.instructions:
            if inst is conv_inst:
                continue
            if inst.block == "entry" and inst.opcode == "br":
                hoisted_insts.append(replace(conv_inst, block="entry"))
            if inst.block == "ops_cpu_valid.exit" and inst.opcode == "br":
                hoisted_insts.append(replace(inst, text=inst.text.replace("label %cleanup80", "label %do.body1")))
            else:
                hoisted_insts.append(inst)
        m5b_helper = replace(
            helper,
            instructions=hoisted_insts,
            defs={i.result: i for i in hoisted_insts if i.result},
        )
        with self.assertRaisesRegex(ValueError, "guard_bypass:kick_if_idle:CPU_range|failure_continues_to_access"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_kick_cpu": m5b_helper}), self.di)

        # 5c. Turn report-only flag-conflict scx_error (:8910) into an aborting branch to cleanup80
        misuse_block = next(
            i.block for i in helper.instructions
            if "@scx_exit(" in i.text and i.block != "ops_cpu_valid.exit"
        )
        m5c_helper = mutate_fn(
            helper,
            lambda i: i.block == misuse_block and i.opcode == "br",
            lambda t: "br label %cleanup80",
        )
        with self.assertRaisesRegex(ValueError, "report_only_flag_conflict_did_not_continue_to_kick_if_idle"):
            kick_cpu_ir.derive(replace(self.module, functions={**self.module.functions, "scx_kick_cpu": m5c_helper}), self.di)

        # 6. Call-graph root-to-helper edge removal or extra write event rejected by _catalog
        bad_edge_cg = copy.deepcopy(self.graph)
        bad_edge_cg["nodes"]["scx_bpf_kick_cpu"]["callees"] = []
        with self.assertRaisesRegex(ValueError, "root_to_helper_callee_edge_missing"):
            kick_cpu_ir._catalog(self.parts[2], bad_edge_cg)

        bad_write_cg = copy.deepcopy(self.graph)
        bad_write_cg["nodes"]["scx_kick_cpu"]["writes"].append("rq.scx.flags")
        with self.assertRaisesRegex(ValueError, "helper_graph_write_inventory_mismatch"):
            kick_cpu_ir._catalog(self.parts[2], bad_write_cg)


if __name__ == "__main__":
    unittest.main()
