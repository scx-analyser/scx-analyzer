"""Negative and positive tests for tools/validate_contracts.py (catalog checks).

Run: python -m unittest discover -s tools/tests
"""
import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("validate_contracts", ROOT / "tools/validate_contracts.py")
vc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vc)

FIXTURE = ROOT / "contracts/fixtures/catalog.example.yaml"
FIXTURE_REL = "contracts/fixtures/catalog.example.yaml"
REAL_REL = "catalog/invariants/I9.yaml"
V71 = "8cd9520d35a6c38db6567e97dd93b1f11f185dc6"


def obligation(**over):
    ob = {
        "id": "dst_nr",
        "access": {"struct": "scx_dispatch_q", "fields": ["nr"], "op": "write", "instance": "dst_dsq"},
        "sites": [{"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2266}],
        "requires": {"locks": [{"lock": "rq", "instance": "dst_rq", "state": "held"}]},
        "basis": "checked",
        "evidence": [{"kind": "lockdep_assert", "file": "kernel/sched/ext.c", "line": 2257}],
    }
    ob.update(over)
    return ob


def catalog(rules=None, **top):
    """A minimal real-style catalog (one I9 family) that passes all checks."""
    rule = {
        "id": "I9.example.rule",
        "title": "t",
        "description": "d",
        "category": "context_locking",
        "status": "source_verified",
        "role": "protection",
        "objects": [{"struct": "scx_dispatch_q", "fields": ["list", "nr"]}],
        "access": "write",
        "requires": {"locks": [{"lock": "bpf_spin_lock", "state": "not_held", "where": "access_site"}]},
        "obligations": [obligation()],
        "applies_to": ["scx_bpf_dsq_move_to_local"],
        "enforcement": {"expected": "runtime", "mechanisms": ["lock", "lockdep"]},
        "references": [{"file": "kernel/sched/ext.c", "line": 2248, "end_line": 2270}],
    }
    doc = {"kernel_version": "v7.1", "kernel_commit": V71,
           "invariants": [{"id": "I9", "title": "t", "description": "d", "category": "context_locking",
                           "rules": rules if rules is not None else [rule]}]}
    doc.update(top)
    return doc


def rule0(doc):
    return doc["invariants"][0]["rules"][0]


def pin_tree(version="v7.1\n", commit=V71 + "\n", kfuncs="name,kfunc_set\nscx_bpf_dsq_move_to_local,x\n"):
    """A temporary repo root holding only the pin files and kfuncs.csv (None = file absent)."""
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    (root / "catalog").mkdir()
    for rel, text in (("KERNEL_VERSION", version), ("KERNEL_COMMIT", commit), ("catalog/kfuncs.csv", kfuncs)):
        if text is not None:
            (root / rel).write_text(text, encoding="utf-8")
    return tmp, root


class CatalogValidatorTests(unittest.TestCase):
    def assert_ok(self, doc, rel=REAL_REL):
        self.assertEqual([], vc.catalog_errors(doc, rel))

    def assert_fails(self, doc, needle, rel=REAL_REL):
        errs = vc.catalog_errors(doc, rel)
        self.assertTrue(errs, "expected a validation error")
        self.assertTrue(any(needle in e for e in errs), f"{needle!r} not in {errs}")

    # positive baselines

    def test_fixture_is_valid(self):
        self.assert_ok(vc.load(FIXTURE), FIXTURE_REL)

    def test_minimal_catalog_is_valid(self):
        self.assert_ok(catalog())

    # enforcement

    def test_expected_none_with_unknown_mechanism_rejected(self):
        for mechs in (["unknown"], ["none", "unknown"]):
            doc = catalog()
            rule0(doc)["enforcement"] = {"expected": "none", "mechanisms": mechs}
            self.assert_fails(doc, "contradicts mechanism 'unknown'")

    def test_expected_none_without_none_mechanism_rejected(self):
        doc = catalog()
        rule0(doc)["enforcement"] = {"expected": "none", "mechanisms": ["lockdep"]}
        self.assert_fails(doc, "needs mechanism 'none'")

    def test_expected_none_with_none_and_lockdep_accepted(self):
        doc = catalog()
        rule0(doc)["enforcement"] = {"expected": "none", "mechanisms": ["none", "lockdep"]}
        self.assert_ok(doc)

    def test_lockdep_alone_is_not_runtime(self):
        doc = catalog()
        rule0(doc)["enforcement"] = {"expected": "runtime", "mechanisms": ["lockdep"]}
        self.assert_fails(doc, "does not match mechanisms")

    def test_expected_none_with_none_and_warn_accepted(self):
        doc = catalog()
        rule0(doc)["enforcement"] = {"expected": "none", "mechanisms": ["none", "warn"]}
        self.assert_ok(doc)

    def test_warn_alone_is_not_runtime(self):
        doc = catalog()
        rule0(doc)["enforcement"] = {"expected": "runtime", "mechanisms": ["warn"]}
        self.assert_fails(doc, "does not match mechanisms")

    def test_none_mechanism_with_other_expected_rejected(self):
        doc = catalog()
        rule0(doc)["enforcement"] = {"expected": "unknown", "mechanisms": ["none"]}
        self.assert_fails(doc, "mechanism 'none' used with expected 'unknown'")

    # provenance

    def test_source_verified_requires_kernel_commit(self):
        doc = catalog()
        del doc["kernel_commit"]
        self.assert_fails(doc, "'kernel_commit' is a required property")

    def test_draft_only_catalog_may_omit_kernel_commit(self):
        doc = catalog()
        del doc["kernel_commit"]
        rule0(doc)["status"] = "draft"
        self.assert_ok(doc)

    def test_abbreviated_kernel_commit_rejected(self):
        self.assert_fails(catalog(kernel_commit=V71[:12]), "does not match")

    def test_kernel_commit_must_match_known_tag(self):
        self.assert_fails(catalog(kernel_commit="0" * 40), "is not the commit of v7.1")

    def test_real_catalog_with_other_tag_rejected(self):
        self.assert_fails(catalog(kernel_version="v9.9"), "!= KERNEL_VERSION 'v7.1'")

    # pin: KERNEL_VERSION / KERNEL_COMMIT are the single source of truth

    def test_pin_read_from_repo_files(self):
        root = vc.ROOT
        self.assertEqual(vc.kernel_pin(), (vc.read_pin_file(root / "KERNEL_VERSION"),
                                           vc.read_pin_file(root / "KERNEL_COMMIT")))

    def test_pin_follows_kernel_commit_file(self):
        other = "1" * 40
        tmp, root = pin_tree(commit=f"# comment\n{other}\n")
        with tmp:
            self.assertEqual([], vc.catalog_errors(catalog(kernel_commit=other), REAL_REL, root))
            errs = vc.catalog_errors(catalog(), REAL_REL, root)
            self.assertTrue(any(f"KERNEL_COMMIT: {other}" in e for e in errs), errs)

    def test_pin_follows_kernel_version_file(self):
        tmp, root = pin_tree(version="v7.2\n")
        with tmp:
            errs = vc.catalog_errors(catalog(), REAL_REL, root)
            self.assertTrue(any("!= KERNEL_VERSION 'v7.2'" in e for e in errs), errs)

    def test_missing_or_bad_pin_is_a_clear_error_for_real_catalogs(self):
        for kw, needle in (({"version": None}, "KERNEL_VERSION is missing"),
                           ({"version": "TBD\n"}, "KERNEL_VERSION is missing, empty or TBD"),
                           ({"commit": None}, "KERNEL_COMMIT must hold the full 40-hex"),
                           ({"commit": V71[:12] + "\n"}, "KERNEL_COMMIT must hold the full 40-hex")):
            tmp, root = pin_tree(**kw)
            with tmp:
                errs = vc.catalog_errors(catalog(), REAL_REL, root)
                self.assertTrue(any(needle in e for e in errs), f"{kw}: {needle!r} not in {errs}")

    def test_pin_errors_name_the_pin_file(self):
        for kw, source in (({"version": None}, "KERNEL_VERSION"), ({"commit": None}, "KERNEL_COMMIT")):
            tmp, root = pin_tree(**kw)
            with tmp:
                errs = vc.catalog_errors(catalog(), REAL_REL, root)
                self.assertTrue(any(e.startswith(f"{source}: ") and "needed to check $.kernel_version" in e
                                    for e in errs), f"{kw}: {errs}")
                self.assertFalse(any(e.startswith("$.kernel_version") for e in errs), errs)

    def test_uppercase_kernel_commit_says_lowercase(self):
        tmp, root = pin_tree(commit=V71.upper() + "\n")
        with tmp:
            errs = vc.catalog_errors(catalog(), REAL_REL, root)
            self.assertTrue(any(e.startswith("KERNEL_COMMIT: ") and "hex digits must be lowercase" in e
                                for e in errs), errs)

    def test_fixture_does_not_need_the_pin(self):
        tmp, root = pin_tree(version=None, commit=None)
        with tmp:
            self.assertEqual([], vc.catalog_errors(vc.load(FIXTURE), FIXTURE_REL, root))

    def test_fixture_paired_with_callgraph_fixture_without_the_pin(self):
        doc = vc.load(FIXTURE)
        doc["kernel_version"] = "v0.0"
        for kw in ({"version": "TBD\n"}, {"version": None, "commit": None}, {}):
            tmp, root = pin_tree(**kw)
            with tmp:
                errs = vc.catalog_errors(doc, FIXTURE_REL, root)
                self.assertTrue(any("'v0.0' != callgraph.example.json kernel_version" in e for e in errs),
                                f"{kw}: {errs}")

    # kfunc names against catalog/kfuncs.csv (real catalogs)

    def test_applies_to_typo_rejected(self):
        doc = catalog()
        rule0(doc)["applies_to"] = ["scx_bpf_dsq_move_to_locl"]
        self.assert_fails(doc, "applies_to[0]: 'scx_bpf_dsq_move_to_locl' is not a kfunc in catalog/kfuncs.csv")

    def test_path_root_typo_rejected(self):
        doc = catalog()
        rule0(doc)["applies_to"] = ["scx_bpf_dsq_move_to_locl"]
        rule0(doc)["obligations"] = [obligation(paths=[{"root": "scx_bpf_dsq_move_to_locl", "steps": [
            {"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2266, "held": []}]}])]
        self.assert_fails(doc, "paths[0].root: 'scx_bpf_dsq_move_to_locl' is not a kfunc")

    def test_star_and_known_names_accepted(self):
        doc = catalog()
        rule0(doc)["applies_to"] = ["*"]
        self.assert_ok(doc)
        rule0(doc)["applies_to"] = ["scx_bpf_dsq_move_to_local___v2", "scx_bpf_kick_cpu"]
        self.assert_ok(doc)

    def test_fixture_names_not_checked_against_inventory(self):
        doc = catalog()
        rule0(doc)["applies_to"] = ["not_a_kfunc"]
        self.assertFalse(any("kfuncs.csv" in e for e in vc.catalog_errors(doc, FIXTURE_REL)))

    def test_names_follow_the_inventory_file(self):
        tmp, root = pin_tree(kfuncs="name,kfunc_set\nscx_bpf_kick_cpu,x\n")
        with tmp:
            errs = vc.catalog_errors(catalog(), REAL_REL, root)
            self.assertTrue(any("'scx_bpf_dsq_move_to_local' is not a kfunc" in e for e in errs), errs)

    def test_missing_inventory_is_a_clear_error(self):
        tmp, root = pin_tree(kfuncs=None)
        with tmp:
            errs = vc.catalog_errors(catalog(), REAL_REL, root)
            self.assertTrue(any(e.startswith("catalog/kfuncs.csv: cannot read kfunc names") for e in errs), errs)
            self.assertFalse(any(e.startswith("$:") for e in errs), errs)

    # contexts

    def test_one_context_with_two_sets_rejected(self):
        doc = catalog()
        rule0(doc)["requires"]["contexts"] = {"kfunc_sets": ["scx_kfunc_ids_dispatch", "scx_kfunc_ids_unlocked"]}
        self.assert_fails(doc, "is too long")

    def test_context_alternatives_accepted(self):
        doc = catalog()
        rule0(doc)["requires"]["contexts_any_of"] = [
            {"kfunc_sets": ["scx_kfunc_ids_dispatch"], "callbacks": ["ops.dispatch"]},
            {"kfunc_sets": ["scx_kfunc_ids_unlocked"], "program_types": ["BPF_PROG_TYPE_SYSCALL"]},
        ]
        self.assert_ok(doc)

    def test_contexts_and_alternatives_together_rejected(self):
        doc = catalog()
        req = rule0(doc)["requires"]
        req["contexts"] = {"kfunc_sets": ["scx_kfunc_ids_dispatch"]}
        req["contexts_any_of"] = [{"kfunc_sets": ["scx_kfunc_ids_dispatch"]}, {"kfunc_sets": ["scx_kfunc_ids_unlocked"]}]
        self.assert_fails(doc, "should not be valid")

    def test_single_alternative_rejected(self):
        doc = catalog()
        rule0(doc)["requires"]["contexts_any_of"] = [{"kfunc_sets": ["scx_kfunc_ids_dispatch"]}]
        self.assert_fails(doc, "is too short")

    # obligations

    def test_hypothesis_in_source_verified_rule_rejected(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(basis="hypothesis")]
        self.assert_fails(doc, "hypothesis cannot be part of a source_verified rule")

    def test_hypothesis_in_draft_rule_accepted(self):
        doc = catalog()
        rule0(doc)["status"] = "draft"
        rule0(doc)["obligations"] = [obligation(basis="hypothesis")]
        self.assert_ok(doc)

    def test_basis_without_matching_evidence_rejected(self):
        for basis, kind in (("checked", "kernel_comment"), ("checked", "warn_only"),
                            ("documented", "acquired_on_path"), ("observed", "kernel_comment")):
            doc = catalog()
            rule0(doc)["obligations"] = [obligation(
                basis=basis, evidence=[{"kind": kind, "file": "kernel/sched/ext.c", "line": 1}])]
            self.assert_fails(doc, f"{basis!r} needs evidence")

    def test_warn_only_evidence_supports_documented(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(
            basis="documented", evidence=[{"kind": "warn_only", "file": "kernel/sched/ext.c", "line": 1524}])]
        self.assert_ok(doc)

    def test_obligation_field_must_be_in_objects(self):
        doc = catalog()
        ob = obligation()
        ob["access"]["fields"] = ["seq"]
        rule0(doc)["obligations"] = [ob]
        self.assert_fails(doc, "are not listed in the rule's objects")

    def test_obligation_struct_must_be_in_objects(self):
        doc = catalog()
        ob = obligation()
        ob["access"]["struct"] = "rq"
        rule0(doc)["obligations"] = [ob]
        self.assert_fails(doc, "struct 'rq' is not listed")

    def test_duplicate_obligation_id_rejected(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(), obligation()]
        self.assert_fails(doc, "duplicate obligation id")

    def test_ordering_only_on_atomic(self):
        doc = catalog()
        ob = obligation()
        ob["access"]["ordering"] = "release"
        rule0(doc)["obligations"] = [ob]
        self.assert_fails(doc, "only allowed with op 'atomic'")

    def test_requires_mandatory_unless_ordered_atomic(self):
        doc = catalog()
        ob = obligation()
        del ob["requires"]
        rule0(doc)["obligations"] = [ob]
        self.assert_fails(doc, "requires is mandatory")
        ob["access"].update(op="atomic", ordering="release")
        self.assert_ok(doc)

    def test_obligation_lock_needs_instance(self):
        doc = catalog()
        ob = obligation(requires={"locks": [{"lock": "rq", "state": "held"}]})
        rule0(doc)["obligations"] = [ob]
        self.assert_fails(doc, "'instance' is a required property")

    def test_obligation_needs_evidence(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(evidence=[])]
        self.assert_fails(doc, "should be non-empty")

    def test_path_must_end_in_a_site_function(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(paths=[{"root": "scx_bpf_dsq_move_to_local", "steps": [
            {"function": "consume_dispatch_q", "file": "kernel/sched/ext.c", "line": 2543, "held": []}]}])]
        self.assert_fails(doc, "is not a site function")

    def test_path_root_must_be_in_applies_to(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(paths=[{"root": "scx_bpf_dsq_move", "steps": [
            {"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2266, "held": []}]}])]
        self.assert_fails(doc, "is not in the rule's applies_to")

    def test_path_root_in_applies_to_accepted(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(paths=[{"root": "scx_bpf_dsq_move_to_local", "steps": [
            {"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2266, "held": []}]}])]
        self.assert_ok(doc)

    # path-scoped predicates (paths[].requires)

    def scoped_path(self, **pred_over):
        pred = {"expr": "task_can_run_on_remote_rq(sch, p, rq, false)", "on_failure": "continue",
                "evaluated_at": {"function": "consume_dispatch_q", "file": "kernel/sched/ext.c", "line": 2540}}
        pred.update(pred_over)
        return {"root": "scx_bpf_dsq_move_to_local",
                "entry": [{"function": "balance_one", "file": "kernel/sched/ext.c", "line": 2890}],
                "steps": [{"function": "consume_dispatch_q", "file": "kernel/sched/ext.c", "line": 2543, "held": []},
                          {"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2266,
                           "held": []}],
                "requires": {"predicates": [pred]}}

    def doc_with_paths(self, *paths, **ob_over):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(paths=list(paths), **ob_over)]
        return doc

    def test_path_predicate_accepted_next_to_obligation_requires(self):
        self.assert_ok(self.doc_with_paths(self.scoped_path()))

    def test_path_predicate_at_site_function_accepted(self):
        path = self.scoped_path(evaluated_at={"function": "move_local_task_to_local_dsq",
                                              "file": "kernel/sched/ext.c", "line": 2260})
        self.assert_ok(self.doc_with_paths(path))

    def test_obligation_requires_may_be_omitted_if_every_path_has_requires(self):
        doc = self.doc_with_paths(self.scoped_path(), self.scoped_path())
        del rule0(doc)["obligations"][0]["requires"]
        self.assert_ok(doc)
        del rule0(doc)["obligations"][0]["paths"][1]["requires"]
        self.assert_fails(doc, "requires is mandatory")

    def test_path_predicate_needs_evaluated_at(self):
        path = self.scoped_path()
        del path["requires"]["predicates"][0]["evaluated_at"]
        self.assert_fails(self.doc_with_paths(path), "'evaluated_at' is a required property")

    def test_path_requires_only_takes_predicates(self):
        path = self.scoped_path()
        path["requires"]["locks"] = [{"lock": "rq", "instance": "rq", "state": "held"}]
        self.assert_fails(self.doc_with_paths(path), "Additional properties are not allowed")

    def test_path_predicate_off_path_function_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "dispatch_to_local_dsq",
                                              "file": "kernel/sched/ext.c", "line": 2601})
        self.assert_fails(self.doc_with_paths(path), "is not a step function of this path")

    def test_path_predicate_entry_function_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "balance_one", "file": "kernel/sched/ext.c", "line": 2880})
        self.assert_fails(self.doc_with_paths(path), "is not a step function of this path")

    def test_path_predicate_wrong_file_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "consume_dispatch_q", "file": "kernel/sched/core.c",
                                              "line": 2540})
        self.assert_fails(self.doc_with_paths(path), "is not in kernel/sched/core.c on this path")

    def test_path_predicate_after_the_step_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "consume_dispatch_q", "file": "kernel/sched/ext.c",
                                              "line": 2548})
        self.assert_fails(self.doc_with_paths(path), "does not hold before the access")
        path["requires"]["predicates"][0]["evaluated_at"]["line"] = 2543
        self.assert_ok(self.doc_with_paths(path))

    def test_path_predicate_end_line_before_line_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "consume_dispatch_q", "file": "kernel/sched/ext.c",
                                              "line": 2540, "end_line": 2539})
        self.assert_fails(self.doc_with_paths(path),
                          "paths[0].requires.predicates.evaluated_at: kernel/sched/ext.c:2540 has end_line < line")

    def test_path_predicate_captures_must_be_on_the_path(self):
        cap = {"var": "cpu", "expr": "cpu_of(rq)", "function": "balance_one", "file": "kernel/sched/ext.c",
               "line": 2885}
        self.assert_ok(self.doc_with_paths(self.scoped_path(captures=[cap])))
        cap = dict(cap, function="finish_dispatch")
        self.assert_fails(self.doc_with_paths(self.scoped_path(captures=[cap])),
                          "'finish_dispatch' is not a function of this path")

    def test_path_predicates_are_per_path(self):
        # Each path is checked against its own functions only.
        other = {"root": "scx_bpf_dsq_move_to_local",
                 "steps": [{"function": "finish_dispatch", "file": "kernel/sched/ext.c", "line": 2744, "held": []},
                           {"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2266,
                            "held": []}],
                 "requires": {"predicates": [{"expr": "x", "on_failure": "fallback", "evaluated_at": {
                     "function": "consume_dispatch_q", "file": "kernel/sched/ext.c", "line": 2540}}]}}
        self.assert_fails(self.doc_with_paths(self.scoped_path(), other),
                          "paths[1].requires.predicates[0].evaluated_at: 'consume_dispatch_q' is not a step")

    # The last step is the access: it must lie within a declared site (review of cd50d8c).
    def test_path_endpoint_moved_past_the_declared_site_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "move_local_task_to_local_dsq",
                                              "file": "kernel/sched/ext.c", "line": 2267})
        path["steps"][-1]["line"] = 2267  # the only site is ext.c:2266
        self.assert_fails(self.doc_with_paths(path), "is not within a declared site of the obligation")

    def test_path_endpoint_in_another_file_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "move_local_task_to_local_dsq",
                                              "file": "kernel/sched/core.c", "line": 2265})
        path["steps"][-1]["file"] = "kernel/sched/core.c"
        self.assert_fails(self.doc_with_paths(path), "is not within a declared site of the obligation")

    def test_path_endpoint_within_a_site_range_accepted(self):
        sites = [{"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2262,
                  "end_line": 2267}]
        path = self.scoped_path()
        for line in (2262, 2266, 2267):
            path["steps"][-1]["line"] = line
            self.assert_ok(self.doc_with_paths(path, sites=sites))
        path["steps"][-1]["line"] = 2268
        self.assert_fails(self.doc_with_paths(path, sites=sites), "is not within a declared site")

    # Other sites of the obligation must not widen a path's bounds (review of 2b2f709).
    SITES = [{"function": "move_local_task_to_local_dsq", "file": "kernel/sched/ext.c", "line": 2262,
              "end_line": 2267},
             {"function": "finish_dispatch", "file": "kernel/sched/ext.c", "line": 2744}]

    def test_path_predicate_after_the_access_rejected_despite_a_later_site(self):
        # The path's access is at 2266; another site range reaching 2267 does not allow 2267.
        path = self.scoped_path(evaluated_at={"function": "move_local_task_to_local_dsq",
                                              "file": "kernel/sched/ext.c", "line": 2267})
        self.assert_fails(self.doc_with_paths(path, sites=self.SITES), "does not hold before the access")

    def test_path_predicate_in_another_sites_function_rejected(self):
        # finish_dispatch is a site of the obligation but not on this path.
        path = self.scoped_path(evaluated_at={"function": "finish_dispatch",
                                              "file": "kernel/sched/ext.c", "line": 2700})
        self.assert_fails(self.doc_with_paths(path, sites=self.SITES),
                          "'finish_dispatch' is not a step function of this path")

    def test_path_predicate_end_line_after_the_step_rejected(self):
        path = self.scoped_path(evaluated_at={"function": "consume_dispatch_q", "file": "kernel/sched/ext.c",
                                              "line": 2540, "end_line": 2544})
        self.assert_fails(self.doc_with_paths(path), "does not hold before the access")

    def test_path_predicate_in_a_repeated_function_is_ambiguous(self):
        path = self.scoped_path()
        path["steps"].insert(1, {"function": "consume_dispatch_q", "file": "kernel/sched/ext.c", "line": 2550,
                                 "held": []})
        self.assert_fails(self.doc_with_paths(path), "occurs 2 times on this path (steps [0, 1])")

    def test_path_capture_order(self):
        cap = {"var": "cpu", "expr": "cpu_of(rq)", "function": "consume_dispatch_q",
               "file": "kernel/sched/ext.c", "line": 2530}
        self.assert_ok(self.doc_with_paths(self.scoped_path(captures=[cap])))
        late = dict(cap, line=2541)
        self.assert_fails(self.doc_with_paths(self.scoped_path(captures=[late])), "is after evaluated_at")
        later_step = dict(cap, function="move_local_task_to_local_dsq", line=2250)
        self.assert_fails(self.doc_with_paths(self.scoped_path(captures=[later_step])),
                          "is a later step than evaluated_at")
        other_file = dict(cap, file="kernel/sched/core.c")
        self.assert_fails(self.doc_with_paths(self.scoped_path(captures=[other_file])),
                          "is not in kernel/sched/core.c on this path")
        after_entry = dict(cap, function="balance_one", line=2895)
        self.assert_fails(self.doc_with_paths(self.scoped_path(captures=[after_entry])),
                          "is after the entry frame's line 2890")
        site_eval = self.scoped_path(evaluated_at={"function": "move_local_task_to_local_dsq",
                                                   "file": "kernel/sched/ext.c", "line": 2260},
                                     captures=[dict(cap, line=2545)])
        self.assert_fails(self.doc_with_paths(site_eval), "is after the path's step at kernel/sched/ext.c:2543")
        site_eval["requires"]["predicates"][0]["captures"] = [dict(cap, line=2543)]
        self.assert_ok(self.doc_with_paths(site_eval))

    def test_cross_contract_reports_missing_findings_enum(self):
        saved = vc.SCHEMAS["findings"]
        try:
            vc.SCHEMAS["findings"] = {"properties": {}}
            errs = vc.cross_contract_errors()
        finally:
            vc.SCHEMAS["findings"] = saved
        self.assertTrue(any("findings schema" in e for e in errs), errs)

    def test_site_end_line_before_line_rejected(self):
        doc = catalog()
        rule0(doc)["obligations"] = [obligation(sites=[
            {"function": "f", "file": "kernel/sched/ext.c", "line": 10, "end_line": 9}])]
        self.assert_fails(doc, "has end_line < line")

    def test_rule_predicate_end_line_before_line_rejected(self):
        doc = catalog()
        pred = {"expr": "ops_cpu_valid(sch, cpu, where)", "on_failure": "return",
                "evaluated_at": {"function": "write_state", "file": "kernel/sched/ext.c", "line": 20, "end_line": 10}}
        rule0(doc)["requires"]["predicates"] = [pred]
        self.assert_fails(doc, "requires.predicates.evaluated_at: kernel/sched/ext.c:20 has end_line < line")
        pred["evaluated_at"]["end_line"] = 20
        self.assert_ok(doc)

    # roles

    def test_protection_rule_needs_obligations(self):
        doc = catalog()
        del rule0(doc)["obligations"]
        self.assert_fails(doc, "role 'protection' needs at least one obligation")

    def test_entry_state_rule_must_not_carry_objects_or_obligations(self):
        doc = catalog()
        rule0(doc)["role"] = "entry_state"
        errs = vc.catalog_errors(doc, REAL_REL)
        for needle in ("must not have obligations", "must have objects []", "must have access 'none'"):
            self.assertTrue(any(needle in e for e in errs), f"{needle!r} not in {errs}")

    # pre-existing checks

    def test_rule_prefix_and_duplicates(self):
        doc = catalog()
        r = rule0(doc)
        r2 = copy.deepcopy(r)
        r2["id"] = "I8.other"
        doc["invariants"][0]["rules"] = [r, copy.deepcopy(r), r2]
        errs = vc.catalog_errors(doc, REAL_REL)
        self.assertTrue(any("duplicate rule id" in e for e in errs))
        self.assertTrue(any("does not start with family" in e for e in errs))

    def test_star_mixed_with_names_rejected(self):
        doc = catalog()
        rule0(doc)["applies_to"] = ["*", "scx_bpf_kick_cpu"]
        self.assert_fails(doc, "'*' must be the only entry")

    def test_rule_category_must_match_family(self):
        doc = catalog()
        rule0(doc)["category"] = "ownership_state"
        self.assert_fails(doc, "!= family category")


if __name__ == "__main__":
    unittest.main()
