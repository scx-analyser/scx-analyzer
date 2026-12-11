"""Independent graph controls plus optional ACTUAL received-IR regressions.

No generated Linux artifact or mutable assurance flag is committed. Set
SCXA_IDLE_IR_BUILD, SCXA_IDLE_SOURCE, SCXA_IDLE_CATALOG to run actual-IR tests.
Mutated modules below are counterfactual controls, not real kernel executions.
"""
import copy
from dataclasses import replace
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from checker import idle_ir as idle
from checker.checkers import registered
from checker.runner import ROOT as REPO, load_data, validate
from extractor.scxa_extract.ir import Function, Instruction, parse_module


def inst(text, block='entry'):
    return Instruction(text, None, None, block)


class StructuralControls(unittest.TestCase):
    def test_edge_cut_requires_success_not_failure(self):
        cfg = idle.CFG('entry', (('entry', ('yes', 'no')), ('yes', ('access',)),
                               ('no', ()), ('access', ())))
        self.assertTrue(cfg.reaches('entry', 'access', idle.Budget()))
        self.assertFalse(cfg.reaches('entry', 'access', idle.Budget(), ('entry', 'yes')))
        self.assertFalse(cfg.reaches('no', 'access', idle.Budget()))

    def test_bypass_and_continuing_failure_are_not_protection(self):
        cfg = idle.CFG('entry', (('entry', ('guard', 'access')), ('guard', ('access', 'error')),
                               ('error', ('access',)), ('access', ())))
        self.assertTrue(cfg.reaches('entry', 'access', idle.Budget(), ('guard', 'access')))
        self.assertTrue(cfg.reaches('error', 'access', idle.Budget()))

    def test_budget_is_global_and_deterministic(self):
        cfg = idle.CFG('entry', (('entry', ('exit',)), ('exit', ())))
        for _ in range(2):
            with self.assertRaisesRegex(idle.Unsupported, 'budget'):
                cfg.reaches('entry', 'exit', idle.Budget(1))

    def test_unsupported_terminators_and_destinations_fail_closed(self):
        for text in ('indirectbr ptr %p, [label %entry]', 'unreachable', 'br label %missing'):
            with self.subTest(text=text), self.assertRaises(idle.Unsupported):
                idle.cfg_from(Function('synthetic', None, False, [inst(text)]), idle.Budget())

    def test_arbitrary_callbr_is_not_a_boolean_guard(self):
        fn = Function('synthetic', None, False, [inst('callbr void asm "arbitrary", ""() to label %entry [label %entry]')])
        with self.assertRaisesRegex(idle.Unsupported, 'callbr_semantics'):
            idle.cfg_from(fn, idle.Budget())

    def test_callbr_join_retains_successors_and_suffix_debug(self):
        # Exercise the merged extractor parser, not C's removed normalization.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'fixture.ll'
            path.write_text('define void @fixture() {\nentry:\n'
                '  callbr void asm "x", ""()\n'
                '  to label %yes [label %no], !dbg !42\n'
                'yes:\n  ret void\nno:\n  ret void\n}\n', encoding='utf-8')
            instruction = parse_module(path).functions['fixture'].instructions[0]
        self.assertEqual(instruction.dbg, 42)
        self.assertIn('to label %yes [label %no]', instruction.text)

    def test_successors_in_asm_strings_cannot_impersonate_a_branch(self):
        fake = ('callbr void asm sideeffect "1:jmp ${2:l} to label %yes [label %no]", '
                '"i,i,!i,~{dirflag},~{fpsr},~{flags}"'
                '(ptr nonnull @scx_builtin_idle_enabled, i1 true)')
        fn = Function('synthetic', None, False, [inst(fake), inst('ret i1 false', 'yes'), inst('ret i1 false', 'no')])
        with self.assertRaisesRegex(idle.Unsupported, 'callbr_successors'):
            idle.cfg_from(fn, idle.Budget())

    def test_instructions_after_terminator_are_rejected(self):
        fn = Function('synthetic', None, False, [inst('ret i1 false'), inst('store i1 true, ptr %p')])
        with self.assertRaisesRegex(idle.Unsupported, 'after_terminator'):
            idle.cfg_from(fn, idle.Budget())

    def test_cyclic_prefix_never_receives_a_finite_path_count(self):
        cfg = idle.CFG('entry', (('entry', ('loop',)), ('loop', ('entry', 'access')), ('access', ())))
        with self.assertRaisesRegex(idle.Unsupported, 'cyclic'):
            idle._path_count(cfg, 'access', idle.Budget())

    def test_historical_and_persistent_are_explicit_not_boolean(self):
        self.assertNotEqual(idle.Semantics.HISTORICAL, idle.Semantics.PERSISTENT)
        with self.assertRaises(TypeError):
            bool(idle.Semantics.HISTORICAL)

    def test_offline_json_or_caller_cannot_mint_a_result(self):
        with self.assertRaisesRegex(idle.Unsupported, 'not_issued'):
            idle.HistoricalResult({}).check({}, {})

    def test_import_does_not_register_a_checker(self):
        before = registered()
        import checker.idle_enforcement
        self.assertEqual(before, registered())


@unittest.skipUnless(all(os.environ.get(k) for k in ('SCXA_IDLE_IR_BUILD', 'SCXA_IDLE_SOURCE', 'SCXA_IDLE_CATALOG')),
                     'received reference IR/source/catalog not supplied (not a kernel test)')
class ActualIdleIRTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(os.environ['SCXA_IDLE_IR_BUILD'])
        cls.source = Path(os.environ['SCXA_IDLE_SOURCE'])
        cls.catalog = load_data(Path(os.environ['SCXA_IDLE_CATALOG']))
        cls.graph = load_data(REPO / 'extractor/out/v7.1.callgraph.json')
        cls.module = parse_module(cls.build / 'kernel/sched/build_policy.ll')
        cls.original = cls.module.functions[idle.ROOT]
        cls.di = idle.SourceDebug(cls.module, None)
        cls.proof = idle.derive(cls.module, cls.di)
        cls.result = idle.analyze(cls.build, cls.source, cls.catalog, cls.graph)
        if cls.result.data['historical_check'] != 'established':
            raise AssertionError(cls.result.to_dict())
        # Explicit old-contract fixture: retain same-site foreign applicability
        # tests even when the supplied catalog is the exact-root #94 split.
        cls.unsplit_catalog = copy.deepcopy(cls.catalog)
        rules = [r for f in cls.unsplit_catalog['invariants'] for r in f['rules']]
        target = next(r for r in rules if r['id'] == idle.RULE)
        if not any(o['id'] == 'select_cpu_prev' for o in target['obligations']):
            previous = next(r for r in rules if r['id'] == 'I3.idle.prev_cpu')
            target['obligations'].extend(copy.deepcopy(previous['obligations']))
            target['applies_to'] = sorted(set(target['applies_to'] + previous['applies_to']))
        cls.unsplit_result = idle.analyze(cls.build, cls.source, cls.unsplit_catalog, cls.graph)

    def changed(self, predicate, change):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        body = list(self.original.instructions)
        matches = [i for i, instruction in enumerate(body) if predicate(instruction)]
        self.assertEqual(len(matches), 1)
        pos = matches[0]
        body[pos] = replace(body[pos], text=change(body[pos].text))
        module.functions[idle.ROOT] = replace(self.original, instructions=body)
        return module

    def reject(self, module, pattern=None):
        with self.assertRaisesRegex(idle.Unsupported, pattern or '.'):
            idle.derive(module, idle.SourceDebug(module, None))

    def test_actual_bytes_prove_both_historical_conjuncts(self):
        data = self.result.to_dict()
        self.assertEqual(data['historical_check'], 'established')
        self.assertEqual(data['runtime_guard_protection'], 'established_in_exact_IR')
        self.assertEqual(data['persistent_truth'], 'unknown')
        self.assertFalse(data['assurance_upgrade'])
        self.assertEqual((self.proof['basic_blocks'], self.proof['structural_prefixes']), (28, 105))
        self.assertEqual({w['predicate'] for w in self.proof['checks']}, set(idle.PREDICATES))
        self.assertEqual(self.proof['access']['instruction_index'], 168)

    def test_bypass_builtin_guard_rejected(self):
        self.reject(self.changed(lambda i: i.text.startswith('br i1 %tobool.not,'),
            lambda t: t.replace('label %if.end,', 'label %if.end7,')), 'guard_bypass')

    def test_bypass_CPU_guards_rejected(self):
        self.reject(self.changed(lambda i: i.opcode == 'callbr' and '@scx_builtin_idle_enabled,' in i.text,
            lambda t: t.replace('to label %if.end7 ', 'to label %if.end10 ')), 'guard_bypass')

    def test_reversed_range_polarity_rejected(self):
        self.reject(self.changed(lambda i: i.text.startswith('br i1 %or.cond.i.i,'),
            lambda t: t.replace('label %land.rhs.i.i, label %ops_cpu_valid.exit',
                                'label %ops_cpu_valid.exit, label %land.rhs.i.i')), 'guard_bypass')

    def test_reversed_jump_label_lowering_is_unsupported(self):
        self.reject(self.changed(lambda i: i.opcode == 'callbr' and '@scx_builtin_idle_enabled,' in i.text,
            lambda t: t.replace('i1 true)', 'i1 false)')), 'callbr_semantics')

    def test_reversed_possible_bit_polarity_rejected(self):
        self.reject(self.changed(lambda i: i.text.startswith('br i1 %tobool.i.i.i.not.i,'),
            lambda t: t.replace('label %ops_cpu_valid.exit, label %if.end10',
                                'label %if.end10, label %ops_cpu_valid.exit')), 'guard_bypass')

    def test_scx_error_does_not_prevent_a_continuing_failure(self):
        self.reject(self.changed(lambda i: i.block == 'ops_cpu_valid.exit' and i.opcode == 'br',
            lambda t: t.replace('%if.then.i', '%if.end10')), 'guard_bypass|failure_continues')

    def test_wrong_atomic_bit_index_rejected(self):
        self.reject(self.changed(lambda i: 'lock  btrq' in i.text,
            lambda t: t.replace('i64 %conv.i.i.i.i,', 'i64 1,')), 'CPU_differs')

    def test_wrong_scheduler_argument_rejected(self):
        self.reject(self.changed(lambda i: 'metadata ptr %call1, metadata !49861' in i.text,
            lambda t: t.replace('metadata ptr %call1,', 'metadata ptr %aux,')), 'argument_binding')

    def test_ambiguous_mask_origin_rejected(self):
        self.reject(self.changed(lambda i: i.result == '%cond.i.i',
            lambda t: t.replace('@scx_idle_global_masks', '@wrong_masks')), 'identity|origins')

    def test_incomplete_CFG_rejected(self):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        module.functions[idle.ROOT] = replace(self.original,
            instructions=[i for i in self.original.instructions if i.block != 'ops_cpu_valid.exit'])
        self.reject(module, 'destination')

    def test_opaque_intervening_call_rejected(self):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        body = list(self.original.instructions)
        access = next(i for i, instruction in enumerate(body) if 'lock  btrq' in instruction.text)
        body.insert(access, inst('call void @unresolved_effect()', body[access].block))
        module.functions[idle.ROOT] = replace(self.original, instructions=body)
        self.reject(module, 'opaque_intervening')

    def test_small_budget_never_returns_a_positive_result(self):
        with self.assertRaisesRegex(idle.Unsupported, 'budget'):
            idle.derive(self.module, self.di, work_budget=1)

    def test_wrong_root_obligation_and_rule_rejected(self):
        for root, rule, obligation in [('scx_bpf_select_cpu_dfl', idle.RULE, idle.OBLIGATION),
                (idle.ROOT, idle.RULE, 'select_cpu_prev'), (idle.ROOT, 'I3.other.rule', idle.OBLIGATION)]:
            with self.subTest(root=root, rule=rule, obligation=obligation), self.assertRaises(idle.Unsupported):
                idle._catalog(self.catalog, self.graph, self.proof, root, rule, obligation)

    def test_graph_root_source_file_must_match_the_physical_instance(self):
        graph = copy.deepcopy(self.graph)
        graph['nodes'][idle.ROOT]['file'] = 'kernel/sched/core.c'
        with self.assertRaisesRegex(idle.Unsupported, 'root_file_mismatch'):
            idle._catalog(self.catalog, graph, self.proof, idle.ROOT, idle.RULE, idle.OBLIGATION)

    def test_explicit_catalog_captures_are_not_fresh_check_evidence(self):
        catalog = copy.deepcopy(self.catalog)
        rule = next(r for f in catalog['invariants'] for r in f['rules'] if r['id'] == idle.RULE)
        obligation = next(o for o in rule['obligations'] if o['id'] == idle.OBLIGATION)
        obligation['requires']['predicates'][0]['captures'] = [{
            'var': 'snapshot_cpu', 'expr': 'cpu', 'function': idle.ROOT, 'file': idle.FILE, 'line': 1269}]
        with self.assertRaisesRegex(idle.Unsupported, 'predicate_semantics'):
            idle._catalog(catalog, self.graph, self.proof, idle.ROOT, idle.RULE, idle.OBLIGATION)

    def test_same_site_foreign_evaluation_is_not_excluded_by_missing_catalog_path(self):
        states = {s['obligation']: s['decision'] for s in self.unsplit_result.data['applicability']}
        self.assertEqual(states['test_and_clear'], 'applicable')
        self.assertEqual(states['select_cpu_prev'], 'unknown')
        self.assertTrue(self.proof['opaque_prefix_calls'])

    def test_multiple_applicable_obligations_are_preserved(self):
        catalog = copy.deepcopy(self.catalog)
        rule = next(r for f in catalog['invariants'] for r in f['rules'] if r['id'] == idle.RULE)
        extra = copy.deepcopy(next(o for o in rule['obligations'] if o['id'] == idle.OBLIGATION))
        extra['id'] = 'additional_historical_check'
        rule['obligations'].append(extra)
        _, scopes = idle._catalog(catalog, self.graph, self.proof, idle.ROOT, idle.RULE, idle.OBLIGATION)
        self.assertEqual(next(s['decision'] for s in scopes if s['obligation'] == extra['id']), 'applicable')

    def test_indirect_or_unexpanded_reachability_cannot_exclude_foreign_scope(self):
        for calls, expected in [(['%indirect_target'], 'unknown'), (['external_function'], 'unknown'),
                                ([], 'not_applicable')]:
            # Controlled reachability metadata tests, not an actual-IR exclusion.
            controlled = dict(self.proof, opaque_prefix_calls=calls)
            _, scopes = idle._catalog(self.unsplit_catalog, self.graph, controlled, idle.ROOT, idle.RULE, idle.OBLIGATION)
            self.assertEqual(next(s['decision'] for s in scopes if s['obligation'] == 'select_cpu_prev'), expected)

    def test_forthcoming_exact_root_catalog_split_is_compatible(self):
        catalog = copy.deepcopy(self.catalog)
        rule = next(r for f in catalog['invariants'] for r in f['rules'] if r['id'] == idle.RULE)
        rule['applies_to'] = [idle.ROOT]
        rule['obligations'] = [o for o in rule['obligations'] if not o['id'].startswith('select_cpu_prev')]
        _, scopes = idle._catalog(catalog, self.graph, self.proof, idle.ROOT, idle.RULE, idle.OBLIGATION)
        self.assertEqual([s['obligation'] for s in scopes], ['test_and_clear'])

    def test_changed_IR_config_and_manifest_are_unknown(self):
        original = Path.read_bytes
        for name in ('build_policy.ll', '.config', 'ir-manifest.txt'):
            def altered(path):
                raw = original(path)
                return raw + b'\n' if path.name == name and path.is_relative_to(self.build) else raw
            with self.subTest(file=name), patch.object(Path, 'read_bytes', altered):
                result = idle.analyze(self.build, self.source, self.catalog, self.graph)
                self.assertEqual(result.data['historical_check'], 'unknown')

    def test_catalog_graph_and_producer_result_cannot_be_rebound(self):
        for catalog, graph in [(dict(self.catalog, illustrative=True), self.graph),
                               (self.catalog, dict(self.graph, generator='different producer'))]:
            with self.assertRaisesRegex(idle.Unsupported, 'identity_changed'):
                self.result.check(catalog, graph)
        modified = idle._issue(copy.deepcopy(self.result.data))
        modified.data['inputs']['.config'] = '0' * 64
        with self.assertRaisesRegex(idle.Unsupported, 'modified'):
            modified.check(self.catalog, self.graph)

    def test_changed_source_policy_is_not_admitted(self):
        original = Path.read_bytes
        def altered(path):
            raw = original(path)
            return raw + b'\n' if path == self.source / idle.FILE else raw
        with patch.object(Path, 'read_bytes', altered):
            result = idle.analyze(self.build, self.source, self.catalog, self.graph)
        self.assertEqual(result.data['historical_check'], 'unknown')
        self.assertIn('source_policy_identity_mismatch', result.data['gaps'])

    def test_historical_proof_does_not_establish_persistent_predicate(self):
        result = idle.analyze(self.build, self.source, self.catalog, self.graph, semantics=idle.Semantics.PERSISTENT)
        self.assertEqual(result.data['historical_check'], 'established')
        self.assertEqual(result.data['runtime_guard_protection'], 'unknown')
        self.assertIn('historical_validation_does_not_prove_persistent_truth', result.data['gaps'])

    def test_missing_files_are_explicit_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            result = idle.analyze(Path(td), self.source, self.catalog, self.graph)
        self.assertEqual(result.data['historical_check'], 'unknown')
        self.assertTrue(result.data['gaps'])

    def test_recomputed_proof_is_deterministic(self):
        self.assertEqual(self.proof, idle.derive(self.module, self.di))

    def test_C6_preserves_positive_observations_but_no_static_exclusions(self):
        from checker.idle_enforcement import checker_factory, integrate
        from checker.enforcement import Classification, Fact, Mechanism
        before = registered()
        result = integrate(self.result, self.catalog, self.graph)
        self.assertEqual(result.classification, Classification.UNKNOWN)
        self.assertEqual(len(result.observations), 2)
        self.assertTrue(all(o.fact == Fact.ESTABLISHED and o.mechanism == Mechanism.GUARD for o in result.observations))
        target = next(r for f in self.catalog['invariants'] for r in f['rules'] if r['id'] == idle.RULE)
        foreign = any(o['id'] == 'select_cpu_prev' for o in target['obligations'])
        self.assertEqual({r.obligation_id for r in result.subject.requirements},
                         {'test_and_clear', 'select_cpu_prev'} if foreign else {'test_and_clear'})
        self.assertIn('mechanism_alternatives_unresolved', result.reasons)
        findings = checker_factory(self.result)(self.graph, self.catalog)
        validate('findings', {'kernel_version': 'v7.1', 'findings': findings})
        self.assertEqual(findings[0]['verdict'], 'unknown')
        self.assertEqual(findings[0]['static_or_runtime'], 'unknown')
        self.assertEqual(before, registered())

    def test_C6_unsplit_foreign_requirement_remains_unknown(self):
        from checker.idle_enforcement import integrate
        from checker.enforcement import Classification
        result = integrate(self.unsplit_result, self.unsplit_catalog, self.graph)
        self.assertEqual({r.obligation_id for r in result.subject.requirements}, {'test_and_clear', 'select_cpu_prev'})
        self.assertEqual(len(result.observations), 2)
        self.assertEqual(result.classification, Classification.UNKNOWN)
        self.assertIn('evaluated_at_reachability_unresolved:select_cpu_prev', result.subject.blockers)


if __name__ == '__main__':
    unittest.main()
