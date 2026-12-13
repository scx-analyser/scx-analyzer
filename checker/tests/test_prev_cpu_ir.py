"""Actual pinned-IR and adversarial controls for direct prev_cpu scopes."""
import copy
from dataclasses import replace
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from checker import idle_ir as idle, prev_cpu_ir as prev
from checker.execute import execute
from checker.idle_enforcement import integrate
from checker.runner import ROOT, load_data, validate


@unittest.skipUnless(all(os.environ.get(k) for k in
    ('SCXA_IDLE_IR_BUILD', 'SCXA_IDLE_SOURCE', 'SCXA_IDLE_CATALOG')),
    'original pinned IR/source/catalog not supplied')
class ActualPrevCPUTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(os.environ['SCXA_IDLE_IR_BUILD'])
        cls.source = Path(os.environ['SCXA_IDLE_SOURCE'])
        cls.catalog = load_data(Path(os.environ['SCXA_IDLE_CATALOG']))
        cls.graph = load_data(ROOT/'extractor/out/v7.1.callgraph.json')
        cls.module, cls.di, _, _ = idle._reference_inputs(cls.build, cls.source, idle.SOURCES)

    def mutate(self, function, fragment, replacement, block=None):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        fn = module.functions[function]
        body = list(fn.instructions)
        positions = [n for n, inst in enumerate(body) if fragment in inst.text and
                     (block is None or inst.block == block)]
        self.assertEqual(len(positions), 1, fragment)
        n = positions[0]
        body[n] = replace(body[n], text=body[n].text.replace(fragment, replacement))
        module.functions[function] = replace(fn, instructions=body)
        return module

    def reject(self, module, root='scx_bpf_select_cpu_dfl'):
        with self.assertRaises((idle.Unsupported, ValueError)):
            prev.derive(module, idle.SourceDebug(module, self.source), root)

    def test_all_nine_direct_scopes_are_historical_only(self):
        for root in prev.ROOTS:
            proof = prev.derive(self.module, self.di, root)
            self.assertEqual((proof['basic_blocks'], set(proof['direct_accesses'])),
                             (40, set(prev.OBLIGATIONS)))
            self.assertEqual(proof['scope'], 'direct_select_cpu_from_kfunc_960_only')
            self.assertEqual(proof['excluded_indirect_callee'], 'scx_select_cpu_dfl')
            for obligation, (line, field, kind, _) in prev.OBLIGATIONS.items():
                with self.subTest(root=root, obligation=obligation):
                    access = proof['direct_accesses'][obligation]
                    self.assertEqual((access['line'], access['field'], access['kind']),
                                     (line, field, kind))
                    self.assertGreater(access['structural_prefixes'], 0)
                    index = prev._bind(self.catalog, self.graph, root, obligation, access)
                    self.assertEqual(self.graph['nodes'][prev.ACCESS]['events'][index]['line'], line)

    def test_actual_analyze_and_C6_remain_scoped_unknown(self):
        result = prev.analyze(self.build, self.source, self.catalog, self.graph,
                              prev.ROOTS[0], 'select_cpu_prev')
        self.assertEqual(result.data['historical_check'], 'established', result.data['gaps'])
        self.assertEqual(result.data['persistent_truth'], 'unknown')
        self.assertEqual(result.data['aggregate_enforcement'], 'unknown')
        self.assertEqual(integrate(result, self.catalog, self.graph).classification, 'unknown')

    def test_wrong_root_or_wrapped_argument_rejected(self):
        self.reject(self.mutate(prev.ROOTS[0], 'i32 noundef %prev_cpu, i64 noundef %wake_flags, ptr noundef null',
                                'i32 noundef %other, i64 noundef %wake_flags, ptr noundef null'))
        self.reject(self.mutate(prev.ROOTS[1], 'i32 noundef %1, i64 noundef %2, ptr noundef %cpus_allowed',
                                'i32 noundef %other, i64 noundef %2, ptr noundef %cpus_allowed'), prev.ROOTS[1])
        self.reject(self.mutate(prev.ROOTS[2], 'i32 noundef %prev_cpu, i64 noundef %wake_flags, ptr noundef %cpus_allowed',
                                'i32 noundef %other, i64 noundef %wake_flags, ptr noundef %cpus_allowed'), prev.ROOTS[2])

    def test_swapped_or_continuing_failure_guards_rejected(self):
        for old, new, block in [
            ('br i1 %or.cond.i.i, label %land.rhs.i.i, label %ops_cpu_valid.exit',
             'br i1 %or.cond.i.i, label %ops_cpu_valid.exit, label %land.rhs.i.i', 'entry'),
            ('br i1 %or.cond.i.i, label %land.rhs.i.i, label %ops_cpu_valid.exit',
             'br i1 %cmp.i.i, label %land.rhs.i.i, label %ops_cpu_valid.exit', 'entry'),
            ('%0 = load i32, ptr @nr_cpu_ids,', '%0 = load i32, ptr @other_nr,', 'entry'),
            ('br i1 %tobool.i.i.i.not.i, label %ops_cpu_valid.exit, label %if.end',
             'br i1 %tobool.i.i.i.not.i, label %if.end, label %ops_cpu_valid.exit', 'land.rhs.i.i'),
            ('br i1 %tobool.i.i.i.not.i, label %ops_cpu_valid.exit, label %if.end',
             'br i1 %cmp.i.i, label %ops_cpu_valid.exit, label %if.end', 'land.rhs.i.i'),
            ('br i1 %cmp5.i.not.i, label %arch_test_bit.exit.i, label %if.then9.i',
             'br i1 %tobool.i.i.i.not.i, label %arch_test_bit.exit.i, label %if.then9.i', 'idle_cpumask.exit49.i'),
            ('to label %if.end3 [label %check_builtin_idle_enabled.exit]',
             'to label %check_builtin_idle_enabled.exit [label %if.end3]', 'if.end'),
            ('br label %cleanup', 'br label %if.then69', 'ops_cpu_valid.exit'),
        ]:
            with self.subTest(block=block):
                self.reject(self.mutate(prev.HELPER, old, new, block))

    def test_wrong_CPU_mask_and_physical_write_inventory_rejected(self):
        for old, new, block in [
            ('zext nneg i32 %prev_cpu to i64', 'zext nneg i32 %other to i64', 'land.rhs.i.i'),
            ('ptr %smt6.i, align 8', 'ptr %other, align 8', 'if.then9.i'),
            ('asm sideeffect " btrq  $1,$0"', 'asm sideeffect " lock btrq  $1,$0"', 'if.then12.i'),
            ('i64 %conv.i.i.i.i, ptr elementtype(i64) %cond.i.i',
             'i64 %other, ptr elementtype(i64) %cond.i.i', 'scx_idle_test_and_clear_cpu.exit'),
            ('@scx_idle_global_masks', '@other_masks', 'idle_cpumask.exit49.i'),
            ('switch i16 %18, label %if.then69 [', 'switch i16 %18, label %if.else78 [', 'lor.lhs.false'),
        ]:
            with self.subTest(old=old):
                self.reject(self.mutate(prev.HELPER, old, new, block))

    def test_graph_and_catalog_missing_edges_or_predicates_are_unknown(self):
        import copy as copying
        graph = copying.deepcopy(self.graph)
        graph['nodes'][prev.ROOTS[0]]['events'] = [e for e in graph['nodes'][prev.ROOTS[0]]['events']
                                                  if e.get('target') != prev.HELPER]
        result = prev.analyze(self.build, self.source, self.catalog, graph,
                              prev.ROOTS[0], 'select_cpu_prev')
        self.assertEqual(result.data['historical_check'], 'unknown')
        catalog = copying.deepcopy(self.catalog)
        rule = next(r for f in catalog['invariants'] for r in f['rules'] if r['id'] == prev.RULE)
        rule['obligations'][0]['requires']['predicates'].pop()
        result = prev.analyze(self.build, self.source, catalog, self.graph,
                              prev.ROOTS[0], 'select_cpu_prev')
        self.assertEqual(result.data['historical_check'], 'unknown')
        cat_no_direct = copying.deepcopy(self.catalog)
        rule_nd = next(r for f in cat_no_direct['invariants'] for r in f['rules'] if r['id'] == prev.RULE)
        rule_nd['obligations'][0]['paths'] = [
            p for p in rule_nd['obligations'][0]['paths']
            if not (p.get('root') == prev.ROOTS[0] and len(p.get('steps', ())) == 3)
        ]
        res_nd = prev.analyze(self.build, self.source, cat_no_direct, self.graph,
                              prev.ROOTS[0], 'select_cpu_prev')
        self.assertEqual(res_nd.data['historical_check'], 'unknown')

    def test_explicit_execution_adds_no_family_verdict(self):
        with patch('checker.checkers._REGISTRY', {}):
            result = execute(self.graph, [self.catalog], idle_build=self.build, idle_source=self.source)
        keys = [k for k in result['proofs'] if k.startswith('prev_cpu:')]
        self.assertEqual(len(keys), 9)
        self.assertTrue(all(result['proofs'][key]['historical_check'] == 'established' for key in keys))
        self.assertTrue(all(f['verdict'] == 'unknown' for f in result['scoped_findings']['findings']))
        self.assertFalse(result['family_verdicts_claimed'])
        validate('findings', result['scoped_findings'])


if __name__ == '__main__':
    unittest.main()
