"""Pinned-IR and adversarial controls for conditional idle SMT writes."""
import copy
from dataclasses import replace
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from checker import execute, idle_ir as idle, idle_smt_ir as smt
from checker.idle_enforcement import integrate
from checker.runner import ROOT, load_data, validate


@unittest.skipUnless(all(os.environ.get(k) for k in
    ('SCXA_IDLE_IR_BUILD', 'SCXA_IDLE_SOURCE', 'SCXA_IDLE_CATALOG')),
    'original pinned IR/source/catalog not supplied')
class ActualIdleSMTTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(os.environ['SCXA_IDLE_IR_BUILD'])
        cls.source = Path(os.environ['SCXA_IDLE_SOURCE'])
        cls.catalog = load_data(Path(os.environ['SCXA_IDLE_CATALOG']))
        cls.graph = load_data(ROOT/'extractor/out/v7.1.callgraph.json')
        cls.module, cls.di, _, _ = idle._reference_inputs(cls.build, cls.source, idle.SOURCES)
        cls.base = idle.derive(cls.module, cls.di)

    def mutate(self, fragment, replacement, *, block=None):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        fn = module.functions[smt.ROOT]
        body = list(fn.instructions)
        positions = [n for n,i in enumerate(body) if fragment in i.text and
                     (block is None or i.block == block)]
        self.assertEqual(len(positions), 1, fragment)
        n = positions[0]
        body[n] = replace(body[n], text=body[n].text.replace(fragment, replacement))
        module.functions[smt.ROOT] = replace(fn, instructions=body)
        return module

    def reject(self, module):
        with self.assertRaises((idle.Unsupported, ValueError)):
            di = idle.SourceDebug(module, None)
            # Production recomputes the parent guard proof from this same IR.
            smt._derive(module, di, idle.derive(module, di))

    def test_real_both_writes_and_scoped_C6_boundary(self):
        for obligation, line, op in [('test_and_clear_smt_siblings',103,'set'),
                                     ('test_and_clear_smt_cpu',105,'clear_bit')]:
            with self.subTest(obligation=obligation):
                result = smt.analyze(self.build,self.source,self.catalog,self.graph,obligation)
                self.assertEqual(result.data['historical_check'],'established',result.data['gaps'])
                self.assertEqual((result.data['proof']['basic_blocks'],
                                  result.data['proof']['access']['structural_prefixes']),(28,30))
                self.assertEqual(result.data['proof']['access']['line'],line)
                self.assertEqual(self.graph['nodes'][smt.HELPER]['events'][result.data['event_index']]['op'],op)
                self.assertEqual({w['predicate'] for w in result.data['proof']['guard_witnesses']},
                                 set(idle.PREDICATES))
                self.assertEqual(integrate(result,self.catalog,self.graph).classification,'unknown')
                finding = __import__('checker.idle_enforcement',fromlist=['checker_factory']).checker_factory(result)(
                    self.graph,self.catalog)[0]
                self.assertEqual(finding['verdict'],'unknown')
                validate('findings',{'kernel_version':'v7.1','findings':[finding]})

    def test_plain_write_primitive_and_address_mutations(self):
        for old,new,block in [
            ('store i64 %and.i34.i, ptr %smt6.i','store i64 %and.i34.i, ptr %other','if.then9.i'),
            ('%and.i34.i = and i64 %14, %not.i.i','%and.i34.i = and i64 %14, %other','if.then9.i'),
            ('asm sideeffect " btrq  $1,$0"','asm sideeffect " lock btrq  $1,$0"','if.then12.i'),
            ('i64 %conv.i.i.i.i) #46','i64 %other) #46','if.then12.i'),
            ('ptr %cond.i48.i, i64 0, i32 1','ptr %other, i64 0, i32 1','idle_cpumask.exit49.i'),
        ]:
            with self.subTest(old=old):
                self.reject(self.mutate(old,new,block=block))

    def test_guard_bypass_and_wrong_SMT_branch(self):
        for old,new,block in [
            ('br i1 %cmp5.i.not.i, label %arch_test_bit.exit.i, label %if.then9.i',
             'br i1 %cmp5.i.not.i, label %if.then9.i, label %arch_test_bit.exit.i','idle_cpumask.exit49.i'),
            ('br i1 %tobool.i.not.i, label %scx_idle_test_and_clear_cpu.exit, label %if.then12.i',
             'br i1 %tobool.i.not.i, label %if.then12.i, label %scx_idle_test_and_clear_cpu.exit','arch_test_bit.exit.i'),
            ('%cmp5.i.not.i = icmp eq i64 %and.i32.i, 0',
             '%cmp5.i.not.i = icmp ne i64 %and.i32.i, 0','idle_cpumask.exit49.i'),
        ]:
            with self.subTest(old=old):
                self.reject(self.mutate(old,new,block=block))

    def test_missing_second_write_or_extra_write_is_not_a_complete_inventory(self):
        self.reject(self.mutate('asm sideeffect " btrq  $1,$0"',
                                'asm sideeffect " nop"',block='if.then12.i'))
        module=copy.copy(self.module)
        module.functions=dict(self.module.functions)
        fn=module.functions[smt.ROOT]
        duplicate=next(i for i in fn.instructions if i.opcode=='store' and 'ptr %smt6.i' in i.text)
        body=list(fn.instructions)
        body.insert(body.index(duplicate)+1,duplicate)
        module.functions[smt.ROOT]=replace(fn,instructions=body)
        self.reject(module)

    def test_reversed_static_key_or_CPU_guard_does_not_establish_check(self):
        for old,new,block in [
            ('to label %if.then.i17 [label %scx_idle_test_and_clear_cpu.exit]',
             'to label %scx_idle_test_and_clear_cpu.exit [label %if.then.i17]','idle_cpumask.exit.i'),
            ('br i1 %or.cond.i.i, label %land.rhs.i.i, label %ops_cpu_valid.exit',
             'br i1 %or.cond.i.i, label %ops_cpu_valid.exit, label %land.rhs.i.i','if.end7'),
        ]:
            with self.subTest(old=old):
                self.reject(self.mutate(old,new,block=block))

    def test_missing_SMT_successor_fails_closed(self):
        self.reject(self.mutate(
            'br i1 %cmp5.i.not.i, label %arch_test_bit.exit.i, label %if.then9.i',
            'br label %arch_test_bit.exit.i', block='idle_cpumask.exit49.i'))

    def test_catalog_graph_pin_and_missing_evidence(self):
        for obligation in smt.PROFILES:
            changed = copy.deepcopy(self.catalog)
            rule = next(r for f in changed['invariants'] for r in f['rules'] if r['id']==smt.RULE)
            ob = next(o for o in rule['obligations'] if o['id']==obligation)
            ob['requires']['predicates'].pop()
            self.assertEqual(smt.analyze(self.build,self.source,changed,self.graph,obligation)
                             .data['historical_check'],'unknown')
            changed = copy.deepcopy(self.catalog)
            rule = next(r for f in changed['invariants'] for r in f['rules'] if r['id']==smt.RULE)
            next(o for o in rule['obligations'] if o['id']==obligation)['when'] = 'unreviewed_condition'
            self.assertEqual(smt.analyze(self.build,self.source,changed,self.graph,obligation)
                             .data['historical_check'],'unknown')
            changed = copy.deepcopy(self.graph)
            changed['nodes'][smt.HELPER]['events'][3 if obligation.endswith('siblings') else 4]['line'] = 999
            self.assertEqual(smt.analyze(self.build,self.source,self.catalog,changed,obligation)
                             .data['historical_check'],'unknown')
        self.assertEqual(smt.analyze(self.build/'missing',self.source,self.catalog,self.graph,
                                     'test_and_clear_smt_cpu').data['historical_check'],'unknown')

    def test_explicit_I3_execution_keeps_all_flat_findings_unknown(self):
        with patch('checker.checkers._REGISTRY', {}):
            result=execute.execute(self.graph,[self.catalog],idle_build=self.build,idle_source=self.source)
        self.assertEqual(result['dispatchers'],['I3'])
        for profile in ('idle', 'idle_smt_siblings', 'idle_smt_cpu', 'cpuperf'):
            self.assertIn('I3.' + profile + '_ir (historical CFG/SSA analysis)',
                          result['analyzer_invocations'])
        for ob in smt.PROFILES:
            rows=[r for r in result['scopes'] if (r['root'],r['rule'],r['obligation']) ==
                  (smt.ROOT,smt.RULE,ob)]
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]['status'],'analyzed_historical')
        self.assertTrue(all(f['verdict']=='unknown' for f in result['scoped_findings']['findings']))
        self.assertFalse(result['family_verdicts_claimed'])


if __name__=='__main__':
    unittest.main()
