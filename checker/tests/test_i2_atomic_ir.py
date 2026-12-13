"""Adversarial controls for the bounded, conditional v7.1 CAS witness."""
import copy
from dataclasses import replace
import os
from pathlib import Path
import unittest

from checker import i2_atomic_ir as atomic
from checker import execute as execution
from checker.idle_ir import SourceDebug, Unsupported, _reference_inputs
from unittest.mock import patch
from checker.runner import ROOT, load_data


@unittest.skipUnless(os.environ.get('SCXA_I2_IR_BUILD') and os.environ.get('SCXA_I2_SOURCE'),
    'original pinned IR and source not supplied')
class ActualI2AtomicIR(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(os.environ['SCXA_I2_IR_BUILD'])
        cls.source = Path(os.environ['SCXA_I2_SOURCE'])
        cls.catalog = load_data(ROOT/'catalog/invariants/I2.yaml')
        cls.graph = load_data(ROOT/'extractor/out/v7.1.callgraph.json')
        cls.module, cls.di, _, _ = _reference_inputs(cls.build, cls.source, atomic.SOURCES)
        cls.proof = atomic.derive(cls.module, cls.di)

    def mutate(self, function, fragment, replacement, block=None):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        original = module.functions[function]
        body = list(original.instructions)
        matches = [n for n, i in enumerate(body) if fragment in i.text and (block is None or i.block == block)]
        self.assertEqual(len(matches), 1, fragment)
        n = matches[0]
        body[n] = replace(body[n], text=body[n].text.replace(fragment, replacement))
        module.functions[function] = replace(original, instructions=body)
        return module

    def reject(self, module):
        with self.assertRaises((Unsupported, ValueError)):
            atomic.derive(module, SourceDebug(module, None))

    def test_actual_conditional_result_and_provenance(self):
        result = atomic.analyze(self.build, self.source, self.catalog, self.graph).to_dict()
        self.assertEqual(result['status'], 'conditional_established')
        self.assertEqual((self.proof['cfg_blocks'], self.proof['cfg_edges']), (25, 38))
        self.assertEqual(result['event_index'], 5)
        self.assertEqual(result['proof']['replacement_word'], 3)
        self.assertEqual(result['proof']['qseq_relation'], '(%14 & -4) == %6')
        self.assertFalse(result['C5_modeled_path_admitted'])
        self.assertFalse(result['family_verdict_claimed'])
        self.assertIn('producer_consumer_buffer_coherence', result['gaps'])

    def test_wrong_producer_task_or_QSEQ(self):
        for old, new in [('store ptr %p, ptr %arrayidx', 'store ptr %other, ptr %arrayidx'),
                         ('store i64 %and, ptr %.compoundliteral', 'store i64 %13, ptr %.compoundliteral')]:
            with self.subTest(old=old):
                self.reject(self.mutate('scx_dsq_insert_commit', old, new))

    def test_wrong_buffer_index_or_task(self):
        for old, new in [('%buf, i64 0, i64 %indvars.iv, i32 1', '%buf, i64 0, i64 %other, i32 1'),
                         ('ptr %5, i64 0, i32 23, i32 2', 'ptr %other, i64 0, i32 23, i32 2')]:
            with self.subTest(old=old):
                self.reject(self.mutate('flush_dispatch_buf', old, new))

    def test_producer_cursor_and_slot_binding(self):
        for old, new in [('%idxprom = zext i32 %11 to i64', '%idxprom = zext i32 %other to i64'),
                         ('%buf, i64 0, i64 %idxprom', '%buf, i64 0, i64 %other'),
                         ('%inc = add nuw i32 %11, 1', '%inc = add nuw i32 %other, 1'),
                         ('%cmp.not = icmp ult i32 %11, %12',
                          '%cmp.not = icmp ult i32 %other, %12')]:
            with self.subTest(old=old):
                self.reject(self.mutate('scx_dsq_insert_commit', old, new))

    def test_wrong_QSEQ_or_expected_full_word(self):
        for old, new in [('%and2.i = and i64 %14, -4', '%and2.i = and i64 %14, -8'),
                         ('%cmp.not.i = icmp eq i64 %and2.i, %6', '%cmp.not.i = icmp eq i64 %and2.i, %other'),
                         ('i64 %14)', 'i64 %other)')]:
            with self.subTest(old=old):
                self.reject(self.mutate('flush_dispatch_buf', old, new))

    def test_changed_replacement_or_atomic_semantics(self):
        for old, new in [('lock cmpxchgq $3, $1', 'cmpxchgq $3, $1'),
                         ('lock cmpxchgq $3, $1', 'lock cmpxchgq $4, $1'),
                         ('(ptr elementtype(i64) %ops_state.i, i64 3,',
                          '(ptr elementtype(i64) %ops_state.i, i64 4,')]:
            with self.subTest(old=old):
                self.reject(self.mutate('flush_dispatch_buf', old, new))

    def test_failed_CAS_and_reversed_branch(self):
        for old, new in [('br i1 %tobool.i.not.i, label %retry.i.backedge, label %do.body30.i',
                          'br i1 %tobool.i.not.i, label %do.body30.i, label %retry.i.backedge'),
                         ('%tobool.i.not.i = icmp eq i8 %asmresult.i.i, 0',
                          '%tobool.i.not.i = icmp ne i8 %asmresult.i.i, 0')]:
            with self.subTest(old=old):
                self.reject(self.mutate('flush_dispatch_buf', old, new))

    def test_missing_retry_or_QSEQ_guard(self):
        for old, new in [('br label %retry.i,', 'br label %finish_dispatch.exit,'),
                         ('br i1 %cmp.not.i, label %if.end.i, label %finish_dispatch.exit',
                          'br i1 %cmp.not.i, label %finish_dispatch.exit, label %if.end.i')]:
            with self.subTest(old=old):
                self.reject(self.mutate('flush_dispatch_buf', old, new,
                                        'retry.i.backedge' if old == 'br label %retry.i,' else None))

    def test_missing_or_inconsistent_provenance(self):
        bad = copy.deepcopy(self.catalog)
        bad['kernel_commit'] = '0'*40
        self.assertEqual(atomic.analyze(self.build,self.source,bad,self.graph).data['status'],'unknown')
        bad = copy.deepcopy(self.graph)
        bad['nodes']['finish_dispatch']['events'][5]['line'] = 2725
        self.assertEqual(atomic.analyze(self.build,self.source,self.catalog,bad).data['status'],'unknown')
        self.assertEqual(atomic.analyze(self.build/'missing',self.source,self.catalog,self.graph).data['status'],'unknown')
        self.assertEqual(atomic.analyze(self.build,self.source,self.catalog,self.graph,work_budget=1).data['status'],'unknown')

    def test_explicit_I2_dispatch_preserves_scoped_boundary(self):
        with patch('checker.checkers._REGISTRY', {}):
            result = execution.execute(self.graph, [self.catalog], i2_build=self.build, i2_source=self.source)
        self.assertEqual(result['dispatchers'], ['I2'])
        self.assertEqual(len(result['i2_conditional_scopes']), 1)
        self.assertEqual(result['i2_conditional_scopes'][0]['status'], 'conditional_established')
        self.assertEqual(result['analyzer_invocations'], ['I2.atomic_ir (conditional CAS analysis)'])
        rows = [r for r in result['scopes'] if (r['root'],r['rule'],r['obligation']) ==
                (atomic.ROOT,atomic.RULE,atomic.OBLIGATION)]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['status'], 'analyzed_conditional')
        self.assertEqual(rows[0]['applicability'], 'unresolved')
        self.assertFalse(result['family_verdicts_claimed'])
        self.assertEqual(result['scoped_findings']['findings'], [])
        self.assertEqual(result['semantic_inventory'], [dict(root=atomic.ROOT,rule=atomic.RULE,
            obligation=atomic.OBLIGATION,analysis='conditional_atomic_transition',result='established',
            complete_enforcement_classification=False,family_verdict_claimed=False,
            catalog_sha256=result['i2_conditional_scopes'][0]['catalog_sha256'],
            graph_sha256=result['i2_conditional_scopes'][0]['graph_sha256'])])


if __name__ == '__main__':
    unittest.main()
