"""Routing regressions; dummy modules are not semantic proof producers."""
import copy
import unittest
from unittest.mock import patch
from checker import execute as execution
from checker.checkers import registered
from checker.runner import ROOT,load_data


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.graph=load_data(ROOT/'extractor/out/v7.1.callgraph.json')
        self.parts=[load_data(ROOT/f'catalog/invariants/I{i}.yaml') for i in (1,2)]
        self.before=registered()

    def run_isolated(self, **kwargs):
        with patch('checker.checkers._REGISTRY',{}):
            return execution.execute(self.graph,self.parts,**kwargs)

    def test_no_optional_adapter_never_claims_analysis_or_success(self):
        with patch.object(execution,'_available',return_value=False):
            result=self.run_isolated()
        self.assertEqual(result['dispatchers'],['I1','I2'])
        self.assertEqual(result['missing_catalog_families'],['I3'])
        self.assertEqual(result['analyzer_invocations'],[])
        self.assertEqual(result['scoped_findings']['findings'],[])
        self.assertIn('unsupported',result['accounting'])
        self.assertFalse(result['family_verdicts_claimed'])
        self.assertEqual(registered(),self.before)

    def test_duplicate_registry_rejected_before_partial_registration(self):
        with patch('checker.checkers._REGISTRY',{'I1':lambda g,c:[]}):
            with self.assertRaisesRegex(ValueError,'empty registry'):
                execution.execute(self.graph,self.parts)
            self.assertEqual(list(registered()),['I1'])

    def test_duplicate_families_and_wrong_pins_rejected(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):
            execution.merge_catalogs([self.parts[0],self.parts[0]])
        changed=copy.deepcopy(self.parts[0]);changed['kernel_commit']='0'*40
        with self.assertRaisesRegex(ValueError,'pin'):
            execution.merge_catalogs([changed])

    def test_partial_idle_inputs_rejected(self):
        with self.assertRaisesRegex(ValueError,'both idle'):
            self.run_isolated(idle_build='unused')

    def test_partial_I2_inputs_and_missing_catalog_rejected(self):
        with self.assertRaisesRegex(ValueError,'both I2'):
            self.run_isolated(i2_build='unused')
        with patch('checker.checkers._REGISTRY', {}):
            with self.assertRaisesRegex(ValueError,'I2 catalog'):
                execution.execute(self.graph, self.parts[:1],
                                  i2_build='unused', i2_source='unused')

    def test_identity_and_accounting_are_deterministic(self):
        self.assertEqual(execution.merge_catalogs(self.parts),execution.merge_catalogs(list(reversed(self.parts))))
        with patch.object(execution,'_available',return_value=False):
            a=self.run_isolated();b=self.run_isolated()
        self.assertEqual(a,b)
        self.assertEqual(sum(a['accounting'].values()),len(a['scopes']))
        self.assertEqual(len(a['graph_sha256']),64)

    def test_entry_state_context_has_one_null_row_without_execution(self):
        with patch.object(execution,'_available',return_value=False):
            result=self.run_isolated()
        rows=[r for r in result['scopes'] if r['rule']=='I1.dispatch_only.context']
        self.assertEqual(len(rows),len(set(self.graph['roots'])))
        self.assertTrue(all(r['obligation'] is None for r in rows))
        self.assertTrue(all('requires.contexts' in r['facets'] for r in rows))
        self.assertEqual(result['analyzer_invocations'],[])

    def test_wildcard_and_explicit_applicability_for_rule_rows(self):
        rule=next(r for r in self.parts[0]['invariants'][0]['rules'] if r['id']=='I1.dispatch_only.context')
        selected=self.graph['roots'][0]
        for applies,expected in [(['*'],len(self.graph['roots'])),([selected],1)]:
            rule['applies_to']=applies
            with patch.object(execution,'_available',return_value=False):result=self.run_isolated()
            rows=[r for r in result['scopes'] if r['rule']==rule['id']]
            self.assertEqual(sum(r['status']=='unsupported' for r in rows),expected)
            self.assertEqual(sum(r['status']=='not_applicable_to_rule' for r in rows),len(rows)-expected)

    def test_obligations_keep_granularity_and_unresolved_applicability(self):
        with patch.object(execution,'_available',return_value=False):result=self.run_isolated()
        for family in self.parts:
            for f in family['invariants']:
                for rule in f['rules']:
                    rows=[r for r in result['scopes'] if r['rule']==rule['id']]
                    expected={o['id'] for o in rule.get('obligations',[])} or {None}
                    self.assertEqual({r['obligation'] for r in rows},expected)
                    if None not in expected:
                        self.assertTrue(all(r['status']=='applicability_unresolved' for r in rows if r['applicability']=='unresolved'))
        keys=[(r['family'],r['root'],r['rule'],r['obligation']) for r in result['scopes']]
        self.assertEqual(len(keys),len(set(keys)))

    def test_duplicate_rule_accounting_rejected(self):
        self.parts[0]['invariants'][0]['rules'].append(copy.deepcopy(self.parts[0]['invariants'][0]['rules'][0]))
        with self.assertRaises(ValueError):self.run_isolated()

    def test_missing_I2_producer_preserves_reachability_and_ownership_gaps(self):
        with patch.object(execution, '_available', return_value=False):
            result = self.run_isolated()
        rows = [r for r in result['scopes'] if r['family'] == 'I2' and r['status'] == 'applicability_unresolved']
        self.assertTrue(rows)
        for row in rows:
            self.assertIn('root/evaluated_at/access reachability not independently established', row['reason'])
            self.assertIn('C5 event paths, object/ownership/QSEQ bindings unavailable', row['reason'])

    def test_both_historical_profiles_preserve_missing_input_applicability(self):
        self.parts.append(load_data(ROOT/'catalog/invariants/I3.yaml'))
        with patch.object(execution,'_available',return_value=False):
            result=self.run_isolated()
        self.assertEqual(result['dispatchers'],['I1','I2','I3'])
        self.assertEqual(result['analyzer_invocations'],[])
        for rule,ob in [('I3.idle.cpu_arg','test_and_clear'),('I3.cpu_arg.cpuperf_set','cpuperf_target')]:
            rows=[r for r in result['scopes'] if r['rule']==rule and r['obligation']==ob and r['applicability']=='unresolved']
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]['status'],'applicability_unresolved')
            self.assertIn('original IR/source inputs',rows[0]['reason'])


if __name__=='__main__':unittest.main()
