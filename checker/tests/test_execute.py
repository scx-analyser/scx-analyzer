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

    def test_identity_and_accounting_are_deterministic(self):
        self.assertEqual(execution.merge_catalogs(self.parts),execution.merge_catalogs(list(reversed(self.parts))))
        with patch.object(execution,'_available',return_value=False):
            a=self.run_isolated();b=self.run_isolated()
        self.assertEqual(a,b)
        self.assertEqual(sum(a['accounting'].values()),len(a['scopes']))
        self.assertEqual(len(a['graph_sha256']),64)


if __name__=='__main__':unittest.main()
