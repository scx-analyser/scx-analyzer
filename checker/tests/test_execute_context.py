"""Local integration proposal. MOCK admission fixtures are not kernel evidence."""
from pathlib import Path
from dataclasses import replace
from contextlib import redirect_stderr
import importlib.util
import io
import tempfile
import unittest
from unittest.mock import patch
from checker import execute as execution
from checker.checkers import registered
from checker.runner import ROOT, load_data
HAS_CONTEXT = all(importlib.util.find_spec(name) is not None for name in
                  ('checker.context_build', 'checker.tests.test_context_build'))
if HAS_CONTEXT:
    from checker import context_build
    from checker.tests import test_context_build as protocol


@unittest.skipUnless(HAS_CONTEXT, 'optional #84 implementation/fixtures not installed')
class ContextRoutingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = protocol.ContextBuildTests()
        self.fixture.setUp()
        self.build = self.fixture.acquire()  # existing MOCK Actions/BTF protocol
        self.graph = load_data(ROOT/'extractor/out/v7.1.callgraph.json')
        self.parts = [load_data(ROOT/'catalog/invariants/I1.yaml')]
        self.request = ((Path('MOCK.bpf.o'), self.fixture.program.name),)

    def run_context(self, *, programs=None, **kwargs):
        def extracted(path, name):
            return programs[name] if programs else self.fixture.program
        with patch('checker.checkers._REGISTRY', {}), \
             patch('checker.context_binary.extract_program', side_effect=extracted), \
             patch('checker.context_binary.decode_btf', return_value=self.fixture.local), \
             patch.object(context_build, 'extract_program', side_effect=extracted), \
             patch.object(context_build, 'decode_btf', return_value=self.fixture.local):
            return execution.execute(self.graph,self.parts,context_programs=self.request,
                                     context_build=self.build,**kwargs)

    def test_existing_i1_dispatcher_preserves_scoped_prediction_and_unknown_finding(self):
        result=self.run_context()
        self.assertEqual(result['dispatchers'],['I1'])
        self.assertEqual(result['context_accounting'],{'analyzed_scoped':1})
        self.assertEqual(result['context_predictions'][0]['permission'],'allowed')
        self.assertEqual(result['context_predictions'][0]['classification'],'static')
        self.assertEqual(result['context_predictions'][0]['program']['name'],self.fixture.program.name)
        self.assertTrue(all(f['verdict']=='unknown' and f['static_or_runtime']=='unknown'
                            for f in result['scoped_findings']['findings']))
        self.assertEqual(sum(x=='I1.context_subject.C1_adapter' for x in result['analyzer_invocations']),1)
        self.assertFalse(result['family_verdicts_claimed'])

    def test_unresolved_selection_is_accounted_without_inventing_root_or_prediction(self):
        with patch('checker.context_subject.select_context_call',return_value=(None,(),('fixture_gap',))):
            result=self.run_context()
        self.assertEqual(result['context_predictions'],[])
        self.assertEqual(result['context_accounting'],{'analyzed_unresolved':1})
        self.assertIsNone(result['context_scopes'][0]['root'])
        self.assertEqual(result['context_build_provenance']['run_id'],123)
        self.assertEqual(result['context_scopes'][0]['section'],self.fixture.program.section)
        self.assertNotIn('I1.context_subject.C1_adapter',result['analyzer_invocations'])

    def test_no_manifest_or_caller_object_can_substitute_for_build_admission(self):
        class Counterfeit(context_build.KernelBuild):
            def __init__(self): pass
        for build in (None,{},object(),Counterfeit()):
            with patch('checker.checkers._REGISTRY',{}):
                with self.assertRaisesRegex(ValueError,'authenticated KernelBuild'):
                    execution.execute(self.graph,self.parts,context_programs=self.request,context_build=build)
                self.assertEqual(registered(),{})

    def test_duplicate_program_subjects_are_rejected(self):
        self.request=self.request*2
        with self.assertRaisesRegex(ValueError,'duplicate context'):
            self.run_context()

    def test_cli_routes_admitted_build_without_loading_prediction_json(self):
        with tempfile.TemporaryDirectory() as td:
            output=Path(td)/'execution.json'
            args=['--callgraph',str(ROOT/'extractor/out/v7.1.callgraph.json'),
                  '--catalog',str(ROOT/'catalog/invariants/I1.yaml'),'--output',str(output),
                  '--context-program','MOCK.bpf.o',self.fixture.program.name,
                  '--context-ci-run','123','--context-ci-artifact','456']
            with patch.object(context_build,'acquire_ci_build',return_value=self.build) as admit, \
                 patch.object(execution,'execute',return_value={'fixture':'CLI routing only'}) as run:
                self.assertEqual(execution.main(args),3)
                admit.assert_called_once_with(123,456)
                self.assertIs(run.call_args.kwargs['context_build'],self.build)
                self.assertEqual(run.call_args.kwargs['context_programs'],self.request)
            original=output.read_bytes()
            with patch.object(context_build,'acquire_ci_build',side_effect=AssertionError('re-admission')), \
                 redirect_stderr(io.StringIO()):
                self.assertEqual(execution.main(args),2)
            self.assertEqual(output.read_bytes(),original)

    def test_context_program_not_in_capture_cannot_be_analyzed(self):
        self.fixture.program=replace(self.fixture.program,object_sha256='0'*64)
        with self.assertRaisesRegex(ValueError,'not present in authenticated'):
            self.run_context()

    def test_outside_rule_subject_does_not_abort_a_distinct_valid_program(self):
        from checker import context_subject
        valid = self.fixture.program
        outside = replace(valid, name='outside', section='struct_ops/outside')
        self.request = ((Path('outside.o'), 'outside'), (Path('valid.o'), valid.name))
        rule = next(r for r in self.parts[0]['invariants'][0]['rules'] if r['id'] == context_subject.RULE)
        rule['applies_to'] = [context_subject.ROOTS[0]]
        select = context_subject.select_context_call
        def choices(program, local, kernel, budget):
            chosen, resolutions, gaps = select(program, local, kernel, budget)
            if program.name == 'outside':
                chosen = (chosen[0], replace(chosen[1], kernel_name=context_subject.ROOTS[1]))
            return chosen, resolutions, gaps
        with patch.object(context_subject, 'select_context_call', side_effect=choices):
            result = self.run_context(programs={'outside': outside, valid.name: valid})
        self.assertEqual(result['context_accounting'], {'analyzed_scoped': 1, 'not_applicable_to_rule': 1})
        self.assertEqual(len(result['context_predictions']), 1)
        row = next(r for r in result['scopes'] if r['rule'] == context_subject.RULE
                   and r['root'] == context_subject.ROOTS[1])
        self.assertEqual(row['status'], 'not_applicable_to_rule')
        self.assertEqual(row['reason'], 'root outside rule applies_to')
        self.assertNotIn('program_subjects_analyzed', row)
        self.assertEqual(len(result['dispatchers']), 1)

    def test_absent_execution_root_is_unresolved_not_an_invented_graph_entry(self):
        from checker.context_subject import ROOTS
        self.graph['roots'].remove(ROOTS[0])
        result = self.run_context()
        self.assertEqual(result['context_predictions'], [])
        self.assertIn('resolved_context_root_absent_from_execution_graph', result['context_scopes'][0]['gaps'])

    def test_unsupported_target_selection_remains_explicit(self):
        from checker.context_binary import Unsupported
        with patch('checker.context_subject.select_context_call', side_effect=Unsupported('unsupported fixture opcode')):
            result = self.run_context()
        self.assertEqual(result['context_predictions'], [])
        self.assertEqual(result['context_scopes'][0]['gaps'], ['unsupported fixture opcode'])
        self.assertEqual(result['context_scopes'][0]['status'], 'analyzed_unresolved')


class ContextDependencyTests(unittest.TestCase):
    def test_missing_optional_dependency_rejects_explicit_request_before_registration(self):
        graph=load_data(ROOT/'extractor/out/v7.1.callgraph.json')
        parts=[load_data(ROOT/'catalog/invariants/I1.yaml')]
        with patch('checker.checkers._REGISTRY',{}), patch.object(execution,'_available',return_value=False):
            with self.assertRaisesRegex(ValueError,'dependency #84'):
                execution.execute(graph,parts,context_programs=((Path('unused'),'p'),),context_build=object())
            self.assertEqual(registered(),{})

    def test_cli_rejects_missing_dependency_and_partial_ids_without_network(self):
        args=['--callgraph','unused.json','--catalog','unused.yaml','--output','unused-output.json',
              '--context-program','unused.o','p']
        with patch.object(execution,'_available',return_value=False), redirect_stderr(io.StringIO()):
            self.assertEqual(execution.main(args),2)
            self.assertEqual(execution.main(args+['--context-ci-run','123','--context-ci-artifact','456']),2)

if __name__=='__main__': unittest.main()
