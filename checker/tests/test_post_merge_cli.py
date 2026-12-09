"""Post-merge CLI regressions; mocked reports are not semantic evidence."""
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from checker import context_build, context_subject, execute, idle_ir
from checker.context_binary import Unsupported
from checker.runner import ROOT
from checker.tests.test_context_subject import fixture_program


class PostMergeCliTests(unittest.TestCase):
    def test_serialization_failure_does_not_create_an_execution_file(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / 'report.json'
            args = ['--callgraph', str(ROOT/'extractor/out/v7.1.callgraph.json'),
                    '--catalog', str(ROOT/'catalog/invariants/I1.yaml'), '--output', str(output)]
            for bad in ({'value': float('nan')}, {'value': object()}):
                with patch.object(execute, 'execute', return_value=bad), redirect_stderr(io.StringIO()):
                    self.assertEqual(execute.main(args), 2)
                self.assertFalse(output.exists())
            with patch.object(execute, 'execute', return_value={'fixture': 'routing only'}):
                self.assertEqual(execute.main(args), 3)
            previous = output.read_bytes()
            with patch.object(execute, 'execute', side_effect=AssertionError('must reject before analysis')), redirect_stderr(io.StringIO()):
                self.assertEqual(execute.main(args), 2)
            self.assertEqual(output.read_bytes(), previous)

    def test_invalid_schema_is_concise_and_creates_no_idle_or_execution_output(self):
        with tempfile.TemporaryDirectory() as td:
            catalog, output = Path(td)/'bad.json', Path(td)/'result.json'
            catalog.write_text(json.dumps({'kernel_version': 123}), encoding='utf-8')
            for main, args in [(idle_ir.main, ['--build-dir', td, '--source-dir', td]),
                               (execute.main, [])]:
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = main(args + ['--catalog', str(catalog), '--callgraph',
                        str(ROOT/'extractor/out/v7.1.callgraph.json'), '--output', str(output)])
                self.assertEqual(code, 2)
                self.assertIn('$', stderr.getvalue())
                self.assertNotIn('Traceback', stderr.getvalue())
                self.assertNotIn('Failed validating', stderr.getvalue())
                self.assertFalse(output.exists())

    def test_context_schema_error_is_clean_even_with_missing_decoder(self):
        with tempfile.TemporaryDirectory() as td:
            catalog = Path(td)/'bad.json'
            catalog.write_text('{}', encoding='utf-8')
            stderr = io.StringIO()
            with patch.object(context_subject, 'extract_program', return_value=fixture_program()), \
                 patch.object(context_subject, 'decode_btf', side_effect=Unsupported('decoder missing')), \
                 redirect_stderr(stderr):
                code = context_subject.main(['--object', 'unused.o', '--program', 'p',
                    '--root', context_subject.ROOTS[0], '--catalog', str(catalog)])
            self.assertEqual(code, 2)
            self.assertIn('$', stderr.getvalue())
            self.assertNotIn('Traceback', stderr.getvalue())

    def test_authenticated_api_json_uses_utf8_without_changing_admission(self):
        with patch.object(context_build, '_run', return_value='{"name":"évidence"}') as run:
            self.assertEqual(context_build._json_api('fixture')['name'], 'évidence')
        self.assertEqual(run.call_args.kwargs, {'text': True, 'encoding': 'utf-8'})


if __name__ == '__main__':
    unittest.main()
