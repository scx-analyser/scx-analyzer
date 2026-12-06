"""MOCK authenticated producer protocol; never actual CI/kernel evidence."""
import base64
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import Mock
import zipfile

from checker import context, context_build as build
from checker.context_binary import Unsupported, digest
from checker.context_subject import ROOTS, predict_context
from checker.enforcement import Classification
from checker.runner import ROOT, load_data
from checker.tests.test_context_subject import fixture_types, fixture_program


class ContextBuildTests(unittest.TestCase):
    def setUp(self):
        self.local, self.kernel = fixture_types()
        self.raw = b'UNIT FIXTURE, NOT KERNEL BTF'
        self.kernel.source_sha256 = digest(self.raw)
        self.config = b''.join((name + '=y\n').encode() for name in build._REQUIRED_CONFIG)
        self.object = b'UNIT FIXTURE, NOT BPF ELF'
        self.program = replace(fixture_program(), object_sha256=digest(self.object))
        self.local.source_sha256 = self.program.object_sha256
        self.loader = b'UNIT FIXTURE, NOT EXECUTABLE'
        self.meta = {'format': 'scxa-context-build-v1', 'kernel_version': context.SOURCE_VERSION,
            'kernel_commit': context.SOURCE_COMMIT, 'repository_commit': 'e' * 40,
            'btf_sha256': digest(self.raw), 'config_sha256': digest(self.config),
            'program_objects': {'fixture.bpf.o': digest(self.object)}, 'loader_sha256': digest(self.loader)}
        self.meta.update({key: 'f' * 64 for key in ('image_sha256', 'notes_sha256', 'libbpf_sha256')})
        self.run = {'repository': {'full_name': build.REPOSITORY}, 'status': 'completed',
                    'conclusion': 'failure', 'event': 'push', 'head_sha': 'e' * 40, 'head_branch': 'main',
                    'path': '.github/workflows/validation-vm.yml'}
        self.artifact = {'workflow_run': {'id': 123}, 'expired': False, 'name': 'harness-results'}
        self.jobs = {'jobs': [{'steps': [
            {'name': 'Run validation tests through the harness', 'conclusion': 'failure'},
            {'name': 'Collect context kernel evidence', 'conclusion': 'success'}]}]}
        self.catalog = load_data(ROOT / 'catalog/invariants/I1.yaml')

    def archive(self, *, duplicate=False):
        data = BytesIO()
        with zipfile.ZipFile(data, 'w') as zf:
            for name, raw in {
                'context-kernel/manifest.json': json.dumps(self.meta).encode(),
                'context-kernel/kernel.btf': self.raw, 'context-kernel/config': self.config,
                'build/fixture.bpf.o': self.object, 'build/loader': self.loader,
                # Irrelevant observation content must never be decoded/used.
                'outcomes.jsonl': b'NOT EVEN VALID JSON', 'logs/fixture.log': b'not allowed / accepted / anything',
            }.items():
                zf.writestr(name, raw)
        return data.getvalue()

    def acquire(self, *, corrupt_download=False, **kwargs):
        raw = self.archive()
        self.artifact['digest'] = 'sha256:' + digest(raw)

        def api(path):
            if '/compare/' in path:
                return {'status': 'identical'}
            if path.endswith('/jobs?per_page=100'):
                return self.jobs
            if path.endswith('/actions/runs/123'):
                return self.run
            if path.endswith('/actions/artifacts/456'):
                return self.artifact
            raise AssertionError('unexpected request: ' + path)

        def source(commit, file):
            if file == '.github/workflows/validation-vm.yml':
                return (ROOT / 'checker/context-ci-workflow.yml').read_bytes()
            return (ROOT / file).read_bytes()

        with patch.object(build, '_json_api', side_effect=api), patch.object(build, '_source_at', side_effect=source), \
                patch.object(build, '_run', return_value=raw + (b'bad' if corrupt_download else b'')), patch.object(build, 'decode_btf', return_value=self.kernel):
            return build.acquire_ci_build(123, 456, **kwargs)

    def test_mock_protocol_complete_dispatch_prediction(self):
        credential = self.acquire()
        with patch.object(build, 'extract_program', return_value=self.program), patch.object(build, 'decode_btf', return_value=self.local):
            result = predict_context(self.program, self.catalog, ROOTS[0], object_btf=self.local,
                kernel_btf=self.kernel, kernel_btf_sha256=digest(self.raw), kernel_build=credential)
        self.assertEqual(result.permission, context.Permission.ALLOWED)
        self.assertEqual(result.classification, Classification.STATIC)
        self.assertEqual(result.to_finding()['static_or_runtime'], 'unknown')

    def test_mock_protocol_complete_enqueue_prediction(self):
        p = fixture_program('enqueue')
        p = replace(p, object_sha256=self.program.object_sha256)
        credential = self.acquire()
        with patch.object(build, 'extract_program', return_value=p), patch.object(build, 'decode_btf', return_value=self.local):
            result = predict_context(p, self.catalog, ROOTS[0], object_btf=self.local,
                kernel_btf=self.kernel, kernel_btf_sha256=digest(self.raw), kernel_build=credential)
        self.assertEqual(result.permission, context.Permission.DENIED)
        self.assertEqual(result.registration_permission, context.Permission.ALLOWED)
        self.assertEqual(result.filter_permission, context.Permission.DENIED)
        self.assertEqual(result.classification, Classification.STATIC)

    def test_whole_run_and_harness_failure_do_not_determine_prediction(self):
        first = self.acquire()
        self.run['conclusion'] = 'success'
        self.jobs['jobs'][0]['steps'][0]['conclusion'] = 'success'
        second = self.acquire()
        self.assertEqual(first.origin, second.origin)
        self.assertEqual(first._objects, second._objects)

    def test_capture_failure_cannot_authenticate(self):
        self.jobs['jobs'][0]['steps'][1]['conclusion'] = 'failure'
        with self.assertRaisesRegex(Unsupported, 'collection'):
            self.acquire()

    def test_expired_or_wrong_artifact_run_rejected(self):
        self.artifact['expired'] = True
        with self.assertRaises(Unsupported):
            self.acquire()

    def test_changed_workflow_rejected(self):
        with patch.object(build, '_json_api', side_effect=[self.run, self.artifact, self.jobs, {'status': 'identical'}]), \
                patch.object(build, '_source_at', return_value=b'unreviewed workflow'):
            with self.assertRaisesRegex(Unsupported, 'workflow'):
                build.acquire_ci_build(123, 456)

    def test_unreviewed_dispatch_branch_cannot_authenticate(self):
        self.run['head_branch'] = 'unreviewed-branch'
        with self.assertRaises(Unsupported):
            self.acquire()

    def test_archive_corruption_rejected(self):
        with self.assertRaisesRegex(ValueError, 'archive digest'):
            self.acquire(corrupt_download=True)

    def test_github_failure_does_not_create_credential(self):
        with patch.object(build, '_json_api', side_effect=OSError('network unavailable')):
            with self.assertRaises(Unsupported):
                build.acquire_ci_build(123, 456)

    def test_missing_required_build_digest_rejected(self):
        del self.meta['image_sha256']
        with self.assertRaisesRegex(ValueError, 'digest missing'):
            self.acquire()

    def test_wrong_full_source_pin_rejected(self):
        self.meta['kernel_commit'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'provenance'):
            self.acquire()

    def test_stale_btf_digest_rejected(self):
        self.meta['btf_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'provenance'):
            self.acquire()

    def test_wrong_config_rejected(self):
        self.config = self.config.replace(b'CONFIG_SCHED_CLASS_EXT=y', b'CONFIG_SCHED_CLASS_EXT=n')
        self.meta['config_sha256'] = digest(self.config)
        with self.assertRaisesRegex(Unsupported, 'support'):
            self.acquire()

    def test_duplicate_config_rejected(self):
        self.config += b'CONFIG_SCHED_CLASS_EXT=y\n'
        self.meta['config_sha256'] = digest(self.config)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.acquire()

    def test_wrong_object_bytes_rejected(self):
        self.meta['program_objects']['fixture.bpf.o'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'object digest'):
            self.acquire()

    def test_object_not_in_bundle_rejected(self):
        credential = self.acquire()
        with self.assertRaisesRegex(ValueError, 'not present'):
            credential.check(replace(self.program, object_sha256='0' * 64), self.local, self.kernel, digest(self.raw))

    def test_forged_member_facts_with_a_matching_digest_rejected(self):
        credential = self.acquire()
        altered = replace(self.program, members=(replace(self.program.members[0], member='enqueue'),))
        with patch.object(build, 'extract_program', return_value=self.program):
            with self.assertRaisesRegex(ValueError, 'ELF extraction'):
                credential.check(altered, self.local, self.kernel, digest(self.raw))

    def test_forged_decoded_types_with_a_matching_source_digest_rejected(self):
        credential = self.acquire()
        alternate, _ = fixture_types()
        alternate.types[1]['size'] = 123
        with patch.object(build, 'extract_program', return_value=self.program), patch.object(build, 'decode_btf', return_value=alternate):
            with self.assertRaisesRegex(ValueError, 'ELF decoding'):
                credential.check(self.program, self.local, self.kernel, digest(self.raw))

    def test_changed_decoded_kernel_rejected(self):
        credential = self.acquire()
        self.kernel.types[1]['size'] = 99
        with self.assertRaisesRegex(ValueError, 'changed'):
            credential.check(self.program, self.local, self.kernel, digest(self.raw))

    def test_object_btf_not_bound_to_object_rejected(self):
        credential = self.acquire()
        self.local.source_sha256 = '0' * 64
        with self.assertRaisesRegex(ValueError, 'bound'):
            credential.check(self.program, self.local, self.kernel, digest(self.raw))

    def test_boolean_or_dict_cannot_supply_assurance(self):
        with self.assertRaises(TypeError):
            build.KernelBuild(self.kernel, digest(self.raw), 'fake', (self.program.object_sha256,))
        with self.assertRaises(TypeError):
            predict_context(self.program, self.catalog, ROOTS[0], kernel_build={'trusted': True})

    def test_custom_decoder_cannot_supply_real_build_evidence(self):
        with self.assertRaisesRegex(ValueError, 'offline-only'):
            build.acquire_ci_build(123, 456, bpftool='fake-decoder')

    def test_collect_does_not_start_vm_if_pin_wrong(self):
        with patch.object(build, '_run', return_value='wrong-pin\n') as run:
            with self.assertRaises(ValueError):
                build.collect(Path('/missing/kernel'), Path('/unused'))
        self.assertEqual(run.call_count, 1)

    def test_collect_matches_built_and_running_btf_notes_before_publishing(self):
        self.collect_fixture(mismatch=False)

    def test_collect_mismatched_guest_btf_does_not_publish(self):
        self.collect_fixture(mismatch=True)

    def collect_fixture(self, mismatch):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ksrc, repo, output = root / 'kernel', root / 'repo', root / 'capture'
            files = {
                ksrc / '.config': self.config, ksrc / 'vmlinux': b'fixture ELF',
                ksrc / 'arch/x86/boot/bzImage': b'fixture image',
                ksrc / 'tools/testing/selftests/sched_ext/build/obj/libbpf/libbpf.a': b'fixture libbpf',
                repo / 'validation/results/build/fixture.bpf.o': self.object,
                repo / 'validation/results/build/loader': self.loader,
            }
            for path, raw in files.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            elf = Mock()
            elf.__class__ = object
            sections = {'.BTF': Mock(), '.notes': Mock()}
            sections['.BTF'].data.return_value = self.raw
            sections['.notes'].data.return_value = b'fixture notes'
            class ElfFixture:
                def __getitem__(self, key):
                    return 'EM_X86_64'
                def get_section_by_name(self, key):
                    return sections[key]
            payload = {'btf': base64.b64encode(b'wrong' if mismatch else self.raw).decode(),
                       'notes': base64.b64encode(b'fixture notes').decode()}
            outputlog = 'boot chatter\nSCXA_CONTEXT_KERNEL ' + json.dumps(payload) + '\n'
            with patch.object(build, 'ROOT', repo), patch.object(build, 'ELFFile', return_value=ElfFixture()), \
                    patch.object(build, '_run', side_effect=[context.SOURCE_COMMIT, outputlog, 'e' * 40]) as run:
                if mismatch:
                    with self.assertRaisesRegex(ValueError, 'do not match'):
                        build.collect(ksrc, output)
                    self.assertFalse(output.exists())
                else:
                    build.collect(ksrc, output)
                    meta = json.loads((output / 'manifest.json').read_text())
                    self.assertEqual(meta['btf_sha256'], digest(self.raw))
                    self.assertEqual((output / 'kernel.btf').read_bytes(), self.raw)
                self.assertTrue(any(call.args[0][0] == 'vng' for call in run.call_args_list))
                self.assertFalse(any(call.args[0][0] in ('make', 'ninja') for call in run.call_args_list))
