"""MOCK D artifact / Actions protocol, not actual kernel-build credentials."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from checker import context, context_build as build
from checker.context_binary import Unsupported, digest
from checker.context_subject import ROOTS, predict_context
from checker.context_subject import main
from checker.enforcement import Classification
from checker.runner import ROOT, load_data
from checker.tests.test_context_subject import fixture_types, fixture_program


class ContextBuildTests(unittest.TestCase):
    def test_version_evolution_does_not_silently_admit_new_manifest_semantics(self):
        self.meta['format'] = 'scxa-kernel-build-v2'
        with self.assertRaisesRegex(ValueError, 'format'):
            self.acquire()

    def test_replay_sources_extend_the_inventory_without_granting_PR_trust(self):
        self.rebind('tests/fail/context.bpf.c', b'MOCK captured source')
        self.run.update(event='pull_request', head_branch='review-branch')
        self.artifact['workflow_run']['head_branch'] = 'review-branch'
        with self.assertRaisesRegex(ValueError, 'main|event|branch'):
            self.acquire()

    def setUp(self):
        self.local, self.kernel = fixture_types()
        self.raw = b'MOCK BTF, NOT REAL KERNEL EVIDENCE'
        self.kernel.source_sha256 = digest(self.raw)
        self.object = b'MOCK BPF ELF'
        self.program = replace(fixture_program(), object_sha256=digest(self.object))
        self.local.source_sha256 = self.program.object_sha256
        self.payload = {'bzImage': b'MOCK image', 'kernel.btf': self.raw, 'notes': b'MOCK notes',
            'config': ''.join(c + '=y\n' for c in build._REQUIRED_CONFIG).encode(),
            'System.map': b'MOCK symbols', 'loader': b'MOCK loader', 'libbpf.a': b'MOCK library',
            'objects/fixture.bpf.o': self.object}
        self.meta = {'format': 'scxa-kernel-build-v1', 'kernel_version': context.SOURCE_VERSION,
            'kernel_commit': context.SOURCE_COMMIT, 'kernel_release': '7.1.0',
            'repository_commit': 'e' * 40, 'run_id': '123', 'image': 'bzImage',
            'toolchain': {k: 'MOCK TOOL' for k in build._TOOLCHAIN},
            'files': {n: {'sha256': digest(v), 'size': len(v)} for n,v in self.payload.items()}}
        self.meta['toolchain']['libbpf'] = '1.8'
        self.run = {'id': 123, 'repository': {'full_name': build.REPOSITORY, 'id': 1},
            'head_repository': {'full_name': build.REPOSITORY, 'id': 1}, 'status': 'completed',
            'conclusion': 'failure', 'event': 'push', 'head_sha': 'e' * 40, 'head_branch': 'main',
            'path': build.WORKFLOW, 'workflow_id': 55, 'run_attempt': 1,
            'run_started_at': '2026-12-05T00:00:00Z'}
        self.artifact = {'id': 456, 'expired': False, 'name': 'kernel-build',
            'created_at': '2026-12-05T00:01:00Z', 'workflow_run': {'id': 123, 'repository_id': 1,
            'head_repository_id': 1, 'head_sha': 'e' * 40, 'head_branch': 'main'}}
        self.workflow = {'id': 55, 'path': build.WORKFLOW}
        self.ancestry = {'status': 'ahead', 'base_commit': {'sha': 'e' * 40},
                         'merge_base_commit': {'sha': 'e' * 40}}
        self.catalog = load_data(ROOT / 'catalog/invariants/I1.yaml')
        self.sources = []
        self.attempt_override = None

    def rebind(self, name, value):
        self.payload[name] = value
        self.meta['files'][name] = {'sha256': digest(value), 'size': len(value)}

    def archive(self, *, extra=(), manifest=None):
        data = BytesIO()
        with zipfile.ZipFile(data, 'w') as zf:
            zf.writestr('manifest.json', json.dumps(self.meta).encode() if manifest is None else manifest)
            for name, raw in self.payload.items():
                zf.writestr(name, raw)
            for name, raw in extra:
                zf.writestr(name, raw)
        return data.getvalue()

    def api(self, path):
        if '/attempts/' in path:
            return self.run.copy() if self.attempt_override is None else self.attempt_override
        if '/compare/' in path:
            return self.ancestry
        if path.endswith('/git/ref/heads/main'):
            return {'object': {'sha': 'f' * 40}}
        if path.endswith('/actions/workflows/55'):
            return self.workflow
        if path.endswith('/actions/runs/123'):
            return self.run
        if path.endswith('/actions/artifacts/456'):
            return self.artifact
        raise AssertionError('unexpected API call (jobs/outcomes forbidden): ' + path)

    def source(self, commit, file):
        self.assertEqual(commit, 'e' * 40)
        self.sources.append(file)
        self.assertIn(file, ('KERNEL_COMMIT', 'KERNEL_VERSION'))
        return (context.SOURCE_COMMIT if file == 'KERNEL_COMMIT' else context.SOURCE_VERSION).encode()

    def acquire(self, *, downloaded=None, expected_digest=None, **kwargs):
        raw = self.archive()
        self.artifact.setdefault('size_in_bytes', len(raw))
        self.artifact['digest'] = 'sha256:' + digest(raw) if expected_digest is None else expected_digest
        with patch.object(build, '_json_api', side_effect=self.api), \
                patch.object(build, '_source_at', side_effect=self.source), \
                patch.object(build, '_run', return_value=raw if downloaded is None else downloaded), \
                patch.object(build, 'decode_btf', return_value=self.kernel):
            return build.acquire_ci_build(123, 456, **kwargs)

    def prediction(self, credential, program=None):
        program = program or self.program
        with patch.object(build, 'extract_program', return_value=program), \
                patch.object(build, 'decode_btf', return_value=self.local):
            return predict_context(program, self.catalog, ROOTS[0], object_btf=self.local,
                kernel_btf=self.kernel, kernel_btf_sha256=digest(self.raw), kernel_build=credential)

    def test_mock_dispatch_and_enqueue_permissions_preserved(self):
        credential = self.acquire()
        first = self.prediction(credential)
        second = self.prediction(credential, replace(fixture_program('enqueue'), object_sha256=digest(self.object)))
        self.assertEqual(first.permission, context.Permission.ALLOWED)
        self.assertEqual(second.permission, context.Permission.DENIED)
        self.assertEqual(second.registration_permission, context.Permission.ALLOWED)
        self.assertEqual(second.filter_permission, context.Permission.DENIED)
        self.assertEqual(first.classification, Classification.STATIC)
        self.assertEqual(first.to_finding()['static_or_runtime'], 'unknown')

    def test_build_provenance_does_not_claim_boot_verification(self):
        provenance = self.acquire().provenance
        self.assertEqual(provenance.runtime_kernel_verification, 'not_performed')
        self.assertEqual(provenance.workflow_path, build.WORKFLOW)
        self.assertEqual(provenance.trusted_main_commit, 'f' * 40)
        self.assertEqual(dict(provenance.toolchain)['libbpf'], '1.8')
        self.assertEqual({n for n, _, _ in provenance.file_bindings}, set(self.payload))

    def test_no_workflow_harness_source_or_step_names_are_pinned(self):
        self.acquire()
        self.assertEqual(self.sources, ['KERNEL_COMMIT', 'KERNEL_VERSION'])
        self.assertFalse(hasattr(build, 'collect'))

    def test_harness_outcomes_and_run_conclusion_are_not_inputs(self):
        first = self.prediction(self.acquire()).permission
        self.run['conclusion'] = 'success'
        self.rebind('diagnostics/unreadable.log', b'NOT JSON: accepted denied any result')
        self.assertEqual(first, self.prediction(self.acquire()).permission)

    def test_workflow_dispatch_main_is_accepted(self):
        self.run['event'] = 'workflow_dispatch'
        self.assertIsInstance(self.acquire(), build.KernelBuild)

    def test_offline_artifact_is_never_a_credential(self):
        bundle = build.inspect_archive(self.archive())
        self.assertIsInstance(bundle, build.BuildArtifact)
        with self.assertRaises(TypeError):
            self.prediction(bundle)
        with self.assertRaises(TypeError):
            build.KernelBuild(self.kernel, digest(self.raw), 'fake', ())

    def test_offline_artifact_cli_can_only_emit_conditional_predictions(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            obj, archive, output = root / 'object.o', root / 'build.zip', root / 'prediction.json'
            obj.write_bytes(self.object)
            archive.write_bytes(self.archive())
            with patch('checker.context_subject.extract_program', return_value=self.program), \
                    patch('checker.context_subject.decode_btf', side_effect=[self.local, self.kernel]), \
                    patch.object(build, '_json_api', side_effect=AssertionError('offline mode must not authenticate')):
                code = main(['--object', str(obj), '--program', self.program.name, '--root', ROOTS[0],
                             '--kernel-artifact', str(archive), '--output', str(output)])
            result = json.loads(output.read_text())
            self.assertEqual(code, 3)
            self.assertEqual(result['model_permission'], 'allowed')
            self.assertEqual(result['permission'], 'unknown')
            self.assertEqual(result['untrusted_build_artifact']['authentication'], 'not_authenticated')

    def test_bad_offline_manifest_is_rejected_even_without_decoder(self):
        with tempfile.TemporaryDirectory() as td:
            obj, archive = Path(td) / 'object.o', Path(td) / 'build.zip'
            obj.write_bytes(self.object)
            archive.write_bytes(self.archive(manifest=b'{}'))
            with patch('checker.context_subject.extract_program', return_value=self.program):
                self.assertEqual(main(['--object', str(obj), '--program', self.program.name, '--root', ROOTS[0],
                    '--kernel-artifact', str(archive), '--bpftool', 'missing-bpftool']), 2)

    def test_pr_run_cannot_authenticate_even_if_every_hash_matches(self):
        self.run['event'] = 'pull_request'
        with self.assertRaisesRegex(Unsupported, 'trusted-main'):
            self.acquire()

    def test_other_branches_forks_paths_statuses_and_events_rejected(self):
        changes = [('head_branch', 'feature'), ('path', '.github/workflows/other.yml'),
                   ('status', 'in_progress'), ('event', 'pull_request_target'),
                   ('repository', {'id': 1, 'full_name': 'other/repo'}),
                   ('head_repository', {'full_name': 'fork/repo'}), ('id', 999)]
        for key, value in changes:
            with self.subTest(key=key):
                old = self.run[key]
                self.run[key] = value
                with self.assertRaises(Unsupported):
                    self.acquire()
                self.run[key] = old

    def test_artifact_identity_and_repository_association(self):
        for target, key, value in [(self.artifact, 'id', 999), (self.artifact, 'name', 'harness-results'),
            (self.artifact, 'expired', True), (self.artifact['workflow_run'], 'id', 999),
            (self.artifact['workflow_run'], 'repository_id', 2),
            (self.artifact['workflow_run'], 'head_repository_id', 2),
            (self.artifact['workflow_run'], 'head_sha', '0' * 40),
            (self.artifact['workflow_run'], 'head_branch', 'feature')]:
            with self.subTest(key=key, value=value):
                old = target[key]
                target[key] = value
                with self.assertRaisesRegex(ValueError, 'association'):
                    self.acquire()
                target[key] = old

    def test_workflow_id_path_must_agree_with_run(self):
        self.workflow['path'] = '.github/workflows/other.yml'
        with self.assertRaisesRegex(ValueError, 'workflow identity'):
            self.acquire()

    def test_missing_malformed_workflow_revision_and_attempt_rejected(self):
        for key, value in [('workflow_id', True), ('run_attempt', 0), ('head_sha', 'short')]:
            with self.subTest(key=key):
                old = self.run[key]
                self.run[key] = value
                with self.assertRaises(ValueError):
                    self.acquire()
                self.run[key] = old

    def test_stale_artifact_from_an_earlier_attempt_rejected(self):
        self.run['run_attempt'] = 2
        self.run['run_started_at'] = '2026-12-06T00:00:00Z'
        with self.assertRaisesRegex(Unsupported, 'predates'):
            self.acquire()

    def test_attempt_specific_start_and_identity_are_checked(self):
        self.run['run_attempt'] = 2
        self.attempt_override = dict(self.run, run_started_at='2026-12-06T00:00:00Z')
        with self.assertRaisesRegex(Unsupported, 'predates'):
            self.acquire()
        self.attempt_override['run_attempt'] = 1
        with self.assertRaisesRegex(ValueError, 'attempt identity'):
            self.acquire()

    def test_oversized_artifact_metadata_rejected_before_download(self):
        self.artifact['size_in_bytes'] = build._MAX_TOTAL + 1
        with self.assertRaisesRegex(Unsupported, 'exceeds'):
            self.acquire()

    def test_missing_or_naive_timestamp_rejected(self):
        for value in (None, '2026-12-05T00:01:00'):
            self.artifact['created_at'] = value
            with self.assertRaises(ValueError):
                self.acquire()

    def test_main_ancestry_must_be_established_not_asserted_by_status_alone(self):
        for field, value in [('status', 'diverged'), ('base_commit', {'sha': 'a' * 40}),
                             ('merge_base_commit', {'sha': 'a' * 40})]:
            with self.subTest(field=field):
                old = self.ancestry[field]
                self.ancestry[field] = value
                with self.assertRaisesRegex(Unsupported, 'ancestry'):
                    self.acquire()
                self.ancestry[field] = old

    def test_repository_pin_read_at_exact_commit_must_match(self):
        self.artifact['size_in_bytes'] = len(self.archive())
        with patch.object(build, '_json_api', side_effect=self.api), patch.object(build, '_source_at', return_value=b'wrong'):
            with self.assertRaisesRegex(ValueError, 'repository kernel pin'):
                build.acquire_ci_build(123, 456)

    def test_github_error_never_mints_credential(self):
        with patch.object(build, '_json_api', side_effect=OSError('offline')):
            with self.assertRaises(Unsupported):
                build.acquire_ci_build(123, 456)

    def test_archive_api_digest_required_and_checked(self):
        for value in (None, '', 'sha256:' + '0' * 64):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'archive digest'):
                self.acquire(expected_digest=value if value is not None else 'missing')
        with self.assertRaisesRegex(ValueError, 'archive digest'):
            self.acquire(downloaded=self.archive() + b'changed')

    def test_manifest_identity_and_pin_mismatch_rejected(self):
        for key, value in [('repository_commit', 'a' * 40), ('run_id', '124'),
                           ('kernel_commit', 'a' * 40), ('kernel_version', 'v7.0')]:
            with self.subTest(key=key):
                old = self.meta[key]
                self.meta[key] = value
                with self.assertRaises(ValueError):
                    self.acquire()
                self.meta[key] = old

    def test_manifest_format_fields_run_id_and_image_profile_fail_closed(self):
        for key, value in [('format', 'scxa-kernel-build-v2'), ('run_id', 123),
                           ('run_id', '00123'), ('kernel_release', '6.12.0'), ('image', 'Image')]:
            with self.subTest(key=key, value=value):
                old = self.meta[key]
                self.meta[key] = value
                with self.assertRaises(ValueError):
                    build.inspect_archive(self.archive())
                self.meta[key] = old
        self.meta['trusted'] = True
        with self.assertRaises(ValueError):
            build.inspect_archive(self.archive())

    def test_every_required_file_digest_and_size_is_checked(self):
        for name in self.payload:
            with self.subTest(name=name):
                record = self.meta['files'][name]
                old = record.copy()
                record['sha256'] = '0' * 64
                with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                    build.inspect_archive(self.archive())
                record.update(old)
                record['size'] += 1
                with self.assertRaisesRegex(ValueError, 'size mismatch'):
                    build.inspect_archive(self.archive())
                record.update(old)

    def test_required_members_cannot_be_omitted(self):
        for name in list(self.payload):
            with self.subTest(name=name):
                raw, record = self.payload.pop(name), self.meta['files'].pop(name)
                with self.assertRaisesRegex(ValueError, 'required build files'):
                    build.inspect_archive(self.archive())
                self.payload[name], self.meta['files'][name] = raw, record

    def test_inventory_duplicate_members_and_paths_rejected(self):
        for extras in ((('unlisted', b'x'),), (('kernel.btf', b'x'),), (('../escape', b'x'),), (('a\\b', b'x'),)):
            with self.subTest(extras=extras), self.assertRaises(ValueError):
                build.inspect_archive(self.archive(extra=extras))

    def test_symlink_member_rejected_without_extracting(self):
        data = BytesIO(self.archive())
        with zipfile.ZipFile(data, 'a') as zf:
            info = zipfile.ZipInfo('link')
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, 'config')
        with self.assertRaisesRegex(Unsupported, 'member type'):
            build.inspect_archive(data.getvalue())

    def test_duplicate_manifest_keys_and_bad_json_are_errors(self):
        for raw in (b'{', b'{"format":"x","format":"y"}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                build.inspect_archive(self.archive(manifest=raw))
        with self.assertRaises(ValueError):
            build.inspect_archive(b'not a ZIP')

    def test_boolean_zero_malformed_digests_and_missing_records_rejected(self):
        record = self.meta['files']['loader']
        for key, value in [('size', True), ('size', 0), ('sha256', 'abc')]:
            with self.subTest(key=key, value=value):
                old = record[key]
                record[key] = value
                with self.assertRaises(ValueError):
                    build.inspect_archive(self.archive())
                record[key] = old

    def test_configuration_and_duplicate_entries_fail_even_with_valid_hashes(self):
        name = 'config'
        original = self.payload[name]
        for raw in (original.replace(b'CONFIG_SCHED_CLASS_EXT=y', b'CONFIG_SCHED_CLASS_EXT=n'),
                    original + b'CONFIG_BPF_JIT=y\n', original + b'# CONFIG_BPF_JIT is not set\n'):
            self.rebind(name, raw)
            with self.assertRaises(ValueError):
                build.inspect_archive(self.archive())
        self.rebind(name, original)

    def test_malformed_nested_api_metadata_fails_explicitly(self):
        self.run['repository'] = None
        with self.assertRaisesRegex(ValueError, 'malformed CI'):
            self.acquire()

    def test_head_repository_numeric_identity_must_match(self):
        self.run['head_repository']['id'] = 2
        with self.assertRaisesRegex(ValueError, 'head repository'):
            self.acquire()

    def test_toolchain_and_libbpf_semantics_cannot_be_missing_or_replaced(self):
        for key, value in [('libbpf', '1.7'), ('clang', 'unknown'), ('pahole', ''), ('objcopy', 1)]:
            with self.subTest(key=key):
                old = self.meta['toolchain'][key]
                self.meta['toolchain'][key] = value
                with self.assertRaises(ValueError):
                    build.inspect_archive(self.archive())
                self.meta['toolchain'][key] = old

    def test_size_boundaries_reject_without_large_allocation(self):
        with patch.object(build, '_MAX_MEMBER', 4), self.assertRaises(Unsupported):
            build.inspect_archive(self.archive())

    def test_forged_elf_facts_and_object_not_in_bundle_rejected(self):
        credential = self.acquire()
        with self.assertRaisesRegex(ValueError, 'not present'):
            credential.check(replace(self.program, object_sha256='0' * 64), self.local, self.kernel, digest(self.raw))
        altered = replace(self.program, members=(replace(self.program.members[0], member='enqueue'),))
        with patch.object(build, 'extract_program', return_value=self.program), self.assertRaisesRegex(ValueError, 'ELF extraction'):
            credential.check(altered, self.local, self.kernel, digest(self.raw))

    def test_object_btf_is_rederived_from_authenticated_elf(self):
        credential = self.acquire()
        alternate, _ = fixture_types()
        alternate.types[1]['size'] = 123
        with patch.object(build, 'extract_program', return_value=self.program), \
                patch.object(build, 'decode_btf', return_value=alternate), self.assertRaisesRegex(ValueError, 'ELF decoding'):
            credential.check(self.program, self.local, self.kernel, digest(self.raw))

    def test_changed_kernel_or_unbound_object_btf_rejected(self):
        credential = self.acquire()
        self.local.source_sha256 = '0' * 64
        with self.assertRaisesRegex(ValueError, 'bound'):
            credential.check(self.program, self.local, self.kernel, digest(self.raw))
        self.kernel.types[1]['size'] = 123
        with self.assertRaisesRegex(ValueError, 'changed'):
            credential.check(self.program, self.local, self.kernel, digest(self.raw))

    def test_invalid_ids_and_custom_decoder_cannot_authenticate(self):
        for run, artifact in ((True, 456), (123, 0), ('123', 456)):
            with self.assertRaises(ValueError):
                build.acquire_ci_build(run, artifact)
        with self.assertRaisesRegex(ValueError, 'offline-only'):
            build.acquire_ci_build(123, 456, bpftool='fake')


if __name__ == '__main__':
    unittest.main()
