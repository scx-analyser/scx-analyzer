"""Optional REAL ELF extraction, not real-kernel predictions.

SCXA_CONTEXT_ARTIFACT selects D's versioned kernel-build ZIP; object hashes
come from that manifest, never a historical hash. SCXA_CONTEXT_OBJECTS retains
the separate historical regression option. No outcome/header/log is opened.
"""
import os
import importlib.util
from pathlib import Path
import tempfile
import unittest

from checker.context_binary import extract_program
from checker.context_subject import ROOTS, predict_context, main
from checker.context import Permission
from checker.runner import ROOT, load_data
from checker.tests.test_context_subject import fixture_types
from checker.context_build import inspect_archive


@unittest.skipUnless(importlib.util.find_spec('elftools') and os.environ.get('SCXA_CONTEXT_OBJECTS'),
                     'historical D3 objects/pyelftools not supplied')
class RealContextObjectsTests(unittest.TestCase):
    def test_enqueue_raw_bindings_and_externs(self):
        self.inspect('case-a.bpf.o', 't_enqueue', 'enqueue', 8, (192, 240, 264),
                     'c6bcdf58e623415a46990528f248aaa6210c7c0480cc5f9a6d047f594e95cdc9')

    def test_dispatch_raw_bindings_and_externs(self):
        self.inspect('case-b.bpf.o', 't_dispatch', 'dispatch', 24, (40, 88, 112),
                     '33a089d833718f808d81279c29c456a0af82322c6c7722c88235c344bbb68151')

    def inspect(self, file, name, callback, member_offset, calls, sha):
        path = Path(os.environ['SCXA_CONTEXT_OBJECTS']) / file
        program = extract_program(path, name)
        self.assertEqual(program.object_sha256, sha)
        self.assertEqual(program.members[0].member, callback)
        self.assertEqual(program.members[0].object_byte_offset, member_offset)
        self.assertEqual(program.gaps, ())
        actual = {r.symbol: r.byte_offset for r in program.relocations if r.type == 10}
        for suffix, offset in zip(('scx_bpf_dsq_move_to_local___v2', 'scx_bpf_dsq_move_to_local___v1',
                                    'scx_bpf_consume___old'), calls):
            self.assertEqual(actual[suffix], offset)
        protos = {p.extern: p for p in program.dwarf_prototypes}
        self.assertEqual(len(protos['scx_bpf_dsq_move_to_local___v2'].parameters), 2)
        self.assertEqual(len(protos['scx_bpf_dsq_move_to_local___v1'].parameters), 1)
        result = predict_context(program, load_data(ROOT / 'catalog/invariants/I1.yaml'), ROOTS[0])
        self.assertEqual(result.permission, Permission.UNKNOWN)
        self.assertIn('same_build_kernel_btf_missing', result.gaps)
        # Separately exercise the REAL bytecode with SYNTHETIC BTF shapes.
        # This is a conditional model regression, NEVER a real prediction.
        ll, kk = fixture_types(callback)
        ll.types[17]['vars'][0]['size'] = program.members[0].map_size
        for ident, extern_name, ret in [
            (100, 'scx_bpf_dsq_insert___v2___compat', 2),
            (102, 'scx_bpf_dsq_insert___v1', 0),
            (104, 'scx_bpf_dispatch___compat', 0),
        ]:
            ll.types[ident] = {'id': ident, 'kind': 'FUNC_PROTO', 'ret_type_id': ret,
                              'params': [{'type_id': t} for t in (9, 1, 1, 1)]}
            ll.types[ident + 1] = {'id': ident + 1, 'kind': 'FUNC', 'type_id': ident,
                                  'name': extern_name, 'linkage': 'extern'}
        kk.types[200] = {'id': 200, 'kind': 'FUNC_PROTO', 'ret_type_id': 2,
                         'params': [{'type_id': t} for t in (9, 1, 1, 1)]}
        kk.types[201] = {'id': 201, 'kind': 'FUNC', 'type_id': 200, 'name': 'scx_bpf_dsq_insert___v2'}
        mixed = predict_context(program, load_data(ROOT / 'catalog/invariants/I1.yaml'), ROOTS[0],
            object_btf=ll, kernel_btf=kk, kernel_btf_sha256='b' * 64)
        self.assertEqual(mixed.model_permission, Permission.ALLOWED if callback == 'dispatch' else Permission.DENIED)
        self.assertEqual(mixed.permission, Permission.UNKNOWN)
        with tempfile.TemporaryDirectory() as td:
            renamed = Path(td) / 'pass-claims-acceptance.bpf.o'
            renamed.write_bytes(path.read_bytes())
            self.assertEqual(program, extract_program(renamed, name))
            # The decoder is intentionally unavailable: only the independently
            # supported ELF/DWARF steps run here. Exit 3 is honest, not success.
            code = main(['--object', str(path), '--program', name, '--root', ROOTS[0],
                         '--bpftool', 'nonexistent-context-bpftool', '--output', str(Path(td) / 'report.json')])
            self.assertEqual(code, 3)


@unittest.skipUnless(importlib.util.find_spec('elftools') and os.environ.get('SCXA_CONTEXT_ARTIFACT'),
                     'D kernel-build artifact/pyelftools not supplied')
class CapturedContextObjectsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = inspect_archive(Path(os.environ['SCXA_CONTEXT_ARTIFACT']).read_bytes())

    def test_captured_enqueue_elf_is_rederived_from_manifest_bound_bytes(self):
        self.inspect('I1_move_to_local_in_enqueue.bpf.o', 't_enqueue', 'enqueue')

    def test_captured_dispatch_elf_is_rederived_from_manifest_bound_bytes(self):
        self.inspect('I1_move_to_local_in_dispatch.bpf.o', 't_dispatch', 'dispatch')

    def inspect(self, name, program, callback):
        member = 'objects/' + name
        raw = self.bundle.read(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'neutral-program.bpf.o'
            path.write_bytes(raw)
            extracted = extract_program(path, program)
        self.assertEqual(extracted.object_sha256, self.bundle.manifest['files'][member]['sha256'])
        self.assertEqual(extracted.members[0].struct_name, 'sched_ext_ops')
        self.assertEqual(extracted.members[0].member, callback)
        self.assertEqual(extracted.gaps, ())
        self.assertTrue(extracted.relocations)
        self.assertIsNotNone(extracted.object_btf_sha256)
        # Actual ELF data alone supplies neither a resolved BTF ID nor trust.
        result = predict_context(extracted, load_data(ROOT / 'catalog/invariants/I1.yaml'), ROOTS[0])
        self.assertEqual(result.permission, Permission.UNKNOWN)
        self.assertIn('authenticated_kernel_build_association_missing', result.gaps)
