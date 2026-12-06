"""Synthetic decoded BTF / instructions, NOT real-kernel experiment evidence."""
from dataclasses import replace
import copy
import builtins
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from checker import context
from checker.checkers import registered, register, _REGISTRY
from checker.context_binary import (
    BtfTypes, ElfProgram, Instruction as Ins, MemberBinding, Relocation as Rel,
    Unsupported, compatible, decode_btf, digest, essential_name, extract_program, resolve_extern,
)
from checker.context_subject import (
    ROOTS, RULE, checker_factory, predict_context, _selected_call,
)
from checker.enforcement import Classification, Mechanism
from checker.runner import ROOT, check, load_data, validate


def fixture_types(member='dispatch', arity=1):
    """Independent type shapes, with kernel/object member offsets different."""
    types = [
        {'id': 1, 'kind': 'INT', 'name': 'u64', 'size': 8, 'bits_offset': 0},
        {'id': 2, 'kind': 'INT', 'name': 'bool', 'size': 1, 'bits_offset': 0},
        {'id': 3, 'kind': 'FUNC_PROTO', 'ret_type_id': 2, 'params': [{'type_id': 1}] * 2},
        {'id': 4, 'kind': 'FUNC_PROTO', 'ret_type_id': 2, 'params': [{'type_id': 1}]},
        {'id': 5, 'kind': 'FUNC', 'name': 'scx_bpf_dsq_move_to_local___v2', 'type_id': 3, 'linkage': 'extern'},
        {'id': 6, 'kind': 'FUNC', 'name': 'scx_bpf_dsq_move_to_local___v1', 'type_id': 4, 'linkage': 'extern'},
        {'id': 7, 'kind': 'FUNC', 'name': 'scx_bpf_consume___old', 'type_id': 4, 'linkage': 'extern'},
        {'id': 8, 'kind': 'STRUCT', 'name': 'task_struct', 'members': []},
        {'id': 9, 'kind': 'PTR', 'type_id': 8},
        {'id': 10, 'kind': 'INT', 'name': 's32', 'size': 4, 'bits_offset': 0},
        {'id': 11, 'kind': 'FUNC_PROTO', 'ret_type_id': 0, 'params': [{'type_id': 9}, {'type_id': 1}]},
        {'id': 12, 'kind': 'FUNC_PROTO', 'ret_type_id': 0, 'params': [{'type_id': 10}, {'type_id': 9}]},
        {'id': 13, 'kind': 'PTR', 'type_id': 11},
        {'id': 14, 'kind': 'PTR', 'type_id': 12},
        {'id': 15, 'kind': 'STRUCT', 'name': 'sched_ext_ops', 'members': [
            {'name': 'enqueue', 'type_id': 13, 'bits_offset': 64},
            {'name': 'dispatch', 'type_id': 14, 'bits_offset': 192}]},
        {'id': 16, 'kind': 'VAR', 'name': 't_ops', 'type_id': 15},
        {'id': 17, 'kind': 'DATASEC', 'name': '.struct_ops.link', 'vars': [
            {'type_id': 16, 'offset': 0, 'size': 64}]},
    ]
    local = BtfTypes(types)
    kt = copy.deepcopy(types[:4] + types[7:14])
    kt.extend([
        {'id': 80, 'kind': 'STRUCT', 'name': 'sched_ext_ops', 'members': [
            {'name': 'dispatch', 'type_id': 14, 'bits_offset': 768},
            {'name': 'enqueue', 'type_id': 13, 'bits_offset': 512}]},
        {'id': 90, 'kind': 'FUNC', 'name': ROOTS[0], 'type_id': 4 if arity == 1 else 3},
        {'id': 91, 'kind': 'FUNC', 'name': ROOTS[1], 'type_id': 3},
    ])
    return local, BtfTypes(kt)


def fixture_program(member='dispatch'):
    # Same explicit weak-choice pattern as the D3 macro. Values and targets
    # are tested against independent expected libbpf semantics, not logs.
    raw = [
        (0x18, 1, 0, 0, 0), (0, 0, 0, 0, 0), (0x15, 1, 0, 4, 0),
        (0xb7, 1, 0, 0, 0), (0xb7, 2, 0, 0, 0), (0x85, 0, 1, 0, -1),
        (0x05, 0, 0, 8, 0), (0x18, 1, 0, 0, 0), (0, 0, 0, 0, 0),
        (0x15, 1, 0, 3, 0), (0xb7, 1, 0, 0, 0), (0x85, 0, 1, 0, -1),
        (0x05, 0, 0, 2, 0), (0xb7, 1, 0, 0, 0), (0x85, 0, 1, 0, -1), (0x95, 0, 0, 0, 0)]
    names = ('scx_bpf_dsq_move_to_local___v2', 'scx_bpf_dsq_move_to_local___v1', 'scx_bpf_consume___old')
    relocs = tuple(Rel(off, typ, names[idx], True, True) for off, typ, idx in
                   [(0, 1, 0), (40, 10, 0), (56, 1, 1), (88, 10, 1), (112, 10, 2)])
    return ElfProgram('a' * 64, 'c' * 64, 'test_program', 'struct_ops/test_program', 0,
                      tuple(Ins(*x) for x in raw), relocs,
                      (MemberBinding('t_ops', 'sched_ext_ops', member, 24 if member == 'dispatch' else 8,
                                     '.struct_ops.link', 0, 64),), ())


class ContextSubjectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_data(ROOT / 'catalog/invariants/I1.yaml')

    def predict(self, member='dispatch', *, local=None, kernel=None, program=None, catalog=None, **kwargs):
        ll, kk = fixture_types(member)
        return predict_context(program or fixture_program(member), catalog or self.catalog, ROOTS[0],
            object_btf=local or ll, kernel_btf=kernel or kk, kernel_btf_sha256='b' * 64, **kwargs)

    def test_fixture_dispatch_model_allowed_without_real_assurance(self):
        result = self.predict()
        self.assertEqual(result.model_permission, context.Permission.ALLOWED)
        self.assertEqual(result.permission, context.Permission.UNKNOWN)
        self.assertEqual(result.classification, Classification.UNKNOWN)
        self.assertEqual(result.build_origin, 'unassociated')

    def test_fixture_enqueue_model_denied(self):
        result = self.predict('enqueue')
        self.assertEqual(result.model_permission, context.Permission.DENIED)
        self.assertEqual(result.subject.caller.member, 'enqueue')
        self.assertEqual(result.subject.target.name, ROOTS[0])
        self.assertEqual(result.subject.call.byte_offset, 88)

    def test_weak_v2_spelling_does_not_select_v2_kernel_symbol(self):
        result = self.predict()
        self.assertEqual([(r.extern, r.status) for r in result.resolutions], [
            ('scx_bpf_dsq_move_to_local___v1', 'resolved'),
            ('scx_bpf_dsq_move_to_local___v2', 'weak_unset')])
        self.assertEqual(result.subject.target.btf_id, 90)  # synthetic fixture ID only

    def test_last_flavor_and_nonseparator_rules(self):
        self.assertEqual(essential_name('foo___v2___compat'), 'foo___v2')
        self.assertEqual(essential_name('foo___v2'), 'foo')
        for name in ('foo____v2', '___foo', 'foo___'):
            self.assertEqual(essential_name(name), name)

    def test_supported_two_arg_target_changes_the_selected_extern(self):
        ll, kk = fixture_types(arity=2)
        result = self.predict(local=ll, kernel=kk)
        self.assertEqual(result.subject.call.extern, 'scx_bpf_dsq_move_to_local___v2')
        self.assertEqual(result.subject.call.byte_offset, 40)
        self.assertEqual(result.subject.target.name, ROOTS[0])

    def test_actual_versioned_target_needs_correct_last_flavor(self):
        ll, kk = fixture_types()
        name = ROOTS[1] + '___compat'
        ll.types[5]['name'] = name
        p = fixture_program()
        p = replace(p, relocations=tuple(replace(r, symbol=name) if r.symbol.endswith('___v2') else r for r in p.relocations))
        result = predict_context(p, self.catalog, ROOTS[1], object_btf=ll, kernel_btf=kk, kernel_btf_sha256='b' * 64)
        self.assertEqual(result.model_permission, context.Permission.ALLOWED)
        self.assertEqual(result.subject.target.name, ROOTS[1])

    def test_requested_target_contradiction_is_an_error(self):
        ll, kk = fixture_types()
        with self.assertRaisesRegex(ValueError, 'contradicts'):
            predict_context(fixture_program(), self.catalog, ROOTS[1], object_btf=ll, kernel_btf=kk, kernel_btf_sha256='b' * 64)

    def test_no_kernel_btf_gives_explicit_missing_evidence(self):
        result = predict_context(fixture_program(), self.catalog, ROOTS[0])
        self.assertIsNone(result.subject)
        self.assertIn('same_build_kernel_btf_missing', result.gaps)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)
        self.assertEqual(result.to_dict()['rule'], RULE)
        self.assertEqual(result.to_dict()['family'], 'I1')
        self.assertEqual(len(result.catalog_sha256), 64)

    def test_missing_kernel_target_cannot_be_called_denied(self):
        ll, kk = fixture_types()
        del kk.types[90]
        result = self.predict(local=ll, kernel=kk)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)
        self.assertTrue(any('unresolved' in x for x in result.gaps))

    def test_wrong_proto_both_alternatives_remain_unknown(self):
        ll, kk = fixture_types()
        kk.types[4]['params'] = []
        result = self.predict(local=ll, kernel=kk)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)

    def test_pointer_vs_integer_prototype_mismatch(self):
        ll, kk = fixture_types()
        kk.types[4]['params'] = [{'type_id': 9}]
        self.assertFalse(compatible(ll, 4, kk, 4))

    def test_integer_width_not_mistaken_for_libbpf_mismatch(self):
        ll, kk = fixture_types()
        kk.types[1]['size'] = 4
        self.assertTrue(compatible(ll, 4, kk, 4))

    def test_nonweak_proto_mismatch_is_error(self):
        ll, kk = fixture_types()
        with self.assertRaisesRegex(ValueError, 'prototype mismatch'):
            resolve_extern(Rel(0, 10, ROOTS[1], False, True), ll, kk)

    def test_unsupported_prototype_does_not_mean_weak_absent(self):
        ll, kk = fixture_types()
        ll.types[1]['kind'] = 'FLOAT'
        kk.types[1]['kind'] = 'FLOAT'
        result = self.predict(local=ll, kernel=kk)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)

    def test_kernel_member_index_offset_derived_not_object_offset(self):
        caller = self.predict().subject.caller
        self.assertEqual((caller.struct_btf_id, caller.member_index, caller.kernel_byte_offset), (80, 0, 96))
        self.assertEqual(caller.stage, 'intended_final_verifier_context')

    def test_wrong_member_changes_policy_not_program_name(self):
        self.assertEqual(self.predict('enqueue').model_permission, context.Permission.DENIED)

    def test_dwarf_btf_member_contradiction_error(self):
        p = fixture_program()
        p = replace(p, members=(replace(p.members[0], object_byte_offset=8),))
        with self.assertRaisesRegex(ValueError, 'contradiction'):
            self.predict(program=p)

    def test_ambiguous_attachment_unknown(self):
        p = fixture_program()
        result = self.predict(program=replace(p, members=p.members * 2))
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)

    def test_non_scx_descriptor_unknown(self):
        p = fixture_program()
        p = replace(p, members=(replace(p.members[0], struct_name='other_ops'),))
        self.assertEqual(self.predict(program=p).model_permission, context.Permission.UNKNOWN)

    def test_missing_kernel_member_unknown(self):
        ll, kk = fixture_types()
        kk.types[80]['members'] = kk.types[80]['members'][1:]
        self.assertEqual(self.predict(local=ll, kernel=kk).model_permission, context.Permission.UNKNOWN)

    def test_unknown_comparison_cannot_select_a_weak_alternative(self):
        p = fixture_program()
        ins = list(p.instructions)
        ins[2] = replace(ins[2], dst=3)
        self.assertEqual(self.predict(program=replace(p, instructions=tuple(ins))).model_permission, context.Permission.UNKNOWN)

    def test_nonzero_branch_polarity_uses_the_actual_jump(self):
        p = fixture_program()
        # jneq nonzero ksym, 0 -> call; zero falls through to exit.
        ins = (Ins(0x18, 1, 0, 0, 0), Ins(0, 0, 0, 0, 0), Ins(0x55, 1, 0, 1, 0),
               Ins(0x95, 0, 0, 0, 0), Ins(0x85, 0, 1, 0, -1), Ins(0x95, 0, 0, 0, 0))
        name = 'scx_bpf_dsq_move_to_local___v1'
        rel = (Rel(0, 1, name, True, True), Rel(32, 10, name, True, True))
        result = self.predict(program=replace(p, instructions=ins, relocations=rel))
        self.assertEqual(result.model_permission, context.Permission.ALLOWED)
        self.assertEqual(result.subject.call.byte_offset, 32)

    def test_unknown_callee_is_not_supported(self):
        p = fixture_program()
        rel = list(p.relocations)
        rel[3] = replace(rel[3], type=7)
        self.assertEqual(self.predict(program=replace(p, relocations=tuple(rel))).model_permission, context.Permission.UNKNOWN)

    def test_unsupported_opcode_unknown(self):
        p = fixture_program()
        ins = list(p.instructions)
        ins[10] = Ins(0x07, 1, 0, 0, 1)
        self.assertEqual(self.predict(program=replace(p, instructions=tuple(ins))).model_permission, context.Permission.UNKNOWN)

    def test_missing_call_relocation_unknown(self):
        p = fixture_program()
        p = replace(p, relocations=tuple(r for r in p.relocations if r.byte_offset != 88))
        self.assertEqual(self.predict(program=p).model_permission, context.Permission.UNKNOWN)

    def test_invalid_jump_error(self):
        p = fixture_program()
        ins = list(p.instructions)
        ins[9] = replace(ins[9], offset=100)
        with self.assertRaisesRegex(ValueError, 'outside'):
            self.predict(program=replace(p, instructions=tuple(ins)))

    def test_backward_branch_unknown(self):
        p = fixture_program()
        ins = list(p.instructions)
        ins[12] = replace(ins[12], offset=-1)
        self.assertEqual(self.predict(program=replace(p, instructions=tuple(ins))).model_permission, context.Permission.UNKNOWN)

    def test_work_budget_deterministic_boundary(self):
        for budget in (1, 5):
            result = self.predict(budget=budget)
            self.assertEqual(result.model_permission, context.Permission.UNKNOWN)
            self.assertIn('instruction_work_budget_exhausted', result.gaps)
        self.assertEqual(self.predict(budget=32).model_permission, context.Permission.ALLOWED)

    def test_overlapping_memberships_or_not_cartesian(self):
        enqueue = context.get_context('enqueue', source_version=context.SOURCE_VERSION, source_commit=context.SOURCE_COMMIT)
        self.assertEqual(enqueue.permission_for_groups((context.KfuncGroup.DISPATCH, context.KfuncGroup.ENQUEUE), complete=True), context.Permission.ALLOWED)
        self.assertEqual(enqueue.permission_for_groups((context.KfuncGroup.DISPATCH,), complete=False), context.Permission.UNKNOWN)
        tracing = context.get_context(None, source_version=context.SOURCE_VERSION, program_type=context.ProgramType.TRACING)
        self.assertEqual(tracing.permission_for_groups((context.KfuncGroup.DISPATCH,), complete=True), context.Permission.DENIED)

    def test_mismatched_pin_errors(self):
        for key, value in [('kernel_version', 'v7.2'), ('kernel_commit', '0' * 40)]:
            cat = copy.deepcopy(self.catalog)
            cat[key] = value
            with self.assertRaises(ValueError):
                self.predict(catalog=cat)

    def test_draft_or_illustrative_never_definite(self):
        for illustrative in (False, True):
            cat = copy.deepcopy(self.catalog)
            if illustrative:
                cat['illustrative'] = True
            else:
                next(r for r in cat['invariants'][0]['rules'] if r['id'] == RULE)['status'] = 'draft'
            self.assertEqual(self.predict(catalog=cat).model_permission, context.Permission.UNKNOWN)

    def test_unknown_enums_do_not_convert_to_bool(self):
        with self.assertRaises(TypeError):
            bool(self.predict().permission)

    def test_outcome_files_and_header_labels_not_read(self):
        before = self.predict().to_json()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'outcomes.jsonl'
            path.write_text('{"expect":"ok","pass":true,"observed_target":9876}')
            # Changing unrelated expectations cannot affect these inputs.
            path.write_text('{"expect":"verifier_reject","pass":false}')
            self.assertEqual(before, self.predict().to_json())

    def test_mechanisms_separate_no_fake_access(self):
        result = self.predict()
        self.assertEqual(result.registration_mechanisms, (Mechanism.KFUNC_SET,))
        self.assertEqual(result.filter_mechanisms, (Mechanism.VERIFIER,))
        self.assertNotIn('field', result.subject.__dataclass_fields__)
        self.assertEqual(result.subject.facet, 'requires.contexts')

    def test_catalog_expectation_does_not_determine_source_prediction(self):
        cat = copy.deepcopy(self.catalog)
        rule = next(r for r in cat['invariants'][0]['rules'] if r['id'] == RULE)
        rule['enforcement'] = {'expected': 'none', 'mechanisms': ['none']}
        result = self.predict(catalog=cat)
        self.assertEqual(result.model_permission, context.Permission.ALLOWED)
        self.assertEqual(result.filter_mechanisms, (Mechanism.VERIFIER,))

    def test_serialization_stable_and_findings_unknown(self):
        result = self.predict()
        self.assertEqual(result.to_json(), self.predict().to_json())
        finding = result.to_finding()
        self.assertEqual((finding['verdict'], finding['static_or_runtime'], finding['enforcement']), ('unknown', 'unknown', ['unknown']))
        self.assertEqual(json.loads(finding['evidence'][0]['detail'])['context_prediction']['model_permission'], 'allowed')

    def test_c1_explicit_registration_and_catalog_fingerprint(self):
        graph = {'kernel_version': context.SOURCE_VERSION, 'kernel_commit': context.SOURCE_COMMIT,
                 'generator': 'synthetic-envelope-only', 'illustrative': True,
                 'roots': [ROOTS[0]], 'nodes': {ROOTS[0]: {'kind': 'kfunc', 'callees': []}}}
        baseline = registered()
        try:
            _REGISTRY.clear()
            callback = checker_factory((self.predict(),))
            self.assertEqual(registered(), {})
            register('I1', callback)
            self.assertEqual(len(check(graph, self.catalog)), 1)
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                register('I1', callback)
            changed = copy.deepcopy(self.catalog)
            changed['invariants'][0]['rules'][0]['title'] += ' changed'
            with self.assertRaisesRegex(ValueError, 'changed'):
                callback(graph, changed)
        finally:
            _REGISTRY.clear()
            _REGISTRY.update(baseline)

    def test_c1_keeps_two_program_scopes_without_duplicate_family_rows(self):
        graph = {'kernel_version': context.SOURCE_VERSION, 'kernel_commit': context.SOURCE_COMMIT,
                 'generator': 'synthetic-envelope', 'roots': [ROOTS[0]],
                 'nodes': {ROOTS[0]: {'kind': 'kfunc', 'callees': []}}}
        values = checker_factory((self.predict(), self.predict('enqueue')))(graph, self.catalog)
        self.assertEqual(len(values), 1)
        details = [json.loads(e['detail'])['context_prediction']['model_permission']
                   for e in values[0]['evidence'] if e['detail'].startswith('{')]
        self.assertEqual(sorted(details), ['allowed', 'denied'])
        self.assertEqual(values[0]['static_or_runtime'], 'unknown')

    def test_c1_unknown_subject_still_checks_catalog_fingerprint(self):
        graph = {'kernel_version': context.SOURCE_VERSION, 'kernel_commit': context.SOURCE_COMMIT,
                 'generator': 'synthetic-envelope', 'roots': [ROOTS[0]],
                 'nodes': {ROOTS[0]: {'kind': 'kfunc', 'callees': []}}}
        prediction = predict_context(fixture_program(), self.catalog, ROOTS[0])
        changed = copy.deepcopy(self.catalog)
        changed['invariants'][0]['rules'][0]['title'] += ' changed'
        with self.assertRaisesRegex(ValueError, 'changed'):
            checker_factory((prediction,))(graph, changed)

    def test_decoder_error_is_explicit(self):
        with tempfile.TemporaryDirectory() as td, patch('checker.context_binary.subprocess.run', side_effect=FileNotFoundError('bpftool')):
            path = Path(td) / 'fixture.btf'
            path.write_bytes(b'fixture')
            with self.assertRaises(Unsupported):
                decode_btf(path)

    def test_malformed_elf_and_missing_file_are_errors(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'bad.o'
            with self.assertRaises(OSError):
                extract_program(p, 't_enqueue')
            p.write_bytes(b'not ELF')
            with self.assertRaises(ValueError):
                extract_program(p, 't_enqueue')

    def test_missing_pyelftools_has_an_actionable_error_without_breaking_imports(self):
        original = builtins.__import__
        def without_elftools(name, *args, **kwargs):
            if name.startswith('elftools'):
                raise ModuleNotFoundError('fixture missing optional ELF dependency')
            return original(name, *args, **kwargs)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'object.o'
            path.write_bytes(b'fixture')
            with patch('builtins.__import__', side_effect=without_elftools):
                with self.assertRaisesRegex(Unsupported, 'install checker/requirements.txt'):
                    extract_program(path, 'test_program')

    def test_missing_datasec_cannot_bind_a_member(self):
        ll, kk = fixture_types()
        del ll.types[17]
        result = self.predict(local=ll, kernel=kk)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)

    def test_wrong_program_type_cannot_be_used_as_struct_ops(self):
        p = replace(fixture_program(), section='xdp/test_program', gaps=('program_section_profile_unsupported',))
        self.assertEqual(self.predict(program=p).model_permission, context.Permission.UNKNOWN)

    def test_programmatic_profile_cannot_bypass_extraction_gaps(self):
        p = replace(fixture_program(), section='syscall', gaps=())
        result = self.predict(program=p)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)
        self.assertEqual(result.registration_permission, context.Permission.UNKNOWN)
        self.assertIn('program_section_profile_unsupported', result.gaps)

    def test_unrecognized_callback_not_granted_dispatch_permissions(self):
        ll, kk = fixture_types()
        ll.types[15]['members'][1]['name'] = 'new_callback'
        kk.types[80]['members'][0]['name'] = 'new_callback'
        p = fixture_program()
        p = replace(p, members=(replace(p.members[0], member='new_callback'),))
        result = self.predict(local=ll, kernel=kk, program=p)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)
        self.assertIn('source_context_permission_unresolved', result.gaps)

    def test_ambiguous_btf_target_unknown(self):
        ll, kk = fixture_types()
        kk.types[92] = {**kk.types[90], 'id': 92}
        self.assertEqual(self.predict(local=ll, kernel=kk).model_permission, context.Permission.UNKNOWN)

    def test_nonzero_ksym_address_cannot_be_treated_as_scalar_one(self):
        p = fixture_program()
        ins = list(p.instructions)
        ins[9] = replace(ins[9], immediate=1)
        self.assertEqual(self.predict(program=replace(p, instructions=tuple(ins))).model_permission, context.Permission.UNKNOWN)

    def test_old_consume_fallback_not_promoted_to_current_subject(self):
        ll, kk = fixture_types()
        kk.types[4]['params'] = []  # both current weak externs are incompatible
        kk.types[93] = {'id': 93, 'kind': 'FUNC_PROTO', 'ret_type_id': 2, 'params': [{'type_id': 1}]}
        kk.types[94] = {'id': 94, 'kind': 'FUNC', 'name': 'scx_bpf_consume', 'type_id': 93}
        result = self.predict(local=ll, kernel=kk)
        self.assertEqual(result.model_permission, context.Permission.UNKNOWN)
        self.assertIn('old_consume_fallback_unsupported', result.gaps)

    def test_source_references_have_exact_pin(self):
        refs = self.predict().source_references
        self.assertTrue(refs)
        self.assertTrue(all(r.source_commit == context.SOURCE_COMMIT and r.line <= r.end_line for r in refs))

    def test_decoder_binds_bytes_and_checks_output(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'fake.btf'
            p.write_bytes(b'fixture-not-kernel-BTF')
            proc = subprocess.CompletedProcess([], 0, '{"types":[]}')
            with patch('checker.context_binary.subprocess.run', return_value=proc):
                view = decode_btf(p)
                self.assertEqual(view.source_sha256, digest(p.read_bytes()))
            with patch('checker.context_binary.subprocess.run', return_value=replace_process(proc, 'not-json')):
                with self.assertRaises(ValueError):
                    decode_btf(p)

    def test_duplicate_and_dangling_types_rejected(self):
        with self.assertRaises(ValueError):
            BtfTypes([{'id': 1, 'kind': 'INT'}] * 2)
        with self.assertRaises(ValueError):
            BtfTypes([]).base(1)


def replace_process(proc, stdout):
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout)
