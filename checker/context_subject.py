"""One I1 context facet. No AccessSite, memory proof or import-time plugin.

Binary-derived policy predictions and independently authenticated real-build
predictions are separate. Fixture/offline results never gain ANALYSIS assurance.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import yaml
import jsonschema

from . import context
from .context_binary import (
    BtfTypes, ElfProgram, ExternResolution, Unsupported, compatible, decode_btf,
    digest, extract_program, resolve_extern,
)
from .enforcement import Classification, Mechanism, graph_digest
from .context_build import BuildProvenance
from .runner import load_data, validate

RULE = 'I1.dispatch_only.context'
FACET = 'requires.contexts'
ROOTS = ('scx_bpf_dsq_move_to_local', 'scx_bpf_dsq_move_to_local___v2')
# Complete memberships for THESE TWO built-in functions only, independently
# inspected at the C2 source pin: ext.c:8696-8709, 9860-9917, 9936-9939.
MEMBERSHIPS = {name: (context.KfuncGroup.DISPATCH,) for name in ROOTS}
SOURCE_REFERENCES = tuple(context.SourceReference(file, symbol, line, end) for file, symbol, line, end in (
    ('kernel/sched/ext.c', 'scx_kfunc_ids_dispatch', 8696, 8709),
    ('kernel/sched/ext.c', 'scx_kf_allow_flags', 9828, 9850),
    ('kernel/sched/ext.c', 'scx_kfunc_context_filter', 9860, 9917),
    ('kernel/sched/ext.c', 'scx_init', 9936, 9939),
    ('tools/lib/bpf/libbpf.c', 'bpf_core_essential_name_len', 5720, 5742),
    ('tools/lib/bpf/libbpf.c', 'bpf_object__resolve_ksym_func_btf_id', 8677, 8748),
    ('tools/lib/bpf/relo_core.c', '__bpf_core_types_are_compat', 145, 223),
    ('kernel/bpf/verifier.c', 'check_struct_ops_btf_id', 18974, 19042),
))


@dataclass(frozen=True)
class ProgramCall:
    object_sha256: str
    program: str
    section: str
    byte_offset: int
    extern: str
    relocation_type: int
    section_byte_offset: int


@dataclass(frozen=True)
class KernelTarget:
    name: str
    btf_id: int
    prototype_id: int
    btf_sha256: str


@dataclass(frozen=True)
class CallerContext:
    program_type: context.ProgramType
    struct_name: str
    struct_btf_id: int
    member: str
    member_index: int
    kernel_byte_offset: int
    sleepable: bool
    stage: str = 'intended_final_verifier_context'


@dataclass(frozen=True)
class ContextSubject:
    root: str
    rule: str
    facet: str
    call: ProgramCall
    target: KernelTarget
    caller: CallerContext
    kernel_version: str
    kernel_commit: str
    catalog_sha256: str
    build_provenance: BuildProvenance | None = None
    family: str = 'I1'


@dataclass(frozen=True)
class ContextPrediction:
    requested_root: str
    program: ElfProgram
    catalog_sha256: str
    subject: ContextSubject | None
    permission: context.Permission
    model_permission: context.Permission
    classification: Classification
    registration_mechanisms: tuple[Mechanism, ...]
    filter_mechanisms: tuple[Mechanism, ...]
    scope: str
    build_origin: str
    gaps: tuple[str, ...]
    resolutions: tuple[ExternResolution, ...]
    source_references: tuple[context.SourceReference, ...] = SOURCE_REFERENCES
    registration_permission: context.Permission = context.Permission.UNKNOWN
    filter_permission: context.Permission = context.Permission.UNKNOWN
    rule: str = RULE
    family: str = 'I1'

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, allow_nan=False) + '\n'

    def to_finding(self):
        # Existing consumers aggregate these flat fields by family. They MUST
        # NOT interpret one context facet as a whole-I1 safety/enforcement claim.
        finding = {
            'kfunc': self.requested_root, 'invariant': 'I1', 'verdict': 'unknown',
            'static_or_runtime': 'unknown', 'enforcement': ['unknown'],
            'explanation': 'Scoped calling-context prediction only; memory protection and whole-I1 enforcement unassessed.',
            'evidence': [{'function': self.requested_root,
                          'detail': json.dumps({'context_prediction': self.to_dict()}, sort_keys=True)}],
        }
        validate('findings', {'kernel_version': context.SOURCE_VERSION, 'findings': [finding]})
        return finding


def _bind_catalog(catalog, root):
    validate('catalog', catalog)
    if (catalog['kernel_version'], catalog.get('kernel_commit')) != (context.SOURCE_VERSION, context.SOURCE_COMMIT):
        raise ValueError('context catalog source version/full commit mismatch')
    matches = [r for family in catalog['invariants'] if family['id'] == 'I1'
               for r in family['rules'] if r['id'] == RULE]
    if (len(matches) != 1 or root not in ROOTS
            or not (root in matches[0]['applies_to'] or '*' in matches[0]['applies_to'])):
        raise ValueError('context rule/root applicability missing or ambiguous')
    rule = matches[0]
    # Do not silently reinterpret a different future catalog contract.
    expected = {'kfunc_sets': ['scx_kfunc_ids_dispatch'], 'callbacks': ['ops.dispatch'],
                'program_types': ['BPF_PROG_TYPE_STRUCT_OPS']}
    if rule.get('role') != 'entry_state' or rule.get('access') != 'none' or rule['requires'].get('contexts') != expected:
        raise ValueError('unsupported context facet contract')
    gaps = []
    if catalog.get('illustrative'):
        gaps.append('illustrative_catalog')
    if rule['status'] != 'source_verified':
        gaps.append('catalog_not_source_verified')
    # Any locks on the entry-state rule are explicitly outside THIS facet.
    return digest(json.dumps(catalog, sort_keys=True, separators=(',', ':')).encode()), gaps


def _caller(program, local, kernel):
    if program.section not in ('struct_ops/' + program.name, 'struct_ops.s/' + program.name):
        raise Unsupported('program_section_profile_unsupported')
    if len(program.members) != 1:
        raise Unsupported('attachment_missing_or_ambiguous')
    binding = program.members[0]
    if binding.struct_name != 'sched_ext_ops':
        raise Unsupported('non_scx_struct_ops')
    var = local.find(binding.map_symbol, 'VAR')
    if var is None:
        raise Unsupported('object_btf_map_variable_missing')
    sec = local.find(binding.map_section, 'DATASEC')
    vars = [v for v in sec.get('vars', []) if v['type_id'] == var['id']] if sec else []
    if (len(vars) != 1 or vars[0]['offset'] != binding.map_byte_offset
            or vars[0]['size'] != binding.map_size):
        raise Unsupported('object_btf_map_datasec_binding_unresolved')
    st = local.base(var['type_id'])
    if st['kind'] != 'STRUCT' or st.get('name') != binding.struct_name:
        raise ValueError('object DWARF/BTF struct contradiction')
    lm = [m for m in st['members'] if m['name'] == binding.member]
    if len(lm) != 1 or lm[0]['bits_offset'] != binding.object_byte_offset * 8:
        raise ValueError('object DWARF/BTF member contradiction')
    ks = kernel.find('sched_ext_ops', 'STRUCT')
    if ks is None:
        raise Unsupported('kernel_scx_descriptor_missing')
    mm = [(i, m) for i, m in enumerate(ks['members']) if m['name'] == binding.member]
    if len(mm) != 1:
        raise Unsupported('kernel_callback_missing_or_ambiguous')
    idx, km = mm[0]
    if (km['bits_offset'] % 8 or km.get('bitfield_size', 0) or lm[0].get('bitfield_size', 0)):
        raise Unsupported('callback_bitfield_unsupported')
    lp, kp = local.base(lm[0]['type_id']), kernel.base(km['type_id'])
    if lp['kind'] != 'PTR' or kp['kind'] != 'PTR':
        raise ValueError('callback member is not a function pointer')
    lf, kf = local.base(lp['type_id']), kernel.base(kp['type_id'])
    if lf['kind'] != 'FUNC_PROTO' or kf['kind'] != 'FUNC_PROTO':
        raise ValueError('callback member has no function prototype')
    if not compatible(local, lf['id'], kernel, kf['id']):
        raise Unsupported('callback_prototype_mismatch')
    return CallerContext(context.ProgramType.STRUCT_OPS, 'sched_ext_ops', ks['id'], binding.member,
                         idx, km['bits_offset'] // 8, program.section.startswith('struct_ops.s/'))


def _selected_call(program, local, kernel, budget):
    """Small instruction interpreter for weak-ksym choices, not kernel CFGs.

    Only forward branches, integer moves, loads and extern calls. No BPF-to-BPF
    calls, maps/aliases, loops or arbitrary ALU. Unknown comparisons fork and
    prevent a definite result. Calls clobber r0-r5 per the BPF ABI.
    """
    if type(budget) is not int or budget < 1:
        raise ValueError('positive integer work budget required')
    relocs = {}
    for reloc in program.relocations:
        if (reloc.byte_offset < 0 or reloc.byte_offset >= len(program.instructions) * 8
                or reloc.byte_offset % 8 or reloc.byte_offset in relocs):
            raise ValueError('unaligned/duplicate instruction relocation')
        if reloc.type not in (1, 10):
            raise Unsupported('instruction_relocation_unsupported')
        ins = program.instructions[reloc.byte_offset // 8]
        if reloc.type == 10 and (ins.opcode != 0x85 or ins.src != 1 or ins.offset != 0 or ins.immediate != -1):
            raise Unsupported('call_relocation_encoding_unsupported')
        if reloc.type == 1 and (ins.opcode != 0x18 or (reloc.undefined and (ins.src != 0 or ins.immediate != 0))):
            raise Unsupported('ldimm_relocation_encoding_unsupported')
        relocs[reloc.byte_offset] = reloc
    resolutions = {}

    def resolve(reloc):
        if reloc.symbol not in resolutions:
            resolutions[reloc.symbol] = resolve_extern(reloc, local, kernel)
        return resolutions[reloc.symbol]

    pending = [(0, (None,) * 11, ())]
    exits, gaps, work = [], set(), 0
    while pending:
        pc, oldregs, calls = pending.pop()
        regs = list(oldregs)
        while True:
            work += 1
            if work > budget:
                raise Unsupported('instruction_work_budget_exhausted')
            if not 0 <= pc < len(program.instructions):
                raise ValueError('instruction jumps outside program')
            ins = program.instructions[pc]
            reloc = relocs.get(pc * 8)
            nextpc = pc + 1
            if ins.opcode == 0x18:
                if pc + 1 >= len(program.instructions) or program.instructions[pc + 1].opcode != 0:
                    raise ValueError('malformed ldimm64 pair')
                tail = program.instructions[pc + 1]
                if reloc and reloc.undefined and tail != type(tail)(0, 0, 0, 0, 0):
                    raise Unsupported('extern_ldimm64_addend_unsupported')
                if reloc and reloc.undefined:
                    result = resolve(reloc)
                    regs[ins.dst] = ('nonzero_ksym' if result.status == 'resolved' else
                                     0 if result.status == 'weak_unset' else None)
                else:
                    regs[ins.dst] = None  # rodata/map addresses are not scalars.
                nextpc += 1
            elif ins.opcode == 0xb7:
                regs[ins.dst] = ins.immediate
            elif ins.opcode == 0xbf:
                regs[ins.dst] = regs[ins.src]
            elif ins.opcode in (0x61, 0x69, 0x71, 0x79):
                regs[ins.dst] = None
            elif ins.opcode in (0x15, 0x55, 0x05):
                target = pc + 1 + ins.offset
                if target <= pc:
                    raise Unsupported('loop_or_backward_branch_unsupported')
                if not 0 <= target < len(program.instructions):
                    raise ValueError('jump target outside program')
                value = regs[ins.dst]
                if value == 'nonzero_ksym' and ins.opcode != 0x05 and ins.immediate != 0:
                    raise Unsupported('ksym_address_comparison_unsupported')
                if ins.opcode == 0x05:
                    nextpc = target
                elif value is None:
                    gaps.add('weak_selection_or_control_flow_unresolved')
                    pending.append((target, tuple(regs), calls))
                elif (value == ins.immediate) == (ins.opcode == 0x15):
                    nextpc = target
            elif ins.opcode == 0x85:
                if not reloc or reloc.type != 10:
                    raise Unsupported('non_extern_call_unsupported')
                result = resolve(reloc)
                if reloc.symbol.startswith(('scx_bpf_dsq_move_to_local', 'scx_bpf_consume')):
                    calls += ((pc * 8, result),)
                if result.status != 'resolved':
                    gaps.add('reachable_extern_unresolved:' + reloc.symbol)
                regs[:6] = [None] * 6
            elif ins.opcode == 0x95:
                exits.append(calls)
                break
            else:
                raise Unsupported(f'instruction_opcode_unsupported:{ins.opcode:02x}')
            pc = nextpc
    if not exits or any(len(c) != 1 for c in exits) or len(set(exits)) != 1:
        gaps.add('selected_call_missing_or_ambiguous')
        chosen = None
    else:
        chosen = exits[0][0]
    return chosen, tuple(sorted(resolutions.values(), key=lambda r: r.extern)), gaps


def select_context_call(program: ElfProgram, object_btf: BtfTypes, kernel_btf: BtfTypes,
                        budget: int = 4096):
    """Resolve the bounded weak-extern choice BEFORE selecting a catalog root.

    Returns (selected (byte offset, resolution) or None, resolutions, gaps).
    This is binary target evidence only, never permission or build admission.
    Unsupported profiles fail closed through Unsupported or explicit gaps.
    """
    return _selected_call(program, object_btf, kernel_btf, budget)


def predict_context(program: ElfProgram, catalog: dict, root: str, *,
                    object_btf: BtfTypes | None = None, kernel_btf: BtfTypes | None = None,
                    kernel_btf_sha256: str | None = None, kernel_build=None,
                    budget: int = 4096) -> ContextPrediction:
    """No trust/completeness flags. Real build credentials come from a producer.

    Decoded BTF alone supports a conditional model result, never authenticates
    a real build. The CI producer is separate from experimental outcomes.
    """
    catalog_hash, gaps = _bind_catalog(catalog, root)
    gaps.extend(program.gaps)
    subject, resolutions = None, ()
    model = context.Permission.UNKNOWN
    if object_btf is None:
        gaps.append('object_btf_not_decoded')
    if kernel_btf is None or kernel_btf_sha256 is None:
        gaps.append('same_build_kernel_btf_missing')
    if object_btf is not None and kernel_btf is not None and kernel_btf_sha256 is not None:
        if len(kernel_btf_sha256) != 64 or any(c not in '0123456789abcdef' for c in kernel_btf_sha256):
            raise ValueError('invalid kernel BTF digest')
        try:
            caller = _caller(program, object_btf, kernel_btf)
            chosen, resolutions, more = select_context_call(program, object_btf, kernel_btf, budget)
            gaps.extend(more)
            if chosen is not None:
                offset, result = chosen
                if result.status == 'resolved':
                    if result.kernel_name == 'scx_bpf_consume':
                        raise Unsupported('old_consume_fallback_unsupported')
                    if result.kernel_name != root:
                        raise ValueError(f'resolved target {result.kernel_name} contradicts requested root {root}')
                    target = KernelTarget(result.kernel_name, result.btf_id, result.prototype_id, kernel_btf_sha256)
                    reloc = next(r for r in program.relocations if r.byte_offset == offset)
                    call = ProgramCall(program.object_sha256, program.name, program.section, offset,
                                       result.extern, reloc.type, program.section_byte_offset)
                    subject = ContextSubject(root, RULE, FACET, call, target, caller,
                                             context.SOURCE_VERSION, context.SOURCE_COMMIT, catalog_hash)
                    execution = context.get_context(caller.member, source_version=context.SOURCE_VERSION,
                        source_commit=context.SOURCE_COMMIT, program_type=caller.program_type,
                        scx_attachment=True)
                    # Internal complete membership table for only the two
                    # pinned targets, NOT a catalog/user completeness claim.
                    if not gaps:
                        model = execution.permission_for_groups(MEMBERSHIPS[root], complete=True)
                        if model == context.Permission.UNKNOWN:
                            gaps.append('source_context_permission_unresolved')
        except Unsupported as exc:
            gaps.append(str(exc))
    permission, classification, origin = context.Permission.UNKNOWN, Classification.UNKNOWN, 'unassociated'
    if kernel_build is None:
        gaps.append('authenticated_kernel_build_association_missing')
    else:
        # This checks a producer credential against exact decoded/input bytes.
        # Passing an arbitrary dict or boolean cannot grant real-build status.
        from .context_build import KernelBuild
        if not isinstance(kernel_build, KernelBuild):
            raise TypeError('checked KernelBuild required')
        kernel_build.check(program, object_btf, kernel_btf, kernel_btf_sha256)
        origin = kernel_build.origin
        if subject is not None:
            from dataclasses import replace
            subject = replace(subject, build_provenance=kernel_build.provenance)
        if not gaps:
            permission = model
            if permission != context.Permission.UNKNOWN:
                classification = Classification.STATIC
    mechanisms = (Mechanism.KFUNC_SET,) if subject is not None else ()
    filters = (Mechanism.VERIFIER,) if subject is not None else ()
    return ContextPrediction(root, program, catalog_hash, subject, permission, model, classification,
                             mechanisms, filters, FACET, origin, tuple(sorted(set(gaps))), resolutions,
                             # _caller admits only the supported STRUCT_OPS
                             # profile, also for programmatically supplied ELF facts.
                             registration_permission=(context.Permission.ALLOWED
                                 if permission != context.Permission.UNKNOWN else context.Permission.UNKNOWN),
                             filter_permission=permission)


def checker_factory(predictions: tuple[ContextPrediction, ...]):
    """C1-compatible callable; caller explicitly registers ONE I1 dispatcher."""
    if not isinstance(predictions, tuple) or not predictions or not all(isinstance(p, ContextPrediction) for p in predictions):
        raise TypeError('nonempty immutable context predictions required')

    def check(graph, catalog):
        validate('callgraph', graph)
        if (graph['kernel_version'], graph.get('kernel_commit')) != (context.SOURCE_VERSION, context.SOURCE_COMMIT):
            raise ValueError('context graph pin mismatch')
        values = {}
        for prediction in sorted(predictions, key=lambda p: (p.requested_root, p.program.object_sha256, p.program.name, p.to_json())):
            chash, _ = _bind_catalog(catalog, prediction.requested_root)
            if prediction.catalog_sha256 != chash:
                raise ValueError('context catalog changed since prediction')
            if (prediction.requested_root not in graph['roots'] or prediction.requested_root not in graph['nodes']
                    or graph['nodes'][prediction.requested_root]['kind'] != 'kfunc'):
                raise ValueError('requested context root absent from C1 graph')
            finding = prediction.to_finding()
            if prediction.requested_root in values:
                values[prediction.requested_root]['evidence'].extend(finding['evidence'])
            else:
                values[prediction.requested_root] = finding
        for root, finding in sorted(values.items()):
            finding['evidence'].append({'function': root, 'detail': 'C1 envelope graph digest: ' + graph_digest(graph)})
        return [finding for _, finding in sorted(values.items())]
    return check


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--object', type=Path, required=True)
    parser.add_argument('--program', required=True)
    parser.add_argument('--root', choices=ROOTS, required=True)
    parser.add_argument('--catalog', type=Path, default=Path(__file__).resolve().parents[1] / 'catalog/invariants/I1.yaml')
    parser.add_argument('--kernel-btf', type=Path, help='offline conditional model only; does not authenticate a build')
    parser.add_argument('--kernel-artifact', type=Path, help='D build ZIP for conditional analysis only; never grants trusted-main status')
    parser.add_argument('--ci-run', type=int)
    parser.add_argument('--ci-artifact', type=int)
    parser.add_argument('--bpftool', default='bpftool', help='offline decoder path only; CI predictions use installed bpftool')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        if ((args.ci_run is None) != (args.ci_artifact is None)
                or sum(v is not None for v in (args.kernel_btf, args.kernel_artifact, args.ci_run)) > 1):
            raise ValueError('use offline BTF, an offline artifact, or both CI run/artifact IDs')
        if args.ci_run is not None and args.bpftool != 'bpftool':
            raise ValueError('custom BTF decoders cannot supply real CI evidence')
        program = extract_program(args.object, args.program)
        local, kernel, build, khash = None, None, None, None
        decoder_gap, offline = None, None
        if args.kernel_artifact:
            from .context_build import inspect_archive
            offline = inspect_archive(args.kernel_artifact.read_bytes())
            if not any(name.startswith('objects/') and name.endswith('.bpf.o')
                       and digest(raw) == program.object_sha256 for name, raw in offline.files):
                raise ValueError('program object not present in offline artifact')
        try:
            local = decode_btf(args.object, bpftool=args.bpftool)
            if args.ci_run is not None:
                from .context_build import acquire_ci_build
                build = acquire_ci_build(args.ci_run, args.ci_artifact, bpftool=args.bpftool)
                kernel, khash = build.btf, build.btf_sha256
            elif args.kernel_btf:
                kernel = decode_btf(args.kernel_btf, bpftool=args.bpftool)
                khash = digest(args.kernel_btf.read_bytes())
            elif offline is not None:
                from tempfile import TemporaryDirectory
                with TemporaryDirectory(prefix='scxa-offline-btf-') as td:
                    btf_path = Path(td) / 'kernel.btf'
                    btf_path.write_bytes(offline.read('kernel.btf'))
                    kernel = decode_btf(btf_path, bpftool=args.bpftool)
                    khash = digest(offline.read('kernel.btf'))
        except Unsupported as exc:
            decoder_gap = str(exc)
        prediction = predict_context(program, load_data(args.catalog), args.root,
            object_btf=local, kernel_btf=kernel, kernel_btf_sha256=khash, kernel_build=build)
        report = prediction.to_dict()
        if offline is not None:
            report['untrusted_build_artifact'] = {
                'format': offline.manifest['format'], 'archive_sha256': offline.archive_sha256,
                'manifest': offline.manifest, 'authentication': 'not_authenticated',
                'runtime_kernel_verification': 'not_performed'}
        if decoder_gap:
            report['gaps'] = sorted(set(report['gaps']) | {decoder_gap})
        text = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n'
        if args.output:
            # Frozen predictions are immutable outputs; never silently replace
            # an earlier result after input/producer changes or a failed run.
            with args.output.open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(text)
        else:
            print(text, end='')
        return 3 if prediction.permission == context.Permission.UNKNOWN else 0
    except jsonschema.ValidationError as exc:
        print(f'context input error: {exc.json_path}: {exc.message}', file=__import__('sys').stderr)
        return 2
    except (ValueError, OSError, KeyError, TypeError, yaml.YAMLError) as exc:
        print(f'context input error: {exc}', file=__import__('sys').stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
