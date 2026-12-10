"""Bounded historical validation proof for ONE physical v7.1 idle-mask atomic.

Reads the received reference IR, not a JSON proof or source-event conditions.
This is deliberately not a general LLVM analyzer or a persistent-state proof.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
import hashlib
import json
from pathlib import Path
import re
import sys

from extractor.scxa_extract.ir import Instruction, call_target, parse_module, ref_id
from extractor.scxa_extract.debuginfo import DebugInfo
from extractor.scxa_extract.fields import FieldResolver
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .runner import ROOT as REPO, load_data, validate

ROOT = 'scx_bpf_test_and_clear_cpu_idle'
RULE = 'I3.idle.cpu_arg'
OBLIGATION = 'test_and_clear'
HELPER = 'scx_idle_test_and_clear_cpu'
FILE = 'kernel/sched/ext_idle.c'
PREDICATES = ('ops_cpu_valid(sch, cpu, NULL)', 'check_builtin_idle_enabled(sch)')
_SEAL = object()
# Exact pinned source policy; these are identities, not producer authentication.
SOURCES = {
    FILE: '6da814d949fc9bb01665503ffed3338a3c2ea5178cea29969543182e801a27a7',
    'kernel/sched/ext.c': 'a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0',
    'include/linux/jump_label.h': 'd32ac8042b2c7bbeffc716d77177e6acb3dbffb8448bc18bd2cc1ea2997288cd',
    'arch/x86/include/asm/jump_label.h': 'b2eb72f2567afb3f683935efadab01d297b9134abbbba4c33f062c93c60da791',
}


class Unsupported(ValueError):
    pass


class Semantics(StrEnum):
    HISTORICAL = 'successful_historical_check'
    PERSISTENT = 'persistent_truth_at_access'

    def __bool__(self):
        raise TypeError('compare predicate semantics explicitly')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def require(condition, reason):
    if not condition:
        raise Unsupported(reason)


@dataclass
class Budget:
    remaining: int = 100000

    def step(self):
        self.remaining -= 1
        require(self.remaining >= 0, 'work_budget_exhausted')


@dataclass(frozen=True)
class CFG:
    entry: str
    edges: tuple[tuple[str, tuple[str, ...]], ...]

    def reaches(self, start, target, budget, excluded=None):
        edges, todo, seen = dict(self.edges), deque([start]), set()
        while todo:
            node = todo.popleft()
            if node in seen:
                continue
            budget.step()
            seen.add(node)
            require(node in edges, 'unresolved_CFG_destination')
            if node == target:
                return True
            todo.extend(s for s in edges[node] if (node, s) != excluded)
        return False


def normalized(function):
    """Accept both main's split records and #86's complete callbr records.

    No extractor global patching or invented successors/debug attachments.
    """
    result = []
    for inst in function.instructions:
        if inst.text.startswith('to label '):
            require(bool(result) and result[-1].opcode == 'callbr'
                    and result[-1].block == inst.block and ' to label ' not in result[-1].text,
                    'orphan_callbr_successor_record')
            previous = result.pop()
            result.append(replace(previous, text=previous.text + ' ' + inst.text, dbg=inst.dbg))
        else:
            result.append(inst)
    return replace(function, instructions=result, defs={i.result: i for i in result if i.result})


def cfg_from(function, budget):
    blocks, closed = {}, set()
    for inst in function.instructions:
        budget.step()
        if inst.block not in blocks:
            require(inst.block not in closed, 'noncontiguous_basic_block')
            if blocks:
                closed.add(next(reversed(blocks)))
            blocks[inst.block] = []
        body = blocks[inst.block]
        require(not body or body[-1].opcode not in ('br', 'callbr', 'ret'), 'instruction_after_terminator')
        body.append(inst)
    require(bool(blocks), 'empty_function')
    edges = []
    for block, body in blocks.items():
        last = body[-1]
        code = last.text.split(', !', 1)[0]
        if last.opcode == 'ret':
            targets = ()
        elif last.opcode == 'br':
            require(re.fullmatch(r'br (?:label %[\w.$-]+|i1 %[\w.$-]+, label %[\w.$-]+, label %[\w.$-]+)', code),
                    'unsupported_branch')
            targets = tuple(re.findall(r'label %([\w.$-]+)', code))
        elif last.opcode == 'callbr':
            # Only this pinned jump-label lowering is supported, not arbitrary asm goto.
            require('asm sideeffect "1:jmp ${2:l}' in code
                    and '"i,i,!i,~{dirflag},~{fpsr},~{flags}"' in code
                    and re.search(r'\(ptr nonnull @(scx_builtin_idle_enabled|scx_builtin_idle_per_node|sched_smt_present), i1 true\)', code),
                    'unsupported_callbr_semantics')
            match = re.search(r' to label %([\w.$-]+) \[label %([\w.$-]+)\]', code)
            require(match is not None, 'unsupported_callbr_successors')
            targets = match.groups()
        else:
            raise Unsupported('unsupported_terminator:' + last.opcode)
        require(all(t in blocks for t in targets), 'unresolved_CFG_destination')
        edges.append((block, targets))
    return CFG(next(iter(blocks)), tuple(edges))


def _path_count(cfg, target, budget):
    edges = dict(cfg.edges)
    prefix = {b for b in edges if cfg.reaches(cfg.entry, b, budget) and cfg.reaches(b, target, budget)}
    degrees = {b: sum(b in edges[a] for a in prefix) for b in prefix}
    ready = sorted(b for b in prefix if degrees[b] == 0)
    counts, visited = {b: int(b == cfg.entry) for b in prefix}, 0
    while ready:
        block = ready.pop(0)
        budget.step()
        visited += 1
        for successor in edges[block]:
            if successor in prefix:
                counts[successor] += counts[block]
                degrees[successor] -= 1
                if degrees[successor] == 0:
                    ready.append(successor)
                    ready.sort()
    require(visited == len(prefix), 'cyclic_access_prefix_unsupported')
    return counts[target], prefix


class SourceDebug(DebugInfo):
    """Relocate only recorded DIFile names; source checksums are checked separately."""
    def file_path(self, ref):
        node = self.m.node(ref)
        if node and node[0] == 'DIFile':
            name = node[1].get('filename', '').replace('\\', '/')
            starts = [name.find(prefix) for prefix in ('kernel/', 'include/', 'arch/') if prefix in name]
            if starts:
                return name[min(starts):]
        return super().file_path(ref)


def _one(items, predicate, label):
    found = [i for i in items if predicate(i)]
    require(len(found) == 1, 'missing_or_ambiguous:' + label)
    return found[0]


def _bindings(module, di, function):
    result = []
    for inst in function.instructions:
        m = re.search(r'@llvm.dbg.value\(metadata (.+?), metadata !(\d+), metadata !DIExpression\(\)\)', inst.text)
        if not m:
            continue
        variable = module.node(int(m[2]))
        if variable and variable[0] == 'DILocalVariable':
            scope = di.scope_subprogram(ref_id(variable[1].get('scope')))
            if scope:
                result.append((scope.name, variable[1].get('name'), m[1], inst.block))
    return result


def derive(module, di, *, work_budget=100000):
    """Recompute machine facts. No assurance credential follows from this API.

    Also used with explicitly synthetic/mutated modules for negative controls.
    """
    require(type(work_budget) is int and work_budget > 0, 'invalid_work_budget')
    require(ROOT in module.functions, 'root_definition_missing')
    fn = normalized(module.functions[ROOT])
    require(fn.args == ['%cpu', '%aux'], 'unsupported_root_arguments')
    budget = Budget(work_budget)
    cfg, insts = cfg_from(fn, budget), fn.instructions
    edges = dict(cfg.edges)
    at = lambda i, symbol, line: any(f.sub.name == symbol and f.line == line
                                   and f.sub.file == (FILE if symbol != 'ops_cpu_valid' else 'kernel/sched/ext.c')
                                   for f in di.frames(i.dbg))
    access = _one(insts, lambda i: at(i, HELPER, 109) and 'lock  btrq' in i.text, 'CPU_atomic')
    require(at(access, ROOT, 1278), 'wrong_access_inline_instance')
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    require(resolver.access(access) == ('rmw', 'scx_idle_cpus.cpu', True), 'atomic_field_identity_unresolved')
    builtin = _one(insts, lambda i: i.opcode == 'callbr' and '@scx_builtin_idle_enabled,' in i.text, 'builtin_check')
    require(at(builtin, 'check_builtin_idle_enabled', 872) and at(builtin, ROOT, 1272), 'builtin_source_binding')
    lo = _one(insts, lambda i: 'icmp sgt i32 %cpu, -1' in i.text, 'CPU_lower_bound')
    nr = _one(insts, lambda i: 'load i32, ptr @nr_cpu_ids,' in i.text, 'CPU_upper_limit')
    hi = _one(insts, lambda i: f'icmp ugt i32 {nr.result}, %cpu,' in i.text, 'CPU_upper_bound')
    bounds = _one(insts, lambda i: f'select i1 {lo.result}, i1 {hi.result}, i1 false' in i.text, 'CPU_bounds_conjunction')
    range_branch = _one(insts, lambda i: i.text.startswith(f'br i1 {bounds.result},'), 'CPU_bounds_branch')
    conv = _one(insts, lambda i: 'zext nneg i32 %cpu to i64' in i.text, 'CPU_bit_index')
    possible = _one(insts, lambda i: 'asm sideeffect " btq' in i.text and '@__cpu_possible_mask,' in i.text, 'CPU_possible_bit')
    require(f'i64 {conv.result})' in possible.text and '={@ccc},*m,Ir,' in possible.text, 'wrong_possible_bit_index')
    zero = _one(insts, lambda i: f'icmp eq i8 {possible.result}, 0' in i.text, 'CPU_possible_test')
    possible_branch = _one(insts, lambda i: i.text.startswith(f'br i1 {zero.result},'), 'CPU_possible_branch')
    require(at(range_branch, ROOT, 1275) and at(possible_branch, ROOT, 1275), 'CPU_check_source_binding')
    require(f'i64 {conv.result},' in access.text, 'checked_CPU_differs_from_access_index')
    bindings = _bindings(module, di, fn)
    sched = _one(insts, lambda i: '@scx_prog_sched(ptr noundef %aux)' in i.text, 'scheduler_definition')
    for scope, name, value in [('check_builtin_idle_enabled', 'sch', 'ptr ' + sched.result),
                              ('ops_cpu_valid', 'sch', 'ptr ' + sched.result),
                              ('ops_cpu_valid', 'cpu', 'i32 %cpu'), ('ops_cpu_valid', 'where', 'ptr null'),
                              (HELPER, 'cpu', 'i32 %cpu')]:
        require(any(b[:3] == (scope, name, value) for b in bindings), 'argument_binding:' + scope + '.' + name)
        require(all(b[2] in (value, 'ptr null', 'ptr undef') for b in bindings if b[:2] == (scope, name)),
                'ambiguous_argument_binding:' + scope + '.' + name)
    mask_values = {b[2] for b in bindings if b[:2] == (HELPER, 'idle_cpus') and b[2] not in ('ptr null', 'ptr undef')}
    require(len(mask_values) == 1, 'ambiguous_idle_mask_binding')
    mask = next(iter(mask_values)).removeprefix('ptr ')
    require(access.text.count('ptr elementtype(i64) ' + mask + ')') == 1
            and 'ptr elementtype(i64) ' + mask + ',' in access.text, 'wrong_atomic_mask_operands')
    require(module.types.get('%struct.scx_idle_cpus') == '{ [1 x %struct.cpumask], [1 x %struct.cpumask] }',
            'unsupported_idle_mask_layout')
    # Resolve the actual pointer slice, including NUMA selection, rather than
    # treating the source variable spelling as an alias proof.
    pending, definitions, globals_seen = [mask], {}, set()
    while pending:
        value = pending.pop()
        if value == '%cpu' or value in definitions:
            continue
        budget.step()
        require(value in fn.defs, 'unresolved_mask_SSA_value:' + value)
        definition = fn.defs[value]
        require(definition.opcode in ('phi', 'load', 'getelementptr', 'sext', 'zext', 'add', 'inttoptr'),
                'unsupported_mask_definition')
        definitions[value] = definition.text
        code = definition.text.split(' = ', 1)[1].split(', !', 1)[0]
        globals_seen.update(re.findall(r'@([\w.$]+)', code))
        pending.extend(v for v in re.findall(r'%[\w.$-]+', code)
                       if not v.startswith('%struct.') and v[1:] not in edges)
    require(globals_seen == {'scx_idle_global_masks', 'scx_idle_node_masks', '__per_cpu_offset', 'numa_node'},
            'unsupported_mask_origins')
    require('%cpu' in ' '.join(definitions.values()) and fn.defs[mask].opcode == 'phi', 'unbound_CPU_mask_selection')
    successes = [(PREDICATES[1], builtin, 0), (PREDICATES[0], range_branch, 0),
                 (PREDICATES[0], possible_branch, 1)]
    require(cfg.reaches(cfg.entry, access.block, budget), 'access_unreachable')
    witnesses = []
    for predicate, branch, success_index in successes:
        successors = edges[branch.block]
        require(len(successors) == 2, 'guard_not_binary')
        success, failure = successors[success_index], successors[1 - success_index]
        require(not cfg.reaches(cfg.entry, access.block, budget, (branch.block, success)), 'guard_bypass:' + predicate)
        require(not cfg.reaches(failure, access.block, budget), 'failure_continues_to_access:' + predicate)
        witnesses.append({'predicate': predicate, 'block': branch.block, 'success': success, 'failure': failure,
                          'instruction': branch.text, 'debug': branch.dbg})
    ret = _one(insts, lambda i: i.opcode == 'ret', 'normal_return')
    returned = re.match(r'ret i1 (%[\w.$-]+),', ret.text)
    require(returned is not None and returned[1] in fn.defs, 'unsupported_return_value')
    result_phi = fn.defs[returned[1]]
    require(result_phi.opcode == 'phi', 'unsupported_return_phi')
    for witness in witnesses:
        failure = witness['failure']
        require(edges[failure] == (result_phi.block,) and f'[ false, %{failure} ]' in result_phi.text,
                'failure_not_proven_false_return')
    count, prefix = _path_count(cfg, access.block, budget)
    corridor = {b for b in edges if cfg.reaches(edges[possible_branch.block][1], b, budget)
                and cfg.reaches(b, access.block, budget)}
    effects = []
    for inst in insts:
        if inst.block not in corridor or (inst.block == access.block and insts.index(inst) >= insts.index(access)):
            continue
        target = call_target(inst)
        if target and target[0] != 'asm':
            require(target[0] == 'direct' and (target[1].startswith('llvm.dbg.') or target[1] == 'llvm.assume'),
                    'opaque_intervening_call')
        if target and target[0] == 'asm' and inst.opcode != 'callbr':
            require('asm sideeffect " bt' in inst.text and '%smt' in inst.text,
                    'unsupported_intervening_asm')
        if inst.opcode == 'store':
            pointer = re.search(r', ptr (%[\w.$]+),', inst.text)
            require(pointer is not None and pointer[1] in fn.defs
                    and 'getelementptr inbounds %struct.scx_idle_cpus' in fn.defs[pointer[1]].text
                    and ', i32 1,' in fn.defs[pointer[1]].text, 'unsupported_intervening_store')
        if (target and not (target[0] == 'direct' and target[1].startswith('llvm.dbg.'))) or inst.opcode == 'store':
            effects.append({'block': inst.block, 'instruction': inst.text})
    # Incomplete external call reachability cannot exclude a foreign same-site
    # obligation. This is more conservative than merely checking inline frames.
    opaque = []
    for inst in insts:
        if inst.block in prefix:
            target = call_target(inst)
            if target and (target[0] == 'indirect' or (target[0] == 'direct' and not target[1].startswith('llvm.'))):
                opaque.append(target[1])
    locations = sorted({(frame.sub.name, frame.sub.file, frame.line)
                        for inst in insts if inst.block in prefix
                        and not (inst.block == access.block and insts.index(inst) >= insts.index(access))
                        for frame in di.frames(inst.dbg)})
    return {'cfg': asdict(cfg), 'basic_blocks': len(edges), 'structural_prefixes': count,
            'access': {'function': HELPER, 'file': FILE, 'line': 109, 'field': 'scx_idle_cpus.cpu',
                       'object': 'idle_cpus', 'kind': 'atomic', 'block': access.block,
                       'instruction_index': insts.index(access), 'instruction': access.text, 'debug': access.dbg},
            'checks': witnesses, 'bindings': bindings, 'mask_SSA': mask, 'mask_definitions': definitions,
            'return': ret.text, 'failure_phi': result_phi.text, 'intervening_effects': effects,
            'reachable_evaluations': locations,
            'opaque_prefix_calls': sorted(set(opaque)), 'work_used': work_budget - budget.remaining}


@dataclass(frozen=True)
class HistoricalResult:
    data: dict
    _seal: object = None

    def to_dict(self):
        return json.loads(json.dumps(self.data, sort_keys=True, allow_nan=False))

    def check(self, catalog, graph):
        require(self._seal is _SEAL, 'result_not_issued_by_IR_producer')
        require(self.data['catalog_sha256'] == fingerprint(catalog), 'catalog_identity_changed')
        require(self.data['graph_sha256'] == fingerprint(graph), 'graph_identity_changed')
        require(self.data['historical_check'] == 'established', 'historical_check_not_established')
        require(fingerprint(self.data) == getattr(self, '_snapshot', None), 'producer_result_modified')


def _issue(data):
    result = HistoricalResult(data, _SEAL)
    object.__setattr__(result, '_snapshot', fingerprint(data))
    return result


def _catalog(catalog, graph, proof, root, rule_id, obligation_id):
    validate('catalog', catalog)
    validate('callgraph', graph)
    require((root, rule_id, obligation_id) == (ROOT, RULE, OBLIGATION), 'unsupported_root_rule_or_obligation')
    require(not catalog.get('illustrative', False) and not graph.get('illustrative', False), 'illustrative_input')
    for document in (catalog, graph):
        require((document['kernel_version'], document.get('kernel_commit')) == (SOURCE_VERSION, SOURCE_COMMIT), 'source_pin_mismatch')
    rule = _one([r for f in catalog['invariants'] for r in f['rules']], lambda r: r['id'] == rule_id, 'catalog_rule')
    require(rule['status'] == 'source_verified' and rule.get('role') == 'protection'
            and root in rule['applies_to'], 'catalog_rule_not_applicable')
    obligation = _one(rule['obligations'], lambda o: o['id'] == obligation_id, 'catalog_obligation')
    access = obligation['access']
    require(access == {'struct': 'scx_idle_cpus', 'fields': ['cpu'], 'op': 'atomic', 'instance': 'idle_cpus'},
            'unsupported_catalog_access')
    require(obligation.get('basis') == 'checked' and 'when' not in obligation, 'unsupported_conditional_obligation')
    require(any(s['function'] == HELPER and s['file'] == FILE and s['line'] == 109
                and s.get('end_line', 109) == 109 for s in obligation['sites']), 'catalog_access_site_mismatch')
    require(set(obligation['requires']) == {'predicates'}, 'unhandled_conjunctive_requirements')
    predicates = obligation['requires']['predicates']
    require(len(predicates) == 2 and {p['expr'] for p in predicates} == set(PREDICATES), 'catalog_predicates_changed')
    for p in predicates:
        expected_line = 1275 if p['expr'] == PREDICATES[0] else 1272
        location = p.get('evaluated_at', {})
        require(location.get('function') == ROOT and location.get('file') == FILE
                and location.get('line') == expected_line and location.get('end_line', expected_line) == expected_line
                and p.get('on_failure') == 'return' and 'captures' not in p, 'unsupported_predicate_semantics')
    require(root in graph['roots'] and graph['nodes'][root]['kind'] == 'kfunc', 'graph_root_missing')
    require(graph['nodes'][root].get('file') == FILE, 'graph_root_file_mismatch')
    helper = graph['nodes'].get(HELPER, {})
    require(helper.get('file') == FILE, 'graph_helper_file_mismatch')
    index, event = _one(list(enumerate(helper.get('events', []))),
        lambda pair: (pair[1].get('line'), pair[1].get('field'), pair[1].get('kind')) == (109, 'scx_idle_cpus.cpu', 'atomic'), 'graph_atomic_event')
    require(event.get('expr') == 'idle_cpus' and event.get('op') == 'test_and_clear_bit', 'graph_atomic_identity_mismatch')
    applicability = []
    for other in rule['obligations']:
        a = other['access']
        if a['struct'] != access['struct'] or 'cpu' not in a['fields'] or a['op'] != 'atomic':
            continue
        if not any(s['function'] == HELPER and s['file'] == FILE and s['line'] <= 109 <= s.get('end_line', s['line']) for s in other['sites']):
            continue
        # Independently recomputed CFG locations establish root -> evaluation
        # -> access reachability. They are not catalog path declarations. An
        # absent location cannot exclude a check hidden in an unexpanded call.
        evaluations = [p.get('evaluated_at') for p in other.get('requires', {}).get('predicates', [])]
        states = []
        for evaluation in evaluations:
            if not isinstance(evaluation, dict) or evaluation.get('end_line', evaluation.get('line')) != evaluation.get('line'):
                states.append('unknown')
            elif (evaluation.get('function'), evaluation.get('file'), evaluation.get('line')) in map(tuple, proof['reachable_evaluations']):
                states.append('applicable')
            else:
                states.append('unknown' if proof['opaque_prefix_calls'] else 'not_applicable')
        decision = ('not_applicable' if 'not_applicable' in states else
                    'applicable' if states and all(s == 'applicable' for s in states) else 'unknown')
        applicability.append({'obligation': other['id'], 'decision': decision,
            'reason': 'actual_CFG_evaluated_at_reachability' if decision == 'applicable' else
            'closed_physical_prefix_has_no_evaluation_or_calls' if decision == 'not_applicable' else
            'evaluated_at_reachability_not_closed; optional_paths_and_inline_ancestry_do_not_exclude'})
    return index, applicability


def analyze(build_dir: Path, source_dir: Path, catalog: dict, graph: dict, *,
            root=ROOT, rule_id=RULE, obligation_id=OBLIGATION,
            semantics=Semantics.HISTORICAL, work_budget=100000) -> HistoricalResult:
    """Validate reference bytes and recompute the bounded proof; no trust flags.

    Build association is published hashes plus the producer's attestation,
    not authenticated source-to-binary reproduction. No runtime experiment.
    """
    if not isinstance(semantics, Semantics):
        raise TypeError('explicit Semantics required')
    data = {'root': root, 'rule': rule_id, 'obligation': obligation_id, 'semantics': semantics.value,
            'catalog_sha256': fingerprint(catalog), 'graph_sha256': fingerprint(graph),
            'historical_check': 'unknown', 'runtime_guard_protection': 'unknown',
            'persistent_truth': 'unknown', 'aggregate_enforcement': 'unknown',
            'policy_agreement': 'https://github.com/scx-analyser/scx-analyzer/issues/35#issuecomment-7464673405',
            'assurance_upgrade': False, 'experimental_execution': False,
            'limitations': ['mutable_static_key_TOCTOU_not_resolved', 'no_whole_family_or_D7_claim',
                            'build_association_is_attested_not_authenticated', 'static_mechanism_alternatives_unresolved'],
            'gaps': []}
    try:
        manifest = (build_dir / 'ir-manifest.txt').read_bytes()
        # Git may apply CRLF to the reference text checkout on Windows. The
        # received original bytes still must match the published Git-blob hash.
        require(sha(manifest) == '6c793049da2ea0cebbdf3c6dabe1b76b7795027036aeccbf31cec2b7d18975f7'
                and manifest == (REPO / 'extractor/out/v7.1.ir-manifest.txt').read_bytes().replace(b'\r\n', b'\n'),
                'reference_manifest_identity_mismatch')
        fields, irs = {}, {}
        for line in manifest.decode().splitlines():
            key, value = line.split(': ', 1)
            if key == 'ir':
                name, identity = value.split()
                require(name not in irs, 'duplicate_IR_record')
                irs[name] = identity
            else:
                require(key not in fields, 'duplicate_manifest_record')
                fields[key] = value
        require((fields['kernel_tag'], fields['kernel_commit']) == (SOURCE_VERSION, SOURCE_COMMIT), 'manifest_pin_mismatch')
        require(set(irs) == {'kernel/sched/build_policy.ll', 'kernel/sched/core.ll'}, 'unsupported_IR_inventory')
        identities = {'.config': fields['config_sha256'], **irs}
        for name, expected in identities.items():
            require(sha((build_dir / name).read_bytes()) == expected, 'input_identity_mismatch:' + name)
        config = (build_dir / '.config').read_text()
        require(all(config.count(k + '=y\n') == 1 for k in ('CONFIG_X86_64', 'CONFIG_SCHED_SMT', 'CONFIG_NUMA',
                    'CONFIG_JUMP_LABEL', 'CONFIG_HAVE_JUMP_LABEL_HACK', 'CONFIG_DEBUG_INFO'))
                    and '\nCONFIG_NR_CPUS=64\n' in config, 'unsupported_configuration')
        source_bytes = {name: (source_dir / name).read_bytes() for name in SOURCES}
        require(all(sha(raw) == SOURCES[name] for name, raw in source_bytes.items()), 'source_policy_identity_mismatch')
        module = parse_module(build_dir / 'kernel/sched/build_policy.ll')
        require(any(fields['clang'] in raw for raw in module.metadata.values() if 'DICompileUnit' in raw), 'compiler_record_mismatch')
        di = SourceDebug(module, None)
        for name, raw in source_bytes.items():
            candidates = [module.node(i) for i in module.metadata if di.file_path(i) == name]
            require(bool(candidates) and all(n and n[1].get('checksumkind') == 'CSK_MD5'
                and n[1].get('checksum') == hashlib.md5(raw).hexdigest() for n in candidates), 'debug_source_checksum_mismatch:' + name)
        proof = derive(module, di, work_budget=work_budget)
        index, applicability = _catalog(catalog, graph, proof, root, rule_id, obligation_id)
        data.update(inputs={**identities, 'manifest': sha(manifest)}, source_files=SOURCES,
                    source={'version': SOURCE_VERSION, 'commit': SOURCE_COMMIT},
                    static_review={'root_registration': {'file': FILE, 'line': 1475,
                        'set': 'scx_kfunc_ids_idle', 'flags': ['KF_IMPLICIT_ARGS']},
                        'registered_program_types': ['STRUCT_OPS', 'TRACING', 'SYSCALL'],
                        'registration_lines': [1515, 1516, 1517],
                        'decision': 'unknown',
                        'reason': 'C2 registration/filter facts do not prove or exclude static validation of '
                                  'this dynamic CPU argument; no program/verifier evidence or exhaustive static inventory'},
                    proof=proof, event_index=index, applicability=applicability,
                    historical_check='established', runtime_guard_protection=(
                        'established_in_exact_IR' if semantics == Semantics.HISTORICAL else 'unknown'))
        if semantics == Semantics.PERSISTENT:
            data['gaps'].append('historical_validation_does_not_prove_persistent_truth')
    except (ValueError, OSError, KeyError) as exc:
        data['gaps'].append(str(exc))
    return _issue(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--catalog', type=Path, required=True)
    parser.add_argument('--callgraph', type=Path, default=REPO / 'extractor/out/v7.1.callgraph.json')
    parser.add_argument('--semantics', choices=list(Semantics), type=Semantics, default=Semantics.HISTORICAL)
    parser.add_argument('--c6', action='store_true', help='invoke the separate C6 adapter if installed (dependency #77)')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        catalog, graph = load_data(args.catalog), load_data(args.callgraph)
        result = analyze(args.build_dir, args.source_dir, catalog, graph, semantics=args.semantics)
        report = result.to_dict()
        if args.c6:
            if report['historical_check'] != 'established' or args.semantics != Semantics.HISTORICAL:
                report['c6'] = {'classification': 'unknown', 'reasons': report['gaps']}
            else:
                try:
                    from .idle_enforcement import integrate
                    report['c6'] = integrate(result, catalog, graph).to_dict()
                except ModuleNotFoundError as exc:
                    if exc.name != 'checker.enforcement':
                        raise
                    report['c6'] = {'classification': 'unknown', 'reasons': ['C6_dependency_PR77_not_installed']}
        text = json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + '\n'
        if args.output:
            with args.output.open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(text)
        else:
            print(text, end='')
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print('idle historical input error: ' + str(exc), file=sys.stderr)
        return 2
    return 3  # Aggregate enforcement is still UNKNOWN; positive proof is explicit.


if __name__ == '__main__':
    raise SystemExit(main())
