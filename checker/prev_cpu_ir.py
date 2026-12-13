"""Bounded historical prev_cpu checks for the direct select_cpu kfunc path.

The proof covers the inlined scx_idle_test_and_clear_cpu(prev_cpu) call at
ext_idle.c:960. The separate scx_select_cpu_dfl call is explicitly outside
this scope; its other-CPU accesses are not borrowed into this certificate.
"""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
import re

import jsonschema

from extractor.scxa_extract.fields import FieldResolver
from . import idle_ir as idle
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .runner import validate

RULE = 'I3.idle.prev_cpu'
HELPER = 'select_cpu_from_kfunc'
ACCESS = 'scx_idle_test_and_clear_cpu'
FILE = idle.FILE
ROOTS = ('scx_bpf_select_cpu_dfl', '__scx_bpf_select_cpu_and', 'scx_bpf_select_cpu_and')
OBLIGATIONS = {
    'select_cpu_prev': (109, 'scx_idle_cpus.cpu', 'atomic', 'test_and_clear_bit'),
    'select_cpu_prev_smt_siblings': (103, 'scx_idle_cpus.smt', 'write', 'set'),
    'select_cpu_prev_smt_cpu': (105, 'scx_idle_cpus.smt', 'write', 'clear_bit'),
}
PREDICATES = ('ops_cpu_valid(sch, prev_cpu, NULL)', 'check_builtin_idle_enabled(sch)')


def _cfg(function, budget):
    """The existing CFG grammar plus this pinned migration_disabled switch."""
    blocks = OrderedDict()
    closed = set()
    for inst in function.instructions:
        budget.step()
        if inst.block not in blocks:
            idle.require(inst.block not in closed, 'noncontiguous_prev_cpu_block')
            if blocks:
                closed.add(next(reversed(blocks)))
        blocks.setdefault(inst.block, []).append(inst)
    idle.require(bool(blocks), 'empty_prev_cpu_function')
    edges = []
    for name, body in blocks.items():
        last = body[-1]
        terminators = [i for i, inst in enumerate(body) if inst.opcode in ('br', 'callbr', 'ret', 'switch')]
        idle.require(len(terminators) == 1 and
                     (terminators[0] == len(body) - 1 or
                      (name == 'lor.lhs.false' and terminators[0] == len(body) - 4)),
                     'missing_or_multiple_prev_cpu_terminators')
        if name == 'lor.lhs.false' and last.opcode == '],':
            idle.require(len(body) >= 4 and
                         [x.text for x in body[-4:]] == [
                             'switch i16 %18, label %if.then69 [',
                             'i16 1, label %if.then.i130',
                             'i16 0, label %if.else78',
                             '], !dbg !49943'], 'unsupported_prev_cpu_switch')
            targets = ('if.then69', 'if.then.i130', 'if.else78')
        elif last.opcode == 'ret':
            targets = ()
        elif last.opcode == 'br':
            code = last.text.split(', !', 1)[0]
            idle.require(re.fullmatch(r'br (?:label %[\w.$-]+|i1 %[\w.$-]+, label %[\w.$-]+, label %[\w.$-]+)', code),
                         'unsupported_prev_cpu_branch')
            targets = tuple(re.findall(r'label %([\w.$-]+)', code))
        elif last.opcode == 'callbr':
            targets = idle._idle_callbr(last.text.split(', !', 1)[0], last)
        else:
            raise idle.Unsupported('unsupported_prev_cpu_terminator:' + last.opcode)
        idle.require(all(t in blocks for t in targets), 'unresolved_prev_cpu_CFG_destination')
        edges.append((name, targets))
    return idle.CFG(next(iter(blocks)), tuple(edges))


def _root_binding(module, root):
    idle.require(root in ROOTS and root in module.functions, 'unsupported_prev_cpu_root')
    fn = module.functions[root]
    cfg = idle.cfg_from(fn, idle.Budget())
    calls = [i for i in fn.instructions if '@select_cpu_from_kfunc(' in i.text]
    idle.require(len(calls) == 1 and cfg.reaches(cfg.entry, calls[0].block, idle.Budget()),
                 'root_helper_call_missing_or_ambiguous')
    call = calls[0]
    defs = {i.result: i for i in fn.instructions if i.result}
    if root in ('scx_bpf_select_cpu_dfl', '__scx_bpf_select_cpu_and'):
        idle.require('@scx_prog_sched(ptr noundef %aux)' in defs['%call1'].text and
                     'icmp eq ptr %call1, null' in defs['%tobool.not'].text and
                     call.block == 'if.end', 'root_scheduler_identity_unresolved')
    else:
        idle.require('load volatile ptr, ptr @scx_root' in defs['%1'].text and
                     'icmp eq ptr %1, null' in defs['%tobool13.not'].text and
                     call.block == 'if.end33', 'root_scheduler_identity_unresolved')
    if root == '__scx_bpf_select_cpu_and':
        idle.require('%1 = load i32, ptr %args,' in defs['%1'].text and
                     '%call5 = tail call fastcc i32 @select_cpu_from_kfunc(ptr noundef nonnull %call1, ptr noundef %p, i32 noundef %1,' in call.text,
                     'wrapped_prev_cpu_binding_unresolved')
        value = '%1'
    elif root == 'scx_bpf_select_cpu_dfl':
        idle.require('%call5 = tail call fastcc i32 @select_cpu_from_kfunc(ptr noundef nonnull %call1, ptr noundef %p, i32 noundef %prev_cpu,' in call.text,
                     'root_prev_cpu_binding_unresolved')
        value = '%prev_cpu'
    else:
        idle.require('%call34 = tail call fastcc i32 @select_cpu_from_kfunc(ptr noundef nonnull %1, ptr noundef %p, i32 noundef %prev_cpu,' in call.text,
                     'root_prev_cpu_binding_unresolved')
        value = '%prev_cpu'
    return {'root_call': call.text, 'root_block': call.block,
            'root_CPU_SSA': value, 'helper_CPU_SSA': '%prev_cpu'}


def derive(module, di, root, *, work_budget=100000):
    idle.require(type(work_budget) is int and work_budget > 0, 'invalid_work_budget')
    budget = idle.Budget(work_budget)
    binding = _root_binding(module, root)
    fn = module.functions[HELPER]
    cfg = _cfg(fn, budget)
    edges = dict(cfg.edges)
    defs = {i.result: i for i in fn.instructions if i.result}
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    writes = []
    for n, inst in enumerate(fn.instructions):
        access = resolver.access(inst)
        if access and access[1].startswith('scx_idle_cpus.') and access[0] in ('write', 'plain_rmw', 'rmw'):
            writes.append((n, inst, access))
    idle.require(len(writes) == 3 and
                 {(a[0], a[1], a[2]) for _, _, a in writes} == {
                     ('write', 'scx_idle_cpus.smt', False),
                     ('plain_rmw', 'scx_idle_cpus.smt', True),
                     ('rmw', 'scx_idle_cpus.cpu', True)},
                 'prev_cpu_physical_write_inventory_changed')
    by_line = {}
    for n, inst, access in writes:
        lines = {f.line for f in di.frames(inst.dbg) if f.sub.name == ACCESS and f.sub.file == FILE}
        hits = lines & {103, 105, 109}
        idle.require(len(hits) == 1, 'prev_cpu_write_source_site_unresolved')
        line = next(iter(hits))
        idle.require(line not in by_line, 'duplicate_prev_cpu_physical_write')
        by_line[line] = (n, inst, access)
    idle.require(set(by_line) == {103, 105, 109}, 'prev_cpu_write_missing')
    def at(inst, symbol, line):
        return any(f.sub.name == symbol and f.sub.file == FILE and f.line == line
                   for f in di.frames(inst.dbg))
    cpu = '%conv.i.i.i.i'
    idle.require('%0 = load i32, ptr @nr_cpu_ids,' in defs['%0'].text and
                 'zext nneg i32 %prev_cpu to i64' in defs[cpu].text and
                 'icmp sgt i32 %prev_cpu, -1' in defs['%cmp.i.i'].text and
                 'icmp ugt i32 %0, %prev_cpu' in defs['%cmp1.i.i'].text and
                 'select i1 %cmp.i.i, i1 %cmp1.i.i, i1 false' in defs['%or.cond.i.i'].text and
                 '@__cpu_possible_mask, i64 %conv.i.i.i.i)' in defs['%1'].text and
                 'icmp eq i8 %1, 0' in defs['%tobool.i.i.i.not.i'].text,
                 'prev_cpu_range_possible_or_SSA_binding_changed')
    guards = (
        ('ops_cpu_valid', 'entry', 'land.rhs.i.i', 'ops_cpu_valid.exit'),
        ('cpu_possible', 'land.rhs.i.i', 'if.end', 'ops_cpu_valid.exit'),
        ('builtin_idle', 'if.end', 'if.end3', 'check_builtin_idle_enabled.exit'),
    )
    entry_br = next(i for i in fn.instructions if i.block == 'entry' and i.opcode == 'br')
    poss_br = next(i for i in fn.instructions if i.block == 'land.rhs.i.i' and i.opcode == 'br')
    idle_callbr = next(i for i in fn.instructions if i.block == 'if.end' and i.opcode == 'callbr')
    idle.require(edges['entry'] == ('land.rhs.i.i', 'ops_cpu_valid.exit') and
                 'br i1 %or.cond.i.i, label %land.rhs.i.i, label %ops_cpu_valid.exit' in entry_br.text and
                 at(entry_br, HELPER, 920) and
                 edges['land.rhs.i.i'] == ('ops_cpu_valid.exit', 'if.end') and
                 'br i1 %tobool.i.i.i.not.i, label %ops_cpu_valid.exit, label %if.end' in poss_br.text and
                 at(poss_br, HELPER, 920) and
                 edges['if.end'] == ('if.end3', 'check_builtin_idle_enabled.exit') and
                 'ptr nonnull @scx_builtin_idle_enabled, i1 true' in idle_callbr.text and
                 at(idle_callbr, HELPER, 923) and
                 edges['ops_cpu_valid.exit'] == ('cleanup',) and
                 edges['check_builtin_idle_enabled.exit'] == ('cleanup',),
                 'prev_cpu_guard_polarity_or_return_changed')
    idle.require(any('br label %cleanup' in i.text for i in fn.instructions if i.block == 'ops_cpu_valid.exit') and
                 any('br label %cleanup' in i.text for i in fn.instructions if i.block == 'check_builtin_idle_enabled.exit'),
                 'prev_cpu_failure_does_not_return')
    idle.require('%arrayidx.i43.i = getelementptr [64 x i64], ptr @__per_cpu_offset, i64 0, i64 %conv.i.i.i.i' in defs['%arrayidx.i43.i'].text and
                 'ptrtoint (ptr @cpu_sibling_map to i64)' in defs['%add.i.i'].text and
                 '%smt6.i = getelementptr inbounds %struct.scx_idle_cpus, ptr %cond.i48.i, i64 0, i32 1' in defs['%smt6.i'].text and
                 '@scx_idle_global_masks' in defs['%cond.i48.i'].text and
                 'scx_idle_node_masks' in defs['%31'].text and
                 '@scx_idle_global_masks' in defs['%cond.i.i'].text and
                 'scx_idle_node_masks' in defs['%27'].text,
                 'prev_cpu_scheduler_mask_identity_unresolved')
    # The direct path is the per-CPU or migration-disabled continuation.  The
    # other branch calls scx_select_cpu_dfl and is outside this certificate.
    idle.require(edges['if.end64'] == ('if.then69', 'lor.lhs.false') and
                 'br i1 %cmp65, label %if.then69, label %lor.lhs.false' in
                    next(i.text for i in fn.instructions if i.block == 'if.end64' and i.opcode == 'br') and
                 '%call85 = tail call i32 @scx_select_cpu_dfl(ptr noundef %p, i32 noundef %prev_cpu,' in defs['%call85'].text,
                 'direct_prev_cpu_scope_changed')
    smt_branch = idle._one(fn.instructions,
        lambda i: i.opcode == 'callbr' and '@sched_smt_present, i1 true' in i.text,
        'prev_cpu_SMT_active_branch')
    smt_inter_br = next(i for i in fn.instructions if i.block == 'idle_cpumask.exit49.i' and i.opcode == 'br')
    smt_bit_br = next(i for i in fn.instructions if i.block == 'arch_test_bit.exit.i' and i.opcode == 'br')
    idle.require(edges[smt_branch.block] == ('if.then.i131', 'scx_idle_test_and_clear_cpu.exit') and
                 edges['idle_cpumask.exit49.i'] == ('arch_test_bit.exit.i', 'if.then9.i') and
                 'br i1 %cmp5.i.not.i, label %arch_test_bit.exit.i, label %if.then9.i' in smt_inter_br.text and
                 edges['arch_test_bit.exit.i'] == ('scx_idle_test_and_clear_cpu.exit', 'if.then12.i') and
                 'br i1 %tobool.i.not.i, label %scx_idle_test_and_clear_cpu.exit, label %if.then12.i' in smt_bit_br.text and
                 '%30 = inttoptr i64 %add.i.i to ptr' in defs['%30'].text and
                 '%33 = load i64, ptr %30,' in defs['%33'].text and
                 '%34 = load i64, ptr %smt6.i,' in defs['%34'].text and
                 '%not.i.i = xor i64 %33, -1' in defs['%not.i.i'].text and
                 '%cmp5.i.not.i = icmp eq i64 %and.i32.i, 0' in defs['%cmp5.i.not.i'].text and
                 '%and.i32.i = and i64 %34, %33' in defs['%and.i32.i'].text and
                 '%tobool.i.not.i = icmp eq i8 %35, 0' in defs['%tobool.i.not.i'].text and
                 '(ptr elementtype(i64) %smt6.i, i64 %conv.i.i.i.i)' in defs['%35'].text,
                 'prev_cpu_SMT_condition_or_polarity_changed')
    proof = {}
    for obligation, (line, field, kind, op) in OBLIGATIONS.items():
        n, inst, access = by_line[line]
        idle.require(cfg.reaches(cfg.entry, inst.block, budget) and
                     cfg.reaches('if.then69', inst.block, budget) and
                     not cfg.reaches('if.else78', inst.block, budget),
                     'direct_prev_cpu_write_scope_unresolved')
        for _, block, success, failure in guards:
            idle.require(not cfg.reaches(cfg.entry, inst.block, budget, (block, success)) and
                         not cfg.reaches(failure, inst.block, budget),
                         'prev_cpu_guard_bypass')
        when_edges = ([(smt_branch.block, 'if.then.i131'),
                       ('idle_cpumask.exit49.i', 'if.then9.i' if line == 103 else 'arch_test_bit.exit.i')]
                      if line in (103, 105) else [])
        if line == 105:
            when_edges.append(('arch_test_bit.exit.i', 'if.then12.i'))
        for block, success in when_edges:
            idle.require(len(edges[block]) == 2 and success in edges[block],
                         'prev_cpu_conditional_successor_missing')
            failure = next(dest for dest in edges[block] if dest != success)
            idle.require(not cfg.reaches(cfg.entry, inst.block, budget, (block, success)) and
                         not cfg.reaches(failure, inst.block, budget),
                         'prev_cpu_conditional_write_bypass')
        if line == 103:
            idle.require('store i64 %and.i34.i, ptr %smt6.i,' in inst.text and
                         '%and.i34.i = and i64 %34, %not.i.i' in defs['%and.i34.i'].text,
                         'prev_cpu_sibling_store_address_changed')
        elif line == 105:
            idle.require('asm sideeffect " btrq  $1,$0"' in inst.text and
                         '(ptr elementtype(i64) %smt6.i, i64 %conv.i.i.i.i)' in inst.text and
                         'lock' not in inst.text,
                         'prev_cpu_SMT_bit_write_binding_changed')
        else:
            idle.require('lock  btrq  $2, $0' in inst.text and
                         '(ptr elementtype(i64) %cond.i.i, i64 %conv.i.i.i.i, ptr elementtype(i64) %cond.i.i)' in inst.text,
                         'prev_cpu_atomic_write_binding_changed')
        proof[obligation] = {'line': line, 'field': field, 'kind': kind, 'op': op,
                             'physical_index': n, 'block': inst.block,
                             'instruction': inst.text,
                             'structural_prefixes': idle._path_count(cfg, inst.block, budget)[0]}
    return {'root_binding': binding, 'basic_blocks': len(cfg.edges),
            'direct_accesses': proof, 'guard_blocks': [x[1:] for x in guards],
            'scope': 'direct_select_cpu_from_kfunc_960_only',
            'excluded_indirect_callee': 'scx_select_cpu_dfl'}


def _bind(catalog, graph, root, obligation, access):
    validate('catalog', catalog)
    validate('callgraph', graph)
    idle.require(not catalog.get('illustrative') and not graph.get('illustrative') and
                 all((d['kernel_version'], d.get('kernel_commit')) == (SOURCE_VERSION, SOURCE_COMMIT)
                     for d in (catalog, graph)), 'prev_cpu_pin_or_provenance_changed')
    rules = [r for family in catalog['invariants'] if family['id'] == 'I3'
             for r in family['rules'] if r['id'] == RULE]
    idle.require(len(rules) == 1 and rules[0]['status'] == 'source_verified' and
                 root in rules[0]['applies_to'], 'prev_cpu_rule_not_applicable')
    matches = [o for o in rules[0]['obligations'] if o['id'] == obligation]
    idle.require(len(matches) == 1 and matches[0].get('basis') == 'checked',
                 'prev_cpu_obligation_missing')
    ob = matches[0]
    line, field, kind, op = OBLIGATIONS[obligation]
    expected_when = {
        103: 'IS_ENABLED(CONFIG_SCHED_SMT) && sched_smt_active() && cpumask_intersects(smt, idle_smts)',
        105: 'IS_ENABLED(CONFIG_SCHED_SMT) && sched_smt_active() && !cpumask_intersects(smt, idle_smts) && cpumask_test_cpu(cpu, idle_smts)',
    }.get(line)
    idle.require(ob.get('when') == expected_when, 'prev_cpu_catalog_condition_changed')
    idle.require(len(ob['sites']) == 1 and all(ob['sites'][0].get(k) == v for k, v in
        (('function', ACCESS), ('file', FILE), ('line', line))) and
        ob['sites'][0].get('end_line', line) == line and
        ob['access'] == {'struct': 'scx_idle_cpus', 'fields': [field.rsplit('.', 1)[1]],
                         'op': kind, 'instance': 'idle_cpus' if line == 109 else 'idle_smts'},
        'prev_cpu_catalog_access_changed')
    idle.require(set(ob['requires']) == {'predicates'} and len(ob['requires']['predicates']) == 2 and
                 {p.get('expr') for p in ob['requires']['predicates']} == set(PREDICATES),
                 'prev_cpu_conjunct_inventory_changed')
    for pred in ob['requires']['predicates']:
        expected = 920 if pred['expr'] == PREDICATES[0] else 923
        idle.require(pred.get('evaluated_at') == {'function': HELPER, 'file': FILE, 'line': expected} and
                     pred.get('on_failure') == 'return', 'prev_cpu_predicate_semantics_changed')
    idle.require(root in graph['roots'] and graph['nodes'][root]['kind'] == 'kfunc',
                 'prev_cpu_graph_root_missing')
    root_line = {'scx_bpf_select_cpu_dfl': 1027,
                 '__scx_bpf_select_cpu_and': 1081,
                 'scx_bpf_select_cpu_and': 1110}[root]
    idle.require(any(
        p.get('root') == root and
        [(s.get('function'), s.get('file'), s.get('line')) for s in p.get('steps', ())] ==
        [(root, FILE, root_line), (HELPER, FILE, 960), (ACCESS, FILE, line)]
        for p in ob.get('paths', ())
    ), 'prev_cpu_catalog_direct_path_missing')
    idle.require(len([e for e in graph['nodes'][root].get('events', []) if
                      (e.get('kind'), e.get('target'), e.get('line')) ==
                      ('call', HELPER, root_line)]) == 1 and
                 len([e for e in graph['nodes'][HELPER].get('events', []) if
                      (e.get('kind'), e.get('target'), e.get('line')) ==
                      ('call', ACCESS, 960)]) == 1,
                 'prev_cpu_graph_caller_edge_missing_or_ambiguous')
    events = graph['nodes'][ACCESS]['events']
    hits = [(i, e) for i, e in enumerate(events) if
            (e.get('line'), e.get('field'), e.get('kind'), e.get('op')) ==
            (line, field, kind, op)]
    idle.require(len(hits) == 1 and hits[0][1].get('expr') == ('idle_cpus' if line == 109 else 'idle_smts'),
                 'prev_cpu_graph_event_missing_or_ambiguous')
    return hits[0][0]


def analyze(build_dir: Path, source_dir: Path, catalog: dict, graph: dict,
            root: str, obligation: str):
    """Recompute a direct-path witness; unknown on missing or changed evidence."""
    if root not in ROOTS or obligation not in OBLIGATIONS:
        raise ValueError('unsupported_prev_cpu_subject')
    data = dict(root=root, rule=RULE, obligation=obligation,
                semantics=idle.Semantics.HISTORICAL.value,
                catalog_sha256=idle.fingerprint(catalog), graph_sha256=idle.fingerprint(graph),
                historical_check='unknown', runtime_guard_protection='unknown',
                persistent_truth='unknown', aggregate_enforcement='unknown',
                assurance_upgrade=False, experimental_execution=False, gaps=[],
                limitations=['direct_960_path_only', 'indirect_scx_select_cpu_dfl_not_analyzed',
                             'selected_other_CPU_not_equated_with_prev_cpu',
                             'static_alternatives_and_concurrent_effects_unresolved',
                             'no_family_or_D7_claim'])
    try:
        module, di, identities, manifest = idle._reference_inputs(Path(build_dir), Path(source_dir), idle.SOURCES)
        proof = derive(module, di, root)
        access = proof['direct_accesses'][obligation]
        index = _bind(catalog, graph, root, obligation, access)
        data.update(historical_check='established', runtime_guard_protection='established_in_exact_IR',
                    proof={'access': access, **proof}, event_index=index,
                    inputs={**identities, 'manifest': idle.sha(manifest)},
                    source_files=idle.SOURCES, source={'version': SOURCE_VERSION, 'commit': SOURCE_COMMIT})
    except jsonschema.ValidationError as exc:
        data['gaps'].append('schema:' + exc.json_path + ':' + exc.message)
    except (idle.Unsupported, ValueError, OSError, KeyError, TypeError, StopIteration) as exc:
        data['gaps'].append(str(exc))
    return idle._issue(data)
