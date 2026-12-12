"""Pinned-IR historical CPU checks for the two idle SMT writes.

This extends the reviewed idle root profile to the two CONFIG_SCHED_SMT
branches. It does not claim atomicity, persistent state, or family coverage.
"""
from __future__ import annotations

from pathlib import Path

import jsonschema

from extractor.scxa_extract.fields import FieldResolver
from . import idle_ir as idle
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .runner import validate

ROOT, RULE, HELPER, FILE = idle.ROOT, idle.RULE, idle.HELPER, idle.FILE
PROFILES = {
    'test_and_clear_smt_siblings': (103, 'set', 'store',
        'IS_ENABLED(CONFIG_SCHED_SMT) && sched_smt_active() && cpumask_intersects(smt, idle_smts)'),
    'test_and_clear_smt_cpu': (105, 'clear_bit', 'call',
        'IS_ENABLED(CONFIG_SCHED_SMT) && sched_smt_active() && !cpumask_intersects(smt, idle_smts) && cpumask_test_cpu(cpu, idle_smts)'),
}


def _derive(module, di, base, *, work_budget=100000):
    idle.require(type(work_budget) is int and work_budget > 0, 'invalid_work_budget')
    fn = module.functions[ROOT]
    budget = idle.Budget(work_budget)
    cfg = idle.cfg_from(fn, budget)
    edges = dict(cfg.edges)
    at = lambda inst, line: any(f.sub.name == HELPER and f.sub.file == FILE and f.line == line
                                for f in di.frames(inst.dbg)) and any(
                                    f.sub.name == ROOT and f.sub.file == FILE and f.line == 1278
                                    for f in di.frames(inst.dbg))
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    writes = [inst for inst in fn.instructions if resolver.access(inst) in
              (('write', 'scx_idle_cpus.smt', False),
               ('plain_rmw', 'scx_idle_cpus.smt', True))]
    idle.require(len(writes) == 2 and {line for line in (103, 105) for inst in writes if at(inst, line)} == {103, 105},
                 'incomplete_or_ambiguous_SMT_write_inventory')
    by_line = {line: idle._one(writes, lambda inst: at(inst, line), 'SMT_write_' + str(line))
               for line in (103, 105)}
    store, clear = by_line[103], by_line[105]
    idle.require(store.opcode == 'store' and resolver.access(store) == ('write', 'scx_idle_cpus.smt', False)
                 and clear.opcode == 'call' and resolver.access(clear) == ('plain_rmw', 'scx_idle_cpus.smt', True)
                 and 'asm sideeffect " btrq  $1,$0"' in clear.text
                 and '"*m,Ir,~{memory},' in clear.text and 'lock' not in clear.text,
                 'unsupported_SMT_write_primitive')
    # This exact pinned lowering derives cpu_smt_mask(cpu), the chosen SMT mask,
    # and the two field writes from the same immutable root CPU SSA value.
    defs = {inst.result: inst for inst in fn.instructions if inst.result}
    required = {
        '%conv.i.i.i.i': 'zext nneg i32 %cpu to i64',
        '%arrayidx.i43.i': 'getelementptr [64 x i64], ptr @__per_cpu_offset, i64 0, i64 %conv.i.i.i.i',
        '%9': 'load i64, ptr %arrayidx.i43.i',
        '%add.i.i': 'add i64 %9, ptrtoint (ptr @cpu_sibling_map to i64)',
        '%10': 'inttoptr i64 %add.i.i to ptr',
        '%smt6.i': 'getelementptr inbounds %struct.scx_idle_cpus, ptr %cond.i48.i, i64 0, i32 1',
        '%13': 'load i64, ptr %10',
        '%14': 'load i64, ptr %smt6.i',
        '%not.i.i': 'xor i64 %13, -1',
        '%and.i34.i': 'and i64 %14, %not.i.i',
    }
    for name, fragment in required.items():
        idle.require(name in defs and fragment in defs[name].text, 'SMT_SSA_binding:' + name)
    idle.require('store i64 %and.i34.i, ptr %smt6.i,' in store.text
                 and '(ptr elementtype(i64) %smt6.i, i64 %conv.i.i.i.i)' in clear.text,
                 'SMT_write_address_or_CPU_index_mismatch')
    # The SMT field pointer must originate from the selected global or NUMA
    # idle-mask container, rather than an unrelated same-layout object.
    phi = defs.get('%cond.i48.i')
    idle.require(phi is not None and phi.opcode == 'phi' and
                 '[ %12, %cond.false.i45.i ]' in phi.text and
                 '[ @scx_idle_global_masks, %if.then.i17 ]' in phi.text and
                 'scx_idle_node_masks' in defs['%11'].text,
                 'SMT_mask_origin_unresolved')
    smt = idle._one(fn.instructions, lambda i: i.opcode == 'callbr' and '@sched_smt_present,' in i.text,
                    'SMT_active_branch')
    intersects = idle._one(fn.instructions, lambda i: i.text.startswith(
        'br i1 %cmp5.i.not.i, label %arch_test_bit.exit.i, label %if.then9.i'),
        'SMT_intersection_branch')
    bit = idle._one(fn.instructions, lambda i: i.text.startswith(
        'br i1 %tobool.i.not.i, label %scx_idle_test_and_clear_cpu.exit, label %if.then12.i'),
        'SMT_CPU_bit_branch')
    idle.require(any(f.sub.name == HELPER and f.sub.file == FILE and f.line == 88
                     for f in di.frames(smt.dbg))
                 and edges[smt.block] == ('if.then.i17', 'scx_idle_test_and_clear_cpu.exit')
                 and edges[intersects.block] == ('arch_test_bit.exit.i', 'if.then9.i')
                 and edges[bit.block] == ('scx_idle_test_and_clear_cpu.exit', 'if.then12.i')
                 and '%cmp5.i.not.i = icmp eq i64 %and.i32.i, 0' in defs['%cmp5.i.not.i'].text
                 and '%and.i32.i = and i64 %14, %13' in defs['%and.i32.i'].text
                 and '%tobool.i.not.i = icmp eq i8 %15, 0' in defs['%tobool.i.not.i'].text
                 and 'asm sideeffect " btq  $2,$1"' in defs['%15'].text
                 and '(ptr elementtype(i64) %smt6.i, i64 %conv.i.i.i.i)' in defs['%15'].text,
                 'SMT_condition_binding_or_polarity_changed')
    witnesses = []
    for line, inst in by_line.items():
        idle.require(cfg.reaches(cfg.entry, inst.block, budget), 'SMT_write_unreachable')
        for guard in base['checks']:
            success, failure = guard['success'], guard['failure']
            idle.require(not cfg.reaches(cfg.entry, inst.block, budget, (guard['block'], success)),
                         'SMT_guard_bypass:' + guard['predicate'])
            idle.require(not cfg.reaches(failure, inst.block, budget),
                         'SMT_guard_failure_reaches_write:' + guard['predicate'])
        conditions = [(smt, 'if.then.i17')]
        conditions.append((intersects, 'if.then9.i' if line == 103 else 'arch_test_bit.exit.i'))
        if line == 105:
            conditions.append((bit, 'if.then12.i'))
        for branch, success in conditions:
            idle.require(len(edges[branch.block]) == 2 and success in edges[branch.block],
                         'SMT_when_successor_missing:' + branch.block)
            failure = next(s for s in edges[branch.block] if s != success)
            idle.require(not cfg.reaches(cfg.entry, inst.block, budget, (branch.block, success))
                         and not cfg.reaches(failure, inst.block, budget),
                         'SMT_when_branch_not_established:' + branch.block)
        count, _ = idle._path_count(cfg, inst.block, budget)
        witnesses.append(dict(line=line, block=inst.block, physical_id=fn.name + ':' + str(fn.instructions.index(inst)),
                              instruction_index=fn.instructions.index(inst), instruction=inst.text,
                              structural_prefixes=count,
                              field='scx_idle_cpus.smt', object='idle_smts',
                              checked_CPU_SSA='%cpu', mask_SSA='%smt6.i',
                              historical_checks=base['checks'],
                              when_branches=[{'block': b.block, 'success': s} for b,s in conditions]))
    return {x['line']: x for x in witnesses}


def _bind(catalog, graph, obligation, witness):
    validate('catalog', catalog)
    validate('callgraph', graph)
    idle.require(all((d['kernel_version'], d.get('kernel_commit')) == (SOURCE_VERSION, SOURCE_COMMIT)
                     and not d.get('illustrative', False) for d in (catalog, graph)), 'source_pin_mismatch')
    rules = [r for family in catalog['invariants'] if family['id'] == 'I3'
             for r in family['rules'] if r['id'] == RULE]
    idle.require(len(rules) == 1 and rules[0]['status'] == 'source_verified'
                 and ROOT in rules[0]['applies_to'], 'SMT_rule_not_applicable')
    obs = [o for o in rules[0]['obligations'] if o['id'] == obligation]
    idle.require(len(obs) == 1 and obs[0]['basis'] == 'checked'
                 and obs[0].get('when') == PROFILES[obligation][3],
                 'SMT_obligation_missing_or_ambiguous')
    ob = obs[0]
    idle.require(ob['access'] == {'struct': 'scx_idle_cpus', 'fields': ['smt'],
                                  'op': 'write', 'instance': 'idle_smts'}
                 and len(ob['sites']) == 1 and all(ob['sites'][0].get(k) == v for k, v in
                     (('function', HELPER), ('file', FILE), ('line', witness['line'])))
                 and ob['sites'][0].get('end_line', witness['line']) == witness['line'],
                 'SMT_catalog_access_changed')
    idle.require(set(ob['requires']) == {'predicates'} and len(ob['requires']['predicates']) == 2,
                 'SMT_conjunct_inventory_changed')
    for pred in ob['requires']['predicates']:
        line = 1275 if pred.get('expr') == idle.PREDICATES[0] else 1272
        idle.require(pred.get('expr') in idle.PREDICATES and pred.get('on_failure') == 'return'
                     and pred.get('evaluated_at') == {'function': ROOT, 'file': FILE, 'line': line}
                     and 'captures' not in pred, 'SMT_predicate_semantics_changed')
    idle.require({p['expr'] for p in ob['requires']['predicates']} == set(idle.PREDICATES),
                 'SMT_required_predicate_missing')
    idle.require(ROOT in graph['roots'] and graph['nodes'][ROOT]['kind'] == 'kfunc', 'SMT_root_missing')
    expected_op = PROFILES[obligation][1]
    matches = [(i, e) for i, e in enumerate(graph['nodes'][HELPER]['events'])
               if (e.get('kind'), e.get('field'), e.get('expr'), e.get('line'), e.get('op')) ==
                  ('write', 'scx_idle_cpus.smt', 'idle_smts', witness['line'], expected_op)]
    idle.require(len(matches) == 1, 'SMT_graph_event_missing_or_ambiguous')
    return matches[0][0]


def analyze(build_dir: Path, source_dir: Path, catalog: dict, graph: dict, obligation: str):
    """Return sealed scoped historical evidence or explicit UNKNOWN."""
    if obligation not in PROFILES:
        raise ValueError('unsupported_SMT_obligation')
    data = dict(root=ROOT, rule=RULE, obligation=obligation,
                semantics=idle.Semantics.HISTORICAL.value,
                catalog_sha256=idle.fingerprint(catalog), graph_sha256=idle.fingerprint(graph),
                historical_check='unknown', runtime_guard_protection='unknown',
                persistent_truth='unknown', aggregate_enforcement='unknown',
                assurance_upgrade=False, experimental_execution=False, gaps=[],
                limitations=['plain_SMT_writes_not_atomic', 'concurrent_SMT_mask_interference_unresolved',
                             'static_mechanism_alternatives_unresolved', 'no_whole_family_or_D7_claim'])
    try:
        module, di, identities, manifest = idle._reference_inputs(Path(build_dir), Path(source_dir), idle.SOURCES)
        base = idle.derive(module, di)
        idle._catalog(catalog, graph, base, idle.ROOT, idle.RULE, idle.OBLIGATION)
        witnesses = _derive(module, di, base)
        witness = witnesses[PROFILES[obligation][0]]
        index = _bind(catalog, graph, obligation, witness)
        data.update(historical_check='established', runtime_guard_protection='established_in_exact_IR',
                    proof={'access': witness, 'other_SMT_write': witnesses[105 if witness['line'] == 103 else 103],
                           'basic_blocks': base['basic_blocks'], 'guard_witnesses': base['checks'],
                           'SMT_mask_origin': 'selected global or NUMA idle masks'},
                    event_index=index, inputs={**identities, 'manifest': idle.sha(manifest)},
                    source_files=idle.SOURCES, source={'version': SOURCE_VERSION, 'commit': SOURCE_COMMIT})
    except jsonschema.ValidationError as exc:
        data['gaps'].append('schema:' + exc.json_path + ':' + exc.message)
    except (idle.Unsupported, ValueError, OSError, KeyError, TypeError) as exc:
        data['gaps'].append(str(exc))
    return idle._issue(data)
