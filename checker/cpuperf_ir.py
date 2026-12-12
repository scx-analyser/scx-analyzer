"""Pinned CPUperf historical CPU validation, not locking or persistent truth.

An explicit second profile of the historical IR producer. No import-time plugin,
catalog expectation, test outcome or caller-supplied assurance is proof input.
"""
from dataclasses import asdict, replace
from pathlib import Path
import re

import jsonschema

from extractor.scxa_extract.ir import call_target
from extractor.scxa_extract.fields import FieldResolver
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .runner import validate
from .idle_ir import (Budget, CFG, Semantics, SOURCES as IDLE_SOURCES, _bindings, _cfg_from,
                      _issue, _one, _path_count, _reference_inputs, fingerprint, require, sha)

ROOT = 'scx_bpf_cpuperf_set'
RULE = 'I3.cpu_arg.cpuperf_set'
OBLIGATION = 'cpuperf_target'
FILE = 'kernel/sched/ext.c'
PREDICATE = 'ops_cpu_valid(sch, cpu, NULL)'
SOURCES = {k: v for k, v in IDLE_SOURCES.items() if k != 'kernel/sched/ext_idle.c'} | {
    'kernel/sched/sched.h': 'b5c93485b52587e0efecbf323f713957717eb5ab6f50ac6d487e7045d79b7c63',
    'arch/x86/include/asm/bitops.h': '90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008',
    'include/linux/cpumask.h': '9828b38afd6efa2cff161ce18fa564310f5dba0526224920e42e2e2be013268d',
}
# x86 arch_static_branch(key, false), CONFIG_HAVE_JUMP_LABEL_HACK.
# Both successors are retained; no enabled/disabled key value is inferred.
_JUMP_ASM = (r'"1: jmp ${2:l} # objtool NOPs this \0A\09.pushsection __jump_table,  \22aw\22 '
             r'\0A\09 .balign 8 \0A\09912: .pushsection .discard.annotate_data, \22M\22, @progbits, 8; '
             r'.long 912b - ., 1; .popsection\0A.long 1b - . \0A\09.long ${2:l} - . '
             r'\0A\09 .quad  ${0:c} + ${1:c} + 2 - . \0A\09.popsection \0A\09"')
_CONSTRAINTS = '"i,i,!i,~{dirflag},~{fpsr},~{flags}"'
_JUMP = re.compile('callbr void asm sideeffect ' + re.escape(_JUMP_ASM + ', ' + _CONSTRAINTS)
    + r'\(ptr nonnull @(__scx_enabled|__sched_core_enabled), i1 false\) #\d+'
      r' to label %([\w.$-]+) \[label %([\w.$-]+)\]')
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
# Exact reviewed assembly/constraint pairs in the pre-store slice. Hashes keep
# the long WARN annotation template readable; these identify instructions, not
# conclusions. None is a lock/preservation assertion. Unknown asm fails closed.
_ASM = {
    '9db61e7059f1fdc6fe796c7db06ce5028198da9d258b278ba38be7a7319a6396': 'return_address_lea',
    '6fc6c9ec8078fab8cde72ed7577dccde278fbf1efe8271dd58e53a1a8edd0f2f': 'possible_mask_btq',
    '3eb1757746e6fd265b161ae26dd5ad6834e026de5ba6196039ff01b52e32a3f5': 'captured_rq_read',
    '18c76ac60d5477329a0c0f99786ccd04907df5e6a66255c5dc6a6b1eb621efae': 'save_flags',
    'ff7c79cc556b4ae93d110556596768b4b56eb3a30ae7c9e38236f98392f64a4d': 'cli',
    'e97b6802012fe4384c79eac32dc070549867313b2f0695b7debb9a1cfab19b74': 'warn_annotation_before',
    '6c93cf33319e892514e535605503f3edb159069c0bc949e222945c1cd5799777': 'warn_trap_or_resume',
    '5a8bc0b3a8da47db97c9778bb702cebfb56c096e65bf71f5faef701e7546aaae': 'warn_annotation_after',
}
_CALLS = {'__rcu_read_lock', 'lock_acquire', 'debug_lockdep_rcu_enabled', 'rcu_is_watching',
          'lockdep_rcu_suspicious', 'scx_prog_sched', 'trace_hardirqs_off',
          'raw_spin_rq_lock_nested', 'lock_pin_lock', 'update_rq_clock'}
_INTRINSICS = {'llvm.dbg.value', 'llvm.dbg.label', 'llvm.assume'}


def _callbr(code, instruction):
    match = _JUMP.fullmatch(code)
    require(match is not None, 'unsupported_cpuperf_callbr_semantics')
    return match.groups()[1:]


def derive(module, di, *, work_budget=100000):
    """Recompute a normal-execution implication for each physical store.

    Known returning calls may affect memory/locks. They cannot redefine the
    immutable SSA operands of this historical implication. Their effects remain
    explicit UNKNOWNs; this is not the persistent C4 preservation contract.
    """
    require(type(work_budget) is int and work_budget > 0, 'invalid_work_budget')
    require(ROOT in module.functions, 'root_definition_missing')
    original = module.functions[ROOT]
    insts = original.instructions
    definitions = [i.result for i in insts if i.result]
    require(len(definitions) == len(set(definitions)), 'duplicate_SSA_definition')
    require(all(i.opcode in {'call','callbr','br','ret','icmp','load','select','getelementptr',
                            'add','inttoptr','zext','and','phi','store'} for i in insts),
            'unsupported_cpuperf_instruction')
    fn = replace(original, defs={i.result: i for i in insts if i.result})
    require(fn.name == ROOT and fn.args == ['%cpu', '%perf', '%aux'], 'unsupported_root_arguments')
    budget = Budget(work_budget)
    def at(i, symbol, line):
        return any(f.sub.name == symbol and f.line == line and f.sub.file == FILE for f in di.frames(i.dbg))
    def branch(code, i):
        targets = _callbr(code, i)
        match = _JUMP.fullmatch(code)
        scope, line = (('scx_rq_clock_invalidate', 1858) if match[1] == '__scx_enabled'
                       else ('sched_core_enabled', 1446))
        require(at(i, ROOT, 9462) and any(f.sub.name == scope and f.line == line
            and f.sub.file == 'kernel/sched/sched.h' for f in di.frames(i.dbg)), 'callbr_source_binding')
        return targets
    cfg = _cfg_from(fn, budget, branch)
    edges = dict(cfg.edges)
    positions = {id(i): n for n,i in enumerate(insts)}
    def dominates(definition, use):
        if definition.block == use.block:
            require(positions[id(definition)] < positions[id(use)], 'SSA_definition_after_use')
        else:
            removed = CFG(cfg.entry, tuple((b, () if b == definition.block else s) for b,s in cfg.edges))
            require(not removed.reaches(cfg.entry, use.block, budget), 'SSA_definition_bypass')
    one = lambda pred, label: _one(insts, pred, label)
    lo = one(lambda i: 'icmp sgt i32 %cpu, -1' in i.text, 'CPU_lower_bound')
    nr = one(lambda i: 'load i32, ptr @nr_cpu_ids,' in i.text, 'CPU_upper_limit')
    hi = one(lambda i: f'icmp ugt i32 {nr.result}, %cpu,' in i.text, 'CPU_upper_bound')
    bounds = one(lambda i: f'select i1 {lo.result}, i1 {hi.result}, i1 false' in i.text, 'CPU_bounds_conjunction')
    range_branch = one(lambda i: i.text.startswith(f'br i1 {bounds.result},'), 'CPU_bounds_branch')
    conv = one(lambda i: 'zext nneg i32 %cpu to i64' in i.text, 'CPU_index')
    possible = one(lambda i: 'asm sideeffect " btq' in i.text and '@__cpu_possible_mask,' in i.text, 'CPU_possible_bit')
    require(re.search(r'"=\{@ccc\},\*m,Ir,~\{memory\},~\{dirflag\},~\{fpsr\},~\{flags\}"'
            + r'\(ptr nonnull elementtype\(i64\) @__cpu_possible_mask, i64 '
            + re.escape(conv.result) + r'\) #\d+,', possible.text), 'wrong_possible_bit_operands')
    zero = one(lambda i: f'icmp eq i8 {possible.result}, 0' in i.text, 'CPU_possible_test')
    possible_branch = one(lambda i: i.text.startswith(f'br i1 {zero.result},'), 'CPU_possible_branch')
    require(at(range_branch, ROOT, 9436) and at(possible_branch, ROOT, 9436), 'CPU_check_source_binding')
    array = one(lambda i: i.result and i.text.split(', !')[0].endswith(
        f'getelementptr [64 x i64], ptr @__per_cpu_offset, i64 0, i64 {conv.result}'), 'per_CPU_offset_index')
    offset = one(lambda i: f'load i64, ptr {array.result},' in i.text, 'per_CPU_offset_load')
    add = one(lambda i: f'add i64 {offset.result}, ptrtoint (ptr @runqueues to i64)' in i.text, 'target_rq_offset')
    rq = one(lambda i: f'inttoptr i64 {add.result} to ptr' in i.text, 'target_rq_pointer')
    for definition, use in [(nr,hi),(lo,bounds),(hi,bounds),(bounds,range_branch),
            (conv,possible),(possible,zero),(zero,possible_branch),
            (conv,array),(array,offset),(offset,add),(add,rq)]:
        dominates(definition,use)
    sched = one(lambda i: '@scx_prog_sched(ptr noundef %aux)' in i.text, 'scheduler_definition')
    bindings = _bindings(module, di, fn)
    for scope, name, value in [('ops_cpu_valid', 'sch', 'ptr '+sched.result),
                             ('ops_cpu_valid', 'cpu', 'i32 %cpu'), ('ops_cpu_valid', 'where', 'ptr null'),
                             (ROOT, 'rq', 'ptr '+rq.result)]:
        values = {b[2] for b in bindings if b[:2] == (scope, name)} - {'ptr null', 'ptr undef'}
        require(any(b[:3] == (scope, name, value) for b in bindings), 'argument_binding:'+scope+'.'+name)
        require(not (values - {value}), 'ambiguous_argument_binding:'+scope+'.'+name)
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    stores, pointers = [], []
    for i in insts:
        budget.step()
        field = resolver.access(i) if i.opcode in ('store', 'atomicrmw', 'cmpxchg') else None
        if i.opcode == 'getelementptr' and i.result and resolver.field(i.result, 4) == 'rq.scx.cpuperf_target':
            require(i.text.split(', !')[0] == f'{i.result} = getelementptr inbounds %struct.rq, ptr {rq.result}, i64 0, i32 16, i32 6',
                    'wrong_field_address_binding')
            pointers.append(i.result)
            dominates(rq,i)
        if (field and field[1] == 'rq.scx.cpuperf_target') or (i.opcode == 'store' and at(i, ROOT, 9458)):
            require(field == ('write', 'rq.scx.cpuperf_target', False) and at(i, ROOT, 9458), 'wrong_access_field_or_site')
            match = re.match(r'store i32 %perf, ptr (%[\w.$-]+), align 4,', i.text)
            require(match is not None, 'unsupported_store_value_or_primitive')
            require(match[1] in fn.defs, 'field_address_definition_missing')
            dominates(fn.defs[match[1]],i)
            stores.append((i, match[1]))
    require(bool(stores) and sorted(pointers) == sorted(p for _, p in stores), 'incomplete_physical_access_inventory')
    # The independently source-bound conditional-acquisition split must retain
    # an access on each continuation; deleting a whole store/GEP is not coverage.
    split = one(lambda i: i.opcode == 'br' and at(i, ROOT, 9453), 'acquisition_branch')
    require(len(edges[split.block]) == 2 and all(any(cfg.reaches(s, i.block, budget) for i, _ in stores)
            for s in edges[split.block]), 'incomplete_physical_access_inventory')
    checks = [(range_branch, 0, 'CPU_range'), (possible_branch, 1, 'CPU_possible')]
    accesses, effects = [], []
    for access, pointer in stores:
        require(pointer in pointers and cfg.reaches(cfg.entry, access.block, budget), 'unreachable_access')
        witnesses = []
        for guard, success_index, name in checks:
            successors = edges[guard.block]
            require(len(successors) == 2, 'guard_not_binary')
            success, failure = successors[success_index], successors[1-success_index]
            require(not cfg.reaches(cfg.entry, access.block, budget, (guard.block, success)), 'guard_bypass:'+name)
            require(not cfg.reaches(failure, access.block, budget), 'failure_continues_to_access:'+name)
            witnesses.append(dict(predicate=PREDICATE, component=name, block=guard.block,
                success=success, failure=failure, instruction=guard.text))
        count, prefix = _path_count(cfg, access.block, budget)
        index = insts.index(access)
        for i in insts:
            if i.block not in prefix or (i.block == access.block and insts.index(i) >= index):
                continue
            target = call_target(i)
            if target and target[0] == 'asm':
                signature = fingerprint(_QUOTED.findall(i.text))
                require(signature in _ASM, 'unsupported_prefix_asm')
            elif target:
                require(target[0] == 'direct' and target[1] in _CALLS | _INTRINSICS, 'opaque_or_unreviewed_prefix_call')
            if (target and not (target[0] == 'direct' and target[1].startswith('llvm.'))) or i.opcode == 'store':
                effects.append(dict(access_index=index, block=i.block, instruction=i.text,
                    disposition='SSA_historical_implication_only; memory_lock_hidden_access_effects_unknown'))
        accesses.append(dict(physical_id=f'{ROOT}:{access.block}:{index}', block=access.block,
            instruction_index=index, instruction=access.text, field='rq.scx.cpuperf_target',
            source_line=9458, field_pointer=pointer, rq_SSA=rq.result,
            structural_prefixes=count, prefix_blocks=sorted(prefix), checks=witnesses))
    return dict(cfg=asdict(cfg), basic_blocks=len(edges), edges=sum(map(len, edges.values())),
        accesses=accesses, structural_prefixes=sum(a['structural_prefixes'] for a in accesses),
        bindings=bindings, CPU_SSA='%cpu', index_SSA=conv.result, rq_SSA=rq.result,
        address_definitions=[i.text for i in (conv, array, offset, add, rq)],
        intervening_effects=effects, callbrs=[i.text for i in insts if i.opcode == 'callbr'],
        work_used=work_budget-budget.remaining)


def _catalog(catalog, graph, root, rule_id, obligation_id):
    validate('catalog', catalog)
    validate('callgraph', graph)
    require((root, rule_id, obligation_id) == (ROOT, RULE, OBLIGATION), 'unsupported_root_rule_or_obligation')
    for document in (catalog, graph):
        require(not document.get('illustrative', False) and
            (document['kernel_version'], document.get('kernel_commit')) == (SOURCE_VERSION, SOURCE_COMMIT), 'source_pin_or_illustrative_mismatch')
    rule = _one([r for f in catalog['invariants'] for r in f['rules']], lambda r: r['id'] == RULE, 'catalog_rule')
    require(rule['status'] == 'source_verified' and rule.get('role') == 'protection' and ROOT in rule['applies_to'], 'catalog_rule_not_applicable')
    require(len(rule['obligations']) == 1 and rule['obligations'][0]['id'] == OBLIGATION, 'additional_or_missing_obligations_unresolved')
    ob = rule['obligations'][0]
    require(ob['access'] == dict(struct='rq', fields=['scx.cpuperf_target'], op='write', instance='rq')
            and ob['basis'] == 'checked' and 'when' not in ob, 'unsupported_catalog_access')
    require(len(ob['sites']) == 1 and all(ob['sites'][0].get(k) == v for k,v in
        dict(function=ROOT,file=FILE,line=9458).items()) and ob['sites'][0].get('end_line',9458) == 9458,
        'catalog_access_site_mismatch')
    for req in (rule['requires'], ob['requires']):
        require(set(req) == {'predicates'} and len(req['predicates']) == 1, 'unhandled_conjunctive_requirements')
        p = req['predicates'][0]
        require(p['expr'] == PREDICATE and p.get('on_failure') == 'error' and p.get('checked_by') == ['ops_cpu_valid']
            and p.get('evaluated_at') == dict(function=ROOT,file=FILE,line=9436) and 'captures' not in p,
            'unsupported_predicate_semantics')
    require(ROOT in graph['roots'] and graph['nodes'][ROOT]['kind'] == 'kfunc'
            and graph['nodes'][ROOT].get('file') == FILE, 'graph_root_binding')
    index, event = _one(list(enumerate(graph['nodes'][ROOT].get('events', []))),
        lambda x: (x[1].get('kind'),x[1].get('line'),x[1].get('field')) == ('write',9458,'rq.scx.cpuperf_target'), 'graph_write_event')
    require(event.get('expr') == 'rq' and event.get('op') == 'set', 'graph_access_binding')
    return index


def analyze(build_dir: Path, source_dir: Path, catalog: dict, graph: dict, *, root=ROOT,
            rule_id=RULE, obligation_id=OBLIGATION, semantics=Semantics.HISTORICAL, work_budget=100000):
    if not isinstance(semantics, Semantics):
        raise TypeError('explicit Semantics required')
    data = dict(root=root, rule=rule_id, obligation=obligation_id, semantics=semantics.value,
        catalog_sha256=fingerprint(catalog), graph_sha256=fingerprint(graph), historical_check='unknown',
        runtime_guard_protection='unknown', persistent_truth='unknown', aggregate_enforcement='unknown',
        locking_protection='unknown', hidden_accesses='unknown', interference='unknown',
        assurance_upgrade=False, experimental_execution=False, gaps=[],
        limitations=['exact_IR_normal_execution_only','build_association_is_attested_not_authenticated',
                     'opaque_helper_memory_and_lock_effects_unresolved','static_mechanism_alternatives_unresolved',
                     'C6_feasible_path_producer_acceptance_pending','no_whole_family_or_D7_claim'])
    try:
        index = _catalog(catalog, graph, root, rule_id, obligation_id)
        module, di, identities, manifest = _reference_inputs(build_dir, source_dir, SOURCES)
        config = (build_dir / '.config').read_text()
        require(all(k+'=y\n' in config for k in ('CONFIG_SCHED_CORE','CONFIG_SMP'))
                and '# CONFIG_DEBUG_PER_CPU_MAPS is not set\n' in config, 'unsupported_cpuperf_configuration')
        proof = derive(module, di, work_budget=work_budget)
        data.update(proof=proof, inputs={**identities,'manifest':sha(manifest)},
            source_files=SOURCES, source=dict(version=SOURCE_VERSION,commit=SOURCE_COMMIT), event_index=index,
            applicability=[dict(obligation=OBLIGATION,decision='applicable',reason='exact_root_and_actual_CFG_check_to_access')],
            historical_check='established', runtime_guard_protection=(
                'established_in_exact_IR' if semantics == Semantics.HISTORICAL else 'unknown'))
        if semantics == Semantics.PERSISTENT:
            data['gaps'].append('historical_validation_does_not_prove_persistent_truth')
    except jsonschema.ValidationError as exc:
        data['gaps'].append(f'schema: {exc.json_path}: {exc.message}')
    except (ValueError, OSError, KeyError) as exc:
        data['gaps'].append(str(exc))
    return _issue(data)
