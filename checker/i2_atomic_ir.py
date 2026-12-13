"""Bounded actual-IR witness for the finish_dispatch QSEQ ownership claim.

This establishes an implication at one successful CAS, not a C5 ModeledPath,
task lifetime, coherent buffer publication, or whole-root I2 enforcement.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json
import re

import jsonschema

from extractor.scxa_extract.fields import FieldResolver
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .idle_ir import Budget, CFG, _one, _reference_inputs, fingerprint, require, sha
from .runner import validate
from .state_policy import catalog_bindings

ROOT = 'scx_bpf_dsq_move_to_local___v2'
RULE = 'I2.ops_state.transitions'
OBLIGATION = 'claim_qseq'
FILE = 'kernel/sched/ext.c'
FIELD = 'task_struct.scx.ops_state'
SOURCES = {
    FILE: 'a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0',
    'kernel/sched/ext_internal.h': '4e77613b6c407dc27970319163903491ba6c6ff881ce65b06520ec029940116c',
}
_SEAL = object()
_LABEL = r'[A-Za-z0-9_.$-]+'
_BR = re.compile(r'br (?:label %(' + _LABEL + r')|i1 %' + _LABEL + r', label %(' + _LABEL + r'), label %(' + _LABEL + r'))')
_SWITCH = re.compile(r'i64 ([0-3]), label %(' + _LABEL + r')')


@dataclass(frozen=True)
class AtomicWitness:
    data: dict
    _seal: object

    def __post_init__(self):
        if self._seal is not _SEAL:
            raise TypeError('atomic witness must be recomputed by the pinned IR producer')
        object.__setattr__(self, '_snapshot', fingerprint(self.data))

    def to_dict(self):
        require(fingerprint(self.data) == self._snapshot, 'atomic_witness_modified_after_analysis')
        return json.loads(json.dumps(self.data, sort_keys=True, allow_nan=False))


def _cfg(function, budget):
    """Parse every block of this exact function; switch cases are IR records.

    An exit from finish_dispatch is terminal for the current buffer entry.
    The outer flush loop can process a *different* entry afterward.
    """
    blocks, closed = {}, set()
    for inst in function.instructions:
        budget.step()
        if inst.block not in blocks:
            require(inst.block not in closed, 'noncontiguous_flush_block')
            if blocks:
                closed.add(next(reversed(blocks)))
            blocks[inst.block] = []
        body = blocks[inst.block]
        require(not body or body[-1].opcode not in ('br', 'callbr', 'ret', 'unreachable'),
                'instruction_after_flush_terminator')
        body.append(inst)
    require(bool(blocks), 'empty_flush_function')
    edges = {}
    for name, body in blocks.items():
        end = body[-1]
        if end.opcode == 'br':
            match = _BR.fullmatch(end.text.split(', !', 1)[0])
            require(match is not None, 'unsupported_flush_branch')
            targets = tuple(x for x in match.groups() if x is not None)
        elif name == 'retry.i' and end.opcode == '],':
            head = _one(body, lambda i: i.opcode == 'switch', 'ops_state_switch')
            require(head.text.startswith('switch i64 %and.i, label %default.unreachable ['), 'unsupported_state_switch')
            cases = _SWITCH.findall('\n'.join(i.text for i in body))
            require(cases == [('3','finish_dispatch.exit'),('0','finish_dispatch.exit'),
                              ('2','sw.bb1.i'),('1','do.body.i.i')], 'unsupported_state_cases')
            targets = ('default.unreachable',) + tuple(x[1] for x in cases)
        elif end.opcode in ('ret','unreachable','unreachable,'):
            targets = ()
        else:
            raise ValueError('unsupported_flush_terminator:' + name + ':' + end.opcode)
        require(all(t in blocks for t in targets), 'unresolved_flush_successor')
        edges[name] = targets
    require('finish_dispatch.exit' in edges, 'missing_iteration_exit')
    # This cut is a scope boundary, not evidence that the outer loop stops.
    one_entry = dict(edges, **{'finish_dispatch.exit': ()})
    return CFG(next(iter(blocks)), tuple((b, s) for b, s in one_entry.items())), edges


def derive(module, di, *, work_budget=100000):
    require(type(work_budget) is int and work_budget > 0, 'invalid_work_budget')
    src = module.functions.get('scx_dsq_insert_commit')
    dst = module.functions.get('flush_dispatch_buf')
    require(src is not None and dst is not None, 'producer_or_consumer_definition_missing')
    budget = Budget(work_budget)
    cfg, full_edges = _cfg(dst, budget)
    edges = dict(cfg.edges)
    def one(fn, fragment, label):
        return _one(fn.instructions, lambda i: fragment in i.text, label)
    def at(inst, symbol, line):
        return any(f.sub.name == symbol and f.sub.file == FILE and f.line == line
                   for f in di.frames(inst.dbg))

    # Capture: task and masked encoded QSEQ in one indexed entry. Cursor is
    # incremented before payload stores, so coherence is deliberately unresolved.
    p_cursor_load = one(src, '%11 = load i32, ptr %cursor', 'producer_cursor_load')
    p_bound = one(src, '%cmp.not = icmp ult i32 %11, %12', 'producer_cursor_bound')
    p_bound_branch = one(src, 'br i1 %cmp.not, label %if.end14, label %if.then13',
                         'producer_cursor_bound_branch')
    p_inc = one(src, '%inc = add nuw i32 %11, 1', 'producer_cursor_increment')
    p_idx = one(src, '%idxprom = zext i32 %11 to i64', 'producer_slot_index')
    p_base = one(src, '%arrayidx = getelementptr [0 x %struct.scx_dsp_buf_ent]', 'producer_entry')
    p_addr = one(src, '%ops_state = getelementptr inbounds %struct.task_struct, ptr %p', 'producer_task_state')
    p_read = one(src, '%13 = load volatile i64, ptr %ops_state', 'producer_state_read')
    p_mask = one(src, '%and = and i64 %13, -4', 'producer_QSEQ_mask')
    p_task = one(src, 'store ptr %p, ptr %arrayidx', 'producer_task_store')
    p_qaddr = one(src, '%.compoundliteral.sroa.2.0.arrayidx.sroa_idx = getelementptr', 'producer_QSEQ_address')
    p_qseq = one(src, 'store i64 %and, ptr %.compoundliteral.sroa.2.0.arrayidx.sroa_idx', 'producer_QSEQ_store')
    cursor = one(src, 'store i32 %inc, ptr %cursor', 'producer_cursor')
    require(p_cursor_load.block == p_bound.block == p_bound_branch.block == 'if.end'
            and p_inc.block == p_idx.block == p_base.block == cursor.block == 'if.end14'
            and 'ptr %buf, i64 0, i64 %idxprom' in p_base.text
            and [src.instructions.index(i) for i in (p_cursor_load,p_bound,p_bound_branch,p_inc,cursor,p_idx,p_base)]
                == sorted(src.instructions.index(i) for i in
                          (p_cursor_load,p_bound,p_bound_branch,p_inc,cursor,p_idx,p_base)),
            'producer_cursor_slot_binding_or_bound_unproven')
    require(all(i.block == p_base.block for i in (p_addr,p_read,p_mask,p_task,p_qaddr,p_qseq,cursor))
            and [src.instructions.index(i) for i in (cursor,p_base,p_addr,p_read,p_mask,p_task,p_qaddr,p_qseq)]
                == sorted(src.instructions.index(i) for i in (cursor,p_base,p_addr,p_read,p_mask,p_task,p_qaddr,p_qseq)),
            'producer_entry_order_or_block_changed')
    require('ptr %arrayidx, i64 8' in p_qaddr.text
            and 'ptr %p, i64 0, i32 23, i32 2' in p_addr.text
            and at(p_task,'scx_dsq_insert_commit',8143)
            and at(p_mask,'scx_dsq_insert_commit',8145), 'producer_source_or_QSEQ_offset_mismatch')

    # Consumer loads the two fields from the same buf[index], then the CAS
    # addresses the loaded task's ops_state. This is SSA identity, not a proof
    # that a prior producer's entry remained coherent until flush.
    c_base = one(dst, '%arrayidx = getelementptr [0 x %struct.scx_dsp_buf_ent]', 'consumer_entry')
    c_task = one(dst, '%5 = load ptr, ptr %arrayidx', 'consumer_task')
    c_qaddr = one(dst, '%qseq = getelementptr [0 x %struct.scx_dsp_buf_ent]', 'consumer_QSEQ_address')
    c_qseq = one(dst, '%6 = load i64, ptr %qseq', 'consumer_QSEQ')
    address = one(dst, '%ops_state.i = getelementptr inbounds %struct.task_struct, ptr %5', 'CAS_task_address')
    old = one(dst, '%14 = load volatile i64, ptr %ops_state.i', 'CAS_prior_load')
    state = one(dst, '%and.i = and i64 %14, 3', 'state_mask')
    qmask = one(dst, '%and2.i = and i64 %14, -4', 'QSEQ_mask')
    equal = one(dst, '%cmp.not.i = icmp eq i64 %and2.i, %6', 'snapshot_equality')
    qbranch = one(dst, 'br i1 %cmp.not.i, label %if.end.i, label %finish_dispatch.exit', 'QSEQ_branch')
    sched = one(dst, '%cmp.i82.i = icmp eq ptr %15, %sch', 'scheduler_identity')
    sbranch = one(dst, 'br i1 %cmp.i82.i, label %if.end16.i, label %do.body.i', 'scheduler_branch')
    cas = one(dst, '%17 = tail call { i8, i64 } asm sideeffect', 'atomic_CAS')
    flag = one(dst, '%asmresult.i.i = extractvalue { i8, i64 } %17, 0', 'CAS_zero_flag')
    zero = one(dst, '%tobool.i.not.i = icmp eq i8 %asmresult.i.i, 0', 'CAS_flag_test')
    branch = one(dst, 'br i1 %tobool.i.not.i, label %retry.i.backedge, label %do.body30.i', 'CAS_outcome_branch')
    retry = _one(dst.instructions, lambda i: i.block=='retry.i.backedge' and
                 i.text.startswith('br label %retry.i,'), 'retry_edge')
    require('%buf, i64 0, i64 %indvars.iv' in c_base.text
            and '%buf, i64 0, i64 %indvars.iv, i32 1' in c_qaddr.text
            and c_task.block == c_qseq.block == c_base.block
            and at(c_task,'flush_dispatch_buf',2757), 'consumer_entry_identity_unresolved')
    require('ptr %5, i64 0, i32 23, i32 2' in address.text
            and 'ptr %ops_state.i' in old.text and at(old,'finish_dispatch',2695),
            'CAS_task_or_prior_word_mismatch')
    resolver = FieldResolver(module); resolver.start_function(dst)
    require(resolver.access(cas) == ('rmw', FIELD, True) and at(cas,'finish_dispatch',2724),
            'CAS_field_or_source_mismatch')
    require('lock cmpxchgq $3, $1' in cas.text and '={@ccz},=*m,={ax},r,*m,2,' in cas.text
            and '(ptr elementtype(i64) %ops_state.i, i64 3, ptr elementtype(i64) %ops_state.i, i64 %14)'
                in cas.text, 'unsupported_CAS_atomic_semantics')
    require((qbranch.block, sbranch.block, cas.block) == ('sw.bb1.i', 'if.end.i', 'if.end16.i')
            and flag.block == zero.block == branch.block == cas.block and '%17, 0' in flag.text,
            'CAS_flag_or_branch_mismatch')
    require(edges['retry.i.backedge'] == ('retry.i',) and retry.block == 'retry.i.backedge'
            and edges['if.end16.i'] == ('retry.i.backedge','do.body30.i'),
            'CAS_failure_retry_or_success_edge_changed')
    require(edges['retry.i'] == ('default.unreachable','finish_dispatch.exit','finish_dispatch.exit',
                                'sw.bb1.i','do.body.i.i')
            and edges['sw.bb1.i'] == ('if.end.i','finish_dispatch.exit')
            and edges['if.end.i'] == ('if.end16.i','do.body.i'),
            'state_QSEQ_or_scheduler_branch_changed')
    require(cfg.reaches(cfg.entry,cas.block,budget), 'CAS_unreachable')
    for edge, reason in [(('retry.i','sw.bb1.i'),'QUEUED_guard_bypass'),
                         (('sw.bb1.i','if.end.i'),'QSEQ_guard_bypass'),
                         (('if.end.i','if.end16.i'),'scheduler_guard_bypass')]:
        require(not cfg.reaches(cfg.entry,cas.block,budget,edge), reason)
    require(not cfg.reaches('finish_dispatch.exit',cas.block,budget)
            and not cfg.reaches('do.body.i',cas.block,budget), 'failure_reenters_same_entry')
    require(module.types.get('%struct.scx_dsp_buf_ent') == '{ ptr, i64, i64, i64 }',
            'unsupported_buffer_entry_layout')
    return dict(physical_function=dst.name, producer_function=src.name,
        source_site=dict(function='finish_dispatch',file=FILE,line=2724,end_line=2725),
        atomic_instruction=cas.text, atomic_block=cas.block,
        physical_field=FIELD, task_SSA='%5', expected_full_word_SSA='%14',
        snapshot_encoded_QSEQ_SSA='%6', qseq_relation='(%14 & -4) == %6',
        prior_state_relation='(%14 & 3) == 2 (QUEUED)',
        replacement_word=3, replacement_state='DISPATCHING', replacement_QSEQ=0,
        success_edge='if.end16.i -> do.body30.i when ccz != 0',
        failure_edge='if.end16.i -> retry.i.backedge -> retry.i when ccz == 0',
        producer_instructions=[i.text for i in (p_cursor_load,p_bound,p_bound_branch,p_inc,cursor,p_idx,
                                               p_base,p_addr,p_read,p_mask,p_task,p_qaddr,p_qseq)],
        consumer_instructions=[i.text for i in (c_base,c_task,c_qaddr,c_qseq,address,old,state,qmask,equal,
                                                qbranch,sched,sbranch,cas,flag,zero,branch,retry)],
        cfg_blocks=len(full_edges), cfg_edges=sum(map(len,full_edges.values())),
        conditional_implication='if this CAS succeeds for the loaded task and entry, its prior full word '
            'at the atomic comparison is QUEUED with encoded QSEQ equal to that loaded entry; '
            'the replacement is DISPATCHING with QSEQ zero',
        unresolved=['producer_reachability_from_selected_root','producer_consumer_buffer_coherence',
                    'task_lifetime_and_ownership',
                    'caller_CPU_context_and_interference','full_kfunc_path_and_cleanup',
                    'actual_CAS_success_not_observed'], work_used=work_budget-budget.remaining)


def _catalog_graph(catalog, graph):
    validate('catalog',catalog); validate('callgraph',graph)
    require(all((x['kernel_version'],x.get('kernel_commit')) == (SOURCE_VERSION,SOURCE_COMMIT)
                and not x.get('illustrative',False) for x in (catalog,graph)),
            'source_pin_or_illustrative_mismatch')
    rules=[r for f in catalog['invariants'] if f['id']=='I2' for r in f['rules'] if r['id']==RULE]
    require(len(rules)==1 and rules[0]['status']=='source_verified' and ROOT in rules[0]['applies_to'],
            'claim_rule_not_applicable')
    matches=catalog_bindings(catalog,root=ROOT,function='finish_dispatch',file=FILE,
                             line=2724,field=FIELD,kind='atomic',instance='p')
    require(len(matches)==1 and matches[0]['rule_id']==RULE and matches[0]['obligation_id']==OBLIGATION,
            'claim_obligation_missing_or_ambiguous')
    predicate=matches[0]['requires'].get('predicates',[])
    require(len(predicate)==1 and predicate[0].get('expr') ==
            '(opss & SCX_OPSS_STATE_MASK) == SCX_OPSS_QUEUED && (opss & SCX_OPSS_QSEQ_MASK) == qseq_at_dispatch'
            and predicate[0].get('on_failure')=='return'
            and predicate[0].get('evaluated_at')==dict(function='finish_dispatch',file=FILE,line=2697,end_line=2709)
            and len(predicate[0].get('captures',[]))==1
            and predicate[0]['captures'][0].get('function')=='scx_dsq_insert_commit'
            and predicate[0]['captures'][0].get('line')==8145,
            'unsupported_claim_conjuncts')
    require(ROOT in graph['roots'], 'claim_root_absent')
    for fn,target,line in ((ROOT,'flush_dispatch_buf',8530),('flush_dispatch_buf','finish_dispatch',2757)):
        require(fn in graph['nodes'] and len([e for e in graph['nodes'][fn].get('events',[])
            if (e.get('kind'),e.get('target'),e.get('line'))==('call',target,line)])==1,
            'claim_call_edge_missing_or_ambiguous')
    events=[(i,e) for i,e in enumerate(graph['nodes']['finish_dispatch'].get('events',[]))
            if (e.get('kind'),e.get('field'),e.get('op'),e.get('line')) ==
               ('atomic',FIELD,'cmpxchg',2724)]
    require(len(events)==1 and events[0][1].get('expr')=='p', 'claim_event_missing_or_ambiguous')
    return events[0][0]


def analyze(build_dir: Path, source_dir: Path, catalog: dict, graph: dict, *, work_budget=100000):
    """Return a recomputed conditional witness or explicit UNKNOWN; no trust flags."""
    result=dict(root=ROOT,family='I2',rule=RULE,obligation=OBLIGATION,
                status='unknown',scope='conditional_atomic_transition',
                family_verdict_claimed=False,C5_modeled_path_admitted=False,
                graph_sha256=fingerprint(graph),catalog_sha256=fingerprint(catalog),
                gaps=[],proof=None)
    try:
        index=_catalog_graph(catalog,graph)
        module,di,identities,manifest=_reference_inputs(Path(build_dir),Path(source_dir),SOURCES)
        config=(Path(build_dir)/'.config').read_text()
        require('CONFIG_X86_64=y\n' in config and 'CONFIG_SMP=y\n' in config,
                'unsupported_atomic_configuration')
        proof=derive(module,di,work_budget=work_budget)
        result.update(status='conditional_established',proof=proof,event_index=index,
                      inputs={**identities,'manifest':sha(manifest)},source_files=SOURCES,
                      source=dict(version=SOURCE_VERSION,commit=SOURCE_COMMIT),
                      gaps=list(proof['unresolved']))
    except jsonschema.ValidationError as exc:
        result['gaps'].append('schema:'+exc.json_path+':'+exc.message)
    except (ValueError,OSError,KeyError,TypeError) as exc:
        result['gaps'].append(str(exc))
    return AtomicWitness(result,_SEAL)
