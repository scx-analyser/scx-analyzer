"""Pinned-IR historical CPU validation proof for scx_bpf_kick_cpu -> scx_kick_cpu.

Recomputes CFG dominance, scheduler (%sch) propagation, exact this_rq per-CPU
address/SSA binding, flag-dependent `when` branch conditions, complete write
inventory, and the distinction between preventive ops_cpu_valid failure
(ext.c:8886) and report-only flag-conflict scx_error (ext.c:8909-8910) directly
from the pinned Linux v7.1 LLVM IR (build_policy.ll).
"""
from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path
import re

import jsonschema

from extractor.scxa_extract.fields import FieldResolver
from extractor.scxa_extract.ir import call_target
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .cpuperf_ir import SOURCES as CPUPERF_SOURCES, _ASM as CPUPERF_ASM, _JUMP, _QUOTED, _callbr
from .idle_ir import (
    Budget, CFG, Semantics, _bindings, _cfg_from, _issue, _one, _path_count,
    _reference_inputs, fingerprint, require, sha,
)
from .runner import validate

ROOT = "scx_bpf_kick_cpu"
HELPER = "scx_kick_cpu"
RULE = "I3.cpu_arg.kick_cpu"
FILE = "kernel/sched/ext.c"
PREDICATE = "ops_cpu_valid(sch, cpu, NULL)"
SCX_EXIT_ERROR = "i32 noundef 1024"

# (obligation_id, fieldref, source_line, scx_rq_gep_index, catalog_when)
OBLIGATIONS = (
    ("kick_if_idle", "rq.scx.cpus_to_kick_if_idle", 8919, 13, "flags & SCX_KICK_IDLE"),
    ("kick", "rq.scx.cpus_to_kick", 8921, 12, "!(flags & SCX_KICK_IDLE)"),
    ("kick_preempt", "rq.scx.cpus_to_preempt", 8924, 14, "!(flags & SCX_KICK_IDLE) && (flags & SCX_KICK_PREEMPT)"),
    ("kick_wait", "rq.scx.cpus_to_wait", 8926, 15, "!(flags & SCX_KICK_IDLE) && (flags & SCX_KICK_WAIT)"),
)

SOURCES = dict(CPUPERF_SOURCES)
_WRAPPER_ALLOWED_CALLS = frozenset({
    "__rcu_read_lock", "__rcu_read_unlock", "debug_lockdep_rcu_enabled",
    "rcu_is_watching", "lockdep_rcu_suspicious", "lock_acquire", "lock_release",
    "scx_prog_sched", HELPER,
})
_HELPER_ALLOWED_CALLS = frozenset({
    "scx_exit", "trace_hardirqs_off", "trace_hardirqs_on",
    "raw_spin_rq_trylock", "_raw_spin_unlock", "lock_is_held_type",
    "irq_work_queue",
})


def _dominates(cfg: CFG, positions: dict[int, int], definition, use, budget: Budget) -> None:
    if definition.block == use.block:
        require(positions[id(definition)] < positions[id(use)], "SSA_definition_after_use")
    else:
        removed = CFG(cfg.entry, tuple((b, () if b == definition.block else s) for b, s in cfg.edges))
        require(not removed.reaches(cfg.entry, use.block, budget), "SSA_definition_bypass")


def _verify_wrapper(module, di, budget: Budget) -> dict:
    require(ROOT in module.functions, "root_definition_missing")
    original = module.functions[ROOT]
    insts = original.instructions
    definitions = [i.result for i in insts if i.result]
    require(len(definitions) == len(set(definitions)), "duplicate_wrapper_SSA_definition")
    fn = replace(original, defs={i.result: i for i in insts if i.result})
    require(fn.args == ["%cpu", "%flags", "%aux"], "unsupported_kick_root_arguments")

    def at(inst, symbol: str, line: int) -> bool:
        return any(f.sub.name == symbol and f.line == line and f.sub.file == FILE for f in di.frames(inst.dbg))

    def no_callbr(code: str, inst):
        require(False, "unexpected_wrapper_callbr")

    cfg = _cfg_from(fn, budget, no_callbr)
    edges = dict(cfg.edges)
    positions = {id(i): n for n, i in enumerate(insts)}
    one = lambda pred, label: _one(insts, pred, label)

    sched = one(
        lambda i: i.result and "@scx_prog_sched(ptr noundef %aux)" in i.text and at(i, ROOT, 8950),
        "wrapper_scx_prog_sched",
    )
    null_cmp = one(
        lambda i: i.result and f"icmp eq ptr {sched.result}, null" in i.text and at(i, ROOT, 8951),
        "wrapper_sched_null_check",
    )
    null_br = one(
        lambda i: i.opcode == "br" and i.text.startswith(f"br i1 {null_cmp.result},") and at(i, ROOT, 8951),
        "wrapper_sched_null_branch",
    )
    _dominates(cfg, positions, sched, null_cmp, budget)
    _dominates(cfg, positions, null_cmp, null_br, budget)
    succs = edges[null_br.block]
    require(len(succs) == 2, "wrapper_sched_branch_not_binary")
    null_succ, nonnull_succ = succs[0], succs[1]

    resolver = FieldResolver(module)
    resolver.start_function(fn)
    calls = []
    for inst in insts:
        budget.step()
        require(inst.opcode not in ("atomicrmw", "cmpxchg"), "unexpected_wrapper_atomic")
        if inst.opcode == "store":
            require(resolver.access(inst) is None and ".__warned" in inst.text, "unexpected_wrapper_store")
        target = call_target(inst)
        if target is None:
            continue
        if target[0] == "asm":
            sig = fingerprint(_QUOTED.findall(inst.text))
            require(CPUPERF_ASM.get(sig) == "return_address_lea", "unexpected_wrapper_asm")
            continue
        require(target[0] == "direct", "unexpected_wrapper_indirect_call")
        if target[1].startswith("llvm."):
            continue
        require(target[1] in _WRAPPER_ALLOWED_CALLS, "unreviewed_wrapper_call:" + target[1])
        if target[1] == HELPER:
            require(
                f"@{HELPER}(ptr noundef nonnull {sched.result}, i32 noundef %cpu, i64 noundef %flags)" in inst.text
                and at(inst, ROOT, 8952),
                "kick_wrapper_argument_or_sched_mismatch",
            )
            _dominates(cfg, positions, sched, inst, budget)
            require(not cfg.reaches(cfg.entry, inst.block, budget, (null_br.block, nonnull_succ)),
                    "wrapper_helper_call_bypasses_sched_guard")
            require(not cfg.reaches(null_succ, inst.block, budget),
                    "wrapper_null_sched_reaches_helper")
            calls.append(inst.text)
    require(len(calls) == 1, "kick_wrapper_call_count_mismatch")
    return {
        "function": ROOT,
        "args": list(fn.args),
        "sched_SSA": sched.result,
        "helper_call": calls[0],
    }


def derive(module, di, *, work_budget: int = 100000) -> dict:
    """Derive CFG dominance, %sch identity, this_rq SSA binding, `when` flags, and scx_error roles."""
    require(type(work_budget) is int and work_budget > 0, "invalid_work_budget")
    budget = Budget(work_budget)
    wrapper = _verify_wrapper(module, di, budget)
    require(HELPER in module.functions, "helper_definition_missing")
    original = module.functions[HELPER]
    insts = original.instructions
    definitions = [i.result for i in insts if i.result]
    require(len(definitions) == len(set(definitions)), "duplicate_SSA_definition")
    fn = replace(original, defs={i.result: i for i in insts if i.result})
    require(fn.args == ["%sch", "%cpu", "%flags"], "unsupported_kick_helper_arguments")

    def at(inst, symbol: str, line: int) -> bool:
        return any(f.sub.name == symbol and f.line == line and f.sub.file == FILE for f in di.frames(inst.dbg))

    def branch(code: str, inst):
        targets = _callbr(code, inst)
        match = _JUMP.fullmatch(code)
        require(match is not None and match[1] == "__sched_core_enabled", "unsupported_kick_callbr_symbol")
        require(any(f.sub.name == "sched_core_enabled" and f.line == 1446
                    and f.sub.file == "kernel/sched/sched.h" for f in di.frames(inst.dbg)),
                "callbr_source_binding")
        return targets

    cfg = _cfg_from(fn, budget, branch)
    edges = dict(cfg.edges)
    positions = {id(i): n for n, i in enumerate(insts)}
    one = lambda pred, label: _one(insts, pred, label)

    # 1. ops_cpu_valid(%sch, %cpu, NULL) guard components and preventive scx_exit(%sch, SCX_EXIT_ERROR).
    lo = one(lambda i: "icmp sgt i32 %cpu, -1" in i.text, "CPU_lower_bound")
    nr = one(lambda i: "load i32, ptr @nr_cpu_ids," in i.text, "CPU_upper_limit")
    hi = one(lambda i: f"icmp ugt i32 {nr.result}, %cpu," in i.text, "CPU_upper_bound")
    bounds = one(lambda i: f"select i1 {lo.result}, i1 {hi.result}, i1 false" in i.text, "CPU_bounds_conjunction")
    range_branch = one(lambda i: i.text.startswith(f"br i1 {bounds.result},"), "CPU_bounds_branch")
    conv = one(lambda i: "zext nneg i32 %cpu to i64" in i.text, "CPU_index")
    possible = one(lambda i: 'asm sideeffect " btq' in i.text and "@__cpu_possible_mask," in i.text, "CPU_possible_bit")
    require(
        re.search(
            r'"=\{@ccc\},\*m,Ir,~\{memory\},~\{dirflag\},~\{fpsr\},~\{flags\}"'
            + r"\(ptr nonnull elementtype\(i64\) @__cpu_possible_mask, i64 "
            + re.escape(conv.result) + r"\) #\d+,",
            possible.text,
        ),
        "wrong_possible_bit_operands",
    )
    zero = one(lambda i: f"icmp eq i8 {possible.result}, 0" in i.text, "CPU_possible_test")
    possible_branch = one(lambda i: i.text.startswith(f"br i1 {zero.result},"), "CPU_possible_branch")
    require(at(range_branch, HELPER, 8886) and at(possible_branch, HELPER, 8886), "CPU_check_source_binding")

    for defn, use in [(nr, hi), (lo, bounds), (hi, bounds), (bounds, range_branch),
                      (conv, possible), (possible, zero), (zero, possible_branch)]:
        _dominates(cfg, positions, defn, use, budget)

    fail_calls = [
        i for i in insts
        if f"@scx_exit(ptr noundef %sch, {SCX_EXIT_ERROR}," in i.text
        and at(i, "ops_cpu_valid", 1103) and at(i, HELPER, 8886)
    ]
    require(len(fail_calls) == 1, "ops_cpu_valid_scx_error_missing_or_wrong_sch")
    error_call = fail_calls[0]
    checks = [(range_branch, 0, "CPU_range"), (possible_branch, 1, "CPU_possible")]
    for guard, success_index, name in checks:
        successors = edges[guard.block]
        require(len(successors) == 2, "guard_not_binary")
        failure = successors[1 - success_index]
        require(failure == error_call.block, "failure_branch_not_scx_error:" + name)

    # 2. Scheduler identity (%sch) in scx_bypassing(sch, cpu_of(this_rq)) at ext.c:8898.
    bypass_gep = one(
        lambda i: i.result and i.text.split(", !")[0] == f"{i.result} = getelementptr inbounds %struct.scx_sched, ptr %sch, i64 0, i32 4"
        and at(i, HELPER, 8898),
        "scx_bypassing_sch_binding",
    )

    # 3. Exact this_rq per-CPU address/SSA derivation at ext.c:8891 (__this_rq).
    this_off = one(
        lambda i: i.result and 'asm "movq %gs:$1, $0"' in i.text and "@this_cpu_off)" in i.text and at(i, HELPER, 8891),
        "this_cpu_off_read",
    )
    this_add = one(
        lambda i: i.result and f"add i64 {this_off.result}, ptrtoint (ptr @runqueues to i64)" in i.text and at(i, HELPER, 8891),
        "this_rq_offset_add",
    )
    this_rq = one(
        lambda i: i.result and f"inttoptr i64 {this_add.result} to ptr" in i.text and at(i, HELPER, 8891),
        "this_rq_pointer",
    )
    _dominates(cfg, positions, this_off, this_add, budget)
    _dominates(cfg, positions, this_add, this_rq, budget)

    # 4. Flag-dependent `when` branches and report-only flag-conflict diagnostic (ext.c:8906, 8909-8910, 8923, 8925).
    idle_and = one(lambda i: i.result and i.text.split(", !")[0] == f"{i.result} = and i64 %flags, 1" and at(i, HELPER, 8906), "flag_idle_and")
    idle_cmp = one(lambda i: i.result and f"icmp eq i64 {idle_and.result}, 0" in i.text and at(i, HELPER, 8906), "flag_idle_cmp")
    idle_br = one(lambda i: i.opcode == "br" and i.text.startswith(f"br i1 {idle_cmp.result},") and at(i, HELPER, 8906), "flag_idle_br")
    _dominates(cfg, positions, idle_and, idle_cmp, budget)
    _dominates(cfg, positions, idle_cmp, idle_br, budget)
    require(len(edges[idle_br.block]) == 2, "flag_idle_br_not_binary")
    not_idle_succ, idle_succ = edges[idle_br.block][0], edges[idle_br.block][1]

    misuse_and = one(lambda i: i.result and i.text.split(", !")[0] == f"{i.result} = and i64 %flags, 6" and at(i, HELPER, 8909), "flag_misuse_and")
    misuse_cmp = one(lambda i: i.result and f"icmp eq i64 {misuse_and.result}, 0" in i.text and at(i, HELPER, 8909), "flag_misuse_cmp")
    misuse_br = one(lambda i: i.opcode == "br" and i.text.startswith(f"br i1 {misuse_cmp.result},") and at(i, HELPER, 8909), "flag_misuse_br")
    _dominates(cfg, positions, misuse_and, misuse_cmp, budget)
    _dominates(cfg, positions, misuse_cmp, misuse_br, budget)
    require(len(edges[misuse_br.block]) == 2, "flag_misuse_br_not_binary")
    misuse_clean_succ, misuse_err_succ = edges[misuse_br.block][0], edges[misuse_br.block][1]
    misuse_calls = [
        i for i in insts
        if f"@scx_exit(ptr noundef %sch, {SCX_EXIT_ERROR}," in i.text and at(i, HELPER, 8910)
    ]
    require(len(misuse_calls) == 1 and misuse_calls[0].block == misuse_err_succ, "flag_misuse_scx_error_binding")
    misuse_call = misuse_calls[0]

    pre_and = one(lambda i: i.result and i.text.split(", !")[0] == f"{i.result} = and i64 %flags, 2" and at(i, HELPER, 8923), "flag_preempt_and")
    pre_cmp = one(lambda i: i.result and f"icmp eq i64 {pre_and.result}, 0" in i.text and at(i, HELPER, 8923), "flag_preempt_cmp")
    pre_br = one(lambda i: i.opcode == "br" and i.text.startswith(f"br i1 {pre_cmp.result},") and at(i, HELPER, 8923), "flag_preempt_br")
    _dominates(cfg, positions, pre_and, pre_cmp, budget)
    _dominates(cfg, positions, pre_cmp, pre_br, budget)
    require(len(edges[pre_br.block]) == 2, "flag_preempt_br_not_binary")
    no_pre_succ, pre_succ = edges[pre_br.block][0], edges[pre_br.block][1]

    wait_and = one(lambda i: i.result and i.text.split(", !")[0] == f"{i.result} = and i64 %flags, 4" and at(i, HELPER, 8925), "flag_wait_and")
    wait_cmp = one(lambda i: i.result and f"icmp eq i64 {wait_and.result}, 0" in i.text and at(i, HELPER, 8925), "flag_wait_cmp")
    wait_br = one(lambda i: i.opcode == "br" and i.text.startswith(f"br i1 {wait_cmp.result},") and at(i, HELPER, 8925), "flag_wait_br")
    _dominates(cfg, positions, wait_and, wait_cmp, budget)
    _dominates(cfg, positions, wait_cmp, wait_br, budget)
    require(len(edges[wait_br.block]) == 2, "flag_wait_br_not_binary")
    no_wait_succ, wait_succ = edges[wait_br.block][0], edges[wait_br.block][1]

    # 5. Complete write/call audit of scx_kick_cpu and exact this_rq GEP binding for all 4 obligations.
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    expected_by_field = {field: (oid, line, gep_idx, when_expr) for oid, field, line, gep_idx, when_expr in OBLIGATIONS}
    found: dict[str, list] = {oid: [] for oid, *_ in OBLIGATIONS}
    for inst in insts:
        budget.step()
        require(inst.opcode not in ("atomicrmw", "cmpxchg"), "unexpected_helper_atomic_opcode")
        if inst.opcode == "store":
            require(resolver.access(inst) is None and ".__warned" in inst.text, "unexpected_helper_store")
            continue
        target = call_target(inst)
        if target and target[0] == "direct" and not target[1].startswith("llvm."):
            require(target[1] in _HELPER_ALLOWED_CALLS, "unreviewed_helper_call:" + target[1])
        elif target and target[0] not in ("direct", "asm"):
            require(False, "unexpected_helper_indirect_call")
        if inst.opcode != "call":
            continue
        acc = resolver.access(inst)
        if acc is None:
            if target and target[0] == "asm":
                require("lock  btsq" not in inst.text and "btrq" not in inst.text, "unattributed_bit_mutation_asm")
            continue
        kind, field, _ = acc
        if kind == "read":
            continue
        require(field in expected_by_field, "unmodeled_tracked_write:" + field)
        oid, line, gep_idx, _ = expected_by_field[field]
        require(kind == "rmw" and "lock  btsq" in inst.text and at(inst, HELPER, line),
                "wrong_kick_bitop_or_site:" + oid)
        m_ptr = re.search(
            r"\(ptr elementtype\(i64\) (%[\w.$-]+), i64 " + re.escape(conv.result) + r"\)",
            inst.text,
        )
        require(m_ptr is not None, "wrong_kick_bit_operands:" + oid)
        ptr_ssa = m_ptr.group(1)
        require(ptr_ssa in fn.defs, "missing_kick_mask_gep:" + oid)
        gep_inst = fn.defs[ptr_ssa]
        expected_gep = f"{ptr_ssa} = getelementptr inbounds %struct.rq, ptr {this_rq.result}, i64 0, i32 16, i32 {gep_idx}"
        require(gep_inst.text.split(", !")[0] == expected_gep and at(gep_inst, HELPER, line),
                "wrong_this_rq_gep_binding:" + oid)
        _dominates(cfg, positions, this_rq, gep_inst, budget)
        _dominates(cfg, positions, gep_inst, inst, budget)
        _dominates(cfg, positions, conv, inst, budget)
        found[oid].append((inst, gep_inst))

    # 6. Verify dominance of ops_cpu_valid AND exact flag-dependent `when` conditions for every obligation.
    when_edges = {
        "kick_if_idle": (((idle_br.block, idle_succ), not_idle_succ),),
        "kick": (((idle_br.block, not_idle_succ), idle_succ),),
        "kick_preempt": (((idle_br.block, not_idle_succ), idle_succ), ((pre_br.block, pre_succ), None)),
        "kick_wait": (((idle_br.block, not_idle_succ), idle_succ), ((wait_br.block, wait_succ), None)),
    }
    obligations_out = {}
    total_prefixes = 0
    for oid, field, line, gep_idx, when_expr in OBLIGATIONS:
        require(len(found[oid]) == 1, "incomplete_kick_access:" + oid)
        access, gep_inst = found[oid][0]
        require(cfg.reaches(cfg.entry, access.block, budget), "unreachable_access:" + oid)
        witnesses = []
        for guard, success_index, name in checks:
            successors = edges[guard.block]
            success, failure = successors[success_index], successors[1 - success_index]
            require(not cfg.reaches(cfg.entry, access.block, budget, (guard.block, success)),
                    f"guard_bypass:{oid}:{name}")
            require(not cfg.reaches(failure, access.block, budget),
                    f"failure_continues_to_access:{oid}:{name}")
            witnesses.append(dict(
                predicate=PREDICATE, component=name, block=guard.block,
                success=success, failure=failure, failure_scx_error_block=error_call.block,
                instruction=guard.text,
            ))
        for req_edge, forbidden_start in when_edges[oid]:
            require(not cfg.reaches(cfg.entry, access.block, budget, req_edge),
                    f"when_condition_bypass:{oid}")
            if forbidden_start is not None:
                require(not cfg.reaches(forbidden_start, access.block, budget),
                        f"when_complement_reaches_access:{oid}")
        count, prefix = _path_count(cfg, access.block, budget)
        total_prefixes += count
        obligations_out[oid] = dict(
            obligation=oid, field=field, source_line=line, when=when_expr,
            block=access.block, instruction_index=insts.index(access),
            instruction=access.text, field_gep=gep_inst.text,
            this_rq_SSA=this_rq.result, bit_index_SSA=conv.result,
            structural_prefixes=count, prefix_blocks=sorted(prefix), checks=witnesses,
        )

    # 7. Prove report-only flag-conflict scx_error (ext.c:8910) DOES continue to kick_if_idle (:8919),
    # whereas preventive ops_cpu_valid failure (:8886) reaches NONE of the 4 writes.
    idle_access_block = found["kick_if_idle"][0][0].block
    require(cfg.reaches(misuse_call.block, idle_access_block, budget),
            "report_only_flag_conflict_did_not_continue_to_kick_if_idle")

    # 8. Confirm DWARF dbg.value bindings for ops_cpu_valid(sch, cpu, NULL) and this_rq.
    bindings = _bindings(module, di, fn)
    for scope, name, value in [
        ("ops_cpu_valid", "sch", "ptr %sch"),
        ("ops_cpu_valid", "cpu", "i32 %cpu"),
        ("ops_cpu_valid", "where", "ptr null"),
        (HELPER, "this_rq", "ptr " + this_rq.result),
    ]:
        values = {b[2] for b in bindings if b[:2] == (scope, name)} - {"ptr null", "ptr undef"}
        require(any(b[:3] == (scope, name, value) for b in bindings), "argument_binding:" + scope + "." + name)
        require(not (values - {value}), "ambiguous_argument_binding:" + scope + "." + name)

    return dict(
        wrapper=wrapper, cfg=asdict(cfg), basic_blocks=len(edges),
        edges=sum(map(len, edges.values())),
        obligations=obligations_out,
        this_rq_SSA=this_rq.result,
        this_rq_definitions=[this_off.text, this_add.text, this_rq.text],
        sch_bypass_gep=bypass_gep.text,
        scx_error_call=dict(block=error_call.block, instruction=error_call.text, line=1103, role="preventive"),
        report_only_flag_conflict=dict(
            block=misuse_call.block, instruction=misuse_call.text, line=8910,
            role="report_only_continues_to_kick_if_idle",
        ),
        structural_prefixes=total_prefixes,
        CPU_SSA="%cpu", index_SSA=conv.result,
        work_used=work_budget - budget.remaining,
    )


def _catalog(catalog: dict, graph: dict) -> dict[str, int]:
    validate("catalog", catalog)
    validate("callgraph", graph)
    for document in (catalog, graph):
        require(
            not document.get("illustrative", False)
            and (document["kernel_version"], document.get("kernel_commit")) == (SOURCE_VERSION, SOURCE_COMMIT),
            "source_pin_or_illustrative_mismatch",
        )
    rule = _one([r for f in catalog["invariants"] for r in f["rules"]], lambda r: r["id"] == RULE, "catalog_rule")
    require(rule["status"] == "source_verified" and rule.get("role") == "protection" and ROOT in rule["applies_to"],
            "catalog_rule_not_applicable")
    expected_oids = {oid for oid, *_ in OBLIGATIONS}
    actual_oids = {ob["id"] for ob in rule.get("obligations", [])}
    require(actual_oids == expected_oids, "kick_obligation_inventory_changed")
    by_id = {ob["id"]: ob for ob in rule["obligations"]}

    # Verify root -> helper direct call edge & event, plus complete reachable write inventory in callgraph.
    require(ROOT in graph["roots"] and graph["nodes"][ROOT]["kind"] == "kfunc"
            and graph["nodes"][ROOT].get("file") == FILE, "graph_root_binding")
    root_node = graph["nodes"][ROOT]
    require(not root_node.get("writes"), "unexpected_root_graph_writes")
    require("events" in root_node, "root_events_missing")
    require(not any(e.get("kind") in ("write", "atomic") for e in root_node["events"]),
            "unexpected_root_write_events")
    require(any(c.get("kind") == "direct" and c.get("target") == HELPER and c.get("line") == 8952
                for c in root_node.get("callees", [])), "root_to_helper_callee_edge_missing")
    require(any(e.get("kind") == "call" and e.get("target") == HELPER and e.get("line") == 8952
                for e in root_node["events"]), "root_to_helper_call_event_missing")

    require(HELPER in graph["nodes"] and graph["nodes"][HELPER]["kind"] == "internal"
            and graph["nodes"][HELPER].get("file") == FILE, "graph_helper_binding")
    helper_node = graph["nodes"][HELPER]
    require("events" in helper_node, "helper_events_missing")
    expected_fields = {field for _, field, *_ in OBLIGATIONS}
    helper_events = helper_node["events"]
    event_write_fields = [e.get("field") for e in helper_events if e.get("kind") in ("write", "atomic")]
    require(set(helper_node.get("writes", [])) == expected_fields
            and len(event_write_fields) == len(OBLIGATIONS)
            and set(event_write_fields) == expected_fields,
            "helper_graph_write_inventory_mismatch")

    # Ensure no other reachable callgraph node from ROOT has writes or indirect calls.
    seen, stack = set(), [ROOT]
    while stack:
        fn_name = stack.pop()
        if fn_name in seen:
            continue
        seen.add(fn_name)
        node = graph["nodes"].get(fn_name)
        require(node is not None and node["kind"] != "boundary", "opaque_boundary_in_kick_graph")
        if node["kind"] == "external":
            continue
        require("events" in node, "missing_events_in_kick_graph:" + fn_name)
        if fn_name != HELPER:
            require(not node.get("writes") and not any(
                e.get("kind") in ("write", "atomic") for e in node["events"]
            ), "unexpected_callee_writes_in_kick_graph:" + fn_name)
        for edge in node.get("callees", []):
            require(edge["kind"] == "direct", "indirect_call_in_kick_graph:" + fn_name)
            stack.append(edge["target"])

    event_indices = {}
    for oid, field, line, _, expected_when in OBLIGATIONS:
        ob = by_id[oid]
        sub = field.removeprefix("rq.")
        require(ob["access"] == dict(struct="rq", fields=[sub], op="atomic", instance="this_rq")
                and ob["basis"] == "checked" and ob.get("when") == expected_when,
                "unsupported_kick_catalog_access_or_when:" + oid)
        require(len(ob["sites"]) == 1 and ob["sites"][0].get("function") == HELPER
                and ob["sites"][0].get("file") == FILE and ob["sites"][0].get("line") == line
                and ob["sites"][0].get("end_line", line) == line, "catalog_access_site_mismatch:" + oid)
        req = ob["requires"]
        require(set(req) == {"predicates"} and len(req["predicates"]) == 1, "unhandled_conjunctive_requirements:" + oid)
        pred = req["predicates"][0]
        require(pred["expr"] == PREDICATE and pred.get("on_failure") == "return"
                and pred.get("checked_by") == ["ops_cpu_valid"]
                and pred.get("evaluated_at") == dict(function=HELPER, file=FILE, line=8886)
                and "captures" not in pred, "unsupported_predicate_semantics:" + oid)
        idx, ev = _one(
            list(enumerate(helper_events)),
            lambda x, l=line, f=field: (x[1].get("kind"), x[1].get("line"), x[1].get("field")) == ("atomic", l, f),
            "graph_atomic_event:" + oid,
        )
        require(ev.get("expr") == "this_rq" and ev.get("op") == "set_bit", "graph_access_binding:" + oid)
        event_indices[oid] = idx
    return event_indices


def analyze(build_dir: Path, source_dir: Path, catalog: dict, graph: dict, *,
            semantics: Semantics = Semantics.HISTORICAL, work_budget: int = 100000):
    if not isinstance(semantics, Semantics):
        raise TypeError("explicit Semantics required")
    data = dict(
        root=ROOT, helper=HELPER, rule=RULE,
        obligations=[oid for oid, *_ in OBLIGATIONS],
        semantics=semantics.value,
        catalog_sha256=fingerprint(catalog), graph_sha256=fingerprint(graph),
        historical_check="unknown", runtime_guard_protection="unknown",
        scx_error_on_failure="unknown", gaps=[],
        limitations=[
            "exact_IR_normal_execution_only",
            "build_association_is_attested_not_authenticated",
            "kick_flag_conflict_at_8910_is_reporting_only_not_preventive",
        ],
    )
    try:
        event_indices = _catalog(catalog, graph)
        module, di, identities, manifest = _reference_inputs(build_dir, source_dir, SOURCES)
        config = (build_dir / ".config").read_text(encoding="utf-8")
        require(all(k + "=y\n" in config for k in ("CONFIG_SCHED_CORE", "CONFIG_SMP"))
                and "# CONFIG_DEBUG_PER_CPU_MAPS is not set\n" in config, "unsupported_kick_configuration")
        proof = derive(module, di, work_budget=work_budget)
        data.update(
            proof=proof,
            inputs={**identities, "manifest": sha(manifest)},
            source_files=SOURCES,
            source=dict(version=SOURCE_VERSION, commit=SOURCE_COMMIT),
            event_indices=event_indices,
            historical_check="established",
            scx_error_on_failure="established",
            runtime_guard_protection=(
                "established_in_exact_IR" if semantics == Semantics.HISTORICAL else "unknown"
            ),
        )
        if semantics == Semantics.PERSISTENT:
            data["gaps"].append("historical_validation_does_not_prove_persistent_truth")
    except jsonschema.ValidationError as exc:
        data["gaps"].append(f"schema: {exc.json_path}: {exc.message}")
    except (ValueError, OSError, KeyError) as exc:
        data["gaps"].append(str(exc))
    return _issue(data)
