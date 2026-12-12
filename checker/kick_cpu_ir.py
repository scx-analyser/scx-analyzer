"""Pinned-IR historical CPU validation proof for scx_bpf_kick_cpu -> scx_kick_cpu.

Recomputes CFG dominance and SSA operand identity for all four I3.cpu_arg.kick_cpu
obligations directly from the pinned Linux v7.1 LLVM IR (build_policy.ll), and
verifies that failing branches invoke scx_exit(SCX_EXIT_ERROR) and cannot reach
any of the four kick-mask bit writes.
"""
from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path
import re

import jsonschema

from extractor.scxa_extract.fields import FieldResolver
from extractor.scxa_extract.ir import call_target
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .cpuperf_ir import SOURCES as CPUPERF_SOURCES, _JUMP, _callbr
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

OBLIGATIONS = (
    ("kick_if_idle", "rq.scx.cpus_to_kick_if_idle", 8919),
    ("kick", "rq.scx.cpus_to_kick", 8921),
    ("kick_preempt", "rq.scx.cpus_to_preempt", 8924),
    ("kick_wait", "rq.scx.cpus_to_wait", 8926),
)

SOURCES = dict(CPUPERF_SOURCES)


def _dominates(cfg: CFG, positions: dict[int, int], definition, use, budget: Budget) -> None:
    if definition.block == use.block:
        require(positions[id(definition)] < positions[id(use)], "SSA_definition_after_use")
    else:
        removed = CFG(cfg.entry, tuple((b, () if b == definition.block else s) for b, s in cfg.edges))
        require(not removed.reaches(cfg.entry, use.block, budget), "SSA_definition_bypass")


def _verify_wrapper(module, di, budget: Budget) -> dict:
    require(ROOT in module.functions, "root_definition_missing")
    fn = module.functions[ROOT]
    require(fn.args == ["%cpu", "%flags", "%aux"], "unsupported_kick_root_arguments")
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    calls = []
    for inst in fn.instructions:
        budget.step()
        if inst.opcode in ("store", "atomicrmw", "cmpxchg"):
            field = resolver.access(inst)
            require(field is None, "unexpected_root_tracked_write")
        target = call_target(inst)
        if target == ("direct", HELPER):
            require(f"@{HELPER}(ptr noundef nonnull " in inst.text and ", i32 noundef %cpu, i64 noundef %flags)" in inst.text,
                    "kick_wrapper_argument_mismatch")
            require(any(f.sub.name == ROOT and f.line == 8952 and f.sub.file == FILE for f in di.frames(inst.dbg)),
                    "kick_wrapper_call_site_mismatch")
            calls.append(inst.text)
    require(len(calls) == 1, "kick_wrapper_call_count_mismatch")
    return {"function": ROOT, "args": list(fn.args), "helper_call": calls[0]}


def derive(module, di, *, work_budget: int = 100000) -> dict:
    """Derive CFG dominance, SSA CPU-index identity, and scx_error failure-branch evidence."""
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

    # Verify ops_cpu_valid failure block invokes scx_exit(SCX_EXIT_ERROR) and never reaches any write.
    fail_calls = [
        i for i in insts
        if "@scx_exit(" in i.text and SCX_EXIT_ERROR in i.text
        and at(i, "ops_cpu_valid", 1103) and at(i, HELPER, 8886)
    ]
    require(len(fail_calls) == 1, "ops_cpu_valid_scx_error_missing")
    error_call = fail_calls[0]
    checks = [(range_branch, 0, "CPU_range"), (possible_branch, 1, "CPU_possible")]
    for guard, success_index, name in checks:
        successors = edges[guard.block]
        require(len(successors) == 2, "guard_not_binary")
        failure = successors[1 - success_index]
        require(failure == error_call.block, "failure_branch_not_scx_error:" + name)

    # Locate all tracked writes/atomics in scx_kick_cpu and match them 1-to-1 to the four obligations.
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    expected_by_field = {field: (oid, line) for oid, field, line in OBLIGATIONS}
    found: dict[str, list] = {oid: [] for oid, _, _ in OBLIGATIONS}
    for inst in insts:
        budget.step()
        if inst.opcode not in ("store", "atomicrmw", "cmpxchg", "call"):
            continue
        acc = resolver.access(inst)
        if acc is None:
            continue
        kind, field, _ = acc
        if kind == "read":
            continue
        require(field in expected_by_field, "unmodeled_tracked_write:" + field)
        oid, line = expected_by_field[field]
        require(kind == "rmw" and "lock  btsq" in inst.text and at(inst, HELPER, line),
                "wrong_kick_bitop_or_site:" + oid)
        require(f", i64 {conv.result})" in inst.text, "wrong_kick_bit_index_ssa:" + oid)
        _dominates(cfg, positions, conv, inst, budget)
        found[oid].append(inst)

    obligations_out = {}
    total_prefixes = 0
    for oid, field, line in OBLIGATIONS:
        require(len(found[oid]) == 1, "incomplete_kick_access:" + oid)
        access = found[oid][0]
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
        count, prefix = _path_count(cfg, access.block, budget)
        total_prefixes += count
        obligations_out[oid] = dict(
            obligation=oid, field=field, source_line=line, block=access.block,
            instruction_index=insts.index(access), instruction=access.text,
            bit_index_SSA=conv.result, structural_prefixes=count,
            prefix_blocks=sorted(prefix), checks=witnesses,
        )

    # Confirm bindings via DWARF dbg.value metadata.
    bindings = _bindings(module, di, fn)
    for scope, name, value in [("ops_cpu_valid", "cpu", "i32 %cpu"), ("ops_cpu_valid", "where", "ptr null")]:
        values = {b[2] for b in bindings if b[:2] == (scope, name)} - {"ptr null", "ptr undef"}
        require(any(b[:3] == (scope, name, value) for b in bindings), "argument_binding:" + scope + "." + name)
        require(not (values - {value}), "ambiguous_argument_binding:" + scope + "." + name)

    return dict(
        wrapper=wrapper, cfg=asdict(cfg), basic_blocks=len(edges),
        edges=sum(map(len, edges.values())),
        obligations=obligations_out,
        scx_error_call=dict(block=error_call.block, instruction=error_call.text, line=1103),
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
    expected_oids = {oid for oid, _, _ in OBLIGATIONS}
    actual_oids = {ob["id"] for ob in rule.get("obligations", [])}
    require(actual_oids == expected_oids, "kick_obligation_inventory_changed")
    by_id = {ob["id"]: ob for ob in rule["obligations"]}
    require(ROOT in graph["roots"] and graph["nodes"][ROOT]["kind"] == "kfunc"
            and graph["nodes"][ROOT].get("file") == FILE, "graph_root_binding")
    require(HELPER in graph["nodes"] and graph["nodes"][HELPER]["kind"] == "internal"
            and graph["nodes"][HELPER].get("file") == FILE, "graph_helper_binding")
    event_indices = {}
    helper_events = graph["nodes"][HELPER].get("events", [])
    for oid, field, line in OBLIGATIONS:
        ob = by_id[oid]
        sub = field.removeprefix("rq.")
        require(ob["access"] == dict(struct="rq", fields=[sub], op="atomic", instance="this_rq")
                and ob["basis"] == "checked", "unsupported_kick_catalog_access:" + oid)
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
        obligations=[oid for oid, _, _ in OBLIGATIONS],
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
