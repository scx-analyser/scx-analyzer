"""Sound family-level enforcement classification and independent structural verification.

Combines source-authenticated v7.1 context/registration policy (derived directly from
pinned kernel sources + C2) with call-graph write-freedom checks and pinned-IR CFG/SSA
proofs. Never reads catalog enforcement.expected/mechanisms as proof inputs, and never
promotes incomplete or draft-covered families.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import re

from extractor.scxa_extract.debuginfo import DebugInfo
from extractor.scxa_extract.fields import FieldResolver
from extractor.scxa_extract.ir import call_target, parse_module

from .context import (
    KfuncGroup, LockState, Permission, ProgramType, SOURCE_COMMIT, SOURCE_VERSION,
    SourceReference, audit_callback_coverage, callback_inventory, get_context,
)
from .enforcement import graph_digest
from .idle_ir import SourceDebug
from .runner import ROOT, validate

POLICY_SOURCES = {
    "kernel/sched/ext.c": "a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0",
    "kernel/sched/ext_idle.c": "6da814d949fc9bb01665503ffed3338a3c2ea5178cea29969543182e801a27a7",
    "kernel/sched/ext_internal.h": "4e77613b6c407dc27970319163903491ba6c6ff881ce65b06520ec029940116c",
}

IR_ARTIFACTS = {
    "kernel/sched/build_policy.ll": "b459386730dcc4fe370dc577b8ba0bd607d8a810ff66b32a745f26450ac6ba6f",
    ".config": "eff72ca65cb9d386713c2a4fc5a3b16e764c1f2fcf96593cec17269f126ceae4",
    "ir-manifest.txt": "6c793049da2ea0cebbdf3c6dabe1b76b7795027036aeccbf31cec2b7d18975f7",
}

SET_TO_GROUP = {
    "scx_kfunc_ids_any": KfuncGroup.ANY,
    "scx_kfunc_ids_cpu_release": KfuncGroup.CPU_RELEASE,
    "scx_kfunc_ids_dispatch": KfuncGroup.DISPATCH,
    "scx_kfunc_ids_enqueue_dispatch": KfuncGroup.ENQUEUE,
    "scx_kfunc_ids_idle": KfuncGroup.IDLE,
    "scx_kfunc_ids_select_cpu": KfuncGroup.SELECT_CPU,
    "scx_kfunc_ids_unlocked": KfuncGroup.UNLOCKED,
}

# Externals explicitly verified to perform no shared scheduler-state writes.
READONLY_EXTERNALS = frozenset({
    "arch_scale_cpu_capacity",
    "bcmp",
    "bpf_prog_get_assoc_struct_ops",
    "rcu_read_lock_any_held",
    "rht_bucket_nested",
    "sched_clock_cpu",
})

STATIC_MECHANISMS = frozenset({"kfunc_set", "verifier"})
RUNTIME_MECHANISMS = frozenset({"lock", "guard", "atomic", "scx_error", "kf_mask"})
DETECTION_MECHANISMS = frozenset({"lockdep", "warn"})
ALL_KNOWN_MECHANISMS = STATIC_MECHANISMS | RUNTIME_MECHANISMS | DETECTION_MECHANISMS
SCX_EXIT_ERROR = "i32 noundef 1024"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strip_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)


def _pinned_version_commit() -> tuple[str, str]:
    version = (ROOT / "KERNEL_VERSION").read_text(encoding="utf-8").strip()
    commit = (ROOT / "KERNEL_COMMIT").read_text(encoding="utf-8").strip()
    if (version, commit) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("repository kernel pin does not match v7.1 model")
    return version, commit


@dataclass(frozen=True)
class KfuncRegistration:
    kfunc: str
    kfunc_set: str
    flags: tuple[str, ...]
    config: str | None
    file: str
    line: int


@dataclass(frozen=True)
class SourcePolicy:
    source_files: dict[str, str]
    registrations: dict[str, tuple[KfuncRegistration, ...]]
    set_prog_types: dict[str, frozenset[str]]
    set_filters: dict[str, str]
    sleepable_callbacks: frozenset[str]
    kfunc_params: dict[str, str]
    callbacks: tuple[str, ...]


def _parse_btf_sets(text: str, rel_file: str) -> tuple[list[KfuncRegistration], dict[str, str]]:
    regs: list[KfuncRegistration] = []
    filters: dict[str, str] = {}
    current_set: str | None = None
    configs: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = re.sub(r"/\*.*?\*/|//.*", "", raw).strip()
        if not line:
            continue
        if line.startswith("#ifdef "):
            configs.append(line.split()[1])
            continue
        if line.startswith("#endif"):
            if configs:
                configs.pop()
            continue
        m_start = re.match(r"BTF_KFUNCS_START\((\w+)\)", line)
        if m_start:
            current_set = m_start.group(1)
            continue
        if re.match(r"BTF_KFUNCS_END\((\w+)\)", line):
            current_set = None
            continue
        if current_set is not None:
            m_id = re.match(r"BTF_ID_FLAGS\(\s*func\s*,\s*(\w+)\s*(?:,\s*([^)]*))?\)", line)
            if m_id:
                name = m_id.group(1)
                raw_flags = m_id.group(2) or ""
                flags = tuple(sorted(f.strip() for f in raw_flags.split("|") if f.strip()))
                cfg = " && ".join(configs) if configs else None
                regs.append(KfuncRegistration(name, current_set, flags, cfg, rel_file, lineno))

    cleaned = _strip_comments(text)
    for m in re.finditer(r"struct\s+btf_kfunc_id_set\s+(\w+)\s*=\s*\{(.*?)\};", cleaned, flags=re.S):
        var_name, body = m.group(1), m.group(2)
        m_set = re.search(r"\.set\s*=\s*&(\w+)", body)
        m_flt = re.search(r"\.filter\s*=\s*(\w+)", body)
        if m_set and m_flt:
            filters[m_set.group(1)] = m_flt.group(1)
            filters[var_name] = m_set.group(1)
    return regs, filters


def _parse_registrations(text: str, set_var_map: dict[str, str]) -> dict[str, set[str]]:
    cleaned = _strip_comments(text)
    out: dict[str, set[str]] = {}
    for m in re.finditer(
        r"register_btf_kfunc_id_set\(\s*(BPF_PROG_TYPE_\w+)\s*,\s*&(\w+)\s*\)", cleaned, flags=re.S
    ):
        prog_type, var_name = m.group(1), m.group(2)
        ids_name = set_var_map.get(var_name)
        if ids_name is None:
            raise ValueError(f"unmapped btf_kfunc_id_set variable: {var_name}")
        out.setdefault(ids_name, set()).add(prog_type)
    return out


def _verify_context_filter_source(ext_c: str) -> None:
    cleaned = _strip_comments(ext_c)
    m = re.search(r"int\s+scx_kfunc_context_filter\s*\([^)]*\)\s*\{(.*?)^\}", cleaned, flags=re.S | re.M)
    if m is None:
        raise ValueError("scx_kfunc_context_filter not found in pinned ext.c")
    body = m.group(1)
    required_fragments = (
        "btf_id_set8_contains(&scx_kfunc_ids_unlocked, kfunc_id)",
        "btf_id_set8_contains(&scx_kfunc_ids_select_cpu, kfunc_id)",
        "btf_id_set8_contains(&scx_kfunc_ids_enqueue_dispatch, kfunc_id)",
        "btf_id_set8_contains(&scx_kfunc_ids_dispatch, kfunc_id)",
        "btf_id_set8_contains(&scx_kfunc_ids_cpu_release, kfunc_id)",
        "btf_id_set8_contains(&scx_kfunc_ids_idle, kfunc_id)",
        "btf_id_set8_contains(&scx_kfunc_ids_any, kfunc_id)",
        "if (prog->type == BPF_PROG_TYPE_SYSCALL)",
        "if (prog->type != BPF_PROG_TYPE_STRUCT_OPS)",
        "if (prog->aux->st_ops != &bpf_sched_ext_ops)",
        "if (in_any || in_idle)",
        "SCX_KF_ALLOW_UNLOCKED",
        "SCX_KF_ALLOW_CPU_RELEASE",
        "SCX_KF_ALLOW_DISPATCH",
        "SCX_KF_ALLOW_ENQUEUE",
        "SCX_KF_ALLOW_SELECT_CPU",
        "return -EACCES;",
    )
    for frag in required_fragments:
        if frag not in body:
            raise ValueError(f"scx_kfunc_context_filter source mismatch: missing {frag!r}")


def _parse_sleepable_callbacks(ext_c: str) -> frozenset[str]:
    cleaned = _strip_comments(ext_c)
    m = re.search(r"static\s+int\s+bpf_scx_check_member\s*\([^)]*\)\s*\{(.*?)^\}", cleaned, flags=re.S | re.M)
    if m is None:
        raise ValueError("bpf_scx_check_member not found in pinned ext.c")
    body = m.group(1)
    sw = re.search(r"switch\s*\(\s*moff\s*\)\s*\{(.*?)default\s*:\s*if\s*\(\s*prog->sleepable\s*\)\s*return\s+-EINVAL\s*;",
                   body, flags=re.S)
    if sw is None:
        raise ValueError("bpf_scx_check_member sleepable switch not found")
    return frozenset(re.findall(r"offsetof\(\s*struct\s+sched_ext_ops\s*,\s*(\w+)\s*\)", sw.group(1)))


def _parse_kfunc_signatures(text: str) -> dict[str, str]:
    cleaned = _strip_comments(text)
    sigs: dict[str, str] = {}
    for m in re.finditer(r"__bpf_kfunc\s+[^\n(]+\b(\w+)\s*\(([^)]*)\)\s*\{", cleaned, flags=re.S):
        sigs[m.group(1)] = " ".join(m.group(2).split())
    return sigs


def extract_source_policy(source_dir: Path) -> SourcePolicy:
    """Authenticate pinned v7.1 sources and independently extract BTF/filter/callback policy."""
    _pinned_version_commit()
    source_dir = Path(source_dir)
    verified: dict[str, str] = {}
    texts: dict[str, str] = {}
    for rel, expected_sha in POLICY_SOURCES.items():
        path = source_dir / rel
        if not path.is_file():
            raise ValueError(f"missing pinned policy source: {rel}")
        actual = _sha256_file(path)
        if actual != expected_sha:
            raise ValueError(f"pinned policy source hash mismatch: {rel}")
        verified[rel] = actual
        texts[rel] = path.read_text(encoding="utf-8")

    ext_c = texts["kernel/sched/ext.c"]
    ext_idle_c = texts["kernel/sched/ext_idle.c"]
    ext_internal_h = texts["kernel/sched/ext_internal.h"]

    callbacks = audit_callback_coverage(
        ext_internal_h, ext_c, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
    )
    _verify_context_filter_source(ext_c)
    sleepable = _parse_sleepable_callbacks(ext_c)

    regs_ext, filters_ext = _parse_btf_sets(ext_c, "kernel/sched/ext.c")
    regs_idle, filters_idle = _parse_btf_sets(ext_idle_c, "kernel/sched/ext_idle.c")
    all_filters = {**filters_ext, **filters_idle}
    set_filters = {k: v for k, v in all_filters.items() if k.startswith("scx_kfunc_ids_")}
    var_map = {k: v for k, v in all_filters.items() if k.startswith("scx_kfunc_set_")}
    if set(set_filters) != set(SET_TO_GROUP) or any(f != "scx_kfunc_context_filter" for f in set_filters.values()):
        raise ValueError("unexpected BTF kfunc set or filter binding in pinned sources")

    prog_types: dict[str, set[str]] = {}
    for txt in (ext_c, ext_idle_c):
        for set_name, pts in _parse_registrations(txt, var_map).items():
            prog_types.setdefault(set_name, set()).update(pts)
    if set(prog_types) != set(SET_TO_GROUP):
        raise ValueError("incomplete register_btf_kfunc_id_set extraction from pinned sources")

    by_kfunc: dict[str, list[KfuncRegistration]] = {}
    for reg in regs_ext + regs_idle:
        by_kfunc.setdefault(reg.kfunc, []).append(reg)

    kfunc_params = {**_parse_kfunc_signatures(ext_c), **_parse_kfunc_signatures(ext_idle_c)}

    return SourcePolicy(
        source_files=verified,
        registrations={k: tuple(v) for k, v in sorted(by_kfunc.items())},
        set_prog_types={k: frozenset(v) for k, v in prog_types.items()},
        set_filters=set_filters,
        sleepable_callbacks=sleepable,
        kfunc_params=kfunc_params,
        callbacks=callbacks,
    )


def _applicable_rules(catalog: dict, family_id: str, root: str) -> list[dict]:
    for fam in catalog["invariants"]:
        if fam["id"] == family_id:
            return [r for r in fam["rules"] if root in r["applies_to"] or "*" in r["applies_to"]]
    return []


def _expected_class_from_mechanisms(mechanisms: set[str], excluded_phases: set[str]) -> str:
    has_static = bool(mechanisms & STATIC_MECHANISMS)
    has_runtime = bool(mechanisms & RUNTIME_MECHANISMS)
    static_known = has_static or ("static" in excluded_phases)
    runtime_known = has_runtime or ("runtime" in excluded_phases)
    if not (static_known and runtime_known):
        return "unknown"
    if has_static and has_runtime:
        return "static+runtime"
    if has_static:
        return "static"
    if has_runtime:
        return "runtime"
    return "none"


def _reachable_callgraph_audit(graph: dict, root: str) -> dict:
    """Inspect every reachable node from root in the extracted call graph."""
    nodes = graph["nodes"]
    seen, stack = set(), [root]
    writes: list[tuple[str, str]] = []
    locks: list[tuple[str, str, str | None]] = []
    asserts: list[tuple[str, str, str | None]] = []
    indirects: list[tuple[str, str]] = []
    boundaries: list[str] = []
    externals: list[str] = []
    missing_events: list[str] = []
    while stack:
        fn = stack.pop()
        if fn in seen:
            continue
        seen.add(fn)
        node = nodes.get(fn)
        if node is None:
            missing_events.append(fn)
            continue
        kind = node["kind"]
        if kind == "boundary":
            boundaries.append(fn)
            continue
        if kind == "external":
            externals.append(fn)
            continue
        if "events" not in node:
            missing_events.append(fn)
        for field in node.get("writes", []):
            writes.append((fn, field))
        for ev in node.get("events", []):
            ek = ev["kind"]
            if ek in ("lock", "unlock"):
                locks.append((fn, ek, ev.get("lock")))
            elif ek in ("assert_held", "assert_not_held"):
                asserts.append((fn, ek, ev.get("lock")))
        for edge in node.get("callees", []):
            if edge["kind"] == "indirect":
                indirects.append((fn, edge["target"]))
            else:
                stack.append(edge["target"])
    return dict(
        nodes=sorted(seen),
        writes=sorted(writes),
        locks=sorted(locks),
        asserts=sorted(asserts),
        indirects=sorted(indirects),
        boundaries=sorted(boundaries),
        externals=sorted(externals),
        missing_events=sorted(missing_events),
    )


def _c2_allowed_callbacks_for_sets(set_names: set[str], policy: SourcePolicy) -> set[str]:
    groups = {SET_TO_GROUP[s] for s in set_names}
    enabled = ("CONFIG_EXT_GROUP_SCHED",)
    allowed: set[str] = set()
    for spec in callback_inventory():
        ctx = get_context(
            spec.name, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
            program_type=ProgramType.STRUCT_OPS, scx_attachment=True, enabled_configs=enabled,
        )
        if ctx.permission_for_groups(groups, complete=True) == Permission.ALLOWED:
            allowed.add("ops." + spec.name)
    return allowed


def _verify_context_alternative(alt: dict, reg_sets: set[str], policy: SourcePolicy, *,
                                sleepable_only: bool = False) -> tuple[bool, list[str]]:
    gaps: list[str] = []
    req_sets = set(alt.get("kfunc_sets", []))
    if req_sets:
        if not req_sets.issubset(reg_sets):
            gaps.append(f"missing_source_kfunc_set:{sorted(req_sets - reg_sets)}")
            return False, gaps
    target_sets = req_sets if req_sets else reg_sets
    req_pts = set(alt.get("program_types", []))
    if req_pts:
        actual_pts: set[str] = set()
        for s in target_sets:
            actual_pts |= policy.set_prog_types[s]
        if req_sets and actual_pts != req_pts:
            gaps.append(f"program_types_mismatch:actual={sorted(actual_pts)}:req={sorted(req_pts)}")
        elif not req_sets and not actual_pts.issubset(req_pts):
            gaps.append(f"program_types_not_subset:actual={sorted(actual_pts)}:req={sorted(req_pts)}")
    if "callbacks" in alt:
        req_cbs = set(alt["callbacks"])
        actual_cbs = _c2_allowed_callbacks_for_sets(target_sets, policy)
        if sleepable_only:
            actual_cbs &= {"ops." + cb for cb in policy.sleepable_callbacks}
        if actual_cbs != req_cbs:
            gaps.append(f"callbacks_mismatch:missing={sorted(req_cbs - actual_cbs)}:extra={sorted(actual_cbs - req_cbs)}")
    return not gaps, gaps


def _verify_ir_build(build_dir: Path, source_dir: Path) -> tuple[object, DebugInfo, dict[str, str]]:
    """Verify exact pinned IR artifacts and parse build_policy.ll once."""
    build_dir = Path(build_dir)
    digests: dict[str, str] = {}
    for rel, expected in IR_ARTIFACTS.items():
        path = build_dir / rel
        if not path.is_file():
            raise ValueError(f"missing pinned IR artifact: {rel}")
        actual = _sha256_file(path)
        if actual != expected:
            raise ValueError(f"pinned IR artifact hash mismatch: {rel}")
        digests[rel] = actual
    module = parse_module(build_dir / "kernel/sched/build_policy.ll")
    return module, SourceDebug(module, Path(source_dir)), digests


def _verify_locked_rq_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    fn = module.functions.get("scx_bpf_locked_rq")
    if fn is None or fn.args != ["%aux"]:
        return False, ["locked_rq_ir_missing_or_wrong_args"], []
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    guard_br = None
    err_call = None
    for inst in fn.instructions:
        if inst.opcode in ("store", "atomicrmw", "cmpxchg"):
            acc = resolver.access(inst)
            if acc is not None:
                return False, [f"unexpected_locked_rq_write:{acc[1]}"], []
        frames = di.frames(inst.dbg) if inst.dbg else ()
        if inst.opcode == "br" and any(f.sub.name == "scx_bpf_locked_rq" and f.line == 9581 for f in frames):
            guard_br = inst
        if "@scx_exit(" in inst.text and SCX_EXIT_ERROR in inst.text and any(
            f.sub.name == "scx_bpf_locked_rq" and f.line == 9582 for f in frames
        ):
            err_call = inst
    if guard_br is None or err_call is None:
        return False, ["locked_rq_guard_or_scx_error_missing_in_ir"], []
    m = re.match(r"br i1 %[\w.$-]+,\s*label %([\w.$-]+),\s*label %([\w.$-]+)", guard_br.text)
    if m is None or err_call.block not in (m.group(1), m.group(2)):
        return False, ["locked_rq_guard_branch_does_not_target_scx_error"], []
    ev = [
        {"function": "scx_bpf_locked_rq", "file": "kernel/sched/ext.c", "line": 9581,
         "detail": "IR guard checks scx_locked_rq() != NULL and returns NULL on failure"},
        {"function": "scx_bpf_locked_rq", "file": "kernel/sched/ext.c", "line": 9582,
         "detail": "IR failure branch invokes scx_exit(SCX_EXIT_ERROR)"},
    ]
    return True, [], ev


def _verify_dispatch_cancel_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    fn = module.functions.get("scx_bpf_dispatch_cancel")
    if fn is None or fn.args != ["%aux"]:
        return False, ["dispatch_cancel_ir_missing"], []
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    writes = []
    for inst in fn.instructions:
        if inst.opcode in ("store", "atomicrmw", "cmpxchg"):
            acc = resolver.access(inst)
            if acc is not None:
                writes.append((inst, acc))
    if len(writes) != 1 or writes[0][1][1] != "scx_dsp_ctx.cursor":
        return False, ["dispatch_cancel_unexpected_writes"], []
    inst = writes[0][0]
    frames = di.frames(inst.dbg) if inst.dbg else ()
    if not any(f.sub.name == "scx_bpf_dispatch_cancel" and f.line == 8482 for f in frames):
        return False, ["dispatch_cancel_write_line_mismatch"], []
    ev = [{"function": "scx_bpf_dispatch_cancel", "file": "kernel/sched/ext.c", "line": 8482,
           "detail": "IR confirms sole tracked write is per-CPU this_cpu_ptr(sch->pcpu)->dsp_ctx.cursor"}]
    return True, [], ev


def _verify_create_dsq_private_init_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    fn = module.functions.get("scx_bpf_create_dsq")
    if fn is None or fn.args != ["%dsq_id", "%node", "%aux"]:
        return False, ["create_dsq_ir_missing"], []
    alloc_inst = None
    pub_indices: list[int] = []
    for idx, inst in enumerate(fn.instructions):
        target = call_target(inst)
        if target == ("direct", "__kmalloc_cache_node_noprof") and "noalias" in inst.text and inst.result:
            alloc_inst = (idx, inst.result)
        if target in (("direct", "rhashtable_insert_slow"), ("direct", "rht_bucket_nested_insert")):
            pub_indices.append(idx)
    if alloc_inst is None or not pub_indices:
        return False, ["create_dsq_alloc_or_publish_missing_in_ir"], []
    alloc_idx, alloc_ssa = alloc_inst
    first_pub = min(pub_indices)
    # Track pointer aliases derived purely via GEP from alloc_ssa.
    derived = {alloc_ssa}
    for inst in fn.instructions:
        if inst.opcode == "getelementptr" and inst.result:
            if any(f"ptr {p}," in inst.text for p in derived):
                derived.add(inst.result)
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    for idx, inst in enumerate(fn.instructions):
        if inst.opcode not in ("store", "atomicrmw", "cmpxchg"):
            continue
        acc = resolver.access(inst)
        if acc is None:
            continue
        field = acc[1]
        if not field.startswith("scx_dispatch_q."):
            return False, [f"create_dsq_non_dsq_tracked_write:{field}"], []
        m = re.search(r",\s*ptr\s+(%[\w.$-]+)", inst.text)
        if m is None or m.group(1) not in derived:
            return False, [f"create_dsq_write_not_on_fresh_alloc:{field}"], []
        if field != "scx_dispatch_q.hash_node" and not (alloc_idx < idx < first_pub):
            return False, [f"create_dsq_write_not_before_publish:{field}"], []
    ev = [{"function": "scx_bpf_create_dsq", "file": "kernel/sched/ext.c", "line": 8779,
           "detail": "IR confirms all scx_dispatch_q init writes target fresh noalias kmalloc_node object before rhashtable publication"}]
    return True, [], ev


def _verify_cpuperf_scx_error_and_all_writes_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    from .cpuperf_ir import _JUMP, _callbr
    from .idle_ir import Budget, _cfg_from, _one
    fn = module.functions.get("scx_bpf_cpuperf_set")
    if fn is None:
        return False, ["cpuperf_ir_function_missing"], []
    budget = Budget(100000)

    def at(inst, symbol: str, line: int) -> bool:
        return any(f.sub.name == symbol and f.line == line and f.sub.file == "kernel/sched/ext.c"
                   for f in di.frames(inst.dbg))

    cfg = _cfg_from(fn, budget, _callbr)
    edges = dict(cfg.edges)
    insts = fn.instructions
    one = lambda pred, label: _one(insts, pred, label)
    lo = one(lambda i: "icmp sgt i32 %cpu, -1" in i.text, "CPU_lower_bound")
    nr = one(lambda i: "load i32, ptr @nr_cpu_ids," in i.text, "CPU_upper_limit")
    hi = one(lambda i: f"icmp ugt i32 {nr.result}, %cpu," in i.text, "CPU_upper_bound")
    bounds = one(lambda i: f"select i1 {lo.result}, i1 {hi.result}, i1 false" in i.text, "CPU_bounds_conjunction")
    range_branch = one(lambda i: i.text.startswith(f"br i1 {bounds.result},"), "CPU_bounds_branch")
    possible = one(lambda i: 'asm sideeffect " btq' in i.text and "@__cpu_possible_mask," in i.text, "CPU_possible_bit")
    zero = one(lambda i: f"icmp eq i8 {possible.result}, 0" in i.text, "CPU_possible_test")
    possible_branch = one(lambda i: i.text.startswith(f"br i1 {zero.result},"), "CPU_possible_branch")

    err_calls = [
        i for i in insts
        if "@scx_exit(" in i.text and SCX_EXIT_ERROR in i.text
        and at(i, "ops_cpu_valid", 1103) and at(i, "scx_bpf_cpuperf_set", 9436)
    ]
    if len(err_calls) != 1:
        return False, ["cpuperf_ops_cpu_valid_scx_error_missing"], []
    err_block = err_calls[0].block
    checks = [(range_branch, 0, "CPU_range"), (possible_branch, 1, "CPU_possible")]
    for guard, success_idx, name in checks:
        succs = edges[guard.block]
        if len(succs) != 2 or succs[1 - success_idx] != err_block:
            return False, [f"cpuperf_failure_not_scx_error:{name}"], []

    # Verify EVERY tracked write in scx_bpf_cpuperf_set (9454, 9458, 9462) is dominated by ops_cpu_valid.
    resolver = FieldResolver(module)
    resolver.start_function(fn)
    for inst in insts:
        if inst.opcode not in ("store", "atomicrmw", "cmpxchg"):
            continue
        acc = resolver.access(inst)
        if acc is None:
            continue
        for guard, success_idx, name in checks:
            succs = edges[guard.block]
            success, failure = succs[success_idx], succs[1 - success_idx]
            if cfg.reaches(cfg.entry, inst.block, budget, (guard.block, success)):
                return False, [f"cpuperf_write_bypasses_ops_cpu_valid:{acc[1]}:{name}"], []
            if cfg.reaches(failure, inst.block, budget):
                return False, [f"cpuperf_failure_reaches_write:{acc[1]}:{name}"], []
    ev = [{"function": "scx_bpf_cpuperf_set", "file": "kernel/sched/ext.c", "line": 9436,
           "detail": "IR confirms ops_cpu_valid failure branch calls scx_exit(SCX_EXIT_ERROR) and dominates every tracked rq write"}]
    return True, [], ev


def _verify_idle_scx_error_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    fn = module.functions.get("scx_bpf_test_and_clear_cpu_idle")
    if fn is None:
        return False, ["idle_ir_function_missing"], []

    def at(inst, symbol: str, line: int, file: str) -> bool:
        return any(f.sub.name == symbol and f.line == line and f.sub.file == file for f in di.frames(inst.dbg))

    idle_err = [
        i for i in fn.instructions
        if "@scx_exit(" in i.text and SCX_EXIT_ERROR in i.text
        and at(i, "check_builtin_idle_enabled", 875, "kernel/sched/ext_idle.c")
        and at(i, "scx_bpf_test_and_clear_cpu_idle", 1272, "kernel/sched/ext_idle.c")
    ]
    cpu_err = [
        i for i in fn.instructions
        if "@scx_exit(" in i.text and SCX_EXIT_ERROR in i.text
        and at(i, "ops_cpu_valid", 1103, "kernel/sched/ext.c")
        and at(i, "scx_bpf_test_and_clear_cpu_idle", 1275, "kernel/sched/ext_idle.c")
    ]
    if len(idle_err) != 1 or len(cpu_err) != 1:
        return False, ["idle_guard_scx_error_missing_in_ir"], []
    ev = [
        {"function": "scx_bpf_test_and_clear_cpu_idle", "file": "kernel/sched/ext_idle.c", "line": 1272,
         "detail": "IR confirms check_builtin_idle_enabled failure invokes scx_exit(SCX_EXIT_ERROR)"},
        {"function": "scx_bpf_test_and_clear_cpu_idle", "file": "kernel/sched/ext_idle.c", "line": 1275,
         "detail": "IR confirms ops_cpu_valid failure invokes scx_exit(SCX_EXIT_ERROR)"},
    ]
    return True, [], ev


def _evaluate_i1_root(root: str, graph: dict, catalog: dict, policy: SourcePolicy, *,
                      ir_module=None, ir_di: DebugInfo | None = None,
                      ir_digests: dict[str, str] | None = None) -> dict | None:
    rules = _applicable_rules(catalog, "I1", root)
    if not rules:
        return None
    if root not in policy.registrations:
        return None
    regs = policy.registrations[root]
    reg_sets = {r.kfunc_set for r in regs}
    all_flags = {f for r in regs for f in r.flags}

    # Soundness gate: reject if any applicable rule is draft or protection (must not skip field obligations).
    if any(r["status"] != "source_verified" or r.get("role") != "entry_state" for r in rules):
        return None

    rule_results: dict[str, dict] = {}
    mechanisms: set[str] = set()
    evidence: list[dict] = []
    uses_ir = False

    # Check non-SCX struct_ops rejection via C2 model (independently verified against source filter).
    non_scx_ctx = get_context(
        None, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
        program_type=ProgramType.STRUCT_OPS, scx_attachment=False,
    )
    groups = {SET_TO_GROUP[s] for s in reg_sets}
    if non_scx_ctx.permission_for_groups(groups, complete=True) != Permission.DENIED:
        return None

    for rule in rules:
        rid = rule["id"]
        req = rule.get("requires", {})
        rule_mechs: set[str] = set()
        rule_gaps: list[str] = []
        rule_ev: list[dict] = []

        if rule.get("obligations"):
            return None

        # Verify context requirements against source-parsed BTF sets & C2 model.
        has_sleepable_pred = False
        preds = req.get("predicates", [])
        for pred in preds:
            expr = pred.get("expr")
            if expr == "prog->sleepable" and set(pred.get("checked_by", [])) == {"check_kfunc_call", "bpf_scx_check_member"}:
                if "KF_SLEEPABLE" not in all_flags:
                    rule_gaps.append("missing_KF_SLEEPABLE_flag")
                else:
                    has_sleepable_pred = True
                    rule_mechs.update({"kfunc_set", "verifier"})
                    rule_ev.append({"function": "bpf_scx_check_member", "file": "kernel/sched/ext.c", "line": 7609,
                                    "detail": "Pinned ext.c verifies KF_SLEEPABLE flag and bpf_scx_check_member sleepable allowlist"})
            elif expr == "scx_locked_rq() != NULL" and root == "scx_bpf_locked_rq":
                if ir_module is None or ir_di is None:
                    rule_gaps.append("ir_required_for_locked_rq_runtime_guard")
                else:
                    ok, gaps, ir_ev = _verify_locked_rq_ir(ir_module, ir_di)
                    if not ok:
                        rule_gaps.extend(gaps)
                    else:
                        uses_ir = True
                        rule_mechs.update({"guard", "scx_error"})
                        rule_ev.extend(ir_ev)
            else:
                rule_gaps.append(f"unsupported_entry_state_predicate:{expr}")

        if "contexts" in req:
            ok, cgaps = _verify_context_alternative(req["contexts"], reg_sets, policy, sleepable_only=has_sleepable_pred)
            if not ok:
                rule_gaps.extend(cgaps)
            else:
                rule_mechs.update({"kfunc_set", "verifier"})
                for r in regs:
                    rule_ev.append({"function": r.kfunc_set, "file": r.file, "line": r.line,
                                    "detail": f"Source BTF registration in {r.kfunc_set} with scx_kfunc_context_filter"})
        elif "contexts_any_of" in req:
            alts = req["contexts_any_of"]
            covered_sets: set[str] = set()
            for alt in alts:
                covered_sets.update(alt.get("kfunc_sets", []))
                ok, cgaps = _verify_context_alternative(alt, reg_sets, policy, sleepable_only=has_sleepable_pred)
                if not ok:
                    rule_gaps.extend(cgaps)
            if covered_sets != reg_sets:
                rule_gaps.append(f"contexts_any_of_set_mismatch:actual={sorted(reg_sets)}:req={sorted(covered_sets)}")
            if not rule_gaps:
                rule_mechs.update({"kfunc_set", "verifier"})
                for r in regs:
                    rule_ev.append({"function": r.kfunc_set, "file": r.file, "line": r.line,
                                    "detail": f"Source BTF registration in {r.kfunc_set} with scx_kfunc_context_filter"})

        # Verify lock requirements.
        for lock_req in req.get("locks", []):
            lname = lock_req["lock"]
            where = lock_req["where"]
            state = lock_req["state"]
            if lname == "bpf_spin_lock" and state == "not_held" and where == "access_site":
                if "KF_SPIN_ALLOWED" in all_flags:
                    rule_gaps.append("kfunc_unexpectedly_spin_allowed")
                else:
                    rule_mechs.add("verifier")
                    rule_ev.append({"function": "scx_kfunc_context_filter", "file": "kernel/sched/ext.c", "line": 9860,
                                    "detail": "Pinned BTF flags omit KF_SPIN_ALLOWED; BPF verifier rejects calls under bpf_spin_lock"})
            elif where == "callback_entry":
                # Callback-entry facts are checked against C2 preconditions for all listed callbacks.
                cbs = lock_req.get("callbacks") or req.get("contexts", {}).get("callbacks") or []
                for cb in cbs:
                    ctx = get_context(
                        cb, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
                        program_type=ProgramType.STRUCT_OPS, scx_attachment=True,
                        enabled_configs=("CONFIG_EXT_GROUP_SCHED",),
                    )
                    if state == "held" and ctx.lock(lname).state != LockState.KNOWN_HELD:
                        rule_gaps.append(f"c2_entry_lock_mismatch:{cb}:{lname}")
            else:
                rule_gaps.append(f"unsupported_access_site_lock:{lname}:{state}")

        if rule_gaps or not rule_mechs:
            return None
        rule_results[rid] = {
            "status": "discharged",
            "mechanisms": sorted(rule_mechs),
            "obligations": {},
            "gaps": [],
        }
        mechanisms.update(rule_mechs)
        evidence.extend(rule_ev)

    # Critical soundness gate: verify no unmodeled shared scheduler-state writes or opaque calls!
    audit = _reachable_callgraph_audit(graph, root)
    if audit["missing_events"] or audit["indirects"]:
        return None

    unmodeled_writes: list[str] = []
    if not audit["writes"] and not audit["locks"] and not audit["asserts"]:
        bad_ext = set(audit["externals"]) - READONLY_EXTERNALS
        if audit["boundaries"] or bad_ext:
            return None
    elif root == "scx_bpf_dispatch_cancel" and not audit["locks"] and not audit["asserts"] and not audit["boundaries"]:
        bad_ext = set(audit["externals"]) - READONLY_EXTERNALS
        if bad_ext or ir_module is None or ir_di is None:
            return None
        ok, gaps, ir_ev = _verify_dispatch_cancel_ir(ir_module, ir_di)
        if not ok:
            return None
        uses_ir = True
        evidence.extend(ir_ev)
    elif root == "scx_bpf_create_dsq":
        if ir_module is None or ir_di is None:
            return None
        ok, gaps, ir_ev = _verify_create_dsq_private_init_ir(ir_module, ir_di)
        if not ok:
            return None
        uses_ir = True
        evidence.extend(ir_ev)
    elif root == "scx_bpf_kick_cpu":
        if ir_module is None or ir_di is None:
            return None
        from . import kick_cpu_ir
        try:
            kproof = kick_cpu_ir.derive(ir_module, ir_di)
        except Exception:
            return None
        if sorted(kproof["obligations"]) != ["kick", "kick_if_idle", "kick_preempt", "kick_wait"]:
            return None
        uses_ir = True
        evidence.append({
            "function": "scx_kick_cpu", "file": "kernel/sched/ext.c", "line": 8919,
            "detail": "IR confirms all tracked writes in scx_bpf_kick_cpu/scx_kick_cpu are atomic lock btsq bitops on this_rq kick masks",
        })
    else:
        return None

    excluded_phases: set[str] = set()
    if not (mechanisms & RUNTIME_MECHANISMS):
        excluded_phases.add("runtime")
    sor = _expected_class_from_mechanisms(mechanisms, excluded_phases)
    if sor == "unknown":
        return None

    provenance: dict = {
        "version": SOURCE_VERSION,
        "commit": SOURCE_COMMIT,
        "source_files": dict(policy.source_files),
    }
    if uses_ir and ir_digests is not None:
        provenance["ir_artifacts"] = dict(ir_digests)

    return {
        "kfunc": root,
        "invariant": "I1",
        "verdict": "unknown",
        "static_or_runtime": sor,
        "mechanisms": sorted(mechanisms),
        "excluded_phases": sorted(excluded_phases),
        "applicable_rules": sorted(r["id"] for r in rules),
        "rule_results": rule_results,
        "unmodeled_writes": unmodeled_writes,
        "unresolved_facets": [],
        "provenance": provenance,
        "evidence": evidence,
        "explanation": (
            f"All {len(rules)} applicable I1 rules independently verified from pinned v7.1 sources"
            + (" and LLVM IR" if uses_ir else "")
            + "; zero unmodeled shared-state writes in call graph."
        ),
    }


def _evaluate_i3_root(root: str, graph: dict, catalog: dict, policy: SourcePolicy, *,
                      build_dir: Path | None, source_dir: Path | None,
                      ir_module=None, ir_di: DebugInfo | None = None,
                      ir_digests: dict[str, str] | None = None,
                      proofs: dict | None = None) -> dict | None:
    if build_dir is None or source_dir is None or ir_module is None or ir_di is None or ir_digests is None:
        return None
    rules = _applicable_rules(catalog, "I3", root)
    if not rules:
        return None
    if any(r["status"] != "source_verified" for r in rules):
        return None

    sig = policy.kfunc_params.get(root, "")

    if root == "scx_bpf_cpuperf_set":
        if [r["id"] for r in rules] != ["I3.cpu_arg.cpuperf_set"]:
            return None
        if not re.search(r"\bs32\s+cpu\b", sig):
            return None
        from . import cpuperf_ir
        res = cpuperf_ir.analyze(build_dir, source_dir, catalog, graph)
        d = res.to_dict()
        if proofs is not None:
            proofs["cpuperf"] = d
        if d["historical_check"] != "established" or d["gaps"]:
            return None
        ok_err, _, err_ev = _verify_cpuperf_scx_error_and_all_writes_ir(ir_module, ir_di)
        if not ok_err:
            return None
        mechanisms = {"guard", "scx_error"}
        excluded_phases = {"static"}
        return {
            "kfunc": root,
            "invariant": "I3",
            "verdict": "unknown",
            "static_or_runtime": _expected_class_from_mechanisms(mechanisms, excluded_phases),
            "mechanisms": sorted(mechanisms),
            "excluded_phases": sorted(excluded_phases),
            "applicable_rules": ["I3.cpu_arg.cpuperf_set"],
            "rule_results": {
                "I3.cpu_arg.cpuperf_set": {
                    "status": "discharged",
                    "mechanisms": sorted(mechanisms),
                    "obligations": {
                        "cpuperf_target": {
                            "status": "discharged",
                            "mechanisms": sorted(mechanisms),
                            "gaps": [],
                            "structural_prefixes": d["proof"]["structural_prefixes"],
                        }
                    },
                    "gaps": [],
                }
            },
            "unmodeled_writes": [],
            "unresolved_facets": [],
            "provenance": {
                "version": SOURCE_VERSION,
                "commit": SOURCE_COMMIT,
                "source_files": dict(policy.source_files),
                "ir_artifacts": dict(ir_digests),
            },
            "evidence": [
                {"function": "scx_bpf_cpuperf_set", "file": "kernel/sched/ext.c", "line": 9436,
                 "detail": "Pinned IR proves ops_cpu_valid dominates both physical stores at ext.c:9458"},
                *err_ev,
                {"function": "scx_bpf_cpuperf_set", "file": "kernel/sched/ext.c", "line": 9421,
                 "detail": "Scalar s32 cpu kfunc parameter has no static BPF verifier value-range check"},
            ],
            "explanation": (
                "Pinned IR proves ops_cpu_valid guard and scx_error dominate all tracked rq writes in "
                "scx_bpf_cpuperf_set; scalar s32 cpu excludes static verifier range enforcement."
            ),
        }

    if root == "scx_bpf_kick_cpu":
        if [r["id"] for r in rules] != ["I3.cpu_arg.kick_cpu"]:
            return None
        if not re.search(r"\bs32\s+cpu\b", sig):
            return None
        from . import kick_cpu_ir
        res = kick_cpu_ir.analyze(build_dir, source_dir, catalog, graph)
        d = res.to_dict()
        if proofs is not None:
            proofs["kick_cpu"] = d
        if d["historical_check"] != "established" or d["scx_error_on_failure"] != "established" or d["gaps"]:
            return None
        mechanisms = {"guard", "scx_error"}
        excluded_phases = {"static"}
        obs_out = {
            oid: {
                "status": "discharged",
                "mechanisms": sorted(mechanisms),
                "gaps": [],
                "structural_prefixes": d["proof"]["obligations"][oid]["structural_prefixes"],
            }
            for oid, _, _ in kick_cpu_ir.OBLIGATIONS
        }
        return {
            "kfunc": root,
            "invariant": "I3",
            "verdict": "unknown",
            "static_or_runtime": _expected_class_from_mechanisms(mechanisms, excluded_phases),
            "mechanisms": sorted(mechanisms),
            "excluded_phases": sorted(excluded_phases),
            "applicable_rules": ["I3.cpu_arg.kick_cpu"],
            "rule_results": {
                "I3.cpu_arg.kick_cpu": {
                    "status": "discharged",
                    "mechanisms": sorted(mechanisms),
                    "obligations": obs_out,
                    "gaps": [],
                }
            },
            "unmodeled_writes": [],
            "unresolved_facets": [],
            "provenance": {
                "version": SOURCE_VERSION,
                "commit": SOURCE_COMMIT,
                "source_files": dict(policy.source_files),
                "ir_artifacts": dict(ir_digests),
            },
            "evidence": [
                {"function": "scx_kick_cpu", "file": "kernel/sched/ext.c", "line": 8886,
                 "detail": "Pinned IR proves ops_cpu_valid guard and scx_error dominate all 4 kick-mask atomic writes (8919/8921/8924/8926)"},
                {"function": "scx_bpf_kick_cpu", "file": "kernel/sched/ext.c", "line": 8945,
                 "detail": "Scalar s32 cpu kfunc parameter has no static BPF verifier value-range check"},
            ],
            "explanation": (
                "Pinned IR proves ops_cpu_valid guard and scx_error dominate all 4 I3.cpu_arg.kick_cpu "
                "obligations in scx_kick_cpu; scalar s32 cpu excludes static verifier range enforcement."
            ),
        }

    if root == "scx_bpf_test_and_clear_cpu_idle":
        if [r["id"] for r in rules] != ["I3.idle.cpu_arg"]:
            return None
        if not re.search(r"\bs32\s+cpu\b", sig):
            return None
        # Requires BOTH idle_ir (test_and_clear) AND C9's idle_smt_ir (test_and_clear_smt_siblings + test_and_clear_smt_cpu).
        if importlib.util.find_spec("checker.idle_smt_ir") is None:
            return None
        from . import idle_ir
        idle_smt_ir = importlib.import_module("checker.idle_smt_ir")
        r_cpu = idle_ir.analyze(build_dir, source_dir, catalog, graph).to_dict()
        r_sib = idle_smt_ir.analyze(build_dir, source_dir, catalog, graph, "test_and_clear_smt_siblings").to_dict()
        r_smt = idle_smt_ir.analyze(build_dir, source_dir, catalog, graph, "test_and_clear_smt_cpu").to_dict()
        if proofs is not None:
            proofs["idle"] = r_cpu
            proofs["idle_smt_siblings"] = r_sib
            proofs["idle_smt_cpu"] = r_smt
        if any(r.get("historical_check") != "established" or r.get("gaps") for r in (r_cpu, r_sib, r_smt)):
            return None
        ok_err, _, err_ev = _verify_idle_scx_error_ir(ir_module, ir_di)
        if not ok_err:
            return None
        mechanisms = {"guard", "scx_error"}
        excluded_phases = {"static"}
        obs_out = {
            "test_and_clear": {"status": "discharged", "mechanisms": sorted(mechanisms), "gaps": []},
            "test_and_clear_smt_siblings": {"status": "discharged", "mechanisms": sorted(mechanisms), "gaps": []},
            "test_and_clear_smt_cpu": {"status": "discharged", "mechanisms": sorted(mechanisms), "gaps": []},
        }
        return {
            "kfunc": root,
            "invariant": "I3",
            "verdict": "unknown",
            "static_or_runtime": _expected_class_from_mechanisms(mechanisms, excluded_phases),
            "mechanisms": sorted(mechanisms),
            "excluded_phases": sorted(excluded_phases),
            "applicable_rules": ["I3.idle.cpu_arg"],
            "rule_results": {
                "I3.idle.cpu_arg": {
                    "status": "discharged",
                    "mechanisms": sorted(mechanisms),
                    "obligations": obs_out,
                    "gaps": [],
                }
            },
            "unmodeled_writes": [],
            "unresolved_facets": [],
            "provenance": {
                "version": SOURCE_VERSION,
                "commit": SOURCE_COMMIT,
                "source_files": dict(policy.source_files),
                "ir_artifacts": dict(ir_digests),
            },
            "evidence": [
                {"function": "scx_idle_test_and_clear_cpu", "file": "kernel/sched/ext_idle.c", "line": 109,
                 "detail": "Pinned IR proves check_builtin_idle_enabled and ops_cpu_valid dominate all 3 idle/SMT writes (103, 105, 109)"},
                *err_ev,
                {"function": "scx_bpf_test_and_clear_cpu_idle", "file": "kernel/sched/ext_idle.c", "line": 1262,
                 "detail": "Scalar s32 cpu kfunc parameter has no static BPF verifier value-range check"},
            ],
            "explanation": (
                "Pinned IR proves check_builtin_idle_enabled and ops_cpu_valid guards + scx_error dominate "
                "all 3 I3.idle.cpu_arg obligations; scalar s32 cpu excludes static verifier range enforcement."
            ),
        }

    return None


def _to_finding(entry: dict) -> dict:
    return {
        "kfunc": entry["kfunc"],
        "invariant": entry["invariant"],
        "verdict": entry["verdict"],
        "enforcement": list(entry["mechanisms"]),
        "static_or_runtime": entry["static_or_runtime"],
        "explanation": entry["explanation"],
        "evidence": [
            {k: v for k, v in ev.items() if k in ("function", "file", "line", "detail")}
            for ev in entry["evidence"]
        ],
    }


def evaluate_families(graph: dict, catalog: dict, *, source_dir: Path,
                      build_dir: Path | None = None, proofs: dict | None = None) -> tuple[list[dict], dict]:
    """Compute sound family-level enforcement classifications for all supported (kfunc, family) pairs."""
    validate("callgraph", graph)
    validate("catalog", catalog)
    _pinned_version_commit()
    if graph.get("illustrative") or catalog.get("illustrative"):
        raise ValueError("family-level analysis rejects illustrative fixtures")
    if (graph["kernel_version"], graph.get("kernel_commit")) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("graph source pin mismatch")
    if (catalog["kernel_version"], catalog.get("kernel_commit")) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("catalog source pin mismatch")

    policy = extract_source_policy(source_dir)
    ir_module = ir_di = ir_digests = None
    if build_dir is not None:
        ir_module, ir_di, ir_digests = _verify_ir_build(build_dir, source_dir)

    family_ids = {f["id"] for f in catalog["invariants"]}
    results: list[dict] = []
    for root in sorted(set(graph["roots"])):
        if "I1" in family_ids:
            entry = _evaluate_i1_root(
                root, graph, catalog, policy,
                ir_module=ir_module, ir_di=ir_di, ir_digests=ir_digests,
            )
            if entry is not None:
                results.append(entry)
        if "I3" in family_ids:
            entry = _evaluate_i3_root(
                root, graph, catalog, policy,
                build_dir=build_dir, source_dir=source_dir,
                ir_module=ir_module, ir_di=ir_di, ir_digests=ir_digests, proofs=proofs,
            )
            if entry is not None:
                results.append(entry)

    findings = [_to_finding(entry) for entry in results]
    envelope = {"kernel_version": SOURCE_VERSION, "findings": findings}
    validate("findings", envelope)
    return results, envelope


def verify_family_results(report: dict, callgraph: dict, catalog: dict) -> list[dict]:
    """Independently verify family_results in an execution report before D7 admission.

    Rejects self-declared booleans, omitted applicable rules, missing obligations,
    draft rules, unresolved scope rows, unmodeled writes, tampered provenance digests,
    or inconsistent static/runtime classifications. Returns only verified finding dicts.
    """
    if not isinstance(report, dict):
        return []
    family_results = report.get("family_results")
    family_env = report.get("family_findings")
    if not isinstance(family_results, list) or not isinstance(family_env, dict):
        return []

    validate("callgraph", callgraph)
    validate("catalog", catalog)
    validate("findings", family_env)

    version, commit = _pinned_version_commit()
    source = report.get("source")
    if source != {"version": version, "commit": commit}:
        return []
    if report.get("graph_sha256") != graph_digest(callgraph):
        return []
    if report.get("catalog_sha256") != graph_digest(catalog):
        return []
    if family_env.get("kernel_version") != version:
        return []

    # Map scope rows by (family, root) so we can verify zero unresolved scopes per admitted pair.
    scopes = report.get("scopes")
    if not isinstance(scopes, list):
        return []
    scopes_by_pair: dict[tuple[str, str], list[dict]] = {}
    for row in scopes:
        if not isinstance(row, dict):
            return []
        key = (row.get("root"), row.get("family"))
        scopes_by_pair.setdefault(key, []).append(row)

    findings_by_pair: dict[tuple[str, str], list[dict]] = {}
    for f in family_env["findings"]:
        findings_by_pair.setdefault((f["kfunc"], f["invariant"]), []).append(f)

    verified_findings: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    roots = set(callgraph["roots"])
    nodes = callgraph["nodes"]

    for entry in family_results:
        if not isinstance(entry, dict):
            continue
        kfunc = entry.get("kfunc")
        family_id = entry.get("invariant")
        if not isinstance(kfunc, str) or not isinstance(family_id, str):
            continue
        pair = (kfunc, family_id)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)

        # 1. Must be a real kfunc root in the callgraph.
        if kfunc not in roots or kfunc not in nodes or nodes[kfunc].get("kind") != "kfunc":
            continue

        # 2. Must have exact matching applicable rule inventory in the real catalog, all source_verified.
        actual_rules = _applicable_rules(catalog, family_id, kfunc)
        if not actual_rules:
            continue
        if any(r.get("status") != "source_verified" for r in actual_rules):
            continue
        actual_rule_ids = sorted(r["id"] for r in actual_rules)
        if entry.get("applicable_rules") != actual_rule_ids:
            continue

        # 3. Every applicable rule & every obligation must be explicitly discharged with zero gaps.
        rule_results = entry.get("rule_results")
        if not isinstance(rule_results, dict) or sorted(rule_results.keys()) != actual_rule_ids:
            continue
        rules_ok = True
        union_rule_mechs: set[str] = set()
        for r in actual_rules:
            rr = rule_results[r["id"]]
            if not isinstance(rr, dict) or rr.get("status") != "discharged" or rr.get("gaps") != []:
                rules_ok = False
                break
            r_mechs = rr.get("mechanisms")
            if not isinstance(r_mechs, list) or not r_mechs or not set(r_mechs).issubset(ALL_KNOWN_MECHANISMS):
                rules_ok = False
                break
            union_rule_mechs.update(r_mechs)
            expected_obs = sorted(o["id"] for o in r.get("obligations", []))
            actual_obs = rr.get("obligations")
            if not isinstance(actual_obs, dict) or sorted(actual_obs.keys()) != expected_obs:
                rules_ok = False
                break
            for oid in expected_obs:
                ores = actual_obs[oid]
                if not isinstance(ores, dict) or ores.get("status") != "discharged" or ores.get("gaps") != []:
                    rules_ok = False
                    break
            if not rules_ok:
                break
        if not rules_ok:
            continue

        # 4. Zero unmodeled writes, zero unresolved facets, and zero unresolved scope rows for this pair.
        if entry.get("unmodeled_writes") != [] or entry.get("unresolved_facets") != []:
            continue
        pair_scopes = scopes_by_pair.get(pair, [])
        if not pair_scopes:
            continue
        applicable_scopes = [s for s in pair_scopes if s.get("status") != "not_applicable_to_rule"]
        if not applicable_scopes or any(s.get("status") != "discharged" for s in applicable_scopes):
            continue

        # 5. Provenance digests must match pinned v7.1 sources (and IR artifacts if present).
        prov = entry.get("provenance")
        if not isinstance(prov, dict):
            continue
        if prov.get("version") != version or prov.get("commit") != commit:
            continue
        if prov.get("source_files") != POLICY_SOURCES:
            continue
        if "ir_artifacts" in prov and prov["ir_artifacts"] != IR_ARTIFACTS:
            continue
        if family_id == "I3" and "ir_artifacts" not in prov:
            continue
        if not isinstance(entry.get("evidence"), list) or not entry["evidence"]:
            continue

        # 6. Recompute static_or_runtime from mechanisms & excluded_phases; require exact match with finding.
        mechs = entry.get("mechanisms")
        excl = entry.get("excluded_phases")
        if not isinstance(mechs, list) or not isinstance(excl, list):
            continue
        if set(mechs) != union_rule_mechs or not set(excl).issubset({"static", "runtime"}):
            continue
        recomputed_sor = _expected_class_from_mechanisms(set(mechs), set(excl))
        if recomputed_sor == "unknown" or entry.get("static_or_runtime") != recomputed_sor:
            continue

        matched_findings = findings_by_pair.get(pair, [])
        if len(matched_findings) != 1:
            continue
        finding = matched_findings[0]
        if (
            finding.get("static_or_runtime") != recomputed_sor
            or set(finding.get("enforcement", [])) != set(mechs)
            or finding.get("verdict") != entry.get("verdict")
        ):
            continue
        verified_findings.append(finding)

    return verified_findings
