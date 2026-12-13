"""Sound family-level enforcement classification and recomputation-based admission.

Derives calling-context, verifier, configuration, and write-freedom evidence directly
from SHA-256-verified Linux v7.1 sources (ext.c, ext_idle.c, ext_internal.h,
verifier.c, btf.c, btf.h), build configuration (.config), and LLVM IR
(build_policy.ll). Never reads catalog enforcement.expected/mechanisms as proof
inputs, never uses missing call-graph edges alone as write-freedom proof, and
admits reported family results only when deterministic recomputation from verified
artifacts reproduces them exactly.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import importlib.util
from pathlib import Path
import re

from extractor.scxa_extract.debuginfo import DebugInfo
from extractor.scxa_extract.fields import FieldResolver
from extractor.scxa_extract.ir import call_target, parse_module

from .context import (
    KfuncGroup, LockState, Permission, ProgramType, SOURCE_COMMIT, SOURCE_VERSION,
    audit_callback_coverage, callback_inventory, get_context,
)
from .enforcement import graph_digest
from .idle_ir import SourceDebug
from .runner import ROOT, validate

POLICY_SOURCES = {
    "kernel/sched/ext.c": "a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0",
    "kernel/sched/ext_idle.c": "6da814d949fc9bb01665503ffed3338a3c2ea5178cea29969543182e060f0"[0:0]
    or "6da814d949fc9bb01665503ffed3338a3c2ea5178cea29969543182e801a27a7",
    "kernel/sched/ext_internal.h": "4e77613b6c407dc27970319163903491ba6c6ff881ce65b06520ec029940116c",
    "kernel/bpf/verifier.c": "53b597e0e9b774a62ba95c8e3568f481cd828b2053a9e631f157b1317c753f28",
    "kernel/bpf/btf.c": "27876833eea58761f27bdc45214c09ac8379b4d018e22e0de052955055359581",
    "include/linux/btf.h": "bd2c38189112ea32b2a8a806605ff1fb85b74296b0951c8de199c771249c33ac",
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

# Call-graph externals permitted on read-only/getter kfunc paths.
READONLY_CG_EXTERNALS = frozenset({
    "arch_scale_cpu_capacity",
    "bcmp",
    "bpf_prog_get_assoc_struct_ops",
    "rcu_read_lock_any_held",
    "rht_bucket_nested",
    "sched_clock_cpu",
})

# IR external calls permitted outside scheduler-abort (scx_exit/scx_vexit) paths.
READONLY_IR_EXTERNALS = READONLY_CG_EXTERNALS | frozenset({
    "__rcu_read_lock",
    "__rcu_read_unlock",
    "_printk_deferred",
    "debug_lockdep_rcu_enabled",
    "lock_acquire",
    "lock_release",
    "lockdep_rcu_suspicious",
    "lockdep_rht_mutex_is_held",
    "rcu_is_watching",
    "rcu_read_lock_held",
})

# Non-mutating / preempt-guard inline asm templates verified in build_policy.ll.
READONLY_IR_ASM_PREFIXES = (
    '" btq  $2,$1"',
    '""',
    '"1: jmp ${2:l} # objtool NOPs this ',
    '"1:jmp ${2:l}\\0A\\09.pushsection __jump_table,',
    '"call __SCT__preempt_schedule"',
    '"decl %gs:$0"',
    '"incl %gs:$0"',
    '"lea 0(%rip), $0"',
    '"movl %gs:$1, $0"',
    '"movq %gs:$1, $0"',
    '"tzcnt $1,$0"',
)

ABORT_IR_FUNCTIONS = frozenset({"scx_exit", "scx_vexit"})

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
    required_configs: tuple[str, ...]
    file: str
    line: int


@dataclass(frozen=True)
class VerifierSemantics:
    btf_filter_gate_verified: bool
    sleepable_gate_verified: bool
    spin_lock_gate_verified: bool
    spin_allowed_special_kfuncs: frozenset[str]
    scalar_arg_unconstrained_verified: bool
    scalar_const_suffix: str
    scalar_size_names: frozenset[str]


@dataclass(frozen=True)
class SourcePolicy:
    source_files: dict[str, str]
    registrations: dict[str, tuple[KfuncRegistration, ...]]
    set_prog_types: dict[str, frozenset[str]]
    set_filters: dict[str, str]
    sleepable_callbacks: frozenset[str]
    kfunc_params: dict[str, tuple[tuple[str, str], ...]]
    callbacks: tuple[str, ...]
    verifier: VerifierSemantics


def _parse_enabled_configs(config_text: str) -> frozenset[str]:
    enabled: set[str] = set()
    for line in config_text.splitlines():
        m = re.fullmatch(r"(CONFIG_[A-Z0-9_]+)=y", line.strip())
        if m:
            enabled.add(m.group(1))
    if "CONFIG_SCHED_CLASS_EXT" not in enabled:
        raise ValueError("verified .config does not enable CONFIG_SCHED_CLASS_EXT=y")
    return frozenset(enabled)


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
            cfg_tok = line.split()[1]
            if not re.fullmatch(r"CONFIG_[A-Z0-9_]+", cfg_tok):
                raise ValueError(f"unsupported #ifdef token in BTF set: {cfg_tok!r}")
            configs.append(cfg_tok)
            continue
        if line.startswith("#endif"):
            if configs:
                configs.pop()
            continue
        if current_set is not None and line.startswith("#"):
            raise ValueError(f"unsupported preprocessor directive inside BTF set {current_set}: {line!r}")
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
                regs.append(KfuncRegistration(name, current_set, flags, tuple(configs), rel_file, lineno))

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
    sw = re.search(
        r"switch\s*\(\s*moff\s*\)\s*\{(.*?)default\s*:\s*if\s*\(\s*prog->sleepable\s*\)\s*return\s+-EINVAL\s*;",
        body, flags=re.S,
    )
    if sw is None:
        raise ValueError("bpf_scx_check_member sleepable switch not found")
    return frozenset(re.findall(r"offsetof\(\s*struct\s+sched_ext_ops\s*,\s*(\w+)\s*\)", sw.group(1)))


def _parse_kfunc_signatures(text: str) -> dict[str, tuple[tuple[str, str], ...]]:
    cleaned = _strip_comments(text)
    sigs: dict[str, tuple[tuple[str, str], ...]] = {}
    for m in re.finditer(r"__bpf_kfunc\s+[^\n(]+\b(\w+)\s*\(([^)]*)\)\s*\{", cleaned, flags=re.S):
        fn_name = m.group(1)
        raw_params = " ".join(m.group(2).split())
        if not raw_params or raw_params == "void":
            sigs[fn_name] = ()
            continue
        parsed: list[tuple[str, str]] = []
        for part in raw_params.split(","):
            part = part.strip()
            pm = re.match(r"^(.*?[\s*])([A-Za-z_]\w*)$", part)
            if pm:
                parsed.append((" ".join(pm.group(1).split()), pm.group(2)))
            else:
                parsed.append((part, ""))
        sigs[fn_name] = tuple(parsed)
    return sigs


def _verify_verifier_and_btf_sources(verifier_c: str, btf_c: str, btf_h: str) -> VerifierSemantics:
    """Explicitly verify KF_SLEEPABLE, active_locks spin-lock ban, BTF filter gate, and scalar arg rules."""
    btf_h_clean = _strip_comments(btf_h)
    if not re.search(r"#define\s+KF_SLEEPABLE\s+\(1\s*<<\s*5\)", btf_h_clean):
        raise ValueError("KF_SLEEPABLE definition missing or altered in include/linux/btf.h")

    btf_clean = _strip_comments(btf_c)
    m_btf = re.search(
        r"static\s+bool\s+__btf_kfunc_is_allowed\s*\([^)]*\)\s*\{(.*?)^\}",
        btf_clean, flags=re.S | re.M,
    )
    if m_btf is None or "if (hook_filter->filters[i](prog, kfunc_btf_id))" not in m_btf.group(1) \
            or "return false;" not in m_btf.group(1):
        raise ValueError("__btf_kfunc_is_allowed filter-rejection gate missing in kernel/bpf/btf.c")

    ver_clean = _strip_comments(verifier_c)
    if "if (!kfunc.flags || !btf_kfunc_is_allowed(kfunc.btf, kfunc.id, env->prog))" not in ver_clean:
        raise ValueError("btf_kfunc_is_allowed verification gate missing in kernel/bpf/verifier.c")

    # 1. KF_SLEEPABLE enforcement in check_kfunc_call().
    if not re.search(
        r"sleepable\s*=\s*bpf_is_kfunc_sleepable\(&meta\);\s*"
        r"if\s*\(\s*sleepable\s*&&\s*!in_sleepable\(env\)\s*\)\s*\{[^}]*return\s+-EACCES;",
        ver_clean, flags=re.S,
    ):
        raise ValueError("KF_SLEEPABLE sleepable-program gate missing in kernel/bpf/verifier.c")

    # 2. bpf_spin_lock call ban in do_check() and exhaustive audit of kfunc_spin_allowed().
    if not re.search(
        r"if\s*\(\s*env->cur_state->active_locks\s*\)\s*\{[^}]*"
        r"insn->src_reg\s*==\s*BPF_PSEUDO_KFUNC_CALL\s*&&\s*"
        r"\(\s*insn->off\s*!=\s*0\s*\|\|\s*!kfunc_spin_allowed\(insn->imm\)\s*\)"
        r"[^}]*return\s+-EINVAL;",
        ver_clean, flags=re.S,
    ):
        raise ValueError("active_locks kfunc spin-lock rejection missing in kernel/bpf/verifier.c")

    m_spin = re.search(r"static\s+bool\s+kfunc_spin_allowed\s*\(\s*u32\s+btf_id\s*\)\s*\{(.*?)^\}",
                       ver_clean, flags=re.S | re.M)
    if m_spin is None:
        raise ValueError("kfunc_spin_allowed definition missing in kernel/bpf/verifier.c")

    # Recursively expand every helper called by kfunc_spin_allowed() and verify all special_kfunc_list symbols.
    helper_bodies: dict[str, str] = {"kfunc_spin_allowed": m_spin.group(1)}
    todo = re.findall(r"\b(is_[a-z0-9_]+_kfunc)\s*\(", m_spin.group(1))
    seen_helpers = {"kfunc_spin_allowed"}
    while todo:
        hname = todo.pop()
        if hname in seen_helpers:
            continue
        seen_helpers.add(hname)
        mh = re.search(rf"static\s+bool\s+{re.escape(hname)}\s*\(\s*u32\s+\w+\s*\)\s*\{{(.*?)^\}}",
                       ver_clean, flags=re.S | re.M)
        if mh is None:
            raise ValueError(f"kfunc_spin_allowed helper {hname} not found in kernel/bpf/verifier.c")
        helper_bodies[hname] = mh.group(1)
        for sub in re.findall(r"\b(is_[a-z0-9_]+_kfunc)\s*\(", mh.group(1)):
            if sub not in seen_helpers:
                todo.append(sub)

    spin_kfuncs: set[str] = set()
    for hname, body in helper_bodies.items():
        # Ensure helper body is solely a return disjunction of sub-helpers and special_kfunc_list[...] checks.
        stmt = " ".join(body.split())
        if not (stmt.startswith("return ") and stmt.endswith(";")):
            raise ValueError(f"unexpected control flow in spin-allowed helper {hname}")
        expr = stmt[len("return "):-1].strip()
        for clause in expr.split("||"):
            c = clause.strip()
            while c.startswith("("):
                c = c[1:].strip()
            while c.endswith(")") and c.count(")") > c.count("("):
                c = c[:-1].strip()
            if re.fullmatch(r"is_[a-z0-9_]+_kfunc\(\s*\w+\s*\)", c):
                continue
            m_sym = re.fullmatch(r"\w+\s*==\s*special_kfunc_list\[\s*(KF_\w+)\s*\]", c)
            if m_sym:
                spin_kfuncs.add(m_sym.group(1).removeprefix("KF_"))
                continue
            raise ValueError(f"unexpected clause {c!r} in spin-allowed helper {hname}")
        if "scx_" in body or "scx_kfunc" in body:
            raise ValueError(f"unexpected sched_ext reference in spin-allowed helper {hname}")
    if not spin_kfuncs or any(k.startswith(("scx_", "bpf_iter_scx_")) for k in spin_kfuncs):
        raise ValueError("kfunc_spin_allowed audit failed or unexpectedly admits an SCX kfunc")

    # 3. Scalar kfunc parameter verification in check_kfunc_args() + is_kfunc_arg_constant().
    m_const = re.search(
        r"static\s+bool\s+is_kfunc_arg_constant\s*\([^)]*\)\s*\{\s*"
        r"return\s+btf_param_match_suffix\(\s*btf\s*,\s*arg\s*,\s*\"(__k)\"\s*\);\s*\}",
        ver_clean, flags=re.S,
    )
    if m_const is None:
        raise ValueError("is_kfunc_arg_constant suffix rule missing or altered in kernel/bpf/verifier.c")

    m_args = re.search(r"static\s+int\s+check_kfunc_args\s*\([^)]*\)\s*\{(.*?)^\}", ver_clean, flags=re.S | re.M)
    if m_args is None:
        raise ValueError("check_kfunc_args missing in kernel/bpf/verifier.c")
    m_scalar = re.search(
        r"if\s*\(\s*btf_type_is_scalar\(t\)\s*\)\s*\{(.*?)\n\t\t\tcontinue;\n\t\t\}",
        m_args.group(1), flags=re.S,
    )
    if m_scalar is None:
        raise ValueError("btf_type_is_scalar block missing or altered in check_kfunc_args")
    scalar_body = m_scalar.group(1)
    if "if (reg->type != SCALAR_VALUE)" not in scalar_body:
        raise ValueError("SCALAR_VALUE register check missing in check_kfunc_args")
    # Ensure no other parameter-name or range predicates exist in the scalar branch besides __k and *_buf_size.
    size_names = frozenset(re.findall(r'is_kfunc_arg_scalar_with_name\(\s*btf\s*,\s*&args\[i\]\s*,\s*"([^"]+)"\s*\)', scalar_body))
    if size_names != {"rdonly_buf_size", "rdwr_buf_size"}:
        raise ValueError(f"unexpected scalar name hooks in check_kfunc_args: {sorted(size_names)}")
    if any(tok in scalar_body for tok in ("nr_cpu_ids", "cpu_possible", "smin_value", "smax_value", "umin_value", "umax_value")):
        raise ValueError("unexpected scalar range enforcement found in check_kfunc_args")

    return VerifierSemantics(
        btf_filter_gate_verified=True,
        sleepable_gate_verified=True,
        spin_lock_gate_verified=True,
        spin_allowed_special_kfuncs=frozenset(spin_kfuncs),
        scalar_arg_unconstrained_verified=True,
        scalar_const_suffix="__k",
        scalar_size_names=size_names,
    )


def extract_source_policy(source_dir: Path) -> SourcePolicy:
    """Authenticate all 6 pinned v7.1 scheduler/BPF sources and extract context & verifier policy."""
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
    verifier_c = texts["kernel/bpf/verifier.c"]
    btf_c = texts["kernel/bpf/btf.c"]
    btf_h = texts["include/linux/btf.h"]

    callbacks = audit_callback_coverage(
        ext_internal_h, ext_c, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
    )
    _verify_context_filter_source(ext_c)
    verifier_sem = _verify_verifier_and_btf_sources(verifier_c, btf_c, btf_h)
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
        verifier=verifier_sem,
    )


def _verifier_excludes_static_scalar_check(kfunc: str, param_name: str, expected_c_types: set[str],
                                           regs: tuple[KfuncRegistration, ...], policy: SourcePolicy) -> bool:
    if not policy.verifier.scalar_arg_unconstrained_verified:
        return False
    params = policy.kfunc_params.get(kfunc)
    if not params:
        return False
    matches = [(ctype, name) for ctype, name in params if name == param_name]
    if len(matches) != 1:
        return False
    ctype, name = matches[0]
    if ctype not in expected_c_types:
        return False
    if name.endswith(policy.verifier.scalar_const_suffix) or name in policy.verifier.scalar_size_names:
        return False
    # Ensure no non-standard kfunc flags alter scalar parameter verification.
    allowed_flags = {"KF_IMPLICIT_ARGS", "KF_RCU", "KF_RCU_PROTECTED", "KF_ACQUIRE", "KF_RELEASE", "KF_RET_NULL"}
    all_flags = {f for r in regs for f in r.flags}
    return all_flags.issubset(allowed_flags)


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
    """Inspect every reachable node from root and enforce node writes/events/callees consistency."""
    nodes = graph["nodes"]
    seen, stack = set(), [root]
    writes: list[tuple[str, str]] = []
    locks: list[tuple[str, str, str | None]] = []
    asserts: list[tuple[str, str, str | None]] = []
    indirects: list[tuple[str, str]] = []
    boundaries: list[str] = []
    externals: list[str] = []
    missing_events: list[str] = []
    inconsistent_metadata: list[str] = []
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
            continue
        events = node["events"]
        declared_writes = set(node.get("writes", []))
        event_writes = {ev.get("field") for ev in events if ev.get("kind") in ("write", "atomic")}
        if declared_writes != event_writes or None in event_writes:
            inconsistent_metadata.append(f"{fn}:writes_vs_events_mismatch")
        for field in sorted(declared_writes | {f for f in event_writes if f is not None}):
            writes.append((fn, field))
        call_events = {(ev.get("target"), ev.get("line")) for ev in events if ev.get("kind") == "call"}
        direct_edges = {(e["target"], e.get("line")) for e in node.get("callees", []) if e["kind"] == "direct"}
        if call_events != direct_edges and not any(e["kind"] == "indirect" for e in node.get("callees", [])):
            inconsistent_metadata.append(f"{fn}:callees_vs_call_events_mismatch")
        for ev in events:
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
        inconsistent_metadata=sorted(inconsistent_metadata),
    )


def _active_registrations(root: str, policy: SourcePolicy,
                          enabled_configs: frozenset[str]) -> tuple[KfuncRegistration, ...]:
    regs = policy.registrations.get(root, ())
    return tuple(r for r in regs if set(r.required_configs).issubset(enabled_configs))


def _enabled_callback_specs(enabled_configs: frozenset[str]):
    return tuple(
        spec for spec in callback_inventory()
        if set(spec.required_configs).issubset(enabled_configs)
    )


def _c2_allowed_callbacks_for_sets(set_names: set[str],
                                   enabled_configs: frozenset[str]) -> tuple[set[str], list[str]]:
    groups = {SET_TO_GROUP[s] for s in set_names}
    allowed: set[str] = set()
    gaps: list[str] = []
    for spec in _enabled_callback_specs(enabled_configs):
        ctx = get_context(
            spec.name, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
            program_type=ProgramType.STRUCT_OPS, scx_attachment=True,
            enabled_configs=tuple(sorted(enabled_configs)),
        )
        perm = ctx.permission_for_groups(groups, complete=True)
        if perm == Permission.UNKNOWN:
            gaps.append(f"callback_permission_unknown:{spec.name}")
        elif perm == Permission.ALLOWED:
            allowed.add("ops." + spec.name)
    return allowed, gaps


def _verify_single_context(ctx_spec: dict, active_sets: set[str], policy: SourcePolicy,
                           enabled_configs: frozenset[str], *,
                           sleepable_only: bool = False) -> tuple[bool, list[str]]:
    """Verify a single `requires.contexts` object; required sets must EQUAL active registrations."""
    gaps: list[str] = []
    if "kfunc_sets" in ctx_spec:
        req_sets = set(ctx_spec["kfunc_sets"])
        # Exact equality prevents an additional registration set from hiding extra permissions!
        if req_sets != active_sets:
            gaps.append(f"exact_kfunc_set_mismatch:actual={sorted(active_sets)}:req={sorted(req_sets)}")
            return False, gaps
        target_sets = req_sets
    else:
        target_sets = active_sets

    actual_pts: set[str] = set()
    for s in target_sets:
        actual_pts |= policy.set_prog_types[s]
    # Also intersect with filter-level non-STRUCT_OPS rules in scx_kfunc_context_filter.
    for pt in list(actual_pts):
        if pt in (ProgramType.SYSCALL, ProgramType.TRACING):
            pctx = get_context(
                None, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
                program_type=pt, scx_attachment=None, enabled_configs=tuple(sorted(enabled_configs)),
            )
            perm = pctx.permission_for_groups({SET_TO_GROUP[s] for s in target_sets}, complete=True)
            if perm != Permission.ALLOWED:
                actual_pts.discard(pt)

    if "program_types" in ctx_spec:
        req_pts = set(ctx_spec["program_types"])
        if "kfunc_sets" in ctx_spec:
            if actual_pts != req_pts:
                gaps.append(f"program_types_mismatch:actual={sorted(actual_pts)}:req={sorted(req_pts)}")
        else:
            # Wildcard gate (I1.prog_type.gate): every kfunc's permitted program types must lie inside req_pts.
            if not actual_pts or not actual_pts.issubset(req_pts):
                gaps.append(f"program_types_outside_gate:actual={sorted(actual_pts)}:req={sorted(req_pts)}")

    enabled_cb_names = {"ops." + spec.name for spec in _enabled_callback_specs(enabled_configs)}
    actual_cbs, cb_gaps = _c2_allowed_callbacks_for_sets(target_sets, enabled_configs)
    gaps.extend(cb_gaps)
    if sleepable_only:
        actual_cbs &= {"ops." + cb for cb in policy.sleepable_callbacks}

    if "callbacks" in ctx_spec:
        req_cbs = set(ctx_spec["callbacks"]) & enabled_cb_names
        unknown_cbs = set(ctx_spec["callbacks"]) - {"ops." + s.name for s in callback_inventory()}
        if unknown_cbs:
            gaps.append(f"unrecognized_callbacks:{sorted(unknown_cbs)}")
        if not req_cbs:
            gaps.append("empty_enabled_callbacks_for_rule")
        if actual_cbs != req_cbs:
            gaps.append(f"callbacks_mismatch:missing={sorted(req_cbs - actual_cbs)}:extra={sorted(actual_cbs - req_cbs)}")
    elif "kfunc_sets" in ctx_spec:
        # Omitted `callbacks` on a set-specific rule means ALL enabled SCX callbacks must be allowed!
        if actual_cbs != enabled_cb_names:
            gaps.append("unrestricted_callback_rule_denied_on_some_enabled_callbacks")

    return not gaps, gaps


def _verify_contexts_any_of(alts: list[dict], active_sets: set[str], policy: SourcePolicy,
                            enabled_configs: frozenset[str], *,
                            sleepable_only: bool = False) -> tuple[bool, list[str]]:
    """Verify `requires.contexts_any_of`: alternatives must partition all active sets exactly."""
    gaps: list[str] = []
    covered_sets: set[str] = set()
    for alt in alts:
        alt_sets = set(alt.get("kfunc_sets", []))
        if len(alt_sets) != 1:
            gaps.append("contexts_any_of_alternative_must_name_single_set")
            return False, gaps
        covered_sets |= alt_sets
        ok, agaps = _verify_single_context(alt, alt_sets, policy, enabled_configs, sleepable_only=sleepable_only)
        if not ok:
            gaps.extend(agaps)
    if covered_sets != active_sets:
        gaps.append(f"contexts_any_of_active_sets_mismatch:actual={sorted(active_sets)}:req={sorted(covered_sets)}")
    return not gaps, gaps


_PARSED_IR_CACHE: dict[str, object] = {}


def _verify_ir_build(build_dir: Path, source_dir: Path) -> tuple[object, DebugInfo, dict[str, str], frozenset[str]]:
    """Verify exact pinned IR artifacts, parse enabled CONFIG_*=y options, and parse build_policy.ll."""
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
    enabled_configs = _parse_enabled_configs((build_dir / ".config").read_text(encoding="utf-8"))
    ir_path = build_dir / "kernel/sched/build_policy.ll"
    raw_ir_sha = hashlib.sha256(ir_path.read_bytes()).hexdigest()
    module = _PARSED_IR_CACHE.get(raw_ir_sha)
    if module is None:
        module = parse_module(ir_path)
        _PARSED_IR_CACHE[raw_ir_sha] = module
    return module, SourceDebug(module, Path(source_dir)), digests, enabled_configs


def _allowed_output_param_ssas(root: str, fn, policy: SourcePolicy) -> set[str]:
    """Return SSA names of BPF-owned caller stack/buffer output pointer parameters on root."""
    params = policy.kfunc_params.get(root, ())
    if len(params) != len(fn.args):
        return set()
    allowed: set[str] = set()
    for (ctype, _), ssa in zip(params, fn.args):
        if ctype in ("struct bpf_iter_scx_dsq *", "struct scx_event_stats *"):
            allowed.add(ssa)
    return allowed


def _verify_ir_no_shared_state_writes(module, di: DebugInfo, root: str,
                                      policy: SourcePolicy) -> tuple[bool, list[str]]:
    """Prove directly from build_policy.ll that root's reachable IR performs zero shared-state writes."""
    if root not in module.functions:
        return False, ["root_missing_from_ir_module"]
    seen: set[str] = set()
    stack = [root]
    resolver = FieldResolver(module)

    while stack:
        fn_name = stack.pop()
        if fn_name in seen or fn_name in ABORT_IR_FUNCTIONS:
            continue
        seen.add(fn_name)
        fn = module.functions.get(fn_name)
        if fn is None:
            if fn_name not in READONLY_IR_EXTERNALS:
                return False, [f"unreviewed_ir_external_call:{fn_name}"]
            continue

        resolver.start_function(fn)
        # Collect local stack allocas and allowed caller-owned output parameters (only in root frame).
        safe_ptrs: set[str] = set()
        if fn_name == root:
            safe_ptrs |= _allowed_output_param_ssas(root, fn, policy)
        for inst in fn.instructions:
            if inst.opcode == "alloca" and inst.result:
                safe_ptrs.add(inst.result)
        # Propagate GEPs/bitcasts derived from safe_ptrs to fixed point.
        changed = True
        while changed:
            changed = False
            for inst in fn.instructions:
                if inst.result and inst.result not in safe_ptrs and inst.opcode in ("getelementptr", "bitcast"):
                    if any(re.search(rf"\bptr\s+{re.escape(p)}\b", inst.text) for p in safe_ptrs):
                        safe_ptrs.add(inst.result)
                        changed = True

        defs = {i.result: i for i in fn.instructions if i.result}

        for inst in fn.instructions:
            if inst.opcode in ("atomicrmw", "cmpxchg"):
                return False, [f"ir_atomic_in_{fn_name}:{inst.opcode}"]
            if inst.opcode == "store":
                # Never allow any FieldResolver-attributed scheduler struct store!
                acc = resolver.access(inst)
                if acc is not None:
                    return False, [f"ir_tracked_store_in_{fn_name}:{acc[1]}"]
                m_dst = re.search(r",\s*ptr\s+([%@][\w.$-]+)", inst.text)
                if m_dst is None:
                    return False, [f"ir_unparsed_store_in_{fn_name}"]
                dst = m_dst.group(1)
                if dst.startswith("@") and ".__warned" in dst and inst.text.startswith("store i1 true,"):
                    continue
                if dst in safe_ptrs:
                    continue
                # Permit one-time diagnostic bitfields on struct scx_sched (warned_unassoc_progs / warned_deprecated_rq).
                defn = defs.get(dst)
                if (
                    defn is not None
                    and dst in ("%warned_unassoc_progs", "%warned_deprecated_rq")
                    and "getelementptr inbounds %struct.scx_sched," in defn.text
                ):
                    continue
                return False, [f"ir_unapproved_store_in_{fn_name}:{dst}"]

            target = call_target(inst)
            if target is None:
                continue
            kind, callee = target[0], target[1] if len(target) > 1 else ""
            if kind == "asm":
                if not any( p in inst.text for p in READONLY_IR_ASM_PREFIXES ):
                    return False, [f"ir_unapproved_inline_asm_in_{fn_name}"]
                continue
            if kind != "direct":
                return False, [f"ir_indirect_call_in_{fn_name}"]
            if callee in ("llvm.read_register.i64", "llvm.write_register.i64"):
                m_reg = re.search(r"metadata\s+!(\d+)", inst.text)
                if m_reg is None or module.metadata.get(int(m_reg.group(1)), "").strip() != '!{!"rsp"}':
                    return False, [f"ir_unapproved_register_intrinsic_in_{fn_name}"]
                continue
            if callee.startswith(("llvm.dbg.", "llvm.lifetime.", "llvm.assume",
                                  "llvm.fshl.", "llvm.umin.")):
                continue
            if callee.startswith(("llvm.memcpy.", "llvm.memset.")):
                m_mem = re.search(r"@llvm\.mem(?:cpy|set)[^(]*\(\s*ptr(?:[^,]*?)\s+([%@][\w.$-]+)", inst.text)
                if m_mem is None or m_mem.group(1) not in safe_ptrs:
                    return False, [f"ir_unapproved_mem_intrinsic_in_{fn_name}"]
                continue
            if callee.startswith("llvm."):
                return False, [f"ir_unreviewed_llvm_intrinsic_in_{fn_name}:{callee}"]
            if callee in ABORT_IR_FUNCTIONS:
                if callee == "scx_exit" and SCX_EXIT_ERROR not in inst.text:
                    return False, [f"ir_non_error_scx_exit_in_{fn_name}"]
                continue
            stack.append(callee)

    return True, []


def _verify_locked_rq_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    """Verify scx_bpf_locked_rq guard branch polarity, scx_exit(SCX_EXIT_ERROR), and NULL return."""
    fn = module.functions.get("scx_bpf_locked_rq")
    if fn is None or fn.args != ["%aux"]:
        return False, ["locked_rq_ir_missing_or_wrong_args"], []
    defs = {i.result: i for i in fn.instructions if i.result}
    rq_loads = [
        i for i in fn.instructions
        if i.result and 'asm "movq %gs:$1, $0"' in i.text and "@scx_locked_rq_state)" in i.text
    ]
    if len(rq_loads) != 1:
        return False, ["locked_rq_percpu_read_missing"], []
    raw_ssa = rq_loads[0].result
    ptr_convs = [i for i in fn.instructions if i.result and i.text.split(", !")[0] == f"{i.result} = inttoptr i64 {raw_ssa} to ptr"]
    if len(ptr_convs) != 1:
        return False, ["locked_rq_inttoptr_missing"], []
    rq_ptr_ssa = ptr_convs[0].result

    guard_brs = []
    err_calls = []
    phis = []
    for inst in fn.instructions:
        frames = di.frames(inst.dbg) if inst.dbg else ()
        if inst.opcode == "br" and any(f.sub.name == "scx_bpf_locked_rq" and f.line == 9581 for f in frames):
            guard_brs.append(inst)
        if "@scx_exit(" in inst.text and SCX_EXIT_ERROR in inst.text and any(
            f.sub.name == "scx_bpf_locked_rq" and f.line == 9582 for f in frames
        ):
            err_calls.append(inst)
        if inst.opcode == "phi" and inst.result:
            phis.append(inst)

    if len(guard_brs) != 1 or len(err_calls) != 1:
        return False, ["locked_rq_guard_or_scx_error_missing_in_ir"], []
    guard_br = guard_brs[0]
    err_call = err_calls[0]

    m_br = re.match(r"br i1 (%[\w.$-]+),\s*label %([\w.$-]+),\s*label %([\w.$-]+)", guard_br.text)
    if m_br is None:
        return False, ["locked_rq_guard_not_conditional_br"], []
    cond_ssa, true_lbl, false_lbl = m_br.group(1), m_br.group(2), m_br.group(3)
    cond_inst = defs.get(cond_ssa)
    if cond_inst is None or cond_inst.opcode != "icmp":
        return False, ["locked_rq_guard_condition_not_icmp"], []

    # Verify exact polarity: null_lbl must be the branch taken when scx_locked_rq() == NULL (0).
    cond_clean = cond_inst.text.split(", !")[0]
    if cond_clean in (f"{cond_ssa} = icmp eq i64 {raw_ssa}, 0", f"{cond_ssa} = icmp eq ptr {rq_ptr_ssa}, null"):
        null_lbl, valid_lbl = true_lbl, false_lbl
    elif cond_clean in (f"{cond_ssa} = icmp ne i64 {raw_ssa}, 0", f"{cond_ssa} = icmp ne ptr {rq_ptr_ssa}, null"):
        null_lbl, valid_lbl = false_lbl, true_lbl
    else:
        return False, ["locked_rq_icmp_operands_mismatch"], []

    if err_call.block != null_lbl or err_call.block == valid_lbl:
        return False, ["locked_rq_branch_polarity_inverted"], []

    # Verify return phi yields null from err_call.block and rq_ptr_ssa from guard_br.block (valid path).
    ret_insts = [i for i in fn.instructions if i.opcode == "ret"]
    if len(ret_insts) != 1:
        return False, ["locked_rq_multiple_rets"], []
    m_ret = re.match(r"ret ptr (%[\w.$-]+)", ret_insts[0].text)
    if m_ret is None or m_ret.group(1) not in defs or defs[m_ret.group(1)].opcode != "phi":
        return False, ["locked_rq_return_phi_missing"], []
    phi_text = defs[m_ret.group(1)].text
    if f"[ null, %{err_call.block} ]" not in phi_text or f"[ {rq_ptr_ssa}, %{guard_br.block} ]" not in phi_text:
        return False, ["locked_rq_return_phi_polarity_mismatch"], []

    ev = [
        {"function": "scx_bpf_locked_rq", "file": "kernel/sched/ext.c", "line": 9581,
         "detail": "IR guard checks scx_locked_rq() == NULL with verified branch polarity and returns NULL on failure"},
        {"function": "scx_bpf_locked_rq", "file": "kernel/sched/ext.c", "line": 9582,
         "detail": "IR NULL branch invokes scx_exit(SCX_EXIT_ERROR)"},
    ]
    return True, [], ev


def _verify_cpuperf_scx_error_and_all_writes_ir(module, di: DebugInfo) -> tuple[bool, list[str], list[dict]]:
    from .cpuperf_ir import _callbr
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
                      ir_module, ir_di: DebugInfo, ir_digests: dict[str, str],
                      enabled_configs: frozenset[str]) -> dict | None:
    rules = _applicable_rules(catalog, "I1", root)
    if not rules:
        return None
    regs = _active_registrations(root, policy, enabled_configs)
    if not regs:
        return None
    active_sets = {r.kfunc_set for r in regs}
    all_flags = {f for r in regs for f in r.flags}

    # Soundness gate: reject if any applicable rule is draft or protection (never skip field obligations).
    if any(r["status"] != "source_verified" or r.get("role") != "entry_state" for r in rules):
        return None
    if not policy.verifier.btf_filter_gate_verified:
        return None

    rule_results: dict[str, dict] = {}
    mechanisms: set[str] = set()
    evidence: list[dict] = []

    non_scx_ctx = get_context(
        None, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
        program_type=ProgramType.STRUCT_OPS, scx_attachment=False,
        enabled_configs=tuple(sorted(enabled_configs)),
    )
    groups = {SET_TO_GROUP[s] for s in active_sets}
    if non_scx_ctx.permission_for_groups(groups, complete=True) != Permission.DENIED:
        return None

    enabled_cb_specs = {spec.name: spec for spec in _enabled_callback_specs(enabled_configs)}

    for rule in rules:
        rid = rule["id"]
        req = rule.get("requires", {})
        rule_mechs: set[str] = set()
        rule_gaps: list[str] = []
        rule_ev: list[dict] = []

        if rule.get("obligations"):
            return None

        has_sleepable_pred = False
        for pred in req.get("predicates", []):
            expr = pred.get("expr")
            if expr == "prog->sleepable" and set(pred.get("checked_by", [])) == {"check_kfunc_call", "bpf_scx_check_member"}:
                if "KF_SLEEPABLE" not in all_flags or not policy.verifier.sleepable_gate_verified:
                    rule_gaps.append("missing_KF_SLEEPABLE_flag_or_verifier_gate")
                else:
                    has_sleepable_pred = True
                    rule_mechs.update({"kfunc_set", "verifier"})
                    rule_ev.append({"function": "check_kfunc_call", "file": "kernel/bpf/verifier.c", "line": 13053,
                                    "detail": "Pinned verifier.c + ext.c enforce KF_SLEEPABLE and bpf_scx_check_member sleepable allowlist"})
            elif expr == "scx_locked_rq() != NULL" and root == "scx_bpf_locked_rq":
                ok, gaps, ir_ev = _verify_locked_rq_ir(ir_module, ir_di)
                if not ok:
                    rule_gaps.extend(gaps)
                else:
                    rule_mechs.update({"guard", "scx_error"})
                    rule_ev.extend(ir_ev)
            else:
                rule_gaps.append(f"unsupported_entry_state_predicate:{expr}")

        if "contexts" in req:
            ok, cgaps = _verify_single_context(
                req["contexts"], active_sets, policy, enabled_configs, sleepable_only=has_sleepable_pred,
            )
            if not ok:
                rule_gaps.extend(cgaps)
            else:
                rule_mechs.update({"kfunc_set", "verifier"})
                for r in regs:
                    rule_ev.append({"function": r.kfunc_set, "file": r.file, "line": r.line,
                                    "detail": f"Pinned BTF registration in {r.kfunc_set} + verifier.c:12612/btf.c:8865 filter gate"})
        elif "contexts_any_of" in req:
            ok, cgaps = _verify_contexts_any_of(
                req["contexts_any_of"], active_sets, policy, enabled_configs, sleepable_only=has_sleepable_pred,
            )
            if not ok:
                rule_gaps.extend(cgaps)
            else:
                rule_mechs.update({"kfunc_set", "verifier"})
                for r in regs:
                    rule_ev.append({"function": r.kfunc_set, "file": r.file, "line": r.line,
                                    "detail": f"Pinned BTF registration in {r.kfunc_set} + verifier.c:12612/btf.c:8865 filter gate"})

        # Verify lock requirements (both held AND not_held; never vacuously discharge empty callback sets!).
        for lock_req in req.get("locks", []):
            lname = lock_req["lock"]
            where = lock_req["where"]
            state = lock_req["state"]
            if lname == "bpf_spin_lock" and state == "not_held" and where == "access_site":
                if (
                    not policy.verifier.spin_lock_gate_verified
                    or root in policy.verifier.spin_allowed_special_kfuncs
                ):
                    rule_gaps.append("bpf_spin_lock_prohibition_unverified")
                else:
                    rule_mechs.add("verifier")
                    rule_ev.append({"function": "do_check", "file": "kernel/bpf/verifier.c", "line": 17626,
                                    "detail": "Pinned verifier.c rejects kfunc calls while active_locks != 0; kfunc_spin_allowed excludes all SCX kfuncs"})
            elif where == "callback_entry":
                explicit_cbs = lock_req.get("callbacks")
                fallback_cbs = req.get("contexts", {}).get("callbacks") if "contexts" in req else None
                raw_cbs = explicit_cbs if explicit_cbs is not None else fallback_cbs
                if not raw_cbs:
                    rule_gaps.append(f"vacuous_or_missing_entry_lock_callbacks:{lname}")
                    continue
                active_cbs = []
                for cb in raw_cbs:
                    cb_short = cb.removeprefix("ops.")
                    all_known = {s.name for s in callback_inventory()}
                    if cb_short not in all_known:
                        rule_gaps.append(f"unknown_callback_in_lock_req:{cb}")
                    elif cb_short in enabled_cb_specs:
                        active_cbs.append(cb)
                if not active_cbs:
                    rule_gaps.append(f"no_enabled_callbacks_for_entry_lock:{lname}")
                    continue
                expected_lock_state = LockState.KNOWN_HELD if state == "held" else LockState.KNOWN_NOT_HELD
                for cb in active_cbs:
                    ctx = get_context(
                        cb, source_version=SOURCE_VERSION, source_commit=SOURCE_COMMIT,
                        program_type=ProgramType.STRUCT_OPS, scx_attachment=True,
                        enabled_configs=tuple(sorted(enabled_configs)),
                    )
                    if ctx.lock(lname).state != expected_lock_state:
                        rule_gaps.append(f"c2_entry_lock_unproved:{cb}:{lname}:want={state}")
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

    # 1. Call-graph consistency & write/lock/opaque-call absence check.
    audit = _reachable_callgraph_audit(graph, root)
    if (
        audit["missing_events"]
        or audit["inconsistent_metadata"]
        or audit["indirects"]
        or audit["writes"]
        or audit["locks"]
        or audit["asserts"]
        or audit["boundaries"]
        or (set(audit["externals"]) - READONLY_CG_EXTERNALS)
    ):
        return None

    # 2. Direct LLVM IR instruction-level proof of zero shared scheduler-state writes in build_policy.ll.
    ir_ok, _ = _verify_ir_no_shared_state_writes(ir_module, ir_di, root, policy)
    if not ir_ok:
        return None
    evidence.append({
        "function": root,
        "file": graph["nodes"][root].get("file", "kernel/sched/ext.c"),
        "line": graph["nodes"][root].get("line", 1),
        "detail": "Pinned build_policy.ll confirms zero shared scheduler-state stores, atomics, or unverified external calls",
    })

    excluded_phases: set[str] = set()
    if not (mechanisms & RUNTIME_MECHANISMS):
        excluded_phases.add("runtime")
    sor = _expected_class_from_mechanisms(mechanisms, excluded_phases)
    if sor == "unknown":
        return None

    return {
        "kfunc": root,
        "invariant": "I1",
        "verdict": "unknown",
        "static_or_runtime": sor,
        "mechanisms": sorted(mechanisms),
        "excluded_phases": sorted(excluded_phases),
        "applicable_rules": sorted(r["id"] for r in rules),
        "rule_results": rule_results,
        "unmodeled_writes": [],
        "unresolved_facets": [],
        "provenance": {
            "version": SOURCE_VERSION,
            "commit": SOURCE_COMMIT,
            "source_files": dict(policy.source_files),
            "ir_artifacts": dict(ir_digests),
        },
        "evidence": evidence,
        "explanation": (
            f"All {len(rules)} applicable I1 rules independently verified from pinned v7.1 scheduler/BPF "
            "sources, .config, and build_policy.ll; zero shared scheduler-state writes in IR."
        ),
    }


def _evaluate_i3_root(root: str, graph: dict, catalog: dict, policy: SourcePolicy, *,
                      build_dir: Path, source_dir: Path,
                      ir_module, ir_di: DebugInfo, ir_digests: dict[str, str],
                      enabled_configs: frozenset[str],
                      proofs: dict | None = None) -> dict | None:
    rules = _applicable_rules(catalog, "I3", root)
    if not rules:
        return None
    if any(r["status"] != "source_verified" for r in rules):
        return None
    regs = _active_registrations(root, policy, enabled_configs)
    if not regs:
        return None

    if root == "scx_bpf_cpuperf_set":
        if [r["id"] for r in rules] != ["I3.cpu_arg.cpuperf_set"]:
            return None
        if not _verifier_excludes_static_scalar_check(root, "cpu", {"s32"}, regs, policy):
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
                {"function": "check_kfunc_args", "file": "kernel/bpf/verifier.c", "line": 12090,
                 "detail": "Pinned verifier.c check_kfunc_args imposes only SCALAR_VALUE on non-__k scalar s32 cpu parameter"},
            ],
            "explanation": (
                "Pinned IR proves ops_cpu_valid guard and scx_error dominate all tracked rq writes in "
                "scx_bpf_cpuperf_set; verifier.c check_kfunc_args excludes static CPU-range enforcement."
            ),
        }

    if root == "scx_bpf_kick_cpu":
        if [r["id"] for r in rules] != ["I3.cpu_arg.kick_cpu"]:
            return None
        if not _verifier_excludes_static_scalar_check(root, "cpu", {"s32"}, regs, policy):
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
            for oid, *_ in kick_cpu_ir.OBLIGATIONS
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
                 "detail": "Pinned IR proves ops_cpu_valid guard and scx_error dominate all 4 this_rq kick-mask writes (8919/8921/8924/8926) under exact flag conditions"},
                {"function": "check_kfunc_args", "file": "kernel/bpf/verifier.c", "line": 12090,
                 "detail": "Pinned verifier.c check_kfunc_args imposes only SCALAR_VALUE on non-__k scalar s32 cpu parameter"},
            ],
            "explanation": (
                "Pinned IR proves ops_cpu_valid guard and scx_error dominate all 4 I3.cpu_arg.kick_cpu "
                "obligations on this_rq; verifier.c check_kfunc_args excludes static CPU-range enforcement."
            ),
        }

    if root == "scx_bpf_test_and_clear_cpu_idle":
        if [r["id"] for r in rules] != ["I3.idle.cpu_arg"]:
            return None
        if not _verifier_excludes_static_scalar_check(root, "cpu", {"s32"}, regs, policy):
            return None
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
                {"function": "check_kfunc_args", "file": "kernel/bpf/verifier.c", "line": 12090,
                 "detail": "Pinned verifier.c check_kfunc_args imposes only SCALAR_VALUE on non-__k scalar s32 cpu parameter"},
            ],
            "explanation": (
                "Pinned IR proves check_builtin_idle_enabled and ops_cpu_valid guards + scx_error dominate "
                "all 3 I3.idle.cpu_arg obligations; verifier.c check_kfunc_args excludes static range enforcement."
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
                      build_dir: Path, proofs: dict | None = None) -> tuple[list[dict], dict]:
    """Compute sound family-level enforcement classifications from verified sources, .config, and LLVM IR."""
    validate("callgraph", graph)
    validate("catalog", catalog)
    _pinned_version_commit()
    if source_dir is None or build_dir is None:
        raise ValueError("family-level analysis requires both verified source_dir and build_dir")
    if graph.get("illustrative") or catalog.get("illustrative"):
        raise ValueError("family-level analysis rejects illustrative fixtures")
    if (graph["kernel_version"], graph.get("kernel_commit")) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("graph source pin mismatch")
    if (catalog["kernel_version"], catalog.get("kernel_commit")) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("catalog source pin mismatch")

    policy = extract_source_policy(source_dir)
    ir_module, ir_di, ir_digests, enabled_configs = _verify_ir_build(build_dir, source_dir)

    family_ids = {f["id"] for f in catalog["invariants"]}
    results: list[dict] = []
    for root in sorted(set(graph["roots"])):
        if "I1" in family_ids:
            entry = _evaluate_i1_root(
                root, graph, catalog, policy,
                ir_module=ir_module, ir_di=ir_di, ir_digests=ir_digests,
                enabled_configs=enabled_configs,
            )
            if entry is not None:
                results.append(entry)
        if "I3" in family_ids:
            entry = _evaluate_i3_root(
                root, graph, catalog, policy,
                build_dir=Path(build_dir), source_dir=Path(source_dir),
                ir_module=ir_module, ir_di=ir_di, ir_digests=ir_digests,
                enabled_configs=enabled_configs, proofs=proofs,
            )
            if entry is not None:
                results.append(entry)

    findings = [_to_finding(entry) for entry in results]
    envelope = {"kernel_version": SOURCE_VERSION, "findings": findings}
    validate("findings", envelope)
    return results, envelope


def _expected_scope_keys(callgraph: dict, catalog: dict) -> set[tuple[str, str, str, str | None]]:
    keys: set[tuple[str, str, str, str | None]] = set()
    roots = sorted(set(callgraph["roots"]))
    for family in catalog["invariants"]:
        for rule in family.get("rules", []):
            obls = [o["id"] for o in rule.get("obligations", [])] or [None]
            for root in roots:
                for oid in obls:
                    keys.add((family["id"], root, rule["id"], oid))
    return keys


def verify_family_results(report: dict, callgraph: dict, catalog: dict, *,
                          source_dir: Path | None = None,
                          build_dir: Path | None = None) -> list[dict]:
    """Admit reported family findings ONLY when deterministic recomputation reproduces them.

    Fails closed (returns []) whenever pinned source/IR artifacts are absent, invalid,
    or tampered, or whenever ANY reported family entry, finding, evidence item, or
    scope-accounting row diverges from the freshly recomputed truth.
    """
    if not isinstance(report, dict) or source_dir is None or build_dir is None:
        return []
    family_results = report.get("family_results")
    family_env = report.get("family_findings")
    if not isinstance(family_results, list) or not isinstance(family_env, dict):
        return []
    if not family_results and not family_env.get("findings"):
        return []

    try:
        validate("callgraph", callgraph)
        validate("catalog", catalog)
        validate("findings", family_env)
        version, commit = _pinned_version_commit()
    except Exception:
        return []

    if report.get("source") != {"version": version, "commit": commit}:
        return []
    if report.get("graph_sha256") != graph_digest(callgraph):
        return []
    if report.get("catalog_sha256") != graph_digest(catalog):
        return []
    if family_env.get("kernel_version") != version:
        return []

    # Require complete, unomitted scope accounting across all (family, root, rule, obligation) rows.
    scopes = report.get("scopes")
    if not isinstance(scopes, list):
        return []
    expected_keys = _expected_scope_keys(callgraph, catalog)
    actual_keys: set[tuple] = set()
    scopes_by_pair: dict[tuple[str, str], list[dict]] = {}
    for row in scopes:
        if not isinstance(row, dict):
            return []
        key = (row.get("family"), row.get("root"), row.get("rule"), row.get("obligation"))
        if key in actual_keys:
            return []
        actual_keys.add(key)
        scopes_by_pair.setdefault((row.get("root"), row.get("family")), []).append(row)
    if actual_keys != expected_keys:
        return []

    # Deterministically recompute semantic family results from the verified pinned sources & IR!
    try:
        recomputed_results, recomputed_env = evaluate_families(
            callgraph, catalog, source_dir=Path(source_dir), build_dir=Path(build_dir),
        )
    except Exception:
        return []

    recomputed_entries = {(r["kfunc"], r["invariant"]): r for r in recomputed_results}
    recomputed_findings = {(f["kfunc"], f["invariant"]): f for f in recomputed_env["findings"]}

    reported_findings = family_env.get("findings", [])
    if len(family_results) != len(reported_findings):
        return []

    findings_by_pair: dict[tuple[str, str], dict] = {}
    for f in reported_findings:
        pair = (f.get("kfunc"), f.get("invariant"))
        if pair in findings_by_pair:
            return []
        findings_by_pair[pair] = f

    verified: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    for entry in family_results:
        if not isinstance(entry, dict):
            return []
        pair = (entry.get("kfunc"), entry.get("invariant"))
        if pair in seen_pairs or pair not in recomputed_entries or pair not in findings_by_pair:
            return []
        seen_pairs.add(pair)

        expected_entry = recomputed_entries[pair]
        expected_finding = recomputed_findings[pair]
        reported_finding = findings_by_pair[pair]

        # Exact match on every semantic, provenance, and evidence field.
        for field in (
            "kfunc", "invariant", "verdict", "static_or_runtime", "mechanisms",
            "excluded_phases", "applicable_rules", "rule_results",
            "unmodeled_writes", "unresolved_facets", "provenance", "evidence",
        ):
            if entry.get(field) != expected_entry.get(field):
                return []

        if reported_finding != expected_finding:
            return []

        # Every applicable scope row for this pair must be marked discharged.
        pair_scopes = scopes_by_pair.get(pair, [])
        applicable_scopes = [s for s in pair_scopes if s.get("status") != "not_applicable_to_rule"]
        if not applicable_scopes or any(s.get("status") != "discharged" for s in applicable_scopes):
            return []

        verified.append(reported_finding)

    return verified
