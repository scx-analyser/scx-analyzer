#!/usr/bin/env python3
"""Mutation test of the family-level classifier (checker.family, #108 + #104/#105).

Each mutant changes ONE input (call graph, catalog, pinned source, or LLVM IR) in a copy, re-runs
checker.family.evaluate_families, and compares the admitted (kfunc, family) pairs with the baseline.

The IR and source inputs are hash-pinned, so a mutated file is first rejected on provenance alone.
That rejection is recorded, then the run is repeated with the hash checks redirected to the mutated
bytes (in this process only), so the semantic checks are what decides. Only that second run is scored.

  python3 mutation_test.py REPO BUILD_DIR SOURCE_DIR OUT_DIR [--merged PR=SHA ...]

SOURCE_DIR must be a full pinned v7.1 tree (checker.family also verifies kernel/bpf/verifier.c, btf.c
and include/linux/btf.h). A targeted mutant whose target pair is not in the baseline scores `n/a`.
OUT_DIR/mutation-results.json records the HEAD and input digests (see provenance.py); `--merged`
names PR heads merged into a local checkout for a candidate run.
"""
import copy
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provenance  # noqa: E402

ARGS, MERGED = provenance.split_merged(sys.argv[1:])
REPO, BUILD, SRC, OUT = (Path(a).resolve() for a in ARGS[:4])
sys.path.insert(0, str(REPO))
os.chdir(REPO)

from checker import family, idle_ir  # noqa: E402
from checker.execute import merge_catalogs  # noqa: E402
from checker.runner import load_data  # noqa: E402

GRAPH = load_data(REPO / "extractor/out/v7.1.callgraph.json")
CATALOG = merge_catalogs([load_data(REPO / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)])
LL = "kernel/sched/build_policy.ll"
IR_TEXT = (BUILD / LL).read_text()
EXT_C = (SRC / "kernel/sched/ext.c").read_text()

_sha, _sha_file = idle_ir.sha, family._sha256_file
ORIG = {}  # mutated bytes digest -> original digest, used only when bypassing provenance


def bypass(on):
    if on:
        idle_ir.sha = lambda b: ORIG.get(hashlib.sha256(b).hexdigest(), _sha(b))
        family._sha256_file = lambda p: ORIG.get(_sha_file(p), _sha_file(p))
    else:
        idle_ir.sha, family._sha256_file = _sha, _sha_file


def pairs(graph=GRAPH, catalog=CATALOG, src=SRC, build=BUILD):
    try:
        res, _ = family.evaluate_families(graph, catalog, source_dir=src, build_dir=build, proofs={})
    except Exception as e:  # a rejected input: nothing admitted
        return None, f"{type(e).__name__}: {str(e)[:120]}"
    return {(r["kfunc"], r["invariant"]): r["static_or_runtime"] for r in res}, ""


def function_body(text, name):
    m = re.search(rf"^define [^\n]*@{re.escape(name)}\(.*?^}}$", text, re.S | re.M)
    if not m:
        raise ValueError(f"no IR body for {name}")
    return m.span()


def ir_edit(name, old, new):
    """Replace exactly one occurrence of `old` inside function `name` of build_policy.ll."""
    a, b = function_body(IR_TEXT, name)
    body = IR_TEXT[a:b]
    if body.count(old) != 1:
        raise ValueError(f"{name}: {old!r} occurs {body.count(old)} times")
    return IR_TEXT[:a] + body.replace(old, new) + IR_TEXT[b:]


def ir_build(tag, text):
    """A copy of BUILD whose build_policy.ll is `text` (other files are symlinks)."""
    d = OUT / "builds" / tag
    if d.exists():
        shutil.rmtree(d)
    for p in BUILD.iterdir():
        if p.name in ("kernel", "src"):
            continue
        (d / p.name).parent.mkdir(parents=True, exist_ok=True)
        (d / p.name).symlink_to(p)
    sched = d / "kernel/sched"
    sched.mkdir(parents=True)
    for p in (BUILD / "kernel/sched").iterdir():
        if p.name != "build_policy.ll":
            (sched / p.name).symlink_to(p)
    (sched / "build_policy.ll").write_text(text)
    ORIG[_sha(text.encode())] = _sha(IR_TEXT.encode())
    return d


def src_copy(tag, ext_c):
    d = OUT / "sources" / tag
    if d.exists():
        shutil.rmtree(d)
    shutil.copytree(SRC, d)
    (d / "kernel/sched/ext.c").write_text(ext_c)
    ORIG[_sha(ext_c.encode())] = _sha(EXT_C.encode())
    return d


def graph_mut(fn):
    g = copy.deepcopy(GRAPH)
    fn(g["nodes"])
    return g


def cat_mut(fn):
    c = copy.deepcopy(CATALOG)
    fn({r["id"]: r for inv in c["invariants"] for r in inv["rules"]})
    return c


# ---- mutants: (id, layer, description, builder -> kwargs for pairs(), pairs that should drop) ----

def g_write(nodes):
    n = nodes["scx_bpf_now"]
    n.setdefault("writes", []).append("rq.scx.clock")
    n["events"].append({"kind": "write", "field": "rq.scx.clock", "op": "set", "line": 9660})


def g_indirect(nodes):
    nodes["scx_bpf_now"]["callees"].append({"target": "sched_class.update_curr", "kind": "indirect", "line": 9660})


def g_boundary(nodes):
    nodes["scx_bpf_now"]["callees"].append({"target": "set_task_cpu", "kind": "direct", "line": 9660})
    nodes["scx_bpf_now"]["events"].append({"kind": "call", "target": "set_task_cpu", "line": 9660})
    nodes.setdefault("set_task_cpu", {"kind": "boundary", "file": "kernel/sched/core.c", "line": 3300})


def g_lock(nodes):
    nodes["scx_bpf_now"]["events"].insert(0, {"kind": "lock", "lock": "rq", "expr": "rq", "line": 9646})


def g_missing_events(nodes):
    del nodes["scx_bpf_now"]["events"]


def g_write_event_only(nodes):  # inconsistent graph: event without the `writes` entry the contract requires
    nodes["scx_bpf_now"]["events"].append({"kind": "write", "field": "rq.scx.clock", "op": "set", "line": 9660})


def g_reorder(nodes):  # neutral: same graph, other key order
    items = list(nodes.items())[::-1]
    nodes.clear()
    nodes.update(items)


def c_draft(rules):
    rules["I1.any.context"]["status"] = "draft"


def c_wrong_context(rules):
    req = rules["I1.dispatch_only.context"]["requires"]
    ctx = req.get("contexts") or req["contexts_any_of"][0]
    ctx["callbacks"] = sorted(set(ctx.get("callbacks", [])) | {"ops.enqueue"})


def s_sleepable(text):
    old = "BTF_ID_FLAGS(func, scx_bpf_create_dsq, KF_IMPLICIT_ARGS | KF_SLEEPABLE)"
    assert text.count(old) == 1, old
    return text.replace(old, "BTF_ID_FLAGS(func, scx_bpf_create_dsq, KF_IMPLICIT_ARGS)")


def s_move_set(text):
    # move scx_bpf_kick_cpu's registration out of the `any` set into the dispatch set
    old = "BTF_ID_FLAGS(func, scx_bpf_kick_cpu, KF_IMPLICIT_ARGS)\n"
    assert text.count(old) == 1, old
    text = text.replace(old, "")
    anchor = "BTF_KFUNCS_START(scx_kfunc_ids_dispatch)\n"
    assert text.count(anchor) == 1
    return text.replace(anchor, anchor + old)


KICK, CPUPERF, IDLE, LOCKED = "scx_bpf_kick_cpu", "scx_bpf_cpuperf_set", "scx_bpf_test_and_clear_cpu_idle", "scx_bpf_locked_rq"


def br(fn, dbg):
    a, b = function_body(IR_TEXT, fn)
    m = re.search(rf"  br i1 (%[\w.$-]+), label (%[\w.$-]+), label (%[\w.$-]+), !dbg !{dbg}\b[^\n]*", IR_TEXT[a:b])
    if not m:
        raise ValueError(f"{fn}: no br with !dbg !{dbg}")
    return m


def ir_bypass_guard(fn, dbg, keep):
    """Make the guard unconditional: always take `keep` (1 = first label, 2 = second)."""
    m = br(fn, dbg)
    return ir_edit(fn, m.group(0), f"  br label {m.group(1 + keep)}, !dbg !{dbg}")


def ir_invert_guard(fn, dbg):
    m = br(fn, dbg)
    return ir_edit(fn, m.group(0), m.group(0).replace(f"label {m.group(2)}, label {m.group(3)}",
                                                     f"label {m.group(3)}, label {m.group(2)}"))


def ir_unused_function():  # neutral: an extra, never-called function
    return IR_TEXT + "\ndefine void @scxa_mutant_unused() {\nentry:\n  ret void\n}\n"


def ir_kick_nonatomic():
    a, b = function_body(IR_TEXT, KICK_HELPER)
    body = IR_TEXT[a:b]
    n = body.count("lock  btsq")
    if not n:
        raise ValueError("no lock btsq in scx_bpf_kick_cpu")
    return IR_TEXT[:a] + body.replace("lock  btsq", "btsq", 1) + IR_TEXT[b:], n


KICK_HELPER = "scx_kick_cpu"  # not inlined into scx_bpf_kick_cpu at -O2
MUTANTS = []


def mutant(mid, layer, desc, expect_drop):
    def reg(f):
        MUTANTS.append((mid, layer, desc, f, expect_drop))
        return f
    return reg


@mutant("N1", "graph", "reorder the graph's nodes (neutral control)", set())
def _(): return dict(graph=graph_mut(g_reorder))


@mutant("N2", "IR", "append an unused function to build_policy.ll (neutral control)", set())
def _(): return dict(build=ir_build("N2", ir_unused_function()))


@mutant("G1", "graph", "add a shared-state write (rq.scx.clock) to scx_bpf_now", {("scx_bpf_now", "I1")})
def _(): return dict(graph=graph_mut(g_write))


@mutant("G2", "graph", "add an indirect call (sched_class method) to scx_bpf_now", {("scx_bpf_now", "I1")})
def _(): return dict(graph=graph_mut(g_indirect))


@mutant("G3", "graph", "add a call to a boundary function (set_task_cpu) from scx_bpf_now", {("scx_bpf_now", "I1")})
def _(): return dict(graph=graph_mut(g_boundary))


@mutant("G4", "graph", "add an rq lock acquisition to scx_bpf_now", {("scx_bpf_now", "I1")})
def _(): return dict(graph=graph_mut(g_lock))


@mutant("G5", "graph", "drop the event list of scx_bpf_now (incomplete extraction)", {("scx_bpf_now", "I1")})
def _(): return dict(graph=graph_mut(g_missing_events))


@mutant("G6", "graph", "write event without the matching `writes` entry (contract-inconsistent graph)", {("scx_bpf_now", "I1")})
def _(): return dict(graph=graph_mut(g_write_event_only))


@mutant("C1", "catalog", "mark rule I1.any.context as draft", "I1.any.context")
def _(): return dict(catalog=cat_mut(c_draft))


@mutant("C2", "catalog", "claim ops.enqueue may call the dispatch-only kfuncs", "I1.dispatch_only.context")
def _(): return dict(catalog=cat_mut(c_wrong_context))


@mutant("S1", "source", "remove KF_SLEEPABLE from scx_bpf_create_dsq's BTF registration", {("scx_bpf_create_dsq", "I1")})
def _(): return dict(src=src_copy("S1", s_sleepable(EXT_C)))


@mutant("S2", "source", "register scx_bpf_kick_cpu in the dispatch set instead of `any`", {(KICK, "I1")})
def _(): return dict(src=src_copy("S2", s_move_set(EXT_C)))


@mutant("I1", "IR", "kick_cpu: skip the ops_cpu_valid() range check (always take the success edge)", {(KICK, "I3")})
def _(): return dict(build=ir_build("I1", ir_bypass_guard(KICK_HELPER, br_dbg[KICK_HELPER], 1)))


@mutant("I2", "IR", "kick_cpu: invert the polarity of the range check", {(KICK, "I3")})
def _(): return dict(build=ir_build("I2", ir_invert_guard(KICK_HELPER, br_dbg[KICK_HELPER])))


@mutant("I3", "IR", "kick_cpu: make one kick-mask `lock btsq` non-atomic", {(KICK, "I1")})
def _(): return dict(build=ir_build("I3", ir_kick_nonatomic()[0]))


@mutant("I4", "IR", "cpuperf_set: skip the ops_cpu_valid() range check", {(CPUPERF, "I3")})
def _(): return dict(build=ir_build("I4", ir_bypass_guard(CPUPERF, br_dbg[CPUPERF], 1)))


@mutant("I5", "IR", "test_and_clear_cpu_idle: skip the ops_cpu_valid() range check", {(IDLE, "I3")})
def _(): return dict(build=ir_build("I5", ir_bypass_guard(IDLE, br_dbg[IDLE], 1)))


@mutant("I6", "IR", "locked_rq: skip the `scx_locked_rq() == NULL` check (never raise the error)", {(LOCKED, "I1")})
def _(): return dict(build=ir_build("I6", ir_bypass_guard(LOCKED, br_dbg[LOCKED], 2)))


@mutant("I7", "IR", "locked_rq: invert the check (error when a rq IS locked)", {(LOCKED, "I1")})
def _(): return dict(build=ir_build("I7", ir_invert_guard(LOCKED, br_dbg[LOCKED])))


def range_check_dbg(fn):
    """!dbg id of the `%or.cond.i.i` range-check branch of ops_cpu_valid() inlined in fn."""
    a, b = function_body(IR_TEXT, fn)
    ids = re.findall(r"  br i1 %or\.cond\.i\.i, label %land\.rhs\.i\.i, label %ops_cpu_valid\.exit, !dbg !(\d+)",
                     IR_TEXT[a:b])
    if len(ids) != 1:
        raise ValueError(f"{fn}: {len(ids)} range-check branches")
    return ids[0]


def locked_dbg():
    a, b = function_body(IR_TEXT, LOCKED)
    m = re.search(r"  br i1 %tobool6\.not, label %if\.then7, label %do\.body\.i, !dbg !(\d+)", IR_TEXT[a:b])
    return m.group(1)


br_dbg = {KICK_HELPER: range_check_dbg(KICK_HELPER), CPUPERF: range_check_dbg(CPUPERF), IDLE: range_check_dbg(IDLE),
          LOCKED: locked_dbg()}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    run_prov = provenance.collect(BUILD, SRC, MERGED, repo=REPO)
    base, err = pairs()
    assert base is not None, err
    rule_pairs = {}
    for inv in CATALOG["invariants"]:
        for r in inv["rules"]:
            at = r.get("applies_to", [])
            rule_pairs[r["id"]] = {(k, inv["id"]) for k in (at.get("kfuncs", []) if isinstance(at, dict) else at)}
    rows = []
    for mid, layer, desc, build, expect in MUTANTS:
        kw = build()
        if isinstance(expect, str):  # every baseline pair the rule applies to
            expect = rule_pairs.get(expect, set())
        targeted = bool(expect)
        expect = set(expect) & set(base)  # a pair absent from the baseline cannot drop
        prov = None
        if "build" in kw or "src" in kw:
            got_strict, why = pairs(**kw)
            prov = f"{len(got_strict) if got_strict is not None else 0} pairs" + (f" ({why})" if why else "")
            bypass(True)
        try:
            got, why = pairs(**kw)
        finally:
            bypass(False)
        got = got or {}
        dropped, added = set(base) - set(got), set(got) - set(base)
        changed = {k for k in set(base) & set(got) if base[k] != got[k]}
        if targeted and not expect:
            verdict = "n/a"  # its target pair is not in this baseline (e.g. #104 not merged)
        elif expect:
            verdict = "caught" if expect <= dropped and not added else "MISSED"
        else:
            verdict = "unchanged" if not dropped and not added and not changed else "CHANGED"
        rows.append(dict(id=mid, layer=layer, mutation=desc, expected_drop=sorted(expect), dropped=sorted(dropped),
                         added=sorted(added), class_changed=sorted(changed), admitted=len(got),
                         strict_provenance=prov, verdict=verdict, error=why))
        print(f"{mid:3} {verdict:9} admitted={len(got):2} dropped={sorted(dropped)} added={sorted(added)} {why}",
              flush=True)
    (OUT / "mutation-results.json").write_text(json.dumps(dict(provenance=run_prov, baseline=sorted(base), rows=rows), indent=1))


if __name__ == "__main__":
    main()
