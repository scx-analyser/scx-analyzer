#!/usr/bin/env python3
"""Why the family classifier does not decide a ground-truth `holds` pair.

Runs checker.family.evaluate_families (#108) on the pinned inputs and, for each of the 80
(kfunc, family) pairs the ground truth marks `holds`, records whether it was admitted and, if not,
what stopped it. The blocker is read from the classifier's own state at the `return None` that
ended the evaluation (its applicable rules, rule gaps and call-graph audit), not from line numbers.
An admitted pair that the ground truth does not mark `holds` would be reported as wrong.

  python3 validation/evaluation/coverage.py IR_BUILD_DIR SOURCE_DIR [OUT.json] [--merged PR=SHA ...]

SOURCE_DIR must be a pinned v7.1 tree: checker.family also verifies kernel/bpf/verifier.c, btf.c and
include/linux/btf.h, and BUILD_DIR's .config. `--merged` names PR heads merged into a local checkout
for a candidate run (each must be an ancestor of HEAD); none is needed on main. See provenance.py. The JSON also records the repository HEAD and sha256
digests of the call graph, catalog, ground truth, IR files and pinned sources.

IR_BUILD_DIR is the output of extractor/build_kernel_ir.sh; SOURCE_DIR holds the pinned
kernel/sched/ext.c, ext_idle.c and ext_internal.h. Prints a Markdown table.
"""
import collections
import csv
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import provenance  # noqa: E402

from checker import family  # noqa: E402
from checker.execute import merge_catalogs  # noqa: E402
from checker.runner import load_data  # noqa: E402

BLOCKERS = {
    "protection": "a protection rule applies: lock/ownership obligations on written fields are not "
                  "checked at family level (the soundness gate rejects the pair)",
    "predicate": "a runtime entry-state predicate the static context model cannot express "
                 "(kf_tasks, in_select_cpu, locked rq, dump CPU)",
    "indirect": "indirect calls (ops callbacks) on the call path",
    "unproved_effects": "writes, locks or lock assertions on the call path with no per-kfunc IR proof",
    "draft": "an applicable rule is still `draft` in the catalog",
    "no_i3_proof": "no IR proof for this argument check (dsq_id, enq_flags, affinity, prev_cpu)",
    "no_checker": "no family-level checker for this invariant (I2)",
}


def blocker(family_id: str, state: dict) -> str:
    rules = state.get("rules") or []
    if family_id == "I1":
        if "audit" not in state and "rule_gaps" not in state:
            # Stopped at the rule gate. A source-verified protection rule is the deeper blocker; a pair
            # held back only by draft rules would move once those rules are verified.
            if any(r["status"] == "source_verified" and r.get("role") == "protection" for r in rules):
                return "protection"
            if any(r["status"] != "source_verified" for r in rules):
                return "draft"
            return "protection"
        if state.get("rule_gaps"):
            return "predicate"
        audit = state.get("audit") or {}
        if audit.get("indirects") or audit.get("missing_events"):
            return "indirect"
        return "unproved_effects"
    if any(r["status"] != "source_verified" for r in rules):
        return "draft"
    return "no_i3_proof"


def trace(graph, catalog, build, source):
    """(kfunc, family) -> ("admitted", None) or ("blocked", classifier state at the final return)."""
    out = {}
    originals = {"I1": family._evaluate_i1_root, "I3": family._evaluate_i3_root}
    for fam, fn in originals.items():
        def wrapped(root, *a, _fn=fn, _fam=fam, **k):
            state = {}

            def tracer(frame, event, arg):
                if frame.f_code is not _fn.__code__:
                    return None
                if event == "return":
                    loc = frame.f_locals
                    state.clear()
                    state["rules"] = [{"id": r["id"], "status": r["status"], "role": r.get("role")}
                                      for r in loc.get("rules") or []]
                    if "rule_gaps" in loc:
                        state["rule_gaps"] = list(loc["rule_gaps"])
                    if "audit" in loc:
                        state["audit"] = {key: len(v) if hasattr(v, "__len__") else v
                                          for key, v in loc["audit"].items()}
                return tracer

            old = sys.gettrace()
            sys.settrace(tracer)
            try:
                result = _fn(root, *a, **k)
            finally:
                sys.settrace(old)
            out[(root, _fam)] = ("admitted", None) if result is not None else ("blocked", dict(state))
            return result
        setattr(family, fn.__name__, wrapped)
    try:
        admitted, _ = family.evaluate_families(graph, catalog, source_dir=source, build_dir=build, proofs={})
    finally:
        for fn in originals.values():
            setattr(family, fn.__name__, fn)
    return out, {(r["kfunc"], r["invariant"]) for r in admitted}


def main(argv):
    argv, merged = provenance.split_merged(argv)
    build, source = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    graph = load_data(REPO / "extractor/out/v7.1.callgraph.json")
    catalog = merge_catalogs([load_data(REPO / f"catalog/invariants/I{i}.yaml") for i in (1, 2, 3)])
    prov = provenance.collect(build, source, merged) if len(argv) > 3 else None
    traced, admitted = trace(graph, catalog, build, source)

    truth = {}
    for row in csv.DictReader(open(REPO / "catalog/ground_truth.csv", encoding="utf-8")):
        if row["level"] == "family":
            truth[(row["kfunc"], row["invariant"])] = row["verdict"]
    holds = sorted(p for p, v in truth.items() if v == "holds")

    rows = []
    for kfunc, fam in holds:
        status, state = traced.get((kfunc, fam), ("blocked", None))
        if (kfunc, fam) in admitted:
            rows.append({"kfunc": kfunc, "family": fam, "status": "automated", "blocker": None})
        else:
            key = "no_checker" if state is None else blocker(fam, state)
            rows.append({"kfunc": kfunc, "family": fam, "status": "not covered", "blocker": key,
                         "state": state})
    wrong = sorted(p for p in admitted if truth.get(p) != "holds")

    by_family = collections.defaultdict(collections.Counter)
    for r in rows:
        by_family[r["family"]][r["status"]] += 1
    print("| Family | `holds` pairs | Automated | Wrong | Not covered |")
    print("|---|---|---|---|---|")
    for fam in sorted(by_family):
        c = by_family[fam]
        w = sum(1 for p in wrong if p[1] == fam)
        print(f"| {fam} | {sum(c.values())} | {c['automated']} | {w} | {c['not covered']} |")
    total = collections.Counter(r["status"] for r in rows)
    print(f"| **All** | **{len(rows)}** | **{total['automated']}** | **{len(wrong)}** | **{total['not covered']}** |")

    print("\n| Family | Blocker | Pairs | kfuncs |")
    print("|---|---|---|---|")
    groups = collections.defaultdict(list)
    for r in rows:
        if r["blocker"]:
            groups[(r["family"], r["blocker"])].append(r["kfunc"])
    for (fam, key), kfuncs in sorted(groups.items(), key=lambda kv: (kv[0][0], -len(kv[1]))):
        names = ", ".join(f"`{k}`" for k in kfuncs)
        print(f"| {fam} | {BLOCKERS[key]} | {len(kfuncs)} | {names} |")
    if wrong:
        print("\nAdmitted but not `holds` in the ground truth:", wrong)

    if len(argv) > 3:
        Path(argv[3]).write_text(json.dumps({"provenance": prov, "admitted": sorted(admitted), "wrong": wrong, "pairs": rows},
                                            indent=1) + "\n", encoding="utf-8")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
