#!/usr/bin/env python3
"""D6 + D7: run the checker on every kfunc, then score it against tests and the manual ground truth.

Inputs (all optional except the ground truth):
  findings      checker.execute report or findings envelope; default: the artifact-backed execution of main
                b684a3b in scoring/inputs/, --run produces a fresh report from the call graph. Family results are
                admitted only when --source-dir and --build-dir let checker.family recompute them; every other
                finding is a scoped diagnostic
  ground truth  catalog/ground_truth.csv (A7), family rows = one per (kfunc, invariant)
  outcomes      D2 harness outcomes; default: the main run's, in scoring/inputs/

Output: docs/report/04-results.md (scores, per kfunc x invariant table, mismatches for C7).
"""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
HANDOFF = REPO / "validation/scoring/inputs/family-execution-b684a3b.json"
# harness outcome -> findings `enforcement` values that explain it (validation/README.md).
# A failed lockdep_assert_held() is a plain WARN, so `warn` also matches a `lockdep` site.
OUTCOME_MECH = {"verifier_reject": {"verifier", "kfunc_set"}, "runtime_error": {"scx_error"},
                "lockdep": {"lockdep"}, "warn": {"warn", "lockdep"}}
NOT_MECH = {"none", "unknown"}
# listed by the catalog but count as nothing: a WARN lets the access proceed, lockdep needs CONFIG_LOCKDEP
DETECT_ONLY = {"warn", "lockdep"}
VERDICTS = ("holds", "violated", "unknown", "not_applicable")


def run_checker(callgraph: Path, catalog_dir: Path, report: Path, *,
                source_dir: Path | None = None, build_dir: Path | None = None) -> Path:
    """Run C's execution (checker.execute) on every catalog family; return its report.

    Without verified pinned kernel sources and LLVM IR build artifacts it produces scoped diagnostics only.
    """
    if (source_dir is None) != (build_dir is None):
        sys.exit("results: --source-dir and --build-dir must be provided together")
    report.parent.mkdir(parents=True, exist_ok=True)
    report.unlink(missing_ok=True)  # execute never overwrites its output
    cats = [a for p in sorted(catalog_dir.glob("I*.yaml")) for a in ("--catalog", str(p))]
    artifact_args = (
        ["--idle-build", str(build_dir), "--idle-source", str(source_dir), "--source-dir", str(source_dir)]
        if source_dir is not None and build_dir is not None else []
    )
    r = subprocess.run([sys.executable, "-m", "checker.execute", "--callgraph", str(callgraph), *cats,
                        *artifact_args, "--output", str(report)], cwd=REPO)
    if r.returncode not in (0, 3):  # 3: completed with unresolved scopes, the normal case
        sys.exit(f"results: checker.execute failed ({r.returncode})")
    return report


def rel_path(p: Path) -> str:
    return str(p.resolve().relative_to(REPO)) if p.resolve().is_relative_to(REPO) else str(p)


def load_findings(path: Path, *, callgraph: Path | None = None,
                  catalog_dir: Path | None = None,
                  source_dir: Path | None = None,
                  build_dir: Path | None = None) -> tuple[dict, dict, object]:
    """Family results, scoped diagnostics and scope accounting of a checker.execute report or a bare envelope.

    A finding for one access, rule or context does not discharge the rest of its family, and a report's own
    claims (`family_verdicts_claimed`, `accounting`, or public hashes) cannot prove semantic validity. Family
    results are admitted ONLY when verified pinned kernel sources and LLVM IR build artifacts are supplied and
    checker.family.verify_family_results() deterministically recomputes and matches the report; otherwise
    family admission fails closed ({}). Scoped findings always remain scoped.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    env = data.get("scoped_findings", data)
    from checker.runner import load_data, validate
    validate("findings", env)
    scoped = merge(env["findings"])
    accounting = data.get("accounting") if env is not data else None
    family = {}
    if (
        isinstance(data, dict)
        and "family_results" in data
        and "family_findings" in data
        and source_dir is not None
        and build_dir is not None
    ):
        cg_path = callgraph or (REPO / "extractor/out/v7.1.callgraph.json")
        cat_dir = catalog_dir or (REPO / "catalog/invariants")
        cat_files = sorted(cat_dir.glob("I*.yaml"))
        if cg_path.is_file() and cat_files:
            from checker.execute import merge_catalogs
            from checker.family import verify_family_results
            cg = load_data(cg_path)
            catalog = merge_catalogs([load_data(p) for p in cat_files])
            verified = verify_family_results(
                data, cg, catalog, source_dir=source_dir, build_dir=build_dir,
            )
            family = merge(verified)
    return family, scoped, accounting


def merge_class(classes: set) -> str:
    """Same rule as the ground-truth family rows: static if any is static, runtime if any is runtime."""
    if "unknown" in classes:
        return "unknown"
    parts = {c for x in classes for c in x.split("+")} & {"static", "runtime"}
    return "+".join(c for c in ("static", "runtime") if c in parts) or "none"


def merge(findings: list[dict]) -> dict:
    """One tool result per (kfunc, invariant): the most conservative verdict, the union of mechanisms."""
    by = defaultdict(list)
    for f in findings:
        by[f["kfunc"], f["invariant"]].append(f)
    out = {}
    for key, fs in by.items():
        vs = {f["verdict"] for f in fs}
        out[key] = {"verdict": next(v for v in ("violated", "unknown", "holds", "not_applicable") if v in vs),
                    "mechanisms": set().union(*(f["enforcement"] for f in fs)) - NOT_MECH,
                    "static_or_runtime": merge_class({f.get("static_or_runtime", "unknown") for f in fs}),
                    "explanation": " / ".join(f["explanation"] for f in fs if f.get("explanation"))}
    return out


def load_truth(path: Path) -> dict:
    if not path.exists():
        sys.exit(f"results: no ground truth at {path} (A7, #72, must be merged first)")
    rows = {}
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            if r["level"] == "family":
                rows[r["kfunc"], r["invariant"]] = {
                    "verdict": r["verdict"], "static_or_runtime": r["expected"],
                    "mechanisms": set(filter(None, r["mechanisms"].split("|"))) - NOT_MECH,
                    "notes": r["notes"]}
    return rows


def load_outcomes(path: Path | None) -> list[dict]:
    if not path or not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100 * n / d:.0f}%)" if d else "0/0 (-)"


def score(tool: dict, truth: dict, tests: list[dict]) -> dict:
    """Verdicts and enforcement are scored separately: Epic C classifies enforcement but reports
    `verdict: unknown`, so mechanisms and class are compared wherever the tool gives a class."""
    s = {"confusion": Counter(), "mismatches": [], "tests": [], "open": [],
         "unmatched": sorted(set(tool) - set(truth))}
    holds = [k for k, g in truth.items() if g["verdict"] == "holds"]
    scored = [k for k in holds if k in tool and tool[k]["static_or_runtime"] != "unknown"]
    s["covered"] = (len(scored), len(holds))
    tp = fp = fn = detect = 0
    for k, g in sorted(truth.items()):
        t = tool.get(k)
        tv = t["verdict"] if t else "unknown"
        s["confusion"][g["verdict"], tv] += 1
        if tv == "unknown":
            continue
        if g["verdict"] == "unknown":  # an open question in the ground truth, not a negative label
            s["open"].append((k, t))
        elif tv != g["verdict"]:
            s["mismatches"].append((k, g, t, "verdict"))
    for k in scored:
        g, t = truth[k], tool[k]
        tm, gm = t["mechanisms"] - DETECT_ONLY, g["mechanisms"] - DETECT_ONLY
        tp, fp, fn = tp + len(tm & gm), fp + len(tm - gm), fn + len(gm - tm)
        detect += bool(t["mechanisms"] & DETECT_ONLY)
        if tm != gm or t["static_or_runtime"] != g["static_or_runtime"]:
            s["mismatches"].append((k, g, t, "enforcement"))
    decided = Counter({gt: n for gt, n in s["confusion"].items() if "unknown" not in gt})
    s["agree"] = (sum(n for (g, t), n in decided.items() if g == t), sum(decided.values()))
    s["mech"] = (tp, fp, fn)
    s["sor"] = (sum(tool[k]["static_or_runtime"] == truth[k]["static_or_runtime"] for k in scored), len(scored))
    s["detect"] = (detect, len(scored))
    for r in tests:
        g = truth.get((r["kfunc"], r["invariant"]))
        t = tool.get((r["kfunc"], r["invariant"]))
        want = OUTCOME_MECH.get(r["expect"])
        row = {**r, "gt": "-", "tool": "-"}
        if want:  # a fail test: the mechanism it triggers should be in the ground truth and the tool's set
            row["gt"] = "n/a" if not g or g["verdict"] == "not_applicable" else \
                ("yes" if want & g["mechanisms"] else "no")
            row["tool"] = "yes" if t and want & t["mechanisms"] else "no"
        s["tests"].append(row)
    return s


def fmt_mech(m: set) -> str:
    return ", ".join(sorted(m)) or "-"


def render(tool: dict, scoped: dict, truth: dict, tests: list[dict], s: dict, inputs: dict) -> str:
    tp, fp, fn = s["mech"]
    fails = [r for r in s["tests"] if r["expect"] in OUTCOME_MECH]
    L = ["# Results: every kfunc x invariant (D6) and scoring (D7)", "",
         "Generated by `validation/scoring/results.py`; do not edit by hand.", "",
         "Inputs: " + ", ".join(f"{k} `{v}`" for k, v in inputs.items()) + ".", "",
         "## Scores", "",
         "| Measure | Value |", "|---|---|",
         f"| Family results | {len(tool)} (kfunc, invariant) pairs, {len(s['unmatched'])} not in the ground truth |",
         f"| Scoped diagnostics, not family results | {len(scoped)} pairs, "
         f"{sum(t['static_or_runtime'] != 'unknown' for t in scoped.values())} with a class |",
         f"| Coverage: ground-truth `holds` pairs the tool classifies (class not `unknown`) | {pct(*s['covered'])} |",
         f"| Verdict agreement where both decided (neither `unknown`) | {pct(*s['agree'])} |",
         f"| Pairs the tool decided where the ground truth is open (`unknown`) | {len(s['open'])} |",
         f"| Mechanism precision, covered pairs (warn/lockdep excluded) | {pct(tp, tp + fp)} |",
         f"| Mechanism recall, covered pairs (warn/lockdep excluded) | {pct(tp, tp + fn)} |",
         f"| Covered pairs where the tool also lists warn/lockdep (detection only) | {pct(*s['detect'])} |",
         f"| static/runtime class agreement | {pct(*s['sor'])} |",
         f"| Tests matching their expectation | {pct(sum(1 for r in s['tests'] if r['pass']), len(s['tests']))} |",
         f"| Fail tests whose mechanism the ground truth lists | {pct(sum(r['gt'] == 'yes' for r in fails), sum(r['gt'] != 'n/a' for r in fails))} |",
         f"| Fail tests whose mechanism the tool reports | {pct(sum(r['tool'] == 'yes' for r in fails), len(fails))} |",
         "",
         "Verdict confusion (rows: ground truth, columns: tool):", "",
         "| truth \\ tool | " + " | ".join(VERDICTS) + " |", "|---" * (len(VERDICTS) + 1) + "|"]
    for g in VERDICTS:
        L.append(f"| {g} | " + " | ".join(str(s["confusion"][g, t]) for t in VERDICTS) + " |")
    L += ["", "## Per kfunc x invariant", "",
          "Tool and ground-truth columns: verdict, static/runtime class, mechanisms. "
          "Tests: harness outcome per test, with `!` when it did not match the expectation.", "",
          "| kfunc | inv | tool | ground truth | tests | explanation |", "|---|---|---|---|---|---|"]
    by_pair = defaultdict(list)
    for r in s["tests"]:
        by_pair[r["kfunc"], r["invariant"]].append(r)
    for k, g in sorted(truth.items()):
        t = tool.get(k)
        sc = scoped.get(k)
        tcell = f"{t['verdict']}, {t['static_or_runtime']}, {fmt_mech(t['mechanisms'])}" if t else \
            f"scoped only: {sc['verdict']}, {sc['static_or_runtime']}, {fmt_mech(sc['mechanisms'])}" if sc else "no finding"
        t = t or sc
        gcell = f"{g['verdict']}, {g['static_or_runtime']}, {fmt_mech(g['mechanisms'])}"
        tests_cell = "<br>".join(f"{Path(r['test']).name.removesuffix('.bpf.c')}: {r['outcome']}{'' if r['pass'] else '!'}"
                                 for r in by_pair[k]) or "-"
        expl = (t["explanation"] if t and t["explanation"] else g["notes"]).replace("|", "\\|")
        L.append(f"| `{k[0]}` | {k[1]} | {tcell} | {gcell} | {tests_cell} | {expl} |")
    L += ["", "## Tests", "",
          "| test | kfunc | inv | expect | outcome | pass | in ground truth | in tool |", "|---|---|---|---|---|---|---|---|"]
    for r in s["tests"]:
        L.append(f"| {Path(r['test']).name} | `{r['kfunc']}` | {r['invariant']} | {r['expect']} | "
                 f"{r['outcome']} | {'yes' if r['pass'] else 'no'} | {r['gt']} | {r['tool']} |")
    unmatched = s["unmatched"] + sorted(set(scoped) - set(truth))
    L += ["", "## Mismatches for C7", ""]
    if not s["mismatches"] and not unmatched and not any(r["tool"] == "no" for r in fails):
        L.append("None.")
    for (kf, inv), g, t, what in s["mismatches"]:
        L.append(f"- `{kf}` {inv} ({what}): tool {t['verdict']}, {t['static_or_runtime']} "
                 f"[{fmt_mech(t['mechanisms'])}], ground truth {g['verdict']}, {g['static_or_runtime']} "
                 f"[{fmt_mech(g['mechanisms'])}]")
    for kf, inv in unmatched:
        L.append(f"- `{kf}` {inv}: tool finding for a pair the ground truth does not have")
    for r in fails:
        if r["tool"] == "no":
            L.append(f"- `{r['kfunc']}` {r['invariant']}: test {Path(r['test']).name} triggers "
                     f"{r['outcome'] or r['expect']}, the tool reports no such mechanism")
    if s["open"]:
        L += ["", "## Tool decided, ground truth open (for A)", ""]
    for (kf, inv), t in s["open"]:
        L.append(f"- `{kf}` {inv}: tool {t['verdict']}, {t['static_or_runtime']} [{fmt_mech(t['mechanisms'])}]")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", action="store_true", help="run checker.execute first and score its findings; needs --source-dir and --build-dir")
    ap.add_argument("--callgraph", type=Path, default=REPO / "extractor/out/v7.1.callgraph.json")
    ap.add_argument("--catalog-dir", type=Path, default=REPO / "catalog/invariants")
    ap.add_argument("--findings", type=Path, help="default: scoring/inputs/family-execution-b684a3b.json, or with --run validation/results/execution.json")
    ap.add_argument("--source-dir", type=Path, default=None,
                    help="pinned v7.1 Linux source tree for deterministic family-result recomputation")
    ap.add_argument("--build-dir", type=Path, default=None,
                    help="pinned v7.1 LLVM IR build directory (.config, ir-manifest.txt, build_policy.ll)")
    ap.add_argument("--ground-truth", type=Path, default=REPO / "catalog/ground_truth.csv")
    ap.add_argument("--outcomes", type=Path, default=REPO / "validation/scoring/inputs/outcomes.jsonl",
                    help="harness outcomes; default: those of the main run kept in scoring/inputs/")
    ap.add_argument("-o", "--out", type=Path, default=REPO / "docs/report/04-results.md")
    a = ap.parse_args(argv)
    if (a.source_dir is None) != (a.build_dir is None):
        sys.exit("results: --source-dir and --build-dir must be provided together")
    if a.run and a.source_dir is None:
        # Without the artifacts checker.execute produces no family results, so the report would read 0/80.
        sys.exit("results: --run needs --source-dir and --build-dir (validation/README.md)")
    if a.run:
        a.findings = run_checker(
            a.callgraph, a.catalog_dir, a.findings or REPO / "validation/results/execution.json",
            source_dir=a.source_dir, build_dir=a.build_dir,
        )
    a.findings = a.findings or HANDOFF
    tool, scoped, accounting = load_findings(
        a.findings, callgraph=a.callgraph, catalog_dir=a.catalog_dir,
        source_dir=a.source_dir, build_dir=a.build_dir,
    )
    claimed = json.loads(a.findings.read_text(encoding="utf-8")).get("family_results")
    if claimed and not tool:
        # Writing 0/80 over a report whose family results were simply not checked would hide them.
        sys.exit(f"results: {rel_path(a.findings)} has {len(claimed)} family results and none were admitted; pass "
                 "--source-dir/--build-dir with the pinned v7.1 sources and IR (validation/README.md), "
                 "or a scoped-only --findings")
    truth = load_truth(a.ground_truth)
    tests = load_outcomes(a.outcomes)
    s = score(tool, truth, tests)
    rel = rel_path
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()[:12]
    scope_prefix = "recomputed family results + scoped diagnostics, " if tool else "scoped diagnostics only, "
    inputs = {"findings": f"{rel(a.findings)} (sha256 {sha(a.findings)})",
              "ground truth": f"{rel(a.ground_truth)} (sha256 {sha(a.ground_truth)})",
              "scope": scope_prefix + (f"accounting {json.dumps(accounting, sort_keys=True)}"
                                       if accounting is not None else "bare envelope, no accounting"),
              "outcomes": rel(a.outcomes) if tests else "none"}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(render(tool, scoped, truth, tests, s, inputs))
    print(f"wrote {rel(a.out)}: {len(tool)} family / {len(scoped)} scoped tool pairs, {len(truth)} ground-truth pairs, {len(tests)} tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
