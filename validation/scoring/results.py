#!/usr/bin/env python3
"""D6 + D7: run the checker on every kfunc, then score it against tests and the manual ground truth.

Inputs (all optional except the ground truth):
  findings      checker output (contracts/findings.schema.json); --run produces it from the call graph
  ground truth  catalog/ground_truth.csv (A7), family rows = one per (kfunc, invariant)
  outcomes      validation/results/outcomes.jsonl (D2 harness)

Output: docs/report/04-results.md (scores, per kfunc x invariant table, mismatches for C7).
"""
import argparse
import csv
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FAMILIES = ("I1", "I2", "I3")
# harness outcome -> findings `enforcement` values that explain it (validation/README.md)
OUTCOME_MECH = {"verifier_reject": {"verifier", "kfunc_set"}, "runtime_error": {"scx_error"},
                "lockdep": {"lockdep"}, "warn": {"warn"}}
NOT_MECH = {"none", "unknown"}
VERDICTS = ("holds", "violated", "unknown", "not_applicable")


def run_checker(callgraph: Path, catalog_dir: Path, out: Path) -> None:
    """Merge the per-invariant catalog files into one envelope (the runner takes one file) and run C."""
    import yaml
    parts = [yaml.safe_load(p.read_text()) for p in sorted(catalog_dir.glob("I*.yaml"))]
    env = {k: parts[0][k] for k in ("kernel_version", "kernel_commit")}
    env["invariants"] = [i for p in parts for i in p["invariants"]]
    out.parent.mkdir(parents=True, exist_ok=True)
    cat = out.with_name("catalog.merged.json")
    cat.write_text(json.dumps(env))
    subprocess.run([sys.executable, "-m", "checker", "check", "--callgraph", str(callgraph),
                    "--catalog", str(cat), "-o", str(out)], cwd=REPO, check=True)


def merge(findings: list[dict]) -> dict:
    """One tool result per (kfunc, invariant): the most conservative verdict, the union of mechanisms."""
    by = defaultdict(list)
    for f in findings:
        by[f["kfunc"], f["invariant"]].append(f)
    out = {}
    for key, fs in by.items():
        vs = {f["verdict"] for f in fs}
        verdict = next(v for v in ("violated", "unknown", "holds", "not_applicable") if v in vs)
        sor = {f.get("static_or_runtime", "unknown") for f in fs}
        out[key] = {"verdict": verdict,
                    "mechanisms": set().union(*(f["enforcement"] for f in fs)) - NOT_MECH,
                    "static_or_runtime": sor.pop() if len(sor) == 1 else "unknown",
                    "explanation": " / ".join(f["explanation"] for f in fs if f.get("explanation"))}
    return out


def load_truth(path: Path) -> dict:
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
    s = {"pairs": len(truth), "confusion": Counter(), "mismatches": [], "tests": []}
    applicable = [k for k, g in truth.items() if g["verdict"] != "not_applicable"]
    s["applicable"] = len(applicable)
    s["covered"] = sum(1 for k in applicable if tool.get(k, {}).get("verdict", "unknown") != "unknown")
    tp = fp = fn = sor_ok = sor_n = 0
    for k, g in sorted(truth.items()):
        t = tool.get(k)
        tv = t["verdict"] if t else "unknown"
        s["confusion"][g["verdict"], tv] += 1
        if not t or tv == "unknown":
            continue
        if g["verdict"] == "holds" and tv == "holds":
            tp += len(t["mechanisms"] & g["mechanisms"])
            fp += len(t["mechanisms"] - g["mechanisms"])
            fn += len(g["mechanisms"] - t["mechanisms"])
            sor_n += 1
            sor_ok += t["static_or_runtime"] == g["static_or_runtime"]
        if tv != g["verdict"] or (tv == "holds" and t["mechanisms"] != g["mechanisms"]):
            s["mismatches"].append((k, g, t))
    decided = [(g, t) for (g, t), n in s["confusion"].items() for _ in range(n) if t != "unknown"]
    s["agree"] = (sum(g == t for g, t in decided), len(decided))
    s["mech"] = (tp, fp, fn)
    s["sor"] = (sor_ok, sor_n)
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


def render(tool: dict, truth: dict, tests: list[dict], s: dict, inputs: dict) -> str:
    tp, fp, fn = s["mech"]
    fails = [r for r in s["tests"] if r["expect"] in OUTCOME_MECH]
    L = ["# Results: every kfunc x invariant (D6) and scoring (D7)", "",
         "Generated by `validation/scoring/results.py`; do not edit by hand.", "",
         "Inputs: " + ", ".join(f"{k} `{v}`" for k, v in inputs.items()) + ".", "",
         "## Scores", "",
         "| Measure | Value |", "|---|---|",
         f"| Tool findings | {sum(1 for _ in tool)} (kfunc, invariant) pairs |",
         f"| Coverage: applicable pairs with a tool verdict other than `unknown` | {pct(s['covered'], s['applicable'])} |",
         f"| Verdict agreement where the tool decided (not `unknown`) | {pct(*s['agree'])} |",
         f"| Mechanism precision (pairs both say `holds`) | {pct(tp, tp + fp)} |",
         f"| Mechanism recall (pairs both say `holds`) | {pct(tp, tp + fn)} |",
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
        tcell = f"{t['verdict']}, {t['static_or_runtime']}, {fmt_mech(t['mechanisms'])}" if t else "no finding"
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
    L += ["", "## Mismatches for C7", ""]
    if not s["mismatches"] and not any(r["tool"] == "no" for r in fails):
        L.append("None.")
    for (kf, inv), g, t in s["mismatches"]:
        L.append(f"- `{kf}` {inv}: tool {t['verdict']} [{fmt_mech(t['mechanisms'])}], "
                 f"ground truth {g['verdict']} [{fmt_mech(g['mechanisms'])}]")
    for r in fails:
        if r["tool"] == "no":
            L.append(f"- `{r['kfunc']}` {r['invariant']}: test {Path(r['test']).name} triggers "
                     f"{r['outcome'] or r['expect']}, the tool reports no such mechanism")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", action="store_true", help="run the checker first and write --findings")
    ap.add_argument("--callgraph", type=Path, default=REPO / "extractor/out/v7.1.callgraph.json")
    ap.add_argument("--catalog-dir", type=Path, default=REPO / "catalog/invariants")
    ap.add_argument("--findings", type=Path, default=REPO / "validation/results/findings.json")
    ap.add_argument("--ground-truth", type=Path, default=REPO / "catalog/ground_truth.csv")
    ap.add_argument("--outcomes", type=Path, default=REPO / "validation/results/outcomes.jsonl")
    ap.add_argument("-o", "--out", type=Path, default=REPO / "docs/report/04-results.md")
    a = ap.parse_args(argv)
    if a.run:
        run_checker(a.callgraph, a.catalog_dir, a.findings)
    tool = merge(json.loads(a.findings.read_text())["findings"])
    truth = load_truth(a.ground_truth)
    tests = load_outcomes(a.outcomes)
    s = score(tool, truth, tests)
    rel = lambda p: str(p.resolve().relative_to(REPO)) if p.resolve().is_relative_to(REPO) else str(p)
    inputs = {"findings": rel(a.findings), "ground truth": rel(a.ground_truth),
              "outcomes": rel(a.outcomes) if tests else "none"}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(render(tool, truth, tests, s, inputs))
    print(f"wrote {rel(a.out)}: {len(tool)} tool pairs, {len(truth)} ground-truth pairs, {len(tests)} tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
