#!/usr/bin/env python3
"""Generate catalog/ground_truth.csv from the invariant catalogs (A7).

Inputs:
  * catalog/kfuncs.csv                 kfunc inventory (A1)
  * catalog/invariants/I1..I3.yaml     invariant catalogs (A3-A5)
  * catalog/ground_truth_manual.csv    hand-written rows and notes (see ground_truth.md)

Usage (from the repo root):
  python catalog/scripts/ground_truth.py            # writes catalog/ground_truth.csv
  python catalog/scripts/ground_truth.py --out -    # prints to stdout

Needs PyYAML.
"""
import argparse
import csv
import io
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FAMILIES = ["I1", "I2", "I3"]
COLUMNS = ["level", "kfunc", "invariant", "rule_id", "rule_status", "verdict", "expected",
           "mechanisms", "evidence", "notes"]
MECHANISMS = ["kfunc_set", "verifier", "kf_mask", "lock", "lockdep", "scx_error", "warn",
              "guard", "atomic", "none", "unknown"]
MANUAL_KINDS = {"gap", "deferred", "note", "unfold"}


def load_kfuncs(path):
    kfuncs = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            kfuncs.setdefault(row["name"], []).append(row)
    return kfuncs


def load_rules(catalog_dir):
    rules = {f: [] for f in FAMILIES}
    for f in FAMILIES:
        data = yaml.safe_load((Path(catalog_dir) / f"{f}.yaml").read_text(encoding="utf-8"))
        for family in data["invariants"]:
            rules.setdefault(family["id"], []).extend(family["rules"])
    return rules


def load_manual(path):
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for i, row in enumerate(rows, start=2):
        if row["kind"] not in MANUAL_KINDS:
            raise ValueError(f"{path}:{i}: unknown kind {row['kind']!r}")
    return rows


def ref(site):
    if "line" not in site:
        return site["file"]
    out = f"{site['file']}:{site['line']}"
    if site.get("end_line") and site["end_line"] != site["line"]:
        out += f"-{site['end_line']}"
    return out


def rule_sets(rule):
    req = rule.get("requires", {})
    ctxs = req.get("contexts_any_of") or ([req["contexts"]] if "contexts" in req else [])
    return {s for c in ctxs for s in c.get("kfunc_sets", [])}


def mech_str(mechs):
    return "|".join(m for m in MECHANISMS if m in mechs)


def combine(expected):
    """Family-level expected from the rules' own expected values."""
    static = any(e in ("static", "static+runtime") for e in expected)
    runtime = any(e in ("runtime", "static+runtime") for e in expected)
    if static and runtime:
        return "static+runtime"
    if static:
        return "static"
    if runtime:
        return "runtime"
    if "unknown" in expected:
        return "unknown"
    return "none"


def join(notes):
    return "; ".join(dict.fromkeys(n for n in notes if n))


def generate(kfuncs, rules, manual):
    rule_ids = {r["id"] for f in rules for r in rules[f]}
    for m in manual:
        if m["kfunc"] and m["kfunc"] not in kfuncs:
            raise ValueError(f"manual row names unknown kfunc {m['kfunc']!r}")
        if m["rule_id"] and m["rule_id"] not in rule_ids:
            raise ValueError(f"manual row names unknown rule {m['rule_id']!r}")
    gaps = {(m["kfunc"], m["invariant"]): m for m in manual if m["kind"] == "gap"}
    deferred = {(m["kfunc"], m["invariant"]): m["notes"] for m in manual if m["kind"] == "deferred"}
    unfold = {m["rule_id"]: m["notes"] for m in manual if m["kind"] == "unfold"}
    rule_notes = {}
    for m in manual:
        if m["kind"] == "note":
            rule_notes.setdefault((m["rule_id"], m["kfunc"]), []).append(m["notes"])

    def notes_for(rule_id, kfunc):
        return rule_notes.get((rule_id, kfunc), []) + rule_notes.get((rule_id, ""), [])

    def verdict(rule):
        return "holds" if rule["status"] == "source_verified" else "unknown"

    rows = []
    folded = {f: [] for f in FAMILIES}
    for f in FAMILIES:
        for r in rules[f]:
            if r["applies_to"] != ["*"]:
                continue
            e = r["enforcement"]
            if r["id"] in unfold:
                note = unfold[r["id"]]
            else:
                note = "applies to every kfunc call"
                if r["status"] == "source_verified":
                    folded[f].append(r)
            rows.append(dict(level="rule", kfunc="*", invariant=f, rule_id=r["id"],
                             rule_status=r["status"], verdict=verdict(r),
                             expected=e["expected"], mechanisms=mech_str(e["mechanisms"]),
                             evidence=";".join(ref(s) for s in e.get("sites", [])),
                             notes=join([note] + notes_for(r["id"], "*"))))

    for k in sorted(kfuncs):
        config = next((x["config"] for x in kfuncs[k] if x["config"]), "")
        for f in FAMILIES:
            applicable = [r for r in rules[f] if k in r["applies_to"]]
            detail = []
            for r in applicable:
                e = r["enforcement"]
                evidence = [ref(s) for s in e.get("sites", [])]
                if r.get("role") == "entry_state" and "kfunc_set" in e["mechanisms"]:
                    own = [x["set_entry_location"] for x in kfuncs[k] if x["kfunc_set"] in rule_sets(r)]
                    evidence = own + evidence
                notes = []
                if r.get("role") == "entry_state":
                    notes.append("entry state (calling context)")
                if r["status"] == "draft":
                    notes.append(f"draft hypothesis; enforcement {e['expected']}; needs a test")
                notes += notes_for(r["id"], k)
                if config:
                    notes.append("only with " + config)
                detail.append(dict(level="rule", kfunc=k, invariant=f, rule_id=r["id"],
                                   rule_status=r["status"], verdict=verdict(r),
                                   expected=e["expected"], mechanisms=mech_str(e["mechanisms"]),
                                   evidence=";".join(evidence), notes=join(notes)))
            gap = gaps.get((k, f))
            if gap:
                detail.append(dict(level="gap", kfunc=k, invariant=f, rule_id="", rule_status="",
                                   verdict="unknown", expected="unknown", mechanisms="unknown",
                                   evidence=gap["evidence"], notes=gap["notes"]))

            verified = [r for r in applicable if r["status"] == "source_verified"]
            drafts = [r["id"] for r in applicable if r["status"] != "source_verified"]
            gap_note = "uncatalogued path, see gap row" if gap else ""
            if verified:
                counted = verified + folded[f]
                mechs = set()
                for r in counted:
                    mechs |= set(r["enforcement"]["mechanisms"])
                expected = combine([r["enforcement"]["expected"] for r in counted])
                if expected != "none":
                    mechs.discard("none")
                notes = ["from " + ", ".join(r["id"] for r in verified),
                         "draft (not counted): " + ", ".join(drafts) if drafts else "", gap_note]
                family = dict(verdict="holds", expected=expected, mechanisms=mech_str(mechs),
                              notes=join(notes))
            elif applicable or gap:
                notes = ["only draft rules: " + ", ".join(drafts) if drafts else "", gap_note]
                family = dict(verdict="unknown", expected="unknown", mechanisms="unknown",
                              notes=join(notes))
            else:
                family = dict(verdict="not_applicable", expected="n/a", mechanisms="",
                              notes=join([f"no {f} rule applies", deferred.get((k, f), "")]))
            rows.append(dict(level="family", kfunc=k, invariant=f, rule_id="", rule_status="",
                             evidence="", **family))
            rows.extend(detail)
    return rows


def render(rows):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def build(kfuncs_path, catalog_dir, manual_path):
    return render(generate(load_kfuncs(kfuncs_path), load_rules(catalog_dir),
                           load_manual(manual_path)))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kfuncs", default=ROOT / "catalog/kfuncs.csv")
    ap.add_argument("--catalog-dir", default=ROOT / "catalog/invariants")
    ap.add_argument("--manual", default=ROOT / "catalog/ground_truth_manual.csv")
    ap.add_argument("--out", default=ROOT / "catalog/ground_truth.csv", help="'-' for stdout")
    args = ap.parse_args(argv)
    text = build(args.kfuncs, args.catalog_dir, args.manual)
    if str(args.out) == "-":
        sys.stdout.write(text)
    else:
        Path(args.out).write_text(text, encoding="utf-8", newline="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
