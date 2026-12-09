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
MANUAL_COLUMNS = ["kind", "kfunc", "invariant", "rule_id", "function", "mechanisms", "evidence",
                  "notes"]
MECHANISMS = ["kfunc_set", "verifier", "kf_mask", "lock", "lockdep", "scx_error", "warn",
              "guard", "atomic", "none", "unknown"]
# catalog/README.md, "Enforcement semantics". lockdep and warn count as nothing.
STATIC = {"kfunc_set", "verifier"}
RUNTIME = {"kf_mask", "lock", "scx_error", "guard", "atomic"}
# Obligation evidence kind -> mechanism (kernel_comment gives none). A warn_only span that
# contains a listed scx_error line is a report, not a WARN: see obligation_view().
EVIDENCE_MECHANISM = {"acquired_on_path": "lock", "lockdep_assert": "lockdep",
                      "runtime_check": "guard", "warn_only": "warn"}
# Note on rule rows whose scx_error label only reports (no return before the access).
REPORT_NOTE = "scx_error only reports, the access still happens; not counted as enforcement"
MANUAL_KINDS = {"gap", "deferred", "note", "unfold", "call", "defer", "evidence", "scx_error"}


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
        reader = csv.DictReader(fh)
        if reader.fieldnames != MANUAL_COLUMNS:
            raise ValueError(f"{path}: header must be {','.join(MANUAL_COLUMNS)}")
        rows = list(reader)
    for i, row in enumerate(rows, start=2):
        if row["kind"] not in MANUAL_KINDS:
            raise ValueError(f"{path}:{i}: unknown kind {row['kind']!r}")
        if row["kind"] in ("call", "defer") and len(row["function"].split(" -> ")) != 2:
            raise ValueError(f"{path}:{i}: function must be 'caller -> callee'")
        if row["kind"] in ("call", "defer", "evidence", "scx_error") and not row["evidence"]:
            raise ValueError(f"{path}:{i}: {row['kind']} rows need evidence")
        bad = set(filter(None, row["mechanisms"].split("|"))) - set(MECHANISMS)
        if bad:
            raise ValueError(f"{path}:{i}: unknown mechanisms {sorted(bad)}")
    return rows


def ref(site):
    if "line" not in site:
        return site["file"]
    out = f"{site['file']}:{site['line']}"
    if site.get("end_line") and site["end_line"] != site["line"]:
        out += f"-{site['end_line']}"
    return out


def site_span(site):
    return (site["file"], site["line"], site.get("end_line", site["line"]))


def span(text):
    """'file:line[-end]' -> (file, line, end)."""
    path, _, lines = text.rpartition(":")
    lo, _, hi = lines.partition("-")
    return (path, int(lo), int(hi or lo))


def within(a, b):
    """Span a lies inside span b."""
    return a[0] == b[0] and b[1] <= a[1] and a[2] <= b[2]


def rule_sets(rule):
    req = rule.get("requires", {})
    ctxs = req.get("contexts_any_of") or ([req["contexts"]] if "contexts" in req else [])
    return {s for c in ctxs for s in c.get("kfunc_sets", [])}


def mech_str(mechs):
    return "|".join(m for m in MECHANISMS if m in mechs)


def expected_of(mechs):
    """catalog/README.md: static from kfunc_set/verifier, runtime from production checks."""
    static, runtime = bool(mechs & STATIC), bool(mechs & RUNTIME)
    if static and runtime:
        return "static+runtime"
    if static:
        return "static"
    if runtime:
        return "runtime"
    return "none"


def combine(expected):
    """Family-level expected from the rule rows' expected values."""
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


class CallGraph:
    """Calls known from the catalogs' paths plus the manual `call` / `defer` rows.

    Consecutive path steps give caller -> callee edges (a step's `call` is made from its
    function into the next step's function); `entry` prefixes are callers of the root's
    callback, not calls made by the root, and give no edges.
    """

    def __init__(self, rules, manual):
        self.edges = {}
        for f in FAMILIES:
            for r in rules[f]:
                for o in r.get("obligations") or []:
                    for p in o.get("paths") or []:
                        steps = p.get("steps") or []
                        for a, b in zip(steps, steps[1:]):
                            if a["function"] != b["function"]:
                                self._add(a["function"], b["function"], False)
        for m in manual:
            if m["kind"] in ("call", "defer"):
                caller, callee = m["function"].split(" -> ")
                self._add(caller, callee, m["kind"] == "defer")

    def _add(self, caller, callee, deferred):
        cur = self.edges.setdefault(caller, {})
        cur[callee] = cur.get(callee, True) and deferred

    def reach(self, root):
        """{function: deferred} for every function reachable from root (root included).

        deferred is True when every known way there crosses a `defer` edge."""
        best = {root: False}
        todo = [root]
        while todo:
            fn = todo.pop()
            for callee, d in self.edges.get(fn, {}).items():
                d = best[fn] or d
                if callee not in best or (best[callee] and not d):
                    best[callee] = d
                    todo.append(callee)
        return best


def obligation_view(rule, obl, kfunc, reach, scx_error_refs):
    """What one obligation contributes to the kfunc's rule row, or None if it does not reach it.

    It reaches the kfunc when one of its paths has the kfunc as root, or when the kfunc's
    call graph reaches one of its site functions. Evidence is kept only when its symbol is
    on that call graph or on one of the obligation's paths from the kfunc (or when it names
    no symbol, e.g. a header comment)."""
    own = [p for p in obl.get("paths") or [] if p.get("root") == kfunc]
    reach = dict(reach)
    for p in own:
        for step in (p.get("entry") or []) + (p.get("steps") or []):
            reach[step["function"]] = False
    on_path = {s["function"] for s in obl.get("sites", []) if s.get("function") in reach}
    if not own and not on_path:
        return None
    deferred = not own and all(reach[f] for f in on_path)
    sites = [s for s in obl.get("sites", []) if s.get("function") in reach]
    # mechs: every mechanism label; prevent: the ones that may count for expected.
    mechs, prevent, evidence, reports = set(), set(), [], []
    if obl["access"].get("op") == "atomic" and "atomic" in rule["enforcement"]["mechanisms"]:
        mechs.add("atomic")
        prevent.add("atomic")
        evidence += [ref(s) for s in sites]
    for ev in obl.get("evidence", []):
        sym = ev.get("symbol")
        if sym and sym not in reach:
            continue
        lo, hi = ev["line"], ev.get("end_line", ev["line"])
        raises = any((ev["file"], n) in scx_error_refs for n in range(lo, hi + 1))
        if ev["kind"] == "warn_only" and raises:
            # scx_error without a return: it reports and the access goes on. Not a WARN,
            # and not a guard either.
            mechs.add("scx_error")
            evidence.append(ref(ev))
            reports.append(ref(ev))
            continue
        mech = EVIDENCE_MECHANISM.get(ev["kind"])
        if mech is None:
            continue
        mechs.add(mech)
        prevent.add(mech)
        evidence.append(ref(ev))
        if ev["kind"] == "runtime_check" and raises:
            mechs.add("scx_error")
            prevent.add("scx_error")
    return dict(mechs=mechs, prevent=prevent, evidence=evidence, reports=reports,
                deferred=deferred, sites=[site_span(s) for s in sites])


def generate(kfuncs, rules, manual):
    rule_ids = {r["id"] for f in rules for r in rules[f]}
    applies = {(r["id"], k) for f in rules for r in rules[f] for k in r["applies_to"]}
    for m in manual:
        if m["kind"] not in ("call", "defer") and m["kfunc"] and m["kfunc"] not in kfuncs:
            raise ValueError(f"manual row names unknown kfunc {m['kfunc']!r}")
        if m["rule_id"] and m["rule_id"] not in rule_ids:
            raise ValueError(f"manual row names unknown rule {m['rule_id']!r}")
        if m["kind"] == "evidence" and (m["rule_id"], m["kfunc"]) not in applies:
            raise ValueError(f"evidence row: {m['rule_id']} does not apply to {m['kfunc']}")
    graph = CallGraph(rules, manual)
    scx_error_refs = {span(e)[:2] for m in manual if m["kind"] == "scx_error"
                      for e in m["evidence"].split(";")}
    gaps = {(m["kfunc"], m["invariant"]): m for m in manual if m["kind"] == "gap"}
    deferred_na = {(m["kfunc"], m["invariant"]): m["notes"]
                   for m in manual if m["kind"] == "deferred"}
    unfold = {m["rule_id"]: m["notes"] for m in manual if m["kind"] == "unfold"}
    extra = {}
    for m in manual:
        if m["kind"] == "evidence":
            extra.setdefault((m["rule_id"], m["kfunc"]), []).append(m)
    rule_notes = {}
    for m in manual:
        if m["kind"] == "note":
            rule_notes.setdefault((m["rule_id"], m["kfunc"]), []).append(m["notes"])

    covered = {}  # (kfunc, family) -> site spans of reached source_verified obligations

    def notes_for(rule_id, kfunc):
        return rule_notes.get((rule_id, kfunc), []) + rule_notes.get((rule_id, ""), [])

    def verdict(rule):
        return "holds" if rule["status"] == "source_verified" else "unknown"

    def rule_row(r, k):
        """expected, mechanisms, evidence, notes and reached of rule r for kfunc k."""
        e = r["enforcement"]
        obligations = r.get("obligations") or []
        notes = []
        if not obligations:
            # entry-state and generic rules: the rule-level enforcement is the kfunc's own
            mechs = set(e["mechanisms"])
            evidence = [ref(s) for s in e.get("sites", [])]
            return e["expected"], mechs, evidence, notes, True
        reach = graph.reach(k)
        views = {o["id"]: obligation_view(r, o, k, reach, scx_error_refs)
                 for o in obligations}
        hit = {oid: v for oid, v in views.items() if v}
        if r["status"] == "source_verified":
            # only the sites this kfunc reaches, not every site of a reached obligation
            covered.setdefault((k, r["id"][:2]), []).extend(
                s for v in hit.values() for s in v["sites"])
        if not hit:
            notes.append("no obligation site or path of this rule reaches the kfunc")
            return "unknown", {"unknown"}, [], notes, False
        mechs, prevent, evidence, reports = set(), set(), [], []
        for v in hit.values():
            mechs |= v["mechs"]
            prevent |= v["prevent"]
            evidence += v["evidence"]
            reports += v["reports"]
        for m in extra.get((r["id"], k), []):
            listed = set(filter(None, m["mechanisms"].split("|")))
            mechs |= listed
            prevent |= listed
            evidence += m["evidence"].split(";")
            notes.append(m["notes"])
        static = set(e["mechanisms"]) & STATIC
        mechs |= static
        prevent |= static
        expected = expected_of(prevent)
        if expected == "none":
            mechs.add("none")
        notes.insert(0, "obligations " + ", ".join(sorted(hit)))
        if reports and "scx_error" not in prevent:
            notes.append(f"{REPORT_NOTE} ({', '.join(dict.fromkeys(reports))})")
        later = sorted(oid for oid, v in hit.items() if v["deferred"])
        if later:
            notes.append("reached only after the kfunc returns, when the core completes "
                         "the request: " + ", ".join(later))
        return expected, mechs, evidence, notes, True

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
            counted = []
            for r in applicable:
                expected, mechs, evidence, notes, reached = rule_row(r, k)
                if r.get("role") == "entry_state" and "kfunc_set" in mechs:
                    own = [x["set_entry_location"] for x in kfuncs[k]
                           if x["kfunc_set"] in rule_sets(r)]
                    evidence = own + evidence
                if r.get("role") == "entry_state":
                    notes.append("entry state (calling context)")
                if r["status"] == "draft":
                    notes.append(f"draft hypothesis; enforcement {r['enforcement']['expected']}; "
                                 "needs a test")
                notes += notes_for(r["id"], k)
                if config:
                    notes.append("only with " + config)
                v = verdict(r) if reached else "unknown"
                if v == "holds":
                    # the family union lists only what counts: a report-only scx_error stays
                    # on the rule row
                    reports_only = any(n.startswith(REPORT_NOTE) for n in notes)
                    counted.append((r, expected, mechs - {"scx_error"} if reports_only else mechs))
                detail.append(dict(level="rule", kfunc=k, invariant=f, rule_id=r["id"],
                                   rule_status=r["status"], verdict=v, expected=expected,
                                   mechanisms=mech_str(mechs),
                                   evidence=";".join(dict.fromkeys(evidence)),
                                   notes=join(notes)))
            gap = gaps.get((k, f))
            cov = covered.get((k, f), [])
            if gap and all(any(within(span(ev), c) for c in cov)
                           for ev in gap["evidence"].split(";")):
                # every line the gap row cites is inside a site this kfunc reaches in a
                # source_verified rule; a partial or neighbouring overlap keeps the gap
                gap = None
            if gap:
                detail.append(dict(level="gap", kfunc=k, invariant=f, rule_id="", rule_status="",
                                   verdict="unknown", expected="unknown", mechanisms="unknown",
                                   evidence=gap["evidence"], notes=gap["notes"]))

            others = [r["id"] for r in applicable if r["id"] not in {c[0]["id"] for c in counted}]
            gap_note = "uncatalogued path, see gap row" if gap else ""
            if gap:
                # known rule facts stay on the rule rows; the pair as a whole is not known
                notes = ["known from " + ", ".join(r["id"] for r, _, _ in counted)
                         + " (rule rows), but not complete" if counted else "",
                         "not counted (draft or unreached): " + ", ".join(others) if others else "",
                         gap_note]
                family = dict(verdict="unknown", expected="unknown", mechanisms="unknown",
                              notes=join(notes))
            elif counted:
                mechs = set()
                for _, _, m in counted:
                    mechs |= m
                exps = [x for _, x, _ in counted]
                for r in folded[f]:
                    mechs |= set(r["enforcement"]["mechanisms"])
                    exps.append(r["enforcement"]["expected"])
                expected = combine(exps)
                if expected != "none":
                    mechs.discard("none")
                notes = ["from " + ", ".join(r["id"] for r, _, _ in counted),
                         "not counted (draft or unreached): " + ", ".join(others) if others else "",
                         gap_note]
                family = dict(verdict="holds", expected=expected, mechanisms=mech_str(mechs),
                              notes=join(notes))
            elif applicable:
                notes = ["no source_verified rule reaches the kfunc: " + ", ".join(others)
                         if others else ""]
                family = dict(verdict="unknown", expected="unknown", mechanisms="unknown",
                              notes=join(notes))
            else:
                family = dict(verdict="not_applicable", expected="n/a", mechanisms="",
                              notes=join([f"no {f} rule applies", deferred_na.get((k, f), "")]))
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
