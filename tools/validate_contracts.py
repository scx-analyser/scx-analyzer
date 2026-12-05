#!/usr/bin/env python3
"""Validate fixtures and epic outputs against the shared contracts.

Run locally: python3 tools/validate_contracts.py
Negative tests: python3 -m unittest discover -s tools/tests

Besides JSON-Schema validation, catalog files get checks a schema cannot express:
- family ids and rule ids unique (within a file and across catalog/invariants/*.yaml),
  rule id prefix == enclosing family id, rule category == family category;
- end_line >= line everywhere; applies_to ["*"] not mixed with names;
- enforcement.expected consistent with enforcement.mechanisms (lockdep and warn never
  count as runtime; expected none needs mechanism none and excludes unknown);
- kernel_version / kernel_commit: real catalogs == the pin in /KERNEL_VERSION and
  /KERNEL_COMMIT (the single source of truth); catalog fixtures' kernel_version ==
  the call-graph fixture's, and their kernel_commit == KERNEL_COMMIT when they
  carry the pinned tag;
- real catalogs: every applies_to name (except "*") and every paths[].root is a
  kfunc listed in catalog/kfuncs.csv;
- rule roles: protection rules have obligations, entry_state rules have
  objects [] / access none / no obligations;
- obligations: unique ids per rule, access names a struct/fields listed in the rule's
  objects, ordering only on atomic accesses, requires present unless an ordered
  atomic, basis backed by matching evidence, no hypothesis in a source_verified rule,
  each path's root among the rule's applies_to and its last step within a declared site
  (function, file, and line in the site's range);
- path-scoped predicates (paths[].requires.predicates): evaluated_at in one step of that
  path (not another site), at or before that step's line; repeated functions rejected as
  ambiguous; captures taken earlier on the path; an obligation may omit requires only if
  every path has its own.
The catalog's enforcement-mechanism enum must equal the findings schema's.
"""
import csv
import json
import re
import sys
from pathlib import Path

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {k: json.loads((ROOT / f"contracts/{k}.schema.json").read_text(encoding="utf-8"))
           for k in ("catalog", "callgraph", "findings")}

# schema -> glob patterns of files that must conform
TARGETS = {
    "catalog": ["contracts/fixtures/catalog*.yaml", "catalog/invariants/*.yaml"],
    "callgraph": ["contracts/fixtures/callgraph*.json", "extractor/out/*.callgraph.json"],
    "findings": ["contracts/fixtures/findings*.json", "validation/results/*.findings.json"],
}
# Real catalog files share one id namespace; fixtures are self-contained.
CATALOG_NAMESPACE = "catalog/invariants/"
CALLGRAPH_FIXTURE = ROOT / "contracts/fixtures/callgraph.example.json"
# kfunc inventory of the pinned kernel (A1); real catalogs may only name these.
KFUNCS_CSV = "catalog/kfuncs.csv"
RE_SHA = re.compile(r"^[0-9a-f]{40}$")

# enforcement.expected is about checks that stop a violation on production kernels.
# lockdep (CONFIG_LOCKDEP only) and warn (detects but lets the access proceed) are
# allowed in any rule but never count. A WARN that stops the access is guard + warn.
# scx_error stays runtime at rule level: the scheduler is ejected. Whether the
# access at a given site still proceeds is the obligation evidence's business
# (runtime_check vs warn_only), not the mechanism's.
STATIC_MECHS = {"kfunc_set", "verifier"}
RUNTIME_MECHS = {"lock", "scx_error", "guard", "atomic", "kf_mask"}

# obligation basis -> evidence kinds that can support it. runtime_check = a check
# that stops the access; warn_only = detection only (a WARN, or an scx_error()
# report that does not stop the access), so it never supports checked.
BASIS_EVIDENCE = {
    "checked": {"lockdep_assert", "runtime_check"},
    "documented": {"kernel_comment", "warn_only"},
    "observed": {"acquired_on_path", "lockdep_assert"},
}


def load(p: Path):
    text = p.read_text(encoding="utf-8")
    return yaml.safe_load(text) if p.suffix in (".yaml", ".yml") else json.loads(text)


class PinError(Exception):
    """KERNEL_VERSION / KERNEL_COMMIT / kfuncs.csv missing or malformed.

    source: the repo file at fault, used as the error path instead of a catalog path.
    """

    def __init__(self, source: str, msg: str):
        super().__init__(msg)
        self.source = source


def read_pin_file(path: Path):
    """First non-empty, non-comment line of a pin file, or None if absent/empty."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line
    return None


def kernel_pin(root: Path = None) -> tuple[str, str]:
    """(tag, commit) from /KERNEL_VERSION and /KERNEL_COMMIT; PinError if unusable."""
    root = root or ROOT
    tag = read_pin_file(root / "KERNEL_VERSION")
    commit = read_pin_file(root / "KERNEL_COMMIT")
    if not tag or tag.upper().startswith("TBD"):
        raise PinError("KERNEL_VERSION", f"KERNEL_VERSION is missing, empty or TBD (got {tag!r})")
    if not commit or not RE_SHA.match(commit):
        hint = "; hex digits must be lowercase" if RE_SHA.match(commit.lower() if commit else "") else ""
        raise PinError("KERNEL_COMMIT", f"KERNEL_COMMIT must hold the full 40-hex lowercase commit SHA "
                                        f"of {tag} (got {commit!r}{hint})")
    return tag, commit


def known_kfuncs(root: Path = None) -> set[str]:
    """kfunc names in catalog/kfuncs.csv; PinError if the inventory is unusable."""
    path = (root or ROOT) / KFUNCS_CSV
    try:
        with path.open(encoding="utf-8", newline="") as f:
            names = {row["name"] for row in csv.DictReader(f) if row.get("name")}
    except (OSError, KeyError, csv.Error) as e:
        raise PinError(KFUNCS_CSV, f"cannot read kfunc names from {KFUNCS_CSV}: {e!r}") from e
    if not names:
        raise PinError(KFUNCS_CSV, f"{KFUNCS_CSV} lists no kfuncs")
    return names


def enforcement_errors(enf: dict) -> list[str]:
    exp, mechs = enf["expected"], set(enf["mechanisms"])
    has_s, has_r = bool(mechs & STATIC_MECHS), bool(mechs & RUNTIME_MECHS)
    want = {"static": (True, False), "runtime": (False, True),
            "static+runtime": (True, True), "none": (False, False)}.get(exp)
    errs = []
    if want and (has_s, has_r) != want:
        errs.append(f"expected {exp!r} does not match mechanisms {sorted(mechs)} "
                    f"(static: {sorted(STATIC_MECHS)}; runtime: {sorted(RUNTIME_MECHS)}; lockdep and warn count as neither)")
    if "none" in mechs and exp != "none":
        errs.append(f"mechanism 'none' used with expected {exp!r}")
    if exp == "none":
        if "unknown" in mechs:
            errs.append("expected 'none' (not enforced) contradicts mechanism 'unknown' (not determined)")
        if "none" not in mechs:
            errs.append("expected 'none' needs mechanism 'none'")
    return errs


def iter_lines(rule: dict):
    """(where, obj) for every object carrying line / end_line in a rule."""
    for ref in rule.get("references", []):
        yield "references", ref
    for ref in rule.get("enforcement", {}).get("sites", []):
        yield "enforcement.sites", ref
    for pred in rule.get("requires", {}).get("predicates", []):
        if "evaluated_at" in pred:
            yield "requires.predicates.evaluated_at", pred["evaluated_at"]
    for k, ob in enumerate(rule.get("obligations", [])):
        base = f"obligations[{k}]"
        for s in ob.get("sites", []):
            yield f"{base}.sites", s
        for ev in ob.get("evidence", []):
            yield f"{base}.evidence", ev
        for p, path in enumerate(ob.get("paths", [])):
            for s in path.get("entry", []):
                yield f"{base}.paths.entry", s
            for pred in path.get("requires", {}).get("predicates", []):
                if "evaluated_at" in pred:
                    yield f"{base}.paths[{p}].requires.predicates.evaluated_at", pred["evaluated_at"]
        for pred in ob.get("requires", {}).get("predicates", []):
            if "evaluated_at" in pred:
                yield f"{base}.requires.predicates.evaluated_at", pred["evaluated_at"]


def path_predicate_errors(ob: dict, path: dict, ploc: str) -> list[str]:
    """Path-scoped predicates are evaluated on that path, before its access.

    Only the path's own steps count; the obligation's other sites do not. The last step is
    the access. evaluated_at must name one step occurrence (function and file) and end at
    or before that step's line (the call to the next step, or the access). Lines are only
    compared within one frame, never across frames. A function that occurs more than once
    on the path is ambiguous and rejected.

    A capture must be taken before the evaluation: in an entry frame at or before its
    line, in an earlier step at or before that step's line, or in the evaluating step at
    or before evaluated_at.
    """
    errs = []
    steps = path["steps"]

    def occurrences(func, file):
        return [i for i, st in enumerate(steps) if st["function"] == func and st["file"] == file]

    for q, pred in enumerate(path.get("requires", {}).get("predicates", [])):
        qloc = f"{ploc}.requires.predicates[{q}]"
        at = pred["evaluated_at"]
        occ = occurrences(at["function"], at["file"])
        frame = None
        if not any(st["function"] == at["function"] for st in steps):
            errs.append(f"{qloc}.evaluated_at: {at['function']!r} is not a step function of this path")
        elif not occ:
            errs.append(f"{qloc}.evaluated_at: {at['function']!r} is not in {at['file']} on this path")
        elif len(occ) > 1:
            errs.append(f"{qloc}.evaluated_at: {at['function']!r} occurs {len(occ)} times on this path "
                        f"(steps {occ}); the occurrence is ambiguous")
        else:
            frame = occ[0]
            bound = steps[frame]["line"]
            end = at.get("end_line", at["line"])
            if end > bound:
                errs.append(f"{qloc}.evaluated_at: {at['file']}:{end} is after the path's step at "
                            f"{at['file']}:{bound} in {at['function']!r}, so it does not hold before the access")
        for c, cap in enumerate(pred.get("captures", [])):
            cloc = f"{qloc}.captures[{c}]"
            entries = [e for e in path.get("entry", [])
                       if e["function"] == cap["function"] and e["file"] == cap["file"]]
            cocc = occurrences(cap["function"], cap["file"])
            if not entries and not cocc:
                if any(x["function"] == cap["function"] for x in steps + path.get("entry", [])):
                    errs.append(f"{cloc}: {cap['function']!r} is not in {cap['file']} on this path")
                else:
                    errs.append(f"{cloc}: {cap['function']!r} is not a function of this path")
            elif entries:
                if cocc or len(entries) > 1:
                    errs.append(f"{cloc}: {cap['function']!r} occurs more than once on this path; "
                                "the occurrence is ambiguous")
                elif cap["line"] > entries[0]["line"]:
                    errs.append(f"{cloc}: {cap['file']}:{cap['line']} is after the entry frame's line "
                                f"{entries[0]['line']}")
            elif len(cocc) > 1:
                errs.append(f"{cloc}: {cap['function']!r} occurs {len(cocc)} times on this path "
                            f"(steps {cocc}); the occurrence is ambiguous")
            elif frame is not None:
                j = cocc[0]
                if j > frame:
                    errs.append(f"{cloc}: {cap['function']!r} is a later step than evaluated_at "
                                f"({at['function']!r}), so the capture is not taken before the evaluation")
                elif j < frame and cap["line"] > steps[j]["line"]:
                    errs.append(f"{cloc}: {cap['file']}:{cap['line']} is after the path's step at "
                                f"{cap['file']}:{steps[j]['line']} in {cap['function']!r}")
                elif j == frame and cap["line"] > at["line"]:
                    errs.append(f"{cloc}: {cap['file']}:{cap['line']} is after evaluated_at "
                                f"({at['file']}:{at['line']})")
    return errs


def obligation_errors(rule: dict, loc: str) -> list[str]:
    errs, seen = [], set()
    objects = {}
    for obj in rule.get("objects", []):
        objects.setdefault(obj["struct"], set()).update(obj["fields"])
    for k, ob in enumerate(rule.get("obligations", [])):
        oloc = f"{loc}.obligations[{k}]"
        if ob["id"] in seen:
            errs.append(f"{oloc}.id: duplicate obligation id {ob['id']!r}")
        seen.add(ob["id"])
        acc = ob["access"]
        missing = set(acc["fields"]) - objects.get(acc["struct"], set())
        if acc["struct"] not in objects:
            errs.append(f"{oloc}.access: struct {acc['struct']!r} is not listed in the rule's objects")
        elif missing:
            errs.append(f"{oloc}.access: fields {sorted(missing)} of {acc['struct']!r} are not listed in the rule's objects")
        if "ordering" in acc and acc["op"] != "atomic":
            errs.append(f"{oloc}.access.ordering: only allowed with op 'atomic'")
        paths = ob.get("paths", [])
        path_scoped = bool(paths) and all("requires" in path for path in paths)
        if "requires" not in ob and not (acc["op"] == "atomic" and "ordering" in acc) and not path_scoped:
            errs.append(f"{oloc}: requires is mandatory unless the access is an atomic with 'ordering' "
                        "or every path has its own requires")
        basis = ob["basis"]
        if basis == "hypothesis" and rule.get("status") == "source_verified":
            errs.append(f"{oloc}.basis: a hypothesis cannot be part of a source_verified rule (use a draft rule)")
        kinds = {ev["kind"] for ev in ob["evidence"]}
        if basis in BASIS_EVIDENCE and not kinds & BASIS_EVIDENCE[basis]:
            errs.append(f"{oloc}.basis: {basis!r} needs evidence of kind {sorted(BASIS_EVIDENCE[basis])}, got {sorted(kinds)}")
        applies = set(rule.get("applies_to", []))
        for p, path in enumerate(ob.get("paths", [])):
            if "*" not in applies and path["root"] not in applies:
                errs.append(f"{oloc}.paths[{p}].root: {path['root']!r} is not in the rule's applies_to")
            last = path["steps"][-1]
            if last["function"] not in {s["function"] for s in ob["sites"]}:
                errs.append(f"{oloc}.paths[{p}]: last step {last['function']!r} is not a site function")
            elif not any(s["function"] == last["function"] and s["file"] == last["file"]
                         and s["line"] <= last["line"] <= s.get("end_line", s["line"]) for s in ob["sites"]):
                errs.append(f"{oloc}.paths[{p}]: last step {last['function']!r} at {last['file']}:{last['line']} "
                            "is not within a declared site of the obligation (function, file and line range)")
            errs += path_predicate_errors(ob, path, f"{oloc}.paths[{p}]")
    return errs


def role_errors(rule: dict, loc: str) -> list[str]:
    role, errs = rule.get("role"), []
    if role == "protection" and not rule.get("obligations"):
        errs.append(f"{loc}: role 'protection' needs at least one obligation")
    if role == "entry_state":
        if rule.get("obligations"):
            errs.append(f"{loc}: role 'entry_state' must not have obligations")
        if rule.get("objects"):
            errs.append(f"{loc}.objects: role 'entry_state' must have objects []")
        if rule.get("access") != "none":
            errs.append(f"{loc}.access: role 'entry_state' must have access 'none'")
    return errs


def catalog_ids(doc: dict) -> list[str]:
    """Family ids and rule ids of a schema-valid catalog (one shared namespace)."""
    ids = []
    for fam in doc["invariants"]:
        ids.append(fam["id"])
        ids.extend(rule["id"] for rule in fam["rules"])
    return ids


def catalog_semantic_errors(doc: dict) -> list[str]:
    errs, seen = [], set()
    for i, fam in enumerate(doc.get("invariants", [])):
        fid = fam.get("id", "")
        if fid in seen:
            errs.append(f"$.invariants[{i}].id: duplicate family id {fid!r}")
        seen.add(fid)
        for j, rule in enumerate(fam.get("rules", [])):
            loc = f"$.invariants[{i}].rules[{j}]"
            rid = rule.get("id", "")
            if rid in seen:
                errs.append(f"{loc}.id: duplicate rule id {rid!r}")
            seen.add(rid)
            if rid.split(".", 1)[0] != fid:
                errs.append(f"{loc}.id: {rid!r} does not start with family {fid!r}")
            if rule.get("category") != fam.get("category"):
                errs.append(f"{loc}.category: {rule.get('category')!r} != family category {fam.get('category')!r}")
            for where, ref in iter_lines(rule):
                if "end_line" in ref and ref["end_line"] < ref.get("line", 0):
                    errs.append(f"{loc}.{where}: {ref.get('file')}:{ref.get('line')} has end_line < line")
            if "*" in rule.get("applies_to", []) and len(rule["applies_to"]) > 1:
                errs.append(f"{loc}.applies_to: '*' must be the only entry")
            errs += [f"{loc}.enforcement: {e}" for e in enforcement_errors(rule["enforcement"])]
            errs += role_errors(rule, loc)
            errs += obligation_errors(rule, loc)
    return errs


def kernel_version_errors(doc: dict, rel: str, root: Path = None) -> list[str]:
    kv, errs = doc["kernel_version"], []
    real = rel.startswith(CATALOG_NAMESPACE)
    # Fixtures are paired with the call-graph fixture, whatever the pin says.
    if not real and CALLGRAPH_FIXTURE.exists():
        cg = load(CALLGRAPH_FIXTURE).get("kernel_version")
        if kv != cg:
            errs.append(f"$.kernel_version: {kv!r} != {CALLGRAPH_FIXTURE.name} kernel_version {cg!r} "
                        "(the checker pairs the fixtures; change them together)")
    try:
        tag, commit = kernel_pin(root)
    except PinError as e:
        # Real catalogs cannot be checked without the pin; the fault is in the pin file.
        if real:
            errs.append(f"{e.source}: {e} (needed to check $.kernel_version)")
        return errs
    if real and kv != tag:
        errs.append(f"$.kernel_version: {kv!r} != KERNEL_VERSION {tag!r}")
    if kv == tag and "kernel_commit" in doc and doc["kernel_commit"] != commit:
        errs.append(f"$.kernel_commit: {doc['kernel_commit']!r} is not the commit of {kv} "
                    f"(KERNEL_COMMIT: {commit})")
    return errs


def kfunc_name_errors(doc: dict, root: Path = None) -> list[str]:
    """applies_to names (except "*") and paths[].root must be kfuncs in catalog/kfuncs.csv."""
    try:
        names = known_kfuncs(root)
    except PinError as e:
        return [f"{e.source}: {e} (needed to check applies_to and paths[].root)"]
    errs = []
    for i, fam in enumerate(doc["invariants"]):
        for j, rule in enumerate(fam["rules"]):
            loc = f"$.invariants[{i}].rules[{j}]"
            for k, name in enumerate(rule["applies_to"]):
                if name != "*" and name not in names:
                    errs.append(f"{loc}.applies_to[{k}]: {name!r} is not a kfunc in {KFUNCS_CSV}")
            for o, ob in enumerate(rule.get("obligations", [])):
                for p, path in enumerate(ob.get("paths", [])):
                    if path["root"] not in names:
                        errs.append(f"{loc}.obligations[{o}].paths[{p}].root: {path['root']!r} "
                                    f"is not a kfunc in {KFUNCS_CSV}")
    return errs


def cross_contract_errors() -> list[str]:
    try:
        cat = set(SCHEMAS["catalog"]["$defs"]["mechanism"]["enum"])
    except (KeyError, TypeError):
        return ["catalog schema has no $defs.mechanism.enum; update cross_contract_errors()"]
    try:
        fnd = set(SCHEMAS["findings"]["properties"]["findings"]["items"]["properties"]["enforcement"]["items"]["enum"])
    except (KeyError, TypeError):
        return ["findings schema has no findings[].enforcement enum; update cross_contract_errors()"]
    if cat != fnd:
        return [f"catalog mechanism enum != findings enforcement enum: {sorted(cat ^ fnd)}"]
    return []


def catalog_errors(doc, rel: str, root: Path = None) -> list[str]:
    """All errors of one catalog document (schema first, then semantic checks).

    root: where KERNEL_VERSION, KERNEL_COMMIT and catalog/kfuncs.csv are read
    (default: this repository); tests point it at a temporary tree.
    """
    v = jsonschema.Draft202012Validator(SCHEMAS["catalog"])
    errs = [f"{e.json_path}: {e.message}" for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.path)))]
    if not errs:
        errs += catalog_semantic_errors(doc)
        errs += kernel_version_errors(doc, rel, root)
        if rel.startswith(CATALOG_NAMESPACE):
            errs += kfunc_name_errors(doc, root)
    return errs


def main() -> int:
    failed = checked = 0
    for msg in cross_contract_errors():
        print(f"FAIL contracts: {msg}")
        failed += 1
    namespace: dict[str, Path] = {}
    for kind, globs in TARGETS.items():
        v = jsonschema.Draft202012Validator(SCHEMAS[kind])
        for g in globs:
            for p in sorted(ROOT.glob(g)):
                checked += 1
                rel = p.relative_to(ROOT).as_posix()
                try:
                    doc = load(p)
                except (OSError, ValueError, yaml.YAMLError) as e:
                    print(f"FAIL {rel}: cannot parse: {e}")
                    failed += 1
                    continue
                if kind == "catalog":
                    errs = catalog_errors(doc, rel)
                    if not errs and rel.startswith(CATALOG_NAMESPACE):
                        for iid in catalog_ids(doc):
                            if iid in namespace and namespace[iid] != p:
                                other = namespace[iid].relative_to(ROOT).as_posix()
                                errs.append(f"id {iid!r} also defined in {other}")
                            namespace.setdefault(iid, p)
                else:
                    errs = [f"{e.json_path}: {e.message}"
                            for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.path)))]
                for e in errs:
                    print(f"FAIL {rel}: {e}")
                failed += bool(errs)
                if not errs:
                    print(f"ok   {rel} ({kind})")
    print(f"{checked} file(s) checked, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
