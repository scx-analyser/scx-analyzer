"""M1 handoff preflight: no extraction, semantic dispatch or safety verdicts.

Published extraction can be inspected; semantic integration is still pending.
Site annotations are separate from the graph and never become proof by loading.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

import jsonschema
import yaml

from .runner import ROOT, load_data, require_compatible_dependencies, validate


def repository_source() -> tuple[str, str]:
    values = []
    for name in ("KERNEL_VERSION", "KERNEL_COMMIT"):
        lines = [line.strip() for line in (ROOT / name).read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        if len(lines) != 1:
            raise ValueError(f"{name} must contain one pinned value")
        values.append(lines[0])
    if values[0].upper().startswith("TBD") or not re.fullmatch(r"[0-9a-f]{40}", values[1]):
        raise ValueError("repository requires a pinned version and full kernel commit")
    return values[0], values[1]


# Compatibility aliases; every preflight rereads the repository's pin files.
SOURCE_VERSION, SOURCE_COMMIT = repository_source()
TARGET_ROOTS = ("scx_bpf_kick_cpu", "scx_bpf_cpuperf_set", "scx_bpf_test_and_clear_cpu_idle")


def graph_fingerprint(graph: dict) -> str:
    """Same canonical JSON fingerprint as C4; a digest is not source verification."""
    data = json.dumps(graph, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _relative_source(path: str) -> bool:
    return not (PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
                or "\\" in path or ":" in path)


def _recorded_call_lines(node: dict) -> dict[str, set]:
    calls = {}
    for event in node.get("events", []):
        if event["kind"] == "call":
            calls.setdefault(event.get("target"), set()).add(event.get("line"))
    return calls


def _has_call(edge: dict, calls: dict) -> bool:
    lines = calls.get(edge["target"], set())
    return bool(lines) and (edge.get("line") is None or None in lines or edge["line"] in lines)


def _catalog_index(catalogs: list[dict] | None, source: tuple[str, str]) -> dict:
    if catalogs is None:
        catalogs = [load_data(path) for family in ("I1", "I3")
                    if (path := ROOT / "catalog" / "invariants" / f"{family}.yaml").is_file()]
    if not isinstance(catalogs, (list, tuple)):
        raise TypeError("catalogs must be a list or tuple of catalog documents")
    index, families = {}, set()
    for catalog in catalogs:
        validate("catalog", catalog)
        if (catalog["kernel_version"], catalog.get("kernel_commit")) != source:
            raise ValueError("catalog requires the repository kernel version and full commit")
        for family in catalog["invariants"]:
            if family["id"] in families:
                raise ValueError("duplicate catalog family identity")
            families.add(family["id"])
            for rule in family["rules"]:
                if not rule["id"].startswith(family["id"] + "."):
                    raise ValueError("catalog rule identity must belong to its family")
                if rule["id"] in index:
                    raise ValueError("duplicate catalog rule identity")
                ids = [o["id"] for o in rule.get("obligations", [])]
                if len(ids) != len(set(ids)):
                    raise ValueError("duplicate catalog obligation identity")
                index[rule["id"]] = (rule, catalog.get("illustrative", False))
    return index


def _reachable(graph: dict, root: str, *, sequenced: bool = False) -> set[str]:
    """Reported graph reachability only; never a feasible execution or CFG proof."""
    seen, pending = set(), [root]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        node = graph["nodes"].get(name)
        if node is None or node["kind"] in ("boundary", "external"):
            continue
        calls = _recorded_call_lines(node)
        targets = set()
        for edge in node["callees"]:
            if edge["kind"] != "direct":
                continue
            if sequenced and not _has_call(edge, calls):
                continue
            targets.add(edge["target"])
        pending.extend(sorted(targets - seen))
    return seen


def _input_facts(graph: dict | None, root: str) -> dict:
    facts = {"reachable_functions": [], "opaque_or_missing_functions": [],
             "functions_without_events": [], "event_counts": {}, "recorded_accesses": [],
             "indirect_call_sites": 0, "unsequenced_call_sites": 0, "unordered_fields": 0}
    if graph is None or root not in graph["roots"]:
        return facts
    counts = {}
    for name in sorted(_reachable(graph, root)):
        node = graph["nodes"].get(name)
        if node is None or node["kind"] in ("boundary", "external"):
            facts["opaque_or_missing_functions"].append(name)
            continue
        facts["reachable_functions"].append(name)
        if "events" not in node:
            facts["functions_without_events"].append(name)
        events = node.get("events", [])
        calls = _recorded_call_lines(node)
        facts["indirect_call_sites"] += sum(e["kind"] == "indirect" for e in node["callees"])
        facts["unsequenced_call_sites"] += sum(not _has_call(edge, calls) for edge in node["callees"])
        fields = {e.get("field") for e in events if e["kind"] in ("write", "atomic")}
        facts["unordered_fields"] += len(set(node.get("writes", [])) - fields)
        for index, event in enumerate(events):
            counts[event["kind"]] = counts.get(event["kind"], 0) + 1
            if event["kind"] in ("write", "atomic"):
                facts["recorded_accesses"].append({
                    "function": name, "file": node.get("file"), "line": event.get("line"),
                    "event_index": index, "kind": event["kind"], "field": event.get("field"),
                    "op": event.get("op"), "object_expression": event.get("expr"),
                    "condition": event.get("cond"),
                })
    facts["event_counts"] = dict(sorted(counts.items()))
    return facts


def _check_catalog_site(site: dict, index: dict) -> None:
    if site["rule_id"] not in index:
        raise ValueError("sidecar catalog rule is unavailable; do not guess an obligation identity")
    rule, illustrative = index[site["rule_id"]]
    if illustrative or rule["status"] != "source_verified" or rule.get("role") != "protection":
        raise ValueError("sidecar needs a non-draft protection rule; entry-state facts are not access obligations")
    if site["root"] not in rule["applies_to"] and "*" not in rule["applies_to"]:
        raise ValueError("sidecar root is outside the catalog rule's applies_to")
    obligations = [o for o in rule.get("obligations", []) if o["id"] == site["obligation_id"]]
    if len(obligations) != 1:
        raise ValueError("sidecar catalog obligation is missing or ambiguous")
    obligation = obligations[0]
    if obligation["basis"] == "hypothesis":
        raise ValueError("hypotheses cannot be sidecar protection obligations")
    if not _matches_obligation(obligation, site):
        raise ValueError("sidecar does not match the catalog field/site/access/object binding")


def _matches_obligation(obligation: dict, site: dict) -> bool:
    access = obligation["access"]
    return (site["field"] in {access["struct"] + "." + f for f in access["fields"]}
            and site["access_kind"] == access["op"] and site["object"] == access["instance"]
            and site.get("line") is not None
            and any(s["function"] == site["function"] and s["file"] == site.get("file")
                    and s["line"] <= site["line"] <= s.get("end_line", s["line"])
                    for s in obligation["sites"]))


def _catalog_candidates(index: dict, family: str, root: str, facts: dict) -> list[dict]:
    candidates = []
    for rule, illustrative in sorted(index.values(), key=lambda pair: pair[0]["id"]):
        if (illustrative or not rule["id"].startswith(family + ".") or rule["status"] != "source_verified"
                or not (root in rule["applies_to"] or "*" in rule["applies_to"])):
            continue
        obligations = [o for o in rule.get("obligations", []) if o["basis"] != "hypothesis"]
        # Exact textual matches only. Neither applicability nor aliases are proved.
        matches = [{"obligation_id": obligation["id"], **site}
            for obligation in obligations for site in facts["recorded_accesses"]
            if _matches_obligation(obligation, {**site, "access_kind": site["kind"],
                                               "object": site["object_expression"]})]
        candidates.append({"rule_id": rule["id"], "catalog_role": rule.get("role"),
                           "catalog_status": rule["status"],
                           "declared_obligation_ids": [o["id"] for o in obligations],
                           "recorded_site_matches": matches})
    return candidates


def _check_sidecar(graph: dict, sidecar: dict, digest: str, source: tuple[str, str], catalogs: dict) -> None:
    schema = json.loads(Path(__file__).with_name("m1-sidecar.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(schema).validate(sidecar)
    if (sidecar["source"]["version"], sidecar["source"]["commit"]) != source:
        raise ValueError("sidecar kernel version/full commit mismatch with the repository pin")
    if sidecar["graph_sha256"] != digest:
        raise ValueError("sidecar graph fingerprint mismatch; annotations need review against this graph")
    if sidecar["extraction_claim"]["generator"] != graph["generator"]:
        raise ValueError("sidecar extraction generator does not match graph")
    seen = set()
    for site in sidecar["sites"]:
        key = (site["root"], site["rule_id"], site["obligation_id"], site["function"],
               site["event_index"], site["object"])
        if key in seen:
            raise ValueError("duplicate hand-reviewed site binding")
        seen.add(key)
        if site["root"] not in graph["roots"]:
            raise ValueError("sidecar site root is not a graph root")
        node = graph["nodes"].get(site["function"])
        if node is None or node["kind"] not in ("kfunc", "internal"):
            raise ValueError("sidecar site function is missing or opaque")
        if site["function"] not in _reachable(graph, site["root"], sequenced=True):
            raise ValueError("sidecar function is not reachable through recorded direct call sites")
        events = node.get("events", [])
        # JSON Schema integer includes integral floats such as 0.0. The schema
        # has already rejected fractional values/bools; index without mutating
        # the supplied annotation or rounding an unvalidated number.
        index = int(site["event_index"])
        if index >= len(events):
            raise ValueError("sidecar site event is missing; unordered writes are insufficient")
        event = events[index]
        if (node.get("file") != site["file"] or event.get("line") != site["line"]
                or event["kind"] != site["access_kind"] or event.get("field") != site["field"]):
            raise ValueError("sidecar site does not match exact function/file/line/field/access kind")
        ref = site["reference"]
        if (not _relative_source(site["file"]) or ref["file"] != site["file"]
                or ref["symbol"] != site["function"] or not ref["line"] <= site["line"] <= ref["end_line"]):
            raise ValueError("sidecar source reference does not cover its exact site")
        if event.get("expr") != site["object"]:
            raise ValueError("sidecar object must match the recorded expression; unresolved aliases are unsupported")
        _check_catalog_site(site, catalogs)


def preflight(callgraph: dict | None = None, sidecar: dict | None = None, *,
              catalogs: list[dict] | None = None) -> dict:
    """Validate handoff consistency and emit UNKNOWN readiness coverage.

    Never calls an analyzer, authenticates publication or compiles a catalog
    obligation. Even a matching site/URL/hash is insufficient to establish any
    predicate, lock, reachability or completeness fact. Inputs are not modified.
    """
    require_compatible_dependencies()
    source = repository_source()
    catalog_index = _catalog_index(catalogs, source)
    blockers = {"catalog_policy_adapter_pending", "analyzer_dispatch_pending",
                "reviewed_cfg_dominance_and_alias_evidence_missing", "event_completeness_not_verified",
                "configuration_provenance_not_verified", "catalog_semantics_not_verified"}
    digest = None
    if callgraph is None:
        if sidecar is not None:
            raise ValueError("a sidecar requires its exact callgraph")
        blockers.add("extraction_input_missing")
    else:
        validate("callgraph", callgraph)
        if callgraph["kernel_version"] != source[0]:
            raise ValueError("kernel version mismatch with KERNEL_VERSION")
        if callgraph.get("kernel_commit") != source[1]:
            raise ValueError("missing or mismatched full kernel commit; KERNEL_COMMIT is required")
        if set(callgraph["roots"]) - callgraph["nodes"].keys():
            raise ValueError("graph roots missing from nodes")
        digest = graph_fingerprint(callgraph)
        blockers.add("extraction_publication_and_source_not_verified")
        if callgraph.get("illustrative", False):
            blockers.add("illustrative_input")
    if sidecar is None:
        blockers.add("hand_reviewed_sidecar_missing")
    else:
        _check_sidecar(callgraph, sidecar, digest, source, catalog_index)
        blockers.add("annotation_semantics_and_object_bindings_not_verified")
        if not sidecar["extraction_claim"].get("config_sha256"):
            blockers.add("configuration_digest_input_missing")
    if sidecar is None:
        blockers.add("configuration_digest_input_missing")

    findings = []
    coverage = []
    for root in TARGET_ROOTS:
        present = callgraph is not None and root in callgraph["roots"]
        reasons = set(blockers)
        facts = _input_facts(callgraph, root)
        if not present:
            reasons.add("requested_root_not_extracted")
        elif callgraph["nodes"][root]["kind"] != "kfunc":
            reasons.add("requested_root_not_expanded_as_kfunc")
        if facts["opaque_or_missing_functions"]:
            reasons.add("opaque_or_missing_function_effects")
        if facts["functions_without_events"]:
            reasons.add("ordered_events_missing")
        if facts["unsequenced_call_sites"] or facts["unordered_fields"]:
            reasons.add("unsequenced_metadata_present")
        if facts["indirect_call_sites"]:
            reasons.add("indirect_call_effects_unknown")
        candidates = {family: _catalog_candidates(catalog_index, family, root, facts) for family in ("I1", "I3")}
        coverage.append({"root": root, "present_in_graph_roots": present, "input_facts": facts,
                         "catalog_candidates": candidates, "blockers": sorted(reasons | {
                             f"catalog_family_unavailable:{family}" for family in ("I1", "I3")
                             if not candidates[family]})})
        for family in ("I1", "I3"):
            family_reasons = set(reasons)
            if not candidates[family]:
                family_reasons.add(f"catalog_family_unavailable:{family}")
            elif all(c["catalog_role"] == "entry_state" for c in candidates[family]):
                family_reasons.add("entry_context_facts_are_not_access_obligations")
            sites = [] if sidecar is None else [s for s in sidecar["sites"]
                if s["root"] == root and s["rule_id"].startswith(family + ".")]
            findings.append({
                "kfunc": root, "invariant": family, "verdict": "unknown",
                "enforcement": ["unknown"], "static_or_runtime": "unknown",
                "explanation": "Requested M1 coverage only; applicability is unknown. "
                               "No semantic analyzer or kernel access assessed.",
                "evidence": [{"function": root, "detail": "Missing or unverified integration inputs; "
                             "site bindings are untrusted claims, not semantic evidence.",
                    "record_kind": "requested_coverage", "applicability": "unknown",
                    "analysis_performed": False, "expected_kernel_commit": source[1],
                    "metadata_matches_repository_pin": callgraph is not None,
                    "source_verified": False, "publication_verified": False,
                    "configuration_verified": False, "catalog_requirements_verified": False,
                    "catalog_candidates": candidates[family],
                    "site_bindings_trusted": False,
                    "annotation_origin": sidecar["origin"] if sidecar is not None else None,
                    "runtime_results_included": False,
                    "graph_sha256": digest, "blockers": sorted(family_reasons), "site_bindings": sites}],
            })
    envelope = {"kernel_version": callgraph["kernel_version"] if callgraph is not None else "unknown",
                "findings": findings}
    if digest is not None:
        envelope["callgraph"] = "sha256:" + digest
    validate("findings", envelope)
    # Snapshot annotation dictionaries so callers cannot change evidence later.
    return json.loads(json.dumps({
        "format": "scxa.m1.preflight.v1", "status": "blocked", "analysis_performed": False,
        "expected_source": {"version": source[0], "commit": source[1]},
        "extraction": {"claim": sidecar["extraction_claim"] if sidecar is not None else None,
                       "input_present": callgraph is not None,
                       "metadata": {k: callgraph.get(k) for k in
                                    ("kernel_version", "kernel_commit", "generator", "illustrative")}
                                   if callgraph is not None else None,
                       "metadata_matches_repository_pin": callgraph is not None,
                       "publication_verified": False, "source_verified": False, "configuration_verified": False},
        "analyzers_called": [], "coverage": coverage,
        "annotations": {"provided": sidecar is not None,
                        "origin": "hand_reviewed_source_annotations", "semantics_evaluated": False,
                        "site_bindings_checked": len(sidecar["sites"]) if sidecar is not None else 0},
        "runtime_results": {"included": False, "correlation_performed": False},
        "static_findings": envelope,
    }, allow_nan=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--callgraph", type=Path, help="actual published Epic B graph; no fixture default")
    parser.add_argument("--sidecar", type=Path, help="separate proposed hand-reviewed site-binding sidecar")
    parser.add_argument("--catalog", type=Path, action="append",
                        help="one catalog per argument for structural binding; default: merged I1/I3 files")
    args = parser.parse_args(argv)
    try:
        graph = load_data(args.callgraph) if args.callgraph is not None else None
        sidecar = load_data(args.sidecar) if args.sidecar is not None else None
        catalogs = [load_data(path) for path in args.catalog] if args.catalog is not None else None
        print(json.dumps(preflight(graph, sidecar, catalogs=catalogs), indent=2, sort_keys=True, allow_nan=False))
        return 3  # Explicitly blocked; zero is reserved for future completed integration.
    except (jsonschema.ValidationError, jsonschema.SchemaError) as exc:
        print(f"scxa m1: {exc.json_path}: {exc.message}", file=sys.stderr)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        print(f"scxa m1: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
