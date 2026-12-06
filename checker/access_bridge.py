"""Opt-in I1 cpuperf access bridge. Real inputs, unverified analysis, UNKNOWN only."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path

import jsonschema
import yaml

from . import lockset
from .checkers import Finding, register
from .context import SOURCE_COMMIT, SOURCE_VERSION
from .enforcement import (
    AccessSite, Coverage, ExecutionPath, Mechanism, Observation,
    Provenance, RequirementKind, bind_catalog, classify, graph_digest, subject_digest,
)
from .enforcement_inputs import observe_lockset
from .lock_policy import LockIdentity, ProtectionPolicy, ProtectionRule
from .runner import ROOT, check, load_data, validate

KFUNC = "scx_bpf_cpuperf_set"
RULE = "I1.rq_scx.rq_lock"
OBLIGATION = "cpuperf_target"
FILE = "kernel/sched/ext.c"
LINE = 9458
FIELD = "rq.scx.cpuperf_target"


def _pending(detail: str, trace: dict) -> list[Finding]:
    """A declared obligation without an observed access is still accounted for."""
    return [{
        "kfunc": KFUNC, "invariant": "I1", "verdict": "unknown",
        "static_or_runtime": "unknown", "enforcement": ["unknown"],
        "explanation": detail + " Only the cpuperf_target access is in scope; no family safety claim.",
        "evidence": [{"function": KFUNC, "file": FILE, "line": LINE,
                      "detail": "Catalog-declared site; no matching access assessment.", "bridge": trace}],
    }]


def check_cpuperf(callgraph: dict, catalog: dict) -> list[Finding]:
    """C1 plugin: one configured access, never a complete I1/root assessment.

    There is deliberately no trusted-assurance, entry-lock, alias, CFG or
    completeness input. This adapter cannot export a definite classification.
    """
    validate("callgraph", callgraph)
    validate("catalog", catalog)
    pin = tuple((ROOT / name).read_text(encoding="utf-8").strip()
                for name in ("KERNEL_VERSION", "KERNEL_COMMIT"))
    if pin != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("access bridge supports only the pinned v7.1 version/full commit")
    for label, data in (("graph", callgraph), ("catalog", catalog)):
        if (data.get("kernel_version"), data.get("kernel_commit")) != pin:
            raise ValueError(f"{label} kernel version/full commit mismatch or missing")
    if KFUNC not in callgraph["roots"] or KFUNC not in callgraph["nodes"]:
        raise ValueError(f"configured root missing: {KFUNC}")
    rules = [r for family in catalog["invariants"] if family["id"] == "I1"
             for r in family["rules"] if r["id"] == RULE]
    if len(rules) != 1:
        raise ValueError("configured I1 rule missing or ambiguous")
    rule = rules[0]
    if rule.get("role") != "protection" or KFUNC not in rule["applies_to"]:
        raise ValueError("configured protection rule does not apply to this root")
    obligations = [o for o in rule.get("obligations", []) if o["id"] == OBLIGATION]
    if len(obligations) != 1:
        raise ValueError("configured obligation missing or ambiguous")
    obligation = obligations[0]
    access = obligation["access"]
    if (access["struct"] != "rq" or "scx.cpuperf_target" not in access["fields"]
            or access["op"] != "write" or not any(
                s["function"] == KFUNC and s["file"] == FILE
                and s["line"] <= LINE <= s.get("end_line", s["line"])
                for s in obligation["sites"])):
        raise ValueError("catalog no longer binds the configured field/kind/source site")
    trace = {
        "scope": "one_access_not_complete_I1", "rule_id": RULE, "obligation_id": OBLIGATION,
        "kernel_version": pin[0], "kernel_commit": pin[1],
        "graph_digest": graph_digest(callgraph), "catalog_digest": graph_digest(catalog),
        "input_generator": callgraph["generator"],
        "provenance_status": "metadata_matches_pin; extraction/source/configuration_not_verified",
        "analyzers_called": [],
    }
    body = callgraph["nodes"][KFUNC]
    matches = [(i, e) for i, e in enumerate(body.get("events", []))
               if (e.get("kind"), e.get("field"), e.get("line"), body.get("file"))
               == ("write", FIELD, LINE, FILE)]
    if body["kind"] != "kfunc" or len(matches) != 1:
        return _pending("The configured access is missing, opaque or ambiguous; coverage is UNKNOWN.", trace)
    index, event = matches[0]
    trace.update(event_index=index, extracted_event=dict(event), catalog_instance=access["instance"])
    site = AccessSite(KFUNC, FILE, LINE, index, FIELD, access["instance"])
    provenance = Provenance(pin[0], pin[1], trace["graph_digest"])
    subject = bind_catalog(catalog, KFUNC, RULE, site, provenance)
    catalog_blockers = subject.blockers
    # Rule-wide preconditions are not silently discharged by the obligation binder.
    subject = replace(subject, blockers=tuple(sorted(set(subject.blockers) | {
        "rule_level_preconditions_not_analyzed", "source_and_configuration_not_verified",
        "cfg_aliases_and_call_effects_not_verified", "I1_predicate_producer_missing",
    })))
    # This is a recorded root/access candidate, NOT a feasible or exhaustive path certificate.
    path = ExecutionPath("recorded_root_access_candidate", (KFUNC,))
    observations = []
    c3 = None
    locks = [r for r in subject.requirements if r.kind == RequirementKind.LOCK]
    # C3 is function/field scoped, so do not widen an exact-site policy to other writes.
    other_writes = [e for i, e in enumerate(body.get("events", []))
                    if i != index and e.get("kind") in ("write", "atomic") and e.get("field") == FIELD]
    blocked = (callgraph.get("illustrative", False) or catalog.get("illustrative", False)
               or rule["status"] != "source_verified" or bool(catalog_blockers) or bool(other_writes))
    # Compile only explicit held-lock requirements. These are required symbolic
    # identities, NOT bindings of any extracted lock event to an actual object.
    lock_rules = []
    for requirement in locks:
        descriptor = json.loads(requirement.expression)
        if (descriptor.get("state") != "held" or not descriptor.get("instance")
                or descriptor.get("mode") not in (None, "write", "exclusive")):
            blocked = True
            break
        lock_rules.append(ProtectionRule(KFUNC, FIELD, LockIdentity(
            "catalog_requirement:" + requirement.id)))
    if locks and not blocked:
        # Select a root without changing any node/event. Both fingerprints are
        # retained; this analysis view is not advertised as a new extraction.
        view = {**callgraph, "roots": [KFUNC]}
        c3 = lockset.analyze(view, ProtectionPolicy(tuple(lock_rules)),
                             provenance=lockset.Provenance(source_commit=pin[1]),
                             max_depth=8, max_work=2000)
        trace["analyzers_called"].append("C3.lockset.analyze")
        trace["analysis_view_digest"] = graph_digest(view)
        trace["analysis_view_roots"] = [KFUNC]
        trace["c3"] = {
            "condition_codes": sorted({c.code for c in c3.conditions}),
            "work": asdict(c3.work),
            "accesses": [{"event_index": a.site.event_index, "assessment": a.assessment.value,
                          "observed_lock": a.observed.value, "required_symbolic_lock": a.required_lock.name}
                         for a in c3.accesses if a.site.function == KFUNC and a.site.event_index == index],
        }
        for requirement in locks:
            observations.extend(observe_lockset(subject, requirement, path, c3))
    else:
        trace["c3_policy_status"] = "unsupported_or_untrusted; not compiled"
    for requirement in subject.requirements:
        if requirement.kind != RequirementKind.LOCK or c3 is None:
            observations.append(Observation(
                subject_digest(subject), requirement, path, site, provenance,
                Mechanism.LOCK if requirement.kind == RequirementKind.LOCK else Mechanism.GUARD,
                detail="No independently verified producer for this exact conjunct. "
                       "C4 GuardPolicy supports I3, not this I1 predicate; no surrogate rule is invented.",
            ))
    coverage = Coverage(provenance, subject_digest(subject), (path,),
                        gaps=("no_verified_path_or_mechanism_completeness",))
    result = classify(subject, tuple(observations), callgraph=callgraph, coverage=coverage)
    trace["analyzers_called"].append("C6.classify")
    finding = result.to_finding()
    if (finding["verdict"], finding["static_or_runtime"], finding["enforcement"]) != (
            "unknown", "unknown", ["unknown"]):
        raise ValueError("unverified access bridge cannot export a definite classification")
    finding["path"] = [KFUNC]
    finding["explanation"] = (
        "Access bridge on supplied graph: C3/C6 candidate reasoning only. "
        "One cpuperf_target access; no complete I1/root or kernel-safety verdict. "
        "UNKNOWN: " + ", ".join(result.reasons))
    finding["evidence"].append({"function": KFUNC, "file": FILE, "line": LINE,
                                "detail": "Recorded source event and unverified adapter scope.", "bridge": trace})
    return [finding]


def register_cpuperf() -> None:
    """Explicit opt-in only; duplicate I1 registrations remain an error."""
    register("I1", check_cpuperf)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--callgraph", type=Path, default=ROOT / "extractor/out/v7.1.callgraph.json")
    parser.add_argument("--catalog", type=Path, default=ROOT / "catalog/invariants/I1.yaml")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        graph, catalog = load_data(args.callgraph), load_data(args.catalog)
        register_cpuperf()
        findings = check(graph, catalog)
        output = {"kernel_version": graph["kernel_version"], "findings": findings,
                  "callgraph": "sha256:" + graph_digest(graph)}
        validate("findings", output)
        serialized = json.dumps(output, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized, encoding="utf-8")
        else:
            sys.stdout.write(serialized)
        return 3  # valid scoped UNKNOWN; never a success/safety signal
    except (jsonschema.ValidationError, jsonschema.SchemaError) as exc:
        print(f"access bridge: {exc.json_path}: {exc.message}", file=sys.stderr)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        print(f"access bridge: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
