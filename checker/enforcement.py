"""C6: classify bound analysis evidence, never catalog expectations or event names.

This is a trusted Python-producer boundary, not a proof checker or JSON proof
loader. Current C2/C3/C4 observations are candidates and remain unverified.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from enum import StrEnum

from .checkers import Finding
from .context import SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from .runner import ROOT, validate


class _Explicit(StrEnum):
    def __bool__(self):
        raise TypeError(f"compare {type(self).__name__} explicitly")


class Classification(_Explicit):
    STATIC = "static"
    RUNTIME = "runtime"
    BOTH = "static+runtime"
    NONE = "none"
    UNKNOWN = "unknown"


class Mechanism(_Explicit):
    KFUNC_SET = "kfunc_set"
    VERIFIER = "verifier"
    LOCK = "lock"
    GUARD = "guard"
    ATOMIC = "atomic"
    SCX_ERROR = "scx_error"
    LOCKDEP = "lockdep"
    WARN = "warn"
    KF_MASK = "kf_mask"
    NONE = "none"
    UNKNOWN = "unknown"


class Fact(_Explicit):
    ESTABLISHED = "established"
    EXCLUDED = "excluded"
    UNKNOWN = "unknown"


class Assurance(_Explicit):
    UNVERIFIED = "unverified"
    MANUAL = "manual_annotation"
    SYNTHETIC = "synthetic_model"
    ANALYSIS = "verified_analysis"


class Basis(_Explicit):
    UNSUPPORTED = "unsupported"
    CONTEXT_AND_REGISTRATION = "context_and_registration"
    DEFINITE_LOCK = "definite_object_lock"
    DOMINANCE = "predicate_dominates_access"
    ATOMIC_SEMANTICS = "required_atomic_semantics"
    PREVENTS_ACCESS = "failing_path_prevents_access"
    CONTINUES = "failing_path_continues"
    DETECTION = "detection_only"
    EXHAUSTIVE_EXCLUSION = "exhaustive_exclusion"


class RequirementKind(_Explicit):
    CONTEXT = "calling_context"
    LOCK = "object_lock"
    PREDICATE = "access_predicate"
    ATOMIC = "atomic_semantics"


STATIC = frozenset((Mechanism.KFUNC_SET, Mechanism.VERIFIER))
RUNTIME = frozenset((Mechanism.LOCK, Mechanism.GUARD, Mechanism.ATOMIC, Mechanism.SCX_ERROR))
DETECTION = frozenset((Mechanism.LOCKDEP, Mechanism.WARN))
POSITIVE_BASIS = {
    Mechanism.KFUNC_SET: Basis.CONTEXT_AND_REGISTRATION,
    Mechanism.VERIFIER: Basis.CONTEXT_AND_REGISTRATION,
    Mechanism.LOCK: Basis.DEFINITE_LOCK,
    Mechanism.GUARD: Basis.DOMINANCE,
    Mechanism.ATOMIC: Basis.ATOMIC_SEMANTICS,
    Mechanism.SCX_ERROR: Basis.PREVENTS_ACCESS,
}
APPLICABLE = {
    RequirementKind.CONTEXT: STATIC | {Mechanism.GUARD, Mechanism.SCX_ERROR},
    RequirementKind.LOCK: frozenset((Mechanism.LOCK,)),
    RequirementKind.PREDICATE: frozenset((Mechanism.GUARD, Mechanism.SCX_ERROR)),
    RequirementKind.ATOMIC: frozenset((Mechanism.ATOMIC,)),
}


def _text(value, label):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{label} must be nonempty, trimmed text")


def _integer(value, label):
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a nonnegative integer")


def _tuple(value, kind, label):
    if not isinstance(value, tuple) or not all(isinstance(v, kind) for v in value):
        raise TypeError(f"{label} must be an immutable tuple of {kind.__name__}")


def graph_digest(graph: dict) -> str:
    """Same canonical digest as C4; hashing does not verify extraction."""
    return hashlib.sha256(json.dumps(graph, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Provenance:
    version: str
    commit: str
    graph_digest: str | None = None
    config_digest: str | None = None

    def __post_init__(self):
        _text(self.version, "kernel version")
        if not isinstance(self.commit, str) or not re.fullmatch(r"[0-9a-f]{40}", self.commit):
            raise ValueError("full kernel commit required")
        for value in (self.graph_digest, self.config_digest):
            if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)):
                raise ValueError("graph/config digest must be 64 lowercase hexadecimal characters")


@dataclass(frozen=True)
class AccessSite:
    function: str
    file: str
    line: int
    event_index: int
    field: str
    object: str
    kind: str = "write"

    def __post_init__(self):
        for name in ("function", "file", "field", "object"):
            _text(getattr(self, name), name)
        if self.object.casefold() in ("unknown", "tbd", "none", "null", "*", "?"):
            raise ValueError("access object must have an explicit identity, not an unknown/alias placeholder")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", self.file) or ".." in self.file.split("/"):
            raise ValueError("source file must be a relative POSIX path")
        _integer(self.line, "source line")
        _integer(self.event_index, "event index")
        if self.line == 0 or self.kind not in ("write", "atomic", "read"):
            raise ValueError("positive line and explicit write/atomic/read access required")


@dataclass(frozen=True, order=True)
class Requirement:
    id: str
    obligation_id: str
    expression: str
    kind: RequirementKind = RequirementKind.LOCK

    def __post_init__(self):
        for value in (self.id, self.obligation_id, self.expression):
            _text(value, "requirement identity/expression")
        if not isinstance(self.kind, RequirementKind):
            raise TypeError("requirement needs an explicit RequirementKind")


@dataclass(frozen=True)
class Expectation:
    expected: Classification
    mechanisms: tuple[Mechanism, ...]

    def __post_init__(self):
        if not isinstance(self.expected, Classification):
            raise TypeError("expected must be Classification")
        _tuple(self.mechanisms, Mechanism, "expected mechanisms")
        object.__setattr__(self, "mechanisms", tuple(sorted(set(self.mechanisms))))


@dataclass(frozen=True)
class Subject:
    """ONE access and all matching conjuncts of ONE explicit catalog rule.

    No rule-wide, family-wide or whole-kernel conclusion follows from this scope.
    """
    root: str
    family: str
    rule_id: str
    site: AccessSite
    requirements: tuple[Requirement, ...]
    provenance: Provenance
    expectation: Expectation
    blockers: tuple[str, ...] = ()

    def __post_init__(self):
        _text(self.root, "root")
        if (not isinstance(self.family, str) or not isinstance(self.rule_id, str)
                or not re.fullmatch(r"I[1-9][0-9]*", self.family)
                or not re.fullmatch(re.escape(self.family) + r"(?:\.[a-z][a-z0-9_]*)+", self.rule_id)):
            raise ValueError("explicit family and matching rule identity required")
        if not isinstance(self.site, AccessSite) or not isinstance(self.provenance, Provenance):
            raise TypeError("subject requires typed site and provenance")
        if not isinstance(self.expectation, Expectation):
            raise TypeError("catalog expectation must be separate typed metadata")
        _tuple(self.requirements, Requirement, "requirements")
        _tuple(self.blockers, str, "blockers")
        if not self.requirements or len({r.id for r in self.requirements}) != len(self.requirements):
            raise ValueError("nonempty, uniquely identified conjunctive requirements required")
        object.__setattr__(self, "requirements", tuple(sorted(self.requirements)))


@dataclass(frozen=True, order=True)
class ExecutionPath:
    id: str
    functions: tuple[str, ...]
    call_events: tuple[int, ...] = ()

    def __post_init__(self):
        _text(self.id, "path identity")
        _tuple(self.functions, str, "path functions")
        _tuple(self.call_events, int, "path call indices")
        if not self.functions or len(self.call_events) != len(self.functions) - 1:
            raise ValueError("path needs a call-event index for each caller/callee step")
        for function in self.functions:
            _text(function, "path function")
        for index in self.call_events:
            _integer(index, "call index")


@dataclass(frozen=True)
class Coverage:
    """Producer assurance of feasible paths, bindings, conjuncts and alternatives.

    ANALYSIS is reserved for an independently reviewed analysis producer; it is
    NOT obtained by reading a source_verified catalog or a manual sidecar.
    """
    provenance: Provenance
    subject_digest: str
    paths: tuple[ExecutionPath, ...]
    assurance: Assurance = Assurance.UNVERIFIED
    paths_complete: bool = False
    requirements_complete: bool = False
    alternatives_complete: bool = False
    gaps: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.provenance, Provenance) or not isinstance(self.assurance, Assurance):
            raise TypeError("coverage requires typed provenance and assurance")
        if not isinstance(self.subject_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", self.subject_digest):
            raise ValueError("coverage requires the exact subject digest")
        _tuple(self.paths, ExecutionPath, "paths")
        _tuple(self.gaps, str, "gaps")
        _tuple(self.assumptions, str, "assumptions")
        if len({p.id for p in self.paths}) != len(self.paths):
            raise ValueError("duplicate path identity")
        for name in ("paths_complete", "requirements_complete", "alternatives_complete"):
            if type(getattr(self, name)) is not bool:
                raise TypeError("coverage completeness fields must be bool")
        object.__setattr__(self, "paths", tuple(sorted(self.paths)))


@dataclass(frozen=True)
class Observation:
    subject_digest: str
    requirement: Requirement
    path: ExecutionPath
    site: AccessSite
    provenance: Provenance
    mechanism: Mechanism
    fact: Fact = Fact.UNKNOWN
    basis: Basis = Basis.UNSUPPORTED
    assurance: Assurance = Assurance.UNVERIFIED
    references: tuple[SourceReference, ...] = ()
    detail: str = "No independently verified mechanism evidence."

    def __post_init__(self):
        for value in (self.subject_digest, self.detail):
            _text(value, "observation identity/detail")
        for value, kind in ((self.requirement, Requirement), (self.path, ExecutionPath),
                            (self.site, AccessSite), (self.provenance, Provenance),
                            (self.mechanism, Mechanism), (self.fact, Fact),
                            (self.basis, Basis), (self.assurance, Assurance)):
            if not isinstance(value, kind):
                raise TypeError(f"observation requires {kind.__name__}")
        _tuple(self.references, SourceReference, "source references")
        for ref in self.references:
            AccessSite(ref.symbol, ref.file, ref.line, 0, "reference", "reference")
            _integer(ref.end_line, "reference end line")
            if ref.end_line < ref.line:
                raise ValueError("reversed source-reference range")
        object.__setattr__(self, "references", tuple(sorted(set(self.references),
                          key=lambda r: (r.file, r.symbol, r.line, r.end_line, r.source_version, r.source_commit))))

    @property
    def requirement_id(self):
        return self.requirement.id

    @property
    def path_id(self):
        return self.path.id


def subject_digest(subject: Subject) -> str:
    """Bind root/rule/obligations/site/objects/requirements/provenance, not expectation."""
    data = asdict(subject)
    del data["expectation"]
    return graph_digest(data)


@dataclass(frozen=True)
class Result:
    subject: Subject
    classification: Classification
    assurance: Assurance
    mechanisms: tuple[Mechanism, ...]
    observations: tuple[Observation, ...]
    coverage: Coverage | None
    reasons: tuple[str, ...]

    def to_dict(self) -> dict:
        return json.loads(json.dumps(asdict(self), allow_nan=False))

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"

    def to_finding(self) -> Finding:
        # Model classifications are evidence only, never production enforcement.
        exported = self.classification if self.assurance == Assurance.ANALYSIS else Classification.UNKNOWN
        mechs = self.mechanisms if exported != Classification.UNKNOWN else (Mechanism.UNKNOWN,)
        site = self.subject.site
        finding = {
            "kfunc": self.subject.root, "invariant": self.subject.family, "verdict": "unknown",
            "static_or_runtime": exported.value, "enforcement": [m.value for m in mechs],
            "explanation": "C6 classifies enforcement at one bound access; no invariant safety verdict.",
            "evidence": [{"function": site.function, "file": site.file, "line": site.line,
                          "detail": "Catalog expectation, observations, scope and classification remain separate.",
                          "c6": self.to_dict()}],
        }
        validate("findings", {"kernel_version": self.subject.provenance.version, "findings": [finding]})
        return finding


def bind_catalog(catalog: dict, root: str, rule_id: str, site: AccessSite,
                 provenance: Provenance) -> Subject:
    """Bind all matching obligation conjuncts; never compile context facts.

    Conditional applicability and merely observed requirements remain unsupported.
    This helper does not authenticate the catalog or verify source-level claims.
    """
    validate("catalog", catalog)
    if (catalog["kernel_version"], catalog.get("kernel_commit")) != (provenance.version, provenance.commit):
        raise ValueError("catalog kernel version/full commit mismatch")
    rules = [(f["id"], r) for f in catalog["invariants"] for r in f["rules"] if r["id"] == rule_id]
    if len(rules) != 1:
        raise ValueError("catalog rule missing or ambiguous")
    family, rule = rules[0]
    if root not in rule["applies_to"] and "*" not in rule["applies_to"]:
        raise ValueError("root outside catalog applicability")
    if rule.get("role") == "entry_state":
        raise ValueError("callback-entry facts are not field-protection obligations")
    blockers, requirements, ids = set(), [], set()
    if catalog.get("illustrative", False):
        blockers.add("illustrative_catalog")
    if rule["status"] != "source_verified":
        blockers.add("draft_catalog_rule")
    for obligation in rule.get("obligations", []):
        oid = obligation["id"]
        if oid in ids:
            raise ValueError("duplicate obligation identity")
        ids.add(oid)
        access = obligation["access"]
        overlaps = (site.kind == access["op"]
                   and site.field in {access["struct"] + "." + f for f in access["fields"]}
                   and any(s["function"] == site.function and s["file"] == site.file
                           and s["line"] <= site.line <= s.get("end_line", s["line"])
                           for s in obligation["sites"]))
        if not overlaps:
            continue
        if site.object != access["instance"]:
            blockers.add("catalog_object_alias_unresolved:" + oid)
            continue
        if obligation["basis"] not in ("checked", "documented"):
            blockers.add("requirement_not_established:" + oid)
        if "when" in obligation:
            blockers.add("conditional_applicability_unresolved:" + oid)
        for kind, entries in obligation.get("requires", {}).items():
            for index, entry in enumerate(entries):
                requirements.append(Requirement(f"{oid}/{kind}/{index}", oid,
                                    json.dumps(entry, sort_keys=True, separators=(",", ":")),
                                    RequirementKind.LOCK if kind == "locks" else RequirementKind.PREDICATE))
        if "ordering" in access:
            requirements.append(Requirement(f"{oid}/ordering", oid, access["ordering"], RequirementKind.ATOMIC))
    if not requirements:
        raise ValueError("no explicit bound obligation requirements for this access")
    expectation = Expectation(Classification(rule["enforcement"]["expected"]),
                              tuple(Mechanism(m) for m in rule["enforcement"]["mechanisms"]))
    return Subject(root, family, rule_id, site, tuple(requirements), provenance, expectation, tuple(sorted(blockers)))


def _graph_gaps(graph: dict, subject: Subject, paths: tuple[ExecutionPath, ...]) -> set[str]:
    gaps, nodes = set(), graph["nodes"]
    if subject.root not in graph["roots"] or subject.root not in nodes:
        return {"requested_root_missing"}
    if nodes[subject.root]["kind"] != "kfunc":
        gaps.add("root_not_expanded_as_kfunc")
    site = subject.site
    node = nodes.get(site.function)
    if node is None or node["kind"] in ("boundary", "external"):
        return {"access_function_missing_or_opaque"}
    events = node.get("events", [])
    if site.event_index >= len(events):
        return {"ordered_access_event_missing"}
    event = events[site.event_index]
    if (event.get("kind"), event.get("field"), event.get("line"), node.get("file")) != (
            site.kind, site.field, site.line, site.file):
        raise ValueError("access site does not match exact graph event")
    if event.get("expr") is None:
        gaps.add("access_object_binding_missing")
    elif event["expr"] != site.object:
        # Extracted source spellings are not canonical object identities.
        # A missing alias proof prevents every definite classification.
        gaps.add("access_object_alias_unresolved")
    if any(r.kind == RequirementKind.ATOMIC for r in subject.requirements) and site.kind != "atomic":
        gaps.add("atomic_requirement_on_nonatomic_access")
    if site.kind == "atomic" and event.get("op") not in {
            "read", "read_acquire", "set", "set_release", "cmpxchg", "inc", "dec",
            "set_bit", "clear_bit", "test_and_clear_bit"}:
        gaps.add("atomic_operation_semantics_unsupported")
    # Metadata hygiene only, not execution or CFG analysis. Inspect called
    # helpers too: an omitted side-effect call cannot disappear from coverage.
    pending, seen = [subject.root], set()
    while pending:
        function = pending.pop()
        if function in seen:
            continue
        seen.add(function)
        body = nodes.get(function)
        if body is None or body["kind"] in ("boundary", "external"):
            gaps.add("opaque_or_indirect_call_effects")
            continue
        if "events" not in body:
            gaps.add("ordered_events_missing")
        if not body.get("file"):
            gaps.add("path_source_file_missing")
        recorded = body.get("events", [])
        fields = {e.get("field") for e in recorded if e["kind"] in ("write", "atomic")}
        if set(body.get("writes", [])) - fields:
            gaps.add("unordered_access_metadata")
        calls = {(e.get("target"), e.get("line")) for e in recorded if e["kind"] == "call"}
        direct = {(e["target"], e.get("line")) for e in body["callees"] if e["kind"] == "direct"}
        if calls - direct:
            gaps.add("unresolved_call_event")
        for edge in body["callees"]:
            if (edge["target"], edge.get("line")) not in calls:
                gaps.add("unsequenced_call_metadata")
            if edge.get("line") is None:
                gaps.add("call_site_location_missing")
            if edge["kind"] != "direct":
                gaps.add("opaque_or_indirect_call_effects")
            else:
                pending.append(edge["target"])
    for path in paths:
        if path.functions[0] != subject.root or path.functions[-1] != site.function:
            raise ValueError("path does not connect the root to this exact access function")
        if len(set(path.functions)) != len(path.functions):
            gaps.add("recursive_path_unsupported")
        for caller, target, index in zip(path.functions, path.functions[1:], path.call_events):
            body = nodes.get(caller, {})
            calls = body.get("events", [])
            if index >= len(calls) or calls[index].get("kind") != "call" or calls[index].get("target") != target:
                gaps.add("recorded_direct_call_missing")
            elif calls[index].get("line") is None:
                gaps.add("call_site_location_missing")
            elif not any(e["kind"] == "direct" and e["target"] == target
                         and e.get("line") == calls[index].get("line") for e in body.get("callees", [])):
                gaps.add("direct_call_edge_missing")
    return gaps


def classify(subject: Subject, observations: tuple[Observation, ...] = (), *,
             callgraph: dict, coverage: Coverage | None = None) -> Result:
    """Classify an exact scoped demonstration under explicit producer assurance.

    Positive facts are existential per phase; absence requires exhaustive
    exclusion of every supported alternative. Both phases must be known for
    every requirement/path. Partial protection is UNKNOWN, never NONE or HOLDS.
    """
    if not isinstance(subject, Subject):
        raise TypeError("subject must be Subject")
    _tuple(observations, Observation, "observations")
    if coverage is not None and not isinstance(coverage, Coverage):
        raise TypeError("coverage must be Coverage")
    validate("callgraph", callgraph)
    expected = tuple((ROOT / name).read_text(encoding="utf-8").strip()
                     for name in ("KERNEL_VERSION", "KERNEL_COMMIT"))
    provenance = subject.provenance
    if expected != (SOURCE_VERSION, SOURCE_COMMIT) or (provenance.version, provenance.commit) != expected:
        raise ValueError("C6 requires the pinned v7.1 version and full commit")
    if (callgraph["kernel_version"], callgraph.get("kernel_commit")) != expected:
        raise ValueError("graph kernel version/full commit mismatch")
    if provenance.graph_digest is not None and provenance.graph_digest != graph_digest(callgraph):
        raise ValueError("graph fingerprint mismatch")
    reasons = set(subject.blockers)
    if provenance.graph_digest is None or provenance.config_digest is None:
        reasons.add("graph_or_configuration_provenance_missing")
    assurance = coverage.assurance if coverage is not None else Assurance.UNVERIFIED
    if coverage is None:
        reasons.add("coverage_missing")
    else:
        if coverage.provenance != provenance:
            raise ValueError("coverage source/graph/configuration mismatch")
        if coverage.subject_digest != subject_digest(subject):
            raise ValueError("coverage subject/root/rule/requirement scope mismatch")
        if assurance not in (Assurance.ANALYSIS, Assurance.SYNTHETIC):
            reasons.add("coverage_not_independently_verified")
        if assurance == Assurance.ANALYSIS and callgraph.get("illustrative", False):
            reasons.add("illustrative_graph_is_not_verified_analysis")
        if assurance == Assurance.SYNTHETIC and not callgraph.get("illustrative", False):
            raise ValueError("synthetic assurance requires an explicitly illustrative graph")
        if not coverage.paths or not coverage.paths_complete or not coverage.requirements_complete:
            reasons.add("paths_or_conjuncts_incomplete")
        reasons.update(coverage.gaps)
        if coverage.assumptions:
            reasons.add("untrusted_assumptions")
    paths = coverage.paths if coverage is not None else ()
    reasons.update(_graph_gaps(callgraph, subject, paths))
    by_key = {}
    requirements = {r.id: r for r in subject.requirements}
    path_ids = {p.id: p for p in paths}
    for item in observations:
        if item.provenance != provenance or item.site != subject.site:
            raise ValueError("observation source/configuration/site/object mismatch")
        if (item.subject_digest != subject_digest(subject)
                or requirements.get(item.requirement_id) != item.requirement
                or path_ids.get(item.path_id) != item.path):
            raise ValueError("observation outside declared requirement/path scope")
        for ref in item.references:
            if (ref.source_version, ref.source_commit) != expected:
                raise ValueError("observation source reference version/commit mismatch")
        key = (item.requirement_id, item.path_id, item.mechanism)
        if key in by_key:
            raise ValueError("duplicate or conflicting mechanism observation")
        by_key[key] = item
        if item.mechanism not in STATIC | RUNTIME | DETECTION:
            reasons.add("unsupported_mechanism:" + item.mechanism.value)
    supported = set()

    def phase(requirement, path, alternatives):
        facts = {}
        for mechanism in alternatives:
            item = by_key.get((requirement, path, mechanism))
            if (item is None or item.assurance != assurance or assurance not in (Assurance.ANALYSIS, Assurance.SYNTHETIC)
                    or not item.references):
                facts[mechanism] = Fact.UNKNOWN
            elif (item.fact == Fact.ESTABLISHED and item.basis == POSITIVE_BASIS[mechanism]
                  and mechanism in APPLICABLE[requirements[requirement].kind]):
                facts[mechanism] = Fact.ESTABLISHED
                supported.add(mechanism)
            elif (item.fact == Fact.EXCLUDED and item.basis == Basis.EXHAUSTIVE_EXCLUSION
                  and coverage is not None and coverage.alternatives_complete):
                facts[mechanism] = Fact.EXCLUDED
            else:
                facts[mechanism] = Fact.UNKNOWN
        if Fact.ESTABLISHED in facts.values():
            return Fact.ESTABLISHED
        if all(f == Fact.EXCLUDED for f in facts.values()):
            return Fact.EXCLUDED
        return Fact.UNKNOWN

    cells = [(phase(r.id, p.id, STATIC), phase(r.id, p.id, RUNTIME))
             for r in subject.requirements for p in paths]
    if not cells or any(Fact.UNKNOWN in cell for cell in cells):
        reasons.add("mechanism_alternatives_unresolved")
    protected = [Fact.ESTABLISHED in cell for cell in cells]
    if any(protected) and not all(protected):
        reasons.add("partially_protected_conjuncts_or_paths")
    classification = Classification.UNKNOWN
    if not reasons:
        if not any(protected):
            classification = Classification.NONE
        else:
            has_static = any(s == Fact.ESTABLISHED for s, _ in cells)
            has_runtime = any(r == Fact.ESTABLISHED for _, r in cells)
            classification = Classification.BOTH if has_static and has_runtime else (
                Classification.STATIC if has_static else Classification.RUNTIME)
    mechanisms = tuple(sorted(supported)) if classification not in (Classification.UNKNOWN, Classification.NONE) else (
        (Mechanism.NONE,) if classification == Classification.NONE else (Mechanism.UNKNOWN,))
    return Result(subject, classification, assurance, mechanisms,
                  tuple(sorted(observations, key=lambda o: (o.requirement_id, o.path_id, o.mechanism))),
                  coverage, tuple(sorted(reasons)))
