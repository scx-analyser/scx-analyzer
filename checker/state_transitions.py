"""C5: explicit interprocedural model paths, never an inferred kernel trace."""
from dataclasses import asdict, dataclass, replace
import hashlib
import json

from .context import LockState, SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from .lock_policy import LockIdentity, require_name
from .lockset import AnalysisSite, Lockset
from .runner import ROOT, validate
from .state_policy import (
    Assessment, DsqKind, Explicit, Fact, Identity, ObjectKind, OpsState, OpsWord,
    Pointer, PointerState, Primitive, QseqRule, StatePolicy, catalog_bindings,
    integer, require_identity, typed_tuple,
)


class Action(Explicit):
    OPS = "ops_update"
    ACQUIRE = "ops_acquire_read"
    READ = "ops_plain_read"
    BUFFER = "buffer_insert"
    LIST_LINK = "list_link"
    PRIQ_LINK = "priq_link"
    LIST_UNLINK = "list_unlink"
    PRIQ_UNLINK = "priq_unlink"
    POINTER = "dsq_pointer"
    COUNT = "dsq_count"
    HOLDING = "holding_cpu_write"
    CLAIM_DSQ = "claim_holding_cpu_from_unlinked_DSQ"
    STEAL = "dequeue_clears_holding_cpu"
    RECHECK = "holding_cpu_recheck"
    LOCK = "lock"
    UNLOCK = "unlock"
    ASSERT = "lock_assertion"
    GUARD = "guard"
    DIAGNOSTIC = "diagnostic"
    CALL = "call"
    OPAQUE = "opaque"


class Decision(Explicit):
    CONTINUE = "continue"
    RETURN = "return"
    UNKNOWN = "unknown"


class Origin(Explicit):
    SYNTHETIC = "synthetic_model"
    REVIEWED = "hand_reviewed_model"
    UNVERIFIED = "unverified"


class Claim(Explicit):
    NONE = "no_claim_by_this_path"
    OWNED = "successful_dispatch_claim"
    RELEASED = "claim_released"
    UNKNOWN = "unknown"


class EdgeKind(Explicit):
    NEXT = "reviewed_next"
    CALL = "direct_call"
    RETURN = "reviewed_return"


@dataclass(frozen=True)
class Binding:
    expression: str
    identity: Identity

    def __post_init__(self):
        require_name(self.expression, "object expression")
        if not isinstance(self.identity, Identity):
            raise TypeError("binding needs a specific Identity")


@dataclass(frozen=True)
class TaskState:
    identity: Identity
    ops: OpsWord | None = None
    rq: Identity | None = None
    dsq: Pointer = Pointer()
    list_dsqs: tuple[Identity, ...] | None = None
    priq_dsqs: tuple[Identity, ...] | None = None
    holding_cpu: Pointer = Pointer()
    claim: Claim = Claim.NONE
    claim_cpu: Identity | None = None
    pending_link: Identity | None = None
    retained_source: Identity | None = None
    handoff_ready: Fact = Fact.UNKNOWN
    handoff_verified: Fact = Fact.UNKNOWN

    def __post_init__(self):
        require_identity(self.identity, ObjectKind.TASK)
        if self.ops is not None and not isinstance(self.ops, OpsWord):
            raise TypeError("task ops must be OpsWord or unknown")
        if self.rq is not None:
            require_identity(self.rq, ObjectKind.RQ)
        for pointer, kind in ((self.dsq, ObjectKind.DSQ), (self.holding_cpu, ObjectKind.CPU)):
            if not isinstance(pointer, Pointer):
                raise TypeError("explicit Pointer required")
            if pointer.state == PointerState.OBJECT:
                require_identity(pointer.object, kind)
        for links in (self.list_dsqs, self.priq_dsqs):
            if links is not None:
                typed_tuple(links, Identity, "DSQ links")
                for identity in links:
                    require_identity(identity, ObjectKind.DSQ)
        if not isinstance(self.claim, Claim):
            raise TypeError("explicit dispatch Claim required")
        if not isinstance(self.handoff_ready, Fact) or not isinstance(self.handoff_verified, Fact):
            raise TypeError("handoff state requires explicit Fact")
        if self.claim_cpu is not None:
            require_identity(self.claim_cpu, ObjectKind.CPU)
        for identity in (self.pending_link, self.retained_source):
            if identity is not None:
                require_identity(identity, ObjectKind.DSQ)


@dataclass(frozen=True)
class DsqState:
    identity: Identity
    count: int | None = None
    closed_world: bool = False
    pending_count: int = 0

    def __post_init__(self):
        require_identity(self.identity, ObjectKind.DSQ)
        if self.count is not None:
            integer(self.count, "DSQ count")
        if type(self.closed_world) is not bool or type(self.pending_count) is not int:
            raise TypeError("DSQ accounting needs explicit closed-world scope and integer debt")


@dataclass(frozen=True)
class DispatchEntry:
    id: str
    task: Identity
    destination: Identity
    qseq: int | None


@dataclass(frozen=True)
class Step:
    id: str
    site: AnalysisSite
    action: Action
    reference: SourceReference
    bindings: tuple[Binding, ...] = ()
    task: Identity | None = None
    dsq: Identity | None = None
    source_dsq: Identity | None = None
    cpu: Identity | None = None
    rq: Identity | None = None
    observed_rq: Identity | None = None
    word: OpsWord | None = None
    expected: OpsWord | None = None
    primitive: Primitive | None = None
    outcome: Fact = Fact.UNKNOWN
    custody: Fact = Fact.UNKNOWN
    buffer_id: str | None = None
    pointer: Pointer = Pointer()
    delta: int | None = None
    lock: LockIdentity | None = None
    execute: Fact = Fact.TRUE
    conditional: Fact = Fact.UNKNOWN
    decision: Decision = Decision.UNKNOWN
    read_from: str | None = None

    def __post_init__(self):
        require_name(self.id, "step identity")
        if not isinstance(self.site, AnalysisSite) or not isinstance(self.action, Action):
            raise TypeError("step needs C3 AnalysisSite and C5 Action")
        site = self.site
        typed_tuple(site.path, str, "call path")
        if not site.path or site.path[0] != site.root or site.path[-1] != site.function:
            raise ValueError("step path must connect its root and function")
        integer(site.line, "event line", 1)
        integer(site.event_index, "event index")
        require_name(site.file, "source file")
        import re
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", site.file) or ".." in site.file.split("/"):
            raise ValueError("source site must use a relative POSIX path")
        ref = self.reference
        if (not isinstance(ref, SourceReference) or ref.symbol != site.function or ref.file != site.file
                or not ref.line <= site.line <= ref.end_line):
            raise ValueError("step reference must cover the exact function/file/line")
        typed_tuple(self.bindings, Binding, "bindings")
        if len({b.expression for b in self.bindings}) != len(self.bindings):
            raise ValueError("duplicate object expression binding")
        for value, kind in ((self.task, ObjectKind.TASK), (self.dsq, ObjectKind.DSQ),
                            (self.source_dsq, ObjectKind.DSQ), (self.cpu, ObjectKind.CPU),
                            (self.rq, ObjectKind.RQ), (self.observed_rq, ObjectKind.RQ)):
            if value is not None:
                require_identity(value, kind)
        for value in (self.word, self.expected):
            if value is not None and not isinstance(value, OpsWord):
                raise TypeError("ops values must be OpsWord")
        for value in (self.outcome, self.custody, self.execute, self.conditional):
            if not isinstance(value, Fact):
                raise TypeError("explicit Fact required")
        if self.primitive is not None and not isinstance(self.primitive, Primitive):
            raise TypeError("explicit atomic Primitive required")
        if not isinstance(self.decision, Decision) or not isinstance(self.pointer, Pointer):
            raise TypeError("explicit Decision/Pointer required")
        if self.lock is not None and not isinstance(self.lock, LockIdentity):
            raise TypeError("lock must be C3 LockIdentity")
        if self.delta is not None and (type(self.delta) is not int or self.delta not in (-1, 1)):
            raise ValueError("count delta must be exactly -1 or +1")


@dataclass(frozen=True)
class FlowEdge:
    before: str
    after: str
    kind: EdgeKind
    reference: SourceReference
    cleanup_accounted: bool = False

    def __post_init__(self):
        for value in (self.before, self.after):
            require_name(value, "flow edge step identity")
        if not isinstance(self.kind, EdgeKind) or not isinstance(self.reference, SourceReference):
            raise TypeError("flow edge requires typed kind and source reference")
        if type(self.cleanup_accounted) is not bool:
            raise TypeError("cleanup accounting must be bool")


@dataclass(frozen=True)
class PathEvidence:
    origin: Origin = Origin.UNVERIFIED
    events_complete: bool = False
    edges_complete: bool = False
    bindings_verified: bool = False
    cleanup_verified: bool = False
    gaps: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    interference_accounted: bool = False

    def __post_init__(self):
        if not isinstance(self.origin, Origin):
            raise TypeError("explicit path origin required")
        for value in (self.events_complete, self.edges_complete, self.bindings_verified,
                      self.cleanup_verified, self.interference_accounted):
            if type(value) is not bool:
                raise TypeError("path completeness fields must be bool")
        typed_tuple(self.gaps, str, "path gaps")
        typed_tuple(self.assumptions, str, "path assumptions")


@dataclass(frozen=True)
class ModeledPath:
    id: str
    root: str
    cpu: Identity
    steps: tuple[Step, ...]
    edges: tuple[FlowEdge, ...]
    tasks: tuple[TaskState, ...]
    dsqs: tuple[DsqState, ...] = ()
    locks: Lockset = Lockset()
    lock_objects: tuple[tuple[LockIdentity, Identity], ...] = ()
    evidence: PathEvidence = PathEvidence()

    def __post_init__(self):
        require_name(self.id, "path identity")
        require_name(self.root, "root")
        require_identity(self.cpu, ObjectKind.CPU)
        for value, kind, label in ((self.steps, Step, "steps"), (self.edges, FlowEdge, "edges"),
                                   (self.tasks, TaskState, "tasks"), (self.dsqs, DsqState, "DSQs")):
            typed_tuple(value, kind, label)
        if not isinstance(self.locks, Lockset) or not isinstance(self.evidence, PathEvidence):
            raise TypeError("path needs C3 Lockset and PathEvidence")
        for items, key in ((self.steps, lambda s: s.id), (self.tasks, lambda t: t.identity),
                           (self.dsqs, lambda d: d.identity)):
            if len({key(i) for i in items}) != len(items):
                raise ValueError("duplicate step/task/DSQ identity")
        typed_tuple(self.lock_objects, tuple, "lock-object bindings")
        for pair in self.lock_objects:
            if len(pair) != 2 or not isinstance(pair[0], LockIdentity) or not isinstance(pair[1], Identity):
                raise TypeError("lock bindings require C3 LockIdentity and object Identity")
        if len({p[0] for p in self.lock_objects}) != len(self.lock_objects):
            raise ValueError("duplicate lock-object binding")


@dataclass(frozen=True)
class Model:
    graph_digest: str
    paths: tuple[ModeledPath, ...]
    config_digest: str | None = None
    source_version: str = SOURCE_VERSION
    source_commit: str = SOURCE_COMMIT

    def __post_init__(self):
        typed_tuple(self.paths, ModeledPath, "modeled paths")
        if len({p.id for p in self.paths}) != len(self.paths):
            raise ValueError("duplicate path identity")
        import re
        for value in (self.graph_digest, self.config_digest):
            if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)):
                raise ValueError("graph/config fingerprint must be SHA-256")
        if self.graph_digest is None:
            raise ValueError("exact graph fingerprint required")


def graph_digest(graph):
    return hashlib.sha256(json.dumps(graph, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AccessAssessment:
    path_id: str
    step_id: str
    site: AnalysisSite
    action: Action
    field: str | None
    task: Identity | None
    assessment: Assessment
    reasons: tuple[str, ...]
    before: TaskState | None
    after: TaskState | None
    catalog_bindings: tuple[dict, ...] = ()


@dataclass(frozen=True)
class PathResult:
    id: str
    root: str
    origin: Origin
    accesses: tuple[AccessAssessment, ...]
    tasks: tuple[TaskState, ...]
    dsqs: tuple[DsqState, ...]
    locks: Lockset
    buffers: tuple[DispatchEntry, ...]
    synchronization: tuple[dict, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisResult:
    source_version: str
    source_commit: str
    graph_digest: str
    config_digest: str | None
    policy_id: str
    roots: tuple[tuple[str, str], ...]
    paths: tuple[PathResult, ...]

    def to_dict(self):
        return json.loads(json.dumps(asdict(self), allow_nan=False))

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"

    def to_findings(self):
        findings = []
        for path in self.paths:
            for access in path.accesses:
                site = access.site
                findings.append({
                    "kfunc": site.root, "invariant": "I2", "verdict": "unknown",
                    "enforcement": ["unknown"], "static_or_runtime": "unknown", "path": list(site.path),
                    "explanation": "C5 model-only assessment; no verified kernel counterexample or whole-kfunc safety claim.",
                    "evidence": [{"function": site.function, "file": site.file, "line": site.line,
                                  "detail": access.assessment.value, "c5": json.loads(json.dumps(asdict(access))),
                                  "origin": path.origin.value, "source_commit": self.source_commit,
                                  "declared_root_kind": dict(self.roots).get(site.root),
                                  "graph_digest": self.graph_digest, "config_digest": self.config_digest,
                                  "policy_id": self.policy_id}],
                })
            if path.gaps or not path.accesses:
                findings.append({"kfunc": path.root, "invariant": "I2", "verdict": "unknown",
                    "enforcement": ["unknown"], "static_or_runtime": "unknown",
                    "evidence": [{"function": path.root, "detail": "Incomplete or unassessed model path",
                                  "path_id": path.id, "gaps": list(path.gaps), "origin": path.origin.value,
                                  "graph_digest": self.graph_digest, "source_commit": self.source_commit}],
                    "explanation": "Missing model evidence is UNKNOWN, never an empty success."})
        covered = {path.root for path in self.paths}
        findings.extend({"kfunc": root, "invariant": "I2", "verdict": "unknown",
                         "enforcement": ["unknown"], "static_or_runtime": "unknown",
                         "explanation": "No modeled paths supplied for this requested root; no analysis claim."}
                        for root, _ in self.roots if root not in covered)
        validate("findings", {"kernel_version": self.source_version, "findings": findings})
        return findings


class _Engine:
    def __init__(self, graph, policy, model, path, catalog, max_steps):
        self.graph, self.policy, self.model, self.path, self.catalog = graph, policy, model, path, catalog
        self.tasks = {t.identity: t for t in path.tasks}
        self.dsqs = {d.identity: d for d in path.dsqs}
        self.locks, self.lock_objects = path.locks, dict(path.lock_objects)
        self.buffers, self.releases, self.synchronization = {}, {}, []
        self.accesses, self.gaps, self.max_steps = [], set(path.evidence.gaps), max_steps
        self.returned, self.acquired = set(), {}

    def uncertain(self, reason):
        self.gaps.add(reason)
        self.locks = Lockset()
        self.tasks = {i: replace(t, ops=None, dsq=Pointer(), list_dsqs=None, priq_dsqs=None,
                                holding_cpu=Pointer(), claim=Claim.UNKNOWN, claim_cpu=None,
                                pending_link=None, retained_source=None, handoff_ready=Fact.UNKNOWN,
                                handoff_verified=Fact.UNKNOWN) for i, t in self.tasks.items()}

    def event(self, step):
        site = step.site
        if site.root != self.path.root:
            raise ValueError("step root does not match modeled path")
        node = self.graph["nodes"].get(site.function)
        if node is None or node["kind"] in ("external", "boundary"):
            return None
        events = node.get("events", [])
        if site.event_index >= len(events):
            return None
        event = events[site.event_index]
        if node.get("file") != site.file or event.get("line") != site.line:
            raise ValueError("step does not match exact graph function/file/line/index")
        return event

    def held(self, identity):
        locks = [lock for lock, owner in self.lock_objects.items() if owner == identity]
        if len(locks) != 1:
            return Fact.UNKNOWN
        state = self.locks.state(locks[0])
        return Fact.TRUE if state == LockState.KNOWN_HELD else (
            Fact.FALSE if state == LockState.KNOWN_NOT_HELD else Fact.UNKNOWN)

    def protected(self, identity):
        spec = self.policy.dsq(identity)
        if spec is None or spec.kind == DsqKind.UNKNOWN or spec.lock is None:
            return Fact.UNKNOWN
        owner = spec.owning_rq if spec.kind == DsqKind.LOCAL else spec.identity
        if self.lock_objects.get(spec.lock) != owner:
            return Fact.UNKNOWN
        state = self.locks.state(spec.lock)
        return Fact.TRUE if state == LockState.KNOWN_HELD else (
            Fact.FALSE if state == LockState.KNOWN_NOT_HELD else Fact.UNKNOWN)

    def check(self, checks, fact, reason):
        checks.append((fact, reason))

    def task(self, step):
        if step.task is None:
            raise ValueError("task operation needs an explicit task identity")
        return self.tasks.get(step.task, TaskState(step.task))

    def binding(self, step, event):
        expr = event.get("expr")
        bindings = {b.expression: b.identity for b in step.bindings}
        expected = (step.task if event.get("field", "").startswith("task_struct.") else
                    step.dsq if event.get("field", "").startswith("scx_dispatch_q.") else None)
        if expected is not None:
            if expr is None or expr not in bindings:
                return Fact.UNKNOWN
            if bindings[expr] != expected:
                raise ValueError("access object binding mismatch; identities are not aliases")
        for identity in (step.task, step.dsq, step.source_dsq, step.cpu, step.rq, step.observed_rq):
            if identity is not None and identity not in bindings.values():
                return Fact.UNKNOWN
        return Fact.TRUE

    def validate_coverage(self):
        evidence = self.path.evidence
        if evidence.origin == Origin.UNVERIFIED or not all((
                evidence.events_complete, evidence.edges_complete, evidence.bindings_verified, evidence.cleanup_verified)):
            self.gaps.add("unverified_or_incomplete_path_evidence")
        if evidence.assumptions:
            self.gaps.add("untrusted_path_assumptions")
        if not evidence.interference_accounted:
            self.gaps.add("concurrent_interference_not_accounted")
        if self.model.config_digest is None:
            self.gaps.add("configuration_provenance_missing")
        if self.policy.draft:
            self.gaps.add("draft_policy_not_mandatory")
        if not self.policy.supported:
            self.gaps.add("unsupported_policy")
        if any(t.claim == Claim.OWNED for t in self.path.tasks):
            self.gaps.add("entry_dispatch_claim_not_derived_from_cmpxchg")
        for dsq in self.path.dsqs:
            if dsq.closed_world:
                if any(t.list_dsqs is None or t.priq_dsqs is None for t in self.path.tasks):
                    self.gaps.add("closed_world_entry_membership_unknown")
                elif dsq.count is not None:
                    members = sum(dsq.identity in set(t.list_dsqs) | set(t.priq_dsqs) for t in self.path.tasks)
                    if dsq.count != members:
                        self.gaps.add("closed_world_entry_count_inconsistent")
        if evidence.origin == Origin.SYNTHETIC and not self.graph.get("illustrative", False):
            raise ValueError("synthetic paths require an explicitly illustrative graph")
        seen = {}
        for position, step in enumerate(self.path.steps):
            ref = step.reference
            if (ref.source_version, ref.source_commit) != (self.model.source_version, self.model.source_commit):
                raise ValueError("step reference source version/full commit mismatch")
            key = step.site.path
            seen.setdefault(key, []).append(step.site.event_index)
            if step.action == Action.CALL and step.execute == Fact.TRUE:
                event = self.event(step) or {}
                following = self.path.steps[position + 1] if position + 1 < len(self.path.steps) else None
                if following is None or following.site.path != (*step.site.path, event.get("target")):
                    self.gaps.add("callee_events_not_modeled")
        for frame, indices in seen.items():
            node = self.graph["nodes"].get(frame[-1], {})
            if node.get("kind") in ("boundary", "external") or "events" not in node:
                self.gaps.add("boundary_or_missing_events")
            elif indices != list(range(len(node["events"]))):
                self.gaps.add("missing_repeated_or_unsequenced_events")
        adjacent = {(a.id, b.id) for a, b in zip(self.path.steps, self.path.steps[1:])}
        edges = {(e.before, e.after): e for e in self.path.edges}
        if len(edges) != len(self.path.edges) or edges.keys() != adjacent:
            self.gaps.add("missing_or_ambiguous_control_edges")
        for edge in self.path.edges:
            if (edge.reference.source_version, edge.reference.source_commit) != (
                    self.model.source_version, self.model.source_commit):
                raise ValueError("flow-edge source mismatch")
        if not self.path.steps:
            self.gaps.add("modeled_events_missing")

    def flow(self, previous, step, edge):
        if previous is None:
            if step.site.path != (self.path.root,):
                self.uncertain("missing_modeled_root_call_prefix")
            return
        if edge is None:
            self.uncertain("control_edge_not_established")
            return
        before, after = previous.site.path, step.site.path
        if before == after:
            if edge.kind != EdgeKind.NEXT or step.site.event_index <= previous.site.event_index:
                self.uncertain("unsupported_loop_or_flow_order")
        elif len(after) == len(before) + 1 and after[:-1] == before:
            event = self.event(previous) or {}
            if (edge.kind != EdgeKind.CALL or previous.action != Action.CALL or previous.execute != Fact.TRUE
                    or event.get("target") != after[-1] or not any(
                        e["kind"] == "direct" and e["target"] == after[-1] and e.get("line") == event.get("line")
                        for e in self.graph["nodes"].get(before[-1], {}).get("callees", []))):
                self.uncertain("unresolved_direct_call")
        elif len(before) == len(after) + 1 and before[:-1] == after:
            if edge.kind != EdgeKind.RETURN or not edge.cleanup_accounted:
                self.uncertain("unverified_return_cleanup")
            for lock in self.acquired.get(before, set()):
                if self.locks.state(lock) == LockState.KNOWN_HELD:
                    self.locks = self.locks.with_state(lock, LockState.UNKNOWN)
                    self.gaps.add("unverified_callee_lock_escape")
        else:
            self.uncertain("unsupported_call_stack_or_recursion")
        if len(set(after)) != len(after):
            self.uncertain("recursive_path_unsupported")

    def ops(self, step, event, checks):
        task, word = self.task(step), step.word
        if step.primitive not in (Primitive.SET, Primitive.RELEASE, Primitive.CMPXCHG) or word is None:
            raise ValueError("ops update requires primitive and desired OpsWord")
        if event.get("kind") != "atomic" or event.get("op") != step.primitive.value:
            raise ValueError("atomic primitive does not match exact event")
        old = task.ops
        if step.primitive == Primitive.CMPXCHG:
            if step.expected is None:
                raise ValueError("cmpxchg requires the full expected word")
            if step.outcome == Fact.UNKNOWN:
                self.check(checks, Fact.UNKNOWN, "cmpxchg_outcome_unknown_no_claim")
                self.tasks[task.identity] = replace(task, ops=None, claim=Claim.UNKNOWN, claim_cpu=None)
                return
            equal = (None if old is None or old.qseq is None or step.expected.qseq is None
                     else old == step.expected)
            if step.outcome == Fact.FALSE:
                attempt = next((t for t in self.policy.transitions if t.before == step.expected.state
                    and t.after == word.state and t.primitive == step.primitive
                    and t.function == step.site.function and t.line <= step.site.line <= t.end_line), None)
                if attempt is None:
                    self.check(checks, Fact.UNKNOWN, "unsupported_cmpxchg_attempt")
                elif attempt.needs_task_rq or attempt.needs_custody:
                    if attempt.needs_task_rq:
                        self.check(checks, self.held(task.rq), "dequeue_attempt_requires_specific_task_rq")
                    if attempt.needs_custody:
                        self.check(checks, step.custody, "dequeue_attempt_custody_unproven")
                if attempt is not None and attempt.qseq == QseqRule.DISPATCH:
                    entry = self.buffers.get(step.buffer_id)
                    self.check(checks, Fact.UNKNOWN if entry is None or entry.qseq is None or step.expected.qseq is None else (
                        Fact.TRUE if entry.task == task.identity and entry.qseq == step.expected.qseq else Fact.FALSE),
                        "failed_dispatch_attempt_still_requires_its_snapshot_guard")
                self.check(checks, Fact.UNKNOWN if equal is True else Fact.TRUE,
                           "failed_cmpxchg_preserves_memory_no_new_claim")
                # This operation does not write memory or acquire ownership.
                self.tasks[task.identity] = task
                return
            self.check(checks, Fact.TRUE if equal is True else Fact.UNKNOWN,
                       "successful_cmpxchg_expected_word_must_match")
        if old is None:
            self.check(checks, Fact.UNKNOWN, "entry_ops_state_unknown")
            self.tasks[task.identity] = replace(task, ops=word, claim=Claim.UNKNOWN, claim_cpu=None)
            return
        if old.bits != word.bits or (step.expected is not None and step.expected.bits != word.bits):
            self.check(checks, Fact.UNKNOWN, "atomic_long_width_mismatch")
        matches = [t for t in self.policy.transitions if t.before == old.state and t.after == word.state
                   and t.primitive == step.primitive and t.function == step.site.function
                   and t.line <= step.site.line <= t.end_line]
        transition = matches[0] if len(matches) == 1 else None
        self.check(checks, Fact.UNKNOWN if not self.policy.transitions else (
            Fact.TRUE if transition else Fact.FALSE), "transition_not_allowed_at_this_source_site")
        if transition is not None:
            if transition.needs_task_rq:
                self.check(checks, self.held(task.rq), "specific_task_rq_lock_required")
            if transition.needs_custody:
                self.check(checks, step.custody, "dequeue_custody_precondition_unproven")
            if transition.qseq == QseqRule.PRESERVE:
                self.check(checks, Fact.UNKNOWN if old.qseq is None or word.qseq is None else (
                    Fact.TRUE if old.qseq == word.qseq else Fact.FALSE), "QSEQ_not_preserved")
            if transition.qseq in (QseqRule.CLEAR, QseqRule.DISPATCH):
                self.check(checks, Fact.UNKNOWN if word.qseq is None else (
                    Fact.TRUE if word.qseq == 0 else Fact.FALSE), "exit_or_DISPATCHING_must_clear_QSEQ")
            if transition.qseq == QseqRule.NEW:
                self.check(checks, Fact.UNKNOWN if word.qseq is None else Fact.TRUE, "new_QSEQ_unknown")
                self.check(checks, Fact.UNKNOWN if old.qseq is None else (
                    Fact.TRUE if old.qseq == 0 else Fact.FALSE), "NONE_entry_word_must_be_zero")
            if transition.qseq == QseqRule.DISPATCH:
                entry = self.buffers.get(step.buffer_id)
                self.check(checks, Fact.UNKNOWN if entry is None or entry.qseq is None or old.qseq is None else (
                    Fact.TRUE if entry.task == task.identity and entry.qseq == old.qseq else Fact.FALSE),
                    "dispatch_snapshot_QSEQ_mismatch_or_missing")
            if old.state == OpsState.DISPATCHING and not transition.recovery:
                self.check(checks, Fact.UNKNOWN if old.qseq is None else (
                    Fact.TRUE if old.qseq == 0 else Fact.FALSE), "DISPATCHING_word_must_have_zero_QSEQ")
                self.check(checks, Fact.TRUE if task.claim == Claim.OWNED and task.claim_cpu == self.path.cpu else
                           Fact.UNKNOWN, "DISPATCHING_entry_does_not_prove_this_CPU_owns_task")
                links = None if task.list_dsqs is None or task.priq_dsqs is None else (
                    set(task.list_dsqs) | set(task.priq_dsqs))
                destination = self.dsqs.get(task.dsq.object) if task.dsq.state == PointerState.OBJECT else None
                linked = (task.dsq.state == PointerState.OBJECT and links == {task.dsq.object}
                          and destination is not None and destination.closed_world and destination.pending_count == 0)
                handoff = (Fact.TRUE if task.holding_cpu == Pointer.to(self.path.cpu) or linked else
                           Fact.UNKNOWN if links is None or task.dsq.state == PointerState.UNKNOWN or
                           task.holding_cpu.state == PointerState.UNKNOWN else Fact.FALSE)
                self.check(checks, handoff, "release_requires_published_DSQ_or_holding_CPU_handoff")
        claim, cpu = task.claim, task.claim_cpu
        if step.primitive == Primitive.CMPXCHG and word.state == OpsState.DISPATCHING:
            safe = transition is not None and not self.gaps and all(f == Fact.TRUE for f, _ in checks)
            claim, cpu = (Claim.OWNED, self.path.cpu) if safe else (Claim.UNKNOWN, None)
        elif word.state == OpsState.NONE:
            claim, cpu = Claim.RELEASED, None
        ready = task.handoff_ready
        if old.state == OpsState.DISPATCHING and word.state == OpsState.NONE:
            ready = (Fact.TRUE if step.primitive == Primitive.RELEASE and
                     task.holding_cpu == Pointer.to(self.path.cpu) and not self.gaps
                     and all(f == Fact.TRUE for f, _ in checks) else Fact.UNKNOWN)
        self.tasks[task.identity] = replace(task, ops=word, claim=claim, claim_cpu=cpu, handoff_ready=ready)
        if step.primitive in (Primitive.RELEASE, Primitive.CMPXCHG):
            self.releases[step.id] = (task.identity, word)
        if transition is not None and transition.recovery:
            self.check(checks, Fact.TRUE, "source_WARN_recovery_not_normal_edge")

    def membership(self, step, checks):
        task = self.task(step)
        if step.dsq is None:
            raise ValueError("membership operation requires exact DSQ")
        self.check(checks, self.protected(step.dsq), "exact_local_rq_or_nonlocal_dsq_lock_required")
        is_list = step.action in (Action.LIST_LINK, Action.LIST_UNLINK)
        links = task.list_dsqs if is_list else task.priq_dsqs
        other = task.priq_dsqs if is_list else task.list_dsqs
        linking = step.action in (Action.LIST_LINK, Action.PRIQ_LINK)
        if links is None or other is None:
            self.check(checks, Fact.UNKNOWN, "linkage_state_unknown")
        links, other = links or (), other or ()
        before_members = set(links) | set(other)
        pending, retained = task.pending_link, task.retained_source
        if linking:
            if not self.policy.synthetic and step.site.function == "move_local_task_to_local_dsq":
                destination = self.policy.dsq(step.dsq)
                source = self.policy.dsq(step.source_dsq)
                self.check(checks, Fact.UNKNOWN if destination is None or destination.kind == DsqKind.UNKNOWN else (
                    Fact.TRUE if destination.kind == DsqKind.LOCAL and task.rq == destination.owning_rq else Fact.FALSE),
                    "local_relink_requires_destination_task_rq")
                self.check(checks, Fact.TRUE if source is not None and source.kind == DsqKind.NONLOCAL else Fact.UNKNOWN,
                           "local_relink_source_DSQ_kind_unresolved")
            self.check(checks, Fact.FALSE if links else Fact.TRUE, "link_node_already_linked")
            self.check(checks, Fact.FALSE if before_members - {step.dsq} else Fact.TRUE,
                       "simultaneous_membership_in_distinct_DSQS")
            if pending is None:
                if step.source_dsq is not None:
                    self.check(checks, Fact.UNKNOWN if task.dsq.state == PointerState.UNKNOWN else (
                        Fact.TRUE if task.dsq == Pointer.to(step.source_dsq) and not before_members else Fact.FALSE),
                        "retained_source_relink_precondition")
                    self.check(checks, self.protected(step.source_dsq), "retained_source_protection_required")
                    retained = step.source_dsq
                else:
                    self.check(checks, Fact.UNKNOWN if task.dsq.state == PointerState.UNKNOWN else (
                        Fact.TRUE if task.dsq == Pointer.null() and not before_members else Fact.FALSE),
                        "fresh_enqueue_requires_empty_membership_and_NULL_pointer")
                pending = step.dsq
            elif pending != step.dsq:
                self.check(checks, Fact.FALSE, "different_pending_destination")
            links = (*links, step.dsq)
            debt = 1 if step.dsq not in before_members else 0
        else:
            self.check(checks, Fact.TRUE if step.dsq in links else Fact.FALSE, "unlink_node_not_on_this_DSQ")
            links = tuple(i for i in links if i != step.dsq)
            debt = -1 if step.dsq in before_members and step.dsq not in set(links) | set(other) else 0
        values = {"list_dsqs" if is_list else "priq_dsqs": links,
                  "pending_link": pending, "retained_source": retained}
        self.tasks[task.identity] = replace(task, **values)
        dsq = self.dsqs.get(step.dsq, DsqState(step.dsq))
        self.dsqs[step.dsq] = replace(dsq, pending_count=dsq.pending_count + debt)

    def apply(self, step, event, checks):
        task = self.task(step) if step.task is not None else None
        if step.action == Action.OPS:
            self.ops(step, event, checks)
        elif step.action in (Action.ACQUIRE, Action.READ):
            required = Primitive.ACQUIRE if step.action == Action.ACQUIRE else Primitive.READ
            if task is None or step.primitive != required or event.get("op") != required.value:
                raise ValueError("acquire read requires its exact task and primitive")
            if step.word is None:
                self.check(checks, Fact.UNKNOWN, "acquire_observed_word_unknown")
            changed = step.word != task.ops
            lost_claim = changed and task.claim == Claim.OWNED
            self.tasks[task.identity] = replace(task, ops=step.word,
                claim=Claim.UNKNOWN if lost_claim else task.claim,
                claim_cpu=None if lost_claim else task.claim_cpu,
                handoff_verified=Fact.UNKNOWN if changed else task.handoff_verified)
            release = self.releases.get(step.read_from)
            paired = (not self.gaps and step.action == Action.ACQUIRE
                      and release == (task.identity, step.word) and step.word is not None)
            self.synchronization.append({"step": step.id, "read_from": step.read_from,
                                         "release_acquire_under_model": Fact.TRUE if paired else Fact.UNKNOWN})
        elif step.action == Action.BUFFER:
            if task is None or step.dsq is None or step.buffer_id is None:
                raise ValueError("buffer insertion requires task/destination/entry ID")
            require_name(step.buffer_id, "buffer entry")
            if step.buffer_id in self.buffers:
                raise ValueError("duplicate dispatch buffer entry identity")
            qseq = task.ops.qseq if task.ops is not None else None
            self.buffers[step.buffer_id] = DispatchEntry(step.buffer_id, task.identity, step.dsq, qseq)
            self.check(checks, Fact.TRUE if qseq is not None else Fact.UNKNOWN, "buffer_snapshot_unknown")
            # Capturing a dispatch entry never changes ops_state or grants a claim.
        elif step.action in (Action.LIST_LINK, Action.PRIQ_LINK, Action.LIST_UNLINK, Action.PRIQ_UNLINK):
            self.membership(step, checks)
        elif step.action == Action.POINTER:
            if task is None or step.pointer.state == PointerState.UNKNOWN:
                raise ValueError("pointer write requires a task and explicit target/NULL")
            links = None if task.list_dsqs is None or task.priq_dsqs is None else (
                set(task.list_dsqs) | set(task.priq_dsqs))
            self.check(checks, Fact.UNKNOWN if links is None else (
                Fact.TRUE if (not links if step.pointer.state == PointerState.NULL else
                              links == {step.pointer.object}) else Fact.FALSE), "pointer_and_linkage_disagree")
            target = step.pointer.object if step.pointer.state == PointerState.OBJECT else (
                task.dsq.object if task.dsq.state == PointerState.OBJECT else None)
            self.check(checks, self.protected(target) if target is not None else Fact.UNKNOWN,
                       "pointer_protecting_lock_unknown_or_missing")
            if step.pointer.state == PointerState.NULL:
                self.check(checks, self.held(task.rq), "clearing_DSQ_pointer_requires_task_rq")
            if task.retained_source is not None:
                self.check(checks, self.protected(task.retained_source), "retained_source_lock_lost_before_pointer_commit")
            if step.pointer.state == PointerState.OBJECT:
                dsq = self.dsqs.get(step.pointer.object)
                self.check(checks, Fact.UNKNOWN if dsq is None or not dsq.closed_world else (
                    Fact.TRUE if dsq.pending_count == 0 else Fact.FALSE), "DSQ_count_update_unproven")
            self.tasks[task.identity] = replace(task, dsq=step.pointer, pending_link=None, retained_source=None)
        elif step.action == Action.COUNT:
            if step.dsq is None or step.delta is None:
                raise ValueError("count update requires exact DSQ and +/-1")
            self.check(checks, self.protected(step.dsq), "DSQ_count_protecting_lock_required")
            dsq = self.dsqs.get(step.dsq, DsqState(step.dsq))
            self.check(checks, Fact.UNKNOWN if not dsq.closed_world or dsq.count is None else (
                Fact.TRUE if dsq.pending_count == step.delta and dsq.count + step.delta >= 0 else Fact.FALSE),
                "closed_world_DSQ_accounting_not_established")
            self.dsqs[step.dsq] = replace(dsq, count=None if dsq.count is None or dsq.count + step.delta < 0
                                         else dsq.count + step.delta, pending_count=dsq.pending_count - step.delta)
        elif step.action in (Action.HOLDING, Action.CLAIM_DSQ, Action.STEAL):
            if task is None:
                raise ValueError("holding_cpu write requires task")
            ready = task.handoff_ready
            if step.action == Action.CLAIM_DSQ:
                if step.source_dsq is None or step.cpu is None:
                    raise ValueError("DSQ holding claim requires exact source DSQ and CPU")
                self.check(checks, self.protected(step.source_dsq), "source_DSQ_lock_required_for_holding_claim")
                self.check(checks, Fact.UNKNOWN if task.list_dsqs is None or task.priq_dsqs is None else (
                    Fact.TRUE if task.dsq == Pointer.to(step.source_dsq) and not task.list_dsqs and
                    not task.priq_dsqs else Fact.FALSE), "DSQ_claim_requires_retained_pointer_and_empty_nodes")
                self.check(checks, Fact.UNKNOWN if task.holding_cpu.state == PointerState.UNKNOWN else (
                    Fact.TRUE if task.holding_cpu == Pointer.null() else Fact.FALSE), "holding_claim_WARN_precondition")
                self.check(checks, Fact.TRUE if step.cpu == self.path.cpu else Fact.UNKNOWN, "specific_claiming_CPU_required")
                pointer, ready = Pointer.to(step.cpu), Fact.TRUE
            elif step.cpu is not None:
                self.check(checks, Fact.TRUE if task.claim == Claim.OWNED and task.claim_cpu == step.cpu else
                           Fact.UNKNOWN, "holding_cpu_requires_derived_dispatch_claim")
                self.check(checks, Fact.TRUE if task.ops is not None and task.ops.state == OpsState.DISPATCHING else
                           Fact.UNKNOWN, "holding_cpu_requires_current_DISPATCHING")
                pointer = Pointer.to(step.cpu)
                ready = Fact.FALSE
            else:
                self.check(checks, self.held(task.rq), "holding_cpu_clear_requires_specific_task_rq")
                if step.action != Action.STEAL:
                    self.check(checks, task.handoff_verified, "owned_handoff_continuation_not_established")
                pointer = Pointer.null()
                ready = Fact.FALSE
            self.tasks[task.identity] = replace(task, holding_cpu=pointer, handoff_ready=ready,
                                                handoff_verified=Fact.FALSE)
        elif step.action == Action.RECHECK:
            if task is None or step.rq is None:
                raise ValueError("holding recheck requires task and exact src_rq")
            self.check(checks, self.held(step.rq), "holding_recheck_requires_src_rq")
            if step.outcome == Fact.UNKNOWN:
                self.check(checks, Fact.UNKNOWN, "holding_recheck_outcome_unknown")
            elif step.outcome == Fact.TRUE:
                self.check(checks, task.handoff_ready, "handoff_marker_not_published_before_revalidation")
                self.check(checks, Fact.TRUE if step.cpu == self.path.cpu and step.pointer == Pointer.to(self.path.cpu)
                           and step.observed_rq == step.rq
                           else Fact.UNKNOWN, "holding_CPU_and_rq_revalidation_unproven")
                verified = Fact.TRUE if not self.gaps and all(f == Fact.TRUE for f, _ in checks) else Fact.UNKNOWN
                self.tasks[task.identity] = replace(task, holding_cpu=step.pointer, rq=step.observed_rq,
                                                    handoff_verified=verified)
            else:
                self.tasks[task.identity] = replace(task, handoff_verified=Fact.FALSE,
                                                    holding_cpu=step.pointer, rq=step.observed_rq)
            # A false recheck is legal; it grants no move/ownership fact.
        elif step.action in (Action.LOCK, Action.UNLOCK, Action.ASSERT):
            if step.lock is None:
                raise ValueError("lock operation needs a specific C3 lock identity")
            owner = self.lock_objects.get(step.lock)
            expr = event.get("expr")
            if owner is None or {b.expression: b.identity for b in step.bindings}.get(expr) != owner:
                self.check(checks, Fact.UNKNOWN, "lock_object_binding_unresolved")
                self.uncertain("lock_object_binding_unresolved")
            elif step.action == Action.ASSERT:
                expected = LockState.KNOWN_NOT_HELD if event["kind"] == "assert_not_held" else LockState.KNOWN_HELD
                observed = self.locks.state(step.lock)
                self.check(checks, Fact.UNKNOWN if observed == LockState.UNKNOWN else (
                    Fact.TRUE if observed == expected else Fact.FALSE), "lock_assertion_is_not_acquisition")
            elif event.get("op") is not None:
                self.check(checks, Fact.UNKNOWN, "conditional_or_unsupported_lock_primitive")
                self.uncertain("conditional_or_unsupported_lock_primitive")
            else:
                state = LockState.KNOWN_HELD if step.action == Action.LOCK else LockState.KNOWN_NOT_HELD
                old = self.locks.state(step.lock)
                if step.action == Action.LOCK:
                    for item in self.tasks.values():
                        if item.claim == Claim.OWNED and item.rq == owner:
                            self.check(checks, Fact.FALSE, "must_release_DISPATCHING_before_locking_task_rq")
                self.check(checks, Fact.FALSE if old == state else Fact.TRUE, "repeated_lock_acquire_or_release")
                self.locks = self.locks.with_state(step.lock, state)
                if step.action == Action.LOCK:
                    self.acquired.setdefault(step.site.path, set()).add(step.lock)
                else:
                    # Concurrent dequeue may win while a protecting lock is dropped.
                    self.tasks = {i: replace(t, holding_cpu=Pointer(), rq=None,
                                            handoff_verified=Fact.UNKNOWN) for i, t in self.tasks.items()}
        elif step.action in (Action.GUARD, Action.DIAGNOSTIC):
            if (step.action == Action.GUARD and event.get("action") != "return"):
                self.uncertain("fallback_or_continue_branch_effects_unmodeled")
            elif step.action == Action.DIAGNOSTIC and step.decision == Decision.RETURN:
                self.uncertain("diagnostic_name_does_not_prove_termination")
            elif step.decision == Decision.UNKNOWN:
                self.uncertain("control_or_diagnostic_semantics_unknown")
            elif step.decision == Decision.RETURN:
                self.returned.add(step.site.path)
            # A reviewed WARN continuation never creates a predicate or owner.
        elif step.action == Action.OPAQUE:
            self.uncertain("opaque_call_or_unsupported_effects")
        elif step.action == Action.CALL:
            node = self.graph["nodes"].get(event.get("target"), {})
            if node.get("kind") not in ("kfunc", "internal"):
                self.uncertain("opaque_call_or_unsupported_effects")

    def run(self):
        self.validate_coverage()
        edges = {(e.before, e.after): e for e in self.path.edges}
        previous = None
        for number, step in enumerate(self.path.steps):
            if number >= self.max_steps:
                self.uncertain("work_budget_exhausted")
            self.flow(previous, step, edges.get((previous.id, step.id)) if previous is not None else None)
            previous = step
            event = self.event(step)
            before = self.tasks.get(step.task)
            checks = []
            if event is None:
                self.uncertain("boundary_or_missing_event")
                event = {}
            if step.execute == Fact.FALSE:
                if step.conditional != Fact.FALSE and step.site.path not in self.returned:
                    self.uncertain("skipped_event_without_branch_evidence")
                continue
            if step.site.path in self.returned:
                self.uncertain("event_after_return_without_return_edge")
            if (step.execute == Fact.UNKNOWN or (event.get("cond") is not None and
                    step.action not in (Action.GUARD, Action.RECHECK) and step.conditional != Fact.TRUE)):
                self.uncertain("conditional_execution_unknown")
            if event:
                expected = {
                    Action.OPS: ("atomic", "task_struct.scx.ops_state"),
                    Action.ACQUIRE: ("atomic", "task_struct.scx.ops_state"),
                    Action.READ: ("atomic", "task_struct.scx.ops_state"),
                    Action.BUFFER: ("write", "scx_dsp_ctx.buf"),
                    Action.LIST_LINK: ("write", "task_struct.scx.dsq_list.node"),
                    Action.PRIQ_LINK: ("write", "task_struct.scx.dsq_priq"),
                    Action.LIST_UNLINK: ("write", "task_struct.scx.dsq_list.node"),
                    Action.PRIQ_UNLINK: ("write", "task_struct.scx.dsq_priq"),
                    Action.POINTER: ("write", "task_struct.scx.dsq"),
                    Action.COUNT: ("write", "scx_dispatch_q.nr"),
                    Action.HOLDING: ("write", "task_struct.scx.holding_cpu"),
                    Action.CLAIM_DSQ: ("write", "task_struct.scx.holding_cpu"),
                    Action.STEAL: ("write", "task_struct.scx.holding_cpu"),
                }.get(step.action)
                if expected is not None and (event.get("kind"), event.get("field")) != expected:
                    raise ValueError("modeled operation does not match exact field/access kind")
                control_kinds = {
                    Action.LOCK: ("lock",), Action.UNLOCK: ("unlock",),
                    Action.ASSERT: ("assert_held", "assert_not_held"), Action.GUARD: ("guard",),
                    Action.RECHECK: ("guard",), Action.DIAGNOSTIC: ("warn", "error"), Action.CALL: ("call",),
                }.get(step.action)
                if control_kinds is not None and event.get("kind") not in control_kinds:
                    raise ValueError("modeled control/lock action does not match exact event kind")
                self.check(checks, self.binding(step, event), "exact_task_DSQ_CPU_alias_binding_unproven")
                if step.action in (Action.OPS, Action.ACQUIRE, Action.READ, Action.BUFFER, Action.LIST_LINK, Action.PRIQ_LINK,
                                   Action.LIST_UNLINK, Action.PRIQ_UNLINK, Action.POINTER, Action.COUNT,
                                   Action.HOLDING, Action.CLAIM_DSQ, Action.STEAL):
                    field = event.get("field")
                    matches = [s for s in self.policy.sites if s.function == step.site.function and
                               s.line <= step.site.line <= s.end_line and s.field == field and s.kind == event.get("kind")]
                    valid_file = self.policy.synthetic or step.site.file == self.policy.source_file
                    self.check(checks, Fact.TRUE if matches and valid_file else Fact.UNKNOWN,
                               "unsupported_exact_field_or_source_site")
                operations = {
                    Action.LIST_LINK: ("list_add", "list_add_tail"), Action.PRIQ_LINK: ("rb_insert",),
                    Action.LIST_UNLINK: ("list_del",), Action.PRIQ_UNLINK: ("rb_erase",),
                    Action.COUNT: ("write_once",), Action.POINTER: ("set", "write_once"),
                    Action.HOLDING: ("set",),
                    Action.CLAIM_DSQ: ("set",), Action.STEAL: ("set",),
                }.get(step.action)
                if operations is not None and event.get("op") not in operations:
                    self.check(checks, Fact.UNKNOWN, "unsupported_state_mutation_primitive")
                if any(f == Fact.UNKNOWN for f, _ in checks):
                    self.uncertain("unproven_site_or_object_effect")
                elif number < self.max_steps:
                    self.apply(step, event, checks)
                if any(f == Fact.UNKNOWN for f, _ in checks):
                    self.gaps.add("unproven_step_preconditions")
            reasons = set(self.gaps) | {reason for fact, reason in checks if fact != Fact.TRUE}
            assessment = (Assessment.UNKNOWN if self.gaps or any(f == Fact.UNKNOWN for f, _ in checks) else
                          Assessment.INVALID if any(f == Fact.FALSE for f, _ in checks) else Assessment.VALID)
            if assessment == Assessment.VALID and any(r == "source_WARN_recovery_not_normal_edge" for _, r in checks):
                assessment = Assessment.RECOVERY
            bindings = ()
            if self.catalog is not None and event.get("field") and event.get("expr"):
                bindings = catalog_bindings(self.catalog, root=step.site.root, function=step.site.function,
                    file=step.site.file, line=step.site.line, field=event["field"],
                    kind=event["kind"], instance=event["expr"])
            self.accesses.append(AccessAssessment(self.path.id, step.id, step.site, step.action,
                event.get("field"), step.task, assessment, tuple(sorted(reasons)), before,
                self.tasks.get(step.task), bindings))
        if any(t.pending_link is not None for t in self.tasks.values()) or any(d.pending_count for d in self.dsqs.values()):
            self.gaps.add("unfinished_membership_transaction_or_scope")
        return PathResult(self.path.id, self.path.root, self.path.evidence.origin, tuple(self.accesses),
            tuple(self.tasks[k] for k in sorted(self.tasks)), tuple(self.dsqs[k] for k in sorted(self.dsqs)),
            self.locks, tuple(self.buffers[k] for k in sorted(self.buffers)), tuple(self.synchronization),
            tuple(sorted(self.gaps)))


def analyze(callgraph, policy, model, *, catalog=None, max_steps=10000):
    """Interpret explicit reviewed/synthetic paths independently; no implicit joins.

    Positive/negative assessments are conditional MODEL results. Every exported
    kernel finding remains UNKNOWN. Current B6 extraction is never auto-trusted.
    """
    validate("callgraph", callgraph)
    if not isinstance(policy, StatePolicy) or not isinstance(model, Model):
        raise TypeError("C5 requires StatePolicy and Model")
    integer(max_steps, "work budget", 1)
    pins = tuple((ROOT / name).read_text(encoding="utf-8").strip() for name in ("KERNEL_VERSION", "KERNEL_COMMIT"))
    if pins != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("C5 supports only the inspected pinned v7.1 commit")
    if (callgraph["kernel_version"], callgraph.get("kernel_commit")) != pins:
        raise ValueError("graph kernel version/full commit mismatch")
    if (policy.source_version, policy.source_commit) != pins or (model.source_version, model.source_commit) != pins:
        raise ValueError("policy/model source version/full commit mismatch")
    if model.graph_digest != graph_digest(callgraph):
        raise ValueError("model graph fingerprint mismatch")
    if {p.root for p in model.paths} - set(callgraph["roots"]):
        raise ValueError("modeled root is not a declared graph root")
    if set(callgraph["roots"]) - callgraph["nodes"].keys():
        raise ValueError("graph root missing from nodes")
    if catalog is not None:
        validate("catalog", catalog)
        if (catalog["kernel_version"], catalog.get("kernel_commit")) != pins:
            raise ValueError("catalog kernel version/full commit mismatch")
    graph = json.loads(json.dumps(callgraph, allow_nan=False))
    paths = tuple(_Engine(graph, policy, model, path, catalog, max_steps).run()
                  for path in sorted(model.paths, key=lambda p: p.id))
    return AnalysisResult(model.source_version, model.source_commit, model.graph_digest,
                          model.config_digest, policy.id,
                          tuple((r, graph["nodes"][r]["kind"]) for r in sorted(set(graph["roots"]))), paths)
