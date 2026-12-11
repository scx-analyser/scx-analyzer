"""C5 policy and value types. No catalog expectations become installed checks."""
from dataclasses import dataclass
from enum import IntEnum, StrEnum
import json
import re

from .context import SOURCE_COMMIT, SOURCE_VERSION
from .lock_policy import LockIdentity, require_name
from .runner import validate


class Explicit(StrEnum):
    def __bool__(self):
        raise TypeError(f"compare {type(self).__name__} explicitly")


class OpsState(IntEnum):
    NONE = 0
    QUEUEING = 1
    QUEUED = 2
    DISPATCHING = 3

    def __bool__(self):
        raise TypeError("compare OpsState explicitly")


class Primitive(Explicit):
    SET = "set"
    RELEASE = "set_release"
    CMPXCHG = "cmpxchg"
    ACQUIRE = "read_acquire"
    READ = "read"


class Assessment(Explicit):
    VALID = "valid_under_model"
    INVALID = "invalid_under_model"
    RECOVERY = "source_recovery_not_normal_transition"
    UNKNOWN = "unknown"


class Fact(Explicit):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class ObjectKind(Explicit):
    TASK = "task"
    RQ = "rq"
    DSQ = "dsq"
    CPU = "cpu"


@dataclass(frozen=True, order=True)
class Identity:
    kind: ObjectKind
    name: str

    def __post_init__(self):
        if not isinstance(self.kind, ObjectKind):
            raise TypeError("object identity needs ObjectKind")
        require_name(self.name, "object identity")


def require_identity(value, kind):
    if not isinstance(value, Identity) or value.kind != kind:
        raise TypeError(f"expected a specific {kind.value} identity")


def integer(value, label, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{label} must be an integer >= {minimum}")


def typed_tuple(value, kind, label):
    if not isinstance(value, tuple) or not all(isinstance(v, kind) for v in value):
        raise TypeError(f"{label} must be a tuple of {kind.__name__}")


@dataclass(frozen=True)
class OpsWord:
    """QSEQ is an UNSHIFTED sequence, independent of the low two state bits."""
    state: OpsState
    qseq: int | None = None
    bits: int = 64

    def __post_init__(self):
        if not isinstance(self.state, OpsState) or type(self.bits) is not int or self.bits not in (32, 64):
            raise TypeError("OpsWord needs OpsState and an explicit 32/64-bit width")
        if self.qseq is not None:
            integer(self.qseq, "QSEQ")
            if self.qseq >= 1 << (self.bits - 2):
                raise ValueError("QSEQ exceeds atomic_long_t width")

    @classmethod
    def decode(cls, value, *, bits):
        integer(value, "unsigned ops_state word")
        if type(bits) is not int or bits not in (32, 64) or value >= 1 << bits:
            raise ValueError("invalid atomic_long_t width/value")
        return cls(OpsState(value & 3), value >> 2, bits)

    def encode(self):
        if self.qseq is None:
            raise ValueError("unknown QSEQ cannot be encoded")
        return (self.qseq << 2) | int(self.state)


class PointerState(Explicit):
    UNKNOWN = "unknown"
    NULL = "null"
    OBJECT = "object"


@dataclass(frozen=True)
class Pointer:
    state: PointerState = PointerState.UNKNOWN
    object: Identity | None = None

    def __post_init__(self):
        if not isinstance(self.state, PointerState):
            raise TypeError("pointer needs PointerState")
        if (self.state == PointerState.OBJECT) != isinstance(self.object, Identity):
            raise ValueError("object pointer requires exactly one specific identity")
        if self.state != PointerState.OBJECT and self.object is not None:
            raise ValueError("unknown/null pointers cannot carry an object")

    @classmethod
    def null(cls):
        return cls(PointerState.NULL)

    @classmethod
    def to(cls, identity):
        return cls(PointerState.OBJECT, identity)


class DsqKind(Explicit):
    LOCAL = "local"
    NONLOCAL = "nonlocal"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DsqSpec:
    identity: Identity
    kind: DsqKind
    lock: LockIdentity | None
    owning_rq: Identity | None = None

    def __post_init__(self):
        require_identity(self.identity, ObjectKind.DSQ)
        if not isinstance(self.kind, DsqKind):
            raise TypeError("DSQ needs an explicit local/nonlocal/unknown kind")
        if self.lock is not None and not isinstance(self.lock, LockIdentity):
            raise TypeError("DSQ protector must be C3 LockIdentity")
        if self.owning_rq is not None:
            require_identity(self.owning_rq, ObjectKind.RQ)
        if self.kind == DsqKind.LOCAL and self.owning_rq is None:
            raise ValueError("local DSQ requires its specific owning rq")
        if self.kind == DsqKind.NONLOCAL and self.owning_rq is not None:
            raise ValueError("nonlocal DSQ does not have a local-rq protector")


class QseqRule(Explicit):
    NEW = "new_sequence"
    PRESERVE = "preserve"
    CLEAR = "clear"
    DISPATCH = "dispatch_snapshot_and_clear"


@dataclass(frozen=True)
class Transition:
    before: OpsState
    after: OpsState
    primitive: Primitive
    function: str
    line: int
    end_line: int
    qseq: QseqRule
    needs_task_rq: bool = False
    needs_custody: bool = False
    recovery: bool = False

    def __post_init__(self):
        for value, kind in ((self.before, OpsState), (self.after, OpsState),
                            (self.primitive, Primitive), (self.qseq, QseqRule)):
            if not isinstance(value, kind):
                raise TypeError(f"transition requires {kind.__name__}")
        require_name(self.function, "transition function")
        integer(self.line, "transition line", 1)
        integer(self.end_line, "transition end line", self.line)
        for value in (self.needs_task_rq, self.needs_custody, self.recovery):
            if type(value) is not bool:
                raise TypeError("transition qualifiers must be bool")


@dataclass(frozen=True, order=True)
class FieldSite:
    function: str
    line: int
    end_line: int
    field: str
    kind: str

    def __post_init__(self):
        require_name(self.function, "site function")
        require_name(self.field, "site field")
        integer(self.line, "site line", 1)
        integer(self.end_line, "site end", self.line)
        if self.kind not in ("atomic", "write", "guard"):
            raise ValueError("unsupported state-policy event kind")


@dataclass(frozen=True)
class StatePolicy:
    id: str
    transitions: tuple[Transition, ...]
    sites: tuple[FieldSite, ...]
    dsqs: tuple[DsqSpec, ...] = ()
    synthetic: bool = False
    draft: bool = False
    source_version: str = SOURCE_VERSION
    source_commit: str = SOURCE_COMMIT
    source_file: str = "kernel/sched/ext.c"
    supported: bool = True

    def __post_init__(self):
        require_name(self.id, "policy identity")
        typed_tuple(self.transitions, Transition, "transitions")
        typed_tuple(self.sites, FieldSite, "field sites")
        typed_tuple(self.dsqs, DsqSpec, "DSQ specifications")
        if any(type(v) is not bool for v in (self.synthetic, self.draft, self.supported)):
            raise TypeError("policy qualifiers must be bool")
        require_name(self.source_file, "policy source file")
        if len(set(self.sites)) != len(self.sites) or len({d.identity for d in self.dsqs}) != len(self.dsqs):
            raise ValueError("duplicate field site or DSQ identity")
        if len(set(self.transitions)) != len(self.transitions):
            raise ValueError("duplicate transition policy")

    def dsq(self, identity):
        return next((d for d in self.dsqs if d.identity == identity), None)


def v71_policy(*, dsqs=()):
    """Source-backed normal edges plus explicitly distinguished WARN recovery.

    These facts do not certify call paths, configuration, aliases or entry state.
    """
    n, q, b, d = OpsState
    s, r, c = Primitive.SET, Primitive.RELEASE, Primitive.CMPXCHG
    new, preserve, clear, dispatch = QseqRule.NEW, QseqRule.PRESERVE, QseqRule.CLEAR, QseqRule.DISPATCH
    transitions = (
        Transition(n, q, s, "do_enqueue_task", 1942, 1942, new, True),
        Transition(q, b, r, "do_enqueue_task", 1964, 1964, preserve, True),
        Transition(q, n, r, "direct_dispatch", 1849, 1849, clear, True),
        Transition(n, n, r, "dispatch_enqueue", 1643, 1643, clear, needs_task_rq=True),
        Transition(n, n, r, "dispatch_to_local_dsq", 2622, 2622, clear, needs_task_rq=True),
        Transition(q, n, r, "dispatch_enqueue", 1643, 1643, clear, True),
        Transition(b, d, c, "finish_dispatch", 2724, 2725, dispatch),
        Transition(b, n, c, "ops_dequeue", 2109, 2110, clear, True, True),
        Transition(d, n, r, "dispatch_enqueue", 1643, 1643, clear),
        Transition(d, n, r, "dispatch_to_local_dsq", 2622, 2622, clear),
        Transition(b, n, r, "direct_dispatch", 1854, 1854, clear, True, recovery=True),
        Transition(d, n, r, "direct_dispatch", 1854, 1854, clear, True, recovery=True),
    )
    field = "task_struct.scx.ops_state"
    sites = {FieldSite(t.function, t.line, t.end_line, field, "atomic") for t in transitions}
    sites.update((FieldSite("wait_ops_state", 1080, 1080, field, "atomic"),
                  FieldSite("ops_dequeue", 2083, 2083, field, "atomic"),
                  FieldSite("finish_dispatch", 2695, 2695, field, "atomic"),
                  FieldSite("direct_dispatch", 1839, 1839, field, "atomic"),
                  FieldSite("scx_dsq_insert_commit", 8145, 8145, field, "atomic"),
                  FieldSite("scx_dsq_insert_commit", 8143, 8148, "scx_dsp_ctx.buf", "write")))
    for function, lines, name in (
        ("dispatch_enqueue", (1579, 1582, 1593, 1603), "task_struct.scx.dsq_list.node"),
        ("dispatch_enqueue", (1568,), "task_struct.scx.dsq_priq"),
        ("dispatch_enqueue", (1614,), "task_struct.scx.dsq"),
        ("task_unlink_from_dsq", (1657,), "task_struct.scx.dsq_list.node"),
        ("task_unlink_from_dsq", (1652,), "task_struct.scx.dsq_priq"),
        ("move_local_task_to_local_dsq", (2262, 2264), "task_struct.scx.dsq_list.node"),
        ("move_local_task_to_local_dsq", (2267,), "task_struct.scx.dsq"),
        ("dispatch_dequeue", (1715,), "task_struct.scx.dsq"),
        ("dispatch_dequeue_locked", (1732,), "task_struct.scx.dsq"),
        ("dsq_inc_nr", (1370,), "scx_dispatch_q.nr"),
        ("dsq_dec_nr", (1408,), "scx_dispatch_q.nr"),
        ("dispatch_to_local_dsq", (2619, 2640), "task_struct.scx.holding_cpu"),
        ("unlink_dsq_and_lock_src_rq", (2416,), "task_struct.scx.holding_cpu"),
        ("dispatch_dequeue", (1690, 1713), "task_struct.scx.holding_cpu"),
    ):
        sites.update(FieldSite(function, line, line, name, "write") for line in lines)
    return StatePolicy("I2.v71.protocol", transitions, tuple(sorted(sites)), tuple(dsqs))


def catalog_bindings(catalog, *, root, function, file, line, field, kind, instance):
    """ID-independent exact matching works with merged I2 and #74 split IDs.

    Results are descriptive bindings, not compiled conjunctions or proof.
    Notes are preserved verbatim; prose never establishes scope/reachability.
    """
    validate("catalog", catalog)
    if (catalog["kernel_version"], catalog.get("kernel_commit")) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError("I2 catalog version/full commit mismatch")
    bindings = []
    for family in catalog["invariants"]:
        if family["id"] != "I2":
            continue
        for rule in family["rules"]:
            if root not in rule["applies_to"] and "*" not in rule["applies_to"]:
                continue
            for obligation in rule.get("obligations", []):
                access = obligation["access"]
                if (kind == access["op"] and instance == access["instance"]
                        and field in {access["struct"] + "." + f for f in access["fields"]}
                        and any(s["function"] == function and s["file"] == file
                                and s["line"] <= line <= s.get("end_line", s["line"])
                                for s in obligation["sites"])):
                    bindings.append({"rule_id": rule["id"], "obligation_id": obligation["id"],
                                     "status": rule["status"], "basis": obligation["basis"],
                                     "requires": obligation.get("requires", {}), "when": obligation.get("when"),
                                     "note": obligation.get("note"),
                                     "catalog_semantics_assessed": False})
    # Detach mutable catalog data from analysis output.
    return tuple(json.loads(json.dumps(b)) for b in sorted(bindings, key=lambda b: (b["rule_id"], b["obligation_id"])))
