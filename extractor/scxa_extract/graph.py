"""Build the annotated call graph from one or more parsed IR modules.

Every kernel function is a node, whether the IR keeps it out of line or only as
inlined copies: inlined code is attributed to its source function through the
DILocation inlinedAt chain, and each inline expansion becomes a call edge at the
line of the call site. Copies of the same function (several inline expansions,
or an out-of-line body in more than one module) are merged into one node.
"""
from __future__ import annotations

import csv
import re
from collections import deque
from fnmatch import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

from .debuginfo import DebugInfo, Frame, Source, Subprogram
from .events import (PRIMITIVE_FRAME, Event, EventExtractor, access_expr, branch_regions, guard_info,
                     write_lines, write_op)
from .fields import FieldResolver, asm_rmw_op
from .ir import Function, Instruction, Module, call_target

GENERATOR = "scxa-extract 0.1"

def is_intrinsic(name: str) -> bool:
    return name.startswith("llvm.")


# Functions that never touch the tracked scheduler state: their calls are left out
# of the graph entirely (no node, no edge). Patterns are full-match regexes.
DEFAULT_STOP = (
    r"lock_acquire|lock_release|lock_pin_lock|lock_unpin_lock|lock_repin_lock|lockdep_(?!assert)\w+|"
    r"debug_lockdep_rcu_enabled|rcu_is_watching|rcu_read_lock_held\w*|__rcu_read_(?:un)?lock|"
    r"rcu_read_(?:un)?lock(?:_sched)?(?:_notrace)?|class_rcu_\w+|rcu_lock_(?:acquire|release)|__rcu_\w+",
    r"__SCT__\w+|__SCK__\w+|__traceiter_\w+|__do_trace_\w+|trace_\w+|perf_\w+|__perf_\w+",
    r"_?printk\w*|vprintk\w*|__warn_printk|__WARN_printf|dump_stack(?:_lvl)?",   # not dump_stack_trace(), an ext.c function
    r"__asan_\w+|__kasan_\w+|kasan_\w+|__kcsan_\w+|kcsan_\w+|__ubsan_\w+|__sanitizer_\w+|__kmsan_\w+",
    r"__might_sleep|__might_resched|__cant_sleep|__cant_migrate|might_fault",
)

# Generic library code (include/, arch/): when inlined, its instructions are
# attributed to the calling function at the call-site line, so e.g. the stores of an
# inlined list_add() are writes of the caller.
LIBRARY_PREFIXES = ("include/", "arch/")


def is_library(sub: Subprogram) -> bool:
    return sub.file.startswith(LIBRARY_PREFIXES) and not sub.file.startswith("include/linux/sched/ext.h")


def is_collapsed(sub: Subprogram) -> bool:
    """Inlined frames attributed to their caller: library code and lock/assert wrappers."""
    return is_library(sub) or bool(PRIMITIVE_FRAME.fullmatch(sub.name))



def _paren(cond: str) -> str:
    """A condition joined with && keeps its meaning: wrap it if it has a top-level || or ?:."""
    depth = 0
    for i, ch in enumerate(cond):
        depth += ch in "(["
        depth -= ch in ")]"
        if depth == 0 and (cond.startswith("||", i) or ch == "?"):
            return f"({cond})"
    return cond

# Files whose functions are expanded; anything else is recorded as a boundary node.
DEFAULT_EXPAND = ("kernel/sched/ext*.c", "kernel/sched/ext*.h", "kernel/sched/sched.h", "include/linux/sched/ext.h")
DEFAULT_MAX_DEPTH = 12


@dataclass
class Limits:
    """B4: how far to follow the graph."""
    max_depth: int = DEFAULT_MAX_DEPTH
    stop: tuple[str, ...] = DEFAULT_STOP
    expand: tuple[str, ...] = DEFAULT_EXPAND

    def __post_init__(self) -> None:
        if self.max_depth < 0:
            raise ValueError("max depth must be >= 0")
        for pattern in self.stop:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid --stop regex {pattern!r}: {exc}") from None
        self._stop = re.compile("|".join(f"(?:{p})" for p in self.stop)) if self.stop else None

    def stopped(self, name: str) -> bool:
        return bool(self._stop and self._stop.fullmatch(name))

    def expandable(self, file: str | None) -> bool:
        return file is not None and any(fnmatch(file, pattern) for pattern in self.expand)


@dataclass
class Site:
    """One call site inside a node."""
    target: str
    kind: str            # direct | indirect
    line: int
    column: int = 0
    seq: int = 0


@dataclass
class NodeFacts:
    name: str
    sub: Subprogram | None = None
    defined: bool = False          # an out-of-line body exists in some module
    inlined: bool = False          # code of it appears inlined somewhere
    declared: bool = False         # only known from a declaration / call
    sites: dict[tuple[str, str, int], Site] = field(default_factory=dict)
    reads: set[str] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)
    events: dict[tuple, Event] = field(default_factory=dict)
    unplaced: list[tuple[tuple[int, int, int], dict]] = field(default_factory=list)   # line-0 accesses

    def add_site(self, target: str, kind: str, line: int, column: int = 0, seq: int = 0) -> None:
        """One site per call in the source: two calls to the same target on one line are
        two sites (different columns); copies of one call from several inline
        expansions are one (same line and column)."""
        site = self.sites.get((target, kind, line, column))
        if site is None:
            self.sites[(target, kind, line, column)] = Site(target, kind, line, column, seq)
        elif seq < site.seq:
            site.seq = seq

    def add_event(self, line: int, column: int, seq: int, data: dict) -> None:
        """Copies of the same event (from several inline expansions) are merged,
        keeping the earliest position."""
        if line <= 0:
            return
        data = dict(data, line=line)
        event = Event(line, column, seq, data)
        existing = self.events.get(event.key())
        if existing is None or (column, seq) < (existing.column, existing.seq):
            self.events[event.key()] = event


@dataclass
class Context:
    """What an instruction belongs to after resolving its inline chain."""
    owner: str              # node key the instruction is attributed to
    line: int               # source line in the owner's body
    column: int
    frames: tuple[Frame, ...]


class Program:
    def __init__(self, modules: list[Module], kernel_root: Path | None, collapse_library: bool = True):
        self.modules = modules
        self.collapse_library = collapse_library
        self.debug = {id(m): DebugInfo(m, kernel_root) for m in modules}
        self.fields = {id(m): FieldResolver(m) for m in modules}
        self.source = Source(kernel_root)
        self.extractors = {id(m): EventExtractor(self.fields[id(m)], self.source) for m in modules}
        self.seq = 0
        self.nodes: dict[str, NodeFacts] = {}
        self._key_of_sub: dict[tuple[str, str, int], str] = {}
        self._preferred: dict[str, tuple[str, int]] = {}
        # per module: IR function name (may carry .constprop/.llvm suffixes) -> node key
        self.alias: dict[int, dict[str, str]] = {}

    # -- node identity ---------------------------------------------------------
    def key_for(self, sub: Subprogram) -> str:
        """Node key for a subprogram: its name. If two different definitions share a
        name (e.g. static functions in different files), the preferred one keeps the
        plain name and the others are keyed name@file:line, independent of the order
        in which they are met (see preferred_definitions)."""
        ident = (sub.name, sub.file, sub.line)
        if ident in self._key_of_sub:
            return self._key_of_sub[ident]
        preferred = self._preferred.get(sub.name)
        key = sub.name
        if preferred is not None and preferred != (sub.file, sub.line):
            key = f"{sub.name}@{Path(sub.file).name}:{sub.line}"
        self._key_of_sub[ident] = key
        facts = self.nodes.setdefault(key, NodeFacts(key))
        if facts.sub is None:
            facts.sub = sub
        return key

    def preferred_definitions(self) -> dict[str, tuple[str, int]]:
        """For each name defined more than once, the definition that keeps the plain
        name: one in kernel/sched/ext*.c first, then the smallest (file, line)."""
        seen: dict[str, set[tuple[str, int]]] = {}
        for module in self.modules:
            di = self.debug[id(module)]
            for ref, text in module.metadata.items():
                if "DISubprogram(" not in text or "DISPFlagDefinition" not in text:
                    continue
                sub = di.subprogram(ref)
                if sub is not None:
                    seen.setdefault(sub.name, set()).add((sub.file, sub.line))
        return {name: min(defs, key=lambda d: (not (d[0].startswith("kernel/sched/ext") and d[0].endswith(".c")), d))
                for name, defs in seen.items() if len(defs) > 1}

    def facts(self, name: str) -> NodeFacts:
        return self.nodes.setdefault(name, NodeFacts(name))

    # -- per-instruction attribution ---------------------------------------------
    def owner_index(self, frames: tuple[Frame, ...]) -> int:
        """Index of the frame an instruction is attributed to: the innermost frame
        that is not inlined generic library code (the physical function at worst).
        Everything inlined inside a lock/assert wrapper, including its own sched.h
        helpers (rq_pin_lock() -> assert_balance_callbacks_empty()), belongs to the
        wrapper's caller, so a folded wrapper never reappears as a call edge."""
        if not self.collapse_library:
            return 0
        start = 0
        for i, frame in enumerate(frames[:-1]):
            if PRIMITIVE_FRAME.fullmatch(frame.sub.name):
                start = i + 1
        for i in range(start, len(frames) - 1):
            if not is_collapsed(frames[i].sub):
                return i
        return len(frames) - 1

    def context(self, di: DebugInfo, inst: Instruction, fn_key: str) -> Context:
        frames = di.frames(inst.dbg)
        if not frames:
            return Context(fn_key, 0, 0, ())
        k = self.owner_index(frames)
        owner = self.key_for(frames[k].sub)
        return Context(owner, frames[k].line, frames[k].column, frames)

    # -- collection --------------------------------------------------------------
    def resolve(self, module: Module, ir_name: str) -> str:
        return self.alias.get(id(module), {}).get(ir_name, ir_name)

    def collect(self) -> None:
        self._preferred = self.preferred_definitions()
        for module in self.modules:
            di = self.debug[id(module)]
            names = self.alias.setdefault(id(module), {})
            for fn in module.functions.values():
                sub = di.subprogram(fn.dbg)
                if sub is not None:
                    names[fn.name] = self.key_for(sub)
        for module in self.modules:
            di = self.debug[id(module)]
            for fn in module.functions.values():
                self.collect_function(module, di, fn)
            for name in module.declarations:
                if not is_intrinsic(name):
                    self.facts(self.resolve(module, name)).declared = True

    def collect_function(self, module: Module, di: DebugInfo, fn: Function) -> None:
        sub = di.subprogram(fn.dbg)
        fn_key = self.key_for(sub) if sub else fn.name
        self.facts(fn_key).defined = True
        self.fields[id(module)].start_function(fn)
        self.extractors[id(module)].start_function(fn)
        for inst in fn.instructions:
            self.seq += 1
            ctx = self.context(di, inst, fn_key)
            self.add_inline_edges(ctx)
            self.visit_instruction(module, di, fn, inst, ctx)

    def add_inline_edges(self, ctx: Context) -> None:
        """frames[i] (caller) inlined frames[i-1] (callee) at frames[i].line."""
        frames, k = ctx.frames, self.owner_index(ctx.frames)
        for i in range(len(frames) - 1, k, -1):
            caller = self.key_for(frames[i].sub)
            callee = self.key_for(frames[i - 1].sub)
            self.facts(callee).inlined = True
            self.nodes[caller].add_site(callee, "direct", frames[i].line, frames[i].column, self.seq)

    def visit_instruction(self, module: Module, di: DebugInfo, fn: Function,
                          inst: Instruction, ctx: Context) -> None:
        facts = self.facts(ctx.owner)
        file = facts.sub.file if facts.sub else "?"
        k = self.owner_index(ctx.frames) if ctx.frames else 0
        extractor = self.extractors[id(module)]
        at = (ctx.line, ctx.column, self.seq)

        access = self.fields[id(module)].access(inst)
        if access is not None:
            kind, ref, volatile = access
            if kind in ("read", "rmw", "plain_rmw"):
                facts.reads.add(ref)
            if kind in ("write", "rmw", "plain_rmw"):
                facts.writes.add(ref)
            event = extractor.access_event(kind, ref, volatile, ctx.frames, k,
                                           asm_op=asm_rmw_op(inst.text) if kind == "plain_rmw" else None)
            if event is not None:
                if ctx.line > 0:
                    facts.add_event(*at, event)
                else:
                    facts.unplaced.append((at, event))

        target = call_target(inst)
        if target is not None:
            kind, value = target
            if kind == "direct" and not is_intrinsic(value):
                callee = self.resolve(module, value)
                events = extractor.call_events(inst, callee, ctx.frames, k, file, ctx.line)
                if events is None:
                    self.facts(callee)
                    facts.add_site(callee, "direct", *at)
                    for ref, event in extractor.rb_writes(inst, callee):
                        facts.writes.add(ref)
                        if ctx.line > 0:
                            facts.add_event(*at, event)
                else:
                    for event in events:
                        facts.add_event(*at, event)
            elif kind == "indirect":
                slot = self.fields[id(module)].slot(value) or "<indirect>"
                facts.add_site(slot, "indirect", *at)
            elif kind == "asm":
                for event in extractor.asm_events(inst, file, ctx.line):
                    facts.add_event(*at, event)

        if extractor.conditional_branch(inst):
            self.add_guards(ctx, k)

    def add_guards(self, ctx: Context, k: int) -> None:
        """A conditional branch is a guard of every enclosing frame whose line is an `if`
        whose branch leaves the normal path: the owner's own line, and the call-site
        lines of the frames it is inlined into (`if (!ops_cpu_valid(...)) return;`
        branches on code of the inlined callee)."""
        levels = [(ctx.owner, ctx.line, ctx.column)]
        for frame in ctx.frames[k + 1:]:
            levels.append((self.key_for(frame.sub), frame.line, frame.column))
        for owner, line, column in levels:
            facts = self.nodes[owner]
            if line <= 0 or facts.sub is None:
                continue
            guard = guard_info(self.source, facts.sub.file, line)
            if guard is not None:
                data = {"kind": "guard", "cond": guard.cond, "action": guard.action, "_branch": (guard.first, guard.last)}
                if guard.msg:
                    data["msg"] = guard.msg
                facts.add_event(line, column, self.seq, data)

    # -- graph ----------------------------------------------------------------
    def node_kind(self, facts: NodeFacts, kfuncs: set[str], expanded: bool) -> str:
        if facts.name in kfuncs and expanded:
            return "kfunc"
        if not (facts.defined or facts.inlined):
            return "external"
        return "internal" if expanded else "boundary"

    def callees(self, facts: NodeFacts) -> list[Site]:
        return sorted(facts.sites.values(), key=lambda s: (s.line, s.target, s.kind))

    def expanded(self, name: str, depth: int, roots: set[str], limits: Limits) -> bool:
        """Whether a reachable node's own callees are followed."""
        facts = self.nodes[name]
        if not (facts.defined or facts.inlined):
            return False                      # external: nothing to expand
        if name in roots:
            return True
        if depth >= limits.max_depth:
            return False
        return limits.expandable(facts.sub.file if facts.sub else None)

    def reachable(self, roots: list[str], limits: Limits) -> tuple[dict[str, int], set[str]]:
        """Shortest depth of every recorded node, and the set of expanded nodes."""
        depth: dict[str, int] = {}
        expanded: set[str] = set()
        queue = deque()
        for root in roots:
            if root in self.nodes and root not in depth:
                depth[root] = 0
                queue.append(root)
        root_set = set(roots)
        while queue:
            name = queue.popleft()
            if not self.expanded(name, depth[name], root_set, limits):
                continue
            expanded.add(name)
            for site in self.callees(self.nodes[name]):
                if site.kind != "direct" or site.target in depth or site.target not in self.nodes:
                    continue
                if limits.stopped(site.target):
                    continue
                depth[site.target] = depth[name] + 1
                queue.append(site.target)
        return depth, expanded

    def node_json(self, facts: NodeFacts, kind: str, depth: int, limits: Limits) -> dict:
        out: dict = {"kind": kind}
        sub = facts.sub
        if sub is not None and sub.file != "?":
            out["file"] = sub.file
            if sub.line > 0:
                out["line"] = sub.line
                end = self.source.end_line(sub.file, sub.line)
                if end:
                    out["end_line"] = end
        out["depth"] = depth
        if kind not in ("boundary", "external"):
            if facts.reads:
                out["reads"] = sorted(facts.reads)
            if facts.writes:
                out["writes"] = sorted(facts.writes)
        sites = [] if kind in ("boundary", "external") else \
            [s for s in self.callees(facts) if not (s.kind == "direct" and limits.stopped(s.target))]
        if kind not in ("boundary", "external"):
            out["events"] = self.events_json(facts, sites)
        out["callees"] = [{"target": s.target, "kind": s.kind, "line": s.line} if s.line > 0
                          else {"target": s.target, "kind": s.kind} for s in sites]
        return out

    def place_unplaced(self, facts: NodeFacts) -> None:
        """Stores merged by the optimizer have no line: put them on the source lines that
        write the field, or keep one line-less event."""
        sub = facts.sub
        for (line, column, seq), data in facts.unplaced:
            lines = write_lines(self.source, sub.file, sub.line, self.source.end_line(sub.file, sub.line),
                                data["field"], data["kind"], data.get("op")) if sub else []
            # Only the same access (kind, field, op) already placed counts: e.g. an atomic
            # read of the field must not hide a merged set_release store of it.
            known = {e.line for e in facts.events.values()
                     if {k: v for k, v in e.data.items() if k != "line"} == data}
            for n in lines:
                if n not in known:
                    facts.add_event(n, 0, seq, data)
            if not lines and not known:
                facts.events.setdefault(("unplaced",) + tuple(sorted(data.items())), Event(0, 0, seq, dict(data)))
        facts.unplaced.clear()

    def events_json(self, facts: NodeFacts, sites: list[Site]) -> list[dict]:
        """Events in source order; each call site is also a call event. WARNs that
        belong to a lockdep assertion on the same line are folded into it."""
        self.place_unplaced(facts)
        events = list(facts.events.values())
        assert_lines = {e.line for e in events if e.data["kind"].startswith("assert_")}
        events = [e for e in events if not (e.data["kind"] == "warn" and e.line in assert_lines)]
        events += [Event(max(s.line, 0), s.column, s.seq, {"kind": "call", "target": s.target})
                   for s in sites]
        events.sort(key=self.branch_order(events))
        file = facts.sub.file if facts.sub else None
        regions = branch_regions(self.source, file, facts.sub.line,
                                 self.source.end_line(file, facts.sub.line)) if file else None
        if regions is not None:
            # with the source, `cond` is every enclosing then/else branch, not only guards' branches
            for e in events:
                if e.line > 0:
                    e.branch_cond = [r.condition() for r in sorted(regions, key=lambda r: (r.order, r.negated))
                                     if r.contains(e.line, e.column)]
        ordered = []
        for e in events:
            data = {"kind": e.data["kind"]}
            data.update({k: v for k, v in e.data.items() if k not in ("kind", "line", "_branch")})
            if e.data["kind"] != "guard" and getattr(e, "branch_cond", None):
                own = data.get("cond")
                data["cond"] = " && ".join(_paren(c) for c in [*e.branch_cond, *([own] if own else [])])
            if data["kind"] in ("write", "atomic") and file and e.line > 0:
                if data.get("op") == "set":
                    data["op"] = write_op(self.source, file, e.line, data["field"]) or "set"
                expr = access_expr(self.source, file, e.line, data["field"])
                if expr:
                    data["expr"] = expr
            if e.line > 0:
                data["line"] = e.line
            ordered.append(data)
        return ordered

    @staticmethod
    def branch_order(events: list[Event]):
        """Sort key placing the events of a guard's branch (calls, unlocks, errors, nested
        guards...) just before the outermost guard whose branch contains them, as the
        contract says. Non-guard events also get the conditions of those guards
        (outermost first) joined into `cond`; a guard keeps its own condition."""
        guards = sorted((e for e in events if e.data["kind"] == "guard" and e.data.get("_branch")),
                        key=lambda g: (g.line, g.column, g.seq))
        anchor: dict[int, Event] = {}
        for e in events:
            enclosing = [g for g in guards if g is not e and e.line > 0
                         and g.data["_branch"][0] <= e.line <= g.data["_branch"][1]]
            e.branch_cond = [g.data["cond"] for g in enclosing]
            if enclosing:
                anchor[id(e)] = enclosing[0]

        call_positions = {(e.line, e.column, e.seq) for e in events if e.data["kind"] == "call"}

        def key(e: Event):
            a = anchor.get(id(e), e)
            # An inlined condition can first appear on its callbr, giving its
            # logical call and caller guard the same position. List that call
            # before the source guard; this textual tie-break proves no dataflow.
            return (a.line or 10**9, a.column, a.seq, 0 if a is not e else 1,
                    e.line or 10**9, e.column, e.seq,
                    e.data["kind"] == "guard" and (e.line, e.column, e.seq) in call_positions)
        return key

    def to_json(self, roots: list[str], kfuncs: set[str], kernel_version: str,
                kernel_commit: str | None, limits: Limits | None = None) -> dict:
        limits = limits or Limits()
        missing = [r for r in roots if r not in self.nodes]
        if missing:
            raise ValueError("roots not found in the IR: " + ", ".join(missing))
        depth, expanded = self.reachable(roots, limits)
        nodes = {}
        for name in sorted(depth):
            facts = self.nodes[name]
            kind = self.node_kind(facts, kfuncs, name in expanded)
            nodes[name] = self.node_json(facts, kind, depth[name], limits)
        graph = {"kernel_version": kernel_version}
        if kernel_commit:
            graph["kernel_commit"] = kernel_commit
        graph.update({"generator": GENERATOR, "roots": list(roots), "nodes": nodes})
        return graph


def read_kfuncs(path: Path) -> list[str]:
    """kfunc names from catalog/kfuncs.csv (column 'name'), in first-seen order."""
    with open(path, newline="", encoding="utf-8") as fh:
        names = [row["name"] for row in csv.DictReader(fh)]
    return list(dict.fromkeys(names))
