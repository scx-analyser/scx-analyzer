"""B6: classify IR instructions into the ordered events of the call-graph contract.

Events are attributed like field accesses: to the innermost frame that is not
inlined library code or a lock/assert wrapper, at that frame's source line.
Their order is source order (line, column, IR position), which is the program
order of straight-line code; it is not a control-flow graph.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .debuginfo import Frame, Source
from .fields import FieldResolver
from .ir import Function, Instruction, call_args, call_target

# -- calls that are events, not call edges ------------------------------------------
# name -> (kind, fixed lock tokens or None to resolve from the first pointer argument, op)
LOCK_CALLS: dict[str, tuple[str, tuple[str, ...] | None, str | None]] = {}
for _n in ("_raw_spin_lock", "_raw_spin_lock_irq", "_raw_spin_lock_irqsave", "_raw_spin_lock_nested",
           "_raw_spin_lock_bh", "_raw_spin_lock_irqsave_nested", "_raw_read_lock", "_raw_write_lock",
           "_raw_read_lock_irqsave", "_raw_write_lock_irqsave", "mutex_lock", "mutex_lock_nested",
           "mutex_lock_interruptible", "percpu_down_read", "percpu_down_write", "down_read", "down_write"):
    LOCK_CALLS[_n] = ("lock", None, None)
for _n in ("_raw_spin_trylock", "_raw_spin_trylock_bh", "mutex_trylock", "percpu_down_read_trylock"):
    LOCK_CALLS[_n] = ("lock", None, "trylock")
for _n in ("_raw_spin_unlock", "_raw_spin_unlock_irq", "_raw_spin_unlock_irqrestore", "_raw_spin_unlock_bh",
           "_raw_read_unlock", "_raw_write_unlock", "_raw_read_unlock_irqrestore", "_raw_write_unlock_irqrestore",
           "mutex_unlock", "percpu_up_read", "percpu_up_write", "up_read", "up_write"):
    LOCK_CALLS[_n] = ("unlock", None, None)
LOCK_CALLS.update({
    "raw_spin_rq_lock_nested": ("lock", ("rq",), None),
    "raw_spin_rq_trylock": ("lock", ("rq",), "trylock"),
    "raw_spin_rq_unlock": ("unlock", ("rq",), None),
    "_task_rq_lock": ("lock", ("pi_lock", "rq"), None),
    "task_rq_lock": ("lock", ("pi_lock", "rq"), None),
    "__task_rq_lock": ("lock", ("rq",), None),
    "task_rq_unlock": ("unlock", ("rq", "pi_lock"), None),
    "__task_rq_unlock": ("unlock", ("rq",), None),
    "double_rq_lock": ("lock", ("rq", "rq"), None),
    "double_rq_unlock": ("unlock", ("rq", "rq"), None),
})
# Loops that take an rq lock and, under SCHED_CORE, drop and retake it when rq_lockp()
# changed meanwhile (core.c:644, 670): their net effect is one acquisition, so the
# retry unlock is not an event.
RETRY_LOCK_FRAMES = {"raw_spin_rq_lock_nested", "raw_spin_rq_trylock"}
# WARN()/WARN_ONCE() with a format on x86-64 (HAVE_ARCH_BUG_FORMAT_ARGS): a __bug_table
# entry plus a call through this static-call trampoline, with no ud2.
WARN_TRAP = "__SCT__WARN_trap"
ASSERT_CALL = "lock_is_held_type"
ERROR_CALLS = ("scx_exit", "scx_vexit", "__scx_exit")
SCX_EXIT_ERROR = 1024            # enum scx_exit_kind: SCX_EXIT_ERROR and above are errors

# Inline wrappers from kernel/sched/sched.h & co. that only lock/assert: collapsed into
# their caller, their inner lock/assert calls become events at the caller's line.
# The lock word is anchored after an underscore so that rq_clock*() (c+lock) is not one.
PRIMITIVE_FRAME = re.compile(
    r"(?:_|__)?(?:raw_spin_rq|rq|task_rq|this_rq|double_rq|double_raw)_(?:\w+_)?(?:try|un|re)?(?:pin_)?lock(?:_\w+)?"
    r"|_{0,2}double_(?:un)?lock(?:_\w+)?|lockdep_assert_\w+|__rq_lockp|rq_lockp|class_\w*lock\w*"
    r"|sched_core_enabled")
RQ_FRAME = re.compile(r"(?:^|_)rq(?:_|$)")

ATOMIC_FRAME = re.compile(
    r"(?:raw_|arch_)?atomic(?:64|_long)?_\w+|(?:arch_)?(?:test_and_)?(?:set|clear|change)_bit(?:_lock|_unlock)?"
    r"|cpumask_(?:test_and_)?(?:set|clear)_cpu|(?:arch_)?(?:try_)?cmpxchg\w*|(?:arch_)?xchg\w*")
LIST_FRAME = re.compile(r"(?:__)?(?:list|hlist|llist)_\w+|INIT_LIST_HEAD|rb_\w+")


def atomic_op(name: str) -> str:
    for needle, op in (("try_cmpxchg", "cmpxchg"), ("cmpxchg", "cmpxchg"), ("xchg", "xchg"),
                       ("test_and_clear", "test_and_clear_bit"), ("test_and_set", "test_and_set_bit"),
                       ("set_cpu", "set_bit"), ("clear_cpu", "clear_bit"), ("set_bit", "set_bit"),
                       ("clear_bit", "clear_bit"), ("change_bit", "change_bit"),
                       ("set_release", "set_release"), ("read_acquire", "read_acquire"),
                       ("inc", "inc"), ("dec", "dec"), ("add", "add"), ("sub", "sub"), ("fetch_or", "or"),
                       ("andnot", "andnot"), ("fetch_and", "and"), ("_or", "or"), ("_and", "and"),
                       ("_set", "set"), ("_read", "read")):
        if needle in name:
            return op
    return "rmw"


def list_op(name: str) -> str:
    if "del" in name or "erase" in name:
        return "list_del" if not name.startswith("rb_") else "rb_erase"
    if name.startswith("rb_"):
        return "rb_insert"
    return "list_add"


def lock_token(resolver: FieldResolver, pointer: str) -> str | None:
    """rq / dsq / pi_lock / <global name> / <field> for a lock pointer. The token comes
    from the struct that declares the lock member, not from the root of the pointer:
    &pcpu->bypass_dsq.lock (root scx_sched_pcpu) is a dsq lock."""
    if pointer.startswith("@"):
        place = resolver.global_place(pointer)
        if place is None or place.offset == 0:
            return pointer[1:]
    else:
        place = resolver.place(pointer)
    if place is None:
        return None
    root = resolver.dwarf.name_of(place.root)
    names, owners, _, _ = resolver.dwarf.resolve(place.root, place.offset, 1)
    if not names:
        return {"scx_dispatch_q": "dsq", "rq": "rq"}.get(root or "", root)
    leaf, owner = names[-1], owners[-1]
    if owner == "scx_dispatch_q" and leaf == "lock":
        return "dsq"
    if owner == "rq" and leaf in ("__lock", "lock"):
        return "rq"
    if leaf == "pi_lock":
        return "pi_lock"
    return leaf


def rq_frame(frames: tuple[Frame, ...], k: int) -> bool:
    """Whether the call sits in a collapsed rq lock wrapper (raw_spin_rq_unlock(),
    rq_lockp(), lockdep_assert_rq_held(), ...). With CONFIG_SCHED_CORE, rq_lockp() picks
    &rq->core->__lock or &rq->__lock, a pointer the resolver may not follow."""
    return any(RQ_FRAME.search(f.sub.name) and PRIMITIVE_FRAME.fullmatch(f.sub.name) for f in frames[:k])


# out-of-line rbtree calls that rewrite the node and the root they are given
RB_WRITE_CALLS = {"rb_erase": "rb_erase", "rb_erase_cached": "rb_erase",
                  "rb_insert_color": "rb_insert", "rb_insert_color_cached": "rb_insert"}


@dataclass
class Event:
    line: int
    column: int
    seq: int
    data: dict
    branch_cond: list = field(default_factory=list)   # conditions of the guards whose branch holds it

    def key(self) -> tuple:
        return tuple(sorted(self.data.items()))


# -- source helpers -------------------------------------------------------------------
_IF = re.compile(r"\bif\s*\(")
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _balanced(text: str, start: int) -> int:
    """Index just after the parenthesis/brace group starting at text[start]."""
    pairs = {"(": ")", "{": "}"}
    closer, depth, i, quote = pairs[text[start]], 0, start, ""
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == text[start]:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _strip_comments(text: str) -> str:
    """Comments blanked out in place (same length, newlines kept), so offsets still map
    to source lines."""
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), text)


# An error branch: scx_error()/scx_exit(), BUG(), or an unconditional WARN. A WARN_ON(cond)
# sanity check inside an ordinary branch does not make the branch an error path.
_ERRORING = re.compile(r"(?:scx_error|scx_exit|BUG)\s*\(|WARN\w*\s*\(\s*(?:1|true)\s*[,)]")


@dataclass
class Guard:
    cond: str
    action: str
    first: int          # first source line of the branch body (after the if line)
    last: int           # last source line of the branch body
    msg: str | None = None


def guard_at(source: Source, file: str, line: int) -> tuple[str, str] | None:
    """(cond, action) of an `if` at `line` whose branch leaves the normal path."""
    guard = guard_info(source, file, line)
    return (guard.cond, guard.action) if guard else None


def guard_info(source: Source, file: str, line: int) -> Guard | None:
    """The guard at `line` with the extent of its branch body and, for an error
    branch, the scx_error() message."""
    text = source.line(file, line)
    m = _IF.search(text)
    if not m:
        return None
    block = _strip_comments("\n".join(source.line(file, n) for n in range(line, line + 40)))
    m = _IF.search(block)
    start = block.index("(", m.start())
    end = _balanced(block, start)
    if end < 0:
        return None
    cond = " ".join(block[start + 1:end - 1].split())
    rest = block[end:].lstrip()
    rest_at = len(block) - len(rest)
    close = -1
    if rest.startswith("{"):
        close = _balanced(rest, 0)
        body = rest[1:close - 1] if close > 0 else ""
        body_at = rest_at + 1
    else:
        body = rest.split(";", 1)[0] + ";"
        body_at = rest_at
    content = len(body) - len(body.lstrip())
    first = line + block.count("\n", 0, body_at + content)
    last = line + block.count("\n", 0, body_at + max(len(body.rstrip()) - 1, 0))
    result = _guard_action(source, file, line, cond, body, rest, close)
    if result is None:
        return None
    action, tail = result
    msg = None
    if action == "error":
        found = re.search(r"\bscx_(?:error|exit)\s*\([^\"]*\"((?:[^\"\\]|\\.)*)\"", body + "\n" + (tail or ""))
        msg = found.group(1) if found else None
    return Guard(cond, action, max(first, line + 1), last, msg)


def _guard_action(source: Source, file: str, line: int, cond: str, body: str, rest: str,
                  close: int) -> tuple[str, str | None] | None:
    """(action, code after a goto's label) for a guard's branch, or None."""
    has_else = re.match(r"else\b", rest[close:].lstrip() if rest.startswith("{") and close > 0
                        else rest.split(";", 1)[1].lstrip() if ";" in rest else "") is not None
    statements = _top_level_statements(body)
    if not statements:
        return None
    last = statements[-1]
    first_word = re.match(r"[A-Za-z_]\w*", last)
    leaves = first_word.group(0) if first_word else ""
    if leaves == "return":
        erroring = any(_ERRORING.match(st) for st in statements)
        return ("error" if erroring else "return"), None
    tail = _label_tail(source, file, line, last.split()[-1]) if leaves == "goto" else None
    if tail is not None:
        erroring = any(_ERRORING.match(st) for st in statements + _top_level_statements(tail))
        return ("error" if erroring else "return"), tail
    if leaves in ("goto", "break", "continue"):
        return "continue", None
    if not has_else and len(statements) == 1 and re.match(r"^[\w\->.\[\]*]+\s*=[^=]", last):
        return "fallback", None
    return None


_CONTROL = re.compile(r"\b(?:if|else|for|while|do|switch|goto|break|continue)\b")
_LABEL = re.compile(r"^\s*[A-Za-z_]\w*\s*:(?!:)", re.M)


def _label_tail(source: Source, file: str, line: int, label: str, limit: int = 600) -> str | None:
    """The code after `label:` when `goto label;` (at `line`) leaves the function: the
    label comes later in the function and is followed only by straight-line code
    (cleanup calls, further labels it falls through, `return`) up to the function's
    closing brace, e.g. `out: local_irq_restore(f); }`. None for a backward label
    (`goto retry;`) or a label followed by more control flow."""
    label = label.rstrip(";").strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", label):
        return None
    target = re.compile(rf"^\s*{re.escape(label)}\s*:(?!:)")
    for n in range(line + 1, line + limit):
        text = source.line(file, n)
        if text.startswith("}"):
            return None                       # function ended before the label: backward goto
        if target.match(text):
            tail = [target.sub("", text)]
            for m in range(n + 1, n + limit):
                after = source.line(file, m)
                if after.startswith("}"):
                    code = _LABEL.sub("", _strip_comments("\n".join(tail)))
                    return None if _CONTROL.search(code) else code
                tail.append(after)
            return None
    return None


def _top_level_statements(body: str) -> list[str]:
    """Statements of a block, with nested blocks folded into the statement they belong to."""
    out, depth, current = [], 0, []
    for ch in body:
        if ch in "({":
            depth += 1
        elif ch in ")}":
            depth -= 1
            if ch == "}" and depth == 0:
                current.append(ch)
                out.append("".join(current).strip())
                current = []
                continue
        if ch == ";" and depth == 0:
            out.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    if "".join(current).strip():
        out.append("".join(current).strip())
    return [st for st in out if st]


@dataclass(frozen=True)
class BranchRegion:
    """One branch of an `if`: the then-branch (cond holds) or the else-branch (it does not).
    `order` is the position of the `if` in the function, so enclosing branches sort first.
    start/end are the (line, column) of the branch's first and last character, columns 1-based
    like DWARF's: a block runs from just inside `{` to its `}` (scope cleanup such as a guard()
    unlock is attributed to the brace), a single statement to its `;`. first/last are the
    line-only fallback for events without a column: the lines holding the branch's code, never
    the `if` line itself, which also holds the condition."""
    order: int
    line: int           # line of the `if`
    cond: str
    start: tuple[int, int]
    end: tuple[int, int]
    first: int
    last: int
    negated: bool

    def condition(self) -> str:
        return f"!({self.cond})" if self.negated else self.cond

    def contains(self, line: int, column: int) -> bool:
        if line <= 0:
            return False
        if column > 0:
            return self.start <= (line, column) <= self.end
        return self.first <= line <= self.last


_BLANK_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')


def _statement_end(code: str, pos: int) -> int:
    """Index just after the statement starting at code[pos] (pos at its first character):
    a `{...}` block, an `if` with its else chain, or code up to the `;` that ends it. A loop
    header's parentheses are skipped and its block body ends the statement."""
    if code.startswith("{", pos):
        return _balanced(code, pos)
    m = _IF.match(code, pos)
    if m:
        return _if_extent(code, m.end() - 1)[3]
    depth, i = 0, pos
    while i < len(code):
        ch = code[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch == ";":
            return i + 1
        elif depth == 0 and ch == "{":
            end = _balanced(code, i)
            return end if end > 0 else -1
        i += 1
    return -1


def _if_extent(code: str, paren: int) -> tuple[int, tuple[int, int], tuple[int, int] | None, int]:
    """For the `if` whose condition opens at code[paren]: (end of condition, then-body span,
    else-body span or None, end of the whole statement). Spans are [start, end) offsets of the
    body's content: inside the braces for a block, the statement itself otherwise."""
    cond_end = _balanced(code, paren)
    if cond_end < 0:
        return cond_end, (0, 0), None, -1
    start = cond_end + len(code[cond_end:]) - len(code[cond_end:].lstrip())
    end = _statement_end(code, start)
    if end < 0:
        return cond_end, (0, 0), None, -1
    then = (start + 1, end - 1) if code.startswith("{", start) else (start, end)
    after = end + len(code[end:]) - len(code[end:].lstrip())
    if not re.match(r"else\b", code[after:after + 5]):
        return cond_end, then, None, end
    body = after + 4 + len(code[after + 4:]) - len(code[after + 4:].lstrip())
    else_end = _statement_end(code, body)
    if else_end < 0:
        return cond_end, then, None, end
    other = (body + 1, else_end - 1) if code.startswith("{", body) else (body, else_end)
    return cond_end, then, other, else_end


def branch_regions(source: Source, file: str, start: int, end: int | None) -> list[BranchRegion] | None:
    """Every then- and else-branch of the `if` statements of the function at lines start..end,
    None without its source. The condition text is read as guard_info() reads it. An else-branch
    covers `if (d)` of an `else if`, so evaluating d happens under !cond. Not covered: switch
    cases, ?:, loop bodies, statements split by the preprocessor."""
    lines = source.lines(file)
    if not lines or end is None or not 0 < start <= end <= len(lines):
        return None
    text = _strip_comments("\n".join(lines[start - 1:end]))
    code = _BLANK_STRING.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], text)

    def pos(offset: int) -> tuple[int, int]:
        return start + code.count("\n", 0, offset), offset - code.rfind("\n", 0, offset)

    def region(order: int, line: int, cond: str, span: tuple[int, int], block: bool,
               negated: bool) -> BranchRegion | None:
        body = code[span[0]:span[1]]
        if not body.strip() and not block:
            return None
        lead = len(body) - len(body.lstrip())
        first_line = pos(span[0] + lead)[0] if body.strip() else pos(span[1])[0]
        last_line = pos(span[0] + len(body.rstrip()) - 1)[0] if body.strip() else first_line
        lo = pos(span[0])
        hi = pos(span[1]) if block else pos(span[1] - 1)      # the closing brace, or the `;`
        first = max(first_line, line + 1)
        return BranchRegion(order, line, cond, lo, hi, first, max(last_line, hi[0] if block else last_line),
                            negated)

    regions = []
    for m in _IF.finditer(code):
        if re.search(r"#\s*$", code[code.rfind("\n", 0, m.start()) + 1:m.start()]):
            continue                                  # #if / # if: preprocessor, not code
        paren = m.end() - 1
        cond_end, then, other, stmt_end = _if_extent(code, paren)
        if stmt_end < 0:
            continue
        line = pos(m.start())[0]
        cond = " ".join(text[paren + 1:cond_end - 1].split())
        then_block = code[then[0] - 1:then[0]] == "{" and code[then[1]:then[1] + 1] == "}"
        for span, block, negated in ((then, then_block, False),) + (
                ((other, code[other[0] - 1:other[0]] == "{" and code[other[1]:other[1] + 1] == "}", True),)
                if other else ()):
            r = region(m.start(), line, cond, span, block, negated)
            if r is not None:
                regions.append(r)
    return regions


def call_expr(source: Source, file: str, line: int) -> str | None:
    """First argument of the lock/assert call on a source line (e.g. &dsq->lock)."""
    text = source.line(file, line)
    m = re.search(r"\bguard\s*\(\s*\w+\s*\)\s*\(", text) or re.search(r"\bscoped_guard\s*\(\s*\w+\s*,", text)
    if m:
        args = text[m.end():]
    else:
        m = re.search(r"\b\w*(?:lock|lockdep_assert)\w*\s*\(", text)
        if not m:
            return None
        args = text[m.end():]
    depth, out = 0, []
    for ch in args:
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        out.append(ch)
    expr = " ".join("".join(out).split())
    return expr or None


def error_msg(source: Source, file: str, line: int) -> str | None:
    block = " ".join(source.line(file, n) for n in range(line, line + 4))
    m = re.search(r"\bscx_(?:error|exit)\s*\(", block)
    if m:
        s = _STRING.search(block, m.end())
        if s:
            return s.group(1)
    return None


def warn_msg(source: Source, file: str, line: int) -> str | None:
    block = " ".join(source.line(file, n) for n in range(line, line + 4))
    m = re.search(r"\b(?:WARN_ON_ONCE|WARN_ON|WARN_ONCE|WARN|BUG_ON)\s*\(", block)
    if not m:
        return None
    end = _balanced(block, m.end() - 1)
    return " ".join(block[m.end():end - 1].split()) if end > 0 else None


class EventExtractor:
    """Turns the instructions of one function into events for their owner nodes."""

    def __init__(self, resolver: FieldResolver, source: Source):
        self.resolver = resolver
        self.source = source
        self.fn: Function | None = None
        self.uses: dict[str, list[Instruction]] = {}

    def start_function(self, fn: Function) -> None:
        self.fn = fn
        self.uses = {}
        for inst in fn.instructions:
            for name in re.findall(r"%[\w.$]+", inst.text.split(" = ", 1)[-1]):
                self.uses.setdefault(name, []).append(inst)

    def held_assert_kind(self, inst: Instruction) -> str:
        """lockdep_assert_held() warns when lock_is_held_type() == 0 (LOCK_STATE_NOT_HELD),
        lockdep_assert_not_held() when it is 1 (LOCK_STATE_HELD); eq/ne only reflects
        the branch layout."""
        for use in self.uses.get(inst.result or "", []):
            m = re.search(r"icmp (?:eq|ne) i32 %[\w.$]+, ([01])\b", use.text)
            if m:
                return "assert_not_held" if m.group(1) == "1" else "assert_held"
        return "assert_held"

    def call_events(self, inst: Instruction, target: str, frames: tuple[Frame, ...], k: int,
                    file: str, line: int) -> list[dict] | None:
        """Events for a call to a lock/assert/error primitive, or None for an ordinary call."""
        args = call_args(inst)
        pointer = args[0].split()[-1] if args else ""
        if target in LOCK_CALLS:
            kind, tokens, op = LOCK_CALLS[target]
            if kind == "unlock" and any(f.sub.name in RETRY_LOCK_FRAMES for f in frames[:k + 1]):
                return []
            if tokens is None:
                token = lock_token(self.resolver, pointer)
                if token not in ("rq", "dsq", "pi_lock") and rq_frame(frames, k):
                    token = "rq"
                tokens = (token or "unknown",)
            expr = call_expr(self.source, file, line)
            out = []
            for token in tokens:
                ev = {"kind": kind, "lock": token}
                if expr and len(tokens) == 1:
                    ev["expr"] = expr
                if op:
                    ev["op"] = op
                out.append(ev)
            return out
        if target == ASSERT_CALL:
            # lockdep_is_held() also appears outside assertions, e.g. as one side of the
            # `||` in rcu_dereference_protected(): only lockdep_assert*() asserts.
            if not (any(f.sub.name.startswith("lockdep_assert") for f in frames[:k])
                    or "lockdep_assert" in self.source.line(file, line)):
                return []
            token = "rq" if rq_frame(frames, k) else lock_token(self.resolver, pointer) or "unknown"
            ev = {"kind": self.held_assert_kind(inst), "lock": token}
            expr = call_expr(self.source, file, line)
            if expr:
                ev["expr"] = expr
            return [ev]
        if target == WARN_TRAP:
            if any(f.sub.name.startswith(("trace_", "__trace_", "__do_trace_")) for f in frames[:k]):
                return []           # a tracepoint's own debug WARN: tracepoints are left out
            ev = {"kind": "warn"}
            msg = warn_msg(self.source, file, line)
            if msg:
                ev["msg"] = msg
            return [ev]
        if target in ERROR_CALLS:
            exit_kind = re.match(r"i32 (?:noundef )?(-?\d+)", args[1]) if len(args) > 1 else None
            if exit_kind and int(exit_kind.group(1)) < SCX_EXIT_ERROR:
                return []               # an exit that is not an error (e.g. unregistration)
            ev = {"kind": "error"}
            msg = error_msg(self.source, file, line)
            if msg:
                ev["msg"] = msg
            return [ev]
        return None

    def asm_events(self, inst: Instruction, file: str, line: int) -> list[dict]:
        body = inst.text
        if "@hardirqs_enabled" in body:
            text = self.source.line(file, line)
            if "lockdep_assert_irqs_disabled" in text:
                return [{"kind": "assert_held", "lock": "irqs_disabled"}]      # no object: no expr
            if "lockdep_assert_irqs_enabled" in text:
                return [{"kind": "assert_not_held", "lock": "irqs_disabled"}]
            return []
        if "ud2" in body and "__bug_table" in body:
            ev = {"kind": "warn"}
            msg = warn_msg(self.source, file, line)
            if msg:
                ev["msg"] = msg
            return [ev]
        return []

    def access_event(self, kind: str, field: str, volatile: bool, frames: tuple[Frame, ...], k: int,
                     pointer_expr: str | None = None, asm_op: str | None = None) -> dict | None:
        """write / atomic event for a store or RMW on a tracked field (reads are not events,
        except atomic reads). A plain (non-locked) asm RMW is a write whose op comes from its
        mnemonic (asm_op), not from the helpers around it."""
        if kind == "plain_rmw":
            return {"kind": "write", "field": field, "op": asm_op or "rmw"}
        collapsed = [f.sub.name for f in frames[:k]]
        atomic = next((n for n in reversed(collapsed) if ATOMIC_FRAME.fullmatch(n) and not n.startswith("__")), None)
        if atomic is not None or kind == "rmw":
            return {"kind": "atomic", "field": field, "op": atomic_op(atomic or "rmw")}
        if kind != "write":
            return None
        lst = next((n for n in reversed(collapsed) if LIST_FRAME.fullmatch(n)), None)
        bitop = next((n for n in reversed(collapsed) if n.startswith("__") and "_bit" in n), None)
        if lst:
            op = list_op(lst)
        elif bitop:     # non-atomic bit op (__set_bit, __clear_bit, __cpumask_clear_cpu, ...)
            op = "clear_bit" if "clear" in bitop else "change_bit" if "change" in bitop else "set_bit"
        else:
            op = "write_once" if volatile else "set"
        return {"kind": "write", "field": field, "op": op}

    def rb_writes(self, inst: Instruction, target: str) -> list[tuple[str, dict]]:
        """(field, write event) for the node and root passed to rb_erase()/rb_insert_color():
        lib/rbtree.c is out of line, so its stores are not in this IR."""
        op = RB_WRITE_CALLS.get(target)
        if op is None:
            return []
        out = []
        for arg in call_args(inst)[:2]:
            ref = self.resolver.field(arg.split()[-1], 1)
            if ref:
                out.append((ref, {"kind": "write", "field": ref, "op": op}))
        return out

    @staticmethod
    def conditional_branch(inst: Instruction) -> bool:
        """Eligible source-guard anchor, not a Boolean value or CFG proof."""
        if inst.opcode == "callbr":
            target = call_target(inst)
            if target is None or target[0] != "asm":
                return False
            # Bound this recovery to two distinct unquoted successors. Ignore
            # strings so an asm template cannot impersonate a successor list.
            # Multiway/unsupported shapes stay unclassified. The source parser
            # still supplies the condition/action; no call result is inferred.
            code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', inst.text)
            branch = re.search(r"\bto label\s+(%[\w.$-]+)\s+\[\s*label\s+(%[\w.$-]+)\s*\]",
                               code)
            return branch is not None and branch.group(1) != branch.group(2)
        return inst.opcode in ("br", "switch") and (inst.opcode == "switch" or inst.text.startswith("br i1"))


# atomic op -> the helper call that performs it (atomic events are placed by their call)
_ATOMIC_CALLS = {
    "set_release": r"\w*atomic\w*_set_release", "set": r"\w*atomic\w*_set", "read": r"\w*atomic\w*_read",
    "read_acquire": r"\w*atomic\w*_read_acquire", "cmpxchg": r"\w*cmpxchg\w*", "xchg": r"\w*xchg\w*",
    "set_bit": r"(?:\w*set_bit\w*|cpumask_set_cpu)", "clear_bit": r"(?:\w*clear_bit\w*|cpumask_clear_cpu)",
    "test_and_clear_bit": r"(?:\w*test_and_clear_bit|cpumask_test_and_clear_cpu)",
    "test_and_set_bit": r"\w*test_and_set_bit\w*",
}


def member_re(field: str) -> str:
    """Source spelling of a field below its root struct: `->scx.flags` for
    task_struct.scx.flags (not any `->flags`), `->list` for scx_dispatch_q.list."""
    parts = [re.escape(part.replace("[]", "")) for part in field.split(".")[1:]] or [re.escape(field)]
    return r"(?:\.|->)\s*" + r"\s*\.\s*".join(parts) + r"\b"


def _base_before(text: str, end: int) -> str | None:
    """The object expression that ends at text[end] (the text before `->member`):
    p, dsq, rq, this_rq(), cpu_rq(cpu), sch->global_dsqs[node]."""
    i = end
    while True:
        while i > 0 and text[i - 1] in " \t":
            i -= 1
        if i > 0 and text[i - 1] in ")]":
            opener, closer, depth = "([" [")]".index(text[i - 1])], text[i - 1], 0
            while i > 0:
                i -= 1
                depth += text[i] == closer
                depth -= text[i] == opener
                if depth == 0:
                    break
            if text[i] != opener:
                return None
        start = i
        while i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
            i -= 1
        if i == start and (i == 0 or text[i - 1] not in ")]"):
            break
        j = i
        while j > 0 and text[j - 1] in " \t":
            j -= 1
        if text[max(j - 2, 0):j] == "->" or (j > 0 and text[j - 1] == "."):
            i = j - (2 if text[j - 2:j] == "->" else 1)
            continue
        break
    base = " ".join(text[i:end].split())
    return base or None


_HELPER_CALL = re.compile(r"\b(?:list_\w+|hlist_\w+|rb_\w+|\w*atomic\w*|WRITE_ONCE|rcu_assign_pointer|"
                          r"(?:__)?(?:test_and_)?(?:set|clear)_bit|(?:__)?cpumask_\w+)\s*\(")
# cpumask helpers that only read their masks: never the object a write targets
_READ_ONLY_HELPER = re.compile(r"cpumask_(?:test_cpu|intersects|empty|full|weight\w*|equal|subset|first\w*|next\w*"
                               r"|any\w*|nth\w*|last|check)$|list_(?:empty\w*|is_\w+|first_entry\w*|next_entry)$")


def access_expr(source: Source, file: str, line: int, field: str) -> str | None:
    """The object a write/atomic on `field` at `line` targets: the expression before
    `->field` in the source, else the pointer argument of the helper call."""
    text = _strip_comments(source.line(file, line))
    for pattern in dict.fromkeys((member_re(field), member_re(field.split(".", 1)[0] + "." + field.rsplit(".", 1)[-1]))):
        m = re.search(pattern, text)
        if m:
            base = _base_before(text, m.start())
            if base:
                return base.lstrip("&*( ").strip() or None
    # The modifying helper on the line names the object; read-only helpers (the test in
    # `if (cpumask_test_cpu(c, a)) __cpumask_clear_cpu(c, b);`) do not. Two different
    # candidates leave expr unknown.
    candidates = []
    for m in _HELPER_CALL.finditer(text):
        name = m.group(0).rstrip("( \t").lstrip("_")
        if _READ_ONLY_HELPER.match(name):
            continue
        end = _balanced(text, m.end() - 1)
        args = _top_level_args(text[m.end():end - 1]) if end > 0 else []
        if args:
            # cpumask_set_cpu(cpu, mask): the mask is last; cpumask_andnot(dst, a, b): dst is first
            arg = args[-1] if name.startswith("cpumask_") and name.endswith("_cpu") else args[0]
            arg = arg.lstrip("&").strip()
            if arg:
                candidates.append(arg)
    return candidates[0] if len(set(candidates)) == 1 else None


def _top_level_args(text: str) -> list[str]:
    out, depth, current = [], 0, []
    for ch in text:
        depth += ch in "(["
        depth -= ch in ")]"
        if ch == "," and depth == 0:
            out.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    out.append("".join(current).strip())
    return [a for a in out if a]


def write_op(source: Source, file: str, line: int, field: str) -> str | None:
    """Refines a plain store (`set`) from the source: `|=` or, `&= ~` andnot, `++` inc,
    `--` dec, rcu_assign_pointer() rcu_assign, and list_add/list_del for a store that the
    optimizer merged out of an inlined list helper (it has no inline frame left)."""
    text = _strip_comments(source.line(file, line))
    m = re.search(member_re(field), text)
    if not m:
        return None
    before = text[:m.start()]
    if re.search(r"\brcu_assign_pointer\s*\([^;,]*$", before):
        return "rcu_assign"
    helper = re.search(r"\b((?:__)?(?:list|hlist|llist)_\w+|INIT_LIST_HEAD)\s*\([^;]*$", before)
    if helper:      # a store merged out of an inlined list_add()/list_del() call
        return list_op(helper.group(1))
    after = re.sub(r"^\s*\[[^\]]*\]", "", text[m.end():])
    base = _base_before(text, m.start()) or ""
    pre = before.rstrip()
    pre = pre[:len(pre) - len(base)] if base and pre.endswith(base) else pre
    for op, sign in (("inc", "+"), ("dec", "-")):
        if re.match(rf"\s*\{sign}\{sign}", after) or re.search(rf"\{sign}\{sign}\s*&?\s*$", pre):
            return op
    if re.match(r"\s*\|=", after):
        return "or"
    if re.match(r"\s*&=\s*~", after):
        return "andnot"
    return None


def write_lines(source: Source, file: str, start: int, end: int | None, field: str,
                kind: str = "write", op: str | None = None) -> list[int]:
    """Source lines in [start, end] that perform this write/atomic on `field`, spelled
    with its path below the root struct (member_re). Writes: assignments (=, op=, ++/--)
    or list/rb/WRITE_ONCE/rcu_assign_pointer calls naming it. Atomics: the atomic helper
    call for `op` (e.g. atomic_long_set_release(&p->scx.ops_state, ...)). Used to place
    accesses that the optimizer merged into a line-0 location."""
    member = member_re(field)
    if kind == "atomic":
        helper = _ATOMIC_CALLS.get(op or "", r"\w*atomic\w*")
        patterns = [re.compile(rf"\b{helper}\s*\([^;]*" + member)]
    else:
        patterns = [
            re.compile(member + r"(?:\s*\[[^\]]*\])?\s*(?:[-+*/|&^]|<<|>>)?=(?!=)|" + member
                       + r"\s*(?:\+\+|--)|(?:\+\+|--)\s*[\w>.-]*" + member),
            re.compile(r"\b(?:list_\w+|hlist_\w+|rb_\w+|RB_CLEAR_NODE|INIT_LIST_HEAD|WRITE_ONCE|rcu_assign_pointer)"
                       r"\s*\([^;]*" + member),
        ]
    lines = []
    for n in range(start, (end or start + 400) + 1):
        text = _strip_comments(source.line(file, n))
        if any(p.search(text) for p in patterns):
            lines.append(n)
    return lines
