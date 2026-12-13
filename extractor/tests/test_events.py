"""B6: ordered events (locks, lockdep asserts, warn/error, guards, writes, atomics)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

import jsonschema

from extractor.scxa_extract import extract
from extractor.scxa_extract.debuginfo import Source
from extractor.scxa_extract.events import (PRIMITIVE_FRAME, EventExtractor, access_expr, atomic_op, branch_regions, guard_at,
                                          write_lines, write_op)
from extractor.scxa_extract.graph import Limits, Program
from extractor.scxa_extract.ir import parse_module

REPO = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((REPO / "contracts/callgraph.schema.json").read_text(encoding="utf-8"))
BUILD = Path(os.environ.get("SCXA_IR_BUILD", REPO / "extractor/build"))

EXT_C = {
    10: "void kfunc_b(struct scx_dispatch_q *dsq, struct task_struct *p)",
    11: "{",
    12: "\tif (!p)",
    13: "\t\treturn;",
    14: "\traw_spin_lock(&dsq->lock);",
    15: "\tlockdep_assert_held(&dsq->lock);",
    16: "\tWARN_ON_ONCE(p->pid);",
    17: "\tp->pid = 3;",
    18: '\tscx_error(sch, "bad thing %d", 1);',
    19: "\traw_spin_unlock(&dsq->lock);",
    20: "\tlockdep_assert_not_held(&dsq->lock);",
    21: "\tscx_exit(sch, SCX_EXIT_UNREG, 0, \"bye\");",
    22: "}",
}

IR = r"""
%struct.scx_dispatch_q = type { i32 }
%struct.task_struct = type { i32 }

define dso_local void @kfunc_b(ptr %dsq, ptr %p) !dbg !10 {
entry:
  call void @llvm.dbg.value(metadata ptr %dsq, metadata !60, metadata !DIExpression()), !dbg !12
  call void @llvm.dbg.value(metadata ptr %p, metadata !62, metadata !DIExpression()), !dbg !12
  %c = icmp eq ptr %p, null, !dbg !12
  br i1 %c, label %out, label %body, !dbg !12

body:
  call void @_raw_spin_lock(ptr %dsq), !dbg !14
  %h = call i32 @lock_is_held_type(ptr %dsq, i32 -1), !dbg !15
  %n = icmp eq i32 %h, 0, !dbg !15
  call void asm sideeffect "1:\09 ud2 \0A.pushsection __bug_table,\22aw\22", "i"(i32 15), !dbg !15
  call void asm sideeffect "1:\09 ud2 \0A.pushsection __bug_table,\22aw\22", "i"(i32 16), !dbg !16
  %pid = getelementptr inbounds %struct.task_struct, ptr %p, i64 0, i32 0, !dbg !17
  store i32 3, ptr %pid, align 4, !dbg !17
  call void (ptr, i32, i64, ptr, ...) @scx_exit(ptr null, i32 noundef 1024, i64 0, ptr null), !dbg !18
  call void @_raw_spin_unlock(ptr %dsq), !dbg !19
  %h2 = call i32 @lock_is_held_type(ptr %dsq, i32 -1), !dbg !20
  %n2 = icmp eq i32 %h2, 1, !dbg !20
  call void (ptr, i32, i64, ptr, ...) @scx_exit(ptr null, i32 noundef 64, i64 0, ptr null), !dbg !21
  br label %out

out:
  ret void, !dbg !22
}

declare void @_raw_spin_lock(ptr)
declare void @_raw_spin_unlock(ptr)
declare i32 @lock_is_held_type(ptr, i32)
declare void @scx_exit(ptr, i32, i64, ptr, ...)
declare void @llvm.dbg.value(metadata, metadata, metadata)

!1 = !DIFile(filename: "kernel/sched/build_policy.c", directory: "@ROOT@")
!2 = !DIFile(filename: "kernel/sched/ext.c", directory: "@ROOT@")
!10 = distinct !DISubprogram(name: "kfunc_b", scope: !2, file: !2, line: 10, spFlags: DISPFlagDefinition)
!12 = !DILocation(line: 12, column: 6, scope: !10)
!14 = !DILocation(line: 14, column: 2, scope: !10)
!15 = !DILocation(line: 15, column: 2, scope: !10)
!16 = !DILocation(line: 16, column: 2, scope: !10)
!17 = !DILocation(line: 17, column: 9, scope: !10)
!18 = !DILocation(line: 18, column: 2, scope: !10)
!19 = !DILocation(line: 19, column: 2, scope: !10)
!20 = !DILocation(line: 20, column: 2, scope: !10)
!21 = !DILocation(line: 21, column: 2, scope: !10)
!22 = !DILocation(line: 22, column: 1, scope: !10)
!50 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "scx_dispatch_q", file: !2, line: 1, size: 32, elements: !51)
!51 = !{!52}
!52 = !DIDerivedType(tag: DW_TAG_member, name: "lock", scope: !50, file: !2, line: 2, baseType: !53, size: 32)
!53 = !DIDerivedType(tag: DW_TAG_typedef, name: "raw_spinlock_t", file: !2, line: 3, baseType: !57)
!54 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "task_struct", file: !2, line: 5, size: 32, elements: !55)
!55 = !{!56}
!56 = !DIDerivedType(tag: DW_TAG_member, name: "pid", scope: !54, file: !2, line: 6, baseType: !57, size: 32)
!57 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!60 = !DILocalVariable(name: "dsq", arg: 1, scope: !10, file: !2, line: 10, type: !61)
!61 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !50, size: 64)
!62 = !DILocalVariable(name: "p", arg: 2, scope: !10, file: !2, line: 10, type: !63)
!63 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !54, size: 64)
"""


def kernel_tree(files: dict[str, dict[int, str]]) -> Path:
    root = Path(tempfile.mkdtemp())
    for rel, lines in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines.get(n, "") for n in range(1, max(lines) + 1)) + "\n", encoding="utf-8")
    return root


BRANCHES_C = [
    "void f(int a, int b, int c)",        # 1
    "{",                                   # 2
    "\tif (a) {",                          # 3
    "\t\tguard(raw_spinlock)(&l);",         # 4
    "\t\tx();",                             # 5
    "\t} else if (pick(b)) {",              # 6
    "\t\ty();",                             # 7
    "\t} else {",                           # 8
    "\t\tz();",                             # 9
    "\t}",                                  # 10
    "\tif (c) w(); /* if (no) */",           # 11
    "#if 0",                                # 12
    "\tif (b)",                             # 13
    "\t\tv(\"if (str)\",",                   # 14
    "\t\t  1);",                            # 15
    "\telse",                               # 16
    "\t\tu();",                             # 17
    "#endif",                               # 18
    "}",                                    # 19
]


class BranchRegionTests(unittest.TestCase):
    """Every then/else branch of every `if`, column-precise (cond on every conditional branch)."""

    @classmethod
    def setUpClass(cls):
        root = kernel_tree({"f.c": dict(enumerate(BRANCHES_C, start=1))})
        cls.regions = branch_regions(Source(root), "f.c", 1, 19)

    def conds(self, line, column):
        return [r.condition() for r in sorted(self.regions, key=lambda r: (r.order, r.negated))
                if r.contains(line, column)]

    def test_then_else_and_else_if_chain(self):
        self.assertEqual(["a"], self.conds(5, 3))                         # x()
        self.assertEqual(["!(a)", "pick(b)"], self.conds(7, 3))            # y(): else-if
        self.assertEqual(["!(a)", "!(pick(b))"], self.conds(9, 3))         # z(): final else

    def test_scope_cleanup_on_the_closing_brace_belongs_to_the_branch(self):
        # `} else if (pick(b)) {` holds both the then-branch's guard() unlock (column of `}`)
        # and the evaluation of pick(b), which only happens when !a
        self.assertEqual(["a"], self.conds(6, 2))
        self.assertEqual(["!(a)"], self.conds(6, 14))

    def test_one_line_body_and_its_condition(self):
        line = BRANCHES_C[10]
        self.assertEqual(["c"], self.conds(11, line.index("w()") + 1))
        self.assertEqual([], self.conds(11, line.index("c)") + 1))       # evaluating c is unconditional
        self.assertEqual([], self.conds(11, 0))                           # no column: the `if` line is never a branch

    def test_statement_bodies_spanning_lines_and_else(self):
        # the preprocessor line itself is skipped, the code under it is still read
        self.assertEqual(["b"], self.conds(15, 5))
        self.assertEqual(["!(b)"], self.conds(17, 3))
        self.assertEqual(["b"], self.conds(14, 0))                        # line fallback
        self.assertEqual([], self.conds(16, 0))                           # `else` keyword line, no code

    def test_strings_comments_and_preprocessor_are_not_ifs(self):
        self.assertEqual(["a", "pick(b)", "c", "b"], [r.cond for r in sorted(self.regions, key=lambda r: r.order)
                                                      if not r.negated])

    def test_without_source(self):
        self.assertIsNone(branch_regions(Source(None), "f.c", 1, 19))


class EventTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = kernel_tree({"kernel/sched/ext.c": EXT_C})
        path = root / "b.ll"
        path.write_text(IR.replace("@ROOT@", str(root)), encoding="utf-8")
        program = Program([parse_module(path)], root)
        program.collect()
        cls.graph = program.to_json(["kfunc_b"], {"kfunc_b"}, "v7.1", None, Limits(expand=("*",)))
        cls.node = cls.graph["nodes"]["kfunc_b"]

    def test_schema_valid(self):
        jsonschema.validate(self.graph, SCHEMA)

    def test_events_in_source_order(self):
        self.assertEqual([
            {"kind": "guard", "cond": "!p", "action": "return", "line": 12},
            {"kind": "lock", "lock": "dsq", "expr": "&dsq->lock", "line": 14},
            {"kind": "assert_held", "lock": "dsq", "expr": "&dsq->lock", "line": 15},
            {"kind": "warn", "msg": "p->pid", "line": 16},
            {"kind": "write", "field": "task_struct.pid", "op": "set", "expr": "p", "line": 17},
            {"kind": "error", "msg": "bad thing %d", "line": 18},
            {"kind": "unlock", "lock": "dsq", "expr": "&dsq->lock", "line": 19},
            {"kind": "assert_not_held", "lock": "dsq", "expr": "&dsq->lock", "line": 20},
        ], self.node["events"])

    def test_lock_assert_and_exit_helpers_are_not_call_edges(self):
        self.assertEqual([], self.node["callees"])
        for name in ("_raw_spin_lock", "lock_is_held_type", "scx_exit"):
            self.assertNotIn(name, self.graph["nodes"])

    def test_writes_have_matching_events(self):
        self.assertEqual(["task_struct.pid"], self.node["writes"])


class GuardSourceTests(unittest.TestCase):
    def guard(self, *lines):
        root = kernel_tree({"f.c": {i + 1: text for i, text in enumerate(lines)}})
        return guard_at(Source(root), "f.c", 1)

    def test_return_and_error(self):
        self.assertEqual(("unlikely(!sch)", "return"), self.guard("if (unlikely(!sch))", "\treturn false;"))
        self.assertEqual(("x", "error"), self.guard("if (x) {", '\tscx_error(sch, "no");', "\treturn;", "}"))

    def test_goto_break_continue(self):
        self.assertEqual(("a", "continue"), self.guard("if (a) {", "\tunlock(r);", "\tgoto out;", "}"))
        self.assertEqual(("b", "continue"), self.guard("if (b) break;"))

    def test_goto_to_a_label_that_only_cleans_up_and_returns_is_return(self):
        self.assertEqual(("a", "return"), self.guard("if (a) {", "\tunlock(r);", "\tgoto out;", "\t}",
                                                     "\tkick();", "out:", "\tlocal_irq_restore(f);", "}"))
        # labels falling through into each other are still cleanup
        self.assertEqual(("b", "return"), self.guard("if (b)", "\tgoto out_dsq;", "\twork();", "out_dsq:",
                                                     "\tunlock(d);", "out_rcu:", "\trcu_read_unlock();", "}"))
        # the error is in the label's code
        self.assertEqual(("c", "error"), self.guard("if (c)", "\tgoto cross;", "\treturn 0;", "cross:",
                                                    '\tscx_error(sch, "x");', "\treturn -EINVAL;", "}"))

    def test_branch_extent_and_error_message(self):
        from extractor.scxa_extract.events import guard_info
        root = kernel_tree({"f.c": {1: "if (a &&", 2: "    b) {", 3: "\t/* x", 4: "\t   y */ unlock(r);",
                                    5: '\tscx_error(sch, "bad %d", a);', 6: "\treturn;", 7: "\t}", 8: "}"}})
        g = guard_info(Source(root), "f.c", 1)
        self.assertEqual(("a && b", "error", 4, 6, "bad %d"), (g.cond, g.action, g.first, g.last, g.msg))
        self.assertEqual(("x", "return"), self.guard("if (x) {", "\tWARN_ON_ONCE(y);", "\treturn;", "}"))
        self.assertEqual(("x", "error"), self.guard("if (x) {", "\tWARN_ON_ONCE(1);", "\treturn;", "}"))

    def test_goto_back_or_into_more_control_flow_is_continue(self):
        self.assertEqual(("a", "continue"), self.guard("if (a)", "\tgoto retry;", "\twork();", "}"))
        self.assertEqual(("b", "continue"), self.guard("if (b)", "\tgoto out;", "\twork();", "out:",
                                                       "\tif (x)", "\t\tkick();", "}"))

    def test_fallback_only_without_else(self):
        self.assertEqual(("!dsq", "fallback"), self.guard("if (!dsq)", "\tdsq = find_global_dsq(sch);"))
        self.assertIsNone(self.guard("if (slice)", "\tp->scx.slice = slice;", "else", "\tp->scx.slice = 1;"))

    def test_block_that_only_contains_an_exit_in_a_nested_if_is_not_a_guard(self):
        self.assertIsNone(self.guard("if (t) {", "\tif (c) {", "\t\tgoto out;", "\t}", "\tunlock(t);", "}"))

    def test_comments_and_multiline_conditions(self):
        self.assertEqual(("a && b", "return"), self.guard("if (a && /* x ) */", "    b)", "\treturn; // done"))

    def test_not_an_if(self):
        self.assertIsNone(self.guard("while (x)", "\treturn;"))


class HelperTests(unittest.TestCase):
    def test_atomic_ops(self):
        for name, op in (("atomic_long_set_release", "set_release"), ("atomic_long_try_cmpxchg", "cmpxchg"),
                         ("atomic_long_read_acquire", "read_acquire"), ("atomic_long_read", "read"),
                         ("cpumask_set_cpu", "set_bit"), ("cpumask_test_and_clear_cpu", "test_and_clear_bit"),
                         ("atomic_long_set", "set"), ("atomic_inc", "inc"), ("atomic_long_andnot", "andnot"),
                         ("atomic_long_fetch_andnot", "andnot"), ("atomic_long_fetch_and", "and"),
                         ("atomic_long_and", "and")):
            self.assertEqual(op, atomic_op(name), name)

    def test_primitive_frames_are_lock_wrappers_only(self):
        for name in ("raw_spin_rq_unlock", "raw_spin_rq_lock_irqsave", "raw_spin_rq_trylock", "rq_lock_irqsave",
                     "task_rq_unlock", "rq_unpin_lock", "rq_repin_lock", "double_rq_lock", "double_lock_balance",
                     "_double_lock_balance", "lockdep_assert_rq_held", "__rq_lockp", "class_rq_lock_irqsave_constructor"):
            self.assertTrue(PRIMITIVE_FRAME.fullmatch(name), name)
        for name in ("rq_clock", "rq_clock_task", "rq_clock_pelt", "rq_clock_skip_update",
                     "double_rq_clock_clear_update", "update_rq_clock"):
            self.assertIsNone(PRIMITIVE_FRAME.fullmatch(name), name)

    def test_write_expr_and_op_from_the_source(self):
        lines = {1: "\tp->scx.flags |= SCX_TASK_QUEUED;", 2: "\tthis_rq()->scx.flags &= ~SCX_RQ_IN_WAKEUP;",
                 3: "\t--dsq->nr;", 4: "\tcpu_rq(cpu)->scx.nr_running++;",
                 5: "\tlist_add(&p->scx.dsq_list.node, &dsq->list);", 6: "\trcu_assign_pointer(rq->scx.sched, sch);",
                 7: "\tsch->global_dsqs[node]->nr = 0;", 8: "\tatomic_long_set_release(&p->scx.ops_state, NONE);"}
        src = Source(kernel_tree({"f.c": lines}))
        cases = [(1, "task_struct.scx.flags", "p", "or"), (2, "rq.scx.flags", "this_rq()", "andnot"),
                 (3, "scx_dispatch_q.nr", "dsq", "dec"), (4, "rq.scx.nr_running", "cpu_rq(cpu)", "inc"),
                 (5, "scx_dispatch_q.list", "dsq", "list_add"), (5, "task_struct.scx.dsq_list.node", "p", "list_add"),
                 (6, "rq.scx.sched", "rq", "rcu_assign"), (7, "scx_dispatch_q.nr", "sch->global_dsqs[node]", None),
                 (8, "task_struct.scx.ops_state", "p", None)]
        for line, field, expr, op in cases:
            self.assertEqual((expr, op), (access_expr(src, "f.c", line, field), write_op(src, "f.c", line, field)), line)

    def test_only_locked_asm_bit_ops_are_atomic(self):
        from extractor.scxa_extract.fields import _ASM_LOCKED, _ASM_RMW
        locked = 'call void asm sideeffect ".pushsection .smp_locks\\0A671:\\0A\\09lock  btsq  $1,$0", "=*m"(ptr elementtype(i64) %m, i64 %b)'
        plain = 'call void asm sideeffect " btrq  $1,$0", "=*m"(ptr elementtype(i64) %m, i64 %b)'
        xchg = 'call i64 asm sideeffect "xchgq $0,$1", "=r,=*m"(ptr elementtype(i64) %m)'
        newline_lock = 'call void asm sideeffect "nop\\0Alock btrl $1,$0", "=*m"(ptr elementtype(i32) %m, i32 %b)'
        leading_lock = 'call void asm sideeffect "lock; orb $1,$0", "=*m"(ptr elementtype(i8) %m, i8 %b)'
        cmpxchg = 'call i64 asm sideeffect "cmpxchgq $2,$1", "=*m"(ptr elementtype(i64) %m)'
        smp_locks = 'call void asm sideeffect ".pushsection .smp_locks\\0A btsq $1,$0", "=*m"(ptr elementtype(i64) %m, i64 %b)'
        for body, atomic in ((locked, True), (plain, False), (xchg, True), (newline_lock, True),
                             (leading_lock, True), (cmpxchg, False), (smp_locks, False)):
            self.assertTrue(_ASM_RMW.search(body), body)
            self.assertEqual(atomic, bool(_ASM_LOCKED.search(body)), body)

    def test_plain_asm_rmw_op_comes_from_the_mnemonic(self):
        from extractor.scxa_extract.fields import asm_rmw_op
        for template, op in ((" btrq  $1,$0", "clear_bit"), (" btsq  $1,$0", "set_bit"), ("btcl $1,$0", "change_bit"),
                             ("incl %gs:$0", "inc"), ("decq %gs:$0", "dec"), ("orl $1,$0", "or"),
                             ("andl $1, %gs:$0", "and"), ("xaddq $0,$1", "add"), ("nop", "rmw")):
            self.assertEqual(op, asm_rmw_op(f'call void asm sideeffect "{template}", "=*m"(ptr %m)'), template)
        ev = EventExtractor(None, None).access_event("plain_rmw", "rq.scx.flags", True, (), 0, asm_op="inc")
        self.assertEqual({"kind": "write", "field": "rq.scx.flags", "op": "inc"}, ev)       # not set_bit

    def test_cpumask_helpers_name_their_object(self):
        src = Source(kernel_tree({"f.c": {1: "\t__cpumask_clear_cpu(cpu, idle_smts);",
                                          2: "\tcpumask_andnot(idle_smts, idle_smts, smt);",
                                          3: "\tcpumask_set_cpu(cpu, this_scx->cpus_to_kick);"}}))
        self.assertEqual("idle_smts", access_expr(src, "f.c", 1, "scx_idle_cpus.smt"))
        self.assertEqual("idle_smts", access_expr(src, "f.c", 2, "scx_idle_cpus.smt"))
        self.assertEqual("this_scx", access_expr(src, "f.c", 3, "rq.scx.cpus_to_kick"))
        src = Source(kernel_tree({"f.c": {1: "\tif (cpumask_test_cpu(c, a)) __cpumask_clear_cpu(c, b);",
                                          2: "\t__cpumask_clear_cpu(c, a); __cpumask_set_cpu(c, b);"}}))
        self.assertEqual("b", access_expr(src, "f.c", 1, "scx_idle_cpus.smt"))     # the written mask, not the test
        self.assertIsNone(access_expr(src, "f.c", 2, "scx_idle_cpus.smt"))        # two writers: unknown

    def test_write_lines_use_the_path_below_the_root(self):
        root = kernel_tree({"f.c": {1: "void f(void) {", 2: "\trq->scx.flags |= X;", 3: "\tsch->flags = 0;",
                                    4: "\tp->scx.flags = 0;", 5: "\tdsq->nr = 0;", 6: "}"}})
        src = Source(root)
        # not sch->flags; rq->scx.flags has the same spelling below its root, only types could tell
        self.assertEqual([2, 4], write_lines(src, "f.c", 1, 6, "task_struct.scx.flags"))
        self.assertEqual([5], write_lines(src, "f.c", 1, 6, "scx_dispatch_q.nr"))

    def test_write_lines_for_merged_stores(self):
        root = kernel_tree({"f.c": {1: "void f(void) {", 2: "\tif (s)", 3: "\t\tp->scx.slice = s;",
                                    4: "\telse", 5: "\t\tp->scx.slice = p->scx.slice ?: 1;",
                                    6: "\tif (p->scx.slice == 0)", 7: "\t\tlist_add(&p->scx.dsq_list.node, h);",
                                    8: "}"}})
        src = Source(root)
        self.assertEqual([3, 5], write_lines(src, "f.c", 1, 8, "task_struct.scx.slice"))
        self.assertEqual([7], write_lines(src, "f.c", 1, 8, "task_struct.scx.dsq_list.node"))

    def test_write_lines_for_merged_atomic_stores(self):
        root = kernel_tree({"f.c": {1: "void f(void) {", 2: "\topss = atomic_long_read(&p->scx.ops_state);",
                                    3: "\tif (a)", 4: "\t\tatomic_long_set_release(&p->scx.ops_state, NONE);",
                                    5: "\telse", 6: "\t\tatomic_long_set_release(&p->scx.ops_state, NONE);",
                                    7: "}"}})
        src = Source(root)
        field = "task_struct.scx.ops_state"
        self.assertEqual([4, 6], write_lines(src, "f.c", 1, 7, field, "atomic", "set_release"))
        self.assertEqual([2], write_lines(src, "f.c", 1, 7, field, "atomic", "read"))
        self.assertEqual([], write_lines(src, "f.c", 1, 7, field))          # no plain assignment


@unittest.skipUnless((BUILD / "kernel/sched/build_policy.ll").exists(),
                     "real IR not built (run extractor/build_kernel_ir.sh)")
class RealIREventTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = extract.run(extract.build_parser().parse_args(["--build-dir", str(BUILD)]))

    def events(self, name):
        return self.graph["nodes"][name]["events"]

    def test_every_callee_and_write_has_an_event(self):
        for name, node in self.graph["nodes"].items():
            if "events" not in node:
                continue
            calls = {(e["target"], e.get("line")) for e in node["events"] if e["kind"] == "call"}
            self.assertEqual(len(node["callees"]), sum(e["kind"] == "call" for e in node["events"]), name)
            for callee in node["callees"]:
                self.assertIn((callee["target"], callee.get("line")), calls, name)
            # a store of each written field, not just any event on it (an atomic read
            # must not stand in for a merged store)
            stored = {e.get("field") for e in node["events"]
                      if e["kind"] == "write" or (e["kind"] == "atomic" and e.get("op") not in ("read", "read_acquire"))}
            self.assertLessEqual(set(node.get("writes", [])), stored, name)

    def test_consume_dispatch_q_locks_the_dsq(self):
        events = self.events("consume_dispatch_q")
        self.assertIn({"kind": "lock", "lock": "dsq", "expr": "&dsq->lock", "line": 2525}, events)
        self.assertIn({"kind": "unlock", "lock": "dsq", "expr": "&dsq->lock", "line": 2555}, events)

    def test_lockdep_asserts_rq_and_dsq(self):
        events = self.events("move_local_task_to_local_dsq")
        self.assertIn({"kind": "assert_held", "lock": "dsq", "expr": "&src_dsq->lock", "line": 2256}, events)
        self.assertIn({"kind": "assert_held", "lock": "rq", "expr": "dst_rq", "line": 2257}, events)
        self.assertNotIn(2257, [e.get("line") for e in events if e["kind"] == "warn"])   # folded into the assert
        self.assertIn({"kind": "assert_held", "lock": "irqs_disabled", "line": 8102},
                      self.events("scx_dsq_insert_preamble"))         # no object, so no expr

    def test_guards_including_inlined_conditions(self):
        events = self.events("scx_kick_cpu")
        self.assertIn({"kind": "guard", "cond": "!ops_cpu_valid(sch, cpu, NULL)", "action": "return", "line": 8886}, events)
        # goto out; where out: only restores IRQs and returns
        self.assertIn({"kind": "guard", "cond": "can_skip_idle_kick(target_rq)", "action": "return", "line": 8913}, events)
        self.assertIn({"kind": "guard", "cond": "task_rq(p) != scx_locked_rq()", "action": "error",
                       "msg": "select_cpu kfunc called cross-task on %s[%d]", "line": 945},
                      self.events("select_cpu_from_kfunc"))           # cross_task: scx_error(); return
        self.assertIn({"kind": "guard", "cond": "unlikely(dspc->cursor >= sch->dsp_max_batch)", "action": "error",
                       "msg": "dispatch buffer overflow", "line": 8138}, self.events("scx_dsq_insert_commit"))

    def test_rq_unlock_through_rq_lockp_is_an_rq_unlock(self):
        events = self.events("move_remote_task_to_local_dsq")
        self.assertIn({"kind": "unlock", "lock": "rq", "expr": "src_rq", "line": 2294}, events)
        self.assertIn({"kind": "lock", "lock": "rq", "expr": "dst_rq", "line": 2295}, events)
        tokens = {e["lock"] for node in self.graph["nodes"].values() for e in node.get("events", [])
                  if e["kind"] in ("lock", "unlock", "assert_held", "assert_not_held")}
        self.assertNotIn("unknown", tokens)
        self.assertLessEqual({"rq", "dsq", "pi_lock"}, tokens)

    def test_rq_lock_wrappers_are_folded_and_their_retry_unlock_dropped(self):
        node = self.graph["nodes"]["scx_bpf_cpuperf_set"]
        self.assertFalse({"rq_lock_irqsave", "rq_unlock_irqrestore"} & {c["target"] for c in node["callees"]})
        locks = [(e["kind"], e["lock"], e["line"]) for e in node["events"] if e["kind"] in ("lock", "unlock")]
        self.assertEqual([("lock", "rq", 9454), ("unlock", "rq", 9462)], locks)
        for name in ("rq_lock_irqsave", "_raw_spin_rq_lock_irqsave", "raw_spin_rq_lock", "rq_pin_lock"):
            self.assertNotIn(name, self.graph["nodes"])
        for name, n in self.graph["nodes"].items():
            events = n.get("events", [])
            for a, b in zip(events, events[1:]):
                self.assertFalse(a["kind"] == "lock" and b["kind"] == "unlock" and a.get("lock") == b.get("lock")
                                 and a.get("line") == b.get("line"), name)   # SCHED_CORE retry, not a release

    def test_lock_token_comes_from_the_struct_declaring_the_lock(self):
        # bypass_dsq.lock in struct scx_sched_pcpu is a DSQ lock
        self.assertEqual([{"kind": "assert_held", "lock": "dsq", "expr": "&dsq->lock", "line": 588}],
                         [e for e in self.events("nldsq_next_task") if e["kind"].startswith("assert")])

    def test_lockdep_is_held_outside_an_assertion_is_not_an_assert(self):
        # rcu_dereference_protected(..., lockdep_is_held(&p->pi_lock) || lockdep_is_held(rq lock))
        self.assertEqual([], [e for e in self.events("scx_task_sched") if e["kind"].startswith("assert")])

    def test_rq_clock_is_a_call_not_a_lock_wrapper(self):
        self.assertIn("rq_clock", {c["target"] for c in self.graph["nodes"]["cpufreq_update_util"]["callees"]})
        self.assertIn({"kind": "assert_held", "lock": "rq", "expr": "rq", "line": 1774}, self.events("rq_clock"))

    def test_rbtree_calls_write_the_node_and_root(self):
        events = self.events("task_unlink_from_dsq")
        self.assertIn({"kind": "write", "field": "task_struct.scx.dsq_priq", "op": "rb_erase", "cond": "p->scx.dsq_flags & SCX_TASK_DSQ_ON_PRIQ", "expr": "p", "line": 1652}, events)
        self.assertIn({"kind": "write", "field": "scx_dispatch_q.priq", "op": "rb_erase", "cond": "p->scx.dsq_flags & SCX_TASK_DSQ_ON_PRIQ", "expr": "dsq", "line": 1652}, events)
        self.assertIn({"kind": "write", "field": "scx_dispatch_q.priq", "op": "rb_insert", "cond": "enq_flags & SCX_ENQ_DSQ_PRIQ", "expr": "dsq", "line": 1568},
                      self.events("dispatch_enqueue"))

    def test_writes_carry_their_object_and_op(self):
        events = self.events("task_unlink_from_dsq")
        self.assertIn({"kind": "write", "field": "task_struct.scx.dsq_flags", "op": "andnot", "cond": "p->scx.dsq_flags & SCX_TASK_DSQ_ON_PRIQ", "expr": "p", "line": 1654}, events)
        moved = [(e["op"], e["line"]) for e in self.events("move_local_task_to_local_dsq")
                 if e.get("field") == "task_struct.scx.dsq_list.node"]
        self.assertEqual([("list_add", 2262), ("list_add", 2264)], moved)     # merged list_add stores
        self.assertIn({"kind": "write", "field": "rq.scx.nr_immed", "op": "dec", "cond": "p->scx.flags & SCX_TASK_IMMED", "expr": "rq", "line": 1417},
                      self.events("dsq_dec_nr"))

    def test_branch_events_come_before_their_guard_with_its_cond(self):
        events = self.events("consume_dispatch_q")
        at = {(e["kind"], e.get("line")): i for i, e in enumerate(events)}
        for kind, line in (("call", 2542), ("call", 2543), ("unlock", 2544)):
            self.assertLess(at[(kind, line)], at[("guard", 2541)], line)
            self.assertEqual("rq == task_rq", events[at[(kind, line)]]["cond"])
        # nested: the returning guard at 2549 is inside the branch of the guard at 2548
        self.assertLess(at[("guard", 2549)], at[("guard", 2548)])
        self.assertEqual("likely(consume_remote_task(rq, p, enq_flags, dsq, task_rq))", events[at[("guard", 2549)]]["cond"])
        # only the fall-through path reaches the final unlock
        self.assertNotIn("cond", events[at[("unlock", 2555)]])

    def test_jump_label_guard_is_recovered(self):
        # check_builtin_idle_enabled() is static_branch_likely(): an asm goto (two-line callbr)
        events = self.events("scx_bpf_test_and_clear_cpu_idle")
        at = {(e["kind"], e.get("line"), e.get("target") or e.get("cond")): i for i, e in enumerate(events)}
        call = at[("call", 1272, "check_builtin_idle_enabled")]
        guard = at[("guard", 1272, "!check_builtin_idle_enabled(sch)")]
        self.assertLess(call, guard)
        self.assertEqual("return", events[guard]["action"])
        self.assertLess(guard, at[("guard", 1275, "!ops_cpu_valid(sch, cpu, NULL)")])
        self.assertIn({"kind": "guard", "cond": "static_branch_likely(&scx_builtin_idle_enabled)", "action": "return",
                       "line": 872}, self.events("check_builtin_idle_enabled"))

    def test_non_atomic_cpumask_clear_is_a_plain_write(self):
        events = [e for e in self.events("scx_idle_test_and_clear_cpu") if e["kind"] in ("write", "atomic")]
        # __cpumask_clear_cpu() is a btr without lock; cpumask_test_and_clear_cpu() is lock btr
        self.assertIn({"kind": "write", "field": "scx_idle_cpus.smt", "op": "clear_bit",
                       "cond": "sched_smt_active() && !(cpumask_intersects(smt, idle_smts)) && cpumask_test_cpu(cpu, idle_smts)",
                       "expr": "idle_smts", "line": 105}, events)
        self.assertIn({"kind": "atomic", "field": "scx_idle_cpus.cpu", "op": "test_and_clear_bit", "expr": "idle_cpus",
                       "line": 109}, events)
        self.assertNotIn(("atomic", 105), [(e["kind"], e["line"]) for e in events])

    def test_warn_trap_and_sanity_warns(self):
        warns = [e for e in self.events("direct_dispatch") if e["kind"] == "warn"]
        self.assertIn(1852, [e["line"] for e in warns])                 # WARN_ONCE(true, fmt...) via WARN_trap
        guards = {e["line"]: e["action"] for e in self.graph["nodes"]["dsq_inc_nr"]["events"] if e["kind"] == "guard"}
        self.assertEqual("return", guards[1381])                       # WARN_ON_ONCE(cond); return;
        self.assertFalse([e for e in self.events("dump_newline") if e["kind"] == "warn"])   # tracepoint's own WARN

    def test_errors_writes_and_atomics(self):
        self.assertIn({"kind": "error", "msg": "dispatch buffer overflow", "cond": "unlikely(dspc->cursor >= sch->dsp_max_batch)",
                       "line": 8139}, self.events("scx_dsq_insert_commit"))
        self.assertIn({"kind": "write", "field": "task_struct.scx.ddsp_dsq_id", "op": "set", "expr": "p", "line": 1793},
                      self.events("mark_direct_dispatch"))
        self.assertIn({"kind": "atomic", "field": "rq.scx.cpus_to_kick", "op": "set_bit",
                       "cond": "!(flags & SCX_KICK_IDLE)", "expr": "this_rq", "line": 8921}, self.events("scx_kick_cpu"))
        self.assertIn({"kind": "atomic", "field": "task_struct.scx.ops_state", "op": "read", "expr": "p", "line": 8145},
                      self.events("scx_dsq_insert_commit"))
        ops = [(e["op"], e["line"]) for e in self.events("direct_dispatch") if e.get("field") == "task_struct.scx.ops_state"]
        self.assertEqual([("read", 1839), ("set_release", 1849), ("set_release", 1854)], ops)   # merged stores placed
        slices = [e for e in self.events("scx_bpf_dsq_insert___v2") if e.get("field") == "task_struct.scx.slice"]
        self.assertEqual([8208, 8210], [e["line"] for e in slices])     # merged line-0 store placed from source


if __name__ == "__main__":
    unittest.main()
