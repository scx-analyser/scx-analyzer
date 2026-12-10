"""Independent synthetic asm-goto IR regressions, not kernel extraction/proof.

The base fixture was hand-authored, then verified/printed with LLVM 15.
Mutated instruction shapes below are parser probes, not real kernel IR.
Its two-line callbr models an inlined key check and a caller's early return.
It is not the missing clang-18 kernel IR or evidence of its exact debug locations.
"""
from pathlib import Path
import tempfile
import unittest

from extractor.scxa_extract.events import Event, EventExtractor
from extractor.scxa_extract.graph import Limits, Program
from extractor.scxa_extract.ir import Instruction, parse_module


SOURCE = '''static bool fixture_check(int key)
{
    if (arch_key(key))
        return true;
    report_disabled();
    return false;
}
bool fixture_idle(int key)
{
    if (!fixture_check(key))
        return false;
    return touch_mask();
}
'''

IR = r'''
source_filename = "independent-callbr-fixture.c"
target triple = "x86_64-unknown-linux-gnu"

define i1 @fixture_idle(i1 %key) !dbg !3 {
entry:
  callbr void asm sideeffect "", "!i"()
          to label %disabled [label %enabled], !dbg !20
disabled:
  call void @report_disabled(), !dbg !21
  ret i1 false, !dbg !22
enabled:
  %result = call i1 @touch_mask(), !dbg !23
  ret i1 %result, !dbg !24
}
declare void @report_disabled()
declare i1 @touch_mask()

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!5, !6}
!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "INDEPENDENT SYNTHETIC FIXTURE", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "kernel/sched/ext_idle.c", directory: "@ROOT@")
!2 = !DISubroutineType(types: !4)
!3 = distinct !DISubprogram(name: "fixture_idle", scope: !1, file: !1, line: 8, type: !2, scopeLine: 8, spFlags: DISPFlagDefinition, unit: !0)
!4 = !{null}
!5 = !{i32 2, !"Dwarf Version", i32 4}
!6 = !{i32 2, !"Debug Info Version", i32 3}
!7 = distinct !DISubprogram(name: "fixture_check", scope: !1, file: !1, line: 1, type: !2, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!8 = !DIFile(filename: "include/fixture_jump_label.h", directory: "@ROOT@")
!9 = distinct !DISubprogram(name: "arch_key", scope: !8, file: !8, line: 1, type: !2, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!10 = !DILocation(line: 10, column: 10, scope: !3)
!11 = !DILocation(line: 3, column: 9, scope: !7, inlinedAt: !10)
!20 = !DILocation(line: 2, column: 5, scope: !9, inlinedAt: !11)
!21 = !DILocation(line: 5, column: 5, scope: !7, inlinedAt: !10)
!22 = !DILocation(line: 6, column: 5, scope: !7, inlinedAt: !10)
!23 = !DILocation(line: 12, column: 12, scope: !3)
!24 = !DILocation(line: 12, column: 5, scope: !3)
'''


class CallbrGuardTests(unittest.TestCase):
    def fixture(self, ir=IR, source=SOURCE, with_source=True):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'kernel/sched/ext_idle.c'
        path.parent.mkdir(parents=True)
        path.write_text(source, encoding='utf-8')
        ll = root / 'fixture.ll'
        ll.write_text(ir.replace('@ROOT@', root.as_posix()), encoding='utf-8')
        module = parse_module(ll)
        program = Program([module], root if with_source else None)
        program.collect()
        graph = program.to_json(['fixture_idle'], {'fixture_idle'}, 'synthetic-callbr-fixture', None,
                                Limits(expand=('*',)))
        return module, graph

    def assert_guards(self, graph):
        self.assertIn({'kind': 'guard', 'cond': '!fixture_check(key)', 'action': 'return', 'line': 10},
                      graph['nodes']['fixture_idle']['events'])
        self.assertIn({'kind': 'guard', 'cond': 'arch_key(key)', 'action': 'return', 'line': 3},
                      graph['nodes']['fixture_check']['events'])

    def test_multiline_callbr_keeps_its_debug_location_and_successors(self):
        module, _ = self.fixture()
        instructions = module.functions['fixture_idle'].instructions
        callbr = next(i for i in instructions if i.opcode == 'callbr')
        self.assertEqual(callbr.dbg, 20)
        self.assertIn('to label %disabled [label %enabled]', callbr.text)
        self.assertFalse(any(i.opcode == 'to' for i in instructions))

    def test_asm_goto_callbr_is_conditional(self):
        text = 'callbr void asm sideeffect "", "!i"() to label %disabled [label %enabled]'
        self.assertTrue(EventExtractor.conditional_branch(Instruction(text, None, 20, 'entry')))

    def test_multiline_callbr_emits_callee_and_caller_guards(self):
        _, graph = self.fixture()
        self.assert_guards(graph)

    def test_single_line_callbr_emits_guards(self):
        ir = IR.replace('"!i"()\n          to label', '"!i"() to label')
        self.assert_guards(self.fixture(ir)[1])

    def test_inlined_condition_call_precedes_its_caller_guard_on_a_tie(self):
        _, graph = self.fixture()
        self.assert_guards(graph)
        events = graph['nodes']['fixture_idle']['events']
        call = next(i for i, e in enumerate(events) if e.get('target') == 'fixture_check')
        guard = next(i for i, e in enumerate(events) if e['kind'] == 'guard' and e['line'] == 10)
        self.assertLess(call, guard)

    def test_ordinary_branch_positive_control(self):
        ir = IR.replace('callbr void asm sideeffect "", "!i"()\n          to label %disabled [label %enabled]',
                        'br i1 %key, label %enabled, label %disabled')
        self.assert_guards(self.fixture(ir)[1])

    def test_non_guard_call_effect_ties_keep_the_existing_order(self):
        # Actual-IR regression: rb_insert_color at ext.c:1568, rb_erase at
        # :1652. The summaries and call share one IR position, not a guard.
        for line, target in ((1568, 'rb_insert_color'), (1652, 'rb_erase')):
            with self.subTest(target=target):
                events = [Event(line, 2, 3, {'kind': 'write', 'field': 'scx_dispatch_q.priq'}),
                          Event(line, 2, 3, {'kind': 'call', 'target': target})]
                self.assertEqual(events, sorted(events, key=Program.branch_order(events)))

    def test_guard_tie_without_a_call_keeps_the_existing_order(self):
        events = [Event(1, 2, 3, {'kind': 'guard', 'cond': 'x', 'action': 'return'}),
                  Event(1, 2, 3, {'kind': 'write', 'field': 'scx_dispatch_q.priq'})]
        self.assertEqual(events, sorted(events, key=Program.branch_order(events)))

    def test_ordinary_inline_asm_is_not_a_conditional_branch(self):
        inst = Instruction('call void asm sideeffect "", ""()', None, 20, 'entry')
        self.assertFalse(EventExtractor.conditional_branch(inst))

    def test_callbr_without_indirect_successor_is_not_conditional(self):
        inst = Instruction('callbr void asm sideeffect "", ""() to label %disabled []', None, 20, 'entry')
        self.assertFalse(EventExtractor.conditional_branch(inst))

    def test_multiway_callbr_keeps_successors_without_inventing_a_binary_guard(self):
        ir = IR.replace('[label %enabled]', '[label %enabled, label %disabled]')
        module, graph = self.fixture(ir)
        callbr = next(i for i in module.functions['fixture_idle'].instructions if i.opcode == 'callbr')
        self.assertEqual(20, callbr.dbg)
        self.assertIn('[label %enabled, label %disabled]', callbr.text)
        self.assertFalse(EventExtractor.conditional_branch(callbr))
        self.assertFalse(any(e['kind'] == 'guard' for node in graph['nodes'].values()
                             for e in node.get('events', [])))

    def test_non_asm_callbr_is_not_a_source_guard_anchor(self):
        inst = Instruction('callbr void @unknown() to label %disabled [label %enabled]', None, 20, 'entry')
        self.assertFalse(EventExtractor.conditional_branch(inst))

    def test_successor_text_in_asm_template_is_not_a_successor_list(self):
        inst = Instruction('callbr void asm sideeffect "to label %x [label %y]", ""() '
                           'to label %disabled []', None, 20, 'entry')
        self.assertFalse(EventExtractor.conditional_branch(inst))

    def test_identical_successors_do_not_invent_a_conditional_guard(self):
        inst = Instruction('callbr void asm sideeffect "", "!i"() '
                           'to label %same [label %same]', None, 20, 'entry')
        self.assertFalse(EventExtractor.conditional_branch(inst))

    def test_callbr_does_not_turn_a_source_fallback_into_a_return(self):
        src = SOURCE.replace('        return false;', '        key = 0;')
        _, graph = self.fixture(source=src)
        guards = [e for e in graph['nodes']['fixture_idle']['events'] if e['kind'] == 'guard']
        self.assertEqual([{'kind': 'guard', 'cond': '!fixture_check(key)', 'action': 'fallback', 'line': 10}],
                         guards)

    def test_missing_debug_does_not_invent_source_guards(self):
        _, graph = self.fixture(IR.replace(', !dbg !20', ''))
        for node in graph['nodes'].values():
            self.assertFalse(any(e['kind'] == 'guard' for e in node.get('events', [])))

    def test_missing_source_does_not_invent_guards(self):
        _, graph = self.fixture(with_source=False)
        for node in graph['nodes'].values():
            self.assertFalse(any(e['kind'] == 'guard' for e in node.get('events', [])))

    def test_non_guard_source_does_not_invent_guards(self):
        src = SOURCE.replace('if (arch_key(key))', 'consume(arch_key(key));').replace(
            'if (!fixture_check(key))', 'consume(fixture_check(key));')
        _, graph = self.fixture(source=src)
        for node in graph['nodes'].values():
            self.assertFalse(any(e['kind'] == 'guard' for e in node.get('events', [])))

    def test_truncated_callbr_does_not_swallow_next_instruction(self):
        ir = IR.replace('          to label %disabled [label %enabled], !dbg !20\n', '')
        module, _ = self.fixture(ir)
        self.assertTrue(any(i.opcode == 'ret' for i in module.functions['fixture_idle'].instructions))
        self.assertTrue(any(i.opcode == 'call' for i in module.functions['fixture_idle'].instructions))


if __name__ == '__main__':
    unittest.main()
