"""Actual pinned-IR controls require explicit external artifacts; no kernel run.

Mutations are adversarial input controls, not observed kernel behavior.
"""
import copy
from dataclasses import replace
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from checker import cpuperf_ir as cpu, idle_ir as idle
from checker.checkers import registered
from checker.runner import ROOT as REPO, load_data, validate
from extractor.scxa_extract.ir import Instruction, parse_module


class CPUperfProfileControls(unittest.TestCase):
    # Independent literal from the received x86 lowering, not the recognizer's
    # own constant. Metadata follows the successor line in the actual artifact.
    asm = (r'"1: jmp ${2:l} # objtool NOPs this \0A\09.pushsection __jump_table,  \22aw\22 '
           r'\0A\09 .balign 8 \0A\09912: .pushsection .discard.annotate_data, \22M\22, @progbits, 8; '
           r'.long 912b - ., 1; .popsection\0A.long 1b - . \0A\09.long ${2:l} - . '
           r'\0A\09 .quad  ${0:c} + ${1:c} + 2 - . \0A\09.popsection \0A\09"')

    def code(self, key):
        return ('callbr void asm sideeffect '+self.asm+', "i,i,!i,~{dirflag},~{fpsr},~{flags}"'
                '(ptr nonnull @'+key+', i1 false) #46 to label %fall [label %jump]')

    def test_both_reviewed_keys_keep_both_successors(self):
        for key in ('__scx_enabled', '__sched_core_enabled'):
            text = self.code(key)
            self.assertEqual(cpu._callbr(text, Instruction(text, None, None, 'entry')), ('fall', 'jump'))

    def test_no_arbitrary_template_key_constraint_or_polarity(self):
        text = self.code('__scx_enabled')
        for changed in (text.replace('i1 false', 'i1 true'), text.replace('__scx_enabled', 'other_key'),
                        text.replace('1: jmp', '1: nop'), text.replace('i,i,!i', 'r,i,!i'),
                        text.replace('[label %jump]', '[label %jump, label %extra]')):
            with self.subTest(text=changed), self.assertRaises(idle.Unsupported):
                cpu._callbr(changed, Instruction(changed, None, None, 'entry'))

    def test_idle_allowlist_stays_closed_to_CPUperf_forms(self):
        text = self.code('__sched_core_enabled')
        with self.assertRaisesRegex(idle.Unsupported, 'callbr_semantics'):
            idle._idle_callbr(text, Instruction(text, None, None, 'entry'))

    def test_import_cannot_register_or_mint_assurance(self):
        before = registered()
        import checker.cpuperf_ir
        self.assertEqual(registered(), before)
        with self.assertRaises(idle.Unsupported):
            idle.HistoricalResult({}).check({}, {})


@unittest.skipUnless(all(os.environ.get(k) for k in
    ('SCXA_IDLE_IR_BUILD', 'SCXA_CPUPERF_SOURCE', 'SCXA_IDLE_CATALOG')),
    'original IR and six CPUperf source files not supplied (not a kernel experiment)')
class ActualCPUperfIRTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(os.environ['SCXA_IDLE_IR_BUILD'])
        cls.source = Path(os.environ['SCXA_CPUPERF_SOURCE'])
        cls.catalog = load_data(Path(os.environ['SCXA_IDLE_CATALOG']))
        cls.graph = load_data(REPO/'extractor/out/v7.1.callgraph.json')
        cls.module = parse_module(cls.build/'kernel/sched/build_policy.ll')
        cls.original = cls.module.functions[cpu.ROOT]
        cls.di = idle.SourceDebug(cls.module, None)
        cls.proof = cpu.derive(cls.module, cls.di)
        cls.result = cpu.analyze(cls.build, cls.source, cls.catalog, cls.graph)
        if cls.result.data['historical_check'] != 'established':
            raise AssertionError(cls.result.to_dict())

    def changed(self, predicate, change=None, delete=False):
        module = copy.copy(self.module)
        module.functions = dict(self.module.functions)
        body = list(self.original.instructions)
        matches = [n for n,i in enumerate(body) if predicate(i)]
        self.assertTrue(matches)
        for n in reversed(matches):
            if delete:
                del body[n]
            else:
                body[n] = replace(body[n], text=change(body[n].text))
        module.functions[cpu.ROOT] = replace(self.original, instructions=body)
        return module

    def reject(self, module, reason='.'):
        with self.assertRaisesRegex(idle.Unsupported, reason):
            cpu.derive(module, idle.SourceDebug(module, None))

    def test_actual_two_stores_and_computed_inventory(self):
        self.assertEqual((self.proof['basic_blocks'], self.proof['edges']), (36,57))
        self.assertEqual([(a['block'],a['instruction_index'],a['structural_prefixes'])
            for a in self.proof['accesses']], [('rq_lock_irqsave.exit',142,40),('if.end30.critedge',198,5)])
        self.assertEqual(self.proof['structural_prefixes'],45)
        self.assertTrue(all(a['rq_SSA']=='%5' and len(a['checks'])==2 for a in self.proof['accesses']))
        self.assertEqual(self.result.data['historical_check'],'established')
        for key in ('persistent_truth','aggregate_enforcement','locking_protection','hidden_accesses','interference'):
            self.assertEqual(self.result.data[key],'unknown')
        self.assertFalse(self.result.data['assurance_upgrade'])

    def test_ten_independent_structural_controls(self):
        cfg=idle.CFG(self.proof['cfg']['entry'],self.proof['cfg']['edges'])
        done=0
        for access in ('rq_lock_irqsave.exit','if.end30.critedge'):
            for edge in [('if.end15','land.rhs.i.i'),('land.rhs.i.i','if.then17')]:
                self.assertFalse(cfg.reaches('entry',access,idle.Budget(),edge));done+=1
                edges=dict(cfg.edges);edges['entry']=tuple(edges['entry'])+(access,)
                altered=idle.CFG(cfg.entry,tuple(edges.items()))
                self.assertTrue(altered.reaches('entry',access,idle.Budget(),edge));done+=1
            edges=dict(cfg.edges);edges['ops_cpu_valid.exit']=tuple(edges['ops_cpu_valid.exit'])+(access,)
            self.assertTrue(idle.CFG(cfg.entry,tuple(edges.items())).reaches('ops_cpu_valid.exit',access,idle.Budget()));done+=1
        self.assertEqual(done,10)

    def test_bypass_either_guard_to_either_store(self):
        for target in ('rq_lock_irqsave.exit','if.end30.critedge'):
            for block in ('if.end15','land.rhs.i.i'):
                with self.subTest(target=target,block=block):
                    self.reject(self.changed(lambda i:i.block==block and i.opcode=='br',
                        lambda t: re.sub(r'label %[\w.$-]+','label %'+target,t,count=1)))

    def test_reversed_range_and_possible_polarity(self):
        pairs=[('if.end15','label %land.rhs.i.i, label %ops_cpu_valid.exit',
                'label %ops_cpu_valid.exit, label %land.rhs.i.i'),
               ('land.rhs.i.i','label %ops_cpu_valid.exit, label %if.then17',
                'label %if.then17, label %ops_cpu_valid.exit')]
        for block,old,new in pairs:
            with self.subTest(block=block):
                self.reject(self.changed(lambda i:i.block==block and i.opcode=='br',lambda t:t.replace(old,new)), 'guard_bypass')

    def test_error_call_does_not_stop_continuing_failures(self):
        for target in ('rq_lock_irqsave.exit','if.end30.critedge'):
            self.reject(self.changed(lambda i:i.block=='ops_cpu_valid.exit' and i.opcode=='br',
                lambda t:'br label %'+target+', !dbg !47260'))

    def test_failure_continuation_with_all_operands_still_defined(self):
        for block,target in [('if.end15','land.rhs.i.i'),('land.rhs.i.i','if.then17')]:
            self.reject(self.changed(lambda i:i.block==block and i.opcode=='br',
                lambda t:t.replace('label %ops_cpu_valid.exit','label %'+target)),
                'failure_continues')

    def test_wrong_checked_CPU_conversion_possible_index_and_mask(self):
        cases=[(lambda i:i.result=='%conv.i.i.i.i',lambda t:t.replace('i32 %cpu','i32 %perf')),
               (lambda i:i.result=='%2',lambda t:t.replace('i64 %conv.i.i.i.i','i64 0')),
               (lambda i:i.result=='%2',lambda t:t.replace('@__cpu_possible_mask','@__cpu_online_mask')),
               (lambda i:i.result=='%2',lambda t:t.replace('={@ccc}','={@ccz}'))]
        for pred,change in cases:self.reject(self.changed(pred,change))

    def test_wrong_offset_and_either_field_address(self):
        self.reject(self.changed(lambda i:i.result=='%arrayidx',lambda t:t.replace('i64 %conv.i.i.i.i','i64 0')))
        self.reject(self.changed(lambda i:i.result=='%add',lambda t:t.replace('@runqueues','@other_array')))
        for name in ('%cpuperf_target','%cpuperf_target.c'):
            self.reject(self.changed(lambda i:i.result==name,lambda t:t.replace('ptr %5','ptr %7')))
            self.reject(self.changed(lambda i:i.result==name,lambda t:t.replace('i32 6,','i32 5,')))

    def test_missing_store_or_entire_store_definition_is_incomplete(self):
        self.reject(self.changed(lambda i:i.opcode=='store' and 'ptr %cpuperf_target.c,' in i.text,delete=True),'inventory')
        self.reject(self.changed(lambda i:i.result=='%cpuperf_target.c' or
            (i.opcode=='store' and 'ptr %cpuperf_target.c,' in i.text),delete=True),'inventory')

    def test_changed_primitive_or_unbound_source_is_not_a_write_witness(self):
        self.reject(self.changed(lambda i:i.opcode=='store' and 'ptr %cpuperf_target.c,' in i.text,
            lambda t:t.replace('store i32','store volatile i32')))
        module=self.changed(lambda i:i.opcode=='store' and 'ptr %cpuperf_target.c,' in i.text,lambda t:t.replace('!47320','!47258'))
        fn=module.functions[cpu.ROOT]
        module.functions[cpu.ROOT]=replace(fn,instructions=[replace(i,dbg=47258) if i.opcode=='store' and
            'ptr %cpuperf_target.c,' in i.text else i for i in fn.instructions])
        self.reject(module,'site')

    def test_both_callbr_forms_reject_alteration_missing_destination_and_loop(self):
        for key in ('__scx_enabled','__sched_core_enabled'):
            for change in (lambda t:t.replace('i1 false','i1 true'),lambda t:t.replace('objtool NOPs','unexpected'),
                           lambda t:t.replace('[label %','[label %missing_')):
                self.reject(self.changed(lambda i:i.opcode=='callbr' and '@'+key+',' in i.text,change))
        self.reject(self.changed(lambda i:i.block=='if.end30.critedge' and i.opcode=='br',
            lambda t:t.replace('label %if.then.i','label %if.end15')),'cyclic')

    def test_incomplete_CFG_or_traversal_rejected(self):
        self.reject(self.changed(lambda i:i.block=='ops_cpu_valid.exit',delete=True),'destination')
        with self.assertRaisesRegex(idle.Unsupported,'budget'):cpu.derive(self.module,self.di,work_budget=1)

    def test_new_opaque_call_or_control_asm_rejected(self):
        for text in ('call void @unresolved_effect()', 'call void %indirect()',
                     'call void @llvm.experimental.deoptimize()', 'call void asm sideeffect "jmp elsewhere", ""()'):
            module=copy.copy(self.module);module.functions=dict(self.module.functions)
            body=list(self.original.instructions);pos=next(n for n,i in enumerate(body) if i.opcode=='store' and 'ptr %cpuperf_target,' in i.text)
            body.insert(pos,Instruction(text,None,None,body[pos].block))
            module.functions[cpu.ROOT]=replace(self.original,instructions=body)
            self.reject(module,'prefix')

    def test_unsupported_effect_instruction_is_not_silently_skipped(self):
        module=copy.copy(self.module);module.functions=dict(self.module.functions)
        body=list(self.original.instructions)
        pos=next(n for n,i in enumerate(body) if i.opcode=='store' and 'ptr %cpuperf_target,' in i.text)
        body.insert(pos,Instruction('fence seq_cst',None,None,body[pos].block))
        module.functions[cpu.ROOT]=replace(self.original,instructions=body)
        self.reject(module,'unsupported_cpuperf_instruction')

    def test_scheduler_and_debug_object_ambiguity_rejected(self):
        self.reject(self.changed(lambda i:'metadata ptr %call1, metadata !39070' in i.text,
            lambda t:t.replace('metadata ptr %call1','metadata ptr %aux')),'binding')

    def test_live_CPU_spill_reload_cannot_replace_immutable_index(self):
        self.reject(self.changed(lambda i:i.result=='%conv.i.i.i.i',
            lambda t:t.replace('zext nneg i32 %cpu to i64','load i64, ptr @mutable_CPU')))

    def test_SSA_definition_must_precede_store_not_just_exist(self):
        module=copy.copy(self.module);module.functions=dict(self.module.functions)
        body=list(self.original.instructions)
        pointer=next(n for n,i in enumerate(body) if i.result=='%cpuperf_target.c')
        body[pointer],body[pointer+1]=body[pointer+1],body[pointer]
        module.functions[cpu.ROOT]=replace(self.original,instructions=body)
        self.reject(module,'definition_after_use')

    def test_catalog_pin_access_and_conjunct_mutations_are_unknown(self):
        for mode in ('commit','draft','extra','field','line','predicate','capture','root','failure'):
            c=copy.deepcopy(self.catalog);rule=next(r for f in c['invariants'] for r in f['rules'] if r['id']==cpu.RULE);ob=rule['obligations'][0]
            if mode=='commit':c['kernel_commit']='0'*40
            elif mode=='draft':rule['status']='draft'
            elif mode=='extra':ob['requires']['locks']=[{'lock':'rq','instance':'rq'}]
            elif mode=='field':ob['access']['fields']=['scx.cpuperf_cur']
            elif mode=='line':ob['sites'][0]['line']=9459
            elif mode=='predicate':ob['requires']['predicates'][0]['expr']='cpu_online(cpu)'
            elif mode=='capture':ob['requires']['predicates'][0]['captures']=[dict(var='saved',expr='cpu',function=cpu.ROOT,file=cpu.FILE,line=9436)]
            elif mode=='root':rule['applies_to']=['scx_bpf_cpuperf_cur']
            else:ob['requires']['predicates'][0]['on_failure']='return'
            with self.subTest(mode=mode):self.assertEqual(cpu.analyze(self.build,self.source,c,self.graph).data['historical_check'],'unknown')

    def test_additional_same_site_obligation_cannot_disappear(self):
        c=copy.deepcopy(self.catalog);rule=next(r for f in c['invariants'] for r in f['rules'] if r['id']==cpu.RULE)
        other=copy.deepcopy(rule['obligations'][0]);other['id']='other';rule['obligations'].append(other)
        self.assertEqual(cpu.analyze(self.build,self.source,c,self.graph).data['historical_check'],'unknown')

    def test_changed_IR_manifest_config_and_each_source_rejected(self):
        original=Path.read_bytes
        paths=[self.build/n for n in ('kernel/sched/build_policy.ll','kernel/sched/core.ll','.config','ir-manifest.txt')]
        paths += [self.source/n for n in cpu.SOURCES]
        for target in paths:
            def altered(path):return original(path)+(b'\n' if path==target else b'')
            with self.subTest(file=str(target)),patch.object(Path,'read_bytes',altered):
                self.assertEqual(cpu.analyze(self.build,self.source,self.catalog,self.graph).data['historical_check'],'unknown')

    def test_wrong_scope_and_missing_files_are_unknown(self):
        for kwargs in ({'root':'scx_bpf_cpuperf_cur'},{'rule_id':idle.RULE},{'obligation_id':'other'}):
            self.assertEqual(cpu.analyze(self.build,self.source,self.catalog,self.graph,**kwargs).data['historical_check'],'unknown')
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(cpu.analyze(Path(td),self.source,self.catalog,self.graph).data['historical_check'],'unknown')

    def test_result_rebinding_and_persistent_request_cannot_upgrade(self):
        with self.assertRaises(idle.Unsupported):self.result.check(self.catalog,dict(self.graph,generator='other'))
        with self.assertRaises(idle.Unsupported):self.result.check(dict(self.catalog,illustrative=True),self.graph)
        result=cpu.analyze(self.build,self.source,self.catalog,self.graph,semantics=idle.Semantics.PERSISTENT)
        self.assertEqual(result.data['historical_check'],'established')
        self.assertEqual(result.data['runtime_guard_protection'],'unknown')
        from checker.idle_enforcement import integrate
        with self.assertRaisesRegex(idle.Unsupported,'persistent'):integrate(result,self.catalog,self.graph)

    def test_graph_pin_and_exact_event_bindings_fail_closed(self):
        for change in ('pin','field','kind','line','object'):
            g=copy.deepcopy(self.graph)
            if change=='pin':g['kernel_commit']='0'*40
            else:
                event=g['nodes'][cpu.ROOT]['events'][self.result.data['event_index']]
                key,value={'field':('field','rq.scx.cpuperf_cur'),'kind':('kind','atomic'),
                           'line':('line',9459),'object':('expr','other_rq')}[change]
                event[key]=value
            self.assertEqual(cpu.analyze(self.build,self.source,self.catalog,g).data['historical_check'],'unknown')

    def test_adapter_preserves_one_requirement_two_store_evidence_and_UNKNOWN(self):
        from checker.idle_enforcement import integrate,checker_factory
        from checker.enforcement import Classification,Fact,Assurance
        result=integrate(self.result,self.catalog,self.graph)
        self.assertEqual(result.classification,Classification.UNKNOWN)
        self.assertEqual(len(result.observations),1)
        self.assertEqual(result.observations[0].fact,Fact.ESTABLISHED)
        self.assertEqual(result.observations[0].assurance,Assurance.UNVERIFIED)
        self.assertIn('mechanism_alternatives_unresolved',result.reasons)
        findings=checker_factory(self.result)(self.graph,self.catalog)
        validate('findings',dict(kernel_version='v7.1',findings=findings))
        self.assertEqual(len(findings),1);self.assertEqual(findings[0]['verdict'],'unknown')
        self.assertEqual(len(findings[0]['evidence'][-1]['historical_check']['proof']['accesses']),2)

    def test_deterministic_and_no_new_registry(self):
        before=registered();self.assertEqual(self.proof,cpu.derive(self.module,self.di));self.assertEqual(before,registered())

    def test_actual_execution_uses_one_I3_dispatcher_and_keeps_both_profiles(self):
        from checker.execute import execute
        catalogs=[load_data(REPO/f'catalog/invariants/I{i}.yaml') for i in (1,2,3)]
        before=registered()
        with patch('checker.checkers._REGISTRY',{}):
            report=execute(self.graph,catalogs,idle_build=self.build,idle_source=self.source)
        self.assertEqual(report['dispatchers'],['I1','I2','I3'])
        self.assertEqual(report['analyzer_invocations'].count('I3.cpuperf_ir (historical CFG/SSA analysis)'),1)
        self.assertEqual(report['analyzer_invocations'].count('I3.idle_ir (historical CFG/SSA analysis)'),1)
        self.assertEqual(report['proofs']['idle']['historical_check'],'established')
        self.assertEqual(report['proofs']['cpuperf']['historical_check'],'established')
        rows=[r for r in report['scopes'] if (r['root'],r['rule'],r['obligation'])==(cpu.ROOT,cpu.RULE,cpu.OBLIGATION)]
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['status'],'analyzed_historical')
        findings=[f for f in report['scoped_findings']['findings'] if f['kfunc']==cpu.ROOT and f['invariant']=='I3']
        self.assertEqual(len(findings),1);self.assertEqual(findings[0]['static_or_runtime'],'unknown')
        self.assertFalse(report['family_verdicts_claimed']);self.assertEqual(registered(),before)


if __name__=='__main__':unittest.main()
