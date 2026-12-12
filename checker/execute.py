"""Explicit execution of installed scoped analyzers; no default registry change."""
from __future__ import annotations
import argparse
from collections import Counter
from dataclasses import asdict
import importlib.util
import json
from pathlib import Path
import sys
import jsonschema
import yaml

from .checkers import register, registered
from .context import SOURCE_COMMIT, SOURCE_VERSION, Permission, permission_table
from .enforcement import graph_digest
from .runner import check, load_data, validate


def merge_catalogs(parts):
    if not parts:
        raise ValueError('at least one catalog required')
    families = []
    for part in parts:
        validate('catalog', part)
        if (part['kernel_version'], part.get('kernel_commit')) != (SOURCE_VERSION, SOURCE_COMMIT):
            raise ValueError('catalog source pin mismatch')
        families.extend(part['invariants'])
    if len({f['id'] for f in families}) != len(families):
        raise ValueError('duplicate catalog family')
    return dict(kernel_version=SOURCE_VERSION, kernel_commit=SOURCE_COMMIT, invariants=sorted(families,key=lambda f:f['id']))


def _available(module):
    return importlib.util.find_spec(module) is not None


def _require_context_dependency():
    if not all(_available('checker.' + name) for name in ('context_build', 'context_binary', 'context_subject')):
        raise ValueError('optional context dependency #84 is not installed')


def execute(graph, catalogs, *, idle_build=None, idle_source=None, source_dir=None,
            i2_build=None, i2_source=None, context_programs=(), context_build=None):
    """Call available analyzers, retaining unsupported scopes outside findings.

    Requires an empty registry and installs one dispatcher per supplied family.
    Run in a fresh process; duplicate registration is a hard error, never reset.
    Optional context_programs is a tuple of (Path, program name), paired with
    a KernelBuild obtained from #84's acquire_ci_build, never a prediction JSON
    or caller trust flag. Program context scopes and their build provenance are
    retained separately from rule routing and flat whole-family UNKNOWN fields.
    """
    validate('callgraph', graph)
    catalog = merge_catalogs(catalogs)
    if (graph['kernel_version'], graph.get('kernel_commit')) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError('graph source pin mismatch')
    if registered():
        raise ValueError('explicit execution requires an empty registry')
    if (idle_build is None) != (idle_source is None):
        raise ValueError('supply both idle build and source directories')
    if source_dir is not None and idle_build is None:
        raise ValueError('family source-dir requires idle_build (pinned LLVM IR and .config)')
    if (i2_build is None) != (i2_source is None):
        raise ValueError('supply both I2 build and source directories')
    if i2_build is not None and 'I2' not in {f['id'] for f in catalog['invariants']}:
        raise ValueError('I2 atomic witness requests require the I2 catalog')
    if context_programs or context_build is not None:
        _require_context_dependency()
        from .context_build import KernelBuild
        if (type(context_build) is not KernelBuild or not isinstance(context_programs, tuple)
                or not context_programs or any(not isinstance(p, tuple) or len(p) != 2
                or not isinstance(p[0], Path) or not isinstance(p[1], str) or not p[1] for p in context_programs)):
            raise ValueError('context programs require typed paths/names and an authenticated KernelBuild')
        if 'I1' not in {f['id'] for f in catalog['invariants']}:
            raise ValueError('context requests require the I1 catalog')
    context_predictions, context_scopes, i2_conditional_scopes = [], [], []
    rows, calls, proofs, seen = [], [], {}, set()
    for family in catalog['invariants']:
        for rule in family.get('rules', []):
            for root in sorted(set(graph['roots'])):
                for obligation in rule.get('obligations') or [None]:
                    applies = root in rule['applies_to'] or '*' in rule['applies_to']
                    oid = obligation['id'] if obligation is not None else None
                    key = (family['id'], root, rule['id'], oid)
                    if key in seen:
                        raise ValueError('duplicate accounting subject: ' + repr(key))
                    seen.add(key)
                    # Catalog paths are illustrative. No general reachability
                    # producer is installed here, even for graph-listed calls.
                    uncertain = applies and obligation is not None
                    rows.append(dict(family=family['id'], root=root, rule=rule['id'], obligation=oid,
                        facets=sorted('requires.'+k for k in rule.get('requires',{})) if oid is None else [],
                        applicability='unresolved' if uncertain else 'rule_applicable' if applies else 'outside_rule',
                        status='applicability_unresolved' if uncertain else 'unsupported' if applies else 'not_applicable_to_rule',
                        reason='obligation root/evaluated_at/access reachability not independently established' if uncertain else
                        'no admitted producer for this rule scope' if applies else 'root outside rule applies_to'))

    def mark(root, rule, obligation, status, reason):
        for row in rows:
            if (row['root'], row['rule'], row['obligation']) == (root, rule, obligation) and row['status'] != 'not_applicable_to_rule':
                if status == 'unsupported' and row['applicability'] == 'unresolved':
                    row.update(reason='applicability unresolved; '+reason)
                else:
                    row.update(status=status, reason=reason)
                    if status == 'analyzed_historical':
                        row['applicability'] = 'established'

    def dispatch_context(g, c):
        if not context_programs:
            return []
        from .context_binary import Unsupported, extract_program, decode_btf
        from .context_subject import RULE, ROOTS, select_context_call, predict_context, checker_factory
        predictions, subjects = [], set()
        for path, name in context_programs:
            program = extract_program(path, name)
            key = (program.object_sha256, program.name)
            if key in subjects:
                raise ValueError('duplicate context program subject')
            subjects.add(key)
            local = decode_btf(path)
            context_build.check(program, local, context_build.btf, context_build.btf_sha256)
            calls.append('I1.context_binary.target_resolution')
            scope = dict(program=name, object_sha256=program.object_sha256,
                         section=program.section, section_byte_offset=program.section_byte_offset,
                         resolutions=[],
                         rule='I1.dispatch_only.context', facet='requires.contexts', root=None,
                         status='analyzed_unresolved', applicability='unresolved')
            try:
                selected, resolutions, gaps = select_context_call(program, local, context_build.btf, 10000)
            except Unsupported as exc:
                scope['gaps'] = [str(exc)]
                context_scopes.append(scope)
                continue
            scope['resolutions'] = [asdict(r) for r in resolutions]
            if gaps or selected is None or selected[1].status != 'resolved':
                scope['gaps'] = sorted(set(gaps) | set(program.gaps) | {'selected_target_unresolved'})
                context_scopes.append(scope)
                continue
            root = selected[1].kernel_name  # resolve independently BEFORE catalog-root selection
            scope['root'] = root
            rules = [r for family in c['invariants'] if family['id'] == 'I1'
                     for r in family['rules'] if r['id'] == RULE]
            if len(rules) != 1:
                raise ValueError('context rule missing or ambiguous')
            if root not in rules[0]['applies_to'] and '*' not in rules[0]['applies_to']:
                scope.update(status='not_applicable_to_rule', applicability='outside_rule',
                             reason='resolved root outside context rule applies_to')
                context_scopes.append(scope)
                continue
            if root not in g['roots'] or root not in g['nodes'] or g['nodes'][root]['kind'] != 'kfunc':
                scope['gaps'] = ['resolved_context_root_absent_from_execution_graph']
                context_scopes.append(scope)
                continue
            if root not in ROOTS:
                scope.update(status='unsupported', applicability='rule_applicable',
                             reason='resolved target outside supported context profile')
                context_scopes.append(scope)
                continue
            prediction = predict_context(program, c, root, object_btf=local,
                kernel_btf=context_build.btf, kernel_btf_sha256=context_build.btf_sha256,
                kernel_build=context_build)
            calls.append('I1.context_subject.predict_context')
            predictions.append(prediction)
            context_predictions.append(prediction.to_dict())
            scope.update(root=root, permission=prediction.permission,
                         classification=prediction.classification, gaps=list(prediction.gaps),
                         status='analyzed_unresolved' if prediction.permission == Permission.UNKNOWN else 'analyzed_scoped',
                         applicability='established' if prediction.subject is not None else 'unresolved')
            context_scopes.append(scope)
        for row in rows:
            count = sum(s['root'] == row['root'] and s['rule'] == row['rule']
                        and s['status'] in ('analyzed_scoped', 'analyzed_unresolved') for s in context_scopes)
            if count and row['obligation'] is None and row['status'] != 'not_applicable_to_rule':
                row['program_subjects_analyzed'] = count
                row['reason'] = 'specific context facets analyzed separately; other programs/facets unassessed'
        if not predictions:
            return []
        calls.append('I1.context_subject.C1_adapter')
        return checker_factory(tuple(predictions))(g, c)

    def dispatch_i1(g, c):
        context_findings = dispatch_context(g, c)
        target = ('scx_bpf_cpuperf_set', 'I1.rq_scx.rq_lock', 'cpuperf_target')
        if not any((r['root'],r['rule'],r['obligation']) == target and r['status'] in ('unsupported','applicability_unresolved') for r in rows):
            return context_findings
        if not _available('checker.access_bridge'):
            mark(*target,'unsupported','optional access bridge dependency #83 is not installed')
            return context_findings
        from .access_bridge import check_cpuperf
        findings = check_cpuperf(g, c)
        calls.append('I1.access_bridge')
        mark(*target, 'analyzed_unresolved', 'access bridge executed; inspect retained evidence for proof gaps')
        return context_findings + findings

    def dispatch_i2(g, c):
        # This producer proves a conditional CAS implication, not the complete
        # C5 ModeledPath or a whole-root ownership invariant.
        if i2_build is not None:
            from .i2_atomic_ir import ROOT as I2_ROOT, RULE as I2_RULE, OBLIGATION as I2_OBLIGATION, analyze
            target=(I2_ROOT,I2_RULE,I2_OBLIGATION)
            if any((r['root'],r['rule'],r['obligation']) == target and r['status'] in
                   ('unsupported','applicability_unresolved') for r in rows):
                result=analyze(Path(i2_build),Path(i2_source),c,g)
                calls.append('I2.atomic_ir (conditional CAS analysis)')
                record=result.to_dict()
                i2_conditional_scopes.append(record)
                proofs['i2_atomic']=record
                if record['status']=='conditional_established':
                    mark(*target,'analyzed_conditional',
                         'CAS success implication established for a loaded buffer entry; '
                         'producer coherence, ownership and full kfunc path unresolved')
                else:
                    mark(*target,'analyzed_unresolved','bounded I2 atomic analysis: '+'; '.join(record['gaps']))
        # No empty C5 model is invoked or counted as a real admitted path.
        for row in rows:
            if row['family'] == 'I2' and row['status'] in ('unsupported','applicability_unresolved'):
                row['reason'] += '; verified C5 event paths, object/ownership/QSEQ bindings unavailable'
        return []

    def dispatch_i3(g, c):
        findings = []
        profiles = [
            ('idle', 'checker.idle_ir', ('scx_bpf_test_and_clear_cpu_idle', 'I3.idle.cpu_arg', 'test_and_clear')),
            ('idle_smt_siblings', 'checker.idle_smt_ir',
             ('scx_bpf_test_and_clear_cpu_idle', 'I3.idle.cpu_arg', 'test_and_clear_smt_siblings')),
            ('idle_smt_cpu', 'checker.idle_smt_ir',
             ('scx_bpf_test_and_clear_cpu_idle', 'I3.idle.cpu_arg', 'test_and_clear_smt_cpu')),
            ('cpuperf', 'checker.cpuperf_ir', ('scx_bpf_cpuperf_set', 'I3.cpu_arg.cpuperf_set', 'cpuperf_target')),
        ]
        # One bounded producer handles the cross-product. These are direct
        # ext_idle.c:960 paths; indirect default selection remains unresolved.
        if _available('checker.prev_cpu_ir'):
            from .prev_cpu_ir import ROOTS, OBLIGATIONS, RULE
            profiles.extend((('prev_cpu:' + root + ':' + obligation, 'checker.prev_cpu_ir',
                              (root, RULE, obligation))
                             for root in ROOTS for obligation in OBLIGATIONS))
        for key, module, target in profiles:
            if not any((r['root'],r['rule'],r['obligation']) == target and r['status'] in
                       ('unsupported','applicability_unresolved') for r in rows):
                continue
            if idle_build is None or not _available(module):
                mark(*target, 'unsupported', 'original IR/source inputs or bounded historical producer unavailable')
                continue
            from importlib import import_module
            from .idle_enforcement import checker_factory
            producer = import_module(module)
            if module == 'checker.prev_cpu_ir':
                result = producer.analyze(Path(idle_build), Path(idle_source), c, g,
                                          target[0], target[2])
            elif module == 'checker.idle_smt_ir':
                result = producer.analyze(Path(idle_build), Path(idle_source), c, g, target[2])
            else:
                result = producer.analyze(Path(idle_build), Path(idle_source), c, g)
            calls.append('I3.'+key+'_ir (historical CFG/SSA analysis)')
            proofs[key] = result.to_dict()
            if result.data['historical_check'] != 'established':
                mark(*target, 'analyzed_unresolved', '; '.join(result.data['gaps']))
                continue
            findings.extend(checker_factory(result)(g, c))
            calls.append('I3.C6.classify')
            if module == 'checker.prev_cpu_ir':
                mark(*target, 'analyzed_unresolved',
                     'direct ext_idle.c:960 historical check established; indirect default-selector paths unresolved')
            else:
                mark(*target, 'analyzed_historical',
                     'all bound historical checks established; aggregate enforcement unresolved')
        return findings

    for family, dispatcher in [('I1',dispatch_i1),('I2',dispatch_i2),('I3',dispatch_i3)]:
        if family in {f['id'] for f in catalog['invariants']}:
            register(family, dispatcher)
    findings = check(graph, catalog)
    envelope = dict(kernel_version=SOURCE_VERSION, findings=findings)
    validate('findings', envelope)

    family_results = []
    family_envelope = dict(kernel_version=SOURCE_VERSION, findings=[])
    if source_dir is not None and idle_build is not None and _available('checker.family'):
        from .family import evaluate_families
        family_results, family_envelope = evaluate_families(
            graph, catalog, source_dir=Path(source_dir),
            build_dir=Path(idle_build),
            proofs=proofs,
        )
        calls.append('family.evaluate_families')
        discharged_pairs = {(r['kfunc'], r['invariant']): r for r in family_results}
        for row in rows:
            pair = (row['root'], row['family'])
            if pair in discharged_pairs and row['status'] != 'not_applicable_to_rule':
                row['status'] = 'discharged'
                if row['obligation'] is not None:
                    row['applicability'] = 'established'
                row['reason'] = 'independently discharged by pinned-source/IR family analyzer'

    contexts=permission_table(source_version=SOURCE_VERSION,source_commit=SOURCE_COMMIT)
    # This inventory is limited to semantic producers actually invoked. It is
    # deliberately separate from routing rows and D7's family denominator.
    semantic_inventory = []
    for key in ('idle', 'cpuperf'):
        if key in proofs:
            p = proofs[key]
            record = dict(root=p['root'], rule=p['rule'], obligation=p['obligation'],
                analysis='historical_predicate',
                result='established' if p['historical_check']=='established' else 'unresolved',
                runtime_guard=p.get('runtime_guard_protection','unknown'),
                complete_enforcement_classification=False, family_verdict_claimed=False,
                catalog_sha256=p['catalog_sha256'],graph_sha256=p['graph_sha256'])
            if key == 'cpuperf' and p['historical_check'] == 'established':
                record['source_event_index'] = p['event_index']
                record['physical_stores'] = [a['physical_id'] for a in p['proof']['accesses']]
            semantic_inventory.append(record)
    for p in i2_conditional_scopes:
        semantic_inventory.append(dict(root=p['root'], rule=p['rule'], obligation=p['obligation'],
            analysis='conditional_atomic_transition',
            result='established' if p['status']=='conditional_established' else 'unresolved',
            complete_enforcement_classification=False, family_verdict_claimed=False,
            catalog_sha256=p['catalog_sha256'], graph_sha256=p['graph_sha256']))
    return dict(format='scxa.scoped-execution.v1', source=dict(version=SOURCE_VERSION,commit=SOURCE_COMMIT),
        source_policy_callbacks=len(contexts),
        graph_sha256=graph_digest(graph), catalog_sha256=graph_digest(catalog), roots=len(graph['roots']),
        dispatchers=list(registered()), missing_catalog_families=sorted({'I1','I2','I3'}-{f['id'] for f in catalog['invariants']}),
        analyzer_invocations=calls, scopes=rows,
        context_predictions=context_predictions, context_scopes=context_scopes,
        context_build_provenance=asdict(context_build.provenance) if context_build is not None else None,
        context_accounting=dict(sorted(Counter(s['status'] for s in context_scopes).items())),
        i2_conditional_scopes=i2_conditional_scopes,
        semantic_inventory=semantic_inventory,
        accounting=dict(sorted(Counter(r['status'] for r in rows).items())),
        proofs=proofs, scoped_findings=envelope,
        family_results=family_results, family_findings=family_envelope,
        family_verdicts_claimed=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--callgraph',type=Path,required=True)
    parser.add_argument('--catalog',type=Path,action='append',required=True,help='repeat for distinct family files')
    parser.add_argument('--idle-build',type=Path,help='original reference IR build for idle and CPUperf historical profiles')
    parser.add_argument('--idle-source',type=Path,help='pinned source files required by the selected historical profiles')
    parser.add_argument('--source-dir',type=Path,help='pinned Linux v7.1 source directory for family-level policy/IR analysis')
    parser.add_argument('--i2-build',type=Path,help='original reference IR build for the bounded I2 CAS witness')
    parser.add_argument('--i2-source',type=Path,help='pinned source files for the bounded I2 CAS witness')
    parser.add_argument('--context-program',nargs=2,action='append',default=[],metavar=('OBJECT','PROGRAM'))
    parser.add_argument('--context-ci-run',type=int)
    parser.add_argument('--context-ci-artifact',type=int)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        if args.output.exists():
            raise ValueError('output already exists; frozen reports are never overwritten')
        if ((args.context_ci_run is None) != (args.context_ci_artifact is None)
                or bool(args.context_program) != (args.context_ci_run is not None)):
            raise ValueError('context programs require both CI run/artifact IDs')
        build = None
        if args.context_ci_run is not None:
            _require_context_dependency()
            from .context_build import acquire_ci_build
            build = acquire_ci_build(args.context_ci_run, args.context_ci_artifact)
        result=execute(load_data(args.callgraph),[load_data(p) for p in args.catalog],idle_build=args.idle_build,idle_source=args.idle_source,
                       source_dir=args.source_dir,
                       i2_build=args.i2_build,i2_source=args.i2_source,
                       context_programs=tuple((Path(p),n) for p,n in args.context_program),context_build=build)
        text = json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n'
        with args.output.open('x',encoding='utf-8',newline='\n') as stream:
            stream.write(text)
        return 3  # unresolved/unsupported scopes are explicit; no safety-success code
    except jsonschema.ValidationError as exc:
        print(f'scoped execution: {exc.json_path}: {exc.message}', file=sys.stderr)
        return 2
    except (ValueError,OSError,TypeError,yaml.YAMLError) as exc:
        print('scoped execution: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
