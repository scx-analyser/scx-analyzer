"""Explicit execution of installed scoped analyzers; no default registry change."""
from __future__ import annotations
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

from .checkers import register, registered
from .context import SOURCE_COMMIT, SOURCE_VERSION, permission_table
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


def execute(graph, catalogs, *, idle_build=None, idle_source=None):
    """Call available analyzers, retaining unsupported scopes outside findings.

    Requires an empty registry and installs exactly three explicit dispatchers.
    Run in a fresh process; duplicate registration is a hard error, never reset.
    """
    validate('callgraph', graph)
    catalog = merge_catalogs(catalogs)
    if (graph['kernel_version'], graph.get('kernel_commit')) != (SOURCE_VERSION, SOURCE_COMMIT):
        raise ValueError('graph source pin mismatch')
    if registered():
        raise ValueError('explicit execution requires an empty registry')
    if (idle_build is None) != (idle_source is None):
        raise ValueError('supply both idle build and source directories')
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

    def dispatch_i1(g, c):
        target = ('scx_bpf_cpuperf_set', 'I1.rq_scx.rq_lock', 'cpuperf_target')
        if not any((r['root'],r['rule'],r['obligation']) == target and r['status'] in ('unsupported','applicability_unresolved') for r in rows):
            return []
        if not _available('checker.access_bridge'):
            mark(*target,'unsupported','optional access bridge dependency #83 is not installed')
            return []
        from .access_bridge import check_cpuperf
        findings = check_cpuperf(g, c)
        calls.append('I1.access_bridge')
        mark(*target, 'analyzed_unresolved', 'access bridge executed; inspect retained evidence for proof gaps')
        return findings

    def dispatch_i2(g, c):
        # C5 needs verified ModeledPath/task/DSQ/QSEQ/branch bindings. B8 alone
        # cannot supply them. Do not invoke an empty Model and count it as work.
        for row in rows:
            if row['family'] == 'I2' and row['status'] in ('unsupported','applicability_unresolved'):
                row['reason'] = 'reachability and verified C5 event paths, object/ownership/QSEQ bindings unavailable'
        return []

    def dispatch_i3(g, c):
        target = ('scx_bpf_test_and_clear_cpu_idle', 'I3.idle.cpu_arg', 'test_and_clear')
        if not any((r['root'],r['rule'],r['obligation']) == target and r['status'] in ('unsupported','applicability_unresolved') for r in rows):
            return []
        if idle_build is None or not _available('checker.idle_ir'):
            mark(*target,'unsupported','original IR/source inputs or optional producer #90 unavailable')
            return []
        from .idle_ir import analyze
        from .idle_enforcement import checker_factory
        result = analyze(Path(idle_build), Path(idle_source), c, g)
        calls.append('I3.idle_ir (historical CFG/SSA analysis)')
        proofs['idle'] = result.to_dict()
        if result.data['historical_check'] != 'established':
            mark(*target, 'analyzed_unresolved', '; '.join(result.data['gaps']))
            return []
        findings = checker_factory(result)(g, c)
        calls.append('I3.C6.classify')
        mark(*target, 'analyzed_historical', 'both historical checks established; aggregate enforcement unresolved')
        return findings

    for family, dispatcher in [('I1',dispatch_i1),('I2',dispatch_i2),('I3',dispatch_i3)]:
        if family in {f['id'] for f in catalog['invariants']}:
            register(family, dispatcher)
    findings = check(graph, catalog)
    envelope = dict(kernel_version=SOURCE_VERSION, findings=findings)
    validate('findings', envelope)
    contexts=permission_table(source_version=SOURCE_VERSION,source_commit=SOURCE_COMMIT)
    return dict(format='scxa.scoped-execution.v1', source=dict(version=SOURCE_VERSION,commit=SOURCE_COMMIT),
        source_policy_callbacks=len(contexts),
        graph_sha256=graph_digest(graph), catalog_sha256=graph_digest(catalog), roots=len(graph['roots']),
        dispatchers=list(registered()), missing_catalog_families=sorted({'I1','I2','I3'}-{f['id'] for f in catalog['invariants']}),
        analyzer_invocations=calls, scopes=rows,
        accounting=dict(sorted(Counter(r['status'] for r in rows).items())),
        proofs=proofs, scoped_findings=envelope, family_verdicts_claimed=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--callgraph',type=Path,required=True)
    parser.add_argument('--catalog',type=Path,action='append',required=True,help='repeat for distinct family files')
    parser.add_argument('--idle-build',type=Path)
    parser.add_argument('--idle-source',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        result=execute(load_data(args.callgraph),[load_data(p) for p in args.catalog],idle_build=args.idle_build,idle_source=args.idle_source)
        with args.output.open('x',encoding='utf-8',newline='\n') as stream:
            json.dump(result,stream,indent=2,sort_keys=True,allow_nan=False)
            stream.write('\n')
        return 3  # unresolved/unsupported scopes are explicit; no safety-success code
    except (ValueError,OSError,TypeError) as exc:
        print('scoped execution: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
