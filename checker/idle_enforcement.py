"""Explicit C6/C1 adapters for the bounded idle IR producer (dependency #77).

No modifications to the reviewed C6 classifier, no automatic registration,
no static EXCLUDED facts, no caller-controlled assurance upgrades.
"""
from dataclasses import replace
import json

from .context import SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from .idle_ir import FILE, HELPER, OBLIGATION, PREDICATES, ROOT, RULE, Semantics, require


def integrate(result, catalog, graph):
    if result.data.get('root') == 'scx_bpf_cpuperf_set':
        return _cpuperf_integrate(result, catalog, graph)
    if result.data.get('rule') == 'I3.idle.prev_cpu':
        return _prev_cpu_integrate(result, catalog, graph)
    if result.data.get('obligation') in ('test_and_clear_smt_siblings', 'test_and_clear_smt_cpu'):
        return _smt_integrate(result, catalog, graph)
    from .enforcement import (AccessSite, Assurance, Basis, Coverage, ExecutionPath, Fact, Mechanism,
                              Observation, Provenance, bind_catalog, classify, subject_digest)
    result.check(catalog, graph)
    data = result.to_dict()
    require(data['semantics'] == Semantics.HISTORICAL.value, 'persistent_semantics_not_supported_by_historical_adapter')
    provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT, data['graph_sha256'], data['inputs']['.config'])
    site = AccessSite(HELPER, FILE, 109, data['event_index'], 'scx_idle_cpus.cpu', 'idle_cpus', 'atomic')
    subject = bind_catalog(catalog, ROOT, RULE, site, provenance)
    scopes = {s['obligation']: s['decision'] for s in data['applicability']}
    require(OBLIGATION in scopes and scopes[OBLIGATION] == 'applicable', 'target_applicability_unresolved')
    requirements = tuple(r for r in subject.requirements if scopes.get(r.obligation_id) != 'not_applicable')
    blockers = set(subject.blockers)
    blockers.update('evaluated_at_reachability_unresolved:' + oid for oid, state in scopes.items() if state == 'unknown')
    subject = replace(subject, requirements=requirements, blockers=tuple(sorted(blockers)))
    # This is the actual source-call path, NOT an invented graph event for the
    # inlined guards. The machine proof is a universal structural prefix class;
    # C6's separate feasible-path assurance contract is deliberately not asserted.
    candidates = [i for i, e in enumerate(graph['nodes'][ROOT].get('events', []))
                  if (e.get('kind'), e.get('target'), e.get('line')) == ('call', HELPER, 1278)]
    require(len(candidates) == 1, 'source_call_path_missing_or_ambiguous')
    path = ExecutionPath('idle:all-structural-prefixes', (ROOT, HELPER), (candidates[0],))
    identity = subject_digest(subject)
    observations = []
    for requirement in subject.requirements:
        if scopes.get(requirement.obligation_id) != 'applicable':
            continue
        try:
            predicate = json.loads(requirement.expression)
        except ValueError:
            continue
        if predicate.get('expr') not in PREDICATES or 'captures' in predicate:
            continue
        location = predicate.get('evaluated_at', {})
        line = 1275 if predicate['expr'] == PREDICATES[0] else 1272
        if (location.get('function'), location.get('file'), location.get('line'), predicate.get('on_failure')) != (ROOT, FILE, line, 'return'):
            continue
        observations.append(Observation(identity, requirement, path, site, provenance,
            Mechanism.GUARD, Fact.ESTABLISHED, Basis.DOMINANCE, Assurance.UNVERIFIED,
            (SourceReference(FILE, ROOT, line, line),),
            'Computed from reference IR: every structural access-reaching prefix passes the historical check; '
            'checked CPU SSA is the final bit index. Persistent mutable truth is not proved. '
            'This new producer has not acquired independently reviewed C6 ANALYSIS assurance.'))
    coverage = Coverage(provenance, identity, (path,), Assurance.UNVERIFIED,
        paths_complete=False, requirements_complete=False, alternatives_complete=False,
        gaps=('static_mechanism_alternatives_unresolved', 'C6_feasible_path_producer_acceptance_pending'))
    return classify(subject, tuple(observations), callgraph=graph, coverage=coverage)


def _prev_cpu_integrate(result, catalog, graph):
    """Keep a proven direct-path historical check separate from family proof."""
    from . import prev_cpu_ir as prev
    from .enforcement import (AccessSite, Assurance, Basis, Coverage, ExecutionPath, Fact,
                              Mechanism, Observation, Provenance, bind_catalog, classify, subject_digest)
    result.check(catalog, graph)
    data = result.to_dict()
    require(data['semantics'] == Semantics.HISTORICAL.value and
            data['root'] in prev.ROOTS and data['obligation'] in prev.OBLIGATIONS and
            data['proof']['scope'] == 'direct_select_cpu_from_kfunc_960_only',
            'unsupported_prev_cpu_subject')
    access = data['proof']['access']
    line, field, kind, _ = prev.OBLIGATIONS[data['obligation']]
    require(data['historical_check'] == 'established' and
            (access['line'], access['field'], access['kind']) == (line, field, kind),
            'prev_cpu_historical_proof_missing')
    provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT, data['graph_sha256'], data['inputs']['.config'])
    site = AccessSite(prev.ACCESS, prev.FILE, line, data['event_index'], field,
                      'idle_cpus' if line == 109 else 'idle_smts', kind)
    subject = bind_catalog(catalog, data['root'], prev.RULE, site, provenance)
    require(len(subject.requirements) == 2 and
            {json.loads(r.expression).get('expr') for r in subject.requirements} == set(prev.PREDICATES),
            'prev_cpu_C6_conjuncts_changed')
    root_line = {'scx_bpf_select_cpu_dfl': 1027,
                 '__scx_bpf_select_cpu_and': 1081,
                 'scx_bpf_select_cpu_and': 1110}[data['root']]
    root_calls = [(i, e) for i, e in enumerate(graph['nodes'][data['root']].get('events', []))
                  if (e.get('kind'), e.get('target'), e.get('line')) == ('call', prev.HELPER, root_line)]
    helper_calls = [(i, e) for i, e in enumerate(graph['nodes'][prev.HELPER].get('events', []))
                    if (e.get('kind'), e.get('target'), e.get('line')) == ('call', prev.ACCESS, 960)]
    require(len(root_calls) == len(helper_calls) == 1,
            'prev_cpu_graph_call_path_missing_or_ambiguous')
    path = ExecutionPath('prev_cpu:direct_960:' + data['root'] + ':' + data['obligation'],
                         (data['root'], prev.HELPER, prev.ACCESS),
                         (root_calls[0][0], helper_calls[0][0]))
    observations = tuple(Observation(subject_digest(subject), requirement, path, site, provenance,
        Mechanism.GUARD, Fact.ESTABLISHED, Basis.DOMINANCE, Assurance.UNVERIFIED,
        (SourceReference(prev.FILE, prev.HELPER,
                         920 if json.loads(requirement.expression)['expr'] == prev.PREDICATES[0] else 923,
                         920 if json.loads(requirement.expression)['expr'] == prev.PREDICATES[0] else 923),),
        'Pinned IR establishes this historical check for the direct prev_cpu path at ext_idle.c:960. '
        'Indirect default selection and complete family protection remain unresolved.')
        for requirement in subject.requirements)
    coverage = Coverage(provenance, subject_digest(subject), (path,), Assurance.UNVERIFIED,
        paths_complete=False, requirements_complete=False, alternatives_complete=False,
        gaps=tuple(data['limitations']))
    return classify(subject, observations, callgraph=graph, coverage=coverage)


def _smt_integrate(result, catalog, graph):
    """Export two established historical checks, retaining C6 UNKNOWN."""
    from . import idle_smt_ir as smt
    from .enforcement import (AccessSite, Assurance, Basis, Coverage, ExecutionPath, Fact,
                              Mechanism, Observation, Provenance, bind_catalog, classify, subject_digest)
    result.check(catalog, graph)
    data = result.to_dict()
    require(data['semantics'] == Semantics.HISTORICAL.value and
            data['obligation'] in smt.PROFILES, 'unsupported_SMT_subject')
    access = data['proof']['access']
    require(data['historical_check'] == 'established' and access['line'] == smt.PROFILES[data['obligation']][0],
            'SMT_historical_proof_missing')
    provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT, data['graph_sha256'], data['inputs']['.config'])
    site = AccessSite(smt.HELPER, smt.FILE, access['line'], data['event_index'],
                      'scx_idle_cpus.smt', 'idle_smts', 'write')
    subject = bind_catalog(catalog, smt.ROOT, smt.RULE, site, provenance)
    require(len(subject.requirements) == 2 and
            {json.loads(r.expression).get('expr') for r in subject.requirements} == set(PREDICATES),
            'SMT_C6_conjuncts_changed')
    candidates = [i for i,e in enumerate(graph['nodes'][smt.ROOT].get('events', []))
                  if (e.get('kind'),e.get('target'),e.get('line')) == ('call',smt.HELPER,1278)]
    require(len(candidates) == 1, 'SMT_source_call_path_missing_or_ambiguous')
    path = ExecutionPath('idle_smt:' + data['obligation'], (smt.ROOT,smt.HELPER), (candidates[0],))
    observations = tuple(Observation(subject_digest(subject), r, path, site, provenance,
        Mechanism.GUARD, Fact.ESTABLISHED, Basis.DOMINANCE, Assurance.UNVERIFIED,
        (SourceReference(smt.FILE,smt.ROOT,1275 if json.loads(r.expression)['expr'] == PREDICATES[0] else 1272,
                         1275 if json.loads(r.expression)['expr'] == PREDICATES[0] else 1272),),
        'Pinned IR establishes this historical check before the exact conditional SMT write; '
        'SMT branch and CPU/mask SSA are recomputed. Persistent truth and concurrent mask effects are not proved.')
        for r in subject.requirements)
    coverage = Coverage(provenance,subject_digest(subject),(path,),Assurance.UNVERIFIED,
        paths_complete=False,requirements_complete=False,alternatives_complete=False,
        gaps=tuple(data['limitations']))
    return classify(subject,observations,callgraph=graph,coverage=coverage)


def _cpuperf_integrate(result, catalog, graph):
    from . import cpuperf_ir as cpuperf
    from .enforcement import (AccessSite, Assurance, Basis, Coverage, ExecutionPath, Fact, Mechanism,
                              Observation, Provenance, bind_catalog, classify, subject_digest)
    result.check(catalog, graph)
    data = result.to_dict()
    require(data['semantics'] == Semantics.HISTORICAL.value, 'persistent_semantics_not_supported_by_historical_adapter')
    require((data['rule'], data['obligation']) == (cpuperf.RULE, cpuperf.OBLIGATION), 'unsupported_cpuperf_subject')
    provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT, data['graph_sha256'], data['inputs']['.config'])
    site = AccessSite(cpuperf.ROOT, cpuperf.FILE, 9458, data['event_index'], 'rq.scx.cpuperf_target', 'rq', 'write')
    subject = bind_catalog(catalog, cpuperf.ROOT, cpuperf.RULE, site, provenance)
    require(len(subject.requirements) == 1, 'cpuperf_conjunct_inventory_changed')
    # The physical IR root contains the inlined check and both stores. This is
    # one actual source frame, not an invented interprocedural graph call.
    path = ExecutionPath('cpuperf:all-structural-prefixes', (cpuperf.ROOT,))
    observation = Observation(subject_digest(subject), subject.requirements[0], path, site, provenance,
        Mechanism.GUARD, Fact.ESTABLISHED, Basis.DOMINANCE, Assurance.UNVERIFIED,
        (SourceReference(cpuperf.FILE, cpuperf.ROOT, 9436, 9436),),
        'Computed historical CPU validation for every physical store in the bound source event; '
        'same checked SSA CPU indexes the rq address. Opaque helper memory/lock effects, persistent truth, '
        'hidden accesses and static enforcement alternatives remain unresolved. No ANALYSIS assurance upgrade.')
    coverage = Coverage(provenance, subject_digest(subject), (path,), Assurance.UNVERIFIED,
        paths_complete=False, requirements_complete=False, alternatives_complete=False,
        gaps=tuple(data['limitations']))
    return classify(subject, (observation,), callgraph=graph, coverage=coverage)


def checker_factory(result):
    """Explicit opt-in I3 callable; flat findings remain UNKNOWN."""
    def check(callgraph, catalog):
        classified = integrate(result, catalog, callgraph)
        finding = classified.to_finding()
        cpuperf = result.data.get('root') == 'scx_bpf_cpuperf_set'
        source_access = result.data.get('proof', {}).get('access', {})
        finding['evidence'].append({'function': result.data['root'] if cpuperf else HELPER,
                                    'file': 'kernel/sched/ext.c' if cpuperf else FILE,
                                    'line': 9458 if cpuperf else source_access.get('line', 109),
                                    'detail': 'Scoped historical-check IR evidence; no whole-family claim',
                                    'historical_check': result.to_dict()})
        # validate after adding the scoped evidence (the shared schema permits it).
        from .runner import validate
        validate('findings', {'kernel_version': SOURCE_VERSION, 'findings': [finding]})
        return [finding]
    return check
