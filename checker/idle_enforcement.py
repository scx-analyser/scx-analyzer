"""Explicit C6/C1 adapters for the bounded idle IR producer (dependency #77).

No modifications to the reviewed C6 classifier, no automatic registration,
no static EXCLUDED facts, no caller-controlled assurance upgrades.
"""
from dataclasses import replace
import json

from .context import SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from .idle_ir import FILE, HELPER, OBLIGATION, PREDICATES, ROOT, RULE, Semantics, require


def integrate(result, catalog, graph):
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


def checker_factory(result):
    """Explicit opt-in I3 callable; flat findings remain UNKNOWN."""
    def check(callgraph, catalog):
        classified = integrate(result, catalog, callgraph)
        finding = classified.to_finding()
        finding['evidence'].append({'function': HELPER, 'file': FILE, 'line': 109,
                                    'detail': 'Scoped historical-check IR evidence; no whole-family claim',
                                    'historical_check': result.to_dict()})
        # validate after adding the scoped evidence (the shared schema permits it).
        from .runner import validate
        validate('findings', {'kernel_version': SOURCE_VERSION, 'findings': [finding]})
        return [finding]
    return check
