"""Loss-aware C2/C3/C4 candidate observations. No automatic proof promotion."""
from . import context, guards, lockset
from .enforcement import (
    Assurance, ExecutionPath, Mechanism, Observation, Requirement, Subject, subject_digest,
)


def _candidate(subject, requirement, path, mechanism, detail, references=()):
    return Observation(subject_digest(subject), requirement, path, subject.site,
                       subject.provenance, mechanism, assurance=Assurance.UNVERIFIED,
                       references=references, detail=detail)


def observe_context(subject: Subject, requirement: Requirement, path: ExecutionPath,
                    execution: context.ExecutionContext, permission: context.GroupPermission) -> Observation:
    if not isinstance(execution, context.ExecutionContext) or not isinstance(permission, context.GroupPermission):
        raise TypeError("C2 observation requires ExecutionContext and GroupPermission")
    if permission not in execution.permissions:
        raise ValueError("permission does not belong to this context")
    if (execution.source_version, execution.source_commit) != (
            subject.provenance.version, subject.provenance.commit):
        raise ValueError("C2 source mismatch")
    # An allowed callback is not a proof that a field-specific obligation is
    # enforced. Root membership, actual attachment/configuration and the bridge
    # from context to the access still need an independently verified producer.
    decision = permission.decision
    if decision == context.Permission.UNKNOWN:
        detail = "C2 context is UNKNOWN."
    elif decision == context.Permission.ALLOWED:
        detail = "C2 permits this group in the supplied context."
    else:
        detail = "C2 denies this group in the supplied context."
    return _candidate(subject, requirement, path, Mechanism.VERIFIER,
                      detail + " No root-membership/context-to-access enforcement proof.",
                      permission.evidence)


def observe_lockset(subject: Subject, requirement: Requirement, path: ExecutionPath,
                    result: lockset.AnalysisResult) -> tuple[Observation, ...]:
    if not isinstance(result, lockset.AnalysisResult):
        raise TypeError("expected C3 AnalysisResult")
    if (result.source_version, result.provenance.source_commit) != (
            subject.provenance.version, subject.provenance.commit):
        raise ValueError("C3 source mismatch")
    site = subject.site
    matches = [a for a in result.accesses if a.site.root == subject.root
               and a.site.function == site.function and a.site.file == site.file
               and a.site.line == site.line and a.site.event_index == site.event_index
               and a.field == site.field and a.access is not None and a.access.value == site.kind
               and a.site.path == path.functions]
    return tuple(_candidate(subject, requirement, path, Mechanism.LOCK,
        f"C3 model assessment {a.assessment.value}; lock {a.required_lock.name}, state {a.observed.value}. "
        "C3 does not certify field-object identity, full configuration, catalog policy or source completeness.")
        for a in matches) or (_candidate(subject, requirement, path, Mechanism.LOCK,
        "No matching C3 access; missing or skipped evidence is UNKNOWN."),)


def observe_guards(subject: Subject, requirement: Requirement, path: ExecutionPath,
                   result: guards.AnalysisResult) -> tuple[Observation, ...]:
    if not isinstance(result, guards.AnalysisResult):
        raise TypeError("expected C4 AnalysisResult")
    if result.source is None or (result.source.version, result.source.commit) != (
            subject.provenance.version, subject.provenance.commit):
        raise ValueError("C4 source mismatch")
    if result.graph_digest != subject.provenance.graph_digest:
        raise ValueError("C4 graph mismatch")
    if result.config_digest is not None and result.config_digest != subject.provenance.config_digest:
        raise ValueError("C4 configuration mismatch")
    site = subject.site
    matches = [a for a in result.accesses if a.root == subject.root and a.path == path.functions
               and a.function == site.function and a.file == site.file and a.line == site.line
               and a.event_index == site.event_index and a.field == site.field
               and a.access_kind == site.kind]
    return tuple(_candidate(subject, requirement, path, Mechanism.GUARD,
        f"C4 model assessment {a.assessment.value}; predicate {a.predicate.expression}; "
        f"object {a.access_object}; basis {a.proof_basis}. "
        "Manual CFG, stability and binding inputs are not independently verified enforcement.")
        for a in matches) or (_candidate(subject, requirement, path, Mechanism.GUARD,
        "No matching C4 access; missing or skipped evidence is UNKNOWN."),)
