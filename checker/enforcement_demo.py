"""C6 synthetic premise tables and a manual pinned-source UNKNOWN example."""
import argparse
import json
from dataclasses import replace

from .context import SOURCE_COMMIT, SOURCE_VERSION, SourceReference
from .enforcement import (
    AccessSite, Assurance, Basis, Classification, Coverage, ExecutionPath, Expectation,
    Fact, Mechanism, Observation, Provenance, Requirement, RequirementKind, Subject, classify,
    graph_digest, subject_digest,
)


def synthetic_inputs():
    graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT,
             "generator": "C6 synthetic premise table, NOT extracted Linux", "illustrative": True,
             "roots": ["synthetic_root"], "nodes": {"synthetic_root": {
                 "kind": "kfunc", "file": "synthetic.c", "callees": [], "events": [
                     {"kind": "write", "field": "rq.synthetic", "expr": "synthetic:rq0", "line": 3}]}}}
    provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT, graph_digest(graph), "0" * 64)
    subject = Subject("synthetic_root", "I1", "I1.c6_synthetic",
                      AccessSite("synthetic_root", "synthetic.c", 3, 0, "rq.synthetic", "synthetic:rq0"),
                      (Requirement("synthetic/condition", "synthetic", "invented test condition"),),
                      provenance, Expectation(Classification.UNKNOWN, (Mechanism.UNKNOWN,)))
    path = ExecutionPath("only-model-path", ("synthetic_root",))
    coverage = Coverage(provenance, subject_digest(subject), (path,), Assurance.SYNTHETIC, True, True, True)
    return graph, subject, path, coverage


def demo():
    graph, subject, path, coverage = synthetic_inputs()
    cases = {}
    alternatives = (Mechanism.KFUNC_SET, Mechanism.VERIFIER, Mechanism.LOCK,
                    Mechanism.GUARD, Mechanism.ATOMIC, Mechanism.SCX_ERROR)
    for name, positives in (("static", {Mechanism.VERIFIER}), ("runtime", {Mechanism.LOCK}),
                            ("static+runtime", {Mechanism.VERIFIER, Mechanism.LOCK}), ("none", set())):
        kinds = ([RequirementKind.CONTEXT] if name == "static" else
                 [RequirementKind.CONTEXT, RequirementKind.LOCK] if name == "static+runtime" else [RequirementKind.LOCK])
        current = replace(subject, requirements=tuple(Requirement(f"synthetic/{k.value}", "synthetic",
                          "invented " + k.value, k) for k in kinds))
        cov = replace(coverage, subject_digest=subject_digest(current))
        observations = []
        for requirement in current.requirements:
            enforcing, basis = ((Mechanism.VERIFIER, Basis.CONTEXT_AND_REGISTRATION)
                                if requirement.kind == RequirementKind.CONTEXT else
                                (Mechanism.LOCK, Basis.DEFINITE_LOCK))
            for mechanism in alternatives:
                established = mechanism in positives and mechanism == enforcing
                observations.append(Observation(subject_digest(current), requirement, path, current.site,
                    subject.provenance, mechanism, Fact.ESTABLISHED if established else Fact.EXCLUDED,
                    basis if established else Basis.EXHAUSTIVE_EXCLUSION, Assurance.SYNTHETIC,
                    (SourceReference("synthetic.c", "synthetic_root", 1, 3),),
                    "SYNTHETIC trusted premise, not kernel evidence."))
        result = classify(current, tuple(observations), callgraph=graph, coverage=cov)
        cases[name] = {"model_classification": result.classification,
                       "exported_static_or_runtime": result.to_finding()["static_or_runtime"]}
    cases["no-evidence"] = {"classification": classify(subject, callgraph=graph).classification}
    return {"synthetic": True, "kernel_safety_claim": False, "cases": cases}


def source_demo():
    root, helper, file = "scx_bpf_kick_cpu", "scx_kick_cpu", "kernel/sched/ext.c"
    # Explicitly MANUAL, INCOMPLETE source projection. No extractor data, CFG,
    # argument aliases, completeness, config or production policy is invented.
    graph = {"kernel_version": SOURCE_VERSION, "kernel_commit": SOURCE_COMMIT, "illustrative": True,
             "generator": "C6 MANUAL INCOMPLETE pinned-source projection, NOT extraction",
             "roots": [root], "nodes": {
                 root: {"kind": "kfunc", "file": file, "events": [
                     {"kind": "call", "target": helper, "line": 8952}],
                     "callees": [{"kind": "direct", "target": helper, "line": 8952}]},
                 helper: {"kind": "internal", "file": file, "events": [
                     {"kind": "call", "target": "ops_cpu_valid", "line": 8886},
                     {"kind": "guard", "cond": "!ops_cpu_valid(sch, cpu, NULL)", "action": "return", "line": 8886},
                     {"kind": "atomic", "field": "rq.scx.cpus_to_kick", "op": "set_bit", "expr": "this_rq", "line": 8921}],
                     "callees": [{"kind": "direct", "target": "ops_cpu_valid", "line": 8886}]},
                 "ops_cpu_valid": {"kind": "boundary", "callees": []}}}
    provenance = Provenance(SOURCE_VERSION, SOURCE_COMMIT, graph_digest(graph))
    subject = Subject(root, "I3", "I3.c6_manual_source_example",
        AccessSite(helper, file, 8921, 2, "rq.scx.cpus_to_kick", "this_rq", "atomic"),
        (Requirement("manual/cpu_valid", "manual", "ops_cpu_valid(sch, cpu, NULL)", RequirementKind.PREDICATE),),
        provenance, Expectation(Classification.UNKNOWN, (Mechanism.UNKNOWN,)),
        ("no_reviewed_I3_policy_installed",))
    path = ExecutionPath("manual_projection", (root, helper), (0,))
    coverage = Coverage(provenance, subject_digest(subject), (path,), Assurance.MANUAL,
                        gaps=("manual_projection_lacks_CFG_alias_and_completeness_evidence",))
    observation = Observation(subject_digest(subject), subject.requirements[0], path, subject.site,
        provenance, Mechanism.GUARD, references=(SourceReference(file, helper, 8886, 8887),
                                                SourceReference(file, helper, 8921, 8921)),
        assurance=Assurance.MANUAL, detail="Source guard returns before mask update; full analysis unavailable.")
    result = classify(subject, (observation,), callgraph=graph, coverage=coverage)
    return {"manual_annotations": True, "kernel_safety_claim": False, "result": result.to_dict(),
            "finding": result.to_finding()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-example", action="store_true")
    args = parser.parse_args(argv)
    print(json.dumps(source_demo() if args.source_example else demo(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
