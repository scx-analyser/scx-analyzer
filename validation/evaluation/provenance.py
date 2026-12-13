"""Provenance block for the evaluation results: what code and which inputs produced them.

`--merged NAME=SHA` (repeatable) names pull-request heads merged into the checkout for the run
(e.g. `--merged 108=9de1286e...`); each must be an ancestor of HEAD or the run stops.
"""
import hashlib
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

INPUTS = ["extractor/out/v7.1.callgraph.json", "catalog/ground_truth.csv",
          "catalog/invariants/I1.yaml", "catalog/invariants/I2.yaml", "catalog/invariants/I3.yaml",
          "checker/family.py"]
IR = ["kernel/sched/build_policy.ll", "kernel/sched/core.ll", "ir-manifest.txt", ".config"]
SOURCES = ["kernel/sched/ext.c", "kernel/sched/ext_idle.c", "kernel/sched/ext_internal.h", "kernel/sched/ext.h",
           "kernel/bpf/verifier.c", "kernel/bpf/btf.c", "include/linux/btf.h"]


def sha256(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()


def split_merged(argv: list[str]) -> tuple[list[str], dict[str, str]]:
    """(remaining args, {name: sha}) with every `--merged NAME=SHA` removed from argv."""
    rest, merged, i = [], {}, 0
    while i < len(argv):
        if argv[i] == "--merged" and i + 1 < len(argv) and "=" in argv[i + 1]:
            name, sha = argv[i + 1].split("=", 1)
            merged[name] = sha
            i += 2
        else:
            rest.append(argv[i])
            i += 1
    return rest, merged


def collect(build: Path, source: Path, merged: dict[str, str], repo: Path = REPO) -> dict:
    head = git(repo, "rev-parse", "HEAD")
    for name, sha in merged.items():
        if subprocess.run(["git", "merge-base", "--is-ancestor", sha, head], cwd=repo).returncode:
            raise SystemExit(f"--merged {name}={sha} is not an ancestor of HEAD {head}")
    manifest = {}
    if (build / "ir-manifest.txt").is_file():
        for line in (build / "ir-manifest.txt").read_text().splitlines():
            key, _, value = line.partition(": ")
            if key in ("kernel_commit", "kernel_tag", "clang", "config_sha256"):
                manifest[key] = value
    return {
        "repository_head": head,
        "repository_head_parents": git(repo, "log", "-1", "--format=%P").split(),
        "working_tree_clean": git(repo, "status", "--porcelain", "--untracked-files=no") == "",
        "merged_pull_request_heads": {name: git(repo, "rev-parse", sha) for name, sha in merged.items()},
        "inputs_sha256": {rel: sha256(repo / rel) for rel in INPUTS},
        "ir_build": manifest,
        "ir_sha256": {rel: sha256(build / rel) for rel in IR},
        "pinned_sources_sha256": {rel: sha256(source / rel) for rel in SOURCES},
    }
