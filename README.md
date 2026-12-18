# scx-analyzer

**Inferring kernel invariants and enforcement mechanisms in Linux sched_ext.**
Research artifact for EPFL CS-477 (Advanced Operating Systems), Fall 2026.
The paper is [`docs/report/paper/report.pdf`](docs/report/paper/report.pdf).

## Research problem

A sched_ext scheduler is a BPF program that calls *kfuncs*: kernel functions that read and
often modify shared scheduler state (dispatch queues, runqueue fields, a task's `ops_state`
ownership word, kick masks). The BPF verifier checks *where* a kfunc may be called from. It
does not check whether the kernel code behind the call holds the right lock, owns the task,
or applies the sched_ext-specific validity checks to CPU and DSQ-id arguments. We ask which
invariants govern these modifications, how the kernel enforces them, and how much of that
enforcement can be recovered automatically from the compiled kernel.

**What the analyzer does and does not do.** It *classifies enforcement mechanisms*
(static, runtime, both) for a kfunc–invariant pair only when complete, artifact-backed
evidence exists, and reports `UNKNOWN` otherwise. It is **not** a kernel safety verifier: it
decides no invariant safety verdict, and its overall soundness is not formally established.

## Three invariant families (Linux v7.1)

| Family | Statement | Example |
|---|---|---|
| **I1** Locking | A shared-state write happens under the lock that protects that object (DSQ lock, owning rq lock, atomics for `ops_state`) | `consume_dispatch_q` holds `dsq->lock` while the rq is held |
| **I2** Ownership and transitions | The writer owns the task, and ownership words change only along legal edges | `finish_dispatch` claims a task by CAS `QUEUED → DISPATCHING` after a QSEQ check |
| **I3** Argument validation | A CPU, DSQ id or flag word supplied by BPF is validated on every path before the write that depends on it | `scx_bpf_kick_cpu` returns on `!ops_cpu_valid()` before writing kick masks |

The catalog has 35 rules (32 source-verified, 3 draft) and 100 access-level obligations over
all 59 kfuncs (7 BTF sets). A reference table generated from it covers all 177
kfunc–family pairs: 80 `holds`, 10 `unknown`, 87 `not_applicable`.

## Main results (canonical evaluation)

Source: [`docs/report/04-results.md`](docs/report/04-results.md), generated from
`validation/scoring/inputs/family-execution-b684a3b.json`.

| Measure | Result |
|---|---|
| Reference `holds` pairs with an automatic enforcement class | **27 / 80** (I1 24/57, I2 0/8, I3 3/15): 23 static, 1 static+runtime, 3 runtime |
| Classified pairs outside the reference `holds` set | 0 |
| Mechanism precision / recall, *on the 27 classified pairs only* | 56/56 / 56/56 |
| Enforcement-class agreement on classified pairs | 27/27 |
| Automatic invariant safety verdicts decided | **0 of 177** (all `UNKNOWN`) |
| Kernel test programs matching their expected outcome | 44/44 (21 positive, 4 verifier rejections, 19 runtime errors) |
| Negative tests: mechanism in reference / reported by the tool | 23/23 / 4/23 |
| Extractor agreement with a hand-written 27-node fixture | 103/108 facts |
| Targeted input mutations withdrawing exactly the affected classifications | 14/14 (2 neutral controls unchanged) |

The 53 unclassified `holds` pairs are reported as `UNKNOWN`, each with a recorded blocker:
field-level lock or argument proofs, writes on the call path without an IR witness, callback
entry state, ownership (I2), draft rules, or an indirect call. See §7 of the paper.

## Architecture

```
Linux v7.1 source ──► catalog (manual) ──────────────────────────► reference table (177 pairs)
        │                     │                                               │
        └► LLVM IR (-O2) ──► extractor ──► checker C1–C10 ──► classifier ──► scoring ◄── kernel tests (VM)
           clang 18.1.3      call graph    context, lockset,   static/runtime/  recomputes every
                             199 nodes,    guards, ownership,  both/UNKNOWN     admitted result
                             840 events    IR witnesses
```

## Repository layout

| Path | Content |
|---|---|
| `catalog/` | kfunc inventory, invariant catalogs `invariants/I{1,2,3}.yaml`, reference table `ground_truth.csv` |
| `extractor/` | IR build script and the call-graph extractor; reference graph `out/v7.1.callgraph.json` |
| `checker/` | analyses C1–C10, the family classifier and their tests |
| `validation/` | test VM, harness, the 44 test schedulers, scoring and evaluation scripts |
| `contracts/` | JSON schemas and fixtures shared between components |
| `docs/` | paper, detailed chapters, slides, reproduction guide |
| `scxa`, `tools/` | command-line entry point; contract validation |

## Requirements

- Python **3.12+** with `checker/requirements.txt` (jsonschema, PyYAML, pyelftools). CI runs the checker tests on Python 3.12–3.14, on Linux and Windows.
- No kernel build is needed for the demonstration or for re-scoring the evaluation.
- Target: Linux **v7.1**, commit `8cd9520d35a6c38db6567e97dd93b1f11f185dc6` ([`KERNEL_COMMIT`](KERNEL_COMMIT)), with IR from **clang 18.1.3**, `-O2`, x86-64, `NR_CPUS=64`. Results do not transfer to other kernels or builds, and the classifier refuses other inputs by hash.
- Rebuilding IR, regenerating the call graph and running the test VM need Linux. See [`extractor/README.md`](extractor/README.md) and [`validation/README.md`](validation/README.md).

## Quick start (no kernel build)

From a clone, or from the root of the extracted submission archive:

```sh
git clone https://github.com/scx-analyser/scx-analyzer.git && cd scx-analyzer   # skip for the archive
python3 -m venv .dist/venv && . .dist/venv/bin/activate
# Windows: py -3.13 -m venv .dist\venv; .dist\venv\Scripts\activate
python -m pip install -r checker/requirements.txt
python tools/validate_contracts.py          # 7 file(s) checked, 0 failed
python -m checker.lockset_demo              # synthetic model only; no kernel verdicts
python scxa dot scx_bpf_kick_cpu --callgraph extractor/out/v7.1.callgraph.json --no-details
```

## Running the tests

The same suites run in CI. None needs a kernel build. Tests that need the pinned kernel
sources, IR, captured BPF objects or Linux are reported as *skipped*, not failed; without
those inputs, about 130 skips are expected (93 of them in the checker suite). They run when the
corresponding environment variables point to the inputs (see `docs/reproduce-checker.md` and
`extractor/README.md`).

```sh
python -m unittest discover -s checker/tests
python -m unittest discover -s extractor/tests -t .
python -m unittest discover -s tools/tests
python -m unittest discover -s catalog/scripts -p "test_*.py"
python -m unittest discover -s validation/scoring
python -m unittest discover -s validation/harness -p "test_*.py"
```

## Reproducing the canonical evaluation

1. Download the IR release [`ir-v7.1-8cd9520`](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520)
   (`scxa-v7.1-ir-artifacts.tar.gz`, SHA-256 `831db4a9ba94320c0aaad3463ce36bed5089239d21e930b42d325c99fced2b11`)
   and the eleven pinned source files at the kernel commit, all hash-checked. Run the block
   *Obtaining the pinned inputs* in [`docs/reproduce-checker.md`](docs/reproduce-checker.md) §0;
   it needs only Python and network access, and sets `PINNED_V71_IR_BUILD` and `PINNED_V71_SOURCE`.
2. Recompute every family result and regenerate the results table:
   ```sh
   python validation/scoring/results.py --source-dir "$PINNED_V71_SOURCE" \
     --build-dir "$PINNED_V71_IR_BUILD" -o .dist/04-results.md
   ```
   The table matches `docs/report/04-results.md`. On a Windows CRLF checkout, only the header
   line differs: it shows Windows path separators and hashes of the CRLF-converted inputs.
3. Optionally, regenerate the call graph from the released IR. This needs Linux, with the pinned
   kernel tree placed at the source root recorded in the IR's debug info; see
   [`extractor/README.md`](extractor/README.md).

## Documentation

- Paper: [`docs/report/paper/`](docs/report/paper/) (PDF, LaTeX sources, claim audit, scientific review)
- Detailed chapters: [catalog](docs/report/01-catalog.md), [extractor](docs/report/02-extractor.md),
  [checker](docs/report/03-tool.md), [results](docs/report/04-results.md), [evaluation](docs/report/05-evaluation.md)
- Reproduction guide: [`docs/reproduce-checker.md`](docs/reproduce-checker.md)
- Slides: [`docs/slides/slides.pdf`](docs/slides/slides.pdf)
- Development process and plan: [`docs/development-process.md`](docs/development-process.md), [`docs/plan.md`](docs/plan.md), [`planning/`](planning/)

## Limitations

- Enforcement classification only: no invariant safety verdict is decided.
- No ownership (I2) pair is classified. One conditional IR witness exists for the dispatch CAS.
- Lock obligations need object identity and aliasing, which are resolved only for specific patterns.
- Guard results are *historical* (the check passed on every path), not persistence of mutable kernel state.
- Indirect calls (`ops`, `sched_class`) and opaque helpers stay unresolved.
- Results hold for one kernel commit, compiler and configuration. The reference table shares its specification with the checker.
- The kernel tests exercise 10 of the 59 kfuncs.

## Team

| Member | Area |
|---|---|
| Adem Abdelbaki | kfunc inventory, invariant catalog and reference table, catalog chapter, presentation slides |
| Kasbane Haytam | IR build and call-graph extractor, extractor validation, cross-version runs, behavior tests, coverage and mutation evaluation |
| Houssameddine Abous | checker analyses C1–C10, enforcement and family classification, admission of family results, report integration |
| Othmane Housni | test VM, harness and CI capture, kernel test programs, scoring and results chapter, capture replay |

The contributions are described in detail in the paper and were confirmed by each member.
