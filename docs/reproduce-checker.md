# Reproducing the checker: clean clone, models and real inputs

This guide describes published main **064a16e8b1714a1b065084c09715b55741e67e66**
(December 10, 2026). Kernel policy is Linux v7.1, full commit
**8cd9520d35a6c38db6567e97dd93b1f11f185dc6**. Later inputs require new identities
and output files; do not relabel the snapshots below.

## 1. Install without a kernel build

Prerequisites: Git and **Python 3.12+**. Check the selected interpreter; a system
`python` can be older even when a newer Python is installed. Linux/Ubuntu 24.04
example (OS package installation itself is not part of the Windows audit):

```sh
sudo apt-get update
sudo apt-get install -y git python3 python3-venv
git clone https://github.com/scx-analyser/scx-analyzer.git
cd scx-analyzer
git checkout --detach 064a16e8b1714a1b065084c09715b55741e67e66
python3 --version
python3 -m venv .dist/venv
. .dist/venv/bin/activate
python -c "import sys; assert sys.version_info >= (3,12), sys.version"
python -m pip install -r checker/requirements.txt
python -m pip check
python -c "from pathlib import Path; Path('.dist/repro-results').mkdir(parents=True, exist_ok=True)"
```

On Windows, select an installed supported Python (for example `py -3.13` if
registered), create the venv, and prepend its Scripts directory in the current
terminal; no PowerShell script-policy change is needed:

```powershell
git clone https://github.com/scx-analyser/scx-analyzer.git
cd scx-analyzer
git checkout --detach 064a16e8b1714a1b065084c09715b55741e67e66
py -3.13 -m venv .dist/venv
$env:PATH = (Resolve-Path .dist/venv/Scripts).Path + ';' + $env:PATH
python -c "import sys; assert sys.version_info >= (3,12), sys.version"
python -m pip install -r checker/requirements.txt
python -m pip check
python -c "from pathlib import Path; Path('.dist/repro-results').mkdir(parents=True, exist_ok=True)"
```

If that launcher version is unavailable, install/select Python 3.12+ first;
do not silently continue with an older interpreter. All following pure-Python
commands use `python` from the venv. The fresh Windows audit used Python 3.13.7,
jsonschema 4.26.0, PyYAML 6.0.4 and pyelftools 0.33. The requirements file defines
compatible ranges; record `python --version` and `python -m pip freeze` for a run.

## 2. Minimal self-contained demonstration

```sh
python tools/validate_contracts.py
python -m checker check
python -m checker.lockset_demo
python scxa dot scx_bpf_kick_cpu --callgraph extractor/out/v7.1.callgraph.json --no-details
```

Expected: contract validation checks seven inputs with zero failures; C1 exits
0 with an empty findings list and a **no semantic checkers / no safety claim**
notice. The lockset demo exits 0 and prints SYNTHETIC MODEL ONLY, with protected,
unprotected and unknown accesses under its explicit synthetic premises. These
are not kernel verdicts. DOT output needs no Graphviz installation; rendering
an SVG separately requires the optional `dot` executable.

`python -m checker.guards_demo`, `checker.state_transitions_demo` and
`checker.enforcement_demo` also run without external artifacts. Positive model
results are conditional controls. The `--source-example` variants of the
lockset/guard/state demos contain hand-reviewed annotations; they are not fresh
kernel extraction or independent real-IR proofs. C2's inspection command is:

```sh
python -m checker.context --source-version v7.1
```

That prints source-policy facts for 37 callbacks, not an analysis of a loaded
BPF program or a shared-state safety invariant.

## 3. Execute on the bundled real reference graph

```sh
python -m checker.execute --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml --catalog catalog/invariants/I2.yaml \
  --catalog catalog/invariants/I3.yaml --output .dist/repro-results/scoped-no-external.json
```

Expected exit **3**. On the pinned main/data above this invokes `I1.access_bridge`
once and produces one flat UNKNOWN finding for CPUperf. There are no program
context subjects and no historical-IR analysis without the external inputs.
I2/C5 has zero admitted real paths. The 6,667 routing rows are an inventory of
applicable/unsupported/unresolved scopes, **not proof coverage**.

This is actual execution over published extracted data, with unresolved proof
conditions. It is different from M1 preflight (`python -m checker.m1 --callgraph
extractor/out/v7.1.callgraph.json`), which exits 3 with three root coverage
entries, six UNKNOWN items in `static_findings.findings`, and
`analysis_performed: false`.

For the downstream findings contract, extract the exact envelope, not the full
execution report. Retain the full report alongside it for scoped evidence:

```sh
python -c "import json,pathlib; from checker.runner import validate; r=json.loads(pathlib.Path('.dist/repro-results/scoped-no-external.json').read_text(encoding='utf-8')); e=r['scoped_findings']; validate('findings',e); pathlib.Path('.dist/repro-results/findings.json').open('x',encoding='utf-8').write(json.dumps(e,indent=2)+'\n')"
```

Do not promote a program-specific STATIC prediction into the flat I1 family
classification or treat the full execution report as that envelope.

Default `python -m checker check` is the C1 framework entry point, not this
dispatcher. C1 accepts one complete catalog file; it rejects a directory and
does not merge repeated catalog options. `checker.execute` explicitly accepts
repeated `--catalog` files. Create output directories first. Scoped output files
are exclusive: choose a new filename on every run; an existing file yields exit 2.
C1's ordinary `-o` writer can overwrite, so do not use it as a prediction freezer.

The reference graph is already in Git. To verify the extractor refuses a build
when IR is absent:

```sh
python scxa extract --no-build -o .dist/repro-results/new-graph.json
```

Expected exit **2**, naming missing `build_policy.ll`. This is a missing-input
boundary, not evidence that extraction ran. `--kernel` without `--no-build` may
start an IR build; omit it for this reproduction. Building/re-extracting IR and
VM validation have additional Linux/toolchain/source prerequisites in Epic B/D's
READMEs and were not executed in the clean-clone audit.

## 4. Authenticated context analysis — external capture required

Use **Linux x86-64** for the complete reference path, with `gh` authenticated
for read access to this repository's Actions artifacts and actual `bpftool` on
PATH. Native Windows Python cannot execute the Linux bpftool binary; do the
whole context step in Linux/WSL rather than relying on a personal Windows bridge.
No LLVM IR or CPUperf lock/CFG evidence is required for this context facet.

Install `gh` through the OS package manager (Ubuntu 24.04:
`sudo apt-get install -y gh tar`), then authenticate with your own
account (`gh auth login` if necessary). Do not put tokens in files or commands:

```sh
gh auth status
gh api user --jq '.login'
mkdir -p .dist/tools .dist/evidence .dist/repro-results
gh release download v7.8.1 -R libbpf/bpftool \
  -p bpftool-v7.8.1-amd64.tar.gz -D .dist/tools
python -c "import hashlib,pathlib; p=pathlib.Path('.dist/tools/bpftool-v7.8.1-amd64.tar.gz'); assert hashlib.sha256(p.read_bytes()).hexdigest() == '112026bbdf48d0d00ccfc4926e59878d47943f97c197f959f110abe29c898ddc'"
tar -xzf .dist/tools/bpftool-v7.8.1-amd64.tar.gz -C .dist/tools
chmod +x .dist/tools/bpftool
export PATH="$PWD/.dist/tools:$PATH"
bpftool version
```

This is the [official pinned release](https://github.com/libbpf/bpftool/releases/tag/v7.8.1).
Extracted executable SHA-256 is
`583d729e0a900353aba0491cae8a54046263ef4228588e20c2234d53e1e7514e`.
Record decoder and dependency versions. The original recorded reader used
pyelftools 0.32 (also the CI minimum); use `python -m pip install pyelftools==0.32`
for that reference profile. Linux installation commands and external experiments
were not rerun in the Windows clean-clone audit.

### Retained authenticated control, not a fresh replay experiment

Run **47705550842**, artifact **16011662453**, producer repository commit
`74febc6f16afe3eed5072a7d00212013eafd1779`:
[Actions artifact](https://github.com/scx-analyser/scx-analyzer/actions/runs/47705550842/artifacts/16011662453).
On December 10 the API reports it available, expiring March 6, 2027. Availability
is not a permanent archival guarantee; authentication still requires live metadata.

Selected retained-input SHA-256 values (the original ZIP and manifest bind the
complete inventory; production admission checks every file's hash and size):

| Member | SHA-256 |
|---|---|
| manifest.json | e544cc3aa0fa2cb2514f2b1c5effce539b603416f0d3521371c0752a17c4ed0b |
| kernel.btf | 138d64a45d251facd8b6dddd90016fb0e770ea436098f954271edfd155356938 |
| config | a8e6103fb47e12704ec6d108e271ff4c24b7f282557009985f29ecaecbedd2f7 |
| bzImage | d352a9bb2441479f41dbde6a830f7070e947d2acb40c83222cc50e552d6366c2 |
| notes | 9ce82426da7aed56c0c6355839d3d67fc715822c79585d5853cc8c40b4580283 |
| loader | 4a58c233b55e245a7e5cd1c8d640bc1ea56757b40efe2a893bf557eb603b102e |
| libbpf.a | f85433bb833d37e937bc04e014e3bb215a5007eeba35b89a171d5b11fd60c9cd |
| objects/I1_move_to_local_in_enqueue.bpf.o | c6bcdf58e623415a46990528f248aaa6210c7c0480cc5f9a6d047f594e95cdc9 |
| objects/I1_move_to_local_in_dispatch.bpf.o | 33a089d833718f808d81279c29c456a0af82322c6c7722c88235c344bbb68151 |

Download binary data without a shell text-redirection encoding conversion:

```sh
python - <<'PY'
from pathlib import Path
import hashlib, io, subprocess, zipfile
from checker.context_build import inspect_archive
raw = subprocess.check_output(['gh','api','--hostname','github.com','repos/scx-analyser/scx-analyzer/actions/artifacts/16011662453/zip'])
expected = '28737109cdd42f62ad860024dbe2ff4999ee64c9594ddab9f8a0b1f11350f264'
if hashlib.sha256(raw).hexdigest() != expected:
    raise ValueError('retained capture ZIP changed')
bundle = inspect_archive(raw)  # validates bytes; does NOT authenticate producer
directory = Path('.dist/evidence/capture-47705550842')
directory.mkdir()             # fresh directory; never overwrite a prior capture
(directory/'objects').mkdir()
(directory/'kernel-build.zip').write_bytes(raw)
(directory/'manifest.json').write_bytes(zipfile.ZipFile(io.BytesIO(raw)).read('manifest.json'))
for name in ('I1_move_to_local_in_enqueue.bpf.o','I1_move_to_local_in_dispatch.bpf.o'):
    (directory/'objects'/name).write_bytes(bundle.read('objects/'+name))
print('Validated untrusted files saved; production admission is the NEXT step.')
PY
```

The production interface independently verifies repository/workflow/run/artifact
association, trusted-main ancestry, pin/configuration, API archive digest,
manifest and all payload hashes. A local ZIP or consistent hashes alone cannot
replace it. Install tools in the same environment as Python/gh. On Windows main
064's API decoder has a known locale edge fixed by pending #95; if running there,
`$env:PYTHONUTF8='1'` is required in addition to a real compatible decoder.

```sh
python -m checker.execute --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml \
  --context-ci-run 47705550842 --context-ci-artifact 16011662453 \
  --context-program .dist/evidence/capture-47705550842/objects/I1_move_to_local_in_enqueue.bpf.o t_enqueue \
  --context-program .dist/evidence/capture-47705550842/objects/I1_move_to_local_in_dispatch.bpf.o t_dispatch \
  --output .dist/repro-results/context-control-new.json
```

Expected dispatcher exit **3**, because unassessed scopes remain. Read
`context_scopes`, `context_predictions` and `context_build_provenance`, separately
from flat UNKNOWN findings. This entry point resolves each actual target before
selecting a catalog root; do not hardcode a BTF ID or choose a root from a C
compatibility-wrapper name. It also invokes the available CPUperf bridge; no
CPUperf proof is manufactured. Standalone `checker.context_subject` instead
requires an already independently selected `--root` and can exit 0 for a definite
authenticated scoped prediction, including DENIED. That is not a verifier outcome.

For this old control the recorded predictions were enqueue DENIED/STATIC and
dispatch ALLOWED/STATIC. Compare only AFTER independently computing/freezing.
Future captures need fresh association and target resolution; do not copy these
answers. Current CLI success/error conventions are summarized below.

### Freeze before validation

Preserve the original ZIP, raw manifest, objects and report in a new directory;
record file hashes before requesting any fresh replay. For example, after a
successful authenticated command above (not merely offline `inspect_archive`):

```sh
python - <<'PY'
from pathlib import Path
import hashlib, importlib.metadata, json, shutil, subprocess, sys
from checker.runner import load_data
from checker.execute import merge_catalogs
from checker.enforcement import graph_digest
report = Path('.dist/repro-results/context-control-new.json')
raw_report = report.read_bytes()
result = json.loads(raw_report)
provenance = result.get('context_build_provenance')
if provenance is None:
    raise ValueError('no authenticated build association to freeze')
capture = Path('.dist/evidence/capture-47705550842')
digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
if (provenance['run_id'],provenance['artifact_id']) != (47705550842,16011662453):
    raise ValueError('capture identity differs from report')
if digest(capture/'kernel-build.zip') != provenance['archive_sha256']:
    raise ValueError('capture archive differs from admitted report')
if graph_digest(load_data(Path('extractor/out/v7.1.callgraph.json'))) != result['graph_sha256']:
    raise ValueError('graph changed after analysis')
if graph_digest(merge_catalogs([load_data(Path('catalog/invariants/I1.yaml'))])) != result['catalog_sha256']:
    raise ValueError('catalog changed after analysis')
objects = {'t_enqueue':'I1_move_to_local_in_enqueue.bpf.o','t_dispatch':'I1_move_to_local_in_dispatch.bpf.o'}
for scope in result['context_scopes']:
    if digest(capture/'objects'/objects[scope['program']]) != scope['object_sha256']:
        raise ValueError('object changed after analysis')
freeze = Path('.dist/repro-results/frozen-control-new')
freeze.mkdir()  # fail if it already exists
inputs = [*capture.rglob('*'),
          Path('catalog/invariants/I1.yaml'),Path('extractor/out/v7.1.callgraph.json')]
receipt = {'repository_commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
           'repository_status':subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],text=True),
           'python':sys.version,
           'dependencies':{n:importlib.metadata.version(n) for n in ('jsonschema','PyYAML','pyelftools')},
           'bpftool_sha256':digest(Path(shutil.which('bpftool'))),
           'run_id':47705550842,'artifact_id':16011662453,
           'report_sha256':hashlib.sha256(raw_report).hexdigest(),
           'sha256':{p.as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs if p.is_file()}}
(freeze/'execution.json').write_bytes(raw_report)
(freeze/'INPUTS.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n',encoding='utf-8')
print('Frozen report SHA-256:', receipt['report_sha256'])
print('Receipt SHA-256:', digest(freeze/'INPUTS.json'))
print('Inspect unresolved subjects before any comparison; this receipt cannot mint build trust.')
PY
```

This old capture has the pre-#92 loader and lacks captured source files needed
for replay. **Do not replay it with substituted files.** After #92 and a new
trusted-main capture, replace the run/artifact/archive identities as a consistent
pair, authenticate, resolve, freeze NEW reports/hashes, then hand the exact capture
identity to Epic D for same-build replay. No expected outcomes/logs are prediction
inputs. Booted BTF/notes, translated targets, intended rejection reason and positive
attachment belong to the later experiment. Those observations remain pending.

The first frozen prediction files do not themselves embed an analyzer Git commit;
keep them unchanged and retain their contemporaneous #84 audit attribution. The
separately versioned published-main reproduction records supply explicit code
identities. Future receipts should record commit, working-tree state, tools and
dependencies as above. A baseline commit alone does not describe local edits.
Keep the exact input/archive bytes; if the code/input tree is dirty, archive
its changes rather than claiming that the baseline commit alone reproduces it.

## 5. Historical guard analysis — separate original-IR handoff

No kernel build or installed LLVM is needed to parse the supplied text IR. The
required reference bundle is `ir-reproduction-bundle.zip`, **2,865,025 bytes**,
SHA-256 `cd35a2fc2d7f08b08f9594a726105a292eb38a549bb89ae37c888d17e86d7e30`.
**There is currently no recorded public download URL for it.** Obtain those exact
bytes from Epic B/Haytam or the project artifact custodian; a missing durable
handoff is a real submission-reproducibility blocker, not something a CLI flag
can repair. Save it as `.dist/evidence/idle-reference.zip`:

```sh
python -c "import hashlib,pathlib; p=pathlib.Path('.dist/evidence/idle-reference.zip'); assert hashlib.sha256(p.read_bytes()).hexdigest() == 'cd35a2fc2d7f08b08f9594a726105a292eb38a549bb89ae37c888d17e86d7e30'"
python -m zipfile -e .dist/evidence/idle-reference.zip .dist/evidence/idle-reference
python -m checker.idle_ir \
  --build-dir .dist/evidence/idle-reference/build \
  --source-dir .dist/evidence/idle-reference/source \
  --catalog catalog/invariants/I3.yaml \
  --callgraph extractor/out/v7.1.callgraph.json --c6 \
  --output .dist/repro-results/idle-historical-new.json
```

The bundle's `catalog/` and `graph/` directories are versioned pending snapshots;
**do not copy them over the checkout's published inputs**. The command deliberately
uses this checkout's graph/catalog. The four source files needed by the producer
are ext.c, ext_idle.c, include/linux/jump_label.h and arch/x86/include/asm/jump_label.h
at the pinned commit. Preserve raw file bytes and line endings.

| Reference input under build/ | SHA-256 |
|---|---|
| kernel/sched/build_policy.ll | b459386730dcc4fe370dc577b8ba0bd607d8a810ff66b32a745f26450ac6ba6f |
| kernel/sched/core.ll | 414f274a03fadabca98d47a3516934c2abfdd7a7922c9ae720adce92d6bd06ab |
| .config | eff72ca65cb9d386713c2a4fc5a3b16e764c1f2fcf96593cec17269f126ceae4 |
| ir-manifest.txt | 6c793049da2ea0cebbdf3c6dabe1b76b7795027036aeccbf31cec2b7d18975f7 |

Profile: clang 18.1.3, x86-64, NR_CPUS=64, SMT/NUMA/JUMP_LABEL enabled. This is
not the D3 capture configuration (`a8e6103f...`). Hashes identify bytes, not an
authenticated source-to-binary rebuild. Different IR/configurations fail closed.

Expected exit **3**. Exact scope: `I3.idle.cpu_arg / test_and_clear`, root
`scx_bpf_test_and_clear_cpu_idle`, atomic in `scx_idle_test_and_clear_cpu` at
ext_idle.c:109. Both historical checks are established; persistent mutable truth
and aggregate C6 remain UNKNOWN. Main's unsplit catalog retains foreign-scope
uncertainty. #94 splits that scope; it does not automatically justify RUNTIME.

The result recomputes CFG/SSA evidence, not just textual event ordering. B8's
graph does not contain a complete CFG or argument bindings. Re-extracting the
archived IR also requires correct original source-path mapping; the prior full-IR
extractor reproduction used an audit-only relocation helper not shipped as a
public CLI. `--kernel` alone has not established an arbitrary-path archive recipe.
That Epic B handoff is separate from the bounded historical checker above.

## 6. Combined execution, exits and scientific limits

Combine section 3's command with the `--idle-build`/`--idle-source` flags and
both context-program/run/artifact arguments only when all their independent
inputs are present. Use a new `--output` filename. The builds need the same source
pin, but do not pretend the IR and D3 capture are one build or configuration.

| Entry point / valid use | Expected exit | Meaning |
|---|---:|---|
| C1 check | 0 | Framework completed, possibly zero plugins; no safety claim |
| Synthetic/hand-annotated model demos | 0 | Model exercise, not a kernel result |
| C2 table / DOT rendering | 0 | Source/graph inspection, not program verification |
| Scoped execute, CPUperf bridge, M1, historical analysis | 3 | Valid result with unresolved/unsupported scope |
| Standalone authenticated context subject | 0 or 3 | Definite scoped permission or UNKNOWN; not observed acceptance |
| Missing IR with --no-build; ordinary invalid input/collision | 2 | No successful extraction/analysis for that input |

Known main-only edges fixed by pending #95: schema-invalid inputs to some scoped
CLIs can still traceback, and Windows Actions JSON can need UTF-8 mode. Do not
weaken authentication to bypass either. The reconstructed unsplit fixture in
#95 must be described as a **synthetic applicability control**, not an exact
historical pre-#94 catalog; it inherits the revised predicates/routes. This
terminology correction is acknowledged without changing the approved code head.

The current published-main clean-clone run without external inputs observed one
CPUperf analysis and one UNKNOWN finding. A prior complete-input run of pending
#95 code against main-064 data retained four semantic subjects/eight invocation
records/two context predictions/three flat UNKNOWN findings/zero real C5 paths.
That compatibility result is **not** relabeled as a run of pure published main.
Final graph/catalog integration, fresh same-build replay and A7/D7 evaluation
remain pending. No precision/recall, whole-family HOLDS or kernel-wide proof is
established by passing a schema, model test or these smoke commands.
