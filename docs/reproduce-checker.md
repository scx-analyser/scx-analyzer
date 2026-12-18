# Reproducing the checker: clean clone, models and real inputs

Sections 1–4 preserve the audited published-main snapshot **064a16e8b1714a1b065084c09715b55741e67e66**
(December 10, 2026). Kernel policy is Linux v7.1, full commit
**8cd9520d35a6c38db6567e97dd93b1f11f185dc6**. Later inputs require new identities
and output files; do not relabel the snapshots below. Section 7 records the newer
published baseline and frozen experiment; section 5 now uses the verified release.

## 0. Current canonical artifact-backed family evaluation (December 13–14)

Sections 1–8 below preserve earlier snapshots and frozen predictions. The current integrated analyzer revision is main `b684a3b57af30d6a5dc6865848c16e2f55f003fe` (with the versioned execution committed in #115 and promoted to canonical `docs/report/04-results.md` in #116). It uses Linux v7.1 commit `8cd9520d35a6c38db6567e97dd93b1f11f185dc6`, the published graph and catalogs, the [original IR release](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520), and an independently obtained source snapshot at that exact kernel commit. No kernel rebuild or VM replay is needed for this recorded family evaluation. The source directory must contain all 11 hash-checked pinned files (`kernel/sched/{ext.c,ext_idle.c,ext_internal.h,sched.h}`, `kernel/bpf/{verifier.c,btf.c}`, `include/linux/{btf.h,cpumask.h,jump_label.h}`, and `arch/x86/include/asm/{bitops.h,jump_label.h}`); if any file is missing or differs, family admission rejects the report.

The six `checker/family.py` policy-file SHA-256 values are `kernel/sched/ext.c` `a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0`, `ext_idle.c` `6da814d949fc9bb01665503ffed3338a3c2ea5178cea29969543182e801a27a7`, `ext_internal.h` `4e77613b6c407dc27970319163903491ba6c6ff881ce65b06520ec029940116c`, `kernel/bpf/verifier.c` `53b597e0e9b774a62ba95c8e3568f481cd828b2053a9e631f157b1317c753f28`, `kernel/bpf/btf.c` `27876833eea58761f27bdc45214c09ac8379b4d018e22e0de052955055359581`, and `include/linux/btf.h` `bd2c38189112ea32b2a8a806605ff1fb85b74296b0951c8de199c771249c33ac`. The additional five headers (`kernel/sched/sched.h`, `include/linux/cpumask.h`, `include/linux/jump_label.h`, `arch/x86/include/asm/bitops.h`, `arch/x86/include/asm/jump_label.h`) are verified by `checker/idle_ir.py` and `checker/cpuperf_ir.py`. These are identities, not proof of an independently authenticated build. The build requires `build_policy.ll` SHA-256 `b459386730dcc4fe370dc577b8ba0bd607d8a810ff66b32a745f26450ac6ba6f`, `core.ll` `414f274a03fadabca98d47a3516934c2abfdd7a7922c9ae720adce92d6bd06ab`, `.config` `eff72ca65cb9d386713c2a4fc5a3b16e764c1f2fcf96593cec17269f126ceae4`, and `ir-manifest.txt` `6c793049da2ea0cebbdf3c6dabe1b76b7795027036aeccbf31cec2b7d18975f7`.

**Obtaining the pinned inputs.** From the repository root, in a POSIX shell (Git Bash on Windows) with the environment active, this downloads the IR release and the 11 source files and checks every file against the hashes the checker enforces. Nothing is overwritten; delete `.dist/evidence/v71-*` to start again.

```sh
mkdir -p .dist/evidence
python - <<'PY'
import hashlib, io, tarfile, urllib.request
from pathlib import Path
from checker.context import SOURCE_COMMIT
from checker.family import POLICY_SOURCES
from checker.idle_ir import SOURCES as IDLE_SOURCES
from checker.cpuperf_ir import SOURCES as CPUPERF_SOURCES

release = ('https://github.com/scx-analyser/scx-analyzer/releases/download/'
           'ir-v7.1-8cd9520/scxa-v7.1-ir-artifacts.tar.gz')
raw = urllib.request.urlopen(release, timeout=120).read()
if hashlib.sha256(raw).hexdigest() != '831db4a9ba94320c0aaad3463ce36bed5089239d21e930b42d325c99fced2b11':
    raise ValueError('IR release hash mismatch')
build = Path('.dist/evidence/v71-ir')
build.mkdir()
with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
    tar.extractall(build, filter='data')

pinned = {**POLICY_SOURCES, **IDLE_SOURCES, **CPUPERF_SOURCES}
source = Path('.dist/evidence/v71-source')
source.mkdir()
for name, expected in sorted(pinned.items()):
    url = f'https://raw.githubusercontent.com/torvalds/linux/{SOURCE_COMMIT}/{name}'
    data = urllib.request.urlopen(url, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('pinned source identity mismatch: ' + name)
    (source / name).parent.mkdir(parents=True, exist_ok=True)
    (source / name).write_bytes(data)
print(f'IR release and {len(pinned)} pinned source files verified.')
PY
export PINNED_V71_IR_BUILD="$PWD/.dist/evidence/v71-ir"
export PINNED_V71_SOURCE="$PWD/.dist/evidence/v71-source"
```

Use a Python 3.12+ environment installed from `checker/requirements.txt`. Set `PINNED_V71_SOURCE` to the source root and `PINNED_V71_IR_BUILD` to the original release's build root. To verify and re-score the committed canonical execution (`validation/scoring/inputs/family-execution-b684a3b.json`, Git-blob SHA-256 `957b14078d4c9c10099b54545fffa9e4c20b9caef17be57620b4a1290f868b21`) into a fresh output matching canonical `docs/report/04-results.md` (Git-blob SHA-256 `f3585ea97ad8548475514199865acca05999baa59b3109a60e44eaa2354aca74`):

```sh
python validation/scoring/results.py \
  --source-dir "$PINNED_V71_SOURCE" --build-dir "$PINNED_V71_IR_BUILD" \
  -o .dist/final-reproduction/04-results.md
```

To regenerate both the execution JSON and the scored report from scratch (explicitly invoking C8's conditional atomic producer as well as the C7/C9/C10 analyses, unlike `results.py --run`), run the **two-step** command below. The output names are new; the historical `d1e4e5f` and `f196750d` scoped-only handoffs remain untouched.

```sh
mkdir -p .dist/final-reproduction
python -m checker.execute \
  --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml \
  --catalog catalog/invariants/I2.yaml \
  --catalog catalog/invariants/I3.yaml \
  --source-dir "$PINNED_V71_SOURCE" \
  --idle-source "$PINNED_V71_SOURCE" --idle-build "$PINNED_V71_IR_BUILD" \
  --i2-source "$PINNED_V71_SOURCE" --i2-build "$PINNED_V71_IR_BUILD" \
  --output .dist/final-reproduction/execution.json
# Exit 3 is expected: unresolved subjects are retained.
python validation/scoring/results.py \
  --findings .dist/final-reproduction/execution.json \
  --source-dir "$PINNED_V71_SOURCE" --build-dir "$PINNED_V71_IR_BUILD" \
  -o .dist/final-reproduction/04-results.md
```

The scorer deterministically recomputes and checks C7 family results against the pinned artifacts. Omitting `--source-dir`/`--build-dir` fails family admission closed and (as of #116) exits non-zero rather than silently overwriting the canonical report with 0/80; a serialized completeness flag cannot replace the artifacts. This context-free run deliberately omits the archived authenticated BPF objects and does not alter the two frozen permission predictions. The published graph's canonical SHA-256 is `b30156338411ece16b0a087817a71f434fc313c6ec86cf6e5674292b01f7ce63`; the combined catalog's is `31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba`. On the current input identities, C7 classifies 27/80 HOLDS families (I1 24/57, I2 0/8, I3 3/15; 56/56 precision and recall, 27/27 class agreement, 4/23 fail-test mechanisms) while all invariant safety verdicts remain UNKNOWN. The 6,667 routing rows are accounting, not proof coverage. Full concrete context subjects require the separate authenticated capture and Linux `bpftool` procedure in section 4.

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

The reference graph is already in Git. Regenerating it from the released IR is
described in [`extractor/README.md`](../extractor/README.md#regenerating-the-reference-graph-from-the-released-ir)
(Linux, pinned tree at the IR's recorded source root). To verify the extractor refuses a build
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
064's API decoder has a known locale edge later fixed by merged #95; if running that old snapshot,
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
attachment belong to the later experiment, now verified separately in section 7.

The first frozen prediction files do not themselves embed an analyzer Git commit;
keep them unchanged and retain their contemporaneous #84 audit attribution. The
separately versioned published-main reproduction records supply explicit code
identities. Future receipts should record commit, working-tree state, tools and
dependencies as above. A baseline commit alone does not describe local edits.
Keep the exact input/archive bytes; if the code/input tree is dirty, archive
its changes rather than claiming that the baseline commit alone reproduces it.

## 5. Historical guard analysis — separate original-IR handoff

No kernel build or installed LLVM is needed to parse the supplied text IR.
The original four files are now available in the verified
[IR prerelease](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520).
Use GitHub CLI installed as in section 4. The release archive is
`scxa-v7.1-ir-artifacts.tar.gz`, **2,736,316 bytes**, SHA-256
`831db4a9ba94320c0aaad3463ce36bed5089239d21e930b42d325c99fced2b11`.
It contains only the two IR files, `.config` and `ir-manifest.txt`; obtain the four
pinned source files separately. No catalog, graph or kernel source tree is bundled.

```sh
python -c "from pathlib import Path; Path('.dist/evidence').mkdir(parents=True, exist_ok=True); Path('.dist/repro-results').mkdir(parents=True, exist_ok=True)"
gh release download ir-v7.1-8cd9520 -R scx-analyser/scx-analyzer \
  -p scxa-v7.1-ir-artifacts.tar.gz -D .dist/evidence
python -c "import hashlib,pathlib; p=pathlib.Path('.dist/evidence/scxa-v7.1-ir-artifacts.tar.gz'); assert hashlib.sha256(p.read_bytes()).hexdigest() == '831db4a9ba94320c0aaad3463ce36bed5089239d21e930b42d325c99fced2b11'; pathlib.Path('.dist/evidence/idle-build-release').mkdir()"
python -m tarfile -e .dist/evidence/scxa-v7.1-ir-artifacts.tar.gz .dist/evidence/idle-build-release
```

Fetch exact public source bytes and verify against the bounded producer's source
identities; no kernel checkout/build or original machine paths are required:

```sh
python - <<'PY'
from pathlib import Path
import hashlib, urllib.request
from checker.context import SOURCE_COMMIT
from checker.idle_ir import SOURCES
source = Path('.dist/evidence/idle-source-release')
source.mkdir()  # never overwrite a previous handoff
for name, expected in sorted(SOURCES.items()):
    url = f'https://raw.githubusercontent.com/torvalds/linux/{SOURCE_COMMIT}/{name}'
    raw = urllib.request.urlopen(url, timeout=60).read()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('pinned source identity mismatch: ' + name)
    target = source / name
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as out:
        out.write(raw)
print('Pinned source bytes verified; no build or producer authentication claimed.')
PY
python -m checker.idle_ir \
  --build-dir .dist/evidence/idle-build-release \
  --source-dir .dist/evidence/idle-source-release \
  --catalog catalog/invariants/I3.yaml \
  --callgraph extractor/out/v7.1.callgraph.json --c6 \
  --output .dist/repro-results/idle-historical-release-new.json
```

The release manifest is byte-identical to the published Git blob; Windows Git
checkout line-ending conversion is not a raw-byte identity check. Its four file
hashes were independently verified against the original received artifacts.
This archive is **not** the earlier 2,865,025-byte local
`ir-reproduction-bundle.zip` (SHA-256 `cd35a2fc2d7f08b08f9594a726105a292eb38a549bb89ae37c888d17e86d7e30`),
which also contained then-pending catalog/graph snapshots. Do not apply that old
archive hash to the release, or copy its snapshots over published checkout inputs.
Preserve source license notices. Release hashes identify bytes, not authenticated
source-to-IR build provenance. This recipe is for the bounded historical checker. To
regenerate the entire call graph from the same release (Linux, pinned tree
placed at the IR's recorded source root), follow
[`extractor/README.md`](../extractor/README.md#regenerating-the-reference-graph-from-the-released-ir).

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
and aggregate C6 remain UNKNOWN. The section 1–4 baseline's unsplit catalog retains foreign-scope uncertainty.
Current main includes #94's exact-root split and excludes that foreign scope;
it does not automatically justify RUNTIME.

The result recomputes CFG/SSA evidence, not just textual event ordering. B8's
graph does not contain a complete CFG or argument bindings. Re-extracting the
archived IR requires the pinned tree at the IR's recorded source root;
`--kernel` alone does not map the recorded paths. The documented, verified procedure is in
[`extractor/README.md`](../extractor/README.md#regenerating-the-reference-graph-from-the-released-ir)
and is separate from the bounded historical checker above.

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

In the section 1–4 pre-#95 snapshot, known edges later fixed by merged #95: schema-invalid inputs to some scoped
CLIs can still traceback, and Windows Actions JSON can need UTF-8 mode. Do not
weaken authentication to bypass either. The reconstructed unsplit fixture in
#95 must be described as a **synthetic applicability control**, not an exact
historical pre-#94 catalog; it inherits the revised predicates/routes. This
terminology correction is acknowledged without changing the approved code head.

The recorded main-064 clean-clone run without external inputs observed one
CPUperf analysis and one UNKNOWN finding. A prior complete-input run of then-pending
#95 code against main-064 data retained four semantic subjects/eight invocation
records/two context predictions/three flat UNKNOWN findings/zero real C5 paths.
That compatibility result is **not** relabeled as a run of pure published main.
Graph #97 and the final split catalog are merged. Published-input execution and
prospective same-build replay are now recorded; final published-main A7/D7
evaluation is reproduced from merged inputs in #101 (sections 7–8). No precision/recall, whole-family HOLDS or kernel-wide proof is
established by passing a schema, model test or these smoke commands.

## 7. Published baseline, frozen predictions and prospective replay (December 10–12)

The earlier published baseline `d1e4e5f9a0dd1d56d916fe34d5306ddf85b9d1bd` includes merged #94
and the regular merges of
#95 (`3ab2ff0d7bdd746af92573df4dec79b92aef363f`) and
#96 (`1aa8b78386af2a7739ff56717b90bb57cd13cf27`), after #92 and graph #97
(`228db23dde481d5e2e6bb44e7959f7577b9c41fa`). Post-merge CI passed 9/9.
The graph has 840 events / 202 guards, canonical SHA-256
`5b7d43a8d0563b981bf51ca37963dc6e10aa9522d1d2e10112914ba3994be4f9`.
#94 is published: final catalog canonical identity is
`31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba`.
Do not relabel earlier 825/187 graph snapshots or pending-catalog records.

The fresh authenticated capture is run **48583129528**, artifact **16425801557**,
producer `a0425324a0c9cb55b5d9337aae47ae902ac182f8`, archive **31,405,402 bytes**,
SHA-256 `4c9ec3ab939a90c9ef4d4af785da78ce92f4fe5934d0d3251a4f5218419f0237`.
It includes the replay-capable loader and captured sources; it does not replace
or repair the older capture. Production admission checked all 95 payloads,
main/workflow/run/artifact association and the pinned libbpf 1.8 profile.

At clean analyzer revision `228db23dde481d5e2e6bb44e7959f7577b9c41fa`, independent
ELF/BTF/member resolution selected scx_bpf_dsq_move_to_local for each program
(this build: BTF109854). Frozen predictions, before outcome inspection:

| Program | Permission / enforcement | Original frozen prediction SHA-256 |
|---|---|---|
| t_enqueue | DENIED / STATIC | 9225f8c24f93755b4d989b2cb188852e9d7fb26fc3590d959326b1c1dc04fe3f |
| t_dispatch | ALLOWED / STATIC | 69d7620ea91dd3b096534d6a0f005f80fe90d4f68b2ccf787fd86e088ada52d2 |

Freeze index SHA-256:
`6ad60a1ecb35fbf9ff73b260e5711dd65b5331cb183d1b32e2a3aaa0265af652`.
Handoff receipt SHA-256:
`ad3f036147d3b391d92b728b392f4dae1f9a3fb86194d82c34ce7b9c7082893a`.
The original frozen files remain unchanged; current-main reruns have different
analyzer/trusted-main provenance and need new output names and receipts. Do not
use identical prediction hashes as a requirement for a later independently bound run.

To exercise this newer capture, repeat section 4's acquisition, admission and
freeze procedure with run **48583129528**, artifact **16425801557** and its archive
hash above, using a fresh directory (e.g. `.dist/evidence/capture-48583129528`).
Update every run/artifact/directory binding together; never merely replace a hash
in an old receipt. The existing `checker.execute --context-ci-run ...
--context-ci-artifact ... --context-program ...` interface performs production
admission. Do not supply outcomes, verifier logs, expected results or trust flags.

**Retrospective observation, inspected after freezing:** capture-time artifact
16425183450 records enqueue verifier rejection for “calling kernel function
scx_bpf_dsq_move_to_local is not allowed”, and successful dispatch attachment with
a complete translated dump selecting the same target. Object/loader and booted
BTF/notes identities match. The translated dispatch CALL at instruction 7 also
matches captured System.map-relative semantics. Both rows have `replay: null`.
These observations were generated before the freeze and are not prospective
replay success. A rejected program's missing dump proves no target absence.

**Verified prospective replay:** run **48971003505**, harness revision
`d1e4e5f9a0dd1d56d916fe34d5306ddf85b9d1bd`, reuses capture run48583129528 /
artifact16425801557 without recompilation. Replay harness-results artifact
**16615682200** is **50,060 bytes**, SHA-256
`62883c63756f4251104d9d752b776899c2410d8b8268c6a3023ce8157f1ce663`.
Independent verification checked GitHub producer/run/artifact association,
skipped rebuild steps, all payload identities, captured source Git bindings,
guest BTF/notes and raw selected verifier/attachment/translated-call evidence.

Both frozen permission predictions are prospectively consistent: enqueue is
rejected specifically for scx_bpf_dsq_move_to_local; dispatch attaches and its
translated CALL at instruction7 resolves independently to BTF109854. This is
**2/2 selected same-build consistency**, not generalization accuracy or prediction
of whole-program acceptance. All 14 frozen payload hashes remain unchanged; the
December 10 public freeze precedes the December 12 replay.

All **44 replay outcome labels**, booted identities, dump statuses and kfunc sets
agree with the original capture. There are 40 complete dumps, four absent after
verifier rejection, and 216 independently resolved translated kfunc calls.
Seven reason strings vary (CPU/task/flags, plus FIFO/PRIQ first-error branch);
both originals are preserved. These are not byte-identical outcomes, 44 analyzer
predictions or whole-family results. Missing rejected-program dumps do not prove
that no call existed.

[Verification and exact provenance](https://github.com/scx-analyser/scx-analyzer/pull/92#issuecomment-7651438762)
are public. A checksum-verified durable evidence package is prepared locally;
its publication location remains **pending authorization**, not an invented
download URL. It separates published-main execution, original immutable freeze,
retrospective outcomes and prospective comparison. Reading those records is
offline inspection, not a new production admission or rerun. Do not substitute
the new replay outcomes into the original scoring snapshot.

Historical scoped-only evaluation (December 12): #72 merged at 98835bc, #80 at 2281d2e and #99 at
f196750d. At that snapshot, `scoped-findings-f196750d.json` was scored into
`04-results.md` in #101: four scoped diagnostic pairs, 0/80 family classification
coverage, 44/44 tests matching their expectation, 23/23 fail tests whose mechanism
the ground truth lists, and 0/23 whose mechanism the tool reports. Precision,
recall and decided agreement remained undefined, with zero real C5 paths admitted.
That historical handoff is preserved unchanged; see section 0 (#115/#116) for the
current canonical 27/80 evaluation in `04-results.md`.

### Final published-input execution

The existing programmatic dispatcher was executed at exact clean main d1e4e5f
with final catalogs/graph, release IR and authenticated capture. The input pair
exactly matches the previously tested pending combination; accounting and invocation
order match too. It produced four semantic subjects, eight invocation records and
three schema-valid flat UNKNOWN findings. Routing totals 6,667 (5,986 outside-rule,
502 applicability unresolved, 177 unsupported, one analyzed historical, one analyzed
unresolved); context accounting separately has two analyzed_scoped. These are not
proof-coverage or accuracy counts. C5 still has zero admitted real paths.

The final report SHA-256 is
`0d0f08e7bf6c8568e3c92038b6d4fa0639a04b397e5b6c69c893e451043f0615`;
the exact findings envelope SHA-256 is
`75790dc389c87f40702dcfe81639b4b00b9de9230a1ada08ffaf46cd829aacd8`.
Both context predictions agree with their immutable frozen records. The idle proof
retains both historical predicates and no foreign select_cpu_prev obligation;
persistent truth and aggregate enforcement remain UNKNOWN. CPUperf is unresolved.

Equivalent public CLI recipe after acquiring section 5's IR/source and section 7's
capture objects (use fresh output paths and authenticate live artifact association):

```sh
git checkout --detach d1e4e5f9a0dd1d56d916fe34d5306ddf85b9d1bd
python -m checker.execute --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml --catalog catalog/invariants/I2.yaml \
  --catalog catalog/invariants/I3.yaml \
  --idle-build .dist/evidence/idle-build-release \
  --idle-source .dist/evidence/idle-source-release \
  --context-ci-run 48583129528 --context-ci-artifact 16425801557 \
  --context-program .dist/evidence/capture-48583129528/objects/I1_move_to_local_in_enqueue.bpf.o t_enqueue \
  --context-program .dist/evidence/capture-48583129528/objects/I1_move_to_local_in_dispatch.bpf.o t_dispatch \
  --output .dist/repro-results/final-scoped-new.json
```

This recipe calls the same public dispatcher; it was not run a second time merely
to duplicate the recorded programmatic execution. Expected CLI exit is 3 for the
remaining unresolved scopes, not a kernel-safety success code. A later rerun can
have different trusted-main provenance/report hashes and must not overwrite the
original freezes. Do not ingest A7 or runtime outcomes as analyzer prediction input.

Regenerated A7 #72 at fdaf5885 was independently reviewed: 318 rows = 177 family,
131 rule, 10 gap; 186 distinct cited reference strings; manual family verdicts
80 holds, 10 unknown, 87 not_applicable. These are **oracle statistics**, not C tool
coverage or accuracy. The generator's Git-blob CSV SHA-256 is
`01361aa4d0ec670461cc16f5e005ba211d78498c8aa67b09efe93443bb176940`.
The oracle and scorer are merged; #101 reproduces the report with the versioned f196750d handoff.
Prospective same-build replay is verified separately above; preserve the original
capture-time observations and frozen prediction identities.

## 8. Preliminary D7 reproduction, distinct from full analyzer execution

For the reviewed preliminary snapshot, use D7 #80 commit
`343bcfc7ebf341f0821588b96a9aab29a0eb5228` and A7 #72 commit
`fdaf5885efda75cbcd4f84e6636a1e03444fcd7e`. Both were pending PRs when reviewed;
do not assume these files exist at main d1e4e5f. In a separate clean review copy,
fetch the exact A7 CSV into a separate directory without merging it into main:

```sh
git fetch origin pull/80/head:refs/remotes/origin/reproduce-d7
git worktree add --detach .dist/reproduce-d7 343bcfc7ebf341f0821588b96a9aab29a0eb5228
```

Obtain the A7 CSV from its exact public Git commit using bytes, preserving its
SHA-256, then run the scorer without re-running analyzers or a kernel:

```sh
python - <<'PY'
from pathlib import Path
import hashlib, urllib.request
out = Path('.dist/d7-reproduction')
out.mkdir()  # fresh output directory
url = 'https://raw.githubusercontent.com/scx-analyser/scx-analyzer/fdaf5885efda75cbcd4f84e6636a1e03444fcd7e/catalog/ground_truth.csv'
raw = urllib.request.urlopen(url, timeout=60).read()
assert hashlib.sha256(raw).hexdigest() == '01361aa4d0ec670461cc16f5e005ba211d78498c8aa67b09efe93443bb176940'
(out/'ground_truth.csv').write_bytes(raw)
PY
python .dist/reproduce-d7/validation/scoring/results.py \
  --ground-truth .dist/d7-reproduction/ground_truth.csv \
  --out .dist/d7-reproduction/preliminary-results.md
```

Expected: 44/44 harness expectations, 23/23 oracle failure-mechanism matches,
0/80 family classification coverage; precision/recall and decided agreement
are **undefined**, rendered `0/0 (-)`, not zero accuracy. These checks were
independently reproduced against the exact snapshots with fourteen passing scorer
tests. The committed findings Git blob matches handoff SHA-256
`75790dc389c87f40702dcfe81639b4b00b9de9230a1ada08ffaf46cd829aacd8`;
outcomes match main run 48583129528 / harness artifact 16425183450, Git-blob
SHA-256 `2d8780320693f8322dfc3af949221d225286d825325bd6ca9bc08857487e037e`.
Checkout newline conversion can change file-byte digests without changing parsed
rows; use Git blobs/original artifacts for committed-byte identity checks.

Do not add `--run` to reproduce the saved artifact-backed handoff. `--run` creates
a new artifact-free checker.execute result: one bridge invocation/one UNKNOWN,
no context inputs, no historical IR proof, no real C5 path. It is a separately
verified smoke check, not an equivalent analysis despite the same 0/80 coverage.

The corrected #80 head always keeps current findings as scoped diagnostics,
regardless of family_verdicts_claimed or scope-accounting contents. No reviewed
whole-family producer exists. The original promotion probe and eight independent
accounting controls now preserve zero family coverage while retaining scoped
classes. Keep program STATIC predictions and historical witnesses separate from
the flat UNKNOWN envelope.

These 44 **scoring-input** observations predate prediction freezing and retain
replay:null. Section 7 records the different prospective replay artifact; it is
not silently substituted into the scoring input. The recipe above preserves the historical baseline; #72 and #80 have since
merged. Use #101 and the versioned f196750d findings for final recorded scoring.
Evidence archive publication remains a separate authorization gate.


## Historical CPUperf scoped-only snapshot (December 12)

Implementation main: `f196750d4818c0cf262b4390478ce1c30c0f411a` (#99 regular merge). This section preserves the December 12 scoped-only CPUperf snapshot prior to C7 family classification (#108/#109/#115/#116). Exact artifact-backed execution at `f196750d` produced five semantic subjects, ten invocation records, four flat UNKNOWN findings, two historical scopes, 6,667 routing rows and 501 applicability-unresolved rows. C5 admitted zero real paths. Routing is accounting, not proof coverage.

CPUperf validates the historical `ops_cpu_valid(sch, cpu, NULL)` requirement at ext.c:9436 for both physical stores corresponding to ext.c:9458. The computed CFG has 36 blocks/57 edges; acquired-path store instruction 142 has 40 structural prefixes and caller-held instruction 198 has five. Both range and possible-mask success branches are necessary, failure successors cannot reach either store, and the checked immutable CPU SSA value derives both rq field addresses. No static-key value or scx_error termination is assumed. Persistent truth, locking, hidden accesses, interference and aggregate enforcement remain UNKNOWN.

The additional pinned sources are kernel/sched/sched.h, arch/x86/include/asm/bitops.h and include/linux/cpumask.h. Their exact SHA-256 identities are enforced by checker.cpuperf_ir.SOURCES; the union with idle_ir.SOURCES comprises seven files. Use the existing --idle-build/--idle-source execution options with the original release and this source union; see checker/README-cpuperf-ir.md. Exit 3 remains expected.

Graph canonical SHA-256: 5b7d43a8d0563b981bf51ca37963dc6e10aa9522d1d2e10112914ba3994be4f9. Combined catalog: 31dcbd99d5aa3851f2850489ca09ccfd9ffebaade0909fab95c68803082fdfba. Execution: 4afd393ff4dc059d72ddd0e44349a18f9a6bf56f749a7d95c00be5a0a9050b85. New findings: 7252ec1bf71b3a72c9c11baa2fbce78558357bfb745862139ec94da16b962471.

[Exact versioned handoff and full provenance](https://github.com/scx-analyser/scx-analyzer/pull/80#issuecomment-7653108996). The old 75790dc3 findings and frozen predictions are preserved. Context permissions/targets and idle evidence are unchanged; reauthentication advances only the trusted-main ancestry anchor. No prospective replay was repeated.

In that December 12 scoped-only snapshot, the scorer and oracle reproduced 0/80 family classification coverage, four scoped diagnostic pairs, 44/44 recorded harness expectation matches, 23/23 fail tests whose mechanism the ground truth lists and 0/23 flat tool mechanisms, with undefined precision/agreement denominators. That four-diagnostic snapshot was scored into `04-results.md` from `scoped-findings-f196750d.json` in #101; both historical scoped-only handoffs (`75790dc3` and `7252ec1b`) remain preserved, while #115/#116 supersede `04-results.md` with the canonical 27/80 artifact-backed family evaluation (section 0).


### Reproduce the historical December 12 scoped-only scoring report (#101)

To reproduce the preserved December 12 scoped-only `0/80` baseline (rather than
the current canonical `27/80` `docs/report/04-results.md` in section 0), pass
`--findings validation/scoring/inputs/scoped-findings-f196750d.json` explicitly:

```sh
python validation/scoring/results.py --findings validation/scoring/inputs/scoped-findings-f196750d.json --ground-truth catalog/ground_truth.csv --outcomes validation/scoring/inputs/outcomes.jsonl --out .dist/reproduced-04-results-f196750d.md
```

Exit 0 means scoring completed. Canonical Linux rendering from committed input
bytes matches the historical #101 report byte-for-byte. Native Windows checkout newline conversion
and rendered path separators can change bytes without changing metrics. Use Git-blob
input bytes and POSIX rendering for checksum reproduction. The exact findings
SHA-256 is `7252ec1bf71b3a72c9c11baa2fbce78558357bfb745862139ec94da16b962471`.
For the current canonical `27/80` report (#115/#116), run section 0's commands
with `--source-dir` and `--build-dir`; `results.py --run` without those pinned
artifacts is refused (#116).
