# Epic D - validation

Owner: Person D · Contract: test VM + harness outcome format

```
validation/
  vm/                 D1  virtme-ng / QEMU setup for the pinned kernel (sched_ext, BTF, lockdep)
  harness/            D2  build + load a scheduler, classify the outcome
  tests/
    pass/             one program per invariant that respects it
    fail/             one program per invariant that violates it
    behaviour/        expect=ok programs that check a predicted kernel behaviour themselves
  results/            D6  findings + test outcomes + comparison
```

**Outcome classes** (each test declares the expected one and the invariant id it targets):
`verifier_reject` · `runtime_error` (scx_error / scheduler ejected - record the exit reason) · `lockdep` · `warn` · `ok`.

**Behaviour tests** (`tests/behaviour/`) turn a prediction from reading the kernel into an observation. The
program does the call, counts what happened, and about 2 s into the load calls `scx_bpf_error("not observed: ...")`
or `scx_bpf_error("unexpected: ...")` unless the prediction held, so `ok` means it held. A header field
`offline_cpu=N` makes the harness take CPU N offline in the guest before loading.

## Test VM (D1)

One command builds the pinned kernel (`KERNEL_COMMIT`) with sched_ext, BTF and lockdep, boots it in
[virtme-ng](https://github.com/arighi/virtme-ng) and runs the upstream sched_ext selftests:

```sh
validation/vm/run-selftests.sh            # all selftests
validation/vm/run-selftests.sh -t minimal # runner args pass through
```

It uses the kernel tree in `$KERNEL_SRC` (default `~/linux`, the same tree as `catalog/scripts/inventory.py`),
shallow-fetching the pinned commit if the directory does not exist, and refuses to run if the tree is at another
commit. Upstream tests listed as `known_flaky` in the script still run but do not fail it. The guest shares the host root filesystem read-only, so binaries built on the host run inside it.
Config: virtme-ng's minimal config + `tools/testing/selftests/sched_ext/config` + [`vm/config`](vm/config).

**Host:** Linux (x86_64 or arm64), ideally with `/dev/kvm`. Ubuntu 24.04 packages:

```sh
sudo apt install build-essential flex bison bc cpio libelf-dev libssl-dev zlib1g-dev libzstd-dev \
  clang llvm lld qemu-system-x86 busybox-static   # qemu-system-arm on arm64
pip install virtme-ng
```

Plus **pahole >= 1.27** (Ubuntu 24.04 ships 1.25): without its `bpf_kfunc` decl tags, kfuncs with implicit
arguments get the wrong BTF prototype and most selftests fail with `func_proto ... incompatible with vmlinux`.
Build it from source as the CI workflow does (tag v1.30). The script refuses to run with an older pahole.

**macOS:** run the script inside a Linux VM (UTM, Lima, OrbStack). Apple M1/M2 have no nested virtualization,
so the inner VM falls back to TCG emulation: slow but works. Allow ~15 GB of disk for the kernel build.

CI ([`validation-vm.yml`](../.github/workflows/validation-vm.yml)) runs the same script, then the harness, on every
change under `validation/`.

The CI runner is temporary, so after the harness [`vm/capture.py`](vm/capture.py) keeps the exact build the tests
ran on, uploaded as the `kernel-build` artifact (kept 90 days). It holds:
- the kernel image, the raw `.BTF` and `.notes` (build id) sections of `vmlinux`, `.config` and `System.map`;
- the compiled test objects and their test sources, the loader and the `libbpf.a` it links;
- `manifest.json`: the kernel and repository commits, run id, toolchain versions (cc, clang, pahole, libbpf,
  virtme-ng) and the sha256 and size of every file.

Tools can analyse the objects against the BTF offline, and the objects can be replayed on the same image without
recompiling. Locally: `python3 validation/vm/capture.py [OUT]` after the harness (default OUT
`validation/kernel-build/`).

## Harness (D2)

A test is a single `.bpf.c` file; no user-space code. It declares what it targets and what the kernel should do:

```c
/* scxa: invariant=I1 expect=runtime_error kfunc=scx_bpf_cpuperf_set rule=I1.rq_scx.rq_lock reason="Invalid target CPU" */
```

`invariant` and `expect` are required. `kfunc` is the kfunc under test and `rule` the catalog rule id, so results
join with findings on `(kfunc, invariant)`. `reason` must be a substring of the classified reason, so a rejection or
error for an unrelated cause does not count as a match. `rule` names the check that fires, even when it runs later in
the core rather than on the kfunc's own call path (e.g. a `scx_bpf_dsq_insert` target checked in `finish_dispatch()`).
The catalog leaves such kfuncs out of the rule's `applies_to`, so only the `(kfunc, invariant)` join applies to those tests. `offline_cpu=N`
(optional) takes CPU N offline in the guest before the scheduler loads; the test is a harness error if that fails.

Run after `run-selftests.sh` has built the kernel and selftests:

```sh
python3 validation/harness/harness.py                          # every tests/{pass,fail}/*.bpf.c
python3 validation/harness/harness.py validation/tests/fail/I3_insert_bogus_dsq.bpf.c
```

For each test it compiles with the selftests' own `BPF_CFLAGS`, boots a **fresh VM** (lockdep and `WARN_ON_ONCE`
report only once per boot) and runs [`harness/loader.c`](harness/loader.c) inside it. The loader fills in the
`__SCX_*` enum constants, loads the object and attaches every struct_ops map; the harness then runs a fork-heavy load
for `$SECS` seconds (default 5) and reads dmesg. Each VM run is killed after `$TIMEOUT` seconds (default
120 + `$SECS`). Classification, first match wins:

| Outcome | Evidence |
|---|---|
| `verifier_reject` | object failed to load with a verifier log; reason = the verifier's error line |
| `lockdep` | lockdep / RCU / might_sleep splat (`WARNING: possible ...`, `BUG: sleeping function ...`) |
| `runtime_error` | `sched_ext: BPF scheduler "x" disabled (runtime error / scx_bpf_error / runnable task stall)`, reason = the scx_error message; attach failed; or the scheduler was no longer enabled at the end of the load (e.g. `scx_bpf_exit()`) |
| `warn` | any other `WARNING:` / `BUG:` (includes failed `lockdep_assert_held()`, which is a plain WARN) |
| `ok` | `/sys/kernel/sched_ext/state` still `enabled` after the load, clean dmesg |

These map onto the `enforcement` values of `contracts/findings.schema.json`: `verifier_reject` -> `verifier` or
`kfunc_set` (a kfunc outside the callback's allowed set is also rejected at load), `runtime_error` -> `scx_error`, `lockdep` -> `lockdep`, `warn` -> `warn`. When a test cannot be judged, the outcome is
`build_error` (clang failed), `timeout` (no result in time: hang or deadlock) or `harness_error` (load failed without
a verifier log, e.g. a BTF mismatch; lockdep already off from a boot-time splat; VM failure). A test never expects these.

Output: one `PASS/FAIL` line per test, exit 1 on any mismatch, `results/outcomes.jsonl` (one record per test,
written as each finishes, always the same keys: `test, invariant, kfunc, rule, expect, outcome, reason, loader_rc,
scx_state, booted, dump, kfuncs_called, replay, pass`) and the full guest log in `results/logs/`. `booted` holds the
sha256 of the running kernel's BTF and build id (`/sys/kernel/btf/vmlinux`, `/sys/kernel/notes`).

While attached, the loader dumps what the kernel actually runs, into the log:
- `SCXA_XLATED <prog> <n> <hex>`: the translated instructions;
- `SCXA_KFUNC <prog> <insn> <function> btf_id=<id>`: for each kfunc call, the function the kernel resolved it to
  (on x86 the verifier turns the call's `imm` into an offset from `__bpf_call_base`; named through
  `/proc/kallsyms`) and that function's id in vmlinux BTF.

- `SCXA_XLATED_ERR <prog> <why>`: a loaded program whose instructions could not be read.

The function is `unresolved` when the kernel hides the target, and `ambiguous` (btf_id -1) when kallsyms has more
aliases at it than the loader keeps (8), when not exactly one alias is a FUNC in BTF, or when BTF holds that FUNC name
twice. Consumers must keep -1 as unresolved. [`harness/test_loader.c`](harness/test_loader.c) tests these cases on a
mock kallsyms file and a BTF built in the test; CI builds it against the selftests' libbpf. `dump` says how far the dump can be trusted: `complete` (every kfunc call in
every dumped program has exactly one resolution line, at an index that is a kfunc call), `none` (no dump: the load
or attach failed, or the loader predates the dump), or `incomplete: ...` / `invalid: ...`. `kfuncs_called`
(`prog:function#btf_id`) is filled only when `complete`, so a missing dump never reads as "calls nothing". An empty
list means "calls no kfunc" only when `dump` is `complete`. With `dump: none` nothing was observed, and it must not be
scored as a negative: on a verifier reject the program was never loaded, and on a failed attach it may have loaded,
but no attached-program dump was observed.

Replay: `harness.py --replay DIR [TEST ...]` runs the objects, loader and test sources of a `kernel-build` capture
(see Test VM) on its own kernel image, with nothing rebuilt:
- the capture must be complete (image, BTF, notes, config with sched_ext and BTF, loader, libbpf, every object with
  exactly one test source), at the pinned kernel, with a well-formed repository commit and run id, safe paths, and
  every file matching its manifest. This is integrity, not proof of who produced it;
- expectations come from the captured test sources, so editing a test in the checkout does not relabel a replay;
- each guest first compares the booted kernel's BTF and build id with the captured `kernel.btf` / `notes`, and stops
  with `harness_error` before loading anything if they differ or cannot be read;
- `replay` records the captured run and commit, the object and source sha256, and the replaying harness's commit
  and run (`null` for a normal run). In CI: run the workflow manually with `replay_run_id` set to the run
whose `kernel-build` artifact to replay; it skips the kernel build. A capture carries its own loader and sources: captures
made before this (no test sources) are refused, and the first replayable one is the next capture.
Unit tests for the classifier: `python3 -m unittest discover -s validation/harness`.

Test naming: `tests/{pass,fail}/<invariant>_<short_name>.bpf.c`, e.g. `fail/I3_local_on_invalid_cpu.bpf.c`.
Tests in `pass/` expect `ok`. The upstream `tools/testing/selftests/sched_ext` suite is a good template.

## Results and scoring (D6, D7)

[`scoring/results.py`](scoring/results.py) compares three sources per `(kfunc, invariant)`: the checker's findings,
the A7 ground truth (`catalog/ground_truth.csv`, `family` rows) and the harness outcomes. It writes
`docs/report/04-results.md`:

```sh
python3 validation/scoring/results.py --source-dir SRC --build-dir IR   # score the inputs kept in scoring/inputs/
python3 validation/scoring/results.py --run --source-dir SRC --build-dir IR   # run checker.execute first
```

`IR` is the release [`ir-v7.1-8cd9520`](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520)
unpacked (`.config`, `ir-manifest.txt`, `kernel/sched/build_policy.ll`, `kernel/sched/core.ll`). `SRC` holds these
files of Linux v7.1 `8cd9520d`, each checked by hash: `kernel/sched/{ext.c,ext_idle.c,ext_internal.h,sched.h}`,
`kernel/bpf/{verifier.c,btf.c}`, `include/linux/{btf.h,cpumask.h,jump_label.h}` and
`arch/x86/include/asm/{bitops.h,jump_label.h}`. Family results are admitted only when `checker.family` recomputes
them from these; if one file is missing or differs, the whole report is rejected. The scorer then stops instead of
writing a report without them; a scoped-only `--findings` still scores without `SRC`/`IR`.

Inputs, in [`scoring/inputs/`](scoring/inputs/) so the report can be regenerated:
- `family-execution-b684a3b.json`, the default: C's `checker.execute` report on main `b684a3b` with the pinned IR
  and sources (#115, sha256 `957b1407...68b21`; see [`README-family-b684a3b.md`](scoring/inputs/README-family-b684a3b.md)).
  Rerunning `checker.execute` as described there gives the same bytes.
- `scoped-findings-f196750d.json`: the scoped-only handoff from main `f196750d`, handed off on #80 (sha256
  `7252ec1b...62471`), kept unchanged.
- `scoped-findings.json`: the earlier handoff, from main `d1e4e5f` (sha256 `75790dc3...aacd8`), kept unchanged.
- `outcomes.jsonl`: the harness outcomes of the same main run 48583129528 (artifact `harness-results`).

`--findings` takes a findings envelope or a whole `checker.execute` report; either is validated before scoring. The
report's input line carries the sha256 of the findings and ground truth it used, and the report's scope accounting.

A scoped finding covers one access, rule or context, not the whole family: a positive class for one access does not
discharge the family's other accesses, entry constraints or obligations, and a report's own claims
(`family_verdicts_claimed`, `accounting`) cannot show that no scope was left out. Only family results that
`checker.family.verify_family_results` (#108, #109) recomputes and matches count as family results. Every other
finding is a scoped diagnostic, whatever the input claims: it is shown per pair ("scoped only") and counted on its
own line, but is left out of coverage, verdicts, mechanisms, class and the fail-test columns.

Several findings for one pair merge: verdict `violated` > `unknown` > `holds` > `not_applicable`, mechanisms
unioned, class as in the ground truth's family rows (`static+runtime` if both appear, `unknown` if any is `unknown`).
Verdicts and enforcement are scored separately, because the Epic C checkers classify enforcement but report
`verdict: unknown`.

- **Coverage**: ground-truth `holds` pairs for which the tool gives a class other than `unknown`. The ground truth's
  `unknown` and `not_applicable` pairs are left out (there is nothing to compare against).
- **Verdict agreement** over pairs where neither the tool nor the ground truth says `unknown`, and a truth x tool
  confusion matrix over all pairs. A ground-truth `unknown` is an open question, not a negative label: pairs the tool
  decides there are listed apart ("tool decided, ground truth open"), as input for A, not as C7 mismatches.
- **Mechanism precision / recall** and **class agreement** over the covered pairs. `warn` and `lockdep` do not count
  as enforcement (catalog "Enforcement semantics"), so they are dropped from both sides; a separate line counts
  covered pairs where the tool lists them. `none` and `unknown` are not mechanisms.
- **Tests**: a fail test's outcome maps to mechanisms as above (`runtime_error` -> `scx_error`, ...; `warn` also
  matches `lockdep`, since a failed `lockdep_assert_held()` is a plain WARN). The report says whether the ground truth
  and the tool list that mechanism for the test's `(kfunc, invariant)`.
- **Mismatches for C7**: pairs where the tool's verdict, or its class or mechanisms on a covered pair, differ from the
  ground truth; findings for pairs the ground truth does not have; and fail tests whose mechanism the tool does not
  report.

The ground truth (`catalog/ground_truth.csv`) comes from A7 (#72).

Unit tests: `python3 -m unittest discover -s validation/scoring`.
