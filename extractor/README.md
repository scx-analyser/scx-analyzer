# Epic B - call-graph extraction

Owner: Person B · Contract: `contracts/callgraph.schema.json`

Input: pinned kernel source (`KERNEL_VERSION`) + kfunc roots (`catalog/kfuncs.csv`).
Output: `callgraph.json` validating against the schema - nodes with field `reads`/`writes`, ordered `events`, `callees`.

Planned components:

| Path | Task | |
|---|---|---|
| `build_kernel_ir.sh` | B2 | clang (`LLVM=1`) build emitting IR for `kernel/sched/build_policy.o` (includes `ext.c`, `ext_idle.c`) and `core.o`, with debug info |
| `pass/` or `src/` | B3-B7 | IR analysis (LLVM pass in C++ or IR parser) |
| CLI | B8 | `scxa extract --kernel <dir> --roots catalog/kfuncs.csv --depth N -o callgraph.json`, `scxa dot <kfunc>` |

## Building the analysis IR (B2)

```sh
extractor/build_kernel_ir.sh                       # kernel tree: $KERNEL_SRC, else ~/linux (fetched if missing)
extractor/build_kernel_ir.sh --kernel-src /path/to/linux --build-dir /tmp/kir -j 8
```

Requirements: `clang`, `ld.lld`, `llvm-ar` (LLVM 18 tested), `make`, `flex`, `bison`, `bc`, `libelf-dev`,
`libssl-dev` (Ubuntu: `apt-get install clang lld llvm flex bison bc libelf-dev libssl-dev`).

The build never reads the kernel repository's working tree. The script exports the pinned commit
(`KERNEL_COMMIT`, else v7.1 = `8cd9520d35a6c38db6567e97dd93b1f11f185dc6`) from the repository's object store with
`git archive` into `extractor/build/src/` (fetching the commit first if the repository lacks it), and builds that
snapshot. Local edits, files hidden from `git status` by `--assume-unchanged` / `--skip-worktree`, edited build
helpers (`scripts/kconfig/merge_config.sh`, Kconfig, `scripts/Makefile.build`) and the checked-out HEAD therefore
cannot change what is built; if the commit cannot be exported the script stops before running `make` and keeps the
previous manifest. It then runs `defconfig` + `tools/testing/selftests/sched_ext/config` +
`extractor/kernel.config`, `make prepare` and the two Kbuild `.ll` targets. It does not build a full kernel (about
35 s on 4 cores, including the export).

Output in `extractor/build/` (git-ignored):

| File | Content |
|---|---|
| `kernel/sched/build_policy.ll` | `ext.c` and `ext_idle.c` (both `#include`d by `build_policy.c`), with DWARF debug info |
| `kernel/sched/core.ll` | `core.c` |
| `src/` | the snapshot of the pinned commit that was built (debug info points here) |
| `.config` | the exact configuration |
| `ir-manifest.txt` | kernel tag and commit, how the source was obtained, clang version, config SHA-256, IR SHA-256s; written only when the build completes and every value was obtained (a failed `clang --version` or `sha256sum`, or a missing `.ll`, stops the script and keeps the previous manifest) |

The IR is built at the kernel's normal `-O2`, so small static helpers (for example `mark_direct_dispatch`) are
inlined. Their call sites survive as `inlinedAt` debug locations, which the extractor uses to rebuild the calls.
`extractor/kernel.config` has the same sched_ext/BTF/lockdep fragment as Epic D's `validation/vm/config`,
plus `CONFIG_SCHED_CORE`. The base configs differ (`defconfig` here, virtme-ng's minimal config in D), so options
outside the fragment, such as the preemption model, can differ between the analysed kernel and the test VM.
`--allow-kernel-mismatch` is for exploratory runs: it builds the repository's working tree as it is (HEAD plus
any local changes). Those bytes are not verified, so the manifest says `kernel_mismatch: true` and
`kernel_source: working tree (clean|modified; not verified)` instead of a `kernel_tag`, even when HEAD is the pinned
commit; a failing `git status` stops the script. A failed `make` can still have changed files in the build directory while the previous manifest stays: compare
their SHA-256s with the manifest (or rebuild) before trusting them. `extractor/tests/test_build_script.py` checks these cases with stub
tools (no clang needed).

Notes:
- Inlined helpers: use debug-info `inlinedAt` or build analysis IR with `-fno-inline`.
- Indirect calls (`SCX_CALL_OP*`, `sched_class` methods) must appear as `kind: indirect`, never dropped.
- Until real output exists, consumers use `contracts/fixtures/callgraph.example.json` - keep it representative.
