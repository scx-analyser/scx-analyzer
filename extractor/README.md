# Epic B - call-graph extraction

Owner: Person B · Contract: `contracts/callgraph.schema.json`

Input: pinned kernel source (`KERNEL_VERSION`) + kfunc roots (`catalog/kfuncs.csv`).
Output: `callgraph.json` validating against the schema - nodes with field `reads`/`writes`, ordered `events`, `callees`.

Planned components:

| Path | Task | |
|---|---|---|
| `build_kernel_ir.sh` | B2 | clang (`LLVM=1`) build emitting IR for `kernel/sched/build_policy.o` (includes `ext.c`, `ext_idle.c`) and `core.o`, with debug info |
| `pass/` or `src/` | B3-B7 | IR analysis (LLVM pass in C++ or IR parser) |
| CLI | B8 | `scxa extract --kernel <dir> --depth N -o callgraph.json`, `scxa dot <kfunc>` |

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
commit; a failing `git status` stops the script. A kernel whose Kconfig has no `EXT_SUB_SCHED` (before v7.1) builds
in this mode with a warning; the pinned build always requires it. A failed `make` can still have changed files in the build directory while the previous manifest stays: compare
their SHA-256s with the manifest (or rebuild) before trusting them. `extractor/tests/test_build_script.py` checks these cases with stub
tools (no clang needed).

## Command line (B8)

```sh
./scxa extract --kernel ~/linux --depth 12 -o extractor/out/v7.1.callgraph.json
cp extractor/build/ir-manifest.txt extractor/out/v7.1.ir-manifest.txt
./scxa extract --roots scx_bpf_kick_cpu,scx_bpf_dsq_insert            # some roots, to stdout
./scxa dot scx_bpf_dsq_move_to_local --depth 4 -o g.dot && dot -Tsvg g.dot -o g.svg
./scxa dot scx_bpf_kick_cpu --callgraph extractor/out/v7.1.callgraph.json --no-details
```

`scxa extract` reads the IR in `--build-dir` (default `extractor/build/`) and, if it is missing and `--kernel` is
given, builds it first with `build_kernel_ir.sh` (`--no-build` to refuse). The kernel source tree (for guard text
and kernel-relative file names) is taken from the IR's debug info, or from `--kernel`. It must contain
`kernel/sched/ext.c` or, from v7.3 on, `kernel/sched/ext/ext.c`; without it the command stops rather than write
a graph of boundary nodes. `python3 -m extractor` is the same command. `scxa dot [kfunc]` renders the nodes reachable from `kfunc` (whole graph without it) within `--depth`
calls: kfuncs bold, boundary nodes dashed yellow, external nodes grey, indirect edges dashed to their ops/method
slot, call-site lines on the edges, and per node a summary of its events, lock tokens and written fields. A node
whose callees were cut by `--depth` has a double border and a `... N callee(s) beyond --depth` line. Without
`--callgraph` it extracts from `extractor/build/`, or, when there is no IR (no clang), reads the reference graph
below and says so on stderr.
`scxa check` (Epic C) is unchanged.

`extractor/out/v7.1.callgraph.json` is the reference extraction for the pinned kernel (all 59 kfuncs, default
limits), checked by the contracts CI. Regenerate it with the first two commands above after extractor changes.
Inlining at -O2 decides which helpers are nodes, so the graph depends on the toolchain and config: `generator`
names the clang version and the `.config` hash, and `extractor/out/v7.1.ir-manifest.txt` is the manifest of the
build it came from (kernel commit, clang, config and IR SHA-256s). A regenerated graph is comparable when these
match.

### Regenerating the reference graph from the released IR

The IR used for `out/v7.1.callgraph.json` is published as release
[`ir-v7.1-8cd9520`](https://github.com/scx-analyser/scx-analyzer/releases/tag/ir-v7.1-8cd9520).
Its manifest is identical to `out/v7.1.ir-manifest.txt`. Two details matter:

- **Depth.** The reference graph uses `--depth 12`. The default depth produces a smaller graph.
- **Source path.** The IR's DWARF metadata records the kernel source root of the original
  build, an absolute POSIX directory that ends in `/src`. The extractor infers the kernel root
  from the `DIFile` record of `kernel/sched/build_policy.c`. It makes file names
  kernel-relative only when that recorded directory exists and contains the pinned tree.
  Otherwise every sched_ext function becomes a body-less boundary node (121 nodes instead of
  199). The directory must be a real copy of the tree: the extractor resolves symlinks, so a
  symlink at that path does not work. `--kernel` does not help here, because the recorded
  paths still differ.

Procedure (Linux; verified on `ubuntu-latest` with Python 3.12 from a clean checkout). The
release archive and the IR files are not modified:

```sh
python -m pip install -r checker/requirements.txt
mkdir -p .dist/evidence/ir
gh release download ir-v7.1-8cd9520 -R scx-analyser/scx-analyzer \
  -p scxa-v7.1-ir-artifacts.tar.gz -D .dist/evidence
echo "831db4a9ba94320c0aaad3463ce36bed5089239d21e930b42d325c99fced2b11  .dist/evidence/scxa-v7.1-ir-artifacts.tar.gz" | sha256sum -c
tar -xzf .dist/evidence/scxa-v7.1-ir-artifacts.tar.gz -C .dist/evidence/ir

# 1. Read the recorded source root from the IR (the extractor's own rule; nothing hardcoded)
ROOT=$(python - <<'PY'
import posixpath, re
text = open('.dist/evidence/ir/kernel/sched/build_policy.ll').read()
m = re.search(r'!DIFile\(filename: "([^"]*/)kernel/sched/(?:build_policy|core)\.c", directory: "([^"]*)"', text)
print(posixpath.normpath(posixpath.join(m[2], m[1])))
PY
)
echo "$ROOT"     # for this release: /tmp/claude-0/-home-user/e6c1319c-.../scratchpad/irb2/src

# 2. Put the pinned kernel tree at exactly that path (a new directory, not a symlink)
test ! -e "$ROOT" && mkdir -p "$ROOT"
git -C "$ROOT" init -q
git -C "$ROOT" fetch -q --depth 1 https://github.com/torvalds/linux 8cd9520d35a6c38db6567e97dd93b1f11f185dc6
git -C "$ROOT" checkout -q FETCH_HEAD
echo "a2c72d918df33b9968b703294d98f2e8c9d350aa9cad2855505ea21482e060f0  $ROOT/kernel/sched/ext.c" | sha256sum -c

# 3. Regenerate and compare
python scxa extract --depth 12 --no-build --build-dir .dist/evidence/ir -o .dist/regen.json
cmp extractor/out/v7.1.callgraph.json .dist/regen.json && echo BYTE-IDENTICAL
```

Expected: `wrote 199 nodes for 59 roots`, 367 call edges, 840 events, and `BYTE-IDENTICAL`
(file SHA-256 `78654a87975790e9b73767467323f4dcb0d8946f8407f52af2d9001ebc0bfeb5`, canonical
JSON SHA-256 `b30156338411ece16b0a087817a71f434fc313c6ec86cf6e5674292b01f7ce63`). With
`SCXA_IR_BUILD="$PWD/.dist/evidence/ir"`, `python -m unittest discover -s extractor/tests -t .`
then runs the real-IR tests as well (129 tests, all passing in the verification run).

On a Windows checkout with `core.autocrlf=true`, the committed graph has CRLF line endings.
Compare the canonical JSON digest, or the bytes after line-ending normalization, instead of
using `cmp`. The procedure itself is Linux-only. On Windows, the recorded POSIX path has no
drive letter. On macOS, `/tmp` resolves to `/private/tmp`. Both break the path match.

## Extraction (B3)

`extractor/scxa_extract/` reads the textual IR directly (Python, no LLVM bindings):

- **Roots.** `catalog/kfuncs.csv` if present, else every kfunc registered in an `scx_kfunc_ids_*` BTF set, read
  from the `__BTF_ID__` entries the IR carries (59 for v7.1, the same as the A1 inventory). Every kfunc found in
  the BTF sets gets `kind: kfunc`, root or not.
- **Nodes** are kernel functions named by their DWARF name (optimizer suffixes such as `.constprop.0` are mapped
  back). `file`/`line` come from the `DISubprogram`, `end_line` from the closing brace in the source tree
  (omitted for macro-generated functions such as tracepoints).
- **Inlining.** At `-O2` most static helpers have no body of their own. Every instruction's `DILocation`
  `inlinedAt` chain says which function's code it is and where that function was inlined, so each inline
  expansion becomes a `direct` edge at the call-site line, and the inlined code is attributed to the helper.
  All copies of a function (several inline expansions, out-of-line bodies in both modules) merge into one node.
- **Kinds.** `kfunc`; `internal` (has code in the IR, out of line or inlined); `external` (only declared, e.g.
  `_raw_spin_lock`, `irq_work_queue`). Calls through function pointers are kept as `indirect` edges.
- **Depth** is the shortest call distance from any root.

### Depth limit, stop-list and boundary (B4)

| Option | Default | Effect |
|---|---|---|
| `--depth N` | 12 | nodes at depth N are recorded as `boundary` and not expanded |
| `--expand GLOB` | `kernel/sched/ext*.c`, `kernel/sched/ext*.h`, `kernel/sched/sched.h`, `include/linux/sched/ext.h` | functions defined elsewhere (e.g. `kernel/sched/core.c`, generic headers) are `boundary` nodes: file and line recorded, callees not followed. Repeat to add files, e.g. `--expand kernel/sched/core.c` |
| `--stop REGEX` | lockdep bookkeeping (`lock_acquire`, `lockdep_*` except asserts), RCU read-side bookkeeping, tracepoints (`__SCT__*`, `trace_*`), printk, sanitizers, `__might_sleep` | calls to these are left out entirely (no node, no edge): they do not touch the tracked scheduler state. `--no-default-stop` keeps them. A root whose name matches keeps its node but loses its incoming edges |

A `boundary` node (like an `external` one) has no `reads`, `writes` or `events`: consumers must read a call to it
as *effect unknown*, not *no effect*. For example, `move_remote_task_to_local_dsq` writes `task_struct.cpu` through
`set_task_cpu()` in `core.c`, which is a boundary unless `--expand kernel/sched/core.c` is given.

Roots are always expanded. With the defaults, v7.1 gives 267 nodes (59 kfuncs, 96 internal, 83 boundary,
29 external, maximum depth 5); `--expand kernel/sched/core.c` gives 291.

The kernel tree is inferred from the IR's debug info (pass `--kernel` if it moved); it is needed for `end_line`.
`kernel_version`/`kernel_commit` come from `ir-manifest.txt`: `unpinned` for a tree built with
`--allow-kernel-mismatch`, otherwise the built tag, and an error if the built commit differs from `KERNEL_COMMIT`
(stale IR from before the pin moved). `--ir` files are labelled from the manifest of the build directory they
are in; without one the graph says `unpinned` with no `kernel_commit`. If two different functions share a name, the `kernel/sched/ext*.c` one keeps
the plain name and the others are keyed `name@file:line`.

### Field reads and writes (B5)

`reads`/`writes` list the fields of the tracked structs (`task_struct`, `sched_ext_entity` as `task_struct.scx`,
`rq`, `scx_rq` as `rq.scx`, `scx_dispatch_q`, `scx_dsp_ctx`, `scx_idle_cpus`) that a function loads or stores:

- A pointer is resolved to *(root struct, byte offset)* from struct GEPs (offsets from the IR type layout), byte
  GEPs on a known base, pointer-typed debug values (arguments, locals) and loads of pointer fields
  (`p->scx.dsq`). `container_of()` is followed both as a byte offset outside the embedded struct and as clang's folded form (a GEP
  of `struct scx_rq` on a DSQ pointer), but only from a tracked struct: being the only tracked container of an
  untracked type (a `timer_list`, a `list_head`) does not make it the real one. Candidates that are the same memory
  (`rq.scx.local_dsq` and `scx_rq.local_dsq`) count once, named from the outermost. A debug value described as
  `%x - N` (`DW_OP_constu N, DW_OP_minus`, how `list_for_each_entry()` cursors and folded `container_of()`s are
  described) is typed at offset N; other non-empty expressions are not used. Pointer `phi`/`select`s resolve only when every input resolves to the same place
  (e.g. `idle_cpumask()`: the global mask or a node's). Globals resolve through their DWARF type, including loads
  and array indexing on pointer globals (`scx_idle_node_masks[node]`), and a tracked struct
  embedded in an untracked one is named on its own (`scx_sched_pcpu.dsp_ctx` -> `scx_dsp_ctx.*`). Debug types come
  from `llvm.dbg.value` calls (LLVM 18) or `#dbg_value` records (LLVM 19+).
- The field is read from DWARF: the members that contain the accessed bytes, down to generic containers
  (`list_head`, `rb_node`, `atomic*_t`, `raw_spinlock_t`, `cpumask`, ...), and into trailing flexible arrays
  (`scx_dsp_ctx.buf[]`). Bitfield storage and accesses spanning several members name no field.
- Loads are reads, stores (incl. `WRITE_ONCE`) are writes, and x86 memory-operand inline asm (`set_bit`,
  lock-prefixed RMW) is both. Only a `lock` prefix (or `xchg`) makes such an RMW atomic: `__set_bit()`,
  `__clear_bit()` and `__cpumask_clear_cpu()` are a plain `bts`/`btr` and give `write` events, whose op is taken
  from the instruction (`btr` -> `clear_bit`, `bts` -> `set_bit`, `btc` -> `change_bit`, `inc`, `dec`, `or`, `and`,
  `xadd` -> `add`, else `rmw`).
- Inlined generic library code (`include/`, `arch/`: `list_add`, `atomic_long_set`, `cpumask_set_cpu`, ...) is
  attributed to the calling function at the call-site line, so its stores are the caller's writes. This also
  removes those helpers as separate nodes (on v7.1: 199 nodes once the lock wrappers below are
  folded too, 45 distinct written fields).

Limits: accesses through pointers whose type cannot be recovered (e.g. a list neighbour loaded from `node.next`,
or a `phi` with any unresolved input, such as the `rb_add_cached()` descent loop) are not attributed, and functions that are only `external` have no sets.

### Ordered events (B6)

Each expanded node gets `events` in source order (line, column, IR position); this is the order of straight-line
code, not a control-flow graph. Encoding (see the descriptions in `contracts/callgraph.schema.json`):

| Event | Produced from | Fields |
|---|---|---|
| `lock` / `unlock` | calls to `_raw_spin_{lock,unlock}*`, `raw_spin_rq_{lock_nested,trylock,unlock}`, `_task_rq_lock` (pi_lock + rq), `task_rq_unlock`, `double_rq_{lock,unlock}`, `mutex_*`, `percpu_{down,up}_*` | `lock` token (`rq`, `dsq`, `pi_lock`, global name) from the struct that declares the lock member (`&pcpu->bypass_dsq.lock` is `dsq`), or `rq` inside an rq lock wrapper (`raw_spin_rq_unlock()` locks through `rq_lockp()`); `expr` = the argument in the source (`&dsq->lock`, `target_rq`), `op: trylock` |
| `assert_held` / `assert_not_held` | `lock_is_held_type()` under `lockdep_assert*()` (polarity from the compared constant; `lockdep_is_held()` elsewhere, e.g. in `rcu_dereference_protected()`, is not an assertion), `lockdep_assert_irqs_{disabled,enabled}()` | `lock`, `expr`; the WARN on the same line is folded into the assertion |
| `error` | `scx_exit()`/`scx_vexit()` with an `SCX_EXIT_ERROR*` kind, i.e. `scx_error()` | `msg` = the format string |
| `warn` | x86 `ud2` + `__bug_table` asm (`WARN_ON*`, `BUG*`), and calls to `__SCT__WARN_trap` (`WARN()`/`WARN_ONCE()` with a format, which have no `ud2` on x86-64); a tracepoint's own WARN is left out | `msg` = the WARN condition |
| `guard` | a conditional branch on a source line `if (cond)` whose branch ends in `return` (`action: return`, or `error` if it also calls `scx_error()`/`scx_exit()`/`BUG()` or an unconditional `WARN(1, ...)`; a `WARN_ON_ONCE(cond)` sanity check does not make it an error path), a `goto` to a later label followed only by straight-line cleanup up to the end of the function (`return`, or `error` if that code calls `scx_error`, e.g. `goto out;` before `out: local_irq_restore(flags); }`), any other `goto`/`break`/`continue` (`continue`, e.g. `goto retry;`), or a single assignment without `else` (`fallback`) | `cond` = the condition of this `if` alone (enclosing conditions are not repeated); `msg` = the `scx_error()` message on an `error` guard; also found on the caller line when the branch is in inlined callee code (`if (!ops_cpu_valid(...)) return;`) |
| `write` | stores to tracked fields; calls to the out-of-line `rb_erase()`/`rb_insert_color()` write the node and root they are given | `field`, `op` (`set`, `or` for `\|=`, `andnot` for `&= ~`, `inc`, `dec`, `rcu_assign`, `write_once`, `list_add`, `list_del`, `rb_insert`, `rb_erase`, `set_bit`/`clear_bit`/`change_bit`/`inc`/`dec`/`and`/`add`/`rmw` for a non-atomic asm RMW such as `__cpumask_clear_cpu()`, from its instruction), `expr` |
| `atomic` | accesses inside inlined `atomic*_*`, `*_bit`, `cpumask_*_cpu`, `*cmpxchg*`, `*xchg*`, `lock`-prefixed asm (an asm RMW without `lock` is a `write`) | `field`, `op` (`read`, `read_acquire`, `set`, `set_release`, `cmpxchg`, `set_bit`, ...), `expr` |
| `call` | one per callee (direct, inline expansion, indirect) | `target` |

Lock, lockdep-assertion and `scx_exit` calls are events, not callees; the inline wrappers around them in
`kernel/sched/sched.h` (`rq_lock*`, `lockdep_assert_rq_held`, `class_*lock*` guards, ...) are folded into their
caller like library code, together with the sched.h helpers they inline (`rq_pin_lock()`'s
`assert_balance_callbacks_empty()` WARN, `rq_unpin_lock()`'s `scx_rq_clock_invalidate()` write). `rq_clock*()` is
not a wrapper and stays a callee. The SCHED_CORE retry inside `raw_spin_rq_lock_nested()`/`raw_spin_rq_trylock()`
(unlock when `rq_lockp()` changed, then lock again) is one acquisition: its unlock is not an event. Copies of an event from several
inline expansions are merged. Stores the optimizer merged into a line-0 location are placed on the source lines
that assign the field, spelled with its path below the root struct (`->scx.flags`, not any `->flags`).

`expr` on `write`/`atomic` is the object written, read from the source line: the expression before
`->field`/`.field` (`p`, `dsq`, `this_rq()`, `sch->global_dsqs[node]`), else the pointer argument of the helper
call. It is the source spelling: a local alias (`this_scx->cpus_to_kick`) is not followed back to its owner.

Events inside a guard's branch (the lines of its body, as parsed from the source) are listed just before the
outermost guard whose branch contains them, with the conditions of those guards joined into their `cond`
(`unlock dsq` at 2544 comes before the `rq == task_rq` guard at 2541, with that `cond`). A nested guard moves with
its branch and keeps its own `cond`. Events on the `if` line itself (calls in the condition) stay where they are.

Every other `if` contributes too: a non-guard event gets, in `cond`, the conditions of all the branches it is in,
outermost first, `c` in a then-branch and `!(c)` in an else-branch (an `else if (d)` nests, so its body has
`!(c) && d`). The branches are parsed from the function's source (comments and strings blanked, `#if` lines
skipped) by line and column: a block runs from its `{` to its `}`, whose column holds scope cleanup such as a
`guard()` unlock, and a single statement to its `;`. Events without a column fall back to the lines of the
branch's code, never the `if` line. Without the source tree only guards' branches are marked, as before.

Canonical two-line LLVM `callbr` instructions retain the successor line and its `!dbg` attachment.
Inline asm with a fallthrough and one distinct indirect successor can anchor source-guard recovery;
multiway, non-asm and unsupported successor shapes do not. Source and inline debug frames still supply
the condition and action: `callbr` alone supplies no Boolean value or terminating behavior. When an
inlined call and caller guard have identical ordering coordinates, the call is listed first. This is a
textual tie-break, not independently established call-result dataflow, CFG dominance or path coverage.
The callbr regressions use synthetic IR; they are not a real-kernel extraction or safety proof.

Not modelled: `switch` cases, `?:`, loop bodies and short-circuit `&&`/`||` inside one statement (an event there
has only the conditions of its enclosing `if`s); `cond` is the source text at the branch, not a value tracked to
the event. Every `writes` entry has a `write`/`atomic` event and every callee a
`call` event; two calls to the same target on one line are two sites. On v7.1: 202 guards (15 of them on jump-label
`asm goto`s), 22 locks, 30 unlocks, 24 assertions, 44 errors, 36 warns, 98 writes, 17 atomics; 282 events carry the
condition of the `if`/`else` branches they are in (79 when only guards' branches were marked).

### Indirect calls (B7)

Calls through a function pointer are always kept as `kind: indirect` edges (and `call` events). The target is the
slot the pointer is loaded from, read from DWARF: `ops.<op>` for `struct sched_ext_ops` (the `SCX_CALL_OP*`
calls into the BPF scheduler, e.g. `ops.enqueue` at ext.c:1948, `ops.dispatch` at 2840/2844),
`sched_class.<method>` for scheduling-class methods (visible with `--expand kernel/sched/core.c`), otherwise
`<struct>.<member>` (`<anon>.<member>` for a member of an unnamed struct or union). A pointer whose origin
cannot be traced is `<indirect>`. Targets are not resolved to implementations: the BPF ops are not in the kernel image, and a `sched_class` method can belong to any class.

Notes:
- Inlined helpers: use debug-info `inlinedAt` or build analysis IR with `-fno-inline`.
- Indirect calls (`SCX_CALL_OP*`, `sched_class` methods) must appear as `kind: indirect`, never dropped.
- Until real output exists, consumers use `contracts/fixtures/callgraph.example.json` - keep it representative.
