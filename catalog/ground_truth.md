# Ground truth: kfunc x invariant -> enforced how? (A7)

`ground_truth.csv` is the manual oracle that Epic D scores the checker against (D7). For each of
the 59 sched_ext kfuncs in `kfuncs.csv` and each invariant family I1, I2 and I3 it says whether the
invariant applies, whether it holds, and how and where v7.1 enforces it. Kernel: Linux **v7.1**,
commit `8cd9520d35a6c38db6567e97dd93b1f11f185dc6`. All `file:line` references are for that
commit and paths are relative to the kernel tree.

## Columns

| Column | Values | Meaning |
|---|---|---|
| `level` | `family`, `rule`, `gap` | `family`: one summary row per (kfunc, family), 59 x 3. `rule`: one row per catalog rule whose `applies_to` names the kfunc. `gap`: a path seen in the source that no catalog rule covers yet. |
| `kfunc` | kfunc name, or `*` | Name as in `kfuncs.csv`. `*` = a rule with `applies_to: ["*"]`, listed once. |
| `invariant` | `I1`, `I2`, `I3` | Family id, as in findings `invariant`. |
| `rule_id` | e.g. `I1.local_dsq.rq_lock` | Catalog rule id (`rule` rows only). |
| `rule_status` | `source_verified`, `draft` | Status of that rule in the catalog (`rule` rows only). |
| `verdict` | `holds`, `unknown`, `not_applicable` (`violated` reserved) | Same enum as findings `verdict`. |
| `expected` | `static`, `runtime`, `static+runtime`, `none`, `unknown`, `n/a` | Same enum as findings `static_or_runtime`, plus `n/a`. |
| `mechanisms` | `\|`-separated | Same enum as findings `enforcement`. Empty only for `n/a`. |
| `evidence` | `;`-separated `file:line[-end]` | Where the mechanisms are (`rule`, `gap` rows). |
| `notes` | text | Caveats, and for `family` rows the rules they come from. |

`expected` follows the catalog contract (`catalog/README.md`, "Enforcement semantics"): `kfunc_set`
and `verifier` are static; `lock`, `scx_error`, `guard`, `atomic` are runtime. `warn` and `lockdep`
are listed but count as nothing: a WARN lets the access proceed, and lockdep only runs with
`CONFIG_LOCKDEP`. A row whose only mechanisms are `warn` / `lockdep` is `none` (plus `none`).

## Regenerate

The CSV is generated and must not be edited by hand. Regenerate it whenever `kfuncs.csv`,
`invariants/I1-I3.yaml` or `ground_truth_manual.csv` change (needs PyYAML), from the repo root:

```sh
python catalog/scripts/ground_truth.py
# other inputs: --kfuncs PATH --catalog-dir DIR --manual PATH --out PATH|-
```

`tools/tests/test_ground_truth.py` fails when the committed CSV differs from the generator output
(skipped while an input is missing or PyYAML is not installed).

Hand-written input lives in `ground_truth_manual.csv`
(`kind,kfunc,invariant,rule_id,function,mechanisms,evidence,notes`):

| `kind` | Effect |
|---|---|
| `gap` | adds a `gap` row for (`kfunc`, `invariant`) with `evidence` and `notes`; dropped automatically only when every `evidence` span of the gap lies inside an obligation site that the kfunc reaches in a source_verified rule of that family (a partial or neighbouring overlap keeps the gap); otherwise it is removed by hand after review |
| `deferred` | appends `notes` to an `n/a` family row (effect happens later in the core) |
| `note` | appends `notes` to the rule rows of `rule_id` (all kfuncs if `kfunc` is empty) |
| `unfold` | a `*` rule that is listed once but not folded into family rows; `notes` says why |
| `call` | call edge `function` = `caller -> callee` at `evidence`, for calls the catalog paths do not list |
| `defer` | like `call`, but the callee runs after the kfunc returns (the core completes the recorded request) |
| `scx_error` | `evidence` lines that raise `scx_error()` (directly or through `ops_cpu_valid()`, `scx_vet_enq_flags()`, `scx_dsq_insert_preamble()`, `task_can_run_on_remote_rq(.., true)`); a `runtime_check` whose line range contains one is also `scx_error`; a `warn_only` whose line range contains one is a report, see Method 1 |
| `evidence` | adds `mechanisms` and `evidence` to the rule row (`kfunc`, `rule_id`) when the catalog obligations only assert a lock that the kfunc's path takes |

The generator rejects manual rows that name an unknown kfunc or rule id, and `evidence` rows for a
rule that does not apply to the kfunc. Every manual `file:line` was checked in `~/linux` at v7.1.

## Method

1. **Rule rows, rules with obligations.** One row for each catalog rule and each kfunc in its
   `applies_to`. The row is built from the rule's **obligations that reach the kfunc**, not
   from the rule-level `enforcement` (that is the union over all kfuncs and obligations):
   * *Call graph.* Consecutive `paths[].steps` of every obligation in I1-I3 give caller ->
     callee edges (`entry` prefixes do not: they are callers of the root's callback). Manual
     `call` rows add the calls the paths leave out (COMPAT wrappers, `scx_dsq_move` ->
     `find_dsq_for_dispatch`, ...); manual `defer` rows add the core work that completes a
     recorded request (`scx_dsq_insert_commit` -> `finish_dispatch`, `mark_direct_dispatch` ->
     `direct_dispatch`, `scx_bpf_dsq_reenq` -> `reenq_local` / `reenq_user`).
   * *Reach.* An obligation reaches kfunc `k` if one of its `paths` has `root: k`, or if one of
     its `sites[].function` is reachable from `k` in the call graph. If it is reachable only
     through a `defer` edge, the row notes "reached only after the kfunc returns".
   * *Evidence.* Of a reached obligation, an `evidence` item counts only if its `symbol` is on
     the kfunc's call graph or on the obligation's own paths from `k` (items without a symbol,
     e.g. header comments, always count).
   * *Mechanisms.* `acquired_on_path` -> `lock`; `runtime_check` -> `guard`, plus `scx_error`
     when its line range contains a manual `scx_error` line; `warn_only` -> `warn`, unless
     its line range contains a manual `scx_error` line: then it is an `scx_error` that only
     reports (no return, the access still happens, e.g. the DSQ mode checks at 1562-1565 and
     1588-1590), labelled `scx_error` with the note "scx_error only reports";
     `lockdep_assert` -> `lockdep`; `kernel_comment` -> nothing; an `op: atomic` access ->
     `atomic` (only when the rule lists `atomic` in its enforcement). Static mechanisms
     (`kfunc_set`, `verifier`) come from the rule-level enforcement. Manual `evidence` rows add
     the rq / DSQ locks that the I1 local / non-local DSQ obligations only assert, for
     `dsq_move*` and `dsq_move_to_local*`.
   * *Expected.* From the union of those mechanisms with the semantics above: `warn_only`
     (WARN or reporting `scx_error`) and `lockdep_assert` never make a row runtime; `runtime_check`, `acquired_on_path` and atomics
     do; static only from `kfunc_set` / `verifier`. Nothing that counts -> `none`.
   * If no obligation reaches the kfunc, the row is `unknown` / `unknown` and is not counted.

   Example: `scx_bpf_dsq_move` reaches `I1.rq_scx.rq_lock` only through `extra_enq_flags`
   (`move_remote_task_to_local_dsq`), so its row is `runtime`, `lock`, `ext.c:2294-2295`; the
   `scx_error` and lock of `scx_bpf_cpuperf_set` (9444-9446, 9453-9455) stay on the
   `scx_bpf_cpuperf_set` row.
2. **Rule rows, rules without obligations** (entry-state rules, `*` rules): the rule-level
   `expected`, `mechanisms` and `sites`. Entry-state rules that rely on `kfunc_set` also cite the
   kfunc's own `BTF_ID_FLAGS` line from `kfuncs.csv`.
3. **Verdict.** A source_verified rule that reaches the kfunc gives `holds`. A draft rule gives
   `unknown`: it is a hypothesis with `expected: none`.
4. **Family rows.** They aggregate the `holds` rule rows of the pair: union of their mechanisms;
   `expected` is static if any row is static, runtime if any row is runtime (both =
   static+runtime), else none. Drafts and unreached rules are not counted, but the notes name
   them. For I1 the two `*` rules (`I1.prog_type.gate`, `I1.bpf_spin_lock.no_calls`) are folded
   in; they add only `kfunc_set` / `verifier`. If no rule applies, the row is `not_applicable` /
   `n/a`. If only drafts or unreached rules apply, the row is `unknown`. If a gap row remains
   for the pair, the family row is `unknown` / `unknown` even when rules hold: the holding rule
   rows keep their facts, but an uncatalogued access means the pair is not complete, so it is
   not a definite oracle.
5. **I2 `*` rules.** `I2.task_state.*` are listed once with `kfunc = *` and not folded into
   per-kfunc rows (`unfold` in the manual file): no kfunc root reaches `scx_set_task_state()` at
   v7.1 (its callers, ext.c 3646-7023, are enable, disable and fork paths).
6. **Deferred effects.** `scx_bpf_dsq_reenq` / `scx_bpf_reenqueue_local___v2` only schedule a
   re-enqueue; their I2 rows are `n/a` with a note. Where a catalog rule names a kfunc whose
   check runs later in the core (the I3 vtime rule for `scx_bpf_dsq_insert*`), the `defer`
   edges let the generator reach it and the row says so.
7. **Gaps.** Kfuncs whose own path writes family state that no rule covers get a `gap` row
   (from `ground_truth_manual.csv`) with what the source shows, `expected: unknown`:
   * I1: `scx_bpf_reenqueue_local` (`reenq_local()`, rq lock only lockdep-asserted),
     `scx_bpf_destroy_dsq` (`dsq->id` under `dsq->lock`).
   * I2: `scx_bpf_reenqueue_local` (dequeue + `do_enqueue_task`), `scx_bpf_destroy_dsq`
     (refuses a non-empty DSQ), `scx_bpf_task_set_slice` / `_dsq_vtime` (`scx_task_on_sched()`
     check).
   * I3: `scx_bpf_create_dsq` (node, builtin id), `scx_bpf_destroy_dsq` (unknown id ignored),
     `scx_bpf_pick_idle_cpu_node` / `scx_bpf_pick_any_cpu_node` (`validate_node()`).

   A gap is dropped automatically only when every line it cites lies inside a site the kfunc
   reaches in a source_verified rule of the family; sites of a reached obligation that the
   kfunc does not reach do not count. Removed by hand: the four `scx_bpf_dsq_insert*` I2 gaps
   (`scx_task_on_sched()` gate at 8115-8117, `mark_direct_dispatch()` check at 1779-1788, stores
   at 1793-1794). They cited checks, which are evidence, not sites, so the generator kept them;
   #74 puts these kfuncs in `I2.ops_state.transitions` with 8115 as an ownership predicate, the
   1779-1788 checks as evidence and the 1793 / 1794 stores as sites, so the pair is complete.
8. **Verification.** Every `file:line` in `evidence` and in the manual file was opened in
   `~/linux` at the commit above and checked against the claimed mechanism (lock call,
   `scx_error`, `WARN`, guard, BTF set entry, filter branch, registration, call).

## Summary

318 rows: 177 family, 131 rule (122 `source_verified`, 9 `draft`), 10 gap; 186 distinct
`file:line` references. Family verdicts: 80 `holds`, 10 `unknown`, 87 `not_applicable`.
Inputs: `I1.yaml`, `I2.yaml` and `I3.yaml` of main after #74 (I2 per-site fields, `dsq_insert*`
in `I2.ops_state.transitions`) and #94 (I3 idle split: `I3.idle.cpu_arg` for
`scx_bpf_test_and_clear_cpu_idle`, `I3.idle.prev_cpu` for the three select_cpu kfuncs;
`migrate_task_*` checks in `paths[].requires`).

| Family rows | static | runtime | static+runtime | unknown | n/a |
|---|---|---|---|---|---|
| I1 | 42 | 0 | 15 | 2 | 0 |
| I2 | 0 | 8 | 0 | 4 | 47 |
| I3 | 0 | 15 | 0 | 4 | 40 |

Every kfunc is statically context-checked (I1: BTF set membership plus `scx_kfunc_context_filter()`;
v7.1 has no runtime `kf_mask`), but the I1 family rows of `scx_bpf_destroy_dsq` and
`scx_bpf_reenqueue_local` are `unknown`: each still has an uncatalogued protection access (gap
row), so the context rule alone is not a complete answer for the pair. The 15 static+runtime I1 rows are the kfuncs whose own path takes
or checks a lock (`dsq_move*`, `dsq_move_to_local*`, `cpuperf_set`, the select_cpu kfuncs) or
aborts on a context violation (`dsq_insert*` commit guards, `locked_rq`, `dump_bstr`, `task_cgroup`).
No I3 check is static: the verifier does not see CPU or DSQ-id values.
The eight runtime I2 rows are the four `scx_bpf_dsq_insert*` kfuncs (ownership gate and
direct-dispatch request, `I2.ops_state.transitions`) and `scx_bpf_dsq_move{,_vtime}` /
`scx_bpf_dsq_move_to_local{,___v2}`. The 10 `unknown` family rows are exactly the 10 gap rows.

## Joining with findings (D7)

Join `level == family` rows with findings on (`kfunc`, `invariant`). Compare `verdict` with
findings `verdict` and `expected` with `static_or_runtime`. Use `rule` rows (key `rule_id`) for a
finer score. Leave out `unknown` rows and `rule` rows with `rule_status == draft` when computing
precision and recall: they are open questions, not ground truth.

## Tests

`tools/tests/test_ground_truth.py` checks the header, that all 59 kfuncs have one
family row per family, that the values are in the allowed sets, that `expected` agrees with
`mechanisms` (`warn` / `lockdep` alone are never runtime), that family rows agree with rule
rows, and, when `catalog/invariants/I*.yaml` are present, that every `rule_id` exists in them
and that the CSV equals the generator output. `GeneratorDerivation` runs the generator on a
small synthetic catalog (obligation reach, evidence filtering, `scx_error` lines, `call` /
`defer` edges, unreached rules, gap supersession). The generator tests need PyYAML; the rest is
stdlib only.
