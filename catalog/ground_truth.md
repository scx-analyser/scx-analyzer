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
and `verifier` are static; `lock`, `scx_error`, `warn`, `guard`, `atomic` are runtime; `lockdep`
is listed but never counts, because it only runs with `CONFIG_LOCKDEP`.

## Regenerate

The CSV is generated and must not be edited by hand. Regenerate it whenever `kfuncs.csv`,
`invariants/I1-I3.yaml` or `ground_truth_manual.csv` change (needs PyYAML), from the repo root:

```sh
python catalog/scripts/ground_truth.py
# other inputs: --kfuncs PATH --catalog-dir DIR --manual PATH --out PATH|-
```

`tools/tests/test_ground_truth.py` fails when the committed CSV differs from the generator output
(skipped while an input is missing or PyYAML is not installed).

Hand-written input lives in `ground_truth_manual.csv` (`kind,kfunc,invariant,rule_id,evidence,notes`):

| `kind` | Effect |
|---|---|
| `gap` | adds a `gap` row for (`kfunc`, `invariant`) with `evidence` and `notes` |
| `deferred` | appends `notes` to an `n/a` family row (effect happens later in the core) |
| `note` | appends `notes` to the rule rows of `rule_id` (all kfuncs if `kfunc` is empty) |
| `unfold` | a `*` rule that is listed once but not folded into family rows; `notes` says why |

The generator rejects manual rows that name an unknown kfunc or rule id.

## Method

1. **Rule rows.** Copied from `catalog/invariants/I1.yaml`, `I2.yaml` and `I3.yaml` (A3-A5): one
   row for each rule and each kfunc in its `applies_to`, with the rule's `enforcement.expected`,
   `mechanisms` and `sites`. Entry-state rules that rely on `kfunc_set` also cite the kfunc's own
   `BTF_ID_FLAGS` line from `kfuncs.csv`. A source_verified rule gives `holds`. A draft rule gives
   `unknown`: it is a hypothesis with `expected: none`.
2. **Family rows.** They aggregate the source_verified rule rows of the pair: union of the
   mechanisms; `expected` is static if any rule is static, runtime if any rule is runtime
   (both = static+runtime), else none. Drafts are not counted, but the notes name
   them. For I1 the two `*` rules (`I1.prog_type.gate`, `I1.bpf_spin_lock.no_calls`) are folded in;
   they add only `kfunc_set` / `verifier`. If no rule applies, the row is `not_applicable` / `n/a`.
   If only drafts or a gap apply, the row is `unknown`.
3. **I2 `*` rules.** `I2.task_state.*` are listed once with `kfunc = *` and not folded into
   per-kfunc rows (`unfold` in the manual file): no kfunc root reaches `scx_set_task_state()` at v7.1 (its callers, ext.c
   3646-7023, are enable, disable and fork paths).
4. **Deferred effects.** The catalogs bind a rule to a kfunc only when the write is on the
   kfunc's own call path. `scx_bpf_dsq_insert*` only record the request, and `scx_bpf_dsq_reenq` /
   `scx_bpf_reenqueue_local___v2` only schedule a re-enqueue. Their I2 rows are therefore `n/a`,
   with a note. The I3 vtime rule is the exception the catalog makes; its note says the check runs
   later, in the core.
5. **Gaps.** While checking the sources I found kfuncs whose own path writes family state that
   no rule covers. They get a `gap` row (from `ground_truth_manual.csv`) with what the source
   shows, `expected: unknown`, and are not invented into rules:
   * I1: `scx_bpf_reenqueue_local` (`reenq_local()`, rq lock only lockdep-asserted),
     `scx_bpf_destroy_dsq` (`dsq->id` under `dsq->lock`).
   * I2: `scx_bpf_reenqueue_local` (dequeue + `do_enqueue_task`), `scx_bpf_destroy_dsq` (refuses
     a non-empty DSQ), `scx_bpf_task_set_slice` / `_dsq_vtime` (`scx_task_on_sched()` authority check).
   * I3: `scx_bpf_create_dsq` (node, builtin id), `scx_bpf_destroy_dsq` (unknown id ignored),
     `scx_bpf_pick_idle_cpu_node` / `scx_bpf_pick_any_cpu_node` (`validate_node()`).

   These are candidates for catalog rules (A3-A5 follow-ups) or tests (D3-D5).
6. **Verification.** Every `file:line` in `evidence` was opened in `~/linux` at the commit above
   and checked against the claimed mechanism (lock call, `scx_error`, `WARN`, guard, BTF set entry,
   filter branch, registration). Every `BTF_ID_FLAGS` line names the kfunc of its row.

## Summary

314 rows: 177 family, 127 rule, 10 gap.

| Family rows | static | runtime | static+runtime | unknown | n/a |
|---|---|---|---|---|---|
| I1 | 44 | 0 | 15 | 0 | 0 |
| I2 | 0 | 4 | 0 | 4 | 51 |
| I3 | 0 | 15 | 0 | 4 | 40 |

Every kfunc is statically context-checked (I1: BTF set membership plus `scx_kfunc_context_filter()`;
v7.1 has no runtime `kf_mask`). The 15 static+runtime I1 rows are the kfuncs whose own path takes
or checks a lock (`dsq_move*`, `dsq_move_to_local*`, `cpuperf_set`, the select_cpu kfuncs) or
aborts on a context violation (`dsq_insert*` commit guards, `locked_rq`, `dump_bstr`, `task_cgroup`).
No I3 check is static: the verifier does not see CPU or DSQ-id values.

## Joining with findings (D7)

Join `level == family` rows with findings on (`kfunc`, `invariant`). Compare `verdict` with
findings `verdict` and `expected` with `static_or_runtime`. Use `rule` rows (key `rule_id`) for a
finer score. Leave out `unknown` rows and `rule` rows with `rule_status == draft` when computing
precision and recall: they are open questions, not ground truth.

## Tests

`tools/tests/test_ground_truth.py` checks the header, that all 59 kfuncs have one
family row per family, that the values are in the allowed sets, that `expected` agrees with
`mechanisms`, that family rows agree with rule rows, and, when `catalog/invariants/I*.yaml` are
present, that every `rule_id` exists in them and that the CSV equals the generator output.
All checks but the last are stdlib only.
