# CPUperf historical CPU-validation profile

`checker.cpuperf_ir` adds one bounded artifact-backed scope to the existing I3
dispatcher: `scx_bpf_cpuperf_set / I3.cpu_arg.cpuperf_set / cpuperf_target`.
It reuses the historical IR verifier, CFG representation, global work budget,
source/debug mapping and C6 adapter. It is not an additional plugin registration
or a general LLVM/alias engine. No runtime observation or catalog expectation is
an analysis input.

The claim is conditional: **if either physical store at ext.c:9458 executes,
the same CPU SSA value passed the range and possible-mask checks at ext.c:9436.**
Failure paths skip the writes; scx_error is not assumed to terminate. Source
order and the B8 graph's textual guards are not used as dominance evidence.

## Evidence and algorithm

The reference build is Linux v7.1, commit
`8cd9520d35a6c38db6567e97dd93b1f11f185dc6`, clang18.1.3, x86-64, NR_CPUS=64,
CONFIG_SCHED_CORE and CONFIG_HAVE_JUMP_LABEL_HACK enabled. The existing published
manifest and every original IR/config hash must match before parsing. Six source
files are checked by SHA-256 and IR debug checksums; see `cpuperf_ir.SOURCES`.
The idle profile requires ext_idle.c as well; a shared source directory needs
the union of `idle_ir.SOURCES` and `cpuperf_ir.SOURCES` (seven files).

The implementation recomputes the CFG, both guard/dataflow witnesses, the full
physical-store inventory and bounded structural-prefix counts. All relevant SSA
definitions must dominate their uses. `%cpu` must flow through the nonnegative
conversion, `__per_cpu_offset[cpu]`, runqueues pointer arithmetic and each field
GEP. Each physical store has its own instruction index, block and witness. The
source graph event is one write; proving one machine store cannot stand for the
other. Rule and obligation predicate copies bind one semantic requirement.

Only the two reviewed branch=false jump-label forms for __scx_enabled and
__sched_core_enabled are recognized, with their exact templates, constraints,
source frames and operands. Both destinations are retained. No static-key value
is inferred. The idle profile's original allowlist and rejection behavior remain
unchanged. Unknown terminators, destinations, assembly, indirect/new helper calls,
missing access inventory, unsupported bindings and exhausted budgets fail closed.

The exact reference expectations are **36 blocks / 57 edges**, with **40**
structural prefixes to the acquired-path store and **5** to the caller-held
store. These are test expectations, not premises used to grant protection or
counts of feasible/runtime executions.

Known returning helper calls are recorded with unresolved memory/lock/hidden
access effects. A normal returning LLVM call cannot redefine this invocation's
immutable SSA operands: this justifies the *historical* implication, not persistent
state or a generic exemption from C4 invalidation. Unsupported calls/asm are
rejected, not certified harmless. The exact normal-execution boundary does not
cover hidden helper writes, reentrant invocations, faults or all kernel paths.

## Execution and validation

Acquire the original published IR release and pinned sources as described in
[the reproduction guide](../docs/reproduce-checker.md). Fetch the three additional
source files listed by this profile at the same full kernel commit and verify
their recorded hashes. Supply the original build and seven-file source directory:

```sh
python -m checker.execute --callgraph extractor/out/v7.1.callgraph.json \
  --catalog catalog/invariants/I1.yaml --catalog catalog/invariants/I2.yaml \
  --catalog catalog/invariants/I3.yaml \
  --idle-build .dist/evidence/idle-build-release \
  --idle-source .dist/evidence/historical-source \
  --output .dist/repro-results/historical-new.json
```

Create the output parent first and use a new output name. Exit3 means unresolved
scopes remain. `proofs.cpuperf` contains computed historical evidence;
`proofs.idle` is preserved. No IR means no positive historical result. Existing
authenticated context CLI inputs can be added independently; frozen predictions
and replay evidence are not prediction inputs and must not be overwritten.

For actual-IR tests, set SCXA_IDLE_IR_BUILD, SCXA_IDLE_SOURCE,
SCXA_CPUPERF_SOURCE and SCXA_IDLE_CATALOG to the external build, shared source
directory and real I3 catalog. Then run:

```sh
python -m unittest checker.tests.test_cpuperf_ir checker.tests.test_idle_ir -v
python -m unittest discover -s checker/tests -v
python tools/validate_contracts.py
```

Without external artifacts the actual-IR class explicitly skips; fixture-only
success is not kernel evidence. Mutated modules are adversarial input controls.

Persistent CPU validity, online status, rq ownership/locking, hidden accesses,
interference and aggregate C6 enforcement remain UNKNOWN. C6 retains an explicit
guard observation with UNVERIFIED producer assurance and unresolved alternatives;
flat findings stay UNKNOWN. This does not establish I3 family HOLDS or D7 family
coverage. Existing valid/invalid CPUperf harness cases corroborate argument-check
behavior in a **different build/configuration**, not store dominance/absence.

Rollback is bounded: remove the CPUperf profile entry from I3 dispatch to disable
execution of this scope; the idle profile and all other analyzers remain intact.
No schema, scoring policy, workflow or frozen evidence is changed.
