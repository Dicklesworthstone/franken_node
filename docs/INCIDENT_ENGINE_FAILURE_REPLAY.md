# Native replay of finalized engine stops

The public `NativeReplayCapture::from_finalized_failure` entrypoint captures
five independently typed outcomes: an uncaught guest exception, an interpreter
capability denial, instruction-budget exhaustion, a console entry/byte budget
stop, or a heap/memory budget stop. The existing `reexecute` entrypoint consumes
these captures using the native engine.
It never repeats live filesystem, network, environment or process effects.

## Capture and integration boundary

The producer passes the exact package, runtime/orchestrator settings, ambient
grant, arguments and process-capture provider used in the original run, together
with the live orchestrator and its returned error. Only the typed primary error
selects the stopping reason. Matching words in a guest exception, stderr, exit
code or watchdog receipt cannot manufacture an engine failure.

The run-facing `from_failed_execution` entrypoint now delegates every certified
post-cell failure to `from_finalized_failure`. Existing `run --capture-replay`
callers can therefore retain uncaught guest exceptions, capability denials,
instruction-budget exhaustion, console-budget stops, and memory-budget stops
without inferring a stop from stderr, an exit code, or a watchdog. The capture and verifier schemas carry
the terminal state
explicitly as `uncaught_exception` or `engine_failure`.

This does not broaden the accepted failure boundary: supervisor deadlines,
external cancellation, panics, interrupted effects, and incomplete cleanup
remain non-replayable.

### Exact denied hostcalls

Capability-denial captures retain the exact tag from the engine's typed
`InterpreterError::CapabilityDenied`, including tags such as
`fs:write:confidentiality`, `net:request:confidentiality`, and rejected unknown
hostcalls. These failures previously could not be captured when the tag did
not map to a declared runtime capability. They now use the existing
`capability_denied` reason and the same native failure-prefix replay path.

A denied tag must contain 1–256 UTF-8 bytes without whitespace or control
characters. Its diagnostic must be exactly `capability denied: <tag>`.
Noncanonical tags require the engine's sealed failure context: the IR3 hash,
instruction count, nondeterminism transcript, imported module hashes, and
dropped-console count. The producer checks that this context belongs to the
same primary typed error. Offline execution must reproduce the complete
captured failure prefix and exact denial; a matching message alone cannot
certify replay. Historical canonical authority names and a fixed set of
ordinary aliases retain their original replay support, but still need a sealed
context to seed a counterfactual. Dispatcher prefixes such as `console:` or
`builtin:` do not exempt an unfamiliar tag from that context requirement.

The denial does **not** certify which security policy caused it. An ordinary
guest-specified hostcall can have the same spelling as a runtime
confidentiality denial, and the engine's public failure context does not expose
an authenticated IFC audit witness to distinguish them. Both therefore remain
typed capability denials; the capture does not infer source labels, sink
clearance, declassification decisions, or a new confidentiality outcome from
a suffix. Static lowering rejections remain outside this interpreter-prefix
format. The standalone verifier checks these wire constraints as signed
metadata, while execution equivalence still requires native replay.

### Heap and memory exhaustion

`run --capture-replay` also retains a finalized
`InterpreterError::MemoryBudgetExceeded` as the `memory_budget_exceeded` reason.
The capture binds all four engine counters: requested estimated bytes, the byte
limit, requested heap objects, and the object limit. The two limits must belong
to the **same** captured deterministic or throughput profile, including explicit
`runtime.max_heap_objects` and `runtime.max_total_memory_bytes` overrides.
Combining limits from different profiles is refused.

At least one requested count must exceed its corresponding limit. The engine's
`u64::MAX` requested-byte sentinel also represents a refused accounting
overflow, even when the configured byte ceiling is `u64::MAX`; replay preserves
that distinction. Zero limits, malformed counters, altered diagnostics, and
missing failure contexts cannot certify this stop. A valid initialization
failure may have zero executed guest instructions, provided the engine sealed
its context and finalized the execution cell normally.

These resource stops can seed the existing engine-failure counterfactual mode.
The baseline must reproduce the exact allocation counts, limits, diagnostic,
IR3, nondeterminism, console, and host-input prefix. Removing a capability can
then reveal an earlier restricted stop without running live effects or raising
the captured memory budget. The result remains an `engine_failure_prefix`;
it supplies no completed-run IR4 witness or original-policy equivalence.

An operating-system kill, allocator abort, watchdog timeout, or diagnostic
containing the words “memory budget exceeded” is not this typed, finalized
failure. Limits narrowed by an uncaptured containment policy are also refused,
and a failure after process effects still requires the engine to expose a
sealed context before it can qualify. Session-forensic evidence remains the
separate inspection path for attempts that never finalized.

## Inspecting attempts that never finalized

An engine panic, interrupted supervisor, or failed evidence write can prevent
an attempt from producing a run receipt or replay bundle. Native execution
retains its admission before starting the worker and retains a signed
supervisor outcome before updating the inventory. The incident commands expose
those observations independently of finalized replay captures:

```bash
# Discover retained failures and unresolved sessions in the current project.
franken-node incident list --json

# Authenticate admissions and available supervisor outcomes for this project.
franken-node incident sessions --json

# Inspect one launch from the session_nonce in a run error or incident listing.
franken-node incident sessions --session <UUID> --json

# Retained evidence can be selected after the original source tree is moved.
franken-node incident sessions --project /old/absolute/project --session <UUID> --json

# Export the selected original signatures using the existing forensic format.
franken-node incident capture --from-session <UUID> --out session.fnforensics.json --json
```

`incident sessions` verifies the immutable admission and outcome receipts
against the existing protected local product authority. It checks their
session, project, identity-capture, and admission commitments before returning
authenticated metadata. A signed outcome that survived a failed inventory
update can be recovered for inspection; this query does not repair or rewrite
the database. Missing authority is never created by inspection.

The report separates authenticated records from `source_errors` and identity
captures without authenticated lifecycle evidence. An unverified database
outcome is withheld. Pending admissions retain unknown liveness and effects;
a missing process, elapsed deadline, or absent outcome cannot prove that a
worker stopped. A terminal supervisor observation preserves its specific
outcome, including `panicked`, `interrupted`, and `execution_failed`, along with
the recorded process and host-effect observations. Panic diagnostics and the
bounded parent-observed effect journal remain available when they were signed.

`incident list` includes failures and unresolved observations with
`source = "native_session"` and IDs of the form `native-session:<UUID>`.
Their severity is `unknown`: a failed execution alone does not establish a
security incident. Ordinary fully observed successful sessions remain available
in `incident sessions`. The existing severity filter applies to these entries
too, so `--severity high` does not include entries of unknown severity.
Only authenticated project admissions become native-session incident entries.
The additive `native_session_inspection` JSON field retains source errors and
identity-only captures separately: these can come from shared operator state
without authenticated project attribution. Human output reports their counts
or an inspection error; an unavailable inventory never becomes a project
incident.

These observations are retained local forensic evidence. They do not certify
native replay, external-effect completion, fleet quiescence, or historical
completeness after evidence deletion. Both `replay_certified` and
`quiescence_certified` remain false. Exported replay bundles and the coverage
gate continue to require their existing authenticated execution inputs. See
[the portable forensic protocol](../sdk/verifier/NATIVE_SESSION_FORENSICS.md)
for verification of session exports with an independently supplied product
public key.

## Executing a native counterfactual

The native counterfactual mode executes the captured program with explicitly
removed capabilities or access to selected captured source files. It can reveal
the actual console output and terminal state of that restricted execution,
including changed guest control flow:

```bash
franken-node incident counterfactual \
  --bundle incident.fnbundle \
  --model native \
  --deny-capability fs_write,network_egress \
  --trusted-public-key exporter.pub \
  --trusted-run-public-key original-run.pub \
  --trusted-runtime-public-key product-root.pub \
  --timeout-ms 30000 \
  --json
```

The three public-key inputs independently authenticate the export, original
run, and runtime identity/effect ledger. The containing bundle is read once
and authenticated before captured input is executed. The worker first
reproduces the original run from frozen module sources. Completed originals
require matching guest execution and original policy decisions. An original
uncaught exception requires a certified failure prefix with matching exception,
console, host effects, IR3, instruction count and nondeterminism context. Its
baseline remains `guest_failure_prefix`: failed runs do not retain the sealed
policy decisions needed to establish original-policy equivalence. A divergent
baseline or one without the required sealed failure context refuses the entire
counterfactual. A finalized engine stop is also eligible when replay reproduces
its typed stopping reason, exact diagnostic, IR3, instruction count,
nondeterminism context, console and finalized host-effect prefix. This includes
capability denials and instruction, console, and memory-budget stops. Its baseline
remains `engine_failure_prefix`, with no completed-run or original-policy witnesses.
Historical engine-stop captures without sealed failure context, interrupted
sessions and incomplete captures remain unsupported.

The second execution preserves the captured source, arguments, ambient
authority, runtime settings and nondeterminism inputs while subtracting the
requested capability tags or installing the source-file restrictions described
below. It never adds authority or changes an entire runtime profile. Use repeated
`--deny-capability` flags or a comma-separated list; `--policy` remains the input
for the synthetic and production decision models.

The restricted execution's provider only serves the next exact request from
the authenticated original host-input transcript. An unused suffix is
reported explicitly. A different, reordered or additional request poisons
the attempt, even if the guest catches the error. No live filesystem,
network, environment, entropy or process operation supplies missing data.
Changed branches that require unrecorded results are therefore refused.

Baseline verification and restricted executions share one supervised Linux worker
and one total deadline,
including startup and protocol draining. The worker must terminate and its
response must match the exact request before the parent accepts observations.
Process-authorized captures use the ordered-input path described below.
Removing `module_load` remains refused because it would remove the authority
needed to enter the frozen program.
The engine's intrinsic `vm_dispatch`, `heap_allocate`, and `console`
capabilities cannot be removed through package declarations and are also
refused as restrictions. Captured ambient process-shape authority is preserved.

Without process authority or source-file restrictions, completed originals produce
`franken-node/incident-native-counterfactual/v1`.
Certified uncaught-exception originals produce
`franken-node/incident-native-counterfactual/v2`, with execution scope
`certified_failure_prefix_capability_attenuation`. Certified engine-stop
originals produce `franken-node/incident-native-counterfactual/v3`, with scope
`certified_engine_failure_prefix_capability_attenuation`. Each version binds the
original incident, verified origins, restriction and observed outcome into its
own versioned digest domain.
It includes the verified baseline, remaining declared capabilities, actual terminal
state and console, and consumed/unused original input counts. The digest is
an integrity commitment, not a signature. The branch has
`replay_certified = false` and `policy_equivalence_certified = false`; an
observed capability restriction is not a certificate for a different policy
or a rollout approval. Native mode does not support `--promote`.

For a failed original, `execution_value_matches_original` is always `null`,
including when the restricted branch completes: the original had no completed
execution value to compare. `terminal_state_matches_original` compares terminal
classes only. For example, removing an unused grant can preserve the original
uncaught exception, while removing `fs_write` can stop the branch before its
recorded write. Neither result by itself establishes that an alternative policy
preserves intended application behavior.

For an engine-stop original, denying `fs_read` can stop the restricted branch
before a recorded read that preceded the original denial or budget exhaustion.
The unused original inputs remain visible in the report. Both executions may
have terminal class `engine_failure` while stopping for different reasons;
inspect the branch diagnostic and consumed inputs as well as
`terminal_state_matches_original`.

### Process-authorized captures

A completed, frozen capture with recorded process preparation and an exact
global host-effect journal can also seed a native counterfactual. For example,
`--deny-capability process_spawn` tests where the captured program stops when
process creation is removed. Denying an unrelated grant can continue consuming
the recorded process result and later filesystem inputs. The counterfactual
never launches the original executable, consults a live process policy, or
acquires new process authority. Process request preparation and results come
only from the authenticated capture; dispatch and cleanup remain inert under
an expired process authority.

The global journal preserves the order of filesystem/network inputs and process
outcomes. A branch may consume an exact prefix; it cannot skip a process result
to reach a later filesystem result, reorder requests, or obtain a missing
result from the host. Caught preparation mismatches remain fatal to verification.
The captured process exception-provenance floor is retained.

The engine's exact replay journal still requires complete consumption. When a
restriction stops before the original journal ends, the first restricted run's
typed unused-suffix result is used only to identify a candidate prefix. One fresh
restricted run must then consume that exact original prefix, close the execution
cell successfully, and produce a certified terminal observation. The discovery
run is never reported as a successful branch. There is at most one such rerun;
baseline verification and both restricted runs share the same total timeout.

Process-authorized reports use `franken-node/incident-native-counterfactual/v4`
and the `incident-native-counterfactual/v4` digest domain. Their execution scope
distinguishes a completed original from a certified guest-exception or engine-stop
prefix:

- `ordered_captured_inputs_capability_attenuation`
- `ordered_certified_failure_prefix_capability_attenuation`
- `ordered_certified_engine_failure_prefix_capability_attenuation`

The optional `execution.ordered_effects` object reports captured, consumed, and
unused counts for the complete journal and its process entries, plus
`consumed_prefix_sha256`. The parent independently binds these observations to
the authenticated journal's exact ordered prefix. Existing `captured_host_effects`,
`consumed_host_effects`, and `unused_original_host_effects` continue to count only
host-I/O entries; they do not silently acquire a different meaning. Older report
versions omit `ordered_effects`.

The original-failure requirements still apply. A process outcome alone does not
certify an original exception, engine stop, interruption, or unresolved cleanup.
Original failures without a complete sealed failure context remain ineligible.
Unsupported effect origins and incomplete preparation are refused. These reports
remain observations of capability restriction, with no promotion, replay, or
alternative-policy certification.

### Restricting captured source files

Use `--deny-module` to test how a frozen program behaves when one of its captured
source files is unavailable under the module policy:

```bash
franken-node incident counterfactual \
  --bundle incident.fnbundle \
  --model native \
  --deny-module node_modules/example/index.js \
  --deny-module src/optional-integration.cjs \
  --trusted-public-key exporter.pub \
  --trusted-run-public-key original-run.pub \
  --trusted-runtime-public-key product-root.pub \
  --json
```

Each argument names one exact, normalized project-relative source path already
present in the independently authenticated capture. The command does not resolve
that path on the operator's filesystem. Repeat the flag for multiple files;
commas are literal filename characters. Module restrictions may be used alone
or combined with `--deny-capability`. At most 32 distinct source paths may be
selected. Entry-file restrictions, directory or package-name selectors,
unknown files, builtins, and targets captured only as metadata are refused.
For example, `node_modules/example/index.js` can select that captured file;
`example`, `node_modules/example`, and `./node_modules/example/index.js` do not
select it. The entry file's alternate identities cannot bypass its exclusion.

The resolver expands each selected physical file to all of its captured
executable, filename-metadata and file-URL identities. This includes admitted
CommonJS aliases and ESM query/fragment instances. The immutable branch policy
denies those resolved identities while retaining `module_load` and the other
unchanged grants. A different file with identical bytes remains a different
target. Source bytes, the frozen dependency graph, arguments and runtime settings
are preserved. Restrictions do not rewrite or substitute a module's source.

The original baseline must still replay successfully under the existing
completed-run or certified-failure requirements. A branch reports an observed
module denial only when the engine retains a sealed failure context with the
exact restricted policy, a typed denied resolver event, its matching denied
authorization, and the matching primary interpreter error. A guest exception or
an arbitrary lowering error with similar text is insufficient. Module-policy
denials are terminal engine failures. A selected source that the branch never
requests can remain restricted without an observed denial; the report explicitly
separates the installed policy from the observed outcome.

Source-file reports use `franken-node/incident-native-counterfactual/v5` and the
`incident-native-counterfactual/v5` digest domain. Their execution scope records
the original baseline class:

- `captured_inputs_source_file_attenuation`
- `certified_failure_prefix_source_file_attenuation`
- `certified_engine_failure_prefix_source_file_attenuation`

`policy_change.module_restrictions` binds the versioned requested paths.
`execution.modules` records the authenticated `graph_input_hash`, each selected
source's path, original byte hash and complete denied identity set, and a digest
of the installed immutable policy. Its `observed_denial` is either `null` or the
actual denied module identity, request, referrer and resolution kind. The parent
independently derives the graph and policy bindings before accepting worker
output. Existing capability-only report versions retain their prior shape.

This mode currently refuses process-authorized captures and module graphs that
need the lowering-only builtin admission path. It uses the same inert captured
host-input provider and supervised total timeout as other native counterfactuals.
Unused original inputs are reported; missing or reordered inputs cannot be
replaced by live operations. The result remains an observation with
`replay_certified = false`, `policy_equivalence_certified = false`, and no
promotion authority. It does not certify a new original-run failure class,
package-wide quarantine, or a deployable policy.

## Required finalization

All supported failures share the existing post-cell certification boundary:
successful cell close, verified cell execution transcript, matching trace and
cell identities, no additional recorder/evidence/containment errors, and a
contiguous fully completed effect journal. A retained console prefix by itself
is insufficient. External cancellation, supervisor timeout, panic, interrupted
effects, shared work-pool authority and incomplete cleanup remain unsupported.

An engine-failure capture uses `expected.terminal_state = "engine_failure"`
and retains a typed reason plus the exact primary interpreter diagnostic:

```json
{"kind":"capability_denied","capability":"env_read"}
```

```json
{"kind":"instruction_budget_exhausted","budget":100000}
```

```json
{"kind":"console_budget_exceeded","entries":2,"max_entries":1,"bytes":39,"max_bytes":8388608}
```

The instruction budget must belong to one of the captured execution profiles.
For a console stop, the entry and byte limits must together match an effective
interpreter profile derived from the captured runtime settings. The configured
`max_console_entries` override is retained, and the byte ceiling comes from
the engine's profile. At least one attempted counter must exceed its ceiling;
equal limits do not establish exhaustion. Replay compares both observed
counters and both limits exactly. Console timer/count labels also consume
budgets, so attempted counts must not be inferred from retained output length.

Only accepted console output is retained in the console transcript. A rejected
oversized message is regenerated from the captured source during replay; a
small source that constructs a large message does not put the rejected message
in the capture. Replay still consumes the recorded effect prefix without
repeating live reads or writes.

The denied capability must be recognized. Without an authenticated module-source capsule,
replay removes module-loading authority and refuses a claimed module denial
if the original package was granted module loading. Explicit frozen-module
capture can now supply its source capsule to this API. In that case replay
validates the capsule and prepared entry binding, then restores only its
closed-world resolver and the original capabilities. No live module reads are
authorized. Native qualification of that new path is still pending in
[the execution TODO](progress/REALITY_CHECK_AND_BRIDGE_PLAN.md#offline-npm-and-native-build-execution--2026-10-22).

## What a match establishes

Engine-stop verdicts use `verification_scope = "engine_failure_prefix"`. A match
requires the same terminal state, typed reason, exact diagnostic, trace identity,
console and finalized ordered effects. Another stop of the same broad class is
not enough. Missing, reordered or unused transcript entries fail certification,
including when execution stops at the same later instruction budget.

Budget diagnostics preserve the engine's own observed work-count text. Modern
finalized stops also retain sealed failure context: replay compares its IR3,
observed instruction count and nondeterminism prefix. Historical captures
without that context retain `null` for those comparisons and cannot authorize
a native counterfactual. Neither kind carries a completed IR4 witness, a
completed execution value or original-policy decisions; those comparisons,
along with the guest-exception comparison, remain `null`. No probability of
maliciousness or general runtime equivalence follows from reproducing this
prefix.

The enclosing signed record or bundle must be authenticated against an
independent trust anchor before re-execution. Rehashing a modified payload is
not authentication. Serialized captures may contain private data; the redacted
`Debug` view does not encrypt their contents. The current capture envelope is
`franken-node/native-replay-capture/v3`; historical v2 captures are refused.
The outcome schema remains `franken-node/native-replay-outcome/v2`, with
unavailable comparisons still represented as `null`. A historical signature
does not attest to the new module-source fields.

## Native regression tests

The `engine_failure_` tests use the real orchestrator and bounded filesystem
provider, then replay with the original source/data moved away. They cover
denial and budget stops after actual file effects, exact cause/diagnostic
comparison, a changed terminal state, transcript corruption, incomplete cleanup,
wrong traces, unsupported errors and preflight limits. They do not substitute a
Node process for the native engine.

The four `engine_failure_console_` tests extend that coverage to both native
execution profiles and both console ceilings. They use an explicit low entry
limit and a generated message larger than the byte limit, check the bounded
accepted-output capture, move original files before replay, and require that
the captured write is not repeated. They also mutate limits, attempted
counters, diagnostics, runtime settings and effect transcripts; a guest throw
imitating the console diagnostic, an unfinalized typed error, a wrong cleanup
trace and an additional cancellation error must not certify the captured
console stop.

These are inline library tests, excluded by the default library test gate.
Use the dedicated discovery and execution commands in
[the environment replay regression instructions](INCIDENT_ENVIRONMENT_REPLAY.md#focused-regression-coverage),
including `--lib`, the inline `RUSTFLAGS` override, full feature selection and
nonzero discovery check. The `ops::native_replay::` filter includes these tests;
confirm the `engine_failure_` names are listed and actually executed. A zero-test
success is not replay proof. This requires the supported Rust toolchain, sibling
engine checkout, disk admission and an available remote worker.
