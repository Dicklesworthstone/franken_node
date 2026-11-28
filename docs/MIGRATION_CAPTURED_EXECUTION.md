# Captured migration test execution

`scripts/migration_validation_runner.py` supports the inventory, bounded test
scheduling, application arguments, working directory, stdin transport, application
environment and output expectations from the native v1 migration test manifest.
It reads the manifest from the bounded input capture, not from a source tree that
may change during execution. Select `stdin_mode` explicitly when sharing manifests
with native migration: the historical standalone default is `pipe`, while the
native validator defaults to `file`. Both retain their existing omitted-field
semantics; replay never silently substitutes one transport for the other.

```json
{
  "schema_version": "franken-node/migration-tests/v1",
  "tests": ["packages/api/check.cjs"],
  "execution": {
    "packages/api/check.cjs": {
      "arguments": ["--format", "json", ""],
      "cwd": "packages/api",
      "stdin": "fixtures/request.bin",
      "stdin_mode": "pipe",
      "environment": {
        "NODE_ENV": "test",
        "APP_MODE": "migration",
        "OPTIONAL_TOKEN": null
      }
    }
  },
  "expectations": {
    "packages/api/check.cjs": {
      "stdout": "fixtures/expected-stdout.bin",
      "stderr": "fixtures/expected-stderr.bin",
      "files": {
        "packages/api/output.json": "fixtures/expected-output.json"
      }
    }
  }
}
```

Save this file at `.franken-node/migration-tests.json` in each measured project.
Test and input paths are canonical, project-relative paths. The example runs
`check.cjs` inside a fresh captured `packages/api` directory, passes three literal
application arguments (including an empty last argument), supplies the exact
captured bytes of `fixtures/request.bin`, and removes `OPTIONAL_TOKEN` from that
test's environment. Create the referenced expectation fixtures with the intended
exact output bytes. Each test and each runtime receive independent workspaces
and environment dictionaries. Filesystem comparison and file expectation targets
remain relative to the whole workspace, not the selected working directory.

Only standalone JS/TS entrypoints are selected. The manifest does not execute
shell commands, package-manager scripts, installation hooks, or runtime options.
`arguments` is an array of literal application strings, not a shell command.
Whitespace, Unicode, empty strings, option-looking values and strings containing
`{test}` or `{arguments}` are preserved without interpolation. Unknown settings,
including the unsupported alias `args`, fail closed.

## Running a comparison

```sh
python3 scripts/migration_validation_runner.py ./original \
  --migrated-project ./candidate \
  --compare-filesystem --json --out ./migration-result.json
```

The default command templates are:

```json
["node", "{test}", "{arguments}"]
["franken-node", "run", "--console-only", "{test}", "--", "{arguments}"]
```

Explicit `--baseline-command` and `--migration-command` JSON arrays select other
trusted executables. Each requires exactly one standalone `{test}` argument.
A nonempty captured argv also requires one standalone terminal `{arguments}`
slot, after `{test}`. The slot expands once to separate literal arguments; it is
not passed to the process as a string. The native default places `--` before
application arguments so they cannot become runtime policy or executable options.
Custom templates are operator-owned and must select their runtime's correct
argument boundary; no runtime-brand inference is used. All test/template pairs
are checked before the first launch. Existing custom templates without an argv
slot remain valid only when every selected test has empty application argv.

The runner does not change native security policy or grant capabilities to make
a test pass. It removes inherited `FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK`
and `FRANKEN_NODE_MIGRATION_FAILURE_DIR` from both guest environments.

Without a manifest, conventional `.test`/`.spec` files and files under `test` or
`__tests__` are discovered, including `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, and
`.cts`, plus `.jsx` and `.tsx`. Supporting `.d.ts`, `.d.mts`, and `.d.cts`
declarations are excluded from implicit discovery and refused as explicit test
entrypoints. Dependencies, VCS metadata, migration backups, and runtime state are not
test inventories. An empty implicit suite remains `NO_TESTS`; an invalid or empty
explicit manifest is an error, not permission to fall back to heuristic tests.

## Bounded concurrent test suites

A top-level `max_concurrent_tests` integer explicitly permits independent test
pairs to overlap. Omission means `1`; supported values are `1` through `4`.
Booleans, floats, null, strings and out-of-range values are rejected before any
runtime launches. For example:

```json
{
  "schema_version": "franken-node/migration-tests/v1",
  "max_concurrent_tests": 4,
  "tests": ["api.test.cjs", "parser.test.cjs", "cli.test.cjs", "storage.test.cjs"]
}
```

Each pair still runs its baseline before its candidate, in separate disposable
workspaces. Pairs are admitted in lexical test order; execution and completion
can interleave. Only a bounded window is submitted, rather than queuing the
entire suite. Up to four direct runtime processes can execute at once, one per
pair. Guest-created descendants are not covered by this process-count bound.
Retained output and staged workspaces scale with the admitted window, not the
number of selected tests. Result rows are sorted by test identity regardless of
completion order. A single owner collects counters and writes the evidence spool.

Ordinary compatibility failures do not hide later tests. An observed execution
infrastructure or evidence-collection error stops admission of new pairs while
already admitted pairs drain under their existing per-leg and shared deadlines.
Operator cancellation reaches every active process supervisor and stops later
legs once observed. The runner joins all owned workers before rechecking runtime
identities, closing the temporary root, or publishing a bundle. Completed and
partial leg observations remain available; skipped and errored tests cannot
produce a successful suite verdict.

Original and candidate manifests must select the same concurrency. Reports carry
an explicit `scheduling` contract, checked against captured manifests on bundle
inspection and replay. Historical reports without it are accepted only as serial
captures. Replay preserves the admitted concurrency and pair ordering, **not the
operating system's interleaving or external-service state**. External databases,
ports and network services are not isolated by workspace copies. Use concurrent
execution only for tests whose external effects may safely overlap. This feature
does not establish the charter's migration-throughput KPI or a fixed speedup.

## Captured stdin transport

An execution entry may set `stdin_mode` to `pipe` or `file` alongside its captured
`stdin` fixture. Transport is observable: a program may inspect file type or seek
its input. The runner does not treat identical bytes through different transports
as the same test request. Explicit null, invalid modes, and explicit `pipe` without
a stdin fixture fail before execution. Without a fixture, omitted mode or `file`
uses the null device, never the operator's terminal or inherited stdin.

`pipe` queues the captured bytes while draining stdout and stderr under the same
process deadline. Empty fixtures still supply a pipe ending at EOF. This supports
EOF-terminated requests, not a terminal or interactive conversation; queued bytes
do not prove guest consumption. Omitted `stdin_mode` retains the standalone
runner's historical pipe semantics, including in old replay capsules.

`file` supplies a fresh read-only, seekable regular-file description at offset
zero for every runtime leg. Input comes from the immutable in-memory capture,
not a fixture reopened from a guest-modifiable staged project. The private staging
path and writable handle are removed before launch; only the read-only input
description is supplied as stdin. File preparation counts against the process
budget, checks cancellation, and closes its handles even when launch fails.
Concurrent tests and repeated runtime legs never share input cursors. Empty file
fixtures stay regular files, not pipes. This is input preparation, not a sandbox
against code executing with the operator's ambient authority.

Per-leg `stdin_transport` evidence reports `file`, `pipe`, or `none`. Bundle
validation checks that evidence against the captured test request; file-mode
captures cannot omit it or claim they used another transport. Historical pipe
and null-device records remain readable without the newer field. Captured bytes
and mode are restored for re-execution without reading the original project.
Timeouts, output limits, unexpected exits and cancellation retain their failure
semantics in both transports. The 1 MiB stdin bound remains unchanged.

## Independent output expectations

Paired agreement alone can accept two runtimes producing the same wrong output.
The optional top-level `expectations` map adds independent, captured oracles for
selected tests. `stdout` and `stderr` name ordinary captured fixture files whose
bytes must match that stream exactly on **each** runtime. Empty fixtures assert
empty output; binary bytes and line endings are not normalized. `files` maps
workspace-relative output paths to captured fixture paths. Output files may be
created during execution and are checked even without `--compare-filesystem`.

An optional `exit_code` asserts a normal process status, for example
`"expectations": {"scripts/reject.cjs": {"exit_code": 7}}` for a CLI rejection.
It must be a JSON integer from 0 through 255; omission requires zero. Null,
booleans, strings, fractions and out-of-range values are rejected. An exit-only
assertion is valid. Expected status and actual status remain separate report
fields; the runner never normalizes an observed nonzero code into zero.

Each fixture is limited to 1 MiB and a test may assert at most 64 output files.
Explicit null assertions, empty per-test expectation objects, unselected test
names, unknown fields, duplicate keys, unsafe paths, missing fixtures and linked
fixtures are rejected before execution. The original and candidate must declare
identical expectations and provide identical fixture bytes. A rewrite cannot
remove an assertion or change its golden data. A guest changing a fixture in its
staged workspace cannot alter the immutable oracle captured before either leg.

File checks pin the workspace directory before the guest starts, then open each
path component relative to retained directory descriptors with symlink following
disabled. Missing files, parent or leaf symlinks, directories, FIFOs, devices and
multiply-linked files are not accepted as regular output evidence. Reads are
bounded, deadline- and cancellation-checked, and verify exact content, length and
file version. These are bounded observations, not an atomic snapshot against an
attacker modifying files outside the supervised process group.

Mismatches are attributed to the baseline or migration leg with
`expected_output_mismatch` or `expected_file_mismatch`; reports omit raw expected
and actual bytes. Every runtime must return the captured expected normal exit
code, both streams must agree exactly, and requested workspace deltas must match.
A different normal code, including zero when a nonzero code was expected, remains
a failure. Signal termination, timeouts, incomplete streams, cancellation and
supervision errors cannot satisfy an exit assertion. The original and candidate
cannot redefine or omit each other's expected status. Admission, signed cohorts,
replay, reduction and fix verification bind report fields to that captured
manifest; a report cannot select its own expected status. Omitted expectations
still require zero exits and preserve comparison-only output behavior.

The oracle observes process termination and complete output. It does not prove
engine-level clean completion or certify an engine failure prefix for incident
replay. Independent stdout/stderr assertions can help distinguish the intended
application rejection from another error that returns the same process status.

## Input and evidence boundaries

The original and candidate must select identical tests and identical execution
settings, including scheduling, stdin transport, application argv and expectation
mappings. Configured stdin and expectation fixture bytes must also match, even
when their paths are unchanged. All of these checks happen before resolving or
launching runtimes. Candidate source rewrites are allowed; changing the test
request is not.

The manifest is limited to 64 KiB and 1,024 tests. Application argv is limited to
128 strings, each at most 4,096 UTF-8 bytes, with an aggregate 32 KiB budget that
includes one OS terminator per argument. The fully expanded runtime command has
a separate 65,536-byte bound. NUL and invalid Unicode arguments are rejected;
argument values are not echoed in validation errors or settings debug output.

Stdin is limited to 1 MiB. Pipe delivery runs concurrently with draining stdout
and stderr; file delivery is prepared under the same process budget. A test that
never reads stdin cannot block the runner indefinitely under ordinary interruptible
I/O. At most 64 application environment overrides are accepted, each value at most
4,096 UTF-8 bytes and all names/values together at most 16 KiB. Runtime, dynamic
loader, and operator-control environment variables cannot be overridden by a
manifest. NUL values and duplicate JSON keys are rejected.

Explicit entrypoints, input files, and working directories must be ordinary
captured objects, not symlinks. Project capture retains its existing rules for
other contained symlinks. Hard-linked regular files are refused because copying
them as independent files would change alias semantics. Distinct original and
candidate project roots may not be nested.

Reports include `runtime_identities`, `runtime_identity_scope`, and
`runtime_identity_rechecked`. Selected executable files must be outside both
input projects. Their bounded SHA-256 identities are measured before and after
the suite, even after an execution error. A changed, missing, unreadable, or
unverifiable executable makes the overall verdict `ERROR`; completed per-test
observations remain available for diagnosis. Reports do not contain raw stdin,
application argument values, environment values, expectation fixture bytes, or
captured stdout/stderr bytes. Operator-supplied command template literals remain
visible in the recorded `commands` arrays and should not contain secrets.

These identities measure the selected file, not the authenticity of a runtime
brand, a shell script's interpreter, or its dynamic libraries. They do not pin
an executable descriptor at launch or detect a replacement restored between the
two measurements. Two roles with the same executable hash are not independent
runtime implementations.

A pass requires the captured expected normal exits and exact output bytes, plus
declared expectations and equal persistent workspace deltas when requested.
Signals, timeouts, or truncated output do not pass. This remains a trusted-project
process comparison, not an OS sandbox, release certificate, deterministic
ambient-environment replay, or proof that network and other external effects
were equivalent.

## Portable captured evidence

Add `--bundle /outside/the/projects/failure.fnmigration` to preserve the exact
captured inputs and retained stdout/stderr, instead of discarding them when the
temporary workspaces close. This is opt-in for both successful and failed runs:

```sh
python3 scripts/migration_validation_runner.py original \
  --migrated-project candidate --compare-filesystem \
  --bundle failure.fnmigration --out validation.json --json
```

The destination must be a new file, outside both projects, in an existing
directory. Publication is private (`0600`), fsynced, atomic and no-clobber. A
concurrent creator is not overwritten. Failure to publish changes the overall
verdict to `ERROR`, while retaining completed test observations.

The stored ZIP contains `manifest.json` and deduplicated `objects/<sha256>`
members. The manifest preserves both source snapshots, file/directory modes,
contained links, runtime identities, execution settings, comparison limits,
per-test effective-environment hashes and the actual report. Binary stdin,
application argv, expectation mappings and fixture bytes are part of the
captured project and its input identity. Raw retained outputs are separate
hash-addressed objects; overflow and timeout outputs retain their incomplete
metadata. The report's `replay_bundle.sha256` measures the complete published archive.

Limits are 512 MiB per archive, 16 MiB per manifest and 60,000 unique objects,
in addition to the existing project and per-stream limits. Bundles contain raw
project files and may contain credentials or other sensitive data from those
files, explicit manifest settings, or program output. Inherited environment
values and executable binaries are not exported. Review the contents before
sharing. SHA-256 detects changes relative to a trusted digest; it is not a
signature, authenticity proof, or proof of equivalent external side effects.

## Verified inspection and real re-execution

Inspection verifies the archive, objects, captured paths and snapshot digests.
It checks each completed test's verdict, severity and divergence list against
both recorded process outcomes, retained stdout and stderr, captured stream
fixtures and the recorded file observations. When workspace comparison was
enabled, it compares both delta summaries and recomputes each digest whose
full change list was retained. It also checks the suite verdict against its
case counts and execution errors. Partial error captures remain inspectable.
Run the following command to inspect a bundle offline.

```sh
python3 scripts/migration_validation_runner.py \
  --inspect-bundle failure.fnmigration --json
```

Re-execution requires a trusted **external** digest from the original report,
plus both commands explicitly supplied by the operator. Commands stored inside
the archive are never implicitly executed. The executable location may change,
but its bytes and permission mode must match; arguments after the executable
must be identical to the recorded command template.

```sh
DIGEST=$(python3 -c 'import json; print(json.load(open("validation.json"))["replay_bundle"]["sha256"])')
python3 scripts/migration_validation_runner.py \
  --replay-bundle failure.fnmigration --expected-bundle-sha256 "$DIGEST" \
  --baseline-command '["node", "{test}", "{arguments}"]' \
  --migration-command '["franken-node", "run", "--console-only", "{test}", "--", "{arguments}"]' \
  --out replay.json --json
```

The command above matches a capture made with the current default templates.
For older captures or custom commands, supply the exact template arrays recorded
in the original report. Both projects, dependencies, binary stdin, application
arguments, independent output oracles and per-test settings are reconstructed
from the verified archive in new private temporary workspaces. The original
project directories are not read and need not exist. Original limits, band,
scheduling, stdin transport and filesystem comparison mode are reused, not
silently overridden.

Before the first guest launch, the recovered input identities, selected runtime
measurements and effective per-test environment hashes must all match. Restore
the original application environment before replay; inherited values are not
available from the archive. There is no option to waive mismatches and still
call the result a reproduction. The existing before/after runtime checks also
apply to the re-executed suite.

Results separate reproduction from compatibility:

| Replay outcome | CLI exit | Meaning |
| --- | --- | --- |
| `REPRODUCED` | 0 | Actual process outcomes, exact stream hashes/counts/completeness, assertion outcomes, and requested workspace deltas match under the verified scheduling and stdin contract. |
| `CHANGED` | 1 | The verified inputs ran, but the observed behavior changed. |
| `ERROR` | 2 | Verification, identity/environment admission, or execution infrastructure failed. |

The original `PASS`/`FAIL` compatibility result and the new
`execution.summary.verdict` remain separate. Reproducing an unexpected exit or an
independent-oracle mismatch does **not** convert a compatibility failure into
success. Timing measurements and relocated temporary paths in report metadata
are excluded from comparison; paths printed by a guest remain literal output
and are **not** normalized. Incomplete/error suites are inspectable but cannot
earn `REPRODUCED`.

Re-execution is real execution of trusted project code, not a sandbox. The
archive does not contain external services, absolute-path files, system time,
entropy, dynamic libraries or a script runtime's interpreter. Those differences
can produce `CHANGED` even when captured inputs and executable files match.
Network and other external effects can occur again. File expectations recheck
the named outputs; without workspace-delta comparison they do not claim identity
of all unasserted filesystem effects. This feature does not claim deterministic
ambient-effect replay or native Node/Franken parity.

The reader rejects compressed/duplicate/unknown archive members, unsafe paths,
symlink escapes/cycles, children beneath links, missing objects and inconsistent
summary/output accounting before execution. It bounds ZIP directory allocation
before invoking the ZIP parser, and never uses archive extraction helpers.
Archive validation is not publisher authentication: obtain the expected digest
from a source trusted independently of the bundle.

## Native migration safe-mode containment

The Linux native migration validator and the standalone Rust migration
executables check the production safe-mode controller before starting any
reference or candidate process. Admission includes the original project and
each selected test's directory ancestry, plus the separately reviewed candidate.
All roles share those retained scopes: activating containment for the candidate
also stops an already running Node or Bun reference. Private staging does not
replace the original operator scope.

Both explicit native manifests and implicit native discovery require selected
entrypoints to be regular captured files. A test-looking symlink refuses the
whole inventory, including when another ordinary test exists; it cannot be
silently skipped into a passing subset or followed into an unchecked scope.

The existing native process supervisor rechecks these controls before spawn,
while a child is silent or blocked on captured pipe input, and while inherited
output pipes drain after the leader exits. An active controller or a malformed,
unreadable, oversized or nonregular state causes refusal, process-group cleanup,
and reaping of the owned leader. Completed peer observations remain diagnostic
evidence; the comparison cannot pass and cannot authorize source installation.
Reviewed apply and checked rewrite also check containment before opening their
writer and again before a new installation. An already recorded request outcome
and explicit rollback recovery remain inspectable without new guest execution.

Replay and reduction retain the current capsule file's local ancestry rather
than trusting historical project paths in an archive. Source-fix verification
additionally retains the live repair project's ancestry. Archived controllers
at selected entry scopes are decoded with the same production controller type
and must also permit execution. Inspection and reproducer export remain
available during safe mode. A controller that completed the normal verified
exit procedure permits execution even when its historical operation flags
still record that safe mode was requested.

These controls are local operator interlocks. They do not authenticate controller
files against a malicious peer with the same filesystem authority, undo guest
effects that happened before a poll, or stop descendants that deliberately
escape the existing process group. They do not change captured-input exclusions
or make staging an OS sandbox. The non-Linux legacy smoke path checks admission
and final state; live polling described here applies to the Linux supervisor.
This section describes the native Rust execution paths; it does not extend the
Python runner's separate cancellation contract below.

## Cancellation and partial evidence

The standalone runner owns SIGINT/SIGTERM for the duration of a CLI invocation.
The first signal is latched rather than raised inside process launch, pipe
handling, or cleanup. Once cancellation is observed, the scheduler admits no
later tests and workers start no later candidate legs. Active process groups
are killed, their direct children are reaped, and already-written stdout/stderr
receive a bounded best-effort drain. All workers join before publication.
Repeated signals do not interrupt this cleanup or change first-signal attribution.

A cancelled invocation exits 130 for SIGINT or 143 for SIGTERM. Its overall
verdict is `ERROR`, with `cancellation.signal` and an `ExecutionCancelled` error;
completed observations are not discarded. An interrupted process is marked
`termination: "cancelled"`, with incomplete streams. An earlier timeout or output
limit remains the recorded process cause if it preceded cancellation. With
`--bundle`, capture still attempts to publish the input snapshots and retained
partial output. With `--out`, the CLI still attempts to publish the JSON report.
Disk or publication failures remain errors; no artifact durability is promised
when publication itself fails. A signal arriving after an archive has already
been serialized does not rewrite that immutable archive: it can describe the
completed execution while the outer invocation reports interruption.

Interrupted bundles can be inspected, but cannot be certified as `REPRODUCED`.
Cancellation during `--replay-bundle` also returns `ERROR`, retains partial
execution diagnostics, and leaves the original bundle unchanged. Pre-cancelled
library calls launch nothing. Libraries may supply a per-call
`CancellationState`; only the CLI installs signal handlers, and restores them
when it returns. Independent library invocations do not share cancellation state.

This is POSIX process-group supervision, not hostile-code containment. It does
not claim termination of descendants that deliberately escape the group, reap
non-child processes, handle SIGKILL/power loss, or bound uninterruptible kernel
I/O. The post-termination drain is limited to 250 milliseconds and the configured
stream byte bound; incomplete streams never become successful comparisons.

Focused regression suites:

```sh
python3 -m unittest discover -s tests -p test_migration_application_arguments.py -v
python3 -m unittest discover -s tests -p test_migration_output_expectations.py -v
python3 -m unittest discover -s tests -p test_migration_scheduling.py -v
python3 -m unittest discover -s tests -p test_migration_stdin_transport.py -v
```

The suites include real subprocess execution, real Node argv/output handling,
fixture replacement and invalid-file rejection, concurrent rendezvous, worker
bounds, signal cleanup, read-only seekable input and portable bundle re-execution.
Python/Python and Node/Node pairs test this runner, not runtime independence or
native-engine compatibility.
