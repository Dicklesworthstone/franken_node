# Portable native-session forensics

`native-session-forensics` verifies the original product-root-signed admission
and any retained supervisor outcome without the product workspace, engine,
identity capture files, local inventory database, or source tree. It supports
pending admissions, interrupted workers, retained panic evidence, and the other
typed supervisor outcomes. It uses the public product root supplied by the
auditor; an identity inside the export cannot choose its own trust anchor.

```sh
franken-verifier verify --format native-session-forensics \
  --trusted-key-hex "$TRUSTED_PRODUCT_ROOT_PUBLIC_KEY_HEX" \
  < INC-SESSION-UUID.fnforensics.json
```

The export is read from standard input. The existing CLI verdict, artifact
SHA-256, and exit-code conventions apply. Detached signatures,
`--trusted-run-key-hex`, and `--trusted-runtime-key-hex` are not options for this
format: its original signatures are embedded and both use the supplied product
root. The library entry point is
`native_session::verify_native_session_forensics(bytes, trusted_root)`.

## Requiring the intended session

One product root can sign many runs. To require evidence for a specific
admission, retain its session nonce and admission commitment independently
when that run is admitted, then supply both values:

```sh
franken-verifier verify --format native-session-forensics \
  --trusted-key-hex "$TRUSTED_PRODUCT_ROOT_PUBLIC_KEY_HEX" \
  --expected-session-nonce "$EXPECTED_SESSION_NONCE" \
  --expected-admission-sha256 "$EXPECTED_ADMISSION_SHA256" \
  < INC-SESSION-UUID.fnforensics.json
```

The nonce must be a nonzero, lowercase UUID. The commitment is the receipt's
`admission_sha256`: exactly 64 lowercase hexadecimal characters, without a
`sha256:` prefix. It commits to the domain-separated, length-framed admission
described below, including its project, entrypoint, epoch and authority. It is
**not** the plain SHA-256 of the admission JSON or the exported file. Copying
these expected values from the candidate export does not establish an
independent expectation.

The verifier authenticates the complete evidence before comparing its identity.
An otherwise valid export from another admission fails with
`EXPECTED_NATIVE_IDENTITY_MISMATCH`. Missing one of the two options, malformed
values, or using these options with another format fails with
`EXPECTED_NATIVE_IDENTITY_INVALID`. Omitting both preserves unrestricted
verification under the supplied product root.

Rust callers use `NativeSessionExpectedIdentity` and
`native_session::verify_native_session_forensics_with_expected_identity`.
Python's `verify_artifact` accepts `expected_session_nonce` and
`expected_admission_sha256`; JavaScript and TypeScript's `verifyArtifact`
accept `expectedSessionNonce` and `expectedAdmissionSha256`. The language
bindings also compare the returned identity with the caller's expectation.

These pins apply to v1, v2 and v3 exports, including pending admissions and
interrupted or panicked outcomes. They identify the requested admission;
they do not establish that its retained outcome is the newest one. Replay,
quiescence and historical-completeness claims remain unchanged.

## What a successful result means

The verification scope is `authenticated_supervisor_observations`. The result
reports the authenticated session, project, entrypoint, security epoch, outcome
kind, and observed process/effect state. Provider-call counts are present only
when the signed observation supplies a WAL or explicitly observes no admitted
effects. Counts remain `null` for pending, unknown, and final-ledger-only
observations. Final ledger counts and journal completeness have their own
nullable fields.

All results explicitly retain these limits:

- `replay_certified: false`: no guest execution or native replay occurs.
- `quiescence_certified: false`: worker reap, containment observations, and
  provider return markers do not certify completed external effects or fleet
  quiescence.
- `historical_completeness: false`: the export does not establish that it is the
  newest observation, that all sessions were exported, or that an omitted
  outcome does not exist elsewhere.

A valid admission with `outcome: null` reports `outcome_kind: "pending"`. It
does not become successful because a PID vanished, the source files are absent,
or time passed. A validated panic WAL authenticates provider return markers;
it is not a finalized engine ledger. The CLI summary and `Debug` implementations
do not echo panic text, raw WAL entries, or dependency inventory. The export
itself intentionally contains the original evidence and can contain private
paths and diagnostic text.

## Transport and unchanged signatures

The v1 envelope has exactly four fields:

```json
{
  "schema_version": "franken-node/native-session-forensics/v1",
  "admission_json": "<original admission JSON>",
  "admission_receipt": {
    "schema_version": "franken-node/native-session-admission-receipt/v1",
    "session_nonce": "<session UUID>",
    "product_root_key_id": "ed25519:<trusted public key hex>",
    "admission_sha256": "<lowercase SHA-256 hex>",
    "signature_hex": "<original signature hex>"
  },
  "outcome": null
}
```

For a retained outcome, `outcome` is instead an object with `payload_json` and
`signature_hex`. The payload string contains the original ordered signing
object with fields `schema_version`, `session_nonce`, `product_root_key_id`,
`admission_sha256`, and `outcome`; the original signature is carried unchanged.
The payload does not include a signature field, domain prefix, or byte length.

The verifier reproduces the existing receipt protocols. Each frame consists
of the domain bytes below, a big-endian unsigned 64-bit payload byte length,
and the exact payload bytes. The notation `\0` means one zero byte.

| Check | Domain | Payload |
| --- | --- | --- |
| Admission SHA-256 | `franken-node/native-session-admission/v1\0` | Exact UTF-8 `admission_json` bytes |
| Admission Ed25519 signature | `franken-node/native-session-admission-signature/v1\0` | Ordered receipt fields: schema, nonce, product root ID, admission SHA-256 |
| Outcome Ed25519 signature | `franken-node/native-session-outcome-signature/v1\0` | Exact UTF-8 `outcome.payload_json` bytes |

The admission and outcome must name the same session, root, and admission
commitment. The outcome is parsed as the existing typed supervisor observation;
valid signatures cannot excuse impossible state combinations, bad counts,
invalid commitments, noncontiguous WAL sequences, mixed session identities,
unsupported terminal states, or a missing spawn-authority observation needed
to justify a no-effects panic.

## Durable provider admission journal (v2)

An export carrying a retained effect journal uses schema
`franken-node/native-session-forensics/v2` and adds `journal_jsonl`, a string
containing the original newline-delimited signed records. V2 requires that
field; v1 refuses an attached journal. The original admission and outcome
signature protocols remain unchanged. Historical v1 exports remain supported.

`verify_native_session_effect_journal(bytes, trusted_root, expected_nonce,
admission_sha256)` verifies this journal independently. The containing forensic
verifier obtains the expected nonce and admission digest from the authenticated
admission receipt. It returns a separate `durable_journal` summary: record and
event counts, admitted and returned provider calls, the unmatched admission
count, the final retained record commitment, and a `trailing_partial_record`
flag. Existing outcome metadata continues to describe the retained outcome.
In particular, a signed journal with no outcome leaves the session `pending`
and the outcome-derived provider counts `null`.

Each JSONL record has only `payload_json` and `signature_hex`. The payload is
the exact signed JSON object containing, in producer order:

```text
schema_version, session_nonce, product_root_key_id, admission_sha256,
event_index, previous_record_sha256, event
```

The record schema is `franken-node/native-effect-journal-record/v1`. The first
record has index zero, a previous commitment of 64 zeroes, and a `header` event
declaring scope `host_io_provider_calls`, event cap 2,048 and byte cap 4,194,304.
Subsequent `admitted` events carry a contiguous provider-call sequence, effect
kind and request commitment; `provider_returned` must match the one pending
admission before another call can be admitted. A provider call reserves both
events, permitting at most 1,024 admitted calls.

Each payload signature uses domain
`franken-node/native-effect-journal-signature/v1\0`, the big-endian u64 payload
byte length, and the original payload bytes. Each chain commitment is SHA-256
of domain `franken-node/native-effect-journal-record/v1\0`, the big-endian u64
record byte length, and the exact JSONL record bytes **excluding its newline**.
Reordering, omission within the retained chain, changed envelope spelling, or
mixed session/admission bindings fails verification.

A final non-newline suffix can be a torn append. The verifier ignores that
suffix only after authenticating a complete signed header and every preceding
record, and reports `trailing_partial_record: true`. It rejects every malformed
or invalidly signed newline-terminated record. A valid older prefix remains
valid retained evidence; neither its last newline nor a matching chain proves
that no newer records exist.

When an export also contains a signed panic WAL or a complete interrupted WAL,
the durable prefix must agree with that outcome's request identities and
provider-return observations. A no-effects or unspawned outcome cannot carry
durable admissions. An incomplete response drain can end before a journal
append finishes: incomplete or unknown outcomes therefore allow a longer or
more advanced durable prefix, while overlapping request identities must still
agree. These observations remain separately reported.

The journal describes supported host-I/O provider crossings. An admission can
survive cancellation before the provider starts; it is conservatively
indeterminate. A provider return does not certify an external transaction's
completion. Process-spawn operations, direct environment snapshot reads,
guest execution history, and worker cleanup are outside this journal's scope.
Replay certification, quiescence certification and historical completeness
remain false, including for an empty signed header or an all-returned prefix.

## Inspecting authenticated provider-call pages

Request a bounded timeline with `--timeline-from` to inspect retained provider
admissions and return markers. The cursor is one-based and each page contains at
most 32 calls. The default summary output is unchanged.

```sh
franken-verifier verify --format native-session-forensics \
  --trusted-key-hex "$TRUSTED_PRODUCT_ROOT_PUBLIC_KEY_HEX" \
  --expected-session-nonce "$EXPECTED_SESSION_NONCE" \
  --expected-admission-sha256 "$EXPECTED_ADMISSION_SHA256" \
  --timeline-from 1 \
  < INC-SESSION-UUID.fnforensics.json
```

The optional `facts.timeline_page` has scope
`authenticated_host_io_provider_calls`. It contains `first_sequence`,
`next_sequence`, `total_calls`, `journal_head_sha256` and `events`. Continue
with `next_sequence` until it is `null`; retain the original artifact SHA-256,
session/admission identity and journal head when combining pages. The head binds
each page to the same retained signed prefix. It does not establish that the
prefix is the worker's latest history.

Each event exposes these fields:

| Field | Meaning |
| --- | --- |
| `sequence_number` | One-based call position and display cursor. |
| `provider_sequence` | Original zero-based provider sequence, bounded to 0–1023. |
| `effect_kind` | A recognized public host-I/O tag, or `null` for an unknown kind. |
| `effect_kind_sha256` | Plain lowercase SHA-256 of the original kind's exact UTF-8 bytes, including unknown/private kinds. |
| `request_hash` | Original signed `sha256:` request commitment; request contents are withheld. |
| `state` | `provider_returned` or `interrupted_indeterminate`. |

Recognized tags are `fs_read`, `fs_write`, `fs_meta`, `network_send`,
`network_recv`, `network_request`, `random_read` and `env_read`. Unknown kind
text is not echoed. A return marker means the supervisor recorded a provider
return; it does not establish that the operation succeeded, committed, or was
rolled back. An indeterminate call has no return marker in the retained prefix
and may not have started. Pages include no request body, provider result, panic
text or source bytes.

The verifier authenticates every original admission, retained source capsule,
journal record and outcome before selecting a page. Invalid records outside
the requested page still reject the input. Requested admission pins and source
graph witnesses remain mandatory checks. No page upgrades the top-level
replay, quiescence or historical-completeness claims.

A signed header-only journal accepts cursor 1 and returns an empty page.
An absent journal returns `JOURNAL_MISSING`, including older v1 exports whose
outcome contains a WAL but no durable journal. A cursor past the retained call
count returns `TIMELINE_SEQUENCE_OUT_OF_RANGE`; zero or malformed cursors fail
argument validation. A final non-newline journal fragment remains torn and is
ignored, even when it contains an apparent admission or provider-return record.
Only fully authenticated, newline-terminated records supply page rows.

Rust callers use
`native_session::inspect_native_session_forensics(input, trusted_root, expected_identity, graph_report_bytes, timeline_from)`,
where the cursor is `Option<NonZeroUsize>`. Existing summary verification
functions retain their behavior. Python uses `timeline_from=1`; JavaScript and
TypeScript use `timelineFrom: 1`. These options also retain their existing
incident-bundle behavior and remain invalid for other formats. The bindings
check the requested page, every row's public projection, counts and prefix head
against the original input bytes before returning a result; the separately
trusted SDK performs signature verification.

## Sources retained before guest entry (v3)

Frozen and publisher-capsule native launches retain the existing `FNSGCAP1`
source capsule before the supervisor starts the worker. The private,
content-addressed copy is immutable and its identity is included in the
original signed admission as `source_capsule`:

```json
{
  "capsule_digest": "sha256:<domain-separated capsule digest>",
  "graph_input_hash": "sha256:<captured graph commitment>",
  "capsule_bytes": 1234
}
```

The digest is SHA-256 over `franken-node/module-source-capsule/v1\0`, the
unsigned 64-bit **little-endian** capsule length, and the exact capsule bytes.
The admission receipt authenticates this binding using its existing protocol.
Historical admissions omit the field and keep their original signature bytes.

The producer reuses identical private source objects and bounds retained sources
to 256 MiB per protected state root. Partial and orphaned objects still count.
It refuses a new launch when retention is full or conflicting; it never repairs
damaged evidence by overwriting it or silently recapturing the current project.

An export of such an admission uses
`franken-node/native-session-forensics/v3` and includes the required
`source_capsule_base64` field. It may also carry `journal_jsonl` and a retained
outcome, but neither is required: a worker can die before it emits either.
The offline verifier authenticates the original admission, checks the capsule
length and digest, and verifies the capsule's canonical header, path bounds,
conditions, retained file/link digests and payload accounting. The header's
graph commitment and project-relative entrypoint must match the admission.
It never opens the original source tree or extracts or executes these bytes.

The result adds `source_capsule`, a source-free summary of byte and input
counts and the authenticated graph commitment. `graph_hash_recomputed` remains
`false`: the SDK checks retained byte integrity and the signed graph identity;
it does not independently reconstruct module-resolution semantics. The
existing replay, quiescence and historical-completeness flags remain false.
Missing, substituted, truncated or inconsistent retained sources are errors,
including when an exporter tries to strip them and downgrade to v1 or v2.
Source data and base64 are redacted from diagnostic and `Debug` output; the
private export itself contains the retained source code.

### Verify a retained source-graph report

Rust, CLI, Python, JavaScript and TypeScript callers can also supply the graph
report captured for the admitted source capsule. This works before any terminal
outcome exists and after a worker is interrupted. The report must describe the
exact sources already authenticated by the original admission; the verifier never
recaptures the current project.

```sh
franken-verifier verify --format native-session-forensics \
  --trusted-key-hex "$TRUSTED_PRODUCT_ROOT_PUBLIC_KEY_HEX" \
  --expected-session-nonce "$EXPECTED_SESSION_NONCE" \
  --expected-admission-sha256 "$EXPECTED_ADMISSION_SHA256" \
  --graph-report captured-source-graph.json \
  < INC-SESSION-UUID.fnforensics.json
```

The expected session and admission options remain optional as a pair. When
supplied, they retain the same independent enrollment requirement described
above. The verifier authenticates the original admission, source capsule,
durable journal and outcome, and checks these identity pins before interpreting
the report. A valid graph report cannot replace any of these checks.

The report is separately bounded to 32 MiB. The CLI accepts a regular file,
including a symlink to one, with checks on the opened descriptor and the actual
bytes read. The Rust API accepts the report bytes directly:

```rust,ignore
let verified = native_session::verify_native_session_forensics_with_graph_report(
    &export_bytes,
    &trusted_product_root,
    expected_identity.as_ref(), // Option<&NativeSessionExpectedIdentity>
    &graph_report_bytes,
)?;
```

JavaScript and TypeScript use the existing `graphReport` option together with
the independently enrolled product root and, optionally, the retained admission
identity. Python accepts `graph_report` as a string or `Path`:

```javascript
const verified = await verifyArtifact(exportBytes, trustedProductRoot, {
  verifier: trustedVerifierExecutable,
  format: "native-session-forensics",
  graphReport: "captured-source-graph.json",
  expectedSessionNonce: retainedSessionNonce,
  expectedAdmissionSha256: retainedAdmissionSha256,
});
const graph = verified.facts.graph_report;
```

```python
verified = verify_artifact(
    export_bytes, trusted_product_root,
    verifier=trusted_verifier_executable,
    format="native-session-forensics",
    graph_report=Path("captured-source-graph.json"),
    expected_session_nonce=retained_session_nonce,
    expected_admission_sha256=retained_admission_sha256,
)
graph = verified["facts"]["graph_report"]
```

These clients hash the bounded report bytes before invoking the trusted verifier
and require its returned digest to match. They also bind the graph and capsule
commitments to the exact original admission bytes, receipt identity and source
summary. A replaced witness, a mismatched response, an unsolicited graph field
or an omitted requested graph field is rejected. The paired identity options are
forwarded and checked without learning either pin from the candidate export.

This verifies the report's strict schema, canonical graph commitment, retained
input observations, module and resolution targets, edges, and source byte
commitments against the pre-entry capsule. It adds `graph_report` with a
source-free digest and count summary. `graph_report.graph_hash_recomputed` is
`true`; `graph_report.graph_semantics_reconstructed` remains `false`. The
existing byte-only `source_capsule.graph_hash_recomputed` remains `false`.
`report_sha256` identifies the exact supplied report bytes. The summary does
not include graph paths, module specifiers, dependency names or source code.

The verification scope remains `authenticated_supervisor_observations`.
Pending and interrupted observations keep their original process and effect
status. Rehashing the recorded graph does not independently reconstruct resolver
semantics, prove that execution completed, certify remote-effect cleanup or
show that the retained history is complete. The graph's
`declared_fully_resolved` is the producer's declaration, and all existing replay,
quiescence and historical-completeness flags remain false.

Requesting a graph check for an otherwise valid v1/v2 export without sources
fails with `GRAPH_REPORT_MISSING`. A malformed, ambiguous, modified or foreign
report fails with `GRAPH_REPORT_INVALID`; unavailable or nonregular report files
fail with `GRAPH_REPORT_IO`, and oversized CLI files with `INPUT_TOO_LARGE`.
Missing or damaged v3 source data still fails its original schema or source
check. An explicit graph requirement never falls back to byte-only success.
Omitting `--graph-report`, `graphReport` or `graph_report` preserves the existing
output without a `graph_report` field. In TypeScript the field is available only
on v3 source-backed facts, and its optional type requires callers to check that
the explicitly requested commitment is present.

## Bounded, unambiguous parsing

The complete v1 export is limited to 16 MiB, v2 to 32 MiB and v3 to 96 MiB.
The v3 source capsule is limited to 40 MiB plus its 12-byte prefix: at most
8 MiB of canonical header and 32 MiB of retained payload, with at most 1,024
input observations. Its base64 transport must be canonical. Admission JSON is
limited to 4 MiB, and the
outcome signing payload to 5 MiB plus 1 KiB of receipt framing. WAL evidence
retains the producer's 4 MiB and 2,048 event limits; a completed provider call
consumes two events. Panic message text retains the 4,096-byte limit, original
byte count, truncation flag, and SHA-256 commitment.

The durable journal has a separate 4 MiB total limit and a 4 KiB limit per
record, excluding its newline, including a final partial record. At most 2,048
effect events follow the signed header. Duplicate members and unknown fields
are rejected in both each record envelope and its embedded payload. The CLI
reads at most 96 MiB and then applies the schema's narrower limit; diagnostics
and `Debug` output do not echo raw journal data.

Duplicate object members are rejected recursively in the envelope and in each
embedded JSON document before typed deserialization. Unknown fields,
unsupported schemas, malformed identities, missing required fields, explicit
`panic_evidence: null`, truncated input, and trailing JSON data are rejected.
An absent panic-evidence field remains compatible with older signed outcomes.
Error output uses bounded diagnostic codes without echoing evidence contents.

## Independently enrolled fleet supervisor observations

The `fleet-quiescence-observations` format consumes the existing
`fleet certify-quiescence --json` output or the raw
`franken-node/fleet-http-api/v2` epoch-barrier response. It verifies every
supervisor's original Ed25519 drain signature against a separately supplied
enrollment policy. This makes the fleet's retained, held session populations
auditable without importing the product, opening its databases, contacting the
coordinator, or running guest code.

```sh
franken-verifier verify --format fleet-quiescence-observations \
  --trusted-fleet-policy /auditor/fleet-policy.json \
  < fleet-quiescence.json
```

This format takes its multiple public-key anchors from the policy file; it
does not take `--trusted-key-hex`. Obtain the policy independently from the
untrusted evidence. Never construct it by copying a response's embedded keys,
participant list or action hashes into a new supposedly trusted policy.

The Python and JavaScript clients use the same separate policy file and
verify its exact byte commitment in the CLI result:

```python
from pathlib import Path
from franken_verifier import verify_artifact

verified = verify_artifact(
    Path("fleet-quiescence.json").read_bytes(),
    None,
    verifier="/opt/franken-verifier/bin/franken-verifier",
    format="fleet-quiescence-observations",
    trusted_fleet_policy="/auditor/fleet-policy.json",
)
```

```javascript
import { readFile } from "node:fs/promises";
import { verifyArtifact } from "./franken_verifier.mjs";

const verified = await verifyArtifact(await readFile("fleet-quiescence.json"), null, {
  verifier: "/opt/franken-verifier/bin/franken-verifier",
  format: "fleet-quiescence-observations",
  trustedFleetPolicy: "/auditor/fleet-policy.json",
});
```

The policy schema is `franken-verifier/fleet-quiescence-policy/v1`:

| Field | Independent expectation |
| --- | --- |
| `evaluation_time` | Trusted evaluation time with a four-digit year and non-leap seconds, in canonical UTC RFC3339 ending in `Z` |
| `max_observation_age_secs` | Positive freshness limit, at most 300 seconds |
| `expected_action_log` | Full reviewed ordered action log's `action_count` and lowercase `actions_sha256` |
| `expected_pre_epoch` | Expected response context; this field is not authenticated by a supervisor signature |
| `expected_trace_id` | Expected request context |
| `participants` | Complete enrollment, strictly sorted by `(zone_id, node_id)` |

Each participant supplies `zone_id`, `node_id`, the independently enrolled
`supervisor_public_key_hex`, `project_root_sha256`, a positive retained
`minimum_generation`, `expected_applied_actions` (the reviewed per-zone ordered
action checkpoint), and sorted, unique `expected_active_hold_ids`. Nodes in the
same zone must have the same expected action checkpoint and active hold owners.
The policy must list 1–1,024 concrete node/zone identities. Empty populations,
duplicate identities, weak Ed25519 keys and wildcard `all` participants are
refused. The caller derives its checkpoint and hold pins from its own reviewed
action history; this SDK reader does not reconstruct that history.

The verifier rejects missing or extra participants, renamed identities, stale
or future observations, foreign project roots or signing keys, older drain
generations, changed action checkpoints or hold owners, pending or indeterminate
sessions, released admission fences, and certificate summaries that disagree
with the signed observations. Refreshing a heartbeat or changing an unsigned
certificate timestamp cannot renew an expired supervisor signature. Freshness
is checked against the caller's evaluation time as well as the response's
claimed observation time. Counts use checked arithmetic; they cannot wrap when
the full population is aggregated.

Successful CLI results use scope `authenticated_fleet_supervisor_observations`
and include source-free counts, evidence and policy commitments, evaluation and
observation times, and these explicit facts:

- `supervisor_signatures_verified: true`
- `expected_population_complete: true`
- `expected_action_context_matched: true`
- `epoch_commit_authenticated: false`
- `current_quiescence_proven: false`

The last two limits are essential to this observations-only wire contract.
Legacy responses contain no public coordinator signature over the epoch
certificate; their durable HMAC-authenticated state is not a public trust anchor.
This format also accepts signed commit envelopes, but deliberately keeps its
observations-only scope. It does not authenticate the coordinator, prove the
action log's history, independently inventory all processes or remote effects,
or show that holds remain active after the signed instant.
`expected_population_complete` refers to the caller's supplied enrollment.
The JSON CLI emits aggregate session counts as decimal strings to preserve
full `u64` precision in JavaScript, and includes
`trusted_policy_input_sha256` over the exact policy-file bytes.

The response is capped at 8 MiB and the separate policy at 1 MiB. Duplicate
members and unknown fields fail before verification; diagnostics do not echo
untrusted node IDs, source paths, keys or evidence. Rust callers use
`fleet_quiescence::parse_fleet_quiescence_policy(bytes)` followed by
`fleet_quiescence::verify_fleet_quiescence_observations(response, &policy)`.
The protocol-only fixture in
`tests/fixtures/fleet_quiescence_observations.json` contains independently
generated signatures for two supervisors; it is not evidence of live fleet
execution or a completed distributed acceptance campaign.

## Independently authenticated coordinator epoch commits

The `fleet-epoch-commit` format verifies the retained coordinator commit in
addition to all supervisor, enrollment, action, count and freshness checks above.
It accepts `franken-node/fleet-epoch-commit-response/v1` from the HTTP API and
`franken-node/fleet-quiescence-cli/v2` from either `fleet certify-quiescence --json`
or `fleet export-epoch --epoch N --json`. Legacy unsigned responses fail with
`FLEET_EPOCH_PROOF_MISSING`; this format never falls back to observations-only
verification.

Supply the coordinator's identity and Ed25519 public key from independent
enrollment, alongside the existing supervisor policy:

```sh
franken-verifier verify --format fleet-epoch-commit \
  --trusted-fleet-policy /auditor/fleet-policy.json \
  --trusted-coordinator-id production-east \
  --trusted-coordinator-key-hex "$ENROLLED_COORDINATOR_PUBLIC_KEY" \
  < fleet-epoch.json
```

The coordinator key is separate from HTTP bearer credentials and supervisor
roots. Do not accept the candidate artifact's advertised key as enrollment.
The policy's `expected_pre_epoch` and `expected_trace_id` must match the signed
certificate; the committed epoch must be exactly the expected predecessor plus
one, without overflow. Rust callers pass a `FleetCoordinatorTrust` to
`fleet_quiescence::verify_fleet_epoch_commit(response, &policy, &coordinator)`.

```python
verified = verify_artifact(
    Path("fleet-epoch.json").read_bytes(),
    None,
    verifier="/opt/franken-verifier/bin/franken-verifier",
    format="fleet-epoch-commit",
    trusted_fleet_policy="/auditor/fleet-policy.json",
    trusted_coordinator_id="production-east",
    trusted_coordinator_public_key_hex=enrolled_coordinator_public_key,
)
assert verified["facts"]["epoch_commit_authenticated"] is True
assert verified["facts"]["current_quiescence_proven"] is False
```

```javascript
const committed = await verifyArtifact(await readFile("fleet-epoch.json"), null, {
  verifier: "/opt/franken-verifier/bin/franken-verifier",
  format: "fleet-epoch-commit",
  trustedFleetPolicy: "/auditor/fleet-policy.json",
  trustedCoordinatorId: "production-east",
  trustedCoordinatorPublicKeyHex: enrolledCoordinatorPublicKey,
});
```

Successful results use scope `authenticated_fleet_epoch_commit` and facts schema
`franken-verifier/fleet-epoch-commit/v1`. They retain the observation facts, set
`epoch_commit_authenticated: true`, and add the independently pinned
`coordinator_id`, `coordinator_key_id`, exact decimal-string `committed_epoch`,
`transition_id`, and `statement_sha256`. The last field hashes the canonical
signed statement. Aggregate counts and the committed epoch preserve all 64 bits
in the CLI and language bindings; Rust returns native `u64` values.

The proof carries two Ed25519 signatures over the same canonical statement:
authorization retained inside the durable epoch transaction, and a separate
commit signature issued only after the committed row is read back. The domains
are `franken-node/fleet-epoch-authorization-signature/v1\0` and
`franken-node/fleet-epoch-commit-signature/v1\0`. Each signs its domain bytes,
the eight-byte big-endian statement length, and the compact recursively
key-sorted statement JSON. An authorization signature cannot serve as a commit
signature. The statement binds the coordinator identity/key, predecessor and
committed epochs, transition and trace IDs, and a domain-separated SHA-256 of
the exact canonical JSON array `[evidence, certificate]`. Duplicate members are
rejected before canonicalization, and timestamp spellings are committed before
typed timestamp normalization.

Export preserves the original evidence and certification time. Evaluate a
historical export at a separately trusted historical time appropriate to the
policy; exporting or re-signing cannot make stale supervisor observations fresh.
`current_quiescence_proven` remains false. The authenticated coordinator attests
that the retained epoch committed; this does not independently audit its storage,
reconstruct the full epoch/action history, or prove that admission holds remain
active now. The fixture `tests/fixtures/fleet_epoch_commit.json` was signed
independently using Node's Ed25519 implementation and includes canonical digest
expectations. It exercises the wire protocol, not a live multi-node campaign.

## Independently verify compacted native sessions

`ops session-inventory compact --archive-dir ...` retains completed clean
sessions in a product-root-signed archive. The standalone Rust SDK, CLI, and
Python and JavaScript/TypeScript clients support
`franken-node/native-session-cold-archive/v1` and
`franken-node/native-session-cold-archive/v2` without the product database or
the original session files. V2 also retains each session's original signed
runtime identity:

```sh
franken-verifier verify --format native-session-cold-archive \
  --trusted-key-hex "$ENROLLED_PRODUCT_ROOT_PUBLIC_KEY" \
  --expected-archive-root-sha256 "$RECORDED_ARCHIVE_MERKLE_ROOT" \
  < native-session-archive.json
```

Supply the root public key from independent enrollment. The optional expected
Merkle root is a raw, lowercase, 64-character SHA-256 recorded separately from
the candidate archive. It pins the ordered session population. It does not pin
operator text or the archival timestamp, which may be re-attested over the
same population. `artifact_sha256` and `facts.archive_sha256` identify the exact
transported bytes.

To locate an individual run after compaction, supply the session nonce and
`admission_sha256` from its original admission receipt. This works for v1
and v2 archives, including when the operator has retained only the receipt and
the archive. The verifier checks every leaf and the signed population before
returning the matching leaf commitment in `facts.matched_session`.

```sh
franken-verifier verify --format native-session-cold-archive \
  --trusted-key-hex "$ENROLLED_PRODUCT_ROOT_HEX" \
  --expected-session-nonce "$RECORDED_SESSION_NONCE" \
  --expected-admission-sha256 "$RECORDED_ADMISSION_SHA256" < archive.json
```

Both admission flags are required together. Add `--expected-archive-root-sha256`
when the particular archive population also matters. A different admission
signed by the same product root fails the lookup. The Rust entry point is
`native_session::verify_native_session_cold_archive_with_expected_admission`.

Rust callers use `native_session::verify_native_session_cold_archive(bytes,
&trusted_root)` or
`native_session::verify_native_session_cold_archive_with_expected_root(bytes,
&trusted_root, expected_merkle_root)`.

The language clients use the same explicit product root and optional population
pin. Keep the input as original bytes so that full-width admission integers and
the transport digest remain exact:

```python
verified = verify_artifact(
    archive_bytes,
    enrolled_product_root_hex,
    verifier="/trusted/bin/franken-verifier",
    format="native-session-cold-archive",
    expected_archive_root_sha256=retained_population_root,
)
assert verified["facts"]["original_receipt_signatures_verified"] is False
```

```typescript
const verified = await verifyArtifact(archiveBytes, enrolledProductRootHex, {
  verifier: "/trusted/bin/franken-verifier",
  format: "native-session-cold-archive",
  expectedArchiveRootSha256: retainedPopulationRoot,
});
if (verified.format === "native-session-cold-archive") {
  const replayCertified: false = verified.facts.replay_certified;
  console.log(verified.facts.session_count, verified.facts.merkle_root_sha256);
}
```

Both clients reject malformed or misapplied root pins before launching the
verifier. They require the returned scope, root identity, digest encodings,
population bounds, verified-identity count and false proof flags to match the archive contract. Returned
archive facts must bind to the exact supplied bytes, and a requested population
root must match even if a faulty verifier ignores the command-line option.

Verification rejects duplicate JSON members, unknown fields, duplicate session
nonces, entry/root identity disagreement, invalid admission paths and metadata,
and outcomes that are not completed, worker-reaped, non-panic observations with
a consistent final-ledger summary and zero denied/failed effects. It recomputes
each leaf from the producer's ordered typed JSON, including UTC timestamp
normalization and historical optional-field omission. Leaf components use
eight-byte big-endian UTF-8 byte lengths. Merkle nodes hash the lowercase hex
children separated by `:`, duplicating the final child at each odd level.
The strict Ed25519 signature authenticates the domain-prefixed ordered archive
metadata; this signature protocol has no length prefix.

For v2, verification also authenticates each original runtime identity against
the enrolled product root and its admission's session nonce and security epoch.
The v2 leaf binds those exact identity bytes alongside the admission and outcome
under a distinct leaf domain. A valid archive signature cannot replace a missing
or invalid original identity. V1 archives remain supported with their original
leaf protocol and refuse an attached identity; changing only the schema label
cannot upgrade their evidence.

Success uses scope `authenticated_archived_supervisor_observations`. Returned
facts contain the trusted root identity, archive timestamp, session count,
source-bound session count, `identity_captures_verified`, Merkle root, and exact
archive digest. `identity_captures_verified` is zero for v1 and equals
`session_count` for v2. Both language clients reject missing, noninteger or
schema-inconsistent counts. Facts omit
operator text, project paths, dependency names, and individual session records.
Captured paths are never opened.

Both archive versions contain a compaction-time admission/outcome statement.
V2 additionally carries original signed runtime identities, but neither version
includes the original signed admission/outcome receipts, source capsule bytes,
final effect ledger, or durable effect journal. Therefore `original_receipt_signatures_verified`,
`replay_certified`, `quiescence_certified`, and `historical_completeness` remain
false. A source-binding count only describes retained commitments. An archived
clean supervisor outcome does not independently prove external-effect cleanup,
historical completeness, current freshness, or current revocation status.

The SDK accepts at most 64 MiB of archive JSON and 16,384 sessions, with canonical
admission/outcome limits of 4 MiB and 5 MiB per entry.
Use smaller `--max-sessions` compaction batches to stay within those bounds.
Oversized input fails with `INPUT_TOO_LARGE`; wrong population pins fail with
`EXPECTED_ARCHIVE_ROOT_MISMATCH`. Missing or unauthentic original v2 identities
fail with `ARCHIVE_IDENTITY_CAPTURE_INVALID`. Signature, session, leaf, and Merkle failures
have distinct stable codes without captured values in diagnostics.

`tests/fixtures/native_session_cold_archives.json` contains synthetic protocol
vectors generated independently with Python `hashlib` and `cryptography` using
the public RFC 8032 test key. It covers singleton and odd-sized trees, alternate
timestamp spellings, full-width integers, Windows paths, historical option
omission, and validly signed semantic failures. It establishes wire-protocol
compatibility, not live compaction or recovery qualification. Independently
Node-signed language-client vectors also cover v2 identity signatures, nonce and
epoch bindings, population pins, and refusal of identity injection into v1.

### Export one archived session without disclosing its neighbors

`franken-node incident capture --from-session UUID --out session.json --json`
first exports the original per-session receipts when available. After clean
session compaction has retired those receipts, it exports a selective Merkle
membership proof from the protected cold archive. Moving the operator's archive
copy does not remove this capability. Existing conflicting hot records, invalid
archive signatures or content addresses, and missing committed sources fail
closed; export never repairs or signs evidence.

The JSON command report identifies the resulting `format`. For an archived
session it is `native-session-archive-proof`:

```sh
franken-verifier verify --format native-session-archive-proof \
  --trusted-key-hex "$ENROLLED_PRODUCT_ROOT_HEX" \
  --expected-session-nonce "$RECORDED_SESSION_NONCE" \
  --expected-admission-sha256 "$RECORDED_ADMISSION_SHA256" \
  --expected-archive-root-sha256 "$RECORDED_ARCHIVE_MERKLE_ROOT" \
  < session.json
```

An operator with a saved archive and the standalone verifier can export a proof
offline. Supply the public key and admission identity from trusted records. Add
the archive root to select a particular archived population.

```sh
franken-verifier extract-archive-proof \
  --trusted-key-hex "$ENROLLED_PRODUCT_ROOT_HEX" \
  --expected-session-nonce "$RECORDED_SESSION_NONCE" \
  --expected-admission-sha256 "$RECORDED_ADMISSION_SHA256" \
  --expected-archive-root-sha256 "$RECORDED_ARCHIVE_MERKLE_ROOT" \
  < backup.json > session.json
```

The command authenticates the complete archive before writing the proof to
stdout. A rejected input exits nonzero and writes its diagnostic to stderr.
The proof can be passed directly to the verification command above.

The standalone Rust API is
`native_session::verify_native_session_archive_proof(bytes, &trusted_root,
expected_admission, expected_root)`. Callers with a complete archive can create
the same proof using `create_native_session_archive_proof`. Creation authenticates
the entire input archive before selecting a session; it needs only the enrolled
public key and never creates a signature. The proof retains the original signed
archive metadata, the selected admission/outcome and optional v2 identity, its
leaf index, and at most fourteen sibling hashes. Other sessions' paths, sources,
admissions and outcomes are excluded. Signed operator/reason metadata and the
selected session's own private fields remain in the artifact.

Verification binds the path's length and odd-node duplication to the signed
population count, checks the original archive signature and selected leaf, and
optionally pins the independently retained admission and Merkle root. Its scope
is `authenticated_archived_session_membership`. `archive_session_count` reports
the signed count; `archive_population_verified` remains false because this
selective verifier did not receive the other sessions. Original admission/outcome
signature verification, replay, quiescence and historical completeness also
remain false.

The Python and JavaScript/TypeScript clients accept the same format and pins.
Keep the proof as its original bytes; the clients check that the verifier's
proof digest matches the supplied artifact and preserve the narrow membership
scope:

```python
verified = verify_artifact(
    proof_bytes,
    enrolled_product_root_hex,
    verifier="/trusted/bin/franken-verifier",
    format="native-session-archive-proof",
    expected_session_nonce=recorded_session_nonce,
    expected_admission_sha256=recorded_admission_sha256,
    expected_archive_root_sha256=retained_population_root,
)
assert verified["facts"]["archive_population_verified"] is False
```

```typescript
const verified = await verifyArtifact(proofBytes, enrolledProductRootHex, {
  verifier: "/trusted/bin/franken-verifier",
  format: "native-session-archive-proof",
  expectedSessionNonce: recordedSessionNonce,
  expectedAdmissionSha256: recordedAdmissionSha256,
  expectedArchiveRootSha256: retainedPopulationRoot,
});
if (verified.format === "native-session-archive-proof") {
  console.log(verified.facts.matched_session.session_nonce);
}
```

## Independently verify compacted drain history

`franken-node ops session-inventory compact-drains` produces a
`franken-node/native-session-drain-cold-archive/v1` archive containing released,
superseded fleet drain generations. The independent verifier authenticates
these archives without the product database or access to any captured path.
Supply the product root from independent enrollment; the public key carried by
the archive is never an authority by itself.

```sh
franken-verifier verify --format native-session-drain-archive \
  --trusted-key-hex "$ENROLLED_PRODUCT_ROOT_PUBLIC_KEY" \
  --expected-drain-archive-sha256 "$RETAINED_ARCHIVE_SHA256" \
  < drain-archive.json
```

The optional expected digest is a lowercase, 64-character SHA-256 of the exact
archive bytes, retained separately from the candidate. It pins metadata and
serialization as well as the archived population. Whitespace changes therefore
change this pin even when the signed statements are otherwise equivalent.
A matching pin cannot make an unauthentic archive pass verification.

Rust callers use
`fleet_quiescence::verify_native_session_drain_archive(bytes, &trusted_root, expected_sha256)`.
The third argument is `None` when no transport digest has been retained.
The CLI and language clients use the same independent Rust verification path:

```python
verified = verify_artifact(
    archive_bytes,
    enrolled_product_root_hex,
    verifier="/trusted/bin/franken-verifier",
    format="native-session-drain-archive",
    expected_drain_archive_sha256=retained_archive_sha256,
)
assert verified["facts"]["original_census_signatures_verified"] is True
assert verified["facts"]["current_quiescence_proven"] is False
```

```typescript
const verified = await verifyArtifact(archiveBytes, enrolledProductRootHex, {
  verifier: "/trusted/bin/franken-verifier",
  format: "native-session-drain-archive",
  expectedDrainArchiveSha256: retainedArchiveSha256,
});
if (verified.format === "native-session-drain-archive") {
  const currentQuiescence: false = verified.facts.current_quiescence_proven;
  console.log(verified.facts.drain_count, verified.facts.project_count);
}
```

Verification checks the archive envelope and entry commitment, strict entry
ordering, unique drain IDs and project generations, and consistent released
state. It independently verifies each original signed census, recomputes the
session population and project commitments, and authenticates the retained
terminal checkpoint under the same enrolled root. The checkpoint must cover
the exact original action snapshot and session population, with all admitted
sessions terminal, no pending or indeterminate sessions, no held fence and no
outstanding maintenance owners. Missing original signatures cannot be replaced
by a new outer archive signature.

The reader rejects duplicate and unknown JSON fields, including inside the
retained `state_json` strings. It bounds archives to 16 MiB and 16,384 drains,
validates project-path spelling without opening it, and preserves the producer's
ordered serialization and domain-separated length framing. The language
clients independently check returned digest, signer, counts, scope and proof
flags and reject pins applied to other evidence formats.

Success has scope `authenticated_historical_released_drains` and facts schema
`franken-verifier/native-session-drain-archive/v1`. Facts include the enrolled
signer and key ID, archive timestamp, exact archive digest, drain and project
counts, and both `original_census_signatures_verified` and
`original_terminal_signatures_verified` set to true. Facts omit project paths,
node and zone identities, session nonces, operator identity and reason.

These are authenticated historical local observations. The verifier does not
apply a freshness window or inspect current runtime state. It always returns
`current_quiescence_proven=false`, `historical_completeness=false`, and
`latest_generation_retention_proven=false`. Retaining newer generations in the
active database is a compactor invariant that an isolated archive cannot prove.

Malformed input, inconsistent drains, wrong authority, invalid original census
or terminal signatures, and digest mismatch have distinct stable
`DRAIN_ARCHIVE_*` error codes with redacted diagnostics. The CLI rejects oversized
stdin with `INPUT_TOO_LARGE` before decoding; the Rust API uses
`DRAIN_ARCHIVE_INPUT_TOO_LARGE` for its own bound. A malformed CLI digest pin uses
`EXPECTED_DRAIN_ARCHIVE_DIGEST_INVALID`.
