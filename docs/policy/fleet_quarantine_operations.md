# Fleet Quarantine and Revocation Operations

**Section:** 10.8 | **Bead:** bd-tg2

The CLI uses a local FrankenSQLite durable store by default
(`live_control_plane=false`). Configuring `[fleet] control_plane_url` routes
`status`, `reconcile`, `release`, `agent`, and `trust quarantine` through the live
authenticated HTTP coordinator served by `franken-node fleet serve`. The explicit
file transport remains available through the library.

## Enrolled Agent Credentials

The live coordinator can bind each agent credential to one exact node and zone:

```bash
franken-node fleet serve --token-file operator.token \
  --node-credentials-file enrolled-nodes.json --json
```

`--token-file` remains the operator credential. Give each agent a separate random
token through its existing `[fleet] control_plane_token_path`; do not copy the
operator token to agents in this mode. The enrollment file holds SHA-256 pins of
those tokens, computed from the token text without a trailing newline. For
example, generate each token with `umask 077` followed by
`openssl rand -hex 32 | tr -d '\n' > node-a.token`, then obtain its pin with
`sha256sum node-a.token` (or `shasum -a 256 node-a.token` on macOS).

```json
{
  "schema_version": "franken-node/fleet-node-credentials/v1",
  "nodes": [
    {
      "zone_id": "zone-a",
      "node_id": "node-a",
      "token_sha256": "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
    }
  ]
}
```

The operator provisions this file on the coordinator. Each `(zone_id, node_id)`
pair and token pin must be unique, node zones must be concrete (not `all`), and
no node token may equal the operator token. The file is limited to 1 MiB and
1,024 identities. Missing, malformed, empty, or ambiguous enrollment refuses
startup. Pins and bearer tokens are not included in access logs or error text.

| Credential | Read actions | Read nodes | Read whole fleet state | Publish actions | Submit heartbeat |
|---|---|---|---|---|---|
| Operator | All | All | Yes | Yes | Refused in enrolled mode |
| Enrolled agent | Its zone and `all`, in append order | Its own identity only | Refused | Refused | Its exact node and zone only |

Agent initialization continues to validate its authenticated node response.
`fleet status`, `fleet reconcile`, and administration require the operator
credential: they never present a filtered node view as whole-fleet convergence.
An agent may not rename itself, switch zones, acknowledge another node, or
publish a quarantine, release, revocation, or policy action. HTTP still requires
HTTPS for non-loopback coordinator URLs; node identity is authenticated by the
coordinator's credential mapping and the existing bearer transport.

The enrollment is fixed for a coordinator process. Restart after changing pins
or removing a credential. On startup, persisted application checkpoints remain
unacknowledged in HTTP reads until their enrolled nodes submit fresh authenticated
heartbeats. The stored records are preserved. This prevents historical
shared-token heartbeats, a previous coordinator incarnation, or a removed
credential from silently supplying fresh node-authenticated convergence.
The coordinator retains the exact accepted heartbeat; a row changed by another
writer sharing the durable store also needs a new authenticated heartbeat before
its checkpoint can count.
Enrolled nodes that have never heartbeated appear as stale with no checkpoint;
they cannot disappear from the convergence population. Nodes that cannot
authenticate remain pending; an operator token cannot replace their
acknowledgement.

Omitting `--node-credentials-file` retains the existing shared-bearer contract.
Enrolled checkpoints prove which credential submitted an application claim;
they do not prove native-session quiescence, successful effect cleanup, or an
epoch barrier. Those stronger outcomes still require their separate session and
effect evidence.

### Supervisor-signed native drain observations

Each enrolled node can additionally pin the native supervisor's Ed25519 public
key with `supervisor_public_key_hex` (64 lowercase hexadecimal digits) in the
same enrollment record. Provision this key independently from the trusted
installation's protected runtime-evidence root. A key supplied by an incoming
heartbeat is never used as its own trust anchor. The bearer credential still
identifies the node and zone; the extra key authenticates the supervisor that
observed its sessions.

Upgrade the coordinator and other strict checkpoint readers before upgrading
agents that emit this field. An older reader rejects the additional attestation
instead of silently treating it as verified evidence.

Native agents attach `supervisor_attestation` to their drain checkpoints after
re-reading the retained population under the admission lock. The signature binds
the node, zone, drain ID and generation, a commitment to the project root, the
exact ordered action checkpoint, population digest and counts, fence state, and
observation time. It contains no source bytes, raw project path, capability
tokens, or host-effect payloads. Issuance requires recorded application of the
exact action snapshot. Signed admission and outcome receipts authenticate the
underlying accounting. An initial census seal binds the generation's original
ordered session population independently of mutable database fields; deleting
or changing that population cannot produce a new valid observation. Missing
historical receipts remain indeterminate rather than being upgraded to
successful terminal observations.

Native-session admission also recovers signed outcomes when missing database
projections would exhaust the inventory's reserved capacity. It authenticates
the whole pending recovery batch and commits the exact observations together
with the new admission, without issuing replacement receipts. The new session
cannot recover its own historical receipt or release its own reservation.
Missing receipts retain their full reservation; signed unknown outcomes retain
their unknown status. The existing 256 MiB budget and session count limit still
apply, and admission recovery does not release fleet fences. Inventory
inspection remains read-only.

Local file-transport polls retain the complete signed checkpoint in the drain
store. Repeated polls and agent restarts preserve its original `observed_at` and
`signature_hex` when the authenticated accounting is unchanged, including after
later admissions outside a released cohort. Each poll still verifies the census,
signed admission/outcome receipts, and the retained attestation's binding to the
project and drain generation before reuse. Changed accounting creates a new
signed checkpoint; a new action generation starts with its own observation.
Corrupt retained signatures are rejected rather than repaired by re-signing.

HTTP agents explicitly request a fresh supervisor observation for each poll.
This renewal keeps the enrolled transport's freshness and withdrawal checks
intact without replacing an unchanged local checkpoint. A retained local
signature is historical evidence: its original timestamp still controls expiry
and cannot establish current maintenance readiness after it has expired.

With a supervisor key enrolled, an unsigned, altered, foreign-key, future-dated,
or expired drain is refused. A signature expires after the existing 300-second
maximum maintenance observation window; replaying its heartbeat does not extend
that lifetime. Reads and guarded policy publication recheck signature freshness
as well as the configured heartbeat freshness. The coordinator atomically
retains the last authenticated project and drain generation in its durable
store. A degraded heartbeat can withdraw evidence without erasing this history;
restoring readiness requires a fresh supervisor observation after withdrawal.
Coordinator restart still requires a fresh node-authenticated heartbeat, and
changing a node's project requires an explicitly distinct enrolled identity.

Older retained drains without an authenticated initial census remain readable,
but cannot receive a supervisor attestation. The agent reports degraded and
withholds its application acknowledgement until a genuinely new applicable
action snapshot creates a sealed drain. It never retroactively signs an old
database census. Plan this transition before requiring supervisor signatures
for an existing installation.

This is authenticated local supervisor accounting. `fleet_quiescence_certified`
remains false. A released fence does not establish that later sessions are
absent: its fresh signature re-verifies the retained cohort, while later normal
workers remain admitted without being cancelled by every heartbeat. No signature
resolves an unknown external effect. Held maintenance observations and the exact
current action history remain mandatory for guarded policy publication; a
released-cohort observation cannot satisfy that guard. Enrollment records without
the additional key retain their existing bearer-authenticated observation scope.

### Public coordinator epoch-commit proofs

Provision a separate Ed25519 signing key and stable coordinator identity to
enable independently verifiable epoch commits:

```bash
franken-node fleet serve --token-file operator.token \
  --node-credentials-file enrolled-nodes.json \
  --coordinator-id production-east \
  --coordinator-signing-key /operator/coordinator-signing.key --json
```

The signing-key file uses the existing protected Ed25519 key format accepted by
the CLI. Both coordinator options are required together. The coordinator never
derives this key from a bearer token, generates it from database state, or treats
supervisor enrollment as permission to sign its own epoch commits. Provision
the identity and public key independently to auditors. Startup reports the
public key ID, never private key material.

`fleet certify-quiescence` still requires fresh, held, terminal observations from
the complete enrolled population and the exact action history. With the signer
configured, the existing serialized barrier transaction retains a coordinator
authorization over the full evidence and certificate. Only a successful read of
the committed row permits the distinct public commit signature. A prepared
authorization cannot authenticate a committed epoch. After a signed head exists,
an absent or different coordinator signer cannot advance it. Historical
HMAC-only rows remain readable through the existing recovery path but cannot
gain public signing authority retroactively.

The existing barrier endpoint returns `franken-node/fleet-epoch-commit-response/v1`
when a proof is present, while unsigned operation keeps its prior schema. Signed
CLI output uses `franken-node/fleet-quiescence-cli/v2`. To retrieve a committed
proof after a response is lost or the coordinator restarts, use the configured
coordinator URL and operator credential:

```bash
franken-node fleet export-epoch --epoch 8 --json > fleet-epoch-8.json
```

If the epoch number was lost, query the operation ID used with `fleet certify-quiescence --id`:

```bash
franken-node fleet export-epoch --id drain-west --json
```

The coordinator serves these operator-only reads at `GET /v2/fleet/epoch-commits/8` and
`GET /v2/fleet/epoch-operations/drain-west`. An unknown operation returns HTTP 404
for the observed snapshot. An original request still in progress may commit later.
A successful lookup returns the retained
evidence, certificate and deterministic commit proof without advancing the epoch,
releasing admission holds, or refreshing node authentication. Original
observation times remain intact even if the historical evidence has expired.
Node credentials cannot export fleet-wide commit proofs. Restart recovery and
publication-cache repair remain separate from establishing fresh readiness for
another maintenance operation.

Use the independent SDK's `fleet-epoch-commit` format with separately enrolled
coordinator and supervisor anchors to authenticate the result. Its
`epoch_commit_authenticated: true` covers the historical commit;
`current_quiescence_proven` remains false. See
[`NATIVE_SESSION_FORENSICS.md`](../../sdk/verifier/NATIVE_SESSION_FORENSICS.md#independently-authenticated-coordinator-epoch-commits)
for CLI and language-client examples and the exact verification scope.

### Deployment operator and release control scopes

`deploy run` retains the operator project as an additional native-session owner,
including when the approved release is stored outside that project. The release
remains the primary project for source identity, dependency trust, and guest
filesystem authority. `fleet sessions` and native drain accounting in either
project include the same session nonce. The signed admission binds the additional
project, its admission generation, and its observed fleet-policy digest.

Approved releases may also live beneath the operator project, for example at
`releases/1.0.0`. Deployment admission preserves only the exact retained operator
ancestor and enforces its policy separately. It still reads every ancestor's
enrollment: corrupt state, an additional managed directory between the operator
and release, or another managed ancestor above the operator refuses execution.
Ordinary `run` retains its existing refusal to select a narrower project beneath
fleet enrollment. The deployment exception never widens the guest filesystem
root or changes the publisher-approved source graph.

Admission checks both projects' fences and generations in one inventory
transaction. A concurrent hold therefore either includes the admitted worker in
its census or prevents that worker from starting. Both scopes remain under live
observation after startup. Resuming the operator's hold cannot release a separate
hold owned by the release project, and changing a deployment activation cannot
erase a stopped worker's unresolved external effects. Ordinary standalone runs
of the release do not acquire the deployment operator's additional ownership.

Historical admissions without an explicit control-scope census remain readable.
Their additional owners are unknown, so their unresolved obligations remain
visible to every project drain. An older held census that omitted such an
obligation cannot be finalized or freshly attested as complete. Authenticated
terminal evidence can resolve the obligation; an upgrade does not invent an
empty owner list or rewrite a historical signed admission.

## Purpose

Defines the operational policy for fleet-wide quarantine and revocation of nodes, tenants, or zones. These operations are used during security incidents, trust violations, or compliance breaches that require coordinated isolation of affected fleet segments.

## Scope Model

All fleet control operations are scoped to a zone and optional tenant:

- **Zone ID**: Required. Identifies the deployment zone (e.g., `us-east-1`, `eu-west-2`).
- **Tenant ID**: Optional. Narrows the operation to a specific tenant within the zone.
- **Blast radius metadata**: Each operation records `affected_nodes` to track the scope of impact.

**Invariant INV-FLEET-ZONE-SCOPE**: Every quarantine and revocation operation must be scoped to at least one zone.

## Operations

### Quarantine

Isolates a zone/tenant from the fleet. Quarantined nodes continue running but are excluded from trust computations and cannot participate in consensus.

- Produces event `FLEET-001 (FLEET_QUARANTINE_INITIATED)`
- Creates an `IncidentHandle` with status `Active`
- Returns a `DecisionReceipt` with deterministic hash

### Revocation

Permanently revokes trust credentials for a zone/tenant. Three severity levels:

| Severity | Description |
|----------|-------------|
| Advisory | Logged, no enforcement. Operators notified. |
| Mandatory | Credentials revoked. Requires re-enrollment. |
| Emergency | Immediate isolation + credential revocation. |

- Produces event `FLEET-002 (FLEET_REVOCATION_ISSUED)`
- Creates an `IncidentHandle` with status `Active`

### Release

The CLI retires the selected quarantine incident. A release does not clear a
mandatory revocation, a local operator's quarantine, or another active fleet
incident affecting the same target. Trust cards persist a signed
`quarantine_sources` set containing local ownership and each fleet incident's
`(zone_id, incident_id)`. The aggregate `active_quarantine` flag stays true while
any source remains. Ordinary trust-card quarantine mutations affect only local
ownership; they cannot clear a fleet source.
Incident IDs are scoped by zone: use `fleet release --incident <id> --zone <zone>`
when an ID exists in several zones. `--zone all` selects a fleet-wide incident;
an omitted zone is accepted only when the incident is unambiguous.
Releasing the `all` incident preserves a separately scoped incident with the
same ID, and releasing a specific zone preserves the fleet-wide incident.

Local trust-card containment is released separately with an attributed operator
decision:

```bash
franken-node trust release --artifact npm:package-name \
  --operator-id operator-security --reason "local remediation verified" --json
```

`--artifact` also accepts a `sha256:` prefix of at least eight hexadecimal
characters and is mutually exclusive with sentinel `--app`. The release stores
the operator and rationale in the signed card history. Its JSON report identifies
how many local holds changed, how many cards remain quarantined by other owners,
and how many remain revoked. Repeating it is idempotent. It does not publish a
fleet release; use `fleet release` for the separately scoped incident.

- Produces event `FLEET-004 (FLEET_RELEASED)`
- Sets `IncidentHandle` status to `Released`
- **Invariant INV-FLEET-ROLLBACK**: Release reconciles the selected incident's quarantine state while retaining independent containment.

### Status

Returns per-zone fleet health including active incidents, convergence state, and node counts.

### Reconcile

Cleans up released incidents and verifies convergence state consistency across zones.

- Produces event `FLEET-005 (FLEET_RECONCILE_COMPLETED)`

## Convergence Tracking

All fleet operations track propagation convergence:

- `converged_nodes` / `total_nodes` = `progress_pct`
- `eta_seconds` estimated from propagation rate
- Phases: Pending, Propagating, Converged, TimedOut

**Invariant INV-FLEET-CONVERGENCE**: Every operation that affects fleet state must track convergence with progress percentage and ETA.

CLI convergence requires a fresh, healthy node heartbeat carrying an
`applied_actions` checkpoint. Its domain-separated SHA-256 digest and record count
bind the complete immutable action sequence relevant to that node's zone,
including `all` actions. The `fleet-applied-actions/v2` domain also binds append
order: quarantine followed by release cannot share a checkpoint with the reverse
sequence. Historical unordered checkpoints require the agent to reapply the
ordered snapshot before convergence. High quarantine counters, later timestamps, and older
checkpoints cannot prove application of a new action. Historical heartbeats
without a checkpoint remain readable and do not count as converged. A zone with
no registered nodes remains pending.

The live protocol uses `/v2/fleet/*`, `fleet-http-api/v2`, and
`fleet-transport-state/v2`. Upgrade the coordinator and its agents together;
mixed v1/v2 deployments fail closed. A v2 coordinator has no writable v1 routes,
so an old client cannot publish an action or heartbeat before discovering an
incompatible response schema. Existing SQLite and file action/node records
remain readable without conversion; the shared-state version describes the
computed snapshot. Agents must refresh historical application checkpoints.

Reconcile and status roll up the whole relevant snapshot, including policy-only,
revocation-only, and release-only histories. Each applicable node is counted
once, and every explicitly targeted zone must contain an applying node. Missing
zone coverage remains pending with unknown progress; unrelated zones do not
block a scoped history. Only an empty relevant action history is a no-op.

The agent reconciles active quarantines and mandatory revocations on every poll.
Targets absent from the local trust registry remain pending and are retried when
they appear. Actions retain the coordinator's serialized append order through
file and SQLite storage, HTTP delivery, restart, and compaction. Issuer timestamps
and action IDs are not causal ordering: a backdated re-quarantine remains active
after an earlier release, and a subsequently committed release retires only its
own scoped incident. Exact retries of retained action IDs keep their original
position and cannot reapply an old release after a new quarantine. The default
SQLite coordinator retains the complete history. File fallback compaction keeps
every record of an active incident, but removes fully released incidents after
retention; it does not retain tombstones for those expired action IDs. Reusing
an expired incident ID and replaying its removed release is not protected by
file fallback deduplication. Executable `PolicyUpdate` records carry
validated policy contents and a monotonic revision; policy selection is
independent of producer clocks. Historical records containing only field names
remain unsupported: the agent reports degraded health and publishes no
checkpoint. Independent containment actions still proceed.

Each registry effect is durably persisted before its checkpoint heartbeat. A
crash between those writes causes idempotent desired-state reconciliation on
restart; a failed poll clears an earlier checkpoint. The checkpoint represents
the entire applied snapshot, so partial application conservatively remains
non-converged. It is an authenticated agent claim through the existing transport,
not a cryptographic quiescence attestation. With node enrollment enabled, the
coordinator binds the submitted claim to the enrolled node and zone, and requires
a fresh heartbeat after restart. Without enrollment, HTTP authenticates the
shared bearer token and cannot distinguish node identities.

Compaction retains unresolved quarantine history and unexpired incident history;
revocations have no age-based expiry. A full in-memory action log refuses new
publication rather than discarding older containment decisions. Signed ownership
on each trust card lets release find its affected cards after restart, target
metadata changes, or removal of the original action from retained history.
Historical active cards without ownership metadata are treated as locally
quarantined, so a fleet release cannot silently clear an unattributed decision.
Creating a replacement card retains existing quarantine sources and permanent
revocation. A card accepts at most 1,024 independent quarantine sources; reaching
that limit rejects the new mutation without evicting an existing decision.

## Executable Fleet Runtime Policy

`fleet policy publish` distributes restrictions through the configured durable
store or live HTTP coordinator. The policy file contains only executable policy
fields; it cannot select a runtime binary, grant guest write or process
capabilities, replace signing keys, or name a destination path on agents.

For example, save this as `runtime-policy.json`:

```json
{
  "minimum_profile": "strict",
  "max_instructions": 200000000,
  "max_parse_source_bytes": 256000,
  "max_parse_tokens": 32768,
  "block_private_network": true
}
```

Publish and inspect it with:

```bash
franken-node fleet policy publish --zone production --revision 1 --file runtime-policy.json --json
franken-node fleet agent --node-id production-1 --zone production --once --json
franken-node fleet policy status --json
franken-node fleet reconcile --json
```

Run the agent from the managed project's root, where its local trust cards and
runtime policy belong. `--zone all` publishes a fleet-wide floor. A project's
first activation pins its agent zone; changing the agent's zone cannot silently
discard that project's earlier restrictions. Policy publication reports
`activated: false`; the command has published intent and does not claim that an
agent has applied it. Local `fleet policy status` reads the durable activation,
and reconciliation requires the existing exact-snapshot application checkpoint.

### Publish while native admission is held

For a policy transition that requires a drained native population, first publish
an explicit maintenance owner and wait for the agents to hold admission. Keep
the agents running throughout the transition:

```bash
franken-node fleet hold --zone production --id policy-rollout-2 \
  --reason "tighten runtime policy" --wait --json
franken-node fleet policy publish --zone production --revision 2 \
  --file runtime-policy.json --hold policy-rollout-2 --json
franken-node fleet hold --zone production --id policy-rollout-2 \
  --reason "tighten runtime policy" --wait --json
franken-node fleet resume --hold policy-rollout-2 --wait --json
```

The first wait establishes terminal native populations with admission fenced.
The guarded publication then checks that the complete ordered action history
still matches the operator's snapshot and that every participant has fresh,
terminal, fenced observations for its exact action checkpoint. The durable
store performs these checks, appends the executable policy, and retains the
receipt in one WAL transaction. All action and heartbeat writers participate in
the same transaction conflict point, including independent local processes.
Upgrade all store writers before using the guard.

The second wait observes the newly published policy checkpoint while the hold
is still active. Only the explicit resume removes this owner; other owners and
unresolved native obligations still keep admission closed. The policy must name
the hold's exact original zone, including `all` for a global hold. Heartbeats
must be younger than the configured convergence timeout, capped at 300 seconds.
No affected participants, a missing retained node, a resumed owner, stale or
future heartbeats, pending effects, and a changed action history all refuse a
new publication. A failure never falls back to ordinary publication.

Over HTTP, `POST /v2/fleet/policies/guarded` accepts a
`GuardedFleetPolicyPublication` and returns a `FleetGuardedPolicyReceipt`.
Only the operator credential may publish. The coordinator must have node
enrollment configured and checks its own exact node-authenticated heartbeat
view inside the transaction; credentials from the operator or another node
cannot substitute acknowledgements. A coordinator restart requires fresh
node heartbeats before a new guarded publication. Guard requests are bounded
to 512 KiB and receipts to 8 MiB; ordinary route request limits remain 64 KiB.

Guarded CLI output uses `franken-node/fleet-policy-publish-cli/v2` with the
retained receipt in `guarded_publication`. Its `observation_scope` distinguishes
local supervisor observations from enrolled node observations. If the response
is lost, repeat the same policy file, revision, zone, and hold: the original
action and receipt are returned with `already_published: true`, even after a
later resume. This is historical evidence at `accepted_at`, not a new readiness
decision. An action originally published without a guard cannot be certified
retroactively. The receipt is retained transaction evidence, not an independent
publisher signature; `activated: false` and `fleet_quiescence_certified: false`
retain their existing meanings.

Run from the enrolled project authority. Selecting a nested directory, a nearer
package marker, or an absolute file through the library API cannot hide an
enclosing project's enrollment. Such narrower authorities are refused with a
hint to select the enrolled project directory; the runtime does not silently
expand guest filesystem access. The check follows canonical ancestors even when
the invocation directory is inside the project or the target uses a directory
symlink. Incomplete or corrupt ancestor enrollment also blocks admission.

The effective rules are:

| Policy field | Runtime behavior |
|---|---|
| `minimum_profile` | Refuse `run` when the selected profile is weaker. The order is `legacy-risky`, `balanced`, `strict`. An explicit `--policy` or external config cannot bypass the floor. |
| `max_instructions` | Intersect with the local explicit or profile instruction budget on both native execution lanes. |
| `max_parse_source_bytes`, `max_parse_tokens` | Intersect with the local effective per-module parser limits. |
| `block_private_network` | Enforce SSRF blocking, cloud-metadata blocking, and audit emission; remove local network allowlist exceptions. |

Only positive supported budgets are accepted. Unknown fields, invalid profile
names, empty policies, and a digest that does not match the revision and contents
are rejected. These checks also apply to direct HTTP and transport publications.
The SHA-256 content commitment is an integrity binding; it is not an independent
publisher signature. HTTP policy publication requires the configured operator
bearer credential; enrolled node credentials cannot publish control actions.

Revisions increase within each exact action zone. Higher revisions must preserve
or tighten every previously published restriction. Same-revision conflicting
content, rollback, and weakening updates are rejected inside the durable
publication transaction, including concurrent publishers. An exact historical
retry remains idempotent. Global and zone-specific rules intersect; neither can
erase the other's restrictions. There is no policy-relaxation or policy-removal
command in this restrictive distribution path.

On Unix the agent uses bounded, regular metadata files opened through pinned
directory descriptors with symlink following disabled. It commits
`.franken-node/state/fleet-policy-required.json` as a durable write-ahead
high-water mark before atomically replacing `fleet-policy.json`. Both files are
read under the same advisory lock and must agree before execution. A crash
between writes, a missing active document, corruption, or disappearing policy
history blocks new admission. An intact required document plus the same or a
stricter coordinator snapshot allows the agent to repair an interrupted
activation. Existing restrictions remain stored when a coordinator presents
older or missing history. If both documents disappear while the durable
enrollment lock remains, admission and automatic recovery both refuse: an agent
cannot prove the previous high-water mark from replacement coordinator history.
Restore the retained documents from trusted recovery material. Activation is
refused on platforms without this descriptor-relative storage implementation.

`run` applies the policy before trust preflight, the dispatcher binds that
activation to the native worker request, and the worker checks it again before
constructing runtime controls. Supervised deployments additionally intersect the
operator project's active policy with the release project's policy. Minimum
profiles, instruction and parser ceilings, and network restrictions from either
project remain effective. Each project retains its own revision high-water mark;
a newer release policy cannot replace the operator's policy history.

An enrolled worker cannot start after an expected policy disappears or rolls
back. The native supervisor also observes both retained scopes during execution.
A changed effective restriction, missing expected policy, or rollback interrupts
the current worker; it does not hot-reload budgets into an already running guest.
Equivalent newer revisions advance the observation without interrupting the
worker. Interruption and effect accounting still follow the normal native drain
contract, including retained unknown external effects.

## Decision Receipts

**Invariant INV-FLEET-RECEIPT**: Every fleet control operation produces a signed `DecisionReceipt` containing:

- Operation ID
- Operator identity
- Scope (zone/tenant)
- Timestamp
- Deterministic SHA-256 hash of the operation payload

Receipts provide an immutable audit trail for all fleet control decisions.

## Safe-Start Mode

**Invariant INV-FLEET-SAFE-START**: The fleet control API starts in read-only mode. Write operations (quarantine, revoke, release, reconcile) are rejected with error `FLEET_NOT_ACTIVATED` until an operator explicitly calls `activate()`.

This prevents accidental fleet-wide operations during startup or failover scenarios.

## Error Taxonomy

| Code | Description |
|------|-------------|
| FLEET_SCOPE_INVALID | Zone ID is empty or malformed |
| FLEET_ZONE_UNREACHABLE | Target zone cannot be contacted |
| FLEET_CONVERGENCE_TIMEOUT | Propagation did not converge within deadline |
| FLEET_ROLLBACK_FAILED | Release could not fully restore prior state |
| FLEET_NOT_ACTIVATED | Write operation attempted before activation |

## Event Codes

| Code | Name | Description |
|------|------|-------------|
| FLEET-001 | FLEET_QUARANTINE_INITIATED | Quarantine operation started |
| FLEET-002 | FLEET_REVOCATION_ISSUED | Revocation operation started |
| FLEET-003 | FLEET_CONVERGENCE_PROGRESS | Convergence state updated |
| FLEET-004 | FLEET_RELEASED | Quarantine/revocation released |
| FLEET-005 | FLEET_RECONCILE_COMPLETED | Reconciliation sweep completed |
