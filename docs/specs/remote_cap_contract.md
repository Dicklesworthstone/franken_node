# RemoteCap Contract (bd-1nfu)

## Purpose

`RemoteCap` is the mandatory authorization primitive for **network-bound trust/control operations**.
It keeps local-only behavior functional while enforcing explicit, auditable grants for remote effects.

## Core Types

### `RemoteCap`

Signed token with:

- `token_id` (deterministic identifier)
- `issuer_identity` (operator/service identity)
- `issued_at_epoch_secs`
- `expires_at_epoch_secs`
- `scope.operations` (allowed remote operations)
- `scope.endpoint_prefixes` (allowed endpoint prefixes)
- `signature` (lowercase hexadecimal Ed25519 signature for the CLI, or HMAC-SHA256 for explicitly paired shared-secret library clients)
- `single_use` (replay-protected one-shot token)

### `CapabilityProvider`

Only issuance path for `RemoteCap`.

- Requires explicit operator authorization.
- Produces `REMOTECAP_ISSUED` (`RC_CAP_GRANTED`) audit event.
- Rejects zero/invalid TTL.

### `CapabilityGate`

Single enforcement point for remote operations.

- Validates presence, signature, expiry, scope, replay, revocation.
- Emits `REMOTECAP_CONSUMED` / `REMOTECAP_DENIED` events.
- Supports `LocalOnly` mode logging via `REMOTECAP_LOCAL_MODE_ACTIVE`.

## Invariants

- `INV-REMOTECAP-REQUIRED`: Every network-bound operation must pass `CapabilityGate::authorize_network`.
- `INV-REMOTECAP-UNFORGEABLE`: No public constructor exists for `RemoteCap`; issuance is provider-only.
- `INV-REMOTECAP-FAIL-CLOSED`: Missing/invalid/expired/out-of-scope/replayed/revoked tokens deny operation.
- `INV-REMOTECAP-SINGLE-CHECKPOINT`: Validation logic is centralized; no scattered ad-hoc checks.
- `INV-REMOTECAP-LOCAL-OPERABILITY`: Local-only operations can run without `RemoteCap`.
- `INV-REMOTECAP-AUDIT`: Every issue/check/revoke path emits structured audit entries with trace IDs.

## Error Codes

- `REMOTECAP_MISSING` (compatibility alias: `ERR_REMOTE_CAP_REQUIRED`)
- `REMOTECAP_OPERATOR_AUTH_REQUIRED`
- `REMOTECAP_TTL_INVALID`
- `REMOTECAP_NOT_YET_VALID`
- `REMOTECAP_EXPIRED`
- `REMOTECAP_INVALID`
- `REMOTECAP_SCOPE_INVALID`
- `REMOTECAP_SCOPE_DENIED`
- `REMOTECAP_REVOKED`
- `REMOTECAP_REPLAY`

## Event Codes

### Canonical

- `REMOTECAP_ISSUED`
- `REMOTECAP_CONSUMED`
- `REMOTECAP_RECHECK_PASSED`
- `REMOTECAP_DENIED`
- `REMOTECAP_REVOKED`
- `REMOTECAP_REVOKE_REFUSED`
- `REMOTECAP_LOCAL_MODE_ACTIVE`

### Legacy compatibility

- `RC_CAP_GRANTED`
- `RC_CHECK_PASSED`
- `RC_CHECK_DENIED`
- `RC_CAP_REVOKED`
- `RC_LOCAL_MODE_ACTIVE`

## Enforcement Surface

### Network Guard Integration

`security/network_guard.rs::NetworkGuard::process_egress(...)` now requires:

- `remote_cap: Option<&RemoteCap>`
- `capability_gate: &mut CapabilityGate`
- `now_epoch_secs`

Capability validation runs **before** policy allow/deny evaluation.

## CLI Contract

Required operator flow:

```bash
# Issue a capability token
franken-node init --profile balanced --out-dir .
franken-node trust sync --force
franken-node remotecap issue \
  --scope network_egress,federation_sync,telemetry_export \
  --endpoint https://api.example.com \
  --endpoint federation://trusted-node \
  --ttl 15m \
  --issuer operator-cli \
  --operator-approved \
  --single-use \
  --json > capability.json

# Verify the token (without consuming single-use tokens)
franken-node remotecap verify \
  --token-file capability.json \
  --operation network_egress \
  --endpoint https://api.example.com/v1/status \
  --json

# Use the token for a network operation (consumes single-use tokens).
# Current CLI is dry-run: it authorizes and may consume the token, but does
# not send HTTP. JSON reports dry_run=true, request_executed=false.
franken-node remotecap use \
  --token-file capability.json \
  --operation network_egress \
  --endpoint https://api.example.com/v1/status \
  --json

# Revoke the token when done
franken-node remotecap revoke \
  --token-file capability.json \
  --json
```

The CLI uses `CapabilityProvider::issue` and enforces explicit operator authorization
and a current revocation frontier. The issuer and verifier select Ed25519 before
reading any token. A shared-secret MAC cannot authorize a CLI operation or revoke
a token. The library's shared-secret provider and gate continue to use HMAC-SHA256.

### Ed25519 wire format

The CLI takes the UTF-8 bytes of `FRANKEN_NODE_REMOTECAP_KEY` if set.
Otherwise it reads and trims the UTF-8 text of the project's
`.franken-node/keys/remotecap-signing.key`, provisioned by `init`. The
printable hex in that file is input as text. Missing, empty, malformed or
weak material fails closed. HKDF-SHA256 extracts with salt
`franken-node.remotecap.v1` and expands with info `ed25519-signing-key`
to a 32-byte Ed25519 seed. Distribute only the resulting public key
to independent verifiers through a trusted channel.

The signature covers the following exact UTF-8 sequence without a newline.
Each `field(x)` is the decimal UTF-8 byte length, a colon and the value.
Each `entries(xs)` concatenates `field(x)` followed by a vertical bar for
every entry in wire order, including the last. Times are decimal seconds
and the final flag is lowercase `true` or `false`.

```text
remote_cap_ed25519_v1:v1|{field(token_id)}|{field(issuer_identity)}|issued={issued_at_epoch_secs}|expires={expires_at_epoch_secs}|ops={entries(scope.operations)}|endpoints={entries(scope.endpoint_prefixes)}|single_use={single_use}
```

Verification requires exactly 128 lowercase hex characters and strict
Ed25519 verification. Revocation authenticates the signed claims before
recording the token ID. It can revoke an already consumed token without
performing another operation. Repeating `init` preserves an explicit
revocation of the default trust-scan grant.

### Security Considerations

- Use `--single-use` for replay protection when tokens are used in untrusted environments
- The `--issuer` field defaults to "operator-cli" but can be customized for audit trails
- Verification with `remotecap verify` rechecks the requested `--operation` and
  `--endpoint` scope without consuming single-use tokens
- `remotecap use` currently authorizes the scoped operation and may consume a
  single-use token; it does not send the HTTP request (`dry_run=true`,
  `request_executed=false` on `--json`)
