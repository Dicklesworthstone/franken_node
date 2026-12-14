# Canonical ATC Federated Signal Schema

- **Bead ID:** `bd-3aqy` (Section `10.19` — Adversarial Trust Commons Execution Track)
- **JSON Schema:** `spec/atc_signal_schema_v1.json`
- **Conformance Vectors:** `artifacts/10.19/atc_signal_vectors.json`
- **Rust Implementation:** `crates/franken-node/src/federation/atc_signal_extractor.rs`
- **Integration Suite:** `crates/franken-node/tests/atc_signal_extractor_integration.rs`

## 1. Signal Classes (`SignalKind`)

| Wire Discriminant | Rust Variant | Domain |
|---|---|---|
| `anomaly_observation` | `SignalKind::AnomalyObservation` | Adversary-graph / runtime anomaly observation |
| `trust_card_delta` | `SignalKind::TrustCardDelta` | Signed trust-card score/state transition delta |
| `revocation_hint` | `SignalKind::RevocationHint` | Local credential/extension revocation indicator |
| `quarantine_event` | `SignalKind::QuarantineEvent` | Quarantine state transition event |

Unknown or disallowed signal classes fail closed with `ATC-EXTRACT-ERR-002` or
`ATC-EXTRACT-002`.

## 2. Canonical Wire Representation & Provenance

Every extracted signal (`AtcLocalSignal`) carries:

- `signal_id`: 64-char lowercase hex SHA-256 computed with domain separator
  `b"atc_signal_v1:"` followed by length-prefixed `trace_id`, length-prefixed
  `kind.as_str()`, and little-endian `source_epoch: u64`.
- `kind`: one of the four `SignalKind` discriminants above.
- `source_epoch`: monotonic control-plane epoch (`u64`).
- `payload_hash`: 64-char lowercase hex SHA-256 computed with domain separator
  `b"atc_signal_payload_v1:"`, little-endian field count, and per-entry
  length-prefixed `(key, value)` pairs in sorted `BTreeMap` order.
- `contributor_pubkey_hex`: contributor identity key hex string.
- `redacted_payload`: deterministic sorted `BTreeMap<String, String>` after
  policy field redaction and hard bounds (`MAX_REDACTED_FIELDS = 64`,
  `MAX_FIELD_NAME_BYTES = 256`, `MAX_VALUE_BYTES = 16384`).
- `trace_id`: echoed correlation ID for deterministic replay.

## 3. Confidence Semantics & Expiry Windows

Federated signal envelopes carried across the ATC wire extend `AtcLocalSignal`
with explicit provenance and validity semantics in `spec/atc_signal_schema_v1.json`:

- `confidence`: finite number in `[0.0, 1.0]` calibrated by local evidence weight.
- `issued_at_epoch` / `expires_at_epoch`: explicit validity window requiring
  `expires_at_epoch > issued_at_epoch` (maximum default TTL 72 epochs for
  routine signals, 6 epochs for urgent revocation/quarantine hints). Expired
  signals fail closed at ingestion.
- `provenance`: binds `contributor_pubkey_hex`, `trace_id`, and `payload_hash`.

## 4. Invariants

- **INV-ATC-EXTRACT-DETERMINISM:** Identical `(raw_event, policy)` inputs produce
  bit-identical `signal_id` and `payload_hash`.
- **INV-ATC-EXTRACT-REDACTION:** Redacted fields never survive into
  `redacted_payload`.
- **INV-ATC-EXTRACT-LENGTH-PREFIX:** Length-prefixed domain hashing prevents
  boundary-shift collisions.
- **INV-ATC-EXTRACT-SIZE-BOUND:** `max_payload_bytes` fails closed.
- **INV-ATC-EXTRACT-KIND-FILTER:** Disallowed kinds fail closed before emit.
