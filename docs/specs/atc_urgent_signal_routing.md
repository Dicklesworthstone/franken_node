# ATC Privacy-Preserving Urgent Routing for Revocation and Quarantine Signals

- **Bead ID:** `bd-1eot` (Section `10.19` — Adversarial Trust Commons Execution Track)
- **Rust Implementation:** `crates/franken-node/src/federation/atc_secure_aggregation.rs` (`UrgentSignalRouter`)
- **Integration Latency Suite:** `tests/integration/atc_urgent_routing_latency.rs`
- **Telemetry Artifact:** `artifacts/10.19/atc_urgent_routing_telemetry.csv`

## 1. Routing Contract & Latency SLO

High-severity `RevocationHint` and `QuarantineEvent` signals bypass standard
batch aggregation windows and traverse the priority urgent lane while still
preserving privacy envelopes:

- **Priority SLO (`INV-ATC-URGENT-SLO`):** End-to-end urgent routing decision
  latency must stay within `max_routing_slo_ms` (default `250 ms` for critical
  revocation/quarantine broadcasts; breach marks SLO violation and emits an
  alert event).
- **Privacy Envelope Preservation (`INV-ATC-URGENT-PRIVACY`):** Every urgent
  envelope strips forbidden tenant/host/secret metadata fields before route
  selection and carries only minimal indicator hash, severity class, epoch, and
  expiry. Attempting to route an unredacted raw payload fails closed
  (`UnredactedPayloadRejected`).
- **Signed & Replayable Route Decisions (`INV-ATC-URGENT-SIGNED-REPLAY`):**
  Every `UrgentRouteDecision` is canonically serialized (`BTreeMap` ordered) and
  signed with a domain-separated Ed25519 signature (`b"atc_urgent_route_v1:"`).
  Independent verification checks the signature and rejects any mutated route,
  target zone, or stripped privacy flag. Replaying identical `(signal, policy,
  timestamp)` inputs produces bit-identical route decisions and hashes.

## 2. Event Codes

- `ATC-URGENT-001`: Urgent revocation/quarantine signal admitted to fast lane
- `ATC-URGENT-002`: Privacy envelope redaction verified
- `ATC-URGENT-003`: Urgent route decision signed and dispatched within SLO
- `ATC-URGENT-ERR-001`: Unredacted sensitive field detected (fail-closed)
- `ATC-URGENT-ERR-002`: Expired urgent signal rejected
- `ATC-URGENT-ERR-003`: Route decision signature verification failed
- `ATC-URGENT-ERR-004`: Routing latency breached configured SLO
