# ATC Federation Trust Model, Participant Identity Contracts, and Governance Boundaries

- **Bead ID:** `bd-293y` (Section `10.19` — Adversarial Trust Commons Execution Track)
- **Schema:** `spec/atc_participant_contract_v1.json`
- **Registry Snapshot Artifact:** `artifacts/10.19/atc_participant_registry_snapshot.json`
- **Enforcing Rust Modules:**
  - `crates/franken-node/src/federation/atc_participation_weighting.rs`
  - `crates/franken-node/src/federation/atc_reciprocity.rs`
  - `crates/franken-node/src/federation/atc_secure_aggregation.rs`

## 1. Purpose

Defines the machine-readable participant identity contract, trust zones,
attestation tiers, role permissions, and governance boundaries for the
Adversarial Trust Commons (ATC) federation. Every participant action is
authenticated and validated fail-closed: any participant lacking valid
attestation, active trust-zone membership, or authorized role scope is
rejected before entering aggregation, prior updates, or intelligence access.

## 2. Participant Roles

| Role | Can Submit Signals | Can Participate in Aggregation | Can Query Global Priors | Can Emit Governance/Revocation Directives |
|---|---|---|---|---|
| `observer` | No | No | Limited (reciprocity-gated) | No |
| `contributor` | Yes | Yes | Standard/Full (reciprocity-gated) | No |
| `aggregator` | Yes | Yes (cohort coordinator) | Full | No |
| `verifier` | No | Audit-only (proof verification) | Full (proof surfaces) | No |
| `governance_authority` | No | No | Full | Yes (quorum-signed) |

## 3. Identity & Attestation Requirements

Participant identities bind to `ParticipantIdentity` in
`crates/franken-node/src/federation/atc_participation_weighting.rs`:

1. **Unique `participant_id`** matching `^[a-z0-9][a-z0-9._:-]{2,127}$`.
2. **Ed25519 public key** (`ed25519_pubkey_hex`, 64 lowercase hex characters).
3. **Non-empty active `attestations[]`** using one of the four canonical
   `AttestationLevel` tiers (`SelfSigned` = 0.1, `PeerVerified` = 0.4,
   `VerifierBacked` = 0.8, `AuthorityCertified` = 1.0). Participants with zero
   valid attestations or expired attestations fail closed (`INV-ATC-ATTESTATION-REQUIRED`).
4. **Explicit `trust_zone`** (`production_tier1`, `enterprise_federated`,
   `verifier_mesh`, or `sandbox_quarantine`). Cross-zone escalation is denied
   unless explicitly authorized by a quorum-signed governance policy.
5. **Optional `stake` and `reputation` evidence** bounded and validated by
   `ParticipationWeightEngine` (`INV-ATC-STAKE-MONOTONE`, `INV-ATC-NEW-NODE-CAP`).

## 4. Trust Zones & Governance Boundaries

- **Fail-Closed Admission (`INV-ATC-TRUST-FAIL-CLOSED`):** Unauthorized,
  unattested, suspended, or revoked participants receive zero voting/aggregation
  weight (`0.0`) and are rejected from all federation write paths.
- **Role-Zone Separation (`INV-ATC-ROLE-BOUNDARY`):** `sandbox_quarantine`
  participants cannot assume `aggregator`, `verifier`, or `governance_authority`
  roles.
- **Quorum Governance (`INV-ATC-GOVERNANCE-QUORUM`):** Registry membership
  changes, issuer revocation, and trust-zone policy updates require at least
  `quorum_threshold` distinct `governance_authority` signatures and emit a
  deterministic content hash over sorted participant records.
- **Deterministic Serialization (`INV-ATC-REGISTRY-DETERMINISM`):** All maps
  and participant lists are canonically ordered by `participant_id` (`BTreeMap`
  semantics) with domain-separated SHA-256 snapshot digest.

## 5. Verification

- Schema validation against `spec/atc_participant_contract_v1.json`
- Snapshot integrity check on `artifacts/10.19/atc_participant_registry_snapshot.json`
- Sybil/attestation fail-closed enforcement via `scripts/check_atc_participation.py`
  and `crates/franken-node/src/federation/atc_participation_weighting.rs`
- Section gate: `scripts/check_section_10_19_gate.py`
