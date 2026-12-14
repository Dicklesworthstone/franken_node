# BPET Signed Lineage Graph Contract

- **Bead ID:** `bd-3rai` (Section `10.21` — Behavioral Phenotype Evolution Tracker)
- **Snapshot Artifact:** `artifacts/10.21/bpet_lineage_snapshot.json`
- **Rust Surfaces:**
  - `crates/franken-node/src/security/bpet/phenotype_extractor.rs`
  - `crates/franken-node/src/security/bpet/evolution_risk_scorer.rs`
  - `crates/franken-node/src/security/bpet/drift_features.rs`

## 1. Lineage Structure

The BPET lineage graph links consecutive package versions `(v_k -> v_{k+1})`,
their signing maintainers, provenance attestations, and `BehavioralGenome`
digests into an acyclic, tamper-evident hash chain:

- **Version Nodes:** Carry `package_name`, `version`, `genome_hash`,
  `maintainer_id`, `published_at_utc`, and `parent_version`.
- **Ownership Transitions:** Maintainer handover edges explicitly record
  `previous_maintainer`, `new_maintainer`, `handover_epoch`, and
  `signing_key_changed` so sleeper-handover campaigns (xz-class) surface
  immediately to `regime_shift_detector.rs` and `hazard_model.rs`.
- **Tamper-Evident Chain (`INV-BPET-LINEAGE-CHAIN`):** Each lineage link hashes
  `domain_sep || prev_link_hash || version || genome_hash || maintainer_id`.
  Cycles, missing parent links (other than genesis), or broken hash chains fail
  closed.
