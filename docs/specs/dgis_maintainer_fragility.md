# DGIS Maintainer & Publisher Fragility Model and SPOF Detection

- **Bead ID:** `bd-2jns` (Section `10.20` — Dependency Graph Immune System)
- **Rust Implementation:**
  - `crates/franken-node/src/dgis/fragility_model.rs`
  - `crates/franken-node/src/dgis/spof_detection.rs`
  - `crates/franken-node/src/dgis/fragility_fixtures.rs`
- **Security Suite:** `tests/security/dgis_fragility_spof.rs`
- **Findings Artifact:** `artifacts/10.20/dgis_fragility_findings.json`

## 1. Fragility Factors & SPOF Classes

The DGIS fragility engine evaluates five orthogonal single-point-of-failure
classes over `MaintainerProfile`, `PublisherProfile`, and ingested graph edges:

1. `SingleMaintainer` — sole maintainer (`bus_factor == 1`) controlling at least
   `single_maintainer_threshold` packages (`default = 3`).
2. `KeyPerson` — maintainer responsible for more than `key_person_threshold`
   (`default = 0.10`) of ecosystem monthly downloads.
3. `DependencyChain` — transitive `MaintainedBy -> Depends -> Depends` chain
   whose members are fragile maintainers up to `max_chain_length` (`default = 4`).
4. `OrgConcentration` — organization owning more than
   `org_concentration_threshold` (`default = 0.30`) of distinct namespaces.
5. `OrphanedPackage` — sole maintainer inactive beyond `orphan_threshold_days`.

## 2. Fail-Closed & Hardening Invariants

- **INV-DGIS-SPOF-BOUNDED:** Findings capped at `MAX_SPOF_FINDINGS = 4096`; BFS
  visited set capped at `MAX_BFS_NODES = 65536`.
- **INV-DGIS-SPOF-CONFIG-VALIDATE:** `SpofDetectorConfig::validate` rejects NaN,
  infinite, or out-of-range thresholds fail-closed.
- **INV-DGIS-SPOF-SEVERITY-CLAMP:** All severity scores are finite and clamped
  to `[0.0, 1.0]`, with deterministic serialization and mitigation hints.
