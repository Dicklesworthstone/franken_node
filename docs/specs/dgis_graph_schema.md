# DGIS Canonical Dependency & Topology Graph Schema

- **Bead ID:** `bd-b541` (Section `10.20` — Dependency Graph Immune System)
- **JSON Schema:** `spec/dgis_graph_schema_v1.json`
- **Conformance Vectors:** `artifacts/10.20/dgis_graph_schema_vectors.json`
- **Rust Implementation:**
  - `crates/franken-node/src/dgis/graph_ingestion.rs`
  - `crates/franken-node/src/dgis/contagion_graph.rs`
  - `crates/franken-node/src/dgis/node_interner.rs`
- **Integration Suite:** `tests/security/dgis_graph_ingestion.rs`

## 1. Entity & Edge Model

The DGIS property graph models packages, extensions, publishers, maintainers,
and transitive supply-chain relationships with deterministic canonical ordering:

- **Node Kinds (`NodeKind`):** `package`, `extension`, `publisher`,
  `maintainer`, `organization`, `capability_surface`.
- **Edge Kinds (`EdgeKind`):** `dependency_import` (runtime/build dependency),
  `maintained_by` / `maintainer_overlap`, `published_by` / `org_overlap`,
  `provenance_attestation`, and `namespace_shadow`.
- **Metadata:** Every node carries `trust_level`, `update_cadence_days`,
  `provenance_status` (`verified`, `stale`, `missing`, `revoked`), and
  `policy_annotations`. Missing or stale provenance surfaces explicitly as a
  typed risk signal rather than collapsing to zero.

## 2. Deterministic Serialization & Snapshot Signing

- **INV-DGIS-GRAPH-DETERMINISM:** Identical node and edge sets yield
  byte-identical sorted serialization (`BTreeMap`/`BTreeSet`) and identical
  domain-separated SHA-256 `snapshot_hash` regardless of ingestion order.
- **INV-DGIS-NODE-ID-BOUNDARY:** Control characters, empty IDs, and overlong
  IDs fail closed at graph ingestion (`validate_node_id`).
- **INV-DGIS-EDGE-FINITE:** All numeric propagation weights and risk scores are
  guarded by `f64::is_finite()` and bounded in `[0.0, 1.0]`.
