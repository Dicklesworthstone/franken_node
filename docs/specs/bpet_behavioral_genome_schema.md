# BPET Canonical BehavioralGenome Schema and Version-Lineage Contract

- **Bead ID:** `bd-39ga` (Section `10.21` — Behavioral Phenotype Evolution Tracker)
- **JSON Schema:** `spec/bpet_behavioral_genome_v1.json`
- **Conformance Vectors:** `artifacts/10.21/bpet_genome_schema_vectors.json`
- **Rust Implementation:** `crates/franken-node/src/security/bpet/phenotype_extractor.rs`
- **Conformance Suite:** `tests/conformance/bpet_feature_extraction.rs`

## 1. Seven-Dimensional Behavioral Genome (`GENOME_DIMENSIONS`)

Every package version is mapped deterministically by `phenotype_extractor.rs`
into a 7-dimensional canonical feature vector:

1. `capability_invocation_intensity`
2. `resource_envelope_pressure`
3. `network_surface_area`
4. `filesystem_surface_area`
5. `declared_permission_surface`
6. `code_complexity`
7. `dependency_surface`

## 2. Typed Uncertainty & Lineage Contract

- Missing runtime, manifest, or code evidence is NEVER silently coerced to zero;
  it is annotated with `UncertaintyCode` (`source_missing`, `field_missing`,
  `partial_evidence`) and `EvidenceSource`.
- Every `BehavioralGenome` record binds `(package_name, version, parent_version,
  schema_version, observed_at_utc, genome_hash)` using canonical deterministic
  serialization (`INV-BPET-GENOME-DETERMINISM`).
- Duplicate `(package_name, version)` pairs, empty names/versions, or
  out-of-bounds feature values fail closed (`PhenotypeExtractionError`).
