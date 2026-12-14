# Operator JSON Contract Registry & Schema Transition Contract

`bd-mka4a` established the lightweight registry for operator-facing JSON outputs, and
`bd-reality-20260923-26n9r.68` binds every default and optional CLI JSON producer,
SDK verifier reader, signed artifact, structured log event, and supported schema
transition directly to its authoritative `schema_versions.rs` constant and owner tests.

The registry lives in `crates/franken-node/src/operator_json_contracts.rs`
(`operator-json-contract-registry-v1.0`) and the transition engine lives in
`crates/franken-node/src/schema_versions.rs`.

## Contract Rules (No Compatibility Shims)

Every registered surface records:

- command or route name
- schema id, version field (`schema_version`, or `suite_version` for `bench_run_report`), and exact expected schema version constant from `schema_versions.rs`
- required fields that automation can depend on
- optional additive fields
- volatile diagnostic fields
- owner tests and gates

Rules enforced in code:

1. **Direct producer versioning:** Every CLI `--json` success, empty-list, and handler-error
   path emits an explicit versioned JSON object. Bare unversioned arrays (such as historical
   `trust list --json` returning `[]`) and unversioned API envelopes are rejected; no
   compatibility shim or silent reinterpretation is permitted.
2. **Strict schema-version enforcement:** `validate_operator_json_value` rejects non-object
   payloads, absent or null required fields, absent version fields, and unknown/mismatched
   schema version strings.
3. **Additive-only evolution within a version:** Adding optional fields is permitted when
   existing required fields and semantics are preserved. Removing or renaming a required
   field requires a new schema version constant and explicit transition rule.
4. **Explicit lossless transitions only:** `schema_versions::transition_json_payload` only
   executes explicitly registered upgrades and downgrades. Unknown versions, absent versions,
   unsupported version pairs, bare arrays, and lossy downgrades (dropping populated newer-version
   fields) fail closed with typed errors.
5. **Immutable signed bytes:** Signed artifacts (`TrustCard`, `IncidentBundle`,
   `ResolutionReceipt`, `DsrReleaseReceipt`, `RunExecutionReceipt`, `VefSignedProofBundle`)
   are NEVER rewritten in place during schema projection. `project_signed_artifact_preserving_bytes`
   preserves the exact original canonical bytes and SHA-256 commitment for signature verification
   while attaching any declared projected view separately.

## Producer / Reader / Canonical-Byte Inventory

### 1. CLI `--json` Surfaces (Default & Optional, Success / Empty / Failure)

| Surface / Command | Success / Empty `schema_version` | Failure `schema_version` | Owner Producer | Reader / Tests |
|---|---|---|---|---|
| `init --json` | `franken-node/init-cli/v1` | `franken-node/init-error-cli/v1` | `main.rs` (`INIT_CLI`) | `init_bootstrap_smoke.rs`, `operator_json_contracts.rs` |
| `doctor --json` / `doctor --verbose --json` | `franken-node/doctor-cli/v1` | `franken-node/doctor-error-cli/v1` | `main.rs` (`DOCTOR_CLI`) | `doctor_json_schema_conformance.rs`, `cli_subcommand_goldens.rs`, `operator_json_contract_registry.rs` |
| `doctor workspace-pressure --json` | `franken-node/doctor/workspace-pressure/v1` | `franken-node/doctor-error-cli/v1` | `ops/doctor.rs` (`DOCTOR_WORKSPACE_PRESSURE_CLI`) | `doctor_policy_activation_e2e.rs`, `operator_json_contract_registry.rs`, `README.md` `jq` example |
| `verify release --json` | `franken-node/verify-release-cli/v1` | `franken-node/verify-release-error-cli/v1` | `main.rs` (`VERIFY_RELEASE_CLI`) | `verify_release_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `verify source-graph --json` | `franken-node/module-source-graph/v3` | `franken-node/verify-source-graph-error-cli/v1` | `supply_chain/module_source_graph.rs` | `README.md` `jq` example, `verify_cli_e2e` |
| `verify transparency-log --json` | `franken-node/verify-transparency-log-cli/v1` | `franken-node/verify-transparency-log-error-cli/v1` | `main.rs` | `verify_transparency_log` E2E |
| `verify migration --json` / `verify module --json` | `verifier-cli-contract-v1` (contract `3.0.0`) | `verifier-cli-contract-v1` | `verifier_cli_contract` | `test_check_verifier_contract.py` |
| `fleet status --json` | `franken-node/fleet-status-cli/v1` | `franken-node/fleet-error-cli/v1` | `main.rs` (`FLEET_STATUS_CLI`) | `fleet_cli_e2e.rs` |
| `fleet reconcile / quarantine / release --json` | `franken-node/fleet-action-cli/v1` | `franken-node/fleet-error-cli/v1` | `main.rs` (`FLEET_ACTION_CLI`) | `fleet_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust list --json` | `franken-node/trust-list-cli/v1` (empty: `count: 0, cards: []`) | `franken-node/trust-error-cli/v1` | `main.rs` (`TRUST_LIST_CLI`) | `init_bootstrap_smoke.rs`, `trust_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust scan --json` | `franken-node/trust-scan-cli/v1` | `franken-node/trust-error-cli/v1` | `main.rs` (`TRUST_SCAN_CLI`) | `trust_cli_e2e.rs`, `trust_graph_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust card <id> --json` | `1.0.0` (signed canonical `TrustCard`) | `franken-node/trust-error-cli/v1` | `supply_chain/trust_card.rs` (`TRUST_CARD_SCHEMA`) | `trust_cli_e2e.rs`, `trust_card_wire_conformance.rs` |
| `trust observe / sync / quarantine / graph / release --json` | `franken-node/behavioral-ingestion/v1`, `trust-sync-cli/v1`, `trust-quarantine-cli/v1`, `trust-graph-cli/v1`, `trust-artifact-release-cli/v1` | `franken-node/trust-error-cli/v1`, `franken-node/trust-release-error/v1` | `main.rs` | `trust_cli_e2e.rs`, `trust_graph_cli_e2e.rs` |
| `trust-card show / export --json` | `1.0.0` (signed canonical `TrustCard`) | `franken-node/trust-card-error-cli/v1` | `supply_chain/trust_card.rs` (`TRUST_CARD_SCHEMA`) | `trust_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust-card list --json` | `franken-node/trust-card-list-cli/v1` (empty: `data: []`) | `franken-node/trust-card-error-cli/v1` | `main.rs` (`TRUST_CARD_LIST_CLI`) | `trust_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust-card compare --json` | `franken-node/trust-card-compare-cli/v1` | `franken-node/trust-card-error-cli/v1` | `main.rs` (`TRUST_CARD_COMPARE_CLI`) | `trust_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust-card diff --json` | `franken-node/trust-card-diff-cli/v1` | `franken-node/trust-card-error-cli/v1` | `main.rs` (`TRUST_CARD_DIFF_CLI`) | `trust_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `trust-card reputation --json` | `franken-node/trust-card-reputation-cli/v1` | `franken-node/trust-card-error-cli/v1` | `main.rs` (`TRUST_CARD_REPUTATION_CLI`) | `reputation_and_zk_cli_e2e.rs` |
| `incident bundle --json` | `v1` (signed canonical `IncidentBundle`) | `franken-node/incident-error-cli/v1` | `crates/franken-node/src/tools/replay_bundle.rs` (`INCIDENT_BUNDLE_SCHEMA`) | `incident_cli_e2e.rs`, `sdk/verifier/src/incident_bundle.rs`, `operator_json_contract_registry.rs` |
| `incident list --json` | `incident-list-v1` | `franken-node/incident-error-cli/v1` | `main.rs` | `incident_cli_e2e.rs` |
| `bench run --json` | `suite_version: "1.0.0"` (`scoring_formula_version: "sf-v1"`) | `franken-node/bench-run-error/v1` | `crates/franken-node/src/tools/benchmark_suite.rs` (`BENCHMARK_SUITE_VERSION`) | `bench_run_e2e.rs`, `cli_subcommand_goldens.rs`, `operator_json_contract_registry.rs` |
| `runtime epoch --json` | `runtime-epoch-v1` | `franken-node/runtime-error-cli/v1` | `main.rs` (`RUNTIME_EPOCH_CLI`) | `runtime_cli_e2e.rs`, `vef_and_ops_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `remotecap issue --json` | `franken-node/remotecap-issue-cli/v1` | `franken-node/remotecap-error-cli/v1` | `main.rs` (`REMOTECAP_ISSUE_CLI`) | `remotecap_cli_e2e.rs`, `operator_json_contract_registry.rs` |
| `migrate audit / kit-plan --json` | `1.0.0` / `franken-node/migrate-kit-plan-cli/v1` | `franken-node/migrate-error-cli/v1` | `main.rs` / `migration` | `migrate_cli_e2e.rs` |
| `registry search / publish / verify / gc --json` | `franken-node/registry-{search,publish,verify,gc}-cli/v1` | `franken-node/registry-publish-error/v1` | `main.rs` | `registry_cli_e2e` |
| `ops health-check / metrics / config-audit / incident-coverage / contract-and-transport-audit --json` | `franken-node/ops-*-cli/v1` (`incident-coverage/v3`) | `franken-node/ops-error-cli/v1` | `main.rs` | `vef_and_ops_cli_e2e.rs`, `README.md` `jq` examples |

### 2. SDK Verifier Readers & Signed Artifact Canonical Byte Contracts

| Artifact Family | Canonical Byte / Wire Version(s) | Signature / Commitment | Authoritative Reader(s) |
|---|---|---|---|
| `trust_card` | `1.0.0` | Canonical sorted-key JSON `card_hash` + Ed25519 `registry_signature` | `supply_chain/trust_card.rs`, `trust_card_wire_conformance.rs` |
| `incident_bundle` | `v1` | Ed25519 signature over canonical bundle JSON + run-origin record preimage | `sdk/verifier/src/incident_bundle.rs`, `sdk/verifier/src/incident_run_origin.rs` |
| `resolution_receipt` | `resolution-receipt-v1` | Canonical sorted-key JSON bytes equal wire bytes, domain SHA-256 `canonical_hash` + Ed25519 | `sdk/verifier/src/resolution.rs` |
| `replay_bundle` & `effect_receipt` | `vsdk-replay-bundle-v2.0`, `effect-receipt-v1.1`, `capability-proof-v1`, `capability-receipt-v1` | Canonical JSON digest + Ed25519 | `sdk/verifier/src/bundle.rs` |
| `incident_run_origin` | `franken-node/incident-run-origin/v1`, `run-host-effect-ledger-record/v1`, `run-execution-receipt/v1`, `host-effect-ledger-v3.0` | Strict Ed25519 over sorted canonical JSON record | `sdk/verifier/src/incident_run_origin.rs` |
| `native_replay_capture` | `franken-node/native-replay-capture/v3`, `franken-node/native-replay-capture/v4` | Exact canonical capture commitment | `sdk/verifier/src/incident_native_capture.rs` |
| `native_session_forensics` | `franken-node/native-session-forensics/v1`, `v2`, `v3` | Signed session archive + admission/outcome receipts | `sdk/verifier/src/native_session.rs`, `native_session_archive.rs` |
| `extension_registration_manifest` | `franken-node/extension-registration-manifest/v1`, `v2` | Publisher provenance chain + Ed25519 registration signature | `sdk/verifier/src/publisher_source.rs` |
| `dsr_release_receipt` | `franken-node/dsr-release-receipt/v1` | Ed25519 release receipt signature | `ops/close_condition.rs`, `scripts/check_oracle_close_condition.py` |
| `vef_signed_proof_bundle` | `franken-node/vef-signed-proof-bundle/v1`, `vef-proof-service-v1` | `ed25519-receipt-window-v1` + Merkle commitment | `sdk/verifier/src/vef.rs`, `crates/franken-node/src/vef/` |
| `conformal_calibration_receipt` | `bpet.calibration_artifact.v1`, `conformal.frozen_quantile_artifact.v1` | Ed25519 calibration signature | `sdk/verifier/src/calibration.rs` |
| `l1_proof_carrying_effects` | `franken-node/l1-proof-carrying-effects/v1`, `v2` | Re-derived `EffectReceiptChainEntry` verification in `v2` | `ops/close_condition.rs`, `scripts/check_oracle_close_condition.py` |

### 3. Structured Log Event Families

| Prefix / Event Surface | Carrier / Schema | Redaction Category |
|---|---|---|
| `DOC-001..DOC-010` (`doctor`) | `DoctorReport.checks[].event_code`, `structured_logs` | `timestamp`, `duration_ms`, `trace_id`, `source_path` |
| `BS-001..BS-010` (`bench run`) | `BenchmarkReport.events[].code` | `timestamp_utc`, `trace_id`, `hardware_profile`, `runtime_versions` |
| `TRUST_CARD_*` (`trust`, `trust-card`) | `TrustCard.audit_history[].event_code` | `timestamp`, `trace_id`, `card_hash`, `registry_signature` |
| `FN-VSDK-*` (`sdk/verifier`) | `sdk/verifier/src/bundle.rs` structured audit events | `digest`, `signature`, `path` |
| `RUN_*` (`run`, `incident`) | `RunExecutionReceipt` / `HostEffectLedger` | `trace_id`, `timestamp`, `path`, `signature` |

## Supported Schema Transitions (`schema_versions.rs`)

| Family | From -> To | Direction | Lossless Rule | Signature Handling | Owner |
|---|---|---|---|---|---|
| `l1_proof_carrying_effects` | `v1 -> v2` | Upgrade | Allowed only when `total_receipts == 0` (emits explicit `receipt_chain_entries: []`); fails closed if `total_receipts > 0` because cryptographic receipts cannot be fabricated | Unsigned summary envelope (`v2` embeds signed chain entries) | `ops/close_condition.rs` |
| `l1_proof_carrying_effects` | `v2 -> v1` | Downgrade | Allowed only when `receipt_chain_entries` is empty; rejects non-empty chain entries as lossy | Unsigned summary envelope | `ops/close_condition.rs` |
| `native_replay_capture` | `v3 -> v4` | Upgrade | Additive `workspace_scope: null` and `staged_output_dirs: []` | Detached original bytes preserved when signed | `sdk/verifier/src/incident_native_capture.rs` |
| `native_replay_capture` | `v4 -> v3` | Downgrade | Allowed only when `workspace_scope` is null/absent and `staged_output_dirs` is empty/absent; otherwise rejected as lossy | Detached original bytes preserved when signed | `sdk/verifier/src/incident_native_capture.rs` |
| `extension_registration_manifest` | `v1 -> v2` | Upgrade | Additive `provenance_chain: null` and `runtime_authority_ref: null` | Detached original bytes preserved when signed | `sdk/verifier/src/publisher_source.rs` |
| `extension_registration_manifest` | `v2 -> v1` | Downgrade | Allowed only when `provenance_chain` and `runtime_authority_ref` are null/absent; otherwise rejected as lossy | Detached original bytes preserved when signed | `sdk/verifier/src/publisher_source.rs` |
| `native_session_forensics` | `v1 -> v2 -> v3` and `v3 -> v2 -> v1` | Upgrade / Downgrade | Additive `effect_journal_ref: null` (`v2`) and `interruption_evidence: null` (`v3`); downgrades fail closed if populated | Detached original bytes preserved when signed | `sdk/verifier/src/native_session.rs` |
| `trust_card`, `incident_bundle`, `resolution_receipt`, `dsr_release_receipt` | In-place mutation | Forbidden | `transition_json_payload` returns `SignedArtifactMutationForbidden`; use `project_signed_artifact_preserving_bytes` | Exact original canonical bytes + SHA-256 preserved untouched | `schema_versions.rs` |

Explicitly rejected without shims:

- Bare arrays (for example legacy `[]` from unversioned `trust list --json`) -> `NotAnObject`
- Missing or empty `schema_version` -> `AbsentSchemaVersion`
- Unknown `schema_version` -> `UnknownSchemaVersion`
- Unregistered source/target pair (including collapsing `compatibility_dashboard` `v2` into `1.0`) -> `UnsupportedTransition`
- Lossy downgrade dropping populated fields -> `LossyConversionRejected`

## Redaction Guidance

Timestamp, path, signature, digest, trace-id, duration, and environment-dependent
fields must be normalized before golden comparisons and JSONL audit logging. Redaction
preserves field presence and semantic category while replacing only nondeterministic bytes.

## Validation & Snapshot Change Log

- `validate_operator_json_value` enforces object shape, non-null required fields, and exact
  expected `schema_version` (or `suite_version` for `BenchRunReport`).
- `artifacts/operator_json_contracts/bd-mka4a_negative_fixture.json` was updated to include
  `"schema_version": "franken-node/verify-release-cli/v1"` so the existing negative-fixture
  test continues to isolate the missing `overall_pass` required-field failure cleanly while
  dedicated tests separately prove absent and unknown `schema_version` rejection.
- `trust list --json`, `trust scan --json`, `trust-card list --json`,
  `trust-card compare --json`, and `trust-card diff --json` now emit explicit versioned
  envelopes (`franken-node/trust-list-cli/v1`, `franken-node/trust-scan-cli/v1`,
  `franken-node/trust-card-list-cli/v1`, `franken-node/trust-card-compare-cli/v1`,
  `franken-node/trust-card-diff-cli/v1`) without modifying any signed canonical `TrustCard`
  bytes inside them.
- `README.md` doctor `jq` example was corrected to separate `doctor --verbose --json`
  (`.overall_status`, `.status_counts`, `.checks`) from `doctor workspace-pressure --json`
  (`.status`, `.resources.free_disk_human`, `.recommended_actions[] | {priority, action}`).
