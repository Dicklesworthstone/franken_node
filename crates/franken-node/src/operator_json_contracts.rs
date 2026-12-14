//! Registry for operator-facing JSON output contracts.
//!
//! The registry records which CLI/API JSON outputs are stable automation contracts and which
//! fields are volatile diagnostics. It does not provide compatibility shims; producers must bump
//! the owning schema version when a required field is renamed or removed.

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

pub const REGISTRY_SCHEMA_ID: &str = "franken-node/operator-json-contract-registry";
pub const REGISTRY_SCHEMA_VERSION: &str = crate::schema_versions::OPERATOR_JSON_CONTRACT_REGISTRY;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorJsonSurface {
    InitReport,
    DoctorReport,
    DoctorWorkspacePressureReport,
    VerifyReleaseReport,
    FleetReconcileReport,
    TrustCardExport,
    TrustListReport,
    TrustScanReport,
    TrustCardListReport,
    TrustCardCompareReport,
    TrustCardDiffReport,
    IncidentBundle,
    BenchRunReport,
    RuntimeEpochReport,
    RemoteCapabilityIssueReport,
}

impl OperatorJsonSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InitReport => "init_report",
            Self::DoctorReport => "doctor_report",
            Self::DoctorWorkspacePressureReport => "doctor_workspace_pressure_report",
            Self::VerifyReleaseReport => "verify_release_report",
            Self::FleetReconcileReport => "fleet_reconcile_report",
            Self::TrustCardExport => "trust_card_export",
            Self::TrustListReport => "trust_list_report",
            Self::TrustScanReport => "trust_scan_report",
            Self::TrustCardListReport => "trust_card_list_report",
            Self::TrustCardCompareReport => "trust_card_compare_report",
            Self::TrustCardDiffReport => "trust_card_diff_report",
            Self::IncidentBundle => "incident_bundle",
            Self::BenchRunReport => "bench_run_report",
            Self::RuntimeEpochReport => "runtime_epoch_report",
            Self::RemoteCapabilityIssueReport => "remote_capability_issue_report",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRole {
    RequiredContract,
    OptionalAdditive,
    VolatileDiagnostic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionKind {
    Timestamp,
    Path,
    Signature,
    Digest,
    Trace,
    Duration,
    Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RedactionGuidance {
    pub field_pattern: &'static str,
    pub kind: RedactionKind,
    pub guidance: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OperatorJsonContract {
    pub surface: OperatorJsonSurface,
    pub command_or_route: &'static str,
    pub schema_id: &'static str,
    pub version_field: &'static str,
    pub schema_version: &'static str,
    pub required_fields: &'static [&'static str],
    pub optional_fields: &'static [&'static str],
    pub volatile_fields: &'static [&'static str],
    pub owner_tests: &'static [&'static str],
    pub owner_gates: &'static [&'static str],
    pub notes: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum OperatorJsonContractError {
    UnregisteredSurface {
        surface: OperatorJsonSurface,
    },
    NotAnObject {
        surface: OperatorJsonSurface,
    },
    MissingRequiredField {
        surface: OperatorJsonSurface,
        field_path: String,
    },
    NullRequiredField {
        surface: OperatorJsonSurface,
        field_path: String,
    },
    InvalidSchemaVersion {
        surface: OperatorJsonSurface,
        field_path: String,
        expected: &'static str,
        actual: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperatorJsonRegistryReport {
    pub schema_id: &'static str,
    pub schema_version: &'static str,
    pub contract_count: usize,
    pub surfaces: Vec<&'static str>,
    pub redaction_guidance: &'static [RedactionGuidance],
}

const INIT_REQUIRED: &[&str] = &[
    "schema_version",
    "command",
    "trace_id",
    "generated_at_utc",
    "selected_profile",
];
const INIT_OPTIONAL: &[&str] = &["source_path", "wrote_to_stdout", "files", "backup_dir"];
const INIT_VOLATILE: &[&str] = &["generated_at_utc", "trace_id", "source_path", "backup_dir"];

const DOCTOR_REQUIRED: &[&str] = &[
    "schema_version",
    "command",
    "trace_id",
    "generated_at_utc",
    "selected_profile",
    "overall_status",
    "status_counts",
    "checks",
];
const DOCTOR_OPTIONAL: &[&str] = &[
    "source_path",
    "structured_logs",
    "merge_decision_count",
    "merge_decisions",
];
const DOCTOR_VOLATILE: &[&str] = &["generated_at_utc", "trace_id", "duration_ms", "source_path"];

const DOCTOR_WORKSPACE_PRESSURE_REQUIRED: &[&str] = &[
    "schema_version",
    "timestamp",
    "status",
    "summary",
    "resources",
    "resources.free_disk_human",
    "policy_decisions",
    "recommended_actions",
];
const DOCTOR_WORKSPACE_PRESSURE_OPTIONAL: &[&str] = &["diagnostics", "metadata"];
const DOCTOR_WORKSPACE_PRESSURE_VOLATILE: &[&str] = &[
    "timestamp",
    "resources.free_disk_bytes",
    "resources.free_disk_human",
    "resources.target_dir_bytes",
    "resources.target_dir_human",
];

const VERIFY_RELEASE_REQUIRED: &[&str] = &[
    "schema_version",
    "release_path",
    "manifest_signature_ok",
    "results",
    "overall_pass",
    "unlisted_artifact_count",
];
const VERIFY_RELEASE_OPTIONAL: &[&str] = &["command", "results.failure_reason", "results.key_id"];
const VERIFY_RELEASE_VOLATILE: &[&str] = &["release_path", "results.key_id"];

const FLEET_RECONCILE_REQUIRED: &[&str] = &[
    "schema_version",
    "action",
    "action.event_code",
    "convergence_receipt",
    "convergence_receipt.schema_version",
    "status",
    "state_dir",
    "state",
];
const FLEET_RECONCILE_OPTIONAL: &[&str] = &[
    "convergence_receipt.signature",
    "stale_nodes",
    "active_incidents",
    "state.actions",
    "state.nodes",
];
const FLEET_RECONCILE_VOLATILE: &[&str] = &[
    "action.operation_id",
    "action.receipt",
    "convergence_receipt.completed_at",
    "convergence_receipt.signature",
    "state_dir",
];

const TRUST_CARD_REQUIRED: &[&str] = &[
    "schema_version",
    "extension",
    "publisher",
    "trust_card_version",
    "card_hash",
    "registry_signature",
    "revocation_status",
];
const TRUST_CARD_OPTIONAL: &[&str] = &[
    "audit_history",
    "behavioral_profile",
    "capability_declarations",
    "derivation_evidence",
    "dependency_trust_summary",
];
const TRUST_CARD_VOLATILE: &[&str] = &[
    "audit_history.timestamp",
    "card_hash",
    "last_verified_timestamp",
    "registry_signature",
];

const TRUST_LIST_REQUIRED: &[&str] = &["schema_version", "command", "count", "cards"];
const TRUST_LIST_OPTIONAL: &[&str] = &[];
const TRUST_LIST_VOLATILE: &[&str] = &["cards.card_hash", "cards.registry_signature"];

const TRUST_SCAN_REQUIRED: &[&str] = &[
    "schema_version",
    "command",
    "project_root",
    "registry_path",
    "scanned_dependencies",
    "created_cards",
    "refreshed_cards",
    "skipped_existing",
    "items",
];
const TRUST_SCAN_OPTIONAL: &[&str] = &[
    "lockfile_entries",
    "deep",
    "audit",
    "refresh",
    "metadata_source",
    "warnings",
];
const TRUST_SCAN_VOLATILE: &[&str] = &["project_root", "registry_path"];

const TRUST_CARD_LIST_REQUIRED: &[&str] = &["schema_version", "command", "ok", "data", "page"];
const TRUST_CARD_LIST_OPTIONAL: &[&str] = &[];
const TRUST_CARD_LIST_VOLATILE: &[&str] = &["data.card_hash", "data.registry_signature"];

const TRUST_CARD_COMPARE_REQUIRED: &[&str] = &["schema_version", "command", "ok", "data"];
const TRUST_CARD_COMPARE_OPTIONAL: &[&str] = &["page"];
const TRUST_CARD_COMPARE_VOLATILE: &[&str] = &[];

const TRUST_CARD_DIFF_REQUIRED: &[&str] = &["schema_version", "command", "ok", "data"];
const TRUST_CARD_DIFF_OPTIONAL: &[&str] = &["page"];
const TRUST_CARD_DIFF_VOLATILE: &[&str] = &[];

const INCIDENT_BUNDLE_REQUIRED: &[&str] = &[
    "schema_version",
    "incident_id",
    "collected_at",
    "trace_id",
    "severity",
    "timeline",
    "signature",
];
const INCIDENT_BUNDLE_OPTIONAL: &[&str] = &[
    "initial_state_snapshot",
    "metadata",
    "policy_version",
    "detector",
];
const INCIDENT_BUNDLE_VOLATILE: &[&str] = &[
    "collected_at",
    "trace_id",
    "signature.key_id",
    "signature.signature_hex",
];

const BENCH_RUN_REQUIRED: &[&str] = &[
    "suite_version",
    "scoring_formula_version",
    "timestamp_utc",
    "profile",
    "trace_id",
    "events",
    "scenarios",
];
const BENCH_RUN_OPTIONAL: &[&str] = &[
    "hardware_profile",
    "runtime_versions",
    "evidence_path",
    "sample_policy",
];
const BENCH_RUN_VOLATILE: &[&str] = &[
    "timestamp_utc",
    "trace_id",
    "git_revision",
    "hardware_profile",
    "runtime_versions",
];

const RUNTIME_EPOCH_REQUIRED: &[&str] = &[
    "schema_version",
    "command",
    "live_node",
    "compares_live_control_epoch",
    "local_epoch",
    "peer_epoch",
    "verdict",
    "epoch_delta",
];
const RUNTIME_EPOCH_OPTIONAL: &[&str] = &[];
const RUNTIME_EPOCH_VOLATILE: &[&str] = &[];

const REMOTECAP_ISSUE_REQUIRED: &[&str] = &[
    "schema_version",
    "token",
    "token.token_id",
    "token.scope",
    "audit_event",
    "audit_event.event_code",
    "ttl_secs",
    "issued_at_epoch_secs",
];
const REMOTECAP_ISSUE_OPTIONAL: &[&str] = &[
    "audit_event.legacy_event_code",
    "audit_event.denial_code",
    "audit_event.operation",
    "audit_event.endpoint",
];
const REMOTECAP_ISSUE_VOLATILE: &[&str] = &[
    "token.token_id",
    "token.signature",
    "audit_event.token_id",
    "audit_event.trace_id",
];

pub const REDACTION_GUIDANCE: &[RedactionGuidance] = &[
    RedactionGuidance {
        field_pattern: "*timestamp*|*generated_at*|*completed_at*|*issued_at*",
        kind: RedactionKind::Timestamp,
        guidance: "Normalize to a deterministic placeholder before golden comparison.",
    },
    RedactionGuidance {
        field_pattern: "*path*|state_dir|release_path|evidence_path",
        kind: RedactionKind::Path,
        guidance: "Scrub absolute roots while preserving relative artifact identity.",
    },
    RedactionGuidance {
        field_pattern: "*signature*|*public_key*|*key_id*",
        kind: RedactionKind::Signature,
        guidance: "Preserve field presence and algorithm metadata; redact key and signature bytes.",
    },
    RedactionGuidance {
        field_pattern: "*hash*|*digest*|*sha256*",
        kind: RedactionKind::Digest,
        guidance: "Keep domain and field names stable; redact digest bytes only when fixture inputs vary.",
    },
    RedactionGuidance {
        field_pattern: "trace_id|operation_id|receipt_id|token_id",
        kind: RedactionKind::Trace,
        guidance: "Use deterministic fixture identifiers or stable placeholders.",
    },
    RedactionGuidance {
        field_pattern: "*duration*|elapsed_ms",
        kind: RedactionKind::Duration,
        guidance: "Clamp or replace runtime durations before snapshot comparison.",
    },
    RedactionGuidance {
        field_pattern: "hardware_profile|runtime_versions|git_revision",
        kind: RedactionKind::Environment,
        guidance: "Record the field as diagnostic unless a test fixture pins the environment.",
    },
];

const CONTRACTS: &[OperatorJsonContract] = &[
    OperatorJsonContract {
        surface: OperatorJsonSurface::InitReport,
        command_or_route: "franken-node init --json",
        schema_id: "franken-node/operator/init-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::INIT_CLI,
        required_fields: INIT_REQUIRED,
        optional_fields: INIT_OPTIONAL,
        volatile_fields: INIT_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/init_bootstrap_smoke.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Bootstrap init command emits franken-node/init-cli/v1 on success and franken-node/init-error-cli/v1 on handler failure.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::DoctorReport,
        command_or_route: "franken-node doctor --json",
        schema_id: "franken-node/operator/doctor-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::DOCTOR_CLI,
        required_fields: DOCTOR_REQUIRED,
        optional_fields: DOCTOR_OPTIONAL,
        volatile_fields: DOCTOR_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/doctor_json_schema_conformance.rs",
            "crates/franken-node/tests/cli_subcommand_goldens.rs",
        ],
        owner_gates: &["tests/test_doctor_command_diagnostics_gate.py"],
        notes: "Bound directly to schema_versions::DOCTOR_CLI (franken-node/doctor-cli/v1); absent or unknown schema_version fails closed.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::DoctorWorkspacePressureReport,
        command_or_route: "franken-node doctor workspace-pressure --json",
        schema_id: "franken-node/operator/doctor-workspace-pressure-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::DOCTOR_WORKSPACE_PRESSURE_CLI,
        required_fields: DOCTOR_WORKSPACE_PRESSURE_REQUIRED,
        optional_fields: DOCTOR_WORKSPACE_PRESSURE_OPTIONAL,
        volatile_fields: DOCTOR_WORKSPACE_PRESSURE_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/doctor_policy_activation_e2e.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Workspace pressure diagnostics emit franken-node/doctor/workspace-pressure/v1 with .status, .resources.free_disk_human, and .recommended_actions[] ({priority, action, explanation, command, impact}).",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::VerifyReleaseReport,
        command_or_route: "franken-node verify release --json",
        schema_id: "franken-node/operator/verify-release-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::VERIFY_RELEASE_CLI,
        required_fields: VERIFY_RELEASE_REQUIRED,
        optional_fields: VERIFY_RELEASE_OPTIONAL,
        volatile_fields: VERIFY_RELEASE_VOLATILE,
        owner_tests: &["crates/franken-node/tests/verify_release_cli_e2e.rs"],
        owner_gates: &["tests/test_check_verifier_contract.py"],
        notes: "Bound directly to schema_versions::VERIFY_RELEASE_CLI (franken-node/verify-release-cli/v1).",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::FleetReconcileReport,
        command_or_route: "franken-node fleet reconcile --json",
        schema_id: "franken-node/operator/fleet-reconcile-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::FLEET_ACTION_CLI,
        required_fields: FLEET_RECONCILE_REQUIRED,
        optional_fields: FLEET_RECONCILE_OPTIONAL,
        volatile_fields: FLEET_RECONCILE_VOLATILE,
        owner_tests: &["crates/franken-node/tests/fleet_cli_e2e.rs"],
        owner_gates: &["scripts/check_fleet_quarantine.py"],
        notes: "Fleet action reports emit franken-node/fleet-action-cli/v1 and nest signed receipts; signature bytes are volatile.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::TrustCardExport,
        command_or_route: "franken-node trust-card export --json",
        schema_id: "franken-node/operator/trust-card-export",
        version_field: "schema_version",
        schema_version: crate::schema_versions::TRUST_CARD_SCHEMA,
        required_fields: TRUST_CARD_REQUIRED,
        optional_fields: TRUST_CARD_OPTIONAL,
        volatile_fields: TRUST_CARD_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/trust_card_wire_conformance.rs",
            "crates/franken-node/tests/trust_card_cross_version_conformance.rs",
        ],
        owner_gates: &["scripts/check_trust_card.py"],
        notes: "Signed canonical TrustCard JSON (schema_version 1.0.0); bytes are signature-bound and never rewritten in place.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::TrustListReport,
        command_or_route: "franken-node trust list --json",
        schema_id: "franken-node/operator/trust-list-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::TRUST_LIST_CLI,
        required_fields: TRUST_LIST_REQUIRED,
        optional_fields: TRUST_LIST_OPTIONAL,
        volatile_fields: TRUST_LIST_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/init_bootstrap_smoke.rs",
            "crates/franken-node/tests/trust_cli_e2e.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Versioned envelope (franken-node/trust-list-cli/v1) wrapping signed TrustCard items; rejects bare legacy arrays ([]).",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::TrustScanReport,
        command_or_route: "franken-node trust scan --json",
        schema_id: "franken-node/operator/trust-scan-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::TRUST_SCAN_CLI,
        required_fields: TRUST_SCAN_REQUIRED,
        optional_fields: TRUST_SCAN_OPTIONAL,
        volatile_fields: TRUST_SCAN_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/trust_cli_e2e.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Versioned trust scan output bound directly to schema_versions::TRUST_SCAN_CLI (franken-node/trust-scan-cli/v1).",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::TrustCardListReport,
        command_or_route: "franken-node trust-card list --json",
        schema_id: "franken-node/operator/trust-card-list-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::TRUST_CARD_LIST_CLI,
        required_fields: TRUST_CARD_LIST_REQUIRED,
        optional_fields: TRUST_CARD_LIST_OPTIONAL,
        volatile_fields: TRUST_CARD_LIST_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/trust_cli_e2e.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Paginated trust-card list CLI envelope (franken-node/trust-card-list-cli/v1) preserving exact signed TrustCard items in data.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::TrustCardCompareReport,
        command_or_route: "franken-node trust-card compare --json",
        schema_id: "franken-node/operator/trust-card-compare-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::TRUST_CARD_COMPARE_CLI,
        required_fields: TRUST_CARD_COMPARE_REQUIRED,
        optional_fields: TRUST_CARD_COMPARE_OPTIONAL,
        volatile_fields: TRUST_CARD_COMPARE_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/trust_cli_e2e.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Trust-card compare CLI envelope bound to schema_versions::TRUST_CARD_COMPARE_CLI.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::TrustCardDiffReport,
        command_or_route: "franken-node trust-card diff --json",
        schema_id: "franken-node/operator/trust-card-diff-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::TRUST_CARD_DIFF_CLI,
        required_fields: TRUST_CARD_DIFF_REQUIRED,
        optional_fields: TRUST_CARD_DIFF_OPTIONAL,
        volatile_fields: TRUST_CARD_DIFF_VOLATILE,
        owner_tests: &[
            "crates/franken-node/tests/trust_cli_e2e.rs",
            "crates/franken-node/tests/operator_json_contract_registry.rs",
        ],
        owner_gates: &["scripts/verify_cli_json_schema_transitions_e2e.py"],
        notes: "Trust-card diff CLI envelope bound to schema_versions::TRUST_CARD_DIFF_CLI.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::IncidentBundle,
        command_or_route: "franken-node incident bundle --json",
        schema_id: "franken-node/operator/incident-bundle",
        version_field: "schema_version",
        schema_version: crate::schema_versions::INCIDENT_BUNDLE_SCHEMA,
        required_fields: INCIDENT_BUNDLE_REQUIRED,
        optional_fields: INCIDENT_BUNDLE_OPTIONAL,
        volatile_fields: INCIDENT_BUNDLE_VOLATILE,
        owner_tests: &["crates/franken-node/tests/incident_cli_e2e.rs"],
        owner_gates: &["scripts/check_incident_bundles.py"],
        notes: "Signed incident bundle JSON (schema_version v1); exposes missing or tampered evidence fail-closed.",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::BenchRunReport,
        command_or_route: "franken-node bench run --json",
        schema_id: "franken-node/operator/bench-run-report",
        version_field: "suite_version",
        schema_version: crate::schema_versions::BENCHMARK_SUITE_VERSION,
        required_fields: BENCH_RUN_REQUIRED,
        optional_fields: BENCH_RUN_OPTIONAL,
        volatile_fields: BENCH_RUN_VOLATILE,
        owner_tests: &["crates/franken-node/tests/bench_run_e2e.rs"],
        owner_gates: &["scripts/check_benchmark_suite.py"],
        notes: "Benchmark JSON versions via suite_version (1.0.0) and scoring_formula_version (sf-v1).",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::RuntimeEpochReport,
        command_or_route: "franken-node runtime epoch --json",
        schema_id: "franken-node/operator/runtime-epoch-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::RUNTIME_EPOCH_CLI,
        required_fields: RUNTIME_EPOCH_REQUIRED,
        optional_fields: RUNTIME_EPOCH_OPTIONAL,
        volatile_fields: RUNTIME_EPOCH_VOLATILE,
        owner_tests: &["crates/franken-node/tests/runtime_cli_e2e.rs"],
        owner_gates: &[],
        notes: "Runtime epoch JSON compares caller-supplied integers; live_node and compares_live_control_epoch stay false (not a live ControlEpoch).",
    },
    OperatorJsonContract {
        surface: OperatorJsonSurface::RemoteCapabilityIssueReport,
        command_or_route: "franken-node remotecap issue --json",
        schema_id: "franken-node/operator/remotecap-issue-report",
        version_field: "schema_version",
        schema_version: crate::schema_versions::REMOTECAP_ISSUE_CLI,
        required_fields: REMOTECAP_ISSUE_REQUIRED,
        optional_fields: REMOTECAP_ISSUE_OPTIONAL,
        volatile_fields: REMOTECAP_ISSUE_VOLATILE,
        owner_tests: &["crates/franken-node/tests/remotecap_cli_e2e.rs"],
        owner_gates: &["scripts/check_verifier_replay_operator_e2e.py"],
        notes: "Remote capability issue JSON emits franken-node/remotecap-issue-cli/v1 with token and audit-event envelopes.",
    },
];

pub fn all_operator_json_contracts() -> &'static [OperatorJsonContract] {
    CONTRACTS
}

pub fn operator_json_contract(
    surface: OperatorJsonSurface,
) -> Option<&'static OperatorJsonContract> {
    CONTRACTS
        .iter()
        .find(|contract| contract.surface == surface)
}

pub fn operator_json_registry_report() -> OperatorJsonRegistryReport {
    OperatorJsonRegistryReport {
        schema_id: REGISTRY_SCHEMA_ID,
        schema_version: REGISTRY_SCHEMA_VERSION,
        contract_count: CONTRACTS.len(),
        surfaces: CONTRACTS
            .iter()
            .map(|contract| contract.surface.as_str())
            .collect(),
        redaction_guidance: REDACTION_GUIDANCE,
    }
}

pub fn validate_operator_json_value(
    surface: OperatorJsonSurface,
    value: &Value,
) -> Result<(), Vec<OperatorJsonContractError>> {
    let Some(contract) = operator_json_contract(surface) else {
        return Err(vec![OperatorJsonContractError::UnregisteredSurface {
            surface,
        }]);
    };
    if !value.is_object() {
        return Err(vec![OperatorJsonContractError::NotAnObject { surface }]);
    }
    let mut errors = Vec::new();

    for required in contract.required_fields {
        match field_at_path(value, required) {
            Some(Value::Null) => errors.push(OperatorJsonContractError::NullRequiredField {
                surface,
                field_path: (*required).to_string(),
            }),
            Some(_) => {}
            None => errors.push(OperatorJsonContractError::MissingRequiredField {
                surface,
                field_path: (*required).to_string(),
            }),
        }
    }

    match field_at_path(value, contract.version_field) {
        Some(Value::String(actual)) if actual == contract.schema_version => {}
        Some(Value::String(actual)) => {
            errors.push(OperatorJsonContractError::InvalidSchemaVersion {
                surface,
                field_path: contract.version_field.to_string(),
                expected: contract.schema_version,
                actual: actual.clone(),
            });
        }
        Some(Value::Null) | None => {
            if !contract.required_fields.contains(&contract.version_field) {
                errors.push(OperatorJsonContractError::MissingRequiredField {
                    surface,
                    field_path: contract.version_field.to_string(),
                });
            }
        }
        Some(other) => {
            errors.push(OperatorJsonContractError::InvalidSchemaVersion {
                surface,
                field_path: contract.version_field.to_string(),
                expected: contract.schema_version,
                actual: other.to_string(),
            });
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn registered_surface_names() -> BTreeSet<&'static str> {
    CONTRACTS
        .iter()
        .map(|contract| contract.surface.as_str())
        .collect()
}

fn field_at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in path.split('.') {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::{
        OperatorJsonContractError, OperatorJsonSurface, all_operator_json_contracts,
        validate_operator_json_value,
    };
    use std::collections::BTreeSet;

    #[test]
    fn registry_has_unique_surfaces_and_schema_ids() {
        let mut surfaces = BTreeSet::new();
        let mut schema_ids = BTreeSet::new();
        for contract in all_operator_json_contracts() {
            assert!(surfaces.insert(contract.surface.as_str()));
            assert!(schema_ids.insert(contract.schema_id));
            assert!(!contract.required_fields.is_empty());
            assert!(!contract.owner_tests.is_empty());
        }
        assert!(all_operator_json_contracts().len() >= 5);
        assert_eq!(surfaces.len(), all_operator_json_contracts().len());
        assert_eq!(schema_ids.len(), all_operator_json_contracts().len());
    }

    #[test]
    fn validator_allows_additive_optional_fields() -> Result<(), Box<dyn std::error::Error>> {
        let mut value = serde_json::json!({
            "schema_version": crate::schema_versions::VERIFY_RELEASE_CLI,
            "release_path": "/tmp/release",
            "manifest_signature_ok": true,
            "results": [],
            "overall_pass": true,
            "unlisted_artifact_count": 0,
            "future_optional_field": {"kept": true}
        });
        assert!(
            validate_operator_json_value(OperatorJsonSurface::VerifyReleaseReport, &value).is_ok(),
            "additive optional field should not break contract"
        );

        let Some(object) = value.as_object_mut() else {
            return Err("verify release fixture should be an object".into());
        };
        object.remove("overall_pass");
        let Err(errors) =
            validate_operator_json_value(OperatorJsonSurface::VerifyReleaseReport, &value)
        else {
            return Err("missing required field should fail".into());
        };
        assert_eq!(
            errors,
            vec![OperatorJsonContractError::MissingRequiredField {
                surface: OperatorJsonSurface::VerifyReleaseReport,
                field_path: "overall_pass".to_string(),
            }]
        );
        Ok(())
    }

    #[test]
    fn validator_rejects_absent_unknown_version_and_bare_arrays() {
        let bare = serde_json::json!([]);
        assert_eq!(
            validate_operator_json_value(OperatorJsonSurface::TrustListReport, &bare),
            Err(vec![OperatorJsonContractError::NotAnObject {
                surface: OperatorJsonSurface::TrustListReport,
            }])
        );

        let missing_version = serde_json::json!({
            "command": "trust.list",
            "count": 0,
            "cards": []
        });
        assert_eq!(
            validate_operator_json_value(OperatorJsonSurface::TrustListReport, &missing_version),
            Err(vec![OperatorJsonContractError::MissingRequiredField {
                surface: OperatorJsonSurface::TrustListReport,
                field_path: "schema_version".to_string(),
            }])
        );

        let unknown_version = serde_json::json!({
            "schema_version": "franken-node/trust-list-cli/v99",
            "command": "trust.list",
            "count": 0,
            "cards": []
        });
        assert_eq!(
            validate_operator_json_value(OperatorJsonSurface::TrustListReport, &unknown_version),
            Err(vec![OperatorJsonContractError::InvalidSchemaVersion {
                surface: OperatorJsonSurface::TrustListReport,
                field_path: "schema_version".to_string(),
                expected: crate::schema_versions::TRUST_LIST_CLI,
                actual: "franken-node/trust-list-cli/v99".to_string(),
            }])
        );
    }
}
