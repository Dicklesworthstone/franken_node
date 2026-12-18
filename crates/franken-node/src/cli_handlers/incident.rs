//! CLI handlers for `franken-node incident` (`bundle`, `replay`, `counterfactual`, `capture`, `sessions`, `list`).

use anyhow::{Context, Result};
#[cfg(test)]
use base64::Engine;
#[cfg(test)]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use sha2::Digest;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

#[cfg(any(feature = "engine", test))]
use frankenengine_node::config::Profile;
#[cfg(test)]
use frankenengine_node::tools::replay_bundle::{fixture_incident_events, generate_replay_bundle};
use frankenengine_node::{
    bounded_read,
    cli::{self, IncidentCommand},
    config::{self, CliOverrides},
    ops,
    security::decision_receipt::{
        DECISION_RECEIPT_CRYPTO_SUITE, DECISION_RECEIPT_SIGNATURE_VERSION, Decision, Receipt,
        sign_receipt,
    },
    tools::{
        self,
        counterfactual_replay::{
            CounterfactualReplayEngine, CounterfactualSimulationOutput, PolicyConfig,
            summarize_output, to_canonical_json as counterfactual_to_json,
        },
        replay_bundle::{
            ReplayBundleSigningMaterial, generate_replay_bundle_from_evidence,
            read_bundle_from_path_with_trusted_key, replay_bundle_with_trusted_keys,
            sign_replay_bundle, validate_bundle_integrity, write_bundle_to_path_with_trusted_key,
        },
    },
};

#[cfg(test)]
use crate::test_cwd_lock;
#[cfg(feature = "engine")]
use crate::write_private_file;
use crate::{
    AuthenticatedRunLedgerRecord, Ed25519SigningMaterial, INCIDENT_EVIDENCE_FILE_NAME,
    INCIDENT_EVIDENCE_RELATIVE_DIR, INCIDENT_RUN_ORIGIN_SCHEMA, IncidentListEntry,
    MAX_CAPTURED_INCIDENT_BYTES, MAX_GENERAL_FILE_BYTES, RUN_EXECUTION_RECEIPT_SCHEMA_VERSION,
    RunHostEffectLedgerRecord, RunIncidentSource, RunStructuredLogLine,
    build_run_incident_evidence, export_signed_receipts, fail_closed_after_json, find_dated_record,
    incident_bundle_output_path, incident_id_slug, load_authenticated_run_ledger_record,
    load_receipt_signing_material, load_replay_trust_anchor,
    missing_counterfactual_promotion_signing_key_error, missing_replay_bundle_signing_key_error,
    normalize_incident_severity_label, parse_incident_severity_filter,
    prepare_receipt_export_context, project_local_root_from_source_path, project_relative_display,
    replay_trusted_key_ids, run_execution_incident_id, run_incident_evidence_relative_path,
    signing_material_key_id, validate_run_receipt_id, write_bytes_atomically,
};

pub(crate) fn should_skip_bundle_scan_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| {
            matches!(
                name,
                ".git" | ".beads" | "target" | "node_modules" | ".venv" | ".next"
            )
        })
}

pub(crate) fn collect_incident_bundle_paths(root: &Path) -> Result<Vec<PathBuf>> {
    let mut bundles = Vec::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .with_context(|| format!("failed reading directory {}", dir.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("failed reading entry in {}", dir.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed reading file type for {}", path.display()))?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if should_skip_bundle_scan_dir(&path) {
                    continue;
                }
                pending.push(path);
                continue;
            }
            if file_type.is_file()
                && path
                    .extension()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("fnbundle"))
            {
                bundles.push(path);
            }
        }
    }

    bundles.sort();
    Ok(bundles)
}

pub(crate) fn infer_incident_bundle_severity(
    bundle: &tools::replay_bundle::ReplayBundle,
) -> String {
    // A bundle describes the entire incident. Early observations (or a later
    // recovery) must not hide an escalation from severity-filtered listings.
    // Examine every supported field: an unknown/malformed severity must not
    // mask a recognized risk label in the same authenticated event either.
    bundle
        .timeline
        .iter()
        .flat_map(|event| {
            ["severity", "risk", "risk_level"]
                .into_iter()
                .filter_map(move |field| {
                    event.payload.get(field).and_then(serde_json::Value::as_str)
                })
        })
        .filter_map(normalize_incident_severity_label)
        .max_by_key(|label| match *label {
            "critical" => 4,
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        })
        .unwrap_or("unknown")
        .to_string()
}

/// Evidence packages a run captured into the incident store
/// (`<store>/<incident slug>/evidence.v1.json`), sorted. A missing store is an
/// empty list.
pub(crate) fn collect_captured_incident_evidence_paths(store: &Path) -> Result<Vec<PathBuf>> {
    if !store.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(store)
        .with_context(|| format!("failed reading incident store {}", store.display()))?
    {
        let entry =
            entry.with_context(|| format!("failed reading entry in {}", store.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed reading file type for {}", entry.path().display()))?;
        if !file_type.is_dir() {
            continue;
        }
        let evidence = entry.path().join(INCIDENT_EVIDENCE_FILE_NAME);
        if evidence.is_file() {
            paths.push(evidence);
        }
    }
    paths.sort();
    Ok(paths)
}

pub(crate) fn read_captured_incident_evidence(
    path: &Path,
) -> Result<tools::replay_bundle::IncidentEvidencePackage> {
    let signing = load_receipt_signing_material(None)?
        .ok_or_else(|| missing_replay_bundle_signing_key_error("source verification"))?;
    tools::replay_bundle::read_verified_incident_evidence_package(
        path,
        None,
        &signing.signing_key.verifying_key(),
    )
    .with_context(|| {
        format!(
            "captured incident source authentication failed: {}",
            path.display()
        )
    })
}

pub(crate) fn write_captured_incident_evidence(
    path: &Path,
    package: &tools::replay_bundle::IncidentEvidencePackage,
) -> Result<()> {
    let signing = load_receipt_signing_material(None)?
        .ok_or_else(|| missing_replay_bundle_signing_key_error("source capture"))?;
    let signed =
        tools::replay_bundle::sign_incident_evidence_package(package.clone(), &signing.signing_key)
            .context("failed signing captured incident evidence")?;
    write_bytes_atomically(path, &serde_json::to_vec_pretty(&signed)?)
}

#[cfg(feature = "engine")]
pub(crate) fn native_session_forensic_status(
    record: &ops::native_session_inventory::NativeSessionForensicRecord,
) -> String {
    use ops::native_session_inventory::{
        NativeSessionEffectObservation as Effects, NativeSessionOutcomeKind as Kind,
        NativeSessionProcessObservation as Process,
    };
    let Some(outcome) = &record.outcome else {
        return format!(
            "{}; outcome=unavailable; process=unproven; effects=unknown",
            record.status.as_str()
        );
    };
    let kind = match outcome.kind {
        Kind::Completed => "completed",
        Kind::ExecutionFailed => "execution_failed",
        Kind::ControlStopped => "control_stopped",
        Kind::Interrupted => "interrupted",
        Kind::TelemetryFailed => "telemetry_failed",
        Kind::Panicked => "panicked",
        Kind::SupervisionIncomplete => "supervision_incomplete",
    };
    let process = match outcome.process {
        Process::NotSpawned => "not_spawned",
        Process::WorkerReaped => "worker_reaped",
        Process::Unproven => "unproven",
    };
    let effects = match &outcome.effects {
        Effects::NotStarted => "not_started".to_string(),
        Effects::NoAdmittedHostEffects => "no_admitted_host_effects".to_string(),
        Effects::FinalLedgerObserved {
            effect_count,
            denied_count,
            failed_count,
            ..
        } => format!(
            "final_ledger_observed(count={effect_count},denied={denied_count},failed={failed_count})"
        ),
        Effects::Interrupted { .. } => "interrupted_external_outcomes_unknown".to_string(),
        Effects::Unknown => "unknown".to_string(),
    };
    format!(
        "{}; outcome={kind}; process={process}; effects={effects}",
        record.status.as_str()
    )
}

/// An authenticated session observation remains useful even when execution
/// never produced a run receipt. It is listed independently of replay inputs:
/// no outcome, elapsed time, or missing process establishes a completed run.
pub(crate) struct NativeSessionIncidentListing {
    pub(crate) entries: Vec<IncidentListEntry>,
    pub(crate) inspection: Option<serde_json::Value>,
    pub(crate) diagnostic: Option<String>,
}

pub(crate) fn collect_native_session_incident_listing(root: &Path) -> NativeSessionIncidentListing {
    #[cfg(not(feature = "engine"))]
    {
        let _ = root;
        NativeSessionIncidentListing {
            entries: Vec::new(),
            inspection: None,
            diagnostic: None,
        }
    }
    #[cfg(feature = "engine")]
    {
        use ops::native_session_inventory::{
            NativeSessionEffectObservation as Effects, NativeSessionOutcomeKind as Kind,
            NativeSessionProcessObservation as Process, read_local_native_session_forensics,
        };
        let report = match read_local_native_session_forensics(Some(root)) {
            Ok(report) => report,
            Err(error) => {
                let detail = format!("{error:#}");
                return NativeSessionIncidentListing {
                    entries: Vec::new(),
                    inspection: Some(serde_json::json!({
                        "schema_version": "native-session-inspection-v1",
                        "scope": "operator_protected_state",
                        "project_root": root,
                        "status": "unavailable",
                        "error": &detail,
                        "replay_certified": false,
                        "quiescence_certified": false,
                    })),
                    diagnostic: Some(format!("native-session inspection unavailable: {detail}")),
                };
            }
        };
        let mut entries = Vec::new();
        for record in &report.records {
            // Completed, fully observed executions are available through
            // incident sessions; they need not crowd the incident listing.
            let clean_completion = record.outcome.as_ref().is_some_and(|outcome| {
                outcome.kind == Kind::Completed
                    && outcome.process == Process::WorkerReaped
                    && matches!(
                        &outcome.effects,
                        Effects::FinalLedgerObserved {
                            denied_count: 0,
                            failed_count: 0,
                            ..
                        } | Effects::NoAdmittedHostEffects
                    )
            });
            if clean_completion {
                continue;
            }
            entries.push(IncidentListEntry {
                incident_id: format!("native-session:{}", record.admission.session_nonce),
                // A signed failure is not a security-severity classification.
                severity: "unknown".to_string(),
                event_count: 0,
                created_at: record.admission.admitted_at.to_rfc3339(),
                path: record
                    .outcome_receipt_path
                    .as_ref()
                    .unwrap_or(&record.admission_receipt_path)
                    .display()
                    .to_string(),
                source: "native_session".to_string(),
                status: native_session_forensic_status(record),
            });
        }
        // Unverified admissions and identity-only captures may belong to any
        // project. Preserve those diagnostics without manufacturing incidents
        // attributed to the current working directory.
        let diagnostic =
            (!report.source_errors.is_empty() || !report.untracked_identity_captures.is_empty())
                .then(|| {
                    format!(
                        "native-session inspection: source_errors={} identity_only={}; evidence without authenticated project attribution is separate from incidents; inspect with `franken-node incident sessions`",
                        report.source_errors.len(),
                        report.untracked_identity_captures.len(),
                    )
                });
        NativeSessionIncidentListing {
            entries,
            inspection: Some(serde_json::json!({
                "schema_version": "native-session-inspection-v1",
                "scope": "operator_protected_state",
                "project_root": &report.project_root,
                "status": "inspected",
                "store_present": report.store_present,
                "coverage": &report.coverage,
                "authenticated_project_admissions": report.records.len(),
                "source_errors_scope": "operator_protected_state",
                "source_errors": &report.source_errors,
                "untracked_identity_captures_scope": "unknown_project",
                "untracked_identity_captures": &report.untracked_identity_captures,
                "replay_certified": false,
                "quiescence_certified": false,
            })),
            diagnostic,
        }
    }
}

pub(crate) fn handle_incident_sessions(args: &cli::IncidentSessionsArgs) -> Result<()> {
    #[cfg(not(feature = "engine"))]
    {
        let _ = args;
        anyhow::bail!("incident sessions requires a native-engine build");
    }
    #[cfg(feature = "engine")]
    {
        if let Some(nonce) = args.session.as_deref() {
            let parsed = uuid::Uuid::parse_str(nonce).context("invalid native-session UUID")?;
            anyhow::ensure!(
                !parsed.is_nil() && parsed.to_string() == nonce,
                "--session must be a canonical non-nil native-session UUID"
            );
        }
        let project = args
            .project
            .clone()
            .map_or_else(std::env::current_dir, Ok)
            .context("resolve project for incident-session inspection")?;
        let mut report =
            ops::native_session_inventory::read_local_native_session_forensics(Some(&project))?;
        if let Some(nonce) = args.session.as_deref() {
            let selected_evidence_present = report
                .records
                .iter()
                .any(|record| record.admission.session_nonce == nonce)
                || report
                    .source_errors
                    .iter()
                    .any(|error| error.session_nonce.as_deref() == Some(nonce))
                || report
                    .untracked_identity_captures
                    .iter()
                    .any(|capture| capture.session_nonce == nonce);
            report
                .records
                .retain(|record| record.admission.session_nonce == nonce);
            report
                .source_errors
                .retain(|error| error.session_nonce.as_deref().is_none_or(|id| id == nonce));
            report
                .untracked_identity_captures
                .retain(|capture| capture.session_nonce == nonce);
            anyhow::ensure!(
                selected_evidence_present,
                "no attributable retained evidence for native session {nonce} in project {}; inspect unfiltered incident sessions for inventory diagnostics",
                project.display()
            );
        }
        if args.json {
            let mut payload = serde_json::to_value(&report)?;
            payload["command"] = serde_json::json!("incident.sessions");
            payload["session_filter"] = serde_json::json!(&args.session);
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "incident sessions: authenticated_admissions={} source_errors={} identity_only={}",
                report.records.len(),
                report.source_errors.len(),
                report.untracked_identity_captures.len()
            );
            println!("  coverage={}", report.coverage);
            println!("  replay_certified=false quiescence_certified=false");
            for record in &report.records {
                println!(
                    "  {} entrypoint={} {}",
                    record.admission.session_nonce,
                    record.admission.entrypoint.display(),
                    native_session_forensic_status(record),
                );
                if record.outcome_recovered_from_receipt {
                    println!("    signed outcome recovered for inspection; database unchanged");
                }
                if let Some(panic) = record
                    .outcome
                    .as_ref()
                    .and_then(|outcome| outcome.panic_evidence.as_ref())
                {
                    println!("    panic={}", serde_json::to_string(&panic.panic_message)?);
                }
            }
            for error in &report.source_errors {
                println!(
                    "  unverified {}: {:?}: {}",
                    error.path.display(),
                    error.kind,
                    error.detail
                );
            }
            for capture in &report.untracked_identity_captures {
                println!(
                    "  {} identity_capture_only; project, admission and liveness unknown",
                    capture.session_nonce
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn collect_incident_list_entries(
    root: &Path,
    severity_filter: Option<&str>,
) -> Result<Vec<IncidentListEntry>> {
    let mut entries = Vec::new();
    let display_path = |path: &Path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string()
    };

    // Evidence a run captured (bd-reality-20260923-26n9r.8): visible before
    // anyone bundles it. A package that fails to parse or validate is listed
    // with the reason, not dropped and not fatal.
    for path in
        collect_captured_incident_evidence_paths(&root.join(INCIDENT_EVIDENCE_RELATIVE_DIR))?
    {
        entries.push(match read_captured_incident_evidence(&path) {
            Ok(package) => IncidentListEntry {
                severity: serde_json::to_value(package.severity)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
                    .unwrap_or_else(|| "unknown".to_string()),
                event_count: package.events.len(),
                created_at: package.collected_at,
                incident_id: package.incident_id,
                path: display_path(&path),
                source: "captured".to_string(),
                status: "valid".to_string(),
            },
            Err(err) => IncidentListEntry {
                incident_id: path
                    .parent()
                    .and_then(Path::file_name)
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                severity: "unknown".to_string(),
                event_count: 0,
                created_at: String::new(),
                path: display_path(&path),
                source: "captured".to_string(),
                status: format!("invalid: {err:#}"),
            },
        });
    }

    let bundle_paths = collect_incident_bundle_paths(root)?;
    // The signing key is only needed to verify bundles. Without it every
    // bundle is reported as unverifiable, and a bundle that fails verification
    // (for example one signed by a foreign key) is reported on its own line:
    // `incident list` is a read-only query, not a gate.
    let trusted_key_id = if bundle_paths.is_empty() {
        None
    } else {
        load_receipt_signing_material(None)?.map(|material| signing_material_key_id(&material))
    };
    for path in bundle_paths {
        let verified: Result<tools::replay_bundle::ReplayBundle> = match trusted_key_id.as_ref() {
            Some(key_id) => read_bundle_from_path_with_trusted_key(&path, Some(key_id.as_str()))
                .map_err(anyhow::Error::from),
            None => Err(missing_replay_bundle_signing_key_error("list").into()),
        };
        entries.push(match verified {
            Ok(bundle) => IncidentListEntry {
                severity: infer_incident_bundle_severity(&bundle),
                event_count: bundle.manifest.event_count,
                created_at: bundle.created_at,
                incident_id: bundle.incident_id,
                path: display_path(&path),
                source: "bundle".to_string(),
                status: "verified".to_string(),
            },
            Err(err) => IncidentListEntry {
                incident_id: path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                severity: "unknown".to_string(),
                event_count: 0,
                created_at: String::new(),
                path: display_path(&path),
                source: "bundle".to_string(),
                status: format!("unverified: {err:#}"),
            },
        });
    }

    if let Some(filter) = severity_filter {
        entries.retain(|entry| entry.severity == filter);
    }
    entries.sort_by(|left, right| {
        left.incident_id
            .cmp(&right.incident_id)
            .then_with(|| left.path.cmp(&right.path))
    });
    Ok(entries)
}

pub(crate) fn render_incident_list(
    entries: &[IncidentListEntry],
    severity_filter: Option<&str>,
) -> String {
    if entries.is_empty() {
        return match severity_filter {
            Some(filter) => format!("incident list: no incidents found for severity={filter}"),
            None => "incident list: no incidents found".to_string(),
        };
    }

    let mut lines = Vec::new();
    lines.push(format!("incident list: count={}", entries.len()));
    if let Some(filter) = severity_filter {
        lines.push(format!("severity_filter={filter}"));
    }
    lines.push("incident_id | severity | events | created_at | source | status | path".to_string());
    lines.push("----------- | -------- | ------ | ---------- | ------ | ------ | ----".to_string());
    for entry in entries {
        lines.push(format!(
            "{} | {} | {} | {} | {} | {} | {}",
            entry.incident_id,
            entry.severity,
            entry.event_count,
            entry.created_at,
            entry.source,
            entry.status,
            entry.path
        ));
    }
    if entries.iter().any(|entry| entry.source == "native_session") {
        lines.push(
            "Inspect retained supervisor evidence with `franken-node incident sessions --session <UUID>`; native-session entries are not replay bundles."
                .to_string(),
        );
    }
    lines.join("\n")
}

pub(crate) fn incident_list_json_payload(
    entries: &[IncidentListEntry],
    severity_filter: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "command": "incident.list",
        "schema_version": "incident-list-v1",
        "severity_filter": severity_filter,
        "filters": {
            "severity": severity_filter,
        },
        "count": entries.len(),
        "incidents": entries,
    })
}

pub(crate) const INCIDENT_CAPTURE_CLI_SCHEMA_VERSION: &str = "franken-node/incident-capture-cli/v1";

/// Export original supervisor signatures, or a selected session's membership
/// in its retained signed archive after compaction. Neither proof grants native
/// replay, current liveness or fleet-quiescence certification.
pub(crate) fn handle_incident_session_forensics(
    args: &cli::IncidentCaptureArgs,
    session_nonce: &str,
) -> Result<()> {
    #[cfg(not(feature = "engine"))]
    {
        let _ = (args, session_nonce);
        anyhow::bail!("`incident capture --from-session` requires a native-engine build");
    }
    #[cfg(feature = "engine")]
    {
        let (bytes, format, verification, inventory_projection, inventory_diagnostic) =
            match ops::native_session_inventory::export_local_native_session_forensics(
                session_nonce,
            ) {
                Ok(export) => {
                    let bytes = serde_json::to_vec(&export.bundle)
                        .context("failed serializing authenticated native-session forensics")?;
                    let byte_cap = match export.bundle.schema_version.as_str() {
                        frankenengine_verifier_sdk::native_session::NATIVE_SESSION_FORENSICS_V3_SCHEMA => {
                            frankenengine_verifier_sdk::native_session::MAX_NATIVE_SESSION_FORENSICS_V3_BYTES
                        }
                        frankenengine_verifier_sdk::native_session::NATIVE_SESSION_FORENSICS_V2_SCHEMA => {
                            frankenengine_verifier_sdk::native_session::MAX_NATIVE_SESSION_FORENSICS_V2_BYTES
                        }
                        _ => frankenengine_verifier_sdk::native_session::MAX_NATIVE_SESSION_FORENSICS_BYTES,
                    };
                    if bytes.len() > byte_cap {
                        anyhow::bail!("native-session forensic export exceeds its byte bound");
                    }
                    (
                        bytes,
                        "native-session-forensics",
                        serde_json::to_value(export.verification)?,
                        export.inventory_projection,
                        export.inventory_diagnostic,
                    )
                }
                Err(original_error) => {
                    let Some(export) =
                        ops::native_session_inventory::export_local_native_session_archive_proof(
                            session_nonce,
                        )?
                    else {
                        return Err(original_error);
                    };
                    (
                        export.proof,
                        "native-session-archive-proof",
                        serde_json::to_value(export.verification)?,
                        export.inventory_projection,
                        export.inventory_diagnostic,
                    )
                }
            };
        let bundle_path = args.out.clone().unwrap_or_else(|| {
            PathBuf::from(format!("INC-SESSION-{session_nonce}.fnforensics.json"))
        });
        if bundle_path.as_os_str().is_empty() {
            anyhow::bail!("native-session forensic export requires a nonempty --out path");
        }
        // The shared publisher stages owner-only bytes, syncs them, and uses a
        // no-clobber atomic publication. Failed authentication never opens the
        // destination, and repeated export cannot overwrite existing evidence.
        write_private_file(&bundle_path, bytes.as_slice(), false)
            .context("failed publishing native-session forensic export")?;
        let bundle_sha256 = hex::encode(sha2::Sha256::digest(&bytes));
        let report = serde_json::json!({
            "schema_version": "franken-node/incident-forensics-cli/v1",
            "command": "incident.capture",
            "status": "exported",
            "session_nonce": session_nonce,
            "bundle_path": bundle_path.display().to_string(),
            "bundle_sha256": bundle_sha256,
            "format": format,
            "inventory_projection": inventory_projection,
            "inventory_diagnostic": inventory_diagnostic,
            "verification": verification,
        });
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("Exported authenticated native-session forensics for {session_nonce}");
            println!("  bundle: {}", bundle_path.display());
            println!("  sha256: {bundle_sha256}");
            println!("  inventory: {}", inventory_projection.as_str());
            if let Some(diagnostic) = &inventory_diagnostic {
                println!("  inventory diagnostic: {diagnostic}");
            }
            println!(
                "  scope: {}; replay and quiescence uncertified",
                verification["scope"]
                    .as_str()
                    .unwrap_or("authenticated supervisor observations")
            );
            println!(
                "  offline verification: franken-verifier verify --format {format} --trusted-key-hex TRUSTED_PRODUCT_ROOT_HEX < BUNDLE_PATH"
            );
        }
        Ok(())
    }
}

/// `incident capture --from-run`: capture a recorded run as incident evidence
/// after the fact. The run's persisted host-effect ledger is re-verified
/// (hash chain, outcome counts, and the detached signature against the
/// product-root-signed session identity) and bound to the run receipt by
/// hash before any evidence is written; nothing is accepted from the
/// operator but the choice of run and the severity.
pub(crate) fn handle_incident_capture_command(args: &cli::IncidentCaptureArgs) -> Result<()> {
    let selector = args.from_run.trim();
    if let Some(session_nonce) = args.from_session.as_deref() {
        if !selector.is_empty() {
            anyhow::bail!(
                "`incident capture` requires exactly one of --from-run or --from-session"
            );
        }
        if args.severity.is_some() {
            anyhow::bail!(
                "--severity applies to --from-run; session forensics preserve the original signed observations"
            );
        }
        if session_nonce.is_empty() {
            anyhow::bail!("`incident capture --from-session` requires a native-session UUID");
        }
        return handle_incident_session_forensics(args, session_nonce);
    }
    if args.out.is_some() {
        anyhow::bail!("`incident capture --out` requires --from-session");
    }
    if selector.is_empty() {
        anyhow::bail!(
            "`incident capture` requires --from-run <receipt-id|receipt-path> or --from-session <UUID>"
        );
    }
    let project_root = std::env::current_dir().context("failed resolving the project directory")?;
    // A guest file named after a receipt must not redirect an ID lookup.
    // An explicit path (including ./<id>) can still select a copied receipt.
    let by_id = validate_run_receipt_id(selector).is_ok();
    let receipt_path = if by_id {
        find_dated_record(
            &project_root.join(".franken-node/state/execution-receipts"),
            selector,
            true,
        )?
        .ok_or_else(|| anyhow::anyhow!("no run receipt `{selector}` in this project"))?
    } else {
        PathBuf::from(selector)
    };
    let receipt = frankenengine_verifier_sdk::incident_bundle::decode_evidence_json(
        &bounded_read(&receipt_path, MAX_GENERAL_FILE_BYTES)
            .with_context(|| format!("failed reading run receipt {}", receipt_path.display()))?,
    )
    .with_context(|| format!("{} is not a run receipt", receipt_path.display()))?;
    if receipt["schema_version"] != RUN_EXECUTION_RECEIPT_SCHEMA_VERSION {
        anyhow::bail!(
            "{} is not a `{RUN_EXECUTION_RECEIPT_SCHEMA_VERSION}` receipt",
            receipt_path.display()
        );
    }
    let receipt_id = receipt["receipt_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("run receipt has no receipt_id"))?
        .to_string();
    validate_run_receipt_id(&receipt_id)?;
    anyhow::ensure!(
        !by_id || receipt_id == selector,
        "stored receipt identity differs from the requested run"
    );
    let receipt_hash = receipt["receipt_hash"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("run receipt has no receipt_hash"))?
        .to_string();

    let AuthenticatedRunLedgerRecord {
        record,
        record_path,
        product_root_key_id,
        runtime_evidence_identity_capture,
        record_json,
    } = load_authenticated_run_ledger_record(&project_root, &receipt)?;

    let ledger = &record.host_effect_ledger;
    if ledger.entries.is_empty() && record.native_replay.is_none() {
        anyhow::bail!(
            "run {receipt_id} has no recorded host entries or native replay inputs. \
             Inspect the saved receipt. External effects remain unknown. \
             A new run cannot recover the original execution and may duplicate effects."
        );
    }
    let severity_declared_explicitly = args.severity.is_some();
    let severity = match args.severity.as_deref() {
        None => tools::replay_bundle::IncidentSeverity::High,
        Some(raw) => match normalize_incident_severity_label(raw) {
            Some("low") => tools::replay_bundle::IncidentSeverity::Low,
            Some("medium") => tools::replay_bundle::IncidentSeverity::Medium,
            Some("high") => tools::replay_bundle::IncidentSeverity::High,
            Some("critical") => tools::replay_bundle::IncidentSeverity::Critical,
            _ => anyhow::bail!(
                "invalid --severity `{raw}`; expected one of: low, medium, high, critical"
            ),
        },
    };
    let incident_id = run_execution_incident_id(&ledger.chain_head_hash, &receipt_id);
    let evidence_relative = run_incident_evidence_relative_path(&incident_id);
    let evidence_path = project_root.join(&evidence_relative);
    let status = if evidence_path.is_file() {
        let mut existing = read_captured_incident_evidence(&evidence_path)?;
        if existing.incident_id != incident_id
            || existing.initial_state_snapshot["run_receipt_id"] != receipt_id
            || existing.initial_state_snapshot["run_receipt_hash"] != receipt_hash
            || existing.initial_state_snapshot["host_effect_chain_head"] != ledger.chain_head_hash
            || existing.initial_state_snapshot["run_origin"]
                != serde_json::json!({
                    "schema_version": INCIDENT_RUN_ORIGIN_SCHEMA,
                    "record_json": &record_json,
                })
            || existing.initial_state_snapshot.get("native_replay")
                != record
                    .native_replay
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()?
                    .as_ref()
        {
            anyhow::bail!(
                "existing captured incident does not belong to authenticated run {receipt_id}"
            );
        }
        let mut upgraded = false;
        match existing
            .initial_state_snapshot
            .get("runtime_evidence_identity_capture")
        {
            Some(capture) => {
                anyhow::ensure!(
                    capture == &runtime_evidence_identity_capture,
                    "existing captured runtime identity differs from the authenticated run"
                );
            }
            None => {
                existing.initial_state_snapshot["runtime_evidence_identity_capture"] =
                    runtime_evidence_identity_capture.clone();
                upgraded = true;
            }
        }
        if severity_declared_explicitly
            && (existing.severity != severity
                || existing.initial_state_snapshot["severity_declared_explicitly"] != true)
        {
            existing.severity = severity;
            existing.initial_state_snapshot["severity_declared_explicitly"] =
                serde_json::Value::Bool(true);
            if !existing
                .metadata
                .tags
                .iter()
                .any(|tag| tag == "operator-severity-explicit")
            {
                existing
                    .metadata
                    .tags
                    .push("operator-severity-explicit".to_string());
            }
            upgraded = true;
        }
        if upgraded {
            write_captured_incident_evidence(&evidence_path, &existing)?;
            "upgraded"
        } else {
            "already_captured"
        }
    } else {
        let mut tags = vec!["operator-captured".to_string(), "run".to_string()];
        if severity_declared_explicitly {
            tags.push("operator-severity-explicit".to_string());
        }
        let package = build_run_incident_evidence(&RunIncidentSource {
            incident_id: &incident_id,
            policy_mode: &record.policy_mode,
            app_path: &record.app_path,
            receipt_id: &receipt_id,
            receipt_hash: &receipt_hash,
            receipt_ref: &record.receipt_path,
            trace_id: &record.trace_id,
            ssrf_violations: &record.ssrf_violations,
            sentinel_enforced: record.sentinel_enforced,
            ledger,
            native_replay: record.native_replay.as_ref(),
            run_origin_record_json: &record_json,
            runtime_evidence_identity_capture: &runtime_evidence_identity_capture,
            ended_at: receipt["end_time_utc"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("run receipt has no end_time_utc"))?,
            execution_failure: receipt
                .get("execution_failure")
                .and_then(serde_json::Value::as_str),
            severity,
            severity_declared_explicitly,
            detector: "franken-node incident capture --from-run (operator)",
            title: format!("Operator capture of the run of {}", record.app_path),
            tags,
        })?;
        write_captured_incident_evidence(&evidence_path, &package)?;
        "captured"
    };

    let report = serde_json::json!({
        "schema_version": INCIDENT_CAPTURE_CLI_SCHEMA_VERSION,
        "command": "incident.capture",
        "status": status,
        "incident_id": incident_id,
        "evidence_path": evidence_relative,
        "receipt_id": receipt_id,
        "ledger_record": project_relative_display(&project_root, &record_path),
        "effect_count": ledger.effect_count,
        "denied_count": ledger.denied_count,
        "native_replay_available": record.native_replay.is_some(),
        "verification": {
            "chain": "valid",
            "signature": "valid",
            "product_root_key_id": product_root_key_id,
            "receipt_binding": "authenticated",
            "source_signature": "valid",
        },
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "incident {status}: {incident_id} ({} effect(s), {} denied) from run {receipt_id}; \
             export with `franken-node incident bundle --id {incident_id} --verify`",
            ledger.effect_count, ledger.denied_count
        );
    }
    Ok(())
}

#[cfg(feature = "engine")]
pub(crate) fn verify_run_ledger_record(
    project_root: &Path,
    record: &RunHostEffectLedgerRecord,
) -> Result<(String, serde_json::Value)> {
    let capture_path = record
        .runtime_evidence_identity_capture_path
        .as_deref()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "run {} recorded no runtime-evidence identity capture, so its ledger signature \
                 cannot be authenticated",
                record.receipt_id
            )
        })?;
    let capture = ops::engine_dispatcher::load_verified_recorded_host_effect_identity(
        project_root,
        &record.host_effect_ledger,
        Path::new(capture_path),
    )
    .with_context(|| {
        format!(
            "host-effect ledger of run {} failed verification",
            record.receipt_id
        )
    })?;
    Ok((
        capture.product_root_key_id.clone(),
        serde_json::to_value(capture)
            .context("failed serializing the authenticated public runtime identity")?,
    ))
}

#[cfg(not(feature = "engine"))]
pub(crate) fn verify_run_ledger_record(
    _project_root: &Path,
    record: &RunHostEffectLedgerRecord,
) -> Result<(String, serde_json::Value)> {
    anyhow::bail!(
        "verifying the host-effect ledger of run {} needs the `engine` feature",
        record.receipt_id
    )
}

pub(crate) fn resolve_incident_evidence_path(
    incident_id: &str,
    evidence_path_override: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(path) = evidence_path_override {
        return Ok(path.to_path_buf());
    }

    let resolved = config::Config::resolve(None, CliOverrides::default())
        .context("failed resolving configuration for incident evidence")?;
    let project_root =
        project_local_root_from_source_path(resolved.source_path.as_deref(), "incident evidence")?;
    Ok(project_root
        .join(INCIDENT_EVIDENCE_RELATIVE_DIR)
        .join(incident_id_slug(incident_id))
        .join(INCIDENT_EVIDENCE_FILE_NAME))
}

pub(crate) fn emit_incident_error_json(command: &str, error: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": "franken-node/incident-error-cli/v1",
            "command": command,
            "ok": false,
            "error": error,
        }))?
    );
    Ok(())
}

pub(crate) fn incident_fail(
    command: &str,
    json: bool,
    error: impl std::fmt::Display,
) -> Result<()> {
    // `{:#}` renders an anyhow chain (context: cause) so the JSON report names
    // the root cause, not only the outermost context.
    let message = format!("{error:#}");
    if json {
        emit_incident_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

/// Managed and run-derived evidence must authenticate against the configured
/// product source authority. The optional export signing key never supplies
/// that authority. Explicit external operator input remains visibly unsigned.
pub(crate) fn read_incident_bundle_evidence(
    path: &Path,
    incident_id: &str,
    explicit_input: bool,
) -> Result<(
    tools::replay_bundle::IncidentEvidencePackage,
    Option<ed25519_dalek::VerifyingKey>,
)> {
    let bytes = bounded_read(path, MAX_CAPTURED_INCIDENT_BYTES)
        .with_context(|| format!("failed reading {}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).context("not an incident evidence package")?;
    let working_dir = std::env::current_dir().context("failed resolving the project directory")?;
    let mut lexical_path = PathBuf::new();
    for component in working_dir.join(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                lexical_path.pop();
            }
            other => lexical_path.push(other.as_os_str()),
        }
    }
    let capture_root = working_dir.join(INCIDENT_EVIDENCE_RELATIVE_DIR);
    let in_capture_store = lexical_path.starts_with(&capture_root)
        || path
            .canonicalize()
            .ok()
            .zip(capture_root.canonicalize().ok())
            .is_some_and(|(candidate, root)| candidate.starts_with(root));
    let requires_authentication = !explicit_input
        || in_capture_store
        || value.get("source_signature").is_some()
        || value
            .get("incident_type")
            .and_then(serde_json::Value::as_str)
            == Some("runtime-security-control")
        || value
            .get("initial_state_snapshot")
            .and_then(|state| state.get("run_receipt_id"))
            .is_some()
        || value
            .get("initial_state_snapshot")
            .and_then(|state| state.get("native_replay"))
            .is_some()
        || value
            .get("initial_state_snapshot")
            .and_then(|state| state.get("run_origin"))
            .is_some();
    if requires_authentication {
        let signing = load_receipt_signing_material(None)?
            .ok_or_else(|| missing_replay_bundle_signing_key_error("source verification"))?;
        let package = tools::replay_bundle::parse_verified_incident_evidence_package(
            &bytes,
            Some(incident_id),
            &signing.signing_key.verifying_key(),
        )
        .context("captured incident source authentication failed")?;
        return Ok((package, Some(signing.signing_key.verifying_key())));
    }
    let package: tools::replay_bundle::IncidentEvidencePackage =
        serde_json::from_slice(&bytes).context("not an incident evidence package")?;
    tools::replay_bundle::validate_incident_evidence_package(&package, Some(incident_id))
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    Ok((package, None))
}

/// Older managed captures can acquire their original run proof at export,
/// while the source evidence remains untouched. The original persisted record
/// must still authenticate; an export key can never manufacture that proof.
pub(crate) fn attach_incident_run_origin(
    evidence: &mut tools::replay_bundle::IncidentEvidencePackage,
    source_authority: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<()> {
    if evidence.initial_state_snapshot.get("run_origin").is_some() {
        return Ok(());
    }
    let Some(receipt_id) = evidence
        .initial_state_snapshot
        .get("run_receipt_id")
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(());
    };
    if source_authority.is_none() {
        anyhow::bail!("run-derived evidence requires an authenticated source authority");
    }
    validate_run_receipt_id(receipt_id)?;
    let project_root = std::env::current_dir().context("failed resolving the project directory")?;
    let receipt_path = find_dated_record(
        &project_root.join(".franken-node/state/execution-receipts"),
        receipt_id,
        true,
    )?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "run {receipt_id} has no original receipt available to authenticate its incident export"
        )
    })?;
    let receipt = frankenengine_verifier_sdk::incident_bundle::decode_evidence_json(
        &bounded_read(&receipt_path, MAX_GENERAL_FILE_BYTES)
            .with_context(|| format!("failed reading {}", receipt_path.display()))?,
    )
    .context("original run receipt is not valid JSON")?;
    anyhow::ensure!(
        receipt["receipt_id"] == receipt_id
            && receipt["receipt_hash"].is_string()
            && receipt["receipt_hash"] == evidence.initial_state_snapshot["run_receipt_hash"],
        "original receipt identity differs from the captured incident"
    );
    let authenticated = load_authenticated_run_ledger_record(&project_root, &receipt)?;
    evidence.initial_state_snapshot["run_origin"] = serde_json::json!({
        "schema_version": INCIDENT_RUN_ORIGIN_SCHEMA,
        "record_json": authenticated.record_json,
    });
    Ok(())
}

pub(crate) fn handle_incident_bundle_command(args: &cli::IncidentBundleArgs) -> Result<()> {
    if args.id.trim().is_empty() {
        return incident_fail(
            "incident.bundle",
            args.json,
            "`incident bundle` requires --id",
        );
    }
    // Prepare receipt export context upfront - fails immediately if receipt export
    // is requested but signing material is unavailable (sign-or-fail).
    let receipt_export_ctx = match prepare_receipt_export_context(
        args.receipt_out.as_deref(),
        args.receipt_summary_out.as_deref(),
        args.receipt_signing_key.as_deref(),
    ) {
        Ok(ctx) => ctx,
        Err(err) => return incident_fail("incident.bundle", args.json, err),
    };
    if !args.json {
        eprintln!(
            "franken-node incident bundle: id={} verify={}",
            args.id, args.verify
        );
    }
    let evidence_path =
        match resolve_incident_evidence_path(&args.id, args.evidence_path.as_deref()) {
            Ok(path) => path,
            Err(err) => return incident_fail("incident.bundle", args.json, err),
        };
    if !evidence_path.is_file() {
        return incident_fail(
            "incident.bundle",
            args.json,
            format!(
                "failed reading authoritative incident evidence {}: file is missing or is not a regular file",
                evidence_path.display()
            ),
        );
    }
    let output_path = incident_bundle_output_path(&args.id);
    if let Some(ctx) = &receipt_export_ctx
        && let Err(err) = ctx
            .protect(&evidence_path)
            .and_then(|()| ctx.protect(&output_path))
    {
        return incident_fail("incident.bundle", args.json, err);
    }
    let (mut evidence, source_authority) =
        match read_incident_bundle_evidence(&evidence_path, &args.id, args.evidence_path.is_some())
        {
            Ok(evidence) => evidence,
            Err(err) => {
                return incident_fail(
                    "incident.bundle",
                    args.json,
                    format!(
                        "failed reading authoritative incident evidence {}: {err:#}",
                        evidence_path.display()
                    ),
                );
            }
        };
    if let Err(err) = attach_incident_run_origin(&mut evidence, source_authority.as_ref()) {
        return incident_fail("incident.bundle", args.json, err);
    }
    let mut bundle = match generate_replay_bundle_from_evidence(&evidence).with_context(|| {
        format!(
            "failed generating replay bundle from authoritative evidence {}",
            evidence_path.display()
        )
    }) {
        Ok(bundle) => bundle,
        Err(err) => return incident_fail("incident.bundle", args.json, err),
    };
    if args.verify {
        let valid = match validate_bundle_integrity(&bundle)
            .with_context(|| format!("failed validating replay bundle for {}", args.id))
        {
            Ok(valid) => valid,
            Err(err) => return incident_fail("incident.bundle", args.json, err),
        };
        if !args.json {
            eprintln!(
                "bundle integrity: {}",
                if valid { "valid" } else { "invalid" }
            );
        }
        if !valid {
            return incident_fail(
                "incident.bundle",
                args.json,
                "generated replay bundle failed integrity validation",
            );
        }
    }

    // When exporting both, sign the bundle and its receipt with the same
    // loaded key even if a key rotation happens while gathering evidence.
    let bundle_key;
    let replay_signing_material = if let Some(ctx) = &receipt_export_ctx {
        &ctx.signing_material
    } else {
        bundle_key = match load_receipt_signing_material(args.receipt_signing_key.as_deref()) {
            Ok(Some(material)) => material,
            Ok(None) => {
                return incident_fail(
                    "incident.bundle",
                    args.json,
                    missing_replay_bundle_signing_key_error("export"),
                );
            }
            Err(err) => return incident_fail("incident.bundle", args.json, err),
        };
        &bundle_key
    };
    let replay_bundle_signing_material = ReplayBundleSigningMaterial {
        signing_key: &replay_signing_material.signing_key,
        key_source: replay_signing_material.source,
        signing_identity: "incident-control-plane",
    };
    if let Err(err) = sign_replay_bundle(&mut bundle, &replay_bundle_signing_material)
        .context("failed signing incident replay bundle")
    {
        return incident_fail("incident.bundle", args.json, err);
    }
    let trusted_key_id = signing_material_key_id(replay_signing_material);

    // Validate the original statement independently of the export signature,
    // including its receipt, ledger, timeline and captured-input bindings.
    let run_origin = if bundle.initial_state_snapshot.get("run_origin").is_some() {
        let Some(run_key) = source_authority.as_ref() else {
            return incident_fail(
                "incident.bundle",
                args.json,
                "original run proof has no authenticated source authority",
            );
        };
        let verified = tools::replay_bundle::to_canonical_json(&bundle)
            .map_err(anyhow::Error::from)
            .and_then(|json| {
                frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle_with_run_key(
                    json.as_bytes(),
                    &replay_signing_material.signing_key.verifying_key(),
                    run_key,
                )
                .map_err(anyhow::Error::from)
            });
        match verified {
            Ok(verified) => Some(verified.run_origin),
            Err(err) => {
                return incident_fail(
                    "incident.bundle",
                    args.json,
                    format!("original run proof failed export verification: {err:#}"),
                );
            }
        }
    } else {
        None
    };

    if let Err(err) = write_bundle_to_path_with_trusted_key(&bundle, &output_path, &trusted_key_id)
        .with_context(|| {
            format!(
                "failed writing incident bundle to {}",
                output_path.display()
            )
        })
    {
        return incident_fail("incident.bundle", args.json, err);
    }

    if args.json || receipt_export_ctx.is_some() {
        let payload = serde_json::json!({
            "command": "incident.bundle",
            "schema_version": "incident-bundle-cli-v1",
            "incident_id": args.id,
            "verify": args.verify,
            "bundle_path": output_path.display().to_string(),
            "evidence_path": evidence_path.display().to_string(),
            "source_authenticated": source_authority.is_some(),
            "run_origin_authenticated": run_origin.is_some(),
            "run_origin": run_origin,
            "trusted_key_id": trusted_key_id,
            "bundle_id": bundle.bundle_id,
            "integrity_hash": bundle.integrity_hash,
            "timeline_event_count": bundle.timeline.len(),
        });
        if let Some(ref ctx) = receipt_export_ctx
            && let Err(err) = export_signed_receipts(
                "incident_bundle",
                "incident-control-plane",
                "Wrote the signed incident replay bundle",
                &serde_json::json!({
                    "command": "incident.bundle",
                    "incident_id": args.id,
                    "verify": args.verify,
                    "evidence_path": evidence_path.display().to_string(),
                }),
                &payload,
                vec![format!("replay-bundle:sha256:{}", bundle.integrity_hash)],
                ctx,
            )
        {
            return incident_fail(
                "incident.bundle",
                args.json,
                err.context("incident bundle written but receipt export failed"),
            );
        }
        if args.json {
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
    }
    if !args.json {
        eprintln!(
            "incident bundle written: {} evidence={}",
            output_path.display(),
            evidence_path.display()
        );
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IncidentReplayCliSummary {
    pub(crate) bundle_id: uuid::Uuid,
    pub(crate) incident_id: String,
    pub(crate) bundle_created_at: String,
    pub(crate) policy_version: String,
    pub(crate) integrity_hash: String,
    pub(crate) initial_state_snapshot: serde_json::Value,
    pub(crate) replay_kind: String,
    pub(crate) matched: bool,
    pub(crate) event_count: usize,
    pub(crate) expected_sequence_hash: String,
    pub(crate) replayed_sequence_hash: String,
    /// Verified timeline events from the bundle, surfaced so `--json` can emit
    /// the reconstructed incident timeline alongside the replay result.
    pub(crate) timeline: Vec<tools::replay_bundle::TimelineEvent>,
    pub(crate) execution_result: Option<ops::native_replay::NativeReplayOutcome>,
    /// Authenticated native replay capture extracted from the single immutable
    /// bundle buffer when `--execute` is enabled. Never re-read from disk.
    pub(crate) native_replay_capture: Option<ops::native_replay::NativeReplayCapture>,
    pub(crate) run_origin: Option<frankenengine_verifier_sdk::incident_bundle::VerifiedRunOrigin>,
    pub(crate) runtime_origin:
        Option<frankenengine_verifier_sdk::incident_bundle::VerifiedRuntimeOrigin>,
}

impl IncidentReplayCliSummary {
    pub(crate) fn authentication_scope(&self) -> &'static str {
        if self.runtime_origin.is_some() {
            "authenticated_runtime_incident"
        } else if self.run_origin.is_some() {
            "authenticated_run_incident"
        } else {
            "authenticated_recorded_incident"
        }
    }
}

pub(crate) struct AuthenticatedIncidentBundle {
    pub(crate) bundle: tools::replay_bundle::ReplayBundle,
    pub(crate) run_origin: Option<frankenengine_verifier_sdk::incident_bundle::VerifiedRunOrigin>,
    pub(crate) runtime_origin:
        Option<frankenengine_verifier_sdk::incident_bundle::VerifiedRuntimeOrigin>,
}

/// Authenticate the export and original execution against independently chosen
/// authorities using one bounded immutable byte buffer. Native consumers must
/// never reopen a bundle between origin verification and input extraction.
pub(crate) fn read_authenticated_incident_bundle(
    bundle_path: &Path,
    trusted_key_ids: &[String],
    trusted_run_key: Option<&ed25519_dalek::VerifyingKey>,
    trusted_runtime_key: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<AuthenticatedIncidentBundle> {
    anyhow::ensure!(
        trusted_runtime_key.is_none() || trusted_run_key.is_some(),
        "--trusted-runtime-public-key requires --trusted-run-public-key"
    );
    // bd-rjc2m: carry the full cause chain (e.g. "bundle integrity mismatch")
    // so fail-closed replays name the refusal instead of a bare context line.
    let bytes = bounded_read(bundle_path, MAX_CAPTURED_INCIDENT_BYTES)
        .with_context(|| format!("failed reading replay bundle {}", bundle_path.display()))?;
    let bundle =
        tools::replay_bundle::parse_replay_bundle_with_trusted_keys(&bytes, trusted_key_ids)
            .map_err(|err| {
                anyhow::anyhow!(
                    "failed reading replay bundle {}: {err:#}",
                    bundle_path.display()
                )
            })?;
    let (run_origin, runtime_origin) = if let Some(run_key) = trusted_run_key {
        // The first verifier has already bound this embedded public key to an
        // externally supplied trusted key ID. Reuse that authenticated key and
        // the exact same immutable bytes for the independent origin verifier.
        let signature = bundle
            .signature
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("verified replay bundle is missing its signature"))?;
        let mut key_bytes = [0_u8; 32];
        hex::decode_to_slice(&signature.public_key_hex, &mut key_bytes)
            .context("invalid authenticated bundle public key")?;
        let bundle_key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)?;
        if let Some(runtime_key) = trusted_runtime_key {
            let verified =
                frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle_with_runtime_keys(
                    &bytes,
                    &bundle_key,
                    run_key,
                    runtime_key,
                )
                .context("original runtime proof verification failed before replay")?;
            (Some(verified.run_origin), Some(verified.runtime_origin))
        } else {
            let verified =
                frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle_with_run_key(
                    &bytes,
                    &bundle_key,
                    run_key,
                )
                .context("original run proof verification failed before replay")?;
            (Some(verified.run_origin), None)
        }
    } else {
        (None, None)
    };
    Ok(AuthenticatedIncidentBundle {
        bundle,
        run_origin,
        runtime_origin,
    })
}

pub(crate) fn incident_replay_cli_summary(
    bundle_path: &Path,
    trusted_key_ids: &[String],
    execute: bool,
    require_policy_equivalence: bool,
    trusted_run_key: Option<&ed25519_dalek::VerifyingKey>,
    trusted_runtime_key: Option<&ed25519_dalek::VerifyingKey>,
    timeout: std::time::Duration,
) -> Result<IncidentReplayCliSummary> {
    #[cfg(not(feature = "engine"))]
    let _ = timeout;
    anyhow::ensure!(
        !require_policy_equivalence
            || (execute && trusted_run_key.is_some() && trusted_runtime_key.is_some()),
        "--require-policy-equivalence requires --execute, --trusted-run-public-key and --trusted-runtime-public-key"
    );
    let AuthenticatedIncidentBundle {
        bundle,
        run_origin,
        runtime_origin,
    } = read_authenticated_incident_bundle(
        bundle_path,
        trusted_key_ids,
        trusted_run_key,
        trusted_runtime_key,
    )?;
    let outcome = replay_bundle_with_trusted_keys(&bundle, trusted_key_ids).map_err(|err| {
        anyhow::anyhow!("failed replaying bundle {}: {err:#}", bundle_path.display())
    })?;
    let (execution_result, native_replay_capture): (
        Option<ops::native_replay::NativeReplayOutcome>,
        Option<ops::native_replay::NativeReplayCapture>,
    ) = if execute {
        if !outcome.matched {
            anyhow::bail!("recorded trace integrity failed before native re-execution");
        }
        let value = bundle
            .initial_state_snapshot
            .get("native_replay")
            .ok_or_else(|| {
                let operations = tools::counterfactual_replay::recorded_write_counts(&bundle)
                    .map_or_else(
                        || "Recorded fs_write operation counts are unknown.".to_owned(),
                        |(completed, failed)| format!(
                            "Recorded completed fs_write operations={completed}, host errors={failed}."
                        ),
                    );
                anyhow::anyhow!(
                    "this bundle has no captured native execution inputs. The recorded trace matched. \
                     {operations} \
                     Current file contents and unrecorded effects are unknown. Inspect the trace read-only \
                     with incident replay using the same bundle and keys, omitting --execute, \
                     --require-policy-equivalence, --robot and --native-tick. A new run cannot recover \
                     the original execution and may duplicate effects. This does not authorize a retry."
                )
            })?;
        let capture: ops::native_replay::NativeReplayCapture =
            serde_json::from_value(value.clone()).context("invalid native replay capsule")?;
        capture
            .validate()
            .map_err(|error| anyhow::anyhow!("native replay capture is invalid: {error}"))?;
        #[cfg(feature = "engine")]
        {
            let execution = if require_policy_equivalence {
                ops::native_replay::reexecute_supervised_with_policy_equivalence(&capture, timeout)
            } else {
                ops::native_replay::reexecute_supervised(&capture, timeout)
            };
            let execution = execution
                .map_err(|error| anyhow::anyhow!("native re-execution failed: {error}"))?;
            (Some(execution), Some(capture))
        }
        #[cfg(not(feature = "engine"))]
        {
            anyhow::bail!("incident replay --execute requires a build with the `engine` feature");
        }
    } else {
        (None, None)
    };
    let matched = outcome.matched
        && execution_result
            .as_ref()
            .is_none_or(|execution| execution.matched);
    let replay_kind = execution_result.as_ref().map_or_else(
        || "recorded_trace".to_string(),
        |execution| execution.replay_kind.clone(),
    );

    Ok(IncidentReplayCliSummary {
        bundle_id: bundle.bundle_id,
        incident_id: outcome.incident_id,
        bundle_created_at: bundle.created_at,
        policy_version: bundle.policy_version,
        integrity_hash: bundle.integrity_hash,
        initial_state_snapshot: bundle.initial_state_snapshot,
        replay_kind,
        matched,
        event_count: outcome.event_count,
        expected_sequence_hash: outcome.expected_sequence_hash,
        replayed_sequence_hash: outcome.replayed_sequence_hash,
        timeline: bundle.timeline,
        execution_result,
        native_replay_capture,
        run_origin,
        runtime_origin,
    })
}

pub(crate) fn sanitize_ttr_trace_identifier(raw: &str) -> String {
    let mut sanitized = String::from("incident-");
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == ':' {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    sanitized
}

pub(crate) fn sanitize_ttr_env_value(raw: &str) -> String {
    raw.chars()
        .map(|ch| if ch.is_ascii_control() { '_' } else { ch })
        .collect()
}

pub(crate) fn build_incident_time_travel_report(
    summary: &IncidentReplayCliSummary,
    inspect_steps: bool,
    step: Option<u64>,
) -> Result<frankenengine_node::replay::time_travel_engine::TimeTravelNavigationReport> {
    use frankenengine_node::replay::time_travel_engine::{
        EnvironmentSnapshot, ReplayEngine, SideEffect, StepNavigator, TraceBuilder,
        validate_trace_step_count,
    };
    use frankenengine_node::storage::cas::ReplayCasWriter;

    let ttr_trace_id = sanitize_ttr_trace_identifier(&summary.incident_id);
    validate_trace_step_count(&ttr_trace_id, summary.timeline.len())
        .map_err(|err| anyhow::anyhow!("build time-travel workflow trace: {err}"))?;
    let clock_seed_ns = chrono::DateTime::parse_from_rfc3339(&summary.bundle_created_at)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
        .and_then(|ns| u64::try_from(ns).ok())
        .unwrap_or(0);
    let env_vars = std::collections::BTreeMap::from([
        ("bundle_id".to_string(), summary.bundle_id.to_string()),
        (
            "integrity_hash".to_string(),
            sanitize_ttr_env_value(&summary.integrity_hash),
        ),
        (
            "policy_version".to_string(),
            sanitize_ttr_env_value(&summary.policy_version),
        ),
        (
            "replay_kind".to_string(),
            sanitize_ttr_env_value(&summary.replay_kind),
        ),
    ]);
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let env_snapshot = EnvironmentSnapshot::new(
        clock_seed_ns,
        env_vars,
        &platform,
        env!("CARGO_PKG_VERSION"),
    );

    let mut cas =
        ReplayCasWriter::create().map_err(|err| anyhow::anyhow!("open time-travel CAS: {err}"))?;

    let mut builder = TraceBuilder::new(&ttr_trace_id, "incident-replay", env_snapshot);
    let mut state_hash = cas
        .put(
            &serde_json::to_vec(&summary.initial_state_snapshot)
                .context("serialize initial_state_snapshot for time-travel CAS")?,
        )
        .map_err(|err| anyhow::anyhow!("store pre_state in time-travel CAS: {err}"))?;
    let capability_ref = format!("policy:{}", sanitize_ttr_env_value(&summary.policy_version));

    for (idx, event) in summary.timeline.iter().enumerate() {
        let step_input = serde_json::to_vec(&serde_json::json!({
            "sequence_number": event.sequence_number,
            "event_type": event.event_type,
            "causal_parent": event.causal_parent,
            "timestamp": event.timestamp,
        }))
        .context("serialize timeline step input")?;
        let step_output =
            serde_json::to_vec(&event.payload).context("serialize timeline step payload")?;
        // The previous post-state is already in this invocation's CAS.
        let pre_state_hash = state_hash;
        let result_hash = cas
            .put(&step_output)
            .map_err(|err| anyhow::anyhow!("store step result in time-travel CAS: {err}"))?;
        let running_state = serde_json::to_vec(&serde_json::json!({
            "prev_state_hash": pre_state_hash.as_str(),
            "sequence_number": event.sequence_number,
            "event_type": event.event_type,
            "result_hash": result_hash.as_str(),
        }))
        .context("serialize post-step state commitment")?;
        state_hash = cas
            .put(&running_state)
            .map_err(|err| anyhow::anyhow!("store post_state in time-travel CAS: {err}"))?;

        let effect = SideEffect::recorded(
            event.event_type.as_str(),
            &capability_ref,
            pre_state_hash,
            result_hash,
            state_hash.clone(),
            step_output.clone(),
        );
        let fallback_ns = u64::try_from(idx).unwrap_or(u64::MAX).saturating_mul(1_000);
        let timestamp_ns = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
            .ok()
            .and_then(|dt| dt.timestamp_nanos_opt())
            .and_then(|ns| u64::try_from(ns).ok())
            .map_or(fallback_ns, |ns| ns.saturating_sub(clock_seed_ns));
        builder.record_step(step_input, step_output, vec![effect], timestamp_ns);
    }

    let (trace, _) = builder
        .build()
        .map_err(|err| anyhow::anyhow!("build time-travel workflow trace: {err}"))?;
    let mut engine = ReplayEngine::new();
    engine
        .register_trace(trace)
        .map_err(|err| anyhow::anyhow!("register time-travel workflow trace: {err}"))?;
    let ttr_replay = {
        let cas = cas
            .seal()
            .map_err(|err| anyhow::anyhow!("seal time-travel CAS: {err}"))?;
        engine
            .verify_replay_from_cas(&ttr_trace_id, &cas)
            .map_err(|err| anyhow::anyhow!("verify time-travel replay from CAS: {err}"))?
    };
    // This command owns the only consumer. Transfer the verified trace to
    // the navigator, which revalidates it before building prefix digests.
    let trace = engine
        .remove_trace(&ttr_trace_id)
        .context("time-travel trace missing after replay")?;
    let mut navigator = StepNavigator::new(trace)
        .map_err(|err| anyhow::anyhow!("open time-travel step navigator: {err}"))?;
    if let Some(target_seq) = step {
        navigator
            .step_to(target_seq)
            .map_err(|err| anyhow::anyhow!("time-travel step navigation failed: {err}"))?;
    }
    Ok(navigator.build_report(ttr_replay.verdict, inspect_steps))
}

pub(crate) fn read_bounded_native_robot_lines() -> Result<Vec<String>> {
    let stdin = std::io::stdin();
    ops::native_replay::read_bounded_native_robot_lines_from(stdin.lock())
        .map_err(anyhow::Error::msg)
}

pub(crate) fn handle_incident_replay_command(args: &cli::IncidentReplayArgs) -> Result<()> {
    if args.robot && !args.execute {
        return incident_fail("incident.replay", args.json, "--robot requires --execute");
    }
    if args.native_tick.is_some() && !args.execute {
        return incident_fail(
            "incident.replay",
            args.json,
            "--native-tick requires --execute",
        );
    }
    if args.robot && (args.inspect_steps || args.step.is_some() || args.native_tick.is_some()) {
        return incident_fail(
            "incident.replay",
            args.json,
            "--robot cannot be combined with --inspect-steps, --step, or --native-tick",
        );
    }
    if args.require_policy_equivalence
        && (!args.execute
            || args.trusted_run_public_key.is_none()
            || args.trusted_runtime_public_key.is_none())
    {
        return incident_fail(
            "incident.replay",
            args.json,
            "--require-policy-equivalence requires --execute, --trusted-run-public-key and --trusted-runtime-public-key",
        );
    }
    if args.trusted_runtime_public_key.is_some() && args.trusted_run_public_key.is_none() {
        return incident_fail(
            "incident.replay",
            args.json,
            "--trusted-runtime-public-key requires --trusted-run-public-key",
        );
    }
    if args.bundle.as_os_str().is_empty() {
        return incident_fail(
            "incident.replay",
            args.json,
            "`incident replay` requires --bundle",
        );
    }
    if !args.json && !args.robot {
        eprintln!(
            "franken-node incident replay: bundle={}",
            args.bundle.display()
        );
    }
    let trusted_key_ids = match replay_trusted_key_ids(
        args.trusted_public_key.as_deref(),
        args.trusted_key_dir.as_deref(),
    ) {
        Ok(ids) => ids,
        Err(err) => return incident_fail("incident.replay", args.json, err),
    };
    let trusted_run_key = match args
        .trusted_run_public_key
        .as_deref()
        .map(load_replay_trust_anchor)
        .transpose()
        .context("failed loading --trusted-run-public-key")
    {
        Ok(key) => key,
        Err(err) => return incident_fail("incident.replay", args.json, err),
    };
    let trusted_runtime_key = match args
        .trusted_runtime_public_key
        .as_deref()
        .map(load_replay_trust_anchor)
        .transpose()
        .context("failed loading --trusted-runtime-public-key")
    {
        Ok(key) => key,
        Err(err) => return incident_fail("incident.replay", args.json, err),
    };
    let timeout = std::time::Duration::from_millis(args.timeout_ms);
    let summary = match incident_replay_cli_summary(
        &args.bundle,
        &trusted_key_ids,
        args.execute,
        args.require_policy_equivalence,
        trusted_run_key.as_ref(),
        trusted_runtime_key.as_ref(),
        timeout,
    ) {
        Ok(summary) => summary,
        Err(err) => return incident_fail("incident.replay", args.json, err),
    };
    if args.robot {
        if !summary.matched {
            return incident_fail(
                "incident.replay",
                args.json,
                format!(
                    "replay mismatch for incident {} in bundle {}; refusing --robot session",
                    summary.incident_id,
                    args.bundle.display()
                ),
            );
        }
        let Some(capture) = summary.native_replay_capture.as_ref() else {
            return incident_fail(
                "incident.replay",
                args.json,
                "native time-travel --robot requires a verified native replay capture",
            );
        };
        match capture.terminal_state() {
            Ok(ops::native_replay::NativeReplayTerminalState::Completed) => {}
            Ok(_) => {
                return incident_fail(
                    "incident.replay",
                    args.json,
                    "native time-travel --robot requires a completed native capture (failure-prefix captures carry no finalized nondeterminism cursor)",
                );
            }
            Err(error) => {
                return incident_fail(
                    "incident.replay",
                    args.json,
                    anyhow::anyhow!("native replay capture terminal state invalid: {error}"),
                );
            }
        }
        let lines = match read_bounded_native_robot_lines() {
            Ok(lines) => lines,
            Err(err) => return incident_fail("incident.replay", args.json, err),
        };
        let robot_request = ops::native_replay::NativeTimeTravelRobotRequest {
            lines,
            checkpoint_interval: None,
            redact_secret_values: true,
            require_policy_equivalence: args.require_policy_equivalence,
        };
        #[cfg(feature = "engine")]
        {
            let responses = match ops::native_replay::time_travel_robot_supervised(
                capture,
                &robot_request,
                timeout,
            ) {
                Ok(responses) => responses,
                Err(error) => {
                    return incident_fail(
                        "incident.replay",
                        args.json,
                        anyhow::anyhow!("native time-travel --robot session failed: {error}"),
                    );
                }
            };
            for line in responses {
                println!("{line}");
            }
            return Ok(());
        }
        #[cfg(not(feature = "engine"))]
        {
            let _ = (capture, robot_request, timeout);
            return incident_fail(
                "incident.replay",
                args.json,
                "incident replay --robot requires a build with the `engine` feature",
            );
        }
    }
    let time_travel_report = if args.inspect_steps || args.step.is_some() {
        match build_incident_time_travel_report(&summary, args.inspect_steps, args.step) {
            Ok(report) => Some(report),
            Err(err) => return incident_fail("incident.replay", args.json, err),
        }
    } else {
        None
    };
    let native_time_travel: Option<serde_json::Value> = if args.execute
        && (args.inspect_steps || args.native_tick.is_some())
        && summary.matched
    {
        let Some(capture) = summary.native_replay_capture.as_ref() else {
            return incident_fail(
                "incident.replay",
                args.json,
                "authenticated native replay capture missing after --execute",
            );
        };
        match capture.terminal_state() {
            Ok(ops::native_replay::NativeReplayTerminalState::Completed) => {
                let tt_request = ops::native_replay::NativeTimeTravelRequest {
                    tick: args.native_tick,
                    why_tick: None,
                    checkpoint_interval: None,
                    include_events: args.inspect_steps,
                    capture_state_snapshot: true,
                    redact_secret_values: true,
                    breakpoints: Vec::new(),
                    require_policy_equivalence: args.require_policy_equivalence,
                };
                #[cfg(feature = "engine")]
                {
                    match ops::native_replay::time_travel_inspect_supervised(
                        capture,
                        &tt_request,
                        timeout,
                    ) {
                        Ok(report) => match serde_json::to_value(report) {
                            Ok(value) => Some(value),
                            Err(error) => {
                                return incident_fail(
                                    "incident.replay",
                                    args.json,
                                    anyhow::anyhow!(
                                        "failed serializing native time-travel report: {error}"
                                    ),
                                );
                            }
                        },
                        Err(error) => {
                            return incident_fail(
                                "incident.replay",
                                args.json,
                                anyhow::anyhow!("native time-travel inspection failed: {error}"),
                            );
                        }
                    }
                }
                #[cfg(not(feature = "engine"))]
                {
                    let _ = (tt_request, timeout);
                    return incident_fail(
                        "incident.replay",
                        args.json,
                        "native time-travel inspection requires a build with the `engine` feature",
                    );
                }
            }
            Ok(_) if args.native_tick.is_some() => {
                return incident_fail(
                    "incident.replay",
                    args.json,
                    "--native-tick requires a completed native capture",
                );
            }
            Ok(_) => Some(serde_json::json!({
                "available": false,
                "reason": "native time-travel cursor requires a completed native capture (failure-prefix captures carry no finalized nondeterminism cursor)",
            })),
            Err(error) => {
                return incident_fail(
                    "incident.replay",
                    args.json,
                    anyhow::anyhow!("native replay capture terminal state invalid: {error}"),
                );
            }
        }
    } else {
        None
    };
    // bd-x8d9t: mirror the replay lifecycle into the registered TNR event
    // stream (docs/observability/tnr_event_metrics_registry.md) so one
    // --trace-id correlates a run's effects with the replay of its incident
    // bundle. FN-TTR-001 = bundle loaded + signature-verified; FN-TTR-002 =
    // verdict emitted; FN-TTR-ERR-001 precedes the fail-closed mismatch exit.
    let ttr_structured_log_line =
        |event_code: &str, message: String, details: serde_json::Value| -> RunStructuredLogLine {
            RunStructuredLogLine {
                timestamp: chrono::Utc::now().to_rfc3339(),
                level: if event_code.contains("-ERR-") {
                    "error"
                } else {
                    "info"
                },
                event_code: event_code.to_string(),
                message,
                trace_id: args.trace_id.clone(),
                span_id: "incident-replay".to_string(),
                surface: "CLI-INCIDENT",
                details: Some(details),
            }
        };
    if args.structured_logs_jsonl {
        let loaded = ttr_structured_log_line(
            "FN-TTR-001",
            format!(
                "replay bundle loaded: incident_id={} timeline_events={}",
                summary.incident_id,
                summary.timeline.len()
            ),
            serde_json::json!({
                "incident_id": &summary.incident_id,
                "bundle": args.bundle.display().to_string(),
                "timeline_events": summary.timeline.len(),
                "replay_kind": &summary.replay_kind,
                "authentication_scope": summary.authentication_scope(),
                "runtime_origin_verified": summary.runtime_origin.is_some(),
            }),
        );
        eprintln!("{}", serde_json::to_string(&loaded)?);
        let verdict = ttr_structured_log_line(
            "FN-TTR-002",
            format!(
                "replay verdict emitted: matched={} event_count={}",
                summary.matched, summary.event_count
            ),
            serde_json::json!({
                "incident_id": &summary.incident_id,
                "matched": summary.matched,
                "event_count": summary.event_count,
                "replay_kind": &summary.replay_kind,
                "execution_result": &summary.execution_result,
                "authentication_scope": summary.authentication_scope(),
                "runtime_origin_verified": summary.runtime_origin.is_some(),
                "expected_sequence_hash": &summary.expected_sequence_hash,
                "replayed_sequence_hash": &summary.replayed_sequence_hash,
            }),
        );
        eprintln!("{}", serde_json::to_string(&verdict)?);
        if !summary.matched {
            let diverged = ttr_structured_log_line(
                "FN-TTR-ERR-001",
                format!(
                    "replay divergence: expected={} replayed={}",
                    summary.expected_sequence_hash, summary.replayed_sequence_hash
                ),
                serde_json::json!({
                    "incident_id": &summary.incident_id,
                    "expected_sequence_hash": &summary.expected_sequence_hash,
                    "replayed_sequence_hash": &summary.replayed_sequence_hash,
                    "execution_result": &summary.execution_result,
                }),
            );
            eprintln!("{}", serde_json::to_string(&diverged)?);
        }
    }
    // Preserve the machine-parseable stderr contract consumed by
    // tests/incident_cli_e2e.rs (`parse_replay_result`) regardless of --json.
    eprintln!(
        "incident replay result: matched={} event_count={} expected={} replayed={}",
        summary.matched,
        summary.event_count,
        summary.expected_sequence_hash,
        summary.replayed_sequence_hash
    );
    if args.verbose {
        eprintln!(
            "incident replay verbose: incident_id={} timeline_events={} expected_hash={} replayed_hash={}",
            summary.incident_id,
            summary.timeline.len(),
            summary.expected_sequence_hash,
            summary.replayed_sequence_hash
        );
    }
    if args.json {
        let mut payload = serde_json::json!({
            "command": "incident.replay",
            "schema_version": "incident-replay-cli-v1",
            "incident_id": &summary.incident_id,
            "replay_kind": &summary.replay_kind,
            "replay_result": {
                "matched": summary.matched,
                "event_count": summary.event_count,
                "expected_sequence_hash": &summary.expected_sequence_hash,
                "replayed_sequence_hash": &summary.replayed_sequence_hash,
            },
            "timeline": &summary.timeline,
            "execution_result": &summary.execution_result,
            "run_origin_verified": summary.run_origin.is_some(),
            "run_origin": &summary.run_origin,
            "runtime_origin_verified": summary.runtime_origin.is_some(),
            "runtime_origin": &summary.runtime_origin,
            "authentication_scope": summary.authentication_scope(),
        });
        if let Some(report) = &time_travel_report {
            payload["time_travel"] = serde_json::to_value(report)?;
        }
        if let Some(native_tt) = &native_time_travel {
            payload["native_time_travel"] = native_tt.clone();
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
        if !summary.matched {
            // The machine-parseable `incident replay result:` line is already
            // on stderr. Do not append a second human `Error:` after `--json`.
            fail_closed_after_json();
        }
    } else {
        println!(
            "incident replay: incident_id={} kind={} matched={} timeline_events={} (verified {} recorded steps)",
            summary.incident_id,
            summary.replay_kind,
            summary.matched,
            summary.timeline.len(),
            summary.event_count
        );
        if let Some(report) = &time_travel_report {
            println!(
                "time-travel navigation: trace_id={} cursor_seq={}/{} prefix_digest={} verdict={}",
                report.trace_id,
                report.cursor_seq,
                report.total_steps,
                report.selected_step.prefix_digest,
                report.replay_verdict
            );
        }
        if let Some(native_tt) = &native_time_travel {
            if let (Some(tick), Some(total), Some(verified)) = (
                native_tt["selected_tick"].as_u64(),
                native_tt["total_ticks"].as_u64(),
                native_tt["state_snapshot_verified"].as_bool(),
            ) {
                println!(
                    "native time-travel: tick={tick}/{total} state_snapshot_verified={verified} policy_equivalence_certified={} secret_values_redacted={}",
                    native_tt["policy_equivalence_certified"]
                        .as_bool()
                        .unwrap_or(false),
                    native_tt["secret_values_redacted"].as_u64().unwrap_or(0)
                );
            } else if let Some(reason) = native_tt["reason"].as_str() {
                println!("native time-travel: unavailable ({reason})");
            }
        }
        if let Some(execution) = &summary.execution_result {
            println!(
                "native execution comparison: {}",
                serde_json::to_string(execution)?
            );
        }
        if let Some(origin) = &summary.run_origin {
            println!(
                "original run signature verified: receipt_id={} signer={}",
                origin.receipt_id, origin.signer_public_key_hex
            );
        }
        if let Some(origin) = &summary.runtime_origin {
            println!(
                "runtime ledger origin verified: product_root={} session={} evidence_key={} epoch={}",
                origin.product_root_key_id,
                origin.session_nonce,
                origin.evidence_key_id,
                origin.signed_epoch
            );
        }
        if !summary.matched {
            anyhow::bail!(
                "replay mismatch for incident {} in bundle {}",
                summary.incident_id,
                args.bundle.display()
            );
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct IncidentCounterfactualCliSummary {
    pub(crate) bundle_id: String,
    pub(crate) incident_id: String,
    pub(crate) bundle_created_at: String,
    pub(crate) bundle_integrity_hash: String,
    pub(crate) bundle_policy_version: String,
    pub(crate) evidence_refs: Vec<String>,
    pub(crate) total_decisions: usize,
    pub(crate) changed_decisions: usize,
    pub(crate) severity_delta: i64,
    pub(crate) canonical_json: String,
    /// bd-5r99w.4: which decision model produced the diff (`synthetic`|`production`).
    pub(crate) executor: String,
    pub(crate) verified_host_policy: bool,
}

impl std::fmt::Debug for IncidentCounterfactualCliSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncidentCounterfactualCliSummary")
            .field("bundle_id", &self.bundle_id)
            .field("incident_id", &self.incident_id)
            .field("bundle_created_at", &self.bundle_created_at)
            .field("bundle_integrity_hash", &self.bundle_integrity_hash)
            .field("bundle_policy_version", &self.bundle_policy_version)
            .field("evidence_refs_count", &self.evidence_refs.len())
            .field("total_decisions", &self.total_decisions)
            .field("changed_decisions", &self.changed_decisions)
            .field("severity_delta", &self.severity_delta)
            .field("canonical_json_length", &self.canonical_json.len())
            .field("executor", &self.executor)
            .field("verified_host_policy", &self.verified_host_policy)
            .finish_non_exhaustive()
    }
}

/// Re-decide a run-captured incident's recorded host effects under a runtime
/// profile with the run path's own capability table (`--model production`).
#[cfg(feature = "engine")]
pub(crate) fn production_counterfactual_output(
    authenticated: &AuthenticatedIncidentBundle,
    policy: &str,
) -> Result<(CounterfactualSimulationOutput, bool)> {
    use tools::counterfactual_replay::{
        ProductionProfileExecutor, ReplayExecutionBounds, SimulationMode,
        production_decidable_effect_count,
    };

    let bundle = &authenticated.bundle;
    let counterfactual: Profile = policy.trim().parse().map_err(|_| {
        anyhow::anyhow!(
            "--model production re-decides effects under a runtime profile; `{policy}` is not one \
             (expected strict, balanced or legacy-risky)"
        )
    })?;
    let recorded: Profile = bundle.policy_version.trim().parse().map_err(|_| {
        anyhow::anyhow!(
            "bundle {} was recorded under policy `{}`, which is not a runtime profile; the \
             production model re-decides incidents captured from `franken-node run`",
            bundle.bundle_id,
            bundle.policy_version
        )
    })?;
    if production_decidable_effect_count(bundle) == 0 {
        anyhow::bail!(
            "bundle {} carries no recorded host effects (signed effect-receipt chain entries); \
             the production model can only re-decide incidents captured from `franken-node run`",
            bundle.bundle_id
        );
    }
    let origins = authenticated
        .run_origin
        .as_ref()
        .zip(authenticated.runtime_origin.as_ref());
    let executor = ProductionProfileExecutor::from_run(bundle, recorded, counterfactual, origins)?;
    let verified = executor.has_verified_scope();
    let engine = CounterfactualReplayEngine::new(executor, ReplayExecutionBounds::default())
        .with_engine_version("production-profile-v2");
    let baseline = PolicyConfig {
        policy_name: recorded.to_string(),
        ..PolicyConfig::default()
    };
    let alternate = PolicyConfig {
        policy_name: counterfactual.to_string(),
        ..PolicyConfig::default()
    };
    let mut output = engine
        .simulate(
            bundle,
            &baseline,
            SimulationMode::SinglePolicySwap {
                alternate_policy: alternate,
            },
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    // Keep the scope verdict inside the canonical, digest-bound output.
    // The verifier accepts exactly the v2 envelope's defined fields.
    if let CounterfactualSimulationOutput::Single(result) = &mut output {
        let code = if verified {
            "HOST_POLICY_VERIFIED"
        } else {
            "HOST_POLICY_ASSUMED"
        };
        let codes = &mut result.metadata.invocation_event_codes;
        codes.insert(codes.len().saturating_sub(1), code.to_owned());
    }
    Ok((output, verified))
}

#[cfg(not(feature = "engine"))]
pub(crate) fn production_counterfactual_output(
    _authenticated: &AuthenticatedIncidentBundle,
    _policy: &str,
) -> Result<(CounterfactualSimulationOutput, bool)> {
    anyhow::bail!(
        "--model production needs the run path's capability table, which requires the `engine` feature"
    )
}

// bd-5r99w.4: bumped v1 -> v2 to add the `executor` discriminator and bind it
// into the counterfactual digest preimage. The diff machinery is real, but the
// default executor is a synthetic risk-score stand-in; v2 makes that explicit so
// a synthetic re-evaluation is never silently read as a production decision.
pub(crate) const INCIDENT_COUNTERFACTUAL_REPORT_SCHEMA: &str =
    "franken-node/incident-counterfactual-report/v2";
pub(crate) const COUNTERFACTUAL_PROMOTION_VALIDITY_MS: i64 = 24 * 60 * 60 * 1_000;

pub(crate) fn incident_counterfactual_cli_summary(
    bundle_path: &Path,
    trusted_key_ids: &[String],
    policy: &str,
    production: bool,
    origin_keys: Option<(&ed25519_dalek::VerifyingKey, &ed25519_dalek::VerifyingKey)>,
) -> Result<IncidentCounterfactualCliSummary> {
    let authenticated = read_authenticated_incident_bundle(
        bundle_path,
        trusted_key_ids,
        origin_keys.map(|(run, _)| run),
        origin_keys.map(|(_, runtime)| runtime),
    )?;
    let (executor, output, verified_host_policy) = if production {
        let (output, verified) = production_counterfactual_output(&authenticated, policy)
            .with_context(|| {
                format!(
                    "production counterfactual replay failed for bundle {}",
                    bundle_path.display()
                )
            })?;
        (
            tools::counterfactual_replay::EXECUTOR_KIND_PRODUCTION.to_string(),
            output,
            verified,
        )
    } else {
        let bundle = &authenticated.bundle;
        let baseline_policy = PolicyConfig::from_bundle(bundle);
        let mode = PolicyConfig::from_cli_spec(policy, &baseline_policy)
            .with_context(|| format!("invalid policy override spec `{policy}`"))?;
        let engine = CounterfactualReplayEngine::default();
        let executor = engine.executor_kind().to_string();
        let output = engine
            .simulate(bundle, &baseline_policy, mode)
            .with_context(|| {
                format!(
                    "counterfactual replay failed for bundle {}",
                    bundle_path.display()
                )
            })?;
        (executor, output, false)
    };
    let bundle = authenticated.bundle;
    let (total_decisions, changed_decisions, severity_delta) = summarize_output(&output);
    let canonical_json = counterfactual_to_json(&output)
        .context("failed encoding counterfactual output to canonical json")?;
    let evidence_refs = bundle.evidence_refs.clone();

    Ok(IncidentCounterfactualCliSummary {
        bundle_id: bundle.bundle_id.to_string(),
        incident_id: bundle.incident_id,
        bundle_created_at: bundle.created_at,
        bundle_integrity_hash: bundle.integrity_hash,
        bundle_policy_version: bundle.policy_version,
        evidence_refs,
        total_decisions,
        changed_decisions,
        severity_delta,
        canonical_json,
        executor,
        verified_host_policy,
    })
}

pub(crate) fn incident_counterfactual_report_json(
    summary: &IncidentCounterfactualCliSummary,
    policy: &str,
    promotion_signing_material: Option<&Ed25519SigningMaterial>,
    operator_id: Option<&str>,
) -> Result<String> {
    let timestamp = Utc::now().to_rfc3339();
    let counterfactual_value: serde_json::Value = serde_json::from_str(&summary.canonical_json)
        .context("failed parsing canonical counterfactual output for structured report")?;
    // bd-5r99w.4: bind the executor discriminator into the digest preimage so the
    // digest commits to *which* decision model produced the diff. A synthetic
    // re-evaluation and a (future) production one over identical inputs therefore
    // yield different digests and can never be conflated.
    let counterfactual_digest = incident_counterfactual_sha256(
        format!(
            "incident-counterfactual-report/v2\nexecutor={}\n{}",
            summary.executor, summary.canonical_json
        )
        .as_bytes(),
    );
    let (promotion_contract, promotion_contract_digest, promotion_signature) =
        if let Some(signing_material) = promotion_signing_material {
            let (contract, contract_digest, signature) = build_incident_counterfactual_promotion(
                summary,
                policy,
                &timestamp,
                &counterfactual_digest,
                &counterfactual_value,
                signing_material,
                operator_id,
            )?;
            (Some(contract), Some(contract_digest), Some(signature))
        } else {
            (None, None, None)
        };

    // Surface the per-decision divergences as a first-class array so consumers
    // can read the decision deltas without re-parsing the nested counterfactual
    // output. `divergence_points` is always serialized (even when empty) for the
    // single-policy-swap mode the CLI drives.
    let decision_deltas = counterfactual_value
        .get("divergence_points")
        .filter(|value| value.is_array())
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let report = serde_json::json!({
        "schema_version": INCIDENT_COUNTERFACTUAL_REPORT_SCHEMA,
        "timestamp": timestamp,
        "bundle_id": &summary.bundle_id,
        "incident_id": &summary.incident_id,
        "bundle_created_at": &summary.bundle_created_at,
        "bundle_integrity_hash": &summary.bundle_integrity_hash,
        "policy": policy,
        "original_policy": &summary.bundle_policy_version,
        "counterfactual_policy": policy,
        "executor": &summary.executor,
        "evidence_refs": &summary.evidence_refs,
        "total_decisions": summary.total_decisions,
        "changed_decisions": summary.changed_decisions,
        "severity_delta": summary.severity_delta,
        "decision_deltas": decision_deltas,
        "counterfactual_digest": counterfactual_digest,
        "counterfactual": counterfactual_value,
        "promotion_contract": promotion_contract,
        "promotion_contract_digest": promotion_contract_digest,
        "promotion_signature": promotion_signature,
    });

    counterfactual_to_json(&report).context("failed encoding structured counterfactual report")
}

pub(crate) fn build_incident_counterfactual_promotion(
    summary: &IncidentCounterfactualCliSummary,
    policy: &str,
    timestamp: &str,
    counterfactual_digest: &str,
    counterfactual_value: &serde_json::Value,
    signing_material: &Ed25519SigningMaterial,
    operator_id: Option<&str>,
) -> Result<(serde_json::Value, String, serde_json::Value)> {
    anyhow::ensure!(
        summary.executor != tools::counterfactual_replay::EXECUTOR_KIND_PRODUCTION
            || summary.verified_host_policy,
        "production promotion requires a complete host policy and independent run and runtime verification"
    );
    let expected_loss_delta = summary.severity_delta.checked_neg().unwrap_or(i64::MAX);
    if expected_loss_delta <= 0 {
        anyhow::bail!(
            "counterfactual promotion requires expected_loss_delta > 0; severity_delta={}",
            summary.severity_delta
        );
    }

    let default_operator_id = signing_material_key_id(signing_material);
    let operator_id = operator_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(default_operator_id.as_str());
    let digest_suffix = counterfactual_digest
        .strip_prefix("sha256:")
        .unwrap_or(counterfactual_digest)
        .chars()
        .take(16)
        .collect::<String>();
    let mitigation_id = format!("{}:{policy}:{digest_suffix}", summary.incident_id);
    let valid_from_epoch_ms = Utc::now().timestamp_millis();
    let valid_until_epoch_ms =
        valid_from_epoch_ms.saturating_add(COUNTERFACTUAL_PROMOTION_VALIDITY_MS);
    let policy_diff = counterfactual_value
        .pointer("/metadata/policy_override_diff")
        .cloned()
        .unwrap_or_else(|| {
            serde_json::json!([{
                "field": "policy",
                "original": &summary.bundle_policy_version,
                "counterfactual": policy,
            }])
        });

    let rollout_unsigned = serde_json::json!({
        "mitigation_id": &mitigation_id,
        "policy_diff": policy_diff,
        "expected_loss_delta": expected_loss_delta,
        "operator_id": operator_id,
        "valid_from_epoch_ms": valid_from_epoch_ms,
        "valid_until_epoch_ms": valid_until_epoch_ms,
    });
    let rollout_digest = incident_counterfactual_json_digest(&rollout_unsigned)?;
    let rollout_signature = sign_incident_counterfactual_contract_receipt(
        &IncidentCounterfactualContractReceiptInput {
            action_name: "incident.counterfactual.rollout",
            operator_id,
            timestamp,
            input_hash: counterfactual_digest,
            output_hash: &rollout_digest,
            evidence_refs: &summary.evidence_refs,
            policy,
            expected_loss_delta,
            rollback_command: "operator_abort_or_expected_loss_delta_non_positive",
            signing_material,
        },
    )?;
    let mut rollout_contract = rollout_unsigned;
    rollout_contract
        .as_object_mut()
        .expect("rollout contract must be a json object")
        .insert("signature".to_string(), rollout_signature);

    let rollback_unsigned = serde_json::json!({
        "mitigation_id": &mitigation_id,
        "rollback_trigger": "operator_abort_or_expected_loss_delta_non_positive",
        "rollback_policy": &summary.bundle_policy_version,
        "operator_id": operator_id,
    });
    let rollback_digest = incident_counterfactual_json_digest(&rollback_unsigned)?;
    let rollback_command = format!("restore_policy_version:{}", summary.bundle_policy_version);
    let rollback_signature = sign_incident_counterfactual_contract_receipt(
        &IncidentCounterfactualContractReceiptInput {
            action_name: "incident.counterfactual.rollback",
            operator_id,
            timestamp,
            input_hash: counterfactual_digest,
            output_hash: &rollback_digest,
            evidence_refs: &summary.evidence_refs,
            policy,
            expected_loss_delta,
            rollback_command: &rollback_command,
            signing_material,
        },
    )?;
    let mut rollback_contract = rollback_unsigned;
    rollback_contract
        .as_object_mut()
        .expect("rollback contract must be a json object")
        .insert("signature".to_string(), rollback_signature);

    let promotion_contract = serde_json::json!({
        "mitigation_id": &mitigation_id,
        "rollout": rollout_contract,
        "rollback": rollback_contract,
    });
    let promotion_contract_digest = incident_counterfactual_json_digest(&promotion_contract)?;
    let promotion_signature = sign_incident_counterfactual_contract_receipt(
        &IncidentCounterfactualContractReceiptInput {
            action_name: "incident.counterfactual.promote",
            operator_id,
            timestamp,
            input_hash: counterfactual_digest,
            output_hash: &promotion_contract_digest,
            evidence_refs: &summary.evidence_refs,
            policy,
            expected_loss_delta,
            rollback_command: &rollback_command,
            signing_material,
        },
    )?;

    Ok((
        promotion_contract,
        promotion_contract_digest,
        promotion_signature,
    ))
}

#[derive(Clone, Copy)]
pub(crate) struct IncidentCounterfactualContractReceiptInput<'a> {
    pub(crate) action_name: &'a str,
    pub(crate) operator_id: &'a str,
    pub(crate) timestamp: &'a str,
    pub(crate) input_hash: &'a str,
    pub(crate) output_hash: &'a str,
    pub(crate) evidence_refs: &'a [String],
    pub(crate) policy: &'a str,
    pub(crate) expected_loss_delta: i64,
    pub(crate) rollback_command: &'a str,
    pub(crate) signing_material: &'a Ed25519SigningMaterial,
}

pub(crate) fn sign_incident_counterfactual_contract_receipt(
    input: &IncidentCounterfactualContractReceiptInput<'_>,
) -> Result<serde_json::Value> {
    let input = *input;
    let action_name = input.action_name;
    let output_hash = input.output_hash;
    let policy = input.policy;
    let expected_loss_delta = input.expected_loss_delta;
    let receipt = Receipt {
        receipt_id: incident_counterfactual_receipt_id(action_name, output_hash),
        action_name: action_name.to_string(),
        actor_identity: input.operator_id.to_string(),
        timestamp: input.timestamp.to_string(),
        signature_version: DECISION_RECEIPT_SIGNATURE_VERSION.to_string(),
        crypto_suite: DECISION_RECEIPT_CRYPTO_SUITE.to_string(),
        nonce: Uuid::now_v7().simple().to_string(),
        audience: "franken-node".to_string(), // audience binding
        input_hash: input.input_hash.to_string(),
        output_hash: output_hash.to_string(),
        decision: Decision::Approved,
        rationale: format!(
            "signed counterfactual promotion contract for policy {policy}; expected_loss_delta={expected_loss_delta}"
        ),
        evidence_refs: input.evidence_refs.to_vec(),
        policy_rule_chain: vec![
            "INV-LAB-SIGNED-ROLLOUT".to_string(),
            "INV-LAB-ROLLBACK-CONTRACT".to_string(),
            "INV-LAB-LOSS-DELTA-POSITIVE".to_string(),
        ],
        confidence: 1.0,
        rollback_command: input.rollback_command.to_string(),
        previous_receipt_hash: None,
    };
    let signed = sign_receipt(&receipt, &input.signing_material.signing_key)
        .with_context(|| format!("failed signing {action_name} receipt"))?;
    serde_json::to_value(signed).context("failed serializing counterfactual promotion signature")
}

pub(crate) fn incident_counterfactual_receipt_id(action_name: &str, output_hash: &str) -> String {
    let digest_suffix = output_hash
        .strip_prefix("sha256:")
        .unwrap_or(output_hash)
        .chars()
        .take(16)
        .collect::<String>();
    format!("{action_name}:{digest_suffix}")
}

pub(crate) fn incident_counterfactual_json_digest(value: &serde_json::Value) -> Result<String> {
    let canonical = counterfactual_to_json(value)
        .context("failed canonicalizing counterfactual promotion contract")?;
    Ok(incident_counterfactual_sha256(canonical.as_bytes()))
}

pub(crate) fn incident_counterfactual_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}

pub(crate) fn handle_native_incident_counterfactual(
    args: &cli::IncidentCounterfactualArgs,
) -> Result<()> {
    anyhow::ensure!(
        args.policy.trim().is_empty(),
        "--model native uses --deny-capability or --deny-module to restrict the captured program; --policy applies to the synthetic and production models"
    );
    anyhow::ensure!(
        !args.promote && args.promotion_signing_key.is_none() && args.operator_id.is_none(),
        "native counterfactual execution does not certify a policy rollout or support promotion"
    );
    let request = ops::native_replay::NativeCounterfactualRequest {
        denied_capabilities: args.denied_capabilities.clone(),
        module_restrictions: (!args.denied_module_paths.is_empty()).then(|| {
            ops::native_replay::NativeCounterfactualModuleRestrictions {
                schema_version: ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA
                    .to_string(),
                denied_source_paths: args.denied_module_paths.clone(),
            }
        }),
    };
    request.validate().map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        (1..=ops::native_replay::MAX_NATIVE_REPLAY_TIMEOUT_MS).contains(&args.timeout_ms),
        "native counterfactual timeout must be 1..={} milliseconds",
        ops::native_replay::MAX_NATIVE_REPLAY_TIMEOUT_MS
    );
    let run_key_path = args
        .trusted_run_public_key
        .as_deref()
        .context("--model native requires --trusted-run-public-key")?;
    let runtime_key_path = args
        .trusted_runtime_public_key
        .as_deref()
        .context("--model native requires --trusted-runtime-public-key")?;
    #[cfg(not(feature = "engine"))]
    {
        let _ = (request, run_key_path, runtime_key_path);
        anyhow::bail!("native counterfactual execution requires a build with the `engine` feature");
    }
    #[cfg(feature = "engine")]
    {
        let trusted_key_ids = replay_trusted_key_ids(
            args.trusted_public_key.as_deref(),
            args.trusted_key_dir.as_deref(),
        )?;
        let run_key = load_replay_trust_anchor(run_key_path)
            .context("failed loading --trusted-run-public-key")?;
        let runtime_key = load_replay_trust_anchor(runtime_key_path)
            .context("failed loading --trusted-runtime-public-key")?;
        let AuthenticatedIncidentBundle {
            bundle,
            run_origin,
            runtime_origin,
        } = read_authenticated_incident_bundle(
            &args.bundle,
            &trusted_key_ids,
            Some(&run_key),
            Some(&runtime_key),
        )?;
        let trace = replay_bundle_with_trusted_keys(&bundle, &trusted_key_ids)
            .context("recorded trace verification failed before native counterfactual execution")?;
        anyhow::ensure!(
            trace.matched,
            "recorded trace integrity failed before native counterfactual execution"
        );
        let capture: ops::native_replay::NativeReplayCapture = serde_json::from_value(
            bundle
                .initial_state_snapshot
                .get("native_replay")
                .context(
                    "native counterfactual execution requires a bundle from run --capture-replay",
                )?
                .clone(),
        )
        .context("invalid authenticated native replay capsule")?;
        let outcome = ops::native_replay::counterfactual_request_supervised(
            &capture,
            &request,
            std::time::Duration::from_millis(args.timeout_ms),
        )
        .map_err(|error| anyhow::anyhow!("native counterfactual execution refused: {error}"))?;
        let (report_schema, digest_domain, baseline_description) = match (
            outcome.schema_version.as_str(),
            outcome.verification_scope.as_str(),
        ) {
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v1",
                "incident-native-counterfactual/v1",
                "baseline guest execution and original policy decisions verified",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_FAILURE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v2",
                "incident-native-counterfactual/v2",
                "baseline uncaught-exception prefix verified; original-policy equivalence unavailable",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v3",
                "incident-native-counterfactual/v3",
                "baseline engine-stop prefix verified; original-policy equivalence unavailable",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_ORDERED_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v4",
                "incident-native-counterfactual/v4",
                "baseline guest execution, original policy decisions and ordered process inputs verified",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_ORDERED_FAILURE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v4",
                "incident-native-counterfactual/v4",
                "baseline ordered uncaught-exception prefix verified; original-policy equivalence unavailable",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_ORDERED_ENGINE_FAILURE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v4",
                "incident-native-counterfactual/v4",
                "baseline ordered engine-stop prefix verified; original-policy equivalence unavailable",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v5",
                "incident-native-counterfactual/v5",
                "baseline guest execution, original policy decisions and captured module sources verified",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_FAILURE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v5",
                "incident-native-counterfactual/v5",
                "baseline uncaught-exception prefix and captured module sources verified; original-policy equivalence unavailable",
            ),
            (
                ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA,
                ops::native_replay::NATIVE_COUNTERFACTUAL_MODULE_ENGINE_FAILURE_SCOPE,
            ) => (
                "franken-node/incident-native-counterfactual/v5",
                "incident-native-counterfactual/v5",
                "baseline engine-stop prefix and captured module sources verified; original-policy equivalence unavailable",
            ),
            _ => anyhow::bail!("native counterfactual returned an unsupported verification scope"),
        };
        let policy_change_kind = if request.module_restrictions.is_some() {
            if outcome.denied_capabilities.is_empty() {
                "captured_module_restriction"
            } else {
                "capability_and_module_restriction"
            }
        } else {
            "capability_attenuation"
        };
        let mut report = serde_json::json!({
            "schema_version": report_schema,
            "command": "incident.counterfactual",
            "executor": "native",
            "bundle_id": bundle.bundle_id,
            "incident_id": bundle.incident_id,
            "bundle_integrity_hash": bundle.integrity_hash,
            "authentication_scope": "authenticated_runtime_incident",
            "run_origin_verified": run_origin.is_some(),
            "run_origin": run_origin,
            "runtime_origin_verified": runtime_origin.is_some(),
            "runtime_origin": runtime_origin,
            "policy_change": {
                "kind": policy_change_kind,
                "denied_capabilities": &outcome.denied_capabilities,
                "runtime_settings": "captured_unchanged",
            },
            "execution": &outcome,
            "promotion_available": false,
        });
        if let Some(restrictions) = &request.module_restrictions {
            report["policy_change"]["module_restrictions"] = serde_json::to_value(restrictions)?;
        }
        // Bind the exact independently authenticated source, restrictions and
        // observed branch. This digest is not a signature or rollout approval.
        let canonical = counterfactual_to_json(&report)?;
        report["counterfactual_digest"] = serde_json::json!(incident_counterfactual_sha256(
            format!("{digest_domain}\n{canonical}").as_bytes()
        ));
        if args.json {
            println!("{}", counterfactual_to_json(&report)?);
        } else {
            let (consumed_inputs, captured_inputs) = outcome
                .ordered_effects
                .as_ref()
                .map(|effects| (effects.consumed_effects, effects.captured_effects))
                .unwrap_or((outcome.consumed_host_effects, outcome.captured_host_effects));
            println!(
                "native counterfactual: incident={} denied_capabilities={} terminal={:?} captured_inputs_consumed={}/{}",
                bundle.incident_id,
                outcome.denied_capabilities.join(","),
                outcome.terminal_state,
                consumed_inputs,
                captured_inputs,
            );
            println!("  {baseline_description}");
            if let Some(modules) = &outcome.modules {
                for source in &modules.denied_sources {
                    println!(
                        "  restricted captured source: {} ({})",
                        serde_json::to_string(&source.source_path)?,
                        source.source_sha256,
                    );
                }
                if let Some(denial) = &modules.observed_denial {
                    println!(
                        "  module denial observed: request={} kind={}",
                        serde_json::to_string(&denial.request_specifier)?,
                        denial.resolution_kind,
                    );
                } else {
                    println!("  module restriction installed; no module denial observed");
                }
            }
            if let Some(effects) = &outcome.ordered_effects {
                println!(
                    "  ordered inputs: host_io={}/{} process={}/{} unused={} prefix={}",
                    outcome.consumed_host_effects,
                    outcome.captured_host_effects,
                    effects.consumed_process_effects,
                    effects.captured_process_effects,
                    effects.unused_original_effects,
                    effects.consumed_prefix_sha256,
                );
            }
            println!(
                "  restricted execution observed; policy rollout and replay certification unavailable"
            );
            for entry in &outcome.console_output {
                println!(
                    "  {}: {}",
                    entry.level,
                    serde_json::to_string(&entry.message)?
                );
            }
            if let Some(error) = &outcome.engine_failure {
                println!("  engine_failure={}", serde_json::to_string(error)?);
            }
            if let Some(value) = &outcome.exception_value {
                println!("  exception={}", serde_json::to_string(value)?);
            }
        }
        Ok(())
    }
}

pub(crate) fn handle_incident_counterfactual_command(
    args: &cli::IncidentCounterfactualArgs,
) -> Result<()> {
    if args.bundle.as_os_str().is_empty() {
        anyhow::bail!("`incident counterfactual` requires --bundle");
    }
    if args.model == "native" {
        return handle_native_incident_counterfactual(args);
    }
    anyhow::ensure!(
        args.denied_capabilities.is_empty()
            && args.denied_module_paths.is_empty()
            && args.timeout_ms == ops::native_replay::DEFAULT_NATIVE_REPLAY_TIMEOUT_MS,
        "--deny-capability, --deny-module and --timeout-ms require --model native"
    );
    if args.policy.trim().is_empty() {
        anyhow::bail!("`incident counterfactual` requires --policy");
    }
    // bd-5r99w.4: the model is explicit so a synthetic re-evaluation is never
    // read as a production decision. `production` re-decides the recorded host
    // effects of a run-captured incident with the run path's own per-profile
    // capability table; `synthetic` is the sandboxed risk-score stand-in.
    let production = match args.model.as_str() {
        tools::counterfactual_replay::EXECUTOR_KIND_SYNTHETIC => false,
        tools::counterfactual_replay::EXECUTOR_KIND_PRODUCTION => true,
        other => {
            anyhow::bail!(
                "invalid counterfactual --model `{other}`; expected `synthetic`, `production` or `native`"
            );
        }
    };
    // The evaluator accepts profile aliases. Commit the same canonical name
    // to the report and promotion that the evaluator puts in the policy diff.
    let policy = if production {
        args.policy
            .parse::<config::Profile>()
            .map_err(|_| {
                anyhow::anyhow!("--model production requires strict, balanced or legacy-risky")
            })?
            .to_string()
    } else {
        args.policy.clone()
    };
    if !args.json {
        eprintln!(
            "franken-node incident counterfactual: bundle={} policy={} model={}",
            args.bundle.display(),
            policy,
            args.model
        );
    }
    let trusted_key_ids = replay_trusted_key_ids(
        args.trusted_public_key.as_deref(),
        args.trusted_key_dir.as_deref(),
    )?;
    let keys = match (
        args.trusted_run_public_key.as_deref(),
        args.trusted_runtime_public_key.as_deref(),
    ) {
        (None, None) => None,
        (Some(run), Some(runtime)) if production => Some((
            load_replay_trust_anchor(run)?,
            load_replay_trust_anchor(runtime)?,
        )),
        _ => anyhow::bail!(
            "supply --trusted-run-public-key and --trusted-runtime-public-key together with --model production or --model native"
        ),
    };
    let summary = incident_counterfactual_cli_summary(
        &args.bundle,
        &trusted_key_ids,
        &policy,
        production,
        keys.as_ref().map(|(run, runtime)| (run, runtime)),
    )?;
    let promotion_signing_material = if args.promote {
        match load_receipt_signing_material(args.promotion_signing_key.as_deref())? {
            Some(material) => Some(material),
            None => return Err(missing_counterfactual_promotion_signing_key_error().into()),
        }
    } else {
        None
    };
    if !args.json {
        eprintln!(
            "counterfactual summary: total_decisions={} changed_decisions={} severity_delta={} verified_host_policy={}",
            summary.total_decisions,
            summary.changed_decisions,
            summary.severity_delta,
            summary.verified_host_policy
        );
        eprintln!("counterfactual output: {}", summary.canonical_json);
    }
    if args.json || args.promote {
        let report_json = incident_counterfactual_report_json(
            &summary,
            &policy,
            promotion_signing_material.as_ref(),
            args.operator_id.as_deref(),
        )?;
        println!("{report_json}");
    } else {
        println!(
            "incident counterfactual: policy={} executor={} total_decisions={} changed_decisions={} severity_delta={}",
            policy,
            summary.executor,
            summary.total_decisions,
            summary.changed_decisions,
            summary.severity_delta
        );
    }
    Ok(())
}

pub(crate) fn dispatch_incident_command(sub: IncidentCommand) -> Result<()> {
    match sub {
        IncidentCommand::Bundle(args) => {
            if let Err(err) = handle_incident_bundle_command(&args) {
                return incident_fail("incident.bundle", args.json, err);
            }
        }
        IncidentCommand::Replay(args) => {
            if let Err(err) = handle_incident_replay_command(&args) {
                return incident_fail("incident.replay", args.json, err);
            }
        }
        IncidentCommand::Counterfactual(args) => {
            if let Err(err) = handle_incident_counterfactual_command(&args) {
                return incident_fail("incident.counterfactual", args.json, err);
            }
        }
        IncidentCommand::Capture(args) => {
            if let Err(err) = handle_incident_capture_command(&args) {
                return incident_fail("incident.capture", args.json, err);
            }
        }
        IncidentCommand::Sessions(args) => {
            if let Err(error) = handle_incident_sessions(&args) {
                return incident_fail("incident.sessions", args.json, error);
            }
        }
        IncidentCommand::List(args) => {
            let severity_filter = match parse_incident_severity_filter(args.severity.as_deref()) {
                Ok(filter) => filter,
                Err(err) => return incident_fail("incident.list", args.json, err),
            };
            let cwd = match std::env::current_dir() {
                Ok(cwd) => cwd,
                Err(err) => {
                    return incident_fail(
                        "incident.list",
                        args.json,
                        anyhow::anyhow!(
                            "failed resolving current working directory for incident list: {err}"
                        ),
                    );
                }
            };
            let mut entries = match collect_incident_list_entries(&cwd, severity_filter.as_deref())
            {
                Ok(entries) => entries,
                Err(err) => return incident_fail("incident.list", args.json, err),
            };
            // Native authority belongs to the operator's protected state.
            // Keep that lookup at the command boundary, separate from the
            // project-file collector and its hermetic fixture tests.
            let native = collect_native_session_incident_listing(&cwd);
            entries.extend(native.entries.into_iter().filter(|entry| {
                severity_filter
                    .as_ref()
                    .is_none_or(|severity| &entry.severity == severity)
            }));
            entries.sort_by(|left, right| {
                left.incident_id
                    .cmp(&right.incident_id)
                    .then_with(|| left.path.cmp(&right.path))
            });
            if args.json {
                let mut payload = incident_list_json_payload(&entries, severity_filter.as_deref());
                if let Some(inspection) = native.inspection {
                    payload["native_session_inspection"] = inspection;
                }
                let rendered = match serde_json::to_string_pretty(&payload) {
                    Ok(rendered) => rendered,
                    Err(err) => return incident_fail("incident.list", true, err),
                };
                println!("{rendered}");
            } else {
                println!(
                    "{}",
                    render_incident_list(&entries, severity_filter.as_deref())
                );
                if let Some(diagnostic) = native.diagnostic {
                    println!("{diagnostic}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod incident_list_tests {
    use super::*;
    use frankenengine_node::tools::replay_bundle::{
        EventType, INCIDENT_EVIDENCE_SCHEMA, IncidentEvidenceEvent, IncidentEvidenceMetadata,
        IncidentEvidencePackage, IncidentSeverity, ReplayBundleSigningMaterial,
        sign_incident_evidence_package, sign_replay_bundle,
    };
    use std::sync::Mutex;

    fn cwd_test_lock() -> &'static Mutex<()> {
        super::test_cwd_lock()
    }

    fn incident_test_trusted_key_id() -> String {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32]);
        frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &signing_key.verifying_key(),
        )
        .to_string()
    }

    fn incident_test_trusted_key_ids() -> Vec<String> {
        vec![incident_test_trusted_key_id()]
    }

    fn write_receipt_signing_key(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create signing key parent");
        }
        std::fs::write(path, hex::encode([42_u8; 32])).expect("write receipt signing key");
    }

    fn configure_incident_test_signing_key(workspace: &Path) {
        let mut cfg = config::Config::for_profile(Profile::Balanced);
        cfg.trust.registry_signing_key =
            Some(BASE64_STANDARD.encode(b"franken-node-trust-card-registry-key-v1"));
        cfg.security
            .authorized_api_keys
            .insert("test-api-key".to_string());
        cfg.security.decision_receipt_signing_key_path =
            Some(PathBuf::from("keys/receipt-signing.key"));
        std::fs::write(
            workspace.join("franken_node.toml"),
            cfg.to_toml().expect("serialize signing config"),
        )
        .expect("write signing config");
        write_receipt_signing_key(&workspace.join("keys/receipt-signing.key"));
    }

    fn write_fixture_bundle(path: &Path, incident_id: &str, severity: &str) {
        let mut events = fixture_incident_events(incident_id);
        if let Some(first) = events.first_mut()
            && let Some(payload) = first.payload.as_object_mut()
        {
            payload.insert("severity".to_string(), serde_json::json!(severity));
        }
        let mut bundle = generate_replay_bundle(incident_id, &events).expect("bundle");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32]);
        let signing_material = ReplayBundleSigningMaterial {
            signing_key: &signing_key,
            key_source: "test",
            signing_identity: "incident-list-test",
        };
        sign_replay_bundle(&mut bundle, &signing_material).expect("sign bundle");
        let trusted_key_id = incident_test_trusted_key_id();
        write_bundle_to_path_with_trusted_key(&bundle, path, &trusted_key_id)
            .expect("write bundle");
    }

    fn corrupt_bundle_integrity_hash(path: &Path) {
        let contents = std::fs::read_to_string(path).expect("read bundle");
        let marker = "\"integrity_hash\":\"";
        let start = contents
            .find(marker)
            .map(|idx| idx + marker.len())
            .expect("integrity hash marker");

        let mut bytes = contents.into_bytes();
        bytes[start] = match bytes[start] {
            b'0' => b'1',
            b'1' => b'0',
            _ => b'0',
        };
        std::fs::write(path, bytes).expect("write corrupted bundle");
    }

    fn write_fixture_incident_evidence_package(workspace: &Path, incident_id: &str) -> PathBuf {
        let evidence_path = workspace
            .join(INCIDENT_EVIDENCE_RELATIVE_DIR)
            .join(incident_id_slug(incident_id))
            .join(INCIDENT_EVIDENCE_FILE_NAME);
        std::fs::create_dir_all(
            evidence_path
                .parent()
                .expect("incident evidence path should have parent"),
        )
        .expect("create evidence directory");
        let package = IncidentEvidencePackage {
            schema_version: INCIDENT_EVIDENCE_SCHEMA.to_string(),
            incident_id: incident_id.to_string(),
            collected_at: "2026-02-20T10:05:00.000000Z".to_string(),
            trace_id: "trace-incident-evidence".to_string(),
            severity: IncidentSeverity::High,
            incident_type: "security".to_string(),
            detector: "unit-test".to_string(),
            policy_version: "1.2.3".to_string(),
            initial_state_snapshot: serde_json::json!({"epoch": 7_u64, "mode": "strict"}),
            events: vec![
                IncidentEvidenceEvent {
                    event_id: "evt-001".to_string(),
                    timestamp: "2026-02-20T10:00:00.000100Z".to_string(),
                    event_type: EventType::ExternalSignal,
                    payload: serde_json::json!({"signal":"anomaly","severity":"high"}),
                    provenance_ref: "refs/logs/event-001.json".to_string(),
                    parent_event_id: None,
                    state_snapshot: None,
                    policy_version: None,
                },
                IncidentEvidenceEvent {
                    event_id: "evt-002".to_string(),
                    timestamp: "2026-02-20T10:00:00.000200Z".to_string(),
                    event_type: EventType::PolicyEval,
                    payload: serde_json::json!({"decision":"quarantine","confidence":91_u64}),
                    provenance_ref: "refs/logs/event-002.json".to_string(),
                    parent_event_id: Some("evt-001".to_string()),
                    state_snapshot: None,
                    policy_version: None,
                },
                IncidentEvidenceEvent {
                    event_id: "evt-003".to_string(),
                    timestamp: "2026-02-20T10:00:00.000300Z".to_string(),
                    event_type: EventType::OperatorAction,
                    payload: serde_json::json!({"action":"seal","result":"accepted"}),
                    provenance_ref: "refs/logs/event-003.json".to_string(),
                    parent_event_id: Some("evt-002".to_string()),
                    state_snapshot: None,
                    policy_version: None,
                },
            ],
            evidence_refs: vec![
                "refs/logs/event-001.json".to_string(),
                "refs/logs/event-002.json".to_string(),
                "refs/logs/event-003.json".to_string(),
            ],
            metadata: IncidentEvidenceMetadata {
                title: "Fixture incident evidence".to_string(),
                affected_components: vec!["auth-svc".to_string()],
                tags: vec!["fixture".to_string(), "test".to_string()],
            },
        };
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32]);
        let signed =
            sign_incident_evidence_package(package, &signing_key).expect("sign evidence package");
        std::fs::write(
            &evidence_path,
            serde_json::to_string_pretty(&signed).expect("serialize evidence package"),
        )
        .expect("write evidence package");
        evidence_path
    }

    #[test]
    fn parse_incident_severity_filter_accepts_case_insensitive_input() {
        assert_eq!(
            parse_incident_severity_filter(Some("High")).expect("parse"),
            Some("high".to_string())
        );
        assert_eq!(
            parse_incident_severity_filter(Some("unknown")).expect("parse"),
            Some("unknown".to_string())
        );
    }

    #[test]
    fn parse_incident_severity_filter_rejects_unknown_values() {
        let err = parse_incident_severity_filter(Some("severe")).expect_err("must fail");
        assert!(err.to_string().contains(
            "invalid --severity `severe`; expected one of: low, medium, high, critical, unknown"
        ));
    }

    #[test]
    fn collect_incident_list_entries_filters_by_severity() {
        let _lock = cwd_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        let previous_cwd = std::env::current_dir().expect("cwd");
        configure_incident_test_signing_key(root);
        let nested = root.join("incidents");
        std::fs::create_dir_all(&nested).expect("create nested dir");

        write_fixture_bundle(&root.join("high-incident.fnbundle"), "INC-HIGH-001", "high");
        write_fixture_bundle(&nested.join("low-incident.fnbundle"), "INC-LOW-001", "low");
        std::env::set_current_dir(root).expect("set cwd");

        let all_result = collect_incident_list_entries(root, None);
        let high_result = collect_incident_list_entries(root, Some("high"));
        let restore_result = std::env::set_current_dir(&previous_cwd);

        restore_result.expect("restore cwd");
        let all = all_result.expect("all entries");
        assert_eq!(all.len(), 2);

        let high = high_result.expect("high entries");
        assert_eq!(high.len(), 1);
        assert_eq!(high[0].incident_id, "INC-HIGH-001");
        assert_eq!(high[0].severity, "high");
        assert!(high[0].path.ends_with("high-incident.fnbundle"));
    }

    #[test]
    fn render_incident_list_handles_empty_results() {
        let rendered = render_incident_list(&[], Some("critical"));
        assert_eq!(
            rendered,
            "incident list: no incidents found for severity=critical"
        );
    }

    #[test]
    fn incident_list_json_is_single_envelope_not_ndjson() {
        let payload = incident_list_json_payload(&[], Some("high"));
        assert!(payload.is_object());
        assert_eq!(payload["command"], "incident.list");
        assert_eq!(payload["schema_version"], "incident-list-v1");
        assert_eq!(payload["severity_filter"], "high");
        assert_eq!(payload["count"], 0);
        assert_eq!(payload["incidents"], serde_json::json!([]));
        assert!(
            payload.get("incident_id").is_none(),
            "--json must not emit a per-incident object at the root: {payload}"
        );
    }

    #[test]
    fn resolve_incident_evidence_path_prefers_explicit_override() {
        let override_path = PathBuf::from("/tmp/custom-incident-evidence.json");
        let resolved =
            resolve_incident_evidence_path("INC-OVERRIDE-001", Some(override_path.as_path()))
                .expect("resolve");
        assert_eq!(resolved, override_path);
    }

    #[test]
    fn resolve_incident_evidence_path_uses_project_local_default() {
        let _lock = cwd_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");
        configure_incident_test_signing_key(dir.path());
        std::env::set_current_dir(dir.path()).expect("set cwd");

        let resolve_result = resolve_incident_evidence_path("INC/TEST:001", None);
        let restore_result = std::env::set_current_dir(&previous_cwd);

        let resolved = resolve_result.expect("resolve");
        restore_result.expect("restore cwd");

        assert_eq!(
            resolved,
            dir.path()
                .join(INCIDENT_EVIDENCE_RELATIVE_DIR)
                .join("INC_TEST_001")
                .join(INCIDENT_EVIDENCE_FILE_NAME)
        );
    }

    #[test]
    fn incident_bundle_command_reads_project_local_evidence_and_writes_bundle() {
        let _lock = cwd_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");
        let incident_id = "INC:TEST:001";
        configure_incident_test_signing_key(dir.path());
        let evidence_path = write_fixture_incident_evidence_package(dir.path(), incident_id);
        std::env::set_current_dir(dir.path()).expect("set cwd");

        let run_result = handle_incident_bundle_command(&cli::IncidentBundleArgs {
            id: incident_id.to_string(),
            evidence_path: None,
            verify: true,
            json: false,
            receipt_signing_key: None,
            receipt_out: None,
            receipt_summary_out: None,
        });
        let output_path = dir.path().join(incident_bundle_output_path(incident_id));
        let restore_result = std::env::set_current_dir(&previous_cwd);

        run_result.expect("bundle command should succeed");
        restore_result.expect("restore cwd");

        assert!(evidence_path.is_file());
        assert!(output_path.is_file());

        let trusted_key_id = incident_test_trusted_key_id();
        let bundle = read_bundle_from_path_with_trusted_key(&output_path, Some(&trusted_key_id))
            .expect("read bundle");
        assert_eq!(bundle.incident_id, incident_id);
        assert_eq!(
            bundle.initial_state_snapshot,
            serde_json::json!({"epoch": 7_u64, "mode": "strict"})
        );
        assert_eq!(bundle.policy_version, "1.2.3");
        assert_eq!(bundle.timeline.len(), 3);
    }

    #[test]
    fn incident_bundle_command_fails_closed_when_authoritative_evidence_is_missing() {
        let _lock = cwd_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");
        let incident_id = "INC-MISSING-001";
        configure_incident_test_signing_key(dir.path());
        std::env::set_current_dir(dir.path()).expect("set cwd");

        let run_result = handle_incident_bundle_command(&cli::IncidentBundleArgs {
            id: incident_id.to_string(),
            evidence_path: None,
            verify: false,
            json: false,
            receipt_signing_key: None,
            receipt_out: None,
            receipt_summary_out: None,
        });
        let output_path = dir.path().join(incident_bundle_output_path(incident_id));
        let restore_result = std::env::set_current_dir(&previous_cwd);

        let err = run_result.expect_err("missing evidence must fail closed");
        restore_result.expect("restore cwd");

        assert!(
            err.to_string()
                .contains("failed reading authoritative incident evidence"),
            "{err:#}"
        );
        assert!(!output_path.exists());
    }

    #[test]
    fn incident_bundle_command_uses_slugged_output_for_punctuation_id() {
        let _lock = cwd_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");
        let incident_id = "INC#FRESH:001";
        configure_incident_test_signing_key(dir.path());
        let evidence_path = write_fixture_incident_evidence_package(dir.path(), incident_id);
        std::env::set_current_dir(dir.path()).expect("set cwd");

        let run_result = handle_incident_bundle_command(&cli::IncidentBundleArgs {
            id: incident_id.to_string(),
            evidence_path: Some(evidence_path),
            verify: true,
            json: false,
            receipt_signing_key: None,
            receipt_out: None,
            receipt_summary_out: None,
        });
        let output_path = dir.path().join("INC_FRESH_001.fnbundle");
        let restore_result = std::env::set_current_dir(&previous_cwd);

        run_result.expect("bundle command should succeed");
        restore_result.expect("restore cwd");

        assert!(output_path.is_file());
        let trusted_key_id = incident_test_trusted_key_id();
        assert_eq!(
            read_bundle_from_path_with_trusted_key(&output_path, Some(&trusted_key_id))
                .expect("read bundle")
                .incident_id,
            incident_id
        );
    }

    #[test]
    fn incident_replay_summary_accepts_matching_bundle() {
        let temp = tempfile::tempdir().expect("tempdir");
        let bundle_path = temp.path().join("INC-REPLAY-001.fnbundle");
        write_fixture_bundle(&bundle_path, "INC-REPLAY-001", "high");

        let trusted_key_ids = incident_test_trusted_key_ids();
        let summary = incident_replay_cli_summary(
            &bundle_path,
            &trusted_key_ids,
            false,
            false,
            None,
            None,
            std::time::Duration::from_millis(ops::native_replay::DEFAULT_NATIVE_REPLAY_TIMEOUT_MS),
        )
        .expect("replay summary");

        assert_eq!(summary.incident_id, "INC-REPLAY-001");
        assert!(summary.matched);
        assert_eq!(summary.event_count, 3);
        assert_eq!(
            summary.expected_sequence_hash,
            summary.replayed_sequence_hash
        );
    }

    #[test]
    fn incident_time_travel_keeps_complete_history_and_refuses_oversized_population() {
        use frankenengine_node::capacity_defaults::aliases::MAX_TRACE_STEPS;
        use frankenengine_node::replay::time_travel_engine::{ReplayVerdict, error_codes};

        let temp = tempfile::tempdir().expect("tempdir");
        let bundle_path = temp.path().join("INC-NAV-BOUNDS.fnbundle");
        write_fixture_bundle(&bundle_path, "INC-NAV-BOUNDS", "high");
        let mut summary = incident_replay_cli_summary(
            &bundle_path,
            &incident_test_trusted_key_ids(),
            false,
            false,
            None,
            None,
            std::time::Duration::from_millis(ops::native_replay::DEFAULT_NATIVE_REPLAY_TIMEOUT_MS),
        )
        .expect("authenticate recorded incident");
        let report = build_incident_time_travel_report(&summary, true, Some(1))
            .expect("inspect the complete authenticated timeline");
        assert_eq!(report.total_steps, summary.timeline.len());
        assert_eq!(report.steps.len(), 3);
        assert_eq!(report.steps[0].seq, 0);
        assert_eq!(report.selected_step.seq, 1);
        assert_eq!(report.replay_verdict, ReplayVerdict::Identical);
        assert_eq!(
            report.steps[0].post_state_hashes,
            report.steps[1].pre_state_hashes
        );

        // Exercise the actual CLI report helper's allocation preflight. This
        // synthetic oversized population is not an authenticated replay claim;
        // it must be rejected before creating its per-event CAS objects, even
        // though the retained summary's claimed event_count is still only 3.
        let event = summary.timeline[0].clone();
        summary.timeline.resize(MAX_TRACE_STEPS + 1, event);
        let error = build_incident_time_travel_report(&summary, true, Some(0))
            .expect_err("an oversized population must not be silently reindexed");
        let message = error.to_string();
        assert!(message.contains(error_codes::ERR_TTR_CAPTURE_LIMIT_EXCEEDED));
        assert!(message.contains(&format!("count {}", MAX_TRACE_STEPS + 1)));
        assert!(message.contains(&format!("limit {MAX_TRACE_STEPS}")));
    }

    #[test]
    fn incident_replay_summary_rejects_missing_bundle() {
        let temp = tempfile::tempdir().expect("tempdir");
        let missing = temp.path().join("missing.fnbundle");

        let trusted_key_ids = incident_test_trusted_key_ids();
        let err = incident_replay_cli_summary(
            &missing,
            &trusted_key_ids,
            false,
            false,
            None,
            None,
            std::time::Duration::from_millis(ops::native_replay::DEFAULT_NATIVE_REPLAY_TIMEOUT_MS),
        )
        .expect_err("missing bundle must fail");

        assert!(
            format!("{err:#}").contains("failed reading replay bundle"),
            "{err:#}"
        );
    }

    #[test]
    fn incident_replay_summary_fails_closed_on_corrupted_bundle() {
        let temp = tempfile::tempdir().expect("tempdir");
        let bundle_path = temp.path().join("INC-REPLAY-CORRUPT.fnbundle");
        write_fixture_bundle(&bundle_path, "INC-REPLAY-CORRUPT", "high");
        corrupt_bundle_integrity_hash(&bundle_path);

        let trusted_key_ids = incident_test_trusted_key_ids();
        let err = incident_replay_cli_summary(
            &bundle_path,
            &trusted_key_ids,
            false,
            false,
            None,
            None,
            std::time::Duration::from_millis(ops::native_replay::DEFAULT_NATIVE_REPLAY_TIMEOUT_MS),
        )
        .expect_err("corrupt bundle must fail");

        assert!(
            format!("{err:#}").contains("bundle integrity mismatch"),
            "{err:#}"
        );
    }

    #[test]
    fn incident_counterfactual_summary_reports_strict_policy_changes() {
        let temp = tempfile::tempdir().expect("tempdir");
        let bundle_path = temp.path().join("INC-CF-001.fnbundle");
        write_fixture_bundle(&bundle_path, "INC-CF-001", "high");

        let trusted_key_ids = incident_test_trusted_key_ids();
        let summary = incident_counterfactual_cli_summary(
            &bundle_path,
            &trusted_key_ids,
            "strict",
            false,
            None,
        )
        .expect("counterfactual");
        let canonical: serde_json::Value =
            serde_json::from_str(&summary.canonical_json).expect("counterfactual json");

        assert_eq!(summary.total_decisions, 3);
        assert!(summary.changed_decisions > 0);
        // bd-5r99w.4: the default executor is the sandboxed synthetic model, and
        // it must be labeled so it is never silently read as a production decision.
        assert_eq!(summary.executor, "synthetic");
        assert_eq!(canonical["mode"], "single");
        assert_eq!(
            canonical["summary_statistics"]["changed_decisions"],
            serde_json::json!(summary.changed_decisions)
        );
    }

    #[test]
    fn incident_counterfactual_summary_rejects_invalid_policy() {
        let temp = tempfile::tempdir().expect("tempdir");
        let bundle_path = temp.path().join("INC-CF-BAD-POLICY.fnbundle");
        write_fixture_bundle(&bundle_path, "INC-CF-BAD-POLICY", "high");

        let trusted_key_ids = incident_test_trusted_key_ids();
        let err = incident_counterfactual_cli_summary(
            &bundle_path,
            &trusted_key_ids,
            "not-a-policy",
            false,
            None,
        )
        .expect_err("invalid policy must fail");

        assert!(
            format!("{err:#}").contains("invalid policy override spec `not-a-policy`"),
            "{err:#}"
        );
    }
}
