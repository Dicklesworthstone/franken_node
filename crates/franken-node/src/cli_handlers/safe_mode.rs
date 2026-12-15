//! CLI handlers for `franken-node safe-mode` (`enter`, `status`, `exit`).

use anyhow::Result;
use serde::Serialize;
use std::path::{Path, PathBuf};

use crate::cli::{SafeModeCommand, SafeModeEnterArgs, SafeModeExitArgs, SafeModeStatusArgs};
use crate::{fail_closed_after_json, runtime};

pub(crate) const SAFE_MODE_CLI_SCHEMA_VERSION: &str = "franken-node/safe-mode-cli/v1";

#[derive(Debug, Serialize)]
pub(crate) struct SafeModeCliReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) ok: bool,
    pub(crate) state_path: String,
    pub(crate) operator_id: Option<String>,
    pub(crate) status: runtime::safe_mode::SafeModeStatus,
    pub(crate) events: Vec<runtime::safe_mode::SafeModeEvent>,
    pub(crate) entry_receipt: Option<runtime::safe_mode::SafeModeEntryReceipt>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SafeModeCliErrorReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) ok: bool,
    pub(crate) state_path: String,
    pub(crate) error: String,
    pub(crate) recovery_hint: String,
}

pub(crate) fn safe_mode_timestamp(timestamp: Option<&str>) -> String {
    timestamp
        .map(str::to_string)
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339())
}

pub(crate) fn safe_mode_state_path(state_dir: Option<&Path>) -> PathBuf {
    state_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(".franken-node/safe-mode"))
        .join("state.json")
}

pub(crate) fn reject_nul_field(value: &str, field: &str) -> Result<()> {
    if value.contains('\0') {
        anyhow::bail!("{field} must not contain NUL bytes");
    }
    Ok(())
}

pub(crate) fn parse_safe_mode_reason(
    args: &SafeModeEnterArgs,
) -> Result<runtime::safe_mode::SafeModeEntryReason> {
    let normalized = args.reason.trim().replace('_', "-").to_ascii_lowercase();
    match normalized.as_str() {
        "explicit-flag" => Ok(runtime::safe_mode::SafeModeEntryReason::ExplicitFlag),
        "environment-variable" => Ok(runtime::safe_mode::SafeModeEntryReason::EnvironmentVariable),
        "config-field" => Ok(runtime::safe_mode::SafeModeEntryReason::ConfigField),
        "trust-corruption" => Ok(runtime::safe_mode::SafeModeEntryReason::TrustCorruption),
        "crash-loop" => {
            let crash_count = args
                .crash_count
                .ok_or_else(|| anyhow::anyhow!("--reason crash-loop requires --crash-count"))?;
            let window_secs = args.crash_window_secs.ok_or_else(|| {
                anyhow::anyhow!("--reason crash-loop requires --crash-window-secs")
            })?;
            Ok(runtime::safe_mode::SafeModeEntryReason::CrashLoop {
                crash_count,
                window_secs,
            })
        }
        "epoch-mismatch" => {
            let local_epoch = args
                .local_epoch
                .ok_or_else(|| anyhow::anyhow!("--reason epoch-mismatch requires --local-epoch"))?;
            let peer_epoch = args
                .peer_epoch
                .ok_or_else(|| anyhow::anyhow!("--reason epoch-mismatch requires --peer-epoch"))?;
            Ok(runtime::safe_mode::SafeModeEntryReason::EpochMismatch {
                local_epoch,
                peer_epoch,
            })
        }
        _ => anyhow::bail!(
            "invalid --reason `{}`; expected one of explicit-flag, environment-variable, config-field, trust-corruption, crash-loop, epoch-mismatch",
            args.reason
        ),
    }
}

pub(crate) fn load_safe_mode_controller(
    state_path: &Path,
    missing_as_inactive: bool,
) -> Result<runtime::safe_mode::SafeModeController> {
    match runtime::safe_mode::read_persisted_safe_mode(state_path)? {
        Some(controller) => Ok(controller),
        None if missing_as_inactive => {
            Ok(runtime::safe_mode::SafeModeController::with_default_config())
        }
        None => anyhow::bail!("safe-mode state is unavailable at {}", state_path.display()),
    }
}

pub(crate) fn safe_mode_report(
    command: &'static str,
    state_path: &Path,
    operator_id: Option<String>,
    controller: &runtime::safe_mode::SafeModeController,
    timestamp: &str,
) -> SafeModeCliReport {
    SafeModeCliReport {
        schema_version: SAFE_MODE_CLI_SCHEMA_VERSION,
        command,
        ok: true,
        state_path: state_path.display().to_string(),
        operator_id,
        status: controller.status(timestamp),
        events: controller.events().to_vec(),
        entry_receipt: controller.entry_receipt().cloned(),
    }
}

pub(crate) fn emit_safe_mode_report(report: &SafeModeCliReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let active = report.status.safe_mode_active;
    let reason = report
        .status
        .entry_reason
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "none".to_string());
    println!(
        "{}: active={} reason={} suspended={} state={}",
        report.command,
        active,
        reason,
        report.status.suspended_capabilities.len(),
        report.state_path
    );
    Ok(())
}

pub(crate) fn emit_safe_mode_error(
    command: &'static str,
    state_path: &Path,
    json: bool,
    error: &str,
    recovery_hint: &str,
) -> Result<()> {
    if json {
        let report = SafeModeCliErrorReport {
            schema_version: SAFE_MODE_CLI_SCHEMA_VERSION,
            command,
            ok: false,
            state_path: state_path.display().to_string(),
            error: error.to_string(),
            recovery_hint: recovery_hint.to_string(),
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        fail_closed_after_json();
    }
    eprintln!("{command} failed: {error}");
    eprintln!("recovery: {recovery_hint}");
    anyhow::bail!("{error}")
}

pub(crate) fn handle_safe_mode_enter_command(args: SafeModeEnterArgs) -> Result<()> {
    if args.reason.trim().is_empty() {
        anyhow::bail!("--reason is required");
    }
    if args.operator_id.trim().is_empty() {
        anyhow::bail!("--operator-id is required");
    }
    if args.trust_state_hash.trim().is_empty() {
        anyhow::bail!("--trust-state-hash is required");
    }
    let state_path = safe_mode_state_path(args.state_dir.as_deref());
    let reason = match parse_safe_mode_reason(&args) {
        Ok(reason) => reason,
        Err(err) => {
            let message = err.to_string();
            return emit_safe_mode_error(
                "safe-mode.enter",
                &state_path,
                args.json,
                &message,
                "Use --reason explicit-flag, environment-variable, config-field, trust-corruption, crash-loop, or epoch-mismatch with required reason fields",
            );
        }
    };
    reject_nul_field(&args.operator_id, "--operator-id")?;
    reject_nul_field(&args.trust_state_hash, "--trust-state-hash")?;
    for inconsistency in &args.inconsistencies {
        reject_nul_field(inconsistency, "--inconsistency")?;
    }

    let timestamp = safe_mode_timestamp(args.timestamp.as_deref());
    let controller =
        match runtime::safe_mode::update_persisted_safe_mode(&state_path, true, |controller| {
            controller.set_flags(runtime::safe_mode::OperationFlags::safe_mode_only());
            controller.enter_safe_mode(
                reason,
                &timestamp,
                &args.trust_state_hash,
                args.inconsistencies,
            );
            Ok(controller.clone())
        }) {
            Ok(controller) => controller,
            Err(err) => {
                return emit_safe_mode_error(
                    "safe-mode.enter",
                    &state_path,
                    args.json,
                    &format!("{err:#}"),
                    "Inspect the existing controller and state directory before retrying entry",
                );
            }
        };
    let report = safe_mode_report(
        "safe-mode.enter",
        &state_path,
        Some(args.operator_id),
        &controller,
        &timestamp,
    );
    emit_safe_mode_report(&report, args.json)
}

pub(crate) fn handle_safe_mode_status_command(args: SafeModeStatusArgs) -> Result<()> {
    let state_path = safe_mode_state_path(args.state_dir.as_deref());
    let controller = load_safe_mode_controller(&state_path, true)?;
    let timestamp = safe_mode_timestamp(args.timestamp.as_deref());
    let report = safe_mode_report(
        "safe-mode.status",
        &state_path,
        None,
        &controller,
        &timestamp,
    );
    emit_safe_mode_report(&report, args.json)
}

pub(crate) fn handle_safe_mode_exit_command(args: SafeModeExitArgs) -> Result<()> {
    if args.operator_id.trim().is_empty() {
        anyhow::bail!("--operator-id is required");
    }
    let state_path = safe_mode_state_path(args.state_dir.as_deref());
    reject_nul_field(&args.operator_id, "--operator-id")?;
    let timestamp = safe_mode_timestamp(args.timestamp.as_deref());
    let verification = runtime::safe_mode::ExitVerification {
        trust_state_consistent: args.trust_state_consistent,
        no_unresolved_incidents: args.no_unresolved_incidents,
        evidence_ledger_intact: args.evidence_ledger_intact,
        operator_confirmed: args.confirm,
    };

    let (controller, exit_result) = match runtime::safe_mode::update_persisted_safe_mode(
        &state_path,
        false,
        |controller| {
            let result = controller.exit_safe_mode(&verification, &args.operator_id, &timestamp);
            // A denied exit appends an audit record. Commit that record while
            // preserving the restriction, then report the denial to the caller.
            Ok((controller.clone(), result))
        },
    ) {
        Ok(result) => result,
        Err(err) => {
            return emit_safe_mode_error(
                "safe-mode.exit",
                &state_path,
                args.json,
                &format!("{err:#}"),
                "Inspect safe-mode status and repair the state directory before retrying recovery",
            );
        }
    };
    match exit_result {
        Ok(()) => {
            let report = safe_mode_report(
                "safe-mode.exit",
                &state_path,
                Some(args.operator_id),
                &controller,
                &timestamp,
            );
            emit_safe_mode_report(&report, args.json)
        }
        Err(err) => {
            let message = err.to_string();
            emit_safe_mode_error(
                "safe-mode.exit",
                &state_path,
                args.json,
                &message,
                "Pass --confirm only after trust-state, incident, and evidence-ledger pre-exit checks are true",
            )
        }
    }
}

pub(crate) fn handle_safe_mode_command(command: SafeModeCommand) -> Result<()> {
    match command {
        SafeModeCommand::Enter(args) => handle_safe_mode_enter_command(args),
        SafeModeCommand::Status(args) => handle_safe_mode_status_command(args),
        SafeModeCommand::Exit(args) => handle_safe_mode_exit_command(args),
    }
}

pub(crate) fn dispatch_safe_mode_command(sub: SafeModeCommand) -> Result<()> {
    let (json, command_name, state_path) = match &sub {
        SafeModeCommand::Enter(args) => (
            args.json,
            "safe-mode.enter",
            safe_mode_state_path(args.state_dir.as_deref()),
        ),
        SafeModeCommand::Status(args) => (
            args.json,
            "safe-mode.status",
            safe_mode_state_path(args.state_dir.as_deref()),
        ),
        SafeModeCommand::Exit(args) => (
            args.json,
            "safe-mode.exit",
            safe_mode_state_path(args.state_dir.as_deref()),
        ),
    };
    if let Err(err) = handle_safe_mode_command(sub) {
        return emit_safe_mode_error(
            command_name,
            &state_path,
            json,
            &err.to_string(),
            "Inspect `franken-node safe-mode status --json` and retry after the reported cause is fixed",
        );
    }
    Ok(())
}
