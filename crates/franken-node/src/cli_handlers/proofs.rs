//! CLI handlers for `franken-node proofs` (`queue status`, `workers restart`).

use anyhow::Result;
use chrono::Utc;
use std::path::{Path, PathBuf};

use crate::cli::{
    ProofQueueCommand, ProofQueueStatusArgs, ProofWorkersCommand, ProofWorkersRestartArgs,
    ProofsCommand,
};
use crate::{fail_closed_after_json, ops};

pub(crate) const PROOFS_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/proofs-error-cli/v1";

pub(crate) fn emit_proofs_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": PROOFS_ERROR_CLI_SCHEMA_VERSION,
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn proofs_fail(command: &str, json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_proofs_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn proof_pipeline_readiness_input(
    input_path: Option<&Path>,
    receipt_paths: &[PathBuf],
) -> Result<ops::validation_readiness::ValidationReadinessInput> {
    let mut input = if let Some(path) = input_path {
        ops::validation_readiness::read_validation_readiness_input(path)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?
    } else {
        ops::validation_readiness::ValidationReadinessInput::default()
    };

    for receipt_path in receipt_paths {
        let receipt = ops::validation_readiness::read_validation_receipt(receipt_path)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        input.receipts.push(receipt);
    }

    Ok(input)
}

pub(crate) fn proof_pipeline_queue_report(
    args: &ProofQueueStatusArgs,
) -> Result<ops::proof_pipeline::ProofPipelineQueueReport> {
    let input = proof_pipeline_readiness_input(args.input.as_deref(), &args.receipts)?;
    Ok(ops::proof_pipeline::build_queue_report(
        &input,
        args.trace_id.clone(),
        Utc::now(),
    ))
}

pub(crate) fn emit_proof_pipeline_queue_report(
    report: &ops::proof_pipeline::ProofPipelineQueueReport,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        println!("{}", ops::proof_pipeline::render_queue_report_human(report));
    }
    Ok(())
}

pub(crate) fn proof_worker_restart_target(
    args: &ProofWorkersRestartArgs,
) -> Result<ops::proof_pipeline::ProofWorkerRestartTarget> {
    match (args.all_workers, args.worker_id.as_deref()) {
        (true, None) => Ok(ops::proof_pipeline::ProofWorkerRestartTarget::AllWorkers),
        (false, Some(worker_id)) => Ok(ops::proof_pipeline::ProofWorkerRestartTarget::WorkerId(
            worker_id.to_string(),
        )),
        (true, Some(_)) => anyhow::bail!("--worker-id and --all-workers are mutually exclusive"),
        (false, None) => anyhow::bail!("one of --worker-id or --all-workers is required"),
    }
}

pub(crate) fn proof_workers_restart_report(
    args: &ProofWorkersRestartArgs,
) -> Result<ops::proof_pipeline::ProofWorkerRestartReport> {
    let mut missing = Vec::new();
    if args.operator_id.trim().is_empty() {
        missing.push("--operator-id");
    }
    if args.operator_roles.is_empty() {
        missing.push("--operator-role");
    }
    if args.reason.trim().is_empty() {
        missing.push("--reason");
    }
    if !args.all_workers
        && args
            .worker_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        missing.push("--worker-id or --all-workers");
    }
    if !missing.is_empty() {
        anyhow::bail!("proofs workers restart requires {}", missing.join(", "));
    }
    let input = proof_pipeline_readiness_input(args.input.as_deref(), &args.receipts)?;
    let target = proof_worker_restart_target(args)?;
    let request = ops::proof_pipeline::ProofWorkerRestartRequest {
        operator_id: args.operator_id.clone(),
        operator_roles: args.operator_roles.clone(),
        target,
        reason: args.reason.clone(),
        confirm: args.confirm,
    };
    Ok(ops::proof_pipeline::evaluate_worker_restart_request(
        &input,
        &request,
        args.trace_id.clone(),
        Utc::now(),
    ))
}

pub(crate) fn execute_bound_proof_worker_restart(
    report: &mut ops::proof_pipeline::ProofWorkerRestartReport,
) {
    if !report.ok {
        report.restart_executed = false;
        report.execution_detail = "restart request was denied; nothing was executed".to_string();
        return;
    }
    let Some(executor) = std::env::var_os("FRANKEN_NODE_PROOF_WORKER_RESTART_EXECUTOR") else {
        report.restart_executed = false;
        report.ok = false;
        report.decision = "denied".to_string();
        report.reason_code = "ERR_PROOF_RESTART_NO_EXECUTOR".to_string();
        report.execution_detail = "FRANKEN_NODE_PROOF_WORKER_RESTART_EXECUTOR is unset; refusing to pretend a supervisor exists".to_string();
        return;
    };
    let executor = std::path::PathBuf::from(executor);
    if !executor.is_absolute() || !executor.is_file() {
        report.restart_executed = false;
        report.ok = false;
        report.decision = "denied".to_string();
        report.reason_code = "ERR_PROOF_RESTART_NO_EXECUTOR".to_string();
        report.execution_detail = "FRANKEN_NODE_PROOF_WORKER_RESTART_EXECUTOR must be an absolute path to an existing executable".to_string();
        return;
    }
    match std::process::Command::new(&executor)
        .args(&report.selected_workers)
        .output()
    {
        Ok(output) if output.status.success() => {
            report.restart_executed = true;
            report.required_action = "executed_via_bound_executor".to_string();
            report.execution_detail = format!(
                "executor dispatched {} worker(s)",
                report.selected_workers.len()
            );
        }
        Ok(output) => {
            report.restart_executed = false;
            report.ok = false;
            report.decision = "denied".to_string();
            report.reason_code = "ERR_PROOF_RESTART_EXECUTOR_FAILED".to_string();
            report.execution_detail = format!("executor exited {status}", status = output.status);
        }
        Err(err) => {
            report.restart_executed = false;
            report.ok = false;
            report.decision = "denied".to_string();
            report.reason_code = "ERR_PROOF_RESTART_EXECUTOR_FAILED".to_string();
            report.execution_detail = format!("failed spawning bound executor: {err}");
        }
    }
}

pub(crate) fn emit_proof_workers_restart_report(
    report: &ops::proof_pipeline::ProofWorkerRestartReport,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        println!(
            "{}",
            ops::proof_pipeline::render_restart_report_human(report)
        );
    }
    Ok(())
}

pub(crate) fn handle_proofs_command(command: ProofsCommand) -> Result<()> {
    match command {
        ProofsCommand::Queue(queue) => match queue {
            ProofQueueCommand::Status(args) => {
                let report = proof_pipeline_queue_report(&args)?;
                emit_proof_pipeline_queue_report(&report, args.json)
            }
        },
        ProofsCommand::Workers(workers) => match workers {
            ProofWorkersCommand::Restart(args) => {
                let mut report = proof_workers_restart_report(&args)?;
                if args.execute {
                    execute_bound_proof_worker_restart(&mut report);
                }
                let ok = report.ok;
                let reason_code = report.reason_code.clone();
                emit_proof_workers_restart_report(&report, args.json)?;
                if !ok {
                    if args.json {
                        fail_closed_after_json();
                    }
                    anyhow::bail!(reason_code);
                }
                Ok(())
            }
        },
    }
}

pub(crate) fn dispatch_proofs_command(sub: ProofsCommand) -> Result<()> {
    let json = match &sub {
        ProofsCommand::Queue(ProofQueueCommand::Status(args)) => args.json,
        ProofsCommand::Workers(ProofWorkersCommand::Restart(args)) => args.json,
    };
    let command_name = match &sub {
        ProofsCommand::Queue(_) => "proofs.queue.status",
        ProofsCommand::Workers(_) => "proofs.workers.restart",
    };
    if let Err(err) = handle_proofs_command(sub) {
        return proofs_fail(command_name, json, err);
    }
    Ok(())
}
