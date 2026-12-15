//! CLI handlers for `franken-node debug` (`trace`, `explain`, `evidence`).

use anyhow::{Context, Result};
use base64::Engine;
use serde::Deserialize;
use std::path::Path;

use crate::cli::{
    DebugCommand, DebugEvidenceArgs, DebugEvidenceKind, DebugExplainArgs, DebugTraceArgs,
};
use crate::{
    BASE64_STANDARD, DecisionReason, DoctorGuardrailVerdictKind, DoctorPolicyActivationReport,
    MAX_GENERAL_FILE_BYTES, MAX_POLICY_FILE_BYTES, bounded_read_to_string, fail_closed_after_json,
    push_bounded, run_doctor_policy_activation, security, tools,
};

pub(crate) const DEBUG_TRACE_POLICY_SCHEMA_VERSION: &str = "franken-node/debug-trace-policy/v1";
pub(crate) const DEBUG_TRACE_POLICY_ENGINE_DOCTOR_ACTIVATION: &str = "doctor_policy_activation";
pub(crate) const DEBUG_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/debug-error-cli/v1";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DebugTracePolicyConfig {
    pub(crate) schema_version: String,
    pub(crate) policy_engine: String,
}

pub(crate) fn parse_debug_trace_policy_config(
    raw: &str,
    path: &Path,
) -> Result<DebugTracePolicyConfig> {
    let config: DebugTracePolicyConfig = serde_json::from_str(raw).with_context(|| {
        format!(
            "failed parsing debug trace policy {} as JSON",
            path.display()
        )
    })?;

    if config.schema_version != DEBUG_TRACE_POLICY_SCHEMA_VERSION {
        anyhow::bail!(
            "unsupported debug trace policy schema `{}`; expected `{}`",
            config.schema_version,
            DEBUG_TRACE_POLICY_SCHEMA_VERSION
        );
    }
    if config.policy_engine != DEBUG_TRACE_POLICY_ENGINE_DOCTOR_ACTIVATION {
        anyhow::bail!(
            "unsupported debug trace policy_engine `{}`; expected `{}`",
            config.policy_engine,
            DEBUG_TRACE_POLICY_ENGINE_DOCTOR_ACTIVATION
        );
    }

    Ok(config)
}

pub(crate) fn json_value_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Object(_) => "object",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Null => "null",
    }
}

pub(crate) fn decision_reason_label(reason: &DecisionReason) -> &'static str {
    match reason {
        DecisionReason::TopCandidateAccepted => "top_candidate_accepted",
        DecisionReason::TopCandidateBlockedFallbackUsed { .. } => {
            "top_candidate_blocked_fallback_used"
        }
        DecisionReason::AllCandidatesBlocked => "all_candidates_blocked",
        DecisionReason::NoCandidates => "no_candidates",
    }
}

pub(crate) fn debug_trace_status_for(verdict: DoctorGuardrailVerdictKind) -> &'static str {
    match verdict {
        DoctorGuardrailVerdictKind::Allow => "pass",
        DoctorGuardrailVerdictKind::Warn => "warn",
        DoctorGuardrailVerdictKind::Block => "fail",
    }
}

pub(crate) fn debug_trace_evidence_refs(report: &DoctorPolicyActivationReport) -> Vec<String> {
    let mut refs = Vec::new();
    for finding in &report.guardrail_certificate.findings {
        push_bounded(
            &mut refs,
            format!(
                "policy.guardrail:{}:{}",
                finding.monitor_name, finding.event_code
            ),
            64,
        );
    }
    push_bounded(&mut refs, "policy.decision_engine".to_string(), 64);
    push_bounded(&mut refs, "policy.explainer_wording".to_string(), 64);
    refs
}

pub(crate) struct DebugTraceReportInputs<'a> {
    pub(crate) args: &'a DebugTraceArgs,
    pub(crate) policy_path: &'a Path,
    pub(crate) input_path: &'a Path,
    pub(crate) policy_content: &'a str,
    pub(crate) input_content: &'a str,
    pub(crate) input_data: &'a serde_json::Value,
    pub(crate) policy_config: &'a DebugTracePolicyConfig,
    pub(crate) activation: &'a DoctorPolicyActivationReport,
}

pub(crate) fn build_debug_trace_json_report(
    inputs: &DebugTraceReportInputs<'_>,
) -> serde_json::Value {
    let args = inputs.args;
    let policy_path = inputs.policy_path;
    let input_path = inputs.input_path;
    let policy_content = inputs.policy_content;
    let input_content = inputs.input_content;
    let input_data = inputs.input_data;
    let policy_config = inputs.policy_config;
    let activation = inputs.activation;
    let verdict = activation.guardrail_certificate.dominant_verdict;
    let decision_reason = decision_reason_label(&activation.decision_outcome.reason);
    let chosen = activation
        .decision_outcome
        .chosen
        .as_ref()
        .map(|candidate| candidate.0.as_str());

    serde_json::json!({
        "schema_version": "franken-node/debug-trace-cli/v1",
        "command": "debug.trace",
        "trace_id": args.trace_id,
        "policy_file": policy_path.display().to_string(),
        "input_file": input_path.display().to_string(),
        "policy_schema_version": policy_config.schema_version,
        "policy_engine": policy_config.policy_engine,
        "trace_steps": [
            {
                "step": 1,
                "type": "policy_load",
                "status": "success",
                "details": {
                    "policy_size": policy_content.len(),
                    "schema_version": policy_config.schema_version,
                    "policy_engine": policy_config.policy_engine,
                }
            },
            {
                "step": 2,
                "type": "input_load",
                "status": "success",
                "details": {
                    "input_size": input_content.len(),
                    "input_type": json_value_kind(input_data),
                    "candidate_count": activation.candidate_count,
                    "observation_count": activation.observation_count,
                    "prefiltered_candidate_count": activation.prefiltered_candidate_count,
                }
            },
            {
                "step": 3,
                "type": "guardrail_evaluation",
                "status": "success",
                "details": {
                    "dominant_verdict": verdict.as_str(),
                    "findings_count": activation.guardrail_certificate.findings.len(),
                    "blocking_budget_ids": activation.guardrail_certificate.blocking_budget_ids,
                }
            },
            {
                "step": 4,
                "type": "bayesian_ranking",
                "status": "success",
                "details": {
                    "top_ranked_candidate": activation.top_ranked_candidate,
                    "candidate_count": activation.candidate_count,
                    "observation_count": activation.observation_count,
                }
            },
            {
                "step": 5,
                "type": "decision_engine",
                "status": "success",
                "details": {
                    "chosen": chosen,
                    "reason": decision_reason,
                    "blocked_count": activation.decision_outcome.blocked.len(),
                    "epoch_id": activation.decision_outcome.epoch_id,
                }
            },
            {
                "step": 6,
                "type": "explanation_wording",
                "status": if activation.wording_validation.valid { "success" } else { "fail" },
                "details": {
                    "valid": activation.wording_validation.valid,
                    "violations": activation.wording_validation.violations,
                }
            }
        ],
        "final_verdict": {
            "status": debug_trace_status_for(verdict),
            "verdict": verdict.as_str(),
            "chosen": chosen,
            "reason": decision_reason,
            "evidence": debug_trace_evidence_refs(activation),
        },
        "diagnostics": {
            "decision_outcome": activation.decision_outcome,
            "explanation": activation.explanation,
            "guardrail_certificate": activation.guardrail_certificate,
        }
    })
}

pub(crate) fn render_debug_trace_human(inputs: &DebugTraceReportInputs<'_>) {
    let args = inputs.args;
    let policy_path = inputs.policy_path;
    let input_path = inputs.input_path;
    let policy_content = inputs.policy_content;
    let input_content = inputs.input_content;
    let input_data = inputs.input_data;
    let policy_config = inputs.policy_config;
    let activation = inputs.activation;
    let verdict = activation.guardrail_certificate.dominant_verdict;
    let decision_reason = decision_reason_label(&activation.decision_outcome.reason);
    let chosen = activation
        .decision_outcome
        .chosen
        .as_ref()
        .map_or("none", |candidate| candidate.0.as_str());

    println!("Debug Trace: Policy Evaluation");
    println!("Trace ID: {}", args.trace_id);
    println!("Policy: {}", policy_path.display());
    println!("Input:  {}", input_path.display());
    println!();

    println!("Step 1: Policy Loading");
    println!("  status=success");
    println!("  schema_version={}", policy_config.schema_version);
    println!("  policy_engine={}", policy_config.policy_engine);
    println!("  policy_size_bytes={}", policy_content.len());
    if args.verbose {
        println!(
            "  policy_excerpt={}...",
            policy_content
                .chars()
                .take(100)
                .collect::<String>()
                .replace('\n', "\\n")
        );
    }
    println!();

    println!("Step 2: Input Loading");
    println!("  status=success");
    println!("  input_type={}", json_value_kind(input_data));
    println!("  input_size_bytes={}", input_content.len());
    println!("  candidates={}", activation.candidate_count);
    println!("  observations={}", activation.observation_count);
    println!();

    println!("Step 3: Guardrail Evaluation");
    println!("  status=success");
    println!("  dominant_verdict={}", verdict.as_str());
    println!(
        "  findings_count={}",
        activation.guardrail_certificate.findings.len()
    );
    println!(
        "  blocking_budget_ids={:?}",
        activation.guardrail_certificate.blocking_budget_ids
    );
    println!();

    println!("Step 4: Bayesian Ranking");
    println!("  status=success");
    println!(
        "  top_ranked_candidate={}",
        activation.top_ranked_candidate.as_deref().unwrap_or("none")
    );
    println!();

    println!("Step 5: Decision Engine");
    println!("  status=success");
    println!("  chosen={chosen}");
    println!("  reason={decision_reason}");
    println!(
        "  blocked_count={}",
        activation.decision_outcome.blocked.len()
    );
    println!();

    println!("Step 6: Explanation Wording");
    println!(
        "  status={}",
        if activation.wording_validation.valid {
            "success"
        } else {
            "fail"
        }
    );
    println!("  valid={}", activation.wording_validation.valid);
    println!(
        "  violations={:?}",
        activation.wording_validation.violations
    );
    println!();

    println!("Final Verdict:");
    println!("  status={}", debug_trace_status_for(verdict));
    println!("  verdict={}", verdict.as_str());
    println!("  chosen={chosen}");
    println!("  reason={decision_reason}");
    println!("  evidence={:?}", debug_trace_evidence_refs(activation));
}

pub(crate) fn emit_debug_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": DEBUG_ERROR_CLI_SCHEMA_VERSION,
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn debug_fail(command: &str, json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_debug_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

/// Handle debug trace command for policy evaluation.
pub(crate) fn handle_debug_trace(args: &DebugTraceArgs) -> Result<()> {
    use crate::cli::validate_user_content_pathbuf;
    use serde_json::Value;

    if args.policy.as_os_str().is_empty() {
        anyhow::bail!("debug trace requires --policy");
    }
    if args.input.as_os_str().is_empty() {
        anyhow::bail!("debug trace requires --input");
    }

    // Validate paths
    let policy_path = validate_user_content_pathbuf(&args.policy)
        .with_context(|| format!("Invalid policy path: {:?}", args.policy))?;
    let input_path = validate_user_content_pathbuf(&args.input)
        .with_context(|| format!("Invalid input path: {:?}", args.input))?;

    // Load policy file
    let policy_content = bounded_read_to_string(policy_path, MAX_POLICY_FILE_BYTES)
        .with_context(|| format!("Failed to read policy file: {:?}", policy_path))?;

    let policy_config = parse_debug_trace_policy_config(&policy_content, policy_path)?;

    // Load input fixture
    let input_content = bounded_read_to_string(input_path, MAX_GENERAL_FILE_BYTES)
        .with_context(|| format!("Failed to read input file: {:?}", input_path))?;

    // Parse input as JSON
    let input_data: Value = serde_json::from_str(&input_content)
        .with_context(|| format!("Failed to parse input JSON from: {:?}", input_path))?;

    let activation = run_doctor_policy_activation(input_path).with_context(|| {
        format!(
            "failed evaluating debug trace policy input {} with engine {}",
            input_path.display(),
            policy_config.policy_engine
        )
    })?;

    let report_inputs = DebugTraceReportInputs {
        args,
        policy_path,
        input_path,
        policy_content: &policy_content,
        input_content: &input_content,
        input_data: &input_data,
        policy_config: &policy_config,
        activation: &activation,
    };

    if args.json {
        let output = build_debug_trace_json_report(&report_inputs);
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        render_debug_trace_human(&report_inputs);
    }

    Ok(())
}

/// Walk a signed decision-receipt artifact through every verification step
/// and emit the per-step status to stdout.
///
/// SECURITY: this is an operator-only debugging surface. It deliberately
/// surfaces `expected` / `actual` values that the external API redacts for
/// oracle-prevention reasons — by the time the operator is running this
/// command, they already have the receipt file on disk and need detailed
/// diagnostics to act on the failure. Do NOT expose this command behind a
/// network listener; that would re-create the oracle the redaction was
/// designed to prevent.
pub(crate) fn handle_debug_explain(args: &DebugExplainArgs) -> Result<()> {
    use crate::cli::validate_user_content_pathbuf;
    use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
    use frankenengine_node::security::decision_receipt::{Receipt, signing_key_id};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    #[derive(Debug, Clone, Serialize)]
    struct ExplainStep {
        step: &'static str,
        status: &'static str,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        actual: Option<String>,
    }

    impl ExplainStep {
        fn ok(step: &'static str, message: impl Into<String>) -> Self {
            Self {
                step,
                status: "ok",
                message: message.into(),
                expected: None,
                actual: None,
            }
        }
        fn fail(step: &'static str, message: impl Into<String>) -> Self {
            Self {
                step,
                status: "fail",
                message: message.into(),
                expected: None,
                actual: None,
            }
        }
        fn fail_with(
            step: &'static str,
            message: impl Into<String>,
            expected: impl Into<String>,
            actual: impl Into<String>,
        ) -> Self {
            Self {
                step,
                status: "fail",
                message: message.into(),
                expected: Some(expected.into()),
                actual: Some(actual.into()),
            }
        }
        fn skipped(step: &'static str, message: impl Into<String>) -> Self {
            Self {
                step,
                status: "skipped",
                message: message.into(),
                expected: None,
                actual: None,
            }
        }
    }

    // Mirrors `decision_receipt::SignedReceipt` for parsing (Receipt is
    // `#[serde(flatten)]` on the wire, so this matches the production layout).
    #[derive(Debug, Deserialize)]
    struct ParsedSignedReceipt {
        #[serde(flatten)]
        receipt: Receipt,
        signer_key_id: String,
        chain_hash: String,
        signature: String,
    }

    if args.receipt.as_os_str().is_empty() {
        anyhow::bail!("debug explain requires --receipt");
    }

    let mut steps: Vec<ExplainStep> = Vec::new();
    let mut overall_ok = true;

    // Step 1: validate path + read file.
    let receipt_path = match validate_user_content_pathbuf(&args.receipt) {
        Ok(p) => p,
        Err(err) => {
            steps.push(ExplainStep::fail(
                "read",
                format!("receipt path failed validation: {err}"),
            ));
            return emit_explain_steps(&steps, args.json, false);
        }
    };
    let receipt_bytes = match crate::bounded_read(receipt_path, MAX_GENERAL_FILE_BYTES) {
        Ok(b) => {
            steps.push(ExplainStep::ok(
                "read",
                format!("read {} bytes from {}", b.len(), receipt_path.display()),
            ));
            b
        }
        Err(err) => {
            steps.push(ExplainStep::fail(
                "read",
                format!("failed to read {}: {err}", receipt_path.display()),
            ));
            return emit_explain_steps(&steps, args.json, false);
        }
    };

    // Step 2: parse JSON → SignedReceipt.
    let signed: ParsedSignedReceipt = match serde_json::from_slice(&receipt_bytes) {
        Ok(s) => {
            steps.push(ExplainStep::ok(
                "parse",
                "decoded SignedReceipt JSON envelope",
            ));
            s
        }
        Err(err) => {
            steps.push(ExplainStep::fail(
                "parse",
                format!("invalid SignedReceipt JSON: {err}"),
            ));
            return emit_explain_steps(&steps, args.json, false);
        }
    };

    // Step 3: structural validation.
    if !(signed.receipt.confidence.is_finite() && (0.0..=1.0).contains(&signed.receipt.confidence))
    {
        steps.push(ExplainStep::fail_with(
            "structure",
            "confidence outside [0.0, 1.0] or non-finite",
            "finite f64 in [0.0, 1.0]",
            format!("{}", signed.receipt.confidence),
        ));
        overall_ok = false;
    } else if signed.receipt.signature_version.is_empty() {
        steps.push(ExplainStep::fail_with(
            "structure",
            "signature_version is empty",
            "non-empty signature_version (e.g., \"ed25519:v1\")",
            String::new(),
        ));
        overall_ok = false;
    } else {
        steps.push(ExplainStep::ok(
            "structure",
            format!(
                "confidence={:.4}, signature_version={}, decision={:?}",
                signed.receipt.confidence,
                signed.receipt.signature_version,
                signed.receipt.decision
            ),
        ));
    }

    // Steps 4-7: signing-material dependent.
    let public_key_bytes = match args.public_key_hex.as_deref() {
        Some(hex_str) => match hex::decode(hex_str.trim()) {
            Ok(bytes) if bytes.len() == 32 => Some(bytes),
            Ok(bytes) => {
                steps.push(ExplainStep::fail_with(
                    "signer_key",
                    "--public-key-hex must decode to exactly 32 bytes",
                    "32 bytes (64 hex chars)",
                    format!("{} bytes", bytes.len()),
                ));
                overall_ok = false;
                None
            }
            Err(err) => {
                steps.push(ExplainStep::fail(
                    "signer_key",
                    format!("--public-key-hex failed hex decode: {err}"),
                ));
                overall_ok = false;
                None
            }
        },
        None => {
            for step in [
                "signer_key",
                "canonical",
                "signature_decode",
                "signature_verify",
            ] {
                steps.push(ExplainStep::skipped(
                    step,
                    "no --public-key-hex supplied; skipping signing-material steps",
                ));
            }
            None
        }
    };

    if let Some(public_key_bytes) = public_key_bytes {
        let mut key_array = [0u8; 32];
        key_array.copy_from_slice(&public_key_bytes);
        let public_key = match VerifyingKey::from_bytes(&key_array) {
            Ok(k) => k,
            Err(err) => {
                steps.push(ExplainStep::fail(
                    "signer_key",
                    format!("public key bytes did not decode as ed25519 VerifyingKey: {err}"),
                ));
                return emit_explain_steps(&steps, args.json, false);
            }
        };

        let expected_key_id = signing_key_id(&public_key);
        if security::constant_time::ct_eq(&signed.signer_key_id, &expected_key_id) {
            steps.push(ExplainStep::ok(
                "signer_key",
                format!("signer_key_id matches public key fingerprint {expected_key_id}"),
            ));
        } else {
            steps.push(ExplainStep::fail_with(
                "signer_key",
                "signer_key_id does not match supplied public key fingerprint",
                expected_key_id,
                signed.signer_key_id.clone(),
            ));
            overall_ok = false;
        }

        let canonical_payload = match serde_json::to_string(&signed.receipt) {
            Ok(s) => s,
            Err(err) => {
                steps.push(ExplainStep::fail(
                    "canonical",
                    format!("failed to canonicalize Receipt: {err}"),
                ));
                return emit_explain_steps(&steps, args.json, false);
            }
        };
        steps.push(ExplainStep::ok(
            "canonical",
            format!(
                "canonical Receipt payload is {} bytes",
                canonical_payload.len()
            ),
        ));

        let sig_bytes = match BASE64_STANDARD.decode(signed.signature.as_bytes()) {
            Ok(b) if b.len() == 64 => b,
            Ok(b) => {
                steps.push(ExplainStep::fail_with(
                    "signature_decode",
                    "ed25519 signature must decode to exactly 64 bytes",
                    "64 bytes",
                    format!("{} bytes", b.len()),
                ));
                steps.push(ExplainStep::skipped(
                    "signature_verify",
                    "skipped because signature_decode failed",
                ));
                return emit_explain_steps(&steps, args.json, false);
            }
            Err(err) => {
                steps.push(ExplainStep::fail(
                    "signature_decode",
                    format!("base64 decode failed: {err}"),
                ));
                steps.push(ExplainStep::skipped(
                    "signature_verify",
                    "skipped because signature_decode failed",
                ));
                return emit_explain_steps(&steps, args.json, false);
            }
        };
        steps.push(ExplainStep::ok(
            "signature_decode",
            "signature decoded to 64 bytes",
        ));

        let mut sig_array = [0u8; 64];
        sig_array.copy_from_slice(&sig_bytes);
        let signature = Ed25519Signature::from_bytes(&sig_array);
        // SECURITY: explain-mode uses `verify_strict` so the operator-facing
        // "verifies" verdict matches what the production decision_receipt
        // verifier (`security::decision_receipt::verify_receipt` →
        // `Ed25519Scheme::verify_raw`) does. A lenient `verify` here would
        // report `Ok` on an s-malleated receipt the production gate rejects.
        match public_key.verify_strict(canonical_payload.as_bytes(), &signature) {
            Ok(()) => steps.push(ExplainStep::ok(
                "signature_verify",
                "ed25519 signature verifies against canonical Receipt payload",
            )),
            Err(err) => {
                steps.push(ExplainStep::fail(
                    "signature_verify",
                    format!("ed25519 verify rejected the signature: {err}"),
                ));
                overall_ok = false;
            }
        }
    }

    // Step 8: chain hash recomputation. Best-effort domain separator —
    // production sign_receipt may use a different scheme; surface this so
    // the operator knows when this step is informational vs authoritative.
    let canonical_for_chain = match serde_json::to_string(&signed.receipt) {
        Ok(s) => s,
        Err(err) => {
            steps.push(ExplainStep::fail(
                "chain_hash",
                format!("failed to canonicalize Receipt for chain-hash recompute: {err}"),
            ));
            return emit_explain_steps(&steps, args.json, false);
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(b"decision_receipt_chain_hash_v1:");
    if let Some(prev) = &signed.receipt.previous_receipt_hash {
        hasher.update((u64::try_from(prev.len()).unwrap_or(u64::MAX)).to_le_bytes());
        hasher.update(prev.as_bytes());
    } else {
        hasher.update(0u64.to_le_bytes());
    }
    hasher.update((u64::try_from(canonical_for_chain.len()).unwrap_or(u64::MAX)).to_le_bytes());
    hasher.update(canonical_for_chain.as_bytes());
    let recomputed = hex::encode(hasher.finalize());
    if crate::security::constant_time::ct_eq(&recomputed, &signed.chain_hash) {
        steps.push(ExplainStep::ok(
            "chain_hash",
            format!("chain_hash matches recomputed digest {recomputed}"),
        ));
    } else {
        steps.push(ExplainStep::fail_with(
            "chain_hash",
            "chain_hash does not match recomputed digest \
             (NOTE: this step uses a best-effort domain-separator scheme; \
              if production sign_receipt uses a different scheme, treat this \
              as informational and cross-check decision_receipt.rs::compute_chain_hash)",
            recomputed,
            signed.chain_hash.clone(),
        ));
        overall_ok = false;
    }

    emit_explain_steps(&steps, args.json, overall_ok)
}

pub(crate) fn emit_explain_steps<S: serde::Serialize>(
    steps: &[S],
    json: bool,
    overall_ok: bool,
) -> Result<()> {
    if json {
        #[derive(serde::Serialize)]
        struct ExplainReport<'a, T> {
            schema_version: &'static str,
            command: &'static str,
            ok: bool,
            steps: &'a [T],
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&ExplainReport {
                schema_version: "franken-node/debug-explain-cli/v1",
                command: "debug.explain",
                ok: overall_ok,
                steps
            })?
        );
    } else {
        for step in steps {
            let value = serde_json::to_value(step)?;
            let step_name = value.get("step").and_then(|v| v.as_str()).unwrap_or("?");
            let status = value.get("status").and_then(|v| v.as_str()).unwrap_or("?");
            let message = value.get("message").and_then(|v| v.as_str()).unwrap_or("");
            print!("step={step_name} status={status} message={message:?}");
            if let Some(expected) = value.get("expected").and_then(|v| v.as_str()) {
                print!(" expected={expected:?}");
            }
            if let Some(actual) = value.get("actual").and_then(|v| v.as_str()) {
                print!(" actual={actual:?}");
            }
            println!();
        }
        println!("explain={}", if overall_ok { "ok" } else { "fail" });
    }
    if overall_ok {
        Ok(())
    } else if json {
        fail_closed_after_json();
    } else {
        anyhow::bail!("debug explain reported one or more failed verification steps");
    }
}

pub(crate) fn handle_debug_evidence(args: &DebugEvidenceArgs) -> Result<()> {
    if args.artifact.as_os_str().is_empty() {
        anyhow::bail!("debug evidence requires --artifact");
    }
    let kind = match args.kind {
        DebugEvidenceKind::Auto => tools::evidence_explain::EvidenceArtifactKind::Auto,
        DebugEvidenceKind::NodeReplayCapsule => {
            tools::evidence_explain::EvidenceArtifactKind::NodeReplayCapsule
        }
        DebugEvidenceKind::ProvenanceAttestation => {
            tools::evidence_explain::EvidenceArtifactKind::ProvenanceAttestation
        }
        DebugEvidenceKind::VefEvidenceCapsule => {
            tools::evidence_explain::EvidenceArtifactKind::VefEvidenceCapsule
        }
    };
    let report = tools::evidence_explain::explain_evidence_file(
        &args.artifact,
        kind,
        &args.verifier_identity,
    );
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{}",
            tools::evidence_explain::render_evidence_explain_human(&report)
        );
    }
    if report.is_pass() {
        Ok(())
    } else if args.json {
        fail_closed_after_json();
    } else {
        anyhow::bail!("debug evidence reported one or more failed verification steps");
    }
}

pub(crate) fn dispatch_debug_command(debug_command: DebugCommand) -> Result<()> {
    match debug_command {
        DebugCommand::Trace(args) => {
            if let Err(err) = handle_debug_trace(&args) {
                return debug_fail("debug.trace", args.json, err);
            }
        }
        DebugCommand::Explain(args) => {
            if let Err(err) = handle_debug_explain(&args) {
                return debug_fail("debug.explain", args.json, err);
            }
        }
        DebugCommand::Evidence(args) => {
            if let Err(err) = handle_debug_evidence(&args) {
                return debug_fail("debug.evidence", args.json, err);
            }
        }
    }
    Ok(())
}
