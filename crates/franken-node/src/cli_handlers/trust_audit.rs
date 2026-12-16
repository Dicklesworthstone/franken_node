//! CLI handlers for `franken-node trust` audit, receipt, telemetry,
//! declassification, and conformal calibration surfaces (`resolution-receipt`,
//! `ecosystem-telemetry`, `governance-audit`, `fabric-convergence-audit`,
//! `provenance-and-cohort-audit`, `sign-declassification`,
//! `calibrate-conformal`).

use anyhow::{Context, Result};
use frankenengine_node::cli::{
    self, TrustEcosystemTelemetryArgs, TrustFabricConvergenceAuditArgs, TrustGovernanceAuditArgs,
    TrustResolutionReceiptArgs,
};
use frankenengine_node::{bounded_read, bounded_read_to_string, connector, supply_chain};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::{
    MAX_EVIDENCE_INPUT_BYTES, MAX_SIGNING_KEY_BYTES, current_binary_sha256, fail_closed_after_json,
    load_vef_signing_key, now_unix_secs, parse_signing_key_from_blob,
    parse_verifying_key_from_blob,
};

pub(crate) fn handle_trust_resolution_receipt(args: &TrustResolutionReceiptArgs) -> Result<()> {
    use supply_chain::resolution_receipt::{
        AdmissionDecision, AdmissionProfile, CandidateAssessment, CapabilityBudgetMode,
        CapabilityBudgetPolicy, CapabilityBudgetUsage, CompatibilityStatus,
        ModuleResolveBudgetAttempt, ResolutionReceiptRequest, RevocationFreshness, RiskTier,
        SignedResolutionReceipt, TrustCardStatus, build_resolution_receipt_from_request,
        meter_module_resolve_capability_budget, recompute_resolution_receipt_hash,
        resolution_receipt_event_codes, serialize_signed_resolution_receipt,
        sign_resolution_receipt, verify_signed_resolution_receipt,
    };

    if let Some(verify_path) = &args.verify {
        let trusted_pk_path = args.trusted_public_key.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "trust resolution-receipt --verify requires --trusted-public-key <PATH> (unanchored self-asserted receipts are refused)"
            )
        })?;
        let pk_meta = std::fs::metadata(trusted_pk_path).with_context(|| {
            format!(
                "failed reading trusted public key {}",
                trusted_pk_path.display()
            )
        })?;
        anyhow::ensure!(
            pk_meta.is_file(),
            "trusted public key path is not a regular file: {}",
            trusted_pk_path.display()
        );
        let pk_raw = bounded_read(trusted_pk_path, MAX_SIGNING_KEY_BYTES)?;
        let verifying_key = parse_verifying_key_from_blob(&pk_raw).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid Ed25519 verifying key in {} (PEM and malformed blobs are refused)",
                trusted_pk_path.display()
            )
        })?;

        let raw = bounded_read_to_string(verify_path, MAX_EVIDENCE_INPUT_BYTES)
            .with_context(|| format!("failed reading {}", verify_path.display()))?;
        let signed: SignedResolutionReceipt = serde_json::from_str(&raw).with_context(|| {
            format!(
                "invalid SignedResolutionReceipt JSON in {}",
                verify_path.display()
            )
        })?;
        let verified = verify_signed_resolution_receipt(&signed, &verifying_key)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let recomputed_hash = recompute_resolution_receipt_hash(&signed.receipt)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let event_codes = resolution_receipt_event_codes(&signed.receipt)
            .map_err(|err| anyhow::anyhow!("{err}"))?;

        let payload = serde_json::json!({
            "schema_version": "franken-node/trust-resolution-receipt-cli/v1",
            "command": "trust.resolution-receipt",
            "mode": "verify",
            "ok": verified,
            "receipt_id": signed.receipt.receipt_id,
            "package_name": signed.receipt.package_name,
            "decision": signed.receipt.decision,
            "signer_key_id": signed.signer_key_id,
            "canonical_hash": recomputed_hash,
            "event_codes": event_codes,
        });
        if args.json {
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "trust resolution-receipt verify: ok={} receipt_id={} decision={:?}",
                verified, signed.receipt.receipt_id, signed.receipt.decision
            );
        }
        return Ok(());
    }

    anyhow::ensure!(
        !args.package_name.trim().is_empty(),
        "trust resolution-receipt requires --package-name <NAME> when issuing a receipt"
    );
    let signing_key_path = args.signing_key.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "trust resolution-receipt requires an explicit Ed25519 --signing-key <PATH> when issuing a receipt"
        )
    })?;
    let signing_key = load_vef_signing_key(Some(signing_key_path))?;

    let policy_profile = match args.policy_profile.trim() {
        "strict" => AdmissionProfile::Strict,
        "balanced" => AdmissionProfile::Balanced,
        "legacy-risky" | "legacy_risky" => AdmissionProfile::LegacyRisky,
        other => anyhow::bail!(
            "unsupported --policy-profile `{other}` (expected strict, balanced, or legacy-risky)"
        ),
    };
    let capability_budget_mode = match args.budget_mode.trim() {
        "advisory" => CapabilityBudgetMode::Advisory,
        "enforced" => CapabilityBudgetMode::Enforced,
        other => {
            anyhow::bail!("unsupported --budget-mode `{other}` (expected advisory or enforced)")
        }
    };

    let parse_risk = |raw: &str, flag: &str| -> Result<RiskTier> {
        match raw.trim() {
            "low" => Ok(RiskTier::Low),
            "moderate" => Ok(RiskTier::Moderate),
            "high" => Ok(RiskTier::High),
            "critical" => Ok(RiskTier::Critical),
            other => anyhow::bail!("unsupported {flag} `{other}`"),
        }
    };
    let trust_status = match args.trust_status.trim() {
        "trusted" => TrustCardStatus::Trusted,
        "unknown" => TrustCardStatus::Unknown,
        "quarantined" => TrustCardStatus::Quarantined,
        "revoked" => TrustCardStatus::Revoked,
        other => anyhow::bail!("unsupported --trust-status `{other}`"),
    };
    let revocation_freshness = match args.revocation_freshness.trim() {
        "fresh" => RevocationFreshness::Fresh,
        "stale" => RevocationFreshness::Stale,
        "missing" => RevocationFreshness::Missing,
        "revoked" => RevocationFreshness::Revoked,
        other => anyhow::bail!("unsupported --revocation-freshness `{other}`"),
    };
    let compat_status = match args.compat_status.trim() {
        "compatible" => CompatibilityStatus::Compatible,
        "needs-shim" | "needs_shim" => CompatibilityStatus::NeedsShim,
        "unknown" => CompatibilityStatus::Unknown,
        "divergent" => CompatibilityStatus::Divergent,
        other => anyhow::bail!("unsupported --compat-status `{other}`"),
    };

    let candidates = if let Some(path) = &args.candidates_file {
        let raw = bounded_read_to_string(path, MAX_EVIDENCE_INPUT_BYTES)
            .with_context(|| format!("failed reading candidates file {}", path.display()))?;
        serde_json::from_str::<Vec<CandidateAssessment>>(&raw)
            .with_context(|| format!("invalid CandidateAssessment list in {}", path.display()))?
    } else {
        let pkg = args.package_name.trim();
        let ver = args.candidate_version.trim();
        vec![CandidateAssessment {
            version: ver.to_string(),
            package_path: format!("node_modules/{pkg}"),
            resolved_url: None,
            integrity: None,
            trust_card_ref: format!("trust-card:{pkg}@{ver}"),
            trust_status,
            bpet_risk_ref: format!("bpet:{pkg}@{ver}"),
            bpet_risk: parse_risk(&args.bpet_risk, "--bpet-risk")?,
            dgis_risk_ref: format!("dgis:{pkg}@{ver}"),
            dgis_risk: parse_risk(&args.dgis_risk, "--dgis-risk")?,
            revocation_freshness_ref: format!("revocation:{pkg}@{ver}"),
            revocation_freshness,
            compat_oracle_ref: format!("compat:{pkg}@{ver}"),
            compat_status,
            capability_budget_ref: format!("cap-budget:{pkg}@{ver}"),
        }]
    };

    let receipt = build_resolution_receipt_from_request(ResolutionReceiptRequest {
        receipt_id: args.receipt_id.clone(),
        issued_at_millis: args.issued_at_millis,
        module_graph_hash: args.module_graph_hash.clone(),
        package_name: args.package_name.trim().to_string(),
        requested_range: args.requested_range.clone(),
        policy_profile,
        capability_budget_mode,
        candidates,
    })
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    let signed =
        sign_resolution_receipt(&receipt, &signing_key).map_err(|err| anyhow::anyhow!("{err}"))?;
    verify_signed_resolution_receipt(&signed, &signing_key.verifying_key())
        .map_err(|err| anyhow::anyhow!("self-verification failed: {err}"))?;
    let event_codes =
        resolution_receipt_event_codes(&receipt).map_err(|err| anyhow::anyhow!("{err}"))?;

    let budget_metering = if receipt.decision == AdmissionDecision::Admit {
        let decision = meter_module_resolve_capability_budget(
            &receipt,
            CapabilityBudgetPolicy {
                max_module_resolve_effects: args.max_resolve_effects,
            },
            CapabilityBudgetUsage {
                module_resolve_effects_used: args.used_resolve_effects,
            },
            ModuleResolveBudgetAttempt {
                seq: 1,
                trace_id: format!("trace-resolve-{}", receipt.receipt_id),
                pre_state_hash: frankenengine_node::storage::cas::content_hash(
                    receipt.module_graph_hash.as_bytes(),
                ),
                args_hash: frankenengine_node::storage::cas::content_hash(
                    receipt.package_name.as_bytes(),
                ),
                recorded_at_millis: args.issued_at_millis,
            },
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
        Some(serde_json::json!({
            "allowed": decision.allowed,
            "over_budget": decision.over_budget,
            "used_before": decision.used_before,
            "attempted_after": decision.attempted_after,
            "max_allowed": decision.max_allowed,
            "event_codes": decision.event_codes,
        }))
    } else {
        None
    };

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let canonical =
            serialize_signed_resolution_receipt(&signed).map_err(|err| anyhow::anyhow!("{err}"))?;
        std::fs::write(output_path, canonical)
            .with_context(|| format!("failed writing {}", output_path.display()))?;
    }

    let budget_denied = budget_metering
        .as_ref()
        .and_then(|m| m.get("allowed").and_then(serde_json::Value::as_bool))
        == Some(false);
    let ok = receipt.decision == AdmissionDecision::Admit && !budget_denied;
    let payload = serde_json::json!({
        "schema_version": "franken-node/trust-resolution-receipt-cli/v1",
        "command": "trust.resolution-receipt",
        "mode": "issue",
        "ok": ok,
        "signed_receipt": signed,
        "event_codes": event_codes,
        "capability_budget_metering": budget_metering,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "trust resolution-receipt: ok={} package={} decision={:?} signer={}",
            ok, signed.receipt.package_name, signed.receipt.decision, signed.signer_key_id
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "resolution receipt rejected or exceeded enforced capability budget for {}",
            signed.receipt.package_name
        );
    }
    Ok(())
}

pub(crate) fn handle_trust_ecosystem_telemetry(args: &TrustEcosystemTelemetryArgs) -> Result<()> {
    use supply_chain::ecosystem_telemetry::{
        AnomalyConfig, DataGovernance, MetricKind, RetentionPolicy, TelemetryDataPoint,
        TelemetryPipeline, TelemetryQuery, TrustMetricKind, certification_distribution_contract,
        compromise_reduction_factor_contract, load_compromise_reduction_report,
    };

    anyhow::ensure!(
        args.deviation_threshold_pct.is_finite()
            && (0.0..=100.0).contains(&args.deviation_threshold_pct),
        "trust ecosystem-telemetry requires finite --deviation-threshold-pct in 0.0..=100.0"
    );

    let governance = DataGovernance {
        collection_enabled: args.enable_collection,
        min_aggregation_k: args.min_aggregation_k,
        retention: RetentionPolicy::default(),
        collected_categories: vec!["trust_metrics".to_owned(), "adoption_metrics".to_owned()],
        published_categories: vec!["aggregate_trust_metrics".to_owned()],
    };
    let mut pipeline = TelemetryPipeline::with_governance(governance);

    let mut ingested_points = 0usize;
    let mut rejected_points = 0usize;
    if let Some(points_path) = &args.points_file {
        let raw = bounded_read_to_string(points_path, MAX_EVIDENCE_INPUT_BYTES)
            .with_context(|| format!("failed reading {}", points_path.display()))?;
        let points: Vec<TelemetryDataPoint> = serde_json::from_str(&raw).with_context(|| {
            format!(
                "invalid Vec<TelemetryDataPoint> JSON in {}",
                points_path.display()
            )
        })?;
        for point in points {
            if pipeline.ingest(point) {
                ingested_points += 1;
            } else {
                rejected_points += 1;
            }
        }
    }

    let mut baseline = BTreeMap::new();
    baseline.insert(
        MetricKind::Trust(TrustMetricKind::ProvenanceCoverageRate),
        0.95,
    );
    let _anomaly_cfg = AnomalyConfig::new(args.deviation_threshold_pct, 10, 30)
        .ok_or_else(|| anyhow::anyhow!("invalid anomaly configuration"))?;
    let alerts = pipeline.detect_anomalies(&baseline);

    let query_result = pipeline.query(&TelemetryQuery {
        metric: None,
        from: None,
        to: None,
        aggregation: None,
        labels: BTreeMap::new(),
        limit: Some(64),
    });

    let compromise_report = match &args.compromise_report {
        Some(path) => Some(
            load_compromise_reduction_report(path)
                .map_err(|err| anyhow::anyhow!("invalid compromise reduction report: {err}"))?,
        ),
        None => None,
    };
    let health_export =
        pipeline.export_health(&args.exported_at, compromise_report.as_ref(), None, None);

    let payload = serde_json::json!({
        "schema_version": "franken-node/trust-ecosystem-telemetry-cli/v1",
        "command": "trust.ecosystem-telemetry",
        "collection_enabled": args.enable_collection,
        "ingested_points": ingested_points,
        "rejected_points": rejected_points,
        "queried_total_count": query_result.total_count,
        "privacy_filtered": query_result.privacy_filtered,
        "anomaly_alerts": alerts,
        "health_export": health_export,
        "contracts": {
            "compromise_reduction_factor": compromise_reduction_factor_contract(),
            "certification_distribution": certification_distribution_contract(),
        },
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "trust ecosystem-telemetry: ingested={} alerts={} privacy_filtered={}",
            ingested_points,
            alerts.len(),
            query_result.privacy_filtered
        );
    }
    Ok(())
}

pub(crate) fn handle_trust_governance_audit(args: &TrustGovernanceAuditArgs) -> Result<()> {
    use ed25519_dalek::{Signer as _, SigningKey};
    use frankenengine_node::control_plane::audience_token::{
        ActionScope, AudienceBoundToken, TokenChain, TokenId, TokenValidator,
    };
    use frankenengine_node::control_plane::key_role_separation::{KeyRole, KeyRoleRegistry};
    use frankenengine_node::security::challenge_flow::{
        ArtifactId, ChallengeConfig, ChallengeError, ChallengeFlowController, ERR_PROOF_INVALID,
        ProofSubmission, RequiredProofType, SuspicionReason, proof_data_hash_matches_constant_time,
    };
    use frankenengine_node::security::intent_firewall::{
        EffectsFirewall, FirewallVerdict, RemoteEffect, TrafficOrigin,
    };
    use frankenengine_node::security::staking_governance::{
        RiskTier as StakeRiskTier, SlashEvidence, TrustGovernanceState,
    };

    let source = crate::audit_input_source(&args.evidence, "trust.governance-audit", None)?;
    let expected_hash = args.expected_proof_hash.clone();
    let mut challenge_ctl = ChallengeFlowController::with_proof_verifier(
        ChallengeConfig::default(),
        move |_artifact, proof| {
            if proof_data_hash_matches_constant_time(&proof.data_hash, &expected_hash) {
                Ok(())
            } else {
                Err(ChallengeError::new(
                    ERR_PROOF_INVALID,
                    "submitted proof digest did not match expected provenance digest",
                ))
            }
        },
    );

    let challenge_id = challenge_ctl
        .issue_challenge(
            ArtifactId::new(args.artifact_id.clone()),
            SuspicionReason::UnexpectedProvenance,
            vec![RequiredProofType::ProvenanceAttestation],
            "operator:cli",
            1_000,
        )
        .map_err(|err| anyhow::anyhow!("challenge issuance failed: {err}"))?;

    challenge_ctl
        .submit_proof(
            &challenge_id,
            ProofSubmission {
                proof_type: RequiredProofType::ProvenanceAttestation,
                data_hash: args.submitted_proof_hash.clone(),
                submitter_id: args.publisher.clone(),
                submitted_at_ms: 1_500,
            },
            &args.publisher,
            1_500,
        )
        .map_err(|err| anyhow::anyhow!("challenge proof submission failed: {err}"))?;

    let challenge_verified = challenge_ctl
        .verify_proof(&challenge_id, "verifier:cli", 2_000)
        .is_ok();
    let challenge_promoted = if challenge_verified {
        challenge_ctl
            .promote(&challenge_id, "verifier:cli", 2_100)
            .is_ok()
    } else {
        false
    };

    let stake_tier = match args.risk_tier.trim() {
        "low" => StakeRiskTier::Low,
        "medium" => StakeRiskTier::Medium,
        "high" => StakeRiskTier::High,
        "critical" => StakeRiskTier::Critical,
        other => anyhow::bail!(
            "unsupported --risk-tier `{other}` (expected low, medium, high, or critical)"
        ),
    };
    let mut governance = TrustGovernanceState::new();
    governance.set_time(1_700_000_000);
    let stake_deposit = governance.deposit_stake(
        &args.publisher,
        args.stake_amount,
        stake_tier,
        1_700_086_400,
    );
    let stake_id = stake_deposit.ok();
    let gate_before_slash =
        governance.check_capability_gate(&args.publisher, "cap:network:connect", stake_tier);
    let slash_event = if let (Some(id), Some(evidence_hash)) = (stake_id, &args.slash_evidence_hash)
    {
        Some(
            governance
                .slash(
                    id,
                    SlashEvidence {
                        evidence_hash: evidence_hash.clone(),
                        description: "validated policy violation".to_string(),
                        collected_at: 1_700_000_010,
                        capability: "cap:network:connect".to_string(),
                    },
                )
                .map_err(|err| anyhow::anyhow!("slashing failed: {err}"))?,
        )
    } else {
        None
    };
    let gate_after =
        governance.check_capability_gate(&args.publisher, "cap:network:connect", stake_tier);

    let mut firewall = EffectsFirewall::with_default_policy();
    firewall.register_extension(&args.extension_id);
    let benign_decision = firewall
        .evaluate(
            &RemoteEffect {
                effect_id: "eff-benign-health".to_string(),
                origin: TrafficOrigin::Extension {
                    extension_id: args.extension_id.clone(),
                },
                target_host: "telemetry.example.org".to_string(),
                target_port: 443,
                method: "GET".to_string(),
                path: "/health".to_string(),
                has_sensitive_payload: false,
                carries_credentials: false,
                metadata: BTreeMap::new(),
            },
            "trace-fw-benign",
            "2026-11-17T00:00:00Z",
        )
        .map_err(|err| anyhow::anyhow!("firewall benign evaluation failed: {err}"))?;
    let risky_decision = firewall
        .evaluate(
            &RemoteEffect {
                effect_id: "eff-risky-exfil".to_string(),
                origin: TrafficOrigin::Extension {
                    extension_id: args.extension_id.clone(),
                },
                target_host: "drop.example.net".to_string(),
                target_port: 443,
                method: "POST".to_string(),
                path: "/upload".to_string(),
                has_sensitive_payload: true,
                carries_credentials: true,
                metadata: BTreeMap::new(),
            },
            "trace-fw-risky",
            "2026-11-17T00:00:01Z",
        )
        .map_err(|err| anyhow::anyhow!("firewall risky evaluation failed: {err}"))?;

    let signing_seed: [u8; 32] = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"franken-node:governance-audit:signing:v1:");
        h.update(args.publisher.as_bytes());
        h.update(b":");
        h.update(args.artifact_id.as_bytes());
        h.finalize().into()
    };
    let issuance_seed: [u8; 32] = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"franken-node:governance-audit:issuance:v1:");
        h.update(args.publisher.as_bytes());
        h.update(b":");
        h.update(args.artifact_id.as_bytes());
        h.finalize().into()
    };
    let audit_signing_key = SigningKey::from_bytes(&signing_seed);
    let audit_issuance_key = SigningKey::from_bytes(&issuance_seed);

    let mut key_roles = KeyRoleRegistry::new();
    key_roles
        .bind(
            "key:gov-signing",
            KeyRole::Signing,
            audit_signing_key.verifying_key().to_bytes().to_vec(),
            "operator:cli",
            1_700_000_000,
            86_400,
            "trace-krs-bind-sign",
        )
        .map_err(|err| anyhow::anyhow!("key role signing bind failed: {err}"))?;
    key_roles
        .bind(
            "key:gov-issuance",
            KeyRole::Issuance,
            audit_issuance_key.verifying_key().to_bytes().to_vec(),
            "operator:cli",
            1_700_000_000,
            86_400,
            "trace-krs-bind-issue",
        )
        .map_err(|err| anyhow::anyhow!("key role issuance bind failed: {err}"))?;
    let signing_role_verified = key_roles
        .verify_role(
            "key:gov-signing",
            KeyRole::Signing,
            1_700_000_100,
            "trace-krs-verify-sign",
        )
        .is_ok();
    let cross_role_rebind_denied = key_roles
        .bind(
            "key:gov-signing",
            KeyRole::Encryption,
            audit_signing_key.verifying_key().to_bytes().to_vec(),
            "operator:cli",
            1_700_000_100,
            86_400,
            "trace-krs-cross-role",
        )
        .is_err();
    let wrong_role_verify_denied = key_roles
        .verify_role(
            "key:gov-signing",
            KeyRole::Attestation,
            1_700_000_100,
            "trace-krs-wrong-role",
        )
        .is_err();

    let mut root_token = AudienceBoundToken {
        token_id: TokenId::new("tok-gov-root"),
        issuer: "issuer:governance-cli".to_string(),
        audience: vec![
            "svc:governance-audit".to_string(),
            "svc:promotion-gate".to_string(),
        ],
        capabilities: ActionScope::all(),
        issued_at: 1_700_000_000_000,
        expires_at: 1_700_003_600_000,
        nonce: "nonce-gov-root-1".to_string(),
        parent_token_hash: None,
        signature: String::new(),
        max_delegation_depth: 1,
    };
    root_token.signature = hex::encode(
        audit_issuance_key
            .sign(&root_token.signature_preimage())
            .to_bytes(),
    );
    let mut delegated_token = AudienceBoundToken {
        token_id: TokenId::new("tok-gov-leaf"),
        issuer: "delegator:governance-cli".to_string(),
        audience: vec!["svc:promotion-gate".to_string()],
        capabilities: BTreeSet::from([ActionScope::Promote]),
        issued_at: 1_700_000_010_000,
        expires_at: 1_700_003_600_000,
        nonce: "nonce-gov-leaf-1".to_string(),
        parent_token_hash: Some(root_token.hash()),
        signature: String::new(),
        max_delegation_depth: 0,
    };
    delegated_token.signature = hex::encode(
        audit_signing_key
            .sign(&delegated_token.signature_preimage())
            .to_bytes(),
    );
    let mut token_chain =
        TokenChain::new(root_token).map_err(|err| anyhow::anyhow!("token chain root: {err}"))?;
    token_chain
        .append(delegated_token)
        .map_err(|err| anyhow::anyhow!("token chain delegate: {err}"))?;
    let mut token_validator = TokenValidator::new(1)
        .with_trusted_issuer_key("issuer:governance-cli", audit_issuance_key.verifying_key())
        .with_trusted_issuer_key(
            "delegator:governance-cli",
            audit_signing_key.verifying_key(),
        );
    let token_chain_verified = token_validator
        .verify_chain(
            &token_chain,
            "svc:promotion-gate",
            1_700_000_020_000,
            "trace-abt-verify",
        )
        .is_ok();
    let token_replay_denied = token_validator
        .verify_chain(
            &token_chain,
            "svc:promotion-gate",
            1_700_000_021_000,
            "trace-abt-replay",
        )
        .is_err();

    let mut complexity_gate =
        frankenengine_node::security::trust_complexity::TrustComplexityGate::new(
            frankenengine_node::security::trust_complexity::ComplexityBudget::default(),
            300,
        );
    let complexity_ctx = frankenengine_node::security::trust_complexity::TrustDecisionContext {
        decision_id: format!("gov-audit-{}", args.artifact_id),
        endpoint_group: "trust.governance-audit".to_string(),
        token: "tok-gov-leaf".to_string(),
        epoch: 1,
        capability_set: vec!["trust.governance.promote".to_string()],
        clock_value: "2026-11-23T00:00:00Z".to_string(),
        chain_depth: u32::try_from(token_chain.depth()).unwrap_or(u32::MAX),
    };
    let complexity_recorded = complexity_gate
        .record_decision(
            frankenengine_node::security::trust_complexity::TrustDecision {
                context: complexity_ctx.clone(),
                outcome: frankenengine_node::security::trust_complexity::TrustOutcome::Grant,
                reason: "governance promotion verified".to_string(),
                decided_at: "2026-11-23T00:00:00Z".to_string(),
            },
        )
        .is_ok();
    let complexity_replay = complexity_gate.verify_replay(&complexity_ctx, |_| {
        frankenengine_node::security::trust_complexity::TrustOutcome::Grant
    });
    let complexity_gate_pass =
        complexity_recorded && complexity_replay.deterministic && complexity_gate.gate_pass();
    let mut complexity_neg_gate =
        frankenengine_node::security::trust_complexity::TrustComplexityGate::new(
            frankenengine_node::security::trust_complexity::ComplexityBudget::default(),
            300,
        );
    let complexity_budget_exceeded_denied = complexity_neg_gate
        .record_decision(
            frankenengine_node::security::trust_complexity::TrustDecision {
                context: frankenengine_node::security::trust_complexity::TrustDecisionContext {
                    chain_depth: 99,
                    decision_id: format!("gov-audit-overflow-{}", args.artifact_id),
                    ..complexity_ctx
                },
                outcome: frankenengine_node::security::trust_complexity::TrustOutcome::Grant,
                reason: "negative control: chain depth overflow".to_string(),
                decided_at: "2026-11-23T00:00:00Z".to_string(),
            },
        )
        .is_err();
    let complexity_summary = complexity_gate.summary();

    let ok = challenge_promoted
        && gate_after.passed
        && benign_decision.verdict == FirewallVerdict::Allow
        && risky_decision.verdict == FirewallVerdict::Deny
        && signing_role_verified
        && cross_role_rebind_denied
        && wrong_role_verify_denied
        && token_chain_verified
        && token_replay_denied
        && complexity_gate_pass
        && complexity_budget_exceeded_denied;

    let payload = serde_json::json!({
        "schema_version": "franken-node/trust-governance-audit-cli/v1",
        "command": "trust.governance-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": ok,
        "challenge_flow": {
            "challenge_id": challenge_id,
            "verified": challenge_verified,
            "promoted": challenge_promoted,
            "audit_entries": challenge_ctl.audit_log().len(),
            "metrics": challenge_ctl.metrics(),
        },
        "staking_governance": {
            "stake_deposited": stake_id.is_some(),
            "gate_before_slash": gate_before_slash,
            "slash_event": slash_event,
            "gate_after": gate_after,
            "audit_entries": governance.audit_log.len(),
        },
        "intent_firewall": {
            "benign_verdict": benign_decision.verdict,
            "risky_verdict": risky_decision.verdict,
            "audit_entries": firewall.audit_log().len(),
        },
        "key_role_separation": {
            "active_keys": key_roles.active_count(),
            "signing_role_verified": signing_role_verified,
            "cross_role_rebind_denied": cross_role_rebind_denied,
            "wrong_role_verify_denied": wrong_role_verify_denied,
        },
        "audience_token": {
            "chain_depth": token_chain.depth(),
            "verified": token_chain_verified,
            "replay_denied": token_replay_denied,
            "tokens_verified": token_validator.tokens_verified(),
            "tokens_rejected": token_validator.tokens_rejected(),
        },
        "trust_complexity": {
            "gate_pass": complexity_gate_pass,
            "replay_deterministic": complexity_replay.deterministic,
            "budget_exceeded_denied": complexity_budget_exceeded_denied,
            "decisions_recorded": complexity_summary.total_decisions,
        },
    });
    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "trust governance-audit self-test: ok={} challenge_promoted={} stake_gate={} risky_firewall={}",
            ok, challenge_promoted, gate_after.passed, risky_decision.verdict
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "trust governance-audit failed closed on challenge, stake, or firewall check"
        );
    }
    Ok(())
}

pub(crate) fn handle_trust_fabric_convergence_audit(
    args: &TrustFabricConvergenceAuditArgs,
) -> Result<()> {
    use connector::claim_compiler::{
        ClaimCompiler, ClaimCompilerConfig, ClaimSource, EvidenceLink, RawClaim,
        SCHEMA_VERSION as CLAIM_SCHEMA_VERSION,
    };
    use connector::ecosystem_compliance::{ComplianceEvidenceStore, EvidenceSource};
    use connector::ecosystem_registry::{EcosystemRegistry, ExtensionMetadata, ExtensionStatus};
    use connector::ecosystem_reputation::{EcosystemReputationApi, ReputationInputs};
    use connector::trust_fabric::{TrustFabricConfig, TrustFabricFleet, TrustFabricNode};
    use frankenengine_node::security::adversarial_runner::{
        AdversarialRunner, RunnerConfig, build_default_corpus,
    };
    use frankenengine_node::security::isolation_rail_router::RailRouter;
    use frankenengine_node::security::sybil_defense::{
        SybilDefensePipeline, TrustNode, TrustSignal,
    };
    use supply_chain::revocation_integration::{
        ExtensionOperation, ExtensionOperationContext, ExtensionSafetyTier,
        RevocationDecisionStatus, RevocationIntegrationEngine, RevocationIntegrationPolicy,
    };

    let source = crate::audit_input_source(&args.evidence, "trust.fabric-convergence-audit", None)?;
    anyhow::ensure!(
        (2..=16).contains(&args.fleet_nodes),
        "--fleet-nodes must be in 2..=16"
    );

    let tf_cfg = TrustFabricConfig::default();
    let mut fleet = TrustFabricFleet::new();
    for idx in 0..args.fleet_nodes {
        let mut node = TrustFabricNode::new(&format!("node-{idx}"), tf_cfg.clone(), 1)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        if idx == 0 {
            node.add_trust_card("tc:verified-001")
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            node.apply_revocation("ext:compromised-001");
        }
        fleet.add_node(node);
    }
    for _ in 0..args.fleet_nodes {
        fleet.gossip_round();
    }
    let fleet_converged = fleet.is_converged();

    let mut compiler = ClaimCompiler::new(ClaimCompilerConfig::default());
    let compiled = compiler
        .compile_claim(&RawClaim {
            claim_id: "claim:trust-fabric-001".to_string(),
            claim_text: args.claim_text.clone(),
            source: Some(ClaimSource {
                submitter_id: "operator:local".to_string(),
                origin: "cli_audit".to_string(),
                received_at_ms: 1_700_000_000_000,
            }),
            evidence_links: vec![EvidenceLink {
                label: "lockstep_bundle".to_string(),
                uri: "artifact://verification/lockstep".to_string(),
                content_digest: "cc".repeat(32),
            }],
            schema_version: CLAIM_SCHEMA_VERSION.to_string(),
            trace_id: args.trace_id.clone(),
        })
        .map_err(|err| anyhow::anyhow!("claim compilation failed: {}", err.code()))?;
    let snapshot = compiler
        .publish_batch(&[compiled])
        .map_err(|err| anyhow::anyhow!("scoreboard publish failed: {}", err.code()))?;
    let snapshot_verified = compiler
        .verify_snapshot_digest(&snapshot)
        .map_err(|err| anyhow::anyhow!("scoreboard digest verification failed: {}", err.code()))?;

    let mut eco_reg = EcosystemRegistry::new();
    eco_reg
        .register_extension(
            ExtensionMetadata {
                extension_id: "ext:verified-telemetry".to_string(),
                publisher_id: "pub:trusted".to_string(),
                publisher_key: "ed25519:trusted-key-01".to_string(),
                name: "verified-telemetry".to_string(),
                description: "Signed telemetry connector".to_string(),
                version: "1.0.0".to_string(),
                status: ExtensionStatus::Active,
                created_at: "2026-11-17T00:00:00Z".to_string(),
                updated_at: "2026-11-17T00:00:00Z".to_string(),
                signature: "dd".repeat(64),
                tags: vec!["telemetry".to_string()],
            },
            "2026-11-17T00:00:00Z",
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    eco_reg
        .verify_audit_integrity()
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut rep_api = EcosystemReputationApi::new();
    rep_api
        .register_publisher(
            "pub:trusted",
            "ed25519:trusted-key-01",
            "2026-11-17T00:00:00Z",
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let reputation_score = rep_api
        .compute_reputation(
            "pub:trusted",
            ReputationInputs {
                compatibility_pass_rate: 0.98,
                migration_success_rate: 0.96,
                trust_artifact_validity: 1.0,
                verifier_audit_frequency: 0.90,
            },
            "2026-11-17T00:01:00Z",
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut compliance_store = ComplianceEvidenceStore::new();
    let evidence_hash = compliance_store
        .store_evidence(
            "pub:trusted",
            EvidenceSource::TrustFabric,
            "Trust Fabric Audit Evidence",
            "{\"converged\":true}",
            None,
            &["trust-fabric".to_string()],
            "2026-11-17T00:01:00Z",
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let tamper_free = compliance_store
        .verify_tamper_evidence(&evidence_hash, "2026-11-17T00:02:00Z", &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut rev_engine =
        RevocationIntegrationEngine::new(RevocationIntegrationPolicy::default_policy());
    rev_engine
        .init_zone("zone-default")
        .map_err(|err| anyhow::anyhow!("{}", err.code()))?;
    let rev_decision = rev_engine.evaluate_operation(&ExtensionOperationContext {
        extension_id: "ext:verified-telemetry".to_string(),
        operation: ExtensionOperation::Install,
        safety_tier: ExtensionSafetyTier::for_operation(ExtensionOperation::Install),
        zone_id: "zone-default".to_string(),
        revocation_data_age_secs: args.revocation_age_secs,
        now_epoch: 1_700_000_000,
        trace_id: args.trace_id.clone(),
        dependent_extensions: Vec::new(),
        active_sessions: Vec::new(),
    });
    let revocation_allowed = matches!(rev_decision.status, RevocationDecisionStatus::Passed);

    let adv_runner = AdversarialRunner::new(RunnerConfig::default_config(), build_default_corpus());
    let (corpus_valid, _) = adv_runner.validate_corpus();
    let (mutations_valid, _) = adv_runner.validate_mutations();

    let mut rail_router = RailRouter::with_default_policy();
    let workload_class = rail_router
        .classify_workload("workload:extension-pilot", args.workload_risk_score)
        .map_err(|err| anyhow::anyhow!("{err:?}"))?;

    let mut sybil_pipeline = SybilDefensePipeline::new();
    let mut trust_signals = Vec::new();
    for idx in 0..5_u64 {
        let node_id = format!("honest-node-{idx}");
        sybil_pipeline.register_node(TrustNode::established(
            node_id.clone(),
            0.95,
            500,
            1_690_000_000_000,
        ));
        trust_signals.push(TrustSignal {
            signal_id: format!("sig-honest-{idx}"),
            source_node_id: node_id,
            target_id: "ext:verified-telemetry".to_string(),
            value: 0.92,
            timestamp_ms: 1_700_000_000_000 + idx * 10,
        });
    }
    for idx in 0..6_u64 {
        let sybil_id = format!("sybil-burst-{idx}");
        sybil_pipeline.register_node(TrustNode::new(sybil_id.clone(), 1_700_000_000_000));
        trust_signals.push(TrustSignal {
            signal_id: format!("sig-sybil-{idx}"),
            source_node_id: sybil_id,
            target_id: "ext:verified-telemetry".to_string(),
            value: 0.01,
            timestamp_ms: 1_700_000_000_000 + idx,
        });
    }
    let sybil_agg = sybil_pipeline
        .process_signals(&trust_signals, 1_700_000_000_100)
        .map_err(|err| anyhow::anyhow!("sybil defense aggregation failed: {err}"))?;
    let sybil_defense_ok = sybil_agg.value.is_finite() && sybil_agg.value > 0.0;

    let ok = fleet_converged
        && snapshot_verified
        && tamper_free
        && revocation_allowed
        && corpus_valid
        && mutations_valid
        && sybil_defense_ok;

    let payload = serde_json::json!({
        "schema_version": "franken-node/trust-fabric-convergence-audit-cli/v1",
        "command": "trust.fabric-convergence-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": ok,
        "trust_fabric": {
            "fleet_nodes": fleet.node_count(),
            "converged": fleet_converged,
        },
        "claim_scoreboard": {
            "entry_count": snapshot.entries.len(),
            "snapshot_digest": snapshot.snapshot_digest,
            "digest_verified": snapshot_verified,
        },
        "ecosystem": {
            "registered_extensions": eco_reg.extension_count(),
            "audit_trail_len": eco_reg.audit_trail_len(),
            "publisher_reputation_score": reputation_score,
            "compliance_evidence_hash": evidence_hash,
            "tamper_free": tamper_free,
        },
        "revocation_freshness": {
            "age_secs": args.revocation_age_secs,
            "allowed": revocation_allowed,
            "status": format!("{:?}", rev_decision.status),
        },
        "adversarial_corpus": {
            "corpus_valid": corpus_valid,
            "mutations_valid": mutations_valid,
        },
        "isolation_rail": {
            "workload_id": workload_class.workload_id,
            "assigned_rail": format!("{:?}", workload_class.rail),
        },
        "sybil_defense": {
            "registered_nodes": sybil_pipeline.nodes().len(),
            "robust_aggregate": sybil_agg.value,
            "pipeline_events": sybil_pipeline.pipeline_events().len(),
            "ok": sybil_defense_ok,
        },
    });

    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "trust fabric-convergence-audit self-test: ok={} converged={} reputation={:.3} revocation_allowed={} rail={:?}",
            ok, fleet_converged, reputation_score, revocation_allowed, workload_class.rail
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "trust fabric-convergence-audit failed closed (converged={fleet_converged}, revocation_allowed={revocation_allowed})"
        );
    }
    Ok(())
}

pub(crate) fn handle_trust_provenance_and_cohort_audit(
    args: &cli::TrustProvenanceAndCohortAuditArgs,
) -> Result<()> {
    use frankenengine_node::connector::vef_claim_integration::{
        ClaimRequirement, VefClaimConfig, VefClaimIntegration, VefMetrics,
    };
    use frankenengine_node::security::bpet::cohort_baselines::CohortBaselineModel;
    use frankenengine_node::security::bpet::economic_integration::{
        PhenotypeObservation, PhenotypeTrajectory,
    };
    use frankenengine_node::security::degraded_mode_audit::{
        DegradedModeAuditLog, DegradedModeEvent,
    };
    use frankenengine_node::supply_chain::provenance_gate::{
        ArtifactProvenance, AttestationType, BuildAssurance, ProvenancePolicy, evaluate_gate,
    };

    let source =
        crate::audit_input_source(&args.evidence, "trust.provenance-and-cohort-audit", None)?;
    // 1. Supply-chain SLSA/Sigstore provenance gate
    let prov_policy = ProvenancePolicy {
        required_attestations: vec![AttestationType::Slsa, AttestationType::Sigstore],
        min_build_assurance: BuildAssurance::Verified,
        trusted_builders: vec![args.builder_id.clone()],
    };
    let compliant_decision = evaluate_gate(
        &prov_policy,
        &ArtifactProvenance {
            artifact_id: args.artifact_id.clone(),
            connector_id: "conn:registry-admission".to_string(),
            attestations: vec![AttestationType::Slsa, AttestationType::Sigstore],
            build_assurance: BuildAssurance::Hardened,
            builder_id: args.builder_id.clone(),
        },
        &args.trace_id,
        "2026-11-17T00:00:00Z",
    );
    let untrusted_decision = evaluate_gate(
        &prov_policy,
        &ArtifactProvenance {
            artifact_id: args.artifact_id.clone(),
            connector_id: "conn:registry-admission".to_string(),
            attestations: vec![AttestationType::Slsa],
            build_assurance: BuildAssurance::Basic,
            builder_id: "builder:untrusted-laptop".to_string(),
        },
        &args.trace_id,
        "2026-11-17T00:00:00Z",
    );

    // 2. Cohort-aware BPET baseline modeling + deviation scoring
    let cohort_model = CohortBaselineModel::build(
        8,
        [(
            "npm-runtime-adapters",
            vec![
                PhenotypeTrajectory {
                    package_name: "@acme/base-a".to_string(),
                    observations: vec![PhenotypeObservation {
                        timestamp: "2026-11-01T00:00:00Z".to_string(),
                        maintainer_activity_score: 0.90,
                        commit_velocity: 4.0,
                        issue_response_time_hours: 6.0,
                        dependency_churn_rate: 0.05,
                        security_patch_latency_hours: 4.0,
                        contributor_diversity_index: 0.80,
                    }],
                },
                PhenotypeTrajectory {
                    package_name: "@acme/base-b".to_string(),
                    observations: vec![PhenotypeObservation {
                        timestamp: "2026-11-02T00:00:00Z".to_string(),
                        maintainer_activity_score: 0.86,
                        commit_velocity: 3.5,
                        issue_response_time_hours: 8.0,
                        dependency_churn_rate: 0.07,
                        security_patch_latency_hours: 5.0,
                        contributor_diversity_index: 0.76,
                    }],
                },
            ],
        )],
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let candidate_deviation = cohort_model
        .compare_trajectory(
            "npm-runtime-adapters",
            &PhenotypeTrajectory {
                package_name: args.artifact_id.clone(),
                observations: vec![PhenotypeObservation {
                    timestamp: "2026-11-17T00:00:00Z".to_string(),
                    maintainer_activity_score: 0.25,
                    commit_velocity: 18.0,
                    issue_response_time_hours: 72.0,
                    dependency_churn_rate: 0.65,
                    security_patch_latency_hours: 96.0,
                    contributor_diversity_index: 0.15,
                }],
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    // 3. VEF claim coverage & proof-validity gate
    let mut vef_claims = VefClaimIntegration::new(VefClaimConfig {
        min_coverage_pct: args.min_coverage,
        min_validity_rate: 0.95,
        max_proof_age_secs: 3_600,
        scoreboard_publish_interval: 60,
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let claim_pass = vef_claims.evaluate_claim(
        &ClaimRequirement {
            claim_id: "CLAIM-PROVENANCE-001".to_string(),
            claim_text: "Admitted runtime artifacts carry verified SLSA + VEF coverage".to_string(),
            min_coverage: args.min_coverage,
            min_validity: 0.95,
            required_action_classes: vec!["fs.read".to_string(), "net.connect".to_string()],
        },
        &VefMetrics {
            coverage_pct: 0.92,
            validity_rate: 0.99,
            proof_count: 24,
            gap_count: 0,
            avg_proof_age_secs: 45,
            degraded_time_frac: 0.0,
            covered_classes: vec![
                "fs.read".to_string(),
                "net.connect".to_string(),
                "child_process.spawn".to_string(),
            ],
            gap_classes: Vec::new(),
        },
    );
    let claim_gap_blocked = vef_claims.evaluate_claim(
        &ClaimRequirement {
            claim_id: "CLAIM-PROVENANCE-GAP".to_string(),
            claim_text: "Missing action class must block".to_string(),
            min_coverage: args.min_coverage,
            min_validity: 0.95,
            required_action_classes: vec!["ffi.dlopen".to_string()],
        },
        &VefMetrics {
            coverage_pct: 0.92,
            validity_rate: 0.99,
            proof_count: 24,
            gap_count: 1,
            avg_proof_age_secs: 45,
            degraded_time_frac: 0.0,
            covered_classes: vec!["fs.read".to_string()],
            gap_classes: vec!["ffi.dlopen".to_string()],
        },
    );

    // 4. Degraded-mode stale-revocation override audit log
    let mut dm_log = DegradedModeAuditLog::new();
    dm_log
        .emit(DegradedModeEvent {
            event_type: "degraded_mode_override".to_string(),
            action_id: "act-revocation-override-1".to_string(),
            actor: "operator:break-glass".to_string(),
            tier: "Risky".to_string(),
            revocation_age_secs: 4_200,
            max_age_secs: 3_600,
            override_reason: "offline airgapped maintenance window".to_string(),
            trace_id: args.trace_id.clone(),
            timestamp: "2026-11-17T00:00:00Z".to_string(),
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let malformed_dm_rejected = dm_log
        .emit(DegradedModeEvent {
            event_type: "wrong_type".to_string(),
            action_id: "act-bad".to_string(),
            actor: "operator:break-glass".to_string(),
            tier: "Risky".to_string(),
            revocation_age_secs: 4_200,
            max_age_secs: 3_600,
            override_reason: "".to_string(),
            trace_id: args.trace_id.clone(),
            timestamp: "2026-11-17T00:00:00Z".to_string(),
        })
        .is_err();

    let ok = compliant_decision.passed
        && !untrusted_decision.passed
        && candidate_deviation.mean_absolute_delta > 0.0
        && claim_pass.passed
        && !claim_gap_blocked.passed
        && malformed_dm_rejected;

    let payload = serde_json::json!({
        "schema_version": "franken-node/trust-provenance-and-cohort-audit-cli/v1",
        "command": "trust.provenance-and-cohort-audit",
        "source": source,
        "evidence_class": "synthetic_self_test",
        "input_source": "builtin_self_test_fixture",
        "live_state_backed": false,
        "ok": ok,
        "provenance_gate": {
            "artifact_id": compliant_decision.artifact_id,
            "compliant_passed": compliant_decision.passed,
            "untrusted_rejected": !untrusted_decision.passed,
        },
        "bpet_cohort_baseline": {
            "cohort_id": candidate_deviation.cohort_id,
            "mean_absolute_delta": candidate_deviation.mean_absolute_delta,
            "event_code": candidate_deviation.event_code,
        },
        "vef_claim_gate": {
            "compliant_claim_passed": claim_pass.passed,
            "gap_claim_blocked": !claim_gap_blocked.passed,
            "detected_gaps": claim_gap_blocked.gaps,
        },
        "degraded_mode_audit": {
            "valid_override_recorded": true,
            "malformed_override_rejected": malformed_dm_rejected,
        },
    });

    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "trust provenance-and-cohort-audit self-test: ok={} compliant_passed={} cohort_delta={:.4} vef_passed={}",
            ok,
            compliant_decision.passed,
            candidate_deviation.mean_absolute_delta,
            claim_pass.passed
        );
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!("trust provenance-and-cohort-audit failed closed");
    }
    Ok(())
}

pub(crate) fn load_operator_receipt_signing_key_for_trust_cli(
    explicit: Option<&Path>,
    command_label: &str,
) -> Result<ed25519_dalek::SigningKey> {
    if let Some(path) = explicit {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("signing key {} is unavailable", path.display()))?;
        anyhow::ensure!(
            !meta.is_dir(),
            "signing key {} must be a file, not a directory",
            path.display()
        );
        let raw = bounded_read(path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading signing key {}", path.display()))?;
        return parse_signing_key_from_blob(&raw).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid Ed25519 signing key material in {} (PEM and malformed blobs are refused)",
                path.display()
            )
        });
    }
    for candidate in [
        Path::new(".franken-node/keys/receipt-signing.key"),
        Path::new(".franken-node/keys/decision-receipt-signing.key"),
    ] {
        if let Ok(meta) = std::fs::symlink_metadata(candidate)
            && meta.is_file()
        {
            let raw = bounded_read(candidate, MAX_SIGNING_KEY_BYTES).with_context(|| {
                format!(
                    "failed reading workspace signing key {}",
                    candidate.display()
                )
            })?;
            return parse_signing_key_from_blob(&raw).ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid Ed25519 workspace signing key in {}",
                    candidate.display()
                )
            });
        }
    }
    anyhow::bail!(
        "{command_label} requires an Ed25519 signing key via --signing-key <PATH> or an initialized workspace key (.franken-node/keys/receipt-signing.key)"
    )
}

pub(crate) fn handle_trust_sign_declassification(
    args: &cli::TrustSignDeclassificationArgs,
) -> Result<()> {
    use frankenengine_node::config::IfcDeclassifyRuleConfig;
    use std::collections::BTreeSet;

    anyhow::ensure!(
        !args.sink.trim().is_empty(),
        "--sink <HOST:PORT> is required"
    );
    anyhow::ensure!(
        !args.labels.is_empty(),
        "at least one --label (`secret_file` or `secret_environment`) is required"
    );
    anyhow::ensure!(!args.actor.trim().is_empty(), "--actor <ACTOR> is required");
    anyhow::ensure!(
        !args.purpose.trim().is_empty(),
        "--purpose <PURPOSE> is required"
    );
    anyhow::ensure!(args.ttl_secs > 0, "--ttl-secs must be > 0");

    let signing_key = load_operator_receipt_signing_key_for_trust_cli(
        args.signing_key.as_deref(),
        "trust sign-declassification",
    )?;
    let issued_at_ms = match args.issued_at_ms {
        Some(ms) => ms,
        None => {
            let ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("system clock before UNIX_EPOCH")?
                .as_millis();
            u64::try_from(ms).context("system clock overflowed u64 ms")?
        }
    };
    let ttl_ms = args
        .ttl_secs
        .checked_mul(1_000)
        .ok_or_else(|| anyhow::anyhow!("--ttl-secs overflowed milliseconds"))?;
    let expires_at_ms = issued_at_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| anyhow::anyhow!("expires_at_ms overflowed u64"))?;
    let labels: BTreeSet<String> = args
        .labels
        .iter()
        .map(|label| label.trim().to_string())
        .collect();
    let rule = IfcDeclassifyRuleConfig::sign(
        &args.sink,
        labels,
        &args.actor,
        &args.purpose,
        issued_at_ms,
        expires_at_ms,
        &signing_key,
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    #[derive(serde::Serialize)]
    struct SnippetWrapper<'a> {
        security: SnippetSecurity<'a>,
    }
    #[derive(serde::Serialize)]
    struct SnippetSecurity<'a> {
        ifc: SnippetIfc<'a>,
    }
    #[derive(serde::Serialize)]
    struct SnippetIfc<'a> {
        declassify: Vec<&'a IfcDeclassifyRuleConfig>,
    }

    let toml_snippet = toml::to_string_pretty(&SnippetWrapper {
        security: SnippetSecurity {
            ifc: SnippetIfc {
                declassify: vec![&rule],
            },
        },
    })
    .context("failed encoding [[security.ifc.declassify]] TOML snippet")?;

    if args.json {
        let out = serde_json::json!({
            "schema_version": "franken-node/trust-sign-declassification-cli/v1",
            "command": "trust.sign-declassification",
            "ok": true,
            "rule": rule,
            "toml_snippet": toml_snippet,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print!("{toml_snippet}");
    }
    Ok(())
}

pub(crate) fn handle_trust_calibrate_conformal(
    args: &cli::TrustCalibrateConformalArgs,
) -> Result<()> {
    use frankenengine_node::security::conformal::{
        BehavioralCalibrationScope, ConformalCandidateAdvisory, ConformalScoreSample,
        MAX_BEHAVIORAL_CALIBRATION_BYTES, ScopedBehavioralCalibration,
        builtin_benign_migration_calibration_corpus, calibrate_advisories_with_fallback,
    };

    if args.behavioral_scope.is_some() {
        anyhow::ensure!(
            args.samples.is_some() && args.signing_key.is_some(),
            "--behavioral-scope requires --samples and an explicit --signing-key"
        );
        anyhow::ensure!(
            !args.builtin_benign_corpus
                && !args.include_bpet_benchmark
                && args.evaluate.is_none()
                && args.aci_learning_rate_bp.is_none(),
            "scoped live calibration cannot use built-in corpora, benchmark scores, candidate evaluation, or ACI"
        );
    }
    let mut samples: Vec<ConformalScoreSample> = Vec::new();
    if args.builtin_benign_corpus {
        samples.extend(builtin_benign_migration_calibration_corpus());
    }
    if let Some(path) = args.samples.as_deref() {
        let max_bytes = if args.behavioral_scope.is_some() {
            MAX_BEHAVIORAL_CALIBRATION_BYTES as u64
        } else {
            MAX_EVIDENCE_INPUT_BYTES
        };
        let raw = bounded_read_to_string(path, max_bytes)
            .with_context(|| format!("failed reading conformal samples {}", path.display()))?;
        let loaded: Vec<ConformalScoreSample> = serde_json::from_str(&raw)
            .with_context(|| format!("invalid ConformalScoreSample JSON in {}", path.display()))?;
        samples.extend(loaded);
    }
    anyhow::ensure!(
        !samples.is_empty(),
        "supply --samples <PATH> and/or --builtin-benign-corpus"
    );

    let candidates: Vec<ConformalCandidateAdvisory> = match args.evaluate.as_deref() {
        Some(path) => {
            let raw =
                bounded_read_to_string(path, MAX_EVIDENCE_INPUT_BYTES).with_context(|| {
                    format!("failed reading candidate advisories {}", path.display())
                })?;
            serde_json::from_str(&raw).with_context(|| {
                format!(
                    "invalid ConformalCandidateAdvisory JSON in {}",
                    path.display()
                )
            })?
        }
        None => Vec::new(),
    };

    let generated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut receipt = calibrate_advisories_with_fallback(
        &samples,
        args.alpha_bp,
        args.min_samples,
        &generated_at,
        &candidates,
        args.aci_learning_rate_bp,
        &[],
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    let signing_key = if args.signing_key.is_some()
        || Path::new(".franken-node/keys/receipt-signing.key").is_file()
        || Path::new(".franken-node/keys/decision-receipt-signing.key").is_file()
    {
        Some(load_operator_receipt_signing_key_for_trust_cli(
            args.signing_key.as_deref(),
            "trust calibrate-conformal",
        )?)
    } else {
        None
    };
    let scoped_model = if let Some(scope_path) = args.behavioral_scope.as_deref() {
        let raw = bounded_read_to_string(scope_path, 4096)
            .with_context(|| format!("failed reading behavioral scope {}", scope_path.display()))?;
        let scope: BehavioralCalibrationScope =
            serde_json::from_str(&raw).context("invalid BehavioralCalibrationScope JSON")?;
        let key = signing_key
            .as_ref()
            .context("scoped calibration requires a signing key")?;
        let binary_sha256 = current_binary_sha256()
            .context("could not hash running scorer binary for calibration issuance")?;
        let model = ScopedBehavioralCalibration::issue(
            scope,
            binary_sha256.clone(),
            &samples,
            args.alpha_bp,
            args.min_samples,
            &generated_at,
            key,
        )?;
        model.verify(&key.verifying_key(), &binary_sha256, now_unix_secs())?;
        Some(model)
    } else {
        None
    };
    if scoped_model.is_none()
        && let Some(signing_key) = &signing_key
    {
        receipt
            .sign_with_ed25519(signing_key)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        receipt
            .verify_ed25519_signature(&signing_key.verifying_key())
            .map_err(|err| anyhow::anyhow!("{err}"))?;
    }

    let rendered = if let Some(model) = &scoped_model {
        serde_json::to_string_pretty(model)?
    } else if args.include_bpet_benchmark {
        use frankenengine_node::security::bpet::calibration_benchmark::{
            generate_corpus_exchangeability_transfer_report, generate_signed_calibration_artifact,
            verify_signed_calibration_artifact,
        };
        let bpet_artifact = generate_signed_calibration_artifact()
            .map_err(|err| anyhow::anyhow!("BPET calibration benchmark failed: {err}"))?;
        let bpet_verified = verify_signed_calibration_artifact(&bpet_artifact)
            .map_err(|err| anyhow::anyhow!("BPET calibration verification error: {err}"))?;
        anyhow::ensure!(
            bpet_verified,
            "BPET calibration benchmark signature verification failed"
        );
        let transfer_report = generate_corpus_exchangeability_transfer_report()
            .map_err(|err| anyhow::anyhow!("BPET exchangeability transfer report failed: {err}"))?;
        let mut bpet_econ =
            frankenengine_node::security::bpet::economic_integration::BpetEconomicEngine::new(
                frankenengine_node::security::bpet::economic_integration::default_motif_library(),
            );
        let primary_signal = bpet_artifact.signals.first();
        let empirical_coverage_bp =
            primary_signal.map_or(9_000, |signal| signal.metrics.coverage_at_target_alpha_bp);
        let brier_score_bp = primary_signal.map_or(1_000, |signal| signal.metrics.brier_score_bp);
        let activity_score = (f64::from(empirical_coverage_bp) / 10_000.0).clamp(0.05, 1.0);
        let bpet_trajectory =
            frankenengine_node::security::bpet::economic_integration::PhenotypeTrajectory {
                package_name: "bpet-calibration-corpus".to_string(),
                observations: vec![
                    frankenengine_node::security::bpet::economic_integration::PhenotypeObservation {
                        timestamp: bpet_artifact.generated_at.clone(),
                        maintainer_activity_score: activity_score,
                        commit_velocity: 10.0,
                        issue_response_time_hours: 12.0,
                        dependency_churn_rate: (f64::from(brier_score_bp) / 10_000.0)
                            .clamp(0.01, 0.95),
                        security_patch_latency_hours: 24.0,
                        contributor_diversity_index: 0.75,
                    },
                ],
            };
        let bpet_guidance = bpet_econ
            .generate_guidance(&bpet_trajectory, 50_000.0, 0.85, "trace-bpet-calibrate")
            .map_err(|err| anyhow::anyhow!("BPET economic guidance failed: {err}"))?;
        let calibration_risk_set = frankenengine_node::security::conformal::ConformalRiskSet {
            event_code: "CONFORMAL_RISK_SET_EMITTED".to_string(),
            sample_id: format!(
                "bpet-cal-{}",
                &bpet_artifact.corpus_hash[..bpet_artifact.corpus_hash.len().min(12)]
            ),
            risk_class: "bpet_calibration".to_string(),
            score_bp: brier_score_bp,
            quantile_bp: receipt.target_alpha_bp,
            included_labels: vec![
                frankenengine_node::security::conformal::LABEL_BENIGN.to_string(),
            ],
        };
        let bpet_trust_surface = frankenengine_node::security::bpet::trust_surface_integration::assess_guidance_for_calibrated_trust_surface(
            &bpet_guidance,
            8_500,
            None,
            &calibration_risk_set,
            empirical_coverage_bp,
        )
        .map_err(|err| anyhow::anyhow!("BPET trust-surface assessment failed: {err}"))?;
        let mut combined = serde_json::to_value(&receipt)?;
        if let Some(obj) = combined.as_object_mut() {
            obj.insert(
                "bpet_calibration_benchmark".to_string(),
                serde_json::to_value(&bpet_artifact)?,
            );
            obj.insert(
                "bpet_exchangeability_transfer".to_string(),
                serde_json::to_value(&transfer_report)?,
            );
            obj.insert(
                "bpet_trust_surface_assessment".to_string(),
                serde_json::to_value(&bpet_trust_surface)?,
            );
        }
        serde_json::to_string_pretty(&combined)?
    } else {
        serde_json::to_string_pretty(&receipt)?
    };
    if let Some(out_path) = args.out.as_deref() {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed creating parent directory {}", parent.display())
            })?;
        }
        std::fs::write(out_path, format!("{rendered}\n"))
            .with_context(|| format!("failed writing {}", out_path.display()))?;
    }
    if args.json {
        println!("{rendered}");
    } else {
        println!(
            "trust calibrate-conformal: samples={} classes={} alpha_bp={} min_samples={} signed={}",
            receipt.artifact.sample_count,
            receipt.artifact.risk_class_count,
            receipt.target_alpha_bp,
            receipt.min_samples_required,
            scoped_model.is_some() || receipt.signature.is_some()
        );
        if let Some(model) = &scoped_model {
            println!(
                "  scoped benign calibration: workload={} scorer_binary={} cutoff={} expires={}",
                model.scope.workload_id,
                model.scorer_binary_sha256,
                model.scope.calibration_cutoff_epoch_secs,
                model.scope.expires_at_epoch_secs,
            );
            println!(
                "  Original benign labels and scores are operator attested; coverage remains conditional on exchangeability."
            );
        }
    }
    Ok(())
}
