//! CLI handlers for `franken-node trust zk-attest` / `verify zk-attestation`
//! and `franken-node trust vef-prove` / `verify vef-proof`.

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::Path;

use crate::cli::{
    TrustVefProveArgs, TrustZkAttestArgs, VerifyVefProofArgs, VerifyZkAttestationArgs,
};
use crate::security::zk_attestation;
use crate::{
    MAX_EVIDENCE_INPUT_BYTES, MAX_GENERAL_FILE_BYTES, MAX_POLICY_FILE_BYTES, MAX_SIGNING_KEY_BYTES,
    bounded_read, bounded_read_to_string, connector, fail_closed_after_json, now_unix_secs,
    parse_signing_key_from_blob, parse_verifying_key_from_blob, vef, write_bytes_atomically,
};

pub(crate) const ZK_ATTESTATION_BUNDLE_SCHEMA_VERSION: &str =
    "franken-node/zk-attestation-bundle/v1";
pub(crate) const TRUST_ZK_ATTEST_CLI_SCHEMA_VERSION: &str = "franken-node/trust-zk-attest-cli/v1";
pub(crate) const VERIFY_ZK_ATTESTATION_CLI_SCHEMA_VERSION: &str =
    "franken-node/verify-zk-attestation-cli/v1";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ZkAttestationBundle {
    pub(crate) schema_version: String,
    pub(crate) policy: zk_attestation::ZkPolicy,
    pub(crate) verifier_params: zk_attestation::ZkVerifierParams,
    pub(crate) attestation: zk_attestation::ZkAttestation,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct TrustZkAttestCliReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output_path: Option<String>,
    pub(crate) params_sha256: String,
    pub(crate) bundle: ZkAttestationBundle,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct VerifyZkAttestationCliReport {
    pub(crate) schema_version: &'static str,
    pub(crate) command: &'static str,
    pub(crate) verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) verified_params_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    pub(crate) attestation_id: String,
    pub(crate) policy_id: String,
    pub(crate) payload_schema_version: String,
    pub(crate) metadata_commitment: String,
    pub(crate) evaluated_at_ms: u64,
    pub(crate) result: zk_attestation::ZkVerificationResult,
}

pub(crate) fn now_unix_millis() -> u64 {
    let ts = Utc::now().timestamp_millis();
    u64::try_from(ts).unwrap_or(0)
}

pub(crate) fn handle_trust_zk_attest(args: &TrustZkAttestArgs) -> Result<()> {
    let policy_id = args.policy_id.trim();
    anyhow::ensure!(
        !policy_id.is_empty(),
        "`trust zk-attest` requires --policy-id"
    );
    let issuer = args.issuer.trim();
    anyhow::ensure!(!issuer.is_empty(), "`trust zk-attest` requires --issuer");
    let verifier_key_id = args.verifier_key_id.trim();
    anyhow::ensure!(
        !verifier_key_id.is_empty(),
        "`trust zk-attest` requires non-empty --verifier-key-id"
    );
    anyhow::ensure!(
        args.validity_ms > 0,
        "`trust zk-attest` requires --validity-ms > 0"
    );
    let private_value = args
        .private_value
        .ok_or_else(|| anyhow::anyhow!("`trust zk-attest` requires --private-value"))?;

    let (relation, predicate_description) = match (args.threshold, args.allowlist.as_deref()) {
        (Some(_), Some(_)) => {
            anyhow::bail!("`trust zk-attest` accepts either --threshold or --allowlist, not both");
        }
        (None, None) => {
            anyhow::bail!("`trust zk-attest` requires either --threshold or --allowlist");
        }
        (Some(threshold), None) => {
            let rel = zk_attestation::ZkComplianceRelation::threshold_at_least(
                threshold,
                args.range_bits,
            )
            .map_err(|err| anyhow::anyhow!(err))?;
            let desc = format!(
                "threshold_at_least(threshold={threshold}, range_bits={})",
                args.range_bits
            );
            (rel, desc)
        }
        (None, Some(raw_allowlist)) => {
            let mut values = Vec::new();
            for token in raw_allowlist.split(',') {
                let trimmed = token.trim();
                anyhow::ensure!(
                    !trimmed.is_empty(),
                    "`trust zk-attest` --allowlist contains an empty element"
                );
                let parsed: u64 = trimmed.parse().map_err(|_| {
                    anyhow::anyhow!("`trust zk-attest` --allowlist elements must be u64 integers")
                })?;
                values.push(parsed);
            }
            let rel = zk_attestation::ZkComplianceRelation::allowlist(values)
                .map_err(|err| anyhow::anyhow!(err))?;
            (
                rel,
                "allowlist_membership(merkle_authenticated)".to_string(),
            )
        }
    };

    let now_ms = args.now_ms.unwrap_or_else(now_unix_millis);
    let challenge_nonce = args
        .challenge_nonce
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_string);

    let policy = zk_attestation::ZkPolicy {
        policy_id: policy_id.to_string(),
        predicate_description,
        issuer: issuer.to_string(),
        validity_ms: args.validity_ms,
        schema_version: zk_attestation::CRYPTO_SCHEMA_VERSION.to_string(),
        active: true,
        registered_at_ms: now_ms,
    };
    let verifier_params = zk_attestation::ZkVerifierParams::for_policy(
        &policy,
        verifier_key_id.to_string(),
        args.epoch,
        challenge_nonce,
        relation,
    )
    .map_err(|err| anyhow::anyhow!(err))?;

    let witness = zk_attestation::ZkPrivateWitness::random(private_value);
    let mut ledger = zk_attestation::AttestationLedger::new();
    let attestation_id = format!("zka-{}", uuid::Uuid::now_v7());
    let trace_id = format!("trace-zk-attest-{}", uuid::Uuid::now_v7());
    let attestation = ledger
        .prove_compliance(
            attestation_id,
            &policy,
            &verifier_params,
            &witness,
            now_ms,
            trace_id,
        )
        .map_err(|err| anyhow::anyhow!(err))?;
    drop(witness);

    let params_sha256 = verifier_params.params_sha256();
    let bundle = ZkAttestationBundle {
        schema_version: ZK_ATTESTATION_BUNDLE_SCHEMA_VERSION.to_string(),
        policy,
        verifier_params,
        attestation,
    };

    let output_path = if let Some(out) = &args.output {
        anyhow::ensure!(
            !out.as_os_str().is_empty(),
            "`trust zk-attest` --output path must not be empty"
        );
        let serialized = serde_json::to_vec_pretty(&bundle)?;
        write_bytes_atomically(out, &serialized)?;
        Some(out.display().to_string())
    } else {
        None
    };

    let report = TrustZkAttestCliReport {
        schema_version: TRUST_ZK_ATTEST_CLI_SCHEMA_VERSION,
        command: "trust.zk-attest",
        output_path,
        params_sha256,
        bundle,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "zk compliance attestation issued: id={} policy={} schema={} commitment={} params_sha256={} expires_at_ms={}{}",
            report.bundle.attestation.attestation_id,
            report.bundle.policy.policy_id,
            report.bundle.attestation.payload.schema_version,
            report.bundle.attestation.payload.metadata_commitment,
            report.params_sha256,
            report.bundle.attestation.expires_at_ms,
            report
                .output_path
                .as_deref()
                .map_or_else(String::new, |p| format!(" output={p}"))
        );
    }

    Ok(())
}

pub(crate) fn handle_verify_zk_attestation(args: &VerifyZkAttestationArgs) -> Result<()> {
    if args.bundle_path.as_os_str().is_empty() {
        anyhow::bail!("`verify zk-attestation` requires a bundle path");
    }
    anyhow::ensure!(
        args.trusted_params_sha256.len() == 64
            && args
                .trusted_params_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "`verify zk-attestation` requires --trusted-params-sha256 as 64 lowercase hexadecimal characters from an independently trusted policy authority"
    );
    let bundle_path = &args.bundle_path;
    let raw = bounded_read_to_string(bundle_path, MAX_GENERAL_FILE_BYTES).with_context(|| {
        format!(
            "failed reading ZK attestation bundle: {}",
            bundle_path.display()
        )
    })?;
    let parsed_value: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid ZK attestation JSON in {}", bundle_path.display()))?;

    let now_ms = args.now_ms.unwrap_or_else(now_unix_millis);
    let trace_id = format!("trace-verify-zk-{}", uuid::Uuid::now_v7());

    let (attestation_id, policy_id, payload_schema_version, metadata_commitment, result) =
        if parsed_value.get("attestation").is_some()
            && parsed_value.get("policy").is_some()
            && parsed_value.get("verifier_params").is_some()
        {
            let bundle: ZkAttestationBundle =
                serde_json::from_value(parsed_value).with_context(|| {
                    format!("malformed ZkAttestationBundle in {}", bundle_path.display())
                })?;
            let aid = bundle.attestation.attestation_id.clone();
            let pid = bundle.attestation.policy_id.clone();
            let pschema = bundle.attestation.payload.schema_version.clone();
            let commit = bundle.attestation.payload.metadata_commitment.clone();
            let res = if bundle.schema_version != ZK_ATTESTATION_BUNDLE_SCHEMA_VERSION {
                zk_attestation::ZkVerificationResult::Rejected {
                    attestation_id: aid.clone(),
                    policy_id: pid.clone(),
                    trace_id,
                    reason: format!(
                        "Unsupported ZK attestation bundle schema: {}",
                        bundle.schema_version
                    ),
                    error_code: zk_attestation::error_codes::ERR_ZKA_INVALID_PROOF.to_string(),
                }
            } else if pschema == zk_attestation::SCHEMA_VERSION {
                zk_attestation::ZkVerificationResult::Rejected {
                    attestation_id: aid.clone(),
                    policy_id: pid.clone(),
                    trace_id,
                    reason: "Legacy zka-v1.0 registration carries no cryptographic proof"
                        .to_string(),
                    error_code: zk_attestation::error_codes::ERR_ZKA_VERIFIER_UNAVAILABLE
                        .to_string(),
                }
            } else {
                zk_attestation::verify_compliance_proof_with_trusted_params_sha256(
                    &bundle.attestation,
                    &bundle.policy,
                    &bundle.verifier_params,
                    &args.trusted_params_sha256,
                    now_ms,
                    trace_id,
                )
            };
            (aid, pid, pschema, commit, res)
        } else {
            let legacy: zk_attestation::ZkAttestation = serde_json::from_value(parsed_value)
                .with_context(|| {
                    format!(
                        "expected ZkAttestationBundle or ZkAttestation JSON in {}",
                        bundle_path.display()
                    )
                })?;
            let aid = legacy.attestation_id.clone();
            let pid = legacy.policy_id.clone();
            let pschema = legacy.payload.schema_version.clone();
            let commit = legacy.payload.metadata_commitment.clone();
            let res = zk_attestation::ZkVerificationResult::Rejected {
                attestation_id: aid.clone(),
                policy_id: pid.clone(),
                trace_id,
                reason:
                    "Unparameterized or legacy zka-v1.0 attestation carries no authenticated cryptographic verifier parameters"
                        .to_string(),
                error_code: zk_attestation::error_codes::ERR_ZKA_VERIFIER_UNAVAILABLE.to_string(),
            };
            (aid, pid, pschema, commit, res)
        };

    let (verified, error_code, reason) = match &result {
        zk_attestation::ZkVerificationResult::Verified { .. } => (true, None, None),
        zk_attestation::ZkVerificationResult::Rejected {
            error_code, reason, ..
        } => (false, Some(error_code.clone()), Some(reason.clone())),
    };

    let report = VerifyZkAttestationCliReport {
        schema_version: VERIFY_ZK_ATTESTATION_CLI_SCHEMA_VERSION,
        command: "verify.zk-attestation",
        verified,
        verified_params_sha256: verified.then(|| args.trusted_params_sha256.clone()),
        error_code,
        reason,
        attestation_id,
        policy_id,
        payload_schema_version,
        metadata_commitment,
        evaluated_at_ms: now_ms,
        result,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !report.verified {
            fail_closed_after_json();
        }
    } else if report.verified {
        println!(
            "verify zk-attestation: PASS attestation={} policy={} schema={} commitment={} params_sha256={}",
            report.attestation_id,
            report.policy_id,
            report.payload_schema_version,
            report.metadata_commitment,
            args.trusted_params_sha256
        );
    } else {
        eprintln!(
            "verify zk-attestation: REJECTED attestation={} policy={} code={} reason={}",
            report.attestation_id,
            report.policy_id,
            report.error_code.as_deref().unwrap_or("UNKNOWN"),
            report.reason.as_deref().unwrap_or("rejected")
        );
        std::process::exit(1);
    }

    Ok(())
}

pub(crate) const VEF_SIGNED_PROOF_BUNDLE_SCHEMA_VERSION: &str =
    "franken-node/vef-signed-proof-bundle/v1";
pub(crate) const VEF_CONTROL_CONTEXT_SCHEMA_VERSION: &str = "franken-node/vef-control-context/v1";
pub(crate) const VEF_ED25519_BACKEND_NAME: &str = "ed25519-receipt-window-v1";
pub(crate) const VEF_ED25519_DOMAIN: &[u8] = b"franken_node:vef:ed25519_receipt_window:v1:";

pub(crate) struct Ed25519ReceiptWindowBackend {
    pub(crate) signing_key: Option<ed25519_dalek::SigningKey>,
    pub(crate) verifying_key: ed25519_dalek::VerifyingKey,
    pub(crate) policy_snapshot_hash: String,
}

impl Ed25519ReceiptWindowBackend {
    pub(crate) fn from_signing_key(
        signing_key: ed25519_dalek::SigningKey,
        policy_snapshot_hash: impl Into<String>,
    ) -> Self {
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key: Some(signing_key),
            verifying_key,
            policy_snapshot_hash: policy_snapshot_hash.into(),
        }
    }

    pub(crate) fn from_verifying_key(
        verifying_key: ed25519_dalek::VerifyingKey,
        policy_snapshot_hash: impl Into<String>,
    ) -> Self {
        Self {
            signing_key: None,
            verifying_key,
            policy_snapshot_hash: policy_snapshot_hash.into(),
        }
    }

    pub(crate) fn window_signing_digest(
        entries: &[vef::receipt_chain::ReceiptChainEntry],
        policy_snapshot_hash: &str,
    ) -> Result<[u8; 32], vef::proof_generator::ProofGeneratorError> {
        if entries.is_empty() {
            return Err(vef::proof_generator::ProofGeneratorError::window_empty(
                "cannot sign an empty VEF receipt window",
            ));
        }
        let mut hasher = sha2::Sha256::new();
        hasher.update(VEF_ED25519_DOMAIN);
        hasher.update(
            u64::try_from(policy_snapshot_hash.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        hasher.update(policy_snapshot_hash.as_bytes());
        hasher.update(
            u64::try_from(entries.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for entry in entries {
            hasher.update(entry.index.to_le_bytes());
            hasher.update(
                u64::try_from(entry.chain_hash.len())
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
            hasher.update(entry.chain_hash.as_bytes());
            hasher.update(
                u64::try_from(entry.receipt_hash.len())
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
            hasher.update(entry.receipt_hash.as_bytes());
        }
        Ok(hasher.finalize().into())
    }
}

impl vef::proof_generator::ProofBackend for Ed25519ReceiptWindowBackend {
    fn backend_name(&self) -> &str {
        VEF_ED25519_BACKEND_NAME
    }

    fn generate(
        &self,
        request: &vef::proof_generator::ProofRequest,
    ) -> std::result::Result<
        vef::proof_generator::ComplianceProof,
        vef::proof_generator::ProofGeneratorError,
    > {
        use ed25519_dalek::Signer as _;
        let Some(signing_key) = &self.signing_key else {
            return Err(
                vef::proof_generator::ProofGeneratorError::backend_unavailable(
                    "Ed25519 signing key not loaded in verification-only mode",
                ),
            );
        };
        let digest = Self::window_signing_digest(&request.entries, &self.policy_snapshot_hash)?;
        let sig = signing_key.sign(&digest);
        let proof_data = sig.to_bytes().to_vec();
        let mut data_hasher = sha2::Sha256::new();
        data_hasher.update(b"vef_ed25519_proof_data_v1:");
        data_hasher.update(&proof_data);
        let proof_data_hash = format!("sha256:{}", hex::encode(data_hasher.finalize()));
        let mut metadata = BTreeMap::new();
        metadata.insert(
            "signer_public_key_hex".to_string(),
            hex::encode(self.verifying_key.to_bytes()),
        );
        metadata.insert(
            "policy_snapshot_hash".to_string(),
            self.policy_snapshot_hash.clone(),
        );
        metadata.insert("window_digest_hex".to_string(), hex::encode(digest));
        Ok(vef::proof_generator::ComplianceProof {
            proof_id: format!("vef-ed25519-{}", request.request_id),
            format_version: vef::proof_generator::PROOF_FORMAT_VERSION.to_string(),
            receipt_window_ref: request.window.window_id.clone(),
            proof_data,
            proof_data_hash,
            generated_at_millis: request.created_at_millis,
            backend_name: VEF_ED25519_BACKEND_NAME.to_string(),
            metadata,
            trace_id: request.trace_id.clone(),
        })
    }

    fn verify(
        &self,
        proof: &vef::proof_generator::ComplianceProof,
        entries: &[vef::receipt_chain::ReceiptChainEntry],
    ) -> std::result::Result<bool, vef::proof_generator::ProofGeneratorError> {
        if proof.backend_name != VEF_ED25519_BACKEND_NAME {
            return Ok(false);
        }
        if proof.proof_data.len() != 64 {
            return Ok(false);
        }
        let mut data_hasher = sha2::Sha256::new();
        data_hasher.update(b"vef_ed25519_proof_data_v1:");
        data_hasher.update(&proof.proof_data);
        let expected_data_hash = format!("sha256:{}", hex::encode(data_hasher.finalize()));
        if !crate::security::constant_time::ct_eq(&proof.proof_data_hash, &expected_data_hash) {
            return Ok(false);
        }
        let Some(recorded_policy) = proof.metadata.get("policy_snapshot_hash") else {
            return Ok(false);
        };
        if !crate::security::constant_time::ct_eq(recorded_policy, &self.policy_snapshot_hash) {
            return Ok(false);
        }
        let Some(recorded_pk_hex) = proof.metadata.get("signer_public_key_hex") else {
            return Ok(false);
        };
        let expected_pk_hex = hex::encode(self.verifying_key.to_bytes());
        if !crate::security::constant_time::ct_eq(recorded_pk_hex, &expected_pk_hex) {
            return Ok(false);
        }
        let digest = Self::window_signing_digest(entries, &self.policy_snapshot_hash)?;
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&proof.proof_data);
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        Ok(self.verifying_key.verify_strict(&digest, &sig).is_ok())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct VefSignedProofBundle {
    pub(crate) schema_version: String,
    pub(crate) policy_definition: vef::constraint_compiler::PolicyDefinition,
    pub(crate) predicate_set: vef::constraint_compiler::PredicateSet,
    pub(crate) policy_snapshot_hash: String,
    pub(crate) actor_identity: String,
    pub(crate) artifact_identity: String,
    pub(crate) receipt_entries: Vec<vef::receipt_chain::ReceiptChainEntry>,
    pub(crate) checkpoints: Vec<vef::receipt_chain::ReceiptCheckpoint>,
    pub(crate) window: vef::proof_scheduler::ProofWindow,
    pub(crate) scheduler_job: vef::proof_scheduler::ProofJob,
    pub(crate) service_input: vef::proof_service::ProofInputEnvelope,
    pub(crate) service_output: vef::proof_service::ProofOutputEnvelope,
    pub(crate) signed_compliance_proof: vef::proof_generator::ComplianceProof,
    pub(crate) signer_public_key_hex: String,
    pub(crate) evidence_capsule: vef::evidence_capsule::EvidenceCapsule,
    pub(crate) capsule_embedding: vef::sdk_integration::CapsuleEmbedding,
    pub(crate) gate_verification_report: vef::proof_verifier::VerificationReport,
    pub(crate) control_transition_allowed: bool,
    pub(crate) verification_state_allowed: bool,
    pub(crate) validity_ms: u64,
    pub(crate) generated_at_millis: u64,
    pub(crate) expires_at_millis: u64,
    pub(crate) trace_id: String,
}

// ProofInputEnvelope commits to metadata, and the Ed25519 service signature
// authenticates that commitment. Keep every gate-facing control claim inside it.
pub(crate) fn vef_control_context_metadata(
    actor_identity: &str,
    artifact_identity: &str,
    generated_at_millis: u64,
    validity_ms: u64,
    expires_at_millis: u64,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "control_context_schema".to_string(),
            VEF_CONTROL_CONTEXT_SCHEMA_VERSION.to_string(),
        ),
        ("actor_identity".to_string(), actor_identity.to_string()),
        (
            "artifact_identity".to_string(),
            artifact_identity.to_string(),
        ),
        (
            "generated_at_millis".to_string(),
            generated_at_millis.to_string(),
        ),
        ("validity_ms".to_string(), validity_ms.to_string()),
        (
            "expires_at_millis".to_string(),
            expires_at_millis.to_string(),
        ),
    ])
}

// Call only after verifying service_output with the independently trusted key.
// A valid service proof and a valid receipt signature must describe the same
// receipts and authorization context; validating them independently is not enough.
pub(crate) fn validate_vef_signed_control_context(
    bundle: &VefSignedProofBundle,
    policy_predicates: &[String],
) -> Result<()> {
    anyhow::ensure!(
        bundle.validity_ms > 0
            && bundle.generated_at_millis.checked_add(bundle.validity_ms)
                == Some(bundle.expires_at_millis),
        "VEF signed control context has an invalid validity interval"
    );
    anyhow::ensure!(
        bundle.generated_at_millis == bundle.service_output.generated_at_millis
            && bundle.generated_at_millis == bundle.signed_compliance_proof.generated_at_millis,
        "VEF signed control context generation time mismatch"
    );
    anyhow::ensure!(
        !bundle.actor_identity.trim().is_empty()
            && !bundle.artifact_identity.trim().is_empty()
            && bundle.trace_id == bundle.service_input.trace_id
            && bundle.trace_id == bundle.signed_compliance_proof.trace_id,
        "VEF signed control context identity or trace mismatch"
    );
    for entry in &bundle.receipt_entries {
        anyhow::ensure!(
            entry.receipt.actor_identity == bundle.actor_identity
                && entry.receipt.artifact_identity == bundle.artifact_identity
                && entry.receipt.policy_snapshot_hash == bundle.policy_snapshot_hash
                && entry.receipt.trace_id == bundle.trace_id,
            "VEF signed control context does not match receipt {} actor/artifact/policy/trace",
            entry.index
        );
    }

    let expected_input = vef::proof_service::ProofInputEnvelope::from_scheduler_job(
        &bundle.scheduler_job,
        &bundle.window,
        &bundle.receipt_entries,
        &bundle.checkpoints,
        &bundle.policy_snapshot_hash,
        policy_predicates.to_vec(),
        vef_control_context_metadata(
            &bundle.actor_identity,
            &bundle.artifact_identity,
            bundle.generated_at_millis,
            bundle.validity_ms,
            bundle.expires_at_millis,
        ),
    )
    .map_err(|err| anyhow::anyhow!("VEF signed control context reconstruction failed: {err}"))?;
    anyhow::ensure!(
        bundle.service_input == expected_input,
        "VEF signed control context or receipt window mismatch; reissue legacy bundles without authenticated freshness"
    );
    Ok(())
}

pub(crate) fn load_vef_signing_key(
    explicit_path: Option<&Path>,
) -> Result<ed25519_dalek::SigningKey> {
    if let Some(path) = explicit_path {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed reading VEF signing key {}", path.display()))?;
        anyhow::ensure!(
            meta.is_file(),
            "VEF signing key path is not a regular file: {}",
            path.display()
        );
        let raw = bounded_read(path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading VEF signing key {}", path.display()))?;
        return parse_signing_key_from_blob(&raw).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid Ed25519 signing key material in {} (PEM and malformed blobs are refused)",
                path.display()
            )
        });
    }
    let default_key_path = Path::new(".franken-node/keys/decision-receipt-signing.key");
    if let Ok(meta) = std::fs::metadata(default_key_path)
        && meta.is_file()
    {
        let raw = bounded_read(default_key_path, MAX_SIGNING_KEY_BYTES).with_context(|| {
            format!(
                "failed reading workspace signing key {}",
                default_key_path.display()
            )
        })?;
        return parse_signing_key_from_blob(&raw).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid Ed25519 workspace signing key in {}",
                default_key_path.display()
            )
        });
    }
    anyhow::bail!(
        "trust vef-prove requires an Ed25519 signing key via --signing-key <PATH> or an initialized workspace key (.franken-node/keys/decision-receipt-signing.key)"
    )
}

pub(crate) fn default_vef_policy_definition(
    policy_id: &str,
) -> vef::constraint_compiler::PolicyDefinition {
    use vef::constraint_compiler::{
        ActionClass, ComparisonOp, Condition, PolicyDefinition, PolicyEffect, PolicyRule,
    };
    let rules = ActionClass::ALL
        .iter()
        .enumerate()
        .map(|(idx, &action_class)| PolicyRule {
            rule_id: format!("{policy_id}-rule-{}", idx + 1),
            action_class,
            description: format!(
                "Enforce VEF receipt attestation on {}",
                action_class.as_str()
            ),
            conditions: vec![Condition {
                field: "capability.verified".to_string(),
                op: ComparisonOp::Equals,
                value: "true".to_string(),
            }],
            effect: PolicyEffect::Allow,
            priority: u32::try_from(idx + 1).unwrap_or(1),
        })
        .collect();
    PolicyDefinition {
        policy_id: policy_id.to_string(),
        name: format!("VEF Policy {policy_id}"),
        version: "1.0.0".to_string(),
        rules,
    }
}

pub(crate) fn handle_trust_vef_prove(args: &TrustVefProveArgs) -> Result<()> {
    if args.policy_id.trim().is_empty() {
        anyhow::bail!("trust vef-prove requires a non-empty --policy-id");
    }
    if args.actor_identity.trim().is_empty() {
        anyhow::bail!("trust vef-prove requires a non-empty --actor-identity");
    }
    if args.artifact_identity.trim().is_empty() {
        anyhow::bail!("trust vef-prove requires a non-empty --artifact-identity");
    }
    if args.validity_ms == 0 {
        anyhow::bail!("trust vef-prove requires --validity-ms > 0");
    }

    let signing_key = load_vef_signing_key(args.signing_key.as_deref())?;
    let verifying_key = signing_key.verifying_key();
    let now_millis = args
        .now_ms
        .unwrap_or_else(|| now_unix_secs().saturating_mul(1_000));
    let expires_at_millis = now_millis.checked_add(args.validity_ms).ok_or_else(|| {
        anyhow::anyhow!("VEF proof validity interval overflows epoch milliseconds")
    })?;
    let trace_id = format!("trace-vef-prove-{}", args.policy_id.trim());

    let policy_def = if let Some(policy_path) = &args.policy_file {
        let raw = bounded_read_to_string(policy_path, MAX_POLICY_FILE_BYTES)
            .with_context(|| format!("failed reading VEF policy {}", policy_path.display()))?;
        serde_json::from_str::<vef::constraint_compiler::PolicyDefinition>(&raw).with_context(
            || format!("invalid PolicyDefinition JSON in {}", policy_path.display()),
        )?
    } else {
        default_vef_policy_definition(args.policy_id.trim())
    };

    let compiler = vef::constraint_compiler::ConstraintCompiler::new(&trace_id);
    let compiled = compiler.compile(&policy_def);
    if !compiled.success {
        let errs = compiled
            .errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        anyhow::bail!("VEF policy constraint compilation failed: {errs}");
    }
    let predicate_set = compiled
        .predicate_set
        .ok_or_else(|| anyhow::anyhow!("VEF constraint compiler produced no predicate set"))?;
    let policy_snapshot_hash = if predicate_set.policy_snapshot_hash.starts_with("sha256:") {
        predicate_set.policy_snapshot_hash.clone()
    } else {
        format!("sha256:{}", predicate_set.policy_snapshot_hash)
    };

    let action_types = connector::vef_execution_receipt::ExecutionActionType::all();
    let mut receipt_chain =
        vef::receipt_chain::ReceiptChain::new(vef::receipt_chain::ReceiptChainConfig {
            checkpoint_every_entries: action_types.len(),
            checkpoint_every_millis: 0,
        });
    for (seq, &action_type) in action_types.iter().enumerate() {
        let mut cap_ctx = BTreeMap::new();
        cap_ctx.insert("capability.verified".to_string(), "true".to_string());
        cap_ctx.insert("action_class".to_string(), action_type.as_str().to_string());
        let receipt = connector::vef_execution_receipt::ExecutionReceipt {
            schema_version: connector::vef_execution_receipt::RECEIPT_SCHEMA_VERSION.to_string(),
            action_type,
            capability_context: cap_ctx,
            actor_identity: args.actor_identity.clone(),
            artifact_identity: args.artifact_identity.clone(),
            policy_snapshot_hash: policy_snapshot_hash.clone(),
            timestamp_millis: now_millis.saturating_add(u64::try_from(seq).unwrap_or(0)),
            sequence_number: u64::try_from(seq).unwrap_or(0),
            witness_references: vec![format!("witness-vef-{seq}")],
            trace_id: trace_id.clone(),
        };
        connector::vef_execution_receipt::validate_receipt(&receipt)
            .map_err(|err| anyhow::anyhow!("receipt validation failed: {err}"))?;
        receipt_chain
            .append(receipt, now_millis, &trace_id)
            .map_err(|err| anyhow::anyhow!("receipt chain append failed: {err}"))?;
    }
    receipt_chain
        .verify_integrity()
        .map_err(|err| anyhow::anyhow!("receipt chain integrity check failed: {err}"))?;

    let mut scheduler = vef::proof_scheduler::VefProofScheduler::new(
        vef::proof_scheduler::SchedulerPolicy::default(),
    );
    let windows = scheduler
        .select_windows(
            receipt_chain.entries(),
            receipt_chain.checkpoints(),
            now_millis,
            &trace_id,
        )
        .map_err(|err| anyhow::anyhow!("proof scheduler window selection failed: {err}"))?;
    let window = windows
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("proof scheduler produced no receipt window"))?;
    let queued_at = std::time::Instant::now();
    scheduler
        .enqueue_windows(std::slice::from_ref(&window), now_millis)
        .map_err(|err| anyhow::anyhow!("proof scheduler enqueue failed: {err}"))?;
    let dispatched = scheduler
        .dispatch_jobs(now_millis)
        .map_err(|err| anyhow::anyhow!("proof scheduler dispatch failed: {err}"))?;
    let job = dispatched
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("proof scheduler dispatched no proof job"))?;

    let policy_predicates = predicate_set
        .predicates
        .values()
        .map(|pred| pred.predicate_id.clone())
        .collect::<Vec<_>>();
    let input_meta = vef_control_context_metadata(
        &args.actor_identity,
        &args.artifact_identity,
        now_millis,
        args.validity_ms,
        expires_at_millis,
    );
    let service_input = vef::proof_service::ProofInputEnvelope::from_scheduler_job(
        &job,
        &window,
        receipt_chain.entries(),
        receipt_chain.checkpoints(),
        &policy_snapshot_hash,
        policy_predicates.clone(),
        input_meta,
    )
    .map_err(|err| anyhow::anyhow!("proof service input envelope failed: {err}"))?;

    let mut service = vef::proof_service::VefProofService::new(
        vef::proof_service::ProofServiceConfig::ed25519_merkle_signing(&signing_key),
    );
    let service_output = service
        .generate_scheduled_proof(&job, &service_input, None, now_millis)
        .map_err(|err| anyhow::anyhow!("proof service generation failed: {err}"))?;
    service
        .verify_proof(&service_input, &service_output)
        .map_err(|err| anyhow::anyhow!("proof service self-verification failed: {err}"))?;
    // Keep the signed bundle's single logical generation timestamp, but
    // charge elapsed work against the scheduler's completion deadline.
    let elapsed_ms = u64::try_from(queued_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    scheduler
        .mark_completed(&job.job_id, now_millis.saturating_add(elapsed_ms))
        .map_err(|err| anyhow::anyhow!("proof scheduler completion failed: {err}"))?;

    let backend = std::sync::Arc::new(Ed25519ReceiptWindowBackend::from_signing_key(
        signing_key,
        &policy_snapshot_hash,
    ));
    let mut generator = vef::proof_generator::ProofGenerator::new(
        backend,
        vef::proof_generator::ProofGeneratorConfig::default(),
    );
    let req_id = generator
        .submit_request(&window, receipt_chain.entries(), now_millis, &trace_id)
        .map_err(|err| anyhow::anyhow!("proof generator submit failed: {err}"))?;
    let signed_compliance_proof = generator
        .generate_proof(&req_id, &window, receipt_chain.entries(), now_millis)
        .map_err(|err| anyhow::anyhow!("Ed25519 proof generation failed: {err}"))?;

    let mut capsule = vef::evidence_capsule::EvidenceCapsule::new(
        format!("capsule-{}", signed_compliance_proof.proof_id),
        now_millis / 1_000,
    );
    let mut ev = vef::evidence_capsule::VefEvidence {
        receipt_chain_commitment: String::new(),
        proof_id: signed_compliance_proof.proof_id.clone(),
        proof_type: VEF_ED25519_BACKEND_NAME.to_string(),
        window_start: window.start_index,
        window_end: window.end_index.saturating_add(1),
        verified: true,
        policy_constraints: policy_predicates,
    };
    let expected_commitment = capsule.derive_receipt_chain_commitment(&ev);
    ev.receipt_chain_commitment = expected_commitment.clone();
    capsule
        .add_evidence(ev)
        .map_err(|err| anyhow::anyhow!("evidence capsule add failed: {err:?}"))?;
    capsule
        .seal()
        .map_err(|err| anyhow::anyhow!("evidence capsule seal failed: {err:?}"))?;
    let capsule_verdict =
        capsule.verify_all_with_context(&vef::evidence_capsule::EvidenceVerificationContext {
            trusted_receipt_chain_commitments: vec![expected_commitment],
            accepted_proof_types: vec![VEF_ED25519_BACKEND_NAME.to_string()],
        });
    anyhow::ensure!(
        capsule_verdict.valid,
        "evidence capsule self-verification failed: {:?}",
        capsule_verdict.failures
    );

    let capsule_json = serde_json::to_string(&capsule)?;
    let mut embedder = vef::sdk_integration::VefCapsuleEmbed::new();
    let capsule_embedding = embedder
        .embed(
            &signed_compliance_proof.proof_id,
            &capsule_json,
            BTreeMap::new(),
            now_millis,
            &trace_id,
        )
        .map_err(|err| anyhow::anyhow!("SDK capsule embed failed: {err}"))?;

    let proof_hash_hex = signed_compliance_proof
        .proof_data_hash
        .strip_prefix("sha256:")
        .unwrap_or(&signed_compliance_proof.proof_data_hash)
        .to_string();
    let mut ver_gate =
        vef::proof_verifier::VerificationGate::new(vef::proof_verifier::VerificationGateConfig {
            max_proof_age_millis: args.validity_ms.saturating_add(1),
            degrade_threshold: 80,
            enforce_policy_version: true,
        });
    ver_gate.register_predicate(vef::proof_verifier::PolicyPredicate {
        predicate_id: format!("{}-artifact-promotion", policy_def.policy_id),
        action_class: "artifact_promotion".to_string(),
        max_proof_age_millis: args.validity_ms.saturating_add(1),
        min_confidence: 90,
        require_witnesses: true,
        min_witness_count: 1,
        policy_version_hash: policy_snapshot_hash.clone(),
    });
    let gate_verification_report = ver_gate
        .verify(&vef::proof_verifier::VerificationRequest {
            request_id: format!("ver-req-{}", signed_compliance_proof.proof_id),
            proof: vef::proof_verifier::ComplianceProof {
                proof_id: signed_compliance_proof.proof_id.clone(),
                action_class: "artifact_promotion".to_string(),
                proof_hash: proof_hash_hex,
                confidence: 100,
                generated_at_millis: now_millis,
                expires_at_millis,
                witness_references: vec!["witness-vef-0".to_string()],
                policy_version_hash: policy_snapshot_hash.clone(),
                trace_id: trace_id.clone(),
            },
            now_millis,
            trace_id: trace_id.clone(),
        })
        .map_err(|err| anyhow::anyhow!("proof verifier gate failed: {err}"))?;
    anyhow::ensure!(
        gate_verification_report.decision == vef::proof_verifier::TrustDecision::Allow,
        "proof verifier gate denied generated VEF proof: {}",
        gate_verification_report.decision
    );

    let mut ctl_gate = vef::control_integration::ControlTransitionGate::new(
        vef::control_integration::GatePolicy {
            max_evidence_age_millis: args.validity_ms.saturating_add(1),
            ..vef::control_integration::GatePolicy::default()
        },
        now_millis,
    );
    let ctl_decision = ctl_gate.evaluate(
        &vef::control_integration::TransitionRequest {
            request_id: format!("ctl-req-{}", signed_compliance_proof.proof_id),
            transition_type: vef::control_integration::TransitionType::ArtifactPromotion,
            actor_identity: args.actor_identity.clone(),
            target_identity: args.artifact_identity.clone(),
            evidence_refs: vec![vef::control_integration::VefEvidenceRef {
                evidence_id: signed_compliance_proof.proof_id.clone(),
                evidence_hash: signed_compliance_proof.proof_data_hash.clone(),
                scope: vef::control_integration::TransitionType::ALL.to_vec(),
                state: vef::control_integration::VerificationState::Verified,
                created_at_millis: now_millis,
                expires_at_millis,
                trace_id: trace_id.clone(),
            }],
            context: BTreeMap::new(),
            trace_id: trace_id.clone(),
            requested_at_millis: now_millis,
        },
        &vef::control_integration::ActorTrustContext {
            actor_identity: args.actor_identity.clone(),
            trust_level: 100,
            capabilities: vec!["vef.prove".to_string()],
        },
    );
    let control_transition_allowed = ctl_decision.is_authorized();

    let mut state_mgr = vef::verification_state::VerificationStateManager::new();
    state_mgr.register_entity(&args.artifact_identity);
    state_mgr
        .attach_proof(
            &args.artifact_identity,
            vef::verification_state::ProofStatus {
                proof_id: signed_compliance_proof.proof_id.clone(),
                verified: true,
                verified_at_epoch: now_millis / 1_000,
                max_age_seconds: (args.validity_ms / 1_000).max(1).saturating_add(1),
            },
        )
        .map_err(|err| anyhow::anyhow!("verification state attach failed: {err:?}"))?;
    let state_decision = state_mgr
        .request_transition(&vef::verification_state::TransitionRequest {
            entity_id: args.artifact_identity.clone(),
            target_risk_level: vef::verification_state::RiskLevel::High,
            action: "artifact_promotion".to_string(),
            requested_at_epoch: now_millis / 1_000,
        })
        .map_err(|err| anyhow::anyhow!("verification state transition failed: {err}"))?;
    let verification_state_allowed = matches!(
        state_decision,
        vef::verification_state::TransitionResult::Approved
    );

    let mut vef_degraded_engine =
        frankenengine_node::security::vef_degraded_mode::VefDegradedModeEngine::new(
            frankenengine_node::security::vef_degraded_mode::VefDegradedModeConfig::default(),
        );
    let lag_metrics = frankenengine_node::security::vef_degraded_mode::ProofLagMetrics::healthy();
    vef_degraded_engine.observe_metrics(&lag_metrics, now_millis / 1_000, &trace_id);
    let vef_slo_decision = vef_degraded_engine.evaluate_action(
        frankenengine_node::security::vef_degraded_mode::ActionRisk::HighRisk,
        "vef.prove",
    );
    anyhow::ensure!(
        vef_slo_decision.permitted,
        "VEF degraded-mode SLO gate blocked proof issuance in mode {}",
        vef_slo_decision.mode.label()
    );

    let bundle = VefSignedProofBundle {
        schema_version: VEF_SIGNED_PROOF_BUNDLE_SCHEMA_VERSION.to_string(),
        policy_definition: policy_def,
        predicate_set,
        policy_snapshot_hash,
        actor_identity: args.actor_identity.clone(),
        artifact_identity: args.artifact_identity.clone(),
        receipt_entries: receipt_chain.entries().to_vec(),
        checkpoints: receipt_chain.checkpoints().to_vec(),
        window,
        scheduler_job: job,
        service_input,
        service_output,
        signed_compliance_proof,
        signer_public_key_hex: hex::encode(verifying_key.to_bytes()),
        evidence_capsule: capsule,
        capsule_embedding,
        gate_verification_report,
        control_transition_allowed,
        verification_state_allowed,
        validity_ms: args.validity_ms,
        generated_at_millis: now_millis,
        expires_at_millis,
        trace_id,
    };

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed creating directory {}", parent.display()))?;
        }
        std::fs::write(output_path, serde_json::to_vec_pretty(&bundle)?).with_context(|| {
            format!("failed writing VEF proof bundle {}", output_path.display())
        })?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&bundle)?);
    } else {
        println!(
            "trust vef-prove: proof_id={} backend={} entries={} signer={} control_gate={}",
            bundle.signed_compliance_proof.proof_id,
            bundle.signed_compliance_proof.backend_name,
            bundle.receipt_entries.len(),
            bundle.signer_public_key_hex,
            bundle.control_transition_allowed
        );
    }
    Ok(())
}

pub(crate) fn load_vef_verifying_key(
    explicit_path: Option<&Path>,
    bundle_pk_hex: &str,
) -> Result<(ed25519_dalek::VerifyingKey, &'static str)> {
    if let Some(path) = explicit_path {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed reading VEF trusted public key {}", path.display()))?;
        anyhow::ensure!(
            meta.is_file(),
            "VEF trusted public key path is not a regular file: {}",
            path.display()
        );
        let raw = bounded_read(path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading VEF trusted public key {}", path.display()))?;
        let key = parse_verifying_key_from_blob(&raw).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid Ed25519 verifying key material in {} (PEM and malformed blobs are refused)",
                path.display()
            )
        })?;
        return Ok((key, "explicit_flag"));
    }
    let default_key_path = Path::new(".franken-node/keys/decision-receipt-signing.key");
    if let Ok(meta) = std::fs::metadata(default_key_path)
        && meta.is_file()
    {
        let raw = bounded_read(default_key_path, MAX_SIGNING_KEY_BYTES)?;
        if let Some(signing_key) = parse_signing_key_from_blob(&raw) {
            return Ok((signing_key.verifying_key(), "workspace_signing_key"));
        }
    }
    anyhow::bail!(
        "verify vef-proof refuses self-asserted signer_public_key_hex ({bundle_pk_hex}): supply --trusted-public-key <PATH> or run in an initialized workspace with .franken-node/keys/decision-receipt-signing.key"
    )
}

pub(crate) fn handle_verify_vef_proof(args: &VerifyVefProofArgs) -> Result<()> {
    use vef::proof_generator::ProofBackend as _;

    let raw =
        bounded_read_to_string(&args.bundle_path, MAX_EVIDENCE_INPUT_BYTES).with_context(|| {
            format!(
                "failed reading VEF proof bundle {}",
                args.bundle_path.display()
            )
        })?;
    let bundle: VefSignedProofBundle = serde_json::from_str(&raw).with_context(|| {
        format!(
            "invalid VEF signed proof bundle JSON in {}",
            args.bundle_path.display()
        )
    })?;
    anyhow::ensure!(
        bundle.schema_version == VEF_SIGNED_PROOF_BUNDLE_SCHEMA_VERSION,
        "unsupported VEF bundle schema_version `{}` (expected `{}`)",
        bundle.schema_version,
        VEF_SIGNED_PROOF_BUNDLE_SCHEMA_VERSION
    );
    anyhow::ensure!(
        bundle.signed_compliance_proof.backend_name == VEF_ED25519_BACKEND_NAME,
        "unauthenticated VEF proof backend `{}` refused: only `{}` with Ed25519 signature verification is accepted",
        bundle.signed_compliance_proof.backend_name,
        VEF_ED25519_BACKEND_NAME
    );

    let (trusted_vk, trust_anchor_source) = load_vef_verifying_key(
        args.trusted_public_key.as_deref(),
        &bundle.signer_public_key_hex,
    )?;
    let trusted_vk_hex = hex::encode(trusted_vk.to_bytes());
    anyhow::ensure!(
        crate::security::constant_time::ct_eq(&trusted_vk_hex, &bundle.signer_public_key_hex),
        "VEF signer public key mismatch: bundle claims `{}` but trusted anchor is `{}`",
        bundle.signer_public_key_hex,
        trusted_vk_hex
    );

    let now_millis = args
        .now_ms
        .unwrap_or_else(|| now_unix_secs().saturating_mul(1_000));

    let compiler = vef::constraint_compiler::ConstraintCompiler::new(&bundle.trace_id);
    let recompiled = compiler.compile(&bundle.policy_definition);
    anyhow::ensure!(
        recompiled.success,
        "VEF policy definition in bundle failed constraint recompilation"
    );
    let recompiled_set = recompiled
        .predicate_set
        .ok_or_else(|| anyhow::anyhow!("recompiled VEF policy yielded no predicate set"))?;
    let recompiled_predicates = recompiled_set
        .predicates
        .values()
        .map(|pred| pred.predicate_id.clone())
        .collect::<Vec<_>>();
    let expected_policy_hash = if recompiled_set.policy_snapshot_hash.starts_with("sha256:") {
        recompiled_set.policy_snapshot_hash
    } else {
        format!("sha256:{}", recompiled_set.policy_snapshot_hash)
    };
    anyhow::ensure!(
        crate::security::constant_time::ct_eq(&expected_policy_hash, &bundle.policy_snapshot_hash),
        "VEF policy snapshot hash mismatch: bundle `{}` != recompiled `{}`",
        bundle.policy_snapshot_hash,
        expected_policy_hash
    );

    vef::receipt_chain::ReceiptChain::verify_entries_and_checkpoints(
        &bundle.receipt_entries,
        &bundle.checkpoints,
    )
    .map_err(|err| anyhow::anyhow!("VEF receipt chain verification failed: {err}"))?;

    anyhow::ensure!(
        bundle.service_output.backend_id
            == vef::proof_service::ProofBackendId::Ed25519MerkleTransparencyV1,
        "unauthenticated VEF proof service backend `{}` refused: expected `ed25519_merkle_transparency_v1`",
        bundle.service_output.backend_id.as_str()
    );
    let service = vef::proof_service::VefProofService::new(
        vef::proof_service::ProofServiceConfig::ed25519_merkle_verifying(&trusted_vk),
    );
    service
        .verify_proof(&bundle.service_input, &bundle.service_output)
        .map_err(|err| anyhow::anyhow!("VEF proof service envelope verification failed: {err}"))?;
    validate_vef_signed_control_context(&bundle, &recompiled_predicates)?;

    let ed_backend =
        Ed25519ReceiptWindowBackend::from_verifying_key(trusted_vk, &bundle.policy_snapshot_hash);
    let sig_valid = ed_backend
        .verify(&bundle.signed_compliance_proof, &bundle.receipt_entries)
        .map_err(|err| anyhow::anyhow!("VEF Ed25519 verification error: {err}"))?;
    anyhow::ensure!(
        sig_valid,
        "VEF Ed25519 receipt-window signature verification failed"
    );
    anyhow::ensure!(
        bundle.signed_compliance_proof.receipt_window_ref == bundle.window.window_id,
        "VEF signed compliance proof window_ref `{}` != bundle window `{}`",
        bundle.signed_compliance_proof.receipt_window_ref,
        bundle.window.window_id
    );

    let expected_capsule_ev = vef::evidence_capsule::VefEvidence {
        receipt_chain_commitment: String::new(),
        proof_id: bundle.signed_compliance_proof.proof_id.clone(),
        proof_type: VEF_ED25519_BACKEND_NAME.to_string(),
        window_start: bundle.window.start_index,
        window_end: bundle.window.end_index.saturating_add(1),
        verified: true,
        policy_constraints: recompiled_predicates,
    };
    let trusted_commitment = bundle
        .evidence_capsule
        .derive_receipt_chain_commitment(&expected_capsule_ev);
    let capsule_verdict = bundle.evidence_capsule.verify_all_with_context(
        &vef::evidence_capsule::EvidenceVerificationContext {
            trusted_receipt_chain_commitments: vec![trusted_commitment],
            accepted_proof_types: vec![VEF_ED25519_BACKEND_NAME.to_string()],
        },
    );
    anyhow::ensure!(
        capsule_verdict.valid,
        "VEF evidence capsule verification failed: {:?}",
        capsule_verdict.failures
    );

    let capsule_json = serde_json::to_string(&bundle.evidence_capsule)?;
    let mut embedder = vef::sdk_integration::VefCapsuleEmbed::new();
    let embedding_valid = embedder
        .validate_embedding(&bundle.capsule_embedding, &capsule_json, &bundle.trace_id)
        .map_err(|err| anyhow::anyhow!("VEF SDK capsule embedding invalid: {err}"))?;
    anyhow::ensure!(embedding_valid, "VEF SDK capsule embedding digest mismatch");

    let mut ext_endpoint = vef::sdk_integration::ExternalVerificationEndpoint::new();
    let submission_res = ext_endpoint
        .submit(&vef::sdk_integration::EvidenceSubmission {
            submission_id: format!("sub-{}", bundle.signed_compliance_proof.proof_id),
            proof_ref: bundle.signed_compliance_proof.proof_id.clone(),
            format_version: vef::sdk_integration::VSI_FORMAT_VERSION.to_string(),
            proof_payload: hex::encode(&bundle.signed_compliance_proof.proof_data),
            metadata: bundle.signed_compliance_proof.metadata.clone(),
            trace_id: bundle.trace_id.clone(),
            submitted_at_millis: now_millis,
        })
        .map_err(|err| {
            anyhow::anyhow!("VEF external verification endpoint rejected bundle: {err}")
        })?;
    let queried = ext_endpoint.query(
        &vef::sdk_integration::EvidenceQuery {
            proof_ref: Some(bundle.signed_compliance_proof.proof_id.clone()),
            status_filter: None,
            limit: 4,
        },
        &bundle.trace_id,
    );
    anyhow::ensure!(
        !queried.is_empty(),
        "VEF external verification endpoint query returned empty set"
    );

    let max_age_ms = bundle.validity_ms.saturating_add(1);
    let proof_hash_hex = bundle
        .signed_compliance_proof
        .proof_data_hash
        .strip_prefix("sha256:")
        .unwrap_or(&bundle.signed_compliance_proof.proof_data_hash)
        .to_string();
    let mut ver_gate =
        vef::proof_verifier::VerificationGate::new(vef::proof_verifier::VerificationGateConfig {
            max_proof_age_millis: max_age_ms,
            degrade_threshold: 80,
            enforce_policy_version: true,
        });
    ver_gate.register_predicate(vef::proof_verifier::PolicyPredicate {
        predicate_id: format!("{}-artifact-promotion", bundle.policy_definition.policy_id),
        action_class: "artifact_promotion".to_string(),
        max_proof_age_millis: max_age_ms,
        min_confidence: 90,
        require_witnesses: true,
        min_witness_count: 1,
        policy_version_hash: bundle.policy_snapshot_hash.clone(),
    });
    let gate_report = ver_gate
        .verify(&vef::proof_verifier::VerificationRequest {
            request_id: format!("verify-cli-{}", bundle.signed_compliance_proof.proof_id),
            proof: vef::proof_verifier::ComplianceProof {
                proof_id: bundle.signed_compliance_proof.proof_id.clone(),
                action_class: "artifact_promotion".to_string(),
                proof_hash: proof_hash_hex,
                confidence: 100,
                generated_at_millis: bundle.generated_at_millis,
                expires_at_millis: bundle.expires_at_millis,
                witness_references: vec!["witness-vef-0".to_string()],
                policy_version_hash: bundle.policy_snapshot_hash.clone(),
                trace_id: bundle.trace_id.clone(),
            },
            now_millis,
            trace_id: bundle.trace_id.clone(),
        })
        .map_err(|err| anyhow::anyhow!("VEF verification gate failed: {err}"))?;
    anyhow::ensure!(
        gate_report.decision == vef::proof_verifier::TrustDecision::Allow,
        "VEF verification gate denied proof at now_ms={now_millis}: {}",
        gate_report.decision
    );

    let mut ctl_gate = vef::control_integration::ControlTransitionGate::new(
        vef::control_integration::GatePolicy {
            max_evidence_age_millis: max_age_ms,
            ..vef::control_integration::GatePolicy::default()
        },
        now_millis,
    );
    let ctl_decision = ctl_gate.evaluate(
        &vef::control_integration::TransitionRequest {
            request_id: format!("ctl-verify-{}", bundle.signed_compliance_proof.proof_id),
            transition_type: vef::control_integration::TransitionType::ArtifactPromotion,
            actor_identity: bundle.actor_identity.clone(),
            target_identity: bundle.artifact_identity.clone(),
            evidence_refs: vec![vef::control_integration::VefEvidenceRef {
                evidence_id: bundle.signed_compliance_proof.proof_id.clone(),
                evidence_hash: bundle.signed_compliance_proof.proof_data_hash.clone(),
                scope: vef::control_integration::TransitionType::ALL.to_vec(),
                state: vef::control_integration::VerificationState::Verified,
                created_at_millis: bundle.generated_at_millis,
                expires_at_millis: bundle.expires_at_millis,
                trace_id: bundle.trace_id.clone(),
            }],
            context: BTreeMap::new(),
            trace_id: bundle.trace_id.clone(),
            requested_at_millis: now_millis,
        },
        &vef::control_integration::ActorTrustContext {
            actor_identity: bundle.actor_identity.clone(),
            trust_level: 100,
            capabilities: vec!["vef.verify".to_string()],
        },
    );
    let ctl_verdict_label = match &ctl_decision {
        vef::control_integration::AuthorizationDecision::Authorized { .. } => "ALLOW",
        vef::control_integration::AuthorizationDecision::Denied { detail, .. } => {
            anyhow::bail!("VEF control transition gate denied bundle: {detail}");
        }
        vef::control_integration::AuthorizationDecision::PendingVerification { detail, .. } => {
            anyhow::bail!("VEF control transition gate left bundle pending: {detail}");
        }
    };

    let report = serde_json::json!({
        "schema_version": "franken-node/verify-vef-proof-cli/v1",
        "command": "verify.vef-proof",
        "ok": true,
        "proof_id": bundle.signed_compliance_proof.proof_id,
        "backend_name": bundle.signed_compliance_proof.backend_name,
        "signer_public_key_hex": trusted_vk_hex,
        "trust_anchor_source": trust_anchor_source,
        "policy_snapshot_hash": bundle.policy_snapshot_hash,
        "receipt_entry_count": bundle.receipt_entries.len(),
        "checkpoint_count": bundle.checkpoints.len(),
        "capsule_verified": capsule_verdict.valid,
        "sdk_submission_status": format!("{:?}", submission_res.status),
        "gate_decision": format!("{}", gate_report.decision),
        "control_transition_verdict": ctl_verdict_label,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "verify vef-proof: ok=true proof_id={} entries={} anchor={} signer={}",
            bundle.signed_compliance_proof.proof_id,
            bundle.receipt_entries.len(),
            trust_anchor_source,
            trusted_vk_hex
        );
    }
    Ok(())
}

// These tests exercise the real issuance and verification handlers so the
// main-bin inline CI lane covers the same authorization boundary as the CLI.
#[cfg(test)]
mod vef_control_context_tests {
    use super::*;
    use tempfile::TempDir;

    const ISSUED_AT: u64 = 1_700_000_000_000;

    fn issued_bundle(
        directory: &Path,
        actor_identity: &str,
    ) -> (VefSignedProofBundle, VerifyVefProofArgs) {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let signing_key_path = directory.join("vef.key");
        let verifying_key_path = directory.join("vef.pub");
        let bundle_path = directory.join("vef-bundle.json");
        std::fs::write(&signing_key_path, hex::encode(signing_key.to_bytes())).unwrap();
        std::fs::write(
            &verifying_key_path,
            hex::encode(signing_key.verifying_key().to_bytes()),
        )
        .unwrap();
        handle_trust_vef_prove(&TrustVefProveArgs {
            policy_id: "signed-control-context".to_string(),
            actor_identity: actor_identity.to_string(),
            artifact_identity: "sha256:original-artifact".to_string(),
            policy_file: None,
            signing_key: Some(signing_key_path),
            validity_ms: 60_000,
            now_ms: Some(ISSUED_AT),
            output: Some(bundle_path.clone()),
            json: false,
        })
        .expect("issue authentic Ed25519 bundle");
        let bundle =
            serde_json::from_slice(&std::fs::read(&bundle_path).unwrap()).expect("issued bundle");
        let args = VerifyVefProofArgs {
            bundle_path,
            trusted_public_key: Some(verifying_key_path),
            now_ms: Some(ISSUED_AT + 10_000),
            json: false,
        };
        (bundle, args)
    }

    fn verify_bundle(bundle: &VefSignedProofBundle, args: &VerifyVefProofArgs) -> Result<()> {
        std::fs::write(&args.bundle_path, serde_json::to_vec(bundle)?)?;
        handle_verify_vef_proof(args)
    }

    #[test]
    fn signed_vef_context_refuses_expiry_renewal_and_identity_substitution() {
        let directory = TempDir::new().unwrap();
        let (bundle, mut args) = issued_bundle(directory.path(), "operator:alice");
        verify_bundle(&bundle, &args).expect("unmodified fresh bundle verifies");
        args.now_ms = Some(ISSUED_AT + 90_000);
        assert!(
            verify_bundle(&bundle, &args).is_err(),
            "authentic bundle expires"
        );

        let mut renewed = bundle.clone();
        renewed.generated_at_millis += 90_000;
        renewed.expires_at_millis += 90_000;
        let mut extended = bundle.clone();
        extended.validity_ms = 600_000;
        extended.expires_at_millis = ISSUED_AT + 600_000;
        let mut wrong_actor = bundle.clone();
        wrong_actor.actor_identity = "operator:mallory".to_string();
        let mut wrong_artifact = bundle.clone();
        wrong_artifact.artifact_identity = "sha256:substituted-artifact".to_string();

        for (name, tampered, now) in [
            ("unsigned time renewal", renewed, ISSUED_AT + 90_000),
            ("unsigned lifetime extension", extended, ISSUED_AT + 90_000),
            ("actor substitution", wrong_actor, ISSUED_AT + 10_000),
            ("artifact substitution", wrong_artifact, ISSUED_AT + 10_000),
        ] {
            args.now_ms = Some(now);
            let err = verify_bundle(&tampered, &args).expect_err(name);
            assert!(
                err.to_string().contains("VEF signed control context"),
                "{name}: {err:#}"
            );
        }

        let mut rewritten_metadata = bundle.clone();
        rewritten_metadata.validity_ms = 600_000;
        rewritten_metadata.expires_at_millis = ISSUED_AT + 600_000;
        rewritten_metadata.service_input.metadata = vef_control_context_metadata(
            &rewritten_metadata.actor_identity,
            &rewritten_metadata.artifact_identity,
            rewritten_metadata.generated_at_millis,
            rewritten_metadata.validity_ms,
            rewritten_metadata.expires_at_millis,
        );
        args.now_ms = Some(ISSUED_AT + 90_000);
        let err = verify_bundle(&rewritten_metadata, &args)
            .expect_err("rewriting authenticated metadata cannot renew a proof");
        assert!(
            err.to_string()
                .contains("VEF proof service envelope verification failed"),
            "{err:#}"
        );
    }

    #[test]
    fn signed_vef_context_refuses_individually_authentic_spliced_proofs_and_legacy_metadata() {
        let first_directory = TempDir::new().unwrap();
        let second_directory = TempDir::new().unwrap();
        let (bundle, args) = issued_bundle(first_directory.path(), "operator:alice");
        let (other, _) = issued_bundle(second_directory.path(), "operator:bob");
        let mut spliced = bundle.clone();
        spliced.service_input = other.service_input;
        spliced.service_output = other.service_output;
        let err = verify_bundle(&spliced, &args)
            .expect_err("valid signatures for unrelated receipt windows cannot be combined");
        assert!(
            err.to_string().contains("VEF signed control context"),
            "{err:#}"
        );

        // Reproduce the legacy signed shape, rather than merely corrupting a
        // signature, to ensure an attacker cannot omit the new freshness claims.
        let mut legacy = bundle;
        legacy
            .service_input
            .metadata
            .retain(|key, _| matches!(key.as_str(), "actor_identity" | "artifact_identity"));
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let mut service = vef::proof_service::VefProofService::new(
            vef::proof_service::ProofServiceConfig::ed25519_merkle_signing(&signing_key),
        );
        legacy.service_output = service
            .generate_proof(&legacy.service_input, None, ISSUED_AT)
            .unwrap();
        let err = verify_bundle(&legacy, &args)
            .expect_err("valid legacy signature has no authenticated validity interval");
        assert!(
            err.to_string().contains("reissue legacy bundles"),
            "{err:#}"
        );
    }
}
