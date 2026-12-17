//! Exercise signed extension registration, claim compilation and scoreboard publication.
//! Registry admission uses a publisher-signed development chain. The scoreboard
//! has its own v1 keyed digest format, separate from the Ed25519 manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Instant;

use ed25519_dalek::{Signer, SigningKey};
use frankenengine_node::claims::claim_compiler::{
    ClaimCompiler, ClaimRejectionReason, CompilationResult, CompiledContract, CompilerConfig,
    ExternalClaim, ScoreboardConfig, ScoreboardPipeline, ScoreboardRejectionReason,
    ScoreboardSnapshot, ScoreboardUpdateResult,
};
use frankenengine_node::supply_chain::{
    artifact_signing::{KeyId, KeyRing},
    extension_registry::{
        AdmissionKernel, ExtensionSignature, ExtensionStatus, RegistrationRequest,
        RegistryAuditRecord, RegistryConfig, RevocationReason, SignedExtensionRegistry,
        VersionEntry, canonical_registration_manifest_bytes,
    },
    provenance as prov,
    transparency_verifier::TransparencyPolicy,
};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW * 1_000;
const MAX_AGE_MS: u64 = 300_000;
const COMPILER_KEY: &str = "test-compiler-key";

fn publisher() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn registry() -> SignedExtensionRegistry {
    let mut registry = SignedExtensionRegistry::new(
        RegistryConfig {
            max_extensions: 10_000,
            ..RegistryConfig::default()
        },
        AdmissionKernel {
            key_ring: KeyRing::new(),
            provenance_policy: prov::VerificationPolicy::development_profile(),
            transparency_policy: TransparencyPolicy {
                required: false,
                pinned_roots: Vec::new(),
            },
        },
    );
    registry.register_publisher_key(publisher().verifying_key());
    registry
}

fn request(name: &str) -> RegistrationRequest {
    let key = publisher();
    let key_id = KeyId::from_verifying_key(&key.verifying_key()).to_string();
    let publisher_id = "publisher-a";
    let payload = format!("export default {name:?};\n");
    let hash = hex::encode(Sha256::digest(payload.as_bytes()));
    let initial_version = VersionEntry {
        version: "1.0.0".into(),
        parent_version: None,
        content_hash: hash.clone(),
        registered_at: "2027-01-15T08:00:00Z".into(),
        compatible_with: vec!["test".into()],
    };
    let tags = vec!["e2e".into()];
    let manifest_bytes =
        canonical_registration_manifest_bytes(name, publisher_id, &initial_version, &tags)
            .expect("canonical manifest");
    let signature = ExtensionSignature {
        algorithm: "ed25519".into(),
        key_id: key_id.clone(),
        signature_bytes: key.sign(&manifest_bytes).to_bytes().to_vec(),
        signed_at: initial_version.registered_at.clone(),
    };
    let mut provenance = prov::ProvenanceAttestation {
        schema_version: "1.0".into(),
        source_repository_url: "https://example.org/extensions".into(),
        build_system_identifier: "release-ci".into(),
        builder_identity: key_id.clone(),
        builder_version: "1.0.0".into(),
        vcs_commit_sha: "abc123def456789".into(),
        build_timestamp_epoch: NOW - 60,
        reproducibility_hash: hash.clone(),
        input_hash: hex::encode(Sha256::digest(name.as_bytes())),
        output_hash: hash.clone(),
        slsa_level_claim: 2,
        envelope_format: prov::AttestationEnvelopeFormat::FrankenNodeEnvelopeV1,
        links: vec![prov::AttestationLink {
            role: prov::ChainLinkRole::Publisher,
            signer_id: key_id.clone(),
            signer_version: "1.0.0".into(),
            signature: String::new(),
            signed_payload_hash: hash,
            issued_at_epoch: NOW - 60,
            expires_at_epoch: NOW + 86_400,
            revoked: false,
        }],
        custom_claims: BTreeMap::new(),
    };
    prov::sign_links_in_place(&mut provenance, &BTreeMap::from([(key_id, key)]))
        .expect("sign publisher attestation");
    RegistrationRequest {
        name: name.into(),
        publisher_id: publisher_id.into(),
        description: format!("Extension {name}"),
        initial_version,
        signature,
        provenance,
        tags,
        manifest_bytes,
        transparency_proof: None,
    }
}

fn admit(
    registry: &mut SignedExtensionRegistry,
    submission: RegistrationRequest,
    trace: &str,
) -> ExternalClaim {
    let mut framed = Vec::new();
    for field in [
        submission.manifest_bytes.as_slice(),
        submission.signature.key_id.as_bytes(),
        submission.provenance.vcs_commit_sha.as_bytes(),
        submission.provenance.build_system_identifier.as_bytes(),
        submission.provenance.output_hash.as_bytes(),
    ] {
        framed.extend_from_slice(&u64::try_from(field.len()).unwrap().to_le_bytes());
        framed.extend_from_slice(field);
    }
    let before = registry.audit_log().len();
    let receipts = registry.admission_receipts().len();
    let expected = submission.clone();
    let result = registry.register(submission, trace, NOW);
    assert!(result.success, "{trace} {result:?}");
    assert_eq!(result.error_code, None);
    let id = result.extension_id.expect("registered extension ID");
    let stored = registry.query(&id).expect("registered extension");
    assert_eq!(registry.query_by_name(&expected.name), Some(stored));
    assert_eq!(stored.name, expected.name);
    assert_eq!(stored.status, ExtensionStatus::Active);
    assert_eq!(stored.signature, expected.signature);
    assert_eq!(stored.provenance, expected.provenance);
    assert_eq!(stored.versions, [expected.initial_version]);

    assert_eq!(registry.admission_receipts().len(), receipts + 1);
    let receipt = &registry.admission_receipts()[receipts];
    assert!(receipt.admitted, "{receipt:?}");
    assert_eq!(receipt.witness, None);
    assert!(!receipt.receipt_id.is_empty());
    assert_eq!(receipt.trace_id, trace);
    assert_eq!(receipt.extension_name, stored.name);
    assert_eq!(receipt.publisher_key_id, stored.signature.key_id);
    assert_eq!(receipt.manifest_digest, hex::encode(Sha256::digest(framed)));
    let events = &registry.audit_log()[before..];
    assert_eq!(
        events
            .iter()
            .map(|e| e.event_code.as_str())
            .collect::<Vec<_>>(),
        ["SER-011", "SER-002", "SER-003", "SER-001"]
    );
    assert!(events.iter().all(|e| e.trace_id == trace));
    assert_eq!(
        events[0].details["manifest_digest"],
        receipt.manifest_digest
    );
    assert_eq!(events[0].details["admitted"], true);
    assert_eq!(events[3].extension_id, id);

    ExternalClaim {
        claim_id: id,
        claim_text: format!("Admitted {} at {}", stored.name, stored.versions[0].version),
        source_id: stored.publisher_id.clone(),
        evidence_uris: vec![format!(
            "urn:franken:admission:{}:{}",
            receipt.receipt_id, receipt.manifest_digest
        )],
    }
}

fn compiler() -> ClaimCompiler {
    ClaimCompiler::new(
        CompilerConfig::new("compiler-a", COMPILER_KEY, NOW_MS)
            .with_blocked_source("blocked-source"),
    )
}

fn scoreboard(now_ms: u64) -> ScoreboardPipeline {
    ScoreboardPipeline::new(ScoreboardConfig::new(
        "publisher-b",
        COMPILER_KEY,
        now_ms,
        MAX_AGE_MS,
    ))
}

fn compile(claim: &ExternalClaim) -> Result<CompiledContract, ClaimRejectionReason> {
    match compiler().compile(claim) {
        CompilationResult::Compiled {
            contract,
            event_code,
        } => {
            assert_eq!(event_code, "CLAIM_CONTRACT_GENERATED");
            assert_eq!(contract.claim_id, claim.claim_id);
            assert_eq!(contract.source_id, claim.source_id);
            assert_eq!(contract.claim_text, claim.claim_text);
            assert_eq!(contract.evidence_uris, claim.evidence_uris);
            Ok(contract)
        }
        CompilationResult::Rejected { reason, .. } => Err(reason),
    }
}

fn publish(
    batch: &str,
    contracts: &[CompiledContract],
) -> Result<ScoreboardSnapshot, ScoreboardRejectionReason> {
    let board = scoreboard(NOW_MS);
    let snapshot = match board.publish(batch, contracts) {
        ScoreboardUpdateResult::Published {
            snapshot_id,
            entry_count,
            event_code,
            evidence_event_code,
            snapshot,
        } => {
            assert_eq!(snapshot_id, batch);
            assert_eq!(entry_count, contracts.len());
            assert_eq!(event_code, "SCOREBOARD_UPDATE_PUBLISHED");
            assert_eq!(evidence_event_code, "SCOREBOARD_EVIDENCE_SIGNED");
            snapshot
        }
        ScoreboardUpdateResult::Rejected { reason, .. } => return Err(reason),
    };
    assert_eq!(snapshot.snapshot_id, batch);
    assert_eq!(snapshot.entries.len(), contracts.len());
    for (i, contract) in contracts.iter().enumerate() {
        let id = format!("{batch}-entry-{i}");
        let entry = &snapshot.entries[&id];
        assert_eq!(entry.entry_id, id);
        assert_eq!(entry.claim_id, contract.claim_id);
        assert_eq!(entry.evidence_link, contract.evidence_uris[0]);
        assert_eq!(entry.published_at_epoch_ms, NOW_MS);
    }
    Ok(snapshot)
}

fn assert_rejected(
    board: &ScoreboardPipeline,
    contracts: &[CompiledContract],
    reason: ScoreboardRejectionReason,
) {
    assert_eq!(
        board.publish("refused", contracts),
        ScoreboardUpdateResult::Rejected {
            error_code: reason.code().into(),
            reason,
        }
    );
    assert_eq!(board.build_snapshot("refused", contracts), None);
}

fn build_claim() -> ExternalClaim {
    ExternalClaim {
        claim_id: "build-77".into(),
        claim_text: "Release 7 passed on Linux ✓".into(),
        evidence_uris: vec!["urn:franken:build:77".into(), "ipfs://build-77".into()],
        source_id: "release-ci".into(),
    }
}

#[test]
fn e2e_registry_admission_real_services() {
    let mut registry = registry();
    let claim = admit(&mut registry, request("widget"), "admit-widget");
    let before = registry.content_hash();
    let duplicate = registry.register(request("widget"), "duplicate", NOW);
    assert!(!duplicate.success);
    assert_eq!(duplicate.error_code.as_deref(), Some("SER-ERR-009"));
    assert_eq!(registry.content_hash(), before);
    assert_eq!(registry.list(None).len(), 1);
    let revoked = registry.revoke(
        &claim.claim_id,
        RevocationReason::MaintainerRequest,
        "publisher-a",
        "withdraw",
    );
    assert!(revoked.success, "{revoked:?}");
    assert!(registry.query_by_name("widget").is_none());
    assert_eq!(
        registry.query(&claim.claim_id).unwrap().status,
        ExtensionStatus::Revoked
    );
    assert_eq!(registry.revocations().len(), 1);
    assert_eq!(registry.revocations()[0].extension_id, claim.claim_id);
    assert_ne!(registry.content_hash(), before);
}

#[test]
fn e2e_claims_envelope_lifecycle_real_services() -> Result<(), ClaimRejectionReason> {
    // Independent Python hashlib/struct vectors for v1. The text exercises
    // UTF-8 byte lengths and the second URI is covered by the contract.
    let contract = compile(&build_claim())?;
    assert_eq!(
        contract.contract_digest,
        "2db9d3a1cb853606b1f8ab7c8bc3750ee0ce61064e30557b8e6a3cfc96283c82"
    );
    assert_eq!(
        contract.signature,
        "8e7755d25a500def5ced5b0f0cd29274c5ffc5e12f5e5b4d6eb2b4d348186670"
    );
    let snapshot = publish("batch-9", &[contract]).expect("publish signed evidence");
    assert_eq!(
        snapshot.entries["batch-9-entry-0"].signed_digest,
        "8e41ce9191115e3fd9925df0751f18090a217deb476e2269625df28b01d94bf1"
    );
    assert_eq!(
        snapshot.snapshot_digest,
        "6f86044dec49c535294be4273d49bc599c6a94f8ff98f8ce4421741946803ed5"
    );
    Ok(())
}

#[test]
fn e2e_full_supply_chain_integration_real_services() -> Result<(), ScoreboardRejectionReason> {
    let mut registry = registry();
    let contracts = ["widget", "parser"].map(|name| {
        let claim = admit(&mut registry, request(name), name);
        compile(&claim).expect("compile admission evidence")
    });
    let snapshot = publish("extensions", &contracts)?;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    std::fs::write(&path, registry.export_audit_log_jsonl().unwrap()).unwrap();
    let records: Vec<RegistryAuditRecord> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit record"))
        .collect();
    assert_eq!(records, registry.audit_log());
    assert_eq!(records.len(), 8);
    for (i, receipt) in registry.admission_receipts().iter().enumerate() {
        let entry = &snapshot.entries[&format!("extensions-entry-{i}")];
        let event = &records[4 * i + 3];
        assert_eq!(event.extension_id, entry.claim_id);
        assert_eq!(event.trace_id, receipt.trace_id);
        assert_eq!(
            entry.evidence_link,
            format!(
                "urn:franken:admission:{}:{}",
                receipt.receipt_id, receipt.manifest_digest
            )
        );
    }

    // A real receipt from the other extension is still the wrong evidence.
    let [mut left, right] = contracts;
    left.evidence_uris.clone_from(&right.evidence_uris);
    assert_rejected(
        &scoreboard(NOW_MS),
        &[right, left],
        ScoreboardRejectionReason::SignatureInvalid,
    );
    Ok(())
}

#[test]
fn e2e_registry_admission_error_paths_real_services() {
    let mut registry = registry();
    let original = request("widget");
    let pristine = registry.content_hash();
    let mut forged = original.clone();
    forged.signature.signature_bytes[4] ^= 0x80;
    let mut altered = original.clone();
    altered.provenance.links[0].revoked = true;
    let mut unknown = original.clone();
    unknown.signature.key_id =
        KeyId::from_verifying_key(&SigningKey::from_bytes(&[9; 32]).verifying_key()).to_string();
    for (trace, submission, code) in [
        ("bad-signature", forged, "SER-ERR-001"),
        ("revoked-link", altered, "SER-ERR-006"),
        ("unknown-key", unknown, "SER-ERR-005"),
    ] {
        let old_log = registry.audit_log().len();
        let result = registry.register(submission, trace, NOW);
        assert!(!result.success, "{trace}");
        assert_eq!(result.error_code.as_deref(), Some(code));
        assert_eq!(result.extension_id, None);
        let receipt = registry.admission_receipts().last().unwrap();
        assert!(!receipt.admitted);
        assert_eq!(receipt.trace_id, trace);
        let witness = receipt.witness.as_ref().expect("negative witness");
        assert_eq!(witness.rejection_code, code);
        assert!(!witness.checked_fields.is_empty());
        let events = &registry.audit_log()[old_log..];
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_code, "SER-011");
        assert_eq!(events[0].details["admitted"], false);
        assert_eq!(events[1].event_code, code);
        assert_eq!(events[1].trace_id, trace);
        assert_eq!(registry.content_hash(), pristine);
    }
    // A valid signature over a different name must not authorize the request.
    let mut renamed = original.clone();
    renamed.name = "different".into();
    let result = registry.register(renamed, "divergent", NOW);
    assert!(!result.success);
    assert_eq!(result.error_code.as_deref(), Some("SER-ERR-010"));
    assert!(registry.list(None).is_empty());
    assert_eq!(registry.content_hash(), pristine);
    admit(&mut registry, original, "retry");
    assert_eq!(registry.list(None).len(), 1);
}

#[test]
fn e2e_claims_compilation_error_paths_real_services() {
    let good = build_claim();
    let mut invalid_source = good.clone();
    invalid_source.source_id.clear();
    let mut blocked = good.clone();
    blocked.source_id = "  blocked-source ".into();
    let mut blank = good.clone();
    blank.claim_text = " \t".into();
    let mut missing = good.clone();
    missing.evidence_uris.clear();
    let mut invalid_uri = good.clone();
    invalid_uri.evidence_uris.push("relative/path".into());
    for (claim, reason) in [
        (invalid_source, ClaimRejectionReason::InvalidSource),
        (blocked, ClaimRejectionReason::Blocked),
        (blank, ClaimRejectionReason::SyntaxInvalid),
        (missing, ClaimRejectionReason::EvidenceMissing),
        (invalid_uri, ClaimRejectionReason::Unverifiable),
    ] {
        assert_eq!(
            compiler().compile(&claim),
            CompilationResult::Rejected {
                claim_id: claim.claim_id,
                error_code: reason.code().into(),
                reason,
            }
        );
    }

    let valid = compile(&good).expect("valid reference claim");
    let contracts = std::slice::from_ref(&valid);
    let mut bad = valid.clone();
    bad.signature.pop();
    assert_rejected(
        &scoreboard(NOW_MS),
        &[bad],
        ScoreboardRejectionReason::SignatureInvalid,
    );
    let foreign = ScoreboardPipeline::new(ScoreboardConfig::new(
        "publisher-b",
        "unrelated-key",
        NOW_MS,
        MAX_AGE_MS,
    ));
    assert_rejected(
        &foreign,
        contracts,
        ScoreboardRejectionReason::SignatureInvalid,
    );
    assert!(
        scoreboard(NOW_MS + MAX_AGE_MS - 1)
            .build_snapshot("fresh", contracts)
            .is_some()
    );
    assert_rejected(
        &scoreboard(NOW_MS + MAX_AGE_MS),
        contracts,
        ScoreboardRejectionReason::StaleEvidence,
    );
    let limited = ScoreboardPipeline::new(
        ScoreboardConfig::new("publisher-b", COMPILER_KEY, NOW_MS, MAX_AGE_MS)
            .with_max_contracts_per_publish(1),
    );
    assert_rejected(
        &limited,
        &[valid.clone(), valid],
        ScoreboardRejectionReason::RateLimited,
    );
}

#[test]
fn e2e_supply_chain_performance_under_load() -> Result<(), ScoreboardRejectionReason> {
    const WORKERS: usize = 10;
    const EACH: usize = 10;
    let registry = Mutex::new(registry());
    let start = Instant::now();
    let contracts = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|worker| {
                let registry = &registry;
                scope.spawn(move || {
                    let mut batch = Vec::with_capacity(EACH);
                    for j in 0..EACH {
                        let name = format!("extension-{worker}-{j}");
                        let submission = request(&name);
                        let claim = admit(&mut registry.lock().unwrap(), submission, &name);
                        batch.push(compile(&claim).expect("compile worker admission"));
                    }
                    batch
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(contracts.len(), WORKERS * EACH);
    let snapshot = publish("load", &contracts)?;
    let elapsed = start.elapsed();
    let registry = registry.into_inner().unwrap();
    let ids = registry
        .list(Some(ExtensionStatus::Active))
        .into_iter()
        .map(|ext| &ext.extension_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), WORKERS * EACH);
    assert_eq!(registry.admission_receipts().len(), ids.len());
    assert_eq!(registry.audit_log().len(), 4 * ids.len());
    assert_eq!(
        snapshot
            .entries
            .values()
            .map(|e| &e.claim_id)
            .collect::<BTreeSet<_>>(),
        ids
    );
    let links = snapshot
        .entries
        .values()
        .map(|e| &e.evidence_link)
        .collect::<BTreeSet<_>>();
    assert_eq!(links.len(), ids.len());
    eprintln!(
        "signed admissions compiled and published={} workers={WORKERS} elapsed={elapsed:?}",
        ids.len()
    );
    Ok(())
}
