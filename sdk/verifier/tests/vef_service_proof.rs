//! Independent protocol vectors and real CLI checks for VEF service proofs.
//!
//! The SHA-256 commitment and Merkle paths below were calculated independently
//! of this SDK from the documented wire domains. They include UTF-8, numeric
//! metadata keys, predicate normalization, and an odd-sized receipt window.

use std::io::Write as _;
use std::process::{Command, Stdio};

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use frankenengine_verifier_sdk::vef::{
    MAX_VEF_SERVICE_PROOF_BYTES, VEF_SERVICE_PROOF_INPUT_SCHEMA, VefServiceProofError,
    vef_input_commitment, verify_vef_service_proof,
};
use serde_json::{Value, json};

const COMMITMENT: &str = "sha256:63da8ad81bb919d29647eb1c0803c3c9b5cabfbada7b3a17d0e29f292622db78";
const ROOT: &str = "sha256:2bebb038e7575990f7a25f099633a2030f3f30c009c7f8436f1b829051f36272";
const INPUT: &str = r#"{"schema_version":"vef-proof-service-v1","job_id":"job-sdk-vector","window_id":"window-sdk-vector","tier":"critical","trace_id":"trace-é","receipt_start_index":7,"receipt_end_index":9,"checkpoint_id":null,"chain_head_hash":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","checkpoint_commitment_hash":null,"policy_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","policy_predicates":["allow:fs","deny:network"],"receipt_hashes":["sha256:1111111111111111111111111111111111111111111111111111111111111111","sha256:2222222222222222222222222222222222222222222222222222222222222222","sha256:3333333333333333333333333333333333333333333333333333333333333333"],"metadata":{"10":"ten","2":"two","unicode":"é"}}"#;
const PATHS: &str = r#"[{"leaf_index":0,"leaf_hash":"sha256:58113413f3b154dd51c1b622201706be3b118e0bc46af10889d8aa814d53bd6d","steps":[{"sibling_hash":"sha256:9f1fbf64a36908b59ce656c7db2bcc2f602fd26f0955c26fb3502c285247323b","is_left_sibling":false},{"sibling_hash":"sha256:435f6494a0203e755ddbd26d548897560281a62931a3e4d11a1b7603ce31788b","is_left_sibling":false}],"root_hash":"sha256:2bebb038e7575990f7a25f099633a2030f3f30c009c7f8436f1b829051f36272"},{"leaf_index":1,"leaf_hash":"sha256:9f1fbf64a36908b59ce656c7db2bcc2f602fd26f0955c26fb3502c285247323b","steps":[{"sibling_hash":"sha256:58113413f3b154dd51c1b622201706be3b118e0bc46af10889d8aa814d53bd6d","is_left_sibling":true},{"sibling_hash":"sha256:435f6494a0203e755ddbd26d548897560281a62931a3e4d11a1b7603ce31788b","is_left_sibling":false}],"root_hash":"sha256:2bebb038e7575990f7a25f099633a2030f3f30c009c7f8436f1b829051f36272"},{"leaf_index":2,"leaf_hash":"sha256:5752665f864553e26c016547f0f0cf4787076d4e5182348a165c0f3a58758cc4","steps":[{"sibling_hash":"sha256:5752665f864553e26c016547f0f0cf4787076d4e5182348a165c0f3a58758cc4","is_left_sibling":false},{"sibling_hash":"sha256:1f6c2f75e9230e192c131fac2653c7f5ec698a942c56da47ed0eec0230b5b1fa","is_left_sibling":true}],"root_hash":"sha256:2bebb038e7575990f7a25f099633a2030f3f30c009c7f8436f1b829051f36272"}]"#;

fn fixture() -> (Value, VerifyingKey) {
    // This is public deterministic test material, never a product trust root.
    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let key = signing_key.verifying_key();
    let input: Value = serde_json::from_str(INPUT).unwrap();
    let proof_id = "proof-sdk-independent-vector";
    let mut transcript = b"vef_ed25519_merkle_transparency_v1:".to_vec();
    for field in [
        "vef-proof-service-v1",
        proof_id,
        COMMITMENT,
        ROOT,
        input["policy_hash"].as_str().unwrap(),
        input["chain_head_hash"].as_str().unwrap(),
        "trace-é",
    ] {
        transcript.extend_from_slice(&(field.len() as u64).to_le_bytes());
        transcript.extend_from_slice(field.as_bytes());
    }
    transcript.extend_from_slice(&10_000_u64.to_le_bytes());
    let signature = signing_key.sign(&transcript);
    (
        json!({
            "schema_version": VEF_SERVICE_PROOF_INPUT_SCHEMA,
            "service_input": input,
            "service_output": {
                "schema_version": "vef-proof-service-v1",
                "proof_id": proof_id,
                "backend_id": "ed25519_merkle_transparency_v1",
                "backend_version": "ed25519-merkle-transparency-v1",
                "input_commitment_hash": COMMITMENT,
                "proof_material": format!("ed25519_sig:{}", hex::encode(signature.to_bytes())),
                "generated_at_millis": 10_000,
                "verification_metadata": {
                    "algorithm": "ed25519-merkle-transparency-v1",
                    "proof_backend": "ed25519_merkle_transparency_v1",
                    "merkle_root": ROOT,
                    "merkle_leaf_count": "3",
                    "merkle_inclusion_proofs_json": PATHS,
                    "signer_public_key_hex": hex::encode(key.as_bytes()),
                },
                "trace_id": "trace-é",
            },
        }),
        key,
    )
}

fn rejected(value: &Value, key: &VerifyingKey) -> VefServiceProofError {
    verify_vef_service_proof(&serde_json::to_vec(value).unwrap(), key, COMMITMENT).unwrap_err()
}

#[test]
fn independent_utf8_commitment_and_odd_merkle_vector_verifies() {
    assert_eq!(INPUT.len(), 758);
    assert_eq!(vef_input_commitment(INPUT.as_bytes()).unwrap(), COMMITMENT);
    let (mut value, key) = fixture();
    value["service_input"]["policy_predicates"] = json!(["deny:network", "allow:fs", "allow:fs"]);
    let verified =
        verify_vef_service_proof(&serde_json::to_vec(&value).unwrap(), &key, COMMITMENT).unwrap();
    assert_eq!(verified.merkle_root, ROOT);
    assert_eq!(verified.receipt_count, 3);
    assert_eq!(
        (verified.receipt_start_index, verified.receipt_end_index),
        (7, 9)
    );
    assert!(verified.signature_verified);
    assert!(verified.receipt_inclusions_verified);
    assert!(verified.expected_input_matched);
    assert!(!verified.policy_compliance_verified);
    assert!(!verified.execution_verified);
    assert!(!verified.freshness_verified);
    let facts = serde_json::to_string(&verified).unwrap();
    assert!(!facts.contains("job-sdk-vector"));
    assert!(!facts.contains("trace-é"));
    assert!(!facts.contains("unicode"));
}

#[test]
fn signed_window_cannot_be_substituted_or_reanchored() {
    let (value, key) = fixture();
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        verify_vef_service_proof(&bytes, &key, &format!("sha256:{}", "00".repeat(32))),
        Err(VefServiceProofError::CommitmentMismatch)
    );
    let foreign = SigningKey::from_bytes(&[8_u8; 32]).verifying_key();
    assert_eq!(
        rejected(&value, &foreign),
        VefServiceProofError::SignerNotTrusted
    );
    let mut reanchored = value.clone();
    reanchored["service_output"]["verification_metadata"]["signer_public_key_hex"] =
        json!(hex::encode(foreign.as_bytes()));
    assert_eq!(
        rejected(&reanchored, &foreign),
        VefServiceProofError::SignatureInvalid
    );
    for malformed in [
        "",
        "sha256:00",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert_eq!(
            verify_vef_service_proof(&bytes, &key, malformed),
            Err(VefServiceProofError::ExpectedCommitmentInvalid)
        );
    }
}

#[test]
fn each_input_and_signature_field_is_bound() {
    let (original, key) = fixture();
    for (field, replacement) in [
        ("job_id", json!("job-other")),
        ("window_id", json!("window-other")),
        ("tier", json!("background")),
        ("trace_id", json!("trace-other")),
        ("checkpoint_id", json!(123)),
        ("checkpoint_commitment_hash", json!(ROOT)),
        ("chain_head_hash", json!(ROOT)),
        ("policy_hash", json!(ROOT)),
        ("policy_predicates", json!(["allow:anything"])),
        ("metadata", json!({"untrusted_secret": "do-not-reflect"})),
    ] {
        let mut altered = original.clone();
        altered["service_input"][field] = replacement;
        assert!(
            verify_vef_service_proof(&serde_json::to_vec(&altered).unwrap(), &key, COMMITMENT)
                .is_err(),
            "accepted changed input {field}"
        );
    }
    for (field, replacement) in [
        ("proof_id", json!("another-proof")),
        ("generated_at_millis", json!(10_001)),
    ] {
        let mut altered = original.clone();
        altered["service_output"][field] = replacement;
        assert_eq!(
            rejected(&altered, &key),
            VefServiceProofError::SignatureInvalid
        );
    }
    for signature in [
        "sha256:invalid".to_string(),
        format!("ed25519_sig:{}", "00".repeat(64)),
    ] {
        let mut altered = original.clone();
        altered["service_output"]["proof_material"] = json!(signature);
        assert!(
            verify_vef_service_proof(&serde_json::to_vec(&altered).unwrap(), &key, COMMITMENT)
                .is_err()
        );
    }
}

#[test]
fn merkle_positions_padding_and_path_lengths_are_enforced() {
    let (original, key) = fixture();
    let original_paths: Value = serde_json::from_str(PATHS).unwrap();
    for mutation in 0..7 {
        let mut paths = original_paths.clone();
        match mutation {
            0 => paths[0]["leaf_index"] = json!(2),
            1 => paths[2]["steps"][0]["is_left_sibling"] = json!(true),
            2 => paths[2]["steps"][0]["sibling_hash"] = paths[0]["leaf_hash"].clone(),
            3 => {
                paths[0]["steps"].as_array_mut().unwrap().pop();
            }
            4 => {
                let extra = paths[0]["steps"][0].clone();
                paths[0]["steps"].as_array_mut().unwrap().push(extra);
            }
            5 => {
                paths.as_array_mut().unwrap().swap(0, 1);
            }
            _ => paths[0]["root_hash"] = json!(COMMITMENT),
        }
        let mut altered = original.clone();
        altered["service_output"]["verification_metadata"]["merkle_inclusion_proofs_json"] =
            json!(serde_json::to_string(&paths).unwrap());
        assert_eq!(
            rejected(&altered, &key),
            VefServiceProofError::MerkleInvalid,
            "{mutation}"
        );
    }
    // Duplicate-last padding must not let a three-receipt proof stand in for four.
    let mut extended = original.clone();
    extended["service_input"]["receipt_end_index"] = json!(10);
    let last = extended["service_input"]["receipt_hashes"][2].clone();
    extended["service_input"]["receipt_hashes"]
        .as_array_mut()
        .unwrap()
        .push(last);
    assert_eq!(
        rejected(&extended, &key),
        VefServiceProofError::CommitmentMismatch
    );
}

#[test]
fn unauthenticated_backends_and_false_metadata_are_refused() {
    let (original, key) = fixture();
    for backend in [
        "hash_attestation_v1",
        "double_hash_attestation_v1",
        "unknown",
    ] {
        let mut altered = original.clone();
        altered["service_output"]["backend_id"] = json!(backend);
        assert_eq!(
            rejected(&altered, &key),
            VefServiceProofError::BackendUnsupported
        );
    }
    for (field, replacement) in [
        ("algorithm", "sha256"),
        ("proof_backend", "hash_attestation_v1"),
        ("merkle_leaf_count", "4"),
    ] {
        let mut altered = original.clone();
        altered["service_output"]["verification_metadata"][field] = json!(replacement);
        assert_eq!(rejected(&altered, &key), VefServiceProofError::InputInvalid);
    }
}

#[test]
fn ambiguous_json_and_unknown_fields_fail_closed() {
    let (original, key) = fixture();
    let bytes = serde_json::to_string(&original).unwrap();
    let duplicate = bytes.replacen(
        "\"schema_version\":",
        "\"schema_version\":\"ambiguous\",\"schema_version\":",
        1,
    );
    assert_eq!(
        verify_vef_service_proof(duplicate.as_bytes(), &key, COMMITMENT),
        Err(VefServiceProofError::JsonInvalid)
    );
    let mut inner_duplicate = original.clone();
    inner_duplicate["service_output"]["verification_metadata"]["merkle_inclusion_proofs_json"] =
        json!(PATHS.replacen(
            "\"leaf_index\":0",
            r#""leaf_index":0,"leaf_\u0069ndex":0"#,
            1
        ));
    assert_eq!(
        rejected(&inner_duplicate, &key),
        VefServiceProofError::JsonInvalid
    );
    let mut unknown = original.clone();
    unknown["service_input"]["injected_authority"] = json!(true);
    assert_eq!(rejected(&unknown, &key), VefServiceProofError::JsonInvalid);
}

#[test]
fn invalid_and_overflowing_windows_are_bounded() {
    let (original, key) = fixture();
    for (start, end) in [(0, u64::MAX), (9, 7), (0, 4096), (7, 8)] {
        let mut altered = original.clone();
        altered["service_input"]["receipt_start_index"] = json!(start);
        altered["service_input"]["receipt_end_index"] = json!(end);
        assert_eq!(rejected(&altered, &key), VefServiceProofError::InputInvalid);
    }
    let mut empty = original;
    empty["service_input"]["receipt_hashes"] = json!([]);
    assert_eq!(rejected(&empty, &key), VefServiceProofError::InputInvalid);
    assert_eq!(
        verify_vef_service_proof(
            &vec![b' '; MAX_VEF_SERVICE_PROOF_BYTES + 1],
            &key,
            COMMITMENT
        ),
        Err(VefServiceProofError::InputTooLarge)
    );
}

#[test]
fn cli_verifies_a_pinned_window_and_refuses_missing_pins_before_stdin() {
    let (value, key) = fixture();
    let key_hex = hex::encode(key.as_bytes());
    let mut child = Command::new(env!("CARGO_BIN_EXE_franken-verifier"))
        .args([
            "verify",
            "--format",
            "vef-service-proof",
            "--trusted-key-hex",
            &key_hex,
            "--expected-input-commitment",
            COMMITMENT,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&value).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["scope"], "authenticated_vef_receipt_window");
    assert_eq!(report["facts"]["receipt_start_index"], "7");
    assert_eq!(report["facts"]["generated_at_millis"], "10000");
    assert_eq!(report["facts"]["execution_verified"], false);
    let missing_pin = Command::new(env!("CARGO_BIN_EXE_franken-verifier"))
        .args([
            "verify",
            "--format",
            "vef-service-proof",
            "--trusted-key-hex",
            &key_hex,
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!missing_pin.status.success());
    let failure: Value = serde_json::from_slice(&missing_pin.stdout).unwrap();
    assert_eq!(failure["error"]["code"], "USAGE");
}
