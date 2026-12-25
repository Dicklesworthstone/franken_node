use anyhow::Context;
use assert_cmd::Command;
use frankenengine_node::ops::close_condition::MAX_CLOSE_CONDITION_CARGO_FILES;
#[cfg(feature = "engine")]
use frankenengine_node::ops::proof_carrying_evidence::ProofCarryingEffectsEvidence;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const CLOSE_CONDITION_RECEIPT_PREIMAGE_DOMAIN: &[u8] = b"close_condition_receipt_v1:";

fn write_fixture(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("fixture parent directory");
    }
    fs::write(path, contents).expect("fixture file");
}

fn write_test_signing_key(
    root: &Path,
    file_name: &str,
    seed_byte: u8,
) -> (std::path::PathBuf, ed25519_dalek::SigningKey) {
    let path = root.join(file_name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("signing key parent directory");
    }
    let seed = [seed_byte; 32];
    fs::write(&path, hex::encode(seed)).expect("signing key seed");
    (path, ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn fixture_root_with_ci_gate(include_ci_gate: bool) -> TempDir {
    let root = TempDir::new().expect("fixture root");
    write_fixture(
        &root.path().join("Cargo.toml"),
        r#"
[workspace]
members = ["crates/franken-node"]
"#,
    );
    // The L2 engine-boundary oracle (`check_engine_path_dependencies` ->
    // `validate_engine_dependency_path`, hardened under bd-3k70d) canonicalizes
    // each declared engine path dependency and requires it to (a) exist on disk
    // and (b) resolve to a directory ending in `franken_engine/crates/<crate>`.
    // The real workspace satisfies this with `../../../franken_engine/...`
    // because the sibling `franken_engine` checkout lives beside `franken_node`.
    // A bare `TempDir` has no such sibling, so we make the fixture self-contained
    // by materializing the engine crate directories INSIDE the TempDir and
    // pointing the path deps at them with a two-segment ascent. This keeps the
    // security check intact (no weakening of the production validator) while
    // making the GREEN fixture independent of the host's `$TMPDIR` layout.
    for engine_crate in ["franken-engine", "franken-extension-host"] {
        fs::create_dir_all(root.path().join("franken_engine/crates").join(engine_crate))
            .expect("fixture engine crate directory");
    }
    write_fixture(
        &root.path().join("crates/franken-node/Cargo.toml"),
        r#"
[package]
name = "fixture-franken-node"
version = "0.1.0"
edition = "2024"

[dependencies]
frankenengine-engine = { path = "../../franken_engine/crates/franken-engine" }
frankenengine-extension-host = { path = "../../franken_engine/crates/franken-extension-host" }
"#,
    );
    write_fixture(
        &root.path().join("crates/franken-node/src/lib.rs"),
        "pub fn fixture() -> bool { true }\n",
    );
    write_fixture(
        &root.path().join("docs/ENGINE_SPLIT_CONTRACT.md"),
        "franken_engine path dependencies MUST NOT be replaced by local engine crates.\n",
    );
    write_fixture(
        &root.path().join("docs/PRODUCT_CHARTER.md"),
        "Dual-oracle close condition requires all dimensions to be green.\n",
    );
    // bd-qr5i2.4: v1 declared-summary acceptance is retired, so the GREEN
    // baseline fixture carries v2 evidence with a genuine re-derivable
    // receipt chain built through the production API.
    write_v2_compatibility_fixture(
        root.path(),
        v2_proof_block(
            &l1_acceptance_chain_entries(),
            serde_json::json!(["fs.read", "fs.write", "http.request"]),
            3,
        ),
    );
    // bd-ry7d1: the gate also consumes the L1 verdict artifact and binds it
    // to the corpus copy, so the GREEN baseline writes both.
    write_bound_l1_verdict_fixture(root.path());
    // bd-reality-20260923-26n9r.50: L2 also consumes its committed verdict
    // artifact + mirror so it can never report GREEN when L2 is missing or RED.
    let l2 = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/oracle_gate/pass_v2");
    for file in ["l2_engine_boundary_verdict.json", "l2_engine_verdict.json"] {
        write_fixture(
            &root.path().join("artifacts/oracle").join(file),
            &fs::read_to_string(l2.join(file)).expect("L2 verdict fixture"),
        );
    }
    let log = "test262_language_slice_cases.jsonl";
    write_fixture(
        &root.path().join(log),
        &fs::read_to_string(l2.join(log)).expect("L2 case log fixture"),
    );
    if include_ci_gate {
        write_fixture(
            &root
                .path()
                .join("artifacts/section/10.N/gate_verdict/bd-1neb_section_gate.json"),
            r#"{
  "gate": "section_10n_verification",
  "checks": [
    {
      "check_id": "10N-ORACLE",
      "name": "Dual-Oracle Close Condition Gate",
      "status": "PASS"
    }
  ]
}"#,
        );
    }
    root
}

fn fixture_root() -> TempDir {
    fixture_root_with_ci_gate(true)
}

fn write_parity_only_compatibility_fixture(root: &Path) {
    write_fixture(
        &root.join("artifacts/13/compatibility_corpus_results.json"),
        r#"{
  "corpus": {
    "corpus_version": "compat-corpus-test"
  },
  "thresholds": {
    "overall_pass_rate_min_pct": 95.0
  },
  "totals": {
    "total_test_cases": 100,
    "passed_test_cases": 100,
    "failed_test_cases": 0,
    "errored_test_cases": 0,
    "skipped_test_cases": 0,
    "overall_pass_rate_pct": 100.0
  }
}"#,
    );
}

/// Proof-carrying host-effect evidence is fully valid (v2, genuine chain),
/// but the compatibility (lockstep parity) corpus is below the required
/// pass-rate threshold. Exercises the `proven-but-parity-RED => FAIL` arm of
/// the acceptance-bar conjunction.
fn write_proof_carrying_but_parity_red_compatibility_fixture(root: &Path) {
    let corpus = serde_json::json!({
        "corpus": { "corpus_version": "compat-corpus-test" },
        "thresholds": { "overall_pass_rate_min_pct": 95.0 },
        "totals": {
            "total_test_cases": 100,
            "passed_test_cases": 90,
            "failed_test_cases": 10,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
            "overall_pass_rate_pct": 90.0
        },
        "proof_carrying_effects": v2_proof_block(
            &l1_acceptance_chain_entries(),
            serde_json::json!(["fs.read", "fs.write", "http.request"]),
            3,
        )
    });
    write_fixture(
        &root.join("artifacts/13/compatibility_corpus_results.json"),
        &serde_json::to_string_pretty(&corpus).expect("corpus fixture render"),
    );
}

/// Neither leg of the conjunction is satisfied: the parity corpus has zero
/// test cases AND there is no proof-carrying host-effect evidence. Exercises the
/// `both-missing => FAIL` arm of the acceptance-bar conjunction.
fn write_unverified_and_unproven_compatibility_fixture(root: &Path) {
    write_fixture(
        &root.join("artifacts/13/compatibility_corpus_results.json"),
        r#"{
  "corpus": {
    "corpus_version": "compat-corpus-test"
  },
  "thresholds": {
    "overall_pass_rate_min_pct": 95.0
  },
  "totals": {
    "total_test_cases": 0,
    "passed_test_cases": 0,
    "failed_test_cases": 0,
    "errored_test_cases": 0,
    "skipped_test_cases": 0,
    "overall_pass_rate_pct": 0.0
  }
}"#,
    );
}

fn canonical_json_value(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).expect("scalar serialization")
        }
        Value::Array(items) => {
            let rendered = items
                .iter()
                .map(canonical_json_value)
                .collect::<Vec<_>>()
                .join(",");
            format!("[{rendered}]")
        }
        Value::Object(map) => {
            let mut entries = map.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(left, _)| *left);
            let rendered = entries
                .into_iter()
                .map(|(key, value)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("key serialization"),
                        canonical_json_value(value)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{rendered}}}")
        }
    }
}

fn close_condition_receipt_signed_preimage(canonical_json: &str) -> Vec<u8> {
    let canonical_len = u64::try_from(canonical_json.len()).unwrap_or(u64::MAX);
    let mut preimage = Vec::with_capacity(
        CLOSE_CONDITION_RECEIPT_PREIMAGE_DOMAIN
            .len()
            .saturating_add(std::mem::size_of::<u64>())
            .saturating_add(canonical_json.len()),
    );
    preimage.extend_from_slice(CLOSE_CONDITION_RECEIPT_PREIMAGE_DOMAIN);
    preimage.extend_from_slice(&canonical_len.to_le_bytes());
    preimage.extend_from_slice(canonical_json.as_bytes());
    preimage
}

#[test]
fn doctor_close_condition_writes_dual_oracle_receipt() {
    let root = fixture_root();
    let (signing_key_path, signing_key) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 41);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    let artifact_path = root
        .path()
        .join("artifacts/oracle/close_condition_receipt.json");
    let artifact_receipt: Value =
        serde_json::from_str(&fs::read_to_string(artifact_path).expect("receipt artifact"))
            .expect("artifact receipt must be JSON");

    assert_eq!(stdout_receipt, artifact_receipt);
    assert_eq!(
        stdout_receipt["schema_version"],
        "oracle-close-condition-receipt/v1"
    );
    assert_eq!(stdout_receipt["generated_at_utc"], "2026-02-21T00:00:00Z");
    assert_eq!(stdout_receipt["composite_verdict"], "GREEN");
    assert_eq!(stdout_receipt["L1_product_oracle"]["pass_rate_pct"], 98.0);
    assert_eq!(
        stdout_receipt["L2_engine_boundary_oracle"]["summary"]["failing_checks"],
        0
    );
    assert_eq!(
        stdout_receipt["release_policy_linkage"]["source"],
        "ci_gate_output"
    );

    let mut unsigned_receipt = stdout_receipt.clone();
    unsigned_receipt
        .as_object_mut()
        .expect("receipt must be object")
        .remove("tamper_evidence");
    let unsigned_canonical = canonical_json_value(&unsigned_receipt);
    let signed_preimage = close_condition_receipt_signed_preimage(&unsigned_canonical);
    let expected_hash = format!("sha256:{}", hex::encode(Sha256::digest(&signed_preimage)));
    assert_eq!(
        stdout_receipt["tamper_evidence"]["hash_scope"],
        "close_condition_receipt_v1_len_prefixed_core"
    );
    assert_eq!(stdout_receipt["tamper_evidence"]["sha256"], expected_hash);

    let signature = &stdout_receipt["tamper_evidence"]["signature"];
    assert_eq!(signature["algorithm"], "ed25519");
    assert_eq!(signature["key_source"], "cli");
    assert_eq!(signature["signing_identity"], "oracle-close-condition");
    assert_eq!(signature["trust_scope"], "oracle_close_condition");
    assert_eq!(
        signature["signed_payload_sha256"],
        expected_hash
            .strip_prefix("sha256:")
            .expect("expected prefixed hash")
    );
    assert_eq!(
        signature["public_key_hex"],
        hex::encode(signing_key.verifying_key().to_bytes())
    );
    assert_eq!(
        signature["key_id"],
        frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &signing_key.verifying_key()
        )
        .to_string()
    );

    let mut public_key_bytes = [0_u8; 32];
    hex::decode_to_slice(
        signature["public_key_hex"]
            .as_str()
            .expect("public key hex"),
        &mut public_key_bytes,
    )
    .expect("decode public key");
    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(&public_key_bytes).expect("verifying key");
    let mut signature_bytes = [0_u8; 64];
    hex::decode_to_slice(
        signature["signature_hex"].as_str().expect("signature hex"),
        &mut signature_bytes,
    )
    .expect("decode signature");
    frankenengine_verifier_sdk::bundle::verify_ed25519_signature(
        &verifying_key,
        &signed_preimage,
        &signature_bytes,
    )
    .expect("trusted oracle close-condition signature should verify");
    let typed_receipt: frankenengine_node::ops::close_condition::CloseConditionReceipt =
        serde_json::from_value(stdout_receipt.clone()).expect("typed close-condition receipt");
    frankenengine_node::ops::close_condition::verify_close_condition_receipt_signature(
        &typed_receipt,
        signature["key_id"].as_str().expect("key id"),
    )
    .expect("typed close-condition receipt verifier should accept trusted receipt");

    let mut tampered_receipt = unsigned_receipt;
    tampered_receipt["composite_verdict"] = Value::String("RED".to_string());
    let tampered_canonical = canonical_json_value(&tampered_receipt);
    let tampered_preimage = close_condition_receipt_signed_preimage(&tampered_canonical);
    assert!(
        frankenengine_verifier_sdk::bundle::verify_ed25519_signature(
            &verifying_key,
            &tampered_preimage,
            &signature_bytes,
        )
        .is_err(),
        "trusted oracle signature must reject tampered receipt core"
    );
}

#[test]
fn doctor_close_condition_reports_red_when_cargo_scan_exceeds_cap() {
    let root = fixture_root();
    for index in 0..MAX_CLOSE_CONDITION_CARGO_FILES {
        write_fixture(
            &root
                .path()
                .join(format!("overflow/member-{index}/Cargo.toml")),
            &format!(
                "[package]\nname = \"overflow-member-{index}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
            ),
        );
    }
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 61);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition should emit a red receipt instead of aborting: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    assert_eq!(receipt["composite_verdict"], "RED");
    assert!(
        receipt["failing_dimensions"]
            .as_array()
            .expect("failing dimensions")
            .iter()
            .any(|dimension| dimension.as_str() == Some("L2_engine_boundary_oracle"))
    );
    let checks = receipt["L2_engine_boundary_oracle"]["checks"]
        .as_array()
        .expect("split checks");
    let scan_check = checks
        .iter()
        .find(|check| check["id"].as_str() == Some("SPLIT-PATH-DEPS"))
        .expect("path dependency check");
    assert_eq!(scan_check["status"], "RED");
    assert_eq!(
        scan_check["details"]["error"],
        "close_condition_scan_limit_exceeded"
    );
    assert!(
        scan_check["details"]["detail"]
            .as_str()
            .expect("scan-limit detail")
            .contains("cargo-manifest scan exceeded limit")
    );
    assert!(
        receipt["L2_engine_boundary_oracle"]["blocking_findings"]
            .as_array()
            .expect("blocking findings")
            .iter()
            .any(|finding| finding.as_str() == Some("SPLIT-PATH-DEPS failed"))
    );
}

#[test]
fn doctor_close_condition_fails_l1_without_proof_carrying_effect_evidence() {
    let root = fixture_root();
    write_parity_only_compatibility_fixture(root.path());
    write_bound_l1_verdict_fixture(root.path());
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 62);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition should emit a red receipt instead of aborting: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    assert!(
        receipt["failing_dimensions"]
            .as_array()
            .expect("failing dimensions")
            .iter()
            .any(|dimension| dimension.as_str() == Some("L1_product_oracle"))
    );
    assert!(
        receipt["L1_product_oracle"]["blocking_findings"]
            .as_array()
            .expect("L1 blocking findings")
            .iter()
            .any(|finding| finding
                .as_str()
                .is_some_and(|text| text.contains("proof-carrying host-effect evidence missing"))),
        "L1 should fail closed on parity-only evidence: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"])
            .expect("L1 receipt should render")
    );
}

/// Acceptance-bar conjunction, `proven-but-parity-RED => FAIL` arm (bd-f5b04.2.4.1):
/// even with a fully valid proof-carrying host-effect chain, the L1 product oracle
/// must fail closed when the lockstep parity corpus is below threshold. The two legs
/// of the conjunction (parity-GREEN AND proof-carrying) are independently load-bearing.
#[test]
fn doctor_close_condition_fails_l1_when_proof_carrying_but_parity_red() {
    let root = fixture_root();
    write_proof_carrying_but_parity_red_compatibility_fixture(root.path());
    write_bound_l1_verdict_fixture(root.path());
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 63);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition should emit a red receipt instead of aborting: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    let findings = receipt["L1_product_oracle"]["blocking_findings"]
        .as_array()
        .expect("L1 blocking findings");
    assert!(
        findings.iter().any(|finding| finding
            .as_str()
            .is_some_and(|text| text.contains("pass rate") && text.contains("below required"))),
        "L1 must fail closed on parity-RED even with valid proof-carrying evidence: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"])
            .expect("L1 receipt should render")
    );
    assert!(
        !findings.iter().any(|finding| finding
            .as_str()
            .is_some_and(|text| text.contains("proof-carrying"))),
        "proof-carrying evidence is valid here; only the parity leg should fail: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"])
            .expect("L1 receipt should render")
    );
}

/// bd-reality-20260820-w0fc6.1: declaring GREEN on the L1 verdict artifact
/// while the corpus is below 95% is fail-closed, even if proofs exist.
#[test]
fn doctor_close_condition_fails_when_l1_verdict_declares_green_below_corpus_floor() {
    let root = fixture_root();
    write_proof_carrying_but_parity_red_compatibility_fixture(root.path());
    write_bound_l1_verdict_fixture(root.path());
    let path = root.path().join("artifacts/oracle/l1_product_verdict.json");
    let mut artifact: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("read bound verdict"))
            .expect("parse bound verdict");
    artifact["verdict"] = serde_json::json!("GREEN");
    fs::write(
        &path,
        serde_json::to_string_pretty(&artifact).expect("render lying GREEN"),
    )
    .expect("write lying GREEN");

    let receipt = run_close_condition_receipt(root.path(), 71);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    let findings = receipt["L1_product_oracle"]["blocking_findings"]
        .as_array()
        .expect("L1 blocking findings");
    assert!(
        findings.iter().any(|finding| finding.as_str().is_some_and(
            |text| text.contains("declares GREEN while compatibility corpus pass rate")
        )),
        "lying GREEN must be a blocking finding: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render L1")
    );
}

#[test]
fn doctor_close_condition_fails_when_public_corpus_pass_is_pending_backfill() {
    let root = fixture_root();
    write_proof_carrying_but_parity_red_compatibility_fixture(root.path());
    write_bound_l1_verdict_fixture(root.path());
    write_fixture(
        &root.path().join("artifacts/compat/corpus_pass.json"),
        r#"{
  "gate": "compat_corpus_pass_gate",
  "verdict": "pending",
  "metric": { "observed_pct": null, "target_pct": 95.0 },
  "notes": ["Backfilled 2026-05-21 from the reality-check bridge plan."]
}"#,
    );
    let receipt = run_close_condition_receipt(root.path(), 72);
    assert_eq!(receipt["composite_verdict"], "RED");
    let findings = receipt["L1_product_oracle"]["blocking_findings"]
        .as_array()
        .expect("L1 blocking findings");
    assert!(
        findings.iter().any(|finding| finding
            .as_str()
            .is_some_and(|text| text.contains("pending"))),
        "{findings:?}"
    );
    assert!(
        findings.iter().any(|finding| finding
            .as_str()
            .is_some_and(|text| text.contains("backfill"))),
        "{findings:?}"
    );
}

/// Acceptance-bar conjunction, `both-missing => FAIL` arm (bd-f5b04.2.4.1): when the
/// parity corpus carries zero test cases AND proof-carrying host-effect evidence is
/// absent, the L1 product oracle must fail closed and report BOTH missing legs.
#[test]
fn doctor_close_condition_fails_l1_when_both_parity_and_proof_missing() {
    let root = fixture_root();
    write_unverified_and_unproven_compatibility_fixture(root.path());
    write_bound_l1_verdict_fixture(root.path());
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 64);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition should emit a red receipt instead of aborting: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    let findings = receipt["L1_product_oracle"]["blocking_findings"]
        .as_array()
        .expect("L1 blocking findings");
    assert!(
        findings.iter().any(|finding| finding
            .as_str()
            .is_some_and(|text| text.contains("zero test cases"))),
        "parity leg must fail closed when the corpus is empty: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"])
            .expect("L1 receipt should render")
    );
    assert!(
        findings.iter().any(|finding| finding
            .as_str()
            .is_some_and(|text| text.contains("proof-carrying host-effect evidence missing"))),
        "proof-carrying leg must fail closed when evidence is absent: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"])
            .expect("L1 receipt should render")
    );
}

#[test]
fn doctor_parent_json_close_condition_emits_receipt_json_not_human() {
    let root = fixture_root();
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 61);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "--json",
            "close-condition",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor --json close-condition should run");

    assert!(
        output.status.success(),
        "doctor --json close-condition failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let receipt: Value =
        serde_json::from_str(stdout.trim()).expect("parent --json must emit JSON on stdout");
    assert_eq!(
        receipt["schema_version"],
        "oracle-close-condition-receipt/v1"
    );
    assert!(
        !stdout.contains("doctor close-condition: verdict="),
        "parent --json must not emit the human close-condition line: {stdout}"
    );
}

#[test]
fn doctor_close_condition_requires_trusted_signing_key() -> anyhow::Result<()> {
    let root = fixture_root();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
        .args(["doctor", "close-condition", "--json"])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        !output.status.success(),
        "doctor close-condition should fail closed without a trusted key"
    );
    // --json failures are the doctor-error-cli envelope on stdout (99b80878b).
    let error = json_error_message(&output)?;
    assert!(
        error.contains("no signing key was configured"),
        "unexpected error: {error}"
    );
    Ok(())
}

fn json_error_message(output: &std::process::Output) -> anyhow::Result<String> {
    let report: Value = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "Expected a JSON error envelope on stdout. stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    assert_eq!(report["schema_version"], "franken-node/doctor-error-cli/v1");
    assert_eq!(report["ok"], false);
    Ok(report["error"]
        .as_str()
        .context("missing error string")?
        .to_owned())
}

/// bd-9zrqh: the dual-oracle VERDICT is a diagnostic and must not require
/// Ed25519 material. Without a signing key and without `--json` (no receipt
/// export requested), close-condition prints the verdict-only report,
/// succeeds, and writes no receipt artifact.
#[test]
fn doctor_close_condition_prints_verdict_without_signing_key() {
    let root = fixture_root();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
        .args(["doctor", "close-condition"])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "verdict-only diagnostics must not require a signing key: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("verdict-only diagnostics"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        !root
            .path()
            .join("artifacts/oracle/close_condition_receipt.json")
            .exists(),
        "verdict-only diagnostics must not write a receipt artifact"
    );
}

#[test]
fn doctor_close_condition_fails_closed_when_release_policy_ci_output_is_missing()
-> anyhow::Result<()> {
    let root = fixture_root_with_ci_gate(false);
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 52);
    let signing_key_path = signing_key_path.display().to_string();
    let receipt_path = root
        .path()
        .join("artifacts/oracle/close_condition_receipt.json");
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        !output.status.success(),
        "doctor close-condition should fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let error = json_error_message(&output)?;
    assert!(
        error.contains("failed generating close-condition receipt"),
        "unexpected error: {error}"
    );
    assert!(
        error.contains("release-policy CI output not accessible"),
        "unexpected error: {error}"
    );
    assert!(
        !error.contains("placeholder_schema"),
        "error should not mention placeholder linkage fallback: {error}"
    );
    assert!(
        !receipt_path.exists(),
        "close-condition receipt must not be emitted without release-policy data"
    );
    // stdout carries only the ok:false error envelope checked above; no
    // receipt or verdict may leak on a fail-closed linkage outage.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("oracle-close-condition-receipt") && !stdout.contains("\"verdict\""),
        "no receipt or verdict on fail-closed linkage outage: {stdout}"
    );
    Ok(())
}

/// Acceptance-bar event stream, PASS arm (bd-f5b04.2.4.1): with parity AND
/// proof-carrying evidence both verified, `--structured-logs-jsonl` must emit
/// the stable FN-ACCEPT-001 (evaluated) then FN-ACCEPT-002 (PASS) codes on
/// stderr, carrying the operator-supplied trace id.
#[test]
fn doctor_close_condition_structured_logs_emit_acceptance_pass_codes() {
    let root = fixture_root();
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 71);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "--structured-logs-jsonl",
            "--trace-id",
            "accept-e2e-pass",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    assert_eq!(receipt["composite_verdict"], "GREEN");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let events: Vec<Value> = stderr
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).expect("stderr JSONL event"))
        .collect();
    let codes: Vec<&str> = events
        .iter()
        .filter_map(|event| event["event_code"].as_str())
        .collect();
    assert_eq!(
        codes,
        vec!["FN-ACCEPT-001", "FN-ACCEPT-002"],
        "unexpected acceptance event stream: {stderr}"
    );
    for event in &events {
        assert_eq!(event["trace_id"], "accept-e2e-pass", "{stderr}");
        assert_eq!(event["surface"], "CLI-DOCTOR-CLOSE-CONDITION", "{stderr}");
        assert_eq!(event["timestamp"], "2026-02-21T00:00:00Z", "{stderr}");
    }
    assert_eq!(events[1]["level"], "info", "{stderr}");
}

/// Acceptance-bar event stream, FAIL-CLOSED arm (bd-f5b04.2.4.1): a
/// parity-GREEN-but-unproven operation set must emit FN-ACCEPT-003
/// (fail-closed, naming the failing dimension) plus one FN-ACCEPT-004 per
/// blocking finding — the event stream a SIEM pins to catch a regression
/// that drops proof-carrying receipts while parity stays green.
#[test]
fn doctor_close_condition_structured_logs_emit_fail_closed_codes() {
    let root = fixture_root();
    write_parity_only_compatibility_fixture(root.path());
    write_bound_l1_verdict_fixture(root.path());
    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 72);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "--structured-logs-jsonl",
            "--trace-id",
            "accept-e2e-fail",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        output.status.success(),
        "doctor close-condition should emit a red receipt instead of aborting: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let receipt: Value =
        serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON");
    assert_eq!(receipt["composite_verdict"], "RED");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let events: Vec<Value> = stderr
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).expect("stderr JSONL event"))
        .collect();
    let codes: Vec<&str> = events
        .iter()
        .filter_map(|event| event["event_code"].as_str())
        .collect();
    assert_eq!(codes[0], "FN-ACCEPT-001", "{stderr}");
    assert_eq!(codes[1], "FN-ACCEPT-003", "{stderr}");
    assert!(
        codes[2..].iter().all(|code| *code == "FN-ACCEPT-004"),
        "every trailing event must be a blocking finding: {stderr}"
    );
    assert!(
        events[1]["message"]
            .as_str()
            .is_some_and(|message| message.contains("L1_product_oracle")),
        "fail-closed event must name the failing dimension: {stderr}"
    );
    assert_eq!(events[1]["level"], "error", "{stderr}");
    assert!(
        events[2..].iter().any(|event| event["message"]
            .as_str()
            .is_some_and(|message| message.contains("proof-carrying"))),
        "blocking findings must surface the missing proof-carrying leg: {stderr}"
    );
    for event in &events {
        assert_eq!(event["trace_id"], "accept-e2e-fail", "{stderr}");
    }
}

// ── proof_carrying_effects v2: gate re-derives the embedded chain (bd-qr5i2.1) ──

/// Build a REAL effect-receipt chain covering the three L1 acceptance
/// subjects through the production chain API (no hand-written hashes), so
/// the e2e fixtures carry evidence the gate can actually re-derive.
fn l1_acceptance_chain_entries()
-> Vec<frankenengine_node::runtime::effect_receipt::EffectReceiptChainEntry> {
    use frankenengine_node::runtime::effect_receipt::{
        EffectKind, EffectReceipt, EffectReceiptChain,
    };
    use frankenengine_node::storage::cas::content_hash;

    let mut chain = EffectReceiptChain::new();
    for (seq, kind) in [
        (0_u64, EffectKind::FsRead),
        (1, EffectKind::FsWrite),
        (2, EffectKind::HttpRequest),
    ] {
        let receipt = EffectReceipt::allowed(
            seq,
            "acceptance-evidence-v2-e2e",
            kind,
            "cap-l1-acceptance",
            content_hash(b"pre-state"),
            content_hash(b"args"),
            content_hash(b"result"),
            content_hash(b"post-state"),
            1_774_000_000_000,
        );
        chain.append(receipt).expect("append acceptance receipt");
    }
    chain.entries().to_vec()
}

/// bd-qr5i2.3: cross-language parity pin. The Python CI gate
/// (`scripts/check_oracle_close_condition.py`) re-implements the canonical
/// receipt/chain hash preimages so it can re-derive v2 evidence
/// independently. Both implementations must produce EXACTLY these constants
/// for the deterministic chain built by `l1_acceptance_chain_entries` — the
/// same constants are asserted by
/// `tests/test_check_oracle_close_condition.py::test_parity_pin_hashes`, so
/// any preimage drift breaks exactly one suite immediately and names the
/// divergent side.
#[test]
fn effect_receipt_hash_cross_language_parity_pin_bd_qr5i2_3() {
    let entries = l1_acceptance_chain_entries();
    assert_eq!(
        entries[0].receipt_hash,
        "sha256:4c95c6f0ba9a43d07dbf8646b3876e1588873165b1ee91862490fc4bf4939979",
        "receipt-hash preimage drifted from the Python gate's implementation"
    );
    assert_eq!(
        entries[2].chain_hash,
        "sha256:ff29fcb4bbbff4bcd338d6b7bdaa2a9f137de11990190aebc841feb034c1b3c1",
        "chain-hash preimage drifted from the Python gate's implementation"
    );
}

/// bd-ihusm: the corpus result-digest algorithm must byte-match the Python
/// gate (`scripts/check_compatibility_corpus_pass_gate.py`). This vector +
/// digest is pinned identically on both sides; drift on either fails.
#[test]
fn ccg_result_digest_cross_language_pin_bd_ihusm() {
    let vector = vec![
        serde_json::json!({
            "test_id": "tc::fs::0001", "api_family": "fs", "band": "core",
            "risk_band": "critical", "status": "pass"
        }),
        serde_json::json!({
            "test_id": "tc::http::0002", "api_family": "http", "band": "high-value",
            "risk_band": "high", "status": "fail"
        }),
    ];
    let expected = "sha256:06e98e8bb825890faefa66f04c5e9682ed86738c3eac75725db7f636881257b0";
    let digest =
        frankenengine_node::ops::close_condition::compute_compatibility_corpus_result_digest(
            &vector,
        );
    assert_eq!(digest, expected, "digest drifted from the Python gate");
    // Order-independent: the digest sorts rows before hashing.
    let reversed: Vec<Value> = vector.iter().rev().cloned().collect();
    assert_eq!(
        frankenengine_node::ops::close_condition::compute_compatibility_corpus_result_digest(
            &reversed
        ),
        expected,
        "digest must be independent of per_test_results insertion order"
    );
}

#[test]
fn ccg_runtime_observation_digest_cross_language_pin_bd_2djfa_4() {
    let empty_digest = format!("sha256:{}", hex::encode(Sha256::digest([])));
    let observation = |elapsed_ms| {
        serde_json::json!({
            "stdout_digest": empty_digest.clone(),
            "stderr_digest": empty_digest.clone(),
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": false,
            "stderr_truncated": false,
            "exit_code": 0,
            "termination_kind": "exited",
            "timed_out": false,
            "elapsed_ms": elapsed_ms,
        })
    };
    let rows = vec![serde_json::json!({
        "test_id": "synthetic::0000",
        "api_family": "buffer",
        "band": "core",
        "risk_band": "critical",
        "status": "pass",
        "runtime_observations": {
            "bun": observation(1),
            "franken-engine-native": observation(2),
        },
    })];
    let result_digest =
        frankenengine_node::ops::close_condition::compute_compatibility_corpus_result_digest(&rows);
    assert_eq!(
        result_digest,
        "sha256:bef4696695c64de2faa63b843567054d445da98e62f969485aa8137b5002789a"
    );
    let runtime_versions = BTreeMap::from([
        ("bun".to_string(), "1.3.14-test".to_string()),
        (
            "franken-engine-native".to_string(),
            "0.1.0-test".to_string(),
        ),
    ]);
    let digest = frankenengine_node::ops::close_condition::compute_compatibility_corpus_runtime_observations_digest(
        &rows,
        frankenengine_node::ops::close_condition::COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
        &result_digest,
        "dyad",
        &runtime_versions,
    )
    .expect("runtime observation digest");
    assert_eq!(
        digest, "sha256:1ab42659e6407b492f5f57af96cf5fece52a61573d47e39c18c668c182ffe47e",
        "runtime observation digest drifted from the Python gate"
    );
}

/// bd-ihusm: a corpus whose provenance is authored/synthesized must fail the
/// L1 leg closed even when every other leg is valid — synthesized totals can
/// never satisfy the ship gate.
#[test]
fn doctor_close_condition_fails_l1_on_authored_corpus_provenance_bd_ihusm() {
    let root = fixture_root();
    // Start from the valid GREEN baseline, then flip provenance to the
    // explicitly non-operational "authored" label.
    let corpus_path = root
        .path()
        .join("artifacts/13/compatibility_corpus_results.json");
    let mut corpus: Value =
        serde_json::from_str(&fs::read_to_string(&corpus_path).expect("read baseline corpus"))
            .expect("parse baseline corpus");
    corpus["corpus"]["provenance"] = serde_json::json!("authored-fixture-expectations");
    write_fixture(
        &corpus_path,
        &serde_json::to_string_pretty(&corpus).expect("render corpus"),
    );

    let receipt = run_close_condition_receipt(root.path(), 91);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    assert_eq!(
        receipt["L1_product_oracle"]["corpus_provenance"], "authored-fixture-expectations",
        "the honest provenance must be surfaced on the oracle output"
    );
    assert!(
        l1_blocking_findings_contain(&receipt, "is not a genuine oracle run"),
        "L1 must refuse authored provenance: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// bd-ihusm: deterministic per-test results for a valid oracle-run corpus
/// fixture (the first `passed` records pass, the rest fail). Real fixtures
/// carry these so the L1 leg can re-derive the pass rate and verify the digest.
fn online_per_test_results(passed: u64, failed: u64) -> Vec<Value> {
    let empty_digest = format!("sha256:{}", hex::encode(Sha256::digest([])));
    (0..passed + failed)
        .map(|index| {
            let observation = serde_json::json!({
                "stdout_digest": empty_digest.clone(),
                "stderr_digest": empty_digest.clone(),
                "stdout_bytes": 0,
                "stderr_bytes": 0,
                "stdout_truncated": false,
                "stderr_truncated": false,
                "exit_code": 0,
                "termination_kind": "exited",
                "timed_out": false,
                "elapsed_ms": index + 1,
            });
            serde_json::json!({
                "test_id": format!("tc::fs::{index:04}"),
                "api_family": "fs",
                "band": "core",
                "risk_band": "critical",
                "status": if index < passed { "pass" } else { "fail" },
                "runtime_observations": {
                    "bun": observation.clone(),
                    "franken-engine-native": observation,
                },
            })
        })
        .collect()
}

/// Synthetic observations for reader tests. Only the release fixture has a
/// captured input tree and a Node reference in addition to Bun.
fn online_corpus_meta(per_tests: &[Value], release_version: Option<&str>) -> Value {
    let result_digest =
        frankenengine_node::ops::close_condition::compute_compatibility_corpus_result_digest(
            per_tests,
        );
    let mut runtime_versions = BTreeMap::from([
        ("bun".to_string(), "1.3.14-test".to_string()),
        (
            "franken-engine-native".to_string(),
            "0.1.0-test".to_string(),
        ),
    ]);
    let topology = if release_version.is_some() {
        runtime_versions.insert("node".to_string(), "v22.14.0-test".to_string());
        "triad"
    } else {
        "dyad"
    };
    let references: Vec<_> = runtime_versions
        .iter()
        .filter(|(id, _)| id.as_str() != "franken-engine-native")
        .map(|(id, version)| {
            serde_json::json!({
                "runtime_id": id, "runtime_name": id, "version": version, "is_reference": true,
            })
        })
        .collect();
    let observations_digest = frankenengine_node::ops::close_condition::compute_compatibility_corpus_runtime_observations_digest(
        per_tests,
        frankenengine_node::ops::close_condition::COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
        &result_digest,
        topology,
        &runtime_versions,
    )
    .expect("fixture runtime observations digest");
    serde_json::json!({
        "corpus_version": release_version.unwrap_or("compat-corpus-test"),
        "provenance": frankenengine_node::ops::close_condition::COMPATIBILITY_CORPUS_ONLINE_PROVENANCE,
        "result_digest": result_digest,
        "runtime_observations_schema_version": frankenengine_node::ops::close_condition::COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
        "runtime_observations_digest": observations_digest,
        "lockstep_topology": topology,
        "reference_runtimes": references,
        "product_runtime": {
            "runtime_id": "franken-engine-native",
            "runtime_name": "franken-engine-native",
            "version": "0.1.0-test",
            "is_reference": false,
        },
    })
}

/// Write a green-parity corpus fixture whose `proof_carrying_effects` block
/// is the supplied v2 evidence object.
fn write_v2_compatibility_fixture(root: &Path, proof_carrying_effects: Value) {
    let per_tests = online_per_test_results(98, 2);
    let corpus = serde_json::json!({
        "corpus": online_corpus_meta(&per_tests, None),
        "thresholds": { "overall_pass_rate_min_pct": 95.0 },
        "totals": {
            "total_test_cases": 100,
            "passed_test_cases": 98,
            "failed_test_cases": 2,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
            "overall_pass_rate_pct": 98.0
        },
        "per_test_results": per_tests,
        "proof_carrying_effects": proof_carrying_effects
    });
    write_fixture(
        &root.join("artifacts/13/compatibility_corpus_results.json"),
        &serde_json::to_string_pretty(&corpus).expect("corpus fixture render"),
    );
}

fn v2_proof_block(
    entries: &[frankenengine_node::runtime::effect_receipt::EffectReceiptChainEntry],
    verified_subjects: Value,
    effect_receipts_verified: u64,
) -> Value {
    serde_json::json!({
        "schema_version": "franken-node/l1-proof-carrying-effects/v2",
        "required_subjects": ["fs.read", "fs.write", "http.request"],
        "verified_subjects": verified_subjects,
        "effect_receipts_verified": effect_receipts_verified,
        "invalid_receipts": 0,
        "receipt_chain_verified": true,
        "receipt_chain_entries": entries
    })
}

// ── bd-ry7d1: the L1 verdict artifact (lockstep leg + corpus binding) ──

/// A lockstep verdict block whose embedded report is built through the REAL
/// nversion-oracle API (two distinct runtimes, one agreeing check, zero
/// divergences) — internally consistent, so the gate's re-derivation accepts
/// it.
fn l1_lockstep_verdict_block() -> Value {
    use frankenengine_node::runtime::nversion_oracle::{
        BoundaryScope, RuntimeEntry, RuntimeOracle,
    };

    let mut oracle = RuntimeOracle::new("l1-lockstep:doctor-e2e", 100);
    oracle
        .register_runtime(RuntimeEntry {
            runtime_id: "bun".to_string(),
            runtime_name: "bun".to_string(),
            version: "1.0-fixture".to_string(),
            is_reference: true,
        })
        .expect("register bun leg");
    oracle
        .register_runtime(RuntimeEntry {
            runtime_id: "franken-engine-native".to_string(),
            runtime_name: "franken-engine-native".to_string(),
            version: "0.1-fixture".to_string(),
            is_reference: false,
        })
        .expect("register franken leg");
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert("bun".to_string(), b"l1-lockstep:ok\n".to_vec());
    outputs.insert(
        "franken-engine-native".to_string(),
        b"l1-lockstep:ok\n".to_vec(),
    );
    oracle
        .run_cross_check(
            "l1-lockstep:doctor-e2e:check-0",
            BoundaryScope::IO,
            b"guest-src",
            &outputs,
        )
        .expect("cross check");
    let report = oracle.generate_report(1_774_000_000);
    serde_json::json!({
        "schema_version": "franken-node/l1-lockstep-verdict/v1",
        "trace_id": report.trace_id,
        "produced_at": "2026-07-10T00:00:00+00:00",
        "producer": "doctor-close-condition-e2e",
        "guest_program_content_hash":
            frankenengine_node::storage::cas::content_hash(b"guest-src").as_str(),
        "runtimes": report.runtimes.keys().cloned().collect::<Vec<_>>(),
        "oracle_verdict": report.verdict.label(),
        "checks_total": report.checks.len(),
        "divergence_count": report.divergences.len(),
        "report": report,
    })
}

/// Write the L1 product verdict artifact BOUND to the current corpus fixture:
/// its `proof_carrying_effects` copy is read back from
/// `artifacts/13/compatibility_corpus_results.json`, so the gate's cross-file
/// binding holds by construction. Call after (re)writing the corpus fixture.
fn write_bound_l1_verdict_fixture(root: &Path) {
    let corpus: Value = serde_json::from_str(
        &fs::read_to_string(root.join("artifacts/13/compatibility_corpus_results.json"))
            .expect("corpus fixture must exist before binding the verdict artifact"),
    )
    .expect("parse corpus fixture");
    let mut evidence = serde_json::Map::new();
    if let Some(proof) = corpus.get("proof_carrying_effects") {
        evidence.insert("proof_carrying_effects".to_string(), proof.clone());
    }
    evidence.insert("lockstep_verdict".to_string(), l1_lockstep_verdict_block());
    let pass_rate = corpus
        .pointer("/totals/overall_pass_rate_pct")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let required = corpus
        .pointer("/thresholds/overall_pass_rate_min_pct")
        .and_then(Value::as_f64)
        .unwrap_or(95.0);
    let verdict = if pass_rate >= required {
        "GREEN"
    } else {
        "RED"
    };
    let artifact = serde_json::json!({
        "dimension": "l1_product",
        "verdict": verdict,
        "owner_track": "10.2",
        "timestamp": "2026-07-10T00:00:00+00:00",
        "evidence": Value::Object(evidence),
    });
    write_fixture(
        &root.join("artifacts/oracle/l1_product_verdict.json"),
        &serde_json::to_string_pretty(&artifact).expect("render verdict artifact"),
    );
    write_fixture(
        &root.join("artifacts/compat/corpus_pass.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "gate": "compat_corpus_pass_gate",
            "verdict": verdict,
            "timestamp": "2026-08-20T00:00:00Z",
            "owner_track": "10.2",
            "metric": {
                "name": "targeted_compatibility_corpus_pass_rate",
                "target_pct": required,
                "observed_pct": pass_rate,
                "passed": pass_rate >= required,
            },
            "notes": [],
        }))
        .expect("render corpus_pass artifact"),
    );
}

#[test]
fn doctor_close_condition_rejects_rehashed_pass_after_signal() {
    let root = fixture_root();
    let control = run_close_condition_receipt(root.path(), 53);
    assert_eq!(control["composite_verdict"], "GREEN");

    let log = root.path().join("test262_language_slice_cases.jsonl");
    let raw = fs::read_to_string(&log).expect("case log");
    let (first, rest) = raw.split_once('\n').expect("two cases");
    let mut row: Value = serde_json::from_str(first).expect("first case");
    assert_eq!(row["franken_pass"], true);
    row["franken_exit_code"] = Value::from(-9);
    let changed = format!("{row}\n{rest}");
    write_fixture(&log, &changed);
    let digest = hex::encode(Sha256::digest(changed.as_bytes()));
    for file in ["l2_engine_boundary_verdict.json", "l2_engine_verdict.json"] {
        let path = root.path().join("artifacts/oracle").join(file);
        let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        doc["evidence"]["case_log_sha256"] = Value::from(digest.as_str());
        write_fixture(&path, &doc.to_string());
    }

    let receipt = run_close_condition_receipt(root.path(), 53);
    let l2 = &receipt["L2_engine_boundary_oracle"];
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "GREEN");
    assert_eq!(receipt["release_policy_linkage"]["verdict"], "GREEN");
    assert_eq!(l2["summary"]["passing_checks"], 4);
    assert_eq!(l2["verdict"], "RED");
    assert_eq!(receipt["composite_verdict"], "RED");
    assert!(l2["blocking_findings"].as_array().is_some_and(|findings| {
        findings.iter().any(|finding| {
            finding
                .as_str()
                .is_some_and(|s| s.contains("positive pass without exit 0"))
        })
    }));
}

#[test]
fn doctor_close_condition_rejects_a_single_changed_l2_digest_byte() {
    let root = fixture_root();
    let control = run_close_condition_receipt(root.path(), 52);
    assert_eq!(control["composite_verdict"], "GREEN");
    // Both copies agree, so rejection must come from the underlying log.
    for file in ["l2_engine_boundary_verdict.json", "l2_engine_verdict.json"] {
        let path = root.path().join("artifacts/oracle").join(file);
        let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let hash = &mut doc["evidence"]["case_log_sha256"];
        let mut changed = hash.as_str().unwrap().to_owned();
        let replacement = if changed.starts_with('0') { "1" } else { "0" };
        changed.replace_range(..1, replacement);
        *hash = Value::String(changed);
        write_fixture(&path, &doc.to_string());
    }

    let output = Command::cargo_bin("franken-node")
        .expect("franken-node binary")
        .current_dir(root.path())
        .args([
            "doctor",
            "--structured-logs-jsonl",
            "--trace-id",
            "l2-pin-drift",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            ".franken-node/keys/oracle-close.key",
        ])
        .output()
        .expect("run signed diagnostic");
    assert!(output.status.success(), "{output:?}");
    let receipt: Value = serde_json::from_slice(&output.stdout).expect("signed receipt");
    let l2 = &receipt["L2_engine_boundary_oracle"];
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "GREEN");
    assert_eq!(receipt["release_policy_linkage"]["verdict"], "GREEN");
    assert_eq!(l2["summary"]["passing_checks"], 4);
    assert_eq!(l2["verdict"], "RED");
    assert_eq!(receipt["composite_verdict"], "RED");
    let events: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).expect("JSONL event"))
        .collect();
    assert!(events.iter().any(|e| e["event_code"] == "FN-ACCEPT-003"));
    assert!(events.iter().any(|e| {
        e["event_code"] == "FN-ACCEPT-004"
            && e["trace_id"] == "l2-pin-drift"
            && e["message"]
                .as_str()
                .is_some_and(|s| s.contains("case_log_sha256"))
    }));
}

fn run_close_condition_receipt(root: &Path, seed: u8) -> Value {
    let (signing_key_path, _) =
        write_test_signing_key(root, ".franken-node/keys/oracle-close.key", seed);
    let signing_key_path = signing_key_path.display().to_string();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root)
        .env(
            "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC",
            "2026-02-21T00:00:00Z",
        )
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");
    assert!(
        output.status.success(),
        "doctor close-condition should emit a receipt instead of aborting: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout receipt must be JSON")
}

fn l1_blocking_findings_contain(receipt: &Value, needle: &str) -> bool {
    receipt["L1_product_oracle"]["blocking_findings"]
        .as_array()
        .expect("L1 blocking findings")
        .iter()
        .any(|finding| finding.as_str().is_some_and(|text| text.contains(needle)))
}

/// bd-qr5i2.4: v1 declared-summary evidence is retired — a fully-populated
/// v1 block that used to pass now fails closed with an unsupported-schema
/// finding pointing the operator at the producer CLI.
#[test]
fn doctor_close_condition_refuses_retired_v1_evidence() {
    let root = fixture_root();
    write_v2_compatibility_fixture(
        root.path(),
        serde_json::json!({
            "schema_version": "franken-node/l1-proof-carrying-effects/v1",
            "required_subjects": ["fs.read", "fs.write", "http.request"],
            "verified_subjects": ["fs.read", "fs.write", "http.request"],
            "effect_receipts_verified": 3,
            "invalid_receipts": 0,
            "receipt_chain_verified": true
        }),
    );
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 77);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "is unsupported"),
        "retired v1 evidence must fail closed with the unsupported-schema finding: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// GREEN arm: v2 evidence with a genuine, re-derivable receipt chain covering
/// all three acceptance subjects passes the gate end-to-end.
#[test]
fn doctor_close_condition_passes_l1_with_v2_rederived_receipt_chain() {
    let root = fixture_root();
    let entries = l1_acceptance_chain_entries();
    write_v2_compatibility_fixture(
        root.path(),
        v2_proof_block(
            &entries,
            serde_json::json!(["fs.read", "fs.write", "http.request"]),
            3,
        ),
    );
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 71);
    assert_eq!(
        receipt["composite_verdict"],
        "GREEN",
        "v2 evidence with a valid re-derived chain must be GREEN: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "GREEN");
}

/// Tamper arm: flipping one recorded receipt hash breaks re-derivation even
/// though every declared summary field still claims success.
#[test]
fn doctor_close_condition_fails_l1_when_v2_chain_entry_tampered() {
    let root = fixture_root();
    let mut entries = l1_acceptance_chain_entries();
    let mut tampered = entries[1].receipt_hash.clone();
    let flipped = if tampered.ends_with('0') { '1' } else { '0' };
    tampered.pop();
    tampered.push(flipped);
    entries[1].receipt_hash = tampered;
    write_v2_compatibility_fixture(
        root.path(),
        v2_proof_block(
            &entries,
            serde_json::json!(["fs.read", "fs.write", "http.request"]),
            3,
        ),
    );
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 72);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "failed re-derivation"),
        "tampered chain must surface a re-derivation finding: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// Mismatch arm: the chain is genuine but the declared summary overstates the
/// verified receipt count — the gate must refuse the artifact that lies about
/// its own evidence.
#[test]
fn doctor_close_condition_fails_l1_when_v2_declared_count_inflated() {
    let root = fixture_root();
    let entries = l1_acceptance_chain_entries();
    write_v2_compatibility_fixture(
        root.path(),
        v2_proof_block(
            &entries,
            serde_json::json!(["fs.read", "fs.write", "http.request"]),
            4,
        ),
    );
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 73);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "does not match re-derived 3"),
        "inflated declared count must surface a mismatch finding: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// Missing-subject arm: an honestly-declared chain that only covers the fs
/// subjects still fails the acceptance requirements on the derived values.
#[test]
fn doctor_close_condition_fails_l1_when_v2_chain_missing_http_subject() {
    use frankenengine_node::runtime::effect_receipt::{
        EffectKind, EffectReceipt, EffectReceiptChain,
    };
    use frankenengine_node::storage::cas::content_hash;

    let root = fixture_root();
    let mut chain = EffectReceiptChain::new();
    for (seq, kind) in [(0_u64, EffectKind::FsRead), (1, EffectKind::FsWrite)] {
        let receipt = EffectReceipt::allowed(
            seq,
            "acceptance-evidence-v2-e2e",
            kind,
            "cap-l1-acceptance",
            content_hash(b"pre-state"),
            content_hash(b"args"),
            content_hash(b"result"),
            content_hash(b"post-state"),
            1_774_000_000_000,
        );
        chain.append(receipt).expect("append acceptance receipt");
    }
    write_v2_compatibility_fixture(
        root.path(),
        v2_proof_block(
            chain.entries(),
            serde_json::json!(["fs.read", "fs.write"]),
            2,
        ),
    );
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 74);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "missing subject http.request"),
        "missing http.request evidence must fail closed: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
    assert!(
        l1_blocking_findings_contain(&receipt, "below required 3"),
        "derived receipt count below the floor must fail closed: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

// ── bd-qr5i2.2: real-run producer → re-deriving v2 gate, the full loop ──

#[cfg(feature = "engine")]
fn produce_proof_carrying_effects_evidence_via_product_cli() -> ProofCarryingEffectsEvidence {
    let work = TempDir::new().expect("isolated product CLI working directory");
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(work.path())
        .args(["ops", "proof-carrying-evidence", "--json"])
        .output()
        .expect("public proof-carrying-evidence CLI should run");
    assert!(
        output.status.success(),
        "public same-image evidence supervisor must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout)
        .expect("public proof-carrying-evidence CLI stdout must match the evidence wire type")
}

/// The evidence produced by a REAL native-engine run (one guest program
/// performing fs.write + fs.read + http.request against a loopback sink)
/// passes the re-deriving v2 gate end to end: producer → corpus artifact →
/// `doctor close-condition` GREEN. No hand-authored receipts anywhere in the
/// loop — this closes the evidence loop that bd-qr5i2.1 opened on the gate
/// side.
#[test]
#[cfg(feature = "engine")]
fn real_run_producer_evidence_passes_v2_close_condition_gate() {
    let evidence = produce_proof_carrying_effects_evidence_via_product_cli();

    assert_eq!(
        evidence.schema_version,
        "franken-node/l1-proof-carrying-effects/v2"
    );
    assert_eq!(
        evidence.verified_subjects,
        vec!["fs.read", "fs.write", "http.request"],
        "the producer run must evidence every acceptance subject"
    );
    assert!(evidence.receipt_chain_verified);
    assert_eq!(evidence.invalid_receipts, 0);
    assert!(evidence.effect_receipts_verified >= 3);

    let root = fixture_root();
    write_v2_compatibility_fixture(
        root.path(),
        serde_json::to_value(&evidence).expect("serialize producer evidence"),
    );
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 75);
    assert_eq!(
        receipt["composite_verdict"],
        "GREEN",
        "real-run producer evidence must re-derive GREEN at the gate: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "GREEN");
}

/// Verifier-SDK parity: an external auditor re-derives the producer's effect
/// chain offline from the emitted `receipt_chain_entries` alone, using the
/// public verifier SDK — no trust in the producing runtime.
#[test]
#[cfg(feature = "engine")]
fn real_run_producer_evidence_chain_verifies_via_verifier_sdk() {
    let evidence = produce_proof_carrying_effects_evidence_via_product_cli();

    let entries_json = serde_json::to_string(&evidence.receipt_chain_entries)
        .expect("serialize producer chain entries");
    let sdk_entries: Vec<frankenengine_verifier_sdk::bundle::EffectReceiptChainEntry> =
        serde_json::from_str(&entries_json)
            .expect("verifier SDK accepts the producer evidence wire shape");
    let sdk = frankenengine_verifier_sdk::VerifierSdk::new("verifier://bd-qr5i2-2-producer");
    let verdict = sdk
        .verify_effect_chain_entries(&sdk_entries)
        .expect("verifier SDK re-derives the producer effect chain offline");
    assert_eq!(
        u64::try_from(verdict.effect_count).expect("effect count fits u64"),
        evidence.effect_receipts_verified,
        "every producer receipt is an allowed acceptance-subject effect"
    );
}

/// The operator-facing CLI loop: `ops proof-carrying-evidence --merge-corpus`
/// replaces a stale v1 block in the corpus artifact with real v2 evidence,
/// and `doctor close-condition` then re-derives GREEN from it. This is the
/// exact flow slice bd-qr5i2.4 will use to regenerate the committed artifact.
#[test]
#[cfg(feature = "engine")]
fn ops_proof_carrying_evidence_cli_merges_corpus_and_gate_passes() {
    let root = fixture_root(); // corpus starts with the legacy v1 block

    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .args([
            "ops",
            "proof-carrying-evidence",
            "--merge-corpus",
            "artifacts/13/compatibility_corpus_results.json",
            "--json",
        ])
        .output()
        .expect("ops proof-carrying-evidence should run");
    assert!(
        output.status.success(),
        "producer CLI must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let emitted: Value =
        serde_json::from_slice(&output.stdout).expect("producer CLI stdout must be JSON");
    assert_eq!(
        emitted["schema_version"], "franken-node/l1-proof-carrying-effects/v2",
        "producer CLI must emit the v2 evidence block"
    );

    let merged: Value = serde_json::from_str(
        &fs::read_to_string(
            root.path()
                .join("artifacts/13/compatibility_corpus_results.json"),
        )
        .expect("read merged corpus"),
    )
    .expect("parse merged corpus");
    assert_eq!(
        merged["proof_carrying_effects"]["schema_version"],
        "franken-node/l1-proof-carrying-effects/v2",
        "the corpus artifact must now carry the v2 block"
    );
    assert_eq!(
        merged["totals"]["total_test_cases"], 100,
        "merging must preserve the parity totals"
    );

    // bd-ry7d1: the corpus now carries FRESH producer evidence while the
    // fixture's verdict artifact still holds the baseline copy — rebind so
    // the cross-file binding reflects an operator who regenerated both.
    write_bound_l1_verdict_fixture(root.path());
    let receipt = run_close_condition_receipt(root.path(), 76);
    assert_eq!(
        receipt["composite_verdict"],
        "GREEN",
        "CLI-merged real evidence must re-derive GREEN at the gate: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

// ── bd-ry7d1: verdict-artifact consumption, corpus binding, lockstep CLI ──

/// Without the L1 verdict artifact (the file the Python CI gate reads), the
/// Rust gate fails closed — the two gates consume one input set now.
#[test]
fn doctor_close_condition_fails_l1_when_verdict_artifact_unreadable() {
    let root = fixture_root();
    write_fixture(
        &root.path().join("artifacts/oracle/l1_product_verdict.json"),
        "not json",
    );
    let receipt = run_close_condition_receipt(root.path(), 81);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert_eq!(receipt["L1_product_oracle"]["verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "L1 verdict artifact unreadable"),
        "gate must fail closed when the verdict artifact cannot be read: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// The cross-file binding: a verdict artifact whose proof-carrying copy has
/// drifted from the corpus-results copy fails closed — the two gate inputs
/// can no longer pass while disagreeing.
#[test]
fn doctor_close_condition_fails_l1_when_gate_inputs_drift() {
    let root = fixture_root();
    let path = root.path().join("artifacts/oracle/l1_product_verdict.json");
    let mut artifact: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("verdict artifact"))
            .expect("parse verdict artifact");
    artifact["evidence"]["proof_carrying_effects"]["effect_receipts_verified"] =
        serde_json::json!(99);
    write_fixture(
        &path,
        &serde_json::to_string_pretty(&artifact).expect("render drifted artifact"),
    );
    let receipt = run_close_condition_receipt(root.path(), 82);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "does not match the corpus-results copy"),
        "drifted gate inputs must fail closed: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// A diverged lockstep report — even one whose declared summary is honest —
/// fails the L1 bar end to end.
#[test]
fn doctor_close_condition_fails_l1_when_lockstep_report_diverged() {
    use frankenengine_node::runtime::nversion_oracle::{
        BoundaryScope, RiskTier, RuntimeEntry, RuntimeOracle,
    };

    let mut oracle = RuntimeOracle::new("l1-lockstep:doctor-e2e-diverged", 100);
    for (id, is_reference) in [("bun", true), ("franken-engine-native", false)] {
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: id.to_string(),
                runtime_name: id.to_string(),
                version: "test".to_string(),
                is_reference,
            })
            .expect("register runtime");
    }
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert("bun".to_string(), b"left\n".to_vec());
    outputs.insert("franken-engine-native".to_string(), b"right\n".to_vec());
    oracle
        .run_cross_check(
            "l1-lockstep:doctor-e2e-diverged:check-0",
            BoundaryScope::IO,
            b"guest-src",
            &outputs,
        )
        .expect("cross check");
    oracle.classify_divergence(
        "l1-lockstep:doctor-e2e-diverged:div-0",
        "l1-lockstep:doctor-e2e-diverged:check-0",
        BoundaryScope::IO,
        RiskTier::High,
        &outputs,
    );
    let report = oracle.generate_report(1_774_000_000);
    let diverged_block = serde_json::json!({
        "schema_version": "franken-node/l1-lockstep-verdict/v1",
        "trace_id": report.trace_id,
        "produced_at": "2026-07-10T00:00:00+00:00",
        "producer": "doctor-close-condition-e2e",
        "guest_program_content_hash":
            frankenengine_node::storage::cas::content_hash(b"guest-src").as_str(),
        "runtimes": report.runtimes.keys().cloned().collect::<Vec<_>>(),
        "oracle_verdict": report.verdict.label(),
        "checks_total": report.checks.len(),
        "divergence_count": report.divergences.len(),
        "report": report,
    });

    let root = fixture_root();
    let path = root.path().join("artifacts/oracle/l1_product_verdict.json");
    let mut artifact: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("verdict artifact"))
            .expect("parse verdict artifact");
    artifact["evidence"]["lockstep_verdict"] = diverged_block;
    write_fixture(
        &path,
        &serde_json::to_string_pretty(&artifact).expect("render diverged artifact"),
    );

    let receipt = run_close_condition_receipt(root.path(), 83);
    assert_eq!(receipt["composite_verdict"], "RED");
    assert!(
        l1_blocking_findings_contain(&receipt, "diverged across runtimes"),
        "diverged lockstep report must fail closed: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
    assert!(
        l1_blocking_findings_contain(&receipt, "not pass"),
        "non-pass re-derived verdict must fail closed: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

/// The full bd-ry7d1 operator loop: `ops proof-carrying-evidence
/// --merge-corpus --merge-l1-verdict` runs the REAL native-engine effect run
/// AND a REAL bun-vs-native-engine lockstep-oracle pass, regenerates both
/// gate inputs bound together, and `doctor close-condition` re-derives GREEN.
/// This is the exact command the committed artifacts are regenerated with.
#[test]
#[cfg(feature = "engine")]
fn ops_proof_carrying_evidence_cli_merges_l1_verdict_and_gate_passes() {
    // The lockstep reference leg is a real bun subprocess; without bun this
    // host cannot produce a genuine cross-runtime verdict, so the flow is
    // untestable here (the producer itself fails closed in that case).
    let bun_available = std::process::Command::new("bun")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !bun_available {
        eprintln!(
            "SKIP ops_proof_carrying_evidence_cli_merges_l1_verdict_and_gate_passes: \
             bun is not on PATH; the lockstep reference leg requires it"
        );
        return;
    }

    let root = fixture_root();
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .args([
            "ops",
            "proof-carrying-evidence",
            "--merge-corpus",
            "artifacts/13/compatibility_corpus_results.json",
            "--merge-l1-verdict",
            "artifacts/oracle/l1_product_verdict.json",
            "--json",
        ])
        .output()
        .expect("ops proof-carrying-evidence should run");
    assert!(
        output.status.success(),
        "producer CLI with --merge-l1-verdict must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let emitted: Value =
        serde_json::from_slice(&output.stdout).expect("producer CLI stdout must be JSON");
    assert_eq!(
        emitted["schema_version"],
        "franken-node/ops-proof-carrying-evidence-cli/v1"
    );
    assert_eq!(emitted["command"], "ops.proof-carrying-evidence");
    assert_eq!(
        emitted["proof_carrying_effects"]["schema_version"],
        "franken-node/l1-proof-carrying-effects/v2"
    );
    assert_eq!(
        emitted["lockstep_verdict"]["schema_version"],
        "franken-node/l1-lockstep-verdict/v1"
    );
    assert_eq!(emitted["lockstep_verdict"]["oracle_verdict"], "pass");

    let verdict_artifact: Value = serde_json::from_str(
        &fs::read_to_string(root.path().join("artifacts/oracle/l1_product_verdict.json"))
            .expect("read merged verdict artifact"),
    )
    .expect("parse merged verdict artifact");
    assert_eq!(verdict_artifact["verdict"], "GREEN");
    assert_eq!(
        verdict_artifact["evidence"]["lockstep_verdict"]["report"]["verdict"], "Pass",
        "the embedded report must carry a real Pass verdict"
    );

    let receipt = run_close_condition_receipt(root.path(), 84);
    assert_eq!(
        receipt["composite_verdict"],
        "GREEN",
        "regenerated-and-bound gate inputs must re-derive GREEN: {}",
        serde_json::to_string_pretty(&receipt["L1_product_oracle"]).expect("render")
    );
}

#[test]
fn doctor_close_condition_json_fails_closed_without_signing_key() {
    let root = TempDir::new().expect("close-condition missing-key workspace");
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .args(["doctor", "close-condition", "--json"])
        .output()
        .expect("doctor close-condition --json without signing key");
    assert!(
        !output.status.success(),
        "close-condition --json without a signing key should fail closed"
    );
    let payload: Value = serde_json::from_slice(&output.stdout)
        .expect("close-condition --json missing-key stdout must be JSON");
    assert_eq!(
        payload["schema_version"],
        "franken-node/doctor-error-cli/v1"
    );
    assert_eq!(payload["command"], "doctor.close-condition");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("receipt export requested but no signing key was configured"),
        "missing-key --json must name the signing-key failure: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: receipt export requested")
            && !stderr.contains("Error: failed generating close-condition"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn doctor_json_fails_closed_on_invalid_profile() {
    let root = TempDir::new().expect("doctor invalid-profile workspace");
    let mut command = Command::cargo_bin("franken-node").expect("franken-node binary");
    let output = command
        .current_dir(root.path())
        .args(["doctor", "--json", "--profile", "not-a-profile"])
        .output()
        .expect("doctor --json with invalid profile");
    assert!(
        !output.status.success(),
        "doctor --json with an invalid profile should fail closed"
    );
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "doctor --json invalid-profile stdout must be JSON ({err}): status={:?}\nstdout={}\nstderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        payload["schema_version"],
        "franken-node/doctor-error-cli/v1"
    );
    assert_eq!(payload["command"], "doctor");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid profile") || error.contains("not-a-profile"),
        "invalid-profile --json must name the rejected profile: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error:"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn doctor_close_condition_failure_names_missing_input_and_fix_command_bd_9zrqh() {
    // bd-9zrqh: in a workspace with no oracle artifacts the command must fail
    // closed while surfacing the underlying cause (which input artifact is
    // missing) plus the actionable fix_command, instead of one opaque
    // "failed generating close-condition receipt" line.
    let root = TempDir::new().expect("fixture root");
    let signing_key_path = root.path().join(".franken-node/keys/receipt-signing.key");
    fs::create_dir_all(signing_key_path.parent().expect("key parent")).expect("key dir");
    fs::write(&signing_key_path, hex::encode([7u8; 32])).expect("signing key seed");

    let output = Command::cargo_bin("franken-node")
        .expect("franken-node binary")
        .current_dir(root.path())
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.display().to_string().as_str(),
        ])
        .output()
        .expect("doctor close-condition should run");

    assert!(
        !output.status.success(),
        "missing oracle inputs must fail closed: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("error report must be JSON");
    assert_eq!(report["ok"], false);
    let error = report["error"].as_str().expect("error string");
    assert!(
        error.contains("failed generating close-condition receipt"),
        "outer context must survive: {error}"
    );
    assert!(
        error.contains("failed evaluating release-policy linkage"),
        "cause chain must name the failing oracle dimension: {error}"
    );
    assert!(
        error.contains("No such file or directory"),
        "cause chain must include the underlying OS error: {error}"
    );
    assert!(
        error.contains("fix_command=")
            && error.contains("artifacts/oracle/l1_product_verdict.json"),
        "actionable guidance must point at the required input layout: {error}"
    );
}

fn release_corpus_meta(root: &Path, rows: &mut [Value]) -> Value {
    use frankenengine_node::ops::compat_corpus_run::{
        CORPUS_FIXTURE_SCHEMA_VERSION, capture_corpus, content_addressed_corpus_version,
    };

    let inputs = root.join("crates/franken-node/tests/fixtures/compat_corpus");
    let family = inputs.join("fs");
    let mut cases = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter_mut().enumerate() {
        let file = format!("case-{index}.js");
        write_fixture(&family.join(&file), &format!("void {index};"));
        row["band"] = Value::from(["core", "high-value", "edge"][index % 3]);
        row["runtime_observations"]["node"] = row["runtime_observations"]["bun"].clone();
        cases.push(serde_json::json!({
            "id": row["test_id"], "file": file,
            "band": row["band"], "risk_band": row["risk_band"],
        }));
    }
    let manifest = serde_json::json!({
        "schema_version": CORPUS_FIXTURE_SCHEMA_VERSION, "api_family": "fs", "cases": cases,
    });
    write_fixture(&family.join("manifest.json"), &manifest.to_string());
    let version = if cfg!(unix) {
        let snapshot = capture_corpus(&inputs).expect("capture release inputs");
        content_addressed_corpus_version(&snapshot).expect("release corpus version")
    } else {
        "capture-unavailable".to_string()
    };
    let mut meta = online_corpus_meta(rows, Some(&version));
    meta["policy_mode"] = Value::from("balanced");
    meta["generated_at_utc"] = Value::from(chrono::Utc::now().to_rfc3339());
    meta
}

#[test]
fn doctor_close_condition_dsr_release_mode_authenticates_consumption_and_rejects_gh_actions_r62() {
    use frankenengine_node::ops::close_condition::{
        DEFAULT_DSR_REPOSITORY, DEFAULT_L2_CASE_LOG_PATH, DSR_RELEASE_LINKAGE_SOURCE,
        DSR_RELEASE_RECEIPT_SCHEMA, DsrBuildMetadata, DsrFiveRepoSourcePins, DsrL1OracleClaim,
        DsrL2OracleClaim, DsrOracleClaims, DsrReleaseReceiptCore, OracleColor,
        compute_l1_oracle_input_digest, compute_l2_oracle_input_digest, sign_dsr_release_receipt,
    };

    let root = fixture_root_with_ci_gate(false);
    // Replace the 100-case local corpus with a 1,000-case release corpus.
    let mut per_tests = online_per_test_results(1_000, 0);
    let meta = release_corpus_meta(root.path(), &mut per_tests);
    let proof = v2_proof_block(
        &l1_acceptance_chain_entries(),
        serde_json::json!(["fs.read", "fs.write", "http.request"]),
        3,
    );
    let corpus = serde_json::json!({
        "corpus": meta,
        "thresholds": { "overall_pass_rate_min_pct": 95.0 },
        "totals": {
            "total_test_cases": 1000,
            "passed_test_cases": 1000,
            "failed_test_cases": 0,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
            "overall_pass_rate_pct": 100.0
        },
        "per_test_results": per_tests,
        "proof_carrying_effects": proof
    });
    write_fixture(
        &root
            .path()
            .join("artifacts/13/compatibility_corpus_results.json"),
        &serde_json::to_string_pretty(&corpus).expect("render 1000-case corpus"),
    );
    write_bound_l1_verdict_fixture(root.path());

    // Materialize a 2-row GREEN L2 case observations JSONL matching L2 verdict.
    let l2_jsonl = format!(
        "{}\n{}\n",
        serde_json::json!({
            "test_id": "language/a.js",
            "subdir": "a",
            "node_pass": true,
            "node_detail": "ok",
            "franken_pass": true,
            "franken_detail": "ok",
            "franken_exit_code": 0,
            "franken_timed_out": false
        }),
        serde_json::json!({
            "test_id": "language/b.js",
            "subdir": "b",
            "node_pass": true,
            "node_detail": "ok",
            "franken_pass": true,
            "franken_detail": "ok",
            "franken_exit_code": 0,
            "franken_timed_out": false
        })
    );
    write_fixture(&root.path().join(DEFAULT_L2_CASE_LOG_PATH), &l2_jsonl);
    let l2_green_doc = serde_json::to_string_pretty(&serde_json::json!({
        "dimension": "l2_engine_boundary",
        "verdict": "GREEN",
        "owner_track": "10.17",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "source_revision": {
            "schema_version": "franken-node/source-revision/v1",
            "franken_node_commit": option_env!("FRANKEN_NODE_SOURCE_GIT_SHA")
                .unwrap_or("1111111111111111111111111111111111111111"),
            "franken_engine_commit": option_env!("FRANKEN_ENGINE_SOURCE_GIT_SHA")
                .unwrap_or("2222222222222222222222222222222222222222"),
        },
        "evidence": {
            "tests_passed": 2,
            "tests_failed": 0,
            "tests_skipped": 0,
            "coverage_pct": 100.0,
            "case_log_ref": DEFAULT_L2_CASE_LOG_PATH,
            "case_log_sha256": hex::encode(Sha256::digest(l2_jsonl.as_bytes())),
            "test262_language_slice": {
                "executed": 2,
                "franken_passed": 2,
                "franken_failed": 0,
                "franken_panics": 0,
                "franken_timed_out": 0
            }
        },
        "blocking_findings": []
    }))
    .expect("render l2 green");
    write_fixture(
        &root
            .path()
            .join("artifacts/oracle/l2_engine_boundary_verdict.json"),
        &l2_green_doc,
    );
    write_fixture(
        &root.path().join("artifacts/oracle/l2_engine_verdict.json"),
        &l2_green_doc,
    );

    let pins = DsrFiveRepoSourcePins {
        franken_node: option_env!("FRANKEN_NODE_SOURCE_GIT_SHA")
            .unwrap_or("1111111111111111111111111111111111111111")
            .to_string(),
        franken_engine: option_env!("FRANKEN_ENGINE_SOURCE_GIT_SHA")
            .unwrap_or("2222222222222222222222222222222222222222")
            .to_string(),
        frankentui: "3333333333333333333333333333333333333333".to_string(),
        fastapi_rust: "4444444444444444444444444444444444444444".to_string(),
        sqlmodel_rust: "5555555555555555555555555555555555555555".to_string(),
    };
    write_fixture(
        &root.path().join("packaging/source-siblings.tsv"),
        &format!(
            "frankentui\t{}\nfastapi_rust\t{}\nsqlmodel_rust\t{}\n",
            pins.frankentui, pins.fastapi_rust, pins.sqlmodel_rust
        ),
    );

    let (signing_key_path, _) =
        write_test_signing_key(root.path(), ".franken-node/keys/oracle-close.key", 41);
    let dsr_signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x51_u8; 32]);
    let dsr_pub_path = root.path().join(".franken-node/keys/dsr-authority.pub");
    write_fixture(
        &dsr_pub_path,
        &format!(
            "{}\n",
            hex::encode(dsr_signing_key.verifying_key().to_bytes())
        ),
    );

    let l1_dig = compute_l1_oracle_input_digest(
        &root
            .path()
            .join("artifacts/13/compatibility_corpus_results.json"),
        &root.path().join("artifacts/oracle/l1_product_verdict.json"),
    )
    .expect("recompute l1");
    let l2_dig = compute_l2_oracle_input_digest(
        &root
            .path()
            .join("artifacts/oracle/l2_engine_boundary_verdict.json"),
        &root.path().join(DEFAULT_L2_CASE_LOG_PATH),
    )
    .expect("recompute l2");
    let now_rfc3339 = chrono::Utc::now().to_rfc3339();
    let dsr_receipt = sign_dsr_release_receipt(
        DsrReleaseReceiptCore {
            schema_version: DSR_RELEASE_RECEIPT_SCHEMA.to_string(),
            provider: "dsr".to_string(),
            repository: DEFAULT_DSR_REPOSITORY.to_string(),
            run_id: "dsr-cli-e2e-001".to_string(),
            attempt: 1,
            started_at_utc: now_rfc3339.clone(),
            completed_at_utc: now_rfc3339,
            run_status: "completed".to_string(),
            source_pins: pins,
            build: DsrBuildMetadata {
                compiler: "rustc 1.97.0-nightly (nightly-2026-09-21)".to_string(),
                profile: "release-enterprise".to_string(),
                binary_path: "target/release-enterprise/franken-node".to_string(),
                binary_sha256: format!("sha256:{}", "a".repeat(64)),
            },
            oracles: DsrOracleClaims {
                l1_product: DsrL1OracleClaim {
                    artifact_path: "artifacts/oracle/l1_product_verdict.json".to_string(),
                    corpus_results_path: "artifacts/13/compatibility_corpus_results.json"
                        .to_string(),
                    recomputed_digest: l1_dig.digest.clone(),
                    case_count: l1_dig.case_count,
                    verdict: OracleColor::Green,
                    consumed: true,
                },
                l2_engine_boundary: DsrL2OracleClaim {
                    artifact_path: "artifacts/oracle/l2_engine_boundary_verdict.json".to_string(),
                    case_log_path: DEFAULT_L2_CASE_LOG_PATH.to_string(),
                    recomputed_digest: l2_dig.digest.clone(),
                    case_count: l2_dig.case_count,
                    verdict: OracleColor::Green,
                    consumed: true,
                },
            },
            consumed_oracles: vec![
                "L1_product_oracle".to_string(),
                "L2_engine_boundary_oracle".to_string(),
            ],
            verdict: OracleColor::Green,
        },
        &dsr_signing_key,
        "dsr-owner-authority",
    )
    .expect("sign dsr");
    let dsr_receipt_path = root
        .path()
        .join("artifacts/oracle/dsr_release_receipt.json");
    write_fixture(
        &dsr_receipt_path,
        &serde_json::to_string_pretty(&dsr_receipt).expect("serialize dsr"),
    );

    // 1. Legacy GitHub Actions URL syntax is rejected fail-closed.
    let gh_refused = Command::cargo_bin("franken-node")
        .expect("franken-node binary")
        .current_dir(root.path())
        .args([
            "doctor",
            "close-condition",
            "--json",
            "--receipt-signing-key",
            signing_key_path.display().to_string().as_str(),
            "--release-run-url",
            "https://github.com/Dicklesworthstone/franken_node/actions/runs/123/attempts/1",
        ])
        .output()
        .expect("run gh refusal");
    assert!(
        !gh_refused.status.success(),
        "GH Actions URL must fail closed"
    );

    let run_release = |trusted_key: &Path| {
        Command::cargo_bin("franken-node")
            .expect("franken-node binary")
            .current_dir(root.path())
            .args([
                "doctor",
                "--structured-logs-jsonl",
                "--trace-id",
                "trace-dsr-r62",
                "close-condition",
                "--json",
                "--release-mode",
                "--receipt-signing-key",
            ])
            .arg(&signing_key_path)
            .arg("--dsr-receipt")
            .arg(&dsr_receipt_path)
            .arg("--trusted-dsr-public-key")
            .arg(trusted_key)
            .args([
                "--expected-dsr-run-id",
                "dsr-cli-e2e-001",
                "--expected-dsr-attempt",
                "1",
                "--max-age-hours",
                "6",
            ])
            .output()
            .expect("run dsr release mode")
    };

    // 2. Require the complete conjunction on targets with corpus capture.
    let ok = run_release(&dsr_pub_path);
    let receipt_json: Value = serde_json::from_slice(&ok.stdout).expect("receipt JSON");
    let stderr_jsonl = String::from_utf8_lossy(&ok.stderr);
    if cfg!(unix) {
        assert!(ok.status.success(), "{receipt_json} {stderr_jsonl}");
        assert_eq!(receipt_json["composite_verdict"], "GREEN");
        assert!(stderr_jsonl.contains("\"consumption_authenticated\":true"));
    } else {
        assert_eq!(ok.status.code(), Some(1));
        assert_eq!(receipt_json["composite_verdict"], "RED");
        assert!(stderr_jsonl.contains("corpus capture is unavailable"));
        assert!(stderr_jsonl.contains("\"consumption_authenticated\":false"));
    }
    assert_eq!(
        receipt_json["release_policy_linkage"]["source"],
        DSR_RELEASE_LINKAGE_SOURCE
    );
    assert_eq!(
        receipt_json["release_policy_linkage"]["dsr_linkage"]["consumption_authenticated"],
        cfg!(unix)
    );
    assert_eq!(
        receipt_json["release_policy_linkage"]["dsr_linkage"]["l1_recomputed_digest"],
        l1_dig.digest
    );
    assert_eq!(
        receipt_json["release_policy_linkage"]["dsr_linkage"]["l2_recomputed_digest"],
        l2_dig.digest
    );
    assert!(stderr_jsonl.contains("\"dsr_run_id\":\"dsr-cli-e2e-001\""));

    // 3. Wrong trusted /dsr public key must exit non-zero in --release-mode.
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[0x77_u8; 32]);
    let wrong_pub_path = root.path().join(".franken-node/keys/wrong-dsr.pub");
    write_fixture(
        &wrong_pub_path,
        &format!("{}\n", hex::encode(wrong_key.verifying_key().to_bytes())),
    );
    let wrong_out = run_release(&wrong_pub_path);
    assert_eq!(wrong_out.status.code(), Some(1));
    let wrong: Value = serde_json::from_slice(&wrong_out.stdout).expect("wrong-key receipt");
    assert_eq!(
        wrong["release_policy_linkage"]["dsr_linkage"]["consumption_authenticated"],
        false
    );

    // 4. A changed case log invalidates L2 alone. No event may echo the
    // originally signed L2 claim as a freshly computed digest.
    write_fixture(&root.path().join(DEFAULT_L2_CASE_LOG_PATH), "{}\n");
    let broken = run_release(&dsr_pub_path);
    assert_eq!(broken.status.code(), Some(1));
    let red: Value = serde_json::from_slice(&broken.stdout).expect("invalid-log receipt");
    assert_eq!(red["composite_verdict"], "RED");
    let link = &red["release_policy_linkage"]["dsr_linkage"];
    assert_eq!(link["consumption_authenticated"], false);
    assert_eq!(link["qualifies_for_release"], false);
    assert_eq!(link["l1_recomputed_digest"], l1_dig.digest);
    assert_eq!(link.get("l2_recomputed_digest"), Some(&Value::Null));
    let logs = String::from_utf8(broken.stderr).expect("structured diagnostics");
    assert!(logs.contains("case_log_sha256"), "{logs}");
    for line in logs.lines() {
        let event: Value = serde_json::from_str(line).expect("JSONL event");
        assert_eq!(event["l1_recomputed_digest"], l1_dig.digest);
        assert!(event.get("l2_recomputed_digest").is_none());
    }
}
