use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn cli(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_franken-verifier"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Argument refusals may close the reader before any input is needed.
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

#[test]
fn standalone_archive_disclosure_round_trips_and_refusals_leave_stdout_empty() {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/native_session_cold_archives.json")).unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "triple")
        .unwrap();
    let archive = &case["archive"];
    let entry = &archive["entries"][2];
    let admission = case["expected"]["entries"][2]["canonical_admission_json"]
        .as_str()
        .unwrap();
    let mut digest = Sha256::new();
    digest.update(b"franken-node/native-session-admission/v1\0");
    digest.update((admission.len() as u64).to_be_bytes());
    digest.update(admission.as_bytes());
    let admission_hash = hex::encode(digest.finalize());
    let args = [
        "extract-archive-proof",
        "--trusted-key-hex",
        vectors["trusted_key_hex"].as_str().unwrap(),
        "--expected-session-nonce",
        entry["session_nonce"].as_str().unwrap(),
        "--expected-admission-sha256",
        &admission_hash,
        "--expected-archive-root-sha256",
        case["expected"]["merkle_root_sha256"].as_str().unwrap(),
    ];
    let bytes = serde_json::to_vec(archive).unwrap();
    let extracted = cli(&args, &bytes);
    assert!(extracted.status.success(), "{:?}", extracted.stderr);
    assert!(extracted.stderr.is_empty());
    let proof: Value = serde_json::from_slice(&extracted.stdout).unwrap();
    assert_eq!(proof["entry"], *entry);
    assert_eq!(proof["signature_hex"], archive["signature_hex"]);
    assert!(proof.get("entries").is_none());
    let text = std::str::from_utf8(&extracted.stdout).unwrap();
    for neighbor in &archive["entries"].as_array().unwrap()[..2] {
        assert!(!text.contains(neighbor["session_nonce"].as_str().unwrap()));
    }

    let mut verify = vec!["verify", "--format", "native-session-archive-proof"];
    verify.extend_from_slice(&args[1..]);
    let verified = cli(&verify, &extracted.stdout);
    assert!(verified.status.success(), "{:?}", verified.stdout);
    let report: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(report["scope"], "authenticated_archived_session_membership");
    assert_eq!(report["facts"]["archive_population_verified"], false);

    let refused = |options: &[&str], input: &[u8], code: &str| {
        let result = cli(options, input);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let error: Value = serde_json::from_slice(&result.stderr).unwrap();
        assert_eq!(error["error"]["code"], code);
    };
    refused(&args[..3], &bytes, "EXPECTED_NATIVE_IDENTITY_INVALID");
    let wrong_hash = "00".repeat(32);
    let mut wrong_root = args;
    wrong_root[8] = &wrong_hash;
    refused(&wrong_root, &bytes, "EXPECTED_ARCHIVE_ROOT_MISMATCH");
    let mut wrong_admission = args;
    wrong_admission[6] = &wrong_hash;
    refused(
        &wrong_admission,
        &bytes,
        "EXPECTED_NATIVE_IDENTITY_MISMATCH",
    );
    let mut foreign_key = args;
    foreign_key[2] = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    refused(&foreign_key, &bytes, "SIGNER_UNTRUSTED");
    let mut corrupt_neighbor = archive.clone();
    corrupt_neighbor["entries"][0]["leaf_sha256"] = json!(wrong_hash);
    refused(
        &args,
        &serde_json::to_vec(&corrupt_neighbor).unwrap(),
        "ARCHIVE_LEAF_MISMATCH",
    );
}
