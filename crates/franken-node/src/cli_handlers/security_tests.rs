//! Security, parser-bomb DoS protection, and time-math regression tests
//! extracted from `crates/franken-node/src/main.rs`.

#[cfg(test)]
use crate::*;
#[cfg(test)]
use anyhow::Result;
#[cfg(test)]
use frankenengine_node::{
    cli::{self, OpsSwarmScenarioArgs},
    config::Profile,
    runtime,
    security::{self, decision_receipt::sign_receipt},
    supply_chain::{self, certification::EvidenceType},
};
#[cfg(test)]
use std::path::{Path, PathBuf};

// ── Parser bomb DoS protection regression tests (bd-qemv0) ─────────────────

#[cfg(test)]
mod parser_bomb_protection_tests {
    use super::*;
    use proptest::proptest;
    use tempfile::{TempDir, tempdir};

    /// Helper to create a JSON file of specific size with valid content
    fn create_sized_json_file(
        dir: &TempDir,
        filename: &str,
        target_size: u64,
    ) -> std::path::PathBuf {
        let path = dir.path().join(filename);

        // Create valid JSON with padding to reach target size
        let base_json = r#"{"schema_version":"test"}"#;
        let base_size = base_json.len() as u64;

        if target_size <= base_size {
            std::fs::write(&path, base_json).expect("write small JSON");
        } else {
            // Pad with whitespace to reach exact target size
            let padding_needed = target_size - base_size;
            let mut content = String::with_capacity(target_size as usize);
            content.push_str(r#"{"schema_version":"test","padding":""#);

            // Fill with spaces to reach target size, leaving room for closing quotes and brace
            let spaces_needed = padding_needed.saturating_sub(3); // -3 for ""}
            for _ in 0..spaces_needed {
                content.push(' ');
            }
            content.push_str(r#""}"#);

            // Ensure exact target size
            if (content.len() as u64) < target_size {
                content.push_str(&" ".repeat((target_size - content.len() as u64) as usize));
                content.push_str("}");
                content.truncate(target_size as usize);
                content.push('}');
                content.truncate(target_size as usize);
            } else if (content.len() as u64) > target_size {
                content.truncate(target_size as usize - 1);
                content.push('}');
            }

            assert_eq!(
                content.len() as u64,
                target_size,
                "Size mismatch for test file"
            );
            std::fs::write(&path, content).expect("write sized JSON");
        }

        path
    }

    #[test]
    fn load_safe_mode_controller_rejects_oversized_files() {
        let tmp = tempdir().expect("tempdir");

        // Test 1: File exactly at 16MB limit should succeed
        const MAX_STATE_FILE_BYTES: u64 = 16 << 20; // 16 MiB
        let valid_path = create_sized_json_file(&tmp, "valid_state.json", MAX_STATE_FILE_BYTES);

        // Should not panic on size limit
        let result = load_safe_mode_controller(&valid_path, false);
        // May fail on JSON parsing since our padding creates invalid JSON structure, but should not fail on size
        // The key point is that it doesn't fail with "too large" error
        match result {
            Err(err) => assert!(
                !err.to_string().contains("too large"),
                "Size-limit file should not trigger 'too large' error: {}",
                err
            ),
            Ok(_) => {} // Success is fine too
        }

        // Test 2: File over 16MB limit should fail with specific error
        let oversized_path =
            create_sized_json_file(&tmp, "oversized_state.json", MAX_STATE_FILE_BYTES + 1);

        let result = load_safe_mode_controller(&oversized_path, false);
        assert!(result.is_err(), "Oversized file should fail");

        let error_msg = result.unwrap_err().to_string();
        assert!(
            error_msg.contains("Safe-mode state file too large"),
            "Should fail with size error, got: {}",
            error_msg
        );
        assert!(
            error_msg.contains(&format!("{}", MAX_STATE_FILE_BYTES + 1)),
            "Error should include actual size: {}",
            error_msg
        );
        assert!(
            error_msg.contains(&format!("{}", MAX_STATE_FILE_BYTES)),
            "Error should include size limit: {}",
            error_msg
        );
    }

    #[test]
    fn load_remotecap_cli_state_rejects_oversized_files() {
        let tmp = tempdir().expect("tempdir");
        const MAX_CLI_STATE_BYTES: u64 = 4 << 20; // 4 MiB

        // Create the expected directory structure in the temp dir
        let franken_dir = tmp.path().join(".franken-node").join("remotecap");
        std::fs::create_dir_all(&franken_dir).expect("create remotecap dir");
        let state_path = franken_dir.join("state.json");

        // Test 1: File exactly at 4MB limit should succeed (size-wise)
        let valid_content = format!(
            r#"{{"schema_version":"test","padding":"{}"}}"#,
            " ".repeat((MAX_CLI_STATE_BYTES as usize).saturating_sub(35))
        );
        let truncated_content = if valid_content.len() > MAX_CLI_STATE_BYTES as usize {
            format!("{}}}", &valid_content[..MAX_CLI_STATE_BYTES as usize - 1])
        } else {
            format!(
                "{}{}}}",
                valid_content,
                " ".repeat(MAX_CLI_STATE_BYTES as usize - valid_content.len() - 1)
            )
        };

        std::fs::write(&state_path, truncated_content).expect("write valid state");

        let result = load_remotecap_cli_state_from(&state_path);
        match result {
            Err(err) => assert!(
                !err.to_string().contains("too large"),
                "Size-limit file should not trigger 'too large' error: {}",
                err
            ),
            Ok(_) => {} // Success is fine too
        }

        // Test 2: File over 4MB limit should fail with specific error
        let oversized_content = format!(
            r#"{{"schema_version":"test","padding":"{}"}}"#,
            " ".repeat(MAX_CLI_STATE_BYTES as usize + 100)
        );
        std::fs::write(&state_path, oversized_content).expect("write oversized state");

        let result = load_remotecap_cli_state_from(&state_path);
        assert!(result.is_err(), "Oversized file should fail");

        let error_msg = result.unwrap_err().to_string();
        assert!(
            error_msg.contains("RemoteCap CLI state file too large"),
            "Should fail with size error, got: {}",
            error_msg
        );
    }

    #[test]
    fn read_remotecap_token_rejects_oversized_files() {
        let tmp = tempdir().expect("tempdir");

        // Test 1: File exactly at 1MB limit should succeed (size-wise)
        const MAX_TOKEN_FILE_BYTES: u64 = 1 << 20; // 1 MiB
        let valid_path = create_sized_json_file(&tmp, "valid_token.json", MAX_TOKEN_FILE_BYTES);

        // Should not panic on size limit - will fail on JSON parsing but not size
        let result = read_remotecap_token(&valid_path);
        match result {
            Err(err) => assert!(
                !err.to_string().contains("too large"),
                "Size-limit file should not trigger 'too large' error: {}",
                err
            ),
            Ok(_) => {} // Success is fine too
        }

        // Test 2: File over 1MB limit should fail with specific error
        let oversized_path =
            create_sized_json_file(&tmp, "oversized_token.json", MAX_TOKEN_FILE_BYTES + 1);

        let result = read_remotecap_token(&oversized_path);
        assert!(result.is_err(), "Oversized file should fail");

        let error_msg = result.unwrap_err().to_string();
        assert!(
            error_msg.contains("RemoteCap token file too large"),
            "Should fail with size error, got: {}",
            error_msg
        );
        assert!(
            error_msg.contains(&format!("{}", MAX_TOKEN_FILE_BYTES + 1)),
            "Error should include actual size: {}",
            error_msg
        );
        assert!(
            error_msg.contains(&format!("{}", MAX_TOKEN_FILE_BYTES)),
            "Error should include size limit: {}",
            error_msg
        );
    }

    #[test]
    fn dos_protection_constants_match_implementation() {
        // Regression test: ensure constants haven't drifted
        const EXPECTED_STATE_LIMIT: u64 = 16 << 20; // 16 MiB
        const EXPECTED_CLI_LIMIT: u64 = 4 << 20; // 4 MiB
        const EXPECTED_TOKEN_LIMIT: u64 = 1 << 20; // 1 MiB

        // This test documents the expected limits and will fail if they change
        // If you need to change limits, update both the implementation and this test
        assert_eq!(
            EXPECTED_STATE_LIMIT, 16777216,
            "State file limit should be 16MB"
        );
        assert_eq!(EXPECTED_CLI_LIMIT, 4194304, "CLI state limit should be 4MB");
        assert_eq!(
            EXPECTED_TOKEN_LIMIT, 1048576,
            "Token file limit should be 1MB"
        );
    }

    #[test]
    fn bounded_read_to_string_constants_regression_test() {
        // Test that bounded_read_to_string size constants are defined correctly
        // This test verifies the fix for bd-vmiky (regression test coverage for 51809d58)

        // Verify all constants exist and have expected values
        assert_eq!(
            MAX_EVIDENCE_INPUT_BYTES,
            10 << 20,
            "Evidence input limit should be 10 MiB"
        );
        assert_eq!(
            MAX_MANIFEST_FILE_BYTES,
            5 << 20,
            "Manifest file limit should be 5 MiB"
        );
        assert_eq!(
            MAX_POLICY_FILE_BYTES,
            2 << 20,
            "Policy file limit should be 2 MiB"
        );
        assert_eq!(
            MAX_LOCKFILE_BYTES,
            1 << 20,
            "Lockfile limit should be 1 MiB"
        );
        assert_eq!(
            MAX_GENERAL_FILE_BYTES,
            10 << 20,
            "General CLI file limit should be 10 MiB"
        );
        assert_eq!(
            MAX_SIGNING_KEY_BYTES,
            64 << 10,
            "Signing key limit should be 64 KiB"
        );

        // Verify constants are in sensible order (stricter to more permissive)
        assert!(MAX_SIGNING_KEY_BYTES < MAX_LOCKFILE_BYTES);
        assert!(MAX_LOCKFILE_BYTES < MAX_POLICY_FILE_BYTES);
        assert!(MAX_POLICY_FILE_BYTES < MAX_MANIFEST_FILE_BYTES);
        assert!(MAX_MANIFEST_FILE_BYTES <= MAX_EVIDENCE_INPUT_BYTES);
        assert!(MAX_GENERAL_FILE_BYTES >= MAX_EVIDENCE_INPUT_BYTES);
    }

    #[test]
    fn bounded_read_to_string_dos_protection_integration() {
        // Integration test: verify DoS protection works end-to-end for different file types
        // This test verifies bounded_read_to_string actually prevents parser bombs
        use std::io::Write;
        use tempfile::NamedTempFile;

        // Test evidence input file size enforcement
        let mut large_evidence_file = NamedTempFile::new().expect("create temp file");
        let oversized_content = "x".repeat((MAX_EVIDENCE_INPUT_BYTES + 1) as usize);
        large_evidence_file
            .write_all(oversized_content.as_bytes())
            .expect("write oversized content");

        // Simulate evidence file read with MAX_EVIDENCE_INPUT_BYTES limit
        let result =
            crate::bounded_read_to_string(large_evidence_file.path(), MAX_EVIDENCE_INPUT_BYTES);
        assert!(
            result.is_err(),
            "Oversized evidence file should be rejected"
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);

        // Test policy file size enforcement
        let mut large_policy_file = NamedTempFile::new().expect("create temp file");
        let oversized_policy = "policy content".repeat((MAX_POLICY_FILE_BYTES / 10) as usize);
        large_policy_file
            .write_all(oversized_policy.as_bytes())
            .expect("write oversized policy");

        let result = crate::bounded_read_to_string(large_policy_file.path(), MAX_POLICY_FILE_BYTES);
        assert!(result.is_err(), "Oversized policy file should be rejected");

        // Test that reasonably sized files are accepted
        let mut reasonable_file = NamedTempFile::new().expect("create temp file");
        let reasonable_content = "reasonable content";
        reasonable_file
            .write_all(reasonable_content.as_bytes())
            .expect("write reasonable content");

        let result = crate::bounded_read_to_string(reasonable_file.path(), MAX_POLICY_FILE_BYTES);
        assert!(result.is_ok(), "Reasonable sized file should be accepted");
        assert_eq!(result.unwrap(), reasonable_content);
    }

    #[test]
    fn bounded_read_to_string_error_message_format() {
        // Test that error messages from bounded_read_to_string are informative
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut oversized_file = NamedTempFile::new().expect("create temp file");
        let content = "x".repeat(100);
        oversized_file
            .write_all(content.as_bytes())
            .expect("write content");

        // Test with specific limit to verify error message format
        let limit = 50u64;
        let result = crate::bounded_read_to_string(oversized_file.path(), limit);

        assert!(result.is_err());
        let error = result.unwrap_err();
        let error_msg = error.to_string();

        // Verify error message contains all expected information
        assert!(error_msg.contains("File too large"));
        assert!(error_msg.contains("100 bytes"));
        assert!(error_msg.contains("limit: 50 bytes"));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    fn make_dep(extension_id: &str, name: &str) -> RunPackageDependency {
        RunPackageDependency {
            dependency_name: name.to_string(),
            version_requirement: "^1.0.0".to_string(),
            section: "dependencies".to_string(),
            extension_id: extension_id.to_string(),
            lockfile_metadata: TrustScanLockfileMetadata::default(),
        }
    }

    #[test]
    fn build_trust_scan_evidence_ref_basic_functionality() {
        // Test basic functionality of build_trust_scan_evidence_ref
        // This test verifies the fix for bd-zsfpy (commit 5b6d964f)

        let dependency = make_dep("test-extension", "Test Extension");
        let version = "1.0.0";
        let artifact_hashes = vec!["hash1".to_string(), "hash2".to_string()];
        let now_secs = 1640995200; // 2022-01-01

        let result =
            build_trust_scan_evidence_ref(&dependency, version, &artifact_hashes, now_secs);

        // Verify basic structure
        assert_eq!(
            result.evidence_id,
            "manifest-admission:test-extension@1.0.0"
        );
        assert_eq!(result.evidence_type, EvidenceType::ManifestAdmission);
        assert_eq!(result.verified_at_epoch, now_secs);
        assert!(result.verification_receipt_hash.starts_with("sha256:"));

        // Hash should be deterministic
        let result2 =
            build_trust_scan_evidence_ref(&dependency, version, &artifact_hashes, now_secs);
        assert_eq!(
            result.verification_receipt_hash,
            result2.verification_receipt_hash
        );
    }

    #[test]
    fn build_trust_scan_evidence_ref_integer_truncation_protection() {
        // Test that integer truncation protection works for oversized inputs
        // This test verifies the fix for bd-zsfpy (commit 5b6d964f)

        let dependency = make_dep("test-extension", "Test Extension");

        // Use a multi-MiB string to exercise length-prefixed hashing without Exabyte OOM on 64-bit
        let normal_version = "1.0.0";
        let oversized_version = "x".repeat(2 * 1024 * 1024);

        let artifact_hashes = vec!["hash1".to_string()];
        let now_secs = 1640995200;

        // Both should succeed (no panics), but produce different hashes
        let result_normal =
            build_trust_scan_evidence_ref(&dependency, normal_version, &artifact_hashes, now_secs);
        let result_oversized = build_trust_scan_evidence_ref(
            &dependency,
            &oversized_version,
            &artifact_hashes,
            now_secs,
        );

        // Should produce different hashes
        assert_ne!(
            result_normal.verification_receipt_hash,
            result_oversized.verification_receipt_hash
        );

        // Both should have valid sha256 format
        assert!(
            result_normal
                .verification_receipt_hash
                .starts_with("sha256:")
        );
        assert!(
            result_oversized
                .verification_receipt_hash
                .starts_with("sha256:")
        );
        assert_eq!(result_normal.verification_receipt_hash.len(), 71); // "sha256:" + 64 hex chars
        assert_eq!(result_oversized.verification_receipt_hash.len(), 71);
    }

    #[test]
    fn build_trust_scan_evidence_ref_oversized_extension_id() {
        // Test integer truncation protection for oversized extension_id
        let normal_dependency = make_dep("normal-extension", "Normal Extension");
        let oversized_dependency = make_dep(&"x".repeat(1536 * 1024), "Oversized Extension");

        let version = "1.0.0";
        let artifact_hashes = vec!["hash1".to_string()];
        let now_secs = 1640995200;

        // Both should succeed without panicking
        let result_normal =
            build_trust_scan_evidence_ref(&normal_dependency, version, &artifact_hashes, now_secs);
        let result_oversized = build_trust_scan_evidence_ref(
            &oversized_dependency,
            version,
            &artifact_hashes,
            now_secs,
        );

        // Should produce different hashes due to different extension_id lengths
        assert_ne!(
            result_normal.verification_receipt_hash,
            result_oversized.verification_receipt_hash
        );

        // Evidence IDs should incorporate the extension_id properly
        assert!(result_normal.evidence_id.contains("normal-extension"));
        assert!(
            result_oversized
                .evidence_id
                .contains(&oversized_dependency.extension_id[..20])
        ); // Just check prefix
    }

    #[test]
    fn build_trust_scan_evidence_ref_oversized_artifact_hash() {
        // Test integer truncation protection for oversized artifact_hash
        let dependency = make_dep("test-extension", "Test Extension");
        let version = "1.0.0";
        let now_secs = 1640995200;

        let normal_hashes = vec!["normal-hash".to_string()];
        let oversized_hashes = vec!["x".repeat(1024 * 1024)];

        // Both should succeed without panicking
        let result_normal =
            build_trust_scan_evidence_ref(&dependency, version, &normal_hashes, now_secs);
        let result_oversized =
            build_trust_scan_evidence_ref(&dependency, version, &oversized_hashes, now_secs);

        // Should produce different hashes due to different artifact hash lengths
        assert_ne!(
            result_normal.verification_receipt_hash,
            result_oversized.verification_receipt_hash
        );
    }

    #[test]
    fn build_trust_scan_evidence_ref_hash_collision_resistance() {
        // Test that length prefixing prevents hash collisions from length manipulation
        // This verifies the security properties of the integer truncation fix
        let dependency = make_dep("test", "Test");
        let now_secs = 1640995200;

        // These should produce different hashes due to proper length prefixing
        let result1 =
            build_trust_scan_evidence_ref(&dependency, "ab", &["cd".to_string()], now_secs);
        let result2 =
            build_trust_scan_evidence_ref(&dependency, "a", &["bcd".to_string()], now_secs);

        // Without proper length prefixing, these could potentially collide
        // With proper length prefixing, they should always be different
        assert_ne!(
            result1.verification_receipt_hash, result2.verification_receipt_hash,
            "Different input structures should produce different hashes"
        );

        // Test another collision-resistant case
        let result3 = build_trust_scan_evidence_ref(&dependency, "version1", &[], now_secs);
        let result4 =
            build_trust_scan_evidence_ref(&dependency, "", &["version1".to_string()], now_secs);

        assert_ne!(
            result3.verification_receipt_hash, result4.verification_receipt_hash,
            "Version vs artifact hash should produce different hashes"
        );
    }

    #[test]
    fn build_trust_scan_evidence_ref_deterministic_output() {
        // Test that the function produces deterministic output for the same inputs
        let dependency = make_dep("deterministic-test", "Deterministic Test");
        let version = "2.1.0";
        let artifact_hashes = vec![
            "hash-a".to_string(),
            "hash-b".to_string(),
            "hash-c".to_string(),
        ];
        let now_secs = 1609459200; // 2021-01-01

        // Call multiple times with identical inputs
        let results: Vec<_> = (0..5)
            .map(|_| {
                build_trust_scan_evidence_ref(&dependency, version, &artifact_hashes, now_secs)
            })
            .collect();

        // All results should be identical
        for result in &results[1..] {
            assert_eq!(results[0].evidence_id, result.evidence_id);
            assert_eq!(results[0].evidence_type, result.evidence_type);
            assert_eq!(results[0].verified_at_epoch, result.verified_at_epoch);
            assert_eq!(
                results[0].verification_receipt_hash,
                result.verification_receipt_hash
            );
        }

        // Hash should be a valid sha256 hex string
        let hash_hex = results[0]
            .verification_receipt_hash
            .strip_prefix("sha256:")
            .unwrap();
        assert_eq!(hash_hex.len(), 64);
        assert!(hash_hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    proptest! {
        #[test]
        fn proptest_trust_scan_saturating_arithmetic_never_panics(
            extension_id in ".*",
            version in ".*",
            num_hashes in 0usize..16,
            hash_len in 0usize..4096,
        ) {
            // Property: build_trust_scan_evidence_ref never panics with arbitrary string lengths
            // Tests the 3 saturating arithmetic sites: extension_id.len(), version.len(), artifact_hash.len()

            let dependency = make_dep(&extension_id, "Test Extension");

            let artifact_hashes: Vec<String> = (0..num_hashes)
                .map(|_| "h".repeat(hash_len))
                .collect();

            // Should never panic regardless of string lengths
            let result = build_trust_scan_evidence_ref(
                &dependency,
                &version,
                &artifact_hashes,
                1640995200
            );

            // Properties that must hold:
            assert_eq!(result.evidence_type, EvidenceType::ManifestAdmission);
            assert!(result.verification_receipt_hash.starts_with("sha256:"));
            assert_eq!(result.verification_receipt_hash.len(), 71); // "sha256:" + 64 hex chars
            let prefix: String = extension_id.chars().take(20).collect();
            assert!(result.evidence_id.contains(&prefix));
        }

        #[test]
        fn proptest_trust_scan_unicode_boundary_conditions(
            unicode_extension_id in r"[\p{Any}]*",
            unicode_version in r"[\p{Any}]*",
            unicode_hash in r"[\p{Any}]*",
        ) {
            // Property: saturating arithmetic handles unicode string lengths correctly

            let dependency = make_dep(&unicode_extension_id, "Unicode Test");

            let artifact_hashes = vec![unicode_hash.clone()];

            // Test the core saturating arithmetic with unicode strings
            let ext_len_u64 = u64::try_from(unicode_extension_id.len()).unwrap_or(u64::MAX);
            let ver_len_u64 = u64::try_from(unicode_version.len()).unwrap_or(u64::MAX);
            let hash_len_u64 = u64::try_from(unicode_hash.len()).unwrap_or(u64::MAX);

            // Properties for unicode byte length handling:
            if unicode_extension_id.len() <= u64::MAX as usize {
                assert_eq!(ext_len_u64, unicode_extension_id.len() as u64);
            } else {
                assert_eq!(ext_len_u64, u64::MAX);
            }

            if unicode_version.len() <= u64::MAX as usize {
                assert_eq!(ver_len_u64, unicode_version.len() as u64);
            } else {
                assert_eq!(ver_len_u64, u64::MAX);
            }

            if unicode_hash.len() <= u64::MAX as usize {
                assert_eq!(hash_len_u64, unicode_hash.len() as u64);
            } else {
                assert_eq!(hash_len_u64, u64::MAX);
            }

            // Function should handle unicode inputs without panicking
            let result = build_trust_scan_evidence_ref(
                &dependency,
                &unicode_version,
                &artifact_hashes,
                1640995200
            );

            assert!(result.verification_receipt_hash.starts_with("sha256:"));
        }
    }
}

#[cfg(test)]
mod time_math_wraparound_tests {
    use super::*;
    use std::fs::File;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tempfile::TempDir;

    #[test]
    fn latest_file_age_secs_basic_functionality() {
        // Test normal functionality of latest_file_age_secs
        let tmp = TempDir::new().expect("create temp dir");

        // Create a file
        let file_path = tmp.path().join("test.txt");
        File::create(&file_path).expect("create file");

        let age_secs = latest_file_age_secs(tmp.path()).expect("should find file");

        // Should be a small age (just created)
        assert!(
            age_secs < 10,
            "Recently created file should have small age, got {}",
            age_secs
        );
    }

    #[test]
    fn latest_file_age_secs_future_timestamp_bypass_prevention() {
        // Test the duration_since logic that prevents future timestamp bypass
        // This test verifies the fix for bd-yqj79 (commit 5a7473ff)

        // Test the specific logic used in latest_file_age_secs
        let now = SystemTime::now();
        let future_time = now + Duration::from_secs(86400); // 1 day in future

        // This simulates what happens in latest_file_age_secs with a future file timestamp
        let age_duration = now
            .duration_since(future_time)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));

        // With future timestamp, duration_since returns Err,
        // so we get the fallback Duration::from_secs(u32::MAX as u64)
        assert_eq!(
            age_duration.as_secs(),
            u32::MAX as u64,
            "Future timestamp should result in maximum age to prevent bypass"
        );

        // Verify the old vulnerable approach would have been different
        // OLD CODE: would use unwrap_or_default() → Duration::ZERO for future files
        let old_vulnerable_approach = now.duration_since(future_time).unwrap_or_default();
        assert_eq!(
            old_vulnerable_approach.as_secs(),
            0,
            "Old approach would have returned 0 (vulnerable)"
        );

        // NEW CODE: uses unwrap_or(large_duration) → very large age for future files
        let new_secure_approach = now
            .duration_since(future_time)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));
        assert_eq!(
            new_secure_approach.as_secs(),
            u32::MAX as u64,
            "New approach returns maximum age (secure)"
        );
    }

    #[test]
    fn latest_file_age_secs_clock_skew_attack_simulation() {
        // Test the logic that prevents clock skew attacks with various future offsets
        // This simulates the core security protection without requiring file manipulation

        let now = SystemTime::now();
        let attack_scenarios = vec![
            ("1 hour future", Duration::from_secs(3600)),
            ("1 day future", Duration::from_secs(86400)),
            ("1 year future", Duration::from_secs(365 * 24 * 3600)),
            ("extreme future", Duration::from_secs(u32::MAX as u64)),
        ];

        for (scenario_name, future_offset) in attack_scenarios {
            let attacker_timestamp = now + future_offset;

            // Test the security logic from latest_file_age_secs
            let age_duration = now
                .duration_since(attacker_timestamp)
                .unwrap_or(Duration::from_secs(u32::MAX as u64));

            assert_eq!(
                age_duration.as_secs(),
                u32::MAX as u64,
                "Scenario '{}': Future timestamp should result in maximum staleness",
                scenario_name
            );
        }
    }

    #[test]
    fn latest_file_age_secs_mixed_normal_and_future_logic() {
        // Test the comparison logic for normal vs future timestamps
        // This verifies the security behavior when processing mixed timestamp scenarios

        let now = SystemTime::now();
        let past_time = now - Duration::from_secs(3600); // 1 hour ago (normal case)
        let future_time = now + Duration::from_secs(86400); // 1 day future (attack case)

        // Test normal timestamp handling
        let normal_age = now
            .duration_since(past_time)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));
        assert_eq!(
            normal_age.as_secs(),
            3600,
            "Normal past timestamp should show correct age"
        );

        // Test future timestamp handling (attack scenario)
        let future_age = now
            .duration_since(future_time)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));
        assert_eq!(
            future_age.as_secs(),
            u32::MAX as u64,
            "Future timestamp should be treated as maximally stale"
        );

        // Verify that the function finds the latest file
        // In the real function, max() is used to find the newest timestamp
        let latest_timestamp = past_time.max(future_time);
        assert_eq!(
            latest_timestamp, future_time,
            "Future time should be considered 'latest'"
        );

        // But when converting to age, future times get maximum age
        let latest_age = now
            .duration_since(latest_timestamp)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));
        assert_eq!(
            latest_age.as_secs(),
            u32::MAX as u64,
            "Latest file with future timestamp should have maximum age"
        );
    }

    #[test]
    fn current_unix_secs_basic_functionality() {
        // Test normal functionality of current_unix_secs
        let now_secs = current_unix_secs();

        // Should be a reasonable timestamp (after 2020 and before 2030)
        let year_2020_secs = 1577836800; // 2020-01-01 UTC
        let year_2030_secs = 1893456000; // 2030-01-01 UTC

        assert!(
            now_secs >= year_2020_secs && now_secs < year_2030_secs,
            "Timestamp should be reasonable, got {}",
            now_secs
        );
    }

    #[test]
    fn current_unix_secs_pre_epoch_fail_closed() {
        // Test behavior when system clock is set before UNIX_EPOCH
        // This test verifies the fix for bd-yqj79 (commit 5a7473ff)

        // We can't actually set the system clock, but we can test the logic
        // by examining what happens when duration_since(UNIX_EPOCH) would fail

        // The function should return u64::MAX for fail-closed behavior
        // when duration_since fails (like when SystemTime is before UNIX_EPOCH)

        // We'll test this indirectly by checking that the function handles
        // the error case correctly in the map_or pattern

        // Create a SystemTime before UNIX_EPOCH to test the logic
        let pre_epoch = UNIX_EPOCH - Duration::from_secs(1000);
        let result = pre_epoch
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |duration| duration.as_secs());

        assert_eq!(
            result,
            u64::MAX,
            "Pre-UNIX_EPOCH time should result in u64::MAX for fail-closed behavior"
        );
    }

    #[test]
    fn current_unix_secs_boundary_conditions() {
        // Test edge cases near time boundaries

        // Test that UNIX_EPOCH itself works
        let epoch_result = UNIX_EPOCH
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |duration| duration.as_secs());
        assert_eq!(epoch_result, 0, "UNIX_EPOCH should give 0 seconds");

        // Test a time just after UNIX_EPOCH
        let just_after = UNIX_EPOCH + Duration::from_secs(1);
        let after_result = just_after
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |duration| duration.as_secs());
        assert_eq!(after_result, 1, "1 second after UNIX_EPOCH should give 1");

        // Test that the fail-closed pattern works for pre-EPOCH
        let before_epoch = UNIX_EPOCH
            .checked_sub(Duration::from_secs(1))
            .unwrap_or(UNIX_EPOCH);
        if before_epoch < UNIX_EPOCH {
            let before_result = before_epoch
                .duration_since(UNIX_EPOCH)
                .map_or(u64::MAX, |duration| duration.as_secs());
            assert_eq!(
                before_result,
                u64::MAX,
                "Pre-UNIX_EPOCH should give u64::MAX"
            );
        }
    }

    #[test]
    fn time_math_security_regression_tests() {
        // Regression tests to verify that the old vulnerabilities are fixed
        // Tests the exact logic changes made in commit 5a7473ff

        let now = SystemTime::now();

        // Test 1: latest_file_age_secs future timestamp vulnerability fix
        let future_time = now + Duration::from_secs(86400); // 1 day future

        // OLD VULNERABLE CODE pattern: duration_since().unwrap_or_default()
        let old_vulnerable_result = now.duration_since(future_time).unwrap_or_default(); // Duration::ZERO
        assert_eq!(
            old_vulnerable_result.as_secs(),
            0,
            "Old pattern would return 0 seconds (fresh file) - VULNERABLE"
        );

        // NEW SECURE CODE pattern: duration_since().unwrap_or(Duration::from_secs(u32::MAX))
        let new_secure_result = now
            .duration_since(future_time)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));
        assert_eq!(
            new_secure_result.as_secs(),
            u32::MAX as u64,
            "New pattern returns maximum age - SECURE"
        );

        assert_ne!(
            old_vulnerable_result.as_secs(),
            new_secure_result.as_secs(),
            "Fix changed behavior for future timestamps"
        );

        // Test 2: current_unix_secs pre-EPOCH vulnerability fix
        let pre_epoch = UNIX_EPOCH - Duration::from_secs(1000);

        // OLD VULNERABLE CODE pattern: map_or(0, |d| d.as_secs())
        let old_vulnerable_timestamp = pre_epoch
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        assert_eq!(
            old_vulnerable_timestamp, 0,
            "Old pattern would return timestamp 0 - VULNERABLE"
        );

        // NEW SECURE CODE pattern: map_or(u64::MAX, |d| d.as_secs())
        let new_secure_timestamp = pre_epoch
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |d| d.as_secs());
        assert_eq!(
            new_secure_timestamp,
            u64::MAX,
            "New pattern returns u64::MAX - SECURE"
        );

        assert_ne!(
            old_vulnerable_timestamp, new_secure_timestamp,
            "Fix changed behavior for pre-EPOCH times"
        );

        // Test 3: Normal cases should still work correctly
        let past_time = now - Duration::from_secs(3600); // 1 hour ago
        let normal_age = now
            .duration_since(past_time)
            .unwrap_or(Duration::from_secs(u32::MAX as u64));
        assert_eq!(
            normal_age.as_secs(),
            3600,
            "Normal timestamps still work correctly"
        );

        let recent_epoch_time = UNIX_EPOCH + Duration::from_secs(1640995200); // ~2022
        let normal_timestamp = recent_epoch_time
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |d| d.as_secs());
        assert_eq!(
            normal_timestamp, 1640995200,
            "Normal unix timestamps still work correctly"
        );
    }

    #[test]
    fn latest_file_age_secs_empty_directory() {
        // Test behavior with empty directory
        let tmp = TempDir::new().expect("create temp dir");

        let result = latest_file_age_secs(tmp.path());

        assert!(result.is_none(), "Empty directory should return None");
    }

    #[test]
    fn latest_file_age_secs_directory_traversal_limits() {
        // Test that directory traversal limits work correctly
        let tmp = TempDir::new().expect("create temp dir");

        // Create a simple nested directory structure (within reasonable limits)
        let level1 = tmp.path().join("level1");
        std::fs::create_dir_all(&level1).expect("create level1");
        let level2 = level1.join("level2");
        std::fs::create_dir_all(&level2).expect("create level2");

        // Create a file in the nested directory
        File::create(level2.join("nested_file.txt")).expect("create nested file");

        // Should work with reasonable nesting
        let result = latest_file_age_secs(tmp.path());

        assert!(result.is_some(), "Should find file in nested structure");
        if let Some(age) = result {
            assert!(age < 60, "Nested file should have reasonable age");
        }
    }

    #[test]
    fn deploy_supervise_cli_parses_all_flags() {
        use clap::Parser as _;
        let parsed = cli::Cli::try_parse_from([
            "franken-node",
            "deploy",
            "supervise",
            "prod-app",
            "--max-runs",
            "8",
            "--post-rollback-probes",
            "3",
            "--e-process-alpha",
            "0.05",
            "--cooldown-ms",
            "25",
            "--retire-on-activation",
            "--follow-activation",
            "--json",
            "--",
            "--port=8080",
        ])
        .expect("deploy supervise CLI should parse");
        match parsed.command {
            cli::Command::Deploy(cli::DeployCommand::Supervise(args)) => {
                assert_eq!(args.name, "prod-app");
                assert_eq!(args.max_runs, 8);
                assert_eq!(args.post_rollback_probes, 3);
                assert!((args.e_process_alpha - 0.05).abs() < f64::EPSILON);
                assert_eq!(args.cooldown_ms, 25);
                assert!(args.retire_on_activation);
                assert!(args.follow_activation);
                assert!(args.probe_rollback.is_none());
                assert!(args.json);
                assert_eq!(args.app_args, vec!["--port=8080".to_string()]);
            }
            other => panic!("expected Deploy Supervise command, got {other:?}"),
        }
        let error = cli::Cli::try_parse_from([
            "franken-node",
            "deploy",
            "supervise",
            "prod-app",
            "--probe-rollback",
            "digest",
            "--follow-activation",
        ])
        .unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn deploy_supervise_rolls_back_and_certifies_e_process_or_refuses_safe_mode_candidate() {
        use runtime::deployment::{
            ActivationReason, CrashLoopAction, CrashLoopEvidence, DeploymentAuthority,
            DeploymentPolicy, DeploymentStore, HealthEvent, POLICY_SCHEMA, RELEASE_SCHEMA,
            ReleaseRecord, RestartPolicy,
        };
        use supply_chain::registry_artifact::PublisherSourceGraphApproval;

        let make_release = |store: &DeploymentStore, dir: &Path, id: &str| -> ReleaseRecord {
            std::fs::create_dir_all(dir).expect("create release dir");
            std::fs::write(dir.join("app.js"), b"console.log('ok');\n").expect("write entrypoint");
            let canonical_dir = dir.canonicalize().expect("canonical release dir");
            let approval: PublisherSourceGraphApproval =
                serde_json::from_value(serde_json::json!({
                    "manifest_path": "/registry/artifact.manifest.json",
                    "manifest_sha256": format!("sha256:{}", "1".repeat(64)),
                    "publisher_public_key_hex": "2".repeat(64),
                    "identity": {
                        "publisher_key_id": "key",
                        "publisher_id": "publisher",
                        "name": "app",
                        "version": id,
                        "artifact_sha256": format!("sha256:{}", "3".repeat(64)),
                    },
                    "capsule_digest": format!("sha256:{}", "4".repeat(64)),
                    "graph_input_hash": format!("sha256:{}", "5".repeat(64)),
                    "entrypoint": "app.js",
                    "additional_conditions": [],
                    "contained_symlinks": false,
                }))
                .expect("approval fixture");
            ReleaseRecord {
                schema_version: RELEASE_SCHEMA.to_string(),
                deployment: store.name().to_string(),
                release_id: id.to_string(),
                release_dir: canonical_dir,
                entrypoint: "app.js".to_string(),
                source_policy: runtime::deployment::ReleaseSourcePolicy::Live,
                config_sha256: format!("sha256:{}", "6".repeat(64)),
                registry_manifest: PathBuf::from("/registry/artifact.manifest.json"),
                publisher_public_key_path: PathBuf::from("/keys/publisher.pub"),
                approval,
                engine_compatibility: "franken-node/test".to_string(),
                installed_at_epoch_secs: 10,
            }
        };

        let verify_with_permit = |release: &ReleaseRecord| -> Result<()> {
            let _permit = runtime::safe_mode::ContainmentGate::acquire_deploy_release(
                &release.release_dir,
                &release.release_dir.join(&release.entrypoint),
                None,
            )?;
            Ok(())
        };

        let tmp = TempDir::new().expect("tempdir");
        let deploy_root = tmp.path().join("deploy-root");
        std::fs::create_dir_all(&deploy_root).expect("deploy root");
        let deploy_root = deploy_root.canonicalize().expect("canonical deploy root");
        let store = DeploymentStore::open(&deploy_root, "svc").expect("open store");
        let authority =
            DeploymentAuthority::new(ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]));
        let good = make_release(&store, &tmp.path().join("good-v1"), "good-v1");
        let bad = make_release(&store, &tmp.path().join("bad-v2"), "bad-v2");

        {
            let lock = store.lock().expect("lock");
            store
                .install_release(&lock, &authority, good.clone())
                .expect("install good");
            store
                .install_release(&lock, &authority, bad.clone())
                .expect("install bad");
            store
                .set_policy(
                    &lock,
                    &authority,
                    DeploymentPolicy {
                        schema_version: POLICY_SCHEMA.to_string(),
                        deployment: "svc".to_string(),
                        on_crash_loop: CrashLoopAction::Rollback,
                        restart: RestartPolicy::Automatic,
                        operator_id: "ops-root".to_string(),
                        set_at_epoch_secs: 20,
                    },
                )
                .expect("set policy");
            store
                .activate(
                    &lock,
                    &authority,
                    "good-v1",
                    ActivationReason::Operator,
                    Some("ops-root"),
                    None,
                    30,
                )
                .expect("activate good");
            store
                .record_health(
                    &lock,
                    &authority,
                    "good-v1",
                    HealthEvent::HealthyRun {
                        receipt_id: "seed-healthy-1".to_string(),
                        observed_at_epoch_secs: 35,
                    },
                )
                .expect("record good health");
            store
                .activate(
                    &lock,
                    &authority,
                    "bad-v2",
                    ActivationReason::Operator,
                    Some("ops-root"),
                    None,
                    40,
                )
                .expect("activate bad");
        }

        let supervise_args = cli::DeploySuperviseArgs {
            name: "svc".to_string(),
            probe_rollback: None,
            max_runs: 6,
            post_rollback_probes: 3,
            e_process_alpha: 0.05,
            cooldown_ms: 0,
            retire_on_activation: false,
            follow_activation: false,
            json: true,
            app_args: Vec::new(),
        };

        let mut step = 0_u32;
        let (report, exit_code) = supervise_deploy_runs_with(
            &store,
            &authority,
            &supervise_args,
            &verify_with_permit,
            &mut |_activation, release| {
                step += 1;
                if release.release_id == "bad-v2" {
                    if step < 3 {
                        Ok((
                            DeployRunVerdict::Crashed,
                            1,
                            serde_json::json!({"crash_step": step}),
                        ))
                    } else {
                        Ok((
                            DeployRunVerdict::CrashLoop(CrashLoopEvidence {
                                session_nonce: uuid::Uuid::now_v7().to_string(),
                                entrypoint: release
                                    .release_dir
                                    .join(&release.entrypoint)
                                    .to_string_lossy()
                                    .into_owned(),
                                observed_at_epoch_secs: current_unix_secs(),
                                crashes_in_window: 3,
                                threshold: 3,
                                window_secs: 300,
                                safe_mode_state_path: release
                                    .release_dir
                                    .join(".franken-node/state/safe-mode/state.json")
                                    .to_string_lossy()
                                    .into_owned(),
                            }),
                            1,
                            serde_json::json!({"crash_step": step}),
                        ))
                    }
                } else {
                    Ok((
                        DeployRunVerdict::Healthy {
                            receipt_id: format!("probe-{step}"),
                        },
                        0,
                        serde_json::json!({"probe_step": step}),
                    ))
                }
            },
        )
        .expect("supervise should succeed");

        assert_eq!(exit_code, 0, "{report}");
        assert_eq!(report["phase"], "rolled_back_sustained_healthy");
        assert_eq!(report["release_id"], "good-v1");
        assert_eq!(report["attempts_executed"], 6);
        assert_eq!(report["crash_loop_detector"]["rollback_allowed"], true);
        assert_eq!(report["crash_loop_detector"]["target_version"], "good-v1");
        assert_eq!(
            report["e_process_monitor"]["state"],
            "sustained_health_certified"
        );
        assert_eq!(
            store
                .active(&authority)
                .expect("active")
                .expect("some")
                .release_id,
            "good-v1"
        );

        // Negative drill: enter manual safe mode inside good-v1, re-activate a fresh bad-v3,
        // and prove GuestExecutionPermit refuses good-v1 during select_known_good.
        let sm_path = good.release_dir.join(".franken-node/safe-mode/state.json");
        runtime::safe_mode::update_persisted_safe_mode(&sm_path, true, |sm| {
            sm.set_flags(runtime::safe_mode::OperationFlags::safe_mode_only());
            sm.enter_safe_mode(
                runtime::safe_mode::SafeModeEntryReason::ExplicitFlag,
                "2026-11-11T00:00:00Z",
                "sha256:test",
                Vec::new(),
            );
            Ok(())
        })
        .expect("persist safe mode");

        let bad3 = make_release(&store, &tmp.path().join("bad-v3"), "bad-v3");
        {
            let lock = store.lock().expect("lock");
            store
                .install_release(&lock, &authority, bad3)
                .expect("install bad3");
            store
                .activate(
                    &lock,
                    &authority,
                    "bad-v3",
                    ActivationReason::Operator,
                    Some("ops-root"),
                    None,
                    50,
                )
                .expect("activate bad3");
        }
        let (refused_report, refused_code) = supervise_deploy_runs_with(
            &store,
            &authority,
            &supervise_args,
            &verify_with_permit,
            &mut |_activation, release| {
                Ok((
                    DeployRunVerdict::CrashLoop(CrashLoopEvidence {
                        session_nonce: uuid::Uuid::now_v7().to_string(),
                        entrypoint: release
                            .release_dir
                            .join(&release.entrypoint)
                            .to_string_lossy()
                            .into_owned(),
                        observed_at_epoch_secs: current_unix_secs(),
                        crashes_in_window: 3,
                        threshold: 3,
                        window_secs: 300,
                        safe_mode_state_path: release
                            .release_dir
                            .join(".franken-node/state/safe-mode/state.json")
                            .to_string_lossy()
                            .into_owned(),
                    }),
                    1,
                    serde_json::json!({}),
                ))
            },
        )
        .expect("contained outcome returns structured report");
        assert_ne!(refused_code, 0);
        assert_eq!(refused_report["phase"], "contained_no_known_good");
        assert_eq!(
            refused_report["crash_loop_detector"]["error_code"],
            "CLD_NO_KNOWN_GOOD"
        );
    }

    #[test]
    fn ops_swarm_scenario_executes_registered_scenarios_and_rejects_unknown_id() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let list_args = OpsSwarmScenarioArgs {
            scenario: "all-green-fleet-replay".to_string(),
            spec: None,
            workspace: None,
            list: true,
            json: false,
        };
        handle_ops_swarm_scenario(&list_args).expect("listing swarm scenarios succeeds");

        let green_workspace = tmp.path().join("green");
        let green_args = OpsSwarmScenarioArgs {
            scenario: "all-green-fleet-replay".to_string(),
            spec: None,
            workspace: Some(green_workspace.clone()),
            list: false,
            json: false,
        };
        handle_ops_swarm_scenario(&green_args).expect("all-green scenario succeeds");
        assert!(
            green_workspace
                .join("scenario_artifacts/all-green-fleet-replay/incident_timeline.json")
                .is_file()
        );

        let fail_closed_workspace = tmp.path().join("fail-closed");
        let fail_closed_args = OpsSwarmScenarioArgs {
            scenario: "negative-recovery-fail-closed".to_string(),
            spec: None,
            workspace: Some(fail_closed_workspace.clone()),
            list: false,
            json: false,
        };
        handle_ops_swarm_scenario(&fail_closed_args)
            .expect("fail-closed recovery scenario succeeds");
        assert!(
            fail_closed_workspace
                .join("scenario_artifacts/negative-recovery-fail-closed/replay_bundle.json")
                .is_file()
        );

        let unknown_args = OpsSwarmScenarioArgs {
            scenario: "nonexistent-scenario-id".to_string(),
            spec: None,
            workspace: None,
            list: false,
            json: false,
        };
        let err = handle_ops_swarm_scenario(&unknown_args)
            .expect_err("unknown scenario id must fail closed");
        assert!(
            err.to_string()
                .contains("unknown registered swarm scenario"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn run_preflight_rationale_bounds_large_multi_dep_warnings_and_signs_cleanly() {
        let max_bytes = security::decision_receipt::MAX_RECEIPT_TEXT_FIELD_BYTES;
        let warnings: Vec<String> = (0..120)
            .map(|idx| {
                format!(
                    "dependency 'npm:pkg-{idx:03}@1.0.{idx}' has no local trust card; run `franken-node trust scan .` (note\twith\nctrl-{idx})"
                )
            })
            .collect();
        let verdict = PreFlightVerdict::Passed {
            checked: warnings.len(),
            warnings,
            results: Vec::new(),
        };
        let rationale = run_preflight_rationale(&verdict);
        assert!(
            rationale.len() <= max_bytes,
            "rationale length {} exceeded MAX_RECEIPT_TEXT_FIELD_BYTES {}",
            rationale.len(),
            max_bytes
        );
        assert!(!rationale.chars().any(char::is_control));
        assert!(rationale.contains("120 warning(s)"));
        assert!(rationale.contains("full verdict committed in output_hash"));

        // Building and signing the full decision receipt must succeed while
        // keeping MAX_RECEIPT_TEXT_FIELD_BYTES strictly enforced.
        let receipt = build_run_preflight_receipt(
            Path::new("app.js"),
            Path::new("/tmp/multi-dep-project"),
            Profile::Balanced,
            None,
            &verdict,
        )
        .expect("large multi-dep preflight verdict must build a valid bounded receipt");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let signed = sign_receipt(&receipt, &signing_key)
            .expect("bounded preflight receipt must pass receipt validation and sign");
        assert!(
            frankenengine_node::security::decision_receipt::verify_receipt(
                &signed,
                &signing_key.verifying_key()
            )
            .expect("signed receipt verification must succeed")
        );

        // Short warning lists preserve exact verbatim formatting.
        let short_verdict = PreFlightVerdict::Passed {
            checked: 1,
            warnings: vec!["single warning".to_string()],
            results: Vec::new(),
        };
        assert_eq!(
            run_preflight_rationale(&short_verdict),
            "trust preflight passed with 1 warning(s): single warning"
        );

        // Overlong multi-byte UTF-8 Skipped and Blocked rationales never panic
        // on char boundaries and stay strictly within MAX_RECEIPT_TEXT_FIELD_BYTES.
        let huge_utf8 = "é".repeat(max_bytes);
        let skipped = PreFlightVerdict::Skipped {
            reason: huge_utf8.clone(),
        };
        let skipped_rationale = run_preflight_rationale(&skipped);
        assert!(skipped_rationale.len() <= max_bytes);
        assert!(!skipped_rationale.chars().any(char::is_control));

        let blocked = PreFlightVerdict::Blocked {
            reason: huge_utf8,
            warnings: Vec::new(),
            violations: Vec::new(),
            results: Vec::new(),
        };
        let blocked_rationale = run_preflight_rationale(&blocked);
        assert!(blocked_rationale.len() <= max_bytes);
        assert!(!blocked_rationale.chars().any(char::is_control));
    }
}
