//! Golden artifact testing infrastructure for trust-card, registry, and claims modules
//!
//! This module provides utilities for golden file testing with proper scrubbing
//! of dynamic values (UUIDs, timestamps, paths, etc.) following the patterns
//! from the testing-golden-artifacts skill.

use regex::Regex;
use serde_json::Value;
use std::{fs, path::PathBuf};

/// Universal golden comparison function that supports scrubbing
pub fn assert_golden(test_name: &str, actual: &str) {
    let golden_path = golden_path_for(test_name);

    if std::env::var("UPDATE_GOLDENS").as_deref() == Ok("1") {
        fs::create_dir_all(golden_path.parent().unwrap()).unwrap();
        fs::write(&golden_path, actual).unwrap();
        eprintln!("[GOLDEN] Updated: {}", golden_path.display());
        return;
    }

    let expected = fs::read_to_string(&golden_path)
        .unwrap_or_else(|error| panic!("Cannot read golden {}: {error}", golden_path.display()));

    if actual != expected {
        // A failed assertion must leave the worker's source tree untouched.
        // Include escaped context so color codes and final newlines are visible.
        let offset = expected
            .bytes()
            .zip(actual.bytes())
            .take_while(|(left, right)| left == right)
            .count();
        panic!(
            "GOLDEN MISMATCH: {} at byte {offset}\n\
             expected ({} bytes): {:?}\n\
             actual   ({} bytes): {:?}",
            golden_path.display(),
            expected.len(),
            mismatch_context(&expected, offset),
            actual.len(),
            mismatch_context(actual, offset),
        );
    }
}

fn mismatch_context(text: &str, offset: usize) -> &str {
    let start = text.floor_char_boundary(offset.saturating_sub(40));
    let end = text.floor_char_boundary(offset.saturating_add(100));
    &text[start..end]
}

/// Assert golden for JSON with automatic pretty-printing.
///
/// bd-6r7c4: shared helper module, `#[path]`-included by several golden test
/// targets. Not every including target calls every helper, so `dead_code` fires
/// per-target even though the function is live overall.
#[allow(dead_code)]
pub fn assert_json_golden(test_name: &str, value: &Value) {
    let actual = serde_json::to_string_pretty(value).unwrap();
    assert_golden(test_name, &actual);
}

/// Assert golden with dynamic value scrubbing
pub fn assert_scrubbed_golden(test_name: &str, actual: &str) {
    let scrubbed = scrub_dynamic_values(actual);
    assert_golden(test_name, &scrubbed);
}

/// Assert JSON golden with scrubbing
pub fn assert_scrubbed_json_golden(test_name: &str, value: &Value) {
    let actual = serde_json::to_string_pretty(value).unwrap();
    assert_scrubbed_golden(test_name, &actual);
}

/// Standard scrubber for dynamic values common in franken-node outputs
pub fn scrub_dynamic_values(input: &str) -> String {
    let mut result = input.to_string();

    // UUIDs → [UUID]
    let uuid_re =
        Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    result = uuid_re.replace_all(&result, "[UUID]").to_string();

    // ISO timestamps → [TIMESTAMP]
    let ts_re =
        Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?").unwrap();
    result = ts_re.replace_all(&result, "[TIMESTAMP]").to_string();

    // Bare ISO dates (not part of a full timestamp — e.g. a date embedded in an
    // identifier such as `frame-2026-04-20-001`) → [DATE]. Runs *after* the full
    // timestamp pass so `...THH:MM:SSZ` values have already become [TIMESTAMP],
    // and after the UUID pass so hyphenated hex groups are already [UUID].
    let date_re = Regex::new(r"\d{4}-\d{2}-\d{2}").unwrap();
    result = date_re.replace_all(&result, "[DATE]").to_string();

    // Unix timestamps → [UNIX_TIMESTAMP]. Accept 10-13 digit runs so both
    // second- and millisecond-precision epoch values are normalized (a 14+ digit
    // run has no word-boundary-delimited 10-13 window, so large fixed constants
    // such as u64::MAX are left readable).
    let unix_ts_re = Regex::new(r"\b\d{10,13}(\.\d+)?\b").unwrap();
    result = unix_ts_re
        .replace_all(&result, "[UNIX_TIMESTAMP]")
        .to_string();

    // Memory addresses → [ADDR]
    let addr_re = Regex::new(r"0x[0-9a-f]{6,16}").unwrap();
    result = addr_re.replace_all(&result, "[ADDR]").to_string();

    // Durations → [DURATION]
    let dur_re = Regex::new(r"\d+(\.\d+)?\s*(ms|us|ns|s|sec|min)").unwrap();
    result = dur_re.replace_all(&result, "[DURATION]").to_string();

    // Absolute paths → [PATH]. Preserve slash-separated words such as
    // `require/export` that are not filesystem paths.
    let path_re = Regex::new(r#"(?m)(^|[\s="'\(])(/[a-zA-Z0-9][a-zA-Z0-9/_.-]*)"#).unwrap();
    result = path_re.replace_all(&result, "${1}[PATH]").to_string();

    // Hash values → [HASH]
    let hash_re = Regex::new(r"\b[a-f0-9]{40,64}\b").unwrap();
    result = hash_re.replace_all(&result, "[HASH]").to_string();

    // Artifact IDs → [ARTIFACT_ID]
    let artifact_id_re = Regex::new(r"artifact_id=[a-f0-9]{16}").unwrap();
    result = artifact_id_re
        .replace_all(&result, "artifact_id=[ARTIFACT_ID]")
        .to_string();

    // Extension IDs with version → normalize versions
    let ext_id_re = Regex::new(r"(npm:[@a-z0-9-/]+)@\d+\.\d+\.\d+").unwrap();
    result = ext_id_re.replace_all(&result, "${1}@[VERSION]").to_string();

    // Key IDs (hexadecimal, 8-16 chars) → [KEY_ID]
    let key_id_re = Regex::new(r"\b[a-f0-9]{8,16}\b").unwrap();
    result = key_id_re.replace_all(&result, "[KEY_ID]").to_string();

    result
}

/// Get path to golden file for test
fn golden_path_for(test_name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{test_name}.golden"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatch_context_bounds_long_lines_and_preserves_partial_utf8_matches() {
        let text = format!("{}🔴\x1b[31merror\n{}", "界".repeat(80), "界".repeat(80));
        let offset = text.find('🔴').unwrap() + 2;
        let context = mismatch_context(&text, offset);
        assert!(context.contains("🔴\x1b[31merror\n"));
        assert!(context.len() <= 143);
        assert_eq!(mismatch_context("", 0), "");
        assert_eq!(mismatch_context("ok\n", 3), "ok\n");
    }

    #[test]
    fn test_scrubber_handles_uuids() {
        let input = "uuid: 550e8400-e29b-41d4-a716-446655440000";
        let output = scrub_dynamic_values(input);
        assert_eq!(output, "uuid: [UUID]");
    }

    #[test]
    fn test_scrubber_handles_timestamps() {
        let input = "created_at: 2024-01-15T10:30:00Z";
        let output = scrub_dynamic_values(input);
        assert_eq!(output, "created_at: [TIMESTAMP]");
    }

    #[test]
    fn test_scrubber_handles_paths() {
        let input = "path: /home/user/project/file.txt";
        let output = scrub_dynamic_values(input);
        assert_eq!(output, "path: [PATH]");
    }

    #[test]
    fn test_scrubber_preserves_slash_separated_words() {
        let input = "rewrote 1 CommonJS require/export declaration(s) to ESM syntax";
        let output = scrub_dynamic_values(input);
        assert_eq!(output, input);
    }

    #[test]
    fn test_scrubber_handles_extension_ids() {
        let input = "npm:@acme/auth-guard@1.4.2";
        let output = scrub_dynamic_values(input);
        assert_eq!(output, "npm:@acme/auth-guard@[VERSION]");
    }
}

// Include incident golden tests module
pub mod incident_golden_tests;

// Include canonical serializer golden tests module
pub mod canonical_serializer_golden_tests;
