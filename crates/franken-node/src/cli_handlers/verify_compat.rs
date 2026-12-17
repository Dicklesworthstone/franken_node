//! CLI handlers for `franken-node verify` (`module`, `migration`, `compatibility`,
//! and `corpus`).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use frankenengine_node::cli::{
    VerifyCompatibilityArgs, VerifyCorpusArgs, VerifyMigrationArgs, VerifyModuleArgs,
};
use frankenengine_node::{bounded_read_to_string, ops, security};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use uuid::Uuid;

use super::verify::{
    VERIFY_CORPUS_MAX_EVIDENCE_AGE_DAYS, VERIFY_CORPUS_MIN_COMPAT_REPORT_CASES,
    VERIFY_CORPUS_MIN_FIXTURE_CASES, VERIFY_CORPUS_REQUIRED_API_FAMILIES,
    VERIFY_CORPUS_REQUIRED_MANIFEST_BANDS, VERIFY_CORPUS_REQUIRED_REPORT_BANDS,
    VERIFY_CORPUS_REQUIRED_RISK_BANDS, VERIFY_CORPUS_SEARCH_ROOTS, VERIFY_CORPUS_SUPPORTED_KINDS,
    VERIFY_MIGRATION_EVIDENCE_PATH_FIELDS, VERIFY_MIGRATION_EVIDENCE_SCHEMA_VERSION,
    VERIFY_MIGRATION_IDS, VERIFY_MODULE_IDS, build_verify_output, build_verify_output_with_details,
    emit_verify_output, validate_verify_compat,
};
use crate::{
    MAX_GENERAL_FILE_BYTES, VerifyContractOutput, VerifyCorpusArtifactKind, VerifyCorpusInvariant,
    VerifyCorpusKindRequest, VerifyCorpusValidationReport, parse_profile_override,
    read_package_manifest_object, should_skip_bundle_scan_dir,
};

pub(crate) fn summarize_expected_ids(values: &[&str], preview_count: usize) -> String {
    let mut preview = values
        .iter()
        .take(preview_count)
        .copied()
        .collect::<Vec<_>>();
    if values.len() > preview_count {
        preview.push("...");
    }
    preview.join(", ")
}

pub(crate) fn normalize_verify_identifier(raw: &str) -> String {
    raw.trim().replace('-', "_").to_ascii_lowercase()
}

/// Check if a verify identifier contains only safe characters.
/// Safe characters are ASCII letters, digits, underscores, and hyphens.
pub(crate) fn is_safe_verify_identifier(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

pub(crate) fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")))
        .to_path_buf()
}

pub(crate) fn crate_source_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

pub(crate) fn resolve_verify_module_source(module_id: &str) -> Result<Option<PathBuf>> {
    let src_root = crate_source_root();
    let file = resolve_relative_path_within_root(
        &src_root,
        Path::new(&format!("{module_id}.rs")),
        "verify module source",
    )?;
    if file.is_file() {
        return Ok(Some(file));
    }

    let dir_mod = resolve_relative_path_within_root(
        &src_root,
        &Path::new(module_id).join("mod.rs"),
        "verify module source",
    )?;
    Ok(dir_mod.is_file().then_some(dir_mod))
}

pub(crate) fn parse_module_declaration_name(line: &str) -> Option<String> {
    let trimmed = line.split("//").next().unwrap_or("").trim();
    if !trimmed.ends_with(';') {
        return None;
    }

    for prefix in ["pub(crate) mod ", "pub mod ", "mod "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let name = rest.trim_end_matches(';').trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }

    None
}

pub(crate) fn parse_path_attribute(line: &str) -> Option<String> {
    let trimmed = line.split("//").next().unwrap_or("").trim();
    if !trimmed.starts_with("#[path") {
        return None;
    }

    let start = trimmed.find('"')?;
    let rest = &trimmed[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub(crate) fn contains_top_level_module_declaration(source: &str, module_id: &str) -> bool {
    source.lines().any(|line| {
        let trimmed = line.split("//").next().unwrap_or("").trim();
        for prefix in ["pub(crate) mod ", "pub mod ", "mod "] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let candidate = rest
                    .split(|ch: char| ch == ';' || ch == '{' || ch.is_whitespace())
                    .next()
                    .unwrap_or("");
                if candidate == module_id {
                    return true;
                }
            }
        }
        false
    })
}

pub(crate) fn locate_verify_module_declaration(module_id: &str) -> Option<PathBuf> {
    for candidate in [
        crate_source_root().join("lib.rs"),
        crate_source_root().join("main.rs"),
    ] {
        let Ok(source) = bounded_read_to_string(&candidate, MAX_GENERAL_FILE_BYTES) else {
            continue;
        };
        if contains_top_level_module_declaration(&source, module_id) {
            return Some(candidate);
        }
    }

    None
}

pub(crate) fn nested_module_root(module_source_path: &Path) -> PathBuf {
    if module_source_path
        .file_name()
        .and_then(|value| value.to_str())
        == Some("mod.rs")
    {
        module_source_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        module_source_path.with_extension("")
    }
}

pub(crate) fn resolve_nested_module_source(
    module_source_path: &Path,
    module_name: &str,
    path_override: Option<&str>,
) -> PathBuf {
    let root = nested_module_root(module_source_path);
    if let Some(path_override) = path_override {
        return root.join(path_override);
    }

    let file = root.join(format!("{module_name}.rs"));
    if file.is_file() {
        return file;
    }

    root.join(module_name).join("mod.rs")
}

pub(crate) fn collect_declared_module_dependencies(
    module_source_path: &Path,
    source: &str,
) -> Vec<serde_json::Value> {
    let mut dependencies = Vec::new();
    let mut pending_path_override: Option<String> = None;

    for line in source.lines() {
        let trimmed = line.split("//").next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(path_override) = parse_path_attribute(trimmed) {
            pending_path_override = Some(path_override);
            continue;
        }

        if let Some(module_name) = parse_module_declaration_name(trimmed) {
            let path = resolve_nested_module_source(
                module_source_path,
                &module_name,
                pending_path_override.as_deref(),
            );
            let exists = path.is_file();
            dependencies.push(serde_json::json!({
                "name": module_name,
                "path": path.display().to_string(),
                "exists": exists,
            }));
            pending_path_override = None;
            continue;
        }

        pending_path_override = None;
    }

    dependencies
}

pub(crate) fn resolve_verify_migration_lane_source(migration_id: &str) -> Option<PathBuf> {
    let src_root = crate_source_root().join("migration");
    let path = match migration_id {
        "audit" | "rewrite" | "validate" => src_root.join("mod.rs"),
        "bpet_migration_gate" => src_root.join("bpet_migration_gate.rs"),
        "dgis_migration_gate" => src_root.join("dgis_migration_gate.rs"),
        _ => return None,
    };

    path.is_file().then_some(path)
}

pub(crate) fn resolve_relative_path_within_root(
    root: &Path,
    relative: &Path,
    context: &str,
) -> Result<PathBuf> {
    let canonical_root = root
        .canonicalize()
        .with_context(|| format!("{context}: failed resolving root {}", root.display()))?;
    let mut resolved = canonical_root.clone();

    for component in relative.components() {
        match component {
            std::path::Component::Normal(value) => resolved.push(value),
            _ => {
                anyhow::bail!(
                    "{context}: path must stay within {}: {}",
                    canonical_root.display(),
                    relative.display()
                );
            }
        }

        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let canonical = resolved.canonicalize().unwrap_or_else(|_| resolved.clone());
                if !canonical.starts_with(&canonical_root) {
                    anyhow::bail!(
                        "{context}: path must not escape {} via symlink: {} -> {}",
                        canonical_root.display(),
                        resolved.display(),
                        canonical.display()
                    );
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "{context}: failed reading path {}: {err}",
                    resolved.display()
                ));
            }
        }
    }

    Ok(resolved)
}

pub(crate) fn migration_state_dir(project_root: &Path) -> PathBuf {
    project_root.join(".franken-node/state/migrations")
}

pub(crate) fn resolve_verify_migration_record_path(
    project_root: &Path,
    normalized_id: &str,
) -> Result<Option<PathBuf>> {
    let record_path = resolve_relative_path_within_root(
        project_root,
        &Path::new(".franken-node")
            .join("state")
            .join("migrations")
            .join(format!("{normalized_id}.json")),
        "verify migration record",
    )?;
    Ok(record_path.is_file().then_some(record_path))
}

pub(crate) fn extract_record_string(
    record: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Option<String> {
    record
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

pub(crate) fn migration_record_status(
    record: &serde_json::Map<String, serde_json::Value>,
) -> String {
    extract_record_string(record, "status")
        .map(|status| normalize_verify_identifier(&status))
        .or_else(|| extract_record_string(record, "rolled_back_at").map(|_| "rolled_back".into()))
        .or_else(|| extract_record_string(record, "applied_at").map(|_| "applied".into()))
        .unwrap_or_else(|| "pending".to_string())
}

pub(crate) fn extract_record_bool(
    record: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Option<bool> {
    record.get(field).and_then(serde_json::Value::as_bool)
}

pub(crate) fn verify_migration_search_locations(
    project_root: &Path,
    normalized_id: &str,
    lane_source: Option<&Path>,
) -> Vec<serde_json::Value> {
    let mut locations = vec![serde_json::json!({
        "kind": "state_record",
        "path": migration_state_dir(project_root)
            .join(format!("{normalized_id}.json"))
            .display()
            .to_string(),
    })];

    if let Some(lane_source) = lane_source {
        locations.push(serde_json::json!({
            "kind": "lane_source",
            "path": lane_source.display().to_string(),
            "authority": "diagnostic_only",
        }));
    }

    locations
}

pub(crate) fn push_verify_migration_invariant_failure(
    failures: &mut Vec<serde_json::Value>,
    invariant_id: &str,
    field: &str,
    observed: serde_json::Value,
    expected: impl Into<String>,
    remediation_hint: impl Into<String>,
) {
    failures.push(serde_json::json!({
        "invariant_id": invariant_id,
        "field": field,
        "observed": observed,
        "expected": expected.into(),
        "severity": "error",
        "remediation_hint": remediation_hint.into(),
    }));
}

pub(crate) fn verify_migration_project_root_matches(project_root: &Path, declared: &str) -> bool {
    let declared_path = Path::new(declared);
    let declared_path = if declared_path.is_absolute() {
        declared_path.to_path_buf()
    } else {
        project_root.join(declared_path)
    };
    let Ok(expected) = project_root.canonicalize() else {
        return false;
    };
    let Ok(observed) = declared_path.canonicalize() else {
        return false;
    };
    observed == expected
}

pub(crate) fn evaluate_migration_evidence_path(
    project_root: &Path,
    field: &str,
    raw_path: &str,
) -> serde_json::Value {
    match resolve_relative_path_within_root(
        project_root,
        Path::new(raw_path),
        "migration evidence artifact",
    ) {
        Ok(resolved) => {
            let exists = resolved.is_file();
            serde_json::json!({
                "field": field,
                "path": raw_path,
                "resolved_path": resolved.display().to_string(),
                "exists": exists,
            })
        }
        Err(err) => serde_json::json!({
            "field": field,
            "path": raw_path,
            "exists": false,
            "error": err.to_string(),
        }),
    }
}

pub(crate) fn evaluate_migration_evidence_artifacts(
    project_root: &Path,
    record: &serde_json::Map<String, serde_json::Value>,
) -> Vec<serde_json::Value> {
    VERIFY_MIGRATION_EVIDENCE_PATH_FIELDS
        .iter()
        .filter_map(|field| {
            extract_record_string(record, field)
                .map(|raw_path| evaluate_migration_evidence_path(project_root, field, &raw_path))
        })
        .collect()
}

pub(crate) fn summarize_verify_migration_failures(failures: &[serde_json::Value]) -> String {
    failures
        .iter()
        .filter_map(|failure| {
            failure
                .get("invariant_id")
                .and_then(serde_json::Value::as_str)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn evaluate_migration_post_condition(
    project_root: &Path,
    condition: &serde_json::Value,
    index: usize,
) -> serde_json::Value {
    match condition {
        serde_json::Value::String(path) => {
            let raw_path = path.trim();
            if raw_path.is_empty() {
                return serde_json::json!({
                    "index": index,
                    "path": path,
                    "passed": false,
                    "error": "post-condition string path must not be empty",
                });
            }
            match resolve_relative_path_within_root(
                project_root,
                Path::new(raw_path),
                "migration post-condition",
            ) {
                Ok(resolved) => {
                    let exists = resolved.exists();
                    serde_json::json!({
                        "index": index,
                        "path": raw_path,
                        "resolved_path": resolved.display().to_string(),
                        "expected_exists": true,
                        "actual_exists": exists,
                        "passed": exists,
                    })
                }
                Err(err) => serde_json::json!({
                    "index": index,
                    "path": raw_path,
                    "expected_exists": true,
                    "actual_exists": false,
                    "passed": false,
                    "error": err.to_string(),
                }),
            }
        }
        serde_json::Value::Object(object) => {
            let raw_path = object
                .get("path")
                .or_else(|| object.get("file"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let expected_exists = object
                .get("exists")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let expected_contains = object
                .get("contains")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);

            let Some(raw_path) = raw_path else {
                return serde_json::json!({
                    "index": index,
                    "passed": false,
                    "error": "post-condition object is missing `path` or `file`",
                });
            };

            match resolve_relative_path_within_root(
                project_root,
                Path::new(raw_path),
                "migration post-condition",
            ) {
                Ok(resolved) => {
                    let actual_exists = resolved.exists();
                    let actual_contains = expected_contains.as_ref().and_then(|needle| {
                        bounded_read_to_string(&resolved, MAX_GENERAL_FILE_BYTES)
                            .ok()
                            .map(|contents| contents.contains(needle))
                    });
                    let contains_ok = match expected_contains.as_ref() {
                        Some(_) => actual_contains.unwrap_or(false),
                        None => true,
                    };
                    let passed = actual_exists == expected_exists && contains_ok;

                    serde_json::json!({
                        "index": index,
                        "path": raw_path,
                        "resolved_path": resolved.display().to_string(),
                        "expected_exists": expected_exists,
                        "actual_exists": actual_exists,
                        "expected_contains": expected_contains,
                        "actual_contains": actual_contains,
                        "passed": passed,
                    })
                }
                Err(err) => serde_json::json!({
                    "index": index,
                    "path": raw_path,
                    "expected_exists": expected_exists,
                    "actual_exists": false,
                    "expected_contains": expected_contains,
                    "actual_contains": serde_json::Value::Null,
                    "passed": false,
                    "error": err.to_string(),
                }),
            }
        }
        _ => serde_json::json!({
            "index": index,
            "passed": false,
            "error": "post-condition must be a string path or object",
        }),
    }
}

pub(crate) fn evaluate_migration_post_conditions(
    project_root: &Path,
    record: &serde_json::Map<String, serde_json::Value>,
) -> Vec<serde_json::Value> {
    record
        .get("post_conditions")
        .and_then(serde_json::Value::as_array)
        .map(|conditions| {
            conditions
                .iter()
                .enumerate()
                .map(|(index, condition)| {
                    evaluate_migration_post_condition(project_root, condition, index)
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn summarize_post_condition_results(results: &[serde_json::Value]) -> String {
    if results.is_empty() {
        return "no post-conditions declared".to_string();
    }

    let failures = results
        .iter()
        .filter(|result| {
            !result
                .get("passed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        })
        .map(|result| {
            result
                .get("path")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string)
                .or_else(|| {
                    result
                        .get("error")
                        .and_then(serde_json::Value::as_str)
                        .map(ToString::to_string)
                })
                .unwrap_or_else(|| "unknown-post-condition".to_string())
        })
        .collect::<Vec<_>>();

    if failures.is_empty() {
        return format!("all {} post-conditions satisfied", results.len());
    }

    format!(
        "{} of {} post-conditions failed: {}",
        failures.len(),
        results.len(),
        failures.join(", ")
    )
}

pub(crate) fn build_verify_migration_record_output(
    project_root: &Path,
    normalized_id: &str,
    record_path: &Path,
    record: &serde_json::Map<String, serde_json::Value>,
    compat_version: Option<u16>,
) -> VerifyContractOutput {
    tracing::info!(
        migration_id = normalized_id,
        record_path = %record_path.display(),
        "migration_verify_started"
    );

    let status = migration_record_status(record);
    let schema_version = extract_record_string(record, "schema_version");
    let record_migration_id = extract_record_string(record, "migration_id")
        .map(|value| normalize_verify_identifier(&value));
    let declared_project_root = extract_record_string(record, "project_root");
    let declared_post_conditions_met = extract_record_bool(record, "post_conditions_met");
    let post_conditions = evaluate_migration_post_conditions(project_root, record);
    let evaluated_post_conditions_met = post_conditions.iter().all(|entry| {
        entry
            .get("passed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    });
    let evidence_artifacts = evaluate_migration_evidence_artifacts(project_root, record);
    let evidence_artifact_present = evidence_artifacts.iter().any(|artifact| {
        artifact
            .get("exists")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    });
    let mut failures = Vec::new();
    let mut missing_fields = Vec::new();

    match schema_version.as_deref() {
        Some(VERIFY_MIGRATION_EVIDENCE_SCHEMA_VERSION) => {}
        Some(observed) => push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_SCHEMA_UNSUPPORTED",
            "schema_version",
            serde_json::Value::String(observed.to_string()),
            VERIFY_MIGRATION_EVIDENCE_SCHEMA_VERSION,
            "write a migration evidence record using the supported schema version",
        ),
        None => {
            missing_fields.push("schema_version");
            push_verify_migration_invariant_failure(
                &mut failures,
                "MIGRATION_EVIDENCE_SCHEMA_MISSING",
                "schema_version",
                serde_json::Value::Null,
                VERIFY_MIGRATION_EVIDENCE_SCHEMA_VERSION,
                "include schema_version in the migration evidence record",
            );
        }
    }

    match record_migration_id.as_deref() {
        Some(observed) if observed == normalized_id => {}
        Some(observed) => push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_ID_MISMATCH",
            "migration_id",
            serde_json::Value::String(observed.to_string()),
            normalized_id,
            "write evidence for the requested migration id or verify the matching id",
        ),
        None => {
            missing_fields.push("migration_id");
            push_verify_migration_invariant_failure(
                &mut failures,
                "MIGRATION_EVIDENCE_ID_MISSING",
                "migration_id",
                serde_json::Value::Null,
                normalized_id,
                "include migration_id in the migration evidence record",
            );
        }
    }

    match declared_project_root.as_deref() {
        Some(declared) if verify_migration_project_root_matches(project_root, declared) => {}
        Some(declared) => push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_PROJECT_ROOT_MISMATCH",
            "project_root",
            serde_json::Value::String(declared.to_string()),
            project_root.display().to_string(),
            "regenerate evidence from the same project root being verified",
        ),
        None => {
            missing_fields.push("project_root");
            push_verify_migration_invariant_failure(
                &mut failures,
                "MIGRATION_EVIDENCE_PROJECT_ROOT_MISSING",
                "project_root",
                serde_json::Value::Null,
                project_root.display().to_string(),
                "include the project_root that produced the migration evidence",
            );
        }
    }

    if !matches!(status.as_str(), "applied" | "rolled_back") {
        push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_STATUS_NOT_SUCCESSFUL",
            "status",
            serde_json::Value::String(status.clone()),
            "applied or rolled_back",
            "complete the migration, validation, or rollback before using this evidence as PASS",
        );
    }

    if let Some(false) = declared_post_conditions_met {
        push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_POST_CONDITIONS_DECLARED_FAILED",
            "post_conditions_met",
            serde_json::Value::Bool(false),
            "true",
            "rerun migration validation until recorded post_conditions_met is true",
        );
    }

    if !evaluated_post_conditions_met {
        push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_POST_CONDITIONS_FAILED",
            "post_conditions",
            serde_json::Value::Bool(false),
            "all declared post-conditions pass",
            "fix missing or invalid post-condition artifacts and regenerate evidence",
        );
    }

    if post_conditions.is_empty() {
        missing_fields.push("post_conditions");
        push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_POST_CONDITIONS_MISSING",
            "post_conditions",
            serde_json::Value::Null,
            "non-empty post_conditions array",
            "record at least one concrete post-condition instead of relying on post_conditions_met alone",
        );
    }

    if evidence_artifacts.is_empty() {
        missing_fields.push("evidence_artifact_path");
        push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_ARTIFACT_MISSING",
            "evidence_artifacts",
            serde_json::Value::Null,
            VERIFY_MIGRATION_EVIDENCE_PATH_FIELDS.join(", "),
            "include at least one audit, rewrite, rollback, validation, or lockstep evidence artifact path",
        );
    } else if !evidence_artifact_present {
        push_verify_migration_invariant_failure(
            &mut failures,
            "MIGRATION_EVIDENCE_ARTIFACT_UNREADABLE",
            "evidence_artifacts",
            serde_json::Value::Array(evidence_artifacts.clone()),
            "at least one evidence artifact exists under the project root",
            "write evidence artifact files before verifying migration success",
        );
    }

    let diff_summary = summarize_post_condition_results(&post_conditions);
    let passed = failures.is_empty();
    if passed {
        tracing::info!(
            migration_id = normalized_id,
            record_path = %record_path.display(),
            status = status.as_str(),
            "migration_verify_completed"
        );
    } else {
        tracing::warn!(
            migration_id = normalized_id,
            record_path = %record_path.display(),
            status = status.as_str(),
            failures = %summarize_verify_migration_failures(&failures),
            "migration_verify_completed"
        );
    }

    let reason = if passed {
        format!(
            "migration `{normalized_id}` has authoritative `{status}` evidence and all required invariants passed"
        )
    } else {
        format!(
            "migration `{normalized_id}` evidence at {} is not authoritative: {}",
            record_path.display(),
            summarize_verify_migration_failures(&failures)
        )
    };

    build_verify_output_with_details(
        "verify migration",
        compat_version,
        if passed { "PASS" } else { "FAIL" },
        if passed { "pass" } else { "fail" },
        if passed { 0 } else { 1 },
        reason,
        Some(serde_json::json!({
            "migration_id": normalized_id,
            "record_migration_id": record_migration_id,
            "record_path": record_path.display().to_string(),
            "status": status,
            "authority": if passed { "authoritative" } else { "invalid" },
            "schema_version": schema_version,
            "expected_schema_version": VERIFY_MIGRATION_EVIDENCE_SCHEMA_VERSION,
            "project_root": declared_project_root,
            "expected_project_root": project_root.display().to_string(),
            "searched_locations": verify_migration_search_locations(project_root, normalized_id, None),
            "post_conditions_met": evaluated_post_conditions_met && declared_post_conditions_met.unwrap_or(true),
            "declared_post_conditions_met": declared_post_conditions_met,
            "evaluated_post_conditions_met": evaluated_post_conditions_met,
            "post_conditions": post_conditions,
            "evidence_artifacts": evidence_artifacts,
            "invariant_failures": failures,
            "missing_fields": missing_fields,
            "diff_summary": diff_summary,
            "live_rewrite": false,
            "source": "local_evidence_record",
        })),
    )
}

pub(crate) fn normalize_compatibility_runtime(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "node" => Some("node"),
        "bun" => Some("bun"),
        "franken-node" | "franken-engine" | "frankenengine" => Some("franken-node"),
        _ => None,
    }
}

pub(crate) fn resolve_compatibility_runtime_binary(runtime: &str) -> Result<PathBuf> {
    match runtime {
        "node" | "bun" => resolve_external_runtime_binary(runtime),
        "franken-node" => std::env::current_exe()
            .with_context(|| "failed resolving current franken-node binary".to_string()),
        _ => anyhow::bail!("unsupported runtime target `{runtime}`"),
    }
}

#[cfg(feature = "external-commands")]
pub(crate) fn resolve_external_runtime_binary(runtime: &str) -> Result<PathBuf> {
    which::which(runtime).with_context(|| format!("runtime `{runtime}` was not found on PATH"))
}

#[cfg(not(feature = "external-commands"))]
pub(crate) fn resolve_external_runtime_binary(runtime: &str) -> Result<PathBuf> {
    anyhow::bail!("runtime `{runtime}` resolution requires the `external-commands` feature")
}

pub(crate) const FRANKEN_NODE_COMPAT_SMOKE_MARKER: &str = "compat-smoke-ok";

/// Guest-JS smoke for `verify compatibility franken-node`.
///
/// `--version` alone is not a compatibility claim: PATH binaries can print a
/// version and still fail to execute JS. This probe bootstraps a temp workspace
/// and runs fixture JS through the embedded engine without degraded fallback.
pub(crate) fn franken_node_guest_js_smoke_probe(binary: &Path) -> Result<String> {
    let sandbox = tempfile::Builder::new()
        .prefix("franken-node-compat-smoke-")
        .tempdir()
        .context("create franken-node compatibility JS smoke workspace")?;
    std::fs::write(
        sandbox.path().join("compat-smoke.js"),
        format!("console.log(\"{FRANKEN_NODE_COMPAT_SMOKE_MARKER}\");\n"),
    )
    .context("write franken-node compatibility JS smoke fixture")?;

    let init = ProcessCommand::new(binary)
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(sandbox.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| {
            format!(
                "failed running init for JS smoke using {}",
                binary.display()
            )
        })?;
    if !init.status.success() {
        let stderr = String::from_utf8_lossy(&init.stderr).trim().to_string();
        anyhow::bail!(
            "JS smoke workspace init failed for franken-node with exit code {:?}: {}",
            init.status.code(),
            if stderr.is_empty() {
                "no stderr emitted".to_string()
            } else {
                stderr
            }
        );
    }

    let output = ProcessCommand::new(binary)
        .args([
            "run",
            "compat-smoke.js",
            "--console-only",
            "--policy",
            "balanced",
            "--runtime",
            "franken-engine",
        ])
        .arg("--engine-bin")
        .arg(binary)
        .current_dir(sandbox.path())
        .env_remove("FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed running guest JS smoke using {}", binary.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!(
            "guest JS smoke failed for franken-node with exit code {:?}: {}",
            output.status.code(),
            if stderr.is_empty() {
                "no stderr emitted".to_string()
            } else {
                stderr
            }
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.contains(FRANKEN_NODE_COMPAT_SMOKE_MARKER) {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!(
            "guest JS smoke for franken-node did not print `{FRANKEN_NODE_COMPAT_SMOKE_MARKER}` (stdout={stdout:?}, stderr={stderr:?})"
        );
    }
    Ok(stdout)
}

pub(crate) fn run_runtime_probe(
    binary: &Path,
    runtime: &str,
    args: &[&str],
    context: &str,
) -> Result<String> {
    let output = ProcessCommand::new(binary)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed running {context} using {}", binary.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!(
            "{context} failed for runtime `{runtime}` with exit code {:?}: {}",
            output.status.code(),
            if stderr.is_empty() {
                "no stderr emitted".to_string()
            } else {
                stderr
            }
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.is_empty() {
        return Ok(stdout);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !stderr.is_empty() {
        return Ok(stderr);
    }

    Ok(String::new())
}

pub(crate) fn extract_runtime_major_version(raw_version: &str) -> Option<u64> {
    let trimmed = raw_version.trim().trim_start_matches('v');
    let major = trimmed
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>();
    (!major.is_empty())
        .then(|| major.parse::<u64>().ok())
        .flatten()
}

pub(crate) fn runtime_major_satisfies_requirement(major: u64, requirement: &str) -> Option<bool> {
    let mut saw_comparison = false;

    for token in requirement.split_whitespace() {
        let token = token.trim().trim_matches(',');
        if token.is_empty() || token == "*" {
            continue;
        }

        let (operator, raw_value) = if let Some(rest) = token.strip_prefix(">=") {
            (">=", rest)
        } else if let Some(rest) = token.strip_prefix("<=") {
            ("<=", rest)
        } else if let Some(rest) = token.strip_prefix('>') {
            (">", rest)
        } else if let Some(rest) = token.strip_prefix('<') {
            ("<", rest)
        } else if let Some(rest) = token.strip_prefix('=') {
            ("=", rest)
        } else if let Some(rest) = token.strip_prefix('^') {
            (">=", rest)
        } else if let Some(rest) = token.strip_prefix('~') {
            (">=", rest)
        } else {
            ("=", token)
        };

        let required_major = extract_runtime_major_version(raw_value)?;
        saw_comparison = true;

        let satisfied = match operator {
            ">=" => major >= required_major,
            "<=" => major <= required_major,
            ">" => major > required_major,
            "<" => major < required_major,
            "=" => major == required_major,
            _ => false,
        };
        if !satisfied {
            return Some(false);
        }
    }

    saw_comparison.then_some(true)
}

pub(crate) fn evaluate_engine_requirement_satisfaction(
    major_version: Option<u64>,
    engine_requirement: Option<&str>,
) -> Option<bool> {
    let major = major_version?;
    let requirement = engine_requirement?;
    runtime_major_satisfies_requirement(major, requirement)
}

pub(crate) fn runtime_engine_requirement_allows_compatibility(
    runtime: &str,
    engine_requirement_satisfied: Option<bool>,
) -> bool {
    match runtime {
        "franken-node" => true,
        "node" | "bun" => engine_requirement_satisfied == Some(true),
        _ => false,
    }
}

pub(crate) fn read_runtime_engine_requirement(
    project_root: &Path,
    runtime: &str,
) -> Result<Option<String>> {
    let engine_key = match runtime {
        "node" => "node",
        "bun" => "bun",
        _ => return Ok(None),
    };

    let Some(object) = read_package_manifest_object(project_root, "verify compatibility")? else {
        return Ok(None);
    };

    Ok(object
        .get("engines")
        .and_then(serde_json::Value::as_object)
        .and_then(|engines| engines.get(engine_key))
        .map(|value| {
            value
                .as_str()
                .map_or_else(|| value.to_string(), ToString::to_string)
        }))
}

pub(crate) fn known_runtime_compatibility_issues(
    runtime: &str,
    major_version: Option<u64>,
    engine_requirement: Option<&str>,
    engine_requirement_satisfied: Option<bool>,
) -> Vec<String> {
    let mut issues = Vec::new();

    match (runtime, major_version) {
        ("node", Some(major)) if major < 20 => {
            issues.push(
                "node major versions below 20 are outside the supported migration baseline"
                    .to_string(),
            );
        }
        ("bun", Some(major)) if major < 1 => {
            issues.push("bun major versions below 1 are not supported".to_string());
        }
        _ => {}
    }

    if let Some(requirement) = engine_requirement {
        match engine_requirement_satisfied {
            Some(false) => issues.push(format!(
                "runtime version does not satisfy package.json engines requirement `{requirement}`"
            )),
            None => issues.push(format!(
                "could not evaluate package.json engines requirement `{requirement}` against the detected runtime version"
            )),
            Some(true) => {}
        }
    }

    issues
}

pub(crate) const VERIFY_MODULE_TARGET_KIND: &str = "franken_node_crate_src";

pub(crate) fn verify_module_scope_details() -> serde_json::Value {
    serde_json::json!({
        "target_kind": VERIFY_MODULE_TARGET_KIND,
        "guest_js": false,
    })
}

pub(crate) fn merge_verify_module_details(mut details: serde_json::Value) -> serde_json::Value {
    if let Some(object) = details.as_object_mut() {
        object.insert(
            "target_kind".to_string(),
            serde_json::json!(VERIFY_MODULE_TARGET_KIND),
        );
        object.insert("guest_js".to_string(), serde_json::json!(false));
    }
    details
}

pub(crate) const VERIFY_MIGRATION_SOURCE: &str = "local_evidence_record";

pub(crate) fn verify_migration_scope_details() -> serde_json::Value {
    serde_json::json!({
        "live_rewrite": false,
        "source": VERIFY_MIGRATION_SOURCE,
    })
}

pub(crate) fn merge_verify_migration_details(mut details: serde_json::Value) -> serde_json::Value {
    if let Some(object) = details.as_object_mut() {
        object.insert("live_rewrite".to_string(), serde_json::json!(false));
        object.insert(
            "source".to_string(),
            serde_json::json!(VERIFY_MIGRATION_SOURCE),
        );
    }
    details
}

pub(crate) fn emit_verify_module(args: &VerifyModuleArgs) -> i32 {
    if args.module_id.trim().is_empty() {
        let payload = build_verify_output_with_details(
            "verify module",
            args.compat_version,
            "ERROR",
            "error",
            2,
            "`verify module` requires a module id",
            Some(verify_module_scope_details()),
        );
        return emit_verify_output("verify module", &payload, args.json);
    }
    if let Some(error_payload) = validate_verify_compat("verify module", args.compat_version) {
        return emit_verify_output("verify module", &error_payload, args.json);
    }

    let normalized = normalize_verify_identifier(&args.module_id);
    if !is_safe_verify_identifier(&normalized) {
        let payload = build_verify_output_with_details(
            "verify module",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "invalid module identifier `{}`: only ASCII letters, digits, `_`, and `-` are allowed",
                args.module_id
            ),
            Some(verify_module_scope_details()),
        );
        return emit_verify_output("verify module", &payload, args.json);
    }

    let payload = match resolve_verify_module_source(&normalized) {
        Ok(Some(source_path)) => match bounded_read_to_string(&source_path, MAX_GENERAL_FILE_BYTES)
        {
            Ok(source) => {
                let declaration_path = locate_verify_module_declaration(&normalized);
                let dependencies = collect_declared_module_dependencies(&source_path, &source);
                let deps_satisfied = dependencies.iter().all(|dependency| {
                    dependency
                        .get("exists")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                });
                let declared = declaration_path.is_some();
                let health_declared = source.contains("fn health_check(");
                let passed = declared && deps_satisfied;
                let reason = if passed {
                    format!(
                        "module `{}` resolved to {} and all declared module dependencies are present",
                        normalized,
                        source_path.display()
                    )
                } else if !declared {
                    format!(
                        "module `{}` exists at {} but is not declared in lib.rs or main.rs",
                        normalized,
                        source_path.display()
                    )
                } else {
                    format!(
                        "module `{}` resolved to {} but one or more declared module dependencies are missing",
                        normalized,
                        source_path.display()
                    )
                };
                build_verify_output_with_details(
                    "verify module",
                    args.compat_version,
                    if passed { "PASS" } else { "FAIL" },
                    if passed { "pass" } else { "fail" },
                    if passed { 0 } else { 1 },
                    reason,
                    Some(merge_verify_module_details(serde_json::json!({
                        "module_id": normalized,
                        "exists": true,
                        "source_path": source_path.display().to_string(),
                        "declared_in": declaration_path.map(|path| path.display().to_string()),
                        "integrity": {
                            "algorithm": "sha256",
                            "sha256": hex::encode(sha2::Sha256::digest(source.as_bytes())),
                        },
                        "deps_satisfied": deps_satisfied,
                        "dependencies": dependencies,
                        "health": if health_declared { "declared" } else { "not_declared" },
                    }))),
                )
            }
            Err(err) => build_verify_output_with_details(
                "verify module",
                args.compat_version,
                "FAIL",
                "fail",
                1,
                format!(
                    "failed reading module source for `{}` at {}: {err}",
                    normalized,
                    source_path.display()
                ),
                Some(verify_module_scope_details()),
            ),
        },
        Ok(None) => build_verify_output_with_details(
            "verify module",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "unknown module `{}`; no source file found under {} (examples: {})",
                args.module_id,
                crate_source_root().display(),
                summarize_expected_ids(VERIFY_MODULE_IDS, 10)
            ),
            Some(merge_verify_module_details(serde_json::json!({
                "module_id": normalized,
                "exists": false,
                "search_root": crate_source_root().display().to_string(),
            }))),
        ),
        Err(err) => build_verify_output_with_details(
            "verify module",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "failed resolving module source for `{}`: {err}",
                args.module_id
            ),
            Some(verify_module_scope_details()),
        ),
    };
    emit_verify_output("verify module", &payload, args.json)
}

fn verify_installed_rewrite(
    project_root: &Path,
    args: &VerifyMigrationArgs,
) -> VerifyContractOutput {
    let command = "verify migration";
    let mut details = serde_json::Map::from_iter([
        ("migration_id".into(), serde_json::json!(args.migration_id)),
        (
            "record_kind".into(),
            serde_json::json!("signed_rewrite_validation"),
        ),
        (
            "project_root".into(),
            serde_json::json!(project_root.display().to_string()),
        ),
        ("post_conditions_met".into(), serde_json::json!(false)),
        ("rollout_authorized".into(), serde_json::json!(false)),
    ]);
    let (Some(report), Some(pin)) = (&args.attestation, &args.journal_sha256) else {
        return build_verify_output_with_details(
            command,
            args.compat_version,
            "ERROR",
            "error",
            2,
            "signed rewrite verification requires both --attestation and --journal-sha256",
            Some(details.into()),
        );
    };
    details.insert(
        "record_path".into(),
        serde_json::json!(report.display().to_string()),
    );
    details.insert("journal_sha256".into(), serde_json::json!(pin));
    #[cfg(target_os = "linux")]
    let failure = match frankenengine_node::migration::rollout::verify_applied_rewrite(
        project_root,
        &args.migration_id,
        pin,
        report,
    ) {
        Ok((entry, confidence)) => {
            details.insert("status".into(), serde_json::json!("applied"));
            details.insert(
                "authority".into(),
                serde_json::json!("project_validation_key"),
            );
            details.insert("post_conditions_met".into(), serde_json::json!(true));
            details.insert("transaction".into(), serde_json::json!(entry));
            details.insert("validation".into(), serde_json::json!(confidence));
            return build_verify_output_with_details(
                command,
                args.compat_version,
                "PASS",
                "pass",
                0,
                format!(
                    "applied rewrite {} matches journal {} and signed validation {} ({}/{} tests matched)",
                    entry.transaction_id,
                    entry.journal_sha256,
                    confidence.evidence_sha256,
                    confidence.matched_tests,
                    confidence.total_tests,
                ),
                Some(details.into()),
            );
        }
        Err(error) => format!("signed rewrite verification failed: {error:#}"),
    };
    #[cfg(not(target_os = "linux"))]
    let failure = "signed rewrite verification requires Linux";
    build_verify_output_with_details(
        command,
        args.compat_version,
        "FAIL",
        "fail",
        1,
        failure,
        Some(details.into()),
    )
}

pub(crate) fn emit_verify_migration(args: &VerifyMigrationArgs) -> i32 {
    if args.migration_id.trim().is_empty() {
        let payload = build_verify_output(
            "verify migration",
            args.compat_version,
            "ERROR",
            "error",
            2,
            "`verify migration` requires a migration id",
        );
        return emit_verify_output("verify migration", &payload, args.json);
    }
    if let Some(error_payload) = validate_verify_compat("verify migration", args.compat_version) {
        return emit_verify_output("verify migration", &error_payload, args.json);
    }

    let normalized = normalize_verify_identifier(&args.migration_id);
    if !is_safe_verify_identifier(&normalized) {
        let payload = build_verify_output(
            "verify migration",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "invalid migration identifier `{}`: only ASCII letters, digits, `_`, and `-` are allowed",
                args.migration_id
            ),
        );
        return emit_verify_output("verify migration", &payload, args.json);
    }

    let project_root = match std::env::current_dir() {
        Ok(path) => path,
        Err(err) => {
            let payload = build_verify_output(
                "verify migration",
                args.compat_version,
                "FAIL",
                "fail",
                1,
                format!("failed determining current project directory: {err}"),
            );
            return emit_verify_output("verify migration", &payload, args.json);
        }
    };

    // Native transaction IDs are exact, including case and hyphens. An
    // explicit request must never fall back to a normalized local lane.
    if args.attestation.is_some() || args.journal_sha256.is_some() {
        let payload = verify_installed_rewrite(&project_root, args);
        return emit_verify_output("verify migration", &payload, args.json);
    }

    let record_path = match resolve_verify_migration_record_path(&project_root, &normalized) {
        Ok(path) => path,
        Err(err) => {
            let payload = build_verify_output(
                "verify migration",
                args.compat_version,
                "FAIL",
                "fail",
                1,
                format!("failed resolving migration record for `{normalized}`: {err}"),
            );
            return emit_verify_output("verify migration", &payload, args.json);
        }
    };

    let payload = if let Some(record_path) = record_path {
        match bounded_read_to_string(&record_path, MAX_GENERAL_FILE_BYTES) {
            Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(serde_json::Value::Object(record)) => build_verify_migration_record_output(
                    &project_root,
                    &normalized,
                    &record_path,
                    &record,
                    args.compat_version,
                ),
                Ok(_) => build_verify_output(
                    "verify migration",
                    args.compat_version,
                    "FAIL",
                    "fail",
                    1,
                    format!(
                        "migration record {} must be a JSON object",
                        record_path.display()
                    ),
                ),
                Err(err) => build_verify_output(
                    "verify migration",
                    args.compat_version,
                    "FAIL",
                    "fail",
                    1,
                    format!(
                        "invalid migration record JSON at {}: {err}",
                        record_path.display()
                    ),
                ),
            },
            Err(err) => build_verify_output(
                "verify migration",
                args.compat_version,
                "FAIL",
                "fail",
                1,
                format!(
                    "failed reading migration record {}: {err}",
                    record_path.display()
                ),
            ),
        }
    } else if let Some(lane_source) = resolve_verify_migration_lane_source(&normalized) {
        tracing::warn!(
            migration_id = normalized.as_str(),
            lane_source = %lane_source.display(),
            "evidence_missing"
        );
        build_verify_output_with_details(
            "verify migration",
            args.compat_version,
            "UNPROVEN",
            "unproven",
            1,
            format!(
                "migration lane `{}` resolved to {} but no authoritative migration evidence record was found under {}; source presence is diagnostic only",
                normalized,
                lane_source.display(),
                migration_state_dir(&project_root).display()
            ),
            Some(serde_json::json!({
                "migration_id": normalized,
                "record_path": serde_json::Value::Null,
                "status": "source_present",
                "authority": "diagnostic_only",
                "post_conditions_met": serde_json::Value::Null,
                "diff_summary": "source present without migration evidence is unproven",
                "lane_source": lane_source.display().to_string(),
                "searched_locations": verify_migration_search_locations(&project_root, &normalized, Some(&lane_source)),
                "missing_fields": ["migration_evidence_record"],
                "invariant_failures": [{
                    "invariant_id": "MIGRATION_EVIDENCE_RECORD_MISSING",
                    "field": "record_path",
                    "observed": serde_json::Value::Null,
                    "expected": "state record under .franken-node/state/migrations",
                    "severity": "error",
                    "remediation_hint": "run migration audit/rewrite/validate and persist the migration evidence record before treating this result as PASS"
                }],
            })),
        )
    } else {
        build_verify_output_with_details(
            "verify migration",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "unknown migration target `{}`; no state record found under {} and no verify lane source resolved (expected one of: {})",
                args.migration_id,
                migration_state_dir(&project_root).display(),
                summarize_expected_ids(VERIFY_MIGRATION_IDS, VERIFY_MIGRATION_IDS.len())
            ),
            Some(serde_json::json!({
                "migration_id": normalized,
                "record_path": serde_json::Value::Null,
                "status": "missing",
                "authority": "missing",
                "post_conditions_met": false,
                "diff_summary": "no migration record or lane source resolved",
                "searched_locations": verify_migration_search_locations(&project_root, &normalized, None),
                "missing_fields": ["migration_evidence_record", "lane_source"],
                "invariant_failures": [{
                    "invariant_id": "MIGRATION_TARGET_UNKNOWN",
                    "field": "migration_id",
                    "observed": args.migration_id,
                    "expected": summarize_expected_ids(VERIFY_MIGRATION_IDS, VERIFY_MIGRATION_IDS.len()),
                    "severity": "error",
                    "remediation_hint": "verify a known migration lane or create an authoritative migration evidence record for this id"
                }],
            })),
        )
    };
    emit_verify_output("verify migration", &payload, args.json)
}

pub(crate) fn emit_verify_compatibility(args: &VerifyCompatibilityArgs) -> i32 {
    if args.target.trim().is_empty() {
        let payload = build_verify_output(
            "verify compatibility",
            args.compat_version,
            "ERROR",
            "error",
            2,
            "`verify compatibility` requires a target",
        );
        return emit_verify_output("verify compatibility", &payload, args.json);
    }
    if let Some(error_payload) = validate_verify_compat("verify compatibility", args.compat_version)
    {
        return emit_verify_output("verify compatibility", &error_payload, args.json);
    }

    let payload = match parse_profile_override(Some(&args.target)) {
        Ok(Some(profile)) => build_verify_output_with_details(
            "verify compatibility",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "compatibility target `{}` is runtime profile `{}`, not a compatibility claim; use `franken-node verify lockstep` or a runtime name (node, bun, franken-node)",
                args.target, profile
            ),
            Some(serde_json::json!({
                "target": args.target,
                "target_kind": "profile",
                "profile": profile.to_string(),
                "compatible": false,
                "known_issues": [
                    "runtime profiles are not compatibility claims; they do not auto-PASS",
                ],
            })),
        ),
        Ok(None) | Err(_) => match normalize_compatibility_runtime(&args.target) {
            Some(runtime) => {
                let project_root = std::env::current_dir().unwrap_or_else(|_| workspace_root());
                match resolve_compatibility_runtime_binary(runtime) {
                    Ok(binary) => {
                        let version_result =
                            run_runtime_probe(&binary, runtime, &["--version"], "version probe");
                        let smoke_result = match runtime {
                            "node" | "bun" => run_runtime_probe(
                                &binary,
                                runtime,
                                &["-e", "console.log(JSON.stringify({\"ok\":true}))"],
                                "smoke probe",
                            ),
                            "franken-node" => franken_node_guest_js_smoke_probe(&binary),
                            _ => unreachable!("unsupported runtime normalization"),
                        };
                        match (version_result, smoke_result) {
                            (Ok(version), Ok(smoke_output)) => {
                                let major_version = extract_runtime_major_version(&version);
                                let engine_requirement =
                                    read_runtime_engine_requirement(&project_root, runtime)
                                        .unwrap_or(None);
                                let engine_requirement_satisfied =
                                    evaluate_engine_requirement_satisfaction(
                                        major_version,
                                        engine_requirement.as_deref(),
                                    );
                                let known_issues = known_runtime_compatibility_issues(
                                    runtime,
                                    major_version,
                                    engine_requirement.as_deref(),
                                    engine_requirement_satisfied,
                                );
                                let compatible = runtime_engine_requirement_allows_compatibility(
                                    runtime,
                                    engine_requirement_satisfied,
                                ) && known_issues.is_empty();

                                build_verify_output_with_details(
                                    "verify compatibility",
                                    args.compat_version,
                                    if compatible { "PASS" } else { "FAIL" },
                                    if compatible { "pass" } else { "fail" },
                                    if compatible { 0 } else { 1 },
                                    if compatible {
                                        format!(
                                            "runtime `{runtime}` is installed, passed smoke checks, and is compatible"
                                        )
                                    } else {
                                        format!(
                                            "runtime `{runtime}` is installed but reported compatibility issues"
                                        )
                                    },
                                    Some(serde_json::json!({
                                        "target": args.target,
                                        "target_kind": "runtime",
                                        "runtime": runtime,
                                        "installed": true,
                                        "binary_path": binary.display().to_string(),
                                        "version": version,
                                        "major_version": major_version,
                                        "smoke_output": smoke_output,
                                        "engine_requirement": engine_requirement,
                                        "compatible": compatible,
                                        "known_issues": known_issues,
                                    })),
                                )
                            }
                            (Err(err), _) | (_, Err(err)) => build_verify_output(
                                "verify compatibility",
                                args.compat_version,
                                "FAIL",
                                "fail",
                                1,
                                format!("runtime `{runtime}` failed verification: {err:#}"),
                            ),
                        }
                    }
                    Err(err) => build_verify_output_with_details(
                        "verify compatibility",
                        args.compat_version,
                        "FAIL",
                        "fail",
                        1,
                        format!("runtime `{runtime}` is not installed or not resolvable: {err:#}"),
                        Some(serde_json::json!({
                            "target": args.target,
                            "target_kind": "runtime",
                            "runtime": runtime,
                            "installed": false,
                            "compatible": false,
                            "known_issues": [
                                format!("runtime `{runtime}` is not installed or not on PATH"),
                            ],
                        })),
                    ),
                }
            }
            None => build_verify_output(
                "verify compatibility",
                args.compat_version,
                "FAIL",
                "fail",
                1,
                format!(
                    "invalid compatibility target `{}`: expected a profile (strict, balanced, legacy-risky) or a concrete runtime (node, bun, franken-node)",
                    args.target
                ),
            ),
        },
    };

    emit_verify_output("verify compatibility", &payload, args.json)
}

pub(crate) fn collect_corpus_matches(
    search_root: &Path,
    corpus_id: &str,
    matches: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let mut pending = vec![search_root.to_path_buf()];
    let wanted = corpus_id.to_ascii_lowercase();

    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .with_context(|| format!("failed reading corpus search directory {}", dir.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| {
                format!(
                    "failed reading directory entry in corpus root {}",
                    dir.display()
                )
            })?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed reading file type for {}", path.display()))?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if should_skip_bundle_scan_dir(&path) {
                    continue;
                }
                pending.push(path);
                continue;
            }

            if !file_type.is_file() {
                continue;
            }

            let file_name = path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .map(|s| s.to_ascii_lowercase());
            let stem = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .map(|s| s.to_ascii_lowercase());
            if file_name.as_deref() == Some(wanted.as_str())
                || stem.as_deref() == Some(wanted.as_str())
            {
                matches.insert(path);
            }
        }
    }

    Ok(())
}

pub(crate) fn parse_verify_corpus_kind(raw: &str) -> Option<VerifyCorpusKindRequest> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(VerifyCorpusKindRequest::Auto),
        "corpus-manifest" | "manifest" => Some(VerifyCorpusKindRequest::CorpusManifest),
        "compatibility-report" | "report" => Some(VerifyCorpusKindRequest::CompatibilityReport),
        _ => None,
    }
}

pub(crate) fn verify_corpus_invariant(
    id: &str,
    passed: bool,
    message: impl Into<String>,
    remediation_hint: impl Into<String>,
) -> VerifyCorpusInvariant {
    VerifyCorpusInvariant {
        id: id.to_string(),
        severity: if passed { "info" } else { "error" }.to_string(),
        passed,
        message: message.into(),
        remediation_hint: remediation_hint.into(),
    }
}

pub(crate) fn verify_corpus_string<'a>(
    value: &'a serde_json::Value,
    field: &str,
) -> Option<&'a str> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

pub(crate) fn verify_corpus_usize(value: &serde_json::Value, field: &str) -> Option<usize> {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .and_then(|raw| usize::try_from(raw).ok())
}

pub(crate) fn verify_corpus_f64(value: &serde_json::Value, field: &str) -> Option<f64> {
    value.get(field).and_then(serde_json::Value::as_f64)
}

pub(crate) fn verify_corpus_set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

pub(crate) fn verify_corpus_json_strings(values: &BTreeSet<String>) -> Vec<String> {
    values.iter().cloned().collect()
}

pub(crate) fn verify_corpus_pass_rate(passed: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let passed = f64::from(u32::try_from(passed).unwrap_or(u32::MAX));
    let total = f64::from(u32::try_from(total).unwrap_or(u32::MAX));
    ((passed / total) * 10_000.0).round() / 100.0
}

pub(crate) fn verify_corpus_timestamp_fresh(timestamp: Option<&str>) -> (bool, String) {
    let Some(timestamp) = timestamp else {
        return (false, "timestamp is missing".to_string());
    };
    let parsed = match DateTime::parse_from_rfc3339(timestamp) {
        Ok(parsed) => parsed.with_timezone(&Utc),
        Err(err) => return (false, format!("timestamp is not RFC3339: {err}")),
    };
    let age = Utc::now().signed_duration_since(parsed);
    if age.num_seconds() < -86_400 {
        return (
            false,
            "timestamp is more than one day in the future".to_string(),
        );
    }
    if age.num_days() > VERIFY_CORPUS_MAX_EVIDENCE_AGE_DAYS {
        return (
            false,
            format!(
                "timestamp is {} days old; maximum is {}",
                age.num_days(),
                VERIFY_CORPUS_MAX_EVIDENCE_AGE_DAYS
            ),
        );
    }
    (
        true,
        format!("timestamp age {} days", age.num_days().max(0)),
    )
}

pub(crate) fn detect_verify_corpus_kind(
    data: &serde_json::Value,
    mode: VerifyCorpusKindRequest,
) -> Option<VerifyCorpusArtifactKind> {
    match mode {
        VerifyCorpusKindRequest::CorpusManifest => Some(VerifyCorpusArtifactKind::CorpusManifest),
        VerifyCorpusKindRequest::CompatibilityReport => {
            Some(VerifyCorpusArtifactKind::CompatibilityReport)
        }
        VerifyCorpusKindRequest::Auto => {
            if data.get("per_test_results").is_some() && data.get("totals").is_some() {
                Some(VerifyCorpusArtifactKind::CompatibilityReport)
            } else if data.get("fixtures").is_some() && data.get("summary").is_some() {
                Some(VerifyCorpusArtifactKind::CorpusManifest)
            } else {
                None
            }
        }
    }
}

pub(crate) fn validate_corpus_manifest(
    path: &Path,
    data: &serde_json::Value,
) -> VerifyCorpusValidationReport {
    let fixtures = data
        .get("fixtures")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let summary = data
        .get("summary")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut invariants = Vec::new();

    let schema_version = verify_corpus_string(data, "schema_version");
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-SCHEMA",
        schema_version == Some("corpus-v1.0"),
        format!("schema_version={}", schema_version.unwrap_or("<missing>")),
        "set schema_version to corpus-v1.0",
    ));

    let count = fixtures.len();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-MIN-CASES",
        count >= VERIFY_CORPUS_MIN_FIXTURE_CASES,
        format!("fixture_count={count}"),
        format!(
            "include at least {} fixture cases",
            VERIFY_CORPUS_MIN_FIXTURE_CASES
        ),
    ));

    let summary_total = verify_corpus_usize(&summary, "total_fixtures");
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-SUMMARY-TOTAL",
        summary_total == Some(count),
        format!("summary_total={summary_total:?} fixture_count={count}"),
        "keep summary.total_fixtures equal to fixtures.length",
    ));

    let required_bands = verify_corpus_set(VERIFY_CORPUS_REQUIRED_MANIFEST_BANDS);
    let mut observed_bands = BTreeSet::new();
    let mut duplicate_ids = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut malformed_rows = 0usize;
    let mut by_band = BTreeMap::<String, usize>::new();

    for fixture in &fixtures {
        let Some(id) = verify_corpus_string(fixture, "fixture_id") else {
            malformed_rows = malformed_rows.saturating_add(1);
            continue;
        };
        if !seen_ids.insert(id.to_string()) {
            duplicate_ids.insert(id.to_string());
        }

        let row_valid = verify_corpus_string(fixture, "api_surface").is_some()
            && verify_corpus_string(fixture, "expected_behavior").is_some()
            && verify_corpus_string(fixture, "node_version").is_some()
            && verify_corpus_string(fixture, "spec_section").is_some()
            && fixture
                .get("deterministic")
                .and_then(serde_json::Value::as_bool)
                .is_some();
        if !row_valid {
            malformed_rows = malformed_rows.saturating_add(1);
        }

        if let Some(band) = verify_corpus_string(fixture, "band") {
            observed_bands.insert(band.to_string());
            {
                let entry = by_band.entry(band.to_string()).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        } else {
            malformed_rows = malformed_rows.saturating_add(1);
        }
    }

    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-UNIQUE-IDS",
        duplicate_ids.is_empty(),
        if duplicate_ids.is_empty() {
            "fixture IDs are unique".to_string()
        } else {
            format!("duplicate fixture IDs: {:?}", duplicate_ids)
        },
        "deduplicate fixture_id values",
    ));

    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-ROW-SHAPE",
        malformed_rows == 0,
        format!("malformed_rows={malformed_rows}"),
        "each fixture needs fixture_id, api_surface, band, expected_behavior, node_version, deterministic, and spec_section",
    ));

    let unknown_bands = observed_bands
        .difference(&required_bands)
        .cloned()
        .collect::<BTreeSet<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-BAND-ENUM",
        unknown_bands.is_empty(),
        if unknown_bands.is_empty() {
            "all fixture bands are recognized".to_string()
        } else {
            format!("unknown bands: {:?}", unknown_bands)
        },
        "use only core, high_value, edge, and unsafe fixture bands",
    ));

    let missing_bands = required_bands
        .difference(&observed_bands)
        .cloned()
        .collect::<BTreeSet<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-BAND-COVERAGE",
        missing_bands.is_empty(),
        if missing_bands.is_empty() {
            "required fixture bands are covered".to_string()
        } else {
            format!("missing bands: {:?}", missing_bands)
        },
        "add at least one fixture for every required band",
    ));

    let summary_by_band = summary
        .get("by_band")
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_default();
    let band_counts_match = by_band.iter().all(|(band, observed)| {
        summary_by_band
            .get(band)
            .and_then(serde_json::Value::as_u64)
            .and_then(|raw| usize::try_from(raw).ok())
            == Some(*observed)
    });
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-BAND-SUMMARY",
        band_counts_match,
        format!("observed_by_band={by_band:?}"),
        "keep summary.by_band counts synchronized with fixture rows",
    ));

    let (fresh, freshness_message) =
        verify_corpus_timestamp_fresh(verify_corpus_string(data, "timestamp"));
    invariants.push(verify_corpus_invariant(
        "VCORPUS-MANIFEST-FRESHNESS",
        fresh,
        freshness_message,
        "refresh the corpus manifest timestamp from current execution evidence",
    ));

    let passed = invariants.iter().all(|invariant| invariant.passed);
    VerifyCorpusValidationReport {
        manifest_path: path.display().to_string(),
        validation_kind: VerifyCorpusArtifactKind::CorpusManifest,
        corpus_id: verify_corpus_string(data, "bead_id").map(ToString::to_string),
        case_count: count,
        coverage_summary: serde_json::json!({
            "required_bands": VERIFY_CORPUS_REQUIRED_MANIFEST_BANDS,
            "observed_bands": verify_corpus_json_strings(&observed_bands),
            "by_band": by_band,
        }),
        invariants,
        passed,
    }
}

pub(crate) fn validate_compatibility_report(
    path: &Path,
    data: &serde_json::Value,
) -> VerifyCorpusValidationReport {
    use ops::compat_corpus_run::{CorpusThresholds, unrounded_pass_rate_pct};

    let per_tests = data
        .get("per_test_results")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let totals = data
        .get("totals")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let previous_release = data
        .get("previous_release")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let corpus = data
        .get("corpus")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut invariants = Vec::new();

    let corpus_version = verify_corpus_string(&corpus, "corpus_version");
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-CORPUS-VERSION",
        corpus_version.is_some(),
        format!("corpus_version={}", corpus_version.unwrap_or("<missing>")),
        "include corpus.corpus_version",
    ));

    let result_digest = corpus
        .get("result_digest")
        .and_then(serde_json::Value::as_str);
    let recomputed_result_digest =
        ops::close_condition::compute_compatibility_corpus_result_digest(&per_tests);
    let result_digest_matches = result_digest.is_some_and(|declared| {
        security::constant_time::ct_eq(declared, &recomputed_result_digest)
    });
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-RESULT-DIGEST",
        result_digest_matches,
        format!(
            "declared_result_digest={} recomputed_result_digest={recomputed_result_digest}",
            result_digest.unwrap_or("<missing>")
        ),
        "regenerate corpus.result_digest from the canonical per_test_results content",
    ));

    let runtime_observations_validation =
        ops::close_condition::validate_compatibility_corpus_runtime_observations(data);
    let (runtime_observations_valid, runtime_observations_message) =
        match runtime_observations_validation {
            Ok(recomputed) => (
                true,
                format!("runtime observations are topology-bound and digest-bound: {recomputed}"),
            ),
            Err(error) => (false, error.to_string()),
        };
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-RUNTIME-OBSERVATIONS",
        runtime_observations_valid,
        runtime_observations_message,
        "regenerate the report with complete dyad/triad runtime observations and their canonical digest",
    ));

    let (fresh, freshness_message) =
        verify_corpus_timestamp_fresh(verify_corpus_string(&corpus, "generated_at_utc"));
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-FRESHNESS",
        fresh,
        freshness_message,
        "regenerate the compatibility corpus report from recent execution evidence",
    ));

    let case_count = per_tests.len();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-MIN-CASES",
        case_count >= VERIFY_CORPUS_MIN_COMPAT_REPORT_CASES,
        format!("per_test_results={case_count}"),
        format!(
            "include at least {} compatibility test cases",
            VERIFY_CORPUS_MIN_COMPAT_REPORT_CASES
        ),
    ));

    let total = verify_corpus_usize(&totals, "total_test_cases");
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-TOTAL-MATCH",
        total == Some(case_count),
        format!("total_test_cases={total:?} per_test_results={case_count}"),
        "keep totals.total_test_cases equal to per_test_results.length",
    ));

    let passed_total = verify_corpus_usize(&totals, "passed_test_cases");
    let failed_total = verify_corpus_usize(&totals, "failed_test_cases");
    let errored_total = verify_corpus_usize(&totals, "errored_test_cases");
    let skipped_total = verify_corpus_usize(&totals, "skipped_test_cases");

    let required_families = verify_corpus_set(VERIFY_CORPUS_REQUIRED_API_FAMILIES);
    let required_bands = verify_corpus_set(VERIFY_CORPUS_REQUIRED_REPORT_BANDS);
    let required_risk_bands = verify_corpus_set(VERIFY_CORPUS_REQUIRED_RISK_BANDS);
    let valid_statuses = verify_corpus_set(&["pass", "fail", "error", "skip"]);
    let mut observed_families = BTreeSet::new();
    let mut observed_bands = BTreeSet::new();
    let mut observed_risk_bands = BTreeSet::new();
    let mut duplicate_ids = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut row_shape_errors = 0usize;
    let mut passed_rows = 0usize;
    let mut failed_rows = 0usize;
    let mut errored_rows = 0usize;
    let mut skipped_rows = 0usize;
    let mut failed_or_error_ids = BTreeSet::new();
    let mut family_breakdown = BTreeMap::<String, (usize, usize)>::new();
    let mut band_breakdown = BTreeMap::<String, (usize, usize)>::new();

    for row in &per_tests {
        let id = verify_corpus_string(row, "test_id");
        let family = verify_corpus_string(row, "api_family");
        let band = verify_corpus_string(row, "band");
        let risk_band = verify_corpus_string(row, "risk_band");
        let status = verify_corpus_string(row, "status");
        if id.is_none()
            || family.is_none()
            || band.is_none()
            || risk_band.is_none()
            || status.is_none()
        {
            row_shape_errors = row_shape_errors.saturating_add(1);
            continue;
        }

        let id = id.unwrap_or_default();
        if !seen_ids.insert(id.to_string()) {
            duplicate_ids.insert(id.to_string());
        }

        let family = family.unwrap_or_default();
        let band = band.unwrap_or_default();
        let risk_band = risk_band.unwrap_or_default();
        let status = status.unwrap_or_default();

        if !required_families.contains(family)
            || !required_bands.contains(band)
            || !required_risk_bands.contains(risk_band)
            || !valid_statuses.contains(status)
        {
            row_shape_errors = row_shape_errors.saturating_add(1);
        }

        observed_families.insert(family.to_string());
        observed_bands.insert(band.to_string());
        observed_risk_bands.insert(risk_band.to_string());
        match status {
            "pass" => passed_rows = passed_rows.saturating_add(1),
            "fail" => {
                failed_rows = failed_rows.saturating_add(1);
                failed_or_error_ids.insert(id.to_string());
            }
            "error" => {
                errored_rows = errored_rows.saturating_add(1);
                failed_or_error_ids.insert(id.to_string());
            }
            "skip" => skipped_rows = skipped_rows.saturating_add(1),
            _ => {}
        }

        let family_entry = family_breakdown.entry(family.to_string()).or_insert((0, 0));
        family_entry.0 = family_entry.0.saturating_add(1);
        if status == "pass" {
            family_entry.1 = family_entry.1.saturating_add(1);
        }
        let band_entry = band_breakdown.entry(band.to_string()).or_insert((0, 0));
        band_entry.0 = band_entry.0.saturating_add(1);
        if status == "pass" {
            band_entry.1 = band_entry.1.saturating_add(1);
        }
    }

    let partition_total = passed_total
        .unwrap_or(0)
        .saturating_add(failed_total.unwrap_or(0))
        .saturating_add(errored_total.unwrap_or(0))
        .saturating_add(skipped_total.unwrap_or(0));
    let status_counts_match_rows = passed_total == Some(passed_rows)
        && failed_total == Some(failed_rows)
        && errored_total == Some(errored_rows)
        && skipped_total == Some(skipped_rows);
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-TOTAL-PARTITION",
        total == Some(partition_total) && status_counts_match_rows,
        format!(
            "total_test_cases={total:?} partition_total={partition_total} declared=({passed_total:?},{failed_total:?},{errored_total:?},{skipped_total:?}) recomputed=({passed_rows},{failed_rows},{errored_rows},{skipped_rows})"
        ),
        "keep passed/failed/errored/skipped counts partitioned and synchronized with per_test_results",
    ));

    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-ZERO-ERRORED",
        errored_rows == 0 && errored_total == Some(0),
        format!("errored_rows={errored_rows} declared_errored_test_cases={errored_total:?}"),
        "resolve all errored compatibility test cases before release",
    ));

    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-UNIQUE-IDS",
        duplicate_ids.is_empty(),
        if duplicate_ids.is_empty() {
            "test IDs are unique".to_string()
        } else {
            format!("duplicate test IDs: {:?}", duplicate_ids)
        },
        "deduplicate per_test_results.test_id values",
    ));

    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-ROW-SHAPE",
        row_shape_errors == 0,
        format!("invalid_rows={row_shape_errors}"),
        "each per-test row needs valid test_id, api_family, band, risk_band, and status",
    ));

    let missing_families = required_families
        .difference(&observed_families)
        .cloned()
        .collect::<BTreeSet<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-FAMILY-COVERAGE",
        missing_families.is_empty(),
        if missing_families.is_empty() {
            "required API families are covered".to_string()
        } else {
            format!("missing API families: {:?}", missing_families)
        },
        "add compatibility cases for every required API family",
    ));

    let missing_bands = required_bands
        .difference(&observed_bands)
        .cloned()
        .collect::<BTreeSet<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-BAND-COVERAGE",
        missing_bands.is_empty(),
        if missing_bands.is_empty() {
            "required bands are covered".to_string()
        } else {
            format!("missing bands: {:?}", missing_bands)
        },
        "add compatibility cases for every required band",
    ));

    let missing_risk_bands = required_risk_bands
        .difference(&observed_risk_bands)
        .cloned()
        .collect::<BTreeSet<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-RISK-BAND-COVERAGE",
        missing_risk_bands.is_empty(),
        if missing_risk_bands.is_empty() {
            "required risk bands are covered".to_string()
        } else {
            format!("missing risk bands: {:?}", missing_risk_bands)
        },
        "add compatibility cases for every required risk band",
    ));

    let reported_overall = verify_corpus_f64(&totals, "overall_pass_rate_pct");
    let recomputed_overall = verify_corpus_pass_rate(passed_rows, case_count);
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-PASS-RATE-MATCH",
        reported_overall.is_some_and(|reported| (reported - recomputed_overall).abs() < 0.01),
        format!("reported={reported_overall:?} recomputed={recomputed_overall}"),
        "keep totals.overall_pass_rate_pct synchronized with per-test rows",
    ));

    let thresholds = CorpusThresholds::from_report(Some(data)).unwrap_or_else(|error| {
        invariants.push(verify_corpus_invariant(
            "VCORPUS-REPORT-THRESHOLD-POLICY",
            false,
            error.to_string(),
            "supply numeric percentage thresholds in the range 0..100",
        ));
        Default::default()
    });
    let overall_threshold = thresholds.overall_pass_rate_min_pct;
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-OVERALL-THRESHOLD",
        unrounded_pass_rate_pct(passed_rows as u64, case_count as u64) >= overall_threshold,
        format!("passed={passed_rows}/{case_count} threshold={overall_threshold}%"),
        "raise pass rate above the configured overall threshold before release",
    ));

    let family_floor = thresholds.per_family_pass_rate_min_pct;
    let low_families = family_breakdown
        .iter()
        .filter_map(|(family, (total, passed))| {
            let rate = unrounded_pass_rate_pct(*passed as u64, *total as u64);
            (rate < family_floor).then(|| format!("{family}:{rate}"))
        })
        .collect::<Vec<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-FAMILY-THRESHOLDS",
        low_families.is_empty(),
        if low_families.is_empty() {
            "all family floors are satisfied".to_string()
        } else {
            format!("below floor: {low_families:?}")
        },
        "fix or track failing cases until every API family meets the configured floor",
    ));

    let mut low_bands = thresholds
        .band_pass_rate_min_pct
        .iter()
        .filter_map(|(band, threshold)| {
            let (total, passed) = band_breakdown.get(band).copied().unwrap_or((0, 0));
            let rate = unrounded_pass_rate_pct(passed as u64, total as u64);
            (total == 0 || rate < *threshold)
                .then(|| format!("{band}:{passed}/{total} required {threshold}%"))
        })
        .collect::<Vec<_>>();
    low_bands.extend(
        band_breakdown
            .iter()
            .filter(|(band, _)| !thresholds.band_pass_rate_min_pct.contains_key(*band))
            .map(|(band, (total, passed))| {
                format!("{band}:{passed}/{total} missing required band threshold")
            }),
    );
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-BAND-THRESHOLDS",
        low_bands.is_empty(),
        if low_bands.is_empty() {
            "all band thresholds are satisfied".to_string()
        } else {
            format!("below threshold: {low_bands:?}")
        },
        "fix or track failing cases until every band meets its configured threshold",
    ));

    let previous_rate =
        verify_corpus_f64(&previous_release, "overall_pass_rate_pct").unwrap_or(0.0);
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-NO-REGRESSION",
        recomputed_overall >= previous_rate,
        format!("current={recomputed_overall} previous={previous_rate}"),
        "do not release a corpus report with a pass-rate regression",
    ));

    let tracking_ids = data
        .get("failing_tests_tracking")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| verify_corpus_string(row, "test_id").map(ToString::to_string))
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    let missing_tracking = failed_or_error_ids
        .difference(&tracking_ids)
        .cloned()
        .collect::<BTreeSet<_>>();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-FAILURE-TRACKING",
        missing_tracking.is_empty(),
        if missing_tracking.is_empty() {
            "failing/error cases have tracking entries".to_string()
        } else {
            format!("untracked failing/error cases: {:?}", missing_tracking)
        },
        "add failing_tests_tracking entries for every fail/error test_id",
    ));

    let ci_gate = data
        .get("ci_gate")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let ci_passed = ci_gate
        .get("threshold_met")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        && !ci_gate
            .get("release_blocked")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true)
        && !ci_gate
            .get("regression_detected")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-CI-GATE",
        ci_passed,
        format!("ci_gate={ci_gate}"),
        "make ci_gate threshold_met=true, release_blocked=false, and regression_detected=false",
    ));

    let reproducibility = data
        .get("reproducibility")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let reproducibility_complete = verify_corpus_string(&reproducibility, "deterministic_seed")
        .is_some()
        && reproducibility
            .get("same_inputs_same_digest")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        && verify_corpus_string(&reproducibility, "external_repro_command").is_some();
    invariants.push(verify_corpus_invariant(
        "VCORPUS-REPORT-REPRODUCIBILITY",
        reproducibility_complete,
        "reproducibility metadata checked",
        "include deterministic_seed, same_inputs_same_digest=true, and external_repro_command",
    ));

    let passed = invariants.iter().all(|invariant| invariant.passed);
    let family_rates = family_breakdown
        .iter()
        .map(|(family, (total, passed))| {
            (
                family.clone(),
                serde_json::json!({
                    "total": total,
                    "passed": passed,
                    "pass_rate_pct": verify_corpus_pass_rate(*passed, *total),
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let band_rates = band_breakdown
        .iter()
        .map(|(band, (total, passed))| {
            (
                band.clone(),
                serde_json::json!({
                    "total": total,
                    "passed": passed,
                    "pass_rate_pct": verify_corpus_pass_rate(*passed, *total),
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();

    VerifyCorpusValidationReport {
        manifest_path: path.display().to_string(),
        validation_kind: VerifyCorpusArtifactKind::CompatibilityReport,
        corpus_id: corpus_version.map(ToString::to_string),
        case_count,
        coverage_summary: serde_json::json!({
            "required_api_families": VERIFY_CORPUS_REQUIRED_API_FAMILIES,
            "observed_api_families": verify_corpus_json_strings(&observed_families),
            "required_bands": VERIFY_CORPUS_REQUIRED_REPORT_BANDS,
            "observed_bands": verify_corpus_json_strings(&observed_bands),
            "required_risk_bands": VERIFY_CORPUS_REQUIRED_RISK_BANDS,
            "observed_risk_bands": verify_corpus_json_strings(&observed_risk_bands),
            "overall_pass_rate_pct": recomputed_overall,
            "family_breakdown": family_rates,
            "band_breakdown": band_rates,
        }),
        invariants,
        passed,
    }
}

pub(crate) fn unsupported_corpus_validation_report(
    path: &Path,
    message: impl Into<String>,
) -> VerifyCorpusValidationReport {
    let invariants = vec![verify_corpus_invariant(
        "VCORPUS-KIND-SUPPORTED",
        false,
        message,
        "use a corpus manifest with fixtures/summary or a compatibility report with totals/per_test_results",
    )];
    VerifyCorpusValidationReport {
        manifest_path: path.display().to_string(),
        validation_kind: VerifyCorpusArtifactKind::CorpusManifest,
        corpus_id: None,
        case_count: 0,
        coverage_summary: serde_json::json!({}),
        invariants,
        passed: false,
    }
}

pub(crate) fn validate_corpus_artifact(
    path: &Path,
    mode: VerifyCorpusKindRequest,
) -> VerifyCorpusValidationReport {
    let raw = match bounded_read_to_string(path, MAX_GENERAL_FILE_BYTES) {
        Ok(raw) => raw,
        Err(err) => {
            return unsupported_corpus_validation_report(
                path,
                format!("failed reading corpus artifact: {err}"),
            );
        }
    };
    let data = match serde_json::from_str::<serde_json::Value>(&raw) {
        Ok(data) => data,
        Err(err) => {
            return unsupported_corpus_validation_report(
                path,
                format!("corpus artifact is not valid JSON: {err}"),
            );
        }
    };
    match detect_verify_corpus_kind(&data, mode) {
        Some(VerifyCorpusArtifactKind::CorpusManifest) => validate_corpus_manifest(path, &data),
        Some(VerifyCorpusArtifactKind::CompatibilityReport) => {
            validate_compatibility_report(path, &data)
        }
        None => unsupported_corpus_validation_report(
            path,
            "corpus artifact does not match any supported validation schema",
        ),
    }
}

pub(crate) fn log_verify_corpus_report(trace_id: &str, report: &VerifyCorpusValidationReport) {
    let corpus_id = report.corpus_id.as_deref().unwrap_or("<unknown>");
    let validation_kind = report.validation_kind.label();
    tracing::info!(
        target: "franken_node::verify_corpus",
        event = "corpus_manifest_loaded",
        trace_id,
        corpus_id,
        manifest_path = report.manifest_path.as_str(),
        validation_kind,
        case_count = report.case_count,
    );

    let coverage_summary = report.coverage_summary.to_string();
    tracing::info!(
        target: "franken_node::verify_corpus",
        event = "coverage_summary_emitted",
        trace_id,
        corpus_id,
        manifest_path = report.manifest_path.as_str(),
        validation_kind,
        case_count = report.case_count,
        coverage_summary = coverage_summary.as_str(),
    );

    for invariant in report
        .invariants
        .iter()
        .filter(|invariant| !invariant.passed)
    {
        tracing::info!(
            target: "franken_node::verify_corpus",
            event = "corpus_invariant_failed",
            trace_id,
            corpus_id,
            manifest_path = report.manifest_path.as_str(),
            validation_kind,
            invariant_id = invariant.id.as_str(),
            severity = invariant.severity.as_str(),
            message = invariant.message.as_str(),
            remediation_hint = invariant.remediation_hint.as_str(),
        );
        if invariant.id.contains("FRESHNESS") {
            tracing::warn!(
                target: "franken_node::verify_corpus",
                event = "stale_evidence_detected",
                trace_id,
                corpus_id,
                manifest_path = report.manifest_path.as_str(),
                validation_kind,
                invariant_id = invariant.id.as_str(),
                message = invariant.message.as_str(),
            );
        }
    }
}

pub(crate) fn verify_corpus_events(
    trace_id: &str,
    report: &VerifyCorpusValidationReport,
) -> Vec<serde_json::Value> {
    let manifest_path = report.manifest_path.clone();
    let corpus_id = report.corpus_id.clone();
    let coverage_summary = report.coverage_summary.clone();
    let validation_kind = report.validation_kind.label();
    let mut events = vec![
        serde_json::json!({
            "event": "corpus_validation_started",
            "trace_id": trace_id,
            "corpus_id": &corpus_id,
            "manifest_path": &manifest_path,
            "validation_kind": validation_kind,
            "case_count": report.case_count,
            "coverage_summary": &coverage_summary,
        }),
        serde_json::json!({
            "event": "corpus_manifest_loaded",
            "trace_id": trace_id,
            "corpus_id": &report.corpus_id,
            "manifest_path": &report.manifest_path,
            "validation_kind": validation_kind,
            "case_count": report.case_count,
            "coverage_summary": &report.coverage_summary,
        }),
    ];

    for invariant in &report.invariants {
        if !invariant.passed {
            events.push(serde_json::json!({
                "event": "corpus_invariant_failed",
                "trace_id": trace_id,
                "corpus_id": &report.corpus_id,
                "manifest_path": &report.manifest_path,
                "validation_kind": validation_kind,
                "case_count": report.case_count,
                "coverage_summary": &report.coverage_summary,
                "invariant_id": &invariant.id,
                "severity": &invariant.severity,
                "message": &invariant.message,
                "remediation_hint": &invariant.remediation_hint,
            }));
            if invariant.id.contains("FRESHNESS") {
                events.push(serde_json::json!({
                    "event": "stale_evidence_detected",
                    "trace_id": trace_id,
                    "corpus_id": &report.corpus_id,
                    "manifest_path": &report.manifest_path,
                    "validation_kind": validation_kind,
                    "case_count": report.case_count,
                    "coverage_summary": &report.coverage_summary,
                    "invariant_id": &invariant.id,
                    "message": &invariant.message,
                    "remediation_hint": &invariant.remediation_hint,
                }));
            }
        }
    }

    events.push(serde_json::json!({
        "event": "coverage_summary_emitted",
        "trace_id": trace_id,
        "corpus_id": &report.corpus_id,
        "manifest_path": &report.manifest_path,
        "validation_kind": validation_kind,
        "case_count": report.case_count,
        "coverage_summary": &report.coverage_summary,
    }));
    events.push(serde_json::json!({
        "event": "corpus_validation_completed",
        "trace_id": trace_id,
        "corpus_id": &report.corpus_id,
        "manifest_path": &report.manifest_path,
        "validation_kind": validation_kind,
        "case_count": report.case_count,
        "coverage_summary": &report.coverage_summary,
        "passed": report.passed,
    }));

    events
}

pub(crate) fn emit_verify_corpus(args: &VerifyCorpusArgs) -> i32 {
    if args.corpus_path.as_os_str().is_empty() {
        let payload = build_verify_output(
            "verify corpus",
            args.compat_version,
            "ERROR",
            "error",
            2,
            "`verify corpus` requires a corpus path",
        );
        return emit_verify_output("verify corpus", &payload, args.json);
    }
    if let Some(error_payload) = validate_verify_compat("verify corpus", args.compat_version) {
        return emit_verify_output("verify corpus", &error_payload, args.json);
    }

    let Some(requested_kind) = parse_verify_corpus_kind(&args.kind) else {
        let payload = build_verify_output_with_details(
            "verify corpus",
            args.compat_version,
            "ERROR",
            "error",
            2,
            format!(
                "unsupported --kind `{}`; supported kinds: {}",
                args.kind,
                VERIFY_CORPUS_SUPPORTED_KINDS.join(", ")
            ),
            Some(serde_json::json!({
                "requested_kind": args.kind,
                "supported_kinds": VERIFY_CORPUS_SUPPORTED_KINDS,
            })),
        );
        return emit_verify_output("verify corpus", &payload, args.json);
    };

    let raw_path = args.corpus_path.as_os_str().to_string_lossy();
    let raw = raw_path.trim();
    if raw.is_empty() {
        let payload = build_verify_output(
            "verify corpus",
            args.compat_version,
            "ERROR",
            "error",
            2,
            "`verify corpus` requires a corpus path",
        );
        return emit_verify_output("verify corpus", &payload, args.json);
    }

    let trace_id = format!("trace-verify-corpus-{}", Uuid::now_v7());
    tracing::info!(
        target: "franken_node::verify_corpus",
        event = "corpus_validation_started",
        trace_id = trace_id.as_str(),
        query = raw,
        requested_kind = requested_kind.label(),
    );

    let mut matches = BTreeSet::new();
    if args.corpus_path.is_absolute() && args.corpus_path.exists() {
        matches.insert(args.corpus_path.clone());
    }

    let cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(err) => {
            let payload = build_verify_output(
                "verify corpus",
                args.compat_version,
                "ERROR",
                "error",
                2,
                format!("failed resolving working directory for corpus checks: {err}"),
            );
            return emit_verify_output("verify corpus", &payload, args.json);
        }
    };

    let relative_path = cwd.join(&args.corpus_path);
    if !args.corpus_path.is_absolute() && relative_path.exists() {
        matches.insert(relative_path);
    }

    let search_term = args
        .corpus_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(raw);

    for root in VERIFY_CORPUS_SEARCH_ROOTS {
        let search_root = cwd.join(root);
        if !search_root.is_dir() {
            continue;
        }
        if let Err(err) = collect_corpus_matches(&search_root, search_term, &mut matches) {
            let payload = build_verify_output(
                "verify corpus",
                args.compat_version,
                "ERROR",
                "error",
                2,
                format!(
                    "corpus search failed while scanning `{}`: {err}",
                    search_root.display()
                ),
            );
            return emit_verify_output("verify corpus", &payload, args.json);
        }
    }

    let payload = if !matches.is_empty() {
        let reports = matches
            .iter()
            .map(|path| validate_corpus_artifact(path, requested_kind))
            .collect::<Vec<_>>();
        for report in &reports {
            log_verify_corpus_report(trace_id.as_str(), report);
        }
        let semantic_passed = reports.iter().all(|report| report.passed);
        let selected_report = reports
            .iter()
            .find(|report| !report.passed)
            .or_else(|| reports.first());
        let selected_path = selected_report
            .map(|report| report.manifest_path.as_str())
            .unwrap_or(raw);
        let selected_validation_kind = selected_report
            .map(|report| report.validation_kind.label())
            .unwrap_or_else(|| requested_kind.label());
        let selected_case_count = selected_report.map_or(0, |report| report.case_count);
        let validation_reports = reports
            .iter()
            .map(|report| serde_json::to_value(report).unwrap_or_else(|_| serde_json::json!({})))
            .collect::<Vec<_>>();
        let events = reports
            .iter()
            .flat_map(|report| verify_corpus_events(trace_id.as_str(), report))
            .collect::<Vec<_>>();
        let failed_invariants = reports
            .iter()
            .flat_map(|report| {
                report
                    .invariants
                    .iter()
                    .filter(|invariant| !invariant.passed)
                    .map(|invariant| {
                        serde_json::json!({
                            "manifest_path": &report.manifest_path,
                            "validation_kind": report.validation_kind.label(),
                            "invariant_id": &invariant.id,
                            "severity": &invariant.severity,
                            "message": &invariant.message,
                            "remediation_hint": &invariant.remediation_hint,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        tracing::info!(
            target: "franken_node::verify_corpus",
            event = "corpus_validation_completed",
            trace_id = trace_id.as_str(),
            query = raw,
            requested_kind = requested_kind.label(),
            matched_count = reports.len(),
            passed = semantic_passed,
        );
        build_verify_output_with_details(
            "verify corpus",
            args.compat_version,
            if semantic_passed { "PASS" } else { "FAIL" },
            if semantic_passed { "pass" } else { "fail" },
            if semantic_passed { 0 } else { 1 },
            if semantic_passed {
                format!(
                    "corpus path `{raw}` matched {} artifact(s) and all semantic validation invariants passed; sample match: {selected_path}",
                    reports.len()
                )
            } else {
                format!(
                    "corpus path `{raw}` matched {} artifact(s), but semantic validation failed; sample match: {selected_path}",
                    reports.len()
                )
            },
            Some(serde_json::json!({
                "trace_id": trace_id.as_str(),
                "query": raw,
                "requested_kind": requested_kind.label(),
                "matched_count": reports.len(),
                "selected_path": selected_path,
                "selected_validation_kind": selected_validation_kind,
                "case_count": selected_case_count,
                "matched_artifacts": validation_reports,
                "failed_invariants": failed_invariants,
                "events": events,
            })),
        )
    } else {
        tracing::info!(
            target: "franken_node::verify_corpus",
            event = "corpus_validation_completed",
            trace_id = trace_id.as_str(),
            query = raw,
            requested_kind = requested_kind.label(),
            matched_count = 0usize,
            passed = false,
        );
        build_verify_output_with_details(
            "verify corpus",
            args.compat_version,
            "FAIL",
            "fail",
            1,
            format!(
                "no corpus artifact matched `{raw}` in direct path or roots: {}",
                VERIFY_CORPUS_SEARCH_ROOTS.join(", ")
            ),
            Some(serde_json::json!({
                "trace_id": trace_id.as_str(),
                "query": raw,
                "requested_kind": requested_kind.label(),
                "matched_count": 0,
                "searched_roots": VERIFY_CORPUS_SEARCH_ROOTS,
                "failed_invariants": [{
                    "validation_kind": requested_kind.label(),
                    "invariant_id": "VCORPUS-DISCOVERY-MATCH",
                    "severity": "error",
                    "message": format!("no corpus artifact matched `{raw}`"),
                    "remediation_hint": "pass an existing corpus artifact path or a corpus name under fixtures/ or vectors/",
                }],
                "events": [{
                    "event": "corpus_validation_completed",
                    "trace_id": trace_id.as_str(),
                    "corpus_id": null,
                    "manifest_path": raw,
                    "validation_kind": requested_kind.label(),
                    "case_count": 0,
                    "coverage_summary": {},
                    "passed": false,
                }],
            })),
        )
    };

    emit_verify_output("verify corpus", &payload, args.json)
}
