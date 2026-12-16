//! CLI handlers for `franken-node verify` (`source-graph`, `module`, `migration`,
//! `compatibility`, `corpus`, `lockstep`, `release`, `transparency-log`,
//! `recovery-runbook`, `zk-attestation`, `vef-proof`).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use frankenengine_node::cli::{
    VerifyCommand, VerifyRecoveryRunbookArgs, VerifyReleaseArgs, VerifySourceGraphArgs,
    VerifyTransparencyLogArgs,
};
use frankenengine_node::{bounded_read_to_string, observability, runtime, security, supply_chain};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::verify_compat::{
    VERIFY_MODULE_TARGET_KIND, emit_verify_compatibility, emit_verify_corpus,
    emit_verify_migration, emit_verify_module, merge_verify_migration_details,
    merge_verify_module_details, verify_migration_scope_details,
};
use crate::{
    BLOB_ENCODING_PREFIXES, MAX_GENERAL_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNING_KEY_BYTES,
    VerifyContractOutput, encoding_prefix_for_blob, fail_closed_after_json,
    handle_verify_vef_proof, handle_verify_zk_attestation, push_bounded,
};

pub(crate) const VERIFY_MODULE_IDS: &[&str] = &[
    "api",
    "claims",
    "cli",
    "config",
    "conformance",
    "connector",
    "control_plane",
    "encoding",
    "extensions",
    "federation",
    "migration",
    "observability",
    "ops",
    "perf",
    "policy",
    "registry",
    "remote",
    "repair",
    "replay",
    "runtime",
    "sdk",
    "security",
    "storage",
    "supply_chain",
    "testing",
    "tools",
    "verifier_economy",
];
pub(crate) const VERIFY_MIGRATION_IDS: &[&str] = &[
    "audit",
    "rewrite",
    "validate",
    "bpet_migration_gate",
    "dgis_migration_gate",
];
pub(crate) const VERIFY_MIGRATION_EVIDENCE_SCHEMA_VERSION: &str =
    "franken-node/migration-evidence/v1";
pub(crate) const VERIFY_MIGRATION_EVIDENCE_PATH_FIELDS: &[&str] = &[
    "audit_report_path",
    "rewrite_manifest_path",
    "rollback_artifact_path",
    "validation_record_path",
    "lockstep_record_path",
];
pub(crate) const VERIFY_CORPUS_SEARCH_ROOTS: &[&str] = &["fixtures", "vectors"];
pub(crate) const VERIFY_CORPUS_SUPPORTED_KINDS: &[&str] =
    &["auto", "corpus-manifest", "compatibility-report"];
pub(crate) const VERIFY_CORPUS_MIN_FIXTURE_CASES: usize = 4;
pub(crate) const VERIFY_CORPUS_MIN_COMPAT_REPORT_CASES: usize = 500;
pub(crate) const VERIFY_CORPUS_MAX_EVIDENCE_AGE_DAYS: i64 = 180;
pub(crate) const VERIFY_CORPUS_REQUIRED_MANIFEST_BANDS: &[&str] =
    &["core", "high_value", "edge", "unsafe"];
pub(crate) const VERIFY_CORPUS_REQUIRED_REPORT_BANDS: &[&str] = &["core", "high-value", "edge"];
pub(crate) const VERIFY_CORPUS_REQUIRED_RISK_BANDS: &[&str] =
    &["critical", "high", "medium", "low"];
pub(crate) const VERIFY_CORPUS_REQUIRED_API_FAMILIES: &[&str] = &[
    "buffer",
    "child_process",
    "cluster",
    "crypto",
    "events",
    "fs",
    "http",
    "net",
    "os",
    "path",
    "querystring",
    "stream",
    "timers",
    "tls",
    "url",
    "zlib",
];

pub(crate) const RELEASE_MANIFEST_FILE: &str = "SHA256SUMS";
pub(crate) const RELEASE_MANIFEST_SIGNATURE_FILE: &str = "SHA256SUMS.sig";

// A signed release can contain the executable itself. Match install.sh's
// binary ceiling while keeping the smaller limits on metadata and keys.
const MAX_RELEASE_ARTIFACT_BYTES: u64 = 512 << 20;

struct ReleaseVerification {
    key_id: String,
    manifest_signature_ok: bool,
    results: Vec<supply_chain::artifact_signing::ArtifactVerificationResult>,
    unlisted_artifact_count: usize,
}

pub(crate) fn decode_signature_blob(raw: &[u8]) -> Vec<u8> {
    use base64::Engine;
    use std::borrow::Cow;

    let Ok(text) = std::str::from_utf8(raw) else {
        return raw.to_vec();
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return raw.to_vec();
    }

    let mut candidates = vec![trimmed.to_string()];
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        fn parse_signature_byte_array(values: &[serde_json::Value]) -> Option<Vec<u8>> {
            if values.len() != 64 {
                return None;
            }
            let mut bytes = Vec::with_capacity(values.len());
            for value in values {
                let byte = match value {
                    serde_json::Value::Number(number) => {
                        number.as_u64().and_then(|value| u8::try_from(value).ok())?
                    }
                    serde_json::Value::String(text) => {
                        let text = text.trim();
                        if text.is_empty() {
                            return None;
                        }
                        if let Some(hex) =
                            text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
                        {
                            u8::from_str_radix(hex, 16).ok()?
                        } else if text
                            .chars()
                            .any(|ch| ch.is_ascii_hexdigit() && ch.is_ascii_alphabetic())
                        {
                            u8::from_str_radix(text, 16).ok()?
                        } else {
                            text.parse::<u8>().ok()?
                        }
                    }
                    _ => return None,
                };
                bytes.push(byte);
            }
            Some(bytes)
        }
        fn extract_signature_candidates_from_object(
            obj: &serde_json::Map<String, serde_json::Value>,
        ) -> (Option<Vec<u8>>, Vec<String>) {
            let mut local_candidates = Vec::new();
            for nested in [
                "bytes",
                "signature_bytes",
                "signature-bytes",
                "signatureBytes",
                "sig_bytes",
                "sig-bytes",
                "sigBytes",
                "hex",
                "signature_hex",
                "signature-hex",
                "signatureHex",
                "sig_hex",
                "sig-hex",
                "sigHex",
                "base64",
                "b64",
                "base64url",
                "b64url",
                "base64Url",
                "b64Url",
                "base64URL",
                "b64URL",
                "base64-url",
                "b64-url",
                "base64_url",
                "b64_url",
                "signature_base64",
                "signature-base64",
                "signatureBase64",
                "signatureB64",
                "signature-b64",
                "signature_base64url",
                "signature_base64_url",
                "signature_b64url",
                "signature_b64_url",
                "signature_b64URL",
                "signature_base64URL",
                "signature-base64url",
                "signature-base64-url",
                "signatureBase64url",
                "signatureBase64Url",
                "signatureBase64URL",
                "signatureB64url",
                "signatureB64Url",
                "signatureB64URL",
                "signature-b64url",
                "signature-b64-url",
                "sig_base64",
                "sig-base64",
                "sigBase64",
                "sigB64",
                "sig-b64",
                "sig_base64url",
                "sig_base64_url",
                "sig_b64url",
                "sig_b64_url",
                "sig_b64URL",
                "sig_base64URL",
                "sig-base64url",
                "sig-base64-url",
                "sigBase64url",
                "sigBase64Url",
                "sigBase64URL",
                "sigB64url",
                "sigB64Url",
                "sigB64URL",
                "sig-b64url",
                "sig-b64-url",
                "ed25519_signature",
                "ed25519-signature",
                "ed25519Signature",
                "signature",
                "sig",
            ] {
                if let Some(nested) = obj.get(nested) {
                    if let Some(bytes) = nested
                        .as_array()
                        .and_then(|values| parse_signature_byte_array(values))
                    {
                        return (Some(bytes), local_candidates);
                    }
                    if let Some(text) = nested.as_str() {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                }
            }
            if let Some(value) = obj.get("value") {
                if let serde_json::Value::Array(entries) = value {
                    if let Some(bytes) = parse_signature_byte_array(entries) {
                        return (Some(bytes), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_signature_byte_array(values) {
                                    return (Some(bytes), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_bytes, extras) =
                                    extract_signature_candidates_from_object(nested);
                                if let Some(bytes) = maybe_bytes {
                                    return (Some(bytes), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = value.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|v| v.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = value.as_object() {
                    let (maybe_bytes, extras) = extract_signature_candidates_from_object(nested);
                    if let Some(bytes) = maybe_bytes {
                        return (Some(bytes), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            if let Some(data) = obj.get("data") {
                if let serde_json::Value::Array(entries) = data {
                    if let Some(bytes) = parse_signature_byte_array(entries) {
                        return (Some(bytes), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_signature_byte_array(values) {
                                    return (Some(bytes), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_bytes, extras) =
                                    extract_signature_candidates_from_object(nested);
                                if let Some(bytes) = maybe_bytes {
                                    return (Some(bytes), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = data.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|v| v.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = data.as_object() {
                    let (maybe_bytes, extras) = extract_signature_candidates_from_object(nested);
                    if let Some(bytes) = maybe_bytes {
                        return (Some(bytes), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            if let Some(payload) = obj.get("payload") {
                if let serde_json::Value::Array(entries) = payload {
                    if let Some(bytes) = parse_signature_byte_array(entries) {
                        return (Some(bytes), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_signature_byte_array(values) {
                                    return (Some(bytes), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_bytes, extras) =
                                    extract_signature_candidates_from_object(nested);
                                if let Some(bytes) = maybe_bytes {
                                    return (Some(bytes), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = payload.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|v| v.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = payload.as_object() {
                    let (maybe_bytes, extras) = extract_signature_candidates_from_object(nested);
                    if let Some(bytes) = maybe_bytes {
                        return (Some(bytes), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            (None, local_candidates)
        }

        match value {
            serde_json::Value::String(value) => push_bounded(&mut candidates, value, 64),
            serde_json::Value::Array(values) => {
                if let Some(bytes) = parse_signature_byte_array(&values) {
                    return bytes;
                }
                for entry in values {
                    match entry {
                        serde_json::Value::String(value) => {
                            push_bounded(&mut candidates, value, 64)
                        }
                        serde_json::Value::Array(values) => {
                            if let Some(bytes) = parse_signature_byte_array(&values) {
                                return bytes;
                            }
                        }
                        serde_json::Value::Object(value) => {
                            let (maybe_bytes, extras) =
                                extract_signature_candidates_from_object(&value);
                            if let Some(bytes) = maybe_bytes {
                                return bytes;
                            }
                            for extra in extras {
                                push_bounded(&mut candidates, extra, 64);
                            }
                        }
                        _ => {}
                    }
                }
            }
            serde_json::Value::Object(value) => {
                let (maybe_bytes, extras) = extract_signature_candidates_from_object(&value);
                if let Some(bytes) = maybe_bytes {
                    return bytes;
                }
                for extra in extras {
                    push_bounded(&mut candidates, extra, 64);
                }
                for field in [
                    "signature",
                    "sig",
                    "ed25519_signature",
                    "ed25519-signature",
                    "ed25519Signature",
                    "signature_base64",
                    "signature-base64",
                    "signatureBase64",
                    "signature_b64",
                    "signature-b64",
                    "signatureB64",
                    "signature_hex",
                    "signature-hex",
                    "signatureHex",
                    "signature_bytes",
                    "signature-bytes",
                    "signatureBytes",
                    "sig_base64",
                    "sig-base64",
                    "sigBase64",
                    "sig_b64",
                    "sig-b64",
                    "sigB64",
                    "sig_hex",
                    "sig-hex",
                    "sigHex",
                    "sig_bytes",
                    "sig-bytes",
                    "sigBytes",
                ] {
                    if let Some(entry) = value.get(field) {
                        if let Some(bytes) = entry
                            .as_array()
                            .and_then(|values| parse_signature_byte_array(values))
                        {
                            return bytes;
                        }
                        if let Some(entry) = entry.as_str() {
                            push_bounded(&mut candidates, entry.to_string(), 64);
                            continue;
                        }
                        if let Some(obj) = entry.as_object() {
                            let (maybe_bytes, extras) =
                                extract_signature_candidates_from_object(obj);
                            if let Some(bytes) = maybe_bytes {
                                return bytes;
                            }
                            for extra in extras {
                                push_bounded(&mut candidates, extra, 64);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
        if value
            .get(..prefix.len())
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix))
        {
            Some(&value[prefix.len()..])
        } else {
            None
        }
    }

    for candidate in candidates {
        let trimmed = candidate.trim();
        let mut normalized = trimmed;
        if let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, "ed25519:") {
            normalized = remainder;
        }
        let mut stripped_encoding = false;
        for prefix in BLOB_ENCODING_PREFIXES {
            if let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, prefix) {
                normalized = remainder;
                stripped_encoding = true;
                break;
            }
        }
        if stripped_encoding
            && let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, "ed25519:")
        {
            normalized = remainder;
        }
        let normalized = normalized.trim();
        if normalized.is_empty() {
            continue;
        }

        let normalized = if normalized.chars().any(|value| value.is_whitespace()) {
            Cow::Owned(normalized.split_whitespace().collect::<String>())
        } else {
            Cow::Borrowed(normalized)
        };
        let normalized = normalized.as_ref();

        let normalized_hex = normalized
            .strip_prefix("0x")
            .or_else(|| normalized.strip_prefix("0X"))
            .unwrap_or(normalized)
            .replace(['_', ':', '-'], "");
        if let Ok(decoded_hex) = hex::decode(&normalized_hex)
            && decoded_hex.len() == 64
        {
            return decoded_hex;
        }

        for engine in [
            base64::engine::general_purpose::STANDARD,
            base64::engine::general_purpose::STANDARD_NO_PAD,
            base64::engine::general_purpose::URL_SAFE,
            base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(decoded_b64) = engine.decode(normalized)
                && decoded_b64.len() == 64
            {
                return decoded_b64;
            }
        }
    }

    raw.to_vec()
}

pub(crate) enum ReleaseEntryState {
    Missing,
    File(u64),
    Blocked(String),
}

pub(crate) fn inspect_release_entry_path(root: &Path, path: &Path) -> Result<ReleaseEntryState> {
    let relative = path.strip_prefix(root).with_context(|| {
        format!(
            "release entry {} is outside of {}",
            path.display(),
            root.display()
        )
    })?;
    let mut current = root.to_path_buf();
    let mut last_meta = None;
    for component in relative.components() {
        match component {
            std::path::Component::ParentDir
            | std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Ok(ReleaseEntryState::Blocked(format!(
                    "release entry contains invalid path component: {}",
                    path.display()
                )));
            }
            std::path::Component::Normal(_) => {}
        }
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(ReleaseEntryState::Blocked(format!(
                        "release entry contains symlink component: {}",
                        current.display()
                    )));
                }
                last_meta = Some(meta);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ReleaseEntryState::Missing);
            }
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "failed reading {}: {err}",
                    current.display()
                ));
            }
        }
    }

    let Some(meta) = last_meta else {
        return Ok(ReleaseEntryState::Missing);
    };

    if meta.is_file() {
        Ok(ReleaseEntryState::File(meta.len()))
    } else {
        Ok(ReleaseEntryState::Blocked(format!(
            "release entry is not a file: {}",
            path.display()
        )))
    }
}

pub(crate) fn parse_verifying_key_from_blob(raw: &[u8]) -> Option<ed25519_dalek::VerifyingKey> {
    use base64::Engine;
    use std::borrow::Cow;

    fn verifying_key_from_bytes(raw: &[u8]) -> Option<ed25519_dalek::VerifyingKey> {
        match raw.len() {
            32 => {
                let bytes = <[u8; 32]>::try_from(raw).ok()?;
                ed25519_dalek::VerifyingKey::from_bytes(&bytes).ok()
            }
            64 => {
                let seed = <[u8; 32]>::try_from(&raw[..32]).ok()?;
                let public = <[u8; 32]>::try_from(&raw[32..]).ok()?;
                let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
                let derived = signing_key.verifying_key();
                if derived.to_bytes() == public {
                    Some(derived)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn parse_ssh_ed25519_public_key(candidate: &str) -> Option<ed25519_dalek::VerifyingKey> {
        fn read_ssh_string<'a>(blob: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
            let end = offset.saturating_add(4);
            if end > blob.len() {
                return None;
            }
            let len = u32::from_be_bytes(blob[*offset..end].try_into().ok()?) as usize;
            let start = end;
            let end = start.saturating_add(len);
            if end > blob.len() {
                return None;
            }
            *offset = end;
            Some(&blob[start..end])
        }

        fn parse_ssh_ed25519_blob(blob: &[u8]) -> Option<ed25519_dalek::VerifyingKey> {
            let mut offset = 0usize;
            let key_type = read_ssh_string(blob, &mut offset)?;
            if key_type != b"ssh-ed25519" {
                return None;
            }
            let key_bytes = read_ssh_string(blob, &mut offset)?;
            if offset != blob.len() {
                return None;
            }
            verifying_key_from_bytes(key_bytes)
        }

        for line in candidate.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts = line.split_whitespace().collect::<Vec<_>>();
            if parts.is_empty() {
                continue;
            }
            let Some(index) = parts
                .iter()
                .position(|part| part.eq_ignore_ascii_case("ssh-ed25519"))
            else {
                continue;
            };
            let Some(encoded) = parts.get(index + 1) else {
                continue;
            };
            for engine in [
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::STANDARD_NO_PAD,
            ] {
                if let Ok(decoded) = engine.decode(encoded)
                    && let Some(key) = parse_ssh_ed25519_blob(&decoded)
                {
                    return Some(key);
                }
            }
        }

        None
    }

    if let Some(key) = verifying_key_from_bytes(raw) {
        return Some(key);
    }

    let Ok(text) = std::str::from_utf8(raw) else {
        return None;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut candidates = vec![trimmed.to_string()];
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        fn parse_byte_array(values: &[serde_json::Value]) -> Option<Vec<u8>> {
            if values.len() != 32 && values.len() != 64 {
                return None;
            }
            let array_uses_hex_strings = values.iter().any(|value| {
                value.as_str().is_some_and(|text| {
                    let text = text.trim();
                    text.starts_with("0x")
                        || text.starts_with("0X")
                        || text
                            .chars()
                            .any(|ch| ch.is_ascii_hexdigit() && ch.is_ascii_alphabetic())
                })
            });
            let mut bytes = Vec::with_capacity(values.len());
            for value in values {
                let byte = match value {
                    serde_json::Value::Number(number) => {
                        number.as_u64().and_then(|value| u8::try_from(value).ok())?
                    }
                    serde_json::Value::String(text) => {
                        let text = text.trim();
                        if text.is_empty() {
                            return None;
                        }
                        if let Some(hex) =
                            text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
                        {
                            u8::from_str_radix(hex, 16).ok()?
                        } else if array_uses_hex_strings {
                            u8::from_str_radix(text, 16).ok()?
                        } else {
                            text.parse::<u8>().ok()?
                        }
                    }
                    _ => return None,
                };
                bytes.push(byte);
            }
            Some(bytes)
        }
        fn extract_key_candidates_from_object(
            obj: &serde_json::Map<String, serde_json::Value>,
        ) -> (Option<ed25519_dalek::VerifyingKey>, Vec<String>) {
            let mut local_candidates = Vec::new();
            for field in [
                "public_key",
                "verifying_key",
                "key",
                "ed25519_public_key",
                "public-key",
                "verifying-key",
                "ed25519-public-key",
                "publicKey",
                "verifyingKey",
                "ed25519PublicKey",
                "bytes",
                "hex",
                "base64",
                "b64",
                "base64url",
                "b64url",
                "base64Url",
                "b64Url",
                "base64URL",
                "b64URL",
                "base64-url",
                "b64-url",
                "base64_url",
                "b64_url",
            ] {
                if let Some(entry) = obj.get(field) {
                    if let Some(bytes) =
                        entry.as_array().and_then(|values| parse_byte_array(values))
                        && let Some(key) = verifying_key_from_bytes(&bytes)
                    {
                        return (Some(key), local_candidates);
                    }
                    if let Some(entry) = entry.as_str() {
                        push_bounded(&mut local_candidates, entry.to_string(), 64);
                    }
                    if let Some(nested) = entry.as_object() {
                        let (maybe_key, extras) = extract_key_candidates_from_object(nested);
                        if let Some(key) = maybe_key {
                            return (Some(key), local_candidates);
                        }
                        for extra in extras {
                            push_bounded(&mut local_candidates, extra, 64);
                        }
                    }
                }
            }
            if let Some(value) = obj.get("value") {
                if let serde_json::Value::Array(entries) = value {
                    if let Some(bytes) = parse_byte_array(entries)
                        && let Some(key) = verifying_key_from_bytes(&bytes)
                    {
                        return (Some(key), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_byte_array(values)
                                    && let Some(key) = verifying_key_from_bytes(&bytes)
                                {
                                    return (Some(key), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_key, extras) =
                                    extract_key_candidates_from_object(nested);
                                if let Some(key) = maybe_key {
                                    return (Some(key), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = value.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|value| value.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = value.as_object() {
                    let (maybe_key, extras) = extract_key_candidates_from_object(nested);
                    if let Some(key) = maybe_key {
                        return (Some(key), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            if let Some(data) = obj.get("data") {
                if let serde_json::Value::Array(entries) = data {
                    if let Some(bytes) = parse_byte_array(entries)
                        && let Some(key) = verifying_key_from_bytes(&bytes)
                    {
                        return (Some(key), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_byte_array(values)
                                    && let Some(key) = verifying_key_from_bytes(&bytes)
                                {
                                    return (Some(key), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_key, extras) =
                                    extract_key_candidates_from_object(nested);
                                if let Some(key) = maybe_key {
                                    return (Some(key), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = data.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|value| value.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = data.as_object() {
                    let (maybe_key, extras) = extract_key_candidates_from_object(nested);
                    if let Some(key) = maybe_key {
                        return (Some(key), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            if let Some(payload) = obj.get("payload") {
                if let serde_json::Value::Array(entries) = payload {
                    if let Some(bytes) = parse_byte_array(entries)
                        && let Some(key) = verifying_key_from_bytes(&bytes)
                    {
                        return (Some(key), local_candidates);
                    }
                    for entry in entries {
                        match entry {
                            serde_json::Value::String(text) => {
                                push_bounded(&mut local_candidates, text.to_string(), 64);
                            }
                            serde_json::Value::Array(values) => {
                                if let Some(bytes) = parse_byte_array(values)
                                    && let Some(key) = verifying_key_from_bytes(&bytes)
                                {
                                    return (Some(key), local_candidates);
                                }
                            }
                            serde_json::Value::Object(nested) => {
                                let (maybe_key, extras) =
                                    extract_key_candidates_from_object(nested);
                                if let Some(key) = maybe_key {
                                    return (Some(key), local_candidates);
                                }
                                for extra in extras {
                                    push_bounded(&mut local_candidates, extra, 64);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(text) = payload.as_str() {
                    if let Some(encoding) = obj
                        .get("encoding")
                        .or_else(|| obj.get("format"))
                        .and_then(|value| value.as_str())
                    {
                        let encoding = encoding.trim().to_ascii_lowercase();
                        let prefix = encoding_prefix_for_blob(&encoding);
                        if let Some(prefix) = prefix {
                            push_bounded(&mut local_candidates, format!("{prefix}:{text}"), 64);
                        } else {
                            push_bounded(&mut local_candidates, text.to_string(), 64);
                        }
                    } else {
                        push_bounded(&mut local_candidates, text.to_string(), 64);
                    }
                } else if let Some(nested) = payload.as_object() {
                    let (maybe_key, extras) = extract_key_candidates_from_object(nested);
                    if let Some(key) = maybe_key {
                        return (Some(key), local_candidates);
                    }
                    for extra in extras {
                        push_bounded(&mut local_candidates, extra, 64);
                    }
                }
            }
            (None, local_candidates)
        }

        match value {
            serde_json::Value::String(value) => push_bounded(&mut candidates, value, 64),
            serde_json::Value::Array(values) => {
                if let Some(bytes) = parse_byte_array(&values)
                    && let Some(key) = verifying_key_from_bytes(&bytes)
                {
                    return Some(key);
                }
                for entry in values {
                    match entry {
                        serde_json::Value::String(value) => {
                            push_bounded(&mut candidates, value, 64)
                        }
                        serde_json::Value::Array(values) => {
                            if let Some(bytes) = parse_byte_array(&values)
                                && let Some(key) = verifying_key_from_bytes(&bytes)
                            {
                                return Some(key);
                            }
                        }
                        serde_json::Value::Object(value) => {
                            let (maybe_key, extras) = extract_key_candidates_from_object(&value);
                            if let Some(key) = maybe_key {
                                return Some(key);
                            }
                            for extra in extras {
                                push_bounded(&mut candidates, extra, 64);
                            }
                        }
                        _ => {}
                    }
                }
            }
            serde_json::Value::Object(value) => {
                let (maybe_key, extras) = extract_key_candidates_from_object(&value);
                if let Some(key) = maybe_key {
                    return Some(key);
                }
                for extra in extras {
                    push_bounded(&mut candidates, extra, 64);
                }
            }
            _ => {}
        }
    }

    fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
        if value
            .get(..prefix.len())
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix))
        {
            Some(&value[prefix.len()..])
        } else {
            None
        }
    }

    for candidate in candidates {
        let trimmed = candidate.trim();
        if let Some(key) = parse_ssh_ed25519_public_key(trimmed) {
            return Some(key);
        }
        let mut normalized = trimmed;
        if let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, "ed25519:") {
            normalized = remainder;
        }
        let mut stripped_encoding = false;
        for prefix in BLOB_ENCODING_PREFIXES {
            if let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, prefix) {
                normalized = remainder;
                stripped_encoding = true;
                break;
            }
        }
        if stripped_encoding
            && let Some(remainder) = strip_prefix_ignore_ascii_case(normalized, "ed25519:")
        {
            normalized = remainder;
        }
        let normalized = normalized.trim();
        if normalized.is_empty() {
            continue;
        }

        let normalized = if normalized.chars().any(|value| value.is_whitespace()) {
            Cow::Owned(normalized.split_whitespace().collect::<String>())
        } else {
            Cow::Borrowed(normalized)
        };
        let normalized = normalized.as_ref();

        let normalized_hex = normalized
            .strip_prefix("0x")
            .or_else(|| normalized.strip_prefix("0X"))
            .unwrap_or(normalized)
            .replace(['_', ':', '-'], "");
        if let Ok(decoded_hex) = hex::decode(&normalized_hex)
            && let Some(key) = verifying_key_from_bytes(&decoded_hex)
        {
            return Some(key);
        }

        for engine in [
            base64::engine::general_purpose::STANDARD,
            base64::engine::general_purpose::STANDARD_NO_PAD,
            base64::engine::general_purpose::URL_SAFE,
            base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(decoded_b64) = engine.decode(normalized)
                && let Some(key) = verifying_key_from_bytes(&decoded_b64)
            {
                return Some(key);
            }
        }
    }

    None
}

pub(crate) fn load_verifying_keys(key_dir: &Path) -> Result<Vec<ed25519_dalek::VerifyingKey>> {
    if !key_dir.is_dir() {
        anyhow::bail!("--key-dir must point to a directory: {}", key_dir.display());
    }

    let mut paths = Vec::new();
    for entry in std::fs::read_dir(key_dir)
        .with_context(|| format!("failed reading {}", key_dir.display()))?
    {
        let entry = entry.with_context(|| format!("failed reading {}", key_dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed reading file type for {}", path.display()))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_file() {
            paths.push(path);
        }
    }
    paths.sort();

    let mut keys = Vec::new();
    for path in paths {
        let raw = crate::bounded_read(&path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading {}", path.display()))?;
        if let Some(key) = parse_verifying_key_from_blob(&raw) {
            keys.push(key);
        }
    }

    if keys.is_empty() {
        anyhow::bail!(
            "no usable Ed25519 public keys found in key directory {}",
            key_dir.display()
        );
    }
    Ok(keys)
}

pub(crate) fn collect_release_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(current) = stack.pop() {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(&current)
            .with_context(|| format!("failed reading directory {}", current.display()))?
        {
            let entry =
                entry.with_context(|| format!("failed reading entry in {}", current.display()))?;
            entries.push(entry);
        }
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries {
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed reading file type for {}", path.display()))?;
            if file_type.is_symlink() {
                anyhow::bail!(
                    "release verification does not allow symlinks: {}",
                    path.display()
                );
            }
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            if !file_type.is_file() {
                anyhow::bail!(
                    "release verification encountered unsupported entry type: {}",
                    path.display()
                );
            }
            let relative = path
                .strip_prefix(root)
                .with_context(|| format!("failed deriving relative path for {}", path.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            files.push(relative);
        }
    }

    files.sort();
    Ok(files)
}

pub(crate) fn find_unlisted_artifacts(
    release_dir: &Path,
    manifest: &supply_chain::artifact_signing::ChecksumManifest,
) -> Result<Vec<String>> {
    let mut allowed = BTreeSet::new();
    allowed.insert(RELEASE_MANIFEST_FILE.to_string());
    allowed.insert(RELEASE_MANIFEST_SIGNATURE_FILE.to_string());
    for name in manifest.entries.keys() {
        allowed.insert(name.clone());
        allowed.insert(format!("{name}.sig"));
    }

    let mut extras = collect_release_files(release_dir)?
        .into_iter()
        .filter(|path| !allowed.contains(path))
        .collect::<Vec<_>>();
    extras.sort();
    Ok(extras)
}

// Metadata can refuse work, never establish success. Only a trusted
// signature admits a payload beyond the ordinary manifest limit.
fn release_artifact_size_error(actual: u64, declared: u64, trusted: bool) -> Option<String> {
    if actual != declared {
        Some(format!("size mismatch: expected {declared}, got {actual}"))
    } else if actual > MAX_RELEASE_ARTIFACT_BYTES {
        Some("release artifact exceeds the 512 MiB limit".into())
    } else if !trusted && actual > MAX_MANIFEST_FILE_BYTES {
        Some("manifest signature invalid".into())
    } else {
        None
    }
}

fn verify_release_directory(release_dir: &Path, key_dir: &Path) -> Result<ReleaseVerification> {
    use supply_chain::artifact_signing::{
        ArtifactVerificationResult, ChecksumManifest, KeyRing, verify_signature,
    };

    if !release_dir.is_dir() {
        anyhow::bail!(
            "release path must be a directory: {}",
            release_dir.display()
        );
    }

    let manifest_path = release_dir.join(RELEASE_MANIFEST_FILE);
    match inspect_release_entry_path(release_dir, &manifest_path)? {
        ReleaseEntryState::File(_) => {}
        ReleaseEntryState::Missing => {
            anyhow::bail!("manifest {} is missing", manifest_path.display());
        }
        ReleaseEntryState::Blocked(reason) => {
            anyhow::bail!("{reason}");
        }
    }
    let manifest_raw = bounded_read_to_string(&manifest_path, MAX_MANIFEST_FILE_BYTES)
        .with_context(|| format!("failed reading {}", manifest_path.display()))?;
    let parsed_entries = ChecksumManifest::parse_canonical(&manifest_raw)
        .with_context(|| format!("manifest {} is not canonical", manifest_path.display()))?;
    if parsed_entries.is_empty() {
        anyhow::bail!("manifest {} contains no entries", manifest_path.display());
    }

    let mut entries = BTreeMap::new();
    for entry in parsed_entries {
        entries.insert(entry.name.clone(), entry);
    }

    let manifest_signature_path = release_dir.join(RELEASE_MANIFEST_SIGNATURE_FILE);
    match inspect_release_entry_path(release_dir, &manifest_signature_path)? {
        ReleaseEntryState::File(_) => {}
        ReleaseEntryState::Missing => {
            anyhow::bail!(
                "manifest signature {} is missing",
                manifest_signature_path.display()
            );
        }
        ReleaseEntryState::Blocked(reason) => {
            anyhow::bail!("{reason}");
        }
    }
    let manifest_signature_raw =
        crate::bounded_read(&manifest_signature_path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading {}", manifest_signature_path.display()))?;
    let manifest_signature = decode_signature_blob(&manifest_signature_raw);

    let verifying_keys = load_verifying_keys(key_dir)?;
    let mut key_ring = KeyRing::new();
    let mut key_ids = Vec::new();
    for verifying_key in verifying_keys {
        let key_id = key_ring.add_key(verifying_key);
        key_ids.push(key_id);
    }

    let default_key_id = key_ids
        .first()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("no verifying keys available"))?;

    let mut manifest = ChecksumManifest {
        entries,
        key_id: default_key_id,
        signature: manifest_signature,
    };
    let canonical_manifest = manifest.canonical_bytes();
    if !security::constant_time::ct_eq_bytes(&canonical_manifest, manifest_raw.as_bytes()) {
        anyhow::bail!(
            "manifest {} contains unsigned or non-canonical lines",
            manifest_path.display()
        );
    }
    let canonical_manifest_payload =
        ChecksumManifest::signature_payload_from_canonical(&canonical_manifest);
    let matched_key_id = key_ids.into_iter().find(|key_id| {
        key_ring.get_key(key_id).is_some_and(|key| {
            verify_signature(key, &canonical_manifest_payload, &manifest.signature).is_ok()
        })
    });
    let manifest_signature_ok = matched_key_id.is_some();
    if let Some(key_id) = matched_key_id {
        manifest.key_id = key_id;
    }

    // Drop each artifact after its own decision. A directory can contain
    // releases for many platforms, but only one payload needs to be live.
    let mut results = Vec::with_capacity(manifest.entries.len());
    for (artifact_name, entry) in &manifest.entries {
        let failed = |reason: String| ArtifactVerificationResult {
            artifact_name: artifact_name.clone(),
            passed: false,
            key_id: manifest.key_id.0.clone(),
            failure_reason: Some(reason),
        };
        let artifact_path = release_dir.join(artifact_name);
        let size = match inspect_release_entry_path(release_dir, &artifact_path)? {
            ReleaseEntryState::File(size) => size,
            ReleaseEntryState::Missing => {
                results.push(failed("artifact missing".into()));
                continue;
            }
            ReleaseEntryState::Blocked(reason) => {
                results.push(failed(reason));
                continue;
            }
        };
        if let Some(reason) =
            release_artifact_size_error(size, entry.size_bytes, manifest_signature_ok)
        {
            results.push(failed(reason));
            continue;
        }

        let signature_path = release_dir.join(format!("{artifact_name}.sig"));
        let signature = match inspect_release_entry_path(release_dir, &signature_path)? {
            ReleaseEntryState::File(_) => {
                let detached_bytes = crate::bounded_read(&signature_path, MAX_SIGNING_KEY_BYTES)
                    .with_context(|| format!("failed reading {}", signature_path.display()))?;
                decode_signature_blob(&detached_bytes)
            }
            ReleaseEntryState::Missing => {
                results.push(failed("detached signature missing".into()));
                continue;
            }
            ReleaseEntryState::Blocked(reason) => {
                results.push(failed(reason));
                continue;
            }
        };
        let bytes = crate::bounded_read(&artifact_path, entry.size_bytes)
            .with_context(|| format!("failed reading {}", artifact_path.display()))?;
        results.push(manifest.verify_artifact(
            artifact_name,
            Some(&bytes),
            Some(&signature),
            &key_ring,
        ));
    }

    let unlisted_artifacts = find_unlisted_artifacts(release_dir, &manifest)?;
    let unlisted_artifact_count = unlisted_artifacts.len();
    for artifact_name in unlisted_artifacts {
        results.push(ArtifactVerificationResult {
            artifact_name,
            passed: false,
            key_id: manifest.key_id.0.clone(),
            failure_reason: Some("artifact present but not listed in SHA256SUMS".to_string()),
        });
    }
    results.sort_by(|left, right| left.artifact_name.cmp(&right.artifact_name));
    Ok(ReleaseVerification {
        key_id: manifest.key_id.0,
        manifest_signature_ok,
        results,
        unlisted_artifact_count,
    })
}

/// Sanitizes detailed cryptographic error messages for external output.
/// Returns a generic "verification failed" message while preserving
/// the detailed error for internal logging.
pub(crate) fn sanitize_crypto_failure_reason(detailed_reason: &Option<String>) -> Option<String> {
    match detailed_reason.as_deref() {
        Some(reason) if reason.contains("checksum mismatch") => {
            Some("verification failed".to_string())
        }
        Some(reason) if reason.contains("size mismatch") => Some("verification failed".to_string()),
        Some(reason) if reason.contains("signature invalid") => {
            Some("verification failed".to_string())
        }
        Some(reason) if reason.contains("signature missing") => {
            Some("verification failed".to_string())
        }
        Some(reason) if reason.contains("key not found") => Some("verification failed".to_string()),
        Some(reason) if reason.contains("threshold not met") => {
            Some("verification failed".to_string())
        }
        // Pass through non-crypto errors unchanged
        other => other.map(str::to_string),
    }
}

pub(crate) const VERIFY_RELEASE_ERROR_CLI_SCHEMA_VERSION: &str =
    "franken-node/verify-release-error-cli/v1";
pub(crate) const VERIFY_SOURCE_GRAPH_ERROR_CLI_SCHEMA_VERSION: &str =
    "franken-node/verify-source-graph-error-cli/v1";

pub(crate) fn emit_verify_release_error_json(message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": VERIFY_RELEASE_ERROR_CLI_SCHEMA_VERSION,
            "command": "verify.release",
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn verify_release_fail(json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_verify_release_error_json(&message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) const VERIFY_TRANSPARENCY_LOG_ERROR_CLI_SCHEMA_VERSION: &str =
    "franken-node/verify-transparency-log-error-cli/v1";
pub(crate) const VERIFY_RECOVERY_RUNBOOK_ERROR_CLI_SCHEMA_VERSION: &str =
    "franken-node/verify-recovery-runbook-error-cli/v1";
pub(crate) const VERIFY_LOCKSTEP_ERROR_CLI_SCHEMA_VERSION: &str =
    "franken-node/verify-lockstep-error-cli/v1";
pub(crate) const DOCTOR_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/doctor-error-cli/v1";

pub(crate) fn emit_named_cli_error_json(schema: &str, command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": schema,
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn named_cli_fail(
    schema: &str,
    command: &str,
    json: bool,
    error: impl std::fmt::Display,
) -> Result<()> {
    // Alternate formatting keeps the full anyhow cause chain ("context: root
    // cause"); `to_string()` printed only the outermost context and hid the
    // actionable root cause (e.g. which config key is missing).
    let message = format!("{error:#}");
    if json {
        emit_named_cli_error_json(schema, command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn handle_verify_source_graph(args: &VerifySourceGraphArgs) -> Result<i32> {
    args.validate()?;
    #[cfg(not(unix))]
    {
        anyhow::bail!("Source graph capture requires Unix");
    }
    #[cfg(unix)]
    {
        use frankenengine_node::supply_chain::module_resolution_graph::file_resolution::{
            SymlinkPolicy,
            source_graph::{GraphOptions, capsule, capture},
        };

        let captured = if let Some(path) = &args.replay_source_capsule {
            let pin = args
                .expected_capsule_hash
                .as_deref()
                .context("source capsule replay requires an independent pin")?;
            // Read once through the existing bounded, nonblocking, no-symlink
            // artifact reader. Replay then consults only these pinned bytes;
            // neither missing probes nor changed sources use the live project.
            let bytes = supply_chain::registry_artifact::read_artifact_file(
                path,
                capsule::MAX_CAPSULE_BYTES as u64,
            )
            .context("read retained source capsule")?;
            capsule::replay(&bytes, pin).context("reconstruct pinned source graph")?
        } else {
            capture(
                &args.project_path,
                &args.entrypoint,
                GraphOptions {
                    symlink_policy: if args.allow_contained_symlinks {
                        SymlinkPolicy::Contained
                    } else {
                        SymlinkPolicy::Reject
                    },
                    additional_conditions: args.module_conditions.clone(),
                    script_entry: args.script,
                    ..GraphOptions::default()
                },
            )?
        };
        let report = captured.report();
        let capsule = if let Some(path) = &args.write_source_capsule {
            // Native builtins and sealed optional-dependency failures do not
            // become source files merely because a capsule can replay them.
            // Share the native resolver's closure check and preserve the
            // report's fully_resolved flag instead of inventing resolution.
            #[cfg(feature = "engine")]
            frankenengine_node::supply_chain::module_resolution_graph::file_resolution::source_graph::engine_resolver::CapturedEngineResolver::validate_source_closure(
                &captured,
                &report.input_hash,
            )
            .context("cannot export a source capsule without a closed native request surface")?;
            #[cfg(not(feature = "engine"))]
            anyhow::ensure!(
                report.fully_resolved,
                "native source-closure admission is unavailable; cannot export unresolved module routes"
            );
            let capsule = frankenengine_node::supply_chain::module_resolution_graph::file_resolution::source_graph::capsule::encode(&captured)?;
            supply_chain::registry_artifact::write_new_source_capsule(path, capsule.bytes())
                .with_context(|| {
                    format!("failed creating new source capsule {}", path.display())
                })?;
            Some((path, capsule))
        } else {
            None
        };
        if args.json {
            let mut output = serde_json::to_value(report)?;
            if let Some((path, capsule)) = &capsule {
                output["capsule_path"] = serde_json::json!(path);
                output["capsule_digest"] = serde_json::json!(capsule.digest());
                output["capsule_closure_verified"] = serde_json::json!(true);
            }
            println!("{}", serde_json::to_string_pretty(&output)?);
        } else {
            println!(
                "Source graph: {} (bounded static requests; no guest execution)",
                if report.fully_resolved {
                    if args.replay_source_capsule.is_some() {
                        "REPLAYED FROM PINNED CAPSULE"
                    } else {
                        "CAPTURED"
                    }
                } else if capsule.is_some() {
                    "CAPTURED WITH NATIVE TERMINAL ROUTES"
                } else {
                    "INCOMPLETE"
                }
            );
            println!("Graph pin: {}", report.input_hash);
            println!(
                "Modules: {}; edges: {}; diagnostics: {}",
                report.modules.len(),
                report.edges.len(),
                report.diagnostics.len()
            );
            println!("Content identity grants no publisher or execution authority.");
            if let Some((path, capsule)) = &capsule {
                println!("Source capsule: {} ({})", path.display(), capsule.digest());
            }
            if args.replay_source_capsule.is_some() {
                println!(
                    "Reconstructed from retained observations; the live project was not read."
                );
            }
        }
        // Successful explicit export certifies the closed request surface,
        // while a plain source-only inspection retains its existing status.
        Ok(i32::from(!report.fully_resolved && capsule.is_none()))
    }
}

pub(crate) fn handle_verify_release(args: &VerifyReleaseArgs) -> Result<()> {
    use supply_chain::artifact_signing::{
        ASV_002_VERIFICATION_OK, ASV_003_VERIFICATION_FAILED, AuditLogEntry,
    };

    if args.release_path.as_os_str().is_empty() {
        anyhow::bail!("`verify release` requires a release path");
    }
    if args.key_dir.as_os_str().is_empty() {
        anyhow::bail!("`verify release` requires --key-dir");
    }

    let release_dir = &args.release_path;
    let report = verify_release_directory(release_dir, &args.key_dir)?;
    let overall_pass = report.manifest_signature_ok && report.results.iter().all(|row| row.passed);
    let result_rows = report
        .results
        .iter()
        .map(|row| {
            if row.passed && report.manifest_signature_ok {
                tracing::info!(
                    event_code = ASV_002_VERIFICATION_OK,
                    artifact = row.artifact_name,
                    key_id = row.key_id,
                    "Release artifact verified"
                );
            } else {
                tracing::warn!(
                    event_code = ASV_003_VERIFICATION_FAILED,
                    artifact = row.artifact_name,
                    key_id = row.key_id,
                    detailed_failure = row
                        .failure_reason
                        .as_deref()
                        .unwrap_or("manifest signature invalid"),
                    "Release verification failed with detailed error"
                );
            }

            // Use sanitized error for external output
            let sanitized_reason = if row.passed {
                row.failure_reason.clone()
            } else {
                sanitize_crypto_failure_reason(&row.failure_reason)
            };

            serde_json::json!({
                "artifact_name": row.artifact_name,
                "passed": row.passed,
                "key_id": row.key_id,
                "failure_reason": sanitized_reason,
            })
        })
        .collect::<Vec<_>>();

    let payload = serde_json::json!({
        "schema_version": "franken-node/verify-release-cli/v1",
        "command": "verify.release",
        "release_path": release_dir.display().to_string(),
        "manifest_signature_ok": report.manifest_signature_ok,
        "results": result_rows,
        "overall_pass": overall_pass,
        "unlisted_artifact_count": report.unlisted_artifact_count,
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "verify release: {} manifest_signature_ok={} overall_pass={}",
            release_dir.display(),
            report.manifest_signature_ok,
            overall_pass
        );
        for row in &report.results {
            if row.passed {
                println!("  [ok] {}", row.artifact_name);
            } else {
                // Use sanitized error message for text output
                let sanitized_reason = sanitize_crypto_failure_reason(&row.failure_reason)
                    .unwrap_or_else(|| "verification failed".to_string());

                println!("  [fail] {}: {}", row.artifact_name, sanitized_reason);
            }
        }
    }

    let event_code = if overall_pass {
        ASV_002_VERIFICATION_OK
    } else {
        ASV_003_VERIFICATION_FAILED
    };
    let audit_log = AuditLogEntry::now(
        event_code,
        &release_dir.display().to_string(),
        &report.key_id,
        "verify-release",
        if overall_pass { "passed" } else { "failed" },
    );
    tracing::info!(event_code, audit = %audit_log.to_json(), "Release verification complete");

    if !overall_pass {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!("release verification failed");
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct TransparencyLogVerification {
    pub(crate) status: &'static str,
    pub(crate) total_entries: usize,
    pub(crate) hash_chain_errors: Vec<String>,
    pub(crate) signature_errors: Vec<String>,
    pub(crate) unbound_signature_entries: Vec<usize>,
    pub(crate) checkpoint_errors: Vec<String>,
    pub(crate) total_errors: usize,
    pub(crate) signatures_verified: bool,
    pub(crate) chain_links_authenticated: bool,
    pub(crate) head_hash: Option<String>,
    pub(crate) checkpoint_verified: bool,
}

/// Verify the complete retained chain from its genesis. Legacy signatures can
/// authenticate entry contents but cannot prove these predecessor links. A
/// separately retained head is needed to detect truncation to a genuine prefix.
pub(crate) fn verify_transparency_entries(
    entries: &[observability::evidence_ledger::EvidenceEntry],
    verifying_key: Option<&ed25519_dalek::VerifyingKey>,
    expected_head_hash: Option<&str>,
) -> TransparencyLogVerification {
    use observability::evidence_ledger::{
        evidence_entry_has_chained_signature, evidence_entry_hash_hex, verify_evidence_entry,
    };

    let mut hash_chain_errors = Vec::new();
    let mut signature_errors = Vec::new();
    let mut unbound_signature_entries = Vec::new();
    let mut checkpoint_errors = Vec::new();
    let mut previous_hash = String::new();
    for (index, entry) in entries.iter().enumerate() {
        if !security::constant_time::ct_eq(&entry.prev_entry_hash, &previous_hash) {
            hash_chain_errors.push(format!(
                "Entry {index} hash chain broken: expected predecessor {previous_hash:?}, got {:?}",
                entry.prev_entry_hash
            ));
        }
        if !evidence_entry_has_chained_signature(entry) {
            unbound_signature_entries.push(index);
        }
        if let Some(key) = verifying_key
            && let Err(error) = verify_evidence_entry(entry, key)
        {
            signature_errors.push(format!("Entry {index} signature invalid: {error}"));
        }
        previous_hash = evidence_entry_hash_hex(entry);
    }
    let head_hash = (!entries.is_empty()).then_some(previous_hash);
    if let Some(expected) = expected_head_hash
        && !head_hash
            .as_deref()
            .is_some_and(|actual| security::constant_time::ct_eq(actual, expected))
    {
        checkpoint_errors.push(format!(
            "Retained chain head does not match the trusted checkpoint: expected {expected}, got {}",
            head_hash.as_deref().unwrap_or("<empty>")
        ));
    }
    let signatures_verified =
        !entries.is_empty() && verifying_key.is_some() && signature_errors.is_empty();
    let chain_links_authenticated =
        signatures_verified && hash_chain_errors.is_empty() && unbound_signature_entries.is_empty();
    let checkpoint_verified =
        expected_head_hash.is_some() && chain_links_authenticated && checkpoint_errors.is_empty();
    let total_errors = hash_chain_errors.len() + signature_errors.len() + checkpoint_errors.len();
    let status = if entries.is_empty() {
        "empty"
    } else if total_errors != 0 {
        "invalid"
    } else if chain_links_authenticated {
        "valid"
    } else {
        "unproven"
    };
    TransparencyLogVerification {
        status,
        total_entries: entries.len(),
        hash_chain_errors,
        signature_errors,
        unbound_signature_entries,
        checkpoint_errors,
        total_errors,
        signatures_verified,
        chain_links_authenticated,
        head_hash,
        checkpoint_verified,
    }
}

pub(crate) fn handle_verify_transparency_log(args: &VerifyTransparencyLogArgs) -> Result<i32> {
    use observability::evidence_ledger::EvidenceEntry;
    use std::fs::File;
    use std::io::{BufRead, BufReader};

    if args.log_path.as_os_str().is_empty() {
        anyhow::bail!("`verify transparency-log` requires a log path");
    }
    if let Some(expected) = &args.expected_head_hash {
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            anyhow::bail!(
                "--expected-head-hash must be exactly 64 lowercase hexadecimal characters"
            );
        }
        if args.public_key.is_none() {
            anyhow::bail!("--expected-head-hash requires --public-key to authenticate the chain");
        }
    }

    // Validate path
    args.log_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Invalid UTF-8 in log path"))?;

    // Prevent memory exhaustion from unbounded collection growth
    const MAX_EVIDENCE_ENTRIES_PER_OPERATION: usize = 10_000;
    let mut entries: Vec<EvidenceEntry> = Vec::new();

    // The durable store `run` appends to (`.franken-node/state/
    // evidence-ledger.db`) is read row by row; anything else is JSONL.
    let durable_state_dir = args.log_path.parent().filter(|state_dir| {
        observability::evidence_ledger_durable::durable_store_path(state_dir) == args.log_path
    });
    if let Some(state_dir) = durable_state_dir {
        if !args.log_path.is_file() {
            anyhow::bail!("Failed to open transparency log: {:?}", args.log_path);
        }
        let store = observability::evidence_ledger_durable::DurableEvidenceLedger::open(state_dir)
            .with_context(|| format!("Failed to open evidence ledger {:?}", args.log_path))?;
        let expected_rows = store
            .count()
            .context("Failed counting evidence ledger entries")?;
        if usize::try_from(expected_rows).unwrap_or(usize::MAX) > MAX_EVIDENCE_ENTRIES_PER_OPERATION
        {
            anyhow::bail!(
                "transparency log exceeds {MAX_EVIDENCE_ENTRIES_PER_OPERATION} entries; \
                 refusing to verify a truncated population"
            );
        }
        let rows = store
            .entries_json()
            .with_context(|| format!("Failed to read evidence ledger {:?}", args.log_path))?;
        if u64::try_from(rows.len()).unwrap_or(u64::MAX) != expected_rows {
            anyhow::bail!(
                "transparency log changed or contains unreadable rows; \
                 refusing to verify an incomplete population, retry after checking the store"
            );
        }
        for (index, row) in rows.iter().enumerate() {
            if entries.len() == MAX_EVIDENCE_ENTRIES_PER_OPERATION {
                anyhow::bail!(
                    "transparency log exceeds {MAX_EVIDENCE_ENTRIES_PER_OPERATION} entries; \
                     refusing to verify a truncated population"
                );
            }
            let entry: EvidenceEntry = serde_json::from_str(row)
                .with_context(|| format!("Invalid JSON in ledger row {}: {}", index + 1, row))?;
            entries.push(entry);
        }
    } else {
        let file = File::open(&args.log_path)
            .with_context(|| format!("Failed to open transparency log: {:?}", args.log_path))?;
        let reader = BufReader::new(file);
        let mut line_number: usize = 0;

        for line in reader.lines() {
            line_number = line_number.saturating_add(1);
            let line = line.with_context(|| format!("Failed to read line {}", line_number))?;
            if line.trim().is_empty() {
                continue;
            }
            if entries.len() == MAX_EVIDENCE_ENTRIES_PER_OPERATION {
                anyhow::bail!(
                    "transparency log exceeds {MAX_EVIDENCE_ENTRIES_PER_OPERATION} entries; \
                     refusing to verify a truncated population"
                );
            }

            let entry: EvidenceEntry = serde_json::from_str(&line)
                .with_context(|| format!("Invalid JSON at line {}: {}", line_number, line))?;
            entries.push(entry);
        }
    }

    // Load verifying key if provided
    let verifying_key = if let Some(key_path) = &args.public_key {
        let raw = crate::bounded_read(key_path, MAX_SIGNING_KEY_BYTES)
            .with_context(|| format!("failed reading verifying key {}", key_path.display()))?;
        Some(parse_verifying_key_from_blob(&raw).ok_or_else(|| {
            anyhow::anyhow!(
                "failed parsing Ed25519 verifying key from {}",
                key_path.display()
            )
        })?)
    } else {
        None
    };

    let report = verify_transparency_entries(
        &entries,
        verifying_key.as_ref(),
        args.expected_head_hash.as_deref(),
    );

    if args.json {
        let mut result = serde_json::to_value(&report)?;
        result["schema_version"] =
            serde_json::Value::String("franken-node/verify-transparency-log-cli/v1".to_string());
        result["command"] = serde_json::Value::String("verify.transparency-log".to_string());
        if report.status == "empty" {
            result["message"] = serde_json::Value::String(
                "No entries in transparency log; verify fails closed".to_string(),
            );
        }
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        eprintln!("Transparency log verification results:");
        eprintln!("  Total entries: {}", report.total_entries);
        eprintln!("  Hash chain errors: {}", report.hash_chain_errors.len());
        eprintln!("  Signature errors: {}", report.signature_errors.len());
        eprintln!("  Signatures verified: {}", report.signatures_verified);
        eprintln!(
            "  Chain links authenticated: {}",
            report.chain_links_authenticated
        );
        eprintln!(
            "  Trusted checkpoint verified: {}",
            report.checkpoint_verified
        );
        if let Some(head) = &report.head_hash {
            eprintln!("  Retained chain head: {head}");
        }

        if !report.hash_chain_errors.is_empty() {
            eprintln!("\nHash chain errors:");
            for error in &report.hash_chain_errors {
                eprintln!("  - {}", error);
            }
        }

        if !report.signature_errors.is_empty() {
            eprintln!("\nSignature errors:");
            for error in &report.signature_errors {
                eprintln!("  - {}", error);
            }
        }

        for index in &report.unbound_signature_entries {
            eprintln!(
                "  Entry {index} has no predecessor-bound signature; its historical position is unproven"
            );
        }
        for error in &report.checkpoint_errors {
            eprintln!("  Checkpoint error: {error}");
        }
        if report.status == "valid" {
            eprintln!("\n✓ Transparency log verification PASSED");
        } else if report.status == "unproven" {
            eprintln!(
                "\n✗ Transparency log chain is unproven; every entry needs a predecessor-bound signature verified with --public-key"
            );
        } else if report.status == "empty" {
            eprintln!("\n✗ Transparency log is empty; verification fails closed");
        } else {
            eprintln!("\n✗ Transparency log verification FAILED");
        }
    }

    Ok(if report.status == "valid" { 0 } else { 1 })
}

pub(crate) fn handle_verify_recovery_runbook(args: &VerifyRecoveryRunbookArgs) -> Result<()> {
    use chrono::{DateTime, Utc};
    use frankenengine_node::ops::validation_readiness::build_validation_readiness_report;

    // Parse fixed timestamp if provided, otherwise use current time
    let timestamp = if let Some(ts_str) = &args.fixed_timestamp {
        DateTime::parse_from_rfc3339(ts_str)
            .with_context(|| format!("invalid ISO 8601 timestamp: {}", ts_str))?
            .with_timezone(&Utc)
    } else {
        Utc::now()
    };

    // Load validation readiness input or generate test scenario.
    // The accessor collapses both positional and `--readiness-input` storage
    // slots into a single resolved path so both invocation forms work.
    let input = if let Some(input_path) = args.readiness_input() {
        let input_json = bounded_read_to_string(input_path, MAX_GENERAL_FILE_BYTES)
            .with_context(|| format!("failed reading input file: {}", input_path.display()))?;
        serde_json::from_str(&input_json).with_context(|| {
            format!(
                "invalid validation readiness JSON in {}",
                input_path.display()
            )
        })?
    } else if let Some(scenario) = &args.scenario {
        generate_test_scenario(scenario, timestamp)?
    } else {
        return Err(anyhow::anyhow!(
            "Must provide either --readiness-input <file> or --scenario <name> for testing"
        ));
    };

    // Generate the recovery runbook report
    let report =
        build_validation_readiness_report(&input, "trace-recovery-runbook".to_string(), timestamp);

    // Output the runbook
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        emit_recovery_runbook_human(&report)?;
    }

    Ok(())
}

pub(crate) fn generate_test_scenario(
    scenario: &str,
    timestamp: DateTime<Utc>,
) -> Result<frankenengine_node::ops::validation_readiness::ValidationReadinessInput> {
    use frankenengine_node::ops::validation_broker::{
        DigestRef, FlightRecorderAdapterOutcomeClass, ProofEvidenceSource, ProofStatusKind,
        RchMode, TimeoutClass, ValidationErrorClass, ValidationExit, ValidationExitKind,
        ValidationFlightRecorderRef, ValidationProofStatus,
    };

    fn flight_ref(
        reason_code: &str,
        path: &str,
        outcome_class: FlightRecorderAdapterOutcomeClass,
        execution_mode: RchMode,
        worker_id: Option<&str>,
        timestamp: DateTime<Utc>,
    ) -> ValidationFlightRecorderRef {
        ValidationFlightRecorderRef {
            schema_version: "franken-node/validation-flight-recorder-ref/v1".to_string(),
            attempt_path: path.to_string(),
            attempt_digest: DigestRef::sha256(reason_code.as_bytes()),
            attempt_id: format!("{reason_code}-attempt"),
            generated_at: timestamp,
            freshness_expires_at: timestamp + chrono::Duration::hours(1),
            outcome_class,
            execution_mode,
            worker_id: worker_id.map(str::to_string),
            reason_code: reason_code.to_string(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn proof_status(
        bead_id: &str,
        proof_thread: &str,
        status: ProofStatusKind,
        proof_source: ProofEvidenceSource,
        flight_recorder_ref: Option<ValidationFlightRecorderRef>,
        exit_kind: ValidationExitKind,
        code: Option<i32>,
        timeout_class: TimeoutClass,
        error_class: ValidationErrorClass,
        retryable: bool,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> ValidationProofStatus {
        ValidationProofStatus {
            schema_version: "franken-node/validation-broker/status/v1".to_string(),
            bead_id: bead_id.to_string(),
            thread_id: proof_thread.to_string(),
            request_id: Some(format!("{bead_id}-request")),
            queue_id: None,
            status,
            proof_source,
            queue_state: None,
            deduplicated: false,
            queue_depth: 0,
            artifact_paths: None,
            command_digest: Some(DigestRef::sha256(
                format!("{bead_id}/{proof_thread}").as_bytes(),
            )),
            exit: Some(ValidationExit {
                kind: exit_kind,
                code,
                signal: None,
                timeout_class,
                error_class,
                retryable,
            }),
            reason: Some(reason.to_string()),
            proof_coalescer: None,
            proof_cache: None,
            readiness_ref: None,
            flight_recorder_ref,
            observed_at: timestamp,
        }
    }

    let proof_statuses = match scenario {
        "green_remote_proof" => {
            vec![proof_status(
                "bead-green-remote",
                "cargo_test",
                ProofStatusKind::Passed,
                ProofEvidenceSource::FreshExecution,
                None,
                ValidationExitKind::Success,
                Some(0),
                TimeoutClass::None,
                ValidationErrorClass::None,
                false,
                "success",
                timestamp,
            )]
        }
        "rch_e104_retry" => {
            let recorder = flight_ref(
                "RCH_E104_WORKER_TIMEOUT",
                "/tmp/flight_rec_rch_e104.json",
                FlightRecorderAdapterOutcomeClass::WorkerTimeout,
                RchMode::Remote,
                Some("worker-002"),
                timestamp,
            );
            vec![proof_status(
                "bead-rch-e104",
                "cargo_build",
                ProofStatusKind::Failed,
                ProofEvidenceSource::FreshExecution,
                Some(recorder),
                ValidationExitKind::Timeout,
                Some(124),
                TimeoutClass::WorkerUnreachable,
                ValidationErrorClass::WorkerInfra,
                true,
                "worker timeout",
                timestamp,
            )]
        }
        "worker_drain_recommendation" => {
            let recorder = flight_ref(
                "MEMORY_PRESSURE",
                "/tmp/flight_rec_worker_drain.json",
                FlightRecorderAdapterOutcomeClass::WorkerFilesystemError,
                RchMode::Remote,
                Some("worker-003"),
                timestamp,
            );
            vec![proof_status(
                "bead-worker-drain",
                "cargo_test",
                ProofStatusKind::Failed,
                ProofEvidenceSource::FreshExecution,
                Some(recorder),
                ValidationExitKind::Failed,
                Some(137),
                TimeoutClass::None,
                ValidationErrorClass::WorkerInfra,
                true,
                "out of memory",
                timestamp,
            )]
        }
        "missing_toolchain" => {
            let recorder = flight_ref(
                "MISSING_RUST_TOOLCHAIN",
                "/tmp/flight_rec_missing_toolchain.json",
                FlightRecorderAdapterOutcomeClass::WorkerMissingToolchain,
                RchMode::LocalFallback,
                None,
                timestamp,
            );
            vec![proof_status(
                "bead-missing-toolchain",
                "cargo_check",
                ProofStatusKind::Failed,
                ProofEvidenceSource::FreshExecution,
                Some(recorder),
                ValidationExitKind::Failed,
                Some(101),
                TimeoutClass::None,
                ValidationErrorClass::WorkerInfra,
                true,
                "rustc not found",
                timestamp,
            )]
        }
        "disk_pressure" => {
            let recorder = flight_ref(
                "DISK_FULL",
                "/tmp/flight_rec_disk_pressure.json",
                FlightRecorderAdapterOutcomeClass::WorkerFilesystemError,
                RchMode::Remote,
                Some("worker-004"),
                timestamp,
            );
            vec![proof_status(
                "bead-disk-pressure",
                "cargo_build",
                ProofStatusKind::Failed,
                ProofEvidenceSource::FreshExecution,
                Some(recorder),
                ValidationExitKind::Failed,
                Some(28),
                TimeoutClass::None,
                ValidationErrorClass::DiskPressure,
                true,
                "no space left on device",
                timestamp,
            )]
        }
        "source_only_blocker" => {
            let recorder = flight_ref(
                "SOURCE_ONLY_ANALYSIS_BLOCKER",
                "/tmp/flight_rec_source_only_blocker.json",
                FlightRecorderAdapterOutcomeClass::ContentionDeferred,
                RchMode::LocalFallback,
                None,
                timestamp,
            );
            vec![proof_status(
                "bead-source-only-blocker",
                "cargo_audit",
                ProofStatusKind::Failed,
                ProofEvidenceSource::SourceOnlyFallback,
                Some(recorder),
                ValidationExitKind::SourceOnly,
                None,
                TimeoutClass::None,
                ValidationErrorClass::SourceOnly,
                false,
                "source-only analysis required",
                timestamp,
            )]
        }
        "product_compile_failure" => {
            let recorder = flight_ref(
                "PRODUCT_COMPILE_ERROR",
                "/tmp/flight_rec_product_compile_failure.json",
                FlightRecorderAdapterOutcomeClass::CompileFailed,
                RchMode::Remote,
                Some("worker-005"),
                timestamp,
            );
            vec![proof_status(
                "bead-product-compile-failure",
                "cargo_build",
                ProofStatusKind::Failed,
                ProofEvidenceSource::FreshExecution,
                Some(recorder),
                ValidationExitKind::Failed,
                Some(101),
                TimeoutClass::None,
                ValidationErrorClass::CompileError,
                false,
                "compilation failed",
                timestamp,
            )]
        }
        _ => return Err(anyhow::anyhow!("Unknown scenario: {}", scenario)),
    };

    Ok(
        frankenengine_node::ops::validation_readiness::ValidationReadinessInput {
            schema_version: "franken-node/validation-readiness/input/v1".to_string(),
            tracked_beads: vec![],
            proof_statuses,
            receipts: vec![],
            rch_workers: vec![],
            proof_lane_readiness: vec![],
            swarm_scheduler_decisions: vec![],
            swarm_admission_decisions: vec![],
            resource_governor: None,
            max_receipt_age_secs: 3600,
        },
    )
}

pub(crate) fn emit_recovery_runbook_human(
    report: &frankenengine_node::ops::validation_readiness::ValidationReadinessReport,
) -> Result<()> {
    println!("# RCH Validation Recovery Runbook");
    println!();

    match report.overall_status {
        frankenengine_node::ops::validation_readiness::ValidationReadinessStatus::Pass => {
            println!("✅ **Status**: PASS - All validation evidence is ready");
        }
        frankenengine_node::ops::validation_readiness::ValidationReadinessStatus::Warn => {
            println!("⚠️  **Status**: WARN - Some validation evidence has issues");
        }
        frankenengine_node::ops::validation_readiness::ValidationReadinessStatus::Fail => {
            println!("❌ **Status**: FAIL - Validation evidence is not ready");
        }
    }

    println!();
    println!("## Summary");
    println!(
        "- **Flight Recorder Refs**: {}",
        report.summary.flight_recorder_refs
    );
    println!(
        "- **Failed Attempts**: {}",
        report.summary.failed_attempt_details.len()
    );
    println!(
        "- **Pending Recoveries**: {}",
        report.summary.pending_recoveries.len()
    );

    if !report.summary.failed_attempt_details.is_empty() {
        println!();
        println!("## Failed Attempts");
        for attempt in &report.summary.failed_attempt_details {
            println!();
            println!("### {} / {}", attempt.bead_id, attempt.thread_id);
            println!("- **Outcome Class**: {}", attempt.outcome_class);
            println!("- **Execution Mode**: {}", attempt.execution_mode);
            if let Some(worker_id) = &attempt.worker_id {
                println!("- **Worker ID**: {}", worker_id);
            }
            println!("- **Reason Code**: {}", attempt.reason_code);
            if let Some(path) = &attempt.flight_recorder_path {
                println!("- **Flight Recorder**: {}", path);
            }
            println!(
                "- **Retryable**: {}",
                if attempt.retryable { "Yes" } else { "No" }
            );
            println!(
                "- **Product Failure**: {}",
                if attempt.product_failure { "Yes" } else { "No" }
            );
        }
    }

    if !report.summary.pending_recoveries.is_empty() {
        println!();
        println!("## Pending Recoveries");
        for recovery in &report.summary.pending_recoveries {
            println!();
            println!("### {} / {}", recovery.bead_id, recovery.thread_id);
            println!("- **Action**: {}", recovery.action);
        }
    }

    Ok(())
}

pub(crate) fn build_verify_output(
    command: &str,
    compat_version: Option<u16>,
    verdict: &str,
    status: &str,
    exit_code: i32,
    reason: impl Into<String>,
) -> VerifyContractOutput {
    build_verify_output_with_details(
        command,
        compat_version,
        verdict,
        status,
        exit_code,
        reason,
        None,
    )
}

pub(crate) fn build_verify_output_with_details(
    command: &str,
    compat_version: Option<u16>,
    verdict: &str,
    status: &str,
    exit_code: i32,
    reason: impl Into<String>,
    details: Option<serde_json::Value>,
) -> VerifyContractOutput {
    VerifyContractOutput {
        command: command.to_string(),
        contract_version: frankenengine_node::schema_versions::VERIFY_CLI_CONTRACT.to_string(),
        schema_version: "verifier-cli-contract-v1".to_string(),
        compat_version,
        verdict: verdict.to_string(),
        status: status.to_string(),
        exit_code,
        reason: reason.into(),
        details,
    }
}

pub(crate) fn emit_verify_output(command: &str, payload: &VerifyContractOutput, json: bool) -> i32 {
    let mut payload = payload.clone();
    attach_verify_honesty_details(command, &mut payload);
    if json {
        if let Ok(blob) = serde_json::to_string_pretty(&payload) {
            println!("{blob}");
        } else {
            println!(
                "{{\"command\":\"{command}\",\"status\":\"error\",\"exit_code\":2,\"reason\":\"serialization-failed\"}}"
            );
            return 2;
        }
    } else {
        eprintln!("franken-node {command}: {}", payload.reason);
        eprintln!(
            "  contract_version={} compat_version={:?} status={} exit_code={}",
            payload.contract_version, payload.compat_version, payload.status, payload.exit_code
        );
        if command == "verify module" {
            eprintln!(
                "  target_kind={VERIFY_MODULE_TARGET_KIND} guest_js=false (crate-src contract, not guest JS)"
            );
        }
        if command == "verify migration" {
            eprintln!(
                "  live_rewrite=false source=local_evidence_record (does not re-run migrate rewrite)"
            );
        }
    }

    payload.exit_code
}

pub(crate) fn attach_verify_honesty_details(command: &str, payload: &mut VerifyContractOutput) {
    match command {
        "verify module" => {
            payload.details = Some(merge_verify_module_details(
                payload
                    .details
                    .take()
                    .unwrap_or_else(|| serde_json::json!({})),
            ));
        }
        "verify migration" => {
            payload.details = Some(merge_verify_migration_details(
                payload
                    .details
                    .take()
                    .unwrap_or_else(verify_migration_scope_details),
            ));
        }
        _ => {}
    }
}

pub(crate) fn verify_compat_error(command: &str, compat_version: u16) -> VerifyContractOutput {
    let current_major = verify_cli_contract_major();
    build_verify_output(
        command,
        Some(compat_version),
        "ERROR",
        "error",
        2,
        format!(
            "unsupported --compat-version={compat_version}; supported versions: {} or {}",
            current_major,
            current_major.saturating_sub(1)
        ),
    )
}

pub(crate) fn verify_cli_contract_major() -> u16 {
    frankenengine_node::schema_versions::VERIFY_CLI_CONTRACT
        .split('.')
        .next()
        .and_then(|major| major.parse::<u16>().ok())
        .expect("VERIFY_CLI_CONTRACT must start with a u16 major version")
}

pub(crate) fn validate_verify_compat(
    command: &str,
    compat_version: Option<u16>,
) -> Option<VerifyContractOutput> {
    compat_version.and_then(|version| {
        let current_major = verify_cli_contract_major();
        let previous_major = current_major.saturating_sub(1);
        if version > current_major || version < previous_major {
            Some(verify_compat_error(command, version))
        } else {
            None
        }
    })
}

pub(crate) fn dispatch_verify_command(sub: VerifyCommand) -> Result<()> {
    match sub {
        VerifyCommand::SourceGraph(args) => match handle_verify_source_graph(&args) {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                return named_cli_fail(
                    VERIFY_SOURCE_GRAPH_ERROR_CLI_SCHEMA_VERSION,
                    "verify.source-graph",
                    args.json,
                    err,
                );
            }
        },
        VerifyCommand::Module(args) => {
            let code = emit_verify_module(&args);
            std::process::exit(code);
        }
        VerifyCommand::Migration(args) => {
            let code = emit_verify_migration(&args);
            std::process::exit(code);
        }
        VerifyCommand::Compatibility(args) => {
            let code = emit_verify_compatibility(&args);
            std::process::exit(code);
        }
        VerifyCommand::Corpus(args) => {
            let code = emit_verify_corpus(&args);
            std::process::exit(code);
        }
        VerifyCommand::Lockstep(args) => {
            if args.project_path.as_os_str().is_empty() {
                return named_cli_fail(
                    VERIFY_LOCKSTEP_ERROR_CLI_SCHEMA_VERSION,
                    "verify.lockstep",
                    args.json,
                    "`verify lockstep` requires a project path",
                );
            }
            let runtimes: Vec<String> = args
                .runtimes
                .split(',')
                .map(|s| s.trim().to_string())
                .collect();
            let harness = runtime::lockstep_harness::LockstepHarness::new(runtimes)
                .with_module_conditions(args.module_conditions)
                .with_output_grants(args.output_grants)
                .with_filesystem_comparison(args.compare_filesystem);
            // The oracle report is always JSON on stdout. `--json` means
            // "do not mix a human progress banner into stderr" so agent
            // wrappers get a machine-only stream.
            if !args.json {
                eprintln!(
                    "Running lockstep verification on {}",
                    args.project_path.display()
                );
            }
            if let Err(e) = harness.verify_lockstep(&args.project_path, args.emit_fixtures) {
                if args.json {
                    let message = e.to_string();
                    // Divergence already printed the oracle JSON report.
                    // Do not append a second envelope after that document.
                    if message.contains("lockstep verification diverged; verdict=") {
                        fail_closed_after_json();
                    }
                    return named_cli_fail(
                        VERIFY_LOCKSTEP_ERROR_CLI_SCHEMA_VERSION,
                        "verify.lockstep",
                        true,
                        e,
                    );
                }
                eprintln!("Lockstep harness failed: {e}");
                std::process::exit(1);
            }
        }
        VerifyCommand::Release(args) => {
            if let Err(err) = handle_verify_release(&args) {
                return verify_release_fail(args.json, err);
            }
        }
        VerifyCommand::TransparencyLog(args) => match handle_verify_transparency_log(&args) {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                return named_cli_fail(
                    VERIFY_TRANSPARENCY_LOG_ERROR_CLI_SCHEMA_VERSION,
                    "verify.transparency-log",
                    args.json,
                    err,
                );
            }
        },
        VerifyCommand::RecoveryRunbook(args) => {
            if let Err(err) = handle_verify_recovery_runbook(&args) {
                return named_cli_fail(
                    VERIFY_RECOVERY_RUNBOOK_ERROR_CLI_SCHEMA_VERSION,
                    "verify.recovery-runbook",
                    args.json,
                    err,
                );
            }
        }
        VerifyCommand::ZkAttestation(args) => {
            if let Err(err) = handle_verify_zk_attestation(&args) {
                return named_cli_fail(
                    "franken-node/verify-error-cli/v1",
                    "verify.zk-attestation",
                    args.json,
                    err,
                );
            }
        }
        VerifyCommand::VefProof(args) => {
            if let Err(err) = handle_verify_vef_proof(&args) {
                return named_cli_fail(
                    "franken-node/verify-error-cli/v1",
                    "verify.vef-proof",
                    args.json,
                    err,
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod verify_contract_tests {
    use super::*;

    #[test]
    fn release_artifacts_require_exact_lengths_and_trust_before_large_reads() {
        let small = 5_u64 << 20;
        let large = 512_u64 << 20;
        for trusted in [false, true] {
            for size in [0, small - 1, small] {
                assert_eq!(release_artifact_size_error(size, size, trusted), None);
            }
            for size in [small + 1, large - 1, large] {
                assert_eq!(
                    release_artifact_size_error(size, size, trusted).as_deref(),
                    (!trusted).then_some("manifest signature invalid")
                );
            }
            for size in [large + 1, u64::MAX] {
                assert_eq!(
                    release_artifact_size_error(size, size, trusted).as_deref(),
                    Some("release artifact exceeds the 512 MiB limit")
                );
            }
            for (actual, declared) in [
                (0, 1),
                (small + 1, small),
                (large, large + 1),
                (u64::MAX, 0),
            ] {
                assert!(
                    release_artifact_size_error(actual, declared, trusted)
                        .is_some_and(|reason| reason.starts_with("size mismatch"))
                );
            }
        }
    }

    #[test]
    fn build_verify_output_uses_schema_registry_contract_version() {
        let payload = build_verify_output("verify module", Some(3), "PASS", "pass", 0, "ok");

        assert_eq!(
            payload.contract_version,
            frankenengine_node::schema_versions::VERIFY_CLI_CONTRACT
        );
    }

    #[test]
    fn attach_verify_honesty_details_fills_empty_verify_module_payload() {
        let mut payload =
            build_verify_output("verify module", None, "ERROR", "error", 2, "missing");
        attach_verify_honesty_details("verify module", &mut payload);
        let details = payload.details.expect("module honesty details");
        assert_eq!(details["guest_js"], false);
        assert_eq!(details["target_kind"], VERIFY_MODULE_TARGET_KIND);
    }

    #[test]
    fn attach_verify_honesty_details_fills_empty_verify_migration_payload() {
        let mut payload =
            build_verify_output("verify migration", None, "ERROR", "error", 2, "missing");
        attach_verify_honesty_details("verify migration", &mut payload);
        assert_eq!(
            payload.details.expect("migration honesty details"),
            verify_migration_scope_details()
        );
    }

    #[test]
    fn verify_cli_contract_major_tracks_schema_registry() {
        assert_eq!(verify_cli_contract_major(), 3);
        assert_eq!(
            verify_cli_contract_major(),
            frankenengine_node::schema_versions::VERIFY_CLI_CONTRACT
                .split('.')
                .next()
                .expect("major segment")
                .parse::<u16>()
                .expect("major parse")
        );
    }
}
