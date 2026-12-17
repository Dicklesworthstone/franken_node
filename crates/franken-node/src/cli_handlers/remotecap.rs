//! CLI handlers for `franken-node remotecap` (`issue`, `verify`, `use`, `invoke`, `revoke`).

use anyhow::{Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
#[cfg(all(feature = "engine", feature = "http-client"))]
use frankenengine_node::{
    config::{self, CliOverrides},
    observability,
};
use frankenengine_node::{
    security::{
        remote_cap::{
            CapabilityGate, CapabilityProvider, RemoteCap, RemoteCapError, RemoteOperation,
            RemoteScope, derive_ed25519_signing_key,
        },
        revocation_freshness::{SafetyTier, registry_revocation_freshness_denial},
    },
    supply_chain,
};
use serde::{Deserialize, Serialize};
#[cfg(all(feature = "engine", feature = "http-client"))]
use sha2::Digest;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
#[cfg(all(feature = "engine", feature = "http-client"))]
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cli::{
    RemoteCapCommand, RemoteCapInvokeArgs, RemoteCapIssueArgs, RemoteCapRevokeArgs,
    RemoteCapUseArgs, RemoteCapVerifyArgs,
};
#[cfg(unix)]
use crate::sync_directory;
use crate::{
    REMOTECAP_SIGNING_KEY_RELATIVE_PATH, fail_closed_after_json, normalized_directory,
    now_unix_secs, trust_registry_config_for_project, write_private_file,
};
#[cfg(all(feature = "engine", feature = "http-client"))]
use crate::{
    append_decision_evidence_with_signing, bounded_read, load_receipt_signing_material,
    project_ledger_dir,
};

pub(crate) fn resolve_remotecap_signing_key() -> Result<SigningKey> {
    resolve_remotecap_signing_key_for(Path::new("."))
}

/// `FRANKEN_NODE_REMOTECAP_KEY`, else the key `init` provisioned under
/// `project_root` (bd-reality-20260923-26n9r.11).
pub(crate) fn resolve_remotecap_signing_key_for(project_root: &Path) -> Result<SigningKey> {
    match std::env::var("FRANKEN_NODE_REMOTECAP_KEY") {
        Ok(key) => {
            let key = Zeroizing::new(key);
            resolve_remotecap_signing_key_with_env(project_root, Some(key.as_str()))
        }
        Err(std::env::VarError::NotPresent) => {
            resolve_remotecap_signing_key_with_env(project_root, None)
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("FRANKEN_NODE_REMOTECAP_KEY must be UTF-8")
        }
    }
}

pub(crate) fn resolve_remotecap_signing_key_with_env(
    project_root: &Path,
    env_val: Option<&str>,
) -> Result<SigningKey> {
    if let Some(key) = env_val {
        anyhow::ensure!(
            !key.trim().is_empty(),
            "FRANKEN_NODE_REMOTECAP_KEY environment variable is empty - production deployments require an explicit signing key"
        );
        return Ok(derive_ed25519_signing_key(key)?);
    }
    let key_path = project_root.join(REMOTECAP_SIGNING_KEY_RELATIVE_PATH);
    match crate::bounded_read(&key_path, 4096) {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            let key = std::str::from_utf8(&raw).with_context(|| {
                format!("RemoteCap signing key {} is not UTF-8", key_path.display())
            })?;
            let key = key.trim();
            if key.is_empty() {
                anyhow::bail!("RemoteCap signing key {} is empty", key_path.display());
            }
            Ok(derive_ed25519_signing_key(key)?)
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!(
                "FRANKEN_NODE_REMOTECAP_KEY is not set and no RemoteCap signing key exists at {}; run `franken-node init` to provision one",
                key_path.display()
            )
        }
        Err(source) => Err(source).with_context(|| {
            format!(
                "failed reading RemoteCap signing key {}",
                key_path.display()
            )
        }),
    }
}

pub(crate) fn rfc3339_timestamp_from_secs(timestamp_secs: u64) -> String {
    let secs = match i64::try_from(timestamp_secs) {
        Ok(secs) => secs,
        Err(_) => return "1970-01-01T00:00:00Z".to_string(),
    };
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

pub(crate) fn parse_ttl_secs(ttl: &str) -> Result<u64> {
    let raw = ttl.trim();
    if raw.is_empty() {
        anyhow::bail!("ttl cannot be empty");
    }

    let (numeric, multiplier) = match raw.chars().last() {
        Some('s') | Some('S') => (&raw[..raw.len() - 1], 1_u64),
        Some('m') | Some('M') => (&raw[..raw.len() - 1], 60_u64),
        Some('h') | Some('H') => (&raw[..raw.len() - 1], 3_600_u64),
        Some('d') | Some('D') => (&raw[..raw.len() - 1], 86_400_u64),
        _ => (raw, 1_u64),
    };

    let base = numeric
        .trim()
        .parse::<u64>()
        .with_context(|| format!("invalid ttl value: `{raw}`"))?;
    base.checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("ttl overflow for `{raw}`"))
}

pub(crate) fn parse_remote_operation(token: &str) -> Result<RemoteOperation> {
    let normalized = token.trim().to_ascii_lowercase().replace('-', "_");
    let op = match normalized.as_str() {
        "network_egress" => RemoteOperation::NetworkEgress,
        "federation_sync" => RemoteOperation::FederationSync,
        "revocation_fetch" => RemoteOperation::RevocationFetch,
        "remote_attestation_verify" => RemoteOperation::RemoteAttestationVerify,
        "telemetry_export" => RemoteOperation::TelemetryExport,
        "remote_computation" => RemoteOperation::RemoteComputation,
        "artifact_upload" => RemoteOperation::ArtifactUpload,
        _ => {
            anyhow::bail!(
                "unknown operation `{token}`; expected one of: network_egress,federation_sync,revocation_fetch,remote_attestation_verify,telemetry_export,remote_computation,artifact_upload"
            )
        }
    };
    Ok(op)
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoteCapCliState {
    pub(crate) revoked_token_ids: BTreeSet<String>,
}

pub(crate) const REMOTECAP_STATE_SCHEMA: &str = "franken-node/remotecap-revocations/v1";
pub(crate) const MAX_REMOTECAP_REVOKED_TOKENS: usize = 65_536;

impl RemoteCapCliState {
    pub(crate) fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.revoked_token_ids.len() <= MAX_REMOTECAP_REVOKED_TOKENS,
            "RemoteCap revocation state capacity exceeded; existing revocations must be retained"
        );
        for token_id in &self.revoked_token_ids {
            validate_remotecap_revoked_token_id(token_id)?;
        }
        Ok(())
    }
}

pub(crate) fn validate_remotecap_revoked_token_id(token_id: &str) -> Result<()> {
    anyhow::ensure!(
        token_id.len() == 64
            && token_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "RemoteCap revocation state contains a noncanonical token ID"
    );
    Ok(())
}

pub(crate) fn remotecap_cli_state_path() -> PathBuf {
    PathBuf::from(".franken-node")
        .join("remotecap")
        .join("state.json")
}

pub(crate) fn remotecap_cli_replay_store_path() -> PathBuf {
    PathBuf::from(".franken-node")
        .join("remotecap")
        .join("replay")
}

pub(crate) fn remotecap_cli_capability_gate(
    verifying_key: VerifyingKey,
    cap: &RemoteCap,
) -> Result<CapabilityGate> {
    remotecap_cli_capability_gate_at(verifying_key, cap, &remotecap_cli_replay_store_path())
}

pub(crate) fn remotecap_cli_capability_gate_at(
    verifying_key: VerifyingKey,
    cap: &RemoteCap,
    replay_store_path: &Path,
) -> Result<CapabilityGate> {
    if cap.is_single_use() {
        Ok(CapabilityGate::with_ed25519_and_replay_store(
            verifying_key,
            replay_store_path,
        )?)
    } else {
        Ok(CapabilityGate::with_ed25519_verifying_key(verifying_key))
    }
}

pub(crate) fn load_remotecap_cli_state() -> Result<RemoteCapCliState> {
    load_remotecap_cli_state_from(&remotecap_cli_state_path())
}

pub(crate) fn load_remotecap_cli_state_from(path: &Path) -> Result<RemoteCapCliState> {
    if !remotecap_cli_authority_started(path)? {
        let legacy = load_legacy_remotecap_cli_state(path)?;
        // A first revocation may publish its authority while the legacy file
        // is being read. Never return that stale JSON after observing takeover.
        if !remotecap_cli_authority_started(path)? {
            return Ok(legacy);
        }
    }
    let _lock = lock_remotecap_cli_state(path)?;
    require_remotecap_cli_authority(path)?;
    let connection = open_remotecap_cli_database(path)?;
    read_remotecap_cli_database(&connection)
}

pub(crate) fn load_legacy_remotecap_cli_state(path: &Path) -> Result<RemoteCapCliState> {
    const MAX_CLI_STATE_BYTES: u64 = 4 << 20; // 4 MiB

    match crate::bounded_read(path, MAX_CLI_STATE_BYTES) {
        Ok(raw) => {
            anyhow::ensure!(
                raw.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
                "RemoteCap CLI state must be a JSON object"
            );
            let state: RemoteCapCliState = serde_json::from_slice(&raw)
                .with_context(|| format!("failed parsing remotecap state {}", path.display()))?;
            state.validate()?;
            Ok(state)
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(RemoteCapCliState::default())
        }
        Err(source)
            if source.kind() == std::io::ErrorKind::InvalidData
                && source.to_string().contains("File too large") =>
        {
            anyhow::bail!(
                "RemoteCap CLI state file too large ({}): {source}",
                path.display()
            )
        }
        Err(source) => Err(source)
            .with_context(|| format!("failed reading remotecap state {}", path.display())),
    }
}

pub(crate) fn remotecap_cli_regular_file_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            anyhow::ensure!(
                metadata.file_type().is_file(),
                "RemoteCap authority must be a regular file: {}",
                path.display()
            );
            Ok(true)
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(source)
            .with_context(|| format!("failed inspecting RemoteCap authority {}", path.display())),
    }
}

pub(crate) fn remotecap_cli_authority_started(path: &Path) -> Result<bool> {
    let database_exists = remotecap_cli_regular_file_exists(&path.with_extension("db"))?;
    let marker_exists = remotecap_cli_regular_file_exists(&path.with_extension("db.authority"))?;
    Ok(database_exists || marker_exists)
}

pub(crate) fn require_remotecap_cli_authority(path: &Path) -> Result<()> {
    anyhow::ensure!(
        remotecap_cli_regular_file_exists(&path.with_extension("db"))?
            && remotecap_cli_regular_file_exists(&path.with_extension("db.authority"))?,
        "RemoteCap revocation authority is incomplete; restore the committed database before authorizing remote operations"
    );
    let marker = crate::bounded_read(&path.with_extension("db.authority"), 128)
        .context("failed reading RemoteCap revocation authority marker")?;
    anyhow::ensure!(
        marker == REMOTECAP_STATE_SCHEMA.as_bytes(),
        "RemoteCap revocation authority marker is invalid"
    );
    Ok(())
}

pub(crate) fn lock_remotecap_cli_state(path: &Path) -> Result<std::fs::File> {
    let parent = normalized_directory(path.parent().unwrap_or_else(|| Path::new(".")));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed creating {}", parent.display()))?;
    let lock_path = path.with_extension("db.lock");
    remotecap_cli_regular_file_exists(&lock_path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options
        .open(&lock_path)
        .context("failed opening RemoteCap revocation authority lock")?;
    let started = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                anyhow::ensure!(
                    started.elapsed() < std::time::Duration::from_secs(5),
                    "timed out acquiring RemoteCap revocation authority lock"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::Error(source)) => {
                return Err(source).context("failed locking RemoteCap revocation authority");
            }
        }
    }
}

pub(crate) fn open_remotecap_cli_database(path: &Path) -> Result<fsqlite::Connection> {
    let database_path = path.with_extension("db");
    let database_path = database_path
        .to_str()
        .context("RemoteCap revocation database path is not UTF-8")?;
    let connection = fsqlite::Connection::open(database_path)
        .context("failed opening RemoteCap revocation database")?;
    for pragma in [
        "PRAGMA busy_timeout=5000;",
        "PRAGMA journal_mode=WAL;",
        "PRAGMA synchronous=FULL;",
    ] {
        connection
            .query(pragma)
            .context("failed configuring durable RemoteCap revocation database")?;
    }
    Ok(connection)
}

pub(crate) fn read_remotecap_cli_database(
    connection: &fsqlite::Connection,
) -> Result<RemoteCapCliState> {
    use fsqlite::SqliteValue;

    let metadata = connection
        .query(
            "SELECT singleton, schema_version, legacy_import_complete FROM remotecap_meta LIMIT 2;",
        )
        .context("failed reading RemoteCap revocation database metadata")?;
    anyhow::ensure!(
        metadata.len() == 1
            && matches!(metadata[0].values(), [SqliteValue::Integer(1), SqliteValue::Text(schema), SqliteValue::Integer(1)] if schema.as_bytes() == REMOTECAP_STATE_SCHEMA.as_bytes()),
        "RemoteCap revocation database schema or committed legacy import is invalid"
    );
    let rows = connection
        .query(&format!(
            "SELECT token_id FROM remotecap_revocations LIMIT {};",
            MAX_REMOTECAP_REVOKED_TOKENS + 1
        ))
        .context("failed reading RemoteCap revocations")?;
    anyhow::ensure!(
        rows.len() <= MAX_REMOTECAP_REVOKED_TOKENS,
        "RemoteCap revocation state capacity exceeded; existing revocations must be retained"
    );
    let mut state = RemoteCapCliState::default();
    for row in rows {
        let Some(SqliteValue::Text(token_id)) = row.values().first() else {
            anyhow::bail!("RemoteCap revocation database contains an invalid token ID");
        };
        validate_remotecap_revoked_token_id(token_id)?;
        anyhow::ensure!(
            state.revoked_token_ids.insert(token_id.to_string()),
            "RemoteCap revocation database contains duplicate token IDs"
        );
    }
    Ok(state)
}

/// Append one revocation while holding the cross-process lock from initial
/// authority inspection through the explicit WAL/FULL transaction commit.
/// Revocations are never evicted and stale whole-state snapshots are never
/// written back. The legacy JSON is retained only as a one-time import source.
pub(crate) fn revoke_remotecap_cli_token_at(path: &Path, token_id: &str) -> Result<()> {
    use fsqlite::SqliteValue;
    use fsqlite::compat::TransactionExt as _;

    validate_remotecap_revoked_token_id(token_id)?;
    let _lock = lock_remotecap_cli_state(path)?;
    let legacy = if remotecap_cli_authority_started(path)? {
        require_remotecap_cli_authority(path)?;
        None
    } else {
        let mut state = load_legacy_remotecap_cli_state(path)?;
        state.revoked_token_ids.insert(token_id.to_owned());
        state.validate()?;
        // The state directory itself may have been created by the lock
        // helper. Persist every containing directory entry before the first
        // authority marker, so a successful revoke cannot lose the entire
        // new state directory across a filesystem crash.
        #[cfg(unix)]
        for ancestor in path.ancestors().skip(1) {
            sync_directory(normalized_directory(ancestor))?;
        }
        // Publish and sync this before creating the database. A crash during
        // first import must leave unavailable authority, never an empty or
        // stale legacy fallback. The marker is never rewritten or removed.
        write_private_file(
            &path.with_extension("db.authority"),
            REMOTECAP_STATE_SCHEMA.as_bytes(),
            false,
        )?;
        Some(state)
    };
    let connection = open_remotecap_cli_database(path)?;
    if legacy.is_none() {
        let mut state = read_remotecap_cli_database(&connection)?;
        state.revoked_token_ids.insert(token_id.to_owned());
        state.validate()?;
    }
    let mut tx = connection
        .transaction()
        .context("failed starting RemoteCap revocation transaction")?;
    if let Some(state) = legacy {
        tx.execute_batch(
            "CREATE TABLE remotecap_meta (
                singleton INTEGER PRIMARY KEY,
                schema_version TEXT NOT NULL,
                legacy_import_complete INTEGER NOT NULL
            );
            CREATE TABLE remotecap_revocations (
                token_id TEXT PRIMARY KEY NOT NULL
            );",
        )
        .context("failed creating RemoteCap revocation schema")?;
        tx.execute_with_params(
            "INSERT INTO remotecap_meta(singleton, schema_version, legacy_import_complete) VALUES (1, ?1, 1);",
            &[SqliteValue::Text(REMOTECAP_STATE_SCHEMA.into())],
        )
        .context("failed recording RemoteCap legacy import")?;
        for imported_id in state.revoked_token_ids {
            tx.execute_with_params(
                "INSERT INTO remotecap_revocations(token_id) VALUES (?1);",
                &[SqliteValue::Text(imported_id.into())],
            )
            .context("failed importing RemoteCap revocations")?;
        }
    } else {
        tx.execute_with_params(
            "INSERT INTO remotecap_revocations(token_id) VALUES (?1) ON CONFLICT(token_id) DO NOTHING;",
            &[SqliteValue::Text(token_id.into())],
        )
        .context("failed appending RemoteCap revocation")?;
    }
    tx.commit()
        .context("failed committing RemoteCap revocation")?;
    #[cfg(unix)]
    sync_directory(normalized_directory(
        path.parent().unwrap_or_else(|| Path::new(".")),
    ))?;
    Ok(())
}

#[cfg(test)]
mod remotecap_revocation_store_tests {
    use super::*;
    use fsqlite::compat::TransactionExt as _;

    fn token_id(number: u64) -> String {
        format!("{number:064x}")
    }

    #[test]
    fn imports_legacy_once_and_retains_every_committed_revocation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let legacy = RemoteCapCliState {
            revoked_token_ids: BTreeSet::from([token_id(1), token_id(2)]),
        };
        let original = serde_json::to_vec(&legacy).unwrap();
        std::fs::write(&path, &original).unwrap();
        assert_eq!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids,
            legacy.revoked_token_ids
        );

        revoke_remotecap_cli_token_at(&path, &token_id(3)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
        // An old importer or damaged leftover JSON can never roll authority
        // back after the database transaction has committed.
        std::fs::write(&path, b"not valid legacy JSON anymore").unwrap();
        revoke_remotecap_cli_token_at(&path, &token_id(4)).unwrap();
        revoke_remotecap_cli_token_at(&path, &token_id(4)).unwrap();
        assert_eq!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids,
            BTreeSet::from([token_id(1), token_id(2), token_id(3), token_id(4)])
        );
    }

    #[test]
    fn missing_or_corrupt_initialized_database_never_falls_back_to_json() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        std::fs::write(&path, br#"{"revoked_token_ids":[]}"#).unwrap();
        revoke_remotecap_cli_token_at(&path, &token_id(1)).unwrap();
        std::fs::rename(path.with_extension("db"), path.with_extension("db.saved")).unwrap();

        assert!(load_remotecap_cli_state_from(&path).is_err());
        assert!(revoke_remotecap_cli_token_at(&path, &token_id(2)).is_err());
        assert!(!path.with_extension("db").exists());

        std::fs::write(path.with_extension("db"), b"corrupt database").unwrap();
        assert!(load_remotecap_cli_state_from(&path).is_err());
        assert!(revoke_remotecap_cli_token_at(&path, &token_id(2)).is_err());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            br#"{"revoked_token_ids":[]}"#
        );
    }

    #[test]
    fn interrupted_initial_import_is_unavailable_instead_of_empty() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        write_private_file(
            &path.with_extension("db.authority"),
            REMOTECAP_STATE_SCHEMA.as_bytes(),
            false,
        )
        .unwrap();
        assert!(load_remotecap_cli_state_from(&path).is_err());
        assert!(revoke_remotecap_cli_token_at(&path, &token_id(1)).is_err());
        assert!(!path.with_extension("db").exists());

        // A database file without the committed schema/import row is also
        // incomplete, even if opening the SQLite file itself succeeds.
        drop(open_remotecap_cli_database(&path).unwrap());
        assert!(load_remotecap_cli_state_from(&path).is_err());
        assert!(revoke_remotecap_cli_token_at(&path, &token_id(1)).is_err());
    }

    #[test]
    fn malformed_legacy_state_is_not_repaired_or_imported() {
        for malformed in [
            r#"{"revoked_token_ids":[],"revoked_token_ids":[]}"#,
            r#"{"revoked_token_ids":[],"unrecognized":true}"#,
            r#"[[]]"#,
            r#"{"revoked_token_ids":["not-an-issued-token-id"]}"#,
            r#"{"revoked_token_ids":null}"#,
            r#"{}"#,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("state.json");
            std::fs::write(&path, malformed).unwrap();
            assert!(load_remotecap_cli_state_from(&path).is_err());
            assert!(revoke_remotecap_cli_token_at(&path, &token_id(1)).is_err());
            assert!(!remotecap_cli_authority_started(&path).unwrap());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), malformed);
        }
    }

    #[test]
    fn rolled_back_append_preserves_previous_durable_revocations() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        revoke_remotecap_cli_token_at(&path, &token_id(1)).unwrap();
        {
            let _lock = lock_remotecap_cli_state(&path).unwrap();
            let connection = open_remotecap_cli_database(&path).unwrap();
            let tx = connection.transaction().unwrap();
            tx.execute_with_params(
                "INSERT INTO remotecap_revocations(token_id) VALUES (?1);",
                &[fsqlite::SqliteValue::Text(token_id(2).into())],
            )
            .unwrap();
            // Drop without commit emulates an interrupted operation before
            // its durability boundary; no CLI success could have been emitted.
        }
        assert_eq!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids,
            BTreeSet::from([token_id(1)])
        );
        revoke_remotecap_cli_token_at(&path, &token_id(3)).unwrap();
        assert_eq!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids,
            BTreeSet::from([token_id(1), token_id(3)])
        );
    }

    #[test]
    fn invalid_authority_marker_and_unmarked_database_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        revoke_remotecap_cli_token_at(&path, &token_id(1)).unwrap();
        std::fs::write(path.with_extension("db.authority"), b"unknown schema").unwrap();
        assert!(load_remotecap_cli_state_from(&path).is_err());
        assert!(revoke_remotecap_cli_token_at(&path, &token_id(2)).is_err());
        std::fs::rename(
            path.with_extension("db.authority"),
            path.with_extension("db.authority.saved"),
        )
        .unwrap();
        assert!(load_remotecap_cli_state_from(&path).is_err());
        assert!(revoke_remotecap_cli_token_at(&path, &token_id(2)).is_err());
    }

    #[test]
    fn independent_processes_commit_and_recover_revocations() {
        const CHILD_PATH: &str = "FRANKEN_NODE_TEST_REVOCATION_STORE_PATH";
        const CHILD_ID: &str = "FRANKEN_NODE_TEST_REVOCATION_STORE_ID";
        const CHILD_MODE: &str = "FRANKEN_NODE_TEST_REVOCATION_STORE_MODE";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let path = PathBuf::from(path);
            let id = std::env::var(CHILD_ID).unwrap();
            if std::env::var(CHILD_MODE).unwrap() == "commit" {
                revoke_remotecap_cli_token_at(&path, &id).unwrap();
                std::process::exit(71);
            }
            let _lock = lock_remotecap_cli_state(&path).unwrap();
            let connection = open_remotecap_cli_database(&path).unwrap();
            let tx = connection.transaction().unwrap();
            tx.execute_with_params(
                "INSERT INTO remotecap_revocations(token_id) VALUES (?1);",
                &[fsqlite::SqliteValue::Text(id.into())],
            )
            .unwrap();
            // Exit without dropping the transaction, connection or lock. The
            // next process must recover committed history without this append.
            std::process::exit(72);
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&RemoteCapCliState {
                revoked_token_ids: BTreeSet::from([token_id(1)]),
            })
            .unwrap(),
        )
        .unwrap();
        let test_name = format!(
            "{}::independent_processes_commit_and_recover_revocations",
            module_path!().split_once("::").unwrap().1
        );
        let executable = std::env::current_exe().unwrap();
        let child_command = |id: u64, mode: &str| {
            let mut command = std::process::Command::new(&executable);
            command
                .args(["--exact", &test_name, "--nocapture"])
                .env(CHILD_PATH, &path)
                .env(CHILD_ID, token_id(id))
                .env(CHILD_MODE, mode)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            command
        };
        let lock = lock_remotecap_cli_state(&path).unwrap();
        let mut children: Vec<_> = (2..=9)
            .map(|id| child_command(id, "commit").spawn().unwrap())
            .collect();
        std::thread::sleep(std::time::Duration::from_millis(100));
        for child in &mut children {
            assert!(child.try_wait().unwrap().is_none());
        }
        drop(lock);
        for child in children {
            let result = child.wait_with_output().unwrap();
            assert_eq!(
                result.status.code(),
                Some(71),
                "concurrent child failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let expected: BTreeSet<_> = (1..=9).map(token_id).collect();
        assert_eq!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids,
            expected
        );
        let interrupted = child_command(10, "interrupt").output().unwrap();
        assert_eq!(interrupted.status.code(), Some(72));
        assert_eq!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids,
            expected
        );
        revoke_remotecap_cli_token_at(&path, &token_id(11)).unwrap();
        assert!(
            load_remotecap_cli_state_from(&path)
                .unwrap()
                .revoked_token_ids
                .contains(&token_id(11))
        );
    }
}

pub(crate) fn read_remotecap_token(path: &Path) -> Result<RemoteCap> {
    // Prevent DoS via oversized token files - 1 MiB should be more than sufficient for tokens
    const MAX_TOKEN_FILE_BYTES: u64 = 1 << 20; // 1 MiB

    let raw = match crate::bounded_read(path, MAX_TOKEN_FILE_BYTES) {
        Ok(raw) => raw,
        Err(source)
            if source.kind() == std::io::ErrorKind::InvalidData
                && source.to_string().contains("File too large") =>
        {
            anyhow::bail!(
                "RemoteCap token file too large ({}): {source}",
                path.display()
            )
        }
        Err(source) => {
            return Err(source)
                .with_context(|| format!("failed reading remotecap token {}", path.display()));
        }
    };

    let value: serde_json::Value = serde_json::from_slice(&raw)
        .with_context(|| format!("failed parsing remotecap token JSON {}", path.display()))?;
    if let Some(token) = value.get("token") {
        return serde_json::from_value(token.clone()).with_context(|| {
            format!(
                "failed parsing `token` object from remotecap response {}",
                path.display()
            )
        });
    }
    serde_json::from_value(value)
        .with_context(|| format!("failed parsing remotecap token object {}", path.display()))
}

pub(crate) fn handle_remotecap_issue(args: &RemoteCapIssueArgs) -> Result<()> {
    let operations = match args
        .scope
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(parse_remote_operation)
        .collect::<Result<Vec<_>>>()
    {
        Ok(operations) => operations,
        Err(err) => return remotecap_fail("remotecap.issue", args.json, err),
    };
    if operations.is_empty() {
        return remotecap_fail(
            "remotecap.issue",
            args.json,
            "--scope must include at least one operation",
        );
    }

    let endpoint_prefixes = args
        .endpoint_prefixes
        .iter()
        .map(|entry| entry.trim().to_string())
        .filter(|entry| !entry.is_empty())
        .collect::<Vec<_>>();
    if endpoint_prefixes.is_empty() {
        return remotecap_fail(
            "remotecap.issue",
            args.json,
            "--endpoint must include at least one endpoint prefix",
        );
    }

    let ttl_secs = match parse_ttl_secs(&args.ttl) {
        Ok(ttl_secs) => ttl_secs,
        Err(err) => return remotecap_fail("remotecap.issue", args.json, err),
    };
    let now_epoch_secs = now_unix_secs();
    let signing_key = match resolve_remotecap_signing_key() {
        Ok(signing_key) => signing_key,
        Err(err) => return remotecap_fail("remotecap.issue", args.json, err),
    };
    let provider = CapabilityProvider::with_ed25519_signing_key(signing_key);
    let scope = RemoteScope::new(operations, endpoint_prefixes);

    // Issuing a capability is always Dangerous-tier: it requires a recorded
    // revocation frontier (the last clean `trust sync --force`) no older than
    // the tier allows. The local remotecap revocation list is authoritative,
    // not a replica, so its mtime says nothing about freshness: gating on it
    // passed vacuously before the first revoke and then denied every issue
    // once that revoke aged past the tier (bd-reality-20260923-26n9r.1). The
    // frontier is authenticated with the registry key, so a project whose
    // trust configuration cannot be resolved cannot issue.
    let project_root = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(err) => return remotecap_fail("remotecap.issue", args.json, err),
    };
    let trust_config = match trust_registry_config_for_project(&project_root) {
        Ok(config) => config.trust,
        Err(err) => {
            return remotecap_fail(
                "remotecap.issue",
                args.json,
                format!(
                    "revocation freshness gate denied remotecap-issue: trust configuration unavailable ({err:#}); run `franken-node init --out-dir .` and `franken-node trust sync --force` here"
                ),
            );
        }
    };
    if let Some(detail) = registry_revocation_freshness_denial(
        &supply_chain::trust_card_registry_store::registry_snapshot_path(&project_root),
        &trust_config,
        SafetyTier::Dangerous,
        now_epoch_secs,
        "remotecap-issue",
        &args.trace_id,
    ) {
        return remotecap_fail("remotecap.issue", args.json, detail);
    }

    let (cap, audit_event) = match provider.issue(
        &args.issuer,
        scope,
        now_epoch_secs,
        ttl_secs,
        args.operator_approved,
        args.single_use,
        &args.trace_id,
    ) {
        Ok(issued) => issued,
        Err(err) => return remotecap_fail("remotecap.issue", args.json, err),
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "franken-node/remotecap-issue-cli/v1",
                "command": "remotecap.issue",
                "token": cap,
                "audit_event": audit_event,
                "ttl_secs": ttl_secs,
                "issued_at_epoch_secs": now_epoch_secs,
            }))?
        );
    } else {
        println!("RemoteCap issued");
        println!("  token_id: {}", cap.token_id());
        println!("  issuer: {}", cap.issuer_identity());
        println!("  ttl_secs: {}", ttl_secs);
        println!("  expires_at_epoch_secs: {}", cap.expires_at_epoch_secs());
        println!(
            "  operations: {}",
            cap.scope()
                .operations()
                .iter()
                .map(|op| op.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        println!("  endpoints: {}", cap.scope().endpoint_prefixes().join(","));
        println!("  event_code: {}", audit_event.event_code);
    }

    Ok(())
}

pub(crate) fn emit_remotecap_error_json(command: &str, error: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": "franken-node/remotecap-error-cli/v1",
            "command": command,
            "ok": false,
            "error": error,
        }))?
    );
    Ok(())
}

pub(crate) fn remotecap_fail(
    command: &str,
    json: bool,
    error: impl std::fmt::Display,
) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_remotecap_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

pub(crate) fn handle_remotecap_use(args: &RemoteCapUseArgs) -> Result<()> {
    if args.token_file.as_os_str().is_empty() {
        return remotecap_fail("remotecap.use", args.json, "--token-file is required");
    }
    if args.operation.trim().is_empty() {
        return remotecap_fail("remotecap.use", args.json, "--operation is required");
    }
    if args.endpoint.trim().is_empty() {
        return remotecap_fail("remotecap.use", args.json, "--endpoint is required");
    }
    let cap = match read_remotecap_token(&args.token_file) {
        Ok(cap) => cap,
        Err(err) => return remotecap_fail("remotecap.use", args.json, err),
    };
    let state = match load_remotecap_cli_state() {
        Ok(state) => state,
        Err(err) => return remotecap_fail("remotecap.use", args.json, err),
    };
    if state.revoked_token_ids.contains(cap.token_id()) {
        return remotecap_fail(
            "remotecap.use",
            args.json,
            RemoteCapError::Revoked {
                token_id: cap.token_id().to_string(),
            },
        );
    }

    let operation = match parse_remote_operation(&args.operation) {
        Ok(operation) => operation,
        Err(err) => return remotecap_fail("remotecap.use", args.json, err),
    };
    let now_epoch_secs = now_unix_secs();
    let signing_key = match resolve_remotecap_signing_key() {
        Ok(signing_key) => signing_key,
        Err(err) => return remotecap_fail("remotecap.use", args.json, err),
    };
    let mut gate = match remotecap_cli_capability_gate(signing_key.verifying_key(), &cap) {
        Ok(gate) => gate,
        Err(err) => return remotecap_fail("remotecap.use", args.json, err),
    };
    if let Err(err) = gate.authorize_network(
        Some(&cap),
        operation,
        &args.endpoint,
        now_epoch_secs,
        &args.trace_id,
    ) {
        return remotecap_fail("remotecap.use", args.json, err);
    }
    let audit_event = match gate.audit_log().last().cloned() {
        Some(event) => event,
        None => {
            return remotecap_fail(
                "remotecap.use",
                args.json,
                "remotecap use did not emit an audit event",
            );
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "franken-node/remotecap-use-cli/v1",
                "command": "remotecap.use",
                "allowed": true,
                "dry_run": true,
                "request_executed": false,
                "token_id": cap.token_id(),
                "operation": operation,
                "endpoint": args.endpoint,
                "audit_event": audit_event,
            }))?
        );
    } else {
        println!("RemoteCap use authorized (dry-run; no HTTP request sent)");
        println!("  token_id: {}", cap.token_id());
        println!("  operation: {operation}");
        println!("  endpoint: {}", args.endpoint);
        println!("  event_code: {}", audit_event.event_code);
        println!("  request_executed: false");
    }

    Ok(())
}

#[cfg(not(all(feature = "engine", feature = "http-client")))]
pub(crate) fn handle_remotecap_invoke(_args: &RemoteCapInvokeArgs) -> Result<()> {
    anyhow::bail!(
        "remotecap invoke requires the engine and http-client build features; no token was consumed and no request was sent"
    )
}

#[cfg(all(feature = "engine", feature = "http-client"))]
pub(crate) fn handle_remotecap_invoke(args: &RemoteCapInvokeArgs) -> Result<()> {
    use frankenengine_node::security::remote_cap_http::{
        PreparedRemoteCapHttpRequest, PreparedRemoteCapHttpTransport, RemoteCapHttpOutcome,
    };
    use observability::evidence_ledger::{DecisionKind, evidence_entry_hash_hex};

    const INVOCATION_EVIDENCE_SCHEMA: &str = "franken-node/remotecap-invocation-evidence/v1";
    anyhow::ensure!(
        !args.token_file.as_os_str().is_empty(),
        "--token-file is required"
    );
    anyhow::ensure!(!args.endpoint.is_empty(), "--endpoint is required");
    anyhow::ensure!(
        !args.trace_id.is_empty()
            && args.trace_id.len() <= 256
            && !args.trace_id.chars().any(char::is_control),
        "--trace-id must contain 1..=256 bytes without control characters"
    );
    let project_root = std::env::current_dir()
        .context("failed resolving RemoteCap invocation project")?
        .canonicalize()
        .context("failed canonicalizing RemoteCap invocation project")?;
    let cap = read_remotecap_token(&args.token_file)?;
    let token_sha256 = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&cap)?));
    let body = match args.body_file.as_deref() {
        Some(path) => bounded_read(path, 1_048_576)
            .with_context(|| format!("failed reading bounded request body {}", path.display()))?,
        None => Vec::new(),
    };
    let request = PreparedRemoteCapHttpRequest::new(
        &args.method,
        &args.endpoint,
        args.content_type.as_deref(),
        body,
        args.timeout_ms,
        args.max_response_bytes,
    )?;
    let resolved = config::Config::resolve(args.config.as_deref(), CliOverrides::default())
        .context("failed resolving RemoteCap invocation network policy")?;
    let transport = PreparedRemoteCapHttpTransport::new(
        &project_root,
        &resolved.config.security.network_policy,
        &args.trace_id,
        &request,
    )?;
    let receipt_key_path = args.receipt_signing_key.as_deref().or(resolved
        .config
        .security
        .decision_receipt_signing_key_path
        .as_deref());
    let signing = load_receipt_signing_material(receipt_key_path)?.context(
        "remotecap invoke requires a receipt signing key before dispatch; initialize the project or pass --receipt-signing-key",
    )?;
    let verifying_key = resolve_remotecap_signing_key_for(&project_root)?.verifying_key();
    let mut gate = remotecap_cli_capability_gate_at(
        verifying_key,
        &cap,
        &project_root.join(remotecap_cli_replay_store_path()),
    )?;
    let state_path = project_root.join(remotecap_cli_state_path());
    let ledger_dir = project_ledger_dir(&project_root);
    let invocation_id = format!("remotecap-invoke-{}", Uuid::now_v7());

    // Serialize admission with durable revocation. Do not call the ordinary
    // loader under this lock: it acquires the same cross-process lock itself.
    // The lock is released before network I/O; revocation prevents subsequent
    // admissions, but does not claim to cancel an already admitted request.
    let state_lock = lock_remotecap_cli_state(&state_path)?;
    let state = if remotecap_cli_authority_started(&state_path)? {
        require_remotecap_cli_authority(&state_path)?;
        read_remotecap_cli_database(&open_remotecap_cli_database(&state_path)?)?
    } else {
        load_legacy_remotecap_cli_state(&state_path)?
    };
    anyhow::ensure!(
        !state.revoked_token_ids.contains(cap.token_id()),
        "{}",
        RemoteCapError::Revoked {
            token_id: cap.token_id().to_owned(),
        }
    );
    gate.recheck_network(
        Some(&cap),
        RemoteOperation::NetworkEgress,
        request.endpoint(),
        now_unix_secs(),
        &args.trace_id,
    )?;

    // Persist the exact prepared request before spending single-use authority
    // or dispatching. A prepared entry without its terminal successor is
    // deliberately unresolved; it is never proof that a request was sent.
    let intent = append_decision_evidence_with_signing(
        &ledger_dir,
        INVOCATION_EVIDENCE_SCHEMA,
        &format!("{invocation_id}:prepared"),
        DecisionKind::Admit,
        &args.trace_id,
        serde_json::json!({
            "invocation_id": invocation_id,
            "phase": "prepared",
            "token_id": cap.token_id(),
            "token_sha256": token_sha256,
            "token_issuer": cap.issuer_identity(),
            "token_issued_at_epoch_secs": cap.issued_at_epoch_secs(),
            "token_expires_at_epoch_secs": cap.expires_at_epoch_secs(),
            "operation": RemoteOperation::NetworkEgress,
            "single_use": cap.is_single_use(),
            "request": request.summary(),
            "network_policy_sha256": transport.network_policy_sha256(),
            "dispatch_observed": false,
            "terminal_outcome": null,
        }),
        Some(&signing),
    )?
    .context("RemoteCap invocation intent was not signed")?;
    let intent_hash = evidence_entry_hash_hex(&intent);

    // Both durable receipt publication and replay consumption can wait on
    // locks. Sample time again before consumption and after it, rather than
    // extending the token's TTL by the duration of either wait. A token that
    // expires during consumption stays spent and the request stays unsent.
    let admission = gate
        .authorize_network(
            Some(&cap),
            RemoteOperation::NetworkEgress,
            request.endpoint(),
            now_unix_secs(),
            &args.trace_id,
        )
        .and_then(|()| {
            let now = now_unix_secs();
            if now < cap.issued_at_epoch_secs() {
                Err(RemoteCapError::NotYetValid {
                    now_epoch_secs: now,
                    issued_at_epoch_secs: cap.issued_at_epoch_secs(),
                })
            } else if now >= cap.expires_at_epoch_secs() {
                Err(RemoteCapError::Expired {
                    now_epoch_secs: now,
                    expires_at_epoch_secs: cap.expires_at_epoch_secs(),
                })
            } else {
                Ok(())
            }
        });
    drop(state_lock);

    let (outcome, dispatch_attempted, ok, decision_kind) = match admission {
        Err(error) => (
            serde_json::json!({
                "outcome": "refused_before_dispatch",
                "error": error.to_string(),
                "error_code": error.code(),
            }),
            false,
            false,
            DecisionKind::Deny,
        ),
        Ok(()) => {
            // The prepared transport performs exactly one request. It never
            // redirects or retries; an uncertain outcome cannot spend the
            // same single-use capability again.
            let outcome = transport.execute(&request);
            let ok = matches!(
                &outcome,
                RemoteCapHttpOutcome::ResponseObserved { status, .. }
                    if (200..300).contains(status)
            );
            let kind = match &outcome {
                RemoteCapHttpOutcome::ResponseObserved { .. } => DecisionKind::Admit,
                RemoteCapHttpOutcome::Indeterminate { .. } => DecisionKind::Escalate,
            };
            (serde_json::to_value(outcome)?, true, ok, kind)
        }
    };

    // Retain hashes and observed lengths in the signed ledger, not the remote
    // response body. JSON output includes the bounded body separately, so a
    // consumer can verify its digest without persisting potentially sensitive
    // response content in every project's evidence database.
    let mut evidence_outcome = outcome.clone();
    if let Some(object) = evidence_outcome.as_object_mut() {
        object.remove("body_base64");
    }
    let terminal = append_decision_evidence_with_signing(
        &ledger_dir,
        INVOCATION_EVIDENCE_SCHEMA,
        &format!("{invocation_id}:terminal"),
        decision_kind,
        &args.trace_id,
        serde_json::json!({
            "invocation_id": invocation_id,
            "phase": "terminal",
            "token_id": cap.token_id(),
            "operation": RemoteOperation::NetworkEgress,
            "request_sha256": request.summary().request_sha256,
            "prepared_entry_hash": intent_hash,
            "dispatch_attempted": dispatch_attempted,
            "outcome": evidence_outcome,
            "http_success": ok,
        }),
        Some(&signing),
    );
    let (terminal_entry, persistence_error) = match terminal {
        Ok(Some(entry)) => (Some(entry), None),
        Ok(None) => (None, Some("terminal evidence was not signed".to_owned())),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    let complete = terminal_entry.is_some();
    let report_ok = ok && complete;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "franken-node/remotecap-invoke-cli/v1",
                "command": "remotecap.invoke",
                "ok": report_ok,
                "invocation_id": invocation_id,
                "request": request.summary(),
                "dispatch_attempted": dispatch_attempted,
                "outcome": outcome,
                "evidence_complete": complete,
                "evidence_persistence_error": persistence_error,
                "prepared_entry": intent,
                "terminal_entry": terminal_entry,
                "receipt_verifying_key_hex": hex::encode(signing.signing_key.verifying_key().as_bytes()),
            }))?
        );
    } else {
        println!("RemoteCap invocation: {invocation_id}");
        println!(
            "  request: {} {}",
            request.summary().method,
            request.endpoint()
        );
        println!("  dispatch_attempted: {dispatch_attempted}");
        println!(
            "  outcome: {}",
            outcome["outcome"].as_str().unwrap_or("unknown")
        );
        if let Some(status) = outcome.get("status") {
            println!("  HTTP status: {status}");
        }
        if let Some(error) = outcome.get("error").and_then(serde_json::Value::as_str) {
            println!("  error: {error}");
        }
        println!("  evidence_complete: {complete}");
        if let Some(error) = &persistence_error {
            println!("  evidence error: {error}");
        }
    }
    if !report_ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!(
            "RemoteCap invocation did not complete with a successful HTTP response and durable terminal evidence; inspect invocation {invocation_id} before attempting another operation"
        )
    }
    Ok(())
}

pub(crate) fn handle_remotecap_verify(args: &RemoteCapVerifyArgs) -> Result<()> {
    if args.token_file.as_os_str().is_empty() {
        return remotecap_fail("remotecap.verify", args.json, "--token-file is required");
    }
    if args.operation.trim().is_empty() {
        return remotecap_fail("remotecap.verify", args.json, "--operation is required");
    }
    if args.endpoint.trim().is_empty() {
        return remotecap_fail("remotecap.verify", args.json, "--endpoint is required");
    }
    let cap = match read_remotecap_token(&args.token_file) {
        Ok(cap) => cap,
        Err(err) => return remotecap_fail("remotecap.verify", args.json, err),
    };
    let state = match load_remotecap_cli_state() {
        Ok(state) => state,
        Err(err) => return remotecap_fail("remotecap.verify", args.json, err),
    };
    if state.revoked_token_ids.contains(cap.token_id()) {
        return remotecap_fail(
            "remotecap.verify",
            args.json,
            RemoteCapError::Revoked {
                token_id: cap.token_id().to_string(),
            },
        );
    }

    let operation = match parse_remote_operation(&args.operation) {
        Ok(operation) => operation,
        Err(err) => return remotecap_fail("remotecap.verify", args.json, err),
    };
    let now_epoch_secs = now_unix_secs();
    let signing_key = match resolve_remotecap_signing_key() {
        Ok(signing_key) => signing_key,
        Err(err) => return remotecap_fail("remotecap.verify", args.json, err),
    };
    let mut gate = match remotecap_cli_capability_gate(signing_key.verifying_key(), &cap) {
        Ok(gate) => gate,
        Err(err) => return remotecap_fail("remotecap.verify", args.json, err),
    };
    if let Err(err) = gate.recheck_network(
        Some(&cap),
        operation,
        &args.endpoint,
        now_epoch_secs,
        &args.trace_id,
    ) {
        return remotecap_fail("remotecap.verify", args.json, err);
    }
    let audit_event = match gate.audit_log().last().cloned() {
        Some(event) => event,
        None => {
            return remotecap_fail(
                "remotecap.verify",
                args.json,
                "remotecap verify did not emit an audit event",
            );
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "franken-node/remotecap-verify-cli/v1",
                "command": "remotecap.verify",
                "valid": true,
                "authorized": true,
                "token_id": cap.token_id(),
                "operation": operation,
                "endpoint": args.endpoint,
                "audit_event": audit_event,
            }))?
        );
    } else {
        println!("RemoteCap verified");
        println!("  token_id: {}", cap.token_id());
        println!("  operation: {operation}");
        println!("  endpoint: {}", args.endpoint);
        println!("  event_code: {}", audit_event.event_code);
    }

    Ok(())
}

pub(crate) fn handle_remotecap_revoke(args: &RemoteCapRevokeArgs) -> Result<()> {
    if args.token_file.as_os_str().is_empty() {
        return remotecap_fail("remotecap.revoke", args.json, "--token-file is required");
    }
    let cap = match read_remotecap_token(&args.token_file) {
        Ok(cap) => cap,
        Err(err) => return remotecap_fail("remotecap.revoke", args.json, err),
    };
    let now_epoch_secs = now_unix_secs();
    let signing_key = match resolve_remotecap_signing_key() {
        Ok(signing_key) => signing_key,
        Err(err) => return remotecap_fail("remotecap.revoke", args.json, err),
    };
    let mut gate = CapabilityGate::with_ed25519_verifying_key(signing_key.verifying_key());
    let audit_event = gate.revoke(&cap, now_epoch_secs, &args.trace_id);
    if !audit_event.allowed {
        return remotecap_fail(
            "remotecap.revoke",
            args.json,
            audit_event
                .denial_code
                .as_deref()
                .unwrap_or("REMOTECAP_REVOKE_REFUSED"),
        );
    }

    if let Err(err) = revoke_remotecap_cli_token_at(&remotecap_cli_state_path(), cap.token_id()) {
        return remotecap_fail("remotecap.revoke", args.json, err);
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "franken-node/remotecap-revoke-cli/v1",
                "command": "remotecap.revoke",
                "revoked": true,
                "token_id": cap.token_id(),
                "audit_event": audit_event,
            }))?
        );
    } else {
        println!("RemoteCap revoked");
        println!("  token_id: {}", cap.token_id());
        println!("  event_code: {}", audit_event.event_code);
    }

    Ok(())
}

pub(crate) fn dispatch_remotecap_command(sub: RemoteCapCommand) -> Result<()> {
    match sub {
        RemoteCapCommand::Issue(args) => {
            if let Err(err) = handle_remotecap_issue(&args) {
                return remotecap_fail("remotecap.issue", args.json, err);
            }
        }
        RemoteCapCommand::Verify(args) => {
            if let Err(err) = handle_remotecap_verify(&args) {
                return remotecap_fail("remotecap.verify", args.json, err);
            }
        }
        RemoteCapCommand::Use(args) => {
            if let Err(err) = handle_remotecap_use(&args) {
                return remotecap_fail("remotecap.use", args.json, err);
            }
        }
        RemoteCapCommand::Invoke(args) => {
            if let Err(err) = handle_remotecap_invoke(&args) {
                return remotecap_fail("remotecap.invoke", args.json, err);
            }
        }
        RemoteCapCommand::Revoke(args) => {
            if let Err(err) = handle_remotecap_revoke(&args) {
                return remotecap_fail("remotecap.revoke", args.json, err);
            }
        }
    }
    Ok(())
}
