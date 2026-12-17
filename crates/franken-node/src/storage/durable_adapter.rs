//! Durable frankensqlite-backed persistence adapter (bd-reality-20260820-w0fc6.3).
//!
//! [`DurableFrankensqliteAdapter`] is the file-backed counterpart of the
//! in-memory conformance model in
//! [`crate::storage::frankensqlite_adapter`]: same authorization matrix (the
//! model's `check_authorization` is reused verbatim), same bounds and
//! append-only audit semantics, but every committed write lands in a
//! WAL-durable database (`journal_mode=WAL`, `synchronous=FULL`) instead of a
//! `BTreeMap`.
//!
//! Durability contract (proven by the fleet transport's cross-process SIGABRT
//! test): only COMMITTED transactions survive process death on published
//! fsqlite 0.1.19 — bare statements ride the retained-autocommit overlay. So
//! every mutating operation here runs inside `transaction()` + `commit()`.
//!
//! Replay semantics: the `audit_journal` table records `(class, key,
//! sha256(value))` per Tier-1 append; `replay()` re-reads the live store and
//! constant-time-compares digests, flagging any mismatch, mirroring the
//! model's fail-closed replay contract.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::capacity_defaults::aliases::MAX_AUDIT_LOG_ENTRIES;
pub(crate) use crate::storage::frankensqlite_adapter::check_authorization;
pub use crate::storage::frankensqlite_adapter::{
    AdapterError, AdapterEvent, AdapterSummary, CallerContext, MAX_STORE_ENTRIES,
    MAX_STORE_KEY_BYTES, MAX_STORE_VALUE_BYTES, PersistenceClass, ReadResult, WriteResult,
};
use crate::storage::frankensqlite_adapter::{DurabilityTier, event_codes, sanitize_log_key};
use fsqlite::compat::TransactionExt;
use fsqlite::{Connection, SqliteValue};
use sha2::{Digest, Sha256};

const DURABLE_ADAPTER_SCHEMA_VERSION: i64 = 1;
const AUDIT_JOURNAL_TABLE: &str = "adapter_audit_journal";

/// Pin an existing file across a read-only VFS open. A normal writer open can
/// rewrite the header and move the mtime reported by the health check. The
/// schema-only API reads rows through the pager, including the live WAL.
pub(crate) fn open_metrics_connection(db_path: &Path) -> io::Result<Option<Connection>> {
    match std::fs::symlink_metadata(db_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
        Ok(metadata) if !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular database file for metrics",
            ));
        }
        Ok(_) => {}
    }
    let name = db_path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-UTF-8 database path for metrics",
        )
    })?;
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(open(
            db_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        std::fs::File::options()
            .read(true)
            .custom_flags(0x0020_0000)
            .share_mode(0x0000_0003)
            .open(db_path)?
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(db_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other(
            "database changed type while opening for metrics",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(io::Error::other("database has multiple links"));
        }
    }
    let identity = fsqlite::FileIdentity::from_file(&file)?
        .ok_or_else(|| io::Error::other("unavailable database file identity"))?;
    let connection = Connection::open_schema_only_with_expected_identity(name, identity)
        .map_err(|err| io::Error::other(format!("open {} read-only: {err}", db_path.display())))?;
    drop(file);
    Ok(Some(connection))
}

/// Open the exact file selected by the caller. A lossy path can alias a
/// different database and an in-memory connection cannot retain evidence.
pub(crate) fn open_tier1_connection(path: &Path) -> io::Result<Connection> {
    let name = path
        .to_str()
        .filter(|name| !name.is_empty() && *name != ":memory:")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "durable storage requires a nonempty UTF-8 filesystem path",
            )
        })?;
    let connection = Connection::open(name)
        .map_err(|err| io::Error::other(format!("open {}: {err}", path.display())))?;
    configure_tier1_connection(&connection)?;
    Ok(connection)
}

/// fsqlite initializes the VFS timeout and loads the journal mode from
/// storage before returning the connection. Inspect that connection's
/// state directly. Keep the explicit FULL pager request after any WAL
/// transition, and refuse a connection that did not take the settings.
pub(crate) fn configure_tier1_connection(connection: &Connection) -> io::Result<()> {
    const TIMEOUT_MS: i64 = 5_000;
    let apply = |pragma: &str| {
        connection
            .query(pragma)
            .map(|_| ())
            .map_err(|err| io::Error::other(format!("pragma {pragma}: {err}")))
    };
    if connection.pragma_state().busy_timeout_ms != TIMEOUT_MS {
        apply(&format!("PRAGMA busy_timeout={TIMEOUT_MS};"))?;
    }
    if !connection
        .pragma_state()
        .journal_mode
        .eq_ignore_ascii_case("wal")
    {
        apply("PRAGMA journal_mode=WAL;")?;
    }
    apply("PRAGMA synchronous=FULL;")?;
    let state = connection.pragma_state();
    if state.busy_timeout_ms != TIMEOUT_MS
        || !state.journal_mode.eq_ignore_ascii_case("wal")
        || !state.synchronous.eq_ignore_ascii_case("full")
    {
        return Err(io::Error::other(
            "durable storage requires WAL, FULL sync and a 5000 ms busy timeout",
        ));
    }
    Ok(())
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// File-backed adapter: the production persistence implementation.
pub struct DurableFrankensqliteAdapter {
    db_path: PathBuf,
    connection: Mutex<Option<Connection>>,
    events: Mutex<Vec<AdapterEvent>>,
    write_count: AtomicUsize,
    write_failures: AtomicUsize,
    reads_total: AtomicUsize,
    replay_count: AtomicUsize,
    replay_mismatches: AtomicUsize,
    writes_by_tier: Mutex<std::collections::BTreeMap<DurabilityTier, usize>>,
}

impl DurableFrankensqliteAdapter {
    /// Open (creating if needed) the durable store at `db_path`.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::ConfigValidationFailed`] when the database or
    /// its durability pragmas cannot be established.
    pub fn new(db_path: impl Into<PathBuf>) -> Result<Self, AdapterError> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                AdapterError::ConfigValidationFailed {
                    reason: format!("create adapter state dir {}: {err}", parent.display()),
                }
            })?;
        }
        let connection = open_tier1_connection(&db_path).map_err(|err| {
            AdapterError::ConfigValidationFailed {
                reason: err.to_string(),
            }
        })?;
        let adapter = Self {
            db_path,
            connection: Mutex::new(Some(connection)),
            events: Mutex::new(Vec::new()),
            write_count: AtomicUsize::new(0),
            write_failures: AtomicUsize::new(0),
            reads_total: AtomicUsize::new(0),
            replay_count: AtomicUsize::new(0),
            replay_mismatches: AtomicUsize::new(0),
            writes_by_tier: Mutex::new(std::collections::BTreeMap::new()),
        };
        adapter.ensure_schema()?;
        Ok(adapter)
    }

    /// Open at the conventional project location
    /// `.franken-node/state/frankensqlite/telemetry.db` relative to the
    /// current working directory (CLI convention).
    ///
    /// # Errors
    ///
    /// Same as [`Self::new`].
    pub fn open_default() -> Result<Self, AdapterError> {
        let path = std::env::current_dir()
            .map_err(|err| AdapterError::ConfigValidationFailed {
                reason: format!("resolve cwd: {err}"),
            })?
            .join(".franken-node/state/frankensqlite/telemetry.db");
        Self::new(path)
    }

    /// Path of the underlying database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn with_connection<T>(
        &self,
        operation: impl FnOnce(&Connection) -> Result<T, AdapterError>,
    ) -> Result<T, AdapterError> {
        let guard = self
            .connection
            .lock()
            .map_err(|_| AdapterError::WriteFailure {
                key: String::new(),
                reason: "adapter db mutex poisoned".to_string(),
            })?;
        let connection = guard.as_ref().ok_or_else(|| AdapterError::WriteFailure {
            key: String::new(),
            reason: "adapter db connection closed".to_string(),
        })?;
        operation(connection)
    }

    fn ensure_schema(&self) -> Result<(), AdapterError> {
        use sqlmodel_schema::DdlGenerator as _;
        self.with_connection(|connection| {
            let observed = introspect_connection_schema(connection)?;
            let expected = crate::storage::models::expected_telemetry_store_schema();
            let diff = sqlmodel_schema::diff::schema_diff(&observed, &expected);
            // Only apply non-destructive additive DDL automatically; destructive drift
            // is surfaced by `audit_live_schema` without silently dropping user data.
            let additive_ops: Vec<sqlmodel_schema::diff::SchemaOperation> = diff
                .operations
                .into_iter()
                .filter(|op| !op.is_destructive())
                .collect();
            for statement in sqlmodel_schema::SqliteDdlGenerator.generate_all(&additive_ops) {
                let trimmed = statement.trim();
                if trimmed.is_empty() || trimmed.starts_with("--") {
                    continue;
                }
                let idempotent = if let Some(rest) = trimmed.strip_prefix("CREATE UNIQUE INDEX ") {
                    format!("CREATE UNIQUE INDEX IF NOT EXISTS {rest}")
                } else if let Some(rest) = trimmed.strip_prefix("CREATE INDEX ") {
                    format!("CREATE INDEX IF NOT EXISTS {rest}")
                } else {
                    trimmed.to_string()
                };
                connection
                    .execute(&idempotent)
                    .map_err(|err| AdapterError::WriteFailure {
                        key: String::new(),
                        reason: format!("apply sqlmodel DDL `{idempotent}`: {err}"),
                    })?;
            }
            connection
                .execute_with_params(
                    "INSERT INTO adapter_schema_versions(version, applied_at, description)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(version) DO NOTHING;",
                    &[
                        SqliteValue::Integer(DURABLE_ADAPTER_SCHEMA_VERSION),
                        SqliteValue::Text(now_rfc3339().into()),
                        SqliteValue::Text(
                            "initial durable adapter schema (sqlmodel_schema WAL/FULL tier mapping)"
                                .into(),
                        ),
                    ],
                )
                .map_err(|err| AdapterError::WriteFailure {
                    key: String::new(),
                    reason: format!("seed schema version: {err}"),
                })?;
            Ok(())
        })
    }

    /// Introspect the live SQLite schema on this adapter's connection and compare
    /// it against [`crate::storage::models::expected_telemetry_store_schema`] via
    /// [`sqlmodel_schema::diff::schema_diff`].
    pub fn audit_live_schema(
        &self,
    ) -> Result<crate::storage::models::StoreSchemaAuditReport, AdapterError> {
        self.with_connection(|connection| {
            let observed = introspect_connection_schema(connection)?;
            let expected = crate::storage::models::expected_telemetry_store_schema();
            let report =
                crate::storage::models::audit_database_schema("telemetry", &observed, &expected);
            self.emit_event(
                &report.event_code,
                PersistenceClass::AuditLog.label(),
                format!(
                    "is_drift_free={}, ops={}",
                    report.is_drift_free, report.operation_count
                ),
            );
            Ok(report)
        })
    }

    /// Materialize generated DDL in an isolated in-memory database and compare
    /// independently introspected metadata with the unchanged expected model.
    ///
    /// No workspace database is opened or initialized by this model check.
    ///
    /// # Errors
    ///
    /// Returns an error when DDL execution or metadata introspection fails.
    pub fn audit_materialized_schema(
        store_id: &str,
        ddl: &[String],
        expected: &sqlmodel_schema::DatabaseSchema,
    ) -> Result<crate::storage::models::StoreSchemaAuditReport, AdapterError> {
        let connection =
            Connection::open(":memory:").map_err(|err| AdapterError::ConfigValidationFailed {
                reason: format!("open isolated schema database for {store_id}: {err}"),
            })?;
        for (ordinal, statement) in ddl.iter().enumerate() {
            connection.execute_batch(statement).map_err(|err| {
                AdapterError::ConfigValidationFailed {
                    reason: format!(
                        "materialize {store_id} DDL statement {}: {err}",
                        ordinal + 1
                    ),
                }
            })?;
        }
        let observed = introspect_connection_schema(&connection)?;
        Ok(crate::storage::models::audit_database_schema(
            store_id, &observed, expected,
        ))
    }

    /// Introspect an existing SQLite database through a read-only, schema-only
    /// connection. Missing, empty or unreadable files cannot be initialized,
    /// including when a file disappears between metadata lookup and open.
    ///
    /// The pager reads committed WAL state; copying only the main database
    /// would lose schema changes that have not yet been checkpointed.
    pub fn introspect_sqlite_file(
        db_path: &Path,
    ) -> Result<sqlmodel_schema::DatabaseSchema, AdapterError> {
        let metadata =
            std::fs::metadata(db_path).map_err(|err| AdapterError::ConfigValidationFailed {
                reason: format!(
                    "inspect {} for schema introspection: {err}",
                    db_path.display()
                ),
            })?;
        if !metadata.is_file() {
            return Err(AdapterError::ConfigValidationFailed {
                reason: format!("schema store {} is not a regular file", db_path.display()),
            });
        }
        if metadata.len() == 0 {
            return Err(AdapterError::ConfigValidationFailed {
                reason: format!(
                    "schema store {} is empty and uninitialized",
                    db_path.display()
                ),
            });
        }
        let path = db_path
            .to_str()
            .ok_or_else(|| AdapterError::ConfigValidationFailed {
                reason: format!("schema store path is not UTF-8: {}", db_path.display()),
            })?;
        let connection = Connection::open_schema_only(path).map_err(|err| {
            AdapterError::ConfigValidationFailed {
                reason: format!(
                    "open {} read-only for schema introspection: {err}",
                    db_path.display()
                ),
            }
        })?;
        introspect_connection_schema(&connection)
    }

    fn emit_event(&self, code: &str, class_label: &str, detail: String) {
        let mut events = match self.events.lock() {
            Ok(events) => events,
            Err(_) => return,
        };
        if events.len() >= MAX_AUDIT_LOG_ENTRIES {
            // Bounded ring: drop the oldest to keep memory bounded like the model.
            let excess = events.len().saturating_sub(MAX_AUDIT_LOG_ENTRIES) + 1;
            let _ = events.drain(..excess);
        }
        events.push(AdapterEvent {
            code: code.to_string(),
            persistence_class: class_label.to_string(),
            detail,
        });
    }

    fn record_failure(
        &self,
        class: PersistenceClass,
        key: &str,
        reason: impl Into<String>,
    ) -> AdapterError {
        let reason = reason.into();
        self.write_failures.fetch_add(1, Ordering::Relaxed);
        self.emit_event(
            event_codes::FRANKENSQLITE_WRITE_FAIL,
            class.label(),
            format!("key={}, {reason}", key),
        );
        AdapterError::WriteFailure {
            key: key.to_string(),
            reason,
        }
    }
}

/// The write/read backend surface shared by the in-memory conformance model
/// and the durable implementation, so telemetry can hold either behind one
/// type.
///
/// Deliberately NOT `Send`: the durable backend owns an fsqlite
/// [`fsqlite::Connection`], which is not `Send` on the published 0.1.19
/// line. Cross-thread users own the backend inside their worker thread.
pub trait AdapterWriteBackend {
    /// Authorize + durably persist one entry.
    ///
    /// # Errors
    ///
    /// Mirrors [`crate::storage::frankensqlite_adapter::FrankensqliteAdapter::write`].
    fn write(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
        value: &[u8],
    ) -> Result<WriteResult, AdapterError>;

    /// Authorize + read one entry without creating it.
    ///
    /// # Errors
    ///
    /// Mirrors [`crate::storage::frankensqlite_adapter::FrankensqliteAdapter::read`].
    fn read(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
    ) -> Result<ReadResult, AdapterError>;
}

/// The in-memory conformance model satisfies the same backend surface, so
/// telemetry and other `Send` contexts can hold the model while single-thread
/// owners (CLI, per-worker threads) use the durable backend directly.
impl AdapterWriteBackend for crate::storage::frankensqlite_adapter::FrankensqliteAdapter {
    fn write(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
        value: &[u8],
    ) -> Result<WriteResult, AdapterError> {
        self.write(caller, class, key, value)
    }

    fn read(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
    ) -> Result<ReadResult, AdapterError> {
        self.read(caller, class, key)
    }
}

impl DurableFrankensqliteAdapter {
    fn write_with_entry_limit(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
        value: &[u8],
        entry_limit: usize,
    ) -> Result<WriteResult, AdapterError> {
        check_authorization(caller, "write", class).map_err(AdapterError::AuthorizationFailed)?;
        let start = Instant::now();
        let tier = class.tier();
        let class_label = class.label();

        if key.len() > MAX_STORE_KEY_BYTES {
            return Err(self.record_failure(
                class,
                key,
                format!(
                    "key length {} bytes exceeds maximum {MAX_STORE_KEY_BYTES}",
                    key.len()
                ),
            ));
        }
        if value.len() > MAX_STORE_VALUE_BYTES {
            return Err(self.record_failure(
                class,
                key,
                format!(
                    "value length {} bytes exceeds maximum {MAX_STORE_VALUE_BYTES}",
                    value.len()
                ),
            ));
        }

        self.with_connection(|connection| {
            let failure = |reason: String| self.record_failure(class, key, reason);
            let mut tx = connection
                .transaction()
                .map_err(|err| failure(format!("begin transaction: {err}")))?;
            let identity = [
                SqliteValue::Text(class_label.into()),
                SqliteValue::Text(key.into()),
            ];
            let audit = class == PersistenceClass::AuditLog;
            if audit {
                let existing = tx
                    .query_with_params(
                        "SELECT key FROM adapter_store WHERE class = ?1 AND key = ?2;",
                        &identity,
                    )
                    .map_err(|err| failure(format!("duplicate probe failed: {err}")))?;
                if !existing.is_empty() {
                    return Err(self.record_failure(
                        class,
                        key,
                        "duplicate audit log keys violate append-only semantics",
                    ));
                }
            }

            // A mutable replacement consumes no slot. Probe by updating the
            // composite key inside this transaction, even at the entry limit.
            let [class_value, key_value] = identity;
            let row = [
                SqliteValue::Blob(value.to_vec().into()),
                SqliteValue::Text(now_rfc3339().into()),
                class_value,
                key_value,
            ];
            let updated = if audit {
                0
            } else {
                tx.execute_with_params(
                    "UPDATE adapter_store SET value = ?1, updated_at = ?2
                     WHERE class = ?3 AND key = ?4;",
                    &row,
                )
                .map_err(|err| failure(format!("update failed: {err}")))?
            };
            if updated > 1 {
                return Err(failure(format!(
                    "update matched {updated} rows for one key"
                )));
            }
            if updated == 0 {
                let counts = tx
                    .query("SELECT COUNT(*) FROM adapter_store;")
                    .map_err(|err| failure(format!("capacity probe failed: {err}")))?;
                let [count] = counts.as_slice() else {
                    return Err(failure("missing or ambiguous store entry count".into()));
                };
                let [SqliteValue::Integer(count)] = count.values() else {
                    return Err(failure("invalid store entry count".into()));
                };
                let count = usize::try_from(*count)
                    .map_err(|_| failure("store entry count out of range".into()))?;
                if count >= entry_limit {
                    return Err(failure(format!(
                        "store entry capacity {entry_limit} reached for new key"
                    )));
                }
                let inserted = tx
                    .execute_with_params(
                        "INSERT INTO adapter_store(value, updated_at, class, key)
                         VALUES (?1, ?2, ?3, ?4);",
                        &row,
                    )
                    .map_err(|err| failure(format!("insert failed: {err}")))?;
                if inserted != 1 {
                    return Err(failure(format!("store insert affected {inserted} rows")));
                }
            }

            if audit {
                // A journal entry can outlive a damaged or missing store row.
                // Its unique key must still prevent rewriting prior evidence.
                let digest = Sha256::digest(value);
                let [_, recorded_at, class_value, key_value] = row;
                let appended = tx
                    .execute_with_params(
                        "INSERT INTO adapter_audit_journal(class, key, value_sha256, recorded_at)
                         VALUES (?1, ?2, ?3, ?4);",
                        &[
                            class_value,
                            key_value,
                            SqliteValue::Text(hex::encode(digest).into()),
                            recorded_at,
                        ],
                    )
                    .map_err(|err| failure(format!("journal insert failed: {err}")))?;
                if appended != 1 {
                    return Err(failure(format!("journal insert affected {appended} rows")));
                }
            }

            // The commit is the durability boundary under WAL/FULL.
            tx.commit()
                .map_err(|err| failure(format!("commit failed: {err}")))?;
            Ok(())
        })?;

        let latency = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.write_count.fetch_add(1, Ordering::Relaxed);
        {
            let mut tier_writes = self
                .writes_by_tier
                .lock()
                .expect("adapter tier write counters lock");
            let updated = tier_writes.entry(tier).or_insert(0);
            *updated = updated.saturating_add(1);
        }
        self.emit_event(
            event_codes::FRANKENSQLITE_WRITE_SUCCESS,
            class_label,
            format!(
                "key={}, tier={tier}, latency_us={latency}",
                sanitize_log_key(key)
            ),
        );

        Ok(WriteResult {
            success: true,
            key: key.to_string(),
            persistence_class: class,
            tier,
            latency_us: latency,
        })
    }
}

impl AdapterWriteBackend for DurableFrankensqliteAdapter {
    fn write(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
        value: &[u8],
    ) -> Result<WriteResult, AdapterError> {
        self.write_with_entry_limit(caller, class, key, value, MAX_STORE_ENTRIES)
    }

    fn read(
        &mut self,
        caller: &CallerContext,
        class: PersistenceClass,
        key: &str,
    ) -> Result<ReadResult, AdapterError> {
        check_authorization(caller, "read", class).map_err(AdapterError::AuthorizationFailed)?;
        self.reads_total.fetch_add(1, Ordering::Relaxed);
        let class_column = class.label().to_string();
        let tier = class.tier();
        let found_row = self.with_connection(|connection| {
            let rows = connection
                .query_with_params(
                    "SELECT value FROM adapter_store WHERE class = ?1 AND key = ?2;",
                    &[
                        SqliteValue::Text(class_column.into()),
                        SqliteValue::Text(key.to_string().into()),
                    ],
                )
                .map_err(|err| AdapterError::ReadFailure {
                    key: key.to_string(),
                    reason: format!("query failed: {err}"),
                })?;
            Ok(rows
                .first()
                .and_then(|row| row.values().first())
                .and_then(|value| match value {
                    SqliteValue::Blob(bytes) => Some(bytes.to_vec()),
                    _ => None,
                }))
        })?;
        let cache_hit = false;
        Ok(ReadResult {
            found: found_row.is_some(),
            key: key.to_string(),
            value: found_row,
            persistence_class: class,
            tier,
            cache_hit,
        })
    }
}

impl DurableFrankensqliteAdapter {
    /// Replay the audit journal against the live store.
    ///
    /// Returns `(key, ok)` pairs; any digest mismatch marks the gate
    /// fail-closed exactly like the in-memory model.
    /// # Errors
    ///
    /// Returns [`AdapterError::WriteFailure`] when the query fails or
    /// [`AdapterError::ReadFailure`] for a malformed journal record.
    pub fn replay(&mut self) -> Result<Vec<(String, bool)>, AdapterError> {
        self.replay_count.fetch_add(1, Ordering::Relaxed);
        let pairs = self.with_connection(|connection| {
            let rows = connection
                .query(&format!(
                    "SELECT j.key, j.value_sha256, s.value
                     FROM {AUDIT_JOURNAL_TABLE} j
                     LEFT JOIN adapter_store s
                       ON s.class = j.class AND s.key = j.key
                     ORDER BY j.seq ASC;"
                ))
                .map_err(|err| AdapterError::WriteFailure {
                    key: String::new(),
                    reason: format!("replay query failed: {err}"),
                })?;
            let mut results = Vec::with_capacity(rows.len());
            for row in &rows {
                let [SqliteValue::Text(key), SqliteValue::Text(expected), value] = row.values()
                else {
                    return Err(AdapterError::ReadFailure {
                        key: String::new(),
                        reason: "malformed audit journal record".to_string(),
                    });
                };
                let ok = match value {
                    SqliteValue::Blob(bytes) => constant_time_eq_hex(
                        expected.as_str(),
                        &hex::encode(Sha256::digest(bytes.as_ref())),
                    ),
                    _ => false,
                };
                results.push((key.to_string(), ok));
            }
            Ok(results)
        })?;
        let mismatches = pairs.iter().filter(|(_, ok)| !ok).count();
        self.replay_mismatches
            .fetch_add(mismatches, Ordering::Relaxed);
        if mismatches > 0 {
            self.emit_event(
                event_codes::FRANKENSQLITE_REPLAY_MISMATCH,
                "audit_log",
                format!("{mismatches} journal entries disagree with the store"),
            );
        } else {
            self.emit_event(
                event_codes::FRANKENSQLITE_REPLAY_START,
                "audit_log",
                format!("replayed {} journal entries cleanly", pairs.len()),
            );
        }
        Ok(pairs)
    }

    /// Count surviving Tier-1 keys after reopen (crash-recovery surface).
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::WriteFailure`] when the store cannot be read.
    pub fn crash_recovery(&mut self) -> Result<usize, AdapterError> {
        self.with_connection(|connection| {
            let table = connection
                .query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'adapter_store';")
                .map_err(|err| {
                    AdapterError::WriteFailure {
                        key: String::new(),
                        reason: format!("table probe failed: {err}"),
                    }
                })?;
            if table.is_empty() {
                return Ok(0);
            }
            let rows = connection
                .query(&format!(
                    "SELECT COUNT(*) FROM adapter_store WHERE class IN ('{}', '{}');",
                    PersistenceClass::ControlState.label(),
                    PersistenceClass::AuditLog.label(),
                ))
                .map_err(|err| {
                    AdapterError::WriteFailure {
                        key: String::new(),
                        reason: format!("count failed: {err}"),
                    }
                })?;
            let count = match rows.first().and_then(|row| row.values().first()) {
                Some(SqliteValue::Integer(value)) => usize::try_from(*value).unwrap_or(0),
                _ => 0,
            };
            Ok(count)
        })
    }

    /// Current persisted schema version.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::SchemaMigrationFailed`] when unreadable.
    pub fn schema_version(&self) -> Result<i64, AdapterError> {
        self.with_connection(|connection| {
            let table = connection
                .query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'adapter_schema_versions';")
                .map_err(|err| {
                    AdapterError::SchemaMigrationFailed {
                        version: 0,
                        reason: format!("table probe failed: {err}"),
                    }
                })?;
            if table.is_empty() {
                return Ok(0);
            }
            let rows = connection
                .query("SELECT COALESCE(MAX(version), 0) FROM adapter_schema_versions;")
                .map_err(|err| {
                    AdapterError::SchemaMigrationFailed {
                        version: 0,
                        reason: format!("version query failed: {err}"),
                    }
                })?;
            match rows.first().and_then(|row| row.values().first()) {
                Some(SqliteValue::Integer(version)) => Ok(*version),
                _ => Ok(0),
            }
        })
    }

    /// Monotonic schema migration; rejects versions <= current.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::SchemaMigrationFailed`] for non-monotonic or
    /// out-of-range versions.
    pub fn migrate(&mut self, version: i64, description: &str) -> Result<(), AdapterError> {
        let current = self.schema_version()?;
        let version_u32 = u32::try_from(version).unwrap_or(u32::MAX);
        if version <= current {
            return Err(AdapterError::SchemaMigrationFailed {
                version: version_u32,
                reason: format!("migration must be monotonic; current version is {current}"),
            });
        }
        self.with_connection(|connection| {
            let mut tx =
                connection
                    .transaction()
                    .map_err(|err| AdapterError::SchemaMigrationFailed {
                        version: version_u32,
                        reason: format!("begin transaction: {err}"),
                    })?;
            tx.execute_with_params(
                "INSERT INTO adapter_schema_versions(version, applied_at, description)
                 VALUES (?1, ?2, ?3);",
                &[
                    SqliteValue::Integer(version),
                    SqliteValue::Text(now_rfc3339().into()),
                    SqliteValue::Text(description.to_string().into()),
                ],
            )
            .map_err(|err| AdapterError::SchemaMigrationFailed {
                version: version_u32,
                reason: format!("insert failed: {err}"),
            })?;
            tx.commit()
                .map_err(|err| AdapterError::SchemaMigrationFailed {
                    version: version_u32,
                    reason: format!("commit failed: {err}"),
                })
        })
    }

    /// Aggregate counters over the durable store's lifetime in this process.
    #[must_use]
    pub fn summary(&self) -> AdapterSummary {
        let writes_by_tier: std::collections::BTreeMap<String, usize> = self
            .writes_by_tier
            .lock()
            .expect("adapter tier write counters lock")
            .iter()
            .map(|(tier, count)| (tier.label().to_string(), *count))
            .collect();
        AdapterSummary {
            total_writes: self.write_count.load(Ordering::Relaxed),
            total_reads: self.reads_total.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
            replay_count: self.replay_count.load(Ordering::Relaxed),
            replay_mismatches: self.replay_mismatches.load(Ordering::Relaxed),
            audit_log_truncated: false,
            writes_by_tier,
            schema_version: u32::try_from(self.schema_version().unwrap_or(0)).unwrap_or(u32::MAX),
        }
    }

    /// Drain recorded events (bounded like the model's window).
    pub fn take_events(&self) -> Vec<AdapterEvent> {
        let mut events = self.events.lock().expect("adapter events lock");
        std::mem::take(&mut *events)
    }
}

fn constant_time_eq_hex(left: &str, right: &str) -> bool {
    use subtle::ConstantTimeEq as _;
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

fn unquote_sqlite_ident(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return String::new();
    };
    let last = if first == b'[' { b']' } else { first };
    if matches!(first, b'\'' | b'"' | b'`' | b'[')
        && trimmed.len() >= 2
        && trimmed.as_bytes().last() == Some(&last)
    {
        let delimiter = char::from(last);
        trimmed[1..trimmed.len() - 1]
            .replace(&format!("{delimiter}{delimiter}"), &delimiter.to_string())
    } else {
        trimmed.to_string()
    }
}

/// Catalog SQL can contain quoted punctuation, strings and comments. Keep
/// those opaque while locating column lists and native index definitions.
fn sqlite_schema_tokens(sql: &str) -> impl Iterator<Item = (usize, &str)> {
    let bytes = sql.as_bytes();
    let mut offset = 0;
    std::iter::from_fn(move || {
        while offset < bytes.len() {
            let start = offset;
            let first = bytes[offset];
            offset += 1;
            match first {
                b if b.is_ascii_whitespace() => continue,
                b'-' if bytes.get(offset) == Some(&b'-') => {
                    while offset < bytes.len() && bytes[offset] != b'\n' {
                        offset += 1;
                    }
                    continue;
                }
                b'/' if bytes.get(offset) == Some(&b'*') => {
                    offset = sql[offset + 1..]
                        .find("*/")
                        .map_or(bytes.len(), |end| offset + end + 3);
                    continue;
                }
                b'\'' | b'"' | b'`' | b'[' => {
                    let end = if first == b'[' { b']' } else { first };
                    while offset < bytes.len() {
                        let byte = bytes[offset];
                        offset += 1;
                        if byte == end {
                            if first != b'[' && bytes.get(offset) == Some(&end) {
                                offset += 1;
                            } else {
                                break;
                            }
                        }
                    }
                }
                b if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || !b.is_ascii() => {
                    while offset < bytes.len()
                        && (bytes[offset].is_ascii_alphanumeric()
                            || matches!(bytes[offset], b'_' | b'$')
                            || !bytes[offset].is_ascii())
                    {
                        offset += 1;
                    }
                }
                _ => {}
            }
            return Some((start, &sql[start..offset]));
        }
        None
    })
}

fn split_top_level_commas(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    for (idx, token) in sqlite_schema_tokens(body) {
        match token {
            "(" => depth = depth.saturating_add(1),
            ")" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                parts.push(body[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_ident_list_in_parens(clause: &str) -> Vec<String> {
    let mut tokens = sqlite_schema_tokens(clause);
    let Some((open, _)) = tokens.find(|(_, token)| *token == "(") else {
        return Vec::new();
    };
    let Some((close, _)) = tokens.find(|(_, token)| *token == ")") else {
        return Vec::new();
    };
    split_top_level_commas(&clause[open + 1..close])
        .into_iter()
        .map(unquote_sqlite_ident)
        .filter(|c| !c.is_empty())
        .collect()
}

fn sqlite_column_collation(column_sql: &str) -> Option<String> {
    let mut tokens = sqlite_schema_tokens(column_sql);
    let mut depth = 0_usize;
    let mut collation = None;
    while let Some((_, token)) = tokens.next() {
        match token {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            _ if depth == 0 && token.eq_ignore_ascii_case("COLLATE") => {
                collation = tokens.next().map(|(_, name)| unquote_sqlite_ident(name));
            }
            _ => {}
        }
    }
    collation
}

fn sqlite_generated_clause(column_sql: &str) -> Option<String> {
    let mut tokens = sqlite_schema_tokens(column_sql).peekable();
    let mut depth = 0_usize;
    while let Some((start, token)) = tokens.next() {
        if depth == 0
            && token.eq_ignore_ascii_case("AS")
            && tokens.peek().is_some_and(|(_, next)| *next == "(")
        {
            tokens.next();
            let mut expression_depth = 1_usize;
            while let Some((end, part)) = tokens.next() {
                match part {
                    "(" => expression_depth += 1,
                    ")" => expression_depth -= 1,
                    _ => {}
                }
                if expression_depth == 0 {
                    let mut end = end + 1;
                    if let Some((offset, mode)) = tokens.peek()
                        && (mode.eq_ignore_ascii_case("STORED")
                            || mode.eq_ignore_ascii_case("VIRTUAL"))
                    {
                        end = *offset + mode.len();
                    }
                    return Some(column_sql[start..end].to_string());
                }
            }
            return None;
        }
        match token {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

fn sqlite_index_terms(sql: &str) -> Option<&str> {
    let mut tokens = sqlite_schema_tokens(sql).filter(|(_, token)| *token != ";");
    let (start, _) = tokens.find(|(_, token)| *token == "(")?;
    let (end, last) = tokens.last()?;
    Some(&sql[start..end + last.len()])
}

fn sqlite_plain_index(terms: &str, columns: &[String]) -> bool {
    let mut tokens = sqlite_schema_tokens(terms).map(|(_, token)| token);
    for (ordinal, column) in columns.iter().enumerate() {
        if tokens.next() != Some(if ordinal == 0 { "(" } else { "," })
            || !tokens
                .next()
                .is_some_and(|token| unquote_sqlite_ident(token).eq_ignore_ascii_case(column))
        {
            return false;
        }
    }
    tokens.next() == Some(")") && tokens.next().is_none()
}

fn parse_table_from_create_sql(table_name: &str, create_sql: &str) -> sqlmodel_schema::TableInfo {
    let mut columns = Vec::new();
    let mut primary_key = Vec::new();
    let mut unique_constraints = Vec::new();
    let tokens: Vec<_> = sqlite_schema_tokens(create_sql).collect();
    let open = tokens.iter().find(|(_, token)| *token == "(");
    let close = tokens.iter().rev().find(|(_, token)| *token == ")");

    if let (Some((open, _)), Some((close, _))) = (open, close)
        && close > open
    {
        let body = &create_sql[*open + 1..*close];
        for item in split_top_level_commas(body) {
            let upper = item.to_ascii_uppercase();
            let trimmed_upper = upper.trim_start();
            if trimmed_upper.starts_with("PRIMARY KEY") {
                primary_key = parse_ident_list_in_parens(item);
                continue;
            }
            if trimmed_upper.starts_with("UNIQUE") {
                let cols = parse_ident_list_in_parens(item);
                if !cols.is_empty() {
                    unique_constraints.push(sqlmodel_schema::UniqueConstraintInfo {
                        name: None,
                        columns: cols,
                        postgres: None,
                        sqlite_key_collations: Vec::new(),
                    });
                }
                continue;
            }
            if trimmed_upper.starts_with("CONSTRAINT ") {
                if trimmed_upper.contains(" PRIMARY KEY") {
                    primary_key = parse_ident_list_in_parens(item);
                } else if trimmed_upper.contains(" UNIQUE") {
                    let cols = parse_ident_list_in_parens(item);
                    if !cols.is_empty() {
                        unique_constraints.push(sqlmodel_schema::UniqueConstraintInfo {
                            name: None,
                            columns: cols,
                            postgres: None,
                            sqlite_key_collations: Vec::new(),
                        });
                    }
                }
                continue;
            }
            if trimmed_upper.starts_with("FOREIGN KEY") || trimmed_upper.starts_with("CHECK") {
                continue;
            }

            let tokens: Vec<&str> = sqlite_schema_tokens(item).map(|(_, token)| token).collect();
            if tokens.len() < 2 {
                continue;
            }
            let col_name = unquote_sqlite_ident(tokens[0]);
            let raw_type = tokens[1].to_ascii_uppercase();
            let inline_pk = tokens.windows(2).any(|pair| {
                pair[0].eq_ignore_ascii_case("PRIMARY") && pair[1].eq_ignore_ascii_case("KEY")
            });
            let inline_auto = tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case("AUTOINCREMENT"));
            let inline_unique = tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case("UNIQUE"));
            let nullable = !tokens.windows(2).any(|pair| {
                pair[0].eq_ignore_ascii_case("NOT") && pair[1].eq_ignore_ascii_case("NULL")
            });
            if inline_pk && !primary_key.contains(&col_name) {
                primary_key.push(col_name.clone());
            }
            if inline_unique {
                unique_constraints.push(sqlmodel_schema::UniqueConstraintInfo {
                    name: None,
                    columns: vec![col_name.clone()],
                    postgres: None,
                    sqlite_key_collations: Vec::new(),
                });
            }
            columns.push(sqlmodel_schema::ColumnInfo {
                name: col_name,
                parsed_type: sqlmodel_schema::ParsedSqlType::parse(&raw_type),
                sql_type: raw_type,
                sqlite_collation: sqlite_column_collation(item),
                sqlite_generated: sqlite_generated_clause(item),
                mysql: None,
                postgres: None,
                nullable,
                default: None,
                primary_key: inline_pk,
                auto_increment: inline_auto,
                comment: None,
            });
        }
    }

    for col in &mut columns {
        if primary_key.contains(&col.name) {
            col.primary_key = true;
        }
    }
    let sqlite_autoincrement = primary_key.len() == 1
        && columns
            .iter()
            .any(|col| col.name == primary_key[0] && col.auto_increment);
    let suffix: Vec<_> = close.map_or_else(Vec::new, |(offset, _)| {
        sqlite_schema_tokens(&create_sql[*offset + 1..])
            .map(|(_, token)| token)
            .collect()
    });

    sqlmodel_schema::TableInfo {
        name: table_name.to_string(),
        columns,
        primary_key,
        foreign_keys: Vec::new(),
        unique_constraints,
        check_constraints: Vec::new(),
        indexes: Vec::new(),
        comment: None,
        sqlite_autoincrement,
        sqlite_strict: suffix
            .iter()
            .any(|token| token.eq_ignore_ascii_case("STRICT")),
        sqlite_without_rowid: suffix.windows(2).any(|pair| {
            pair[0].eq_ignore_ascii_case("WITHOUT") && pair[1].eq_ignore_ascii_case("ROWID")
        }),
        sqlite_inline_desc_pk: None,
        sqlite_conflict_policies: Default::default(),
    }
}

fn schema_metadata_error(reason: impl Into<String>) -> AdapterError {
    AdapterError::ConfigValidationFailed {
        reason: reason.into(),
    }
}

fn introspect_connection_indexes(
    connection: &Connection,
    table: &mut sqlmodel_schema::TableInfo,
) -> Result<(), AdapterError> {
    let pragma = format!(
        "PRAGMA index_list(\"{}\");",
        table.name.replace('"', "\"\"")
    );
    let rows = connection
        .query(&pragma)
        .map_err(|err| schema_metadata_error(format!("query indexes for {}: {err}", table.name)))?;
    // PRAGMA supplies constraint-backed indexes as well as standalone indexes.
    // A CREATE TABLE parser alone cannot prove that either exists.
    table.unique_constraints.clear();
    table.indexes.clear();
    for row in rows {
        let values = row.values();
        let (
            Some(SqliteValue::Text(name)),
            Some(SqliteValue::Integer(unique)),
            Some(SqliteValue::Text(origin)),
        ) = (values.get(1), values.get(2), values.get(3))
        else {
            return Err(schema_metadata_error(format!(
                "invalid index metadata for {}",
                table.name
            )));
        };
        if origin.as_ref() == "pk" {
            continue; // Ordered primary-key columns come from table_xinfo.
        }
        let constraint_backed = origin.as_ref() == "u";
        if !constraint_backed && origin.as_ref() != "c" {
            return Err(schema_metadata_error(format!(
                "unknown index origin {origin} for {}.{name}",
                table.name
            )));
        }
        let info_sql = format!("PRAGMA index_xinfo(\"{}\");", name.replace('"', "\"\""));
        let info_rows = connection.query(&info_sql).map_err(|err| {
            schema_metadata_error(format!("query index {}.{name}: {err}", table.name))
        })?;
        if info_rows.is_empty() {
            return Err(schema_metadata_error(format!(
                "missing key metadata for index {}.{name}",
                table.name
            )));
        }
        let mut ordered_columns = Vec::new();
        for info in info_rows {
            let fields = info.values();
            match fields.get(5) {
                Some(SqliteValue::Integer(0)) => continue, // Auxiliary row locator.
                Some(SqliteValue::Integer(1)) => {}
                _ => {
                    return Err(schema_metadata_error(format!(
                        "invalid key metadata for index {}.{name}",
                        table.name
                    )));
                }
            }
            let (Some(SqliteValue::Integer(ordinal)), Some(column)) =
                (fields.first(), fields.get(2))
            else {
                return Err(schema_metadata_error(format!(
                    "invalid column metadata for index {}.{name}",
                    table.name
                )));
            };
            let column = match column {
                SqliteValue::Text(column) => column.to_string(),
                SqliteValue::Null if !constraint_backed => continue, // Expression retained below.
                _ => {
                    return Err(schema_metadata_error(format!(
                        "invalid key column for index {}.{name}",
                        table.name
                    )));
                }
            };
            let Some(SqliteValue::Text(collation)) = fields.get(4) else {
                return Err(schema_metadata_error(format!(
                    "missing collation for index {}.{name}",
                    table.name
                )));
            };
            let inherited = if constraint_backed {
                table
                    .column(&column)
                    .and_then(|column| column.sqlite_collation.as_deref())
                    .unwrap_or("BINARY")
            } else {
                "BINARY"
            };
            let collation =
                (!collation.eq_ignore_ascii_case(inherited)).then(|| collation.to_string());
            ordered_columns.push((*ordinal, column, collation));
        }
        ordered_columns.sort_by_key(|(ordinal, _, _)| *ordinal);
        let (columns, mut sqlite_key_collations): (Vec<_>, Vec<_>) = ordered_columns
            .into_iter()
            .map(|(_, column, collation)| (column, collation))
            .unzip();
        if sqlite_key_collations.iter().all(Option::is_none) {
            sqlite_key_collations.clear();
        }
        if constraint_backed {
            if *unique == 0 || columns.is_empty() {
                return Err(schema_metadata_error(format!(
                    "invalid unique constraint {}.{name}",
                    table.name
                )));
            }
            table
                .unique_constraints
                .push(sqlmodel_schema::UniqueConstraintInfo {
                    name: Some(name.to_string()),
                    columns,
                    postgres: None,
                    sqlite_key_collations,
                });
            continue;
        }

        let definitions = connection
            .query_with_params(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1;",
                &[SqliteValue::Text(name.clone())],
            )
            .map_err(|err| {
                schema_metadata_error(format!(
                    "query index definition {}.{name}: {err}",
                    table.name
                ))
            })?;
        let definition = match definitions.as_slice() {
            [definition] => match definition.values() {
                [SqliteValue::Text(sql)] => sql,
                _ => {
                    return Err(schema_metadata_error(format!(
                        "invalid index definition {}.{name}",
                        table.name
                    )));
                }
            },
            _ => {
                return Err(schema_metadata_error(format!(
                    "missing index definition {}.{name}",
                    table.name
                )));
            }
        };
        let terms = sqlite_index_terms(definition).ok_or_else(|| {
            schema_metadata_error(format!("missing index terms {}.{name}", table.name))
        })?;
        // The pinned fsqlite index_list implementation reports partial=0 even
        // for partial indexes, so preserve catalog predicates and expressions.
        let sqlite_terms = (!sqlite_plain_index(terms, &columns)).then(|| terms.to_string());
        table.indexes.push(sqlmodel_schema::IndexInfo {
            name: name.to_string(),
            columns,
            native_terms: None,
            sqlite_terms,
            sqlite_key_collations,
            unique: *unique != 0,
            index_type: None,
            primary: false,
        });
    }
    Ok(())
}

fn introspect_connection_schema(
    connection: &Connection,
) -> Result<sqlmodel_schema::DatabaseSchema, AdapterError> {
    let mut schema = sqlmodel_schema::DatabaseSchema::new(sqlmodel_schema::Dialect::Sqlite);
    let table_rows = connection
        .query(
            "SELECT name, sql FROM sqlite_master
             WHERE type = 'table' AND name NOT GLOB 'sqlite_*'
             ORDER BY name ASC;",
        )
        .map_err(|err| schema_metadata_error(format!("query sqlite_master tables: {err}")))?;

    for row in table_rows {
        let [SqliteValue::Text(name), SqliteValue::Text(create_sql)] = row.values() else {
            return Err(schema_metadata_error(
                "invalid sqlite_master table metadata",
            ));
        };
        let mut table_info = parse_table_from_create_sql(name.as_ref(), create_sql.as_ref());
        let pragma_sql = format!("PRAGMA table_xinfo(\"{}\");", name.replace('"', "\"\""));
        let pragma_rows = connection.query(&pragma_sql).map_err(|err| {
            schema_metadata_error(format!("query column metadata for {name}: {err}"))
        })?;
        if pragma_rows.is_empty() {
            return Err(schema_metadata_error(format!(
                "missing column metadata for {name}"
            )));
        }
        let mut pragma_cols = Vec::with_capacity(pragma_rows.len());
        let mut pk_ordered = Vec::new();
        for p_row in pragma_rows {
            let [
                SqliteValue::Integer(_),
                SqliteValue::Text(col_name),
                SqliteValue::Text(col_type),
                SqliteValue::Integer(notnull),
                default,
                SqliteValue::Integer(pk_ord),
                SqliteValue::Integer(hidden),
            ] = p_row.values()
            else {
                return Err(schema_metadata_error(format!(
                    "invalid column metadata for {name}"
                )));
            };
            let default = match default {
                SqliteValue::Null => None,
                SqliteValue::Text(value) => Some(value.to_string()),
                _ => {
                    return Err(schema_metadata_error(format!(
                        "invalid default for {name}.{col_name}"
                    )));
                }
            };
            if *pk_ord > 0 {
                pk_ordered.push((*pk_ord, col_name.to_string()));
            }
            let parsed = table_info.column(col_name.as_ref());
            let auto_increment = parsed.is_some_and(|column| column.auto_increment);
            let sqlite_collation = parsed.and_then(|column| column.sqlite_collation.clone());
            let sqlite_generated = match hidden {
                0 => None,
                2 | 3 => Some(
                    parsed
                        .and_then(|column| column.sqlite_generated.clone())
                        .ok_or_else(|| {
                            schema_metadata_error(format!(
                                "missing generated expression for {name}.{col_name}"
                            ))
                        })?,
                ),
                _ => {
                    return Err(schema_metadata_error(format!(
                        "unsupported hidden column {name}.{col_name}"
                    )));
                }
            };
            let col_type = col_type.to_ascii_uppercase();
            pragma_cols.push(sqlmodel_schema::ColumnInfo {
                name: col_name.to_string(),
                parsed_type: sqlmodel_schema::ParsedSqlType::parse(&col_type),
                sql_type: col_type,
                sqlite_collation,
                sqlite_generated,
                mysql: None,
                postgres: None,
                nullable: *notnull == 0,
                default,
                primary_key: *pk_ord > 0,
                auto_increment,
                comment: None,
            });
        }
        pk_ordered.sort_by_key(|(ordinal, _)| *ordinal);
        table_info.columns = pragma_cols;
        table_info.primary_key = pk_ordered.into_iter().map(|(_, column)| column).collect();
        introspect_connection_indexes(connection, &mut table_info)?;
        schema.tables.insert(name.to_string(), table_info);
    }
    Ok(schema)
}

#[cfg(test)]
mod sqlmodel_schema_tests {
    use super::*;
    use crate::storage::frankensqlite_adapter::PersistenceClass;

    fn assert_tier1_pragmas(connection: &Connection) {
        for (sql, expected) in [
            ("PRAGMA journal_mode;", SqliteValue::Text("wal".into())),
            ("PRAGMA synchronous;", SqliteValue::Text("FULL".into())),
            ("PRAGMA busy_timeout;", SqliteValue::Integer(5000)),
        ] {
            let rows = connection.query(sql).expect("read connection pragma");
            assert_eq!(rows.len(), 1, "{sql}");
            assert_eq!(rows[0].values(), &[expected], "{sql}");
        }
    }

    #[test]
    fn tier1_repairs_nondefault_settings_and_reopens_a_committed_file() {
        let dir = tempfile::tempdir().expect("private store");
        let path = dir.path().join("evidence.db");
        let connection = open_tier1_connection(&path).expect("create");
        assert_tier1_pragmas(&connection);
        connection
            .query("PRAGMA journal_mode=DELETE;")
            .expect("switch journal");
        connection
            .query("PRAGMA busy_timeout=37;")
            .expect("change timeout");
        connection
            .query("PRAGMA synchronous=NORMAL;")
            .expect("change sync");
        {
            let changed = connection.pragma_state();
            assert_eq!(changed.journal_mode, "delete");
            assert_eq!(changed.busy_timeout_ms, 37);
            assert_eq!(changed.synchronous, "NORMAL");
        }
        configure_tier1_connection(&connection).expect("restore tier 1");
        assert_tier1_pragmas(&connection);
        {
            let mut tx = connection.transaction().expect("begin");
            tx.execute("CREATE TABLE sample (n INTEGER PRIMARY KEY);")
                .expect("schema");
            tx.execute("INSERT INTO sample VALUES (19);")
                .expect("insert");
            tx.commit().expect("commit");
        }
        drop(connection);
        let reopened = open_tier1_connection(&path).expect("reopen");
        assert_tier1_pragmas(&reopened);
        let rows = reopened
            .query("SELECT n FROM sample;")
            .expect("read committed row");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values(), &[SqliteValue::Integer(19)]);
    }

    #[test]
    fn tier1_refuses_connections_that_cannot_provide_durable_wal() {
        for name in ["", ":memory:"] {
            assert!(matches!(
                open_tier1_connection(Path::new(name)),
                Err(err) if err.kind() == io::ErrorKind::InvalidInput
            ));
        }
        let memory = Connection::open(":memory:").expect("in-memory database");
        assert!(configure_tier1_connection(&memory).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn durable_paths_cannot_create_a_database_at_a_lossy_alias() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().expect("private store");
        let path = dir
            .path()
            .join(std::ffi::OsStr::from_bytes(b"store-\xff.db"));
        let alias = dir.path().join("store-\u{fffd}.db");
        assert!(matches!(
            DurableFrankensqliteAdapter::new(&path),
            Err(AdapterError::ConfigValidationFailed { .. })
        ));
        assert!(!path.exists());
        assert!(!alias.exists());
        let valid =
            DurableFrankensqliteAdapter::new(&alias).expect("explicit replacement character");
        assert_eq!(valid.db_path(), alias);
        assert!(alias.is_file());
    }

    #[test]
    fn durable_full_store_replaces_only_the_requested_mutable_key() {
        let dir = tempfile::tempdir().expect("private store");
        let path = dir.path().join("telemetry.db");
        let caller = CallerContext::system("storage", "capacity");
        let mut adapter = DurableFrankensqliteAdapter::new(&path).expect("open");
        let audit = PersistenceClass::AuditLog;
        let control = PersistenceClass::ControlState;
        let snapshot = PersistenceClass::Snapshot;
        // Use the real transaction with a small limit so this probe needs
        // only three WAL commits to reach the last slot.
        for (class, value) in [(audit, b"a"), (control, b"b"), (snapshot, b"c")] {
            adapter
                .write_with_entry_limit(&caller, class, "shared", value, 3)
                .expect("one new slot per class");
        }
        for (class, key) in [
            (PersistenceClass::Cache, "shared"),
            (control, "other"),
            (audit, "other"),
        ] {
            assert!(matches!(
                adapter.write_with_entry_limit(&caller, class, key, b"too many", 3),
                Err(AdapterError::WriteFailure { reason, .. })
                    if reason.contains("capacity 3 reached")
            ));
        }
        assert!(matches!(
            adapter.write_with_entry_limit(&caller, audit, "shared", b"changed", 3),
            Err(AdapterError::WriteFailure { reason, .. }) if reason.contains("append-only")
        ));
        for _ in 0..2 {
            adapter
                .write_with_entry_limit(&caller, control, "shared", b"new", 3)
                .expect("mutable update and same-value retry need no slot");
        }
        let summary = adapter.summary();
        assert_eq!(summary.total_writes, 5);
        assert_eq!(summary.write_failures, 4);
        drop(adapter);

        let mut reopened = DurableFrankensqliteAdapter::new(&path).expect("reopen");
        for (class, value) in [
            (audit, b"a".as_slice()),
            (control, b"new"),
            (snapshot, b"c"),
        ] {
            let result = reopened.read(&caller, class, "shared").expect("read");
            assert_eq!(result.value.as_deref(), Some(value));
        }
        assert_eq!(reopened.crash_recovery().unwrap(), 2);
        assert_eq!(reopened.replay().unwrap(), [("shared".to_string(), true)]);
        assert!(!reopened.read(&caller, control, "other").unwrap().found);
    }

    fn seed_journal_only(adapter: &DurableFrankensqliteAdapter, digest: SqliteValue) {
        adapter
            .with_connection(|conn| {
                let mut tx = conn.transaction().expect("begin seeding journal");
                tx.execute_with_params(
                    "INSERT INTO adapter_audit_journal(class, key, value_sha256, recorded_at)
                     VALUES ('audit_log', 'orphan', ?1, '2026-01-01T00:00:00Z');",
                    &[digest],
                )
                .expect("seed evidence without a corresponding data row");
                tx.commit().expect("persist journal");
                Ok(())
            })
            .expect("seed journal");
    }

    #[test]
    fn durable_orphaned_audit_commitment_survives_rejected_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("telemetry.db");
        let mut adapter = DurableFrankensqliteAdapter::new(&path).unwrap();
        let caller = CallerContext::system("storage", "audit");
        let audit = PersistenceClass::AuditLog;
        let digest = hex::encode(Sha256::digest(b"original"));
        seed_journal_only(&adapter, SqliteValue::Text(digest.clone().into()));
        assert_eq!(adapter.replay().unwrap(), [("orphan".to_owned(), false)]);
        assert!(matches!(
            adapter.write(&caller, audit, "orphan", b"replacement"),
            Err(AdapterError::WriteFailure { key, .. }) if key == "orphan"
        ));
        assert_eq!(adapter.summary().write_failures, 1);
        assert!(!adapter.read(&caller, audit, "orphan").unwrap().found);
        adapter
            .write(&caller, audit, "valid", b"next")
            .expect("the preceding transaction rolled back");
        drop(adapter);
        let mut reopened = DurableFrankensqliteAdapter::new(&path).unwrap();
        assert_eq!(
            reopened.replay().unwrap(),
            [("orphan".to_owned(), false), ("valid".to_owned(), true)]
        );
        reopened
            .with_connection(|conn| {
                let rows = conn
                    .query("SELECT value_sha256 FROM adapter_audit_journal WHERE key = 'orphan';")
                    .unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].values(), [SqliteValue::Text(digest.into())]);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn durable_replay_cannot_drop_malformed_evidence_or_match_missing_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut missing = DurableFrankensqliteAdapter::new(dir.path().join("missing.db")).unwrap();
        seed_journal_only(&missing, SqliteValue::Text("".into()));
        assert_eq!(missing.replay().unwrap(), [("orphan".to_owned(), false)]);
        assert_eq!(missing.summary().replay_mismatches, 1);

        let mut malformed =
            DurableFrankensqliteAdapter::new(dir.path().join("malformed.db")).unwrap();
        seed_journal_only(&malformed, SqliteValue::Blob(vec![0xff; 32].into()));
        assert!(matches!(
            malformed.replay(),
            Err(AdapterError::ReadFailure { reason, .. }) if reason.contains("malformed")
        ));
    }

    #[test]
    fn durable_adapter_sqlmodel_ddl_roundtrips_and_reopens_drift_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("telemetry.db");

        let mut adapter = DurableFrankensqliteAdapter::new(&db_path).expect("open adapter");
        let audit = adapter.audit_live_schema().expect("audit live schema");
        assert!(
            audit.is_drift_free,
            "unexpected schema drift on newly created telemetry.db: {:?}",
            audit.operations_summary
        );
        assert_eq!(
            audit.event_code,
            crate::storage::models::EVENT_SQLMODEL_ROUND_TRIP_PASS
        );

        let caller = CallerContext::system("durable_adapter::test", "trace-sqlmodel-test");
        adapter
            .write(&caller, PersistenceClass::AuditLog, "entry-1", b"payload-1")
            .expect("write audit entry");
        drop(adapter);

        let mut reopened = DurableFrankensqliteAdapter::new(&db_path).expect("reopen adapter");
        let reopened_audit = reopened.audit_live_schema().expect("audit reopened schema");
        assert!(reopened_audit.is_drift_free);
        assert_eq!(
            reopened.replay().expect("replay"),
            vec![("entry-1".to_string(), true)]
        );
    }

    #[test]
    fn durable_adapter_audit_live_schema_flags_rogue_table_drift() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("telemetry.db");
        let adapter = DurableFrankensqliteAdapter::new(&db_path).expect("open adapter");
        adapter
            .with_connection(|conn| {
                conn.execute("CREATE TABLE rogue_drift_probe (id TEXT PRIMARY KEY);")
                    .map_err(|err| AdapterError::WriteFailure {
                        key: String::new(),
                        reason: err.to_string(),
                    })?;
                Ok(())
            })
            .expect("inject rogue table");

        let audit = adapter.audit_live_schema().expect("audit drifted schema");
        assert!(!audit.is_drift_free);
        assert_eq!(
            audit.event_code,
            crate::storage::models::EVENT_SQLMODEL_SCHEMA_DRIFT_DETECTED
        );
        assert!(
            audit
                .operations_summary
                .iter()
                .any(|op| op == "unexpected_table:rogue_drift_probe")
        );
    }
}
