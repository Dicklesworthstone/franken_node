//! Durable frankensqlite-backed sink for evidence-ledger entries
//! (bd-reality-20260820-w0fc6.3).
//!
//! [`crate::observability::evidence_ledger`] keeps a bounded in-memory ring
//! buffer whose only previous durable escape was lab-mode JSONL spill. This
//! module provides the production sink: every spilled entry line lands in a
//! WAL-database (`journal_mode=WAL`, `synchronous=FULL`) inside an explicit
//! committed transaction, because on published fsqlite 0.1.19 only COMMITTED
//! transactions survive process death (the retained-autocommit overlay dies
//! with the process — proven by the fleet transport's cross-process SIGABRT
//! test).
//!
//! Framing contract: the sink implements [`std::io::Write`], so it plugs into
//! `LabSpillMode::new`'s generic-writer slot unchanged. Spill writes emit one
//! compact JSON object per entry followed by `\n`; the sink buffers incoming
//! fragments and commits exactly one row per completed line, preserving the
//! append order. A trailing fragment without a newline is not an entry and is
//! discarded when the writer closes.
//!
//! Legacy migration: the historical spill files under `.franken-node/state/`
//! remain readable exactly once via
//! [`DurableEvidenceLedger::import_legacy_spill`]; deleting the database rolls
//! back to them.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use fsqlite::compat::TransactionExt;
use fsqlite::{Connection, SqliteValue};

use crate::observability::evidence_ledger::{
    EvidenceEntry, evidence_entry_hash_hex, sign_chained_evidence_entry,
};
use crate::storage::durable_adapter::open_tier1_connection;

/// Historical spill-file candidates, oldest convention first. Shared with the
/// ops metrics readers so legacy counting and one-time import agree.
pub const LEGACY_SPILL_FILE_CANDIDATES: &[&str] = &[
    "evidence_spill.jsonl",
    "durable_evidence_spill.jsonl",
    "spill.jsonl",
];

const EVIDENCE_DB_FILE: &str = "evidence-ledger.db";
const EVIDENCE_DB_SCHEMA_VERSION: &str = "franken-node/evidence-ledger-durable-store/v1";
const META_KEY_SCHEMA_VERSION: &str = "schema_version";
const META_KEY_LEGACY_SPILL_IMPORT: &str = "legacy_spill_import";

/// Database path backing the state directory's evidence ledger.
#[must_use]
pub fn durable_store_path(state_dir: &Path) -> PathBuf {
    state_dir.join(EVIDENCE_DB_FILE)
}

fn ensure_schema(connection: &Connection) -> io::Result<()> {
    // Opening an up-to-date store must not write: every `run` opens the
    // ledger, and a committed schema write costs a synchronous=FULL commit
    // (an fsync) before the entry's own commit.
    if schema_is_current(connection) {
        return Ok(());
    }
    let mut tx = connection
        .transaction()
        .map_err(|err| io::Error::other(format!("begin schema transaction: {err}")))?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS evidence_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence_entries (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT NOT NULL,
            entry_json TEXT NOT NULL
        );",
    )
    .map_err(|err| io::Error::other(format!("ensure schema: {err}")))?;
    tx.execute_with_params(
        "INSERT INTO evidence_meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        &[
            SqliteValue::Text(META_KEY_SCHEMA_VERSION.into()),
            SqliteValue::Text(EVIDENCE_DB_SCHEMA_VERSION.into()),
        ],
    )
    .map_err(|err| io::Error::other(format!("record schema version: {err}")))?;
    tx.commit()
        .map_err(|err| io::Error::other(format!("commit schema: {err}")))
}

/// Whether both tables exist and the recorded schema version is current. A
/// missing table or any read error answers `false`, so `ensure_schema` runs.
fn schema_is_current(connection: &Connection) -> bool {
    let Ok(rows) = connection.query_with_params(
        "SELECT value FROM evidence_meta WHERE key = ?1;",
        &[SqliteValue::Text(META_KEY_SCHEMA_VERSION.into())],
    ) else {
        return false;
    };
    let version_is_current = matches!(
        rows.first().and_then(|row| row.values().first()),
        Some(SqliteValue::Text(version)) if version.to_string() == EVIDENCE_DB_SCHEMA_VERSION
    );
    version_is_current
        && connection
            .query(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'evidence_entries';",
            )
            .is_ok_and(|rows| !rows.is_empty())
}

/// Pre-opened Tier-1 connection to an already-existing `evidence-ledger.db`,
/// validated against `(dev, ino, len, mtime)` of both the database and WAL
/// files before reuse so concurrent writers can never cause a stale chain-head
/// read. Allows `franken-node run` to overlap SQLite open + WAL index load with
/// guest worker execution.
pub struct PreopenedEvidenceLedger {
    state_dir: PathBuf,
    db_path: PathBuf,
    wal_path: PathBuf,
    connection: Connection,
    db_fp: FileFingerprint,
    wal_fp: FileFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    exists: bool,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

impl FileFingerprint {
    /// True when both snapshots describe the same regular file inode and byte
    /// length. `fsqlite::Connection::open` (and any non-WAL -> WAL transition)
    /// may rewrite page 1 in place during open (updating `.db` `mtime` without
    /// touching `-wal` or length), so open-time validation checks identity+length
    /// on `.db` alongside an exact full fingerprint match on `-wal`.
    fn same_identity_and_len(&self, other: &Self) -> bool {
        #[cfg(unix)]
        let same_inode = self.dev == other.dev && self.ino == other.ino;
        #[cfg(not(unix))]
        let same_inode = true;
        self.exists && other.exists && same_inode && self.len == other.len
    }
}

fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            let mtime = meta
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?;
            Some(FileFingerprint {
                exists: true,
                #[cfg(unix)]
                dev: {
                    use std::os::unix::fs::MetadataExt as _;
                    meta.dev()
                },
                #[cfg(unix)]
                ino: {
                    use std::os::unix::fs::MetadataExt as _;
                    meta.ino()
                },
                len: meta.len(),
                mtime_secs: mtime.as_secs(),
                mtime_nanos: mtime.subsec_nanos(),
            })
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some(FileFingerprint {
            exists: false,
            #[cfg(unix)]
            dev: 0,
            #[cfg(unix)]
            ino: 0,
            len: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
        }),
        _ => None,
    }
}

impl PreopenedEvidenceLedger {
    /// Open `evidence-ledger.db` only when it already exists as a regular file
    /// on disk. Never creates directories or files, so refused runs have zero
    /// side effects. Snapshots `(dev, ino, len, mtime)` before and after open
    /// and discards the handle if either `.db` or `-wal` changed during open.
    #[must_use]
    pub fn open_existing_if_present(state_dir: &Path) -> Option<Self> {
        let db_path = durable_store_path(state_dir);
        let db_fp_before = file_fingerprint(&db_path)?;
        if !db_fp_before.exists {
            return None;
        }
        let wal_path = state_dir.join(format!("{EVIDENCE_DB_FILE}-wal"));
        let wal_fp_before = file_fingerprint(&wal_path)?;
        let connection = open_tier1_connection(&db_path).ok()?;
        let db_fp_after = file_fingerprint(&db_path)?;
        let wal_fp_after = file_fingerprint(&wal_path)?;
        if !db_fp_before.same_identity_and_len(&db_fp_after) || wal_fp_before != wal_fp_after {
            return None;
        }
        Some(Self {
            state_dir: state_dir.to_path_buf(),
            db_path,
            wal_path,
            connection,
            db_fp: db_fp_after,
            wal_fp: wal_fp_after,
        })
    }

    fn is_fresh(&self, state_dir: &Path) -> bool {
        self.state_dir == state_dir
            && file_fingerprint(&self.db_path).as_ref() == Some(&self.db_fp)
            && file_fingerprint(&self.wal_path).as_ref() == Some(&self.wal_fp)
    }
}

/// Sign in place. Only a committed insert returns true. A missing or older
/// schema leaves the entry with the caller for the normal initialization path.
fn try_append_signed_chained_fast(
    state_dir: &Path,
    connection: &Connection,
    entry: &mut EvidenceEntry,
    signing_key: &SigningKey,
) -> io::Result<bool> {
    let mut tx = connection
        .transaction()
        .map_err(|err| io::Error::other(format!("begin entry transaction: {err}")))?;
    let Ok(rows) = tx.query_with_params(
        "SELECT
            (SELECT value FROM evidence_meta WHERE key = ?1),
            (SELECT entry_json FROM evidence_entries ORDER BY seq DESC LIMIT 1);",
        &[SqliteValue::Text(META_KEY_SCHEMA_VERSION.into())],
    ) else {
        return Ok(false);
    };
    let Some([version_val, prev_val]) = rows.first().map(|row| row.values()) else {
        return Ok(false);
    };
    let schema_current = matches!(
        version_val,
        SqliteValue::Text(version) if version.to_string() == EVIDENCE_DB_SCHEMA_VERSION
    );
    if !schema_current {
        return Ok(false);
    }
    entry.prev_entry_hash = match prev_val {
        SqliteValue::Text(previous_json) => {
            let previous: EvidenceEntry =
                serde_json::from_str(previous_json.as_ref()).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("newest stored row is not an evidence entry: {err}"),
                    )
                })?;
            evidence_entry_hash_hex(&previous)
        }
        SqliteValue::Null => String::new(),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "newest stored row is not a text evidence entry; refusing to reset the chain",
            ));
        }
    };
    sign_chained_evidence_entry(entry, signing_key);
    let entry_json = serde_json::to_string(entry)
        .map_err(|err| io::Error::other(format!("encode entry: {err}")))?;
    tx.execute_with_params(
        "INSERT INTO evidence_entries(recorded_at, entry_json) VALUES (?1, ?2);",
        &[
            SqliteValue::Text(chrono::Utc::now().to_rfc3339().into()),
            SqliteValue::Text(entry_json.into()),
        ],
    )
    .map_err(|err| io::Error::other(format!("insert entry: {err}")))?;
    tx.commit()
        .map_err(|err| io::Error::other(format!("commit entry: {err}")))?;
    drop(tx);
    // Keep the WAL bounded so subsequent opens do not replay hundreds of
    // frames on every `franken-node run`. `TRUNCATE` resets `-wal` to 0 bytes
    // when idle and returns `busy=1` non-blockingly under fsqlite if another
    // transaction is open.
    const WAL_CHECKPOINT_THRESHOLD_BYTES: u64 = 256 * 1024;
    let wal_path = state_dir.join(format!("{EVIDENCE_DB_FILE}-wal"));
    if std::fs::symlink_metadata(&wal_path)
        .is_ok_and(|meta| meta.is_file() && meta.len() >= WAL_CHECKPOINT_THRESHOLD_BYTES)
    {
        let _ = connection.query("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(true)
}

/// Durable WAL-backed evidence ledger store.
pub struct DurableEvidenceLedger {
    db_path: PathBuf,
    state_dir: PathBuf,
    connection: Mutex<Option<Connection>>,
}

impl DurableEvidenceLedger {
    /// Open (creating if needed) the durable store under `state_dir`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the directory or database cannot be opened
    /// with the Tier-1 durability pragmas.
    pub fn open(state_dir: impl Into<PathBuf>) -> io::Result<Self> {
        let state_dir = state_dir.into();
        if !state_dir.is_dir() {
            std::fs::create_dir_all(&state_dir)?;
        }
        let db_path = durable_store_path(&state_dir);
        let connection = open_tier1_connection(&db_path)?;
        ensure_schema(&connection)?;
        Ok(Self {
            db_path,
            state_dir,
            connection: Mutex::new(Some(connection)),
        })
    }

    /// Open `state_dir`'s durable evidence ledger and append one signed,
    /// hash-chained entry in a single transaction on already-initialized
    /// stores, avoiding separate pre-transaction schema probe round-trips on
    /// every `franken-node run`. Falls back to [`ensure_schema`] when the
    /// database is new or missing a table.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the directory or database cannot be opened,
    /// the newest stored row is not an evidence entry, or the transaction fails.
    pub fn append_signed_chained_in(
        state_dir: impl Into<PathBuf>,
        entry: EvidenceEntry,
        signing_key: &SigningKey,
    ) -> io::Result<EvidenceEntry> {
        Self::append_signed_chained_in_with_preopened(state_dir, entry, signing_key, None)
    }

    /// Append one signed, hash-chained entry using an optional pre-opened
    /// connection when both `.db` and `-wal` are unchanged since open; falls
    /// back to a fresh open on any concurrent modification or conflict.
    ///
    /// # Errors
    ///
    /// Same as [`Self::append_signed_chained_in`].
    pub fn append_signed_chained_in_with_preopened(
        state_dir: impl Into<PathBuf>,
        mut entry: EvidenceEntry,
        signing_key: &SigningKey,
        preopened: Option<PreopenedEvidenceLedger>,
    ) -> io::Result<EvidenceEntry> {
        let state_dir = state_dir.into();
        // A failed attempt can only change the predecessor and signature.
        // Both append paths replace those fields from the new transaction's
        // head before inserting, so even a retry can keep the original payload.
        if let Some(preopened) = preopened
            && preopened.is_fresh(&state_dir)
            && let Ok(true) = try_append_signed_chained_fast(
                &state_dir,
                &preopened.connection,
                &mut entry,
                signing_key,
            )
        {
            return Ok(entry);
        }
        if !state_dir.is_dir() {
            std::fs::create_dir_all(&state_dir)?;
        }
        let db_path = durable_store_path(&state_dir);
        let connection = open_tier1_connection(&db_path)?;
        if try_append_signed_chained_fast(&state_dir, &connection, &mut entry, signing_key)? {
            return Ok(entry);
        }
        ensure_schema(&connection)?;
        let ledger = Self {
            db_path,
            state_dir,
            connection: Mutex::new(Some(connection)),
        };
        ledger.append_signed_chained(entry, signing_key)
    }

    /// Conventional project location `.franken-node/state/` under `project_root`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    pub fn open_default(project_root: &Path) -> io::Result<Self> {
        Self::open(project_root.join(".franken-node/state"))
    }

    /// Path of the underlying database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Append one already-encoded entry payload durably.
    ///
    /// The payload must be valid JSON; it is stored verbatim so readers can
    /// reconstruct byte-stable entries. Each call commits one transaction.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the payload is not valid UTF-8 JSON or the
    /// transaction fails.
    pub fn append_json(&self, entry_json: &str) -> io::Result<()> {
        if serde_json::from_str::<serde_json::Value>(entry_json).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "evidence entry payload is not valid JSON",
            ));
        }
        self.with_connection(|connection| {
            let mut tx = connection
                .transaction()
                .map_err(|err| io::Error::other(format!("begin entry transaction: {err}")))?;
            tx.execute_with_params(
                "INSERT INTO evidence_entries(recorded_at, entry_json) VALUES (?1, ?2);",
                &[
                    SqliteValue::Text(chrono::Utc::now().to_rfc3339().into()),
                    SqliteValue::Text(entry_json.to_string().into()),
                ],
            )
            .map_err(|err| io::Error::other(format!("insert entry: {err}")))?;
            tx.commit()
                .map_err(|err| io::Error::other(format!("commit entry: {err}")))
        })
    }

    /// Link `entry` to the newest stored entry (`prev_entry_hash`), sign its
    /// contents and exact predecessor with the `chain-v1` contract, and append
    /// it, all inside one committed transaction so concurrent appenders cannot
    /// fork the chain. Returns the entry as stored. Existing legacy entries
    /// remain unchanged and individually verifiable; appending does not upgrade
    /// their unauthenticated predecessor links.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the newest stored row is not an evidence
    /// entry, or the transaction fails.
    pub fn append_signed_chained(
        &self,
        mut entry: EvidenceEntry,
        signing_key: &SigningKey,
    ) -> io::Result<EvidenceEntry> {
        self.with_connection(|connection| {
            let mut tx = connection
                .transaction()
                .map_err(|err| io::Error::other(format!("begin entry transaction: {err}")))?;
            let rows = connection
                .query("SELECT entry_json FROM evidence_entries ORDER BY seq DESC LIMIT 1;")
                .map_err(|err| io::Error::other(format!("read chain head: {err}")))?;
            entry.prev_entry_hash = match rows.first().map(|row| row.values().first()) {
                Some(Some(SqliteValue::Text(previous_json))) => {
                    let previous: EvidenceEntry = serde_json::from_str(previous_json.as_ref())
                        .map_err(|err| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("newest stored row is not an evidence entry: {err}"),
                            )
                        })?;
                    evidence_entry_hash_hex(&previous)
                }
                None => String::new(),
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "newest stored row is not a text evidence entry; refusing to reset the chain",
                    ));
                }
            };
            sign_chained_evidence_entry(&mut entry, signing_key);
            let entry_json = serde_json::to_string(&entry)
                .map_err(|err| io::Error::other(format!("encode entry: {err}")))?;
            tx.execute_with_params(
                "INSERT INTO evidence_entries(recorded_at, entry_json) VALUES (?1, ?2);",
                &[
                    SqliteValue::Text(chrono::Utc::now().to_rfc3339().into()),
                    SqliteValue::Text(entry_json.into()),
                ],
            )
            .map_err(|err| io::Error::other(format!("insert entry: {err}")))?;
            tx.commit()
                .map_err(|err| io::Error::other(format!("commit entry: {err}")))?;
            Ok(entry)
        })
    }

    /// Every stored entry payload, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the store cannot be read.
    pub fn entries_json(&self) -> io::Result<Vec<String>> {
        self.with_connection(|connection| {
            let rows = connection
                .query("SELECT entry_json FROM evidence_entries ORDER BY seq ASC;")
                .map_err(|err| io::Error::other(format!("read entries: {err}")))?;
            Ok(rows
                .iter()
                .filter_map(|row| match row.values().first() {
                    Some(SqliteValue::Text(json)) => Some(json.to_string()),
                    _ => None,
                })
                .collect())
        })
    }

    /// Number of durably stored entries.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the store cannot be read.
    pub fn count(&self) -> io::Result<u64> {
        self.with_connection(count_entries)
    }

    /// Newest stored `recorded_at` timestamp, if any entries exist.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the store cannot be read.
    pub fn latest_recorded_at(&self) -> io::Result<Option<String>> {
        self.with_connection(|connection| {
            let rows = connection
                .query("SELECT MAX(recorded_at) FROM evidence_entries;")
                .map_err(|err| io::Error::other(format!("latest timestamp: {err}")))?;
            Ok(rows
                .first()
                .and_then(|row| row.values().first())
                .and_then(|value| match value {
                    SqliteValue::Text(text) => Some(text.to_string()),
                    _ => None,
                }))
        })
    }

    /// Import legacy JSONL spill files once, guarded by a meta marker.
    ///
    /// Files are read in [`LEGACY_SPILL_FILE_CANDIDATES`] order and their
    /// non-empty lines inserted in order, one transaction per line so a crash
    /// mid-import resumes instead of duplicating.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when a readable line is not valid UTF-8 JSON or a
    /// transaction fails.
    pub fn import_legacy_spill(&self) -> io::Result<u64> {
        let already_imported = self.meta_marker_set(META_KEY_LEGACY_SPILL_IMPORT)?;
        if already_imported {
            return Ok(0);
        }
        let mut imported = 0_u64;
        for candidate in LEGACY_SPILL_FILE_CANDIDATES {
            let path = self.state_dir.join(candidate);
            if !path.is_file() {
                continue;
            }
            let raw = std::fs::read_to_string(&path)
                .map_err(|err| io::Error::other(format!("read {}: {err}", path.display())))?;
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                self.append_json(line)?;
                imported += 1;
            }
        }
        self.set_meta_marker(META_KEY_LEGACY_SPILL_IMPORT, &format!("{imported} records"))?;
        Ok(imported)
    }

    fn meta_marker_set(&self, key: &str) -> io::Result<bool> {
        self.with_connection(|connection| {
            let rows = connection
                .query_with_params(
                    "SELECT value FROM evidence_meta WHERE key = ?1;",
                    &[SqliteValue::Text(key.to_string().into())],
                )
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(!rows.is_empty())
        })
    }

    fn set_meta_marker(&self, key: &str, value: &str) -> io::Result<()> {
        self.with_connection(|connection| {
            let mut tx = connection
                .transaction()
                .map_err(|err| io::Error::other(err.to_string()))?;
            tx.execute_with_params(
                "INSERT INTO evidence_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                &[
                    SqliteValue::Text(key.to_string().into()),
                    SqliteValue::Text(value.to_string().into()),
                ],
            )
            .map_err(|err| io::Error::other(err.to_string()))?;
            tx.commit().map_err(|err| io::Error::other(err.to_string()))
        })
    }

    fn with_connection<T>(
        &self,
        operation: impl FnOnce(&Connection) -> io::Result<T>,
    ) -> io::Result<T> {
        let guard = self
            .connection
            .lock()
            .map_err(|_| io::Error::other("durable evidence ledger mutex poisoned"))?;
        let connection = guard
            .as_ref()
            .ok_or_else(|| io::Error::other("durable evidence ledger connection closed"))?;
        operation(connection)
    }
}

/// [`io::Write`] adapter committing each newline-framed entry line durably.
///
/// Compatible with `LabSpillMode::new`'s `Box<dyn Write + Send>` spill slot:
/// serde may split one entry across several `write` calls, so fragments are
/// buffered until a complete `\n`-terminated line arrives, validated as JSON,
/// and committed as one row.
pub struct DurableEvidenceSink {
    ledger: DurableEvidenceLedger,
    buffer: Vec<u8>,
    committed_entries: u64,
}

impl DurableEvidenceSink {
    /// Open the conventional project location for the sink.
    ///
    /// # Errors
    ///
    /// Same as [`DurableEvidenceLedger::open_default`].
    pub fn open_default(project_root: &Path) -> io::Result<Self> {
        Ok(Self {
            ledger: DurableEvidenceLedger::open_default(project_root)?,
            buffer: Vec::new(),
            committed_entries: 0,
        })
    }

    /// Entries durably committed through this sink so far.
    #[must_use]
    pub fn committed_entries(&self) -> u64 {
        self.committed_entries
    }

    /// Borrow the underlying durable store (read-side surface).
    #[must_use]
    pub const fn ledger(&self) -> &DurableEvidenceLedger {
        &self.ledger
    }

    fn commit_complete_lines(&mut self) -> io::Result<()> {
        while let Some(newline) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=newline).collect();
            let payload = &line[..line.len() - 1];
            if payload.iter().all(|byte| byte.is_ascii_whitespace()) {
                continue;
            }
            let entry_json = std::str::from_utf8(payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
                .trim_end_matches('\r');
            // bd-o776s: carry the offending payload in the error so a failed
            // commit is diagnosable from the panic/assert site alone.
            self.ledger.append_json(entry_json).map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("evidence sink rejected entry {entry_json:?}: {err}"),
                )
            })?;
            self.committed_entries += 1;
        }
        Ok(())
    }
}

impl Write for DurableEvidenceSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        eprintln!(
            "DBG sink.write len={} newline_in_buf={}",
            buf.len(),
            buf.contains(&b'\n')
        );
        self.buffer.extend_from_slice(buf);
        self.commit_complete_lines()?;
        eprintln!(
            "DBG after commit: buffered={} committed={}",
            self.buffer.len(),
            self.committed_entries
        );
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // Every completed line was already committed; flush is a no-op kept
        // for callers that treat the writer like a buffered file.
        Ok(())
    }
}

impl Drop for DurableEvidenceSink {
    fn drop(&mut self) {
        // A trailing fragment without a newline never formed an entry; drop it
        // rather than committing a torn record.
    }
}

fn count_entries(connection: &Connection) -> io::Result<u64> {
    let rows = connection
        .query("SELECT COUNT(*) FROM evidence_entries;")
        .map_err(|err| io::Error::other(format!("count entries: {err}")))?;
    match rows.first().and_then(|row| row.values().first()) {
        Some(SqliteValue::Integer(count)) if *count >= 0 => Ok(count.unsigned_abs()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a nonnegative evidence entry count",
        )),
    }
}

/// Count durably stored entries without creating, migrating or flushing the store.
///
/// Returns `Ok(None)` when no database exists yet, letting callers fall back
/// to legacy spill counting.
///
/// # Errors
///
/// Returns an I/O error when the database exists but cannot be read.
pub fn count_durable_entries(state_dir: &Path) -> io::Result<Option<u64>> {
    let db_path = durable_store_path(state_dir);
    match std::fs::symlink_metadata(&db_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
        Ok(metadata) if !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular evidence ledger file",
            ));
        }
        Ok(_) => {}
    }
    let name = db_path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-UTF-8 evidence ledger path",
        )
    })?;
    // A normal writer open can rewrite the database header, moving the very
    // mtime that ops health-check reports as the last evidence flush. Pin the
    // file across the read-only VFS open. Pager queries still see the live WAL.
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(open(
            &db_path,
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
            .open(&db_path)?
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(&db_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other(
            "evidence ledger changed type while opening",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(io::Error::other("evidence ledger has multiple links"));
        }
    }
    let identity = fsqlite::FileIdentity::from_file(&file)?
        .ok_or_else(|| io::Error::other("unavailable evidence ledger file identity"))?;
    let connection = Connection::open_schema_only_with_expected_identity(name, identity)
        .map_err(|err| io::Error::other(format!("open evidence ledger read-only: {err}")))?;
    drop(file);
    if !schema_is_current(&connection) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or incompatible evidence ledger schema",
        ));
    }
    count_entries(&connection).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::evidence_ledger::{
        evidence_entry_has_chained_signature, sign_evidence_entry, test_entry,
        verify_evidence_entry,
    };

    fn temp_state_dir(tag: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join(format!("{tag}-state"));
        (dir, state_dir)
    }

    #[test]
    fn chained_append_authenticates_persisted_predecessors_and_preserves_opaque_payloads() {
        let (_dir, state_dir) = temp_state_dir("chained-signatures");
        let signing_key = SigningKey::from_bytes(&[0xA7; 32]);
        let verifying_key = signing_key.verifying_key();
        let ledger = DurableEvidenceLedger::open(&state_dir).expect("open durable chain");
        let payloads = [
            serde_json::Value::Null,
            serde_json::json!(["opaque", 42, true]),
            serde_json::json!({"receipt_id": "run-c", "nested": {"denied": true}}),
        ];
        let mut previous_hash = String::new();
        let mut expected_entries = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            let mut entry = test_entry(
                &format!("DURABLE-CHAIN-{index}"),
                u64::try_from(index + 1).expect("small fixture epoch"),
            );
            entry.payload = payload.clone();
            entry.prev_entry_hash =
                "caller cannot select the transaction's predecessor".to_string();
            let stored = ledger
                .append_signed_chained(entry, &signing_key)
                .expect("append transaction signs its chosen predecessor");
            assert_eq!(stored.prev_entry_hash, previous_hash);
            assert_eq!(&stored.payload, payload);
            assert!(evidence_entry_has_chained_signature(&stored));
            verify_evidence_entry(&stored, &verifying_key).expect("durable chained signature");
            previous_hash = evidence_entry_hash_hex(&stored);
            expected_entries.push(stored);
        }
        drop(ledger);

        let reopened = DurableEvidenceLedger::open(&state_dir).expect("reopen committed chain");
        let persisted = reopened
            .entries_json()
            .expect("read committed chain")
            .iter()
            .map(|row| serde_json::from_str::<EvidenceEntry>(row).expect("decode committed entry"))
            .collect::<Vec<_>>();
        assert_eq!(persisted, expected_entries);
        for entry in &persisted {
            verify_evidence_entry(entry, &verifying_key).expect("signature survives reopen");
        }

        let mut relinked_successor = persisted[2].clone();
        relinked_successor.prev_entry_hash = evidence_entry_hash_hex(&persisted[0]);
        assert!(
            verify_evidence_entry(&relinked_successor, &verifying_key).is_err(),
            "deleting the persisted middle entry cannot be hidden by relinking its successor"
        );
    }

    #[test]
    fn chained_append_does_not_resign_or_upgrade_existing_legacy_entries() {
        let (_dir, state_dir) = temp_state_dir("legacy-chain-boundary");
        let signing_key = SigningKey::from_bytes(&[0xB8; 32]);
        let verifying_key = signing_key.verifying_key();
        let ledger = DurableEvidenceLedger::open(&state_dir).expect("open durable chain");
        let mut legacy = test_entry("LEGACY-RETAINED", 1);
        sign_evidence_entry(&mut legacy, &signing_key);
        let legacy_json = serde_json::to_string(&legacy).expect("encode legacy entry");
        ledger
            .append_json(&legacy_json)
            .expect("retain existing legacy row");

        let appended = ledger
            .append_signed_chained(test_entry("BOUND-AFTER-LEGACY", 2), &signing_key)
            .expect("append a bound successor");
        assert_eq!(appended.prev_entry_hash, evidence_entry_hash_hex(&legacy));
        assert!(evidence_entry_has_chained_signature(&appended));
        verify_evidence_entry(&appended, &verifying_key)
            .expect("new successor authenticates parent");
        let rows = ledger.entries_json().expect("read mixed-version rows");
        assert_eq!(
            rows[0], legacy_json,
            "the earlier row is not silently re-signed"
        );
        assert!(!evidence_entry_has_chained_signature(&legacy));
        verify_evidence_entry(&legacy, &verifying_key).expect("legacy contents remain verifiable");
    }

    #[test]
    fn chained_append_refuses_an_unreadable_head_without_minting_a_new_genesis() {
        let (_dir, state_dir) = temp_state_dir("corrupted-chain-head");
        let signing_key = SigningKey::from_bytes(&[0xC9; 32]);
        let ledger = DurableEvidenceLedger::open(&state_dir).expect("open durable chain");
        ledger
            .append_signed_chained(test_entry("ORIGINAL-GENESIS", 1), &signing_key)
            .expect("append original signed genesis");
        ledger
            .with_connection(|connection| {
                let mut tx = connection.transaction().map_err(|error| {
                    io::Error::other(format!("begin corrupt-head fixture: {error}"))
                })?;
                tx.execute_batch("UPDATE evidence_entries SET entry_json = X'00';")
                    .map_err(|error| {
                        io::Error::other(format!("write corrupt-head fixture: {error}"))
                    })?;
                tx.commit().map_err(|error| {
                    io::Error::other(format!("commit corrupt-head fixture: {error}"))
                })
            })
            .expect("store an actual non-Text BLOB as the newest row");
        let rows_before = ledger.count().expect("count corrupt-head rows");
        assert_eq!(rows_before, 1);
        assert!(
            ledger
                .entries_json()
                .expect("read stored BLOB fixture")
                .is_empty(),
            "the stored BLOB is not exposed as a Text entry"
        );

        let error = ledger
            .append_signed_chained(test_entry("REFUSED-NEW-GENESIS", 2), &signing_key)
            .expect_err("a present unreadable head cannot become an empty predecessor");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("refusing to reset the chain"));
        assert_eq!(
            ledger.count().expect("count rows after refused append"),
            rows_before,
            "the refused append must not mint or persist another signed genesis"
        );
    }

    #[test]
    fn sink_commits_each_completed_line_durably() {
        let (_dir, state_dir) = temp_state_dir("commit-lines");
        let mut sink = DurableEvidenceSink::open_default(&state_dir).expect("open sink");

        // One entry fragmented across three write calls, plus a second entry
        // in two calls: both must land exactly once, in order.
        sink.write_all(br#"{"decision_id":"DEC-001""#)
            .expect("fragment 1");
        assert_eq!(
            sink.committed_entries(),
            0,
            "incomplete line must not commit"
        );
        sink.write_all(b",\"trace_id\":\"t-1\"}")
            .expect("fragment 2");
        sink.write_all(b"\n").expect("newline");
        assert_eq!(sink.committed_entries(), 1);
        sink.write_all(br#"{"decision_id":"DEC-002"}"#)
            .expect("entry 2 json");
        sink.write_all(b"\n").expect("entry 2 newline");
        assert_eq!(sink.committed_entries(), 2);

        eprintln!(
            "DBG sink_db={:?} sink_ledger_count={:?}",
            sink.ledger().db_path(),
            sink.ledger().count()
        );
        let ledger = DurableEvidenceLedger::open_default(&state_dir).expect("reopen");
        eprintln!(
            "DBG reopen_db={:?} reopen_count={}",
            ledger.db_path(),
            ledger.count().unwrap_or(u64::MAX)
        );
        assert_eq!(ledger.count().expect("count"), 2);
        assert!(ledger.latest_recorded_at().expect("latest").is_some());
    }

    #[test]
    fn sink_rejects_invalid_json_lines_and_keeps_counting() {
        let (_dir, state_dir) = temp_state_dir("invalid-json");
        let mut sink = DurableEvidenceSink::open_default(&state_dir).expect("open sink");
        sink.write_all(b"{not-json\n")
            .expect_err("invalid JSON must fail");
        sink.write_all(br#"{"ok":true}"#).expect("valid entry");
        sink.write_all(b"\n").expect("newline");
        assert_eq!(sink.committed_entries(), 1);
        let ledger = DurableEvidenceLedger::open_default(&state_dir).expect("reopen");
        assert_eq!(ledger.count().expect("count"), 1);
    }

    #[test]
    fn trailing_fragment_without_newline_is_not_committed() {
        let (_dir, state_dir) = temp_state_dir("trailing");
        {
            let mut sink = DurableEvidenceSink::open_default(&state_dir).expect("open sink");
            sink.write_all(br#"{"decision_id":"DEC-003"}"#)
                .expect("write without newline");
        }
        let ledger = DurableEvidenceLedger::open_default(&state_dir).expect("reopen");
        assert_eq!(ledger.count().expect("count"), 0);
    }

    #[test]
    fn legacy_spill_import_is_one_time_and_ordered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join(".franken-node/state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");
        std::fs::write(
            state_dir.join("evidence_spill.jsonl"),
            "{\"n\":1}\n{\"n\":2}\n",
        )
        .expect("write first spill");
        std::fs::write(state_dir.join("spill.jsonl"), "{\"n\":3}\n").expect("write second spill");

        let ledger = DurableEvidenceLedger::open(&state_dir).expect("open");
        let imported = ledger.import_legacy_spill().expect("first import");
        assert_eq!(imported, 3);
        assert_eq!(ledger.import_legacy_spill().expect("second import"), 0);
        assert_eq!(ledger.count().expect("count"), 3);
    }

    #[test]
    fn durable_count_prefers_store_presence_over_legacy_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join(".franken-node/state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");
        assert_eq!(
            count_durable_entries(&state_dir).expect("no store yet"),
            None,
            "missing database must signal legacy fallback"
        );
        // bd-rjc2m.7: the sink nests under <project>/.franken-node/state, so
        // drive it with a project root and count from the resulting state dir.
        let mut sink = DurableEvidenceSink::open_default(dir.path()).expect("open sink");
        sink.write_all(br#"{"decision_id":"DEC-004"}"#)
            .expect("json");
        sink.write_all(b"\n").expect("newline");
        let db_path = durable_store_path(&state_dir);
        let wal_path = state_dir.join(format!("{EVIDENCE_DB_FILE}-wal"));
        let snapshot = || {
            [&db_path, &wal_path].map(|path| {
                let metadata = std::fs::metadata(path).expect("live writer has a database and WAL");
                (
                    metadata.modified().expect("mtime"),
                    std::fs::read(path).expect("read database bytes"),
                )
            })
        };
        let before = snapshot();
        assert_eq!(
            count_durable_entries(&state_dir).expect("store present"),
            Some(1)
        );
        assert_eq!(
            snapshot(),
            before,
            "metrics must leave the ledger untouched"
        );
        sink.write_all(b"{\"decision_id\":\"DEC-005\"}\n")
            .expect("append a second live entry");
        let after = snapshot();
        assert_eq!(count_durable_entries(&state_dir).unwrap(), Some(2));
        assert_eq!(snapshot(), after);
    }

    #[test]
    fn counting_does_not_initialize_an_unrelated_store_or_fall_back_to_spills() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = durable_store_path(dir.path());
        let connection = open_tier1_connection(&path).expect("open unrelated database");
        connection
            .execute_batch("CREATE TABLE unrelated (id INTEGER PRIMARY KEY);")
            .expect("create unrelated table");
        std::fs::write(dir.path().join("spill.jsonl"), b"{}\n").expect("write legacy spill");
        let before = std::fs::read(&path).expect("read before");
        assert!(count_durable_entries(dir.path()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            connection
                .query("SELECT name FROM sqlite_master WHERE name LIKE 'evidence_%';")
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn counting_refuses_a_link_to_another_projects_ledger() {
        let owner = tempfile::tempdir().expect("owner");
        let ledger = DurableEvidenceLedger::open(owner.path()).expect("open real ledger");
        ledger.append_json(r#"{"units":42}"#).expect("append");
        let link_dir = tempfile::tempdir().expect("link directory");
        std::os::unix::fs::symlink(ledger.db_path(), durable_store_path(link_dir.path()))
            .expect("link db");
        assert!(count_durable_entries(link_dir.path()).is_err());
        let alias_dir = tempfile::tempdir().expect("alias directory");
        std::fs::hard_link(ledger.db_path(), durable_store_path(alias_dir.path()))
            .expect("hard link db");
        assert!(count_durable_entries(alias_dir.path()).is_err());
    }

    #[test]
    fn preopened_ledger_reuses_when_fresh_and_reopens_after_concurrent_append() {
        let (_dir, state_dir) = temp_state_dir("preopened-concurrency");
        let signing_key = SigningKey::from_bytes(&[0xD4; 32]);
        let verifying_key = signing_key.verifying_key();
        let append = |id: &str, epoch, preopened| {
            let mut entry = test_entry(id, epoch);
            entry.payload = serde_json::json!({"nested": {"body": id.repeat(512)}});
            entry.prev_entry_hash = "discard this predecessor".into();
            entry.signature = "discard this signature".into();
            let body = entry.payload["nested"]["body"].as_str().unwrap().as_ptr();
            let stored = DurableEvidenceLedger::append_signed_chained_in_with_preopened(
                &state_dir,
                entry,
                &signing_key,
                preopened,
            )
            .expect("append signed evidence");
            assert_eq!(
                stored.payload["nested"]["body"].as_str().unwrap().as_ptr(),
                body
            );
            assert_eq!(stored.payload["nested"]["body"], id.repeat(512));
            verify_evidence_entry(&stored, &verifying_key).expect("signature binds actual head");
            stored
        };

        assert!(
            PreopenedEvidenceLedger::open_existing_if_present(&state_dir).is_none(),
            "missing database must not be created on preopen"
        );
        assert!(
            !durable_store_path(&state_dir).exists(),
            "preopen must have zero filesystem side effects when db is absent"
        );

        let first = append("PREOPEN-1", 1, None);
        assert!(first.prev_entry_hash.is_empty());

        // Fresh fast path: no concurrent writer touched db/wal between preopen and append.
        let preopened_fresh = PreopenedEvidenceLedger::open_existing_if_present(&state_dir)
            .expect("existing db should preopen");
        assert!(
            preopened_fresh.is_fresh(&state_dir),
            "newly preopened ledger must be fresh when untouched"
        );
        let second = append("PREOPEN-2", 2, Some(preopened_fresh));
        assert_eq!(second.prev_entry_hash, evidence_entry_hash_hex(&first));

        // Concurrent-writer path: another writer commits between preopen and append.
        let preopened_stale = PreopenedEvidenceLedger::open_existing_if_present(&state_dir)
            .expect("existing db should preopen before concurrent writer");
        let concurrent = DurableEvidenceLedger::append_signed_chained_in(
            &state_dir,
            test_entry("PREOPEN-CONCURRENT", 3),
            &signing_key,
        )
        .expect("concurrent writer append");
        assert_eq!(concurrent.prev_entry_hash, evidence_entry_hash_hex(&second));
        assert!(
            !preopened_stale.is_fresh(&state_dir),
            "concurrent append must invalidate preopened ledger freshness"
        );

        let fourth = append("PREOPEN-4", 4, Some(preopened_stale));
        assert_eq!(
            fourth.prev_entry_hash,
            evidence_entry_hash_hex(&concurrent),
            "must never chain onto a stale predecessor after a concurrent commit"
        );
        let persisted = DurableEvidenceLedger::open(&state_dir)
            .expect("reopen ledger")
            .entries_json()
            .expect("read committed entries");
        let expected = [first, second, concurrent, fourth]
            .map(|entry| serde_json::to_string(&entry).expect("encode returned entry"));
        assert_eq!(persisted, expected);

        #[cfg(unix)]
        {
            let (_link_dir, link_state_dir) = temp_state_dir("preopened-symlink");
            std::fs::create_dir_all(&link_state_dir).expect("create symlink state dir");
            std::os::unix::fs::symlink(
                durable_store_path(&state_dir),
                durable_store_path(&link_state_dir),
            )
            .expect("create symlinked ledger db");
            assert!(
                PreopenedEvidenceLedger::open_existing_if_present(&link_state_dir).is_none(),
                "preopen must refuse symlinked database paths"
            );
        }
    }

    #[test]
    fn preopened_append_cannot_replace_a_malformed_head_on_retry() {
        let (_dir, state_dir) = temp_state_dir("preopened-invalid-head");
        let signing_key = SigningKey::from_bytes(&[0xD5; 32]);
        let malformed = r#"{"missing":"signed entry fields"}"#;
        DurableEvidenceLedger::open(&state_dir)
            .unwrap()
            .append_json(malformed)
            .unwrap();
        let preopened = PreopenedEvidenceLedger::open_existing_if_present(&state_dir).unwrap();
        assert!(preopened.is_fresh(&state_dir));
        let err = DurableEvidenceLedger::append_signed_chained_in_with_preopened(
            &state_dir,
            test_entry("REJECTED", 2),
            &signing_key,
            Some(preopened),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let ledger = DurableEvidenceLedger::open(&state_dir).unwrap();
        assert_eq!(ledger.entries_json().unwrap(), [malformed]);
    }
}
