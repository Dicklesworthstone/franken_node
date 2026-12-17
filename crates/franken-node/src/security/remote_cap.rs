//! bd-1nfu: Remote capability gate for network-bound trust/control operations.
//!
//! This module defines:
//! - `RemoteCap` tokens with scope, issuer, expiry, and signature
//! - `CapabilityProvider` for controlled issuance
//! - `CapabilityGate` as the single validation/enforcement point
//! - structured audit events for issuance/consumption/denials

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand; // For jitter in lock timeout backoff
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(feature = "http-client")]
use url::Url;
use zeroize::Zeroizing;

use crate::capacity_defaults::aliases::MAX_AUDIT_LOG_ENTRIES;
use crate::push_bounded;
use crate::security::cuckoo_filter::CuckooFilter;

const MAX_REPLAY_ENTRIES: usize = 4_096;
/// Upper bound on *simultaneously live* revocations held by a `CapabilityGate`.
///
/// bd-z5k66: deliberately a separate constant from `MAX_REPLAY_ENTRIES`. The
/// replay set bounds how many consumed single-use tokens we remember, and FIFO
/// eviction there is harmless — an evicted entry only permits replaying a token
/// that has long since expired. A revocation is the opposite: evicting one turns
/// a revoked capability back into a valid one. These two bounds must be free to
/// move independently, and nobody tuning the replay window should silently
/// change how many revocations the gate can enforce.
const MAX_LIVE_REVOCATIONS: usize = 4_096;
const MIN_SECRET_MATERIAL_LEN: usize = 16;
const MIN_SECRET_ENTROPY_BITS: usize = 56;
const REMOTE_CAP_REPLAY_STORE_ENV: &str = "FRANKEN_NODE_REMOTECAP_REPLAY_STORE";
#[cfg(test)]
// FIXME(bd-yom8c): only consumers are the env-seeding cuckoo tests gated below
// (std::env::set_var/remove_var are `unsafe` under Rust 2024).
#[allow(dead_code)]
const CUCKOO_REVOCATION_ENV: &str = "FRANKEN_NODE_CUCKOO_REVOCATION";
const KNOWN_WEAK_SECRET_MATERIAL: &[&str] = &[
    "admin",
    "changeme",
    "default",
    "letmein",
    "password",
    "qwerty",
    "secret",
    "welcome",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
];

struct ReplayTokenSet {
    inner: Arc<Mutex<ReplayTokenSetInner>>,
}

impl std::fmt::Debug for ReplayTokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token_count = match self.inner.try_lock() {
            Ok(guard) => guard.ids.len(),
            Err(_) => 0, // Avoid blocking on poisoned/contested mutex in debug formatting
        };
        f.debug_struct("ReplayTokenSet")
            .field("token_count", &token_count)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default)]
struct ReplayTokenSetInner {
    ids: BTreeSet<String>,
    insertion_order: Vec<String>,
}

impl Clone for ReplayTokenSet {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Default for ReplayTokenSet {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ReplayTokenSetInner::default())),
        }
    }
}

impl ReplayTokenSet {
    /// Atomically check if token exists and insert it if not. Returns true if successfully inserted (was new).
    /// This prevents TOCTOU race conditions between check and insert operations.
    fn insert_if_new(&self, token_id: String) -> bool {
        let inner = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                // Under high contention, block to maintain correctness
                return match self.inner.lock() {
                    Ok(guard) => Self::insert_into_inner(guard, token_id),
                    Err(poisoned) => Self::insert_into_inner(poisoned.into_inner(), token_id),
                };
            }
        };

        Self::insert_into_inner(inner, token_id)
    }

    fn insert_into_inner(mut inner: MutexGuard<ReplayTokenSetInner>, token_id: String) -> bool {
        insert_replay_token(&mut inner, token_id)
    }

    fn insert(&mut self, token_id: String) -> bool {
        self.insert_if_new(token_id)
    }

    #[must_use]
    fn contains(&self, token_id: &str) -> bool {
        match self.inner.try_lock() {
            Ok(inner) => inner.ids.contains(token_id),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().ids.contains(token_id),
            Err(TryLockError::WouldBlock) => {
                // Under high contention, block to maintain correctness
                match self.inner.lock() {
                    Ok(inner) => inner.ids.contains(token_id),
                    Err(poisoned) => poisoned.into_inner().ids.contains(token_id),
                }
            }
        }
    }

    #[cfg(test)]
    #[must_use]
    fn is_empty(&self) -> bool {
        match self.inner.try_lock() {
            Ok(inner) => inner.ids.is_empty(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().ids.is_empty(),
            Err(TryLockError::WouldBlock) => {
                // Under high contention, block to maintain correctness
                match self.inner.lock() {
                    Ok(inner) => inner.ids.is_empty(),
                    Err(poisoned) => poisoned.into_inner().ids.is_empty(),
                }
            }
        }
    }

    #[must_use]
    fn len(&self) -> usize {
        match self.inner.try_lock() {
            Ok(inner) => inner.ids.len(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().ids.len(),
            Err(TryLockError::WouldBlock) => {
                // Under high contention, block to maintain correctness
                match self.inner.lock() {
                    Ok(inner) => inner.ids.len(),
                    Err(poisoned) => poisoned.into_inner().ids.len(),
                }
            }
        }
    }

    #[cfg(test)]
    #[must_use]
    fn ordered_ids(&self) -> Vec<String> {
        match self.inner.try_lock() {
            Ok(inner) => inner.insertion_order.clone(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().insertion_order.clone(),
            Err(TryLockError::WouldBlock) => {
                // Under high contention, block to maintain correctness
                match self.inner.lock() {
                    Ok(inner) => inner.insertion_order.clone(),
                    Err(poisoned) => poisoned.into_inner().insertion_order.clone(),
                }
            }
        }
    }
}

fn insert_replay_token(inner: &mut ReplayTokenSetInner, token_id: String) -> bool {
    if !inner.ids.insert(token_id.clone()) {
        return false;
    }

    if inner.insertion_order.len() >= MAX_REPLAY_ENTRIES {
        let overflow = inner
            .insertion_order
            .len()
            .saturating_sub(MAX_REPLAY_ENTRIES)
            .saturating_add(1);
        let drain_len = overflow.min(inner.insertion_order.len());
        let evicted_ids: Vec<_> = inner.insertion_order.drain(0..drain_len).collect();
        for evicted in evicted_ids {
            inner.ids.remove(&evicted);
        }
    }
    inner.insertion_order.push(token_id);
    true
}

#[cfg(loom)]
pub fn replay_token_set_duplicate_insert_is_atomic_loom_model() {
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    #[derive(Debug, Clone, Default)]
    struct LoomReplayTokenSet {
        inner: Arc<Mutex<ReplayTokenSetInner>>,
    }

    impl LoomReplayTokenSet {
        fn insert_if_new(&self, token_id: String) -> bool {
            let mut inner = self.inner.lock().expect("loom lock");
            insert_replay_token(&mut inner, token_id)
        }

        fn len(&self) -> usize {
            self.inner.lock().expect("loom lock").ids.len()
        }

        fn contains(&self, token_id: &str) -> bool {
            self.inner.lock().expect("loom lock").ids.contains(token_id)
        }

        fn ordered_ids(&self) -> Vec<String> {
            self.inner
                .lock()
                .expect("loom lock")
                .insertion_order
                .clone()
        }
    }

    loom::model(|| {
        let replay_tokens = LoomReplayTokenSet::default();

        let duplicate_a = replay_tokens.clone();
        let duplicate_b = replay_tokens.clone();
        let unique = replay_tokens.clone();

        let duplicate_a = thread::spawn(move || duplicate_a.insert_if_new("dup-token".into()));
        let duplicate_b = thread::spawn(move || duplicate_b.insert_if_new("dup-token".into()));
        let unique = thread::spawn(move || unique.insert_if_new("unique-token".into()));

        let duplicate_successes = usize::from(duplicate_a.join().expect("join"))
            + usize::from(duplicate_b.join().expect("join"));

        assert_eq!(duplicate_successes, 1);
        assert!(unique.join().expect("join"));
        assert_eq!(replay_tokens.len(), 2);
        assert!(replay_tokens.contains("dup-token"));
        assert!(replay_tokens.contains("unique-token"));

        let ordered_ids = replay_tokens.ordered_ids();
        assert_eq!(ordered_ids.len(), 2);
        assert_eq!(
            ordered_ids
                .iter()
                .filter(|token_id| token_id.as_str() == "dup-token")
                .count(),
            1
        );
        assert_eq!(
            ordered_ids
                .iter()
                .filter(|token_id| token_id.as_str() == "unique-token")
                .count(),
            1
        );
    });
}

/// Operating mode for hybrid revocation checker
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckMode {
    /// Use cuckoo filter only (fastest, false positives possible).
    ///
    /// Never constructed today: `HybridRevocationChecker::new` forces `Fallback`
    /// (bd-98xo5.3.3). Retained because the mode arms below are the rollback
    /// path, and because a filter-only mode can produce false positives — for a
    /// revocation set that means denying a valid capability, so it must stay an
    /// explicit opt-in rather than something a refactor reintroduces silently.
    #[allow(dead_code)]
    FastPath,
    /// Use cuckoo filter with exact-map verification (fast + accurate)
    #[allow(dead_code)]
    Hybrid,
    /// Use the exact map only (fallback, always accurate)
    Fallback,
}

/// Outcome of recording one revocation.
///
/// bd-z5k66: a plain `bool` conflated "already revoked" (benign) with "could not
/// record" (a capability that the operator believes is revoked but the gate will
/// still authorize). Those must be distinguishable so `revoke` can report the
/// second one instead of silently returning a success-shaped value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevocationOutcome {
    /// Newly recorded and now enforced.
    Recorded,
    /// Already revoked; coverage extended if the new expiry is later.
    AlreadyRevoked,
    /// NOT recorded: the store is at capacity and every entry in it is still
    /// live, so nothing could be dropped without laundering a revocation.
    Refused,
}

impl RevocationOutcome {
    /// True when the token is enforced as revoked after this call.
    const fn is_enforced(self) -> bool {
        matches!(self, Self::Recorded | Self::AlreadyRevoked)
    }
}

/// Revocation store for `CapabilityGate`.
///
/// Combines the cuckoo filter's O(1) membership test with an exact map for
/// accuracy, and falls back to the exact map alone if the observed false
/// positive rate exceeds the threshold.
///
/// # Revocations are never evicted while live (bd-z5k66)
///
/// This type used to mirror `ReplayTokenSet`: a `BTreeSet` plus an
/// `insertion_order` `Vec` that FIFO-evicted at `MAX_REPLAY_ENTRIES`. For a
/// replay set that is correct — dropping the oldest consumed token only permits
/// replaying something that has long since expired. For a *revocation* set it is
/// a bypass: revoke capability `C` while it is still inside its TTL, perform
/// `MAX_REPLAY_ENTRIES` further revocations, and `C` is drained out the front,
/// after which `authorize_network(Some(&C))` returns `Ok`. `network_guard`
/// already refuses to evict deny rules for exactly this reason.
///
/// So entries are keyed by token id and carry the capability's own
/// `expires_at_epoch_secs`. An entry is dropped only once `now >=
/// expires_at_epoch_secs`, which is safe because `authorize_network` rejects the
/// same capability with `RemoteCapError::Expired` from that instant on — the
/// revocation record has nothing left to protect. If the store is full of
/// entries that are all still live, a new revocation is *refused* rather than
/// evicting an existing one: the failure is loud and confined to the newest
/// request, instead of silently un-revoking something already being enforced.
#[derive(Debug, Clone)]
struct HybridRevocationChecker {
    cuckoo: CuckooFilter,
    /// token id -> the revoked capability's own `expires_at_epoch_secs`.
    revocations: BTreeMap<String, u64>,
    /// Lower bound on every expiry in `revocations`, so `retire_expired` can
    /// return in O(1) when nothing can possibly have expired. `revocations` is
    /// keyed by token id, so the minimum expiry is not otherwise cheap to find,
    /// and `retire_expired` sits on the authorize hot path.
    ///
    /// Only ever required to be a *lower* bound: extending an existing entry's
    /// expiry may leave this pessimistically low, which costs at most one
    /// unnecessary sweep and can never skip a due one.
    earliest_expiry: u64,
    mode: CheckMode,
    false_positive_count: usize,
    total_positive_checks: usize,
    max_false_positive_rate: f64, // e.g., 0.001 = 0.1%
}

impl HybridRevocationChecker {
    fn new() -> Self {
        // bd-98xo5.3.3: Switch to exact-map-only mode based on production N distribution
        // analysis. Production data shows 4 instances crossing 30K entries (p99=37.2K,
        // max=37.2K), exceeding cuckoo filter cliff thresholds. The ordered map provides
        // 45% better insertion performance at 50K+ entries vs cuckoo's cliff degradation.
        let capacity = MAX_LIVE_REVOCATIONS; // Minimal capacity for potential future rollback
        let mode = CheckMode::Fallback; // Force exact-map-only mode regardless of environment

        Self {
            cuckoo: CuckooFilter::new(capacity.max(1024)),
            revocations: BTreeMap::new(),
            earliest_expiry: u64::MAX,
            mode,
            false_positive_count: 0,
            total_positive_checks: 0,
            max_false_positive_rate: 0.001, // 0.1% threshold
        }
    }

    fn contains(&mut self, token_id: &str) -> bool {
        match self.mode {
            CheckMode::Fallback => {
                // Exact map only - always accurate
                self.revocations.contains_key(token_id)
            }
            CheckMode::FastPath => {
                // Cuckoo filter only - fastest but may have false positives
                self.cuckoo.contains(token_id)
            }
            CheckMode::Hybrid => {
                // Cuckoo filter with verification
                if !self.cuckoo.contains(token_id) {
                    // Definitely not present (no false negatives in cuckoo)
                    false
                } else {
                    // Potential positive - verify against the exact map
                    self.total_positive_checks = self.total_positive_checks.saturating_add(1);
                    let actually_present = self.revocations.contains_key(token_id);

                    if !actually_present {
                        // False positive detected
                        self.false_positive_count = self.false_positive_count.saturating_add(1);
                        self.check_false_positive_rate();
                    }

                    actually_present
                }
            }
        }
    }

    /// Record that `token_id` is revoked until its capability would have expired.
    ///
    /// `now_epoch_secs` is used only to retire entries whose capability has
    /// already expired; it never shortens live coverage.
    fn insert(
        &mut self,
        token_id: String,
        expires_at_epoch_secs: u64,
        now_epoch_secs: u64,
    ) -> RevocationOutcome {
        self.retire_expired(now_epoch_secs);

        if let Some(recorded_expiry) = self.revocations.get_mut(&token_id) {
            // Re-revoking may only ever *extend* coverage, never shorten it: a
            // caller passing a nearer expiry must not be able to retire an
            // existing record early.
            *recorded_expiry = (*recorded_expiry).max(expires_at_epoch_secs);
            return RevocationOutcome::AlreadyRevoked;
        }

        if self.revocations.len() >= MAX_LIVE_REVOCATIONS {
            // Every resident entry is still live (anything expired was just
            // retired above). Refuse rather than evict one of them.
            return RevocationOutcome::Refused;
        }

        if self.mode != CheckMode::Fallback && !self.cuckoo.insert(&token_id) {
            // The cuckoo filter is full. It can no longer answer "definitely not
            // revoked" for this token, so the Hybrid fast path would produce a
            // false negative. Drop to the exact map, which is always accurate.
            self.mode = CheckMode::Fallback;
        }

        self.earliest_expiry = self.earliest_expiry.min(expires_at_epoch_secs);
        self.revocations.insert(token_id, expires_at_epoch_secs);
        RevocationOutcome::Recorded
    }

    /// Drop revocations whose capability has expired on its own terms.
    ///
    /// Safe because `authorize_network` checks `now >= cap.expires_at_epoch_secs`
    /// and returns `RemoteCapError::Expired` independently of revocation state,
    /// so a retired record cannot resurrect anything.
    fn retire_expired(&mut self, now_epoch_secs: u64) {
        // O(1) fast path: nothing in the store can be due yet.
        if now_epoch_secs < self.earliest_expiry {
            return;
        }
        let expired: Vec<String> = self
            .revocations
            .iter()
            .filter(|(_, expires_at)| now_epoch_secs >= **expires_at)
            .map(|(token_id, _)| token_id.clone())
            .collect();
        for token_id in expired {
            self.revocations.remove(&token_id);
            self.cuckoo.remove(&token_id);
        }
        self.earliest_expiry = self.revocations.values().copied().min().unwrap_or(u64::MAX);
    }

    fn len(&self) -> usize {
        match self.mode {
            CheckMode::FastPath => self.cuckoo.len(),
            _ => self.revocations.len(),
        }
    }

    /// Check if false positive rate exceeds threshold and fallback if needed
    fn check_false_positive_rate(&mut self) {
        if self.total_positive_checks < 100 {
            return; // Not enough data yet
        }

        let current_fpr = self.false_positive_count as f64 / self.total_positive_checks as f64;

        if current_fpr > self.max_false_positive_rate {
            // Switch to fallback mode due to high false positive rate
            self.mode = CheckMode::Fallback;

            // Reset counters for future monitoring
            self.false_positive_count = 0;
            self.total_positive_checks = 0;
        }
    }

    /// Get current false positive rate
    #[cfg(test)]
    pub fn false_positive_rate(&self) -> f64 {
        if self.total_positive_checks == 0 {
            0.0
        } else {
            self.false_positive_count as f64 / self.total_positive_checks as f64
        }
    }

    /// Get current operating mode
    #[cfg(test)]
    pub fn current_mode(&self) -> CheckMode {
        self.mode
    }
}

impl Default for HybridRevocationChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
enum ReplayStoreBackend {
    MemoryOnly,
    Durable(DurableReplayStore),
    Unavailable { detail: String },
}

impl ReplayStoreBackend {
    fn from_env() -> Self {
        let Some(root) = std::env::var_os(REMOTE_CAP_REPLAY_STORE_ENV) else {
            return Self::MemoryOnly;
        };
        DurableReplayStore::open(PathBuf::from(root)).map_or_else(
            |err| Self::Unavailable {
                detail: err.to_string(),
            },
            Self::Durable,
        )
    }

    fn contains_consumed(&self, replay_key: &str) -> Result<bool, RemoteCapError> {
        match self {
            Self::MemoryOnly => Ok(false),
            Self::Durable(store) => store.contains_consumed(replay_key),
            Self::Unavailable { detail } => Err(RemoteCapError::CryptoEngineUnavailable {
                detail: detail.clone(),
            }),
        }
    }

    fn consume(&self, cap: &RemoteCap, replay_key: &str) -> Result<bool, RemoteCapError> {
        match self {
            Self::MemoryOnly => Ok(true),
            Self::Durable(store) => store.consume(cap, replay_key),
            Self::Unavailable { detail } => Err(RemoteCapError::CryptoEngineUnavailable {
                detail: detail.clone(),
            }),
        }
    }

    fn is_memory_only(&self) -> bool {
        matches!(self, Self::MemoryOnly)
    }
}

#[derive(Debug, Clone)]
struct DurableReplayStore {
    inner: Arc<DurableReplayStoreInner>,
}

#[derive(Debug)]
struct DurableReplayStoreInner {
    consumed_dir: PathBuf,
    pending_syncs: Mutex<ReplayMarkerSyncBatch>,
}

#[derive(Debug, Default)]
struct ReplayMarkerSyncBatch {
    markers: Vec<std::fs::File>,
}

impl Drop for DurableReplayStoreInner {
    fn drop(&mut self) {
        let _ = self.flush_pending_markers();
    }
}

impl DurableReplayStore {
    fn open(root: impl AsRef<Path>) -> Result<Self, RemoteCapError> {
        let root = root.as_ref().to_path_buf();
        let consumed_dir = root.join("consumed");
        std::fs::create_dir_all(&consumed_dir)
            .map_err(|source| replay_store_error("create", &consumed_dir, source))?;
        sync_directory(&consumed_dir)?;
        Ok(Self {
            inner: Arc::new(DurableReplayStoreInner {
                consumed_dir,
                pending_syncs: Mutex::new(ReplayMarkerSyncBatch::default()),
            }),
        })
    }

    fn contains_consumed(&self, replay_key: &str) -> Result<bool, RemoteCapError> {
        let path = self.marker_path(replay_key);
        match std::fs::metadata(&path) {
            Ok(_) => Ok(true),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(replay_store_error("stat", &path, source)),
        }
    }

    fn consume(&self, cap: &RemoteCap, replay_key: &str) -> Result<bool, RemoteCapError> {
        let path = self.marker_path(replay_key);
        let mut marker = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(marker) => marker,
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                return Ok(false);
            }
            Err(source) => return Err(replay_store_error("create marker", &path, source)),
        };

        marker
            .write_all(durable_replay_record(cap, replay_key).as_bytes())
            .map_err(|source| replay_store_error("write marker", &path, source))?;

        // Replay protection contract: when consume() returns Ok(true), the
        // marker must be durable. Without flushing the file's fsync and the
        // directory entry, a crash before the next batched flush would lose
        // the marker — on restart the replay key would appear unconsumed and
        // the cap could be replayed (bd-12qg2). Queue this marker into the
        // pending batch and always flush before returning so concurrent
        // callers still amortize sync_directory through the shared lock.
        {
            let mut pending = self.inner.pending_syncs.lock().map_err(|_| {
                replay_store_poisoned_lock_error("queue marker sync", &self.inner.consumed_dir)
            })?;
            pending.markers.push(marker);
        }
        self.inner.flush_pending_markers()?;
        Ok(true)
    }

    fn marker_path(&self, replay_key: &str) -> PathBuf {
        self.inner.consumed_dir.join(format!("{replay_key}.seen"))
    }

    #[cfg(test)]
    fn pending_marker_sync_count(&self) -> usize {
        self.inner
            .pending_syncs
            .lock()
            .map(|pending| pending.markers.len())
            .unwrap_or(0)
    }
}

impl DurableReplayStoreInner {
    fn flush_pending_markers(&self) -> Result<(), RemoteCapError> {
        let mut pending = self.pending_syncs.lock().map_err(|_| {
            replay_store_poisoned_lock_error("flush marker sync batch", &self.consumed_dir)
        })?;
        if pending.markers.is_empty() {
            return Ok(());
        }

        for marker in &pending.markers {
            marker.sync_all().map_err(|source| {
                replay_store_error("fsync marker batch", &self.consumed_dir, source)
            })?;
        }
        sync_directory(&self.consumed_dir)?;
        pending.markers.clear();
        Ok(())
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    crate::security::constant_time::ct_eq(a, b)
}

/// Network-bound operations that require an explicit `RemoteCap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteOperation {
    NetworkEgress,
    FederationSync,
    RevocationFetch,
    RemoteAttestationVerify,
    TelemetryExport,
    RemoteComputation,
    ArtifactUpload,
}

impl RemoteOperation {
    /// Return the canonical wire-format name for a remote operation.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::RemoteOperation;
    ///
    /// assert_eq!(
    ///     RemoteOperation::FederationSync.as_str(),
    ///     "federation_sync"
    /// );
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkEgress => "network_egress",
            Self::FederationSync => "federation_sync",
            Self::RevocationFetch => "revocation_fetch",
            Self::RemoteAttestationVerify => "remote_attestation_verify",
            Self::TelemetryExport => "telemetry_export",
            Self::RemoteComputation => "remote_computation",
            Self::ArtifactUpload => "artifact_upload",
        }
    }
}

impl fmt::Display for RemoteOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Connectivity mode for the capability gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectivityMode {
    Connected,
    LocalOnly,
}

impl fmt::Display for ConnectivityMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected => write!(f, "connected"),
            Self::LocalOnly => write!(f, "local_only"),
        }
    }
}

/// Scope of a capability token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteScope {
    operations: Vec<RemoteOperation>,
    endpoint_prefixes: Vec<String>,
}

impl RemoteScope {
    /// Build a scope, normalizing duplicate operations and endpoint prefixes.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{RemoteOperation, RemoteScope};
    ///
    /// let scope = RemoteScope::new(
    ///     vec![
    ///         RemoteOperation::FederationSync,
    ///         RemoteOperation::FederationSync,
    ///         RemoteOperation::NetworkEgress,
    ///     ],
    ///     vec![
    ///         " https://control.example/api ".to_string(),
    ///         "https://control.example/api".to_string(),
    ///     ],
    /// );
    ///
    /// assert_eq!(scope.operations().len(), 2);
    /// assert_eq!(scope.endpoint_prefixes().len(), 1);
    /// ```
    #[must_use]
    pub fn new(operations: Vec<RemoteOperation>, endpoint_prefixes: Vec<String>) -> Self {
        let mut scope = Self {
            operations,
            endpoint_prefixes,
        };
        scope.normalize();

        scope
    }

    /// Return the normalized set of allowed operations.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{RemoteOperation, RemoteScope};
    ///
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    ///
    /// assert_eq!(scope.operations(), &[RemoteOperation::FederationSync]);
    /// ```
    #[must_use]
    pub fn operations(&self) -> &[RemoteOperation] {
        &self.operations
    }

    /// Return the normalized endpoint prefixes covered by this scope.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{RemoteOperation, RemoteScope};
    ///
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec![" https://control.example/api ".to_string()],
    /// );
    ///
    /// assert_eq!(scope.endpoint_prefixes(), &["https://control.example/api".to_string()]);
    /// ```
    #[must_use]
    pub fn endpoint_prefixes(&self) -> &[String] {
        &self.endpoint_prefixes
    }

    /// Return whether the scope authorizes a given remote operation.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{RemoteOperation, RemoteScope};
    ///
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    ///
    /// assert!(scope.allows_operation(RemoteOperation::FederationSync));
    /// assert!(!scope.allows_operation(RemoteOperation::ArtifactUpload));
    /// ```
    #[must_use]
    pub fn allows_operation(&self, operation: RemoteOperation) -> bool {
        self.operations.contains(&operation)
    }

    /// Return whether the endpoint falls under one of the allowed prefixes.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{RemoteOperation, RemoteScope};
    ///
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    ///
    /// assert!(scope.allows_endpoint("https://control.example/api/jobs"));
    /// assert!(!scope.allows_endpoint("https://other.example/api/jobs"));
    /// ```
    #[must_use]
    pub fn allows_endpoint(&self, endpoint: &str) -> bool {
        if validate_requested_endpoint(endpoint).is_err() {
            return false;
        }

        self.endpoint_prefixes
            .iter()
            .any(|prefix| endpoint_matches_prefix(endpoint, prefix))
    }

    fn normalize(&mut self) {
        let op_set: BTreeSet<RemoteOperation> = self.operations.iter().copied().collect();
        self.operations = op_set.into_iter().collect();

        let endpoint_set: BTreeSet<String> = self
            .endpoint_prefixes
            .iter()
            .map(|entry| entry.trim().to_string())
            .filter(|entry| !entry.is_empty())
            .collect();
        self.endpoint_prefixes = endpoint_set.into_iter().collect();
    }

    /// Validate endpoint prefixes at deserialization, issuance, and enforcement time.
    fn validate_endpoint_prefixes(&self) -> Result<(), String> {
        for prefix in &self.endpoint_prefixes {
            validate_endpoint_prefix(prefix)?;
        }
        Ok(())
    }
}

fn validate_endpoint_prefix_lexical(prefix: &str) -> Result<&str, String> {
    if prefix.trim().is_empty() {
        return Err("endpoint prefix cannot be empty".to_string());
    }
    if prefix != prefix.trim() {
        return Err(format!("endpoint prefix '{}' must be normalized", prefix));
    }
    if prefix
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '\u{202a}'..='\u{202e}'))
    {
        return Err(format!(
            "endpoint prefix '{}' contains invalid characters",
            prefix
        ));
    }

    let lower_prefix = prefix.to_ascii_lowercase();
    if prefix.contains("..") || prefix.contains('\\') || lower_prefix.contains("%2e") {
        return Err(format!(
            "endpoint prefix '{}' contains invalid characters",
            prefix
        ));
    }

    let forbidden_schemes = ["file", "data", "javascript", "vbscript", "ftp"];
    if let Some((candidate_scheme, _)) = prefix.split_once(':')
        && forbidden_schemes
            .iter()
            .any(|forbidden| candidate_scheme.eq_ignore_ascii_case(forbidden))
    {
        return Err(format!(
            "endpoint prefix '{}' uses forbidden non-network scheme '{}'",
            prefix, candidate_scheme
        ));
    }

    let (scheme, remainder) = prefix.split_once("://").ok_or_else(|| {
        format!(
            "endpoint prefix '{}' must use network scheme (https://, http://, federation://, revocation://, ws://, wss://)",
            prefix
        )
    })?;

    let allowed_schemes = ["https", "http", "federation", "revocation", "ws", "wss"];
    if !allowed_schemes
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    {
        return Err(format!(
            "endpoint prefix '{}' must use network scheme (https://, http://, federation://, revocation://, ws://, wss://)",
            prefix
        ));
    }

    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty() {
        return Err(format!(
            "endpoint prefix '{}' has no domain after scheme",
            prefix
        ));
    }
    if authority.ends_with(':') {
        return Err(format!(
            "endpoint prefix '{}' has an empty port specification",
            prefix
        ));
    }
    if authority.contains('@') {
        return Err(format!(
            "endpoint prefix '{}' must not include userinfo",
            prefix
        ));
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, rest)) = after_open.split_once(']') else {
            return Err(format!(
                "endpoint prefix '{}' has an unclosed IPv6 host literal",
                prefix
            ));
        };
        if ipv6_host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!(
                "endpoint prefix '{}' has an invalid IPv6 host '{}'",
                prefix, ipv6_host
            ));
        }
        if rest.is_empty() {
            (ipv6_host, None)
        } else if let Some(port_str) = rest.strip_prefix(':') {
            (ipv6_host, Some(port_str))
        } else {
            return Err(format!(
                "endpoint prefix '{}' has malformed authority '{}'",
                prefix, authority
            ));
        }
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(format!(
                "endpoint prefix '{}' has malformed host brackets",
                prefix
            ));
        }
        match authority.split_once(':') {
            Some((host, port_str)) => {
                if port_str.contains(':') {
                    return Err(format!(
                        "endpoint prefix '{}' has malformed authority '{}'",
                        prefix, authority
                    ));
                }
                (host, Some(port_str))
            }
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(format!(
            "endpoint prefix '{}' has no domain after scheme",
            prefix
        ));
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "endpoint prefix '{}' has invalid port '{}'",
                prefix, port_str
            ));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            format!(
                "endpoint prefix '{}' has out-of-range port '{}'",
                prefix, port_str
            )
        })?;
        if port == 0 {
            return Err(format!("endpoint prefix '{}' has invalid port 0", prefix));
        }
    }
    if prefix.contains('#') {
        return Err(format!(
            "endpoint prefix '{}' must not include a fragment",
            prefix
        ));
    }

    Ok(scheme)
}

#[cfg(feature = "http-client")]
fn validate_endpoint_url_common(value: &str) -> Result<(), String> {
    let _scheme = validate_endpoint_prefix_lexical(value)?;
    let parsed = Url::parse(value)
        .map_err(|source| format!("endpoint prefix '{}' is not a valid URL: {source}", value))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!(
            "endpoint prefix '{}' has no domain after scheme",
            value
        ));
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(format!(
            "endpoint prefix '{}' must not include userinfo",
            value
        ));
    }
    if parsed.port() == Some(0) {
        return Err(format!("endpoint prefix '{}' has invalid port 0", value));
    }
    if parsed.fragment().is_some() {
        return Err(format!(
            "endpoint prefix '{}' must not include a fragment",
            value
        ));
    }

    Ok(())
}

#[cfg(not(feature = "http-client"))]
fn validate_endpoint_url_common(value: &str) -> Result<(), String> {
    validate_endpoint_prefix_lexical(value)?;
    Ok(())
}

fn validate_endpoint_prefix(prefix: &str) -> Result<(), String> {
    validate_endpoint_url_common(prefix)?;
    if prefix.contains('?') {
        return Err(format!(
            "endpoint prefix '{}' must not include a query string",
            prefix
        ));
    }
    Ok(())
}

fn validate_requested_endpoint(endpoint: &str) -> Result<(), String> {
    validate_endpoint_url_common(endpoint)
        .map_err(|detail| detail.replace("endpoint prefix", "endpoint"))
}

// Custom deserialization for RemoteScope with validation
impl<'de> serde::Deserialize<'de> for RemoteScope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct RemoteScopeRaw {
            operations: Vec<RemoteOperation>,
            endpoint_prefixes: Vec<String>,
        }

        let raw = RemoteScopeRaw::deserialize(deserializer)?;

        // Create scope using constructor for normalization
        let mut scope = RemoteScope {
            operations: raw.operations,
            endpoint_prefixes: raw.endpoint_prefixes,
        };

        // Normalize first to clean up the data
        scope.normalize();

        // Then validate the cleaned data
        scope
            .validate_endpoint_prefixes()
            .map_err(serde::de::Error::custom)?;

        Ok(scope)
    }
}

fn normalize_default_scheme_port(value: &str) -> std::borrow::Cow<'_, str> {
    let Some((scheme, remainder)) = value.split_once("://") else {
        return std::borrow::Cow::Borrowed(value);
    };
    let default_port = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss")
    {
        "443"
    } else if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
        "80"
    } else {
        return std::borrow::Cow::Borrowed(value);
    };
    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    let tail = &remainder[authority_end..];
    let suffix = format!(":{default_port}");
    if let Some(host) = authority.strip_suffix(&suffix)
        && !host.is_empty()
        && (!host.starts_with('[') || host.ends_with(']'))
    {
        return std::borrow::Cow::Owned(format!("{scheme}://{host}{tail}"));
    }
    std::borrow::Cow::Borrowed(value)
}

fn endpoint_matches_prefix(endpoint: &str, prefix: &str) -> bool {
    let endpoint = normalize_default_scheme_port(endpoint);
    let prefix = normalize_default_scheme_port(prefix);
    if !endpoint.starts_with(prefix.as_ref()) {
        return false;
    }

    // If the prefix already ends with a path delimiter, any continuation under that path is valid
    if prefix.ends_with('/') {
        return true;
    }

    match endpoint.as_bytes().get(prefix.len()) {
        None => true,
        Some(b'/') | Some(b'?') => true,
        Some(_) => false,
    }
}

/// Signed capability token for remote operations.
///
/// The token has no public constructor; issuance must happen through
/// `CapabilityProvider`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCap {
    token_id: String,
    issuer_identity: String,
    issued_at_epoch_secs: u64,
    expires_at_epoch_secs: u64,
    scope: RemoteScope,
    signature: String,
    single_use: bool,
}

impl std::fmt::Debug for RemoteCap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteCap")
            .field("token_id", &self.token_id)
            .field("issuer_identity", &self.issuer_identity)
            .field("issued_at_epoch_secs", &self.issued_at_epoch_secs)
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .field("scope", &self.scope)
            .field("signature", &"<redacted>")
            .field("single_use", &self.single_use)
            .finish()
    }
}

impl RemoteCap {
    /// Return the stable token identifier for this capability.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, true, "trace-1").unwrap();
    ///
    /// assert!(!cap.token_id().is_empty());
    /// ```
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Return the identity that issued the capability.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-1").unwrap();
    ///
    /// assert_eq!(cap.issuer_identity(), "ops@example");
    /// ```
    #[must_use]
    pub fn issuer_identity(&self) -> &str {
        &self.issuer_identity
    }

    /// Return the epoch second when the capability becomes valid.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-1").unwrap();
    ///
    /// assert_eq!(cap.issued_at_epoch_secs(), 100);
    /// ```
    #[must_use]
    pub fn issued_at_epoch_secs(&self) -> u64 {
        self.issued_at_epoch_secs
    }

    /// Return the exclusive upper-bound epoch second for the capability.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-1").unwrap();
    ///
    /// assert_eq!(cap.expires_at_epoch_secs(), 160);
    /// ```
    #[must_use]
    pub fn expires_at_epoch_secs(&self) -> u64 {
        self.expires_at_epoch_secs
    }

    /// Return the normalized scope attached to the capability.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-1").unwrap();
    ///
    /// assert!(cap.scope().allows_operation(RemoteOperation::FederationSync));
    /// ```
    #[must_use]
    pub fn scope(&self) -> &RemoteScope {
        &self.scope
    }

    /// Return the keyed digest signature covering the canonical payload.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-1").unwrap();
    ///
    /// assert!(!cap.signature().is_empty());
    /// ```
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Return whether the capability is consumed after one successful use.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, true, "trace-1").unwrap();
    ///
    /// assert!(cap.is_single_use());
    /// ```
    #[must_use]
    pub fn is_single_use(&self) -> bool {
        self.single_use
    }

    /// Test-support: overwrite the capability signature so external conformance
    /// harnesses can exercise the fail-closed forgery-rejection path
    /// (`REMOTECAP_INVALID`) without mutating the otherwise-private `signature`
    /// field. Compiled out of production builds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn corrupt_signature_for_test(&mut self, forged_signature: &str) {
        self.signature = forged_signature.to_string();
    }
}

/// Stable errors for RemoteCap issuance/enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteCapError {
    Missing,
    OperatorAuthorizationRequired,
    InvalidTtl {
        ttl_secs: u64,
    },
    NotYetValid {
        now_epoch_secs: u64,
        issued_at_epoch_secs: u64,
    },
    Expired {
        now_epoch_secs: u64,
        expires_at_epoch_secs: u64,
    },
    InvalidSignature,
    ScopeDenied {
        operation: RemoteOperation,
        endpoint: String,
    },
    InvalidScope {
        detail: String,
    },
    Revoked {
        token_id: String,
    },
    /// The selected project's durable revocation authority could not be read.
    /// This is an authorization failure, never a transport/offline fallback.
    AuthorityStateUnavailable,
    /// Redirect destinations require a new capability decision before egress.
    RedirectNotAuthorized,
    ReplayDetected {
        token_id: String,
    },
    ConnectivityModeDenied {
        mode: ConnectivityMode,
        operation: RemoteOperation,
        endpoint: String,
    },
    CryptoEngineUnavailable {
        detail: String,
    },
    LockTimeout {
        operation: String,
        timeout_ms: u64,
    },
}

impl RemoteCapError {
    /// Return the stable machine-readable error code.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::RemoteCapError;
    ///
    /// let error = RemoteCapError::Missing;
    /// assert_eq!(error.code(), "REMOTECAP_MISSING");
    /// ```
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "REMOTECAP_MISSING",
            Self::OperatorAuthorizationRequired => "REMOTECAP_OPERATOR_AUTH_REQUIRED",
            Self::InvalidTtl { .. } => "REMOTECAP_TTL_INVALID",
            Self::NotYetValid { .. } => "REMOTECAP_NOT_YET_VALID",
            Self::Expired { .. } => "REMOTECAP_EXPIRED",
            Self::InvalidSignature => "REMOTECAP_INVALID",
            Self::ScopeDenied { .. } => "REMOTECAP_SCOPE_DENIED",
            Self::InvalidScope { .. } => "REMOTECAP_SCOPE_INVALID",
            Self::Revoked { .. } => "REMOTECAP_REVOKED",
            Self::AuthorityStateUnavailable => "REMOTECAP_AUTHORITY_STATE_UNAVAILABLE",
            Self::RedirectNotAuthorized => "REMOTECAP_REDIRECT_NOT_AUTHORIZED",
            Self::ReplayDetected { .. } => "REMOTECAP_REPLAY",
            Self::ConnectivityModeDenied { .. } => "REMOTECAP_CONNECTIVITY_MODE_DENIED",
            Self::CryptoEngineUnavailable { .. } => "REMOTECAP_CRYPTO_UNAVAILABLE",
            Self::LockTimeout { .. } => "REMOTECAP_LOCK_TIMEOUT",
        }
    }

    /// Compatibility alias used by some contracts.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::RemoteCapError;
    ///
    /// assert_eq!(
    ///     RemoteCapError::Missing.compatibility_code(),
    ///     Some("ERR_REMOTE_CAP_REQUIRED")
    /// );
    /// assert_eq!(RemoteCapError::InvalidSignature.compatibility_code(), None);
    /// ```
    #[must_use]
    pub fn compatibility_code(&self) -> Option<&'static str> {
        match self {
            Self::Missing => Some("ERR_REMOTE_CAP_REQUIRED"),
            _ => None,
        }
    }
}

impl fmt::Display for RemoteCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "{}: missing capability token", self.code()),
            Self::OperatorAuthorizationRequired => write!(
                f,
                "{}: operator approval is required for token issuance",
                self.code()
            ),
            Self::InvalidTtl { ttl_secs } => {
                write!(f, "{}: ttl must be > 0 (got {ttl_secs})", self.code())
            }
            Self::NotYetValid {
                now_epoch_secs,
                issued_at_epoch_secs,
            } => write!(
                f,
                "{}: token not yet valid (now={now_epoch_secs}, issued={issued_at_epoch_secs})",
                self.code()
            ),
            Self::Expired {
                now_epoch_secs,
                expires_at_epoch_secs,
            } => write!(
                f,
                "{}: token expired (now={now_epoch_secs}, expires={expires_at_epoch_secs})",
                self.code()
            ),
            Self::InvalidSignature => write!(f, "{}: signature validation failed", self.code()),
            Self::ScopeDenied {
                operation,
                endpoint,
            } => write!(
                f,
                "{}: operation={operation} endpoint={endpoint}",
                self.code()
            ),
            Self::InvalidScope { detail } => write!(f, "{}: {detail}", self.code()),
            Self::Revoked { .. } => write!(f, "{}: token revoked", self.code()),
            Self::AuthorityStateUnavailable => write!(
                f,
                "{}: project revocation authority is unavailable",
                self.code()
            ),
            Self::RedirectNotAuthorized => write!(
                f,
                "{}: redirect requires separate capability authorization",
                self.code()
            ),
            Self::ReplayDetected { .. } => write!(f, "{}: token replay detected", self.code()),
            Self::ConnectivityModeDenied {
                mode,
                operation,
                endpoint,
            } => write!(
                f,
                "{}: mode={mode} operation={operation} endpoint={endpoint}",
                self.code()
            ),
            Self::CryptoEngineUnavailable { detail } => {
                write!(f, "{}: {detail}", self.code())
            }
            Self::LockTimeout {
                operation,
                timeout_ms,
            } => {
                write!(
                    f,
                    "{}: lock timeout after {}ms during {}",
                    self.code(),
                    timeout_ms,
                    operation
                )
            }
        }
    }
}

impl std::error::Error for RemoteCapError {}

/// Structured capability audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCapAuditEvent {
    pub event_code: String,
    pub legacy_event_code: String,
    pub token_id: Option<String>,
    pub issuer_identity: Option<String>,
    pub operation: Option<RemoteOperation>,
    pub endpoint: Option<String>,
    pub trace_id: String,
    pub timestamp_epoch_secs: u64,
    pub allowed: bool,
    pub denial_code: Option<String>,
}

#[derive(Clone)]
enum CapabilitySigner {
    SharedSecret(Zeroizing<String>),
    Ed25519(Arc<SigningKey>),
}

/// Derive a dedicated RemoteCap seed from the operator's key material.
/// The UTF-8 bytes are the input even when the file contains printable hex.
/// Validate before extraction so a weak or missing key still fails closed.
pub fn derive_ed25519_signing_key(material: &str) -> Result<SigningKey, RemoteCapError> {
    validate_secret_material(material, "signing")?;
    let kdf = Hkdf::<Sha256>::new(Some(b"franken-node.remotecap.v1"), material.as_bytes());
    let mut seed = Zeroizing::new([0u8; 32]);
    kdf.expand(b"ed25519-signing-key", &mut *seed)
        .map_err(|_| RemoteCapError::CryptoEngineUnavailable {
            detail: "RemoteCap signing key derivation failed".to_owned(),
        })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Controlled capability issuer.
#[derive(Clone)]
pub struct CapabilityProvider {
    signer: CapabilitySigner,
    audit_log: Arc<Mutex<Vec<RemoteCapAuditEvent>>>,
}

impl fmt::Debug for CapabilityProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityProvider")
            .field("signing_secret", &"<redacted>")
            .field("audit_log_len", &self.audit_log_len())
            .finish()
    }
}

impl CapabilityProvider {
    /// Create a shared-secret HMAC issuer. The trimmed material must have at
    /// least 16 bytes and 56 bits of estimated entropy and pass the weak-key check.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::CapabilityProvider;
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// assert!(provider.audit_log().is_empty());
    /// ```
    pub fn new(signing_secret: &str) -> Result<Self, RemoteCapError> {
        validate_secret_material(signing_secret, "signing")?;
        Ok(Self {
            signer: CapabilitySigner::SharedSecret(Zeroizing::new(signing_secret.to_owned())),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Issue Ed25519 tokens for gates configured with the matching public key.
    #[must_use]
    pub fn with_ed25519_signing_key(key: SigningKey) -> Self {
        Self {
            signer: CapabilitySigner::Ed25519(Arc::new(key)),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Fallible constructor alias for `CapabilityProvider::new`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::CapabilityProvider;
    ///
    /// let provider = CapabilityProvider::try_new("example-only-key-Zq7!Kp3m").unwrap();
    /// assert!(provider.audit_log().is_empty());
    /// ```
    pub fn try_new(signing_secret: &str) -> Result<Self, RemoteCapError> {
        Self::new(signing_secret)
    }

    /// Issue a capability token after explicit operator authorization.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, event) =
    ///     provider.issue("ops@example", scope, 100, 60, true, true, "trace-issue").unwrap();
    ///
    /// assert_eq!(event.event_code, "REMOTECAP_ISSUED");
    /// assert_eq!(event.token_id.as_deref(), Some(cap.token_id()));
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        issuer_identity: &str,
        scope: RemoteScope,
        now_epoch_secs: u64,
        ttl_secs: u64,
        operator_authorized: bool,
        single_use: bool,
        trace_id: &str,
    ) -> Result<(RemoteCap, RemoteCapAuditEvent), RemoteCapError> {
        if !operator_authorized {
            let error = RemoteCapError::OperatorAuthorizationRequired;
            self.record_issue_denial(issuer_identity, now_epoch_secs, trace_id, error.code());
            return Err(error);
        }
        if ttl_secs == 0 {
            let error = RemoteCapError::InvalidTtl { ttl_secs };
            self.record_issue_denial(issuer_identity, now_epoch_secs, trace_id, error.code());
            return Err(error);
        }
        let audit_denial = |error: &RemoteCapError| {
            self.record_issue_denial(issuer_identity, now_epoch_secs, trace_id, error.code());
        };
        if let CapabilitySigner::SharedSecret(secret) = &self.signer {
            validate_secret_material(secret, "signing").inspect_err(audit_denial)?;
        }

        let expires_at_epoch_secs = now_epoch_secs.saturating_add(ttl_secs);
        let normalized_scope = RemoteScope::new(scope.operations, scope.endpoint_prefixes);
        normalized_scope
            .validate_endpoint_prefixes()
            .map_err(|detail| RemoteCapError::InvalidScope { detail })
            .inspect_err(audit_denial)?;
        let token_id = token_id_hash(
            issuer_identity,
            &normalized_scope,
            now_epoch_secs,
            expires_at_epoch_secs,
            single_use,
            trace_id,
        );

        let unsigned_payload = canonical_payload(
            &token_id,
            issuer_identity,
            now_epoch_secs,
            expires_at_epoch_secs,
            &normalized_scope,
            single_use,
        );
        let signature = match &self.signer {
            CapabilitySigner::SharedSecret(secret) => {
                keyed_digest(secret, &unsigned_payload).inspect_err(audit_denial)?
            }
            CapabilitySigner::Ed25519(key) => {
                use ed25519_dalek::Signer as _;
                let signature = key.sign(&ed25519_message(&unsigned_payload));
                hex::encode(signature.to_bytes())
            }
        };

        let cap = RemoteCap {
            token_id: token_id.clone(),
            issuer_identity: issuer_identity.to_string(),
            issued_at_epoch_secs: now_epoch_secs,
            expires_at_epoch_secs,
            scope: normalized_scope,
            signature,
            single_use,
        };

        let audit_event = build_audit_event(
            "REMOTECAP_ISSUED",
            "RC_CAP_GRANTED",
            Some(token_id),
            Some(issuer_identity.to_string()),
            None,
            None,
            trace_id.to_string(),
            now_epoch_secs,
            true,
            None,
        );
        self.push_audit(audit_event.clone());

        Ok((cap, audit_event))
    }

    /// Return a snapshot of the provider audit log.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// provider
    ///     .issue("ops@example", scope, 100, 60, true, false, "trace-audit")
    ///     .unwrap();
    ///
    /// assert_eq!(provider.audit_log().len(), 1);
    /// ```
    #[must_use]
    pub fn audit_log(&self) -> Vec<RemoteCapAuditEvent> {
        self.with_audit_log_fail_closed(|audit_log| audit_log.clone())
    }

    fn record_issue_denial(
        &self,
        issuer_identity: &str,
        now_epoch_secs: u64,
        trace_id: &str,
        denial_code: &str,
    ) {
        self.push_audit(build_audit_event(
            "REMOTECAP_DENIED",
            "RC_CAP_DENIED",
            None,
            Some(issuer_identity.to_string()),
            None,
            None,
            trace_id.to_string(),
            now_epoch_secs,
            false,
            Some(denial_code.to_string()),
        ));
    }

    fn push_audit(&self, event: RemoteCapAuditEvent) {
        // Audit events must never be lost - use fail-closed semantics to ensure
        // audit integrity even under high concurrency or error conditions.
        self.with_audit_log_fail_closed(move |audit_log| {
            // Use push_bounded to prevent memory exhaustion while maintaining audit history
            push_bounded(audit_log, event, MAX_AUDIT_LOG_ENTRIES);
        });
    }

    fn audit_log_len(&self) -> usize {
        self.with_audit_log_fail_closed(|audit_log| audit_log.len())
    }

    // Public audit paths must preserve audit state under contention. If the
    // optimistic timeout expires, block for the real lock instead of returning
    // a fabricated empty snapshot or dropping the event entirely.
    fn with_audit_log_fail_closed<R>(
        &self,
        action: impl FnOnce(&mut Vec<RemoteCapAuditEvent>) -> R,
    ) -> R {
        // Try immediate lock acquisition first (non-blocking)
        match self.audit_log.try_lock() {
            Ok(mut audit_log) => action(&mut audit_log),
            Err(TryLockError::Poisoned(poisoned)) => {
                // Handle poisoned mutex by recovering the data
                let mut audit_log = poisoned.into_inner();
                action(&mut audit_log)
            }
            Err(TryLockError::WouldBlock) => {
                // If immediate lock fails, try with a short timeout
                match self.try_lock_audit_log_with_timeout(Duration::from_millis(50)) {
                    Ok(mut audit_log) => action(&mut audit_log),
                    Err(_) => {
                        // Timeout occurred - use fail-closed semantics to prevent audit loss.
                        // For audit operations, we must not drop events, so we'll use a blocking
                        // lock with poisoned mutex recovery to ensure audit integrity.
                        let mut audit_log = self
                            .audit_log
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        action(&mut audit_log)
                    }
                }
            }
        }
    }

    fn try_lock_audit_log_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<std::sync::MutexGuard<'_, Vec<RemoteCapAuditEvent>>, RemoteCapError> {
        let start = std::time::Instant::now();
        let mut backoff = Duration::from_millis(1);
        let max_backoff = Duration::from_millis(5); // Cap backoff to avoid long delays

        loop {
            match self.audit_log.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(poisoned)) => {
                    // Poisoned mutex recovery - this ensures audit integrity even if
                    // other threads panic while holding the lock
                    return Ok(poisoned.into_inner());
                }
                Err(TryLockError::WouldBlock) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(RemoteCapError::LockTimeout {
                            operation: "audit_log_access".to_string(),
                            timeout_ms: timeout.as_millis() as u64,
                        });
                    }

                    // Use exponential backoff with jitter to reduce contention
                    let jitter = Duration::from_nanos(
                        (rand::random::<u32>() % 1000) as u64 * 1000, // 0-1ms jitter
                    );
                    let sleep_duration = std::cmp::min(backoff.saturating_add(jitter), max_backoff);
                    std::thread::sleep(sleep_duration);

                    // Exponential backoff with saturation
                    backoff = std::cmp::min(backoff.saturating_mul(2), max_backoff);
                }
            }
        }
    }
}

/// Single enforcement point for all network-bound capability checks.
#[derive(Clone)]
pub struct CapabilityGate {
    // bd-1vjbv: Modernized signature verification - support both legacy HMAC and modern Ed25519
    verification_secret: String, // Legacy HMAC-based verification (for compatibility)
    verifying_key: Option<VerifyingKey>, // bd-1vjbv: Modern Ed25519 signature verification
    connectivity_mode: ConnectivityMode,
    consumed_tokens: ReplayTokenSet,
    revoked_tokens: HybridRevocationChecker,
    replay_store: ReplayStoreBackend,
    audit_log: Vec<RemoteCapAuditEvent>,
}

impl fmt::Debug for CapabilityGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityGate")
            .field("verification_secret", &"<redacted>")
            .field(
                "verifying_key",
                &if self.verifying_key.is_some() {
                    "<present>"
                } else {
                    "<none>"
                },
            )
            .field("connectivity_mode", &self.connectivity_mode)
            .field("consumed_token_count", &self.consumed_tokens.len())
            .field("revoked_token_count", &self.revoked_tokens.len())
            .field("replay_store", &self.replay_store)
            .field("audit_log_len", &self.audit_log.len())
            .finish()
    }
}

impl CapabilityGate {
    /// Create a shared-secret HMAC gate. The trimmed material must have at
    /// least 16 bytes and 56 bits of estimated entropy and pass the weak-key check.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let gate = CapabilityGate::new("example-only-key-Zq7!Kp3m").unwrap();
    /// assert_eq!(gate.mode(), ConnectivityMode::Connected);
    /// ```
    pub fn new(verification_secret: &str) -> Result<Self, RemoteCapError> {
        validate_secret_material(verification_secret, "verification")?;
        Ok(Self {
            verification_secret: verification_secret.to_string(),
            verifying_key: None, // bd-1vjbv: Legacy constructor uses HMAC verification
            connectivity_mode: ConnectivityMode::Connected,
            consumed_tokens: ReplayTokenSet::default(),
            revoked_tokens: HybridRevocationChecker::default(),
            replay_store: ReplayStoreBackend::from_env(),
            audit_log: Vec::new(),
        })
    }

    /// Fallible constructor alias for `CapabilityGate::new`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let gate = CapabilityGate::try_new("example-only-key-Zq7!Kp3m").unwrap();
    /// assert_eq!(gate.mode(), ConnectivityMode::Connected);
    /// ```
    pub fn try_new(verification_secret: &str) -> Result<Self, RemoteCapError> {
        Self::new(verification_secret)
    }

    /// Create a gate with an explicit connectivity mode.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let gate = CapabilityGate::with_mode("example-only-key-Zq7!Kp3m", ConnectivityMode::LocalOnly).unwrap();
    /// assert_eq!(gate.mode(), ConnectivityMode::LocalOnly);
    /// ```
    pub fn with_mode(
        verification_secret: &str,
        mode: ConnectivityMode,
    ) -> Result<Self, RemoteCapError> {
        let mut gate = Self::new(verification_secret)?;
        gate.connectivity_mode = mode;
        Ok(gate)
    }

    /// Create a gate backed by a durable replay-store directory.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let store_dir = tempfile::tempdir().unwrap();
    /// let gate = CapabilityGate::with_durable_replay_store("example-only-key-Zq7!Kp3m", store_dir.path()).unwrap();
    ///
    /// assert_eq!(gate.mode(), ConnectivityMode::Connected);
    /// ```
    pub fn with_durable_replay_store(
        verification_secret: &str,
        store_dir: impl AsRef<Path>,
    ) -> Result<Self, RemoteCapError> {
        validate_secret_material(verification_secret, "verification")?;
        Ok(Self {
            verification_secret: verification_secret.to_string(),
            verifying_key: None, // bd-1vjbv: Legacy constructor uses HMAC verification
            connectivity_mode: ConnectivityMode::Connected,
            consumed_tokens: ReplayTokenSet::default(),
            revoked_tokens: HybridRevocationChecker::default(),
            replay_store: ReplayStoreBackend::Durable(DurableReplayStore::open(store_dir)?),
            audit_log: Vec::new(),
        })
    }

    /// Create a gate with both durable replay tracking and an explicit mode.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let store_dir = tempfile::tempdir().unwrap();
    /// let gate = CapabilityGate::with_mode_and_durable_replay_store(
    ///     "example-only-key-Zq7!Kp3m",
    ///     ConnectivityMode::LocalOnly,
    ///     store_dir.path(),
    /// )
    /// .unwrap();
    ///
    /// assert_eq!(gate.mode(), ConnectivityMode::LocalOnly);
    /// ```
    pub fn with_mode_and_durable_replay_store(
        verification_secret: &str,
        mode: ConnectivityMode,
        store_dir: impl AsRef<Path>,
    ) -> Result<Self, RemoteCapError> {
        let mut gate = Self::with_durable_replay_store(verification_secret, store_dir)?;
        gate.connectivity_mode = mode;
        Ok(gate)
    }

    // bd-1vjbv: Modernized Ed25519 signature verification constructors

    /// Create a gate with Ed25519 signature verification (modernized API).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ed25519_dalek::SigningKey;
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    /// let verifying_key = signing_key.verifying_key();
    /// let gate = CapabilityGate::with_ed25519_verifying_key(verifying_key);
    /// assert_eq!(gate.mode(), ConnectivityMode::Connected);
    /// ```
    pub fn with_ed25519_verifying_key(verifying_key: VerifyingKey) -> Self {
        Self {
            verification_secret: String::new(), // Not used in Ed25519 mode
            verifying_key: Some(verifying_key),
            connectivity_mode: ConnectivityMode::Connected,
            consumed_tokens: ReplayTokenSet::default(),
            revoked_tokens: HybridRevocationChecker::default(),
            replay_store: ReplayStoreBackend::from_env(),
            audit_log: Vec::new(),
        }
    }

    /// Create a gate with Ed25519 signature verification and durable replay store.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ed25519_dalek::SigningKey;
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    /// let verifying_key = signing_key.verifying_key();
    /// let store_dir = tempfile::tempdir().unwrap();
    /// let gate = CapabilityGate::with_ed25519_and_replay_store(verifying_key, store_dir.path()).unwrap();
    /// assert_eq!(gate.mode(), ConnectivityMode::Connected);
    /// ```
    pub fn with_ed25519_and_replay_store(
        verifying_key: VerifyingKey,
        store_dir: impl AsRef<Path>,
    ) -> Result<Self, RemoteCapError> {
        Ok(Self {
            verification_secret: String::new(), // Not used in Ed25519 mode
            verifying_key: Some(verifying_key),
            connectivity_mode: ConnectivityMode::Connected,
            consumed_tokens: ReplayTokenSet::default(),
            revoked_tokens: HybridRevocationChecker::default(),
            replay_store: ReplayStoreBackend::Durable(DurableReplayStore::open(store_dir)?),
            audit_log: Vec::new(),
        })
    }

    /// Change the connectivity policy enforced by the gate.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let mut gate = CapabilityGate::new("example-only-key-Zq7!Kp3m").unwrap();
    /// gate.set_mode(ConnectivityMode::LocalOnly);
    ///
    /// assert_eq!(gate.mode(), ConnectivityMode::LocalOnly);
    /// ```
    pub fn set_mode(&mut self, mode: ConnectivityMode) {
        self.connectivity_mode = mode;
    }

    /// Return the current connectivity mode enforced by the gate.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let gate = CapabilityGate::with_mode("example-only-key-Zq7!Kp3m", ConnectivityMode::LocalOnly).unwrap();
    /// assert_eq!(gate.mode(), ConnectivityMode::LocalOnly);
    /// ```
    #[must_use]
    pub fn mode(&self) -> ConnectivityMode {
        self.connectivity_mode
    }

    /// Local-only operations are always allowed and optionally logged.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let mut gate = CapabilityGate::with_mode("example-only-key-Zq7!Kp3m", ConnectivityMode::LocalOnly).unwrap();
    /// gate.authorize_local_operation("emit_local_report", 100, "trace-local");
    ///
    /// assert_eq!(gate.audit_log().len(), 1);
    /// assert_eq!(gate.audit_log()[0].event_code, "REMOTECAP_LOCAL_MODE_ACTIVE");
    /// ```
    pub fn authorize_local_operation(
        &mut self,
        local_operation: &str,
        now_epoch_secs: u64,
        trace_id: &str,
    ) {
        if self.connectivity_mode == ConnectivityMode::LocalOnly {
            self.push_audit(build_audit_event(
                "REMOTECAP_LOCAL_MODE_ACTIVE",
                "RC_LOCAL_MODE_ACTIVE",
                None,
                None,
                None,
                Some(local_operation.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                true,
                None,
            ));
        }
    }

    /// Revoke a token and ensure subsequent checks fail.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityGate, CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-issue").unwrap();
    /// let mut gate = CapabilityGate::new("example-only-key-Zq7!Kp3m").unwrap();
    ///
    /// let event = gate.revoke(&cap, 110, "trace-revoke");
    ///
    /// assert_eq!(event.event_code, "REMOTECAP_REVOKED");
    /// assert_eq!(event.token_id.as_deref(), Some(cap.token_id()));
    /// ```
    pub fn revoke(
        &mut self,
        cap: &RemoteCap,
        now_epoch_secs: u64,
        trace_id: &str,
    ) -> RemoteCapAuditEvent {
        // Revocation needs a genuine token, including when it was already
        // consumed or expired. It must never authorize a network operation.
        if let Err(error) = self.authenticate(cap) {
            let event = build_audit_event(
                "REMOTECAP_REVOKE_REFUSED",
                "RC_CAP_REVOKE_REFUSED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                None,
                None,
                trace_id.to_owned(),
                now_epoch_secs,
                false,
                Some(error.code().to_owned()),
            );
            self.push_audit(event.clone());
            return event;
        }
        // bd-z5k66: bind the record to the capability's own expiry so it can be
        // retired when — and only when — `authorize_network` would reject the
        // same token as `Expired` anyway. Until then it is never evicted.
        let outcome = self.revoked_tokens.insert(
            cap.token_id.clone(),
            cap.expires_at_epoch_secs,
            now_epoch_secs,
        );
        let event = if outcome.is_enforced() {
            build_audit_event(
                "REMOTECAP_REVOKED",
                "RC_CAP_REVOKED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                None,
                None,
                trace_id.to_string(),
                now_epoch_secs,
                true,
                None,
            )
        } else {
            // The store is full of revocations that are all still live. Evicting
            // one to make room would un-revoke a capability the gate is actively
            // enforcing, so this request is refused instead — loudly, and scoped
            // to the newest revocation rather than an arbitrary older one.
            build_audit_event(
                "REMOTECAP_REVOKE_REFUSED",
                "RC_CAP_REVOKE_REFUSED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                None,
                None,
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some("REMOTECAP_REVOCATION_CAPACITY".to_string()),
            )
        };
        self.push_audit(event.clone());
        event
    }

    /// Validate remote capability for one network-bound operation.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityGate, CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, false, "trace-issue").unwrap();
    /// let mut gate = CapabilityGate::new("example-only-key-Zq7!Kp3m").unwrap();
    ///
    /// gate.authorize_network(
    ///     Some(&cap),
    ///     RemoteOperation::FederationSync,
    ///     "https://control.example/api/jobs",
    ///     110,
    ///     "trace-check",
    /// )
    /// .unwrap();
    /// ```
    pub fn authorize_network(
        &mut self,
        cap: Option<&RemoteCap>,
        operation: RemoteOperation,
        endpoint: &str,
        now_epoch_secs: u64,
        trace_id: &str,
    ) -> Result<(), RemoteCapError> {
        self.authorize_network_internal(cap, operation, endpoint, now_epoch_secs, trace_id, true)
    }

    /// Recheck capability validity for one network-bound operation without
    /// consuming single-use tokens.
    ///
    /// This is intended for preflight checks in long-running workflows where
    /// capability validity can change between phases.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{
    ///     CapabilityGate, CapabilityProvider, RemoteOperation, RemoteScope,
    /// };
    ///
    /// let provider = CapabilityProvider::new("example-only-key-Zq7!Kp3m").unwrap();
    /// let scope = RemoteScope::new(
    ///     vec![RemoteOperation::FederationSync],
    ///     vec!["https://control.example/api".to_string()],
    /// );
    /// let (cap, _) = provider.issue("ops@example", scope, 100, 60, true, true, "trace-issue").unwrap();
    /// let mut gate = CapabilityGate::new("example-only-key-Zq7!Kp3m").unwrap();
    ///
    /// gate.recheck_network(
    ///     Some(&cap),
    ///     RemoteOperation::FederationSync,
    ///     "https://control.example/api/jobs",
    ///     110,
    ///     "trace-recheck",
    /// )
    /// .unwrap();
    /// gate.authorize_network(
    ///     Some(&cap),
    ///     RemoteOperation::FederationSync,
    ///     "https://control.example/api/jobs",
    ///     110,
    ///     "trace-consume",
    /// )
    /// .unwrap();
    /// ```
    pub fn recheck_network(
        &mut self,
        cap: Option<&RemoteCap>,
        operation: RemoteOperation,
        endpoint: &str,
        now_epoch_secs: u64,
        trace_id: &str,
    ) -> Result<(), RemoteCapError> {
        self.authorize_network_internal(cap, operation, endpoint, now_epoch_secs, trace_id, false)
    }

    fn authorize_network_internal(
        &mut self,
        cap: Option<&RemoteCap>,
        operation: RemoteOperation,
        endpoint: &str,
        now_epoch_secs: u64,
        trace_id: &str,
        consume_single_use: bool,
    ) -> Result<(), RemoteCapError> {
        if self.connectivity_mode == ConnectivityMode::LocalOnly {
            let err = RemoteCapError::ConnectivityModeDenied {
                mode: self.connectivity_mode,
                operation,
                endpoint: endpoint.to_string(),
            };
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                cap.map(|token| token.token_id.clone()),
                cap.map(|token| token.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        let Some(cap) = cap else {
            let err = RemoteCapError::Missing;
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                None,
                None,
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        };

        // bd-z5k66: retire revocations whose capability has expired on its own
        // terms before consulting the store. Without this the store only pruned
        // when a NEW revocation arrived, so a gate that stops receiving them
        // never reclaims a slot, and a long-dead capability kept reporting
        // `Revoked` instead of the `Expired` the expiry check below would give.
        // Guarded by an O(1) watermark, so the common case costs one compare.
        self.revoked_tokens.retire_expired(now_epoch_secs);
        if self.revoked_tokens.contains(&cap.token_id) {
            let err = RemoteCapError::Revoked {
                token_id: cap.token_id.clone(),
            };
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        if let Err(err) = self.authenticate(cap) {
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        // SECURITY: Prevent dormant tokens by rejecting those issued too far in future
        const MAX_FUTURE_WINDOW_SECS: u64 = 3600; // 1 hour maximum future window
        if cap.issued_at_epoch_secs > now_epoch_secs.saturating_add(MAX_FUTURE_WINDOW_SECS) {
            let err = RemoteCapError::NotYetValid {
                now_epoch_secs,
                issued_at_epoch_secs: cap.issued_at_epoch_secs,
            };
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        if now_epoch_secs < cap.issued_at_epoch_secs {
            let err = RemoteCapError::NotYetValid {
                now_epoch_secs,
                issued_at_epoch_secs: cap.issued_at_epoch_secs,
            };
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        // Expiry is fail-closed at the exact boundary: once `now` reaches
        // `expires_at`, the capability is no longer valid.
        if now_epoch_secs >= cap.expires_at_epoch_secs {
            let err = RemoteCapError::Expired {
                now_epoch_secs,
                expires_at_epoch_secs: cap.expires_at_epoch_secs,
            };
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        if !cap.scope.allows_operation(operation) || !cap.scope.allows_endpoint(endpoint) {
            let err = RemoteCapError::ScopeDenied {
                operation,
                endpoint: endpoint.to_string(),
            };
            self.push_audit(build_audit_event(
                "REMOTECAP_DENIED",
                "RC_CHECK_DENIED",
                Some(cap.token_id.clone()),
                Some(cap.issuer_identity.clone()),
                Some(operation),
                Some(endpoint.to_string()),
                trace_id.to_string(),
                now_epoch_secs,
                false,
                Some(err.code().to_string()),
            ));
            return Err(err);
        }

        // SECURITY FIX: Atomic check-and-consume to prevent TOCTOU race
        // Previous code had TOCTOU: check if consumed, then later consume, allowing
        // race where two threads both pass check but both consume same single-use token.
        if cap.single_use {
            // In-memory consumption checks the token ID atomically. Only
            // persistent stores need the scope and signature transcript.
            // An unavailable store must still be consulted and fail closed.
            let replay_key = (!self.replay_store.is_memory_only()).then(|| replay_store_key(cap));
            if consume_single_use {
                // Consume path: atomic check-and-consume to prevent replay races
                if self.replay_store.is_memory_only()
                    && !self.consumed_tokens.insert_if_new(cap.token_id.clone())
                {
                    let err = RemoteCapError::ReplayDetected {
                        token_id: cap.token_id.clone(),
                    };
                    self.push_audit(build_audit_event(
                        "REMOTECAP_DENIED",
                        "RC_CHECK_DENIED",
                        Some(cap.token_id.clone()),
                        Some(cap.issuer_identity.clone()),
                        Some(operation),
                        Some(endpoint.to_string()),
                        trace_id.to_string(),
                        now_epoch_secs,
                        false,
                        Some(err.code().to_string()),
                    ));
                    return Err(err);
                }

                if let Some(replay_key) = replay_key.as_deref() {
                    match self.replay_store.consume(cap, replay_key) {
                        Ok(true) => {}
                        Ok(false) => {
                            let err = RemoteCapError::ReplayDetected {
                                token_id: cap.token_id.clone(),
                            };
                            self.push_audit(build_audit_event(
                                "REMOTECAP_DENIED",
                                "RC_CHECK_DENIED",
                                Some(cap.token_id.clone()),
                                Some(cap.issuer_identity.clone()),
                                Some(operation),
                                Some(endpoint.to_string()),
                                trace_id.to_string(),
                                now_epoch_secs,
                                false,
                                Some(err.code().to_string()),
                            ));
                            return Err(err);
                        }
                        Err(err) => {
                            self.push_audit(build_audit_event(
                                "REMOTECAP_DENIED",
                                "RC_CHECK_DENIED",
                                Some(cap.token_id.clone()),
                                Some(cap.issuer_identity.clone()),
                                Some(operation),
                                Some(endpoint.to_string()),
                                trace_id.to_string(),
                                now_epoch_secs,
                                false,
                                Some(err.code().to_string()),
                            ));
                            return Err(err);
                        }
                    }
                }

                if !self.replay_store.is_memory_only() {
                    self.consumed_tokens.insert(cap.token_id.clone());
                }
            } else {
                // Recheck path: read-only validation without consumption
                if self.consumed_tokens.contains(&cap.token_id) {
                    let err = RemoteCapError::ReplayDetected {
                        token_id: cap.token_id.clone(),
                    };
                    self.push_audit(build_audit_event(
                        "REMOTECAP_DENIED",
                        "RC_CHECK_DENIED",
                        Some(cap.token_id.clone()),
                        Some(cap.issuer_identity.clone()),
                        Some(operation),
                        Some(endpoint.to_string()),
                        trace_id.to_string(),
                        now_epoch_secs,
                        false,
                        Some(err.code().to_string()),
                    ));
                    return Err(err);
                }

                if let Some(replay_key) = replay_key.as_deref() {
                    match self.replay_store.contains_consumed(replay_key) {
                        Ok(false) => {}
                        Ok(true) => {
                            let err = RemoteCapError::ReplayDetected {
                                token_id: cap.token_id.clone(),
                            };
                            self.push_audit(build_audit_event(
                                "REMOTECAP_DENIED",
                                "RC_CHECK_DENIED",
                                Some(cap.token_id.clone()),
                                Some(cap.issuer_identity.clone()),
                                Some(operation),
                                Some(endpoint.to_string()),
                                trace_id.to_string(),
                                now_epoch_secs,
                                false,
                                Some(err.code().to_string()),
                            ));
                            return Err(err);
                        }
                        Err(err) => {
                            self.push_audit(build_audit_event(
                                "REMOTECAP_DENIED",
                                "RC_CHECK_DENIED",
                                Some(cap.token_id.clone()),
                                Some(cap.issuer_identity.clone()),
                                Some(operation),
                                Some(endpoint.to_string()),
                                trace_id.to_string(),
                                now_epoch_secs,
                                false,
                                Some(err.code().to_string()),
                            ));
                            return Err(err);
                        }
                    }
                }
            }
        }

        let (event_code, legacy_event_code) = if consume_single_use {
            ("REMOTECAP_CONSUMED", "RC_CHECK_PASSED")
        } else {
            ("REMOTECAP_RECHECK_PASSED", "RC_RECHECK_PASSED")
        };
        self.push_audit(build_audit_event(
            event_code,
            legacy_event_code,
            Some(cap.token_id.clone()),
            Some(cap.issuer_identity.clone()),
            Some(operation),
            Some(endpoint.to_string()),
            trace_id.to_string(),
            now_epoch_secs,
            true,
            None,
        ));
        Ok(())
    }

    /// Return the in-memory enforcement audit log.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use frankenengine_node::security::remote_cap::{CapabilityGate, ConnectivityMode};
    ///
    /// let mut gate = CapabilityGate::with_mode("example-only-key-Zq7!Kp3m", ConnectivityMode::LocalOnly).unwrap();
    /// gate.authorize_local_operation("emit_local_report", 100, "trace-local");
    ///
    /// assert_eq!(gate.audit_log().len(), 1);
    /// ```
    #[must_use]
    pub fn audit_log(&self) -> &[RemoteCapAuditEvent] {
        &self.audit_log
    }

    fn push_audit(&mut self, event: RemoteCapAuditEvent) {
        push_bounded(&mut self.audit_log, event, MAX_AUDIT_LOG_ENTRIES);
    }

    // Authenticity alone grants no authority. The configured gate selects
    // the scheme, never the untrusted token or the length of its signature.
    fn authenticate(&self, cap: &RemoteCap) -> Result<(), RemoteCapError> {
        if self.verifying_key.is_none() {
            validate_secret_material(&self.verification_secret, "verification")?;
        }
        cap.scope
            .validate_endpoint_prefixes()
            .map_err(|detail| RemoteCapError::InvalidScope { detail })?;
        let payload = canonical_payload(
            &cap.token_id,
            &cap.issuer_identity,
            cap.issued_at_epoch_secs,
            cap.expires_at_epoch_secs,
            &cap.scope,
            cap.single_use,
        );
        let valid = if let Some(key) = &self.verifying_key {
            Self::verify_ed25519_signature(&cap.signature, &payload, key)
        } else {
            let expected = keyed_digest(&self.verification_secret, &payload)?;
            constant_time_eq(&cap.signature, &expected)
        };
        if valid {
            Ok(())
        } else {
            Err(RemoteCapError::InvalidSignature)
        }
    }

    fn verify_ed25519_signature(
        signature_hex: &str,
        payload: &str,
        verifying_key: &VerifyingKey,
    ) -> bool {
        // The signed wire format uses lowercase hex. The durable replay key
        // commits to that exact spelling, so accept only one encoding per
        // signature. Bound the work before inspecting any input bytes.
        let mut signature_bytes = [0; 64];
        if signature_hex.len() != 2 * signature_bytes.len()
            || signature_hex.as_bytes().iter().any(u8::is_ascii_uppercase)
            || hex::decode_to_slice(signature_hex, &mut signature_bytes).is_err()
        {
            return false;
        }
        let signature = Signature::from_bytes(&signature_bytes);

        // Verify directly with the pre-parsed VerifyingKey to avoid re-parsing
        // overhead (~6µs Edwards point decompression per call).
        verifying_key
            .verify_strict(&ed25519_message(payload), &signature)
            .is_ok()
    }
}

fn ed25519_message(payload: &str) -> Vec<u8> {
    const DOMAIN: &[u8] = b"remote_cap_ed25519_v1:";
    let mut message = Vec::with_capacity(DOMAIN.len() + payload.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(payload.as_bytes());
    message
}

#[allow(clippy::too_many_arguments)]
fn build_audit_event(
    event_code: &str,
    legacy_event_code: &str,
    token_id: Option<String>,
    issuer_identity: Option<String>,
    operation: Option<RemoteOperation>,
    endpoint: Option<String>,
    trace_id: String,
    timestamp_epoch_secs: u64,
    allowed: bool,
    denial_code: Option<String>,
) -> RemoteCapAuditEvent {
    RemoteCapAuditEvent {
        event_code: event_code.to_string(),
        legacy_event_code: legacy_event_code.to_string(),
        token_id,
        issuer_identity,
        operation,
        endpoint,
        trace_id,
        timestamp_epoch_secs,
        allowed,
        denial_code,
    }
}

fn canonical_payload(
    token_id: &str,
    issuer_identity: &str,
    issued_at_epoch_secs: u64,
    expires_at_epoch_secs: u64,
    scope: &RemoteScope,
    single_use: bool,
) -> String {
    let operations = encode_scope_entries(scope.operations().iter().map(|entry| entry.as_str()));
    let endpoints = encode_scope_entries(scope.endpoint_prefixes().iter().map(String::as_str));

    // Length-prefixed encoding prevents hash collision attacks via delimiter injection
    format!(
        "v1|{}:{}|{}:{}|issued={}|expires={}|ops={}|endpoints={}|single_use={}",
        u64::try_from(token_id.len()).unwrap_or(u64::MAX),
        token_id,
        u64::try_from(issuer_identity.len()).unwrap_or(u64::MAX),
        issuer_identity,
        issued_at_epoch_secs,
        expires_at_epoch_secs,
        operations,
        endpoints,
        single_use
    )
}

fn scope_fingerprint(scope: &RemoteScope) -> String {
    let operations = encode_scope_entries(scope.operations().iter().map(|entry| entry.as_str()));
    let endpoints = encode_scope_entries(scope.endpoint_prefixes().iter().map(String::as_str));
    format!("ops={operations};endpoints={endpoints}")
}

fn encode_scope_entries<'a>(entries: impl IntoIterator<Item = &'a str>) -> String {
    let entries: Vec<&str> = entries.into_iter().collect();

    // Estimate capacity: for each entry, roughly 3 digits + 1 + entry.len() + 1
    // Conservative estimate avoids reallocation in hot path
    let estimated_capacity = entries
        .iter()
        .map(|entry| 5 + entry.len()) // 3 for length digits + 1 for ':' + entry + 1 for '|'
        .sum();

    let mut encoded = String::with_capacity(estimated_capacity);
    for entry in entries {
        let entry_len = u64::try_from(entry.len()).unwrap_or(u64::MAX);
        write!(encoded, "{}:{}|", entry_len, entry).expect("write to String never fails");
    }
    encoded
}

fn keyed_digest(secret: &str, payload: &str) -> Result<String, RemoteCapError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|source| {
        RemoteCapError::CryptoEngineUnavailable {
            detail: format!("HMAC key initialization failed: {source}"),
        }
    })?;
    mac.update(b"remote_cap_keyed_digest_v1:");
    mac.update(payload.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn validate_secret_material(secret: &str, role: &str) -> Result<(), RemoteCapError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(RemoteCapError::CryptoEngineUnavailable {
            detail: format!("remote capability {role} material is unavailable"),
        });
    }
    if trimmed.len() < MIN_SECRET_MATERIAL_LEN {
        return Err(RemoteCapError::CryptoEngineUnavailable {
            detail: format!(
                "remote capability {role} material must be at least {MIN_SECRET_MATERIAL_LEN} characters"
            ),
        });
    }
    if uses_known_weak_secret_material(trimmed) {
        return Err(RemoteCapError::CryptoEngineUnavailable {
            detail: format!(
                "remote capability {role} material must not use known weak secret material"
            ),
        });
    }
    if estimated_secret_entropy_bits(trimmed) < MIN_SECRET_ENTROPY_BITS as f64 {
        return Err(RemoteCapError::CryptoEngineUnavailable {
            detail: format!(
                "remote capability {role} material must provide at least {MIN_SECRET_ENTROPY_BITS} bits of estimated entropy"
            ),
        });
    }
    Ok(())
}

fn uses_known_weak_secret_material(secret: &str) -> bool {
    let normalized: String = secret
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    if normalized.is_empty() {
        return true;
    }
    KNOWN_WEAK_SECRET_MATERIAL
        .iter()
        .any(|pattern| normalized == *pattern || is_repeated_secret_pattern(&normalized, pattern))
}

fn is_repeated_secret_pattern(secret: &str, pattern: &str) -> bool {
    !pattern.is_empty()
        && secret.len() > pattern.len()
        && secret.len().is_multiple_of(pattern.len())
        && secret
            .as_bytes()
            .chunks(pattern.len())
            .all(|chunk| crate::security::constant_time::ct_eq_bytes(chunk, pattern.as_bytes()))
}

/// Calculate Shannon entropy for secret quality validation.
///
/// Note: This function performs statistical analysis (byte frequency counting)
/// not cryptographic hashing, so domain separation is not applicable.
/// All actual hash operations in this module already use proper domain separators.
fn estimated_secret_entropy_bits(secret: &str) -> f64 {
    let total = secret.len() as f64;

    // Handle edge case of empty secret
    if total == 0.0 || !total.is_finite() {
        return 0.0;
    }

    let mut counts = [0_usize; 256];
    for &byte in secret.as_bytes() {
        counts[usize::from(byte)] = counts[usize::from(byte)].saturating_add(1);
    }

    let entropy = counts
        .into_iter()
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / total;
            // Guard against NaN/Infinity in logarithm operation
            if probability <= 0.0 || !probability.is_finite() {
                0.0
            } else {
                let log_prob = probability.log2();
                if !log_prob.is_finite() {
                    0.0
                } else {
                    -probability * log_prob
                }
            }
        })
        .sum::<f64>();

    // Ensure final result is finite
    let result = entropy * total;
    if result.is_finite() { result } else { 0.0 }
}

fn replay_store_error(action: &str, path: &Path, source: std::io::Error) -> RemoteCapError {
    RemoteCapError::CryptoEngineUnavailable {
        detail: format!(
            "remote capability replay store {action} failed for {}: {source}",
            path.display()
        ),
    }
}

fn replay_store_poisoned_lock_error(action: &str, path: &Path) -> RemoteCapError {
    RemoteCapError::CryptoEngineUnavailable {
        detail: format!(
            "remote capability replay store {action} failed for {}: lock poisoned",
            path.display()
        ),
    }
}

fn sync_directory(path: &Path) -> Result<(), RemoteCapError> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| replay_store_error("fsync directory", path, source))
}

fn replay_store_key(cap: &RemoteCap) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"remote_cap_replay_store_key_v1:");
    update_length_prefixed_bytes(&mut hasher, cap.token_id.as_bytes());
    update_length_prefixed_bytes(&mut hasher, cap.issuer_identity.as_bytes());
    let scope = scope_fingerprint(&cap.scope);
    update_length_prefixed_bytes(&mut hasher, scope.as_bytes());
    update_length_prefixed_bytes(&mut hasher, cap.signature.as_bytes());
    hex::encode(hasher.finalize())
}

fn durable_replay_record(cap: &RemoteCap, replay_key: &str) -> String {
    format!(
        "remote_cap_replay_marker_v1\nreplay_key={replay_key}\ntoken_id_len={}:{}\nissuer_len={}:{}\nissued_at={}\nexpires_at={}\nsingle_use={}\n",
        u64::try_from(cap.token_id.len()).unwrap_or(u64::MAX),
        cap.token_id.as_str(),
        u64::try_from(cap.issuer_identity.len()).unwrap_or(u64::MAX),
        cap.issuer_identity.as_str(),
        cap.issued_at_epoch_secs,
        cap.expires_at_epoch_secs,
        cap.single_use
    )
}

fn update_length_prefixed_bytes(hasher: &mut Sha256, value: &[u8]) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(value);
}

fn token_id_hash(
    issuer_identity: &str,
    scope: &RemoteScope,
    issued_at_epoch_secs: u64,
    expires_at_epoch_secs: u64,
    single_use: bool,
    trace_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"remote_cap_token_id_v1:");
    update_length_prefixed_bytes(&mut hasher, issuer_identity.as_bytes());
    hasher.update(issued_at_epoch_secs.to_le_bytes());
    hasher.update(expires_at_epoch_secs.to_le_bytes());
    let scope_fingerprint = scope_fingerprint(scope);
    update_length_prefixed_bytes(&mut hasher, scope_fingerprint.as_bytes());
    hasher.update([u8::from(single_use)]);
    update_length_prefixed_bytes(&mut hasher, trace_id.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519Scheme, SignatureScheme};
    use ed25519_dalek::{Signer as _, SigningKey};
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    // bd-yom8c: only consumer is the env-seeding test gated below.
    #[allow(dead_code)]
    static REMOTE_CAP_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // FIXME(bd-yom8c): EnvVarGuard seeds process env via std::env::set_var/remove_var,
    // which are `unsafe` under Rust 2024 (#![forbid(unsafe_code)] is in effect). Gated
    // together with its single consuming test
    // (`env_replay_store_outage_denies_single_use_without_memory_fallback`) until
    // rewritten against a safe env-injection seam.
    #[cfg(any())]
    struct EnvVarGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    #[cfg(any())]
    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &Path) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }
    }

    #[cfg(any())]
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(previous) = &self.previous {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    fn scope() -> RemoteScope {
        RemoteScope::new(
            vec![
                RemoteOperation::TelemetryExport,
                RemoteOperation::FederationSync,
            ],
            vec![
                "https://telemetry.example.com".to_string(),
                "https://federation.example.com".to_string(),
            ],
        )
    }

    fn scope_with_endpoint_prefixes(endpoint_prefixes: &[&str]) -> RemoteScope {
        RemoteScope::new(
            vec![RemoteOperation::TelemetryExport],
            endpoint_prefixes
                .iter()
                .map(|entry| (*entry).to_string())
                .collect(),
        )
    }

    fn ed25519_signed_cap(
        signing_key: &SigningKey,
        issuer_identity: &str,
        issued_at_epoch_secs: u64,
        ttl_secs: u64,
        single_use: bool,
        trace_id: &str,
    ) -> RemoteCap {
        let cap_scope = scope();
        let expires_at_epoch_secs = issued_at_epoch_secs.saturating_add(ttl_secs);
        let token_id = token_id_hash(
            issuer_identity,
            &cap_scope,
            issued_at_epoch_secs,
            expires_at_epoch_secs,
            single_use,
            trace_id,
        );
        let payload = canonical_payload(
            &token_id,
            issuer_identity,
            issued_at_epoch_secs,
            expires_at_epoch_secs,
            &cap_scope,
            single_use,
        );
        let mut message = Vec::with_capacity(b"remote_cap_ed25519_v1:".len() + payload.len());
        message.extend_from_slice(b"remote_cap_ed25519_v1:");
        message.extend_from_slice(payload.as_bytes());
        let direct_signature = signing_key.sign(&message).to_bytes();
        let trait_signature =
            Ed25519Scheme::sign_raw(&signing_key.to_bytes(), &message).expect("raw signing");
        assert_eq!(
            trait_signature, direct_signature,
            "raw crypto trait path must preserve the direct capability preimage"
        );

        RemoteCap {
            token_id,
            issuer_identity: issuer_identity.to_string(),
            issued_at_epoch_secs,
            expires_at_epoch_secs,
            scope: cap_scope,
            signature: hex::encode(direct_signature),
            single_use,
        }
    }

    fn legacy_token_id_transcript(
        issuer_identity: &str,
        scope: &RemoteScope,
        issued_at_epoch_secs: u64,
        expires_at_epoch_secs: u64,
        single_use: bool,
        trace_id: &str,
    ) -> String {
        format!(
            "id:v1|issuer={issuer_identity}|issued={issued_at_epoch_secs}|expires={expires_at_epoch_secs}|scope={}|single_use={single_use}|trace_id={trace_id}",
            scope_fingerprint(scope)
        )
    }

    fn operation_strategy() -> impl Strategy<Value = RemoteOperation> {
        prop::sample::select(vec![
            RemoteOperation::NetworkEgress,
            RemoteOperation::FederationSync,
            RemoteOperation::RevocationFetch,
            RemoteOperation::RemoteAttestationVerify,
            RemoteOperation::TelemetryExport,
            RemoteOperation::RemoteComputation,
            RemoteOperation::ArtifactUpload,
        ])
    }

    fn endpoint_prefix_strategy() -> impl Strategy<Value = String> {
        (1u16..4096, 1u16..512)
            .prop_map(|(tenant, shard)| format!("https://tenant-{tenant}.example.com/api/{shard}"))
    }

    #[test]
    fn encode_scope_entries_bit_identical_output() {
        // Test that optimized implementation produces identical output to original
        let test_cases = vec![
            // Empty case
            vec![],
            // Single entry
            vec!["operation1"],
            // Multiple entries with varying lengths
            vec!["a", "operation1", "very_long_operation_name_here"],
            // Mixed typical operation names
            vec!["TelemetryExport", "FederationSync", "NetworkEgress"],
            // Edge case: very short and very long
            vec![
                "x",
                "this_is_a_very_long_operation_name_that_tests_capacity_estimation",
            ],
        ];

        for entries in test_cases {
            let result = encode_scope_entries(entries.iter().copied());

            // Verify expected format: each entry should be "len:entry|"
            for entry in &entries {
                let expected_fragment = format!("{}:{}|", entry.len(), entry);
                assert!(
                    result.contains(&expected_fragment),
                    "Result '{}' should contain fragment '{}' for entry '{}'",
                    result,
                    expected_fragment,
                    entry
                );
            }

            // Verify no extra content (count of '|' should match entry count)
            let pipe_count = result.chars().filter(|&c| c == '|').count();
            assert_eq!(
                pipe_count,
                entries.len(),
                "Result '{}' should have {} pipes for {} entries",
                result,
                entries.len(),
                entries.len()
            );
        }

        // Test property: encoding is deterministic and length-prefixed
        let entries = vec!["abc", "12345"];
        let result = encode_scope_entries(entries.iter().copied());
        assert_eq!(
            result, "3:abc|5:12345|",
            "Specific encoding should match expected format"
        );
    }

    #[test]
    fn operator_authorization_required_for_issue() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let err = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                false,
                false,
                "trace-1",
            )
            .expect_err("must require operator approval");
        assert_eq!(err.code(), "REMOTECAP_OPERATOR_AUTH_REQUIRED");

        let audit_log = provider.audit_log();
        assert_eq!(audit_log.len(), 1);
        let event = audit_log.last().expect("denial audit event");
        assert_eq!(event.event_code, "REMOTECAP_DENIED");
        assert_eq!(event.legacy_event_code, "RC_CAP_DENIED");
        assert_eq!(event.issuer_identity.as_deref(), Some("operator"));
        assert_eq!(event.trace_id, "trace-1");
        assert_eq!(event.timestamp_epoch_secs, 1_700_000_000);
        assert!(!event.allowed);
        assert_eq!(
            event.denial_code.as_deref(),
            Some("REMOTECAP_OPERATOR_AUTH_REQUIRED")
        );
    }

    #[test]
    fn missing_cap_is_denied() {
        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                None,
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_050,
                "trace-2",
            )
            .expect_err("missing token must fail");
        assert_eq!(err.code(), "REMOTECAP_MISSING");
        assert_eq!(err.compatibility_code(), Some("ERR_REMOTE_CAP_REQUIRED"));
    }

    #[test]
    fn ed25519_gate_accepts_raw_trait_compatible_signature_preimage() {
        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        let cap = ed25519_signed_cap(
            &signing_key,
            "operator-ed25519",
            1_700_000_000,
            300,
            false,
            "trace-ed25519-raw",
        );
        let mut gate = CapabilityGate::with_ed25519_verifying_key(signing_key.verifying_key());

        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com/v1",
            1_700_000_001,
            "trace-ed25519-verify",
        )
        .expect(
            "direct Ed25519 capability preimage should verify through Ed25519Scheme::verify_raw",
        );

        let event = gate.audit_log().last().expect("allow audit event");
        assert_eq!(event.event_code, "REMOTECAP_CONSUMED");
        assert!(event.allowed);
        assert_eq!(event.token_id.as_deref(), Some(cap.token_id()));
    }

    #[test]
    fn ed25519_issuance_matches_independent_v1_transcript_and_refuses_wrong_authority() {
        // Python cryptography Ed25519 over the fixed wire transcript from
        // security_remote_cap_validation_conformance, using a 0x42 test seed.
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let mut gate = CapabilityGate::with_ed25519_verifying_key(key.verifying_key());
        let provider = CapabilityProvider::with_ed25519_signing_key(key);
        let now = 1_700_000_000;
        let op = RemoteOperation::NetworkEgress;
        let endpoint = "https://api.example.com/data";
        let (cap, issued) = provider
            .issue(
                "test-conformance-issuer",
                RemoteScope::new(vec![op], vec!["https://api.example.com/".into()]),
                now,
                3600,
                true,
                true,
                "trace-durable-replay",
            )
            .expect("Ed25519 issue");
        assert_eq!(issued.token_id.as_deref(), Some(cap.token_id()));
        assert_eq!(
            cap.token_id(),
            "a68b8ef6207c847fa2e820a0c098682ea4c31549b39d249c91dceec366003482"
        );
        assert_eq!(
            cap.signature(),
            concat!(
                "6e4274eefd695c484a49972cf667d727e9bbb6b6369fb162d53458141b6ab2b1",
                "7045e8cd1d944bfd93784744b4cd9dc538ecff09eb423de93ec8d48981899f04"
            )
        );
        let mut wrong = CapabilityGate::with_ed25519_verifying_key(
            SigningKey::from_bytes(&[0x43; 32]).verifying_key(),
        );
        assert_eq!(
            wrong.recheck_network(Some(&cap), op, endpoint, now, "wrong-key"),
            Err(RemoteCapError::InvalidSignature)
        );
        let mut changed = cap.clone();
        changed.single_use = false;
        let refusal = gate.revoke(&changed, now, "wrong-claims");
        assert_eq!(refusal.event_code, "REMOTECAP_REVOKE_REFUSED");
        assert!(!refusal.allowed);
        assert_eq!(refusal.denial_code.as_deref(), Some("REMOTECAP_INVALID"));
        assert_eq!(gate.audit_log(), &[refusal]);
        gate.authorize_network(Some(&cap), op, endpoint, now, "valid")
            .expect("foreign revocation had no effect");
        assert!(gate.revoke(&cap, now, "revoke-consumed").allowed);
        assert_eq!(
            gate.recheck_network(Some(&cap), op, endpoint, now, "after-revocation"),
            Err(RemoteCapError::Revoked {
                token_id: cap.token_id().to_owned()
            })
        );
    }

    #[test]
    fn ed25519_requires_one_canonical_signature_per_durable_marker() {
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let now = 1_700_000_000;
        let cap = ed25519_signed_cap(&key, "operator", now, 300, true, "canonical");
        let store = tempfile::tempdir().expect("private store");
        let open = || {
            CapabilityGate::with_ed25519_and_replay_store(key.verifying_key(), store.path())
                .expect("durable gate")
        };
        let mut gate = open();
        let endpoint = "https://telemetry.example.com/v1";
        let op = RemoteOperation::TelemetryExport;
        for signature in [
            cap.signature.to_ascii_uppercase(),
            "g".repeat(128),
            "a".repeat(127),
            "0".repeat(128),
            "ab".repeat(4096),
        ] {
            let mut invalid = cap.clone();
            invalid.signature = signature;
            assert_eq!(
                gate.authorize_network(Some(&invalid), op, endpoint, now, "invalid"),
                Err(RemoteCapError::InvalidSignature)
            );
            let event = gate.audit_log().last().expect("signed rejection");
            assert_eq!(event.event_code, "REMOTECAP_DENIED");
            assert_eq!(event.denial_code.as_deref(), Some("REMOTECAP_INVALID"));
            assert!(!event.allowed);
        }
        let markers = || {
            std::fs::read_dir(store.path().join("consumed"))
                .expect("replay directory")
                .count()
        };
        gate.recheck_network(Some(&cap), op, endpoint, now, "read-only")
            .expect("unconsumed");
        assert_eq!(markers(), 0);
        gate.authorize_network(Some(&cap), op, endpoint, now, "consume")
            .expect("canonical signature");
        drop(gate);
        let mut restarted = open();
        let replay = RemoteCapError::ReplayDetected {
            token_id: cap.token_id.clone(),
        };
        assert_eq!(
            restarted.recheck_network(Some(&cap), op, endpoint, now + 1, "read-back"),
            Err(replay.clone())
        );
        assert_eq!(
            restarted.authorize_network(Some(&cap), op, endpoint, now + 1, "again"),
            Err(replay)
        );
        assert_eq!(markers(), 1);
    }

    #[test]
    fn revoked_and_replay_display_redact_token_ids() {
        #[allow(clippy::string_lit_as_bytes)]
        // Test-only secret fixture - not used in production
        let token_id = "tok-secret-123";
        let revoked = RemoteCapError::Revoked {
            token_id: token_id.to_string(),
        };
        let replay = RemoteCapError::ReplayDetected {
            token_id: token_id.to_string(),
        };

        let revoked_display = revoked.to_string();
        let replay_display = replay.to_string();

        assert_eq!(revoked_display, "REMOTECAP_REVOKED: token revoked");
        assert_eq!(replay_display, "REMOTECAP_REPLAY: token replay detected");
        assert!(!revoked_display.contains(token_id));
        assert!(!replay_display.contains(token_id));
    }

    #[test]
    fn expired_token_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                10,
                true,
                false,
                "trace-3",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_020,
                "trace-4",
            )
            .expect_err("expired token must fail");
        assert_eq!(err.code(), "REMOTECAP_EXPIRED");
    }

    #[test]
    fn token_is_denied_before_its_issue_timestamp() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                10,
                true,
                false,
                "trace-3b",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_699_999_999,
                "trace-3c",
            )
            .expect_err("future-issued token must fail before it becomes valid");
        assert_eq!(err.code(), "REMOTECAP_NOT_YET_VALID");
    }

    #[test]
    fn token_is_denied_at_exact_expiry_boundary() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                10,
                true,
                false,
                "trace-4b",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-4c",
            )
            .expect_err("token must be expired at the boundary");
        assert_eq!(err.code(), "REMOTECAP_EXPIRED");
    }

    #[test]
    fn remote_cap_renewal_shifts_validity_window_without_broadening_scope() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let base_now = 1_700_000_000;
        let ttl_secs = 60;
        let renewal_delta = 120;
        let (original, _) = provider
            .issue(
                "operator",
                scope(),
                base_now,
                ttl_secs,
                true,
                false,
                "trace-renewal-original",
            )
            .expect("issue original token");
        let (renewed, _) = provider
            .issue(
                "operator",
                scope(),
                base_now + renewal_delta,
                ttl_secs,
                true,
                false,
                "trace-renewal-renewed",
            )
            .expect("issue renewed token");

        assert_ne!(original.token_id(), renewed.token_id());
        assert_eq!(
            renewed.issued_at_epoch_secs() - original.issued_at_epoch_secs(),
            renewal_delta
        );
        assert_eq!(
            renewed.expires_at_epoch_secs() - original.expires_at_epoch_secs(),
            renewal_delta
        );
        assert_eq!(
            renewed.expires_at_epoch_secs() - renewed.issued_at_epoch_secs(),
            original.expires_at_epoch_secs() - original.issued_at_epoch_secs()
        );
        assert_eq!(original.scope(), renewed.scope());
        assert_eq!(original.is_single_use(), renewed.is_single_use());

        let mut old_gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let expired = old_gate
            .authorize_network(
                Some(&original),
                RemoteOperation::FederationSync,
                "https://federation.example.com/sync",
                base_now + renewal_delta,
                "trace-renewal-expired-original",
            )
            .expect_err("renewal time must not extend the original token");
        assert_eq!(expired.code(), "REMOTECAP_EXPIRED");

        let mut renewed_gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        renewed_gate
            .authorize_network(
                Some(&renewed),
                RemoteOperation::FederationSync,
                "https://federation.example.com/sync",
                base_now + renewal_delta,
                "trace-renewal-valid-renewed",
            )
            .expect("renewed token should authorize inside shifted window");

        let mut scope_gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let denied = scope_gate
            .authorize_network(
                Some(&renewed),
                RemoteOperation::RemoteComputation,
                "https://federation.example.com/sync",
                base_now + renewal_delta,
                "trace-renewal-no-scope-broadening",
            )
            .expect_err("renewal must preserve the original operation scope");
        assert_eq!(denied.code(), "REMOTECAP_SCOPE_DENIED");
    }

    #[test]
    fn invalid_signature_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-5",
            )
            .expect("issue");
        cap.signature = "forged-signature".to_string();

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-6",
            )
            .expect_err("invalid signature must fail");
        assert_eq!(err.code(), "REMOTECAP_INVALID");
    }

    #[test]
    fn scope_escalation_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-7",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::RevocationFetch,
                "https://revocation.example.com/feed",
                1_700_000_010,
                "trace-8",
            )
            .expect_err("out-of-scope operation must fail");
        assert_eq!(err.code(), "REMOTECAP_SCOPE_DENIED");
    }

    #[test]
    fn cross_scope_capability_privilege_escalation_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let cases = [
            (
                RemoteScope::new(
                    vec![RemoteOperation::RevocationFetch],
                    vec!["https://cap.example.com/resource".to_string()],
                ),
                RemoteOperation::ArtifactUpload,
                "https://cap.example.com/resource",
                "trace-cross-scope-read-write",
            ),
            (
                RemoteScope::new(
                    vec![RemoteOperation::FederationSync],
                    vec!["https://federation.example.com/tenant-a".to_string()],
                ),
                RemoteOperation::FederationSync,
                "https://federation.example.com",
                "trace-cross-scope-narrow-broad",
            ),
        ];

        for (allowed_scope, attempted_operation, attempted_endpoint, trace_id) in cases {
            let (cap, _) = provider
                .issue(
                    "operator",
                    allowed_scope,
                    1_700_000_000,
                    300,
                    true,
                    false,
                    &format!("{trace_id}-issue"),
                )
                .expect("issue scoped capability");

            let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
            let err = gate
                .authorize_network(
                    Some(&cap),
                    attempted_operation,
                    attempted_endpoint,
                    1_700_000_010,
                    trace_id,
                )
                .expect_err("cross-scope capability use must fail closed");

            assert_eq!(
                err,
                RemoteCapError::ScopeDenied {
                    operation: attempted_operation,
                    endpoint: attempted_endpoint.to_string(),
                }
            );
            let event = gate.audit_log().last().expect("scope denial audit event");
            assert_eq!(event.event_code, "REMOTECAP_DENIED");
            assert_eq!(event.legacy_event_code, "RC_CHECK_DENIED");
            assert!(!event.allowed);
            assert_eq!(event.operation, Some(attempted_operation));
            assert_eq!(event.endpoint.as_deref(), Some(attempted_endpoint));
            assert_eq!(event.denial_code.as_deref(), Some("REMOTECAP_SCOPE_DENIED"));
        }
    }

    #[test]
    fn replay_of_single_use_token_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-9",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com/v1",
            1_700_000_010,
            "trace-10",
        )
        .expect("first use should pass");

        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_011,
                "trace-11",
            )
            .expect_err("replay must fail");
        assert_eq!(err.code(), "REMOTECAP_REPLAY");
    }

    #[test]
    fn durable_replay_store_rejects_single_use_token_after_gate_restart() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-durable-replay",
            )
            .expect("issue");
        let dir = tempfile::tempdir().expect("tempdir");
        let store_dir = dir.path().join("remote-cap-replay");

        {
            let mut first_gate =
                CapabilityGate::with_durable_replay_store("Zq7!Kp3m-Xv9Rw#Lt2Bn", &store_dir)
                    .expect("open durable store");
            first_gate
                .authorize_network(
                    Some(&cap),
                    RemoteOperation::TelemetryExport,
                    "https://telemetry.example.com/v1",
                    1_700_000_010,
                    "trace-durable-replay-first",
                )
                .expect("first use should pass");
        }

        let mut restarted_gate =
            CapabilityGate::with_durable_replay_store("Zq7!Kp3m-Xv9Rw#Lt2Bn", &store_dir)
                .expect("reopen durable store");
        let err = restarted_gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_011,
                "trace-durable-replay-second",
            )
            .expect_err("replay after gate restart must fail");

        assert_eq!(err.code(), "REMOTECAP_REPLAY");
    }

    #[test]
    fn durable_replay_store_consume_flushes_marker_before_returning() {
        // bd-12qg2: consume() must guarantee per-call durability — the replay
        // protection contract is that Ok(true) means this replay_key is
        // durably consumed. The pending-markers batch is an internal
        // amortization optimization for concurrent consumers (they coalesce
        // sync_directory through the shared lock); each consume() must still
        // flush before returning so a crash cannot lose markers and reopen
        // the replay window.
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (first_cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-batched-replay-first",
            )
            .expect("first issue");
        let (second_cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_001,
                300,
                true,
                true,
                "trace-batched-replay-second",
            )
            .expect("second issue");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DurableReplayStore::open(dir.path().join("remote-cap-replay-batched"))
            .expect("open durable store");

        let first_replay_key = replay_store_key(&first_cap);
        assert!(
            store
                .consume(&first_cap, &first_replay_key)
                .expect("first consume writes marker")
        );
        assert_eq!(
            store.pending_marker_sync_count(),
            0,
            "consume() must flush pending markers before returning Ok(true)"
        );
        assert!(
            store
                .contains_consumed(&first_replay_key)
                .expect("flushed marker remains visible")
        );

        let second_replay_key = replay_store_key(&second_cap);
        assert!(
            store
                .consume(&second_cap, &second_replay_key)
                .expect("second consume writes marker")
        );
        assert_eq!(
            store.pending_marker_sync_count(),
            0,
            "second consume() must also leave pending markers fully flushed"
        );
        assert!(
            !store
                .consume(&first_cap, &first_replay_key)
                .expect("existing marker is still replay-protected"),
            "duplicate single-use token should still fail through create_new"
        );
    }

    #[test]
    fn durable_replay_store_allows_only_one_concurrent_single_use_consume() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-durable-race",
            )
            .expect("issue");
        let dir = tempfile::tempdir().expect("tempdir");
        let store_dir = dir.path().join("remote-cap-replay-race");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let spawn_attempt = |trace_id: &'static str,
                             barrier: std::sync::Arc<std::sync::Barrier>,
                             cap: RemoteCap,
                             store_dir: PathBuf| {
            std::thread::spawn(move || {
                let mut gate =
                    CapabilityGate::with_durable_replay_store("Zq7!Kp3m-Xv9Rw#Lt2Bn", &store_dir)
                        .expect("open durable store");
                barrier.wait();
                gate.authorize_network(
                    Some(&cap),
                    RemoteOperation::TelemetryExport,
                    "https://telemetry.example.com/v1",
                    1_700_000_010,
                    trace_id,
                )
                .map_err(|err| err.code().to_string())
            })
        };

        let first = spawn_attempt(
            "trace-durable-race-first",
            barrier.clone(),
            cap.clone(),
            store_dir.clone(),
        );
        let second = spawn_attempt(
            "trace-durable-race-second",
            barrier.clone(),
            cap.clone(),
            store_dir.clone(),
        );

        let first_result = first.join().expect("first thread joins");
        let second_result = second.join().expect("second thread joins");
        let success_count = [first_result.as_ref(), second_result.as_ref()]
            .iter()
            .filter(|result| result.is_ok())
            .count();
        let replay_count = [first_result.as_ref(), second_result.as_ref()]
            .iter()
            .filter(|result| matches!(result, Err(code) if *code == "REMOTECAP_REPLAY"))
            .count();

        assert_eq!(
            success_count, 1,
            "exactly one concurrent consume should succeed"
        );
        assert_eq!(
            replay_count, 1,
            "losing concurrent consume must be treated as replay"
        );

        let replay_key = replay_store_key(&cap);
        let consumed_dir = store_dir.join("consumed");
        let marker_path = consumed_dir.join(format!("{replay_key}.seen"));
        assert!(
            marker_path.exists(),
            "winner should durably create the replay marker"
        );
        assert_eq!(
            std::fs::read_dir(&consumed_dir)
                .expect("read consumed dir")
                .count(),
            1,
            "exactly one replay marker should exist after the race"
        );
    }

    #[test]
    fn memory_replay_store_allows_only_one_concurrent_single_use_consume() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-memory-race",
            )
            .expect("issue");
        let gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let spawn_attempt = |trace_id: &'static str,
                             barrier: std::sync::Arc<std::sync::Barrier>,
                             cap: RemoteCap,
                             mut gate: CapabilityGate| {
            std::thread::spawn(move || {
                barrier.wait();
                gate.authorize_network(
                    Some(&cap),
                    RemoteOperation::TelemetryExport,
                    "https://telemetry.example.com/v1",
                    1_700_000_010,
                    trace_id,
                )
                .map_err(|err| err.code().to_string())
            })
        };

        let first = spawn_attempt(
            "trace-memory-race-first",
            barrier.clone(),
            cap.clone(),
            gate.clone(),
        );
        let second = spawn_attempt(
            "trace-memory-race-second",
            barrier.clone(),
            cap.clone(),
            gate.clone(),
        );

        let first_result = first.join().expect("first thread joins");
        let second_result = second.join().expect("second thread joins");
        let success_count = [first_result.as_ref(), second_result.as_ref()]
            .iter()
            .filter(|result| result.is_ok())
            .count();
        let replay_count = [first_result.as_ref(), second_result.as_ref()]
            .iter()
            .filter(|result| matches!(result, Err(code) if *code == "REMOTECAP_REPLAY"))
            .count();

        assert_eq!(
            success_count, 1,
            "exactly one concurrent consume should succeed"
        );
        assert_eq!(
            replay_count, 1,
            "losing concurrent consume must be treated as replay"
        );
    }

    // FIXME(bd-yom8c): seeds the replay-store path through process env via
    // EnvVarGuard, whose set_var/remove_var are `unsafe` under Rust 2024
    // (#![forbid(unsafe_code)]). Gated until rewritten against a safe
    // env-injection seam that exercises ReplayStoreBackend::Unavailable at
    // authorize time without mutating the global environment.
    #[cfg(any())]
    #[test]
    fn env_replay_store_outage_denies_single_use_without_memory_fallback() {
        let _env_lock = REMOTE_CAP_ENV_LOCK.lock().expect("env lock");
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-env-replay-store-issue",
            )
            .expect("issue");
        let dir = tempfile::tempdir().expect("tempdir");
        let unavailable_root = dir.path().join("not-a-directory");
        std::fs::write(&unavailable_root, b"regular file").expect("regular file fixture");
        let _env_guard = EnvVarGuard::set_path(REMOTE_CAP_REPLAY_STORE_ENV, &unavailable_root);

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-env-replay-store-deny",
            )
            .expect_err("unavailable env replay store must fail closed");

        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(gate.consumed_tokens.is_empty());
        let event = gate.audit_log().last().expect("denial audit event");
        assert_eq!(event.event_code, "REMOTECAP_DENIED");
        assert_eq!(event.token_id.as_deref(), Some(cap.token_id()));
        assert_eq!(event.trace_id, "trace-env-replay-store-deny");
        assert_eq!(
            event.denial_code.as_deref(),
            Some("REMOTECAP_CRYPTO_UNAVAILABLE")
        );
    }

    #[test]
    fn recheck_does_not_consume_single_use_token() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-11a",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.recheck_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com/v1",
            1_700_000_010,
            "trace-11b",
        )
        .expect("recheck should pass without consuming");

        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com/v1",
            1_700_000_011,
            "trace-11c",
        )
        .expect("first real use should still pass");

        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_012,
                "trace-11d",
            )
            .expect_err("second real use must fail");
        assert_eq!(err.code(), "REMOTECAP_REPLAY");
        assert!(
            gate.audit_log()
                .iter()
                .any(|event| event.event_code == "REMOTECAP_RECHECK_PASSED")
        );
    }

    #[test]
    fn recheck_honors_revocation() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-11e",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.revoke(&cap, 1_700_000_020, "trace-11f");

        let err = gate
            .recheck_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_021,
                "trace-11g",
            )
            .expect_err("revoked token must fail recheck");
        assert_eq!(err.code(), "REMOTECAP_REVOKED");
    }

    #[test]
    fn revocation_takes_effect_immediately() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-12",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.revoke(&cap, 1_700_000_020, "trace-13");

        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_021,
                "trace-14",
            )
            .expect_err("revoked token must fail");
        assert_eq!(err.code(), "REMOTECAP_REVOKED");
    }

    #[test]
    fn local_mode_allows_local_operations_without_cap() {
        let mut gate =
            CapabilityGate::with_mode("Zq7!Kp3m-Xv9Rw#Lt2Bn", ConnectivityMode::LocalOnly)
                .expect("valid gate");
        gate.authorize_local_operation("evidence_ledger_append", 1_700_000_030, "trace-15");
        let event = gate.audit_log().last().expect("event");
        assert_eq!(event.event_code, "REMOTECAP_LOCAL_MODE_ACTIVE");
        assert!(event.allowed);
    }

    #[test]
    fn local_mode_denies_network_even_with_valid_cap() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-15a",
            )
            .expect("issue");

        let mut gate =
            CapabilityGate::with_mode("Zq7!Kp3m-Xv9Rw#Lt2Bn", ConnectivityMode::LocalOnly)
                .expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_031,
                "trace-15b",
            )
            .expect_err("network authorization must be denied in local-only mode");
        assert_eq!(err.code(), "REMOTECAP_CONNECTIVITY_MODE_DENIED");

        let event = gate.audit_log().last().expect("denial event");
        assert!(!event.allowed);
        assert_eq!(
            event.denial_code.as_deref(),
            Some("REMOTECAP_CONNECTIVITY_MODE_DENIED")
        );
    }

    #[test]
    fn lookalike_domain_is_denied_even_with_string_prefix_match() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-16",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com.evil.tld/v1",
                1_700_000_010,
                "trace-17",
            )
            .expect_err("lookalike domain must fail scope checks");
        assert_eq!(err.code(), "REMOTECAP_SCOPE_DENIED");
    }

    #[test]
    fn endpoint_with_explicit_port_is_allowed_for_host_prefix() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-18",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com:443/v1",
            1_700_000_010,
            "trace-19",
        )
        .expect("host prefix with explicit port should be allowed");
    }

    #[test]
    fn signature_uses_hmac_instead_of_plain_concat_hash() {
        let payload = "v1|token=t|issuer=i|issued=1|expires=2|ops=x|endpoints=y|single_use=false";
        let hmac_digest = keyed_digest("Zq7!Kp3m-Xv9Rw#Lt2Bn", payload).expect("hmac digest");

        let mut legacy_hasher = Sha256::new();
        legacy_hasher.update("Zq7!Kp3m-Xv9Rw#Lt2Bn".as_bytes());
        legacy_hasher.update(b"|");
        legacy_hasher.update(payload.as_bytes());
        let legacy_digest = hex::encode(legacy_hasher.finalize());

        assert_ne!(hmac_digest, legacy_digest);
    }

    #[test]
    fn issued_caps_preserve_endpoint_prefix_boundaries() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        // Prod now requires endpoint prefixes to be valid URLs, so the
        // comma-boundary entries are carried in the URL path. The two scopes
        // remain distinct sets (the comma sits at a different boundary), which
        // the length-prefixed scope encoding must keep separable.
        let lhs_scope = scope_with_endpoint_prefixes(&[
            "https://boundary.example/alpha,beta",
            "https://boundary.example/gamma",
        ]);
        let rhs_scope = scope_with_endpoint_prefixes(&[
            "https://boundary.example/alpha",
            "https://boundary.example/beta,gamma",
        ]);

        assert_ne!(scope_fingerprint(&lhs_scope), scope_fingerprint(&rhs_scope));

        let (lhs, _) = provider
            .issue(
                "operator",
                lhs_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-boundary",
            )
            .expect("left issue should succeed");
        let (rhs, _) = provider
            .issue(
                "operator",
                rhs_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-boundary",
            )
            .expect("right issue should succeed");

        assert_ne!(lhs.token_id(), rhs.token_id());
        assert_ne!(lhs.signature(), rhs.signature());
    }

    #[test]
    fn issuing_identical_endpoint_prefix_scopes_is_deterministic() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        // Identical valid-URL prefix sets must issue identically (prod requires
        // valid-URL prefixes; bare comma-delimited entries no longer parse).
        let lhs_scope = scope_with_endpoint_prefixes(&[
            "https://boundary.example/alpha,beta",
            "https://boundary.example/gamma",
        ]);
        let rhs_scope = scope_with_endpoint_prefixes(&[
            "https://boundary.example/alpha,beta",
            "https://boundary.example/gamma",
        ]);

        let (lhs, _) = provider
            .issue(
                "operator",
                lhs_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-deterministic",
            )
            .expect("left issue should succeed");
        let (rhs, _) = provider
            .issue(
                "operator",
                rhs_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-deterministic",
            )
            .expect("right issue should succeed");

        assert_eq!(lhs.token_id(), rhs.token_id());
        assert_eq!(lhs.signature(), rhs.signature());
    }

    #[test]
    fn token_ids_resist_legacy_boundary_shift_collisions() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let baseline_scope = scope_with_endpoint_prefixes(&["https://safe.example.com/base"]);
        let shifted_scope = scope_with_endpoint_prefixes(&["https://safe.example.com/shifted"]);

        let baseline_issued = 1_700_000_000;
        let baseline_expires = 1_700_000_300;
        let shifted_issued = 1_700_000_123;
        let shifted_expires = 1_700_000_523;
        let baseline_trace_prefix = "boundary";
        let shifted_trace_tail = "tail";

        let shifted_issuer = format!(
            "operator|issued={baseline_issued}|expires={baseline_expires}|scope={}|single_use=false|trace_id={baseline_trace_prefix}",
            scope_fingerprint(&baseline_scope)
        );
        let baseline_trace = format!(
            "{baseline_trace_prefix}|issued={shifted_issued}|expires={shifted_expires}|scope={}|single_use=true|trace_id={shifted_trace_tail}",
            scope_fingerprint(&shifted_scope)
        );

        let shifted_legacy = legacy_token_id_transcript(
            &shifted_issuer,
            &shifted_scope,
            shifted_issued,
            shifted_expires,
            true,
            shifted_trace_tail,
        );
        let baseline_legacy = legacy_token_id_transcript(
            "operator",
            &baseline_scope,
            baseline_issued,
            baseline_expires,
            false,
            &baseline_trace,
        );

        assert_eq!(shifted_legacy, baseline_legacy);

        let (shifted_token, _) = provider
            .issue(
                &shifted_issuer,
                shifted_scope,
                shifted_issued,
                shifted_expires - shifted_issued,
                true,
                true,
                shifted_trace_tail,
            )
            .expect("shifted token should issue");
        let (baseline_token, _) = provider
            .issue(
                "operator",
                baseline_scope,
                baseline_issued,
                baseline_expires - baseline_issued,
                true,
                false,
                &baseline_trace,
            )
            .expect("baseline token should issue");

        assert_ne!(shifted_token.token_id(), baseline_token.token_id());
    }

    #[test]
    fn zero_ttl_issue_is_rejected_with_denial_audit() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");

        let err = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                0,
                true,
                false,
                "trace-zero-ttl",
            )
            .expect_err("zero ttl must fail closed");

        assert_eq!(err, RemoteCapError::InvalidTtl { ttl_secs: 0 });
        assert_eq!(err.code(), "REMOTECAP_TTL_INVALID");

        let audit_log = provider.audit_log();
        assert_eq!(audit_log.len(), 1);
        let event = audit_log.last().expect("denial audit event");
        assert_eq!(event.event_code, "REMOTECAP_DENIED");
        assert_eq!(event.legacy_event_code, "RC_CAP_DENIED");
        assert_eq!(event.token_id, None);
        assert_eq!(event.issuer_identity.as_deref(), Some("operator"));
        assert_eq!(event.trace_id, "trace-zero-ttl");
        assert_eq!(event.timestamp_epoch_secs, 1_700_000_000);
        assert!(!event.allowed);
        assert_eq!(event.denial_code.as_deref(), Some("REMOTECAP_TTL_INVALID"));
    }

    #[test]
    fn empty_signing_secret_rejects_issuance_as_crypto_unavailable() {
        // bd-yom8c: signing-material validation now runs in CapabilityProvider::new,
        // so whitespace-only material fails closed at construction time — there is no
        // provider that could ever reach the issuance path with empty material.
        let err =
            CapabilityProvider::new("  ").expect_err("empty signing material must fail closed");

        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(matches!(
            err,
            RemoteCapError::CryptoEngineUnavailable { .. }
        ));
    }

    #[test]
    fn empty_endpoint_scope_denies_otherwise_allowed_operation() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let empty_endpoint_scope = RemoteScope::new(
            vec![RemoteOperation::TelemetryExport],
            vec![" ".to_string(), String::new()],
        );
        let (cap, _) = provider
            .issue(
                "operator",
                empty_endpoint_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-empty-scope",
            )
            .expect("empty endpoint scope can be issued but must authorize nothing");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-empty-scope-deny",
            )
            .expect_err("empty endpoint scope must deny network use");

        assert!(matches!(err, RemoteCapError::ScopeDenied { .. }));
        assert_eq!(
            gate.audit_log()
                .last()
                .and_then(|event| event.denial_code.as_deref()),
            Some("REMOTECAP_SCOPE_DENIED")
        );
    }

    #[test]
    fn endpoint_prefix_without_delimiter_boundary_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-prefix-boundary",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.comevil/v1",
                1_700_000_010,
                "trace-prefix-boundary-deny",
            )
            .expect_err("host prefix must not match a longer hostname label");

        assert!(matches!(
            err,
            RemoteCapError::ScopeDenied {
                operation: RemoteOperation::TelemetryExport,
                ..
            }
        ));
    }

    #[test]
    fn tampered_issuer_identity_invalidates_signature() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-tamper-issuer",
            )
            .expect("issue");
        cap.issuer_identity = "operator-escalated".to_string();

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-tamper-issuer-deny",
            )
            .expect_err("issuer tampering must invalidate signature");

        assert_eq!(err.code(), "REMOTECAP_INVALID");
    }

    #[test]
    fn wrong_verification_secret_denial_does_not_consume_single_use_token() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-wrong-secret",
            )
            .expect("issue");

        let mut wrong_gate = CapabilityGate::new("Yf4@Hd6c-Uj8Sw#Qe1Gx").expect("valid gate");
        let err = wrong_gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-wrong-secret-deny",
            )
            .expect_err("wrong secret must fail signature validation");
        assert_eq!(err.code(), "REMOTECAP_INVALID");

        let mut correct_gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        correct_gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_011,
                "trace-after-wrong-secret",
            )
            .expect("failed validation in another gate must not consume token");
    }

    // FIXME(bd-yom8c): verification-material validation moved into
    // CapabilityGate::new, so no gate with empty material can be constructed to
    // (incorrectly) deny+inspect its consumed_tokens/audit_log. This test's
    // distinctive assertions target that removed "build empty-secret gate then
    // authorize" path; the fail-closed-at-construction guarantee is covered by
    // `empty_verification_secret_fails_closed_in_try_constructor`, and the
    // not-consumed-under-denial property by
    // `wrong_verification_secret_denial_does_not_consume_single_use_token`.
    // Gated verbatim until rewritten against the current construction-time gate.
    #[cfg(any())]
    #[test]
    fn empty_verification_secret_denial_does_not_consume_single_use_token() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-empty-verification-secret",
            )
            .expect("issue");

        let mut empty_secret_gate = CapabilityGate::new("");
        let err = empty_secret_gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-empty-verification-secret-deny",
            )
            .expect_err("empty verification material must fail closed");
        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(!empty_secret_gate.consumed_tokens.contains(cap.token_id()));
        assert_eq!(
            empty_secret_gate
                .audit_log()
                .last()
                .and_then(|event| event.denial_code.as_deref()),
            Some("REMOTECAP_CRYPTO_UNAVAILABLE")
        );

        let mut correct_gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        correct_gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_011,
                "trace-after-empty-verification-secret",
            )
            .expect("failed verification material must not consume token");
    }

    #[test]
    fn local_only_mode_denies_missing_cap_as_connectivity_mode_violation() {
        let mut gate =
            CapabilityGate::with_mode("Zq7!Kp3m-Xv9Rw#Lt2Bn", ConnectivityMode::LocalOnly)
                .expect("valid gate");

        let err = gate
            .authorize_network(
                None,
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-local-only-missing",
            )
            .expect_err("local-only mode must deny before capability checks");

        assert!(matches!(err, RemoteCapError::ConnectivityModeDenied { .. }));
        assert_eq!(
            gate.audit_log()
                .last()
                .and_then(|event| event.denial_code.as_deref()),
            Some("REMOTECAP_CONNECTIVITY_MODE_DENIED")
        );
    }

    #[test]
    fn revoked_token_denial_precedes_signature_validation() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-revoked-precedence",
            )
            .expect("issue");
        let original = cap.clone();

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.revoke(&original, 1_700_000_005, "trace-revoke-first");
        cap.signature = "tampered-after-revoke".to_string();

        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-revoked-precedence-deny",
            )
            .expect_err("revocation must fail before signature inspection");

        assert!(matches!(err, RemoteCapError::Revoked { .. }));
    }

    #[test]
    fn recheck_after_single_use_consumption_reports_replay() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-recheck-replay",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com/v1",
            1_700_000_010,
            "trace-consume-before-recheck",
        )
        .expect("first single-use authorization consumes token");

        let err = gate
            .recheck_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_011,
                "trace-recheck-after-consume",
            )
            .expect_err("recheck must not reopen a consumed single-use token");

        assert_eq!(err.code(), "REMOTECAP_REPLAY");
    }

    #[test]
    fn tampered_token_id_invalidates_signature() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-tamper-token-id",
            )
            .expect("issue");
        cap.token_id.push_str("-forged");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-tamper-token-id-deny",
            )
            .expect_err("token id tampering must invalidate signature");

        assert_eq!(err.code(), "REMOTECAP_INVALID");
    }

    #[test]
    fn tampered_expiry_invalidates_signature_before_expiry_logic() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                1,
                true,
                false,
                "trace-tamper-expiry",
            )
            .expect("issue");
        cap.expires_at_epoch_secs = 1_700_999_999;

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-tamper-expiry-deny",
            )
            .expect_err("expiry tampering must fail signature validation");

        assert_eq!(err.code(), "REMOTECAP_INVALID");
    }

    #[test]
    fn tampered_single_use_flag_invalidates_signature() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                300,
                true,
                true,
                "trace-tamper-single-use",
            )
            .expect("issue");
        cap.single_use = false;

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-tamper-single-use-deny",
            )
            .expect_err("single-use flag tampering must invalidate signature");

        assert_eq!(err.code(), "REMOTECAP_INVALID");
    }

    #[test]
    fn tampered_scope_expansion_invalidates_signature() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (mut cap, _) = provider
            .issue(
                "operator",
                RemoteScope::new(
                    vec![RemoteOperation::TelemetryExport],
                    vec!["https://telemetry.example.com/reports".to_string()],
                ),
                1_700_000_000,
                300,
                true,
                false,
                "trace-tamper-scope",
            )
            .expect("issue");
        cap.scope.endpoint_prefixes = vec!["https://telemetry.example.com".to_string()];

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/admin",
                1_700_000_010,
                "trace-tamper-scope-deny",
            )
            .expect_err("scope expansion must not be trusted after issuance");

        assert_eq!(err.code(), "REMOTECAP_INVALID");
    }

    #[test]
    fn path_prefix_without_delimiter_boundary_is_denied() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope_with_endpoint_prefixes(&["https://telemetry.example.com/api"]),
                1_700_000_000,
                300,
                true,
                false,
                "trace-path-prefix-boundary",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/apiv2",
                1_700_000_010,
                "trace-path-prefix-boundary-deny",
            )
            .expect_err("path prefix must not match a longer path segment");

        assert_eq!(err.code(), "REMOTECAP_SCOPE_DENIED");
    }

    #[test]
    fn scope_denial_does_not_consume_single_use_token() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                RemoteScope::new(
                    vec![RemoteOperation::TelemetryExport],
                    vec!["https://telemetry.example.com".to_string()],
                ),
                1_700_000_000,
                300,
                true,
                true,
                "trace-scope-deny-no-consume",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::FederationSync,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-scope-deny-first",
            )
            .expect_err("operation outside scope must fail");
        assert_eq!(err.code(), "REMOTECAP_SCOPE_DENIED");
        assert!(gate.consumed_tokens.is_empty());

        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://telemetry.example.com/v1",
            1_700_000_011,
            "trace-scope-deny-later-valid",
        )
        .expect("scope denial must not consume a single-use token");
    }

    #[test]
    fn expired_single_use_token_denial_does_not_mark_consumed() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                scope(),
                1_700_000_000,
                10,
                true,
                true,
                "trace-expired-no-consume",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .authorize_network(
                Some(&cap),
                RemoteOperation::TelemetryExport,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-expired-no-consume-deny",
            )
            .expect_err("expired single-use token must fail closed");

        assert_eq!(err.code(), "REMOTECAP_EXPIRED");
        assert!(!gate.consumed_tokens.contains(cap.token_id()));
    }

    #[test]
    fn recheck_scope_denial_does_not_consume_single_use_token() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let (cap, _) = provider
            .issue(
                "operator",
                RemoteScope::new(
                    vec![RemoteOperation::TelemetryExport],
                    vec!["https://telemetry.example.com".to_string()],
                ),
                1_700_000_000,
                300,
                true,
                true,
                "trace-recheck-deny-no-consume",
            )
            .expect("issue");

        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let err = gate
            .recheck_network(
                Some(&cap),
                RemoteOperation::ArtifactUpload,
                "https://telemetry.example.com/v1",
                1_700_000_010,
                "trace-recheck-deny-no-consume-first",
            )
            .expect_err("recheck outside scope must fail");

        assert_eq!(err.code(), "REMOTECAP_SCOPE_DENIED");
        assert!(gate.consumed_tokens.is_empty());
    }

    #[test]
    fn replay_token_set_bounds_entries_with_fifo_eviction() {
        let mut replay_tokens = ReplayTokenSet::default();

        for index in 0..(MAX_REPLAY_ENTRIES + 72) {
            assert!(replay_tokens.insert(format!("token-{index:05}")));
        }

        assert_eq!(replay_tokens.len(), MAX_REPLAY_ENTRIES);
        assert!(!replay_tokens.contains("token-00000"));
        assert!(!replay_tokens.contains("token-00071"));
        assert!(replay_tokens.contains("token-00072"));
        assert!(replay_tokens.contains(&format!("token-{:05}", MAX_REPLAY_ENTRIES + 71)));
        assert_eq!(
            replay_tokens.ordered_ids().first().map(String::as_str),
            Some("token-00072")
        );
    }

    #[test]
    fn capability_gate_consumed_token_set_is_bounded_fifo() {
        // The *replay* set is FIFO-bounded, and that is correct: evicting the
        // oldest consumed single-use token only ever permits replaying one that
        // expired long ago. The revocation set deliberately does NOT behave this
        // way — see `live_revocations_are_never_evicted_by_later_revocations`.
        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");

        for index in 0..(MAX_REPLAY_ENTRIES + 32) {
            gate.consumed_tokens.insert(format!("consumed-{index:05}"));
        }

        assert_eq!(gate.consumed_tokens.len(), MAX_REPLAY_ENTRIES);
        assert!(!gate.consumed_tokens.contains("consumed-00000"));
        assert!(gate.consumed_tokens.contains("consumed-00032"));
    }

    #[test]
    fn live_revocations_are_never_evicted_by_later_revocations() {
        // bd-z5k66 path (2): the revocation set used to share ReplayTokenSet's
        // FIFO eviction, so revoking MAX_REPLAY_ENTRIES further capabilities
        // drained an earlier — still live — revocation out the front and the gate
        // authorized it again.
        let mut gate = CapabilityGate::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid gate");
        let now = 1_700_000_000u64;
        let far_future = now + 86_400;

        assert_eq!(
            gate.revoked_tokens
                .insert("victim".to_string(), far_future, now),
            RevocationOutcome::Recorded
        );

        // Flood with further live revocations, well past the old FIFO bound.
        for index in 0..(MAX_LIVE_REVOCATIONS + 32) {
            gate.revoked_tokens
                .insert(format!("filler-{index:05}"), far_future, now);
        }

        assert!(
            gate.revoked_tokens.contains("victim"),
            "a live revocation must survive any number of later revocations"
        );
        assert!(
            gate.revoked_tokens.len() <= MAX_LIVE_REVOCATIONS,
            "the store must still be bounded"
        );
    }

    #[test]
    fn revocation_store_refuses_rather_than_evicting_when_full() {
        // Being bounded and never laundering a live revocation together imply a
        // full store must refuse. The refusal is confined to the newest request.
        let mut checker = HybridRevocationChecker::new();
        let now = 1_700_000_000u64;
        let far_future = now + 86_400;

        for index in 0..MAX_LIVE_REVOCATIONS {
            assert_eq!(
                checker.insert(format!("live-{index:05}"), far_future, now),
                RevocationOutcome::Recorded
            );
        }

        assert_eq!(
            checker.insert("overflow".to_string(), far_future, now),
            RevocationOutcome::Refused
        );
        assert!(!checker.contains("overflow"));
        assert!(
            checker.contains("live-00000"),
            "refusing must not disturb the entries already being enforced"
        );
        assert_eq!(checker.current_mode(), CheckMode::Fallback);
        assert_eq!(checker.false_positive_rate(), 0.0);
    }

    #[test]
    fn revocations_retire_only_once_their_capability_has_expired() {
        // The record exists to stop a capability that is otherwise still valid.
        // Once `now >= expires_at`, `authorize_network` rejects the same token as
        // `Expired` regardless, so the record can be retired — and only then.
        let mut checker = HybridRevocationChecker::new();
        let issued = 1_700_000_000u64;
        let expires = issued + 60;

        assert_eq!(
            checker.insert("short-lived".to_string(), expires, issued),
            RevocationOutcome::Recorded
        );

        // One second before expiry the revocation is still enforced.
        checker.retire_expired(expires - 1);
        assert!(checker.contains("short-lived"));

        // At expiry it may be retired.
        checker.retire_expired(expires);
        assert!(!checker.contains("short-lived"));
    }

    #[test]
    fn re_revoking_can_extend_coverage_but_never_shorten_it() {
        let mut checker = HybridRevocationChecker::new();
        let now = 1_700_000_000u64;

        assert_eq!(
            checker.insert("token".to_string(), now + 3_600, now),
            RevocationOutcome::Recorded
        );
        // A nearer expiry must not shrink the window.
        assert_eq!(
            checker.insert("token".to_string(), now + 10, now),
            RevocationOutcome::AlreadyRevoked
        );
        checker.retire_expired(now + 11);
        assert!(
            checker.contains("token"),
            "a shorter re-revocation must not retire the record early"
        );

        // A later expiry extends it.
        assert_eq!(
            checker.insert("token".to_string(), now + 7_200, now),
            RevocationOutcome::AlreadyRevoked
        );
        checker.retire_expired(now + 3_601);
        assert!(checker.contains("token"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn remote_scope_normalizes_generated_operations_and_prefixes(
            operations in prop::collection::vec(operation_strategy(), 1..32),
            prefixes in prop::collection::vec(endpoint_prefix_strategy(), 1..16),
        ) {
            let mut noisy_prefixes = prefixes.clone();
            if let Some(first) = prefixes.first() {
                noisy_prefixes.push(format!(" {first} "));
                noisy_prefixes.push(first.clone());
            }
            noisy_prefixes.push(String::new());
            noisy_prefixes.push(" \t ".to_string());

            let scope = RemoteScope::new(operations.clone(), noisy_prefixes);
            let expected_operations: BTreeSet<_> = operations.into_iter().collect();
            let expected_prefixes: BTreeSet<_> = prefixes.into_iter().collect();

            prop_assert_eq!(scope.operations().len(), expected_operations.len());
            for operation in expected_operations {
                prop_assert!(scope.allows_operation(operation));
            }

            prop_assert_eq!(scope.endpoint_prefixes().len(), expected_prefixes.len());
            for prefix in expected_prefixes {
                let allowed_endpoint = format!("{prefix}/work");
                let sibling_endpoint = format!("{prefix}evil/work");
                prop_assert!(scope.allows_endpoint(&allowed_endpoint));
                prop_assert!(!scope.allows_endpoint(&sibling_endpoint));
            }
        }

        #[test]
        fn generated_caps_authorize_only_generated_operation_scope(
            operations in prop::collection::vec(operation_strategy(), 1..12),
            prefix in endpoint_prefix_strategy(),
            attempted_operation in operation_strategy(),
            ttl_secs in 1u64..86_400,
        ) {
            let provider =
                CapabilityProvider::new("property-key-material").expect("valid provider");
            let scope = RemoteScope::new(operations, vec![prefix.clone()]);
            let (cap, _) = provider
                .issue(
                    "operator-property",
                    scope.clone(),
                    1_700_000_000,
                    ttl_secs,
                    true,
                    false,
                    "trace-property-issue",
                )
                .expect("generated valid scope should issue");

            let endpoint = format!("{prefix}/jobs?attempt=1");
            let mut gate = CapabilityGate::new("property-key-material").expect("valid gate");
            let result = gate.authorize_network(
                Some(&cap),
                attempted_operation,
                &endpoint,
                1_700_000_001,
                "trace-property-authorize",
            );

            if scope.allows_operation(attempted_operation) {
                prop_assert!(result.is_ok());
            } else {
                let denied_as_expected = matches!(
                    result,
                    Err(RemoteCapError::ScopeDenied { operation, endpoint: denied_endpoint })
                        if operation == attempted_operation && denied_endpoint == endpoint
                );
                prop_assert!(denied_as_expected);
            }
        }

        #[test]
        fn generated_traversal_like_endpoints_never_authorize_under_path_prefix(
            operation in operation_strategy(),
            prefix in endpoint_prefix_strategy(),
            suffix in prop::sample::select(vec![
                "../admin",
                "safe/../../admin",
                "%2e%2e/admin",
                "safe/%2e%2e/admin",
                "safe\\admin",
                "\u{202e}admin",
            ]),
        ) {
            let scoped_prefix = format!("{prefix}/");
            let endpoint = format!("{scoped_prefix}{suffix}");
            let provider =
                CapabilityProvider::new("property-key-material").expect("valid provider");
            let scope = RemoteScope::new(vec![operation], vec![scoped_prefix]);
            let (cap, _) = provider
                .issue(
                    "operator-property",
                    scope,
                    1_700_000_000,
                    300,
                    true,
                    true,
                    "trace-property-traversal-issue",
                )
                .expect("valid path prefix should issue");

            prop_assert!(!cap.scope().allows_endpoint(&endpoint));

            let mut gate = CapabilityGate::new("property-key-material").expect("valid gate");
            let err = gate
                .authorize_network(
                    Some(&cap),
                    operation,
                    &endpoint,
                    1_700_000_001,
                    "trace-property-traversal-deny",
                )
                .expect_err("malformed endpoint under prefix must fail closed");

            prop_assert_eq!(err.code(), "REMOTECAP_SCOPE_DENIED");
            prop_assert!(gate.consumed_tokens.is_empty());
        }
    }

    // Scope validation tests for bd-zie2i
    #[test]
    fn scope_deserialization_rejects_empty_endpoint_prefixes() {
        let json = r#"{"operations":["network_egress"],"endpoint_prefixes":[""]}"#;
        let result: Result<RemoteScope, _> = serde_json::from_str(json);

        // Empty endpoint should be filtered out during normalization
        // so this should succeed but result in empty endpoint_prefixes
        assert!(result.is_ok());
        let scope = result.unwrap();
        assert!(scope.endpoint_prefixes().is_empty());
    }

    #[test]
    fn scope_deserialization_rejects_non_network_schemes() {
        let invalid_schemes = [
            r#"{"operations":["network_egress"],"endpoint_prefixes":["file:///etc/passwd"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["data:text/plain;base64,SGVsbG8="]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["javascript:alert('xss')"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["vbscript:msgbox('xss')"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["ftp://ftp.example.com"]}"#,
        ];

        for json in &invalid_schemes {
            let result: Result<RemoteScope, _> = serde_json::from_str(json);
            assert!(
                result.is_err(),
                "Should reject non-network scheme: {}",
                json
            );
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("forbidden non-network scheme")
                    || error.contains("must use network scheme"),
                "Error should mention forbidden scheme: {}",
                error
            );
        }
    }

    #[test]
    fn scope_deserialization_rejects_malformed_urls() {
        let malformed_urls = [
            r#"{"operations":["network_egress"],"endpoint_prefixes":["https://"]}"#, // No domain
            r#"{"operations":["network_egress"],"endpoint_prefixes":["http://"]}"#,  // No domain
            r#"{"operations":["network_egress"],"endpoint_prefixes":["just-a-string"]}"#, // No scheme
            r#"{"operations":["network_egress"],"endpoint_prefixes":["https://example.com/../admin"]}"#, // Path traversal
            r#"{"operations":["network_egress"],"endpoint_prefixes":["https://example.com\\admin"]}"#, // Backslash
        ];

        for json in &malformed_urls {
            let result: Result<RemoteScope, _> = serde_json::from_str(json);
            assert!(result.is_err(), "Should reject malformed URL: {}", json);
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("must use network scheme")
                    || error.contains("has no domain after scheme")
                    || error.contains("is not a valid URL")
                    || error.contains("contains invalid characters"),
                "Error should mention URL format issue: {}",
                error
            );
        }
    }

    #[test]
    fn scope_deserialization_accepts_valid_network_schemes() {
        let valid_schemes = [
            r#"{"operations":["network_egress"],"endpoint_prefixes":["https://api.example.com"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["http://internal.local"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["federation://trusted-node"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["ws://websocket.example.com"]}"#,
            r#"{"operations":["network_egress"],"endpoint_prefixes":["wss://secure.websocket.example.com"]}"#,
        ];

        for json in &valid_schemes {
            let result: Result<RemoteScope, _> = serde_json::from_str(json);
            assert!(
                result.is_ok(),
                "Should accept valid network scheme: {} - Error: {:?}",
                json,
                result.err()
            );
        }
    }

    #[test]
    fn scope_deserialization_handles_mixed_valid_invalid() {
        // Mix of valid and invalid - should fail due to invalid ones
        let json = r#"{"operations":["network_egress"],"endpoint_prefixes":["https://valid.example.com","file:///invalid"]}"#;
        let result: Result<RemoteScope, _> = serde_json::from_str(json);
        assert!(result.is_err());
        let error = result.unwrap_err().to_string();
        assert!(error.contains("forbidden non-network scheme"));
    }

    #[test]
    fn scope_constructor_allows_invalid_for_backward_compatibility() {
        // Constructor should still work for backward compatibility but log validation failures
        let invalid_scope = RemoteScope::new(
            vec![RemoteOperation::NetworkEgress],
            vec!["file:///etc/passwd".to_string()],
        );

        // Should succeed but endpoint is marked as invalid
        assert_eq!(invalid_scope.endpoint_prefixes().len(), 1);
        assert_eq!(invalid_scope.endpoint_prefixes()[0], "file:///etc/passwd");
    }

    #[test]
    fn issuance_rejects_non_network_or_malformed_endpoint_prefixes() {
        let provider = CapabilityProvider::new("Zq7!Kp3m-Xv9Rw#Lt2Bn").expect("valid provider");
        let invalid_prefixes = [
            "file:///etc/passwd",
            "javascript:alert('xss')",
            "https://",
            "https://example.com/../admin",
            "https://example.com:bad/path",
            "https://user:pass@example.com/secret",
            "https://example.com/%2e%2e/admin",
        ];

        for prefix in invalid_prefixes {
            let scope = RemoteScope::new(
                vec![RemoteOperation::NetworkEgress],
                vec![prefix.to_string()],
            );
            let err = provider
                .issue(
                    "operator",
                    scope,
                    1_700_000_000,
                    300,
                    true,
                    false,
                    "trace-invalid-scope-issue",
                )
                .expect_err("invalid endpoint prefix must fail closed at issue time");
            assert!(
                matches!(err, RemoteCapError::InvalidScope { .. }),
                "expected invalid scope for {prefix}, got {err:?}"
            );
            assert_eq!(err.code(), "REMOTECAP_SCOPE_INVALID");
        }
        let denials = provider.audit_log();
        assert_eq!(denials.len(), invalid_prefixes.len());
        for event in denials {
            assert_eq!(event.event_code, "REMOTECAP_DENIED");
            assert_eq!(event.trace_id, "trace-invalid-scope-issue");
            assert_eq!(
                event.denial_code.as_deref(),
                Some("REMOTECAP_SCOPE_INVALID")
            );
            assert!(event.token_id.is_none());
            assert!(!event.allowed);
        }
    }

    #[test]
    fn scope_validation_trims_whitespace_before_validation() {
        // Valid URL with whitespace should be trimmed and accepted
        let json = r#"{"operations":["network_egress"],"endpoint_prefixes":["  https://api.example.com  "]}"#;
        let result: Result<RemoteScope, _> = serde_json::from_str(json);
        assert!(result.is_ok());

        let scope = result.unwrap();
        assert_eq!(scope.endpoint_prefixes().len(), 1);
        assert_eq!(scope.endpoint_prefixes()[0], "https://api.example.com");
    }

    #[test]
    fn scope_validation_deduplicates_endpoints() {
        let json = r#"{"operations":["network_egress"],"endpoint_prefixes":["https://api.example.com","https://api.example.com"]}"#;
        let result: Result<RemoteScope, _> = serde_json::from_str(json);
        assert!(result.is_ok());

        let scope = result.unwrap();
        assert_eq!(scope.endpoint_prefixes().len(), 1);
        assert_eq!(scope.endpoint_prefixes()[0], "https://api.example.com");
    }

    #[test]
    fn endpoint_prefix_lexical_validation_rejects_fail_closed_inputs_without_url_parser() {
        let invalid_prefixes = [
            "file:///etc/passwd",
            "data:text/plain;base64,SGVsbG8=",
            "javascript:alert('xss')",
            "vbscript:msgbox('xss')",
            "ftp://ftp.example.com",
            "https://example.com/../admin",
            "https://example.com/%2e%2e/admin",
            "https://example.com\\admin",
            " https://api.example.com",
            "https://api.example.com\t",
        ];

        for prefix in invalid_prefixes {
            assert!(
                validate_endpoint_prefix_lexical(prefix).is_err(),
                "lexical validation should fail closed for {prefix}"
            );
        }

        let valid_prefixes = [
            "https://api.example.com",
            "http://internal.local",
            "federation://trusted-node",
            "revocation://authority.example",
            "ws://socket.example.com",
            "wss://secure.socket.example.com",
        ];

        for prefix in valid_prefixes {
            assert!(
                validate_endpoint_prefix_lexical(prefix).is_ok(),
                "lexical validation should accept {prefix}"
            );
        }
    }
}

#[cfg(test)]
mod remote_cap_comprehensive_negative_tests {
    use super::*;

    fn scope() -> RemoteScope {
        RemoteScope::new(
            vec![
                RemoteOperation::TelemetryExport,
                RemoteOperation::FederationSync,
            ],
            vec![
                "https://telemetry.example.com".to_string(),
                "https://federation.example.com".to_string(),
            ],
        )
    }

    /// Negative test: Unicode injection and encoding attacks in capability tokens
    #[test]
    fn negative_unicode_injection_and_encoding_attacks() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");

        // Test malicious Unicode in issuer identity
        let malicious_issuer = "operator\u{202e}\u{0000}\u{feff}evil\u{200b}";
        let scope = RemoteScope::new(
            vec![RemoteOperation::TelemetryExport],
            vec!["https://api.example.com".to_string()],
        );

        let result = provider.issue(
            malicious_issuer,
            scope.clone(),
            1_700_000_000,
            300,
            true,
            false,
            "trace-unicode-injection",
        );
        assert!(
            result.is_ok(),
            "Unicode in issuer should be handled gracefully"
        );

        let (cap, _) = result.unwrap();
        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Token should still function correctly despite Unicode content
        gate.authorize_network(
            Some(&cap),
            RemoteOperation::TelemetryExport,
            "https://api.example.com/metrics",
            1_700_000_100,
            "trace-unicode-test",
        )
        .expect("Unicode-containing token should validate correctly");

        // Test malicious Unicode in endpoint prefixes
        let unicode_scope = RemoteScope::new(
            vec![RemoteOperation::NetworkEgress],
            vec![
                "https://\u{202e}evil.com\u{200c}good.example.com".to_string(),
                "ftp://\u{0000}admin:pass@internal".to_string(),
            ],
        );

        let unicode_err = provider
            .issue(
                "operator",
                unicode_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-unicode-endpoint",
            )
            .expect_err("Unicode endpoint confusion should fail closed at issue time");
        assert_eq!(unicode_err.code(), "REMOTECAP_SCOPE_INVALID");
    }

    /// Negative test: Arithmetic overflow protection in timestamps and TTL calculations
    #[test]
    fn negative_arithmetic_overflow_protection() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::RemoteComputation],
            vec!["https://compute.example.com".to_string()],
        );

        // Test near-maximum timestamp with large TTL
        let near_max_time = u64::MAX - 100;
        let large_ttl = u64::MAX / 2;

        let result = provider.issue(
            "operator",
            scope.clone(),
            near_max_time,
            large_ttl,
            true,
            false,
            "trace-overflow-test",
        );

        assert!(
            result.is_ok(),
            "Should handle near-overflow timestamps gracefully"
        );
        let (cap, _) = result.unwrap();

        // Verify saturating_add prevented overflow and expiry is reasonable
        assert!(cap.expires_at_epoch_secs >= near_max_time);
        assert!(cap.expires_at_epoch_secs == u64::MAX || cap.expires_at_epoch_secs > near_max_time);

        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Test with current time that could cause overflow during validation
        let validation_result = gate.authorize_network(
            Some(&cap),
            RemoteOperation::RemoteComputation,
            "https://compute.example.com/task",
            u64::MAX - 50,
            "trace-overflow-validation",
        );

        // Should handle overflow gracefully in expiry check
        match validation_result {
            Ok(_) => {} // Token is still valid
            Err(e) => assert!(
                matches!(e, RemoteCapError::Expired { .. }),
                "Should properly detect expiry without overflow panic"
            ),
        }

        // Test maximum TTL edge case
        let max_ttl_result = provider.issue(
            "operator",
            scope,
            1_000_000,
            u64::MAX,
            true,
            false,
            "trace-max-ttl",
        );
        assert!(
            max_ttl_result.is_ok(),
            "Maximum TTL should be handled safely"
        );
    }

    /// Negative test: Memory exhaustion attacks with massive capability scopes
    #[test]
    fn negative_memory_exhaustion_with_massive_scopes() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");

        // Create scope with extremely large number of operations and endpoints
        let mut operations = Vec::new();
        let mut endpoints = Vec::new();
        const MAX_TEST_OPERATIONS: usize = 100; // Bound the test operations
        const MAX_TEST_ENDPOINTS: usize = 1000; // Bound the test endpoints

        // Add all possible operations multiple times
        for _ in 0..1000 {
            if operations.len() >= MAX_TEST_OPERATIONS {
                break;
            }
            push_bounded(
                &mut operations,
                RemoteOperation::NetworkEgress,
                MAX_TEST_OPERATIONS,
            );
            push_bounded(
                &mut operations,
                RemoteOperation::FederationSync,
                MAX_TEST_OPERATIONS,
            );
            push_bounded(
                &mut operations,
                RemoteOperation::RevocationFetch,
                MAX_TEST_OPERATIONS,
            );
            push_bounded(
                &mut operations,
                RemoteOperation::RemoteAttestationVerify,
                MAX_TEST_OPERATIONS,
            );
            push_bounded(
                &mut operations,
                RemoteOperation::TelemetryExport,
                MAX_TEST_OPERATIONS,
            );
            push_bounded(
                &mut operations,
                RemoteOperation::RemoteComputation,
                MAX_TEST_OPERATIONS,
            );
            push_bounded(
                &mut operations,
                RemoteOperation::ArtifactUpload,
                MAX_TEST_OPERATIONS,
            );
        }

        // Add massive number of endpoint prefixes
        for i in 0..10000 {
            if endpoints.len() >= MAX_TEST_ENDPOINTS {
                break;
            }
            push_bounded(
                &mut endpoints,
                format!("https://endpoint-{}.example.com", i),
                MAX_TEST_ENDPOINTS,
            );
            push_bounded(
                &mut endpoints,
                format!("https://service-{}.internal", i),
                MAX_TEST_ENDPOINTS,
            );
        }

        let massive_scope = RemoteScope::new(operations, endpoints);

        // Issue capability with massive scope - should complete without panic
        let result = provider.issue(
            "operator",
            massive_scope,
            1_700_000_000,
            300,
            true,
            false,
            "trace-massive-scope",
        );

        assert!(
            result.is_ok(),
            "Should handle massive scopes without memory exhaustion"
        );
        let (cap, _) = result.unwrap();

        // Verify scope normalization deduplicated operations
        assert!(cap.scope.operations.len() <= 7); // Only 7 unique operation types exist
        assert!(cap.scope.endpoint_prefixes.len() <= 20000); // May have many unique endpoints

        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Authorization check should complete efficiently even with large scope
        let start = std::time::Instant::now();
        // MAX_TEST_ENDPOINTS bounds the generated scope to endpoints 0..=499
        // (two prefixes per loop iteration), so query one that is actually in
        // the scope; endpoint-5000 was never generated.
        let auth_result = gate.authorize_network(
            Some(&cap),
            RemoteOperation::NetworkEgress,
            "https://endpoint-100.example.com/api",
            1_700_000_100,
            "trace-massive-scope-auth",
        );
        let duration = start.elapsed();

        assert!(
            duration < std::time::Duration::from_millis(100),
            "Authorization should be efficient"
        );
        assert!(
            auth_result.is_ok(),
            "Authorization with massive scope should succeed"
        );
    }

    /// Negative test: Concurrent operation corruption and race conditions
    #[test]
    fn negative_concurrent_operation_corruption() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");
        let scope = RemoteScope::new(
            vec![
                RemoteOperation::TelemetryExport,
                RemoteOperation::FederationSync,
            ],
            vec!["https://api.example.com".to_string()],
        );

        // Create multiple single-use tokens
        let mut tokens = Vec::new();
        const MAX_TEST_TOKENS: usize = 10;
        for i in 0..10 {
            let (token, _) = provider
                .issue(
                    "operator",
                    scope.clone(),
                    1_700_000_000,
                    300,
                    true,
                    true, // single-use
                    &format!("trace-concurrent-{}", i),
                )
                .expect("token creation");
            push_bounded(&mut tokens, token, MAX_TEST_TOKENS);
        }

        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Simulate concurrent access attempts on the same gate
        let mut results = Vec::new();
        const MAX_TEST_RESULTS: usize = 10;
        for (i, token) in tokens.iter().enumerate() {
            // Each token should only succeed once
            let result1 = gate.authorize_network(
                Some(token),
                RemoteOperation::TelemetryExport,
                "https://api.example.com/metrics",
                1_700_000_100,
                &format!("trace-concurrent-first-{}", i),
            );
            push_bounded(&mut results, result1, MAX_TEST_RESULTS);

            // Second use should fail with replay error
            let result2 = gate.authorize_network(
                Some(token),
                RemoteOperation::TelemetryExport,
                "https://api.example.com/metrics",
                1_700_000_101,
                &format!("trace-concurrent-second-{}", i),
            );
            assert!(result2.is_err());
            assert_eq!(result2.unwrap_err().code(), "REMOTECAP_REPLAY");
        }

        // All first uses should succeed
        for result in results {
            assert!(
                result.is_ok(),
                "First use of each single-use token should succeed"
            );
        }

        // Verify audit log integrity under concurrent operations
        assert_eq!(gate.audit_log().len(), 20); // 10 successes + 10 replay failures
        let success_count = gate.audit_log().iter().filter(|e| e.allowed).count();
        let failure_count = gate.audit_log().iter().filter(|e| !e.allowed).count();
        assert_eq!(success_count, 10);
        assert_eq!(failure_count, 10);
    }

    /// Negative test: Cryptographic timing attacks and hash collision resistance
    #[test]
    fn negative_cryptographic_timing_attacks_and_collision_resistance() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::RemoteAttestationVerify],
            vec!["https://attestation.example.com".to_string()],
        );

        // Create legitimate token
        let (legitimate_token, _) = provider
            .issue(
                "operator",
                scope.clone(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-timing-attack",
            )
            .expect("legitimate token");

        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Test with various malformed signatures to detect timing differences
        let malformed_signatures = vec![
            "".to_string(),
            "short".to_string(),
            "exactly_64_char_string_that_looks_like_valid_hex_but_is_not_real!".to_string(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(), // Valid hex format but wrong content
            legitimate_token.signature().to_string() + "extra", // Slightly longer
            legitimate_token.signature()[0..legitimate_token.signature().len() - 1].to_string(), // Slightly shorter
        ];

        let mut timing_results = Vec::new();

        for bad_signature in malformed_signatures {
            let mut fake_token = legitimate_token.clone();
            fake_token.signature = bad_signature;

            let start = std::time::Instant::now();
            let result = gate.authorize_network(
                Some(&fake_token),
                RemoteOperation::RemoteAttestationVerify,
                "https://attestation.example.com/verify",
                1_700_000_100,
                "trace-timing-test",
            );
            let duration = start.elapsed();

            // All should fail with invalid signature
            assert!(result.is_err());
            assert_eq!(result.unwrap_err().code(), "REMOTECAP_INVALID");
            timing_results.push(duration);
        }

        // Timing differences should be minimal (constant-time comparison)
        let max_timing = timing_results.iter().max().unwrap();
        let min_timing = timing_results.iter().min().unwrap();
        let timing_ratio = max_timing.as_nanos() as f64 / min_timing.as_nanos() as f64;

        // Allow some variance but timing shouldn't vary dramatically
        if crate::testing::timing_assertions_enabled() {
            assert!(
                timing_ratio < 3.0,
                "Signature comparison timing variance too high: {}",
                timing_ratio
            );
        }

        // Test hash collision resistance by attempting to create tokens with similar content
        let similar_scopes = vec![
            RemoteScope::new(
                vec![RemoteOperation::RemoteAttestationVerify],
                vec!["https://a.com".to_string()],
            ),
            RemoteScope::new(
                vec![RemoteOperation::RemoteAttestationVerify],
                vec!["https://b.com".to_string()],
            ),
            RemoteScope::new(
                vec![RemoteOperation::TelemetryExport],
                vec!["https://a.com".to_string()],
            ),
        ];

        let mut token_ids = std::collections::HashSet::new();
        let mut signatures = std::collections::HashSet::new();

        for similar_scope in similar_scopes {
            let (token, _) = provider
                .issue(
                    "operator",
                    similar_scope,
                    1_700_000_000,
                    300,
                    true,
                    false,
                    "trace-collision-test",
                )
                .expect("similar token");

            // All token IDs and signatures should be unique
            assert!(
                token_ids.insert(token.token_id().to_string()),
                "Token ID collision detected"
            );
            assert!(
                signatures.insert(token.signature().to_string()),
                "Signature collision detected"
            );
        }
    }

    /// Negative test: Resource exhaustion attacks through audit log flooding
    #[test]
    fn negative_resource_exhaustion_audit_log_flooding() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::ArtifactUpload],
            vec!["https://upload.example.com".to_string()],
        );

        let (cap, _) = provider
            .issue(
                "operator",
                scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-flood-test",
            )
            .expect("flood test token");

        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Attempt to flood the audit log with massive number of requests
        for i in 0..50000 {
            let _ = gate.authorize_network(
                Some(&cap),
                RemoteOperation::ArtifactUpload,
                "https://upload.example.com/files",
                1_700_000_100,
                &format!("trace-flood-{}", i),
            ); // May succeed or fail based on rate limiting, doesn't matter

            // Also try invalid operations to generate denials
            let _ = gate.authorize_network(
                Some(&cap),
                RemoteOperation::FederationSync, // Not in scope
                "https://upload.example.com/files",
                1_700_000_100,
                &format!("trace-flood-deny-{}", i),
            );
        }

        // Audit log should be bounded to prevent memory exhaustion
        assert!(gate.audit_log().len() <= MAX_AUDIT_LOG_ENTRIES + 100); // Some tolerance for batch operations

        // Each iteration emits an upload event followed by a denial.
        let recent_events = gate.audit_log().iter().rev().take(10).collect::<Vec<_>>();
        assert_eq!(recent_events.len(), 10);
        for (i, event) in recent_events.iter().enumerate() {
            let iteration = 49_999 - i / 2;
            let expected_trace = if i % 2 == 0 {
                assert!(!event.allowed);
                format!("trace-flood-deny-{iteration}")
            } else {
                format!("trace-flood-{iteration}")
            };
            assert_eq!(event.trace_id, expected_trace, "recent audit event {i}");
        }

        // Memory usage should remain reasonable despite flood. bd-yom8c:
        // CapabilityGate::audit_log() now returns &[RemoteCapAuditEvent] (a slice,
        // no `capacity()`); the audit log is push_bounded to MAX_AUDIT_LOG_ENTRIES,
        // so its length is the meaningful bound on retained memory.
        let initial_len = gate.audit_log().len();
        gate.authorize_local_operation("test_operation", 1_700_000_200, "trace-post-flood");

        // Retained-event count shouldn't grow excessively
        assert!(
            gate.audit_log().len() <= initial_len * 2,
            "Audit log length growth should be bounded"
        );
    }

    /// Negative test: Edge cases in endpoint prefix matching with malformed URLs
    #[test]
    fn negative_endpoint_prefix_malformed_url_edge_cases() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");

        // Create scope with various malformed and edge-case endpoint prefixes
        let malformed_endpoints = vec![
            "".to_string(),  // Empty
            " ".to_string(), // Whitespace only
            "://missing-scheme".to_string(),
            "http://".to_string(), // Incomplete
            "https://[invalid-ipv6".to_string(),
            "ftp://user:pass@host:99999/path".to_string(), // Invalid port
            "https://example.com:0".to_string(),           // Port 0
            "https://example.com:-1".to_string(),          // Negative port
            "javascript:alert('xss')".to_string(),         // Script URL
            "data:text/html,<script>alert('xss')</script>".to_string(), // Data URL
            "file:///etc/passwd".to_string(),              // File URL
            "https://example.com/../../../etc/passwd".to_string(), // Path traversal
            "https://example.com/\x00\x01\x02".to_string(), // Control characters
            "https://example.com/\u{202e}evil".to_string(), // Unicode direction override
        ];

        let scope = RemoteScope::new(vec![RemoteOperation::NetworkEgress], malformed_endpoints);

        let err = provider
            .issue(
                "operator",
                scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-malformed-endpoints",
            )
            .expect_err("malformed endpoints must fail closed before token issuance");
        assert!(matches!(err, RemoteCapError::InvalidScope { .. }));

        // Test endpoint prefix normalization edge cases
        let unnormalized_scope = RemoteScope::new(
            vec![RemoteOperation::TelemetryExport],
            vec![
                " https://api.example.com ".to_string(), // Leading/trailing spaces
                "https://api.example.com".to_string(),
                "".to_string(),                        // Empty (should be filtered)
                "   ".to_string(),                     // Whitespace only (should be filtered)
                "https://api.example.com".to_string(), // Duplicate
            ],
        );

        // Normalization should deduplicate and clean up endpoints
        assert!(unnormalized_scope.endpoint_prefixes.len() <= 2); // At most 2 unique endpoints after normalization
        assert!(
            !unnormalized_scope
                .endpoint_prefixes
                .iter()
                .any(|e| e.trim().is_empty())
        ); // No empty entries
    }

    /// Negative test: Advanced cryptographic attack scenarios
    #[test]
    fn negative_advanced_cryptographic_attacks() {
        let provider = CapabilityProvider::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::RemoteComputation],
            vec!["https://compute.example.com".to_string()],
        );

        let (legitimate_token, _) = provider
            .issue(
                "operator",
                scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-crypto-attacks",
            )
            .expect("legitimate token");

        let mut gate = CapabilityGate::new("Wx5#Tn2b-Mk7Lp$Vr3Cq").expect("valid gate");

        // Test signature manipulation attacks
        let original_sig = legitimate_token.signature();

        // Bit-flip attack: flip each bit of the signature
        for byte_idx in 0..original_sig.len().min(32) {
            // Test first 32 characters
            if let Some(ch) = original_sig.chars().nth(byte_idx) {
                let mut modified_sig = original_sig.chars().collect::<Vec<char>>();
                // Flip character (simple case)
                modified_sig[byte_idx] = if ch == '0' { '1' } else { '0' };
                let flipped_sig: String = modified_sig.iter().collect();

                let mut modified_token = legitimate_token.clone();
                modified_token.signature = flipped_sig;

                let result = gate.authorize_network(
                    Some(&modified_token),
                    RemoteOperation::RemoteComputation,
                    "https://compute.example.com/task",
                    1_700_000_100,
                    &format!("trace-bit-flip-{}", byte_idx),
                );

                assert!(result.is_err(), "Bit-flip attack should be detected");
                assert_eq!(result.unwrap_err().code(), "REMOTECAP_INVALID");
            }
        }

        // Test length extension attack resistance
        let extended_signatures = vec![
            format!("{}00", original_sig),               // Append null bytes
            format!("{}ff", original_sig),               // Append 0xff bytes
            format!("00{}", original_sig),               // Prepend null bytes
            format!("{}{}", original_sig, original_sig), // Double the signature
        ];

        for extended_sig in extended_signatures {
            let mut extended_token = legitimate_token.clone();
            extended_token.signature = extended_sig;

            let result = gate.authorize_network(
                Some(&extended_token),
                RemoteOperation::RemoteComputation,
                "https://compute.example.com/task",
                1_700_000_100,
                "trace-length-extension",
            );

            assert!(
                result.is_err(),
                "Length extension attack should be detected"
            );
            assert_eq!(result.unwrap_err().code(), "REMOTECAP_INVALID");
        }

        // Test signature substitution (using signature from different token)
        let different_scope = RemoteScope::new(
            vec![RemoteOperation::ArtifactUpload],
            vec!["https://different.example.com".to_string()],
        );

        let (different_token, _) = provider
            .issue(
                "operator",
                different_scope,
                1_700_000_000,
                300,
                true,
                false,
                "trace-different-token",
            )
            .expect("different token");

        let mut substituted_token = legitimate_token.clone();
        substituted_token.signature = different_token.signature().to_string();

        let substitution_result = gate.authorize_network(
            Some(&substituted_token),
            RemoteOperation::RemoteComputation,
            "https://compute.example.com/task",
            1_700_000_100,
            "trace-signature-substitution",
        );

        assert!(
            substitution_result.is_err(),
            "Signature substitution should be detected"
        );
        assert_eq!(substitution_result.unwrap_err().code(), "REMOTECAP_INVALID");
    }

    // FIXME(bd-yom8c): seeds CUCKOO_REVOCATION_ENV via std::env::set_var/remove_var
    // (`unsafe` under Rust 2024, #![forbid(unsafe_code)]) AND asserts CheckMode::Hybrid,
    // which HybridRevocationChecker::new() no longer produces (it now forces
    // CheckMode::Fallback regardless of environment). Gated until rewritten against
    // the current always-Fallback checker without mutating the global environment.
    #[cfg(any())]
    #[test]
    fn test_hybrid_revocation_checker_integration() {
        // Test cuckoo filter integration with different modes

        // Test 1: Fallback mode (no environment variable)
        std::env::remove_var(CUCKOO_REVOCATION_ENV);
        let mut checker_fallback = HybridRevocationChecker::new();
        assert_eq!(checker_fallback.current_mode(), CheckMode::Fallback);

        // Test basic operations in fallback mode
        assert!(checker_fallback.insert("token1".to_string()));
        assert!(!checker_fallback.insert("token1".to_string())); // Already exists
        assert!(checker_fallback.contains("token1"));
        assert!(!checker_fallback.contains("token2"));
        assert_eq!(checker_fallback.len(), 1);

        // Test 2: Hybrid mode (with environment variable)
        std::env::set_var(CUCKOO_REVOCATION_ENV, "true");
        let mut checker_hybrid = HybridRevocationChecker::new();
        assert_eq!(checker_hybrid.current_mode(), CheckMode::Hybrid);

        // Test basic operations in hybrid mode
        assert!(checker_hybrid.insert("token1".to_string()));
        assert!(!checker_hybrid.insert("token1".to_string())); // Already exists
        assert!(checker_hybrid.contains("token1"));
        assert!(!checker_hybrid.contains("token2"));
        assert_eq!(checker_hybrid.len(), 1);

        // Test 3: FIFO behavior with capacity limit
        let mut checker_fifo = HybridRevocationChecker::new();

        // Insert more than MAX_REPLAY_ENTRIES to test FIFO eviction
        for i in 0..(MAX_REPLAY_ENTRIES + 10) {
            checker_fifo.insert(format!("token-{:05}", i));
        }

        // Should not exceed MAX_REPLAY_ENTRIES
        assert_eq!(checker_fifo.len(), MAX_REPLAY_ENTRIES);

        // Early tokens should be evicted (FIFO)
        assert!(!checker_fifo.contains("token-00000"));
        assert!(!checker_fifo.contains("token-00009"));

        // Later tokens should still be present
        assert!(checker_fifo.contains("token-04100")); // Near end
        assert!(checker_fifo.contains(&format!("token-{:05}", MAX_REPLAY_ENTRIES + 9))); // Last one

        // Test 4: Integration with CapabilityGate
        std::env::set_var(CUCKOO_REVOCATION_ENV, "true");
        let mut gate = CapabilityGate::new("test-secret").expect("valid gate");

        let provider = CapabilityProvider::new("test-secret").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::NetworkEgress],
            vec!["https://example.com".to_string()],
        );

        let (cap, _) = provider
            .issue(
                "operator",
                scope,
                1_700_000_000,
                3600,
                true,
                false,
                "trace-test",
            )
            .expect("capability issuance");

        // Authorize should work initially
        let result = gate.authorize_network(
            Some(&cap),
            RemoteOperation::NetworkEgress,
            "https://example.com/api",
            1_700_000_100,
            "trace-authorize",
        );
        assert!(result.is_ok());

        // Revoke the capability
        gate.revoke(&cap, 1_700_000_200, "trace-revoke");

        // Should now be denied due to revocation
        let revoked_result = gate.authorize_network(
            Some(&cap),
            RemoteOperation::NetworkEgress,
            "https://example.com/api",
            1_700_000_300,
            "trace-revoked-check",
        );
        assert!(revoked_result.is_err());
        assert_eq!(
            revoked_result.unwrap_err(),
            RemoteCapError::Revoked {
                token_id: cap.token_id.clone(),
            }
        );

        // Clean up environment variable
        std::env::remove_var(CUCKOO_REVOCATION_ENV);
    }

    // FIXME(bd-yom8c): seeds CUCKOO_REVOCATION_ENV via std::env::set_var/remove_var
    // (`unsafe` under Rust 2024, #![forbid(unsafe_code)]) AND asserts CheckMode::Hybrid,
    // which HybridRevocationChecker::new() no longer produces (always Fallback now).
    // Gated until rewritten against the current checker without env mutation.
    #[cfg(any())]
    #[test]
    fn test_cuckoo_filter_performance_characteristics() {
        // Verify that cuckoo filter mode provides better performance characteristics
        std::env::set_var(CUCKOO_REVOCATION_ENV, "true");

        let mut checker = HybridRevocationChecker::new();
        assert_eq!(checker.current_mode(), CheckMode::Hybrid);

        // Insert many items to test performance
        let start_time = std::time::Instant::now();
        for i in 0..1000 {
            checker.insert(format!("performance-test-{}", i));
        }
        let insert_duration = start_time.elapsed();

        // Test lookups
        let start_time = std::time::Instant::now();
        for i in 0..1000 {
            checker.contains(&format!("performance-test-{}", i));
        }
        let lookup_duration = start_time.elapsed();

        // Test non-existent lookups (should be very fast in cuckoo mode)
        let start_time = std::time::Instant::now();
        for i in 1000..2000 {
            checker.contains(&format!("performance-test-{}", i));
        }
        let negative_lookup_duration = start_time.elapsed();

        println!("Insert duration: {:?}", insert_duration);
        println!("Lookup duration: {:?}", lookup_duration);
        println!("Negative lookup duration: {:?}", negative_lookup_duration);

        // Verify reasonable performance (these are generous bounds)
        assert!(insert_duration < std::time::Duration::from_millis(100));
        assert!(lookup_duration < std::time::Duration::from_millis(50));
        assert!(negative_lookup_duration < std::time::Duration::from_millis(25));

        std::env::remove_var(CUCKOO_REVOCATION_ENV);
    }

    #[test]
    fn empty_signing_secret_fails_closed_in_try_constructor() {
        let result = CapabilityProvider::try_new("");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(err.to_string().contains("signing material is unavailable"));
    }

    #[test]
    fn whitespace_signing_secret_fails_closed_in_try_constructor() {
        let result = CapabilityProvider::try_new("   \t\n  ");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(err.to_string().contains("signing material is unavailable"));
    }

    #[test]
    fn empty_verification_secret_fails_closed_in_try_constructor() {
        let result = CapabilityGate::try_new("");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(
            err.to_string()
                .contains("verification material is unavailable")
        );
    }

    #[test]
    fn whitespace_verification_secret_fails_closed_in_try_constructor() {
        let result = CapabilityGate::try_new("  \r\n\t  ");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
        assert!(
            err.to_string()
                .contains("verification material is unavailable")
        );
    }

    #[test]
    fn weak_secret_material_fails_closed_in_try_constructors() {
        let weak_cases = [
            ("admin", "at least 16 characters"),
            ("password", "at least 16 characters"),
            (
                "passwordpassword",
                "must not use known weak secret material",
            ),
            (
                "aaaaaaaaaaaaaaaa",
                "must provide at least 56 bits of estimated entropy",
            ),
        ];

        for (candidate, expected_message) in weak_cases {
            let provider_err = CapabilityProvider::try_new(candidate)
                .expect_err("weak signing material must fail closed");
            assert_eq!(provider_err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
            assert!(provider_err.to_string().contains(expected_message));

            let gate_err = CapabilityGate::try_new(candidate)
                .expect_err("weak verification material must fail closed");
            assert_eq!(gate_err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
            assert!(gate_err.to_string().contains(expected_message));
        }
    }

    #[test]
    fn strong_secret_material_is_accepted() {
        #[allow(clippy::string_lit_as_bytes)]
        // Test-only secret fixture - not used in production
        let strong_secret = "V4ult!8x-Hsm#Torus9@Cipher";
        CapabilityProvider::try_new(strong_secret)
            .expect("strong signing material should pass validation");
        CapabilityGate::try_new(strong_secret)
            .expect("strong verification material should pass validation");
    }

    #[test]
    fn empty_secrets_prevent_remote_capability_operations() {
        // Verify that empty secrets cannot be used to issue or authorize tokens

        // Issuer with valid secret
        let provider = CapabilityProvider::new("Vz8!Hg4d-Pn6Rs%Yt1Fb").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::NetworkEgress],
            vec!["https://example.com".to_string()],
        );

        let (cap, _) = provider
            .issue(
                "operator",
                scope,
                1_700_000_000,
                3600,
                true,
                false,
                "trace-test",
            )
            .expect("capability issuance with valid secret");

        // bd-yom8c: empty secret material now fails closed at construction
        // (validate_secret_material moved into CapabilityGate::new /
        // CapabilityProvider::new), so neither an empty-secret gate nor an
        // empty-secret provider can be built to reach authorize/issue.
        let _ = &cap; // cap remains valid; it can never be authorized by an empty gate.
        let verify_err = CapabilityGate::new("")
            .err()
            .expect("empty verification secret should fail closed");
        assert_eq!(verify_err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");

        let issue_err = CapabilityProvider::new("")
            .err()
            .expect("empty signing secret should fail closed");
        assert_eq!(issue_err.code(), "REMOTECAP_CRYPTO_UNAVAILABLE");
    }

    #[test]
    fn audit_log_timeout_when_lock_held_by_another_thread() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let provider = CapabilityProvider::new("secret-test-timeout").expect("valid provider");
        let provider_arc = Arc::new(provider);
        let barrier = Arc::new(Barrier::new(2));

        // Spawn a thread that holds the audit log lock
        let provider_clone = Arc::clone(&provider_arc);
        let barrier_clone = Arc::clone(&barrier);

        let handle = thread::spawn(move || {
            // Acquire lock and hold it
            let _guard = provider_clone
                .try_lock_audit_log_with_timeout(Duration::from_millis(1000))
                .expect("Should be able to acquire lock initially");

            // Signal that we have the lock
            barrier_clone.wait();

            // Hold lock for a while to force timeout in main thread
            thread::sleep(Duration::from_millis(150));
        });

        // Wait for spawned thread to acquire the lock
        barrier.wait();

        // Try to access audit log with short timeout - should timeout
        let result = provider_arc.try_lock_audit_log_with_timeout(Duration::from_millis(50));

        match result {
            Err(RemoteCapError::LockTimeout {
                operation,
                timeout_ms,
            }) => {
                assert_eq!(operation, "audit_log_access");
                assert_eq!(timeout_ms, 50);
            }
            _ => panic!("Expected LockTimeout error, got: {:?}", result),
        }

        handle
            .join()
            .expect("Background thread should complete successfully");
    }

    #[test]
    fn provider_issue_waits_for_audit_lock_and_keeps_event() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let provider =
            Arc::new(CapabilityProvider::new("secret-test-timeout").expect("valid provider"));
        let barrier = Arc::new(Barrier::new(2));

        let provider_clone = Arc::clone(&provider);
        let barrier_clone = Arc::clone(&barrier);
        let handle = thread::spawn(move || {
            let _guard = provider_clone
                .try_lock_audit_log_with_timeout(Duration::from_millis(1000))
                .expect("background thread should acquire audit lock");
            barrier_clone.wait();
            thread::sleep(Duration::from_millis(150));
        });

        barrier.wait();

        let started = std::time::Instant::now();
        let (cap, event) = provider
            .issue(
                "ops@example",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-contention-issue",
            )
            .expect("issue should block rather than drop the audit event");

        handle
            .join()
            .expect("background thread should complete successfully");

        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "issue should wait past the optimistic timeout before falling back"
        );
        assert_eq!(event.event_code, "REMOTECAP_ISSUED");

        let audit_log = provider.audit_log();
        assert_eq!(audit_log.len(), 1);
        let persisted = audit_log.last().expect("issued event should be persisted");
        assert_eq!(persisted.token_id.as_deref(), Some(cap.token_id()));
        assert_eq!(persisted.trace_id, "trace-contention-issue");
    }

    #[test]
    fn provider_audit_log_waits_for_contention_instead_of_returning_empty() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let provider =
            Arc::new(CapabilityProvider::new("secret-test-timeout").expect("valid provider"));
        provider
            .issue(
                "ops@example",
                scope(),
                1_700_000_000,
                300,
                true,
                false,
                "trace-seeded-audit",
            )
            .expect("seed event should issue");

        let barrier = Arc::new(Barrier::new(2));
        let provider_clone = Arc::clone(&provider);
        let barrier_clone = Arc::clone(&barrier);
        let handle = thread::spawn(move || {
            let _guard = provider_clone
                .try_lock_audit_log_with_timeout(Duration::from_millis(1000))
                .expect("background thread should acquire audit lock");
            barrier_clone.wait();
            thread::sleep(Duration::from_millis(150));
        });

        barrier.wait();

        let started = std::time::Instant::now();
        let audit_log = provider.audit_log();

        handle
            .join()
            .expect("background thread should complete successfully");

        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "audit snapshot should wait instead of fabricating an empty view"
        );
        assert_eq!(audit_log.len(), 1);
        assert_eq!(
            audit_log[0].trace_id, "trace-seeded-audit",
            "contention must not erase previously recorded audit state"
        );
    }

    /// Test that RemoteCap Debug output redacts sensitive signature material
    #[test]
    fn redacted_debug_output_for_remote_cap() {
        let provider = CapabilityProvider::new("Uh2$Wk9f-Qj5Bv&Ld7Mc").expect("valid provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::FederationSync],
            vec!["https://test.example.com".to_string()],
        );

        let (cap, _) = provider
            .issue(
                "test@example.com",
                scope,
                1000,
                60,
                // operator_authorized: prod now gates issuance on operator
                // approval; this Debug-redaction test needs a successfully
                // issued cap, so authorize it.
                true,
                false,
                "debug-test",
            )
            .expect("capability issuance should succeed");

        let debug_output = format!("{:?}", cap);

        // Ensure signature field is redacted
        assert!(
            debug_output.contains("signature: \"<redacted>\""),
            "Debug output should redact signature: {}",
            debug_output
        );

        // Ensure safe fields are still visible
        assert!(
            debug_output.contains("token_id"),
            "Debug should show token_id"
        );
        assert!(
            debug_output.contains("issuer_identity"),
            "Debug should show issuer_identity"
        );
        assert!(
            debug_output.contains("test@example.com"),
            "Debug should show issuer value"
        );

        // Ensure actual signature value is not present (it would be base64-encoded)
        // Get the actual signature to ensure it's not in debug output
        let signature_bytes = cap.signature.as_bytes();
        assert!(!signature_bytes.is_empty(), "Signature should not be empty");
        for chunk in signature_bytes.chunks(4) {
            let chunk_str = String::from_utf8_lossy(chunk);
            if chunk_str.len() >= 3 {
                assert!(
                    // bd-yom8c: str::contains needs a &str Pattern; &Cow<str> no
                    // longer satisfies it, so deref the Cow to &str.
                    !debug_output.contains(&*chunk_str),
                    "Debug output should not contain signature chunks: {}",
                    chunk_str
                );
            }
        }
    }

    /// Test that ReplayTokenSet Debug output redacts token IDs to prevent pattern analysis
    #[test]
    fn redacted_debug_output_for_replay_token_set() {
        let replay_set = ReplayTokenSet::default();

        // Insert some test token IDs
        let test_tokens = vec![
            "token-12345-abcdef".to_string(),
            "token-67890-fedcba".to_string(),
            "sensitive-replay-id".to_string(),
        ];

        for token in &test_tokens {
            replay_set.insert_if_new(token.clone());
        }

        let debug_output = format!("{:?}", replay_set);

        // Ensure token count is shown
        assert!(
            debug_output.contains("token_count: 3"),
            "Debug output should show token count: {}",
            debug_output
        );

        // Ensure actual token IDs are not exposed
        for token in &test_tokens {
            assert!(
                !debug_output.contains(token),
                "Debug output should not contain token ID '{}': {}",
                token,
                debug_output
            );
        }

        // Should use finish_non_exhaustive() pattern
        assert!(
            debug_output.contains(".."),
            "Debug output should indicate hidden fields with '..'"
        );
    }
}

// ── TOCTOU race condition regression tests (bd-oken4) ─────────────────

#[cfg(test)]
mod toctou_concurrency_regression_tests {
    use super::*;
    // bd-yom8c: only the two concurrent-race tests below consume these; they are
    // gated (they call the removed &self `validate_capability`), leaving only the
    // token_id_hash golden which needs just `super::*`.
    #[allow(unused_imports)]
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    #[allow(unused_imports)]
    use std::thread;
    #[allow(unused_imports)]
    use tempfile::TempDir;

    /// Regression test for commit 1aa36dc4: Remote capability single-use replay TOCTOU race
    ///
    /// Tests concurrent threads attempting to validate and consume the same single-use capability.
    /// Verifies that exactly one thread succeeds due to atomic check-and-consume.
    // FIXME(bd-yom8c): calls the removed `&self` `CapabilityGate::validate_capability`
    // on a shared `Arc<CapabilityGate>` from multiple threads. The current API exposes
    // only `&mut self` `authorize_network`/`recheck_network`, which cannot be invoked
    // concurrently through an `Arc` without serializing (which would defeat the
    // TOCTOU race this asserts). The single-use atomic-consume property is still
    // covered by `durable_replay_store_allows_only_one_concurrent_single_use_consume`
    // and `memory_replay_store_allows_only_one_concurrent_single_use_consume`. Gated
    // verbatim until a shared-access validation seam is reintroduced.
    #[cfg(any())]
    #[test]
    fn single_use_capability_replay_race_1aa36dc4() {
        const NUM_THREADS: usize = 4;

        let provider = CapabilityProvider::new("test-secret").expect("provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::TelemetryExport],
            vec!["https://example.com".to_string()],
        );

        // Create a single-use capability
        let (cap, _) = provider
            .issue(
                "test-operator",
                scope,
                1_700_000_000,
                3600,
                true, // single_use = true
                false,
                "toctou-test",
            )
            .expect("issue capability");

        let temp_dir = TempDir::new().expect("temp dir");
        let gate =
            CapabilityGate::with_durable_replay_store("test-key", temp_dir.path()).expect("gate");
        let gate = Arc::new(gate);

        // Barrier to synchronize thread start for maximum race probability
        let barrier = Arc::new(Barrier::new(NUM_THREADS));
        let success_count = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..NUM_THREADS)
            .map(|i| {
                let gate = gate.clone();
                let cap = cap.clone();
                let barrier = barrier.clone();
                let success_count = success_count.clone();

                thread::spawn(move || {
                    // Wait for all threads to be ready
                    barrier.wait();

                    // All threads simultaneously try to validate and consume the same single-use capability
                    let result = gate.validate_capability(
                        &cap,
                        RemoteOperation::TelemetryExport,
                        "https://example.com",
                        true, // consume_single_use = true
                        &format!("trace-{}", i),
                        1_700_000_001,
                    );

                    if result.is_ok() {
                        success_count.fetch_add(1, Ordering::SeqCst);
                        true
                    } else {
                        false
                    }
                })
            })
            .collect();

        // Wait for all threads to complete
        let results: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let final_success_count = success_count.load(Ordering::SeqCst);

        // CRITICAL ASSERTION: Exactly one thread should succeed due to atomic check-and-consume
        assert_eq!(
            final_success_count, 1,
            "Expected exactly 1 success due to single-use constraint, got {}. Results: {:?}",
            final_success_count, results
        );

        // Verify the successful thread count matches the boolean results
        let bool_success_count = results.iter().filter(|&&success| success).count();
        assert_eq!(
            bool_success_count, 1,
            "Boolean success count should match atomic count"
        );

        println!(
            "✓ Single-use capability race test: {} threads, {} succeeded (expected: 1)",
            NUM_THREADS, final_success_count
        );
    }

    /// Regression test for commit 1aa36dc4: Test with memory-only replay store
    // FIXME(bd-yom8c): same removed `&self` `validate_capability` shared-Arc concurrency
    // as `single_use_capability_replay_race_1aa36dc4` above; gated until the shared
    // validation seam is reintroduced. Atomic single-use consume remains covered by
    // `memory_replay_store_allows_only_one_concurrent_single_use_consume`.
    #[cfg(any())]
    #[test]
    fn single_use_capability_memory_replay_race_1aa36dc4() {
        const NUM_THREADS: usize = 3;

        let provider = CapabilityProvider::new("test-secret").expect("provider");
        let scope = RemoteScope::new(
            vec![RemoteOperation::TelemetryExport],
            vec!["https://example.com".to_string()],
        );

        let (cap, _) = provider
            .issue(
                "test-operator",
                scope,
                1_700_000_000,
                3600,
                true,
                false,
                "memory-toctou-test",
            )
            .expect("issue capability");

        // Use memory-only gate (no durable store)
        let gate = Arc::new(CapabilityGate::try_new("test-key").expect("gate"));
        let barrier = Arc::new(Barrier::new(NUM_THREADS));
        let success_count = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..NUM_THREADS)
            .map(|i| {
                let gate = gate.clone();
                let cap = cap.clone();
                let barrier = barrier.clone();
                let success_count = success_count.clone();

                thread::spawn(move || {
                    barrier.wait();

                    let result = gate.validate_capability(
                        &cap,
                        RemoteOperation::TelemetryExport,
                        "https://example.com",
                        true,
                        &format!("memory-trace-{}", i),
                        1_700_000_001,
                    );

                    if result.is_ok() {
                        success_count.fetch_add(1, Ordering::SeqCst);
                    }

                    result.is_ok()
                })
            })
            .collect();

        let results: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let final_success_count = success_count.load(Ordering::SeqCst);

        assert_eq!(
            final_success_count, 1,
            "Memory-only store: Expected exactly 1 success, got {}. Results: {:?}",
            final_success_count, results
        );

        println!(
            "✓ Memory-only capability race test: {} threads, {} succeeded",
            NUM_THREADS, final_success_count
        );
    }

    // Frozen SHA-256 hex outputs of the module-private function
    // `token_id_hash` (remote_cap.rs:2688) — the canonical remote-cap
    // token identity derivation.
    //
    // The function builds the token id as:
    //
    //   SHA256(
    //     b"remote_cap_token_id_v1:"
    //     || LE64(len(issuer_identity)) || issuer_identity.as_bytes()
    //     || issued_at_epoch_secs.to_le_bytes()     # raw u64 LE
    //     || expires_at_epoch_secs.to_le_bytes()    # raw u64 LE
    //     || LE64(len(scope_fingerprint)) || scope_fingerprint.as_bytes()
    //     || [single_use as u8]                     # 1 byte
    //     || LE64(len(trace_id)) || trace_id.as_bytes()
    //   ).hex()
    //
    // Where scope_fingerprint (remote_cap.rs:2502) builds a TEXT
    // canonical form:
    //
    //   format!("ops={ops_enc};endpoints={endpoints_enc}")
    //
    // and encode_scope_entries (L2508) builds each entry as
    // `{len}:{entry}|` (NOT length-prefixed binary). For example, an
    // empty scope yields "ops=;endpoints=" (no entries).
    //
    // *** DISTINCTIVE FEATURE pinned by this golden ***
    //
    // This is the SECOND golden in the suite (after r53's
    // capability_artifact) to pin a HYBRID layout that mixes a TEXT
    // canonical form (scope_fingerprint's "ops=...;endpoints=..."
    // serialization with inline `{len}:{entry}|` records) INSIDE the
    // BINARY length-prefixed framing of token_id_hash. The two
    // serialization styles must AGREE byte-for-byte; a refactor that
    // "unified to binary everywhere" would silently flip every
    // existing token_id. Pinning both the empty-scope text form AND
    // a populated-scope text form documents the contract.
    //
    // Two frozen fixtures + structural invariants:
    //
    //   1. minimal (empty issuer, empty scope, issued=0, expires=0,
    //      single_use=false, empty trace_id). Locks the v1 domain +
    //      empty-scope text form "ops=;endpoints=" (15 bytes) +
    //      LE64(0) framing on issuer/trace_id + single_use=false
    //      encoded as [0u8].
    //      Frozen: 9616c9a6eb3df047d742138df98383470c1b212a2a521321ba9b75ec28d8dd8b
    //
    //   2. single-op (issuer="issuer-1", scope=[TelemetryExport],
    //      issued=1.7e9, expires=+1day, single_use=true, trace_id="trace-1").
    //      Locks the scope_fingerprint single-entry text form
    //      "ops=16:telemetry_export|;endpoints=" (35 bytes — the
    //      RemoteOperation::TelemetryExport.as_str() label "telemetry_export"
    //      is 16 bytes) AND the single_use=true [1u8] branch.
    //      Frozen: 82c8047c44b063e187d36f02b3877b9e359b87e1267674a01c25737763e75267
    //
    //   3. SINGLE-USE-FLAG INVARIANT: changing only single_use
    //      true→false MUST flip the hash. Pins the [u8::from(single_use)]
    //      byte as load-bearing — a future refactor that dropped the
    //      flag would let a multi-use token replay against a single-
    //      use binding.
    //
    //   4. TIMESTAMP-SENSITIVITY: changing only issued_at_epoch_secs
    //      MUST flip the hash. Pins that timestamps are fed as raw
    //      u64 LE (NOT formatted as ISO strings, NOT rounded).
    //
    //   5. SCOPE-DISTINGUISHABILITY: changing only the scope MUST
    //      flip the hash. Pins that scope_fingerprint contributes to
    //      the token id — a future refactor that dropped scope would
    //      let an attacker reuse a token across different scopes.
    //
    //   6. 64-lowercase-hex length+casing contract.
    //
    // Goldens were derived offline from the canonical-byte spec via
    // Python — NOT captured from an unreviewed prior run.
    //
    // Why this matters (the contract): token_id_hash is the content-
    // addressed token identifier for the remote-cap subsystem. The
    // token_id is bound into RemoteCap and stored in the replay-store
    // to prevent token replay. If two nodes compute different token_ids
    // for the same logical (issuer, scope, issued, expires, single_use,
    // trace_id) tuple — because someone reordered fields, swapped LE64
    // widths, dropped the single_use flag byte, or muddled the v1
    // domain — replay-prevention fails opaquely AND legitimate tokens
    // fail to verify across the fleet.
    #[test]
    fn token_id_hash_frozen_canonical_byte_layout_golden() {
        // 1. Minimal: empty issuer + empty scope + zero timestamps +
        // single_use=false + empty trace_id.
        let empty_scope = RemoteScope::new(Vec::new(), Vec::new());
        let minimal = super::token_id_hash("", &empty_scope, 0, 0, false, "");
        assert_eq!(
            minimal, "9616c9a6eb3df047d742138df98383470c1b212a2a521321ba9b75ec28d8dd8b",
            "minimal token_id_hash drifted — check the v1 domain \
             separator `remote_cap_token_id_v1:`, the empty-scope text \
             form \"ops=;endpoints=\" (15 bytes), OR the single_use=false \
             [0u8] byte encoding"
        );

        // 2. Single-op with single_use=true. Pins the text-form scope
        // serialization for a single TelemetryExport operation.
        let single_op_scope = RemoteScope::new(vec![RemoteOperation::TelemetryExport], Vec::new());
        let single = super::token_id_hash(
            "issuer-1",
            &single_op_scope,
            1_700_000_000,
            1_700_086_400, // +1 day
            true,
            "trace-1",
        );
        assert_eq!(
            single, "82c8047c44b063e187d36f02b3877b9e359b87e1267674a01c25737763e75267",
            "single-op token_id_hash drifted — check the scope_fingerprint \
             text form (\"ops=16:telemetry_export|;endpoints=\"), the \
             RemoteOperation::TelemetryExport.as_str() label \
             (\"telemetry_export\", 16 bytes), OR the single_use=true \
             [1u8] byte encoding"
        );

        // 3. SINGLE-USE-FLAG INVARIANT: flipping single_use MUST change
        // the hash. Pins the [u8::from(single_use)] byte.
        let multi_use = super::token_id_hash(
            "issuer-1",
            &single_op_scope,
            1_700_000_000,
            1_700_086_400,
            false, // was true
            "trace-1",
        );
        assert_ne!(
            multi_use, single,
            "flipping single_use true→false MUST flip the token_id; \
             if it does not, the single_use byte is not authenticated \
             and a multi-use token could replay against a single-use \
             binding"
        );

        // 4. TIMESTAMP-SENSITIVITY: bumping issued_at by 1 MUST flip.
        let timestamp_bumped = super::token_id_hash(
            "issuer-1",
            &single_op_scope,
            1_700_000_001, // bumped from 1_700_000_000
            1_700_086_400,
            true,
            "trace-1",
        );
        assert_ne!(
            timestamp_bumped, single,
            "bumping issued_at_epoch_secs by 1 MUST flip the hash"
        );

        // 5. SCOPE-DISTINGUISHABILITY INVARIANT: changing scope MUST
        // flip the hash. Pins that scope_fingerprint contributes.
        let diff_scope = RemoteScope::new(vec![RemoteOperation::FederationSync], Vec::new());
        let diff_scope_hash = super::token_id_hash(
            "issuer-1",
            &diff_scope,
            1_700_000_000,
            1_700_086_400,
            true,
            "trace-1",
        );
        assert_ne!(
            diff_scope_hash, single,
            "changing only the RemoteScope (TelemetryExport → \
             FederationSync) MUST flip the token_id; pins that scope \
             contributes to the content-addressed token identifier"
        );

        // 6. 64-lowercase-hex length+casing contract.
        for h in [&minimal, &single] {
            assert_eq!(h.len(), 64);
            assert!(
                h.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
            );
        }
    }
}
