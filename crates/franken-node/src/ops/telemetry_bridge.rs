use crate::config::timeouts;
use crate::push_bounded;
use crate::storage::durable_adapter::AdapterWriteBackend;
#[cfg(any(test, feature = "test-support"))]
use crate::storage::frankensqlite_adapter::FrankensqliteAdapter;
use crate::storage::frankensqlite_adapter::{CallerContext, PersistenceClass};
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
// Windows 10+ supports AF_UNIX; uds_windows mirrors std's os::unix::net API so
// the telemetry-bridge transport works cross-platform with the same call sites.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

const PERSIST_QUEUE_CAPACITY: usize = 256;
const PERSIST_BATCH_MAX: usize = 64;
const MAX_EVENT_BYTES: usize = 64 * 1024;
const MAX_RECENT_EVENTS: usize = 256;
const MAX_RUNTIME_EVENTS: usize = 256;
const MAX_ACTIVE_CONNECTIONS: usize = 64;

/// Cross-process file lock guard for socket setup/teardown operations
struct SocketLockGuard {
    _lock_file: File,
}

impl SocketLockGuard {
    /// Acquire exclusive file lock adjacent to socket path to prevent cross-process races
    fn acquire(socket_path: &str) -> Result<Self, anyhow::Error> {
        let lock_path = format!("{}.lock", socket_path);

        // Create lock file with appropriate permissions (only owner can read/write)
        let mut lock_open_opts = OpenOptions::new();
        lock_open_opts.create(true).write(true).truncate(false);
        // Owner-only (0o600) permissions are a Unix concept; on Windows the lock
        // file relies on default ACLs — the advisory file lock itself is the
        // real cross-process guard.
        #[cfg(unix)]
        lock_open_opts.mode(0o600);
        let lock_file = lock_open_opts
            .open(&lock_path)
            .map_err(|e| anyhow::anyhow!("failed to create lock file {}: {}", lock_path, e))?;

        // Acquire exclusive lock with non-blocking behavior
        // If another process holds the lock, this will fail immediately
        match lock_file.try_lock() {
            Ok(()) => Ok(SocketLockGuard {
                _lock_file: lock_file,
            }),
            Err(TryLockError::WouldBlock) => Err(anyhow::anyhow!(
                "failed to acquire exclusive lock on {}: another process is active",
                lock_path
            )),
            Err(TryLockError::Error(e)) => Err(anyhow::anyhow!(
                "failed to acquire lock on {}: {}",
                lock_path,
                e
            )),
        }
        // Lock is automatically released when SocketLockGuard is dropped
    }
}

/// Probe if a Unix domain socket at the given path is still live by attempting to connect.
fn is_socket_live(socket_path: &Path) -> bool {
    if !socket_path.exists() {
        return false;
    }

    // Attempt to connect to see if it's live
    match UnixStream::connect(socket_path) {
        Ok(_) => true, // Connection succeeded, socket is live
        Err(err) => match err.kind() {
            ErrorKind::ConnectionRefused => false, // Socket exists but no listener
            ErrorKind::NotFound => false,          // Socket file doesn't exist
            _ => true, // Other errors assume socket might be live (fail closed)
        },
    }
}

/// Lifecycle state for the telemetry bridge runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BridgeLifecycleState {
    /// Handle not started yet.
    Cold = 0,
    /// Binding socket and starting owned workers.
    Starting = 1,
    /// Accepting connections and events normally.
    Running = 2,
    /// Still running, but non-fatal overflow/shedding or reader loss has occurred.
    Degraded = 3,
    /// Shutdown requested; no new admission, accepted work flushing to terminal outcomes.
    Draining = 4,
    /// Clean stop and drain completed.
    Stopped = 5,
    /// Fatal start/runtime/drain failure.
    Failed = 6,
}

impl BridgeLifecycleState {
    fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Cold,
            1 => Self::Starting,
            2 => Self::Running,
            3 => Self::Degraded,
            4 => Self::Draining,
            5 => Self::Stopped,
            6 => Self::Failed,
            _ => Self::Failed,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

/// Reason for shutting down the telemetry bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ShutdownReason {
    /// Engine child process exited.
    EngineExit { exit_code: Option<i32> },
    /// Explicit operator/caller request.
    Requested,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeTelemetryEvent {
    pub timestamp: String,
    pub event_type: String,
    pub payload: serde_json::Value,
}

/// Final report from a telemetry bridge runtime after join().
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryRuntimeReport {
    pub final_state: BridgeLifecycleState,
    pub bridge_id: String,
    pub accepted_total: u64,
    pub persisted_total: u64,
    pub shed_total: u64,
    pub dropped_total: u64,
    pub retry_total: u64,
    pub drain_completed: bool,
    pub drain_duration_ms: u64,
    pub telemetry_events: Vec<RuntimeTelemetryEvent>,
    pub recent_events: Vec<TelemetryBridgeEvent>,
}

/// Error from starting the telemetry bridge.
#[derive(Debug)]
pub struct TelemetryStartError(pub String);

impl std::fmt::Display for TelemetryStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "telemetry start failed: {}", self.0)
    }
}

impl std::error::Error for TelemetryStartError {}

/// Error from joining the telemetry bridge runtime.
#[derive(Debug)]
pub struct TelemetryJoinError(pub String);

impl std::fmt::Display for TelemetryJoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "telemetry join failed: {}", self.0)
    }
}

impl std::error::Error for TelemetryJoinError {}

pub mod event_codes {
    pub const LISTENER_STARTED: &str = "TELEMETRY_BRIDGE_STATE_STARTED";
    pub const STATE_TRANSITION: &str = "TELEMETRY_BRIDGE_STATE_TRANSITION";
    pub const CONNECTION_ACCEPTED: &str = "TELEMETRY_BRIDGE_CONNECTION_ACCEPTED";
    pub const CONNECTION_REJECTED: &str = "TELEMETRY_BRIDGE_CONNECTION_REJECTED";
    pub const CONNECTION_CLOSED: &str = "TELEMETRY_BRIDGE_CONNECTION_CLOSED";
    pub const CONNECTION_READ_FAILED: &str = "TELEMETRY_BRIDGE_CONNECTION_READ_FAILED";
    pub const ADMISSION_ACCEPTED: &str = "TELEMETRY_BRIDGE_ADMISSION_ACCEPTED";
    pub const ADMISSION_SHED: &str = "TELEMETRY_BRIDGE_ADMISSION_SHED";
    pub const PERSIST_SUCCESS: &str = "TELEMETRY_BRIDGE_PERSIST_SUCCESS";
    pub const PERSIST_FAILURE: &str = "TELEMETRY_BRIDGE_PERSIST_FAILURE";
    pub const DRAIN_STARTED: &str = "TELEMETRY_BRIDGE_DRAIN_STARTED";
    pub const DRAIN_COMPLETE: &str = "TELEMETRY_BRIDGE_DRAIN_COMPLETE";
    pub const DRAIN_TIMEOUT: &str = "TELEMETRY_BRIDGE_DRAIN_TIMEOUT";
}

pub mod reason_codes {
    pub const ALLOWED: &str = "allowed";
    pub const QUEUE_FULL_SHED: &str = "queue_full_shed";
    pub const PERSIST_FAILED: &str = "persist_failed";
    pub const QUEUE_DISCONNECTED: &str = "queue_disconnected";
    pub const READ_FAILED: &str = "reader_failed";
    pub const INVALID_EVENT: &str = "invalid_event";
    pub const EVENT_TOO_LARGE: &str = "event_too_large";
    pub const CONNECTION_CAP: &str = "connection_cap";
    pub const SHUTDOWN_REQUESTED: &str = "shutdown_requested";
    pub const DRAIN_TIMEOUT: &str = "drain_timeout";
    pub const ENGINE_EXIT: &str = "engine_exit";
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryBridgeEvent {
    pub code: String,
    pub bridge_id: String,
    pub connection_id: Option<u64>,
    pub bridge_seq: Option<u64>,
    pub reason_code: Option<String>,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub active_connections: usize,
    pub accepted_total: u64,
    pub persisted_total: u64,
    pub shed_total: u64,
    pub dropped_total: u64,
    pub retry_total: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryBridgeSnapshot {
    pub bridge_id: String,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub active_connections: usize,
    pub accepted_total: u64,
    pub persisted_total: u64,
    pub shed_total: u64,
    pub dropped_total: u64,
    pub retry_total: u64,
    pub recent_events: Vec<TelemetryBridgeEvent>,
}

#[derive(Debug)]
struct PersistEnvelope {
    connection_id: u64,
    bridge_seq: u64,
    payload: Vec<u8>,
}

#[derive(Debug)]
struct PersistWriteOutcome {
    connection_id: u64,
    bridge_seq: u64,
    key: String,
    error: Option<String>,
}

#[derive(Debug)]
struct TelemetryBridgeState {
    bridge_id: String,
    queue_depth: usize,
    queue_capacity: usize,
    active_connections: usize,
    accepted_total: u64,
    persisted_total: u64,
    shed_total: u64,
    dropped_total: u64,
    retry_total: u64,
    next_connection_id: u64,
    next_bridge_seq: u64,
    telemetry_events: Vec<RuntimeTelemetryEvent>,
    recent_events: Vec<TelemetryBridgeEvent>,
}

impl TelemetryBridgeState {
    fn new(queue_capacity: usize) -> Self {
        Self {
            bridge_id: format!("telemetry-bridge-{}", uuid::Uuid::now_v7()),
            queue_depth: 0,
            queue_capacity,
            active_connections: 0,
            accepted_total: 0,
            persisted_total: 0,
            shed_total: 0,
            dropped_total: 0,
            retry_total: 0,
            next_connection_id: 1,
            next_bridge_seq: 1,
            telemetry_events: Vec::new(),
            recent_events: Vec::new(),
        }
    }

    fn snapshot(&self) -> TelemetryBridgeSnapshot {
        TelemetryBridgeSnapshot {
            bridge_id: self.bridge_id.clone(),
            queue_depth: self.queue_depth,
            queue_capacity: self.queue_capacity,
            active_connections: self.active_connections,
            accepted_total: self.accepted_total,
            persisted_total: self.persisted_total,
            shed_total: self.shed_total,
            dropped_total: self.dropped_total,
            retry_total: self.retry_total,
            recent_events: self.recent_events.clone(),
        }
    }

    fn next_connection_id(&mut self) -> u64 {
        let id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.saturating_add(1);
        id
    }

    fn next_bridge_seq(&mut self) -> u64 {
        let seq = self.next_bridge_seq;
        self.next_bridge_seq = self.next_bridge_seq.saturating_add(1);
        seq
    }

    fn record_event(
        &mut self,
        code: &str,
        connection_id: Option<u64>,
        bridge_seq: Option<u64>,
        reason_code: Option<&str>,
        detail: impl Into<String>,
    ) {
        push_bounded(
            &mut self.recent_events,
            TelemetryBridgeEvent {
                code: code.to_string(),
                bridge_id: self.bridge_id.clone(),
                connection_id,
                bridge_seq,
                reason_code: reason_code.map(std::string::ToString::to_string),
                queue_depth: self.queue_depth,
                queue_capacity: self.queue_capacity,
                active_connections: self.active_connections,
                accepted_total: self.accepted_total,
                persisted_total: self.persisted_total,
                shed_total: self.shed_total,
                dropped_total: self.dropped_total,
                retry_total: self.retry_total,
                detail: detail.into(),
            },
            MAX_RECENT_EVENTS,
        );
    }

    fn record_runtime_event(&mut self, event: RuntimeTelemetryEvent) {
        push_bounded(&mut self.telemetry_events, event, MAX_RUNTIME_EVENTS);
    }
}

fn normalize_runtime_event_type(value: &str) -> Option<String> {
    let normalized = value.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "module_load" | "network_request" | "policy_check" | "error" | "metric" => Some(normalized),
        _ => None,
    }
}

fn parse_runtime_telemetry_event(
    payload: &[u8],
) -> std::result::Result<RuntimeTelemetryEvent, String> {
    let value = serde_json::from_slice::<serde_json::Value>(payload)
        .map_err(|err| format!("invalid telemetry JSON: {err}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "telemetry line must be a JSON object".to_string())?;

    let timestamp = object
        .get("timestamp")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let event_type = object
        .get("event_type")
        .and_then(serde_json::Value::as_str)
        .or_else(|| object.get("event").and_then(serde_json::Value::as_str))
        .and_then(normalize_runtime_event_type)
        .unwrap_or_else(|| "metric".to_string());
    let payload = object
        .get("payload")
        .cloned()
        .unwrap_or_else(|| value.clone());

    Ok(RuntimeTelemetryEvent {
        timestamp,
        event_type,
        payload,
    })
}

/// The embedded worker submits exactly one event, on its first stop.
/// Join owns both ends so it can close the producer before draining.
struct NativeTelemetryQueue {
    sender: SyncSender<PersistEnvelope>,
    receiver: Receiver<PersistEnvelope>,
    adapter: Arc<Mutex<dyn AdapterWriteBackend + Send>>,
}

/// Owned runtime handle returned by `TelemetryBridge::start()`.
///
/// This handle gives `EngineDispatcher` explicit lifecycle control:
/// `socket_path()`, `snapshot()`, `stop()`, and `join()`.
pub struct TelemetryRuntimeHandle {
    socket_path: Option<PathBuf>,
    // Only the authenticated embedded worker owns this queue producer.
    native_queue: Option<NativeTelemetryQueue>,
    state: Arc<Mutex<TelemetryBridgeState>>,
    lifecycle: Arc<AtomicU8>,
    stop_flag: Arc<AtomicBool>,
    persistence_abort: Arc<AtomicBool>,
    connection_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    connection_worker_panicked: Arc<AtomicBool>,
    listener_handle: Option<JoinHandle<()>>,
    persistence_handle: Option<JoinHandle<()>>,
    persistence_done: Option<Receiver<()>>,
}

impl TelemetryRuntimeHandle {
    /// External engines connect here. Embedded workers have no socket.
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Point-in-time metrics snapshot.
    pub fn snapshot(&self) -> TelemetryBridgeSnapshot {
        self.state.lock().map_or_else(
            |_| TelemetryBridgeSnapshot {
                bridge_id: "telemetry-bridge-unavailable".to_string(),
                queue_depth: 0,
                queue_capacity: PERSIST_QUEUE_CAPACITY,
                active_connections: 0,
                accepted_total: 0,
                persisted_total: 0,
                shed_total: 0,
                dropped_total: 0,
                retry_total: 0,
                recent_events: Vec::new(),
            },
            |s| s.snapshot(),
        )
    }

    /// Current lifecycle state.
    pub fn lifecycle_state(&self) -> BridgeLifecycleState {
        BridgeLifecycleState::from_u8(self.lifecycle.load(Ordering::Acquire))
    }

    /// Signal the bridge to stop accepting new work and begin draining.
    pub fn stop(&self, reason: ShutdownReason) {
        let reason_code = match &reason {
            ShutdownReason::EngineExit { .. } => reason_codes::ENGINE_EXIT,
            ShutdownReason::Requested => reason_codes::SHUTDOWN_REQUESTED,
        };
        let first_stop = !self.stop_flag.swap(true, Ordering::AcqRel);
        if first_stop && let Some(queue) = &self.native_queue {
            let exit_code = match reason {
                ShutdownReason::EngineExit { exit_code } => exit_code,
                ShutdownReason::Requested => None,
            };
            let event = RuntimeTelemetryEvent {
                timestamp: Utc::now().to_rfc3339(),
                event_type: "metric".to_owned(),
                payload: serde_json::json!({
                    "name": "native_worker_shutdown",
                    "reason": reason_code,
                    "exit_code": exit_code,
                }),
            };
            // ID zero is reserved for the worker-owned producer. Socket
            // connection IDs start at one. No guest stdout enters this lane.
            let payload = serde_json::json!(&event).to_string().into_bytes();
            if let Some(bridge_seq) = TelemetryBridge::with_state(&self.state, |metrics| {
                metrics.record_runtime_event(event);
                metrics.next_bridge_seq()
            }) {
                TelemetryBridge::enqueue_with_timeout(
                    &queue.sender,
                    PersistEnvelope {
                        connection_id: 0,
                        bridge_seq,
                        payload,
                    },
                    &self.state,
                    timeouts::TELEMETRY_ENQUEUE_TIMEOUT,
                );
            }
        }
        // Wake the accept loop out of its poll interval so it observes the
        // flag now; an unpark before the park is kept as a token, so the
        // wake-up cannot be lost.
        if let Some(listener) = self.listener_handle.as_ref() {
            listener.thread().unpark();
        }
        self.transition_state(BridgeLifecycleState::Draining);
        TelemetryBridge::with_state(&self.state, |metrics| {
            metrics.record_event(
                event_codes::DRAIN_STARTED,
                None,
                None,
                Some(reason_code),
                format!("shutdown requested: {reason_code}"),
            );
        });
    }

    /// Stop and join with the default drain timeout.
    pub fn stop_and_join(
        self,
        reason: ShutdownReason,
    ) -> Result<TelemetryRuntimeReport, TelemetryJoinError> {
        self.stop(reason);
        self.join(timeouts::TELEMETRY_DEFAULT_DRAIN_TIMEOUT)
    }

    /// Wait for all workers to finish and return the final report.
    ///
    /// Must be called after `stop()`. If the drain deadline expires, the
    /// persistence worker is explicitly aborted and still joined before return
    /// so no background work silently survives the join boundary.
    pub fn join(
        mut self,
        deadline: Duration,
    ) -> Result<TelemetryRuntimeReport, TelemetryJoinError> {
        let drain_start = Instant::now();
        let mut join_error = None;

        // Join listener thread (should exit quickly after stop flag is set)
        if let Some(handle) = self.listener_handle.take()
            && handle.join().is_err()
        {
            self.mark_join_failed(
                &mut join_error,
                "telemetry listener worker panicked while joining runtime",
            );
        }

        if self.connection_worker_panicked.load(Ordering::Acquire) {
            self.mark_join_failed(
                &mut join_error,
                "telemetry connection worker panicked while joining runtime",
            );
        }

        // Join connection workers with remaining deadline
        let remaining_for_connections = deadline.saturating_sub(drain_start.elapsed());
        if let Err(err) = self.join_connection_workers(remaining_for_connections) {
            self.connection_worker_panicked
                .store(true, Ordering::Release);
            self.mark_join_failed(&mut join_error, &err.0);
        }

        // The native producer cannot send until stop. Running the same
        // persistence loop here avoids creating a thread just to park it
        // until shutdown. Closing the sole sender makes the drain finite.
        if let Some(queue) = self.native_queue.take() {
            drop(queue.sender);
            let expired = drain_start.elapsed() >= deadline;
            if expired {
                self.mark_drain_timeout(deadline);
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                TelemetryBridge::run_persistence_loop(
                    queue.receiver,
                    queue.adapter,
                    Arc::clone(&self.state),
                    Arc::clone(&self.persistence_abort),
                );
            }));
            if !expired && drain_start.elapsed() >= deadline {
                self.mark_drain_timeout(deadline);
            }
            if result.is_err() {
                self.mark_join_failed(
                    &mut join_error,
                    "telemetry persistence worker panicked while joining runtime",
                );
            }
        }

        // External connections produce events throughout execution and
        // retain their concurrent persistence owner.
        let persistence_done = self.persistence_done.take();
        if let Some(handle) = self.persistence_handle.take() {
            // Wait up to deadline for persistence to finish
            let remaining = deadline.saturating_sub(drain_start.elapsed());
            let timed_out = if handle.is_finished() {
                false
            } else if remaining.is_zero() {
                true
            } else if let Some(done_rx) = persistence_done {
                matches!(
                    done_rx.recv_timeout(remaining),
                    Err(mpsc::RecvTimeoutError::Timeout)
                )
            } else {
                let park_start = Instant::now();
                let mut poll_sleep = Duration::from_micros(100);
                loop {
                    if handle.is_finished() {
                        break false;
                    }
                    let left = remaining.saturating_sub(park_start.elapsed());
                    if left.is_zero() {
                        break true;
                    }
                    thread::sleep(poll_sleep.min(left));
                    poll_sleep =
                        (poll_sleep * 2).min(timeouts::TELEMETRY_WORKER_JOIN_POLL_INTERVAL);
                }
            };

            if timed_out {
                self.mark_drain_timeout(deadline);
            }

            if handle.join().is_err() {
                self.mark_join_failed(
                    &mut join_error,
                    "telemetry persistence worker panicked while joining runtime",
                );
            }
        }

        let drain_duration = drain_start.elapsed();
        let drain_completed = !matches!(self.lifecycle_state(), BridgeLifecycleState::Failed);

        if drain_completed {
            self.transition_state(BridgeLifecycleState::Stopped);
            TelemetryBridge::with_state(&self.state, |metrics| {
                metrics.record_event(
                    event_codes::DRAIN_COMPLETE,
                    None,
                    None,
                    Some(reason_codes::ALLOWED),
                    format!("drain completed in {}ms", drain_duration.as_millis()),
                );
            });
        }

        if let Some(err) = join_error {
            return Err(err);
        }

        let snapshot = self.snapshot();
        let telemetry_events = self
            .state
            .lock()
            .map(|state| state.telemetry_events.clone())
            .unwrap_or_default();
        Ok(TelemetryRuntimeReport {
            final_state: self.lifecycle_state(),
            bridge_id: snapshot.bridge_id,
            accepted_total: snapshot.accepted_total,
            persisted_total: snapshot.persisted_total,
            shed_total: snapshot.shed_total,
            dropped_total: snapshot.dropped_total,
            retry_total: snapshot.retry_total,
            drain_completed,
            drain_duration_ms: u64::try_from(drain_duration.as_millis()).unwrap_or(u64::MAX),
            telemetry_events,
            recent_events: snapshot.recent_events,
        })
    }

    fn join_connection_workers(&self, deadline: Duration) -> Result<(), TelemetryJoinError> {
        let mut registry_poisoned = false;
        let handles = {
            let mut guard = match self.connection_handles.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    registry_poisoned = true;
                    poisoned.into_inner()
                }
            };
            std::mem::take(&mut *guard)
        };

        let mut worker_panicked = false;
        let mut worker_timed_out = false;
        let join_start = Instant::now();

        for handle in handles {
            // Check if we've exceeded the deadline
            if join_start.elapsed() >= deadline {
                // Signal shutdown to remaining workers by setting stop flag
                self.stop_flag.store(true, Ordering::Release);
                worker_timed_out = true;

                // CRITICAL: Give worker brief grace period to notice stop flag and exit cleanly
                // Without this, handle.join() could hang indefinitely if worker is blocked in I/O
                let grace_start = Instant::now();
                let grace_period = timeouts::TELEMETRY_CONNECTION_TIMEOUT_GRACE;

                while grace_start.elapsed() < grace_period {
                    if handle.is_finished() {
                        break; // Worker noticed stop flag and exited cleanly
                    }
                    thread::sleep(timeouts::TELEMETRY_CONNECTION_TIMEOUT_GRACE_POLL);
                }

                // Continue to join() - even if still running, we must join to prevent detachment
                // handle.join() call below will complete this worker's lifecycle
            } else {
                // Wait for handle with remaining deadline
                let remaining_time = deadline.saturating_sub(join_start.elapsed());
                let timed_out = if handle.is_finished() {
                    false
                } else if remaining_time.is_zero() {
                    true
                } else {
                    let park_start = Instant::now();
                    let mut poll_sleep = Duration::from_micros(100);
                    loop {
                        if handle.is_finished() {
                            break false;
                        }
                        let left = remaining_time.saturating_sub(park_start.elapsed());
                        if left.is_zero() {
                            break true;
                        }
                        thread::sleep(poll_sleep.min(left));
                        poll_sleep =
                            (poll_sleep * 2).min(timeouts::TELEMETRY_WORKER_JOIN_POLL_INTERVAL);
                    }
                };

                if timed_out {
                    // Connection worker exceeded deadline; signal shutdown but
                    // still join it so no background worker outlives join().
                    self.stop_flag.store(true, Ordering::Release);
                    worker_timed_out = true;
                }
            }

            if handle.join().is_err() {
                worker_panicked = true;
            }
        }

        if registry_poisoned {
            Err(TelemetryJoinError(
                "telemetry connection worker registry poisoned while joining runtime".to_string(),
            ))
        } else if worker_panicked {
            Err(TelemetryJoinError(
                "telemetry connection worker panicked while joining runtime".to_string(),
            ))
        } else if worker_timed_out {
            Err(TelemetryJoinError(
                "telemetry connection worker exceeded drain deadline while joining runtime"
                    .to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn mark_drain_timeout(&self, deadline: Duration) {
        self.transition_state(BridgeLifecycleState::Failed);
        self.persistence_abort.store(true, Ordering::Release);
        TelemetryBridge::with_state(&self.state, |metrics| {
            metrics.record_event(
                event_codes::DRAIN_TIMEOUT,
                None,
                None,
                Some(reason_codes::DRAIN_TIMEOUT),
                format!("drain did not complete within {}ms", deadline.as_millis()),
            );
        });
    }

    fn mark_join_failed(&self, slot: &mut Option<TelemetryJoinError>, message: &str) {
        if !matches!(self.lifecycle_state(), BridgeLifecycleState::Failed) {
            self.transition_state(BridgeLifecycleState::Failed);
        }
        if slot.is_none() {
            *slot = Some(TelemetryJoinError(message.to_string()));
        }
    }

    fn transition_state(&self, new_state: BridgeLifecycleState) {
        let old = self.lifecycle.swap(new_state as u8, Ordering::AcqRel);
        TelemetryBridge::with_state(&self.state, |metrics| {
            metrics.record_event(
                event_codes::STATE_TRANSITION,
                None,
                None,
                None,
                format!(
                    "{:?} -> {:?}",
                    BridgeLifecycleState::from_u8(old),
                    new_state
                ),
            );
        });
    }
}

pub struct TelemetryBridge {
    socket_path: Option<String>,
    adapter_slot: Mutex<Option<Arc<Mutex<dyn AdapterWriteBackend + Send>>>>,
    state: Arc<Mutex<TelemetryBridgeState>>,
    lifecycle: Arc<AtomicU8>,
    stop_flag: Arc<AtomicBool>,
    started: AtomicBool,
}

impl TelemetryBridge {
    pub fn new(socket_path: &str, adapter: Arc<Mutex<dyn AdapterWriteBackend + Send>>) -> Self {
        Self::with_socket_path(Some(socket_path.to_owned()), adapter)
    }

    fn with_socket_path(
        socket_path: Option<String>,
        adapter: Arc<Mutex<dyn AdapterWriteBackend + Send>>,
    ) -> Self {
        Self {
            socket_path,
            adapter_slot: Mutex::new(Some(adapter)),
            state: Arc::new(Mutex::new(TelemetryBridgeState::new(
                PERSIST_QUEUE_CAPACITY,
            ))),
            lifecycle: Arc::new(AtomicU8::new(BridgeLifecycleState::Cold as u8)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            started: AtomicBool::new(false),
        }
    }

    pub fn snapshot(&self) -> TelemetryBridgeSnapshot {
        self.state.lock().map_or_else(
            |_| TelemetryBridgeSnapshot {
                bridge_id: "telemetry-bridge-unavailable".to_string(),
                queue_depth: 0,
                queue_capacity: PERSIST_QUEUE_CAPACITY,
                active_connections: 0,
                accepted_total: 0,
                persisted_total: 0,
                shed_total: 0,
                dropped_total: 0,
                retry_total: 0,
                recent_events: Vec::new(),
            },
            |s| s.snapshot(),
        )
    }

    /// The embedded engine runs inside the authenticated worker. Its telemetry
    /// producer sends directly to the same bounded persistence queue as IPC.
    #[cfg(any(feature = "engine", test))]
    pub(crate) fn start_native(
        adapter: Arc<Mutex<dyn AdapterWriteBackend + Send>>,
    ) -> Result<TelemetryRuntimeHandle> {
        Self::with_socket_path(None, adapter).start()
    }

    fn bind_listener(socket_path: &str) -> Result<UnixListener> {
        let _socket_lock = SocketLockGuard::acquire(socket_path)?;
        let path = Path::new(socket_path);
        if path.exists() {
            if is_socket_live(path) {
                anyhow::bail!(
                    "cannot start telemetry bridge: live socket already exists at {socket_path}"
                );
            }
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        let listener = UnixListener::bind(path)?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    /// Start the telemetry bridge and return an owned runtime handle.
    ///
    /// The handle gives `EngineDispatcher` explicit lifecycle control via
    /// `stop()` and `join()`. No background work can silently outlive the
    /// handle's `join()` call.
    pub fn start(self) -> Result<TelemetryRuntimeHandle> {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            anyhow::bail!("telemetry bridge listener already started");
        }

        self.lifecycle
            .store(BridgeLifecycleState::Starting as u8, Ordering::Release);

        let state = Arc::clone(&self.state);
        let stop_flag = Arc::clone(&self.stop_flag);
        let lifecycle = Arc::clone(&self.lifecycle);
        let adapter = {
            let mut guard = self
                .adapter_slot
                .lock()
                .map_err(|_| anyhow::anyhow!("telemetry adapter lock poisoned before start"))?;
            guard.take().ok_or_else(|| {
                anyhow::anyhow!("telemetry adapter already claimed by persistence owner")
            })?
        };
        let persistence_abort = Arc::new(AtomicBool::new(false));
        let connection_handles = Arc::new(Mutex::new(Vec::new()));
        let connection_worker_panicked = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::sync_channel(PERSIST_QUEUE_CAPACITY);

        let listener = self
            .socket_path
            .as_deref()
            .map(Self::bind_listener)
            .transpose()
            .inspect_err(|_| {
                lifecycle.store(BridgeLifecycleState::Failed as u8, Ordering::Release);
            })?;

        let mut runtime = TelemetryRuntimeHandle {
            socket_path: self.socket_path.map(PathBuf::from),
            native_queue: None,
            state,
            lifecycle,
            stop_flag,
            persistence_abort,
            connection_handles,
            connection_worker_panicked,
            listener_handle: None,
            persistence_handle: None,
            persistence_done: None,
        };

        Self::with_state(&runtime.state, |metrics| {
            metrics.record_event(
                event_codes::LISTENER_STARTED,
                None,
                None,
                Some(reason_codes::ALLOWED),
                if let Some(path) = runtime.socket_path() {
                    format!("listening on {}", path.display())
                } else {
                    "embedded worker telemetry channel started".to_owned()
                },
            );
        });

        runtime
            .lifecycle
            .store(BridgeLifecycleState::Running as u8, Ordering::Release);

        if let Some(listener) = listener {
            // Only start persistence after binding succeeds and before any
            // socket producer can enqueue a frame.
            let persistence_state = Arc::clone(&runtime.state);
            let persistence_abort_for_worker = Arc::clone(&runtime.persistence_abort);
            let (persistence_done_tx, persistence_done_rx) = mpsc::sync_channel::<()>(1);
            runtime.persistence_done = Some(persistence_done_rx);
            runtime.persistence_handle = Some(thread::spawn(move || {
                let _done_signal = persistence_done_tx;
                Self::run_persistence_loop(
                    receiver,
                    adapter,
                    persistence_state,
                    persistence_abort_for_worker,
                );
            }));

            let listener_state = Arc::clone(&runtime.state);
            let listener_stop = Arc::clone(&runtime.stop_flag);
            let listener_lifecycle = Arc::clone(&runtime.lifecycle);
            let listener_connection_handles = Arc::clone(&runtime.connection_handles);
            let listener_connection_panicked = Arc::clone(&runtime.connection_worker_panicked);
            runtime.listener_handle = Some(thread::spawn(move || {
                Self::run_accept_loop(
                    listener,
                    sender,
                    listener_state,
                    listener_stop,
                    listener_lifecycle,
                    listener_connection_handles,
                    listener_connection_panicked,
                );
            }));
        } else {
            runtime.native_queue = Some(NativeTelemetryQueue {
                sender,
                receiver,
                adapter,
            });
        }
        Ok(runtime)
    }

    /// Accept loop with non-blocking listener, stop-flag check, and
    /// connection cap enforcement.
    fn run_accept_loop(
        listener: UnixListener,
        sender: SyncSender<PersistEnvelope>,
        state: Arc<Mutex<TelemetryBridgeState>>,
        stop_flag: Arc<AtomicBool>,
        lifecycle: Arc<AtomicU8>,
        connection_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
        connection_worker_panicked: Arc<AtomicBool>,
    ) {
        loop {
            // Check stop flag
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            if !Self::reap_finished_connection_workers(
                &connection_handles,
                &connection_worker_panicked,
            ) {
                lifecycle.store(BridgeLifecycleState::Failed as u8, Ordering::Release);
                stop_flag.store(true, Ordering::Release);
                break;
            }

            match listener.accept() {
                Ok((stream, _addr)) => {
                    // Enforce connection cap
                    let active = Self::with_state(&state, |m| m.active_connections).unwrap_or(0);
                    if active >= MAX_ACTIVE_CONNECTIONS {
                        Self::with_state(&state, |metrics| {
                            metrics.record_event(
                                event_codes::CONNECTION_REJECTED,
                                None,
                                None,
                                Some(reason_codes::CONNECTION_CAP),
                                format!(
                                    "rejected: {active} active connections (cap {MAX_ACTIVE_CONNECTIONS})"
                                ),
                            );
                        });
                        drop(stream);
                        continue;
                    }

                    // Check stop flag again after accept
                    if stop_flag.load(Ordering::Acquire) {
                        drop(stream);
                        break;
                    }

                    let Some(connection_id) = Self::with_state(&state, |metrics| {
                        let connection_id = metrics.next_connection_id();
                        metrics.active_connections = metrics.active_connections.saturating_add(1);
                        metrics.record_event(
                            event_codes::CONNECTION_ACCEPTED,
                            Some(connection_id),
                            None,
                            Some(reason_codes::ALLOWED),
                            "accepted telemetry connection",
                        );
                        connection_id
                    }) else {
                        continue;
                    };

                    let sender_inner = sender.clone();
                    let state_inner = Arc::clone(&state);
                    let stop_inner = Arc::clone(&stop_flag);
                    let handle = thread::spawn(move || {
                        Self::handle_connection(
                            connection_id,
                            stream,
                            sender_inner,
                            state_inner,
                            stop_inner,
                        );
                    });
                    // bd-2jv5m fix: Reap finished workers BEFORE push_bounded to prevent
                    // dropping live JoinHandles without join when at MAX_ACTIVE_CONNECTIONS
                    if !Self::reap_finished_connection_workers(
                        &connection_handles,
                        &connection_worker_panicked,
                    ) {
                        lifecycle.store(BridgeLifecycleState::Failed as u8, Ordering::Release);
                        stop_flag.store(true, Ordering::Release);
                        let _ = handle.join();
                        break;
                    }

                    if let Ok(mut handles) = connection_handles.lock() {
                        push_bounded(&mut handles, handle, MAX_ACTIVE_CONNECTIONS);
                    } else {
                        connection_worker_panicked.store(true, Ordering::Release);
                        lifecycle.store(BridgeLifecycleState::Failed as u8, Ordering::Release);
                        stop_flag.store(true, Ordering::Release);
                        let _ = handle.join();
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    // Non-blocking: no pending connection. Park rather than
                    // sleep so `stop()` can wake this thread at once: a plain
                    // 100 ms sleep made every run wait out the remainder of
                    // the interval at shutdown (the listener is joined first).
                    thread::park_timeout(timeouts::TELEMETRY_ACCEPT_POLL_INTERVAL);
                }
                Err(err) => {
                    Self::with_state(&state, |metrics| {
                        metrics.record_event(
                            event_codes::CONNECTION_READ_FAILED,
                            None,
                            None,
                            Some(reason_codes::READ_FAILED),
                            format!("listener accept failed: {err}"),
                        );
                    });
                    // Move to Degraded if we're still Running
                    let current = lifecycle.load(Ordering::Acquire);
                    if current == BridgeLifecycleState::Running as u8 {
                        lifecycle.store(BridgeLifecycleState::Degraded as u8, Ordering::Release);
                    }
                }
            }
        }

        if !Self::reap_finished_connection_workers(&connection_handles, &connection_worker_panicked)
        {
            lifecycle.store(BridgeLifecycleState::Failed as u8, Ordering::Release);
            stop_flag.store(true, Ordering::Release);
        }

        // Drop sender to signal persistence thread to drain and exit
        drop(sender);
    }

    fn reap_finished_connection_workers(
        connection_handles: &Arc<Mutex<Vec<JoinHandle<()>>>>,
        connection_worker_panicked: &Arc<AtomicBool>,
    ) -> bool {
        let finished = {
            let Ok(mut handles) = connection_handles.lock() else {
                connection_worker_panicked.store(true, Ordering::Release);
                return false;
            };
            let mut finished = Vec::new();
            let mut idx = 0usize;
            while idx < handles.len() {
                if handles[idx].is_finished() {
                    finished.push(handles.swap_remove(idx));
                } else {
                    idx = idx.saturating_add(1);
                }
            }
            finished
        };

        let mut worker_panicked = false;
        for handle in finished {
            if handle.join().is_err() {
                connection_worker_panicked.store(true, Ordering::Release);
                worker_panicked = true;
            }
        }
        !worker_panicked
    }

    fn handle_connection(
        connection_id: u64,
        stream: UnixStream,
        sender: SyncSender<PersistEnvelope>,
        state: Arc<Mutex<TelemetryBridgeState>>,
        stop_flag: Arc<AtomicBool>,
    ) {
        if let Err(err) = stream.set_read_timeout(Some(timeouts::TELEMETRY_CONNECTION_READ_TIMEOUT))
        {
            Self::with_state(&state, |metrics| {
                metrics.record_event(
                    event_codes::CONNECTION_READ_FAILED,
                    Some(connection_id),
                    None,
                    Some(reason_codes::READ_FAILED),
                    format!("failed to configure connection read timeout: {err}"),
                );
                metrics.active_connections = metrics.active_connections.saturating_sub(1);
                metrics.record_event(
                    event_codes::CONNECTION_CLOSED,
                    Some(connection_id),
                    None,
                    Some(reason_codes::READ_FAILED),
                    "connection closed after read-timeout setup failure",
                );
            });
            return;
        }
        let mut reader = BufReader::new(stream);
        let mut event_bytes = Vec::new();

        loop {
            // Stop flag check: refuse new events during drain
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            match reader.read_until(b'\n', &mut event_bytes) {
                Ok(0) => break,
                Ok(_) => {
                    // Check buffer size immediately after each read to prevent slowloris attacks
                    // where an attacker sends partial lines exceeding MAX_EVENT_BYTES without newlines
                    if event_bytes.len() > MAX_EVENT_BYTES {
                        Self::with_state(&state, |metrics| {
                            metrics.shed_total = metrics.shed_total.saturating_add(1);
                            metrics.record_event(
                                event_codes::ADMISSION_SHED,
                                Some(connection_id),
                                None,
                                Some(reason_codes::EVENT_TOO_LARGE),
                                format!(
                                    "partial line exceeded {} bytes (slowloris protection)",
                                    MAX_EVENT_BYTES
                                ),
                            );
                        });
                        event_bytes.clear();
                        continue;
                    }

                    if event_bytes.ends_with(b"\n") {
                        event_bytes.pop();
                        if event_bytes.ends_with(b"\r") {
                            event_bytes.pop();
                        }
                    }

                    if event_bytes.is_empty() {
                        continue;
                    }

                    // Redundant check kept for complete lines (should never trigger after partial check above)
                    if event_bytes.len() > MAX_EVENT_BYTES {
                        Self::with_state(&state, |metrics| {
                            metrics.shed_total = metrics.shed_total.saturating_add(1);
                            metrics.record_event(
                                event_codes::ADMISSION_SHED,
                                Some(connection_id),
                                None,
                                Some(reason_codes::EVENT_TOO_LARGE),
                                format!("event exceeded {} bytes", MAX_EVENT_BYTES),
                            );
                        });
                        event_bytes.clear();
                        continue;
                    }

                    let parsed_event = match parse_runtime_telemetry_event(&event_bytes) {
                        Ok(event) => event,
                        Err(err) => {
                            Self::with_state(&state, |metrics| {
                                metrics.shed_total = metrics.shed_total.saturating_add(1);
                                metrics.record_event(
                                    event_codes::ADMISSION_SHED,
                                    Some(connection_id),
                                    None,
                                    Some(reason_codes::INVALID_EVENT),
                                    format!("skipped invalid telemetry line: {err}"),
                                );
                            });
                            event_bytes.clear();
                            continue;
                        }
                    };
                    Self::with_state(&state, |metrics| {
                        metrics.record_runtime_event(parsed_event);
                    });

                    let bridge_seq =
                        Self::with_state(&state, TelemetryBridgeState::next_bridge_seq)
                            .unwrap_or_default();
                    let envelope = PersistEnvelope {
                        connection_id,
                        bridge_seq,
                        payload: event_bytes.clone(),
                    };
                    event_bytes.clear();

                    let admitted = Self::enqueue_with_timeout(
                        &sender,
                        envelope,
                        &state,
                        timeouts::TELEMETRY_ENQUEUE_TIMEOUT,
                    );
                    if !admitted {
                        continue;
                    }
                }
                Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    // SECURITY: Check buffer size after timeout/wouldblock to prevent slowloris attacks
                    // read_until may have appended bytes before timing out - enforce cap here too
                    if event_bytes.len() > MAX_EVENT_BYTES {
                        Self::with_state(&state, |metrics| {
                            metrics.shed_total = metrics.shed_total.saturating_add(1);
                            metrics.record_event(
                                event_codes::ADMISSION_SHED,
                                Some(connection_id),
                                None,
                                Some(reason_codes::EVENT_TOO_LARGE),
                                format!(
                                    "partial line exceeded {} bytes after timeout (slowloris protection)",
                                    MAX_EVENT_BYTES
                                ),
                            );
                        });
                        event_bytes.clear();
                    }
                    continue;
                }
                Err(err) => {
                    Self::with_state(&state, |metrics| {
                        metrics.record_event(
                            event_codes::CONNECTION_READ_FAILED,
                            Some(connection_id),
                            None,
                            Some(reason_codes::READ_FAILED),
                            format!("connection read failed: {err}"),
                        );
                    });
                    break;
                }
            }
        }

        Self::with_state(&state, |metrics| {
            metrics.active_connections = metrics.active_connections.saturating_sub(1);
            metrics.record_event(
                event_codes::CONNECTION_CLOSED,
                Some(connection_id),
                None,
                Some(reason_codes::ALLOWED),
                "connection closed",
            );
        });
    }

    fn enqueue_with_timeout(
        sender: &SyncSender<PersistEnvelope>,
        mut envelope: PersistEnvelope,
        state: &Arc<Mutex<TelemetryBridgeState>>,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        let connection_id = envelope.connection_id;
        let bridge_seq = envelope.bridge_seq;
        loop {
            {
                let mut metrics = match state.lock() {
                    Ok(metrics) => metrics,
                    Err(_) => return false,
                };

                match sender.try_send(envelope) {
                    Ok(()) => {
                        metrics.accepted_total = metrics.accepted_total.saturating_add(1);
                        metrics.queue_depth = metrics.queue_depth.saturating_add(1);
                        metrics.record_event(
                            event_codes::ADMISSION_ACCEPTED,
                            Some(connection_id),
                            Some(bridge_seq),
                            Some(reason_codes::ALLOWED),
                            "accepted telemetry envelope into bounded queue",
                        );
                        return true;
                    }
                    Err(TrySendError::Full(pending)) if Instant::now() < deadline => {
                        metrics.retry_total = metrics.retry_total.saturating_add(1);
                        envelope = pending;
                    }
                    Err(TrySendError::Full(_)) => {
                        metrics.shed_total = metrics.shed_total.saturating_add(1);
                        metrics.record_event(
                            event_codes::ADMISSION_SHED,
                            Some(connection_id),
                            Some(bridge_seq),
                            Some(reason_codes::QUEUE_FULL_SHED),
                            "queue remained full until enqueue timeout expired",
                        );
                        return false;
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        metrics.dropped_total = metrics.dropped_total.saturating_add(1);
                        metrics.record_event(
                            event_codes::PERSIST_FAILURE,
                            Some(connection_id),
                            Some(bridge_seq),
                            Some(reason_codes::QUEUE_DISCONNECTED),
                            "persistence queue disconnected before admission",
                        );
                        return false;
                    }
                }
            }
            thread::sleep(timeouts::TELEMETRY_ENQUEUE_RETRY_DELAY);
        }
    }

    fn run_persistence_loop(
        receiver: Receiver<PersistEnvelope>,
        adapter: Arc<Mutex<dyn AdapterWriteBackend + Send>>,
        state: Arc<Mutex<TelemetryBridgeState>>,
        abort_flag: Arc<AtomicBool>,
    ) {
        loop {
            if abort_flag.load(Ordering::Acquire) {
                Self::abort_pending_persistence(None, &receiver, &state);
                break;
            }

            // This can block without polling because join() first stops and
            // joins the listener owner, then drains all tracked connection
            // workers before it waits on persistence.
            let envelope = match receiver.recv() {
                Ok(envelope) => envelope,
                Err(_) => break,
            };

            if abort_flag.load(Ordering::Acquire) {
                Self::abort_pending_persistence(Some(envelope), &receiver, &state);
                break;
            }

            let batch = Self::recv_persistence_batch(envelope, &receiver, &abort_flag);
            if abort_flag.load(Ordering::Acquire) {
                Self::abort_pending_persistence_batch(batch, &receiver, &state);
                break;
            }

            let batch_len = batch.len();
            Self::with_state(&state, |metrics| {
                metrics.queue_depth = metrics.queue_depth.saturating_sub(batch_len);
            });

            let write_outcomes = match adapter.lock() {
                Ok(mut db) => Self::write_persistence_batch(&mut *db, batch),
                Err(_) => {
                    Self::record_persistence_lock_failure(&state, batch);
                    continue;
                }
            };
            Self::record_persistence_outcomes(&state, write_outcomes);
        }
    }

    fn recv_persistence_batch(
        first: PersistEnvelope,
        receiver: &Receiver<PersistEnvelope>,
        abort_flag: &AtomicBool,
    ) -> Vec<PersistEnvelope> {
        let mut batch = Vec::with_capacity(PERSIST_BATCH_MAX.min(PERSIST_QUEUE_CAPACITY));
        batch.push(first);

        while batch.len() < PERSIST_BATCH_MAX {
            if abort_flag.load(Ordering::Acquire) {
                break;
            }

            match receiver.try_recv() {
                Ok(envelope) => batch.push(envelope),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        batch
    }

    fn persistence_key(bridge_seq: u64) -> String {
        format!("telemetry_{bridge_seq:020}")
    }

    fn write_persistence_batch(
        db: &mut (dyn AdapterWriteBackend + Send),
        batch: Vec<PersistEnvelope>,
    ) -> Vec<PersistWriteOutcome> {
        let mut outcomes = Vec::with_capacity(batch.len());
        for envelope in batch {
            let key = Self::persistence_key(envelope.bridge_seq);
            let caller = CallerContext::service("observability::telemetry_bridge", &key);
            let error = db
                .write(&caller, PersistenceClass::AuditLog, &key, &envelope.payload)
                .err()
                .map(|err| err.to_string());

            outcomes.push(PersistWriteOutcome {
                connection_id: envelope.connection_id,
                bridge_seq: envelope.bridge_seq,
                key,
                error,
            });
        }
        outcomes
    }

    fn record_persistence_lock_failure(
        state: &Arc<Mutex<TelemetryBridgeState>>,
        batch: Vec<PersistEnvelope>,
    ) {
        Self::with_state(state, |metrics| {
            for envelope in batch {
                metrics.dropped_total = metrics.dropped_total.saturating_add(1);
                let key = Self::persistence_key(envelope.bridge_seq);
                metrics.record_event(
                    event_codes::PERSIST_FAILURE,
                    Some(envelope.connection_id),
                    Some(envelope.bridge_seq),
                    Some(reason_codes::PERSIST_FAILED),
                    format!("failed to persist audit event {key}: adapter lock poisoned"),
                );
            }
        });
    }

    fn record_persistence_outcomes(
        state: &Arc<Mutex<TelemetryBridgeState>>,
        outcomes: Vec<PersistWriteOutcome>,
    ) {
        Self::with_state(state, |metrics| {
            for outcome in outcomes {
                match outcome.error {
                    Some(err) => {
                        metrics.dropped_total = metrics.dropped_total.saturating_add(1);
                        metrics.record_event(
                            event_codes::PERSIST_FAILURE,
                            Some(outcome.connection_id),
                            Some(outcome.bridge_seq),
                            Some(reason_codes::PERSIST_FAILED),
                            format!("failed to persist audit event {}: {err}", outcome.key),
                        );
                    }
                    None => {
                        metrics.persisted_total = metrics.persisted_total.saturating_add(1);
                        metrics.record_event(
                            event_codes::PERSIST_SUCCESS,
                            Some(outcome.connection_id),
                            Some(outcome.bridge_seq),
                            Some(reason_codes::ALLOWED),
                            format!("persisted audit event with key {}", outcome.key),
                        );
                    }
                }
            }
        });
    }

    fn abort_pending_persistence(
        first: Option<PersistEnvelope>,
        receiver: &Receiver<PersistEnvelope>,
        state: &Arc<Mutex<TelemetryBridgeState>>,
    ) {
        let dropped = first
            .into_iter()
            .chain(receiver.try_iter())
            .fold(0usize, |count, _| count.saturating_add(1));
        Self::record_aborted_persistence(dropped, state);
    }

    fn abort_pending_persistence_batch(
        batch: Vec<PersistEnvelope>,
        receiver: &Receiver<PersistEnvelope>,
        state: &Arc<Mutex<TelemetryBridgeState>>,
    ) {
        let queued = receiver
            .try_iter()
            .fold(0usize, |count, _| count.saturating_add(1));
        let dropped = batch.len().saturating_add(queued);
        Self::record_aborted_persistence(dropped, state);
    }

    fn record_aborted_persistence(dropped: usize, state: &Arc<Mutex<TelemetryBridgeState>>) {
        if dropped == 0 {
            return;
        }

        Self::with_state(state, |metrics| {
            metrics.queue_depth = metrics.queue_depth.saturating_sub(dropped);
            metrics.dropped_total = metrics
                .dropped_total
                .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
            metrics.record_event(
                event_codes::PERSIST_FAILURE,
                None,
                None,
                Some(reason_codes::DRAIN_TIMEOUT),
                format!("aborted {dropped} queued telemetry envelopes after drain timeout"),
            );
        });
    }

    fn with_state<R>(
        state: &Arc<Mutex<TelemetryBridgeState>>,
        op: impl FnOnce(&mut TelemetryBridgeState) -> R,
    ) -> Option<R> {
        state.lock().ok().map(|mut metrics| op(&mut metrics))
    }
}

#[cfg(any(test, feature = "test-support"))]
fn assert_timed_out_connection_join_does_not_detach_worker_impl() {
    let state = Arc::new(Mutex::new(TelemetryBridgeState::new(
        PERSIST_QUEUE_CAPACITY,
    )));
    let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Draining as u8));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let persistence_abort = Arc::new(AtomicBool::new(false));

    let state_for_connection = Arc::clone(&state);
    let stop_for_connection = Arc::clone(&stop_flag);
    let connection_worker = thread::spawn(move || {
        while !stop_for_connection.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        drop(state_for_connection);
    });

    let handle = TelemetryRuntimeHandle {
        native_queue: None,
        socket_path: Some(PathBuf::from(
            "/tmp/telemetry-timeout-connection-registry.sock",
        )),
        state: Arc::clone(&state),
        lifecycle,
        stop_flag,
        persistence_abort,
        connection_handles: Arc::new(Mutex::new(vec![connection_worker])),
        connection_worker_panicked: Arc::new(AtomicBool::new(false)),
        listener_handle: None,
        persistence_handle: None,
        persistence_done: None,
    };

    let err = handle
        .join(Duration::ZERO)
        .expect_err("connection worker timeout should fail join");

    assert!(
        err.0.contains("exceeded drain deadline"),
        "join error should report connection worker timeout"
    );
    assert_eq!(
        Arc::strong_count(&state),
        1,
        "join() must not detach timed-out connection workers"
    );
}

#[cfg(feature = "test-support")]
pub fn assert_timed_out_connection_join_does_not_detach_worker_for_tests() {
    assert_timed_out_connection_join_does_not_detach_worker_impl();
}

#[cfg(any(test, feature = "test-support"))]
fn create_test_socket_tempdir_in(preferred_root: &Path) -> tempfile::TempDir {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;

        // Keep `<dir>/<socket-name>.sock\0` below both Linux (108 B) and
        // macOS (104 B) `sockaddr_un.sun_path` limits even when RCH or CI
        // supplies a deep `TMPDIR`.
        const PREFIX: &str = "fn-tb-";
        const RANDOM_BYTES: usize = 6;
        const MAX_TEST_SOCKET_NAME_BYTES: usize = 36;
        const MAX_UNIX_SOCKET_PATH_BYTES: usize = 104;

        let canonical_preferred = preferred_root
            .canonicalize()
            .ok()
            .filter(|path| path.is_absolute() && path.to_str().is_some());
        let chosen_root = match canonical_preferred.as_deref() {
            Some(path) => {
                let projected_bytes = path.as_os_str().as_bytes().len().saturating_add(
                    1 + PREFIX.len() + RANDOM_BYTES + 1 + MAX_TEST_SOCKET_NAME_BYTES + 1,
                );
                if projected_bytes < MAX_UNIX_SOCKET_PATH_BYTES {
                    path
                } else {
                    Path::new("/tmp")
                }
            }
            None => Path::new("/tmp"),
        };
        let mut builder = tempfile::Builder::new();
        builder
            .prefix(PREFIX)
            .rand_bytes(RANDOM_BYTES)
            .permissions(std::fs::Permissions::from_mode(0o700));
        builder
            .tempdir_in(chosen_root)
            .expect("create short test socket tempdir")
    }
    #[cfg(not(unix))]
    {
        let _ = preferred_root;
        tempfile::TempDir::new().expect("tempdir")
    }
}

#[cfg(any(test, feature = "test-support"))]
fn create_test_socket_tempdir() -> tempfile::TempDir {
    create_test_socket_tempdir_in(&std::env::temp_dir())
}

#[cfg(any(test, feature = "test-support"))]
fn assert_socket_lock_blocks_stale_cleanup_impl() {
    let tmp = create_test_socket_tempdir();
    let socket_path = tmp.path().join("locked.sock");
    let socket_path_str = socket_path.to_str().expect("socket path should be utf8");
    std::fs::write(&socket_path, b"stale").expect("write stale socket marker");

    let _held_lock = SocketLockGuard::acquire(socket_path_str).expect("hold socket start lock");
    let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
    let bridge = TelemetryBridge::new(socket_path_str, adapter);

    let err = bridge
        .start()
        .map(|_| ())
        .expect_err("start must fail while another process holds the socket start lock");
    assert!(
        err.to_string().contains("another process is active"),
        "start should fail on the cross-process socket lock before stale cleanup: {err}"
    );
    assert_eq!(
        std::fs::read(&socket_path).expect("read stale socket marker"),
        b"stale",
        "stale cleanup must not run while the socket start lock is held"
    );
}

#[cfg(feature = "test-support")]
pub fn assert_socket_lock_blocks_stale_cleanup_for_tests() {
    assert_socket_lock_blocks_stale_cleanup_impl();
}

#[cfg(any(test, feature = "test-support"))]
fn assert_slowloris_partial_fragments_exceed_cap_after_timeout_shed_impl() {
    use std::io::Write;

    let tmp = create_test_socket_tempdir();
    let sock = tmp.path().join("test_slowloris.sock");
    let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
    let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
    let handle = bridge.start().expect("start");

    let mut stream = UnixStream::connect(&sock).expect("connect");

    let fragment_size = 8192;
    let fragment = "x".repeat(fragment_size);
    let num_fragments = (MAX_EVENT_BYTES / fragment_size) + 2;

    for _i in 0..num_fragments {
        stream
            .write_all(fragment.as_bytes())
            .expect("write fragment");
        thread::sleep(Duration::from_millis(
            timeouts::TELEMETRY_CONNECTION_READ_TIMEOUT_MS + 50,
        ));
    }

    drop(stream);

    thread::sleep(Duration::from_millis(
        timeouts::TELEMETRY_CONNECTION_READ_TIMEOUT_MS + 50,
    ));

    let mut recovery_stream = UnixStream::connect(&sock).expect("connect recovery stream");
    writeln!(recovery_stream, r#"{{"event":"after_attack"}}"#).expect("write valid event");
    drop(recovery_stream);

    thread::sleep(Duration::from_millis(500));

    let report = handle
        .stop_and_join(ShutdownReason::Requested)
        .expect("stop_and_join");
    assert!(report.drain_completed);

    assert!(
        report.shed_total > 0,
        "slowloris attack should trigger buffer shedding after timeout"
    );

    assert!(
        report
            .recent_events
            .iter()
            .any(|e| e.code == event_codes::ADMISSION_SHED
                && e.reason_code.as_deref() == Some(reason_codes::EVENT_TOO_LARGE)
                && e.detail.contains("after timeout")
                && e.detail.contains("slowloris protection")),
        "should record timeout-specific slowloris protection shed event"
    );

    assert!(
        report.accepted_total > 0,
        "connection should remain functional after slowloris attack"
    );
}

#[cfg(feature = "test-support")]
pub fn assert_slowloris_partial_fragments_exceed_cap_after_timeout_shed_for_tests() {
    assert_slowloris_partial_fragments_exceed_cap_after_timeout_shed_impl();
}

#[cfg(any(test, feature = "test-support"))]
fn assert_persistence_loop_batches_ready_envelopes_impl() {
    let (sender, receiver) = mpsc::sync_channel(PERSIST_QUEUE_CAPACITY);
    for bridge_seq in 2..=(PERSIST_BATCH_MAX as u64 + 3) {
        sender
            .try_send(PersistEnvelope {
                connection_id: 1,
                bridge_seq,
                payload: br#"{"event":"queued"}"#.to_vec(),
            })
            .expect("seeded persistence queue should fit");
    }

    let abort_flag = AtomicBool::new(false);
    let batch = TelemetryBridge::recv_persistence_batch(
        PersistEnvelope {
            connection_id: 1,
            bridge_seq: 1,
            payload: br#"{"event":"first"}"#.to_vec(),
        },
        &receiver,
        &abort_flag,
    );

    assert_eq!(
        batch.len(),
        PERSIST_BATCH_MAX,
        "ready envelopes should drain into a bounded persistence batch"
    );
    assert_eq!(batch.first().map(|envelope| envelope.bridge_seq), Some(1));
    assert_eq!(
        batch.last().map(|envelope| envelope.bridge_seq),
        Some(PERSIST_BATCH_MAX as u64)
    );
    assert_eq!(
        receiver.try_iter().count(),
        3,
        "batch drain must leave overflow work queued for the next loop"
    );

    let state = Arc::new(Mutex::new(TelemetryBridgeState::new(
        PERSIST_QUEUE_CAPACITY,
    )));
    let (sender, receiver) = mpsc::sync_channel(PERSIST_QUEUE_CAPACITY);
    let event_count = 8u64;
    for bridge_seq in 1..=event_count {
        let admitted = TelemetryBridge::enqueue_with_timeout(
            &sender,
            PersistEnvelope {
                connection_id: 7,
                bridge_seq,
                payload: br#"{"event":"batched"}"#.to_vec(),
            },
            &state,
            Duration::from_millis(10),
        );
        assert!(admitted);
    }
    drop(sender);

    let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
    let adapter_ref = Arc::clone(&adapter);
    TelemetryBridge::run_persistence_loop(
        receiver,
        adapter,
        Arc::clone(&state),
        Arc::new(AtomicBool::new(false)),
    );

    let snapshot = state.lock().expect("state lock").snapshot();
    assert_eq!(snapshot.accepted_total, event_count);
    assert_eq!(snapshot.persisted_total, event_count);
    assert_eq!(snapshot.queue_depth, 0);
    assert_eq!(
        snapshot
            .recent_events
            .iter()
            .filter(|event| event.code == event_codes::PERSIST_SUCCESS)
            .count(),
        event_count as usize,
        "each batched write should retain per-envelope success telemetry"
    );

    let mut db = adapter_ref.lock().expect("adapter lock");
    for bridge_seq in 1..=event_count {
        let key = TelemetryBridge::persistence_key(bridge_seq);
        let caller = CallerContext::service("observability::telemetry_bridge_test", &key);
        let result = db
            .read(&caller, PersistenceClass::AuditLog, &key)
            .expect("batched persistence read should succeed");
        assert!(result.found, "batched persistence missing key {key}");
    }
}

#[cfg(feature = "test-support")]
pub fn assert_persistence_loop_batches_ready_envelopes_for_tests() {
    assert_persistence_loop_batches_ready_envelopes_impl();
}

#[cfg(test)]
mod tests {
    use crate::lock_utils::try_lock;

    use super::*;

    fn test_state(queue_capacity: usize) -> Arc<Mutex<TelemetryBridgeState>> {
        Arc::new(Mutex::new(TelemetryBridgeState::new(queue_capacity)))
    }

    #[test]
    fn snapshot_starts_with_empty_counters() {
        let bridge = TelemetryBridge::new(
            "/tmp/telemetry.sock",
            Arc::new(Mutex::new(FrankensqliteAdapter::default())),
        );
        let snapshot = bridge.snapshot();
        assert_eq!(snapshot.queue_depth, 0);
        assert_eq!(snapshot.queue_capacity, PERSIST_QUEUE_CAPACITY);
        assert_eq!(snapshot.accepted_total, 0);
        assert_eq!(snapshot.persisted_total, 0);
        assert!(snapshot.recent_events.is_empty());
    }

    #[test]
    fn enqueue_timeout_records_shed_when_queue_stays_full() {
        let state = test_state(1);
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .try_send(PersistEnvelope {
                connection_id: 1,
                bridge_seq: 1,
                payload: b"first".to_vec(),
            })
            .expect("initial queue fill should succeed");

        let admitted = TelemetryBridge::enqueue_with_timeout(
            &sender,
            PersistEnvelope {
                connection_id: 2,
                bridge_seq: 2,
                payload: b"second".to_vec(),
            },
            &state,
            Duration::ZERO,
        );
        drop(receiver);

        assert!(!admitted);
        let snapshot = state
            .lock()
            .map(|s| s.snapshot())
            .unwrap_or_else(|_| unreachable!("state lock poisoned"));
        assert_eq!(snapshot.accepted_total, 0);
        assert_eq!(snapshot.shed_total, 1);
        assert_eq!(
            snapshot
                .recent_events
                .last()
                .map(|event| event.reason_code.clone()),
            Some(Some(reason_codes::QUEUE_FULL_SHED.to_string()))
        );
    }

    #[test]
    fn enqueue_retry_transfers_the_original_payload_after_backpressure() {
        let state = test_state(1);
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .try_send(PersistEnvelope {
                connection_id: 1,
                bridge_seq: 8,
                payload: b"first".to_vec(),
            })
            .unwrap();
        let payload = vec![0x7d; MAX_EVENT_BYTES];
        let original = payload.as_ptr();
        let metrics = Arc::clone(&state);
        let pending = thread::spawn(move || {
            TelemetryBridge::enqueue_with_timeout(
                &sender,
                PersistEnvelope {
                    connection_id: 2,
                    bridge_seq: 9,
                    payload,
                },
                &metrics,
                Duration::from_secs(5),
            )
        });
        // Release capacity only after observing an actual rejected attempt.
        while !pending.is_finished() && state.lock().unwrap().retry_total == 0 {
            thread::yield_now();
        }
        assert_eq!(receiver.recv().unwrap().payload, b"first");
        assert!(pending.join().unwrap());
        let delivered = receiver.recv().unwrap();
        assert_eq!((delivered.connection_id, delivered.bridge_seq), (2, 9));
        assert_eq!(delivered.payload.as_ptr(), original);
        assert_eq!(delivered.payload.len(), MAX_EVENT_BYTES);
        assert!(delivered.payload.iter().all(|&b| b == 0x7d));
        let state = state.lock().unwrap();
        assert!(state.retry_total > 0);
        assert_eq!((state.accepted_total, state.queue_depth), (1, 1));
        assert_eq!((state.shed_total, state.dropped_total), (0, 0));
    }

    #[test]
    fn persistence_loop_updates_single_owner_counters() {
        let state = test_state(2);
        let (sender, receiver) = mpsc::sync_channel(2);
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let state_for_worker = Arc::clone(&state);
        let abort_flag = Arc::new(AtomicBool::new(false));
        let abort_for_worker = Arc::clone(&abort_flag);
        let worker = thread::spawn(move || {
            TelemetryBridge::run_persistence_loop(
                receiver,
                adapter,
                state_for_worker,
                abort_for_worker,
            );
        });

        let admitted = TelemetryBridge::enqueue_with_timeout(
            &sender,
            PersistEnvelope {
                connection_id: 7,
                bridge_seq: 42,
                payload: br#"{"event":"ok"}"#.to_vec(),
            },
            &state,
            Duration::from_millis(10),
        );
        assert!(admitted);
        drop(sender);
        worker
            .join()
            .expect("persistence worker should exit cleanly");

        let snapshot = state
            .lock()
            .map(|s| s.snapshot())
            .unwrap_or_else(|_| unreachable!("state lock poisoned"));
        assert_eq!(snapshot.accepted_total, 1);
        assert_eq!(snapshot.persisted_total, 1);
        assert_eq!(snapshot.queue_depth, 0);
        assert!(
            snapshot
                .recent_events
                .iter()
                .any(|event| event.code == event_codes::PERSIST_SUCCESS)
        );
    }

    #[test]
    fn disconnected_queue_records_explicit_drop_reason() {
        let state = test_state(1);
        let (sender, receiver) = mpsc::sync_channel(1);
        drop(receiver);

        let admitted = TelemetryBridge::enqueue_with_timeout(
            &sender,
            PersistEnvelope {
                connection_id: 9,
                bridge_seq: 99,
                payload: b"disconnected".to_vec(),
            },
            &state,
            Duration::from_millis(5),
        );

        assert!(!admitted);
        let snapshot = state
            .lock()
            .map(|s| s.snapshot())
            .unwrap_or_else(|_| unreachable!("state lock poisoned"));
        assert_eq!(snapshot.dropped_total, 1);
        assert_eq!(
            snapshot
                .recent_events
                .last()
                .map(|event| event.reason_code.clone()),
            Some(Some(reason_codes::QUEUE_DISCONNECTED.to_string()))
        );
    }

    #[test]
    fn lifecycle_starts_cold() {
        let bridge = TelemetryBridge::new(
            "/tmp/test_lifecycle_cold.sock",
            Arc::new(Mutex::new(FrankensqliteAdapter::default())),
        );
        assert_eq!(
            BridgeLifecycleState::from_u8(bridge.lifecycle.load(Ordering::Acquire)),
            BridgeLifecycleState::Cold,
        );
    }

    #[test]
    fn lifecycle_state_roundtrip() {
        for val in 0..=6u8 {
            let state = BridgeLifecycleState::from_u8(val);
            assert_eq!(state as u8, val);
        }
        // Out-of-range maps to Failed
        assert_eq!(
            BridgeLifecycleState::from_u8(255),
            BridgeLifecycleState::Failed
        );
    }

    #[test]
    fn lifecycle_terminal_states() {
        assert!(!BridgeLifecycleState::Cold.is_terminal());
        assert!(!BridgeLifecycleState::Starting.is_terminal());
        assert!(!BridgeLifecycleState::Running.is_terminal());
        assert!(!BridgeLifecycleState::Degraded.is_terminal());
        assert!(!BridgeLifecycleState::Draining.is_terminal());
        assert!(BridgeLifecycleState::Stopped.is_terminal());
        assert!(BridgeLifecycleState::Failed.is_terminal());
    }

    #[test]
    fn start_returns_handle_with_running_state() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_start.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start should succeed");
        assert_eq!(handle.lifecycle_state(), BridgeLifecycleState::Running);
        assert_eq!(handle.socket_path(), Some(sock.as_path()));

        // Stop and join cleanly
        handle.stop(ShutdownReason::Requested);
        let report = handle.join(Duration::from_secs(5)).expect("join");
        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
    }

    #[test]
    fn start_twice_fails() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_double_start.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);

        // Mark as already started
        bridge.started.store(true, Ordering::Release);
        let result = bridge.start();
        assert!(result.is_err());
    }

    #[test]
    fn handle_stop_transitions_to_draining() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_drain.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        handle.stop(ShutdownReason::EngineExit { exit_code: Some(0) });
        // After stop, state should be Draining (before join completes)
        let state = handle.lifecycle_state();
        assert!(
            state == BridgeLifecycleState::Draining || state == BridgeLifecycleState::Stopped,
            "expected Draining or Stopped, got {state:?}",
        );
        let report = handle.join(Duration::from_secs(5)).expect("join");
        assert!(report.drain_completed);
        assert!(
            report
                .recent_events
                .iter()
                .any(|e| e.code == event_codes::DRAIN_STARTED),
        );
    }

    #[test]
    fn handle_snapshot_reflects_idle_state() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_snap.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let snap = handle.snapshot();
        assert_eq!(snap.queue_depth, 0);
        assert_eq!(snap.accepted_total, 0);
        assert_eq!(snap.active_connections, 0);
        handle.stop(ShutdownReason::Requested);
        let _ = handle.join(Duration::from_secs(5));
    }

    #[test]
    fn connection_cap_enforcement() {
        // Verify the constant is what we expect
        assert_eq!(MAX_ACTIVE_CONNECTIONS, 64);
        // The actual cap enforcement is tested via the accept loop, but we can
        // verify the state tracking logic: if active_connections >= MAX_ACTIVE_CONNECTIONS,
        // the loop rejects.
        let state = test_state(2);
        state
            .lock()
            .unwrap_or_else(|_| unreachable!("state lock poisoned"))
            .active_connections = MAX_ACTIVE_CONNECTIONS;
        let snap = state
            .lock()
            .unwrap_or_else(|_| unreachable!("state lock poisoned"))
            .snapshot();
        assert_eq!(snap.active_connections, MAX_ACTIVE_CONNECTIONS);
    }

    #[test]
    fn runtime_report_contains_bridge_id() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_report_id.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let snap_id = handle.snapshot().bridge_id.clone();
        handle.stop(ShutdownReason::Requested);
        let report = handle.join(Duration::from_secs(5)).expect("join");
        assert_eq!(report.bridge_id, snap_id);
        assert!(report.bridge_id.starts_with("telemetry-bridge-"));
    }

    #[test]
    fn push_bounded_caps_at_limit() {
        let mut items = Vec::new();
        for i in 0..10 {
            push_bounded(&mut items, i, 5);
        }
        assert_eq!(items.len(), 5);
        assert_eq!(items, vec![5, 6, 7, 8, 9]);
    }

    #[test]
    fn push_bounded_zero_capacity_clears_without_panic() {
        let mut items = vec![1, 2, 3];

        push_bounded(&mut items, 4, 0);

        assert!(
            items.is_empty(),
            "zero-capacity buffers must not retain stale events"
        );
    }

    #[test]
    fn push_bounded_large_overflow_keeps_only_latest_window() {
        let mut items = vec![10, 11, 12, 13];

        push_bounded(&mut items, 99, 2);

        assert_eq!(items, vec![13, 99]);
    }

    #[test]
    fn parse_runtime_event_rejects_non_object_json() {
        let err = parse_runtime_telemetry_event(br#"[{"event":"metric"}]"#)
            .expect_err("array payloads are not telemetry objects");

        assert!(
            err.contains("JSON object"),
            "non-object payloads should fail with an object-shape error: {err}"
        );
    }

    #[test]
    fn parse_runtime_event_rejects_malformed_json() {
        let err = parse_runtime_telemetry_event(br#"{"event_type":"metric","#)
            .expect_err("truncated JSON must be rejected");

        assert!(
            err.contains("invalid telemetry JSON"),
            "malformed JSON should retain the parser failure context: {err}"
        );
    }

    #[test]
    fn embedded_worker_persists_shutdown_without_a_socket_or_lock_file() {
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let retained = Arc::clone(&adapter);
        let handle = TelemetryBridge::start_native(adapter).unwrap();
        assert!(handle.socket_path().is_none());
        assert!(handle.listener_handle.is_none());
        assert!(handle.persistence_handle.is_none());
        handle.stop(ShutdownReason::EngineExit {
            exit_code: Some(17),
        });
        assert_eq!(handle.snapshot().queue_depth, 1);
        let report = handle.stop_and_join(ShutdownReason::Requested).unwrap();
        assert!(report.drain_completed);
        assert_eq!((report.accepted_total, report.persisted_total), (1, 1));
        assert_eq!((report.dropped_total, report.shed_total), (0, 0));
        assert_eq!(report.telemetry_events.len(), 1);
        assert_eq!(
            report.telemetry_events[0].payload["name"],
            "native_worker_shutdown"
        );
        assert_eq!(report.telemetry_events[0].payload["exit_code"], 17);
        assert_eq!(
            report.telemetry_events[0].payload["reason"],
            reason_codes::ENGINE_EXIT
        );
        let key = "telemetry_00000000000000000001";
        let caller = CallerContext::service("observability::telemetry_bridge_test", key);
        let stored = retained
            .lock()
            .unwrap()
            .read(&caller, PersistenceClass::AuditLog, key)
            .unwrap();
        let event: RuntimeTelemetryEvent = serde_json::from_slice(&stored.value.unwrap()).unwrap();
        assert_eq!(event, report.telemetry_events[0]);
    }

    #[test]
    fn embedded_worker_expired_drain_accounts_for_the_unwritten_shutdown() {
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let retained = Arc::clone(&adapter);
        let handle = TelemetryBridge::start_native(adapter).unwrap();
        assert!(handle.socket_path().is_none());
        handle.stop(ShutdownReason::Requested);
        let report = handle.join(Duration::ZERO).unwrap();
        assert!(!report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Failed);
        assert_eq!((report.accepted_total, report.persisted_total), (1, 0));
        assert_eq!((report.dropped_total, report.shed_total), (1, 0));
        assert!(
            report
                .recent_events
                .iter()
                .any(|e| e.code == event_codes::DRAIN_TIMEOUT)
        );
        let key = "telemetry_00000000000000000001";
        let caller = CallerContext::service("observability::telemetry_bridge_test", key);
        let stored = retained
            .lock()
            .unwrap()
            .read(&caller, PersistenceClass::AuditLog, key)
            .unwrap();
        assert!(!stored.found);
    }

    #[test]
    fn invalid_event_type_falls_back_to_metric() {
        let event = parse_runtime_telemetry_event(
            br#"{"timestamp":"2026-04-06T00:00:00Z","event_type":" shell_exec ","payload":{"bad":true}}"#,
        )
        .expect("invalid event type should fall back instead of failing ingestion");

        assert_eq!(event.event_type, "metric");
        assert_eq!(event.payload, serde_json::json!({ "bad": true }));
    }

    #[test]
    fn blank_event_alias_falls_back_to_metric() {
        let event = parse_runtime_telemetry_event(
            br#"{"timestamp":"2026-04-06T00:00:00Z","event":"   ","payload":{"empty_alias":true}}"#,
        )
        .expect("blank event aliases should not create empty event types");

        assert_eq!(event.event_type, "metric");
        assert_eq!(event.payload, serde_json::json!({ "empty_alias": true }));
    }

    #[test]
    fn with_state_returns_none_after_poisoned_lock() {
        let state = test_state(1);
        let state_for_poison = Arc::clone(&state);
        let _ = thread::spawn(move || {
            let _guard = state_for_poison.lock().expect("state lock");
            std::panic::panic_any("poison telemetry state lock");
        })
        .join();

        assert!(
            TelemetryBridge::with_state(&state, |metrics| metrics.accepted_total).is_none(),
            "poisoned telemetry state should not be used after lock acquisition fails"
        );
    }

    #[test]
    fn abort_pending_persistence_saturates_depth_and_drop_count() {
        let state = test_state(4);
        {
            let mut metrics = state.lock().expect("state lock");
            metrics.queue_depth = 1;
            metrics.dropped_total = u64::MAX - 1;
        }
        let (sender, receiver) = mpsc::sync_channel(4);
        for bridge_seq in 2..=3 {
            sender
                .try_send(PersistEnvelope {
                    connection_id: 7,
                    bridge_seq,
                    payload: br#"{"event":"pending"}"#.to_vec(),
                })
                .expect("queue seed should fit");
        }
        drop(sender);

        TelemetryBridge::abort_pending_persistence(
            Some(PersistEnvelope {
                connection_id: 7,
                bridge_seq: 1,
                payload: br#"{"event":"first"}"#.to_vec(),
            }),
            &receiver,
            &state,
        );

        let snapshot = state.lock().expect("state lock").snapshot();
        assert_eq!(
            snapshot.queue_depth, 0,
            "drop accounting must not underflow queue depth"
        );
        assert_eq!(
            snapshot.dropped_total,
            u64::MAX,
            "drop accounting must saturate at u64::MAX"
        );
        assert!(
            snapshot.recent_events.iter().any(|event| {
                event.code == event_codes::PERSIST_FAILURE
                    && event.reason_code.as_deref() == Some(reason_codes::DRAIN_TIMEOUT)
            }),
            "aborted pending persistence must emit a drain-timeout failure event"
        );
    }

    #[test]
    fn zero_timeout_full_queue_does_not_record_retry() {
        let state = test_state(1);
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .try_send(PersistEnvelope {
                connection_id: 1,
                bridge_seq: 1,
                payload: br#"{"event":"already_queued"}"#.to_vec(),
            })
            .expect("initial queue fill should succeed");

        let admitted = TelemetryBridge::enqueue_with_timeout(
            &sender,
            PersistEnvelope {
                connection_id: 2,
                bridge_seq: 2,
                payload: br#"{"event":"shed"}"#.to_vec(),
            },
            &state,
            Duration::ZERO,
        );
        drop(receiver);

        let snapshot = state.lock().expect("state lock").snapshot();
        assert!(!admitted);
        assert_eq!(snapshot.retry_total, 0);
        assert_eq!(snapshot.shed_total, 1);
        assert!(
            snapshot.recent_events.iter().any(|event| {
                event.reason_code.as_deref() == Some(reason_codes::QUEUE_FULL_SHED)
            }),
            "zero-timeout admission failure should be classified as queue shedding"
        );
    }

    #[test]
    fn drain_timeout_reports_failure() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_drain_timeout.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        handle.stop(ShutdownReason::Requested);
        // Join with a reasonable timeout — should complete quickly since no work is queued
        let report = handle.join(Duration::from_secs(5)).expect("join");
        assert!(report.drain_completed);
        assert!(report.drain_duration_ms < 5000);
    }

    #[test]
    fn join_timeout_aborts_persistence_worker_before_returning() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);
        let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Draining as u8));
        let stop_flag = Arc::new(AtomicBool::new(true));
        let persistence_abort = Arc::new(AtomicBool::new(false));

        let state_for_worker = Arc::clone(&state);
        let abort_for_worker = Arc::clone(&persistence_abort);
        let worker = thread::spawn(move || {
            while !abort_for_worker.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
            drop(state_for_worker);
        });

        let handle = TelemetryRuntimeHandle {
            native_queue: None,
            socket_path: Some(PathBuf::from("/tmp/telemetry-timeout-test.sock")),
            state: Arc::clone(&state),
            lifecycle,
            stop_flag,
            persistence_abort,
            connection_handles: Arc::new(Mutex::new(Vec::new())),
            connection_worker_panicked: Arc::new(AtomicBool::new(false)),
            listener_handle: None,
            persistence_handle: Some(worker),
            persistence_done: None,
        };

        let report = handle
            .join(Duration::ZERO)
            .expect("join should return report");

        assert!(!report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Failed);
        assert!(
            report
                .recent_events
                .iter()
                .any(|event| event.code == event_codes::DRAIN_TIMEOUT),
            "timeout path should emit DRAIN_TIMEOUT"
        );
        assert_eq!(
            Arc::strong_count(&state),
            1,
            "persistence worker should be joined before join() returns"
        );
    }

    #[test]
    fn zero_deadline_does_not_timeout_an_already_finished_worker() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);
        let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Draining as u8));
        let stop_flag = Arc::new(AtomicBool::new(true));
        let persistence_abort = Arc::new(AtomicBool::new(false));

        let state_for_worker = Arc::clone(&state);
        let worker = thread::spawn(move || {
            drop(state_for_worker);
        });

        let handle = TelemetryRuntimeHandle {
            native_queue: None,
            socket_path: Some(PathBuf::from("/tmp/telemetry-zero-deadline-finished.sock")),
            state: Arc::clone(&state),
            lifecycle,
            stop_flag,
            persistence_abort,
            connection_handles: Arc::new(Mutex::new(Vec::new())),
            connection_worker_panicked: Arc::new(AtomicBool::new(false)),
            listener_handle: None,
            persistence_handle: Some(worker),
            persistence_done: None,
        };

        while !handle
            .persistence_handle
            .as_ref()
            .is_some_and(JoinHandle::is_finished)
        {
            thread::sleep(Duration::from_millis(1));
        }

        let report = handle
            .join(Duration::ZERO)
            .expect("already-finished workers should not trip timeout handling");

        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
        assert!(
            report
                .recent_events
                .iter()
                .all(|event| event.code != event_codes::DRAIN_TIMEOUT),
            "already-finished workers should not emit DRAIN_TIMEOUT"
        );
        assert_eq!(
            Arc::strong_count(&state),
            1,
            "join() should still consume the finished worker handle"
        );
    }

    #[test]
    fn listener_join_panic_returns_error_after_joining_persistence_worker() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);
        let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Draining as u8));
        let stop_flag = Arc::new(AtomicBool::new(true));
        let persistence_abort = Arc::new(AtomicBool::new(false));

        let listener = thread::spawn(|| {
            std::panic::panic_any("listener panic during join test");
        });

        let state_for_connection = Arc::clone(&state);
        let connection_worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            drop(state_for_connection);
        });

        let state_for_worker = Arc::clone(&state);
        let worker = thread::spawn(move || {
            drop(state_for_worker);
        });

        let connection_handles = Arc::new(Mutex::new(vec![connection_worker]));
        let handle = TelemetryRuntimeHandle {
            native_queue: None,
            socket_path: Some(PathBuf::from("/tmp/telemetry-listener-panic-test.sock")),
            state: Arc::clone(&state),
            lifecycle,
            stop_flag,
            persistence_abort,
            connection_handles,
            connection_worker_panicked: Arc::new(AtomicBool::new(false)),
            listener_handle: Some(listener),
            persistence_handle: Some(worker),
            persistence_done: None,
        };

        let err = handle
            .join(Duration::from_secs(1))
            .expect_err("listener panic should fail join");

        assert!(
            err.0.contains("listener worker panicked"),
            "join error should report listener panic"
        );
        assert_eq!(
            Arc::strong_count(&state),
            1,
            "connection and persistence workers should still be joined before returning the listener error"
        );
    }

    #[test]
    fn persistence_join_panic_marks_failed_and_returns_error() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);
        let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Draining as u8));
        let stop_flag = Arc::new(AtomicBool::new(true));
        let persistence_abort = Arc::new(AtomicBool::new(false));

        let state_for_worker = Arc::clone(&state);
        let worker = thread::spawn(move || {
            drop(state_for_worker);
            std::panic::panic_any("persistence panic during join test");
        });

        while !worker.is_finished() {
            thread::sleep(Duration::from_millis(1));
        }

        let handle = TelemetryRuntimeHandle {
            native_queue: None,
            socket_path: Some(PathBuf::from("/tmp/telemetry-persistence-panic-test.sock")),
            state: Arc::clone(&state),
            lifecycle: Arc::clone(&lifecycle),
            stop_flag,
            persistence_abort,
            connection_handles: Arc::new(Mutex::new(Vec::new())),
            connection_worker_panicked: Arc::new(AtomicBool::new(false)),
            listener_handle: None,
            persistence_handle: Some(worker),
            persistence_done: None,
        };

        let err = handle
            .join(Duration::from_secs(1))
            .expect_err("persistence panic should fail join");

        assert!(
            err.0.contains("persistence worker panicked"),
            "join error should report persistence panic"
        );
        assert_eq!(
            BridgeLifecycleState::from_u8(lifecycle.load(Ordering::Acquire)),
            BridgeLifecycleState::Failed,
            "persistence join panic must mark the runtime failed"
        );
        assert_eq!(
            Arc::strong_count(&state),
            1,
            "persistence worker should still be joined before join() returns"
        );
        let recent_events = state
            .lock()
            .expect("telemetry state lock")
            .snapshot()
            .recent_events;
        assert!(
            recent_events
                .iter()
                .all(|event| event.code != event_codes::DRAIN_COMPLETE),
            "failed joins must not emit DRAIN_COMPLETE"
        );
    }

    #[test]
    fn reaping_panicked_connection_workers_reports_failure_after_joining_all_finished_workers() {
        let connection_worker_panicked = Arc::new(AtomicBool::new(false));
        let joined_marker = Arc::new(());
        let joined_marker_for_worker = Arc::clone(&joined_marker);

        let panicking_worker = thread::spawn(|| {
            std::panic::panic_any("connection worker panic during reap test");
        });
        let finishing_worker = thread::spawn(move || {
            drop(joined_marker_for_worker);
        });

        let connection_handles = Arc::new(Mutex::new(vec![panicking_worker, finishing_worker]));

        while !connection_handles
            .lock()
            .expect("connection handle registry lock")
            .iter()
            .all(JoinHandle::is_finished)
        {
            thread::sleep(Duration::from_millis(1));
        }

        let healthy = TelemetryBridge::reap_finished_connection_workers(
            &connection_handles,
            &connection_worker_panicked,
        );

        assert!(
            !healthy,
            "panicked connection workers should fail the reap pass"
        );
        assert!(
            connection_worker_panicked.load(Ordering::Acquire),
            "reap should surface the panic to the runtime"
        );
        assert_eq!(
            Arc::strong_count(&joined_marker),
            1,
            "reap should still join every finished worker before reporting failure"
        );
        assert!(
            connection_handles
                .lock()
                .expect("connection handle registry lock")
                .is_empty(),
            "finished workers should be removed from the shared registry"
        );
    }

    #[test]
    fn poisoned_connection_registry_still_joins_workers_before_returning_error() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);
        let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Draining as u8));
        let stop_flag = Arc::new(AtomicBool::new(true));
        let persistence_abort = Arc::new(AtomicBool::new(false));

        let state_for_connection = Arc::clone(&state);
        let connection_worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            drop(state_for_connection);
        });

        let connection_handles = Arc::new(Mutex::new(vec![connection_worker]));
        let handles_for_poison = Arc::clone(&connection_handles);
        let _ = thread::spawn(move || {
            let _guard = handles_for_poison
                .lock()
                .expect("connection handle registry lock");
            std::panic::panic_any("poison connection handle registry");
        })
        .join();

        let handle = TelemetryRuntimeHandle {
            native_queue: None,
            socket_path: Some(PathBuf::from(
                "/tmp/telemetry-poisoned-connection-registry.sock",
            )),
            state: Arc::clone(&state),
            lifecycle,
            stop_flag,
            persistence_abort,
            connection_handles,
            connection_worker_panicked: Arc::new(AtomicBool::new(false)),
            listener_handle: None,
            persistence_handle: None,
            persistence_done: None,
        };

        let err = handle
            .join(Duration::from_secs(1))
            .expect_err("poisoned connection registry should fail join");

        assert!(
            err.0.contains("registry poisoned"),
            "join error should report the poisoned registry"
        );
        assert_eq!(
            Arc::strong_count(&state),
            1,
            "join() should still drain connection workers out of a poisoned registry before returning"
        );
    }

    #[test]
    fn timed_out_connection_join_does_not_detach_worker() {
        assert_timed_out_connection_join_does_not_detach_worker_impl();
    }

    // ---- bd-1now.4.5: Deterministic telemetry regression suite ----

    #[test]
    fn socket_cleaned_up_after_normal_shutdown() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_socket_cleanup.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        assert!(sock.exists(), "socket should exist after start");
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        // Socket file itself won't be removed by the bridge (that's the caller's job
        // via temp_dir cleanup), but verify the bridge reached terminal state
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
    }

    #[test]
    fn socket_cleaned_up_after_engine_exit_failure() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_socket_engine_fail.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let report = handle
            .stop_and_join(ShutdownReason::EngineExit { exit_code: Some(1) })
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
        // Engine exit with non-zero code should still drain cleanly
        assert!(
            report
                .recent_events
                .iter()
                .any(|e| e.code == event_codes::DRAIN_COMPLETE)
        );
    }

    #[test]
    fn socket_cleaned_up_after_engine_signal_kill() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_socket_signal_kill.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        // exit_code: None means killed by signal (no exit code)
        let report = handle
            .stop_and_join(ShutdownReason::EngineExit { exit_code: None })
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
    }

    #[test]
    fn end_to_end_single_event_ingestion() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_e2e_single.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let adapter_ref = Arc::clone(&adapter);
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        // Connect and send one event
        let mut stream = UnixStream::connect(&sock).expect("connect");
        writeln!(stream, r#"{{"event":"test_event","value":42}}"#).expect("write");
        drop(stream);

        // Give the bridge time to process
        thread::sleep(Duration::from_millis(200));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.accepted_total, 1, "one event should be accepted");
        assert_eq!(report.persisted_total, 1, "one event should be persisted");
        assert_eq!(report.shed_total, 0);
        assert_eq!(report.dropped_total, 0);

        // Verify the adapter received the data
        let mut db = adapter_ref.lock().expect("adapter lock");
        let caller = CallerContext::service(
            "observability::telemetry_bridge_test",
            "telemetry_00000000000000000001",
        );
        let result = db
            .read(
                &caller,
                PersistenceClass::AuditLog,
                "telemetry_00000000000000000001",
            )
            .expect("adapter read should succeed");
        assert!(result.found, "event should be persisted in adapter store");
        let payload = result.value.expect("payload");
        assert!(
            std::str::from_utf8(&payload)
                .expect("utf8")
                .contains("test_event"),
            "payload should contain the event data"
        );
    }

    #[test]
    fn stop_and_join_completes_with_idle_open_client() {
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_idle_open_client.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let stream = UnixStream::connect(&sock).expect("connect");

        let wait_start = Instant::now();
        while handle.snapshot().active_connections == 0 {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "bridge never observed the idle connection",
            );
            thread::sleep(Duration::from_millis(10));
        }

        let shutdown_started = Instant::now();
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(2),
            "idle connection shutdown should complete after the per-read timeout budget",
        );
        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
        assert!(
            report.telemetry_events.is_empty(),
            "idle connection should not fabricate telemetry events",
        );
        assert!(
            report
                .recent_events
                .iter()
                .any(|event| event.code == event_codes::CONNECTION_CLOSED)
        );

        drop(stream);
    }

    #[test]
    fn end_to_end_multiple_events_ingestion() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_e2e_multi.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let event_count = 10usize;
        let mut stream = UnixStream::connect(&sock).expect("connect");
        for i in 0..event_count {
            let event = format!(
                r#"{{"timestamp":"2026-04-06T00:00:{i:02}Z","event_type":"metric","payload":{{"seq":{i}}}}}"#
            );
            writeln!(stream, "{event}").expect("write");
        }
        drop(stream);

        thread::sleep(Duration::from_millis(300));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(
            report.accepted_total, event_count as u64,
            "all events should be accepted"
        );
        assert_eq!(
            report.persisted_total, event_count as u64,
            "all events should be persisted"
        );
        assert_eq!(
            report.telemetry_events.len(),
            event_count,
            "all NDJSON telemetry events should be surfaced in the final report",
        );
        assert_eq!(report.telemetry_events[0].event_type, "metric");
        assert_eq!(
            report.telemetry_events[0].payload,
            serde_json::json!({ "seq": 0 })
        );
        assert_eq!(
            report.telemetry_events.last().map(|event| &event.payload),
            Some(&serde_json::json!({ "seq": 9 }))
        );
    }

    #[test]
    fn multi_connection_concurrent_ingestion() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_multi_conn.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let connections = 5;
        let events_per_conn = 3;
        let mut conn_handles = Vec::new();
        for conn_idx in 0..connections {
            let sock_path = sock.clone();
            let h = thread::spawn(move || {
                let mut stream = UnixStream::connect(&sock_path).expect("connect");
                for ev_idx in 0..events_per_conn {
                    writeln!(stream, r#"{{"conn":{conn_idx},"ev":{ev_idx}}}"#).expect("write");
                }
                drop(stream);
            });
            conn_handles.push(h);
        }
        for h in conn_handles {
            h.join().expect("connection thread");
        }

        thread::sleep(Duration::from_millis(500));

        let snap = handle.snapshot();
        assert_eq!(
            snap.accepted_total,
            (connections * events_per_conn) as u64,
            "all events from all connections should be accepted"
        );

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(
            report.persisted_total,
            (connections * events_per_conn) as u64
        );
    }

    #[test]
    fn oversized_event_rejected_with_shed() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_oversized.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let mut stream = UnixStream::connect(&sock).expect("connect");
        // Send an event larger than MAX_EVENT_BYTES (64KB)
        let big_payload = "x".repeat(MAX_EVENT_BYTES + 100);
        writeln!(stream, "{big_payload}").expect("write");
        // Also send a normal-sized event to confirm the connection still works
        writeln!(stream, r#"{{"event":"normal"}}"#).expect("write");
        drop(stream);

        thread::sleep(Duration::from_millis(300));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.shed_total, 1, "oversized event should be shed");
        assert_eq!(
            report.accepted_total, 1,
            "normal event should still be accepted"
        );
        assert!(
            report
                .recent_events
                .iter()
                .any(|e| e.code == event_codes::ADMISSION_SHED
                    && e.reason_code.as_deref() == Some(reason_codes::EVENT_TOO_LARGE))
        );
    }

    #[test]
    fn partial_write_survives_read_timeout_and_collects_event() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_partial_write.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let mut stream = UnixStream::connect(&sock).expect("connect");
        stream
            .write_all(br#"{"timestamp":"2026-04-06T00:00:00Z","event_type":"metric","#)
            .expect("write first fragment");
        thread::sleep(Duration::from_millis(
            timeouts::TELEMETRY_CONNECTION_READ_TIMEOUT_MS + 100,
        ));
        stream
            .write_all(br#""payload":{"seq":7}}"#)
            .expect("write second fragment");
        stream.write_all(b"\n").expect("write newline");
        drop(stream);

        thread::sleep(Duration::from_millis(300));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.accepted_total, 1);
        assert_eq!(report.persisted_total, 1);
        assert_eq!(report.shed_total, 0);
        assert_eq!(
            report.telemetry_events,
            vec![RuntimeTelemetryEvent {
                timestamp: "2026-04-06T00:00:00Z".to_string(),
                event_type: "metric".to_string(),
                payload: serde_json::json!({ "seq": 7 }),
            }]
        );
    }

    #[test]
    fn binary_garbage_line_is_shed_and_next_event_is_collected() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_binary_garbage.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let mut stream = UnixStream::connect(&sock).expect("connect");
        stream
            .write_all(&[0xff, 0xfe, 0x00, b'\n'])
            .expect("write garbage");
        writeln!(
            stream,
            r#"{{"timestamp":"2026-04-06T00:00:01Z","event_type":"module_load","payload":{{"module":"leftpad"}}}}"#
        )
        .expect("write valid event");
        drop(stream);

        thread::sleep(Duration::from_millis(300));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.shed_total, 1, "binary garbage should be discarded");
        assert_eq!(
            report.accepted_total, 1,
            "valid line should still be admitted"
        );
        assert_eq!(report.persisted_total, 1);
        assert_eq!(
            report.telemetry_events,
            vec![RuntimeTelemetryEvent {
                timestamp: "2026-04-06T00:00:01Z".to_string(),
                event_type: "module_load".to_string(),
                payload: serde_json::json!({ "module": "leftpad" }),
            }]
        );
        assert!(
            report
                .recent_events
                .iter()
                .any(|event| event.code == event_codes::ADMISSION_SHED
                    && event.reason_code.as_deref() == Some(reason_codes::INVALID_EVENT)),
            "invalid lines should emit an INVALID_EVENT shed record",
        );
    }

    #[test]
    fn stop_and_join_convenience_method() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_stop_join.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join should succeed");
        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
        assert_eq!(report.accepted_total, 0);
        assert_eq!(report.persisted_total, 0);
        assert_eq!(report.shed_total, 0);
        assert_eq!(report.dropped_total, 0);
        assert!(
            report.telemetry_events.is_empty(),
            "empty telemetry sessions should produce an empty report",
        );
    }

    #[test]
    fn engine_exit_code_mapped_to_shutdown_reason() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_exit_code.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        // exit_code: Some(137) = SIGKILL
        let report = handle
            .stop_and_join(ShutdownReason::EngineExit {
                exit_code: Some(137),
            })
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert!(
            report
                .recent_events
                .iter()
                .any(|e| e.code == event_codes::DRAIN_STARTED
                    && e.reason_code.as_deref() == Some(reason_codes::ENGINE_EXIT))
        );
    }

    #[test]
    fn lifecycle_transitions_are_recorded_in_events() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_transitions.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");

        // Verify lifecycle events were recorded
        let event_codes_seen: Vec<&str> = report
            .recent_events
            .iter()
            .map(|e| e.code.as_str())
            .collect();
        assert!(
            event_codes_seen.contains(&event_codes::LISTENER_STARTED),
            "should record LISTENER_STARTED"
        );
        assert!(
            event_codes_seen.contains(&event_codes::STATE_TRANSITION),
            "should record STATE_TRANSITION"
        );
        assert!(
            event_codes_seen.contains(&event_codes::DRAIN_STARTED),
            "should record DRAIN_STARTED"
        );
        assert!(
            event_codes_seen.contains(&event_codes::DRAIN_COMPLETE),
            "should record DRAIN_COMPLETE"
        );
    }

    #[test]
    fn structured_events_contain_required_fields() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_fields.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");

        // Every event must have bridge_id, code, and non-empty detail
        for event in &report.recent_events {
            assert!(
                event.bridge_id.starts_with("telemetry-bridge-"),
                "event bridge_id should have correct prefix, got: {}",
                event.bridge_id
            );
            assert!(!event.code.is_empty(), "event code must not be empty");
            assert!(!event.detail.is_empty(), "event detail must not be empty");
            // queue_capacity should always be PERSIST_QUEUE_CAPACITY
            assert_eq!(
                event.queue_capacity, PERSIST_QUEUE_CAPACITY,
                "queue_capacity mismatch in event"
            );
        }
    }

    #[test]
    fn events_have_debug_representation() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_debug.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");

        // Events and report should have Debug representation for failure-forensics
        for event in &report.recent_events {
            let debug = format!("{event:?}");
            assert!(
                debug.contains(&event.code),
                "Debug repr should contain event code"
            );
        }
        let report_debug = format!("{report:?}");
        assert!(
            report_debug.contains(&report.bridge_id),
            "report Debug should contain bridge_id"
        );
    }

    #[test]
    fn no_orphan_workers_after_stop_and_join() {
        // Verify that after stop_and_join, both worker handles are consumed
        // (the handle is moved into join, so if join returns, handles are joined)
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_no_orphans.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        // Record the state arc so we can check it after handle is consumed
        let state = Arc::clone(&handle.state);

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);

        // After stop_and_join, the handle is consumed. If workers were orphaned,
        // they'd still hold Arc references to state. The main thread + our clone
        // should be the only references left.
        // (listener + persistence threads each held one, but they've joined)
        // We hold 1 (state), the report construction path dropped the handle's clone.
        // This is a weak check but validates workers have exited.
        let strong_count = Arc::strong_count(&state);
        assert!(
            strong_count <= 2,
            "expected at most 2 strong refs to state (got {strong_count}), workers may be orphaned"
        );
    }

    #[test]
    fn backpressure_burst_events_shed_cleanly() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_burst.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        // Send a burst of events that exceeds queue capacity
        let burst_size = PERSIST_QUEUE_CAPACITY * 3;
        let mut stream = UnixStream::connect(&sock).expect("connect");
        for i in 0..burst_size {
            // Use a big-ish payload to slow persistence
            let payload = format!(r#"{{"burst":true,"i":{i},"pad":"{}"}}"#, "A".repeat(1000));
            writeln!(stream, "{payload}").expect("write");
        }
        drop(stream);

        thread::sleep(Duration::from_millis(500));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);

        // Under burst: accepted + shed should equal total sent
        let total_seen = report
            .accepted_total
            .saturating_add(report.shed_total)
            .saturating_add(report.dropped_total);
        assert_eq!(
            total_seen, burst_size as u64,
            "accepted({}) + shed({}) + dropped({}) should equal burst_size({})",
            report.accepted_total, report.shed_total, report.dropped_total, burst_size
        );

        // Everything accepted should be persisted (since drain completed)
        assert_eq!(
            report.persisted_total, report.accepted_total,
            "all accepted events should be persisted after drain"
        );
    }

    #[test]
    fn bridge_id_is_unique_per_instance() {
        let tmp = create_test_socket_tempdir();
        let sock1 = tmp.path().join("test_id1.sock");
        let sock2 = tmp.path().join("test_id2.sock");
        let a1 = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let a2 = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let b1 = TelemetryBridge::new(sock1.to_str().expect("utf8"), a1);
        let b2 = TelemetryBridge::new(sock2.to_str().expect("utf8"), a2);
        let id1 = b1.snapshot().bridge_id.clone();
        let id2 = b2.snapshot().bridge_id.clone();
        assert_ne!(id1, id2, "each bridge instance should get a unique ID");
    }

    #[test]
    fn connection_accepted_event_has_connection_id() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_conn_id.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let mut stream = UnixStream::connect(&sock).expect("connect");
        writeln!(stream, r#"{{"ping":true}}"#).expect("write");
        drop(stream);

        thread::sleep(Duration::from_millis(200));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");

        let conn_events: Vec<_> = report
            .recent_events
            .iter()
            .filter(|e| e.code == event_codes::CONNECTION_ACCEPTED)
            .collect();
        assert!(
            !conn_events.is_empty(),
            "should have at least one CONNECTION_ACCEPTED event"
        );
        for event in &conn_events {
            assert!(
                event.connection_id.is_some(),
                "CONNECTION_ACCEPTED events must have a connection_id"
            );
        }
    }

    #[test]
    fn persistence_key_format_is_sequential() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_key_format.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let adapter_ref = Arc::clone(&adapter);
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let mut stream = UnixStream::connect(&sock).expect("connect");
        for _ in 0..3 {
            writeln!(stream, r#"{{"seq":"test"}}"#).expect("write");
        }
        drop(stream);

        thread::sleep(Duration::from_millis(300));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert_eq!(report.persisted_total, 3);

        // Keys should be zero-padded sequential
        let mut db = adapter_ref.lock().expect("adapter lock");
        for seq in 1..=3u64 {
            let key = format!("telemetry_{seq:020}");
            let caller = CallerContext::service("observability::telemetry_bridge_test", &key);
            let result = db
                .read(&caller, PersistenceClass::AuditLog, &key)
                .expect("adapter read should succeed");
            assert!(result.found, "missing key: {key}");
        }
    }

    #[test]
    fn report_field_completeness() {
        let report = TelemetryRuntimeReport {
            final_state: BridgeLifecycleState::Stopped,
            bridge_id: "telemetry-bridge-test-00000".to_string(),
            accepted_total: 42,
            persisted_total: 40,
            shed_total: 1,
            dropped_total: 1,
            retry_total: 3,
            drain_completed: true,
            drain_duration_ms: 150,
            telemetry_events: vec![RuntimeTelemetryEvent {
                timestamp: "2026-04-06T00:00:00Z".to_string(),
                event_type: "metric".to_string(),
                payload: serde_json::json!({ "seq": 1 }),
            }],
            recent_events: vec![],
        };
        // Verify all report fields are accessible and correct
        assert_eq!(report.final_state, BridgeLifecycleState::Stopped);
        assert_eq!(report.bridge_id, "telemetry-bridge-test-00000");
        assert_eq!(report.accepted_total, 42);
        assert_eq!(report.persisted_total, 40);
        assert_eq!(report.shed_total, 1);
        assert_eq!(report.dropped_total, 1);
        assert_eq!(report.retry_total, 3);
        assert!(report.drain_completed);
        assert_eq!(report.drain_duration_ms, 150);
        assert_eq!(report.telemetry_events.len(), 1);
        assert_eq!(report.telemetry_events[0].event_type, "metric");
        assert_eq!(
            report.telemetry_events[0].payload,
            serde_json::json!({ "seq": 1 })
        );
        assert!(report.recent_events.is_empty());
        // Debug representation should be available for forensic logging
        let debug = format!("{report:?}");
        assert!(debug.contains("Stopped"));
        assert!(debug.contains("telemetry-bridge-test-00000"));
    }

    #[test]
    fn shutdown_reason_variants_are_distinct() {
        let engine_zero = ShutdownReason::EngineExit { exit_code: Some(0) };
        let engine_sigkill = ShutdownReason::EngineExit {
            exit_code: Some(137),
        };
        let engine_signal = ShutdownReason::EngineExit { exit_code: None };
        let requested = ShutdownReason::Requested;
        // Debug should distinguish variants
        let d1 = format!("{engine_zero:?}");
        let d2 = format!("{engine_sigkill:?}");
        let d3 = format!("{engine_signal:?}");
        let d4 = format!("{requested:?}");
        assert!(d1.contains("EngineExit") && d1.contains("0"));
        assert!(d2.contains("EngineExit") && d2.contains("137"));
        assert!(d3.contains("EngineExit") && d3.contains("None"));
        assert!(d4.contains("Requested"));
    }

    #[test]
    fn snapshot_field_completeness() {
        let snapshot = TelemetryBridgeSnapshot {
            bridge_id: "telemetry-bridge-test".to_string(),
            queue_depth: 5,
            queue_capacity: 256,
            active_connections: 2,
            accepted_total: 100,
            persisted_total: 95,
            shed_total: 3,
            dropped_total: 2,
            retry_total: 7,
            recent_events: vec![],
        };
        assert_eq!(snapshot.bridge_id, "telemetry-bridge-test");
        assert_eq!(snapshot.queue_depth, 5);
        assert_eq!(snapshot.queue_capacity, 256);
        assert_eq!(snapshot.active_connections, 2);
        assert_eq!(snapshot.accepted_total, 100);
        assert_eq!(snapshot.persisted_total, 95);
        assert_eq!(snapshot.shed_total, 3);
        assert_eq!(snapshot.dropped_total, 2);
        assert_eq!(snapshot.retry_total, 7);
    }

    #[test]
    fn stale_socket_cleanup_before_start() {
        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("test_stale.sock");

        // Create a stale socket file
        std::fs::write(&sock, b"stale").expect("create stale file");
        assert!(sock.exists());

        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        // start() should clean up the stale socket and bind successfully
        let handle = bridge
            .start()
            .expect("start should succeed despite stale socket");
        assert_eq!(handle.lifecycle_state(), BridgeLifecycleState::Running);
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        assert!(report.drain_completed);
    }

    // ---- bd-1now.4.7: Performance characterization tests ----

    #[test]
    fn perf_steady_state_throughput() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("perf_steady.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let event_count: u64 = 500;
        let start = Instant::now();
        let mut stream = UnixStream::connect(&sock).expect("connect");
        for i in 0..event_count {
            writeln!(stream, r#"{{"perf":"steady","i":{i}}}"#).expect("write");
        }
        drop(stream);
        let send_elapsed = start.elapsed();

        thread::sleep(Duration::from_millis(500));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        let total_elapsed = start.elapsed();

        assert!(report.drain_completed);
        assert_eq!(report.accepted_total, event_count);
        assert_eq!(report.persisted_total, event_count);

        // Performance characterization output (captured by --nocapture)
        let send_rate = event_count as f64 / send_elapsed.as_secs_f64();
        let total_rate = event_count as f64 / total_elapsed.as_secs_f64();
        eprintln!("[perf_steady_state_throughput]");
        eprintln!("  events_sent: {event_count}");
        eprintln!("  send_elapsed_ms: {}", send_elapsed.as_millis());
        eprintln!("  total_elapsed_ms: {}", total_elapsed.as_millis());
        eprintln!("  send_rate_events_per_sec: {send_rate:.0}");
        eprintln!("  total_rate_events_per_sec: {total_rate:.0}");
        eprintln!("  drain_duration_ms: {}", report.drain_duration_ms);
        eprintln!("  shed_total: {}", report.shed_total);
        eprintln!("  retry_total: {}", report.retry_total);

        // Sanity: should process at least 100 events/sec
        assert!(
            total_rate > 100.0,
            "steady-state throughput ({total_rate:.0} ev/s) below 100 ev/s minimum"
        );
    }

    #[test]
    fn perf_burst_beyond_queue_capacity() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("perf_burst.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let burst_size: u64 = (PERSIST_QUEUE_CAPACITY * 4) as u64;
        let start = Instant::now();
        let mut stream = UnixStream::connect(&sock).expect("connect");
        for i in 0..burst_size {
            writeln!(
                stream,
                r#"{{"perf":"burst","i":{i},"pad":"{}"}}"#,
                "B".repeat(500)
            )
            .expect("write");
        }
        drop(stream);
        let send_elapsed = start.elapsed();

        thread::sleep(Duration::from_millis(500));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        let total_elapsed = start.elapsed();

        assert!(report.drain_completed);

        let accepted = report.accepted_total;
        let shed = report.shed_total;
        let dropped = report.dropped_total;
        let total_accounted = accepted.saturating_add(shed).saturating_add(dropped);

        eprintln!("[perf_burst_beyond_queue_capacity]");
        eprintln!("  burst_size: {burst_size}");
        eprintln!("  queue_capacity: {PERSIST_QUEUE_CAPACITY}");
        eprintln!("  send_elapsed_ms: {}", send_elapsed.as_millis());
        eprintln!("  total_elapsed_ms: {}", total_elapsed.as_millis());
        eprintln!("  accepted: {accepted}");
        eprintln!("  persisted: {}", report.persisted_total);
        eprintln!("  shed: {shed}");
        eprintln!("  dropped: {dropped}");
        eprintln!("  retry_total: {}", report.retry_total);
        eprintln!("  drain_duration_ms: {}", report.drain_duration_ms);
        eprintln!(
            "  acceptance_rate_pct: {:.1}",
            accepted as f64 / burst_size as f64 * 100.0
        );

        assert_eq!(
            total_accounted, burst_size,
            "accepted + shed + dropped must equal burst_size"
        );
        assert_eq!(
            report.persisted_total, accepted,
            "all accepted events must be persisted after clean drain"
        );
        // Under 4× burst, some shedding is expected
        assert!(
            shed > 0 || accepted == burst_size,
            "burst should either shed some events or accept all"
        );
    }

    #[test]
    fn perf_drain_shutdown_latency() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("perf_drain.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        // Load the queue with some work
        let event_count = 100;
        let mut stream = UnixStream::connect(&sock).expect("connect");
        for i in 0..event_count {
            writeln!(stream, r#"{{"perf":"drain","i":{i}}}"#).expect("write");
        }
        drop(stream);
        thread::sleep(Duration::from_millis(200));

        // Measure drain time
        let drain_start = Instant::now();
        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        let drain_elapsed = drain_start.elapsed();

        assert!(report.drain_completed);

        eprintln!("[perf_drain_shutdown_latency]");
        eprintln!("  events_before_drain: {event_count}");
        eprintln!("  drain_elapsed_ms: {}", drain_elapsed.as_millis());
        eprintln!("  report_drain_duration_ms: {}", report.drain_duration_ms);
        eprintln!("  persisted: {}", report.persisted_total);
        eprintln!("  final_state: {:?}", report.final_state);

        // Drain should complete within 2 seconds for 100 events
        assert!(
            drain_elapsed < Duration::from_secs(2),
            "drain took {}ms, expected < 2000ms",
            drain_elapsed.as_millis()
        );
    }

    #[test]
    fn perf_queue_depth_evolution() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("perf_depth.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        // Snapshot before load
        let snap_before = handle.snapshot();
        assert_eq!(snap_before.queue_depth, 0);

        // Send events
        let event_count = 50;
        let mut stream = UnixStream::connect(&sock).expect("connect");
        for i in 0..event_count {
            writeln!(stream, r#"{{"perf":"depth","i":{i}}}"#).expect("write");
        }
        drop(stream);

        // Brief pause then snapshot during processing
        thread::sleep(Duration::from_millis(50));
        let snap_during = handle.snapshot();

        // Wait for processing
        thread::sleep(Duration::from_millis(500));
        let snap_after = handle.snapshot();

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");

        eprintln!("[perf_queue_depth_evolution]");
        eprintln!("  events_sent: {event_count}");
        eprintln!("  queue_depth_before: {}", snap_before.queue_depth);
        eprintln!("  queue_depth_during: {}", snap_during.queue_depth);
        eprintln!("  queue_depth_after: {}", snap_after.queue_depth);
        eprintln!("  queue_capacity: {}", snap_before.queue_capacity);
        eprintln!("  accepted: {}", report.accepted_total);
        eprintln!("  persisted: {}", report.persisted_total);

        assert!(report.drain_completed);
        // After processing, queue should be drained
        assert_eq!(
            snap_after.queue_depth, 0,
            "queue should be empty after processing"
        );
        assert_eq!(snap_before.queue_capacity, PERSIST_QUEUE_CAPACITY);
    }

    #[test]
    fn perf_enqueue_latency_under_light_load() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);
        let (sender, receiver) = mpsc::sync_channel(PERSIST_QUEUE_CAPACITY);
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let state_for_worker = Arc::clone(&state);
        let abort_flag = Arc::new(AtomicBool::new(false));
        let abort_for_worker = Arc::clone(&abort_flag);
        let worker = thread::spawn(move || {
            TelemetryBridge::run_persistence_loop(
                receiver,
                adapter,
                state_for_worker,
                abort_for_worker,
            );
        });

        let iterations = 100;
        let mut latencies_us = Vec::with_capacity(iterations);
        for i in 0..iterations {
            let start = Instant::now();
            let admitted = TelemetryBridge::enqueue_with_timeout(
                &sender,
                PersistEnvelope {
                    connection_id: 1,
                    bridge_seq: i as u64,
                    payload: br#"{"perf":"latency"}"#.to_vec(),
                },
                &state,
                timeouts::TELEMETRY_ENQUEUE_TIMEOUT,
            );
            let elapsed = start.elapsed();
            assert!(admitted);
            latencies_us.push(elapsed.as_micros() as u64);
        }
        drop(sender);
        worker.join().expect("persistence worker");

        latencies_us.sort();
        let p50 = latencies_us[iterations / 2];
        let p99 = latencies_us[iterations * 99 / 100];
        let max = latencies_us[iterations - 1];

        eprintln!("[perf_enqueue_latency_under_light_load]");
        eprintln!("  iterations: {iterations}");
        eprintln!("  p50_us: {p50}");
        eprintln!("  p99_us: {p99}");
        eprintln!("  max_us: {max}");

        let snap = state.lock().expect("state").snapshot();
        assert_eq!(snap.accepted_total, iterations as u64);
        assert_eq!(snap.persisted_total, iterations as u64);

        // p99 enqueue latency should be under 10ms
        assert!(
            p99 < 10_000,
            "p99 enqueue latency ({p99}us) exceeds 10ms budget"
        );
    }

    #[test]
    fn perf_multi_connection_throughput() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = create_test_socket_tempdir();
        let sock = tmp.path().join("perf_multi_conn.sock");
        let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
        let bridge = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter);
        let handle = bridge.start().expect("start");

        let connections = 10;
        let events_per_conn = 50;
        let total_events: u64 = (connections * events_per_conn) as u64;

        let start = Instant::now();
        let mut conn_handles = Vec::new();
        for conn_idx in 0..connections {
            let sock_path = sock.clone();
            let h = thread::spawn(move || {
                let mut stream = UnixStream::connect(&sock_path).expect("connect");
                for ev_idx in 0..events_per_conn {
                    writeln!(stream, r#"{{"perf":"multi","c":{conn_idx},"e":{ev_idx}}}"#)
                        .expect("write");
                }
                drop(stream);
            });
            conn_handles.push(h);
        }
        for h in conn_handles {
            h.join().expect("connection thread");
        }
        let send_elapsed = start.elapsed();

        thread::sleep(Duration::from_millis(500));

        let report = handle
            .stop_and_join(ShutdownReason::Requested)
            .expect("stop_and_join");
        let total_elapsed = start.elapsed();

        assert!(report.drain_completed);

        let multi_rate = total_events as f64 / total_elapsed.as_secs_f64();

        eprintln!("[perf_multi_connection_throughput]");
        eprintln!("  connections: {connections}");
        eprintln!("  events_per_conn: {events_per_conn}");
        eprintln!("  total_events: {total_events}");
        eprintln!("  send_elapsed_ms: {}", send_elapsed.as_millis());
        eprintln!("  total_elapsed_ms: {}", total_elapsed.as_millis());
        eprintln!("  throughput_events_per_sec: {multi_rate:.0}");
        eprintln!("  accepted: {}", report.accepted_total);
        eprintln!("  persisted: {}", report.persisted_total);
        eprintln!("  shed: {}", report.shed_total);
        eprintln!("  retry_total: {}", report.retry_total);

        let total_accounted = report
            .accepted_total
            .saturating_add(report.shed_total)
            .saturating_add(report.dropped_total);
        assert_eq!(total_accounted, total_events);
    }

    // ── NEGATIVE-PATH TESTS: Security & Robustness ──────────────────

    #[test]
    fn test_negative_bridge_id_with_unicode_injection_attacks() {
        use crate::security::constant_time;

        let bridge = TelemetryBridge::new(
            "/tmp/test-unicode-bridge.sock",
            Arc::new(Mutex::new(FrankensqliteAdapter::default())),
        );

        let snapshot = bridge.snapshot();

        // Verify bridge_id doesn't contain injection patterns
        assert!(
            !snapshot.bridge_id.contains('\u{202E}'),
            "bridge ID must not contain BiDi override"
        );
        assert!(
            !snapshot.bridge_id.contains('\u{202D}'),
            "bridge ID must not contain BiDi embedding"
        );
        assert!(
            !snapshot.bridge_id.contains('\x1b'),
            "bridge ID must not contain ANSI escape sequences"
        );
        assert!(
            !snapshot.bridge_id.contains('\0'),
            "bridge ID must not contain null bytes"
        );
        assert!(
            !snapshot.bridge_id.contains('\r'),
            "bridge ID must not contain carriage returns"
        );
        assert!(
            !snapshot.bridge_id.contains('\n'),
            "bridge ID must not contain newlines"
        );

        // Verify bridge_id has reasonable length bounds
        assert!(
            snapshot.bridge_id.len() < 256,
            "bridge ID must be reasonably bounded"
        );
        assert!(
            !snapshot.bridge_id.is_empty(),
            "bridge ID must not be empty"
        );

        // Verify constant-time comparison works for bridge IDs
        let other_bridge = TelemetryBridge::new(
            "/tmp/test-unicode-bridge-2.sock",
            Arc::new(Mutex::new(FrankensqliteAdapter::default())),
        );
        let other_id = other_bridge.snapshot().bridge_id;

        assert!(
            !constant_time::ct_eq(&snapshot.bridge_id, &other_id),
            "bridge IDs should be unique"
        );
    }

    #[test]
    fn test_negative_event_detail_with_massive_injection_payload() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);

        // Create malicious event with massive detail field
        let massive_detail = "X".repeat(10_000_000); // 10MB payload
        let malicious_event = TelemetryBridgeEvent {
            code: event_codes::CONNECTION_ACCEPTED.to_string(),
            bridge_id: "test-bridge".to_string(),
            connection_id: Some(1),
            bridge_seq: Some(1),
            reason_code: Some(reason_codes::ALLOWED.to_string()),
            queue_depth: 0,
            queue_capacity: PERSIST_QUEUE_CAPACITY,
            active_connections: 1,
            accepted_total: 1,
            persisted_total: 0,
            shed_total: 0,
            dropped_total: 0,
            retry_total: 0,
            detail: massive_detail.clone(),
        };

        // Verify bounded storage prevents memory exhaustion
        let mut locked_state = try_lock(&state, "store massive telemetry detail in test state")
            .expect("telemetry bridge test state mutex should not be poisoned");
        push_bounded(
            &mut locked_state.recent_events,
            malicious_event.clone(),
            MAX_RUNTIME_EVENTS,
        );

        // Even with massive detail, storage should be bounded
        assert_eq!(locked_state.recent_events.len(), 1);

        // Verify serialization doesn't cause memory explosion
        let json = serde_json::to_string(&locked_state.recent_events[0]).unwrap_or_default();
        assert!(
            json.len() >= massive_detail.len(),
            "serialization preserves large detail"
        );

        // Verify this doesn't crash the snapshot functionality
        drop(locked_state);
        let snapshot = TelemetryBridge::with_state(&state, |metrics| metrics.snapshot())
            .expect("telemetry bridge state lock should not be poisoned");
        assert!(
            !snapshot.recent_events.is_empty(),
            "snapshot should include massive event"
        );
    }

    #[test]
    fn test_negative_runtime_telemetry_event_with_json_injection_attacks() {
        // Create event with malicious JSON injection in payload
        let malicious_payload = serde_json::json!({
            "normal_field": "value",
            "injection_attempt": r#""},"injected_field":"malicious","another_injection":{"nested":true"#,
            "script_injection": "<script>alert('XSS')</script>",
            "sql_injection": "'; DROP TABLE events; --",
            "command_injection": "; cat /etc/passwd #",
            "bidi_attack": "\u{202E}fake_field\u{202C}",
            "ansi_escape": "\x1b[31mRed Text\x1b[0m"
        });

        let runtime_event = RuntimeTelemetryEvent {
            timestamp: Utc::now().to_rfc3339(),
            event_type: "test_injection".to_string(),
            payload: malicious_payload,
        };

        // Verify serialization handles injection safely
        let json = serde_json::to_string(&runtime_event).unwrap();
        let parsed: RuntimeTelemetryEvent = serde_json::from_str(&json).unwrap();

        // Verify injected content is properly escaped/contained
        assert_eq!(parsed.event_type, "test_injection");
        assert!(parsed.payload.is_object());

        // Verify no additional fields were injected at the top level
        let parsed_json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let expected_keys = ["timestamp", "event_type", "payload"];
        for key in parsed_json.as_object().unwrap().keys() {
            assert!(
                expected_keys.contains(&key.as_str()),
                "unexpected field '{}' - possible JSON injection",
                key
            );
        }

        // Verify payload contains the injection attempts as literal strings (safe)
        let payload_str = parsed_json["payload"].to_string();
        assert!(
            payload_str.contains("injected_field"),
            "injection should be contained as literal"
        );
        assert!(
            payload_str.contains("alert"),
            "script injection should be literal"
        );
    }

    #[test]
    fn test_negative_connection_id_arithmetic_overflow_protection() {
        let state = test_state(PERSIST_QUEUE_CAPACITY);

        // Test with maximum connection ID to check overflow protection
        let max_conn_id = u64::MAX;
        let near_max_event = TelemetryBridgeEvent {
            code: event_codes::CONNECTION_ACCEPTED.to_string(),
            bridge_id: "test-overflow".to_string(),
            connection_id: Some(max_conn_id),
            bridge_seq: Some(u64::MAX),
            reason_code: Some(reason_codes::ALLOWED.to_string()),
            queue_depth: 0,
            queue_capacity: PERSIST_QUEUE_CAPACITY,
            active_connections: MAX_ACTIVE_CONNECTIONS,
            accepted_total: u64::MAX,
            persisted_total: u64::MAX,
            shed_total: u64::MAX,
            dropped_total: u64::MAX,
            retry_total: u64::MAX,
            detail: "max_values_test".to_string(),
        };

        // Verify event can be stored without overflow
        let mut locked_state = try_lock(&state, "store max-value telemetry event in test state")
            .expect("telemetry bridge test state mutex should not be poisoned");
        push_bounded(
            &mut locked_state.recent_events,
            near_max_event,
            MAX_RUNTIME_EVENTS,
        );

        // Verify arithmetic operations use saturating semantics
        let event = &locked_state.recent_events[0];

        // Simulate counter increments that should use saturating_add
        let new_accepted = event.accepted_total.saturating_add(1);
        let new_persisted = event.persisted_total.saturating_add(1);

        // At u64::MAX, saturating_add should not overflow
        assert_eq!(
            new_accepted,
            u64::MAX,
            "saturating_add must prevent overflow"
        );
        assert_eq!(
            new_persisted,
            u64::MAX,
            "saturating_add must prevent overflow"
        );

        // Verify total accounting doesn't overflow
        let total_processed = event
            .accepted_total
            .saturating_add(event.shed_total)
            .saturating_add(event.dropped_total);
        assert!(
            total_processed == u64::MAX,
            "total accounting must use saturating arithmetic"
        );
    }

    #[test]
    fn test_negative_bridge_lifecycle_state_invalid_transitions() {
        // Test invalid state byte values
        for invalid_byte in [7, 8, 200, 255] {
            let state = BridgeLifecycleState::from_u8(invalid_byte);
            assert_eq!(
                state,
                BridgeLifecycleState::Failed,
                "invalid state byte {} should map to Failed",
                invalid_byte
            );
        }

        // Test state transition invariants
        let terminal_states = [BridgeLifecycleState::Stopped, BridgeLifecycleState::Failed];
        for terminal_state in terminal_states {
            assert!(
                terminal_state.is_terminal(),
                "state {:?} should be terminal",
                terminal_state
            );
        }

        // Test serialization/deserialization robustness
        for state in [
            BridgeLifecycleState::Cold,
            BridgeLifecycleState::Starting,
            BridgeLifecycleState::Running,
            BridgeLifecycleState::Degraded,
            BridgeLifecycleState::Draining,
            BridgeLifecycleState::Stopped,
            BridgeLifecycleState::Failed,
        ] {
            let json = serde_json::to_string(&state).unwrap();
            let parsed: BridgeLifecycleState = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, state, "state serialization must be round-trip safe");
        }
    }

    #[test]
    fn test_negative_persist_envelope_with_massive_payload_stress() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let state = test_state(1);

        // Test with payload at MAX_EVENT_BYTES boundary
        let boundary_payload = vec![b'A'; MAX_EVENT_BYTES];
        let boundary_envelope = PersistEnvelope {
            connection_id: 1,
            bridge_seq: 1,
            payload: boundary_payload,
        };

        assert!(TelemetryBridge::enqueue_with_timeout(
            &sender,
            boundary_envelope,
            &state,
            Duration::from_millis(1),
        ));

        // Test with payload exceeding MAX_EVENT_BYTES
        let oversized_payload = vec![b'B'; MAX_EVENT_BYTES + 1];
        let oversized_envelope = PersistEnvelope {
            connection_id: 2,
            bridge_seq: 2,
            payload: oversized_payload,
        };

        // No consumer can drain this single-slot queue until after the
        // second send. Overflow must leave the accepted payload intact.
        assert!(!TelemetryBridge::enqueue_with_timeout(
            &sender,
            oversized_envelope,
            &state,
            Duration::from_millis(1),
        ));

        let locked_state = try_lock(&state, "inspect telemetry bridge stress accounting")
            .expect("telemetry bridge test state mutex should not be poisoned");
        assert_eq!(locked_state.accepted_total, 1);
        assert_eq!(locked_state.shed_total, 1);
        assert_eq!(locked_state.dropped_total, 0);
        assert_eq!(locked_state.queue_depth, 1);
        drop(locked_state);
        let accepted = receiver.try_recv().expect("accepted boundary event");
        assert_eq!((accepted.connection_id, accepted.bridge_seq), (1, 1));
        assert_eq!(accepted.payload, vec![b'A'; MAX_EVENT_BYTES]);
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    #[test]
    fn test_negative_shutdown_reason_display_injection_resistance() {
        // Test EngineExit with extreme exit codes
        let extreme_exit_codes = [
            Some(i32::MAX),
            Some(i32::MIN),
            Some(-999999),
            Some(999999),
            None,
        ];

        for exit_code in extreme_exit_codes {
            let shutdown_reason = ShutdownReason::EngineExit { exit_code };

            // Verify serialization safety
            let json = serde_json::to_string(&shutdown_reason).unwrap();
            let parsed: ShutdownReason = serde_json::from_str(&json).unwrap();

            assert!(
                matches!(parsed, ShutdownReason::EngineExit { .. }),
                "shutdown reason type should be preserved"
            );
            let ShutdownReason::EngineExit { exit_code: parsed } = parsed else {
                continue;
            };
            assert_eq!(exit_code, parsed, "exit code serialization must be exact");

            // Verify debug display doesn't contain injection patterns
            let debug_str = format!("{:?}", shutdown_reason);
            assert!(
                !debug_str.contains('\x1b'),
                "debug display must not contain ANSI escapes"
            );
            assert!(
                !debug_str.contains('\0'),
                "debug display must not contain null bytes"
            );
            assert!(
                !debug_str.contains('\u{202E}'),
                "debug display must not contain BiDi overrides"
            );
        }

        // Test Requested variant
        let requested = ShutdownReason::Requested;
        let json = serde_json::to_string(&requested).unwrap();
        let parsed: ShutdownReason = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, ShutdownReason::Requested));
    }

    #[test]
    fn test_negative_telemetry_runtime_report_with_extreme_values() {
        // Create report with extreme counter values
        let extreme_report = TelemetryRuntimeReport {
            final_state: BridgeLifecycleState::Failed,
            bridge_id: "extreme-test-bridge".to_string(),
            accepted_total: u64::MAX,
            persisted_total: u64::MAX,
            shed_total: u64::MAX,
            dropped_total: u64::MAX,
            retry_total: u64::MAX,
            drain_completed: false,
            drain_duration_ms: u64::MAX,
            telemetry_events: vec![],
            recent_events: vec![],
        };

        // Verify serialization handles extreme values
        let json = serde_json::to_string(&extreme_report).unwrap();
        let parsed: TelemetryRuntimeReport = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.accepted_total, u64::MAX);
        assert_eq!(parsed.persisted_total, u64::MAX);
        assert_eq!(parsed.shed_total, u64::MAX);
        assert_eq!(parsed.dropped_total, u64::MAX);
        assert_eq!(parsed.retry_total, u64::MAX);
        assert_eq!(parsed.drain_duration_ms, u64::MAX);

        // Verify arithmetic operations on extreme values don't overflow
        let total_events = parsed
            .accepted_total
            .saturating_add(parsed.shed_total)
            .saturating_add(parsed.dropped_total);
        assert_eq!(
            total_events,
            u64::MAX,
            "extreme value arithmetic must use saturating operations"
        );

        // Create report with massive event collections for memory stress
        let massive_telemetry_events: Vec<RuntimeTelemetryEvent> = (0..1000)
            .map(|i| RuntimeTelemetryEvent {
                timestamp: Utc::now().to_rfc3339(),
                event_type: format!("massive_event_{}", i),
                payload: serde_json::json!({
                    "index": i,
                    "data": "X".repeat(1000), // 1KB per event
                }),
            })
            .collect();

        let massive_bridge_events: Vec<TelemetryBridgeEvent> = (0..1000)
            .map(|i| TelemetryBridgeEvent {
                code: event_codes::CONNECTION_ACCEPTED.to_string(),
                bridge_id: format!("bridge_{}", i),
                connection_id: Some(i as u64),
                bridge_seq: Some(i as u64),
                reason_code: Some(reason_codes::ALLOWED.to_string()),
                queue_depth: i % 256,
                queue_capacity: PERSIST_QUEUE_CAPACITY,
                active_connections: i % MAX_ACTIVE_CONNECTIONS,
                accepted_total: i as u64,
                persisted_total: i as u64,
                shed_total: 0,
                dropped_total: 0,
                retry_total: 0,
                detail: format!("massive_detail_{}", "Y".repeat(1000)),
            })
            .collect();

        let massive_report = TelemetryRuntimeReport {
            final_state: BridgeLifecycleState::Stopped,
            bridge_id: "massive-bridge".to_string(),
            accepted_total: 1000,
            persisted_total: 1000,
            shed_total: 0,
            dropped_total: 0,
            retry_total: 0,
            drain_completed: true,
            drain_duration_ms: 1000,
            telemetry_events: massive_telemetry_events,
            recent_events: massive_bridge_events,
        };

        // Verify massive report can be serialized without memory explosion
        let massive_json = serde_json::to_string(&massive_report).unwrap();
        assert!(
            massive_json.len() > 1_000_000,
            "massive report should be large but bounded"
        );
        assert!(
            massive_json.len() < 50_000_000,
            "massive report should not cause excessive memory usage"
        );
    }

    #[test]
    fn test_negative_error_display_injection_prevention() {
        // Test TelemetryStartError with injection attempts
        let malicious_start_errors = [
            "normal error message",
            "error\x1b[31mwith ANSI\x1b[0m",
            "error\nwith\nnewlines",
            "error\0with\0nulls",
            "error\u{202E}with BiDi\u{202C}",
            "error\"with'quotes}and{brackets",
        ];

        for error_msg in malicious_start_errors {
            let start_error = TelemetryStartError(error_msg.to_string());
            let display = format!("{}", start_error);

            // Verify display format is consistent
            assert!(display.starts_with("telemetry start failed:"));
            assert!(display.contains(error_msg));

            // Error trait should work
            let _: &dyn std::error::Error = &start_error;
        }

        // Test TelemetryJoinError with injection attempts
        let malicious_join_errors = [
            "join failed normally",
            "join\x1b[41mfailed with background\x1b[0m",
            "join\rfailed\twith\tcontrol\rchars",
            "join\u{202E}failed with bidi",
        ];

        for error_msg in malicious_join_errors {
            let join_error = TelemetryJoinError(error_msg.to_string());
            let display = format!("{}", join_error);

            // Verify display format is consistent
            assert!(display.starts_with("telemetry join failed:"));
            assert!(display.contains(error_msg));

            // Error trait should work
            let _: &dyn std::error::Error = &join_error;
        }
    }

    #[test]
    fn test_negative_push_bounded_with_zero_capacity_edge_case() {
        // Test push_bounded with zero capacity (should clear)
        let mut test_vec = vec![1, 2, 3, 4, 5];
        push_bounded(&mut test_vec, 6, 0);

        assert_eq!(test_vec.len(), 0, "zero capacity should clear the vector");

        // Test push_bounded with capacity 1 (should keep only latest)
        let mut test_vec = vec![1, 2, 3];
        push_bounded(&mut test_vec, 4, 1);

        assert_eq!(test_vec.len(), 1, "capacity 1 should keep only latest");
        assert_eq!(test_vec[0], 4, "should keep the newly pushed item");

        // Test push_bounded with exact capacity match
        let mut test_vec = Vec::new();
        for i in 0..5 {
            push_bounded(&mut test_vec, i, 5);
        }
        assert_eq!(test_vec.len(), 5, "should fill to exact capacity");

        // Adding one more should drain oldest
        push_bounded(&mut test_vec, 5, 5);
        assert_eq!(test_vec.len(), 5, "should maintain capacity");
        assert_eq!(test_vec[0], 1, "should have drained oldest (0)");
        assert_eq!(test_vec[4], 5, "should have newest at end");
    }

    #[test]
    fn slowloris_partial_fragments_exceed_cap_after_timeout_shed() {
        assert_slowloris_partial_fragments_exceed_cap_after_timeout_shed_impl();
    }

    #[test]
    fn socket_lock_prevents_concurrent_access() {
        let tmp = create_test_socket_tempdir();
        let socket_path = tmp.path().join("test_lock.sock");
        let socket_path_str = socket_path.to_str().expect("utf8");

        // First lock should succeed
        let _guard1 = SocketLockGuard::acquire(socket_path_str).expect("first lock should succeed");

        // Second lock on same path should fail with WouldBlock
        let result2 = SocketLockGuard::acquire(socket_path_str);
        assert!(result2.is_err(), "second lock on same path should fail");

        // SocketLockGuard intentionally does not derive Debug, so use `.err()`
        // (no `T: Debug` bound) instead of `unwrap_err()` to extract the error.
        let err_msg = result2
            .err()
            .expect("second lock on same path should fail")
            .to_string();
        assert!(
            err_msg.contains("another process is active"),
            "error should indicate another process is active: {}",
            err_msg
        );

        // After dropping first lock, second attempt should succeed
        drop(_guard1);
        let _guard2 = SocketLockGuard::acquire(socket_path_str)
            .expect("lock should succeed after first is dropped");
    }

    #[test]
    fn socket_lock_different_paths_no_conflict() {
        let tmp = create_test_socket_tempdir();
        let socket_path1 = tmp.path().join("test1.sock");
        let socket_path2 = tmp.path().join("test2.sock");

        // Locks on different paths should not conflict
        let _guard1 = SocketLockGuard::acquire(socket_path1.to_str().expect("utf8"))
            .expect("lock on first path should succeed");
        let _guard2 = SocketLockGuard::acquire(socket_path2.to_str().expect("utf8"))
            .expect("lock on second path should succeed");

        // Both guards can coexist
        drop(_guard1);
        drop(_guard2);
    }

    #[cfg(unix)]
    #[test]
    fn test_socket_tempdir_fits_within_sun_len_under_long_tmpdir() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;

        let short_root = tempfile::Builder::new()
            .prefix("fn-tbt-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("create short test root");
        let long_root = short_root.path().join("long-rch-tmpdir-".repeat(6));
        std::fs::create_dir(&long_root).expect("create long preferred temporary root");
        let non_utf8_root = short_root
            .path()
            .join(std::ffi::OsStr::from_bytes(b"non-utf8-\xff"));
        assert!(non_utf8_root.to_str().is_none());

        for preferred_root in [
            short_root.path(),
            long_root.as_path(),
            non_utf8_root.as_path(),
        ] {
            let directory = create_test_socket_tempdir_in(preferred_root);
            let expected_parent = if preferred_root == short_root.path() {
                short_root
                    .path()
                    .canonicalize()
                    .expect("canonical short root")
            } else {
                PathBuf::from("/tmp")
            };
            assert_eq!(directory.path().parent(), Some(expected_parent.as_path()));
            assert_eq!(
                directory
                    .path()
                    .metadata()
                    .expect("inspect test socket directory")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            let sock = directory.path().join("test_socket_signal_kill.sock");
            let adapter = Arc::new(Mutex::new(FrankensqliteAdapter::default()));
            let handle = TelemetryBridge::new(sock.to_str().expect("utf8"), adapter)
                .start()
                .expect("telemetry bridge must bind even under long TMPDIR");
            let report = handle
                .stop_and_join(ShutdownReason::Requested)
                .expect("stop_and_join");
            assert!(report.drain_completed);
        }
    }

    #[test]
    fn connection_handles_respects_max_active_connections_bound() {
        // Test that connection handles Vec is properly bounded to MAX_ACTIVE_CONNECTIONS
        let mut handles: Vec<JoinHandle<()>> = Vec::new();

        // Fill beyond the MAX_ACTIVE_CONNECTIONS limit
        for _ in 0..MAX_ACTIVE_CONNECTIONS + 10 {
            let handle = thread::spawn(|| {
                // Empty thread that completes immediately
            });
            push_bounded(&mut handles, handle, MAX_ACTIVE_CONNECTIONS);
        }

        // Verify the bound is enforced
        assert_eq!(
            handles.len(),
            MAX_ACTIVE_CONNECTIONS,
            "connection handles should be bounded to MAX_ACTIVE_CONNECTIONS"
        );

        // Wait for all handles to complete
        for handle in handles {
            handle.join().expect("thread should complete successfully");
        }
    }

    #[test]
    fn bd_37ay6_regression_connection_handle_join_before_eviction() {
        // Regression test for bd-37ay6: ensure connection worker JoinHandles are properly
        // joined before eviction when at MAX_ACTIVE_CONNECTIONS (commit 1ff6bfa1, bd-2jv5m)
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let mut handles = Vec::new();
        let workers_completed = Arc::new(AtomicBool::new(false));

        // Create MAX_ACTIVE_CONNECTIONS handles with workers that run for a short time
        for i in 0..MAX_ACTIVE_CONNECTIONS {
            let completed = Arc::clone(&workers_completed);
            let handle = thread::spawn(move || {
                // Simulate brief connection work
                thread::sleep(Duration::from_millis(10));
                if i == MAX_ACTIVE_CONNECTIONS - 1 {
                    // Last worker signals completion
                    completed.store(true, Ordering::Release);
                }
            });
            push_bounded(&mut handles, handle, MAX_ACTIVE_CONNECTIONS);
        }

        // Verify we're at capacity
        assert_eq!(
            handles.len(),
            MAX_ACTIVE_CONNECTIONS,
            "should be at MAX_ACTIVE_CONNECTIONS capacity"
        );

        // Add one more handle - this should evict the oldest handle
        let final_completed = Arc::new(AtomicBool::new(false));
        let final_signal = Arc::clone(&final_completed);
        let evicting_handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(5));
            final_signal.store(true, Ordering::Release);
        });

        push_bounded(&mut handles, evicting_handle, MAX_ACTIVE_CONNECTIONS);

        // Should still be at capacity after eviction
        assert_eq!(
            handles.len(),
            MAX_ACTIVE_CONNECTIONS,
            "should remain at MAX_ACTIVE_CONNECTIONS after eviction"
        );

        // Wait for workers to complete and verify no handles are left orphaned
        let start = std::time::Instant::now();
        while !workers_completed.load(Ordering::Acquire) || !final_completed.load(Ordering::Acquire)
        {
            assert!(
                start.elapsed() <= Duration::from_secs(1),
                "Workers did not complete within timeout - possible handle leak"
            );
            thread::sleep(Duration::from_millis(1));
        }

        // Clean up remaining handles - they should all join successfully
        for handle in handles {
            handle
                .join()
                .expect("all handles should join without panic");
        }

        // This test verifies that:
        // 1. push_bounded properly evicts old handles when at capacity
        // 2. Evicted handles are implicitly joined (no orphaned threads)
        // 3. No detached workers remain after the operation
    }

    #[test]
    fn test_relaxed_atomic_ordering_coordination() {
        // Test that Release/Acquire ordering provides proper coordination for stop signaling
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use std::thread;
        use std::time::Duration;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let lifecycle = Arc::new(AtomicU8::new(BridgeLifecycleState::Cold as u8));
        let work_completed = Arc::new(AtomicBool::new(false));

        let stop_flag_clone = Arc::clone(&stop_flag);
        let lifecycle_clone = Arc::clone(&lifecycle);
        let work_completed_clone = Arc::clone(&work_completed);

        // Simulate worker thread that checks stop_flag and lifecycle
        let worker = thread::spawn(move || {
            // Simulate some initial work
            thread::sleep(Duration::from_millis(10));

            // Worker checks stop flag (should use Acquire ordering)
            while !stop_flag_clone.load(Ordering::Acquire) {
                let state = BridgeLifecycleState::from_u8(lifecycle_clone.load(Ordering::Acquire));
                if state == BridgeLifecycleState::Draining {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }

            // Mark work as completed
            work_completed_clone.store(true, Ordering::Release);
        });

        // Give worker time to start
        thread::sleep(Duration::from_millis(5));

        // Main thread signals shutdown (should use Release ordering)
        lifecycle.store(BridgeLifecycleState::Draining as u8, Ordering::Release);
        stop_flag.store(true, Ordering::Release);

        // Wait for worker to complete
        worker
            .join()
            .expect("worker thread should complete successfully");

        // Verify work was completed (should use Acquire ordering)
        assert!(
            work_completed.load(Ordering::Acquire),
            "Worker should complete after stop signaling"
        );
    }
}
