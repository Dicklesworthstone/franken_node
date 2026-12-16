//! Real-service integration tests for connector lifecycle under stress.
//!
//! Exercise lifecycle and lease service decisions under contention. Pair
//! competing requests at a barrier and check the committed history for each
//! connector independently of task scheduling and wall-clock resolution.

use frankenengine_node::connector::{
    cancellation_protocol::{CancellationPhase, CancellationProtocol, WorkflowKind},
    lease_service::{LeaseError, LeasePurpose, LeaseService},
    lifecycle::{ConnectorState, LifecycleError, transition},
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Barrier, Mutex, Semaphore, oneshot};

/// Test harness for real connector lifecycle stress testing
#[derive(Clone)]
struct ConnectorLifecycleStressHarness {
    lease_service: Arc<Mutex<LeaseService>>,
    test_start: Instant,
    resource_tracker: Arc<Mutex<ResourceTracker>>,
}

#[derive(Debug, Clone)]
struct StateTransitionLog {
    connector_id: String,
    from_state: ConnectorState,
    to_state: ConnectorState,
    active_connectors: usize,
    success: bool,
}

#[derive(Debug, Default)]
struct ResourceTracker {
    states: BTreeMap<String, ConnectorState>,
    transitions: Vec<StateTransitionLog>,
    leaked_resources: HashMap<String, String>,
    peak_concurrent_operations: usize,
}

impl ResourceTracker {
    fn active_connectors(&self) -> impl Iterator<Item = &String> {
        self.states.iter().filter_map(|(id, state)| match state {
            ConnectorState::Stopped | ConnectorState::Failed => None,
            _ => Some(id),
        })
    }
}

impl ConnectorLifecycleStressHarness {
    fn new() -> Self {
        Self {
            lease_service: Arc::new(Mutex::new(LeaseService::new())),
            test_start: Instant::now(),
            resource_tracker: Arc::new(Mutex::new(ResourceTracker::default())),
        }
    }

    /// Test state transition under real concurrency pressure
    async fn stress_transition_with_tracking(
        &self,
        connector_id: &str,
        target_state: ConnectorState,
    ) -> Result<Duration, LifecycleError> {
        let start = Instant::now();

        // A rejected request must never resurrect a stopped connector, even
        // when it races the last successful stop.
        let (current_state, transition_result, active) = {
            let mut tracker = self.resource_tracker.lock().await;
            let current_state = tracker
                .states
                .get(connector_id)
                .copied()
                .unwrap_or(ConnectorState::Discovered);
            let transition_result = transition(current_state, target_state);
            if let Ok(next_state) = transition_result {
                tracker.states.insert(connector_id.to_string(), next_state);
            }
            let active = tracker.active_connectors().count();
            tracker.peak_concurrent_operations = tracker.peak_concurrent_operations.max(active);
            let log = StateTransitionLog {
                connector_id: connector_id.to_string(),
                from_state: current_state,
                to_state: target_state,
                active_connectors: active,
                success: transition_result.is_ok(),
            };
            tracker.transitions.push(log);
            (current_state, transition_result, active)
        };

        let duration = start.elapsed();
        let error_text = transition_result.as_ref().err().map(ToString::to_string);
        eprintln!(
            "{}",
            json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": "connector_lifecycle_stress",
                "phase": "state_transition",
                "connector_id": connector_id,
                "from_state": format!("{current_state:?}"),
                "to_state": format!("{target_state:?}"),
                "duration_us": duration.as_micros(),
                "active_connectors": active,
                "success": transition_result.is_ok(),
                "error": error_text,
                "event": "lifecycle_transition"
            })
        );

        transition_result.map(|_| duration)
    }

    /// Massive concurrent stress test with real resource contention
    async fn massive_concurrent_lifecycle_stress(
        &self,
        connector_count: usize,
        transition_rounds: usize,
    ) -> Vec<Result<Duration, String>> {
        let semaphore = Arc::new(Semaphore::new(30));
        let start_line = Arc::new(Barrier::new(connector_count));
        let mut handles = Vec::new();

        for connector_idx in 0..connector_count {
            let connector_id = format!("stress-connector-{connector_idx:04}");
            let harness = self.clone();
            let sem = semaphore.clone();
            let start_line = Arc::clone(&start_line);

            let handle = tokio::spawn(async move {
                start_line.wait().await;
                let _permit = sem.acquire().await.expect("semaphore permit");
                let start = Instant::now();

                let initial_sequence = [
                    ConnectorState::Verified,
                    ConnectorState::Installed,
                    ConnectorState::Configured,
                    ConnectorState::Active,
                    ConnectorState::Paused,
                    ConnectorState::Active,
                    ConnectorState::Cancelling,
                    ConnectorState::Stopped,
                ];
                let restart_sequence = [
                    ConnectorState::Configured,
                    ConnectorState::Active,
                    ConnectorState::Paused,
                    ConnectorState::Active,
                    ConnectorState::Cancelling,
                    ConnectorState::Stopped,
                ];

                for round in 0..transition_rounds {
                    let seq: &[ConnectorState] = if round == 0 {
                        &initial_sequence
                    } else {
                        &restart_sequence
                    };
                    let mut active_lease_id: Option<String> = None;

                    for &target_state in seq {
                        harness
                            .stress_transition_with_tracking(&connector_id, target_state)
                            .await
                            .map_err(|error| error.to_string())?;

                        if target_state == ConnectorState::Active && active_lease_id.is_none() {
                            let mut leases = harness.lease_service.lock().await;
                            let now_secs = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .expect("unix epoch")
                                .as_secs();
                            let trace_id = format!("trace-stress-{connector_idx}-{round}");
                            let ts = chrono::Utc::now().to_rfc3339();
                            let lease = leases
                                .grant(
                                    &format!("owner-{connector_idx}-{round}"),
                                    LeasePurpose::Operation,
                                    60,
                                    now_secs,
                                    &trace_id,
                                    &ts,
                                )
                                .map_err(|err| err.to_string())?;
                            leases
                                .use_lease(
                                    &lease.lease_id,
                                    LeasePurpose::Operation,
                                    now_secs,
                                    &trace_id,
                                    &ts,
                                )
                                .map_err(|err| err.to_string())?;
                            active_lease_id = Some(lease.lease_id);
                        }

                        if target_state == ConnectorState::Stopped
                            && let Some(lease_id) = active_lease_id.take()
                        {
                            let mut leases = harness.lease_service.lock().await;
                            let trace_id = format!("trace-revoke-{connector_idx}-{round}");
                            let ts = chrono::Utc::now().to_rfc3339();
                            leases
                                .revoke(&lease_id, &trace_id, &ts)
                                .map_err(|err| err.to_string())?;
                            let revoked = leases.get(&lease_id).expect("retained until next grant");
                            assert!(revoked.revoked);
                            let issued = revoked.granted_at;
                            assert!(matches!(
                                leases.use_lease(&lease_id, LeasePurpose::Operation, issued, &trace_id, &ts),
                                Err(LeaseError::StaleUse { lease_id: denied }) if denied == lease_id
                            ));
                        }

                        tokio::task::yield_now().await;
                    }
                    assert!(active_lease_id.is_none(), "operation lease still held");
                }

                Ok(start.elapsed())
            });

            handles.push(handle);
        }

        let mut results = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(result) => results.push(result),
                Err(err) => results.push(Err(format!("Concurrent task panicked: {err}"))),
            }
        }

        results
    }

    /// Test three-phase cancellation protocol (REQUEST -> DRAIN -> FINALIZE) under stress
    async fn stress_cancellation_protocol(
        &self,
        connector_count: usize,
    ) -> Vec<(String, Duration, bool)> {
        let mut cancellation_results = Vec::new();

        for i in 0..connector_count {
            let connector_id = format!("cancel-stress-{i:04}");

            for state in [
                ConnectorState::Verified,
                ConnectorState::Installed,
                ConnectorState::Configured,
                ConnectorState::Active,
            ] {
                self.stress_transition_with_tracking(&connector_id, state)
                    .await
                    .expect("connector must be active before cancellation");
            }

            let cancel_start = Instant::now();
            let trace_id = format!("trace-cancel-{i:04}");
            let mut protocol =
                CancellationProtocol::for_workflow(&WorkflowKind::Lifecycle, &trace_id);
            // Phase 1: Enter Cancelling state + protocol REQUEST
            let enter_result = self
                .stress_transition_with_tracking(&connector_id, ConnectorState::Cancelling)
                .await;
            enter_result.expect("begin connector cancellation");
            let resources = Arc::new(Semaphore::new(2));
            let permits = Arc::clone(&resources)
                .acquire_many_owned(2)
                .await
                .expect("child reserves both resources");
            let (request, requested) = oneshot::channel::<()>();
            let child = tokio::spawn(async move {
                requested.await.expect("received cancellation");
                drop(permits);
            });
            protocol.resource_guard_mut().acquire("operation");
            protocol.resource_guard_mut().acquire("session_handle");
            protocol.register_child();
            assert_eq!(resources.available_permits(), 0);
            protocol.request().expect("request cancellation");
            assert_eq!(protocol.phase(), CancellationPhase::Requested);
            request.send(()).expect("notify child");

            // Phase 2: Complete child + release resources + DRAIN within timeout
            let drain_outcome = tokio::time::timeout(Duration::from_millis(500), async {
                child.await.expect("cancelled child must exit");
                assert_eq!(resources.available_permits(), 2);
                protocol.complete_child();
                assert!(protocol.resource_guard_mut().release("operation"));
                assert!(protocol.resource_guard_mut().release("session_handle"));
                let elapsed_ms = u64::try_from(cancel_start.elapsed().as_millis())
                    .expect("elapsed time fits milliseconds");
                let drained = protocol.drain(elapsed_ms)?;
                assert_eq!(drained.to, CancellationPhase::Draining);
                assert!(!drained.force_finalized);
                protocol.finalize()
            })
            .await;

            let protocol_ok = matches!(drain_outcome, Ok(Ok(done)) if !done.force_finalized)
                && protocol.is_completed()
                && protocol.resource_guard().is_finalized()
                && !protocol.resource_guard().has_leaks();
            if !protocol_ok {
                let mut tracker = self.resource_tracker.lock().await;
                tracker
                    .leaked_resources
                    .insert(connector_id.clone(), "cancellation_incomplete".to_string());
                cancellation_results.push((connector_id, cancel_start.elapsed(), false));
                continue;
            }

            // Phase 3: Final transition to Stopped
            let stop_result = self
                .stress_transition_with_tracking(&connector_id, ConnectorState::Stopped)
                .await;
            let total_duration = cancel_start.elapsed();
            let success = stop_result.is_ok();

            eprintln!(
                "{}",
                json!({
                    "ts": chrono::Utc::now().to_rfc3339(),
                    "suite": "connector_lifecycle_stress",
                    "phase": "cancellation_protocol",
                    "connector_id": connector_id,
                    "cancellation_duration_ms": total_duration.as_millis(),
                    "success": success,
                    "event": "cancellation_complete"
                })
            );

            cancellation_results.push((connector_id, total_duration, success));
        }

        cancellation_results
    }

    /// Resource leak detection (real resource tracking, no mocks)
    async fn detect_resource_leaks(&self) -> (usize, Vec<String>) {
        let tracker = self.resource_tracker.lock().await;
        let mut leaked_connectors: Vec<String> = tracker.active_connectors().cloned().collect();
        for key in tracker.leaked_resources.keys() {
            if !leaked_connectors.contains(key) {
                leaked_connectors.push(key.clone());
            }
        }
        let leaked_count = leaked_connectors.len();

        eprintln!(
            "{}",
            json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": "connector_lifecycle_stress",
                "phase": "resource_leak_detection",
                "active_connectors": leaked_count,
                "leaked_connectors": leaked_connectors,
                "peak_concurrent_operations": tracker.peak_concurrent_operations,
                "total_transitions": tracker.transitions.len(),
                "event": "resource_audit"
            })
        );

        (leaked_count, leaked_connectors)
    }

    async fn assert_stopped(&self, expected: usize) {
        assert_eq!(self.detect_resource_leaks().await, (0, Vec::new()));
        let tracker = self.resource_tracker.lock().await;
        assert_eq!(tracker.states.len(), expected);
        for (connector, state) in &tracker.states {
            assert_eq!(*state, ConnectorState::Stopped, "{connector}");
        }
    }

    /// Race condition detection through causal state-log continuity analysis
    async fn analyze_race_conditions(&self) -> RaceConditionAnalysis {
        let tracker = self.resource_tracker.lock().await;
        let logs = &tracker.transitions;
        let mut analysis = RaceConditionAnalysis::default();
        let mut last_committed_by_connector: HashMap<&str, ConnectorState> = HashMap::new();

        for log in logs.iter() {
            let previous = last_committed_by_connector
                .entry(log.connector_id.as_str())
                .or_insert(ConnectorState::Discovered);
            if log.from_state != *previous {
                analysis.potential_races += 1;
            }
            if log.success {
                *previous = log.to_state;
            } else {
                analysis.state_conflicts += 1;
            }
        }

        analysis.total_transitions = logs.len();
        analysis.concurrent_transitions =
            logs.iter().filter(|log| log.active_connectors > 1).count();

        eprintln!(
            "{}",
            json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": "connector_lifecycle_stress",
                "phase": "race_condition_analysis",
                "total_transitions": analysis.total_transitions,
                "concurrent_transitions": analysis.concurrent_transitions,
                "potential_races": analysis.potential_races,
                "state_conflicts": analysis.state_conflicts,
                "event": "race_analysis"
            })
        );

        analysis
    }

    fn export_stress_summary(&self) -> serde_json::Value {
        let total_duration = self.test_start.elapsed();

        json!({
            "suite": "connector_lifecycle_stress",
            "total_stress_duration_ms": total_duration.as_millis(),
            "stress_completed_at": chrono::Utc::now().to_rfc3339(),
        })
    }
}

#[derive(Debug, Default)]
struct RaceConditionAnalysis {
    total_transitions: usize,
    concurrent_transitions: usize,
    potential_races: usize,
    state_conflicts: usize,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_connector_lifecycle_massive_concurrent_stress() {
    let harness = ConnectorLifecycleStressHarness::new();

    const STRESS_CONNECTOR_COUNT: usize = 50;
    const TRANSITION_ROUNDS: usize = 3;

    let stress_results = harness
        .massive_concurrent_lifecycle_stress(STRESS_CONNECTOR_COUNT, TRANSITION_ROUNDS)
        .await;

    let successful = stress_results.iter().filter(|r| r.is_ok()).count();
    let failed = stress_results.iter().filter(|r| r.is_err()).count();

    eprintln!(
        "{}",
        json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "suite": "connector_lifecycle_stress",
            "test": "massive_concurrent_stress",
            "connector_count": STRESS_CONNECTOR_COUNT,
            "transition_rounds": TRANSITION_ROUNDS,
            "successful_connectors": successful,
            "failed_connectors": failed,
            "success_rate": successful as f64 / stress_results.len() as f64,
            "event": "massive_stress_complete"
        })
    );

    assert_eq!(successful, STRESS_CONNECTOR_COUNT, "{stress_results:?}");
    assert_eq!(failed, 0);
    let analysis = harness.analyze_race_conditions().await;
    assert_eq!(
        analysis.total_transitions,
        STRESS_CONNECTOR_COUNT * (8 + 6 * (TRANSITION_ROUNDS - 1))
    );
    assert_eq!(analysis.state_conflicts, 0);
    assert_eq!(analysis.potential_races, 0);
    harness.assert_stopped(STRESS_CONNECTOR_COUNT).await;
    let leases = harness.lease_service.lock().await;
    let mut histories = BTreeMap::<&str, Vec<_>>::new();
    for decision in &leases.decisions {
        histories
            .entry(&decision.lease_id)
            .or_default()
            .push((decision.action.as_str(), decision.allowed));
    }
    let expected = STRESS_CONNECTOR_COUNT * TRANSITION_ROUNDS;
    assert_eq!(leases.decisions.len(), expected * 4);
    assert_eq!(histories.len(), expected);
    for (id, decisions) in histories {
        assert_eq!(
            decisions,
            [
                ("grant", true),
                ("use", true),
                ("revoke", true),
                ("use", false)
            ],
            "{id}"
        );
    }
    // Check before every possible expiry so time cannot mask a missing revoke.
    assert_eq!(leases.active_count(0), 0);

    eprintln!("{}", harness.export_stress_summary());
}

#[tokio::test]
async fn test_cancellation_protocol_stress() {
    let harness = ConnectorLifecycleStressHarness::new();

    const CANCELLATION_STRESS_COUNT: usize = 20;

    let cancellation_results = harness
        .stress_cancellation_protocol(CANCELLATION_STRESS_COUNT)
        .await;

    let successful_cancellations = cancellation_results
        .iter()
        .filter(|(_, _, success)| *success)
        .count();
    let avg_cancellation_time: f64 = cancellation_results
        .iter()
        .map(|(_, duration, _)| duration.as_millis() as f64)
        .sum::<f64>()
        / cancellation_results.len() as f64;

    eprintln!(
        "{}",
        json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "suite": "connector_lifecycle_stress",
            "test": "cancellation_protocol_stress",
            "total_cancellations": CANCELLATION_STRESS_COUNT,
            "successful_cancellations": successful_cancellations,
            "avg_cancellation_time_ms": avg_cancellation_time,
            "success_rate": successful_cancellations as f64 / CANCELLATION_STRESS_COUNT as f64,
            "event": "cancellation_stress_complete"
        })
    );

    assert_eq!(successful_cancellations, CANCELLATION_STRESS_COUNT);
    harness.assert_stopped(CANCELLATION_STRESS_COUNT).await;

    eprintln!("{}", harness.export_stress_summary());
}

#[tokio::test]
async fn test_resource_leak_detection_under_stress() {
    let harness = ConnectorLifecycleStressHarness::new();

    for i in 0..10 {
        let connector_id = format!("leak-test-{i}");
        for state in [
            ConnectorState::Verified,
            ConnectorState::Installed,
            ConnectorState::Configured,
            ConnectorState::Active,
            ConnectorState::Cancelling,
        ] {
            harness
                .stress_transition_with_tracking(&connector_id, state)
                .await
                .expect("legal lifecycle progression");
        }
        let (held, owners) = harness.detect_resource_leaks().await;
        assert_eq!(held, 1);
        assert_eq!(owners, [connector_id.clone()]);
        harness
            .stress_transition_with_tracking(&connector_id, ConnectorState::Stopped)
            .await
            .expect("release tracked resources on stop");
    }

    let (leaked_count, leaked_connectors) = harness.detect_resource_leaks().await;

    eprintln!(
        "{}",
        json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "suite": "connector_lifecycle_stress",
            "test": "resource_leak_detection",
            "leaked_resources": leaked_count,
            "leaked_connectors": leaked_connectors,
            "event": "leak_detection_complete"
        })
    );

    assert_eq!(leaked_count, 0, "leaked connectors {leaked_connectors:?}");

    eprintln!("{}", harness.export_stress_summary());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_race_condition_detection() {
    let harness = ConnectorLifecycleStressHarness::new();

    let mut handles = Vec::new();
    for i in 0..5 {
        let connector_id = format!("race-test-{i}");
        let harness_clone = harness.clone();

        let handle = tokio::spawn(async move {
            for round in 0..3 {
                let seq: &[ConnectorState] = if round == 0 {
                    &[
                        ConnectorState::Verified,
                        ConnectorState::Installed,
                        ConnectorState::Configured,
                        ConnectorState::Active,
                        ConnectorState::Stopped,
                    ]
                } else {
                    &[
                        ConnectorState::Configured,
                        ConnectorState::Active,
                        ConnectorState::Stopped,
                    ]
                };
                for &state in seq {
                    // Two requests for the same connector and target start
                    // together. The loser must observe the winner's commit.
                    let start_line = Arc::new(Barrier::new(2));
                    let contender = || {
                        let start_line = Arc::clone(&start_line);
                        let harness = harness_clone.clone();
                        let id = connector_id.clone();
                        tokio::spawn(async move {
                            start_line.wait().await;
                            harness.stress_transition_with_tracking(&id, state).await
                        })
                    };
                    let (left, right) = tokio::join!(contender(), contender());
                    let results = [
                        left.expect("left contender"),
                        right.expect("right contender"),
                    ];
                    assert_eq!(
                        results.iter().filter(|result| result.is_ok()).count(),
                        1,
                        "{connector_id} round {round} target {state} got {results:?}"
                    );
                    let refused = results.into_iter().find_map(Result::err);
                    assert_eq!(refused, Some(LifecycleError::SelfTransition { state }));
                }
            }
        });

        handles.push(handle);
    }

    for handle in handles {
        handle.await.expect("concurrent stress task");
    }

    let race_analysis = harness.analyze_race_conditions().await;

    eprintln!(
        "{}",
        json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "suite": "connector_lifecycle_stress",
            "test": "race_condition_detection",
            "total_transitions": race_analysis.total_transitions,
            "concurrent_transitions": race_analysis.concurrent_transitions,
            "potential_races": race_analysis.potential_races,
            "state_conflicts": race_analysis.state_conflicts,
            "event": "race_detection_complete"
        })
    );

    let expected_commits = 5 * (5 + 2 * 3);
    assert_eq!(race_analysis.total_transitions, expected_commits * 2);
    assert_eq!(race_analysis.state_conflicts, expected_commits);
    assert_eq!(race_analysis.potential_races, 0);
    harness.assert_stopped(5).await;

    eprintln!("{}", harness.export_stress_summary());
}
