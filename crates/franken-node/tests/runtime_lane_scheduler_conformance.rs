//! Conformance tests for runtime lane scheduler - focuses on hardening patterns,
//! fail-closed semantics, boundary conditions, and concurrent access patterns.
//!
//! This test harness validates that the lane scheduler properly implements:
//! - Saturating arithmetic for all counter operations
//! - Fail-closed capacity enforcement
//! - Boundary condition handling (u64::MAX, zero values, etc.)
//! - Starvation detection timing accuracy
//! - Hot-reload race condition safety
//! - Policy validation robustness
//! - Audit log integrity under stress

use frankenengine_node::runtime::lane_scheduler::*;
use std::collections::HashSet;

/// Generate a large timestamp near u64::MAX to test overflow handling
const LARGE_TIMESTAMP: u64 = u64::MAX - 1000;

/// Helper to create a minimal policy for testing edge cases
fn minimal_policy() -> LaneMappingPolicy {
    let mut policy = LaneMappingPolicy::new();
    policy
        .add_lane(LaneConfig::new(SchedulerLane::Background, 1, 1))
        .expect("minimal policy creation should succeed");
    policy.add_rule(&task_classes::log_rotation(), SchedulerLane::Background);
    policy
}

/// Helper to create a policy with custom starvation window
fn policy_with_starvation_window(window_ms: u64) -> LaneMappingPolicy {
    let mut policy = LaneMappingPolicy::new();
    let mut config = LaneConfig::new(SchedulerLane::Background, 1, 1);
    config.starvation_window_ms = window_ms;
    policy.add_lane(config).unwrap();
    policy.add_rule(&task_classes::log_rotation(), SchedulerLane::Background);
    policy
}

fn expect_queued(
    result: Result<TaskAssignment, LaneSchedulerError>,
    expected_lane: SchedulerLane,
    expected_cap: usize,
) -> String {
    let error = result.expect_err("an assignment at capacity must be refused");
    assert_eq!(error.code(), error_codes::ERR_LANE_CAP_EXCEEDED);
    let queued = match error {
        LaneSchedulerError::CapExceeded {
            lane,
            cap,
            current,
            queued_task_id,
        } => {
            assert_eq!(lane, expected_lane);
            assert_eq!(cap, expected_cap);
            assert_eq!(current, expected_cap);
            queued_task_id
        }
        _ => None,
    };
    queued.expect("a blocked task must retain its queue identity")
}

#[test]
fn saturating_arithmetic_prevents_counter_overflow() {
    let mut scheduler = LaneScheduler::new(minimal_policy()).unwrap();

    let mut current = scheduler
        .assign_task(&task_classes::log_rotation(), 1000, "overflow-test")
        .unwrap();

    // Each iteration must retire exactly one currently active task.
    for i in 0..10 {
        scheduler
            .complete_task(&current.task_id, 1001 + i, "test")
            .unwrap();
        current = scheduler
            .assign_task(
                &task_classes::log_rotation(),
                1002 + i,
                &format!("test-{}", i),
            )
            .unwrap();
    }

    let counters = scheduler.lane_counter(SchedulerLane::Background).unwrap();
    assert_eq!(counters.completed_total, 10);
    assert_eq!(counters.active_count, 1);

    // A clock regression must saturate elapsed time without losing a completion.
    scheduler
        .complete_task(&current.task_id, 0, "rewind")
        .unwrap();
    let event = scheduler.audit_log().last().unwrap();
    assert_eq!(event.event_code, event_codes::LANE_TASK_COMPLETED);
    assert_eq!(event.task_id, current.task_id);
    assert_eq!(event.detail, "completed in 0ms");
    assert_eq!(scheduler.total_completed(), 11);
    assert_eq!(scheduler.total_active(), 0);
}

#[test]
fn boundary_condition_u64_max_timestamps_handled_safely() {
    let mut scheduler = LaneScheduler::new(minimal_policy()).unwrap();

    // Test assignment with near-maximum timestamp
    let assignment = scheduler
        .assign_task(&task_classes::log_rotation(), LARGE_TIMESTAMP, "large-ts")
        .unwrap();

    // Complete with even larger timestamp
    let completion_result = scheduler.complete_task(&assignment.task_id, u64::MAX, "max-ts");

    // Should succeed without overflow panics
    assert!(completion_result.is_ok());

    let counters = scheduler.lane_counter(SchedulerLane::Background).unwrap();
    assert_eq!(counters.completed_total, 1);
    assert_eq!(counters.last_completion_ms, Some(u64::MAX));
}

#[test]
fn starvation_detection_timing_precision_at_boundaries() {
    let policy = policy_with_starvation_window(1000); // 1 second window
    let mut scheduler = LaneScheduler::new(policy).unwrap();

    // Fill the lane
    let assignment = scheduler
        .assign_task(&task_classes::log_rotation(), 1000, "fill")
        .unwrap();

    let lane = SchedulerLane::Background;
    let queued = expect_queued(
        scheduler.assign_task(&task_classes::log_rotation(), 1001, "queue"),
        lane,
        1,
    );
    assert_eq!(scheduler.active_task_ids(lane), [assignment.task_id]);
    assert_eq!(scheduler.queued_task_ids(lane), [queued]);

    // The window starts at enqueue (1001), one millisecond after assignment.
    assert!(scheduler.check_starvation(2000, "before").is_empty());
    let starved_at_boundary = scheduler.check_starvation(2001, "at-boundary");
    assert_eq!(starved_at_boundary.len(), 1);
    assert_eq!(
        starved_at_boundary[0],
        LaneSchedulerError::Starvation {
            lane: SchedulerLane::Background,
            queue_depth: 1,
            elapsed_ms: 1000,
        }
    );

    // Verify starvation state is properly tracked
    let counters = scheduler.lane_counter(SchedulerLane::Background).unwrap();
    assert!(counters.starvation_active);
    assert_eq!(counters.starvation_events, 1);
}

#[test]
fn fail_closed_capacity_enforcement_under_concurrent_load_simulation() {
    let mut policy = LaneMappingPolicy::new();
    let config = LaneConfig::new(SchedulerLane::ControlCritical, 100, 2); // Cap of 2
    policy.add_lane(config).unwrap();
    policy.add_rule(
        &task_classes::epoch_transition(),
        SchedulerLane::ControlCritical,
    );
    let mut scheduler = LaneScheduler::new(policy).unwrap();

    // Simulate concurrent task assignments
    let task1 = scheduler
        .assign_task(&task_classes::epoch_transition(), 1000, "concurrent-1")
        .unwrap();
    let task2 = scheduler
        .assign_task(&task_classes::epoch_transition(), 1001, "concurrent-2")
        .unwrap();

    let lane = SchedulerLane::ControlCritical;
    let third = expect_queued(
        scheduler.assign_task(&task_classes::epoch_transition(), 1002, "concurrent-3"),
        lane,
        2,
    );
    assert_eq!(
        scheduler.active_task_ids(lane),
        [task1.task_id, task2.task_id]
    );

    // Verify queue depth tracking
    let counters = scheduler
        .lane_counter(SchedulerLane::ControlCritical)
        .unwrap();
    assert_eq!(counters.active_count, 2);
    assert_eq!(counters.queued_count, 1);
    assert_eq!(counters.rejected_total, 1);
    assert_eq!(counters.first_queued_at_ms, Some(1002));

    // Complete one task: the queued task is auto-promoted into the freed slot
    // (INV-LANE-CAP-ENFORCE + FIFO promotion), so the lane stays at capacity and
    // the queue drains via promotion rather than admitting a fresh assignment.
    scheduler
        .complete_task(&task1.task_id, 1003, "complete-1")
        .unwrap();

    let counters = scheduler
        .lane_counter(SchedulerLane::ControlCritical)
        .unwrap();
    assert_eq!(counters.active_count, 2); // Still at capacity (queued task promoted)
    assert_eq!(counters.queued_count, 0); // Queue drained via promotion
    assert_eq!(counters.first_queued_at_ms, None); // No more queued items
    assert_eq!(
        scheduler.active_task_ids(lane),
        [task2.task_id.to_string(), third]
    );

    // Fail-closed: with the lane still at capacity, a further assignment is
    // rejected rather than silently over-committing the lane.
    let fourth = expect_queued(
        scheduler.assign_task(&task_classes::epoch_transition(), 1004, "post-completion"),
        lane,
        2,
    );
    assert_eq!(scheduler.queued_task_ids(lane), [fourth]);
}

#[test]
fn hot_reload_race_condition_safety_with_active_tasks() {
    let mut scheduler = LaneScheduler::new(default_policy()).unwrap();

    // Create active tasks in multiple lanes
    let cc_task = scheduler
        .assign_task(&task_classes::epoch_transition(), 1000, "cc")
        .unwrap();
    let re_task = scheduler
        .assign_task(&task_classes::remote_computation(), 1001, "re")
        .unwrap();

    // Verify initial state
    assert_eq!(scheduler.total_active(), 2);

    // Perform hot reload with modified policy
    let mut new_policy = default_policy();
    new_policy.add_rule(&TaskClass::new("new_task_type"), SchedulerLane::Maintenance);
    let reload_result = scheduler.reload_policy(new_policy);
    assert!(
        reload_result.is_ok(),
        "Hot reload should succeed with active tasks"
    );

    // Verify existing tasks still complete successfully
    let cc_complete = scheduler.complete_task(&cc_task.task_id, 1002, "cc-done");
    assert!(cc_complete.is_ok());
    let re_complete = scheduler.complete_task(&re_task.task_id, 1003, "re-done");
    assert!(re_complete.is_ok());

    // Verify new policy is active
    let new_assignment = scheduler.assign_task(&TaskClass::new("new_task_type"), 1004, "new");
    assert!(new_assignment.is_ok());
    assert_eq!(new_assignment.unwrap().lane, SchedulerLane::Maintenance);
}

#[test]
fn policy_validation_rejects_malformed_configurations() {
    // Test invalid policies that should be rejected
    let test_cases = vec![
        ("empty policy", LaneMappingPolicy::new()),
        ("lanes without mapping rules", {
            let mut p = LaneMappingPolicy::new();
            p.add_lane(LaneConfig::new(SchedulerLane::Background, 10, 2))
                .unwrap();
            p
        }),
        ("mapping rules without lane configs", {
            let mut p = LaneMappingPolicy::new();
            p.add_rule(&task_classes::log_rotation(), SchedulerLane::Background);
            p
        }),
        ("zero priority weight", {
            let mut p = LaneMappingPolicy::new();
            p.add_lane(LaneConfig::new(SchedulerLane::Background, 0, 2))
                .unwrap();
            p.add_rule(&task_classes::log_rotation(), SchedulerLane::Background);
            p
        }),
        ("zero concurrency cap", {
            let mut p = LaneMappingPolicy::new();
            p.add_lane(LaneConfig::new(SchedulerLane::Background, 10, 0))
                .unwrap();
            p.add_rule(&task_classes::log_rotation(), SchedulerLane::Background);
            p
        }),
    ];

    for (description, policy) in test_cases {
        let validation_result = policy.validate();
        assert!(
            validation_result.is_err(),
            "Policy validation should reject: {}",
            description
        );

        let scheduler_result = LaneScheduler::new(policy);
        assert!(
            scheduler_result.is_err(),
            "Scheduler creation should reject: {}",
            description
        );
        assert_eq!(
            scheduler_result.unwrap_err().code(),
            error_codes::ERR_LANE_INVALID_POLICY
        );
    }
}

#[test]
fn audit_log_integrity_under_high_throughput() {
    let mut scheduler = LaneScheduler::with_audit_log_capacity(default_policy(), 10).unwrap();

    // Generate high throughput to test audit log bounds and integrity
    let mut completed_task_ids = Vec::new();
    let mut background_queue = Vec::new();

    // Create many assignments to exceed audit log capacity
    for i in 0..20 {
        let task_class = match i % 4 {
            0 => task_classes::epoch_transition(),
            1 => task_classes::remote_computation(),
            2 => task_classes::garbage_collection(),
            _ => task_classes::telemetry_export(),
        };

        let result = scheduler.assign_task(&task_class, 1000 + i, &format!("high-throughput-{i}"));
        // Five rounds exceed only the maintenance (4) and background (2) caps.
        match (i % 4, i / 4) {
            (2, 4..) => {
                let lane = SchedulerLane::Maintenance;
                let queued = expect_queued(result, lane, 4);
                assert_eq!(scheduler.queued_task_ids(lane), [queued]);
            }
            (3, 2..) => {
                background_queue.push(expect_queued(result, SchedulerLane::Background, 2));
            }
            _ => completed_task_ids.push(result.expect("lane has capacity").task_id),
        }
    }

    // Complete all immediately admitted tasks, allowing FIFO promotions.
    assert_eq!(completed_task_ids.len(), 16);
    for (i, task_id) in completed_task_ids.iter().enumerate() {
        scheduler
            .complete_task(task_id, 2000 + i as u64, &format!("complete-{i}"))
            .unwrap();
    }
    assert_eq!(scheduler.total_completed(), 16);

    // Verify audit log respects capacity bounds
    assert_eq!(scheduler.audit_log().len(), 10);
    assert_eq!(scheduler.audit_log_capacity(), 10);

    // Verify audit log contains most recent events (oldest-first eviction)
    let completion_events: Vec<_> = scheduler
        .audit_log()
        .iter()
        .filter(|event| event.event_code == event_codes::LANE_TASK_COMPLETED)
        .map(|event| event.task_id.as_str())
        .collect();
    // Completing the second background task promotes the second waiting task.
    let promoted = &scheduler.audit_log()[1];
    assert_eq!(promoted.event_code, event_codes::LANE_TASK_PROMOTED);
    assert_eq!(promoted.task_id, background_queue[1]);
    assert_eq!(promoted.timestamp_ms, 2007);
    assert_eq!(completion_events, completed_task_ids[7..]);

    // Verify JSONL export works correctly
    let jsonl = scheduler.export_audit_log_jsonl();
    let lines: Vec<_> = jsonl.lines().collect();
    assert_eq!(lines.len(), 10);

    // Verify each line is valid JSON
    for line in lines {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("Audit log JSONL should contain valid JSON");
        assert!(parsed["event_code"].is_string());
        assert!(parsed["timestamp_ms"].is_number());
        assert_eq!(parsed["schema_version"], SCHEMA_VERSION);
    }
}

#[test]
fn starvation_detection_algorithm_accuracy_across_complex_scenarios() {
    let policy = policy_with_starvation_window(500); // 500ms window
    let mut scheduler = LaneScheduler::new(policy).unwrap();

    // Test scenario: Fill lane, queue work, complete sporadically
    let initial_task = scheduler
        .assign_task(&task_classes::log_rotation(), 1000, "initial")
        .unwrap();

    let lane = SchedulerLane::Background;
    let queued = [(1100, "queue-1"), (1200, "queue-2"), (1300, "queue-3")].map(|(time, trace)| {
        expect_queued(
            scheduler.assign_task(&task_classes::log_rotation(), time, trace),
            lane,
            1,
        )
    });
    assert_eq!(scheduler.queued_task_ids(lane), queued);

    // Before starvation window expires (should not detect)
    let check1 = scheduler.check_starvation(1550, "check-1");
    assert!(check1.is_empty());

    // After starvation window expires (should detect)
    let check2 = scheduler.check_starvation(1650, "check-2");
    assert_eq!(check2.len(), 1);

    // Complete the initial task: the head of the FIFO queue is auto-promoted
    // into the freed slot (INV-LANE-CAP-ENFORCE), so the lane immediately holds
    // its next active task while the backlog is still non-empty.
    scheduler
        .complete_task(&initial_task.task_id, 1700, "complete-initial")
        .unwrap();

    // The second task, queued at 1200, now sets the waiting time.
    assert_eq!(
        scheduler.check_starvation(1800, "check-3"),
        [LaneSchedulerError::Starvation {
            lane,
            queue_depth: 2,
            elapsed_ms: 600,
        }]
    );

    for (task_id, time) in queued.into_iter().zip([1850, 1860, 1870]) {
        assert_eq!(scheduler.active_task_ids(lane), [task_id.as_str()]);
        scheduler.complete_task(&task_id, time, "drain").unwrap();
    }
    assert!(scheduler.active_task_ids(lane).is_empty());

    // Now starvation should clear
    let check4 = scheduler.check_starvation(2000, "check-4");
    assert!(check4.is_empty());

    let counters = scheduler.lane_counter(SchedulerLane::Background).unwrap();
    assert!(!counters.starvation_active);
    assert_eq!(counters.queued_count, 0);

    // Verify starvation cleared event in audit log
    let starvation_cleared_events: Vec<_> = scheduler
        .audit_log()
        .iter()
        .filter(|e| e.event_code == event_codes::LANE_STARVATION_CLEARED)
        .collect();
    assert!(!starvation_cleared_events.is_empty());
}

#[test]
fn multi_lane_interaction_isolation_and_independence() {
    let mut scheduler = LaneScheduler::new(default_policy()).unwrap();

    // Create tasks across all lanes
    let cc_tasks: Vec<_> = (0..3)
        .map(|i| {
            scheduler
                .assign_task(
                    &task_classes::epoch_transition(),
                    1000 + i,
                    &format!("cc-{}", i),
                )
                .unwrap()
        })
        .collect();

    let re_tasks: Vec<_> = (0..5)
        .map(|i| {
            scheduler
                .assign_task(
                    &task_classes::remote_computation(),
                    1100 + i,
                    &format!("re-{}", i),
                )
                .unwrap()
        })
        .collect();

    let maint_tasks: Vec<_> = (0..2)
        .map(|i| {
            scheduler
                .assign_task(
                    &task_classes::garbage_collection(),
                    1200 + i,
                    &format!("maint-{}", i),
                )
                .unwrap()
        })
        .collect();

    // Verify lane isolation - each lane tracks its own counters independently
    let cc_counters = scheduler
        .lane_counter(SchedulerLane::ControlCritical)
        .unwrap();
    let re_counters = scheduler.lane_counter(SchedulerLane::RemoteEffect).unwrap();
    let maint_counters = scheduler.lane_counter(SchedulerLane::Maintenance).unwrap();
    let bg_counters = scheduler.lane_counter(SchedulerLane::Background).unwrap();

    assert_eq!(cc_counters.active_count, 3);
    assert_eq!(re_counters.active_count, 5);
    assert_eq!(maint_counters.active_count, 2);
    assert_eq!(bg_counters.active_count, 0);

    // Complete tasks in one lane, verify others unaffected
    for task in cc_tasks {
        scheduler
            .complete_task(&task.task_id, 1300, "cc-complete")
            .unwrap();
    }

    let cc_counters_after = scheduler
        .lane_counter(SchedulerLane::ControlCritical)
        .unwrap();

    assert_eq!(cc_counters_after.active_count, 0);
    assert_eq!(cc_counters_after.completed_total, 3);
    for (lane, tasks, count) in [
        (SchedulerLane::RemoteEffect, re_tasks, 5),
        (SchedulerLane::Maintenance, maint_tasks, 2),
    ] {
        let expected: Vec<_> = tasks.into_iter().map(|task| task.task_id).collect();
        assert_eq!(scheduler.active_task_ids(lane), expected);
        let counters = scheduler.lane_counter(lane).unwrap();
        assert_eq!(counters.active_count, count);
        assert_eq!(counters.completed_total, 0);
    }
}

#[test]
fn task_id_uniqueness_and_collision_resistance() {
    let mut scheduler = LaneScheduler::new(default_policy()).unwrap();
    let mut seen_task_ids = HashSet::new();

    // Generate many tasks to test ID uniqueness
    for i in 0u64..1000 {
        let task_class = if i.is_multiple_of(2) {
            task_classes::epoch_transition()
        } else {
            task_classes::telemetry_export()
        };

        let assignment = scheduler
            .assign_task(&task_class, 1000 + i, &format!("unique-test-{i}"))
            .expect("each task starts with the lane empty");
        assert!(
            seen_task_ids.insert(assignment.task_id),
            "Task ID collision detected: {}",
            assignment.task_id
        );
        scheduler
            .complete_task(&assignment.task_id, 2000 + i, &format!("complete-{i}"))
            .unwrap();
    }

    assert_eq!(seen_task_ids.len(), 1000);
    assert_eq!(scheduler.total_completed(), 1000);
}

#[test]
fn zero_value_boundary_conditions() {
    // Test with minimal audit log capacity (should clamp to 1)
    let scheduler = LaneScheduler::with_audit_log_capacity(minimal_policy(), 0).unwrap();
    assert_eq!(scheduler.audit_log_capacity(), 1);

    // Test starvation window of zero (edge case)
    let policy = policy_with_starvation_window(0);
    let mut scheduler = LaneScheduler::new(policy).unwrap();

    let assignment = scheduler
        .assign_task(&task_classes::log_rotation(), 1000, "zero-window")
        .unwrap();
    let lane = SchedulerLane::Background;
    assert!(scheduler.check_starvation(1000, "unblocked").is_empty());
    let queued = expect_queued(
        scheduler.assign_task(&task_classes::log_rotation(), 1001, "queue"),
        lane,
        1,
    );

    // With zero window, should immediately detect starvation
    let starved = scheduler.check_starvation(1001, "immediate");
    assert_eq!(
        starved,
        [LaneSchedulerError::Starvation {
            lane,
            queue_depth: 1,
            elapsed_ms: 0,
        }]
    );
    scheduler
        .complete_task(&assignment.task_id, 1001, "release")
        .unwrap();
    assert_eq!(scheduler.active_task_ids(lane), [queued]);
    assert!(scheduler.check_starvation(1001, "promoted").is_empty());
}

#[test]
fn telemetry_snapshot_consistency_under_load() {
    let mut scheduler = LaneScheduler::new(default_policy()).unwrap();

    // Create mixed workload
    let assignments = vec![
        scheduler
            .assign_task(&task_classes::epoch_transition(), 1000, "t1")
            .unwrap(),
        scheduler
            .assign_task(&task_classes::remote_computation(), 1001, "t2")
            .unwrap(),
        scheduler
            .assign_task(&task_classes::garbage_collection(), 1002, "t3")
            .unwrap(),
        scheduler
            .assign_task(&task_classes::telemetry_export(), 1003, "t4")
            .unwrap(),
    ];

    // Take snapshot
    let snapshot = scheduler.telemetry_snapshot(1500);

    // Verify snapshot consistency
    assert_eq!(snapshot.counters.len(), 4); // All lanes present
    assert_eq!(snapshot.timestamp_ms, 1500);
    assert_eq!(snapshot.schema_version, SCHEMA_VERSION);

    // Verify individual counter consistency
    let total_active_from_snapshot: usize = snapshot.counters.iter().map(|c| c.active_count).sum();
    assert_eq!(total_active_from_snapshot, scheduler.total_active());

    // Complete some tasks and verify snapshot reflects changes
    scheduler
        .complete_task(&assignments[0].task_id, 1600, "complete-1")
        .unwrap();
    scheduler
        .complete_task(&assignments[1].task_id, 1601, "complete-2")
        .unwrap();

    let snapshot2 = scheduler.telemetry_snapshot(1700);
    let total_active_after: usize = snapshot2.counters.iter().map(|c| c.active_count).sum();
    let total_completed_after: u64 = snapshot2.counters.iter().map(|c| c.completed_total).sum();

    assert_eq!(total_active_after, 2); // 2 tasks still active
    assert_eq!(total_completed_after, 2); // 2 tasks completed
}
