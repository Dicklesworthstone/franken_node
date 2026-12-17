//! Integration tests for region-owned lifecycle (bd-2tdi).
//!
//! Validates that connector lifecycle operations execute within region
//! boundaries, and that region.close() is a hard quiescence barrier.

use frankenengine_node::connector::region_ownership::{
    ControlPlaneCx, Region, RegionError, RegionKind, TaskState, build_lifecycle_hierarchy,
    event_codes, generate_quiescence_trace,
};

#[test]
fn lifecycle_hierarchy_has_correct_structure() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-001", 42).unwrap();
    let (root, health, rollout, fencing) = build_lifecycle_hierarchy(cx, 5000, 2000).unwrap();

    assert_eq!(root.kind, RegionKind::ConnectorLifecycle);
    assert!(root.parent_id.is_none());
    assert_eq!(root.child_region_ids, [health.id, rollout.id, fencing.id]);
    assert_eq!(root.quiescence_budget_ms, 5000);
    assert!(root.cx.parent_cx_id.is_none());

    assert_eq!(health.kind, RegionKind::HealthGate);
    assert_eq!(rollout.kind, RegionKind::Rollout);
    assert_eq!(fencing.kind, RegionKind::Fencing);
    for child in [&health, &rollout, &fencing] {
        assert_eq!(child.parent_id, Some(root.id));
        assert_eq!(child.cx.parent_cx_id.as_ref(), Some(&root.cx.cx_id));
        assert_eq!(child.cx.epoch, 42);
        assert!(child.cx.seq > root.cx.seq);
        assert_eq!(child.connector_id, "test-conn");
        assert_eq!(child.trace_id, "trace-001");
        assert_eq!(child.quiescence_budget_ms, 2000);
    }
}

#[test]
fn shutdown_drains_all_child_tasks() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-002", 42).unwrap();
    let (mut root, mut health, mut rollout, mut fencing) =
        build_lifecycle_hierarchy(cx, 5000, 2000).unwrap();

    root.register_task("health-eval-1").unwrap();
    root.register_task("rollout-transition-1").unwrap();
    root.register_task("fencing-acquire-1").unwrap();
    health.register_task("check-1").unwrap();
    rollout.register_task("transition-1").unwrap();
    fencing.register_task("acquire-1").unwrap();

    // Keep exactly one child open so refusal identifies that child regardless
    // of the order in which the parent checks its descendants.
    for child in [&mut health, &mut rollout] {
        let result = child.close().unwrap();
        assert!(result.quiescence_achieved);
        assert_eq!(result.tasks_drained, 1);
        assert!(child.is_quiescent());
    }
    let before = serde_json::to_value(&root).unwrap();
    let err = root.close().unwrap_err();
    assert_eq!(
        err,
        RegionError::ChildStillOpen {
            region_id: root.id,
            child_region_id: fencing.id,
        }
    );
    assert_eq!(serde_json::to_value(&root).unwrap(), before);
    assert_eq!(root.active_task_count(), 3);
    assert!(!root.closed);
    assert_eq!(fencing.active_task_count(), 1);
    assert!(!fencing.closed);
    assert!(fencing.close().unwrap().quiescence_achieved);
    assert!(fencing.is_quiescent());

    let result = root.close().unwrap();
    assert!(result.quiescence_achieved);
    assert_eq!(result.tasks_drained, 3);
    assert_eq!(result.tasks_force_terminated, 0);
    assert!(root.is_quiescent());
    assert!(root.closed);
    assert!(
        root.tasks
            .iter()
            .all(|task| task.state == TaskState::Completed)
    );
}

#[test]
fn completed_tasks_do_not_outlive_region() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-003", 42).unwrap();
    let mut root = Region::new_root(cx, 5000).unwrap();

    root.register_task("task-1").unwrap();
    root.register_task("task-2").unwrap();
    root.complete_task("task-1").unwrap();
    assert_eq!(root.tasks[0].state, TaskState::Completed);
    assert_eq!(root.tasks[1].state, TaskState::Running);
    assert_eq!(root.active_task_count(), 1);

    let result = root.close().unwrap();
    assert!(result.quiescence_achieved);
    // task-1 was already completed, task-2 was drained during close
    assert_eq!(result.tasks_drained, 2);
    assert_eq!(root.active_task_count(), 0);
    assert_eq!(root.tasks[0].state, TaskState::Completed);
    assert_eq!(root.tasks[1].state, TaskState::Completed);
}

#[test]
fn closed_region_rejects_new_tasks() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-004", 42).unwrap();
    let mut root = Region::new_root(cx, 5000).unwrap();

    root.close().unwrap();
    let before = serde_json::to_value(&root).unwrap();
    let expected = RegionError::AlreadyClosed { region_id: root.id };
    assert_eq!(root.register_task("late-task").unwrap_err(), expected);
    let err = root.open_child(RegionKind::HealthGate, 2000).unwrap_err();
    assert_eq!(err, expected);
    assert_eq!(serde_json::to_value(&root).unwrap(), before);
}

#[test]
fn double_close_rejected() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-005", 42).unwrap();
    let mut root = Region::new_root(cx, 5000).unwrap();

    root.close().unwrap();
    let err = root.close().unwrap_err();
    assert_eq!(err, RegionError::AlreadyClosed { region_id: root.id });
}

#[test]
fn quiescence_trace_is_deterministic() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-006", 42).unwrap();
    let mut root = Region::new_root(cx, 5000).unwrap();

    root.register_task("task-1").unwrap();
    let result = root.close().unwrap();

    let trace = generate_quiescence_trace(&[&root], &[&result]).unwrap();
    let expected = [
        event_codes::REGION_OPENED,
        event_codes::REGION_CLOSE_INITIATED,
        event_codes::QUIESCENCE_ACHIEVED,
    ];
    assert_eq!(trace.len(), expected.len());
    for (entry, code) in trace.iter().zip(expected) {
        assert!(entry.is_object(), "trace entry is not a JSON object");
        assert_eq!(entry["event_code"], code);
        assert_eq!(entry["region_id"], root.id.0);
        assert_eq!(entry["region_kind"], "connector_lifecycle");
        assert_eq!(entry["child_task_count"], 1);
        assert_eq!(entry["trace_id"], "trace-006");
        assert_eq!(entry["cx_id"], root.cx.cx_id);
    }
}

#[test]
fn child_region_independent_close() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-007", 42).unwrap();
    let (mut root, mut health, mut rollout, mut fencing) =
        build_lifecycle_hierarchy(cx, 5000, 2000).unwrap();

    health.register_task("check-1").unwrap();
    rollout.register_task("transition-1").unwrap();
    fencing.register_task("acquire-1").unwrap();

    let health_result = health.close().unwrap();
    assert!(health_result.quiescence_achieved);
    assert_eq!(rollout.active_task_count(), 1);
    assert_eq!(fencing.active_task_count(), 1);

    let rollout_result = rollout.close().unwrap();
    assert!(rollout_result.quiescence_achieved);
    assert_eq!(fencing.active_task_count(), 1);

    let fencing_result = fencing.close().unwrap();
    assert!(fencing_result.quiescence_achieved);
    assert!(!root.closed);
    assert!(root.close().unwrap().quiescence_achieved);
}

#[test]
fn region_event_codes_stable() {
    assert_eq!(event_codes::REGION_OPENED, "RGN-001");
    assert_eq!(event_codes::REGION_CLOSE_INITIATED, "RGN-002");
    assert_eq!(event_codes::QUIESCENCE_ACHIEVED, "RGN-003");
    assert_eq!(event_codes::CHILD_FORCE_TERMINATED, "RGN-004");
    assert_eq!(event_codes::QUIESCENCE_TIMEOUT, "RGN-005");
}

#[test]
fn region_serde_roundtrip() {
    let cx = ControlPlaneCx::new_root("test-conn", "trace-008", 42).unwrap();
    let mut root = Region::new_root(cx, 5000).unwrap();
    root.register_task("retained").unwrap();
    let json = serde_json::to_string(&root).unwrap();
    let mut parsed: Region = serde_json::from_str(&json).unwrap();
    assert_eq!(root.kind, parsed.kind);
    assert_eq!(root.connector_id, parsed.connector_id);
    assert_eq!(root.quiescence_budget_ms, parsed.quiescence_budget_ms);
    assert_eq!(root.cx, parsed.cx);
    assert_eq!(parsed.tasks[0].task_id, "retained");
    assert_eq!(parsed.active_task_count(), 1);
    assert_eq!(parsed.close().unwrap().tasks_drained, 1);
    assert_eq!(parsed.tasks[0].state, TaskState::Completed);
}
