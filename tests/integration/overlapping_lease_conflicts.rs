//! Integration tests for bd-8uvb: Overlapping-lease conflict policy.

use frankenengine_node::connector::lease_conflict::*;

fn lease(
    id: &str,
    resource: &str,
    purpose: &str,
    granted: u64,
    ttl: u64,
    tier: &str,
) -> ActiveLease {
    ActiveLease {
        lease_id: id.into(),
        holder: format!("h-{id}"),
        resource: resource.into(),
        purpose: purpose.into(),
        granted_at: granted,
        expires_at: granted + ttl,
        tier: tier.into(),
    }
}

#[test]
fn inv_olc_deterministic() {
    let leases = [
        lease("l1", "r", "Operation", 100, 60, "Standard"),
        lease("l2", "r", "Operation", 110, 60, "Standard"),
    ];
    let policy = ConflictPolicy::default_policy();
    let reversed = [leases[1].clone(), leases[0].clone()];
    // Repeat the same query, then reverse the order of the lease records.
    for input in [&leases, &leases, &reversed] {
        let (resolutions, logs, errors) =
            process_conflicts(input, "r", 120, &policy, "tr", "a", "ts");
        assert!(errors.is_empty());
        assert_eq!(resolutions.len(), 1);
        assert_eq!(resolutions[0].winner, "l1", "INV-OLC-DETERMINISTIC");
        assert_eq!(resolutions[0].loser, "l2");
        assert_eq!(resolutions[0].rule_applied, "earliest_grant");
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].entry_id, "fork-177f515ad3a5e60b");
    }
}

#[test]
fn inv_olc_dangerous_halt() {
    let leases = [
        lease("l1", "r", "Operation", 100, 60, "Dangerous"),
        lease("l2", "r", "StateWrite", 110, 60, "Standard"),
    ];
    let policy = ConflictPolicy::default_policy();
    let (resolutions, logs, errors) =
        process_conflicts(&leases, "r", 120, &policy, "tr", "a", "ts");
    assert!(resolutions.is_empty(), "INV-OLC-DANGEROUS-HALT");
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code(), "OLC_DANGEROUS_HALT");
    assert_eq!(logs.len(), 1);
    assert!(logs[0].halted);
    assert_eq!(logs[0].resolution_winner, "none");
    assert_eq!(logs[0].resolution_rule, "dangerous_halt");
}

#[test]
fn inv_olc_fork_log() {
    let leases = [
        lease("l1", "r", "Operation", 100, 60, "Standard"),
        lease("l2", "r", "StateWrite", 110, 60, "Standard"),
    ];
    let policy = ConflictPolicy::default_policy();
    let (resolutions, logs, errors) = process_conflicts(
        &leases,
        "r",
        120,
        &policy,
        "trace-x",
        "action-y",
        "2026-01-01",
    );
    assert!(errors.is_empty());
    assert_eq!(resolutions.len(), 1);
    assert_eq!(resolutions[0].winner, "l2");
    assert_eq!(logs.len(), 1, "INV-OLC-FORK-LOG: must produce a log entry");
    let log = &logs[0];
    assert_eq!(log.trace_id, "trace-x");
    assert_eq!(log.action_id, "action-y");
    assert_eq!(log.timestamp, "2026-01-01");
    assert_eq!(log.resource, "r");
    assert_eq!(log.conflict_lease_a, "l1");
    assert_eq!(log.conflict_lease_b, "l2");
    assert_eq!((log.overlap_start, log.overlap_end), (110, 160));
    assert_eq!(log.resolution_winner, "l2");
    assert_eq!(log.resolution_rule, "purpose_priority");
    assert!(!log.halted);
    // Independent SHA-256 vector over the length-prefixed identity and action.
    assert_eq!(log.entry_id, "fork-84578ec897882291");
}

#[test]
fn inv_olc_classified() {
    let mut leases = [
        lease("l1", "r", "Operation", 100, 60, "Dangerous"),
        lease("l2", "r", "Operation", 110, 60, "Standard"),
    ];
    let policy = ConflictPolicy::default_policy();
    let (_, _, errors) = process_conflicts(&leases, "r", 120, &policy, "tr", "a", "ts");
    assert_eq!(errors.len(), 1, "INV-OLC-CLASSIFIED");
    assert_eq!(errors[0].code(), "OLC_DANGEROUS_HALT");

    leases[0].tier = "Standard".into();
    let conflicts = detect_conflicts(&leases, "r", 120);
    assert_eq!(conflicts.len(), 1);
    let missing = resolve_conflict(&conflicts[0], &policy, &leases[..1]).unwrap_err();
    assert_eq!(missing.code(), "OLC_NO_WINNER");

    let (_, logs, errors) = process_conflicts(&leases, "r", 120, &policy, " ", "a", "ts");
    assert!(logs.is_empty());
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code(), "OLC_FORK_LOG_INCOMPLETE");
    assert!(matches!(
        &errors[0],
        ConflictError::ForkLogIncomplete { field } if field == "trace_id"
    ));

    leases[1].lease_id = "l1".into();
    let (resolutions, _, errors) = process_conflicts(&leases, "r", 120, &policy, "tr", "a", "ts");
    assert!(resolutions.is_empty());
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code(), "OLC_BOTH_ACTIVE");
}

#[test]
fn purpose_priority_migration_wins() {
    let leases = [
        lease("l1", "r", "Operation", 100, 60, "Risky"),
        lease("l2", "r", "MigrationHandoff", 110, 60, "Risky"),
    ];
    for halt_on_dangerous in [true, false] {
        let policy = ConflictPolicy {
            halt_on_dangerous,
            ..ConflictPolicy::default_policy()
        };
        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy, "tr", "a", "ts");
        assert!(errors.is_empty());
        assert_eq!(resolutions.len(), 1);
        assert_eq!(resolutions[0].winner, "l2");
        assert_eq!(resolutions[0].loser, "l1");
        assert_eq!(resolutions[0].rule_applied, "purpose_priority");
        assert_eq!(logs.len(), 1);
        assert!(!logs[0].halted);
    }
}

#[test]
fn no_conflict_no_logs() {
    let leases = [
        lease("l1", "r", "Operation", 100, 50, "Standard"),
        lease("l2", "r", "Operation", 200, 50, "Standard"),
        lease("adjacent", "r", "StateWrite", 150, 50, "Risky"),
        lease("other", "s", "MigrationHandoff", 100, 200, "Dangerous"),
    ];
    let policy = ConflictPolicy::default_policy();
    for now in [100, 149, 150, 200, 210, 250] {
        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", now, &policy, "tr", "a", "ts");
        assert!(resolutions.is_empty());
        assert!(logs.is_empty());
        assert!(errors.is_empty());
    }
}
