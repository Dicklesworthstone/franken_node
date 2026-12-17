//! Integration tests for adaptive multi-rail isolation mesh (bd-gad3).

use frankenengine_node::security::isolation_rail_router::mesh::*;

fn untrusted_workload(id: &str) -> Workload {
    Workload {
        id: id.to_string(),
        trust_profile: TrustProfile::Untrusted,
        latency_sensitive: false,
        latency_budget_us: 10_000,
    }
}

fn latency_sensitive_workload(id: &str, budget_us: u64) -> Workload {
    Workload {
        id: id.to_string(),
        trust_profile: TrustProfile::Verified,
        latency_sensitive: true,
        latency_budget_us: budget_us,
    }
}

// --- Assignment ---

#[test]
fn assign_and_retrieve_placement() {
    let mut router = RailRouter::default_router();
    let wl = untrusted_workload("wl-int-1");
    let p = router.assign_workload(&wl).unwrap();
    assert_eq!(p.rail, IsolationRail::Standard);
    let retrieved = router.get_placement("wl-int-1").unwrap();
    assert_eq!(retrieved.rail, IsolationRail::Standard);
}

#[test]
fn trust_profiles_map_to_correct_rails() {
    let mut router = RailRouter::default_router();
    let profiles = [
        (
            "w-untrusted",
            TrustProfile::Untrusted,
            IsolationRail::Standard,
        ),
        (
            "w-verified",
            TrustProfile::Verified,
            IsolationRail::Elevated,
        ),
        (
            "w-ha",
            TrustProfile::HighAssurance,
            IsolationRail::HighAssurance,
        ),
        (
            "w-crit",
            TrustProfile::PlatformCritical,
            IsolationRail::Critical,
        ),
    ];
    for (id, trust, expected_rail) in &profiles {
        let wl = Workload {
            id: id.to_string(),
            trust_profile: *trust,
            latency_sensitive: false,
            latency_budget_us: 10_000,
        };
        let p = router.assign_workload(&wl).unwrap();
        assert_eq!(
            p.rail, *expected_rail,
            "profile {:?} should map to {}",
            trust, expected_rail
        );
    }
}

// --- Hot elevation end-to-end ---

#[test]
fn full_elevation_chain_standard_to_critical() {
    let mut router = RailRouter::default_router();
    let wl = untrusted_workload("wl-chain");
    router.assign_workload(&wl).unwrap();

    let p1 = router
        .hot_elevate("wl-chain", IsolationRail::Elevated)
        .unwrap();
    assert_eq!(p1.rail, IsolationRail::Elevated);
    assert_eq!(p1.elevation_count, 1);

    let p2 = router
        .hot_elevate("wl-chain", IsolationRail::HighAssurance)
        .unwrap();
    assert_eq!(p2.rail, IsolationRail::HighAssurance);
    assert_eq!(p2.elevation_count, 2);

    let p3 = router
        .hot_elevate("wl-chain", IsolationRail::Critical)
        .unwrap();
    assert_eq!(p3.rail, IsolationRail::Critical);
    assert_eq!(p3.elevation_count, 3);
}

#[test]
fn elevation_denied_on_downgrade_attempt() {
    let mut router = RailRouter::default_router();
    let wl = Workload {
        id: "wl-nodown".to_string(),
        trust_profile: TrustProfile::HighAssurance,
        latency_sensitive: false,
        latency_budget_us: 10_000,
    };
    router.assign_workload(&wl).unwrap();
    let err = router
        .hot_elevate("wl-nodown", IsolationRail::Standard)
        .unwrap_err();
    assert!(matches!(err, RailRouterError::ElevationDenied { .. }));
    // Workload remains on its original rail (fail-safe)
    assert_eq!(
        router.get_placement("wl-nodown").unwrap().rail,
        IsolationRail::HighAssurance
    );
}

#[test]
fn policy_continuity_verified_on_elevation() {
    let mut router = RailRouter::default_router();
    let wl = untrusted_workload("wl-policy");
    router.assign_workload(&wl).unwrap();
    router
        .hot_elevate("wl-policy", IsolationRail::Critical)
        .unwrap();

    let policy_events: Vec<_> = router
        .events()
        .iter()
        .filter(|e| e.event_code == ISOLATION_POLICY_PRESERVED)
        .collect();
    assert_eq!(policy_events.len(), 1);
}

// --- Budget enforcement ---

#[test]
fn latency_budget_enforcement() {
    let mut router = RailRouter::default_router();
    let wl = latency_sensitive_workload("wl-budget", 1_000);
    router.assign_workload(&wl).unwrap();

    // Within budget
    let p = router.record_latency("wl-budget", 500).unwrap();
    assert_eq!(p.remaining_budget_us(), 500);

    // Exceeds budget
    let err = router.record_latency("wl-budget", 600).unwrap_err();
    assert!(matches!(err, RailRouterError::BudgetExceeded { .. }));
}

// --- Event audit trail ---

#[test]
fn event_trail_captures_full_lifecycle() {
    let mut router = RailRouter::default_router();
    let wl = untrusted_workload("wl-trail");
    router.assign_workload(&wl).unwrap();
    router
        .hot_elevate("wl-trail", IsolationRail::Elevated)
        .unwrap();
    router.record_latency("wl-trail", 100).unwrap();

    let codes: Vec<&str> = router
        .events()
        .iter()
        .map(|e| e.event_code.as_str())
        .collect();
    assert_eq!(
        codes,
        vec![
            ISOLATION_RAIL_ASSIGNED,
            ISOLATION_ELEVATION_START,
            ISOLATION_POLICY_PRESERVED,
            ISOLATION_ELEVATION_COMPLETE,
            ISOLATION_BUDGET_CHECK,
        ]
    );
}

// --- Mesh profile report ---

#[test]
fn mesh_profile_report_reflects_state() {
    let mut router = RailRouter::default_router();
    let wl = untrusted_workload("wl-rpt");
    router.assign_workload(&wl).unwrap();
    let report = router.mesh_profile_report();
    assert_eq!(report.total_rails, 4);
    assert_eq!(report.total_workloads, 1);
    assert!(report.policy_continuity_enforced);
    assert!(report.hot_elevation_only_stricter);
    assert!(report.budget_bound_enforced);
    assert!(report.fail_safe_on_error);
}

// --- Default mesh policy continuity ---

#[test]
fn default_mesh_policies_are_monotonically_inclusive() {
    let config = MeshConfig::default_mesh();
    let rails = &config.available_rails;
    for i in 0..rails.len() - 1 {
        let current = &config.rail_policies[&rails[i]];
        let next = &config.rail_policies[&rails[i + 1]];
        assert!(
            current.is_subset_of(next).is_ok(),
            "policy continuity broken: {} -> {}",
            rails[i],
            rails[i + 1]
        );
    }
}

#[test]
fn rejected_transition_preserves_live_capacity_and_remaining_budget() {
    let mut config = MeshConfig::default_mesh();
    let critical = config
        .rail_policies
        .get_mut(&IsolationRail::Critical)
        .unwrap();
    critical.capacity = 1;
    critical.latency_overhead_us = 60;
    let mut router = RailRouter::new(config).unwrap();
    router
        .assign_workload(&untrusted_workload("owner"))
        .unwrap();
    router
        .hot_elevate("owner", IsolationRail::Critical)
        .unwrap();
    router
        .assign_workload(&latency_sensitive_workload("waiting", 80))
        .unwrap();
    let before = router.record_latency("waiting", 20).unwrap();
    let occupied = router.runtime_mesh().rail_states().clone();
    assert!(matches!(
        router.hot_elevate("waiting", IsolationRail::Critical),
        Err(RailRouterError::WorkloadRejected { .. })
    ));
    assert_eq!(router.get_placement("waiting"), Some(before));
    assert_eq!(router.runtime_mesh().rail_states(), &occupied);
    assert_eq!(
        router.events().last().unwrap().event_code,
        ISOLATION_ELEVATION_START
    );

    router.remove_workload("owner").unwrap();
    let placed = router
        .hot_elevate("waiting", IsolationRail::Critical)
        .unwrap();
    assert_eq!(placed.remaining_budget_us(), 0);
    assert_eq!(placed.elevation_count, 1);
    let mesh = router.runtime_mesh();
    assert_eq!(mesh.rail_states()["Critical"].active_count, 1);
    assert_eq!(mesh.rail_states()["Elevated"].active_count, 0);
    let history = &mesh.workloads()["waiting"].elevation_history;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].from_rail_id, "Elevated");
    assert_eq!(history[0].to_rail_id, "Critical");
    let report = router.mesh_profile_report();
    assert_eq!(report.total_workloads, 1);
    assert_eq!(report.rail_counts["Critical"], 1);
    assert!(report.fail_safe_on_error);
    assert!(report.policy_continuity_enforced);
}

#[test]
fn exceeding_or_overflowing_a_charge_does_not_consume_the_remaining_budget() {
    let mut router = RailRouter::default_router();
    router
        .assign_workload(&latency_sensitive_workload("metered", u64::MAX))
        .unwrap();
    let before = router.record_latency("metered", u64::MAX - 3).unwrap();
    for charge_us in [4, u64::MAX] {
        assert_eq!(
            router.record_latency("metered", charge_us),
            Err(RailRouterError::BudgetExceeded {
                remaining_us: 3,
                charge_us,
            })
        );
        assert_eq!(router.get_placement("metered"), Some(before));
    }
    let paid = router.record_latency("metered", 3).unwrap();
    assert_eq!(paid.latency_consumed_us, u64::MAX);
    assert_eq!(router.record_latency("metered", 0).unwrap(), paid);
    assert!(router.record_latency("metered", 1).is_err());
    assert!(router.record_latency("missing", 0).is_err());
}

#[test]
fn a_named_rule_with_weaker_effect_or_different_scope_cannot_authorize_elevation() {
    let source_rule = PolicyRule {
        name: "private_storage".into(),
        scope: "billing".into(),
        deny: true,
    };
    for (scope, deny) in [("audit", true), ("billing", false)] {
        let mut config = MeshConfig::default_mesh();
        config
            .rail_policies
            .get_mut(&IsolationRail::Standard)
            .unwrap()
            .rules
            .insert(source_rule.clone());
        config
            .rail_policies
            .get_mut(&IsolationRail::Elevated)
            .unwrap()
            .rules
            .insert(PolicyRule {
                name: source_rule.name.clone(),
                scope: scope.into(),
                deny,
            });
        let mut router = RailRouter::new(config).unwrap();
        let initial = router
            .assign_workload(&untrusted_workload("policy"))
            .unwrap();
        assert_eq!(
            router.hot_elevate("policy", IsolationRail::Elevated),
            Err(RailRouterError::PolicyBreak {
                missing: source_rule.clone()
            })
        );
        assert_eq!(router.get_placement("policy"), Some(initial));
        assert_eq!(
            router.runtime_mesh().rail_states()["Elevated"].active_count,
            0
        );
        assert!(
            router
                .events()
                .iter()
                .all(|e| e.event_code != ISOLATION_POLICY_PRESERVED
                    && e.event_code != ISOLATION_ELEVATION_COMPLETE)
        );
    }
}

#[test]
fn reject_absent_or_disconnected_rails_and_incomplete_baseline_rules() {
    let mut config = MeshConfig::default_mesh();
    config
        .available_rails
        .retain(|rail| *rail != IsolationRail::HighAssurance);
    config
        .partitions
        .insert((IsolationRail::Critical, IsolationRail::Standard));
    let mut router = RailRouter::new(config).unwrap();
    let mut missing = untrusted_workload("needs-higher");
    missing.trust_profile = TrustProfile::HighAssurance;
    assert!(matches!(
        router.assign_workload(&missing),
        Err(RailRouterError::RailUnavailable { .. })
    ));
    assert!(router.assign_workload(&untrusted_workload(" ")).is_err());
    let initial = router.assign_workload(&untrusted_workload("held")).unwrap();
    assert!(router.assign_workload(&untrusted_workload("held")).is_err());
    assert!(matches!(
        router.hot_elevate("held", IsolationRail::Critical),
        Err(RailRouterError::MeshPartition { .. })
    ));
    assert_eq!(router.get_placement("held"), Some(initial));
    assert_eq!(router.mesh_profile_report().total_rails, 3);

    let mut config = MeshConfig::default_mesh();
    config
        .rail_policies
        .get_mut(&IsolationRail::Elevated)
        .unwrap()
        .rules
        .retain(|rule| rule.name != "deny_network_egress");
    assert!(matches!(
        RailRouter::new(config),
        Err(RailRouterError::PolicyBreak { .. })
    ));
}
