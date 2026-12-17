//! Conformance tests for bd-8vby: Device profile registry and placement policy.

use frankenengine_node::connector::device_profile::*;

fn prof(id: &str, caps: &[&str], region: &str, tier: &str, registered: u64) -> DeviceProfile {
    DeviceProfile {
        device_id: id.into(),
        capabilities: caps.iter().map(|c| c.to_string()).collect(),
        region: region.into(),
        tier: tier.into(),
        registered_at: registered,
        schema_version: 1,
    }
}

fn constraint(caps: &[&str], region: &str, min_tier: &str) -> PlacementConstraint {
    PlacementConstraint {
        required_capabilities: caps.iter().map(|c| c.to_string()).collect(),
        preferred_region: region.into(),
        min_tier: min_tier.into(),
        max_latency_ms: 100,
    }
}

#[test]
fn inv_dpr_schema_rejects_invalid() {
    let mut reg = DeviceProfileRegistry::new();
    let bad = DeviceProfile {
        device_id: "".into(),
        capabilities: vec![],
        region: "".into(),
        tier: "".into(),
        registered_at: 0,
        schema_version: 0,
    };
    let err = reg.register(bad).unwrap_err();
    assert_eq!(err.code(), "DPR_SCHEMA_INVALID", "INV-DPR-SCHEMA violated");
}

#[test]
fn inv_dpr_freshness_excludes_stale() {
    let mut reg = DeviceProfileRegistry::new();
    reg.register(prof("d1", &["gpu"], "us", "Standard", 100))
        .unwrap();
    let policy = PlacementPolicy {
        constraints: vec![constraint(&["gpu"], "", "")],
        freshness_max_age_secs: 50,
        trace_id: "tr".into(),
    };
    // now=200, registered=100 → age=100 > 50
    let err = reg.evaluate_placement(&policy, 200, "ts").unwrap_err();
    assert_eq!(err.code(), "DPR_NO_MATCH", "INV-DPR-FRESHNESS violated");
    assert!(reg.evaluate_placement(&policy, 149, "ts").is_ok());
    assert_eq!(
        reg.evaluate_placement(&policy, 150, "ts").unwrap_err(),
        RegistryError::NoMatch
    );
}

#[test]
fn inv_dpr_deterministic() {
    let mut reg = DeviceProfileRegistry::new();
    let profiles = [
        prof("d3", &["gpu"], "ap", "Standard", 100),
        prof("d4", &["gpu"], "us", "Standard", 100),
        prof("d5", &["cpu"], "us", "Standard", 100),
        prof("d2", &["gpu"], "eu", "Standard", 100),
        prof("d6", &["gpu"], "us", "Standard", 0),
        prof("d1", &["gpu"], "us", "Standard", 100),
    ];
    for profile in &profiles {
        reg.register(profile.clone()).unwrap();
    }
    let policy = PlacementPolicy {
        constraints: vec![constraint(&["gpu"], "us", "")],
        freshness_max_age_secs: 3600,
        trace_id: "tr".into(),
    };
    let r1 = reg.evaluate_placement(&policy, 3600, "ts").unwrap();
    let r2 = reg.evaluate_placement(&policy, 3600, "ts").unwrap();
    let ids1: Vec<&str> = r1.matched.iter().map(|m| m.device_id.as_str()).collect();
    let ids2: Vec<&str> = r2.matched.iter().map(|m| m.device_id.as_str()).collect();
    assert_eq!(ids1, ids2, "INV-DPR-DETERMINISTIC violated");
    assert_eq!(ids1, ["d1", "d4", "d2", "d3"]);

    let mut reversed = DeviceProfileRegistry::new();
    for profile in profiles.into_iter().rev() {
        reversed.register(profile).unwrap();
    }
    let r3 = reversed.evaluate_placement(&policy, 3600, "ts").unwrap();
    for result in [r1, r2, r3] {
        let ranked: Vec<_> = result
            .matched
            .iter()
            .map(|m| (m.device_id.as_str(), m.score))
            .collect();
        assert_eq!(ranked, [("d1", 11), ("d4", 11), ("d2", 1), ("d3", 1)]);
        assert_eq!(result.rejected.len(), 2);
        assert_eq!(result.rejected[0].device_id, "d5");
        assert_eq!(result.rejected[0].reason, "missing_capabilities");
        assert_eq!(result.rejected[1].device_id, "d6");
        assert_eq!(result.rejected[1].reason, "stale: age 3600s >= max 3600s");
    }
}

#[test]
fn inv_dpr_reject_invalid_constraint() {
    let reg = DeviceProfileRegistry::new();
    let policy = PlacementPolicy {
        constraints: vec![],
        freshness_max_age_secs: 3600,
        trace_id: "tr".into(),
    };
    let err = reg.evaluate_placement(&policy, 200, "ts").unwrap_err();
    assert_eq!(
        err.code(),
        "DPR_INVALID_CONSTRAINT",
        "INV-DPR-REJECT-INVALID violated"
    );
}
