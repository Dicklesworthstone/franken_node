#[path = "../src/tools/compatibility_regression_dashboard.rs"]
mod compatibility_regression_dashboard;

use compatibility_regression_dashboard::{
    DASHBOARD_EVENT_CODE, DashboardError, FixtureObservation, FixtureResult, FixtureStatus,
    POLICY_DASHBOARD_SCHEMA_VERSION, PolicyDashboardInput, TrendSnapshot, build_dashboard,
    build_dashboard_at, build_multi_policy_dashboard, build_policy_dashboard_view,
    ceil_pct_threshold, dashboard_from_corpus_report, fixtures_from_corpus_report, to_json_value,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TS: &str = "2026-05-13T04:50:00Z";

#[test]
fn rust_dashboard_generates_schema_backed_views_from_corpus_report() -> TestResult {
    let report = read_corpus_report()?;
    let fixtures = fixtures_from_corpus_report(&report)?;
    let live_timestamp_dashboard = build_dashboard(&fixtures, &[])?;
    let dashboard = dashboard_from_corpus_report(&report, &[], TS)?;
    let json = to_json_value(&dashboard)?;
    let expected_passing = report
        .pointer("/totals/passed_test_cases")
        .and_then(Value::as_u64)
        .ok_or("corpus report must declare totals.passed_test_cases")?;
    let expected_failing = report
        .pointer("/totals/failed_test_cases")
        .and_then(Value::as_u64)
        .ok_or("corpus report must declare totals.failed_test_cases")?;

    assert_eq!(DASHBOARD_EVENT_CODE, "DASH-RUST-001");
    assert_eq!(live_timestamp_dashboard.schema_version, "1.0");
    assert_eq!(dashboard.schema_version, "1.0");
    assert_eq!(dashboard.overall.total_behaviors, 560);
    assert_eq!(dashboard.overall.tested, 560);
    assert_eq!(dashboard.overall.passing, expected_passing);
    assert_eq!(dashboard.overall.failing, expected_failing);
    assert_eq!(
        json.get("schema_version").and_then(Value::as_str),
        Some("1.0")
    );
    assert!(json.get("overall").is_some());
    assert!(json.get("by_family").and_then(Value::as_array).is_some());
    assert!(json.get("by_band").and_then(Value::as_array).is_some());
    assert!(json.get("regressions").and_then(Value::as_array).is_some());

    let families = json
        .get("by_family")
        .and_then(Value::as_array)
        .ok_or("dashboard by_family must be an array")?;
    assert!(families.iter().any(|family| {
        family.get("family").and_then(Value::as_str) == Some("stream")
            && family.get("total_behaviors").and_then(Value::as_u64) == Some(65)
    }));

    let bands = json
        .get("by_band")
        .and_then(Value::as_array)
        .ok_or("dashboard by_band must be an array")?;
    assert!(bands.iter().any(|band| {
        band.get("band").and_then(Value::as_str) == Some("core")
            && band.get("target").and_then(Value::as_f64) == Some(1.0)
    }));

    Ok(())
}

#[test]
fn rust_dashboard_detects_pass_to_fail_regressions() -> TestResult {
    let previous = vec![
        fixture("tc::fs::read", "fs", "core", FixtureStatus::Pass)?,
        fixture(
            "tc::http::headers",
            "http",
            "high-value",
            FixtureStatus::Pass,
        )?,
    ];
    let current = vec![
        fixture("tc::fs::read", "fs", "core", FixtureStatus::Fail)?,
        fixture(
            "tc::http::headers",
            "http",
            "high-value",
            FixtureStatus::Pass,
        )?,
    ];

    let dashboard = build_dashboard_at(&current, &previous, TS)?;

    assert_eq!(dashboard.regressions.len(), 1);
    assert_eq!(dashboard.regressions[0].fixture_id, "tc::fs::read");
    assert_eq!(dashboard.regressions[0].previously, "pass");
    assert_eq!(dashboard.regressions[0].now, "fail");

    Ok(())
}

#[test]
fn rust_dashboard_rejects_malformed_corpus_rows() {
    let report = serde_json::json!({
        "per_test_results": [
            {"test_id": "tc::fs::read", "api_family": "fs", "band": "core", "status": "flaky"}
        ]
    });

    assert!(matches!(
        fixtures_from_corpus_report(&report),
        Err(DashboardError::InvalidField { field, .. }) if field == "status"
    ));
}

fn read_corpus_report() -> TestResult<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("artifacts/13/compatibility_corpus_results.json");
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

fn fixture(
    fixture_id: &str,
    api_family: &str,
    band: &str,
    status: FixtureStatus,
) -> Result<FixtureResult, DashboardError> {
    FixtureResult::new(fixture_id, api_family, band, status)
}

fn ref_versions() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("bun".to_string(), "1.4.4".to_string()),
        ("node".to_string(), "v26.3.0".to_string()),
    ])
}

fn make_1046_cut_observations(
    core_child_process_fail: u64,
    hv_child_process_fail: u64,
    edge_child_process_fail: u64,
    core_crypto_fail: u64,
    extra_core_fs_fail: u64,
) -> Result<Vec<FixtureObservation>, DashboardError> {
    let mut obs = Vec::with_capacity(1046);
    let mut push_group =
        |fam: &str, band: &str, total: u64, failing: u64| -> Result<(), DashboardError> {
            for i in 0..total {
                let status = if i < failing {
                    FixtureStatus::Fail
                } else {
                    FixtureStatus::Pass
                };
                let id = format!("tc::{fam}::{band}::{i:04}");
                obs.push(FixtureObservation::from_result(
                    fixture(&id, fam, band, status)?,
                    None,
                    None,
                ));
            }
            Ok(())
        };

    // Exact 1046-case band totals: core=571, high-value=377, edge=98
    // child_process: 29 core, 16 high-value, 5 edge (= 50)
    push_group("child_process", "core", 29, core_child_process_fail)?;
    push_group("child_process", "high-value", 16, hv_child_process_fail)?;
    push_group("child_process", "edge", 5, edge_child_process_fail)?;
    // crypto: 45 core, 23 high-value, 7 edge (= 75)
    push_group("crypto", "core", 45, core_crypto_fail)?;
    push_group("crypto", "high-value", 23, 0)?;
    push_group("crypto", "edge", 7, 0)?;
    // fs + remaining families (497 core, 338 high-value, 86 edge => total 571 core, 377 hv, 98 edge = 1046)
    push_group("fs", "core", 497, extra_core_fs_fail)?;
    push_group("http", "high-value", 338, 0)?;
    push_group("url", "edge", 86, 0)?;
    assert_eq!(obs.len(), 1046);
    Ok(obs)
}

#[test]
fn ceiling_thresholds_match_1046_case_integer_cut() {
    assert_eq!(ceil_pct_threshold(1046, 95), 994);
    assert_eq!(ceil_pct_threshold(571, 99), 566);
    assert_eq!(ceil_pct_threshold(571, 100), 571);
    assert_eq!(ceil_pct_threshold(377, 95), 359);
    assert_eq!(ceil_pct_threshold(98, 90), 89);
    assert_eq!(ceil_pct_threshold(50, 80), 40);
}

#[test]
fn overlapping_floors_reconcile_legacy_risky_38_l1_and_42_joint_minimum_and_preserve_balanced_strict_denominators()
-> TestResult {
    // Legacy-risky: 538/571 core (33 core losses: 29 child_process + 4 crypto),
    // 2/50 child_process (29 core fail + 16 hv fail + 3 edge fail = 48 fail, 2 pass),
    // high-value = 361/377 or with 9 extra hv fails -> 352/377 (deficit = 7).
    // Here child_process has 16 hv fails => hv passing = 361 (0 deficit) unless 9 more hv fail;
    // test exact scenario where 25 hv fail total (16 child_process + 9 other -> 352/377, deficit=7).
    let mut legacy_obs = make_1046_cut_observations(29, 16, 3, 4, 0)?;
    // Mark 9 http high-value fixtures failing so high-value = 352/377 (deficit = 7 vs 359 ceiling)
    let mut marked_hv = 0;
    for item in &mut legacy_obs {
        if item.api_family == "http" && item.band == "high-value" && marked_hv < 9 {
            item.status = FixtureStatus::Fail;
            marked_hv += 1;
        }
    }

    let legacy_view = build_policy_dashboard_view(PolicyDashboardInput {
        policy_mode: "legacy-risky",
        corpus_version: "compat-corpus-1046",
        reference_runtime_versions: ref_versions(),
        observations: &legacy_obs,
        previous: &[],
        history: &[],
        apis_below_fixture_floor: vec!["compat:http:createServer".to_string()],
        timestamp: TS.to_string(),
    })?;

    assert_eq!(legacy_view.raw_counts.total, 1046);
    assert_eq!(legacy_view.l1_floors.core.total, 571);
    assert_eq!(legacy_view.l1_floors.core.passing, 538);
    assert_eq!(legacy_view.l1_floors.core.required_min_passing, 566);
    assert_eq!(legacy_view.l1_floors.core.deficit, 28);
    assert_eq!(legacy_view.dashboard_core_100.core_losses, 33);
    assert!(!legacy_view.dashboard_core_100.core_100_passed);
    assert!(!legacy_view.dashboard_core_100.contract_passed);
    assert_eq!(legacy_view.l1_floors.high_value.deficit, 7);
    assert_eq!(
        legacy_view
            .overlapping_gains
            .family_deficits
            .get("child_process"),
        Some(&38)
    );
    assert_eq!(
        legacy_view
            .overlapping_gains
            .min_targeted_l1_gains_no_regression,
        38
    );
    assert_eq!(
        legacy_view
            .overlapping_gains
            .non_core_family_additional_gains_for_joint,
        9
    );
    assert_eq!(
        legacy_view
            .overlapping_gains
            .high_value_additional_gains_required,
        7
    );
    assert_eq!(
        legacy_view
            .overlapping_gains
            .min_joint_gains_l1_plus_core100_no_regression,
        42
    );
    assert!(!legacy_view.overlapping_gains.gains_inferred);

    // Balanced (85 core losses => 486/571) and Strict (130 core losses => 441/571)
    let balanced_obs = make_1046_cut_observations(29, 16, 3, 4, 52)?;
    let strict_obs = make_1046_cut_observations(29, 16, 3, 4, 97)?;
    let balanced_view = build_policy_dashboard_view(PolicyDashboardInput {
        policy_mode: "balanced",
        corpus_version: "compat-corpus-1046",
        reference_runtime_versions: ref_versions(),
        observations: &balanced_obs,
        previous: &[],
        history: &[],
        apis_below_fixture_floor: vec![],
        timestamp: TS.to_string(),
    })?;
    let strict_view = build_policy_dashboard_view(PolicyDashboardInput {
        policy_mode: "strict",
        corpus_version: "compat-corpus-1046",
        reference_runtime_versions: ref_versions(),
        observations: &strict_obs,
        previous: &[],
        history: &[],
        apis_below_fixture_floor: vec![],
        timestamp: TS.to_string(),
    })?;

    assert_eq!(balanced_view.dashboard_core_100.core_losses, 85);
    assert_eq!(balanced_view.l1_floors.core.passing, 486);
    assert_eq!(strict_view.dashboard_core_100.core_losses, 130);
    assert_eq!(strict_view.l1_floors.core.passing, 441);

    let multi = build_multi_policy_dashboard(
        "compat-corpus-1046",
        TS,
        vec![legacy_view, balanced_view, strict_view],
    )?;
    assert_eq!(multi.schema_version, POLICY_DASHBOARD_SCHEMA_VERSION);
    assert_eq!(multi.policies.len(), 3);
    assert!(multi.dashboard_digest.starts_with("sha256:"));
    assert_eq!(
        multi.policies["balanced"].dashboard_core_100.core_losses,
        85
    );
    assert_eq!(multi.policies["strict"].dashboard_core_100.core_losses, 130);
    Ok(())
}

#[test]
fn trends_filter_incomparable_snapshots_and_preserve_raw_skips_and_first_failures() -> TestResult {
    let obs = vec![
        FixtureObservation::from_result(
            fixture("tc::fs::0001", "fs", "core", FixtureStatus::Pass)?,
            None,
            None,
        ),
        FixtureObservation::from_result(
            fixture("tc::fs::0002", "fs", "core", FixtureStatus::Fail)?,
            None,
            Some("2026-05-01T00:00:00Z".to_string()),
        ),
        FixtureObservation::from_result(
            fixture("tc::fs::0003", "fs", "core", FixtureStatus::Error)?,
            None,
            None,
        ),
        FixtureObservation::from_result(
            fixture("tc::fs::0004", "fs", "core", FixtureStatus::Skip)?,
            Some("apparmor_bwrap_unavailable".to_string()),
            None,
        ),
    ];

    let history = vec![
        TrendSnapshot {
            timestamp: "2026-05-10T00:00:00Z".to_string(),
            policy_mode: "balanced".to_string(),
            corpus_version: "compat-corpus-v2".to_string(),
            reference_runtime_versions: ref_versions(),
            passing: 2,
            total: 4,
        },
        TrendSnapshot {
            timestamp: "2026-04-20T00:00:00Z".to_string(),
            policy_mode: "balanced".to_string(),
            corpus_version: "compat-corpus-v2".to_string(),
            reference_runtime_versions: ref_versions(),
            passing: 1,
            total: 4,
        },
        // Incomparable policy -> must be skipped from balanced trends!
        TrendSnapshot {
            timestamp: "2026-05-12T00:00:00Z".to_string(),
            policy_mode: "legacy-risky".to_string(),
            corpus_version: "compat-corpus-v2".to_string(),
            reference_runtime_versions: ref_versions(),
            passing: 4,
            total: 4,
        },
    ];

    let view = build_policy_dashboard_view(PolicyDashboardInput {
        policy_mode: "balanced",
        corpus_version: "compat-corpus-v2",
        reference_runtime_versions: ref_versions(),
        observations: &obs,
        previous: &[],
        history: &history,
        apis_below_fixture_floor: vec![],
        timestamp: TS.to_string(),
    })?;

    assert_eq!(view.raw_counts.passed, 1);
    assert_eq!(view.raw_counts.failed, 1);
    assert_eq!(view.raw_counts.errored, 1);
    assert_eq!(view.raw_counts.skipped, 1);
    assert_eq!(
        view.raw_counts
            .missing_or_skipped_reasons
            .get("apparmor_bwrap_unavailable"),
        Some(&1)
    );
    assert_eq!(view.trend_7d.comparable_points, 2);
    assert_eq!(view.trend_7d.skipped_incomparable_points, 1);
    assert_eq!(view.trend_30d.comparable_points, 3);
    assert_eq!(view.trend_30d.skipped_incomparable_points, 1);

    let persisted = view
        .first_failures
        .iter()
        .find(|f| f.fixture_id == "tc::fs::0002")
        .ok_or("missing first failure record")?;
    assert_eq!(persisted.first_failed, "2026-05-01T00:00:00Z");

    // Unsupported policy fails closed
    assert!(matches!(
        build_policy_dashboard_view(PolicyDashboardInput {
            policy_mode: "unknown-policy",
            corpus_version: "compat-corpus-v2",
            reference_runtime_versions: ref_versions(),
            observations: &obs,
            previous: &[],
            history: &[],
            apis_below_fixture_floor: vec![],
            timestamp: TS.to_string(),
        }),
        Err(DashboardError::InvalidField {
            field: "policy_mode",
            ..
        })
    ));
    Ok(())
}
