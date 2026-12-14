//! Rust implementation of the compatibility regression dashboard contract.
//!
//! The dashboard consumes per-fixture compatibility results, aggregates them by
//! API family and compatibility band, and emits the schema-backed JSON report
//! described in `docs/COMPAT_DASHBOARD_SPEC.md`.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const DASHBOARD_SCHEMA_VERSION: &str = "1.0";
pub const POLICY_DASHBOARD_SCHEMA_VERSION: &str = "franken-node/compatibility-dashboard/v2";
pub const DASHBOARD_EVENT_CODE: &str = "DASH-RUST-001";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DashboardError {
    EmptyInput,
    DuplicateFixtureId(String),
    InvalidField { field: &'static str, reason: String },
    JsonField(String),
    CountTooLarge(&'static str),
}

impl fmt::Display for DashboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "dashboard input must contain at least one fixture"),
            Self::DuplicateFixtureId(id) => write!(f, "duplicate fixture id: {id}"),
            Self::InvalidField { field, reason } => {
                write!(f, "invalid dashboard field {field}: {reason}")
            }
            Self::JsonField(message) => write!(f, "{message}"),
            Self::CountTooLarge(label) => write!(f, "{label} does not fit in u32"),
        }
    }
}

impl std::error::Error for DashboardError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureStatus {
    Pass,
    Fail,
    Error,
    Skip,
}

impl FixtureStatus {
    pub fn parse(raw: &str) -> Result<Self, DashboardError> {
        match raw {
            "pass" => Ok(Self::Pass),
            "fail" => Ok(Self::Fail),
            "error" => Ok(Self::Error),
            "skip" => Ok(Self::Skip),
            other => Err(DashboardError::InvalidField {
                field: "status",
                reason: format!("unsupported status {other:?}"),
            }),
        }
    }

    pub fn is_tested(self) -> bool {
        !matches!(self, Self::Skip)
    }

    pub fn is_passing(self) -> bool {
        matches!(self, Self::Pass)
    }

    pub fn is_regression_from(self, previous: Self) -> bool {
        previous.is_passing() && matches!(self, Self::Fail | Self::Error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureResult {
    pub fixture_id: String,
    pub api_family: String,
    pub band: String,
    pub status: FixtureStatus,
}

impl FixtureResult {
    pub fn new(
        fixture_id: impl Into<String>,
        api_family: impl Into<String>,
        band: impl Into<String>,
        status: FixtureStatus,
    ) -> Result<Self, DashboardError> {
        let fixture_id = fixture_id.into();
        let api_family = api_family.into();
        let band = band.into();

        require_non_empty("fixture_id", &fixture_id)?;
        require_non_empty("api_family", &api_family)?;
        require_non_empty("band", &band)?;

        Ok(Self {
            fixture_id,
            api_family,
            band,
            status,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompatibilityDashboard {
    pub schema_version: String,
    pub timestamp: String,
    pub overall: OverallSummary,
    pub by_family: Vec<FamilySummary>,
    pub by_band: Vec<BandSummary>,
    pub regressions: Vec<RegressionSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverallSummary {
    pub total_behaviors: u64,
    pub tested: u64,
    pub passing: u64,
    pub failing: u64,
    pub pass_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FamilySummary {
    pub family: String,
    pub total_behaviors: u64,
    pub tested: u64,
    pub passing: u64,
    pub failing: u64,
    pub pass_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BandSummary {
    pub band: String,
    pub total_fixtures: u64,
    pub passing: u64,
    pub failing: u64,
    pub pass_rate: f64,
    pub target: f64,
    pub meets_target: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegressionSummary {
    pub fixture_id: String,
    pub band: String,
    pub previously: String,
    pub now: String,
    pub first_failed: String,
}

#[derive(Default)]
struct Accumulator {
    total_behaviors: u64,
    tested: u64,
    passing: u64,
    failing: u64,
}

impl Accumulator {
    fn record(&mut self, status: FixtureStatus) {
        self.total_behaviors = self.total_behaviors.saturating_add(1);
        if status.is_tested() {
            self.tested = self.tested.saturating_add(1);
            if status.is_passing() {
                self.passing = self.passing.saturating_add(1);
            } else {
                self.failing = self.failing.saturating_add(1);
            }
        }
    }
}

pub fn build_dashboard(
    current: &[FixtureResult],
    previous: &[FixtureResult],
) -> Result<CompatibilityDashboard, DashboardError> {
    build_dashboard_at(current, previous, Utc::now().to_rfc3339())
}

pub fn build_dashboard_at(
    current: &[FixtureResult],
    previous: &[FixtureResult],
    timestamp: impl Into<String>,
) -> Result<CompatibilityDashboard, DashboardError> {
    if current.is_empty() {
        return Err(DashboardError::EmptyInput);
    }

    let timestamp = timestamp.into();
    require_non_empty("timestamp", &timestamp)?;
    reject_duplicate_ids(current)?;

    let mut overall = Accumulator::default();
    let mut families: BTreeMap<String, Accumulator> = BTreeMap::new();
    let mut bands: BTreeMap<String, Accumulator> = BTreeMap::new();

    for fixture in current {
        overall.record(fixture.status);
        families
            .entry(fixture.api_family.clone())
            .or_default()
            .record(fixture.status);
        bands
            .entry(fixture.band.clone())
            .or_default()
            .record(fixture.status);
    }

    let previous_by_id: BTreeMap<&str, FixtureStatus> = previous
        .iter()
        .map(|fixture| (fixture.fixture_id.as_str(), fixture.status))
        .collect();
    let regressions = current
        .iter()
        .filter_map(|fixture| {
            previous_by_id
                .get(fixture.fixture_id.as_str())
                .copied()
                .filter(|previous_status| fixture.status.is_regression_from(*previous_status))
                .map(|previous_status| RegressionSummary {
                    fixture_id: fixture.fixture_id.clone(),
                    band: fixture.band.clone(),
                    previously: status_label(previous_status).to_string(),
                    now: status_label(fixture.status).to_string(),
                    first_failed: timestamp.clone(),
                })
        })
        .collect();

    Ok(CompatibilityDashboard {
        schema_version: DASHBOARD_SCHEMA_VERSION.to_string(),
        timestamp,
        overall: OverallSummary {
            total_behaviors: overall.total_behaviors,
            tested: overall.tested,
            passing: overall.passing,
            failing: overall.failing,
            pass_rate: pass_rate(overall.passing, overall.tested)?,
        },
        by_family: families
            .into_iter()
            .map(|(family, stats)| {
                Ok(FamilySummary {
                    family,
                    total_behaviors: stats.total_behaviors,
                    tested: stats.tested,
                    passing: stats.passing,
                    failing: stats.failing,
                    pass_rate: pass_rate(stats.passing, stats.tested)?,
                })
            })
            .collect::<Result<Vec<_>, DashboardError>>()?,
        by_band: bands
            .into_iter()
            .map(|(band, stats)| {
                let rate = pass_rate(stats.passing, stats.tested)?;
                let target = band_target(&band);
                Ok(BandSummary {
                    band,
                    total_fixtures: stats.total_behaviors,
                    passing: stats.passing,
                    failing: stats.failing,
                    pass_rate: rate,
                    target,
                    meets_target: rate >= target,
                })
            })
            .collect::<Result<Vec<_>, DashboardError>>()?,
        regressions,
    })
}

pub fn fixtures_from_corpus_report(
    report: &serde_json::Value,
) -> Result<Vec<FixtureResult>, DashboardError> {
    let rows = report
        .get("per_test_results")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            DashboardError::JsonField(
                "compatibility report per_test_results must be an array".into(),
            )
        })?;

    let mut fixtures = Vec::with_capacity(rows.len());
    for row in rows {
        let fixture_id = required_str(row, "test_id")?;
        let api_family = required_str(row, "api_family")?;
        let band = required_str(row, "band")?;
        let status = FixtureStatus::parse(required_str(row, "status")?)?;
        fixtures.push(FixtureResult::new(fixture_id, api_family, band, status)?);
    }
    reject_duplicate_ids(&fixtures)?;
    Ok(fixtures)
}

pub fn dashboard_from_corpus_report(
    report: &serde_json::Value,
    previous: &[FixtureResult],
    timestamp: impl Into<String>,
) -> Result<CompatibilityDashboard, DashboardError> {
    let fixtures = fixtures_from_corpus_report(report)?;
    build_dashboard_at(&fixtures, previous, timestamp)
}

pub fn to_json_value(
    dashboard: &CompatibilityDashboard,
) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::to_value(dashboard)
}

fn reject_duplicate_ids(fixtures: &[FixtureResult]) -> Result<(), DashboardError> {
    let mut seen = BTreeSet::new();
    for fixture in fixtures {
        if !seen.insert(fixture.fixture_id.as_str()) {
            return Err(DashboardError::DuplicateFixtureId(
                fixture.fixture_id.clone(),
            ));
        }
    }
    Ok(())
}

fn pass_rate(passing: u64, tested: u64) -> Result<f64, DashboardError> {
    if tested == 0 {
        return Ok(0.0);
    }
    let passing = u32::try_from(passing).map_err(|_| DashboardError::CountTooLarge("passing"))?;
    let tested = u32::try_from(tested).map_err(|_| DashboardError::CountTooLarge("tested"))?;
    Ok(f64::from(passing) / f64::from(tested))
}

fn band_target(band: &str) -> f64 {
    match band {
        "core" => 1.0,
        "high-value" => 0.95,
        "edge" => 0.90,
        "unsafe" => 0.0,
        _ => 0.80,
    }
}

fn required_str<'a>(
    row: &'a serde_json::Value,
    field: &'static str,
) -> Result<&'a str, DashboardError> {
    row.get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| DashboardError::JsonField(format!("per-test row missing {field}")))
}

fn require_non_empty(field: &'static str, value: &str) -> Result<(), DashboardError> {
    if value.trim().is_empty() {
        Err(DashboardError::InvalidField {
            field,
            reason: "value must be non-empty".to_string(),
        })
    } else {
        Ok(())
    }
}

fn status_label(status: FixtureStatus) -> &'static str {
    match status {
        FixtureStatus::Pass => "pass",
        FixtureStatus::Fail => "fail",
        FixtureStatus::Error => "error",
        FixtureStatus::Skip => "skip",
    }
}

/// Exact integer ceiling threshold: `ceil(total * pct / 100)`.
#[must_use]
pub const fn ceil_pct_threshold(total: u64, pct: u64) -> u64 {
    if total == 0 || pct == 0 {
        return 0;
    }
    total.saturating_mul(pct).saturating_add(99) / 100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureObservation {
    pub fixture_id: String,
    pub api_family: String,
    pub band: String,
    pub status: FixtureStatus,
    pub skip_or_missing_reason: Option<String>,
    pub prior_first_failed: Option<String>,
}

impl FixtureObservation {
    pub fn from_result(
        result: FixtureResult,
        skip_or_missing_reason: Option<String>,
        prior_first_failed: Option<String>,
    ) -> Self {
        Self {
            fixture_id: result.fixture_id,
            api_family: result.api_family,
            band: result.band,
            status: result.status,
            skip_or_missing_reason,
            prior_first_failed,
        }
    }

    pub fn as_fixture_result(&self) -> Result<FixtureResult, DashboardError> {
        FixtureResult::new(
            self.fixture_id.clone(),
            self.api_family.clone(),
            self.band.clone(),
            self.status,
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOutcomeCounts {
    pub total: u64,
    pub passed: u64,
    pub failed: u64,
    pub errored: u64,
    pub skipped: u64,
    pub missing_or_skipped_reasons: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorItem {
    pub scope: String,
    pub total: u64,
    pub passing: u64,
    pub required_min_passing: u64,
    pub deficit: u64,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1FloorEvaluation {
    pub overall: FloorItem,
    pub core: FloorItem,
    pub high_value: FloorItem,
    pub edge: FloorItem,
    pub families: Vec<FloorItem>,
    pub l1_passed: bool,
    pub failing_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardCore100Evaluation {
    pub core_total: u64,
    pub core_passing: u64,
    pub core_losses: u64,
    pub required_core_passing: u64,
    pub core_100_passed: bool,
    pub min_fixtures_per_api: u64,
    pub apis_below_fixture_floor: Vec<String>,
    pub contract_passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlappingFloorGains {
    pub l1_core_deficit: u64,
    pub dashboard_core_100_deficit: u64,
    pub high_value_deficit: u64,
    pub edge_deficit: u64,
    pub overall_deficit: u64,
    pub family_deficits: BTreeMap<String, u64>,
    pub min_targeted_l1_gains_no_regression: u64,
    pub min_joint_gains_l1_plus_core100_no_regression: u64,
    pub non_core_family_additional_gains_for_joint: u64,
    pub high_value_additional_gains_required: u64,
    /// Always false: arithmetic bounds never infer actual runtime gains.
    pub gains_inferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendSnapshot {
    pub timestamp: String,
    pub policy_mode: String,
    pub corpus_version: String,
    pub reference_runtime_versions: BTreeMap<String, String>,
    pub passing: u64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrendWindowSummary {
    pub window_days: u32,
    pub comparable_points: u64,
    pub skipped_incomparable_points: u64,
    pub avg_pass_rate: f64,
    pub delta_from_previous: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyDashboardView {
    pub policy_mode: String,
    pub corpus_version: String,
    pub reference_runtime_versions: BTreeMap<String, String>,
    pub dashboard_v1: CompatibilityDashboard,
    pub raw_counts: RawOutcomeCounts,
    pub l1_floors: L1FloorEvaluation,
    pub dashboard_core_100: DashboardCore100Evaluation,
    pub overlapping_gains: OverlappingFloorGains,
    pub trend_7d: TrendWindowSummary,
    pub trend_30d: TrendWindowSummary,
    pub first_failures: Vec<RegressionSummary>,
    pub view_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiPolicyCompatibilityDashboard {
    pub schema_version: String,
    pub generated_at: String,
    pub corpus_version: String,
    pub policies: BTreeMap<String, PolicyDashboardView>,
    pub dashboard_digest: String,
}

fn validate_policy_mode(policy_mode: &str) -> Result<(), DashboardError> {
    match policy_mode {
        "strict" | "balanced" | "legacy-risky" => Ok(()),
        other => Err(DashboardError::InvalidField {
            field: "policy_mode",
            reason: format!("unsupported policy mode {other:?}"),
        }),
    }
}

fn sha256_json_digest<T: Serialize>(value: &T) -> Result<String, DashboardError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| DashboardError::JsonField(format!("digest serialization failed: {err}")))?;
    let mut hasher = Sha256::new();
    hasher.update(b"franken-node:compat-dashboard-digest:v2:");
    hasher.update(bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn compute_trend_window(
    window_days: u32,
    anchor_ts: &str,
    policy_mode: &str,
    corpus_version: &str,
    reference_runtime_versions: &BTreeMap<String, String>,
    current_rate: f64,
    history: &[TrendSnapshot],
) -> Result<TrendWindowSummary, DashboardError> {
    let anchor = DateTime::parse_from_rfc3339(anchor_ts)
        .map_err(|err| DashboardError::InvalidField {
            field: "timestamp",
            reason: format!("invalid RFC-3339 timestamp: {err}"),
        })?
        .with_timezone(&Utc);
    let cutoff = anchor - Duration::days(i64::from(window_days));

    let mut comparable_rates: Vec<(DateTime<Utc>, f64)> = Vec::new();
    let mut skipped_incomparable: u64 = 0;

    for snap in history {
        if snap.policy_mode != policy_mode
            || snap.corpus_version != corpus_version
            || &snap.reference_runtime_versions != reference_runtime_versions
        {
            skipped_incomparable = skipped_incomparable.saturating_add(1);
            continue;
        }
        let Ok(parsed) = DateTime::parse_from_rfc3339(&snap.timestamp) else {
            skipped_incomparable = skipped_incomparable.saturating_add(1);
            continue;
        };
        let ts = parsed.with_timezone(&Utc);
        if ts >= cutoff && ts <= anchor {
            comparable_rates.push((ts, pass_rate(snap.passing, snap.total)?));
        }
    }

    comparable_rates.sort_by_key(|(ts, _)| *ts);
    let delta = comparable_rates
        .last()
        .map(|(_, prev_rate)| current_rate - *prev_rate);

    let mut sum = current_rate;
    for (_, rate) in &comparable_rates {
        sum += *rate;
    }
    let count = u64::try_from(comparable_rates.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let count_u32 = u32::try_from(count).map_err(|_| DashboardError::CountTooLarge("trend"))?;
    Ok(TrendWindowSummary {
        window_days,
        comparable_points: count,
        skipped_incomparable_points: skipped_incomparable,
        avg_pass_rate: sum / f64::from(count_u32),
        delta_from_previous: delta,
    })
}

/// Inputs for building a per-policy compatibility dashboard view.
#[derive(Debug, Clone)]
pub struct PolicyDashboardInput<'a> {
    pub policy_mode: &'a str,
    pub corpus_version: &'a str,
    pub reference_runtime_versions: BTreeMap<String, String>,
    pub observations: &'a [FixtureObservation],
    pub previous: &'a [FixtureResult],
    pub history: &'a [TrendSnapshot],
    pub apis_below_fixture_floor: Vec<String>,
    pub timestamp: String,
}

/// Build a full per-policy compatibility dashboard view preserving raw counts,
/// dual L1 / 100%-core integer ceiling floors, overlapping-floor gain lower bounds,
/// first-failure timestamps, and comparable 7d/30d trends.
pub fn build_policy_dashboard_view(
    input: PolicyDashboardInput<'_>,
) -> Result<PolicyDashboardView, DashboardError> {
    let PolicyDashboardInput {
        policy_mode,
        corpus_version,
        reference_runtime_versions,
        observations,
        previous,
        history,
        apis_below_fixture_floor,
        timestamp,
    } = input;
    validate_policy_mode(policy_mode)?;
    require_non_empty("corpus_version", corpus_version)?;
    require_non_empty("timestamp", &timestamp)?;
    if observations.is_empty() {
        return Err(DashboardError::EmptyInput);
    }

    let mut fixture_results = Vec::with_capacity(observations.len());
    let mut raw_counts = RawOutcomeCounts::default();

    let mut band_tot: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    let mut fam_tot: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    let mut fam_core_losses: BTreeMap<&str, u64> = BTreeMap::new();

    for obs in observations {
        fixture_results.push(obs.as_fixture_result()?);
        raw_counts.total = raw_counts.total.saturating_add(1);
        match obs.status {
            FixtureStatus::Pass => raw_counts.passed = raw_counts.passed.saturating_add(1),
            FixtureStatus::Fail => raw_counts.failed = raw_counts.failed.saturating_add(1),
            FixtureStatus::Error => raw_counts.errored = raw_counts.errored.saturating_add(1),
            FixtureStatus::Skip => {
                raw_counts.skipped = raw_counts.skipped.saturating_add(1);
                let reason = obs
                    .skip_or_missing_reason
                    .as_deref()
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or("unspecified_skip_reason");
                *raw_counts
                    .missing_or_skipped_reasons
                    .entry(reason.to_string())
                    .or_insert(0) += 1;
            }
        }
        let b_entry = band_tot.entry(obs.band.as_str()).or_insert((0, 0));
        b_entry.0 = b_entry.0.saturating_add(1);
        if obs.status.is_passing() {
            b_entry.1 = b_entry.1.saturating_add(1);
        }
        let f_entry = fam_tot.entry(obs.api_family.as_str()).or_insert((0, 0));
        f_entry.0 = f_entry.0.saturating_add(1);
        if obs.status.is_passing() {
            f_entry.1 = f_entry.1.saturating_add(1);
        } else if obs.band == "core" {
            *fam_core_losses.entry(obs.api_family.as_str()).or_insert(0) += 1;
        }
    }

    let mut dashboard_v1 = build_dashboard_at(&fixture_results, previous, &timestamp)?;
    // Preserve prior first_failed timestamp when a fixture remains non-passing.
    let prior_first_map: BTreeMap<&str, &str> = observations
        .iter()
        .filter_map(|o| {
            o.prior_first_failed
                .as_deref()
                .map(|ts| (o.fixture_id.as_str(), ts))
        })
        .collect();
    for reg in &mut dashboard_v1.regressions {
        if let Some(prev_ts) = prior_first_map.get(reg.fixture_id.as_str()) {
            reg.first_failed = (*prev_ts).to_string();
        }
    }

    let first_failures: Vec<RegressionSummary> = observations
        .iter()
        .filter(|o| !o.status.is_passing())
        .map(|o| RegressionSummary {
            fixture_id: o.fixture_id.clone(),
            band: o.band.clone(),
            previously: if o.prior_first_failed.is_some() {
                "fail".to_string()
            } else {
                "pass".to_string()
            },
            now: status_label(o.status).to_string(),
            first_failed: o
                .prior_first_failed
                .clone()
                .unwrap_or_else(|| timestamp.clone()),
        })
        .collect();

    let make_floor = |scope: &str, total: u64, passing: u64, pct: u64| -> FloorItem {
        let req = ceil_pct_threshold(total, pct);
        let deficit = req.saturating_sub(passing);
        FloorItem {
            scope: scope.to_string(),
            total,
            passing,
            required_min_passing: req,
            deficit,
            passed: passing >= req,
        }
    };

    let overall_floor = make_floor("overall", raw_counts.total, raw_counts.passed, 95);
    let (core_tot, core_pass) = band_tot.get("core").copied().unwrap_or((0, 0));
    let (hv_tot, hv_pass) = band_tot.get("high-value").copied().unwrap_or((0, 0));
    let (edge_tot, edge_pass) = band_tot.get("edge").copied().unwrap_or((0, 0));
    let core_floor = make_floor("band:core", core_tot, core_pass, 99);
    let hv_floor = make_floor("band:high-value", hv_tot, hv_pass, 95);
    let edge_floor = make_floor("band:edge", edge_tot, edge_pass, 90);

    let mut family_floors = Vec::with_capacity(fam_tot.len());
    let mut family_deficits = BTreeMap::new();
    let mut failing_scopes = Vec::new();
    for item in [&overall_floor, &core_floor, &hv_floor, &edge_floor] {
        if !item.passed {
            failing_scopes.push(item.scope.clone());
        }
    }
    for (fam, (tot, pass)) in &fam_tot {
        let item = make_floor(&format!("family:{fam}"), *tot, *pass, 80);
        if item.deficit > 0 {
            family_deficits.insert((*fam).to_string(), item.deficit);
            failing_scopes.push(item.scope.clone());
        }
        family_floors.push(item);
    }
    let l1_passed = failing_scopes.is_empty();
    let l1_floors = L1FloorEvaluation {
        overall: overall_floor.clone(),
        core: core_floor.clone(),
        high_value: hv_floor.clone(),
        edge: edge_floor.clone(),
        families: family_floors,
        l1_passed,
        failing_scopes,
    };

    let core_losses = core_tot.saturating_sub(core_pass);
    let core_100_passed = core_losses == 0;
    let dashboard_core_100 = DashboardCore100Evaluation {
        core_total: core_tot,
        core_passing: core_pass,
        core_losses,
        required_core_passing: core_tot,
        core_100_passed,
        min_fixtures_per_api: 3,
        contract_passed: core_100_passed && apis_below_fixture_floor.is_empty(),
        apis_below_fixture_floor,
    };

    // Exact overlapping-floor minimum gain lower bounds (NEVER inferred as actual gains):
    // 1. L1 alone: must cover overall_deficit, sum of band L1 deficits, AND sum of family 80% deficits.
    let sum_band_l1_deficits = core_floor
        .deficit
        .saturating_add(hv_floor.deficit)
        .saturating_add(edge_floor.deficit);
    let sum_family_deficits: u64 = family_deficits.values().copied().sum();
    let min_l1_gains = overall_floor
        .deficit
        .max(sum_band_l1_deficits)
        .max(sum_family_deficits);

    // 2. Joint (L1 + bd-80g core 100%): ALL core_losses must be fixed first; then each family
    //    still needing more gains beyond its fixed core losses contributes its residual non-core deficit,
    //    and non-core band deficits (high-value + edge) + overall deficit must also be satisfied.
    let mut residual_non_core_family_gains: u64 = 0;
    for (fam, fam_def) in &family_deficits {
        let fixed_in_core = fam_core_losses.get(fam.as_str()).copied().unwrap_or(0);
        let residual = fam_def.saturating_sub(fixed_in_core);
        residual_non_core_family_gains = residual_non_core_family_gains.saturating_add(residual);
    }
    let non_core_band_need = hv_floor.deficit.saturating_add(edge_floor.deficit);
    let non_core_additional = residual_non_core_family_gains.max(non_core_band_need);
    let min_joint_gains = core_losses
        .saturating_add(non_core_additional)
        .max(overall_floor.deficit);

    let overlapping_gains = OverlappingFloorGains {
        l1_core_deficit: core_floor.deficit,
        dashboard_core_100_deficit: core_losses,
        high_value_deficit: hv_floor.deficit,
        edge_deficit: edge_floor.deficit,
        overall_deficit: overall_floor.deficit,
        family_deficits,
        min_targeted_l1_gains_no_regression: min_l1_gains,
        min_joint_gains_l1_plus_core100_no_regression: min_joint_gains,
        non_core_family_additional_gains_for_joint: residual_non_core_family_gains,
        high_value_additional_gains_required: hv_floor.deficit,
        gains_inferred: false,
    };

    let current_rate = pass_rate(raw_counts.passed, raw_counts.total)?;
    let trend_7d = compute_trend_window(
        7,
        &timestamp,
        policy_mode,
        corpus_version,
        &reference_runtime_versions,
        current_rate,
        history,
    )?;
    let trend_30d = compute_trend_window(
        30,
        &timestamp,
        policy_mode,
        corpus_version,
        &reference_runtime_versions,
        current_rate,
        history,
    )?;

    let mut view = PolicyDashboardView {
        policy_mode: policy_mode.to_string(),
        corpus_version: corpus_version.to_string(),
        reference_runtime_versions,
        dashboard_v1,
        raw_counts,
        l1_floors,
        dashboard_core_100,
        overlapping_gains,
        trend_7d,
        trend_30d,
        first_failures,
        view_digest: String::new(),
    };
    view.view_digest = sha256_json_digest(&view)?;
    Ok(view)
}

/// Assemble a multi-policy compatibility dashboard preserving each policy
/// (`legacy-risky`, `balanced`, `strict`) in its own denominator and emitting
/// one shared canonical `dashboard_digest` for `/dsr` and the public scoreboard.
pub fn build_multi_policy_dashboard(
    corpus_version: impl Into<String>,
    generated_at: impl Into<String>,
    views: Vec<PolicyDashboardView>,
) -> Result<MultiPolicyCompatibilityDashboard, DashboardError> {
    let corpus_version = corpus_version.into();
    let generated_at = generated_at.into();
    require_non_empty("corpus_version", &corpus_version)?;
    require_non_empty("generated_at", &generated_at)?;
    if views.is_empty() {
        return Err(DashboardError::EmptyInput);
    }
    let mut policies = BTreeMap::new();
    for view in views {
        validate_policy_mode(&view.policy_mode)?;
        if policies.contains_key(&view.policy_mode) {
            return Err(DashboardError::InvalidField {
                field: "policy_mode",
                reason: format!("duplicate policy view: {}", view.policy_mode),
            });
        }
        policies.insert(view.policy_mode.clone(), view);
    }
    let mut multi = MultiPolicyCompatibilityDashboard {
        schema_version: POLICY_DASHBOARD_SCHEMA_VERSION.to_string(),
        generated_at,
        corpus_version,
        policies,
        dashboard_digest: String::new(),
    };
    multi.dashboard_digest = sha256_json_digest(&multi)?;
    Ok(multi)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TS: &str = "2026-05-13T04:50:00Z";

    fn fixture(id: &str, family: &str, band: &str, status: FixtureStatus) -> FixtureResult {
        FixtureResult::new(id, family, band, status).expect("valid fixture")
    }

    #[test]
    fn dashboard_aggregates_by_family_and_band() {
        let current = vec![
            fixture("fs-1", "fs", "core", FixtureStatus::Pass),
            fixture("fs-2", "fs", "core", FixtureStatus::Fail),
            fixture("http-1", "http", "high-value", FixtureStatus::Pass),
            fixture("http-2", "http", "high-value", FixtureStatus::Skip),
        ];

        let dashboard = build_dashboard_at(&current, &[], TS).expect("dashboard");

        assert_eq!(dashboard.schema_version, "1.0");
        assert_eq!(dashboard.overall.total_behaviors, 4);
        assert_eq!(dashboard.overall.tested, 3);
        assert_eq!(dashboard.overall.passing, 2);
        assert_eq!(dashboard.overall.failing, 1);
        assert_eq!(dashboard.by_family.len(), 2);
        assert_eq!(dashboard.by_family[0].family, "fs");
        assert_eq!(dashboard.by_family[0].tested, 2);
        assert_eq!(dashboard.by_family[1].family, "http");
        assert_eq!(dashboard.by_family[1].tested, 1);
        assert_eq!(dashboard.by_band[0].band, "core");
        assert!(!dashboard.by_band[0].meets_target);
        assert_eq!(dashboard.by_band[1].band, "high-value");
        assert!(dashboard.by_band[1].meets_target);
    }

    #[test]
    fn dashboard_detects_new_failures_from_previous_passes() {
        let previous = vec![
            fixture("stream-1", "stream", "high-value", FixtureStatus::Pass),
            fixture("stream-2", "stream", "high-value", FixtureStatus::Pass),
        ];
        let current = vec![
            fixture("stream-1", "stream", "high-value", FixtureStatus::Error),
            fixture("stream-2", "stream", "high-value", FixtureStatus::Pass),
        ];

        let dashboard = build_dashboard_at(&current, &previous, TS).expect("dashboard");

        assert_eq!(dashboard.regressions.len(), 1);
        assert_eq!(dashboard.regressions[0].fixture_id, "stream-1");
        assert_eq!(dashboard.regressions[0].previously, "pass");
        assert_eq!(dashboard.regressions[0].now, "error");
        assert_eq!(dashboard.regressions[0].first_failed, TS);
    }

    #[test]
    fn dashboard_output_is_schema_compatible() {
        let current = vec![fixture("path-1", "path", "edge", FixtureStatus::Pass)];
        let dashboard = build_dashboard_at(&current, &[], TS).expect("dashboard");
        let value = to_json_value(&dashboard).expect("json");
        let object = value.as_object().expect("object");

        assert_eq!(
            object.get("schema_version").and_then(|v| v.as_str()),
            Some("1.0")
        );
        assert!(object.contains_key("overall"));
        assert!(object.contains_key("by_family"));
        assert!(object.contains_key("by_band"));
        assert!(object.contains_key("regressions"));
        assert_eq!(object.len(), 6);
    }

    #[test]
    fn duplicate_fixture_ids_fail_closed() {
        let current = vec![
            fixture("dup", "fs", "core", FixtureStatus::Pass),
            fixture("dup", "path", "core", FixtureStatus::Pass),
        ];

        assert!(matches!(
            build_dashboard_at(&current, &[], TS),
            Err(DashboardError::DuplicateFixtureId(id)) if id == "dup"
        ));
    }

    #[test]
    fn corpus_report_rows_convert_to_dashboard_fixtures() {
        let report = serde_json::json!({
            "per_test_results": [
                {"test_id": "tc::fs::read", "api_family": "fs", "band": "core", "status": "pass"},
                {"test_id": "tc::stream::pipe", "api_family": "stream", "band": "high-value", "status": "fail"}
            ]
        });

        let fixtures = fixtures_from_corpus_report(&report).expect("fixtures");
        let dashboard = build_dashboard_at(&fixtures, &[], TS).expect("dashboard");

        assert_eq!(fixtures.len(), 2);
        assert_eq!(dashboard.overall.passing, 1);
        assert_eq!(dashboard.overall.failing, 1);
        assert_eq!(dashboard.by_family[1].family, "stream");
    }

    #[test]
    fn invalid_corpus_status_is_rejected() {
        let report = serde_json::json!({
            "per_test_results": [
                {"test_id": "tc::fs::read", "api_family": "fs", "band": "core", "status": "unknown"}
            ]
        });

        assert!(matches!(
            fixtures_from_corpus_report(&report),
            Err(DashboardError::InvalidField { field, .. }) if field == "status"
        ));
    }
}
