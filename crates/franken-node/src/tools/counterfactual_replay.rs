//! bd-2fa: Counterfactual replay mode for policy simulation.
//!
//! Replays a deterministic incident bundle under an alternate policy without
//! side effects, then compares original vs counterfactual outcomes.
//!
//! Invariants:
//! - INV-CF-DETERMINISTIC: same bundle + policies => identical output.
//! - INV-CF-SANDBOXED: replay executor is pure computation only.
//! - INV-CF-BOUNDED: replay enforces step and wall-clock bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::push_bounded;
use crate::runtime::effect_receipt::{
    EffectKind, EffectReceipt, EffectReceiptChainEntry, PolicyOutcome,
};

use super::replay_bundle::{
    EventType, ReplayBundle, ReplayBundleError, TimelineEvent, validate_bundle_integrity,
};

const MAX_SWEEP_VALUES: usize = 20;
const DEFAULT_ENGINE_VERSION: &str = "counterfactual-v1";

// Security: bounds for push_bounded to prevent memory exhaustion
const MAX_POLICY_OVERRIDE_DIFFS: usize = 32;
const MAX_REPLAY_OUTCOMES: usize = 1_000_000;
const MAX_SWEEP_RESULTS: usize = MAX_SWEEP_VALUES;
const MAX_DIVERGENCE_POINTS: usize = 100_000;
const MAX_RECORDED_EFFECTS_PER_EVENT: usize = 64;
const MAX_EFFECT_DIFFS_PER_DIVERGENCE: usize = 64;

pub const COUNTERFACTUAL_REPLAY_STARTED: &str = "COUNTERFACTUAL_REPLAY_STARTED";
pub const COUNTERFACTUAL_REPLAY_COMPLETED: &str = "COUNTERFACTUAL_REPLAY_COMPLETED";
pub const COUNTERFACTUAL_BUNDLE_INVALID: &str = "COUNTERFACTUAL_BUNDLE_INVALID";
pub const COUNTERFACTUAL_OVERRIDE_INVALID: &str = "COUNTERFACTUAL_OVERRIDE_INVALID";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub policy_name: String,
    pub quarantine_threshold: u64,
    pub observe_threshold: u64,
    pub degraded_mode_bias: i64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            policy_name: "baseline".to_string(),
            quarantine_threshold: 85,
            observe_threshold: 55,
            degraded_mode_bias: 10,
        }
    }
}

impl PolicyConfig {
    #[must_use]
    pub fn from_bundle(bundle: &ReplayBundle) -> Self {
        Self {
            policy_name: bundle.policy_version.clone(),
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<(), CounterfactualReplayError> {
        if self.quarantine_threshold > 100 {
            return Err(CounterfactualReplayError::InvalidPolicyOverride {
                message: "quarantine_threshold must be <= 100".to_string(),
            });
        }
        if self.observe_threshold > 100 {
            return Err(CounterfactualReplayError::InvalidPolicyOverride {
                message: "observe_threshold must be <= 100".to_string(),
            });
        }
        if self.observe_threshold > self.quarantine_threshold {
            return Err(CounterfactualReplayError::InvalidPolicyOverride {
                message: "observe_threshold cannot exceed quarantine_threshold".to_string(),
            });
        }
        Ok(())
    }

    pub fn from_cli_spec(
        spec: &str,
        baseline: &PolicyConfig,
    ) -> Result<SimulationMode, CounterfactualReplayError> {
        let trimmed = spec.trim();
        if let Some(rest) = trimmed.strip_prefix("sweep:") {
            return parse_sweep_spec(rest, baseline);
        }

        if trimmed.contains('=') {
            let override_policy = parse_override_spec(trimmed, baseline)?;
            return Ok(SimulationMode::SinglePolicySwap {
                alternate_policy: override_policy,
            });
        }

        let profile = match trimmed {
            "" | "baseline" | "balanced" => baseline.clone(),
            "strict" => PolicyConfig {
                policy_name: "strict".to_string(),
                quarantine_threshold: 70,
                observe_threshold: 45,
                degraded_mode_bias: 20,
            },
            "permissive" => PolicyConfig {
                policy_name: "permissive".to_string(),
                quarantine_threshold: 95,
                observe_threshold: 75,
                degraded_mode_bias: 0,
            },
            _ => {
                return Err(CounterfactualReplayError::InvalidPolicyOverride {
                    message: format!(
                        "unsupported policy profile `{trimmed}`; use strict|balanced|permissive or key=value overrides"
                    ),
                });
            }
        };

        Ok(SimulationMode::SinglePolicySwap {
            alternate_policy: profile,
        })
    }

    pub fn with_numeric_parameter(
        &self,
        parameter: &str,
        value: i64,
    ) -> Result<Self, CounterfactualReplayError> {
        let mut next = self.clone();
        match parameter {
            "quarantine_threshold" => {
                let parsed = u64::try_from(value).map_err(|_| {
                    CounterfactualReplayError::InvalidPolicyOverride {
                        message: format!("quarantine_threshold must be non-negative: {value}"),
                    }
                })?;
                next.quarantine_threshold = parsed;
            }
            "observe_threshold" => {
                let parsed = u64::try_from(value).map_err(|_| {
                    CounterfactualReplayError::InvalidPolicyOverride {
                        message: format!("observe_threshold must be non-negative: {value}"),
                    }
                })?;
                next.observe_threshold = parsed;
            }
            "degraded_mode_bias" => {
                next.degraded_mode_bias = value;
            }
            _ => {
                return Err(CounterfactualReplayError::UnsupportedSweepParameter {
                    parameter: parameter.to_string(),
                });
            }
        }
        next.validate()?;
        Ok(next)
    }

    #[must_use]
    pub fn diff_from(&self, baseline: &PolicyConfig) -> Vec<PolicyOverrideDiffEntry> {
        let mut out = Vec::new();
        if self.policy_name != baseline.policy_name {
            push_bounded(
                &mut out,
                PolicyOverrideDiffEntry {
                    field: "policy_name".to_string(),
                    original: baseline.policy_name.clone(),
                    counterfactual: self.policy_name.clone(),
                },
                MAX_POLICY_OVERRIDE_DIFFS,
            );
        }
        if self.quarantine_threshold != baseline.quarantine_threshold {
            push_bounded(
                &mut out,
                PolicyOverrideDiffEntry {
                    field: "quarantine_threshold".to_string(),
                    original: baseline.quarantine_threshold.to_string(),
                    counterfactual: self.quarantine_threshold.to_string(),
                },
                MAX_POLICY_OVERRIDE_DIFFS,
            );
        }
        if self.observe_threshold != baseline.observe_threshold {
            push_bounded(
                &mut out,
                PolicyOverrideDiffEntry {
                    field: "observe_threshold".to_string(),
                    original: baseline.observe_threshold.to_string(),
                    counterfactual: self.observe_threshold.to_string(),
                },
                MAX_POLICY_OVERRIDE_DIFFS,
            );
        }
        if self.degraded_mode_bias != baseline.degraded_mode_bias {
            push_bounded(
                &mut out,
                PolicyOverrideDiffEntry {
                    field: "degraded_mode_bias".to_string(),
                    original: baseline.degraded_mode_bias.to_string(),
                    counterfactual: self.degraded_mode_bias.to_string(),
                },
                MAX_POLICY_OVERRIDE_DIFFS,
            );
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionPoint {
    pub sequence_number: u64,
    pub event_type: EventType,
    pub decision: String,
    pub rationale: String,
    pub expected_loss: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recorded_effects: Vec<RecordedHostEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedHostEffect {
    pub sequence_number: u64,
    pub effect_kind: String,
    pub capability_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_state_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_state_hash: Option<String>,
    pub recorded_policy_decision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectDecisionDiff {
    pub sequence_number: u64,
    pub effect_kind: String,
    pub capability_ref: String,
    pub original_effect_decision: String,
    pub counterfactual_effect_decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_state_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_state_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactEstimate {
    None,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenceRecord {
    pub sequence_number: u64,
    pub original_decision: String,
    pub counterfactual_decision: String,
    pub original_rationale: String,
    pub counterfactual_rationale: String,
    pub impact_estimate: ImpactEstimate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effect_diffs: Vec<EffectDecisionDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryStatistics {
    pub total_decisions: usize,
    pub changed_decisions: usize,
    pub severity_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOverrideDiffEntry {
    pub field: String,
    pub original: String,
    pub counterfactual: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualMetadata {
    pub bundle_hash: String,
    pub policy_override_diff: Vec<PolicyOverrideDiffEntry>,
    pub replay_timestamp: String,
    pub engine_version: String,
    pub invocation_event_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualResult {
    pub scenario_id: String,
    pub original_outcomes: Vec<DecisionPoint>,
    pub counterfactual_outcomes: Vec<DecisionPoint>,
    pub divergence_points: Vec<DivergenceRecord>,
    pub summary_statistics: SummaryStatistics,
    pub metadata: CounterfactualMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CounterfactualSimulationOutput {
    Single(CounterfactualResult),
    Sweep {
        parameter: String,
        results: Vec<CounterfactualResult>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationMode {
    SinglePolicySwap {
        alternate_policy: PolicyConfig,
    },
    ParameterSweep {
        parameter: String,
        values: Vec<i64>,
        template_policy: PolicyConfig,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayExecutionBounds {
    pub max_replay_steps: usize,
    pub max_wall_clock_millis: u64,
}

impl Default for ReplayExecutionBounds {
    fn default() -> Self {
        Self {
            max_replay_steps: 100_000,
            max_wall_clock_millis: crate::config::timeouts::COUNTERFACTUAL_REPLAY_MAX_WALL_CLOCK_MS,
        }
    }
}

impl ReplayExecutionBounds {
    #[must_use]
    pub fn max_duration(self) -> Duration {
        Duration::from_millis(self.max_wall_clock_millis)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CounterfactualReplayError {
    #[error("{COUNTERFACTUAL_BUNDLE_INVALID}: replay bundle integrity check failed")]
    BundleIntegrityInvalid,
    #[error("{COUNTERFACTUAL_BUNDLE_INVALID}: failed while validating bundle integrity: {message}")]
    BundleIntegrityCheck { message: String },
    #[error("{COUNTERFACTUAL_OVERRIDE_INVALID}: {message}")]
    InvalidPolicyOverride { message: String },
    #[error("{COUNTERFACTUAL_OVERRIDE_INVALID}: unsupported sweep parameter `{parameter}`")]
    UnsupportedSweepParameter { parameter: String },
    #[error(
        "{COUNTERFACTUAL_OVERRIDE_INVALID}: parameter sweep requires 1..={MAX_SWEEP_VALUES} values (got {count})"
    )]
    InvalidSweepCardinality { count: usize },
    #[error(
        "{COUNTERFACTUAL_REPLAY_COMPLETED}: replay step limit exceeded (max={max_replay_steps}, processed={processed_steps})"
    )]
    StepLimitExceeded {
        max_replay_steps: usize,
        processed_steps: usize,
        partial_result: Box<CounterfactualResult>,
    },
    #[error(
        "{COUNTERFACTUAL_REPLAY_COMPLETED}: replay wall-clock exceeded (max_ms={max_wall_clock_millis}, elapsed_ms={elapsed_ms})"
    )]
    WallClockExceeded {
        max_wall_clock_millis: u64,
        elapsed_ms: u128,
        partial_result: Box<CounterfactualResult>,
    },
}

impl CounterfactualReplayError {
    #[must_use]
    pub fn partial_result(&self) -> Option<&CounterfactualResult> {
        match self {
            Self::StepLimitExceeded { partial_result, .. }
            | Self::WallClockExceeded { partial_result, .. } => Some(partial_result),
            _ => None,
        }
    }
}

pub trait SandboxedExecutor {
    fn evaluate_event(&self, event: &TimelineEvent, policy: &PolicyConfig) -> DecisionPoint;

    /// Stable discriminator naming the decision model that produced the diff.
    ///
    /// bd-5r99w.4: counterfactual consumers must be able to tell whether a
    /// "would strict mode have caught this?" answer came from the runtime's real
    /// policy decision engine (`"production"`) or from a synthetic, sandboxed
    /// risk-score stand-in (`"synthetic"`). This is stamped into the report JSON
    /// and bound into the counterfactual digest so a synthetic re-evaluation can
    /// never be silently mistaken for a production decision.
    fn executor_kind(&self) -> &'static str;
}

/// Canonical executor-model discriminators carried in counterfactual reports.
pub const EXECUTOR_KIND_SYNTHETIC: &str = "synthetic";
pub const EXECUTOR_KIND_PRODUCTION: &str = "production";

#[derive(Debug, Clone, Copy, Default)]
pub struct PureSandboxedExecutor;

impl SandboxedExecutor for PureSandboxedExecutor {
    fn executor_kind(&self) -> &'static str {
        EXECUTOR_KIND_SYNTHETIC
    }

    fn evaluate_event(&self, event: &TimelineEvent, policy: &PolicyConfig) -> DecisionPoint {
        let recorded_effects = extract_recorded_host_effects(event);
        let mut risk = base_risk_score(event);
        risk = risk.saturating_add(recorded_effect_risk_bonus(&recorded_effects));
        if event_indicates_degraded_mode(event) {
            risk = risk.saturating_add(policy.degraded_mode_bias);
        }

        let clamped = risk.clamp(0, 100);
        let decision = if u64::try_from(clamped).unwrap_or(0) >= policy.quarantine_threshold {
            "quarantine"
        } else if u64::try_from(clamped).unwrap_or(0) >= policy.observe_threshold {
            "observe"
        } else {
            "allow"
        };

        let expected_loss = expected_loss_from_decision(decision, clamped);
        let rationale = if recorded_effects.is_empty() {
            format!(
                "event={} risk={} policy={} thresholds=({}, {})",
                event.event_type.as_str(),
                clamped,
                policy.policy_name,
                policy.observe_threshold,
                policy.quarantine_threshold
            )
        } else {
            format!(
                "event={} risk={} policy={} thresholds=({}, {}) recorded_effects={}",
                event.event_type.as_str(),
                clamped,
                policy.policy_name,
                policy.observe_threshold,
                policy.quarantine_threshold,
                recorded_effects.len()
            )
        };

        DecisionPoint {
            sequence_number: event.sequence_number,
            event_type: event.event_type,
            decision: decision.to_string(),
            rationale,
            expected_loss,
            recorded_effects,
        }
    }
}

/// Profile grants for one invocation, including fixed operator opt-ins and
/// intersected with the capabilities the installed package actually received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileGrantTable {
    grants: BTreeMap<String, BTreeSet<String>>,
}

impl ProfileGrantTable {
    #[must_use]
    pub fn new(entries: impl IntoIterator<Item = (String, Vec<String>)>) -> Self {
        Self {
            grants: entries
                .into_iter()
                .map(|(profile, capabilities)| (profile, capabilities.into_iter().collect()))
                .collect(),
        }
    }

    fn grants(&self, profile: &str) -> Option<&BTreeSet<String>> {
        self.grants.get(profile)
    }

    #[must_use]
    pub fn profiles(&self) -> Vec<String> {
        self.grants.keys().cloned().collect()
    }
}

/// How certain a production re-decision is.
pub const DETERMINATION_EXACT: &str = "exact";
/// Decided assuming the guest's control flow after the first divergence is
/// unchanged (a refused effect can change what a program does next).
pub const DETERMINATION_PATH_ASSUMED: &str = "path_assumed";

/// The production decision model: re-decides every host effect recorded in a
/// run-captured incident (its signed effect-receipt chain entry) under a
/// runtime profile, using the run path's own capability table.
///
/// * The swap changes profile capabilities only. It fixes the invocation
///   scope, publisher restrictions, individual requests and recorded gate
///   outcomes. It cannot confer permission on an unobserved request.
/// * Child-process spawning is authorized by a signed admission (operator
///   configuration), never by a profile, so a spawn keeps its recorded
///   outcome.
/// * The model preserves recorded refusals. It cannot decide requests absent
///   from the ledger. An incomplete authority chain is labelled `scope_assumed`.
/// * After the first effect whose decision differs from the record, later
///   decisions are labelled `path_assumed`.
#[derive(Debug)]
pub struct ProductionProfileExecutor {
    table: ProfileGrantTable,
    invocation: Option<InvocationEvidence>,
    /// First diverging sequence number seen per policy name, in replay order.
    first_divergence: std::cell::RefCell<BTreeMap<String, u64>>,
}

#[derive(Debug)]
struct InvocationEvidence {
    description: String,
    complete: bool,
}

impl ProductionProfileExecutor {
    #[must_use]
    pub fn new(table: ProfileGrantTable) -> Self {
        Self {
            table,
            invocation: None,
            first_divergence: std::cell::RefCell::new(BTreeMap::new()),
        }
    }

    /// Keep a swap within the recorded request set. A recorded denial can
    /// never become an admission when a more permissive profile is selected.
    #[cfg(feature = "engine")]
    pub fn from_run(
        bundle: &ReplayBundle,
        recorded: crate::config::Profile,
        alternate: crate::config::Profile,
        verified_origins: Option<(
            &frankenengine_verifier_sdk::incident_bundle::VerifiedRunOrigin,
            &frankenengine_verifier_sdk::incident_bundle::VerifiedRuntimeOrigin,
        )>,
    ) -> anyhow::Result<Self> {
        use crate::config::Profile;
        use crate::ops::engine_dispatcher::{
            FilesystemWritePolicyReport, HostPolicyReport, invocation_capability_grants,
        };
        use anyhow::Context;
        use sha2::{Digest, Sha256};

        let record_json = bundle.initial_state_snapshot["run_origin"]["record_json"]
            .as_str()
            .context("production replay requires the original run record")?;
        let record = frankenengine_verifier_sdk::incident_bundle::decode_evidence_json(
            record_json.as_bytes(),
        )?;
        let receipt = &record["receipt_snapshot"];
        anyhow::ensure!(
            receipt["profile"] == recorded.to_string()
                && receipt["policy_mode"] == bundle.policy_version
                && receipt["policy_mode"] == record["policy_mode"],
            "recorded receipt conflicts with the bundle profile or identity"
        );
        let policy: Option<HostPolicyReport> =
            serde_json::from_value(receipt["host_policy"].clone())?;
        let writes: Option<FilesystemWritePolicyReport> =
            serde_json::from_value(receipt["filesystem_write_policy"].clone())?;
        let scoped_writes = writes.as_ref().is_some_and(|scope| scope.granted);
        if let Some(scope) = &writes {
            crate::config::validate_filesystem_write_scope(&scope.roots, &scope.files)
                .map_err(|_| anyhow::anyhow!("invalid recorded filesystem write scope"))?;
            anyhow::ensure!(
                (!scope.roots.is_empty() || !scope.files.is_empty())
                    && policy
                        .as_ref()
                        .is_none_or(|p| p.capabilities.contains("fs_write") == scope.granted),
                "inconsistent recorded filesystem write scope"
            );
        }
        let mut environment = policy
            .as_ref()
            .is_some_and(|p| p.environment_names_sha256.is_some());
        if let Some(p) = &policy {
            anyhow::ensure!(
                receipt["host_policy"]
                    .get("environment_names_sha256")
                    .is_some()
                    && receipt["host_policy"]
                        .get("publisher_ceiling_sha256")
                        .is_some(),
                "incomplete recorded host policy"
            );
            for digest in [&p.environment_names_sha256, &p.publisher_ceiling_sha256]
                .into_iter()
                .flatten()
            {
                anyhow::ensure!(
                    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "invalid recorded host policy commitment"
                );
            }
        }
        let mut admitted = BTreeSet::new();
        for entry in checked_run_effects(bundle, &record)? {
            if !matches!(entry.receipt.policy_outcome, PolicyOutcome::Denied { .. }) {
                let tag = required_capability(&entry.receipt);
                anyhow::ensure!(
                    tag == effect_capability(entry.receipt.effect_kind),
                    "recorded capability conflicts with effect kind"
                );
                admitted.insert(tag);
            }
        }
        if policy.is_none() {
            // Older runs did not commit to the name set. An observed read
            // under a profile without env_read proves an opt-in for that
            // request only. Never infer the names or any unobserved result.
            if recorded == Profile::LegacyRisky && recorded != alternate {
                anyhow::ensure!(
                    !admitted.contains("env_read")
                        && (!admitted.contains("fs_write") || scoped_writes),
                    "original invocation scope is incomplete for this profile change"
                );
            } else if recorded != Profile::LegacyRisky {
                environment = admitted.contains("env_read");
            }
        }
        let table = ProfileGrantTable::new(
            [Profile::Strict, Profile::Balanced, Profile::LegacyRisky].map(|profile| {
                let mut grants = invocation_capability_grants(profile, scoped_writes, environment);
                if let Some(p) = &policy {
                    grants.retain(|tag| p.capabilities.contains(tag));
                }
                (profile.to_string(), grants)
            }),
        );
        let baseline = table
            .grants(&recorded.to_string())
            .context("unknown recorded profile")?;
        for tag in admitted {
            anyhow::ensure!(
                (tag == "process_spawn"
                    && policy.as_ref().is_none_or(|p| p.capabilities.contains(tag)))
                    || baseline.contains(tag),
                "recorded admission conflicts with the effective capability ceiling for {tag}"
            );
        }
        let mut executor = Self::new(table);
        let record_sha256 = hex::encode(Sha256::digest(record_json.as_bytes()));
        let origin = if let Some((run, runtime)) = verified_origins {
            use crate::security::constant_time::ct_eq;

            let identity = &bundle.initial_state_snapshot["runtime_evidence_identity_capture"];
            let signature = &record["host_effect_ledger"]["signature"];
            let matches_text = |value: &Value, expected: &str| {
                value.as_str().is_some_and(|text| ct_eq(text, expected))
            };
            anyhow::ensure!(
                ct_eq(&run.record_sha256, &record_sha256)
                    && matches_text(&receipt["receipt_id"], &run.receipt_id)
                    && matches_text(&receipt["receipt_hash"], &run.receipt_hash)
                    && matches_text(&identity["session_nonce"], &runtime.session_nonce)
                    && matches_text(
                        &identity["product_root_key_id"],
                        &runtime.product_root_key_id
                    )
                    && matches_text(&signature["producer_id"], &runtime.producer_id)
                    && matches_text(
                        &signature["key_provenance"]["key_id"],
                        &runtime.evidence_key_id
                    )
                    && signature["signed_epoch"].as_u64() == Some(runtime.signed_epoch),
                "verified origins do not identify this run record and session"
            );
            "runtime_verified"
        } else {
            "export_only"
        };
        executor.invocation = Some(InvocationEvidence {
            description: format!(
                "origin={origin} record_sha256={record_sha256} scoped_writes={scoped_writes} environment_snapshot={environment} fixed=recorded_requests_and_gates"
            ),
            complete: policy.is_some() && verified_origins.is_some(),
        });
        Ok(executor)
    }

    #[must_use]
    pub fn has_verified_scope(&self) -> bool {
        self.invocation.as_ref().is_some_and(|scope| scope.complete)
    }
}

/// Capability the run path checks for a recorded effect.
fn required_capability(receipt: &EffectReceipt) -> &'static str {
    let capability_ref = match &receipt.policy_outcome {
        PolicyOutcome::Allowed { capability_ref }
        | PolicyOutcome::Failed { capability_ref, .. } => Some(capability_ref.as_str()),
        PolicyOutcome::Denied { .. } => None,
    };
    if let Some(capability_ref) = capability_ref {
        if capability_ref
            .strip_prefix("process-spawn:")
            .and_then(|value| value.split_once('@'))
            .is_some_and(|(token, subject)| !token.is_empty() && !subject.is_empty())
        {
            return "process_spawn";
        }
        if let Some(host_io) = capability_ref.strip_prefix("host-io:") {
            return match host_io {
                "fs_read" => "fs_read",
                "fs_write" => "fs_write",
                "random_read" => "random_read",
                "env_read" => "env_read",
                "network_send" | "network_recv" => "network_egress",
                _ => "unknown",
            };
        }
        // Only a denial lacks a capability reference. Inferring an admission
        // from the effect kind would hide an unrecognized grant.
        return "unknown";
    }
    effect_capability(receipt.effect_kind)
}

fn effect_capability(kind: EffectKind) -> &'static str {
    match kind {
        EffectKind::FsRead => "fs_read",
        EffectKind::FsWrite => "fs_write",
        EffectKind::NetConnect | EffectKind::HttpRequest => "network_egress",
        EffectKind::Spawn => "process_spawn",
        EffectKind::ModuleResolve => "module_load",
        EffectKind::RandomRead => "random_read",
        EffectKind::EnvRead => "env_read",
    }
}

/// Severity weight of an effect that is allowed to execute. Weights rank
/// effect classes by the harm an adversarial program can do with them; a
/// secret-labelled effect weighs three times as much. A refused effect
/// costs nothing.
fn production_effect_loss(receipt: &EffectReceipt, decision: &str) -> u64 {
    if decision != "allow" {
        return 0;
    }
    let base: u64 = match receipt.effect_kind {
        EffectKind::Spawn => 30,
        EffectKind::HttpRequest | EffectKind::NetConnect => 20,
        EffectKind::FsWrite => 10,
        EffectKind::FsRead | EffectKind::EnvRead => 2,
        EffectKind::ModuleResolve => 1,
        EffectKind::RandomRead => 0,
    };
    let secret_labelled = receipt.label_set_commitment
        != crate::runtime::effect_receipt::EFFECT_RECEIPT_EMPTY_LABEL_SET_COMMITMENT;
    if secret_labelled { base * 3 } else { base }
}

fn recorded_effect_entry(event: &TimelineEvent) -> Option<EffectReceiptChainEntry> {
    let entry = event.payload.get("effect_receipt_chain_entry")?;
    serde_json::from_value(entry.clone()).ok()
}

/// Check the declared run and chain even in exporter-only mode. These
/// consistency checks cannot establish the run signer or runtime identity.
fn checked_run_effects(
    bundle: &ReplayBundle,
    record: &Value,
) -> anyhow::Result<Vec<EffectReceiptChainEntry>> {
    use crate::runtime::effect_receipt::EffectReceiptChain;
    use anyhow::Context;

    let initial = &bundle.initial_state_snapshot;
    for (field, reference) in [
        ("receipt_id", "run_receipt_id"),
        ("receipt_hash", "run_receipt_hash"),
    ] {
        anyhow::ensure!(
            record[field].as_str().is_some_and(|text| !text.is_empty())
                && record[field] == record["receipt_snapshot"][field]
                && record[field] == initial[reference],
            "recorded run identity differs from the incident"
        );
    }
    let ledger = &record["host_effect_ledger"];
    let raw = ledger["entries"]
        .as_array()
        .context("missing recorded effect entries")?;
    anyhow::ensure!(
        raw.len() <= bundle.timeline.len(),
        "recorded effects exceed the incident timeline"
    );
    let mut timeline = bundle
        .timeline
        .iter()
        .filter_map(|event| event.payload.get("effect_receipt_chain_entry"));
    let mut entries = Vec::with_capacity(raw.len());
    let mut allowed = 0_usize;
    let mut denied = 0_usize;
    let mut failed = 0_usize;
    for item in raw {
        anyhow::ensure!(
            timeline.next() == Some(item),
            "incident differs from the recorded effect chain"
        );
        let entry: EffectReceiptChainEntry = serde_json::from_value(item.clone())?;
        anyhow::ensure!(
            entry.receipt.seq == entry.index && ledger["trace_id"] == entry.receipt.trace_id,
            "recorded effect has a conflicting trace or sequence"
        );
        match &entry.receipt.policy_outcome {
            PolicyOutcome::Allowed { .. } => allowed += 1,
            PolicyOutcome::Denied { .. } => denied += 1,
            PolicyOutcome::Failed { .. } => failed += 1,
        }
        entries.push(entry);
    }
    anyhow::ensure!(
        timeline.next().is_none(),
        "incident has additional effect entries"
    );
    EffectReceiptChain::verify_entries_integrity(&entries)
        .map_err(|_| anyhow::anyhow!("invalid recorded effect chain"))?;
    let head = entries.last().map_or_else(
        || EffectReceiptChain::new().head_hash(),
        |entry| entry.chain_hash.clone(),
    );
    anyhow::ensure!(
        ledger["chain_head_hash"] == head && initial["host_effect_chain_head"] == head,
        "recorded effect chain head mismatch"
    );
    for (name, count) in [
        ("effect_count", entries.len()),
        ("allowed_count", allowed),
        ("denied_count", denied),
        ("failed_count", failed),
    ] {
        anyhow::ensure!(
            ledger[name] == count && initial[name] == count,
            "recorded effect count mismatch"
        );
    }
    Ok(entries)
}

/// Count operations requiring fs_write, including metadata operations.
/// Missing or malformed evidence must never produce an apparent zero.
#[must_use]
pub fn recorded_write_counts(bundle: &ReplayBundle) -> Option<(usize, usize)> {
    let original = bundle.initial_state_snapshot["run_origin"]["record_json"].as_str()?;
    let record =
        frankenengine_verifier_sdk::incident_bundle::decode_evidence_json(original.as_bytes())
            .ok()?;
    let mut completed = 0;
    let mut failed = 0;
    for entry in checked_run_effects(bundle, &record).ok()? {
        if entry.receipt.effect_kind == EffectKind::FsWrite {
            match entry.receipt.policy_outcome {
                PolicyOutcome::Allowed { .. } => completed += 1,
                PolicyOutcome::Failed { .. } => failed += 1,
                PolicyOutcome::Denied { .. } => {}
            }
        }
    }
    Some((completed, failed))
}

impl SandboxedExecutor for ProductionProfileExecutor {
    fn executor_kind(&self) -> &'static str {
        EXECUTOR_KIND_PRODUCTION
    }

    fn evaluate_event(&self, event: &TimelineEvent, policy: &PolicyConfig) -> DecisionPoint {
        let Some(entry) = recorded_effect_entry(event) else {
            return DecisionPoint {
                sequence_number: event.sequence_number,
                event_type: event.event_type,
                decision: "no_effect".to_string(),
                rationale: format!(
                    "event={} carries no recorded host effect; nothing to re-decide",
                    event.event_type.as_str()
                ),
                expected_loss: 0,
                recorded_effects: Vec::new(),
            };
        };
        let receipt = &entry.receipt;
        let capability = required_capability(receipt);
        let recorded = match &receipt.policy_outcome {
            PolicyOutcome::Allowed { .. } => "allow",
            PolicyOutcome::Denied { .. } => "deny",
            // The gates allowed it; the host could not perform it.
            PolicyOutcome::Failed { .. } => "allow",
        };
        let (decision, mut rationale) = match self.table.grants(&policy.policy_name) {
            None => (
                "deny",
                format!(
                    "profile `{}` is not a runtime profile; known profiles: {}",
                    policy.policy_name,
                    self.table.profiles().join(", ")
                ),
            ),
            Some(_) if capability == "process_spawn" => (
                recorded,
                "child-process spawning is authorized by a signed admission, not a profile; \
                 recorded outcome kept"
                    .to_string(),
            ),
            Some(grants) if !grants.contains(capability) => (
                "deny",
                format!(
                    "capability gate: profile `{}` does not grant `{capability}` (run-path capability table)",
                    policy.policy_name
                ),
            ),
            Some(_) => (
                recorded,
                match &receipt.policy_outcome {
                    PolicyOutcome::Denied { .. } => format!(
                        "profile `{}` grants `{capability}`; the recorded gate would refuse it again with the same scope",
                        policy.policy_name
                    ),
                    PolicyOutcome::Failed { .. } => format!(
                        "profile `{}` grants `{capability}`; the gates allow it and the recorded host failure is retained",
                        policy.policy_name
                    ),
                    PolicyOutcome::Allowed { .. } => format!(
                        "profile `{}` grants `{capability}`; the recorded gates allowed it",
                        policy.policy_name
                    ),
                },
            ),
        };

        let determination = {
            let mut first = self.first_divergence.borrow_mut();
            let diverged_before = first
                .get(&policy.policy_name)
                .is_some_and(|seq| *seq < event.sequence_number);
            if decision != recorded {
                first
                    .entry(policy.policy_name.clone())
                    .or_insert(event.sequence_number);
            }
            if diverged_before {
                DETERMINATION_PATH_ASSUMED
            } else if self
                .invocation
                .as_ref()
                .is_some_and(|scope| !scope.complete)
            {
                "scope_assumed"
            } else {
                DETERMINATION_EXACT
            }
        };
        if let Some(scope) = &self.invocation {
            rationale.push_str("; ");
            rationale.push_str(&scope.description);
        }
        rationale.push_str(&format!(
            "; effect={} seq={} determination={determination}",
            receipt.effect_kind.label(),
            receipt.seq
        ));

        DecisionPoint {
            sequence_number: event.sequence_number,
            event_type: event.event_type,
            decision: decision.to_string(),
            rationale,
            expected_loss: production_effect_loss(receipt, decision),
            recorded_effects: vec![RecordedHostEffect {
                sequence_number: receipt.seq,
                effect_kind: receipt.effect_kind.label().to_string(),
                capability_ref: capability.to_string(),
                pre_state_hash: Some(receipt.pre_state_hash.as_str().to_string()),
                args_hash: Some(receipt.args_hash.as_str().to_string()),
                result_hash: receipt
                    .result_hash
                    .as_ref()
                    .map(|hash| hash.as_str().to_string()),
                post_state_hash: receipt
                    .post_state_hash
                    .as_ref()
                    .map(|hash| hash.as_str().to_string()),
                recorded_policy_decision: recorded.to_string(),
            }],
        }
    }
}

/// Number of events in `bundle` that carry a recorded host effect the
/// production executor can re-decide.
#[must_use]
pub fn production_decidable_effect_count(bundle: &ReplayBundle) -> usize {
    bundle
        .timeline
        .iter()
        .filter(|event| recorded_effect_entry(event).is_some())
        .count()
}

#[derive(Debug, Clone)]
pub struct CounterfactualReplayEngine<E = PureSandboxedExecutor> {
    executor: E,
    bounds: ReplayExecutionBounds,
    engine_version: String,
}

impl Default for CounterfactualReplayEngine<PureSandboxedExecutor> {
    fn default() -> Self {
        Self {
            executor: PureSandboxedExecutor,
            bounds: ReplayExecutionBounds::default(),
            engine_version: DEFAULT_ENGINE_VERSION.to_string(),
        }
    }
}

impl<E> CounterfactualReplayEngine<E>
where
    E: SandboxedExecutor,
{
    #[must_use]
    pub fn new(executor: E, bounds: ReplayExecutionBounds) -> Self {
        Self {
            executor,
            bounds,
            engine_version: DEFAULT_ENGINE_VERSION.to_string(),
        }
    }

    #[must_use]
    pub fn with_engine_version(mut self, engine_version: impl Into<String>) -> Self {
        self.engine_version = engine_version.into();
        self
    }

    /// Discriminator naming the decision model backing this engine
    /// (`"synthetic"` or `"production"`). See [`SandboxedExecutor::executor_kind`].
    #[must_use]
    pub fn executor_kind(&self) -> &'static str {
        self.executor.executor_kind()
    }

    pub fn replay(
        &self,
        bundle: &ReplayBundle,
        alternate_policy: &PolicyConfig,
    ) -> Result<CounterfactualResult, CounterfactualReplayError> {
        let baseline = PolicyConfig::from_bundle(bundle);
        self.replay_with_baseline(bundle, &baseline, alternate_policy)
    }

    pub fn replay_with_baseline(
        &self,
        bundle: &ReplayBundle,
        baseline_policy: &PolicyConfig,
        alternate_policy: &PolicyConfig,
    ) -> Result<CounterfactualResult, CounterfactualReplayError> {
        ensure_bundle_integrity(bundle)?;
        baseline_policy.validate()?;
        alternate_policy.validate()?;

        let started = Instant::now();
        let mut original_outcomes = Vec::with_capacity(bundle.timeline.len());
        let mut counterfactual_outcomes = Vec::with_capacity(bundle.timeline.len());

        for (idx, event) in bundle.timeline.iter().enumerate() {
            if started.elapsed() >= self.bounds.max_duration() {
                let partial = self.build_result(
                    bundle,
                    baseline_policy,
                    alternate_policy,
                    original_outcomes,
                    counterfactual_outcomes,
                );
                return Err(CounterfactualReplayError::WallClockExceeded {
                    max_wall_clock_millis: self.bounds.max_wall_clock_millis,
                    elapsed_ms: started.elapsed().as_millis(),
                    partial_result: Box::new(partial),
                });
            }

            let step_number = idx.saturating_add(1);
            if step_number > self.bounds.max_replay_steps {
                let partial = self.build_result(
                    bundle,
                    baseline_policy,
                    alternate_policy,
                    original_outcomes,
                    counterfactual_outcomes,
                );
                return Err(CounterfactualReplayError::StepLimitExceeded {
                    max_replay_steps: self.bounds.max_replay_steps,
                    processed_steps: idx,
                    partial_result: Box::new(partial),
                });
            }

            push_bounded(
                &mut original_outcomes,
                self.executor.evaluate_event(event, baseline_policy),
                MAX_REPLAY_OUTCOMES,
            );
            push_bounded(
                &mut counterfactual_outcomes,
                self.executor.evaluate_event(event, alternate_policy),
                MAX_REPLAY_OUTCOMES,
            );
        }

        Ok(self.build_result(
            bundle,
            baseline_policy,
            alternate_policy,
            original_outcomes,
            counterfactual_outcomes,
        ))
    }

    pub fn simulate(
        &self,
        bundle: &ReplayBundle,
        baseline_policy: &PolicyConfig,
        mode: SimulationMode,
    ) -> Result<CounterfactualSimulationOutput, CounterfactualReplayError> {
        match mode {
            SimulationMode::SinglePolicySwap { alternate_policy } => {
                let result =
                    self.replay_with_baseline(bundle, baseline_policy, &alternate_policy)?;
                Ok(CounterfactualSimulationOutput::Single(result))
            }
            SimulationMode::ParameterSweep {
                parameter,
                values,
                template_policy,
            } => {
                if values.is_empty() || values.len() > MAX_SWEEP_VALUES {
                    return Err(CounterfactualReplayError::InvalidSweepCardinality {
                        count: values.len(),
                    });
                }

                let mut results = Vec::with_capacity(values.len());
                for value in values {
                    let mut policy = template_policy.with_numeric_parameter(&parameter, value)?;
                    policy.policy_name =
                        format!("{}:{}={value}", template_policy.policy_name, parameter);
                    push_bounded(
                        &mut results,
                        self.replay_with_baseline(bundle, baseline_policy, &policy)?,
                        MAX_SWEEP_RESULTS,
                    );
                }

                Ok(CounterfactualSimulationOutput::Sweep { parameter, results })
            }
        }
    }

    fn build_result(
        &self,
        bundle: &ReplayBundle,
        baseline_policy: &PolicyConfig,
        alternate_policy: &PolicyConfig,
        original_outcomes: Vec<DecisionPoint>,
        counterfactual_outcomes: Vec<DecisionPoint>,
    ) -> CounterfactualResult {
        let mut divergence_points = Vec::new();
        let mut changed_decisions = 0_usize;
        let mut original_loss_total: i64 = 0;
        let mut counterfactual_loss_total: i64 = 0;

        for (original, counterfactual) in
            original_outcomes.iter().zip(counterfactual_outcomes.iter())
        {
            original_loss_total = original_loss_total
                .saturating_add(i64::try_from(original.expected_loss).unwrap_or(i64::MAX));
            counterfactual_loss_total = counterfactual_loss_total
                .saturating_add(i64::try_from(counterfactual.expected_loss).unwrap_or(i64::MAX));

            let effect_diffs = build_effect_decision_diffs(original, counterfactual);
            if original.decision != counterfactual.decision || !effect_diffs.is_empty() {
                changed_decisions = changed_decisions.saturating_add(1);
                let delta = i64::try_from(counterfactual.expected_loss)
                    .unwrap_or(i64::MAX)
                    .saturating_sub(i64::try_from(original.expected_loss).unwrap_or(i64::MAX));
                push_bounded(
                    &mut divergence_points,
                    DivergenceRecord {
                        sequence_number: original.sequence_number,
                        original_decision: original.decision.clone(),
                        counterfactual_decision: counterfactual.decision.clone(),
                        original_rationale: original.rationale.clone(),
                        counterfactual_rationale: counterfactual.rationale.clone(),
                        impact_estimate: classify_impact(delta),
                        effect_diffs,
                    },
                    MAX_DIVERGENCE_POINTS,
                );
            }
        }

        let severity_delta = counterfactual_loss_total.saturating_sub(original_loss_total);
        CounterfactualResult {
            scenario_id: format!("{}::{}", bundle.incident_id, alternate_policy.policy_name),
            summary_statistics: SummaryStatistics {
                total_decisions: original_outcomes.len(),
                changed_decisions,
                severity_delta,
            },
            metadata: CounterfactualMetadata {
                bundle_hash: bundle.integrity_hash.clone(),
                policy_override_diff: alternate_policy.diff_from(baseline_policy),
                replay_timestamp: bundle.created_at.clone(),
                engine_version: self.engine_version.clone(),
                invocation_event_codes: vec![
                    COUNTERFACTUAL_REPLAY_STARTED.to_string(),
                    COUNTERFACTUAL_REPLAY_COMPLETED.to_string(),
                ],
            },
            original_outcomes,
            counterfactual_outcomes,
            divergence_points,
        }
    }
}

fn ensure_bundle_integrity(bundle: &ReplayBundle) -> Result<(), CounterfactualReplayError> {
    match validate_bundle_integrity(bundle) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CounterfactualReplayError::BundleIntegrityInvalid),
        Err(err) => Err(CounterfactualReplayError::BundleIntegrityCheck {
            message: err.to_string(),
        }),
    }
}

fn parse_override_spec(
    spec: &str,
    baseline: &PolicyConfig,
) -> Result<PolicyConfig, CounterfactualReplayError> {
    let mut next = baseline.clone();
    for segment in spec.split(',') {
        let part = segment.trim();
        if part.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = part.split_once('=').ok_or_else(|| {
            CounterfactualReplayError::InvalidPolicyOverride {
                message: format!("invalid override segment `{part}`"),
            }
        })?;
        let key = raw_key.trim();
        let value = raw_value.trim();
        match key {
            "policy_name" | "name" => {
                if value.is_empty() {
                    return Err(CounterfactualReplayError::InvalidPolicyOverride {
                        message: "policy name cannot be empty".to_string(),
                    });
                }
                next.policy_name = value.to_string();
            }
            "quarantine_threshold" => {
                next.quarantine_threshold = parse_u64(value, key)?;
            }
            "observe_threshold" => {
                next.observe_threshold = parse_u64(value, key)?;
            }
            "degraded_mode_bias" => {
                next.degraded_mode_bias = parse_i64(value, key)?;
            }
            _ => {
                return Err(CounterfactualReplayError::InvalidPolicyOverride {
                    message: format!("unsupported override key `{key}`"),
                });
            }
        }
    }
    next.validate()?;
    Ok(next)
}

fn parse_sweep_spec(
    spec: &str,
    baseline: &PolicyConfig,
) -> Result<SimulationMode, CounterfactualReplayError> {
    let (raw_parameter, raw_values) =
        spec.split_once('=')
            .ok_or_else(|| CounterfactualReplayError::InvalidPolicyOverride {
                message: "sweep spec must be `sweep:<parameter>=v1|v2|...`".to_string(),
            })?;
    let parameter = raw_parameter.trim().to_string();
    if parameter.is_empty() {
        return Err(CounterfactualReplayError::InvalidPolicyOverride {
            message: "sweep parameter cannot be empty".to_string(),
        });
    }

    let values: Result<Vec<i64>, CounterfactualReplayError> = raw_values
        .split('|')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(|segment| parse_i64(segment, &parameter))
        .collect();
    let parsed = values?;
    if parsed.is_empty() || parsed.len() > MAX_SWEEP_VALUES {
        return Err(CounterfactualReplayError::InvalidSweepCardinality {
            count: parsed.len(),
        });
    }

    Ok(SimulationMode::ParameterSweep {
        parameter,
        values: parsed,
        template_policy: baseline.clone(),
    })
}

fn parse_u64(value: &str, key: &str) -> Result<u64, CounterfactualReplayError> {
    value
        .parse::<u64>()
        .map_err(|_| CounterfactualReplayError::InvalidPolicyOverride {
            message: format!("failed parsing `{key}` as u64: {value}"),
        })
}

fn parse_i64(value: &str, key: &str) -> Result<i64, CounterfactualReplayError> {
    value
        .parse::<i64>()
        .map_err(|_| CounterfactualReplayError::InvalidPolicyOverride {
            message: format!("failed parsing `{key}` as i64: {value}"),
        })
}

fn base_risk_score(event: &TimelineEvent) -> i64 {
    let payload = &event.payload;
    extract_integer(payload, "confidence")
        .or_else(|| extract_integer(payload, "risk_score"))
        .or_else(|| {
            extract_string(payload, "severity").map(|severity| match severity {
                "critical" => 97,
                "high" => 84,
                "medium" => 62,
                "low" => 30,
                _ => 50,
            })
        })
        .or_else(|| {
            extract_string(payload, "decision").map(|decision| match decision {
                "quarantine" => 90,
                "block" => 88,
                "observe" => 60,
                "allow" => 35,
                _ => 50,
            })
        })
        .unwrap_or(50)
}

fn event_indicates_degraded_mode(event: &TimelineEvent) -> bool {
    extract_bool(&event.payload, "degraded_mode").unwrap_or(false)
        || extract_string(&event.payload, "mode").is_some_and(|mode| mode == "degraded")
}

fn extract_recorded_host_effects(event: &TimelineEvent) -> Vec<RecordedHostEffect> {
    let mut effects = Vec::new();
    extract_effect_value(
        &event.payload,
        event.sequence_number,
        &mut effects,
        MAX_RECORDED_EFFECTS_PER_EVENT,
    );
    effects
}

fn extract_effect_value(
    value: &Value,
    fallback_sequence_number: u64,
    out: &mut Vec<RecordedHostEffect>,
    cap: usize,
) {
    if out.len() >= cap {
        return;
    }

    match value {
        Value::Array(items) => {
            for item in items {
                extract_effect_value(item, fallback_sequence_number, out, cap);
                if out.len() >= cap {
                    break;
                }
            }
        }
        Value::Object(map) => {
            for key in [
                "effect_receipts",
                "effectReceipts",
                "side_effects",
                "sideEffects",
            ] {
                if let Some(nested) = map.get(key) {
                    extract_effect_value(nested, fallback_sequence_number, out, cap);
                }
            }
            for key in [
                "effect_receipt",
                "effectReceipt",
                "side_effect",
                "sideEffect",
            ] {
                if let Some(nested) = map.get(key) {
                    extract_effect_value(nested, fallback_sequence_number, out, cap);
                }
            }
            if let Some(effect) = parse_effect_object(map, fallback_sequence_number) {
                push_bounded(out, effect, cap);
            }
        }
        _ => {}
    }
}

fn parse_effect_object(
    map: &Map<String, Value>,
    fallback_sequence_number: u64,
) -> Option<RecordedHostEffect> {
    let effect_kind = first_string(
        map,
        &[
            "effect_kind",
            "effectKind",
            "kind",
            "effect",
            "effect_type",
            "effectType",
        ],
    )?;
    let capability_ref = first_string(
        map,
        &[
            "capability_ref",
            "capabilityRef",
            "capability",
            "capability_id",
            "capabilityId",
        ],
    )
    .unwrap_or(effect_kind);
    let sequence_number = first_u64(map, &["seq", "sequence_number", "sequenceNumber"])
        .unwrap_or(fallback_sequence_number);
    let recorded_policy_decision = effect_policy_decision(map).unwrap_or_else(|| {
        first_string(map, &["policy_decision", "policyDecision", "decision"])
            .unwrap_or("allow")
            .to_string()
    });

    Some(RecordedHostEffect {
        sequence_number,
        effect_kind: effect_kind.to_string(),
        capability_ref: capability_ref.to_string(),
        pre_state_hash: first_owned_string(map, &["pre_state_hash", "preStateHash"]),
        args_hash: first_owned_string(map, &["args_hash", "argsHash"]),
        result_hash: first_owned_string(map, &["result_hash", "resultHash"]),
        post_state_hash: first_owned_string(map, &["post_state_hash", "postStateHash"]),
        recorded_policy_decision,
    })
}

fn first_string<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| map.get(*key)?.as_str())
}

fn first_owned_string(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    first_string(map, keys).map(ToString::to_string)
}

fn first_u64(map: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| map.get(*key)?.as_u64())
}

fn effect_policy_decision(map: &Map<String, Value>) -> Option<String> {
    let policy_outcome = map
        .get("policy_outcome")
        .or_else(|| map.get("policyOutcome"))?;
    match policy_outcome {
        Value::String(value) => Some(normalize_effect_decision(value).to_string()),
        Value::Object(policy) => first_string(policy, &["outcome", "decision"])
            .map(normalize_effect_decision)
            .map(ToString::to_string),
        _ => None,
    }
}

fn recorded_effect_risk_bonus(effects: &[RecordedHostEffect]) -> i64 {
    effects.iter().fold(0_i64, |acc, effect| {
        acc.saturating_add(match effect.effect_kind.as_str() {
            "spawn" | "child_process" | "child_process.spawn" => 18,
            "http_request" | "net_connect" | "network" => 14,
            "fs_write" | "file_write" => 10,
            "module_resolve" | "resolver_snapshot" => 7,
            "fs_read" | "file_read" => 4,
            _ => 2,
        })
    })
}

fn build_effect_decision_diffs(
    original: &DecisionPoint,
    counterfactual: &DecisionPoint,
) -> Vec<EffectDecisionDiff> {
    let mut diffs = Vec::new();
    for effect in &original.recorded_effects {
        let original_effect_decision = normalize_effect_decision(
            non_empty_effect_decision(&effect.recorded_policy_decision)
                .unwrap_or(original.decision.as_str()),
        );
        let counterfactual_effect_decision =
            effect_decision_from_event_decision(&counterfactual.decision);

        if original_effect_decision != counterfactual_effect_decision {
            push_bounded(
                &mut diffs,
                EffectDecisionDiff {
                    sequence_number: effect.sequence_number,
                    effect_kind: effect.effect_kind.clone(),
                    capability_ref: effect.capability_ref.clone(),
                    original_effect_decision: original_effect_decision.to_string(),
                    counterfactual_effect_decision: counterfactual_effect_decision.to_string(),
                    pre_state_hash: effect.pre_state_hash.clone(),
                    args_hash: effect.args_hash.clone(),
                    result_hash: effect.result_hash.clone(),
                    post_state_hash: effect.post_state_hash.clone(),
                },
                MAX_EFFECT_DIFFS_PER_DIVERGENCE,
            );
        }
    }
    diffs
}

fn non_empty_effect_decision(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn effect_decision_from_event_decision(decision: &str) -> &'static str {
    match normalize_effect_decision(decision) {
        "block" | "deny" | "denied" | "quarantine" => "deny",
        "observe" => "observe",
        _ => "allow",
    }
}

fn normalize_effect_decision(decision: &str) -> &str {
    match decision.trim() {
        "allowed" => "allow",
        "denied" => "deny",
        other => other,
    }
}

fn extract_integer(payload: &Value, key: &str) -> Option<i64> {
    payload.as_object()?.get(key)?.as_i64()
}

fn extract_string<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload.as_object()?.get(key)?.as_str()
}

fn extract_bool(payload: &Value, key: &str) -> Option<bool> {
    payload.as_object()?.get(key)?.as_bool()
}

fn expected_loss_from_decision(decision: &str, risk: i64) -> u64 {
    let risk_clamped = risk.clamp(0, 100);
    let penalty = match decision {
        "quarantine" => (100_i64.saturating_sub(risk_clamped)) / 2,
        "observe" => risk_clamped / 4,
        "allow" => risk_clamped / 2,
        _ => 0,
    };
    let base = match decision {
        "quarantine" => 8_i64,
        "observe" => 24_i64,
        "allow" => 58_i64,
        _ => 35_i64,
    };
    u64::try_from(base.saturating_add(penalty)).unwrap_or(0)
}

fn classify_impact(delta: i64) -> ImpactEstimate {
    let abs_delta = delta.unsigned_abs();
    match abs_delta {
        0 => ImpactEstimate::None,
        1..=9 => ImpactEstimate::Low,
        10..=24 => ImpactEstimate::Medium,
        25..=49 => ImpactEstimate::High,
        _ => ImpactEstimate::Critical,
    }
}

pub fn to_canonical_json<T>(value: &T) -> Result<String, CounterfactualReplayError>
where
    T: Serialize,
{
    let value = serde_json::to_value(value).map_err(|err| {
        CounterfactualReplayError::InvalidPolicyOverride {
            message: format!("failed to serialize counterfactual output: {err}"),
        }
    })?;
    let canonical = canonicalize_json(&value);
    serde_json::to_string(&canonical).map_err(|err| {
        CounterfactualReplayError::InvalidPolicyOverride {
            message: format!("failed to encode counterfactual output as json: {err}"),
        }
    })
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let mut out = serde_json::Map::with_capacity(map.len());
            for key in keys {
                if let Some(value) = map.get(key) {
                    out.insert(key.to_string(), canonicalize_json(value));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        _ => value.clone(),
    }
}

pub fn summarize_output(output: &CounterfactualSimulationOutput) -> (usize, usize, i64) {
    match output {
        CounterfactualSimulationOutput::Single(result) => (
            result.summary_statistics.total_decisions,
            result.summary_statistics.changed_decisions,
            result.summary_statistics.severity_delta,
        ),
        CounterfactualSimulationOutput::Sweep { results, .. } => {
            let total = results
                .iter()
                .map(|r| r.summary_statistics.total_decisions)
                .fold(0usize, |a, b| a.saturating_add(b));
            let changed = results
                .iter()
                .map(|r| r.summary_statistics.changed_decisions)
                .fold(0usize, |a, b| a.saturating_add(b));
            let delta = results
                .iter()
                .map(|r| r.summary_statistics.severity_delta)
                .fold(0i64, |a, b| a.saturating_add(b));
            (total, changed, delta)
        }
    }
}

pub fn error_from_bundle(err: ReplayBundleError) -> CounterfactualReplayError {
    CounterfactualReplayError::BundleIntegrityCheck {
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::replay_bundle::{
        RawEvent, ReplayBundleSigningMaterial, generate_replay_bundle,
        read_bundle_from_path_with_trusted_key, sign_replay_bundle,
        write_bundle_to_path_with_trusted_key,
    };
    use tempfile::TempDir;

    #[test]
    fn synthetic_executor_is_labeled_synthetic() {
        // bd-5r99w.4: the sandboxed risk-score model must self-identify as
        // synthetic so it can never be silently read as a production decision.
        assert_eq!(
            PureSandboxedExecutor.executor_kind(),
            EXECUTOR_KIND_SYNTHETIC
        );
        assert_eq!(
            CounterfactualReplayEngine::default().executor_kind(),
            EXECUTOR_KIND_SYNTHETIC
        );
        assert_ne!(EXECUTOR_KIND_SYNTHETIC, EXECUTOR_KIND_PRODUCTION);
    }

    /// Create test bundle using real file I/O roundtrip to exercise serialization path
    fn fixture_bundle() -> ReplayBundle {
        let events = vec![
            RawEvent::new(
                "2026-02-20T12:00:00.000001Z",
                EventType::ExternalSignal,
                serde_json::json!({
                    "severity": "high",
                    "degraded_mode": true,
                    "signal": "risk-spike"
                }),
            )
            .with_policy_version("1.0.0")
            .with_state_snapshot(serde_json::json!({"epoch": 44, "mode": "degraded"})),
            RawEvent::new(
                "2026-02-20T12:00:00.000250Z",
                EventType::PolicyEval,
                serde_json::json!({
                    "confidence": 68_u64,
                    "decision": "observe",
                    "rule_id": "policy.rule.recheck"
                }),
            )
            .with_causal_parent(1),
            RawEvent::new(
                "2026-02-20T12:00:00.000500Z",
                EventType::OperatorAction,
                serde_json::json!({
                    "confidence": 46_u64,
                    "action": "continue",
                    "result": "accepted"
                }),
            )
            .with_causal_parent(2),
        ];

        // Generate bundle in memory
        let mut bundle = generate_replay_bundle("INC-CF-001", &events).expect("bundle");

        // Sign the bundle for file I/O operations
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]);
        let signing_material = ReplayBundleSigningMaterial {
            signing_key: &signing_key,
            key_source: "test-counterfactual-replay",
            signing_identity: "counterfactual-replay-test",
        };
        sign_replay_bundle(&mut bundle, &signing_material).expect("sign bundle");

        // Create temporary workspace for real file I/O
        let workspace = TempDir::new().expect("create temp workspace");
        let bundle_path = workspace.path().join("counterfactual_replay_bundle.json");

        // Derive trusted key ID for file operations
        let trusted_key_id =
            frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
                &signing_key.verifying_key(),
            )
            .to_string();

        // Write bundle to real file system
        write_bundle_to_path_with_trusted_key(&bundle, &bundle_path, &trusted_key_id)
            .expect("write bundle to file");

        // Read bundle back from file system - this exercises the full serialization roundtrip
        read_bundle_from_path_with_trusted_key(&bundle_path, Some(&trusted_key_id))
            .expect("read bundle from file")
    }

    #[test]
    fn single_policy_swap_diverges() {
        let bundle = fixture_bundle();
        let engine = CounterfactualReplayEngine::default();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let alternate = PolicyConfig {
            policy_name: "strict".to_string(),
            quarantine_threshold: 65,
            observe_threshold: 35,
            degraded_mode_bias: 30,
        };
        let result = engine
            .replay_with_baseline(&bundle, &baseline, &alternate)
            .expect("single replay");
        assert_eq!(result.summary_statistics.total_decisions, 3);
        assert!(!result.divergence_points.is_empty());
    }

    #[test]
    fn replay_is_deterministic() {
        let bundle = fixture_bundle();
        let engine = CounterfactualReplayEngine::default();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let alternate = PolicyConfig {
            policy_name: "strict".to_string(),
            quarantine_threshold: 65,
            observe_threshold: 35,
            degraded_mode_bias: 30,
        };
        let first = engine
            .replay_with_baseline(&bundle, &baseline, &alternate)
            .expect("first");
        let second = engine
            .replay_with_baseline(&bundle, &baseline, &alternate)
            .expect("second");
        assert_eq!(first, second);
        let first_json = to_canonical_json(&first).expect("json first");
        let second_json = to_canonical_json(&second).expect("json second");
        assert_eq!(first_json, second_json);
    }

    #[test]
    fn parameter_sweep_runs_multiple_scenarios() {
        let bundle = fixture_bundle();
        let engine = CounterfactualReplayEngine::default();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let output = engine
            .simulate(
                &bundle,
                &baseline,
                SimulationMode::ParameterSweep {
                    parameter: "quarantine_threshold".to_string(),
                    values: vec![60, 75, 90],
                    template_policy: PolicyConfig {
                        policy_name: "sweep".to_string(),
                        ..baseline.clone()
                    },
                },
            )
            .expect("sweep");

        match output {
            CounterfactualSimulationOutput::Sweep { parameter, results } => {
                assert_eq!(parameter, "quarantine_threshold");
                assert_eq!(results.len(), 3);
                assert!(results.iter().any(|r| !r.divergence_points.is_empty()));
            }
            CounterfactualSimulationOutput::Single(_) => unreachable!("expected sweep output"),
        }
    }

    #[test]
    fn step_limit_returns_partial_result() {
        let bundle = fixture_bundle();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let alternate = PolicyConfig {
            policy_name: "strict".to_string(),
            quarantine_threshold: 65,
            observe_threshold: 35,
            degraded_mode_bias: 30,
        };
        let engine = CounterfactualReplayEngine::new(
            PureSandboxedExecutor,
            ReplayExecutionBounds {
                max_replay_steps: 1,
                max_wall_clock_millis: 30_000,
            },
        );
        let err = engine
            .replay_with_baseline(&bundle, &baseline, &alternate)
            .expect_err("step limit");
        match err {
            CounterfactualReplayError::StepLimitExceeded {
                processed_steps,
                partial_result,
                ..
            } => {
                assert_eq!(processed_steps, 1);
                assert_eq!(partial_result.summary_statistics.total_decisions, 1);
            }
            _ => unreachable!("expected step limit error"),
        }
    }

    #[test]
    fn wall_clock_limit_returns_partial_result() {
        let bundle = fixture_bundle();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let alternate = PolicyConfig {
            policy_name: "strict".to_string(),
            quarantine_threshold: 65,
            observe_threshold: 35,
            degraded_mode_bias: 30,
        };
        let engine = CounterfactualReplayEngine::new(
            PureSandboxedExecutor,
            ReplayExecutionBounds {
                max_replay_steps: 100_000,
                max_wall_clock_millis: 0,
            },
        );
        let err = engine
            .replay_with_baseline(&bundle, &baseline, &alternate)
            .expect_err("wall clock limit");
        match err {
            CounterfactualReplayError::WallClockExceeded { partial_result, .. } => {
                assert_eq!(partial_result.summary_statistics.total_decisions, 0);
            }
            _ => unreachable!("expected wall clock error"),
        }
    }

    #[test]
    fn parse_single_override() {
        let baseline = PolicyConfig::default();
        let mode =
            PolicyConfig::from_cli_spec("policy_name=trial,quarantine_threshold=61", &baseline)
                .expect("parsed");
        match mode {
            SimulationMode::SinglePolicySwap { alternate_policy } => {
                assert_eq!(alternate_policy.policy_name, "trial");
                assert_eq!(alternate_policy.quarantine_threshold, 61);
            }
            SimulationMode::ParameterSweep { .. } => unreachable!("expected single mode"),
        }
    }

    #[test]
    fn parse_sweep_override() {
        let baseline = PolicyConfig::default();
        let mode = PolicyConfig::from_cli_spec("sweep:observe_threshold=40|50|60", &baseline)
            .expect("sweep parsed");
        match mode {
            SimulationMode::ParameterSweep {
                parameter, values, ..
            } => {
                assert_eq!(parameter, "observe_threshold");
                assert_eq!(values, vec![40, 50, 60]);
            }
            SimulationMode::SinglePolicySwap { .. } => unreachable!("expected sweep mode"),
        }
    }

    #[test]
    fn invalid_sweep_cardinality_rejected() {
        let baseline = PolicyConfig::default();
        let spec = format!(
            "sweep:quarantine_threshold={}",
            (0..=MAX_SWEEP_VALUES)
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("|")
        );
        let err = PolicyConfig::from_cli_spec(&spec, &baseline).expect_err("must fail");
        assert!(matches!(
            err,
            CounterfactualReplayError::InvalidSweepCardinality { .. }
        ));
    }

    fn assert_invalid_policy(err: CounterfactualReplayError, expected: &str) {
        match err {
            CounterfactualReplayError::InvalidPolicyOverride { message } => {
                assert!(
                    message.contains(expected),
                    "expected `{message}` to mention `{expected}`"
                );
            }
            _ => unreachable!("expected invalid policy override error"),
        }
    }

    #[test]
    fn validation_rejects_quarantine_threshold_above_cap() {
        let policy = PolicyConfig {
            quarantine_threshold: 101,
            ..PolicyConfig::default()
        };

        let err = policy.validate().expect_err("quarantine cap must fail");

        assert_invalid_policy(err, "quarantine_threshold");
    }

    #[test]
    fn validation_rejects_observe_threshold_above_cap() {
        let policy = PolicyConfig {
            observe_threshold: 101,
            ..PolicyConfig::default()
        };

        let err = policy.validate().expect_err("observe cap must fail");

        assert_invalid_policy(err, "observe_threshold");
    }

    #[test]
    fn validation_rejects_observe_threshold_above_quarantine_threshold() {
        let policy = PolicyConfig {
            quarantine_threshold: 40,
            observe_threshold: 41,
            ..PolicyConfig::default()
        };

        let err = policy
            .validate()
            .expect_err("inverted thresholds must fail");

        assert_invalid_policy(err, "observe_threshold cannot exceed");
    }

    #[test]
    fn cli_spec_rejects_unknown_policy_profile() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("unknown-profile", &baseline)
            .expect_err("unknown profile must fail");

        assert_invalid_policy(err, "unsupported policy profile");
    }

    #[test]
    fn cli_spec_rejects_override_segment_without_equals() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("quarantine_threshold=70,badsegment", &baseline)
            .expect_err("malformed override segment must fail");

        assert_invalid_policy(err, "invalid override segment");
    }

    #[test]
    fn cli_spec_rejects_empty_policy_name_override() {
        let baseline = PolicyConfig::default();

        let err =
            PolicyConfig::from_cli_spec("policy_name=   ", &baseline).expect_err("empty name");

        assert_invalid_policy(err, "policy name cannot be empty");
    }

    #[test]
    fn cli_spec_rejects_non_numeric_threshold_override() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("observe_threshold=not-a-number", &baseline)
            .expect_err("non numeric threshold must fail");

        assert_invalid_policy(err, "failed parsing `observe_threshold` as u64");
    }

    #[test]
    fn sweep_spec_rejects_missing_parameter_name() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("sweep:=40|50", &baseline)
            .expect_err("missing sweep parameter must fail");

        assert_invalid_policy(err, "sweep parameter cannot be empty");
    }

    #[test]
    fn sweep_spec_rejects_blank_value_list() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("sweep:observe_threshold= | ", &baseline)
            .expect_err("blank sweep values must fail");

        assert!(matches!(
            err,
            CounterfactualReplayError::InvalidSweepCardinality { count: 0 }
        ));
    }

    #[test]
    fn numeric_parameter_rejects_negative_unsigned_threshold() {
        let baseline = PolicyConfig::default();

        let err = baseline
            .with_numeric_parameter("quarantine_threshold", -1)
            .expect_err("negative unsigned threshold must fail");

        assert_invalid_policy(err, "must be non-negative");
    }

    #[test]
    fn numeric_parameter_rejects_unsupported_parameter() {
        let baseline = PolicyConfig::default();

        let err = baseline
            .with_numeric_parameter("unsupported_threshold", 1)
            .expect_err("unsupported parameter must fail");

        assert!(matches!(
            err,
            CounterfactualReplayError::UnsupportedSweepParameter { parameter }
                if parameter == "unsupported_threshold"
        ));
    }

    #[test]
    fn cli_spec_rejects_unsupported_override_key() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("unsupported_threshold=90", &baseline)
            .expect_err("unsupported override key must fail");

        assert_invalid_policy(err, "unsupported override key `unsupported_threshold`");
    }

    #[test]
    fn cli_spec_rejects_negative_unsigned_threshold_override() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("quarantine_threshold=-1", &baseline)
            .expect_err("negative threshold override must fail");

        assert_invalid_policy(err, "failed parsing `quarantine_threshold` as u64");
    }

    #[test]
    fn sweep_spec_rejects_missing_equals_separator() {
        let baseline = PolicyConfig::default();

        let err = PolicyConfig::from_cli_spec("sweep:quarantine_threshold", &baseline)
            .expect_err("sweep spec without equals must fail");

        assert_invalid_policy(err, "sweep spec must be");
    }

    #[test]
    fn direct_sweep_mode_rejects_empty_values() {
        let bundle = fixture_bundle();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let engine = CounterfactualReplayEngine::default();

        let err = engine
            .simulate(
                &bundle,
                &baseline,
                SimulationMode::ParameterSweep {
                    parameter: "observe_threshold".to_string(),
                    values: vec![],
                    template_policy: baseline.clone(),
                },
            )
            .expect_err("empty sweep values must fail");

        assert!(matches!(
            err,
            CounterfactualReplayError::InvalidSweepCardinality { count: 0 }
        ));
    }

    #[test]
    fn direct_sweep_mode_rejects_too_many_values() {
        let bundle = fixture_bundle();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let engine = CounterfactualReplayEngine::default();
        let values = (0..=MAX_SWEEP_VALUES)
            .map(|value| i64::try_from(value).unwrap_or(i64::MAX))
            .collect::<Vec<_>>();

        let err = engine
            .simulate(
                &bundle,
                &baseline,
                SimulationMode::ParameterSweep {
                    parameter: "degraded_mode_bias".to_string(),
                    values,
                    template_policy: baseline.clone(),
                },
            )
            .expect_err("oversized sweep values must fail");

        assert!(matches!(
            err,
            CounterfactualReplayError::InvalidSweepCardinality { count }
                if count == MAX_SWEEP_VALUES + 1
        ));
    }

    #[test]
    fn direct_sweep_mode_rejects_negative_unsigned_parameter_value() {
        let bundle = fixture_bundle();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let engine = CounterfactualReplayEngine::default();

        let err = engine
            .simulate(
                &bundle,
                &baseline,
                SimulationMode::ParameterSweep {
                    parameter: "observe_threshold".to_string(),
                    values: vec![-1],
                    template_policy: baseline.clone(),
                },
            )
            .expect_err("negative unsigned sweep value must fail");

        assert_invalid_policy(err, "observe_threshold must be non-negative");
    }

    #[test]
    fn summarize_output_works_for_single() {
        let bundle = fixture_bundle();
        let engine = CounterfactualReplayEngine::default();
        let baseline = PolicyConfig::from_bundle(&bundle);
        let alt = PolicyConfig {
            policy_name: "strict".to_string(),
            quarantine_threshold: 65,
            observe_threshold: 35,
            degraded_mode_bias: 30,
        };
        let result = engine
            .simulate(
                &bundle,
                &baseline,
                SimulationMode::SinglePolicySwap {
                    alternate_policy: alt,
                },
            )
            .expect("simulate");
        let (total, changed, _delta) = summarize_output(&result);
        assert_eq!(total, 3);
        assert!(changed >= 1);
    }

    // ── Production executor ────────────────────────────────────────────────

    /// Mirrors the native run path's table (the CLI passes
    /// `ops::engine_dispatcher::profile_capability_grants` itself).
    fn grant_table() -> ProfileGrantTable {
        let caps = |list: &[&str]| list.iter().map(|cap| (*cap).to_string()).collect();
        ProfileGrantTable::new([
            (
                "strict".to_string(),
                caps(&["module_load", "fs_read", "builtin", "timer"]),
            ),
            (
                "balanced".to_string(),
                caps(&[
                    "module_load",
                    "fs_read",
                    "network_egress",
                    "builtin",
                    "random_read",
                    "timer",
                ]),
            ),
            (
                "legacy-risky".to_string(),
                caps(&[
                    "module_load",
                    "fs_read",
                    "fs_write",
                    "network_egress",
                    "builtin",
                    "random_read",
                    "env_read",
                    "timer",
                ]),
            ),
        ])
    }

    fn hash(tag: &str) -> crate::storage::cas::ContentHash {
        crate::storage::cas::content_hash(tag.as_bytes())
    }

    fn effect_chain(receipts: Vec<EffectReceipt>) -> Vec<EffectReceiptChainEntry> {
        let mut chain = crate::runtime::effect_receipt::EffectReceiptChain::new();
        for receipt in receipts {
            chain.append(receipt).expect("append receipt");
        }
        chain.entries().to_vec()
    }

    fn allowed(seq: u64, kind: EffectKind, capability_ref: &str) -> EffectReceipt {
        EffectReceipt::allowed(
            seq,
            "trace-prod-cf",
            kind,
            capability_ref,
            hash(&format!("pre-{seq}")),
            hash(&format!("args-{seq}")),
            hash(&format!("result-{seq}")),
            hash(&format!("post-{seq}")),
            1_000 + seq,
        )
    }

    fn denied(seq: u64, kind: EffectKind, reason: &str) -> EffectReceipt {
        EffectReceipt::denied(
            seq,
            "trace-prod-cf",
            kind,
            reason,
            hash(&format!("pre-{seq}")),
            hash(&format!("args-{seq}")),
            1_000 + seq,
        )
    }

    fn effect_events(entries: &[EffectReceiptChainEntry]) -> Vec<TimelineEvent> {
        entries
            .iter()
            .enumerate()
            .map(|(index, entry)| TimelineEvent {
                sequence_number: u64::try_from(index).expect("index") + 1,
                timestamp: format!("2026-10-06T12:00:00.00000{index}Z"),
                event_type: EventType::PolicyEval,
                payload: serde_json::json!({ "effect_receipt_chain_entry": entry }),
                causal_parent: None,
            })
            .collect()
    }

    fn policy(name: &str) -> PolicyConfig {
        PolicyConfig {
            policy_name: name.to_string(),
            ..PolicyConfig::default()
        }
    }

    #[test]
    fn production_executor_is_labeled_production() {
        let executor = ProductionProfileExecutor::new(grant_table());
        assert_eq!(executor.executor_kind(), EXECUTOR_KIND_PRODUCTION);
        let engine = CounterfactualReplayEngine::new(executor, ReplayExecutionBounds::default());
        assert_eq!(engine.executor_kind(), EXECUTOR_KIND_PRODUCTION);
    }

    #[test]
    fn production_baseline_reproduces_the_recorded_decisions() {
        let entries = effect_chain(vec![
            allowed(0, EffectKind::FsRead, "host-io:fs_read"),
            allowed(1, EffectKind::HttpRequest, "host-io:network_send"),
            denied(
                2,
                EffectKind::HttpRequest,
                "ssrf: egress to 169.254.169.254 blocked",
            ),
        ]);
        let executor = ProductionProfileExecutor::new(grant_table());
        let decisions: Vec<String> = effect_events(&entries)
            .iter()
            .map(|event| executor.evaluate_event(event, &policy("balanced")).decision)
            .collect();
        assert_eq!(decisions, vec!["allow", "allow", "deny"]);
    }

    #[test]
    fn strict_counterfactual_refuses_egress_at_the_capability_gate() {
        let entries = effect_chain(vec![
            allowed(0, EffectKind::FsRead, "host-io:fs_read"),
            allowed(1, EffectKind::HttpRequest, "host-io:network_send"),
        ]);
        let events = effect_events(&entries);
        let executor = ProductionProfileExecutor::new(grant_table());
        let read = executor.evaluate_event(&events[0], &policy("strict"));
        assert_eq!(read.decision, "allow");
        assert!(
            read.rationale.contains("determination=exact"),
            "{}",
            read.rationale
        );
        let egress = executor.evaluate_event(&events[1], &policy("strict"));
        assert_eq!(egress.decision, "deny");
        assert!(
            egress.rationale.contains("does not grant `network_egress`"),
            "{}",
            egress.rationale
        );
        assert_eq!(egress.expected_loss, 0);
        assert_eq!(egress.recorded_effects[0].recorded_policy_decision, "allow");
        assert_eq!(egress.recorded_effects[0].capability_ref, "network_egress");
    }

    #[test]
    fn decisions_after_the_first_divergence_are_path_assumed() {
        let entries = effect_chain(vec![
            allowed(0, EffectKind::HttpRequest, "host-io:network_send"),
            allowed(1, EffectKind::FsRead, "host-io:fs_read"),
        ]);
        let events = effect_events(&entries);
        let executor = ProductionProfileExecutor::new(grant_table());
        let first = executor.evaluate_event(&events[0], &policy("strict"));
        assert_eq!(first.decision, "deny");
        assert!(first.rationale.contains("determination=exact"));
        let second = executor.evaluate_event(&events[1], &policy("strict"));
        assert_eq!(second.decision, "allow");
        assert!(
            second.rationale.contains("determination=path_assumed"),
            "{}",
            second.rationale
        );
    }

    #[test]
    fn profile_independent_gates_keep_their_recorded_refusal() {
        let entries = effect_chain(vec![denied(
            0,
            EffectKind::HttpRequest,
            "ssrf: egress to 10.0.0.1 blocked",
        )]);
        let events = effect_events(&entries);
        let executor = ProductionProfileExecutor::new(grant_table());
        let decision = executor.evaluate_event(&events[0], &policy("legacy-risky"));
        assert_eq!(decision.decision, "deny");
        assert!(decision.rationale.contains("would refuse it again"));
    }

    #[test]
    fn spawn_keeps_its_admission_bound_outcome_and_unknown_profiles_refuse() {
        let entries = effect_chain(vec![allowed(
            0,
            EffectKind::Spawn,
            "process-spawn:token-1@policy-subject",
        )]);
        let events = effect_events(&entries);
        let executor = ProductionProfileExecutor::new(grant_table());
        let kept = executor.evaluate_event(&events[0], &policy("strict"));
        assert_eq!(kept.decision, "allow");
        assert!(kept.rationale.contains("signed admission"));
        let unknown = executor.evaluate_event(&events[0], &policy("permissive"));
        assert_eq!(unknown.decision, "deny");
        assert!(unknown.rationale.contains("not a runtime profile"));
    }

    #[test]
    fn malformed_grant_does_not_inherit_the_effect_capability() {
        for (kind, grant) in [
            (EffectKind::FsRead, "unrecognized:fs_read"),
            (EffectKind::Spawn, "process-spawn:"),
            (EffectKind::Spawn, "process-spawn:token@"),
        ] {
            assert_eq!(required_capability(&allowed(0, kind, grant)), "unknown");
        }
        assert_eq!(
            required_capability(&denied(0, EffectKind::FsRead, "no grant")),
            "fs_read"
        );
    }

    #[test]
    fn events_without_recorded_effects_are_not_re_decided() {
        let executor = ProductionProfileExecutor::new(grant_table());
        let event = TimelineEvent {
            sequence_number: 1,
            timestamp: "2026-10-06T12:00:00Z".to_string(),
            event_type: EventType::ExternalSignal,
            payload: serde_json::json!({ "signal": "operator-note" }),
            causal_parent: None,
        };
        let decision = executor.evaluate_event(&event, &policy("strict"));
        assert_eq!(decision.decision, "no_effect");
        assert!(decision.recorded_effects.is_empty());
        assert_eq!(decision.expected_loss, 0);
    }

    #[test]
    #[cfg(feature = "engine")]
    fn replay_refuses_conflicting_scope_and_limits_older_environment_evidence() {
        use crate::config::Profile;
        use serde_json::json;

        let entries = effect_chain(vec![allowed(0, EffectKind::EnvRead, "host-io:env_read")]);
        let event = RawEvent::new(
            "2026-10-06T12:00:00Z",
            EventType::PolicyEval,
            json!({ "effect_receipt_chain_entry": entries[0] }),
        )
        .with_policy_version("balanced");
        let mut bundle = generate_replay_bundle("INC-RUN-ENV", &[event]).unwrap();
        let mut receipt = json!({
            "profile": "balanced", "policy_mode": "balanced", "receipt_hash": "test-run",
            "receipt_id": "test-receipt",
            "host_policy": {
                "capabilities": ["env_read"],
                "environment_names_sha256": "22".repeat(32),
                "publisher_ceiling_sha256": "33".repeat(32)
            }
        });
        let mut prepare = |snapshot: &Value| {
            let record = json!({
                "receipt_id": "test-receipt", "receipt_hash": "test-run",
                "receipt_snapshot": snapshot, "policy_mode": "balanced",
                "host_effect_ledger": {
                    "trace_id": "trace-prod-cf", "entries": entries,
                    "chain_head_hash": entries[0].chain_hash, "effect_count": 1,
                    "allowed_count": 1, "denied_count": 0, "failed_count": 0
                }
            });
            bundle.initial_state_snapshot = json!({
                "run_origin": {"record_json": record.to_string()},
                "run_receipt_id": "test-receipt", "run_receipt_hash": "test-run",
                "host_effect_chain_head": entries[0].chain_hash, "effect_count": 1,
                "allowed_count": 1, "denied_count": 0, "failed_count": 0
            });
            ProductionProfileExecutor::from_run(&bundle, Profile::Balanced, Profile::Strict, None)
        };
        let original = receipt.clone();
        let request = &effect_events(&entries)[0];
        let executor = prepare(&receipt).unwrap();
        assert!(!executor.has_verified_scope());
        let read = executor.evaluate_event(request, &policy("strict"));
        assert_eq!(read.decision, "allow");
        assert!(read.rationale.contains("scope_assumed"));
        receipt["host_policy"]["capabilities"] = json!([]);
        assert!(
            prepare(&receipt).is_err(),
            "publisher ceiling lost env_read"
        );
        receipt = original.clone();
        receipt["host_policy"]["environment_names_sha256"] = Value::Null;
        assert!(prepare(&receipt).is_err(), "no environment snapshot");
        receipt = original.clone();
        receipt["host_policy"]["publisher_ceiling_sha256"] = json!("invalid");
        assert!(prepare(&receipt).is_err());
        receipt = original.clone();
        receipt["filesystem_write_policy"] = json!({
            "granted": false, "roots": [], "files": ["../outside"]
        });
        assert!(prepare(&receipt).is_err());
        receipt = original.clone();
        receipt["receipt_id"] = json!("different-run");
        assert!(prepare(&receipt).is_err());
        receipt = original;
        receipt["host_policy"] = Value::Null;
        let historical = prepare(&receipt).unwrap();
        assert!(!historical.has_verified_scope());
        assert_eq!(
            historical
                .evaluate_event(request, &policy("balanced"))
                .decision,
            "allow"
        );
        let mut wrong_profile = receipt.clone();
        wrong_profile["profile"] = json!("legacy-risky");
        assert!(prepare(&wrong_profile).is_err());
        assert!(prepare(&receipt).is_ok());
        // The chain is a valid read-only record. A missing, extra or
        // contradictory entry is not another example of a zero-write run.
        assert_eq!(recorded_write_counts(&bundle), Some((0, 0)));
        let mut missing = bundle.clone();
        missing.timeline.clear();
        assert_eq!(recorded_write_counts(&missing), None);
        let mut extra = bundle.clone();
        extra.timeline.push(bundle.timeline[0].clone());
        assert_eq!(recorded_write_counts(&extra), None);
        let mut altered = bundle.clone();
        altered.initial_state_snapshot["effect_count"] = json!(2);
        assert_eq!(recorded_write_counts(&altered), None);
        bundle.timeline[0].payload["effect_receipt_chain_entry"] = Value::Null;
        assert_eq!(recorded_write_counts(&bundle), None);
    }

    #[test]
    fn production_replay_over_a_bundle_reports_the_strict_divergence() {
        let entries = effect_chain(vec![
            allowed(0, EffectKind::FsRead, "host-io:fs_read"),
            allowed(1, EffectKind::HttpRequest, "host-io:network_send"),
        ]);
        let events: Vec<RawEvent> = entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                RawEvent::new(
                    format!("2026-10-06T12:00:00.00000{index}Z"),
                    EventType::PolicyEval,
                    serde_json::json!({ "effect_receipt_chain_entry": entry }),
                )
                .with_policy_version("balanced")
            })
            .collect();
        let mut bundle = generate_replay_bundle("INC-RUN-PRODCF0001", &events).expect("bundle");
        assert_eq!(bundle.policy_version, "balanced");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
        sign_replay_bundle(
            &mut bundle,
            &ReplayBundleSigningMaterial {
                signing_key: &signing_key,
                key_source: "test-production-counterfactual",
                signing_identity: "production-counterfactual-test",
            },
        )
        .expect("sign bundle");
        assert_eq!(production_decidable_effect_count(&bundle), 2);

        let engine = CounterfactualReplayEngine::new(
            ProductionProfileExecutor::new(grant_table()),
            ReplayExecutionBounds::default(),
        );
        let baseline = PolicyConfig::from_bundle(&bundle);
        let result = engine
            .replay_with_baseline(&bundle, &baseline, &policy("strict"))
            .expect("production replay");
        assert_eq!(result.summary_statistics.total_decisions, 2);
        assert_eq!(result.summary_statistics.changed_decisions, 1);
        assert!(result.summary_statistics.severity_delta < 0);
        let divergence = &result.divergence_points[0];
        assert_eq!(divergence.original_decision, "allow");
        assert_eq!(divergence.counterfactual_decision, "deny");
        assert_eq!(divergence.effect_diffs[0].effect_kind, "http_request");
    }
}
