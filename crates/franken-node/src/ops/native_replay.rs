//! Portable inputs for actual native incident re-execution.
//!
//! A capture is an integrity envelope, not its own trust anchor. The caller must
//! authenticate the containing run record or incident bundle before executing
//! it. Re-execution consumes the captured source and typed host-effect outcomes;
//! it never installs a live filesystem, network, entropy, or process provider.
//! Process-authorized captures preserve the globally ordered effect journal and
//! the exact request preparation observed at the authenticated provider. Replay
//! uses an expired process authority and a provider that cannot dispatch effects.
//! Bounded process-capture runs preserve the wrapped provider's
//! `ProviderInternal` exception floor, matching the source-bound ordered replay
//! journal; custom providers and generic caller-supplied journals remain
//! fail-high (`Unknown`), and neither captured witnesses nor replay provenance
//! are weakened to obtain a match.
//! An explicit process-shape grant is replayable: argv comes from the captured
//! launch arguments, while platform and pid are fixed engine-contained values.
//! This grant never admits environment values or access to the raw process object.
//! Separately granted EnvRead consumes only recorded names and typed outcomes,
//! never the replay host environment. Environment values retain their Secret
//! IFC floor; serialized captures may contain private values and need private
//! storage even though their Debug view is redacted.
//! Frozen module captures retain the source graph's portable capsule. Replay
//! reconstructs its closed-world resolver without opening the original project.
//! Captures without that capsule still disable runtime module loading.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const NATIVE_REPLAY_CAPTURE_SCHEMA: &str = "franken-node/native-replay-capture/v3";
/// Captures the publisher's attenuated provider policy as well as guest inputs.
/// The ceiling is historical signed context, never an independent trust anchor.
pub const NATIVE_REPLAY_SCOPED_CAPTURE_SCHEMA: &str = "franken-node/native-replay-capture/v4";
pub const NATIVE_REPLAY_OUTCOME_SCHEMA: &str = "franken-node/native-replay-outcome/v2";
pub const MAX_NATIVE_REPLAY_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA: &str =
    "franken-node/native-counterfactual-outcome/v1";
pub const NATIVE_COUNTERFACTUAL_SCOPE: &str = "captured_inputs_capability_attenuation";
/// Branches whose original execution has a certified guest-exception prefix.
/// This schema never implies completed execution or original-policy equivalence.
pub const NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA: &str =
    "franken-node/native-counterfactual-outcome/v2";
pub const NATIVE_COUNTERFACTUAL_FAILURE_SCOPE: &str =
    "certified_failure_prefix_capability_attenuation";
/// Branches whose original execution has a certified typed interpreter stop.
/// Supervisor timeouts, cancellation, panic and incomplete cleanup are excluded;
/// the prefix cannot establish completed execution or original-policy equivalence.
pub const NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_OUTCOME_SCHEMA: &str =
    "franken-node/native-counterfactual-outcome/v3";
pub const NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_SCOPE: &str =
    "certified_engine_failure_prefix_capability_attenuation";
/// Process-authorized originals preserve the exact interleaving of host I/O
/// and process outcomes. A branch may consume only a finalized original prefix.
pub const NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA: &str =
    "franken-node/native-counterfactual-outcome/v4";
pub const NATIVE_COUNTERFACTUAL_ORDERED_SCOPE: &str =
    "ordered_captured_inputs_capability_attenuation";
pub const NATIVE_COUNTERFACTUAL_ORDERED_FAILURE_SCOPE: &str =
    "ordered_certified_failure_prefix_capability_attenuation";
pub const NATIVE_COUNTERFACTUAL_ORDERED_ENGINE_FAILURE_SCOPE: &str =
    "ordered_certified_engine_failure_prefix_capability_attenuation";
/// Source-file restrictions retain the original closed world and deny every
/// captured executable and metadata identity belonging to each selected file.
pub const NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA: &str =
    "franken-node/native-counterfactual-module-restrictions/v1";
pub const NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA: &str =
    "franken-node/native-counterfactual-outcome/v5";
pub const NATIVE_COUNTERFACTUAL_MODULE_SCOPE: &str = "captured_inputs_source_file_attenuation";
pub const NATIVE_COUNTERFACTUAL_MODULE_FAILURE_SCOPE: &str =
    "certified_failure_prefix_source_file_attenuation";
pub const NATIVE_COUNTERFACTUAL_MODULE_ENGINE_FAILURE_SCOPE: &str =
    "certified_engine_failure_prefix_source_file_attenuation";
pub const MAX_NATIVE_COUNTERFACTUAL_DENIALS: usize = 32;

/// Structured report emitted by engine-backed stepwise time-travel inspection
/// over a verified completed native replay capture.
pub const NATIVE_TIME_TRAVEL_REPORT_SCHEMA: &str = "franken-node/native-time-travel-report/v1";
pub const MAX_NATIVE_TIME_TRAVEL_EVENTS: usize = 4_096;
pub const MAX_NATIVE_TIME_TRAVEL_BREAKPOINTS: usize = 64;
pub const MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES: usize = 512;
pub const MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES: usize = 256 * 1024;
pub const MAX_NATIVE_TIME_TRAVEL_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL: u64 = 65_536;
pub const DEFAULT_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL: u64 = 64;

fn default_true() -> bool {
    true
}

/// Security-aware breakpoint predicate for engine-backed native time travel.
/// Mirrors `frankenengine_engine::time_travel_debugger::Breakpoint` in a
/// feature-independent request schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeTimeTravelBreakpointSpec {
    KindIs { kind: String },
    LabelLevelAtLeast { min_level: u32 },
    CapabilityDenied,
    MaliciousPosteriorAbove { threshold_millionths: i64 },
}

impl NativeTimeTravelBreakpointSpec {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::KindIs { kind } => {
                if !matches!(
                    kind.as_str(),
                    "hostcall_dispatched"
                        | "capability_checked"
                        | "exception_raised"
                        | "gc_triggered"
                        | "execution_completed"
                        | "flow_label_checked"
                        | "declassification_requested"
                        | "containment_action"
                        | "posterior_observed"
                ) {
                    return Err(format!(
                        "native time-travel breakpoint kind `{kind}` is not recognized"
                    ));
                }
                Ok(())
            }
            Self::LabelLevelAtLeast { .. } | Self::CapabilityDenied => Ok(()),
            Self::MaliciousPosteriorAbove {
                threshold_millionths,
            } => {
                if !(0..=1_000_000).contains(threshold_millionths) {
                    return Err(
                        "native time-travel posterior threshold must be within 0..=1_000_000 millionths"
                            .to_string(),
                    );
                }
                Ok(())
            }
        }
    }
}

/// Bounded request for stepwise native time-travel inspection over an
/// independently authenticated completed capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTimeTravelRequest {
    /// Target nondeterminism tick (`0..=total_ticks`). When omitted, navigates
    /// to the terminal tick of the captured trace.
    #[serde(default)]
    pub tick: Option<u64>,
    /// Tick queried for the causal `why` chain. When omitted, uses `tick` if
    /// provided, or the maximum captured execution/event tick otherwise.
    #[serde(default)]
    pub why_tick: Option<u64>,
    /// Sparse checkpoint spacing (`1..=65536`; default 64).
    #[serde(default)]
    pub checkpoint_interval: Option<u64>,
    /// Whether to include the bounded debugger event stream in the report.
    #[serde(default)]
    pub include_events: bool,
    /// Whether to reconstruct an offline interpreter state snapshot at the
    /// selected tick via real IR3 re-execution with captured host inputs.
    #[serde(default = "default_true")]
    pub capture_state_snapshot: bool,
    /// Redact register values, heap objects, and properties whose IFC label
    /// level is `Secret` (3) or higher. Defaults to `true` (fail-safe).
    #[serde(default = "default_true")]
    pub redact_secret_values: bool,
    /// Security breakpoints evaluated over the captured execution stream.
    #[serde(default)]
    pub breakpoints: Vec<NativeTimeTravelBreakpointSpec>,
    /// Require original-policy equivalence (`POLICY_EQUIVALENCE_SCOPE`) before
    /// certifying the baseline replay.
    #[serde(default)]
    pub require_policy_equivalence: bool,
}

impl Default for NativeTimeTravelRequest {
    fn default() -> Self {
        Self {
            tick: None,
            why_tick: None,
            checkpoint_interval: None,
            include_events: false,
            capture_state_snapshot: true,
            redact_secret_values: true,
            breakpoints: Vec::new(),
            require_policy_equivalence: false,
        }
    }
}

impl NativeTimeTravelRequest {
    pub fn effective_checkpoint_interval(&self) -> u64 {
        self.checkpoint_interval
            .unwrap_or(DEFAULT_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL)
    }

    pub fn validate(&self) -> Result<(), String> {
        let interval = self.effective_checkpoint_interval();
        if interval == 0 || interval > MAX_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL {
            return Err(format!(
                "native time-travel checkpoint_interval must be 1..={MAX_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL}"
            ));
        }
        if self.breakpoints.len() > MAX_NATIVE_TIME_TRAVEL_BREAKPOINTS {
            return Err(format!(
                "native time-travel accepts at most {MAX_NATIVE_TIME_TRAVEL_BREAKPOINTS} breakpoints"
            ));
        }
        for breakpoint in &self.breakpoints {
            breakpoint.validate()?;
        }
        Ok(())
    }
}

/// Bounded request for executing deterministic `--robot` JSON-line debugger
/// transcripts over an independently authenticated completed capture.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTimeTravelRobotRequest {
    pub lines: Vec<String>,
    #[serde(default)]
    pub checkpoint_interval: Option<u64>,
    #[serde(default = "default_true")]
    pub redact_secret_values: bool,
    #[serde(default)]
    pub require_policy_equivalence: bool,
}

impl std::fmt::Debug for NativeTimeTravelRobotRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeTimeTravelRobotRequest")
            .field("line_count", &self.lines.len())
            .field("checkpoint_interval", &self.checkpoint_interval)
            .field("redact_secret_values", &self.redact_secret_values)
            .field(
                "require_policy_equivalence",
                &self.require_policy_equivalence,
            )
            .finish()
    }
}

impl NativeTimeTravelRobotRequest {
    pub fn effective_checkpoint_interval(&self) -> u64 {
        self.checkpoint_interval
            .unwrap_or(DEFAULT_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL)
    }

    pub fn validate(&self) -> Result<(), String> {
        let interval = self.effective_checkpoint_interval();
        if interval == 0 || interval > MAX_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL {
            return Err(format!(
                "native time-travel checkpoint_interval must be 1..={MAX_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL}"
            ));
        }
        if self.lines.len() > MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES {
            return Err(format!(
                "native time-travel robot session accepts at most {MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES} command lines"
            ));
        }
        let mut total_bytes = 0_usize;
        for line in &self.lines {
            if line.contains('\n') || line.contains('\r') {
                return Err(
                    "native time-travel robot command lines must not contain embedded newlines"
                        .to_string(),
                );
            }
            total_bytes = total_bytes.saturating_add(line.len());
            if total_bytes > MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES {
                return Err(format!(
                    "native time-travel robot input exceeds {MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES} bytes"
                ));
            }
        }
        Ok(())
    }
}

/// Internal worker result retaining the verified baseline alongside the robot
/// transcript. The supervising parent must authenticate this witness before
/// releasing any response lines to its caller.
#[cfg(feature = "engine")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeTimeTravelRobotResult {
    capture_payload_sha256: String,
    baseline: NativeReplayOutcome,
    responses: Vec<String>,
}

#[cfg(feature = "engine")]
impl std::fmt::Debug for NativeTimeTravelRobotResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeTimeTravelRobotResult")
            .field("capture_payload_sha256", &self.capture_payload_sha256)
            .field("verification_scope", &self.baseline.verification_scope)
            .field("baseline_matched", &self.baseline.matched)
            .field("response_count", &self.responses.len())
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
impl NativeTimeTravelRobotResult {
    fn validate_for_request(
        &self,
        expectation: &NativeReplayWorkerExpectation,
        request: &NativeTimeTravelRobotRequest,
    ) -> Result<(), String> {
        request.validate()?;
        let expected_scope = if request.require_policy_equivalence {
            POLICY_EQUIVALENCE_SCOPE
        } else {
            "guest_execution"
        };
        expectation.validate_outcome(&self.baseline, expected_scope)?;
        if self.capture_payload_sha256 != expectation.capture_payload_sha256
            || !self.baseline.completed_guest_execution_matches()
            || (request.require_policy_equivalence && !self.baseline.satisfies_policy_equivalence())
        {
            return Err(
                "native time-travel robot worker did not certify this capture's requested baseline"
                    .to_string(),
            );
        }

        // Snapshot redaction replaces engine values with JSON markers, so
        // validate the response envelope without deserializing private VM
        // payloads into their original interpreter representation.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RobotResponseEnvelope {
            ok: bool,
            payload: Option<serde::de::IgnoredAny>,
            error: Option<String>,
        }

        if self.responses.len() != request.lines.len()
            || self.responses.iter().any(|line| {
                if line.contains('\n') || line.contains('\r') {
                    return true;
                }
                let Ok(response) = serde_json::from_str::<RobotResponseEnvelope>(line) else {
                    return true;
                };
                if response.ok {
                    response.payload.is_none() || response.error.is_some()
                } else {
                    response.payload.is_some()
                        || !response.error.is_some_and(|error| !error.trim().is_empty())
                }
            })
        {
            return Err(
                "native time-travel robot worker returned an invalid response transcript"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Read bounded NDJSON command lines for `incident replay --robot` from an
/// arbitrary `Read` stream, enforcing raw/trimmed byte limits before UTF-8
/// decoding so adversarial or split multi-byte streams cannot allocate
/// unbounded memory or misreport a byte-limit overflow as invalid UTF-8.
pub fn read_bounded_native_robot_lines_from<R: std::io::Read>(
    input: R,
) -> Result<Vec<String>, String> {
    use std::io::BufRead as _;

    let max_raw_bytes = MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES
        .saturating_add(MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES.saturating_mul(2));
    let mut reader = std::io::BufReader::new(input.take(max_raw_bytes as u64 + 1));
    let mut lines = Vec::new();
    let mut total_bytes = 0_usize;
    let mut raw_bytes = 0_usize;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let bytes = reader
            .read_until(b'\n', &mut buf)
            .map_err(|err| format!("failed reading native time-travel --robot command: {err}"))?;
        if bytes == 0 {
            break;
        }
        raw_bytes = raw_bytes.saturating_add(bytes);
        if raw_bytes > max_raw_bytes {
            return Err(format!(
                "native time-travel --robot input exceeds maximum of {MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES} bytes"
            ));
        }
        if lines.len() >= MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES {
            return Err(format!(
                "native time-travel --robot input exceeds maximum of {MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES} command lines"
            ));
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        total_bytes = total_bytes.saturating_add(buf.len());
        if total_bytes > MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES {
            return Err(format!(
                "native time-travel --robot input exceeds maximum of {MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES} bytes"
            ));
        }
        let trimmed = String::from_utf8(std::mem::take(&mut buf)).map_err(|err| {
            format!("native time-travel --robot input must be valid UTF-8: {err}")
        })?;
        lines.push(trimmed);
    }
    Ok(lines)
}

/// Engine-backed stepwise time-travel inspection report over a verified
/// completed native capture. Explicitly separates guest replay verification,
/// original-policy equivalence, and offline interpreter-state materialization.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTimeTravelReport {
    pub schema_version: String,
    pub execution_kind: String,
    pub verification_scope: String,
    pub capture_payload_sha256: String,
    pub policy_equivalence_certified: bool,
    pub state_snapshot_verified: bool,
    pub baseline: NativeReplayOutcome,
    pub ir3_hash: String,
    pub selected_tick: u64,
    pub total_ticks: u64,
    pub why_tick: u64,
    pub virtual_ts: u64,
    pub checkpoint_interval: u64,
    pub checkpoint_count: usize,
    pub last_rerun_steps: u64,
    pub cursor_state: serde_json::Value,
    pub total_debugger_events: usize,
    pub events_truncated: bool,
    pub events_at_tick: Vec<serde_json::Value>,
    pub events: Vec<serde_json::Value>,
    pub why_report: serde_json::Value,
    pub breakpoint_hits: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_snapshot: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_snapshot_unavailable_reason: Option<String>,
    pub secret_values_redacted: usize,
    pub note: String,
}

impl std::fmt::Debug for NativeTimeTravelReport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeTimeTravelReport")
            .field("schema_version", &self.schema_version)
            .field("verification_scope", &self.verification_scope)
            .field(
                "policy_equivalence_certified",
                &self.policy_equivalence_certified,
            )
            .field("state_snapshot_verified", &self.state_snapshot_verified)
            .field("selected_tick", &self.selected_tick)
            .field("total_ticks", &self.total_ticks)
            .field("secret_values_redacted", &self.secret_values_redacted)
            .field("state_snapshot", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, all(feature = "engine", target_os = "linux")))]
impl NativeTimeTravelReport {
    fn validate_for_request(
        &self,
        capture_payload_sha256: &str,
        request: &NativeTimeTravelRequest,
    ) -> Result<(), String> {
        request.validate()?;
        let expected_scope = if request.require_policy_equivalence {
            POLICY_EQUIVALENCE_SCOPE
        } else {
            "guest_execution"
        };
        let expected_policy = self.baseline.satisfies_policy_equivalence();
        let selected_tick_matches = match request.tick {
            Some(requested) => self.selected_tick == requested,
            None => self.selected_tick == self.total_ticks,
        };
        let why_tick_matches = request
            .why_tick
            .is_none_or(|requested| self.why_tick == requested);
        let ir3_hash_valid = self.ir3_hash.len() == 64
            && self
                .ir3_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
        let expected_events_truncated =
            request.include_events && self.total_debugger_events > MAX_NATIVE_TIME_TRAVEL_EVENTS;
        let snapshot_reason_valid = if self.state_snapshot.is_some() {
            self.state_snapshot_unavailable_reason.is_none()
        } else if request.capture_state_snapshot {
            self.secret_values_redacted == 0
                && self
                    .state_snapshot_unavailable_reason
                    .as_deref()
                    .is_some_and(|reason| !reason.trim().is_empty())
        } else {
            self.secret_values_redacted == 0 && self.state_snapshot_unavailable_reason.is_none()
        };
        if self.schema_version != NATIVE_TIME_TRAVEL_REPORT_SCHEMA
            || self.execution_kind != "native_time_travel"
            || self.verification_scope != expected_scope
            || self.capture_payload_sha256 != capture_payload_sha256
            || !self.baseline.completed_guest_execution_matches()
            || self.policy_equivalence_certified != expected_policy
            || (request.require_policy_equivalence && !self.policy_equivalence_certified)
            || !ir3_hash_valid
            || self.selected_tick > self.total_ticks
            || !selected_tick_matches
            || !why_tick_matches
            || self.checkpoint_interval != request.effective_checkpoint_interval()
            || self.checkpoint_count == 0
            || self.events_truncated != expected_events_truncated
            || self.events_at_tick.len() > MAX_NATIVE_TIME_TRAVEL_EVENTS
            || self.events.len() > MAX_NATIVE_TIME_TRAVEL_EVENTS
            || (!request.include_events && !self.events.is_empty())
            || self.breakpoint_hits.len() > MAX_NATIVE_TIME_TRAVEL_EVENTS
            || (request.breakpoints.is_empty() && !self.breakpoint_hits.is_empty())
            || self.state_snapshot_verified != self.state_snapshot.is_some()
            || !snapshot_reason_valid
            || (!request.capture_state_snapshot && self.state_snapshot.is_some())
        {
            return Err(
                "native time-travel worker returned an invalid or contradictory report".to_string(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualModuleRestrictions {
    pub schema_version: String,
    /// Exact normalized physical paths in the authenticated source graph.
    /// These are neither request spellings nor live filesystem operands.
    pub denied_source_paths: Vec<String>,
}

impl NativeCounterfactualModuleRestrictions {
    fn validate(&self) -> Result<(), String> {
        if self.schema_version != NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA
            || self.denied_source_paths.is_empty()
            || self.denied_source_paths.len() > MAX_NATIVE_COUNTERFACTUAL_DENIALS
        {
            return Err(
                "native counterfactual has invalid versioned source-file restrictions".into(),
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for path in &self.denied_source_paths {
            if path.len() > 4096
                || path.split('/').count() > 64
                || path.contains('\\')
                || path.chars().any(char::is_control)
                || path.split('/').any(|part| matches!(part, "" | "." | ".."))
                || !seen.insert(path)
            {
                return Err(
                    "native counterfactual requires unique, bounded captured source paths".into(),
                );
            }
        }
        Ok(())
    }
}

/// Restrictions applied to an independently authenticated capture. A branch
/// can remove existing capabilities or source-file authority; it cannot add
/// authority or replace source, settings, scheduler inputs or host outcomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualRequest {
    pub denied_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_restrictions: Option<NativeCounterfactualModuleRestrictions>,
}

impl NativeCounterfactualRequest {
    /// Check the bounded request before starting a child. The engine additionally
    /// requires each tag to name a capability granted by the captured package.
    pub fn validate(&self) -> Result<(), String> {
        if (self.denied_capabilities.is_empty() && self.module_restrictions.is_none())
            || self.denied_capabilities.len() > MAX_NATIVE_COUNTERFACTUAL_DENIALS
        {
            return Err(format!(
                "native counterfactual requires bounded capability or source-file restrictions (at most {MAX_NATIVE_COUNTERFACTUAL_DENIALS} of each)"
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for capability in &self.denied_capabilities {
            if capability.is_empty()
                || capability.len() > 64
                || !capability
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
                || !seen.insert(capability)
            {
                return Err(
                    "native counterfactual requires unique, bounded canonical capability tags"
                        .to_string(),
                );
            }
        }
        if let Some(modules) = &self.module_restrictions {
            modules.validate()?;
        }
        Ok(())
    }
}

/// Derive the branch's exact declared grants from the authenticated original.
/// The engine owns capability identities and aliases; both the parent verifier
/// and branch executor use that same mapping. Preserve every retained spelling
/// and its order so a worker cannot add, remove, or rewrite unrelated grants.
#[cfg(feature = "engine")]
fn attenuated_declared_capabilities(
    original: &[String],
    denied_capabilities: &[String],
) -> Result<Vec<String>, String> {
    use frankenengine_engine::capability::RuntimeCapability;
    use std::collections::BTreeSet;

    if !denied_capabilities.is_empty() {
        NativeCounterfactualRequest {
            denied_capabilities: denied_capabilities.to_vec(),
            module_restrictions: None,
        }
        .validate()?;
    }
    let granted: BTreeSet<_> = original
        .iter()
        .map(|tag| {
            RuntimeCapability::from_tag_str(tag).ok_or_else(|| {
                "native counterfactual captured an unrecognized declared capability".to_string()
            })
        })
        .collect::<Result<_, _>>()?;
    let mut denied = BTreeSet::new();
    for tag in denied_capabilities {
        let capability = RuntimeCapability::from_tag_str(tag)
            .ok_or_else(|| format!("native counterfactual cannot deny unknown capability {tag}"))?;
        if capability.to_string() != *tag {
            return Err(format!(
                "native counterfactual requires canonical capability name {capability}"
            ));
        }
        if matches!(
            capability,
            RuntimeCapability::VmDispatch
                | RuntimeCapability::HeapAllocate
                | RuntimeCapability::Console
        ) {
            return Err(format!(
                "native counterfactual cannot deny engine-intrinsic capability {tag}"
            ));
        }
        if !granted.contains(&capability) {
            return Err(format!(
                "native counterfactual capability {tag} was not granted by the captured run"
            ));
        }
        if capability == RuntimeCapability::ModuleLoad {
            return Err(
                "native counterfactual cannot deny module_load before frozen entrypoint admission"
                    .to_string(),
            );
        }
        denied.insert(capability);
    }
    Ok(original
        .iter()
        .filter(|tag| {
            RuntimeCapability::from_tag_str(tag)
                .is_some_and(|capability| !denied.contains(&capability))
        })
        .cloned()
        .collect())
}

/// Actual console observation from the restricted native branch. Messages may
/// contain private captured data; they are omitted from diagnostic Debug output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualConsoleEntry {
    pub level: String,
    pub message: String,
    pub instruction_index: u64,
}

impl std::fmt::Debug for NativeCounterfactualConsoleEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeCounterfactualConsoleEntry")
            .field("message", &"[redacted]")
            .field("instruction_index", &self.instruction_index)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualModuleBinding {
    pub source_path: String,
    pub source_sha256: String,
    /// All matching source, filename and file-URL identities, sorted uniquely.
    pub denied_module_ids: Vec<String>,
}

/// The actual terminal resolver decision, observed under the sealed policy.
/// A matching diagnostic without the typed authorization is insufficient.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualModuleDenial {
    pub module_id: String,
    pub request_specifier: String,
    pub referrer: Option<String>,
    pub resolution_kind: String,
}

impl std::fmt::Debug for NativeCounterfactualModuleDenial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeCounterfactualModuleDenial")
            .field("resolution_kind", &self.resolution_kind)
            .field("request", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualModuleOutcome {
    pub graph_input_hash: String,
    pub denied_sources: Vec<NativeCounterfactualModuleBinding>,
    /// SHA-256 of the complete immutable branch policy, with domain separation.
    pub policy_sha256: String,
    pub observed_denial: Option<NativeCounterfactualModuleDenial>,
}

#[cfg(any(test, feature = "engine"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct NativeCounterfactualModuleExpectation {
    installed: NativeCounterfactualModuleOutcome,
    known_referrers: std::collections::BTreeSet<String>,
    policy_id: String,
}

#[cfg(any(test, feature = "engine"))]
fn native_module_policy_sha256(policy: &impl Serialize) -> Result<String, String> {
    let value = serde_json::to_value(policy)
        .map_err(|_| "native counterfactual cannot serialize its module policy".to_string())?;
    let mut writer = OrderedEffectDigestWriter {
        digest: Sha256::new(),
        encoded_bytes: 0,
    };
    writer
        .digest
        .update(b"franken-node/native-counterfactual-module-policy/v1\0");
    serde_json::to_writer(&mut writer, &OrderedCanonicalValue(&value))
        .map_err(|_| "native counterfactual module policy exceeds its byte bound".to_string())?;
    Ok(hex::encode(writer.digest.finalize()))
}

#[cfg(any(test, feature = "engine"))]
impl NativeCounterfactualModuleExpectation {
    fn validate_observation(
        &self,
        request: &NativeCounterfactualModuleRestrictions,
        observed: &NativeCounterfactualModuleOutcome,
        terminal_state: NativeReplayTerminalState,
    ) -> Result<(), String> {
        let mut paths = request.denied_source_paths.clone();
        paths.sort();
        if self.installed.observed_denial.is_some()
            || self
                .installed
                .denied_sources
                .iter()
                .map(|source| &source.source_path)
                .collect::<Vec<_>>()
                != paths.iter().collect::<Vec<_>>()
            || observed.graph_input_hash != self.installed.graph_input_hash
            || observed.denied_sources != self.installed.denied_sources
            || observed.policy_sha256 != self.installed.policy_sha256
        {
            return Err(
                "native counterfactual worker changed the authenticated module restriction".into(),
            );
        }
        if let Some(denial) = &observed.observed_denial
            && (terminal_state != NativeReplayTerminalState::EngineFailure
                || !matches!(denial.resolution_kind.as_str(), "load" | "metadata")
                || denial.request_specifier.is_empty()
                || denial.request_specifier.len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES
                || !denial
                    .referrer
                    .as_ref()
                    .is_some_and(|id| self.known_referrers.contains(id))
                || !self.installed.denied_sources.iter().any(|source| {
                    source
                        .denied_module_ids
                        .binary_search(&denial.module_id)
                        .is_ok()
                }))
        {
            return Err("native counterfactual worker returned an unbound module denial".into());
        }
        Ok(())
    }
}

/// Exact original global-effect prefix consumed by an ordered native branch.
/// Host-I/O counts remain in the enclosing outcome; process counts count
/// journaled operations, including recorded refusals and child lifecycle work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualOrderedEffects {
    pub captured_effects: usize,
    pub consumed_effects: usize,
    pub unused_original_effects: usize,
    pub captured_process_effects: usize,
    pub consumed_process_effects: usize,
    pub unused_original_process_effects: usize,
    pub consumed_prefix_sha256: String,
}

#[cfg(any(test, feature = "engine"))]
#[derive(Debug, Clone)]
struct OrderedEffectPrefix {
    digest: [u8; 32],
    host_effects: usize,
    process_effects: usize,
}

/// Parent and executor derive the same bounded chain from exact journal
/// entries. Only one entry's private value tree is materialized at a time;
/// retained expectations contain counts and digests, never input payloads.
#[cfg(any(test, feature = "engine"))]
#[derive(Debug, Clone)]
struct OrderedEffectExpectation {
    prefixes: Vec<OrderedEffectPrefix>,
}

#[cfg(any(test, feature = "engine"))]
impl OrderedEffectExpectation {
    fn new() -> Self {
        Self {
            prefixes: vec![OrderedEffectPrefix {
                digest: Sha256::digest(b"franken-node/native-counterfactual-ordered-prefix/v1\0")
                    .into(),
                host_effects: 0,
                process_effects: 0,
            }],
        }
    }

    fn append(&mut self, entry: &serde_json::Value) -> Result<(), String> {
        let object = entry.as_object().filter(|object| {
            object.len() == 3 && object.contains_key("request") && object.contains_key("outcome")
        });
        let family = object
            .and_then(|object| object.get("effect_family"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "native counterfactual journal entry has invalid shape".to_string())?;
        if !matches!(family, "host_io" | "process_spawn")
            || self.prefixes.len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES
        {
            return Err("native counterfactual journal has invalid effect population".to_string());
        }
        let previous = self
            .prefixes
            .last()
            .expect("ordered prefix includes its origin");
        let mut writer = OrderedEffectDigestWriter {
            digest: Sha256::new(),
            encoded_bytes: 0,
        };
        writer
            .digest
            .update(b"franken-node/native-counterfactual-ordered-entry/v1\0");
        writer.digest.update(previous.digest);
        writer
            .digest
            .update((self.prefixes.len() as u64).to_be_bytes());
        serde_json::to_writer(&mut writer, &OrderedCanonicalValue(entry)).map_err(|_| {
            "native counterfactual journal entry exceeds its byte bound".to_string()
        })?;
        self.prefixes.push(OrderedEffectPrefix {
            digest: writer.digest.finalize().into(),
            host_effects: previous.host_effects + usize::from(family == "host_io"),
            process_effects: previous.process_effects + usize::from(family == "process_spawn"),
        });
        Ok(())
    }

    fn summary(
        &self,
        consumed_effects: usize,
    ) -> Result<NativeCounterfactualOrderedEffects, String> {
        let prefix = self.prefixes.get(consumed_effects).ok_or_else(|| {
            "native counterfactual claimed an uncaptured global-effect prefix".to_string()
        })?;
        let total = self
            .prefixes
            .last()
            .expect("ordered prefix includes its origin");
        let captured_effects = self.prefixes.len() - 1;
        Ok(NativeCounterfactualOrderedEffects {
            captured_effects,
            consumed_effects,
            unused_original_effects: captured_effects - consumed_effects,
            captured_process_effects: total.process_effects,
            consumed_process_effects: prefix.process_effects,
            unused_original_process_effects: total.process_effects - prefix.process_effects,
            consumed_prefix_sha256: hex::encode(prefix.digest),
        })
    }

    fn host_effects(&self, consumed_effects: usize) -> Option<usize> {
        self.prefixes
            .get(consumed_effects)
            .map(|prefix| prefix.host_effects)
    }

    fn total_host_effects(&self) -> usize {
        self.prefixes
            .last()
            .expect("ordered prefix includes its origin")
            .host_effects
    }
}

#[cfg(any(test, feature = "engine"))]
impl<'de> Deserialize<'de> for OrderedEffectExpectation {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PrefixVisitor;
        impl<'de> serde::de::Visitor<'de> for PrefixVisitor {
            type Value = OrderedEffectExpectation;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a bounded ordered native effect journal")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut expected = OrderedEffectExpectation::new();
                while let Some(entry) = sequence.next_element::<serde_json::Value>()? {
                    expected.append(&entry).map_err(serde::de::Error::custom)?;
                }
                Ok(expected)
            }
        }
        deserializer.deserialize_seq(PrefixVisitor)
    }
}

#[cfg(any(test, feature = "engine"))]
struct OrderedEffectDigestWriter {
    digest: Sha256,
    encoded_bytes: usize,
}

#[cfg(any(test, feature = "engine"))]
impl std::io::Write for OrderedEffectDigestWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES.saturating_sub(self.encoded_bytes) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ordered native effect exceeds its byte bound",
            ));
        }
        self.encoded_bytes += bytes.len();
        self.digest.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sort every object explicitly, independent of serde_json's map feature set.
#[cfg(any(test, feature = "engine"))]
struct OrderedCanonicalValue<'a>(&'a serde_json::Value);

#[cfg(any(test, feature = "engine"))]
impl Serialize for OrderedCanonicalValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};

        match self.0 {
            serde_json::Value::Object(object) => {
                let ordered: std::collections::BTreeMap<_, _> = object.iter().collect();
                let mut output = serializer.serialize_map(Some(ordered.len()))?;
                for (key, value) in ordered {
                    output.serialize_entry(key, &OrderedCanonicalValue(value))?;
                }
                output.end()
            }
            serde_json::Value::Array(array) => {
                let mut output = serializer.serialize_seq(Some(array.len()))?;
                for value in array {
                    output.serialize_element(&OrderedCanonicalValue(value))?;
                }
                output.end()
            }
            value => value.serialize(serializer),
        }
    }
}

/// A fresh native branch after successful verification of the original run.
/// Its result describes capability attenuation over captured inputs, not parity
/// with the original program or an independently certified alternative policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCounterfactualOutcome {
    pub schema_version: String,
    pub execution_kind: String,
    pub verification_scope: String,
    pub capture_payload_sha256: String,
    pub baseline: NativeReplayOutcome,
    pub denied_capabilities: Vec<String>,
    /// Declared package grants retained after attenuation. This is not an
    /// enumeration of engine-intrinsic or ambient authority.
    pub retained_declared_capabilities: Vec<String>,
    pub terminal_state: NativeReplayTerminalState,
    pub execution_value: Option<String>,
    pub exception_value: Option<String>,
    pub engine_failure: Option<String>,
    pub exit_code: Option<i32>,
    pub instructions_executed: Option<u64>,
    pub console_output: Vec<NativeCounterfactualConsoleEntry>,
    pub captured_host_effects: usize,
    pub consumed_host_effects: usize,
    pub unused_original_host_effects: usize,
    /// Present only for v4's globally ordered host-I/O/process prefix scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered_effects: Option<NativeCounterfactualOrderedEffects>,
    /// Present only for v5's authenticated source-file restriction scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules: Option<NativeCounterfactualModuleOutcome>,
    pub console_matches_original: bool,
    /// Defined only when both the original and the branch completed.
    pub execution_value_matches_original: Option<bool>,
    /// Compares terminal classes only, not exception values, policy or VM state.
    pub terminal_state_matches_original: bool,
    pub replay_certified: bool,
    pub policy_equivalence_certified: bool,
}

impl std::fmt::Debug for NativeCounterfactualOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeCounterfactualOutcome")
            .field("terminal_state", &self.terminal_state)
            .field("console_entries", &self.console_output.len())
            .field("consumed_host_effects", &self.consumed_host_effects)
            .field(
                "unused_original_host_effects",
                &self.unused_original_host_effects,
            )
            .field("observed_values", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, all(feature = "engine", target_os = "linux")))]
impl NativeCounterfactualOutcome {
    fn validate_for_request(
        &self,
        capture_payload_sha256: &str,
        request: &NativeCounterfactualRequest,
        retained_declared_capabilities: &[String],
        captured_host_effects: usize,
        ordered_effects: Option<&OrderedEffectExpectation>,
        modules: Option<&NativeCounterfactualModuleExpectation>,
    ) -> Result<(), String> {
        request.validate()?;
        let (mut schema, mut scope, baseline_valid) = match self.baseline.captured_terminal_state {
            NativeReplayTerminalState::Completed => (
                NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA,
                NATIVE_COUNTERFACTUAL_SCOPE,
                self.baseline.verification_scope == POLICY_EQUIVALENCE_SCOPE
                    && self.baseline.satisfies_policy_equivalence(),
            ),
            NativeReplayTerminalState::UncaughtException => (
                NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA,
                NATIVE_COUNTERFACTUAL_FAILURE_SCOPE,
                self.baseline.satisfies_certified_guest_exception_prefix(),
            ),
            NativeReplayTerminalState::EngineFailure => (
                NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_OUTCOME_SCHEMA,
                NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_SCOPE,
                self.baseline.satisfies_certified_engine_failure_prefix(),
            ),
        };
        if ordered_effects.is_some() {
            schema = NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA;
            scope = match self.baseline.captured_terminal_state {
                NativeReplayTerminalState::Completed => NATIVE_COUNTERFACTUAL_ORDERED_SCOPE,
                NativeReplayTerminalState::UncaughtException => {
                    NATIVE_COUNTERFACTUAL_ORDERED_FAILURE_SCOPE
                }
                NativeReplayTerminalState::EngineFailure => {
                    NATIVE_COUNTERFACTUAL_ORDERED_ENGINE_FAILURE_SCOPE
                }
            };
        }
        if modules.is_some() {
            if ordered_effects.is_some() {
                return Err(
                    "native module restrictions do not support process-authorized captures".into(),
                );
            }
            schema = NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA;
            scope = match self.baseline.captured_terminal_state {
                NativeReplayTerminalState::Completed => NATIVE_COUNTERFACTUAL_MODULE_SCOPE,
                NativeReplayTerminalState::UncaughtException => {
                    NATIVE_COUNTERFACTUAL_MODULE_FAILURE_SCOPE
                }
                NativeReplayTerminalState::EngineFailure => {
                    NATIVE_COUNTERFACTUAL_MODULE_ENGINE_FAILURE_SCOPE
                }
            };
        }
        if self.schema_version != schema
            || self.execution_kind != "native_counterfactual"
            || self.verification_scope != scope
            || self.capture_payload_sha256 != capture_payload_sha256
            || self.denied_capabilities != request.denied_capabilities
            || !baseline_valid
            || self.replay_certified
            || self.policy_equivalence_certified
            || self.retained_declared_capabilities != retained_declared_capabilities
            || self.captured_host_effects != captured_host_effects
            || self
                .consumed_host_effects
                .checked_add(self.unused_original_host_effects)
                != Some(self.captured_host_effects)
            || self.captured_host_effects > MAX_NATIVE_REPLAY_PAYLOAD_BYTES
            || self
                .retained_declared_capabilities
                .iter()
                .any(|capability| self.denied_capabilities.contains(capability))
            || self
                .console_output
                .iter()
                .any(|entry| !matches!(entry.level.as_str(), "log" | "error" | "warn" | "info"))
        {
            return Err("native counterfactual worker returned an invalid observation".to_string());
        }
        match (ordered_effects, &self.ordered_effects) {
            (Some(expected), Some(observed))
                if expected.summary(observed.consumed_effects)? == *observed
                    && expected.total_host_effects() == self.captured_host_effects
                    && expected.host_effects(observed.consumed_effects)
                        == Some(self.consumed_host_effects) => {}
            (None, None) => {}
            _ => {
                return Err(
                    "native counterfactual worker returned an invalid ordered-effect prefix"
                        .to_string(),
                );
            }
        }
        match (modules, &request.module_restrictions, &self.modules) {
            (Some(expected), Some(restrictions), Some(observed)) => {
                expected.validate_observation(restrictions, observed, self.terminal_state)?;
            }
            (None, None, None) => {}
            _ => {
                return Err(
                    "native counterfactual worker returned unbound module restrictions".into(),
                );
            }
        }
        let completed = self.terminal_state == NativeReplayTerminalState::Completed;
        let original_completed =
            self.baseline.captured_terminal_state == NativeReplayTerminalState::Completed;
        if self.execution_value.is_some() != completed
            || self.instructions_executed.is_some() != completed
            || self.execution_value_matches_original.is_some() != (completed && original_completed)
            || self.terminal_state_matches_original
                != (self.terminal_state == self.baseline.captured_terminal_state)
            || (!completed && self.exit_code.is_some())
            || self.exception_value.is_some()
                != (self.terminal_state == NativeReplayTerminalState::UncaughtException)
            || self.engine_failure.is_some()
                != (self.terminal_state == NativeReplayTerminalState::EngineFailure)
        {
            return Err(
                "native counterfactual worker returned contradictory terminal observations"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// The engine terminal state the authenticated capture describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeReplayTerminalState {
    Completed,
    UncaughtException,
    /// A typed interpreter capability denial, instruction-budget or console-budget stop.
    /// Restricted v5 branches also use this class for a sealed module-policy
    /// denial; that branch observation does not expand original capture eligibility.
    /// This never denotes a supervisor deadline, cancellation, or panic.
    EngineFailure,
}

/// Exact serialized execution inputs, bound into the signed run receipt.
/// JSON retains private source, arguments and observed environment values.
/// Debug must not expose them through containing records or diagnostics.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReplayCapture {
    pub schema_version: String,
    pub payload_json: String,
    pub payload_sha256: String,
}

impl std::fmt::Debug for NativeReplayCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Do not print even caller-supplied metadata strings before validation.
        f.debug_struct("NativeReplayCapture")
            .field("payload_bytes", &self.payload_json.len())
            .field("payload", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl NativeReplayCapture {
    /// Check the envelope before parsing its potentially expensive typed data.
    /// This does not authenticate the producer: the containing record must
    /// already have passed signature verification against an independent key.
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.schema_version.as_str(),
            NATIVE_REPLAY_CAPTURE_SCHEMA | NATIVE_REPLAY_SCOPED_CAPTURE_SCHEMA
        ) {
            return Err(format!(
                "unsupported native replay capture schema {}",
                self.schema_version
            ));
        }
        if self.payload_json.is_empty() || self.payload_json.len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES
        {
            return Err(format!(
                "native replay payload must contain 1..={MAX_NATIVE_REPLAY_PAYLOAD_BYTES} bytes"
            ));
        }
        if self.payload_sha256 != hex::encode(Sha256::digest(self.payload_json.as_bytes())) {
            return Err("native replay payload SHA-256 does not match captured bytes".to_string());
        }
        Ok(())
    }

    /// Read the captured terminal state without linking the engine. This is
    /// descriptive metadata; execution still validates the complete typed
    /// payload after authenticating its containing record.
    pub fn terminal_state(&self) -> Result<NativeReplayTerminalState, String> {
        #[derive(Deserialize)]
        struct ExpectedTerminalState {
            terminal_state: NativeReplayTerminalState,
        }
        #[derive(Deserialize)]
        struct PayloadTerminalState {
            expected: ExpectedTerminalState,
        }

        self.validate()?;
        let payload: PayloadTerminalState = serde_json::from_str(&self.payload_json)
            .map_err(|error| format!("invalid native replay terminal state: {error}"))?;
        Ok(payload.expected.terminal_state)
    }
}

/// Comparisons of fresh native execution with the authenticated original.
/// Signatures and wall-clock timings are deliberately not execution outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReplayOutcome {
    pub schema_version: String,
    pub replay_kind: String,
    pub verification_scope: String,
    pub module_load_disabled: bool,
    pub matched: bool,
    pub divergences: Vec<String>,
    pub captured_trace_id: String,
    pub replay_trace_id: String,
    pub captured_terminal_state: NativeReplayTerminalState,
    pub replay_terminal_state: NativeReplayTerminalState,
    pub terminal_state_match: bool,
    /// Completed executions have these witnesses. Failed prefixes do not;
    /// unavailable comparisons serialize as null and never as successful.
    pub ir3_hash_match: Option<bool>,
    pub ir4_witness_match: Option<bool>,
    pub execution_value_match: Option<bool>,
    pub instruction_count_match: Option<bool>,
    pub console_match: bool,
    pub host_effects_match: bool,
    pub nondeterminism_trace_match: Option<bool>,
    pub lane_match: Option<bool>,
    pub exit_code_match: Option<bool>,
    pub exception_value_match: Option<bool>,
    /// Under `"guest_execution"` scope, withholding `ModuleLoad` without frozen
    /// sources changes the declared capability population and `decisions_match`
    /// is informational. Under [`POLICY_EQUIVALENCE_SCOPE`]
    /// (`into_policy_equivalence_outcome` / `reexecute_with_policy_equivalence`),
    /// `decisions_match == Some(true)` and `!module_load_disabled` are enforced
    /// fail-closed as part of `matched`.
    pub decisions_match: Option<bool>,
    pub policy_comparison_note: String,
}

/// Verification scope that requires both guest execution parity AND original
/// control/policy decision equivalence (`decisions_match == Some(true)` with
/// authenticated frozen module sources).
pub const POLICY_EQUIVALENCE_SCOPE: &str = "guest_execution_and_policy";

/// Divergence recorded when guest execution matches but policy decisions differ.
pub const POLICY_DECISION_DIVERGENCE: &str =
    "re-executed policy decisions differ from the captured run";

/// Divergence recorded when policy equivalence is requested on a capture that
/// withheld runtime module loading or ended before policy decisions were sealed.
pub const POLICY_EQUIVALENCE_UNAVAILABLE_DIVERGENCE: &str = "original-policy equivalence unavailable: runtime module loading was disabled or policy decisions were not captured";

/// A stricter scope can never repair a failed, incomplete, or contradictory
/// guest verdict, even if its caller omitted the explanatory divergence list.
pub const POLICY_GUEST_EXECUTION_DIVERGENCE: &str =
    "original-policy equivalence requires a fully matched completed native execution";

/// The parent derives these expectations from the authenticated request, never
/// from the child's claimed result. This projection skips private source and
/// retains only counts and hashes of ordered effects, without linking the engine.
#[cfg(any(test, all(feature = "engine", target_os = "linux")))]
struct NativeReplayWorkerExpectation {
    capture_payload_sha256: String,
    trace_id: String,
    terminal_state: NativeReplayTerminalState,
    module_load_disabled: bool,
    failure_context: bool,
    declared_capabilities: Vec<String>,
    captured_host_effects: usize,
    process_capture: bool,
    ordered_effects: Option<OrderedEffectExpectation>,
    modules: Option<NativeCounterfactualModuleExpectation>,
}

#[cfg(any(test, all(feature = "engine", target_os = "linux")))]
impl NativeReplayWorkerExpectation {
    fn from_capture(capture: &NativeReplayCapture) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Expected {
            trace_id: String,
            terminal_state: NativeReplayTerminalState,
            #[serde(default)]
            failure_context: Option<serde::de::IgnoredAny>,
        }
        #[derive(Deserialize)]
        struct Package {
            capabilities: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Process {
            journal: OrderedEffectExpectation,
        }
        #[derive(Deserialize)]
        struct Payload {
            package: Package,
            // IgnoredAny is zero-sized: count the authenticated tape without
            // retaining private request/outcome values or building their trees.
            host_effect_transcript: Vec<serde::de::IgnoredAny>,
            expected: Expected,
            #[serde(default)]
            module_sources: Option<serde::de::IgnoredAny>,
            #[serde(default)]
            process: Option<Process>,
        }

        capture.validate()?;
        let payload: Payload = serde_json::from_str(&capture.payload_json)
            .map_err(|_| "native replay request has invalid verification context".to_string())?;
        if payload.expected.trace_id.trim().is_empty()
            || (payload.expected.terminal_state == NativeReplayTerminalState::Completed
                && payload.expected.failure_context.is_some())
        {
            return Err("native replay request has invalid verification context".to_string());
        }
        if payload.process.as_ref().is_some_and(|process| {
            process.journal.total_host_effects() != payload.host_effect_transcript.len()
        }) {
            return Err("native replay journal has a different host-I/O population".to_string());
        }
        let process_capture = payload.process.is_some();
        Ok(Self {
            capture_payload_sha256: capture.payload_sha256.clone(),
            trace_id: payload.expected.trace_id,
            terminal_state: payload.expected.terminal_state,
            module_load_disabled: payload.module_sources.is_none(),
            failure_context: payload.expected.failure_context.is_some(),
            declared_capabilities: payload.package.capabilities,
            captured_host_effects: payload.host_effect_transcript.len(),
            process_capture,
            ordered_effects: payload.process.map(|process| process.journal),
            modules: None,
        })
    }

    #[cfg(all(feature = "engine", target_os = "linux"))]
    fn counterfactual_capabilities(
        &self,
        request: &NativeCounterfactualRequest,
    ) -> Result<Vec<String>, String> {
        use frankenengine_engine::capability::RuntimeCapability;

        request.validate()?;
        let eligible_original = match self.terminal_state {
            NativeReplayTerminalState::Completed => true,
            NativeReplayTerminalState::UncaughtException
            | NativeReplayTerminalState::EngineFailure => self.failure_context,
        };
        if !eligible_original || self.module_load_disabled {
            return Err(
                "native counterfactual requires a completed original, certified guest exception or certified engine-stop prefix with frozen module sources"
                    .to_string(),
            );
        }
        let process_granted = self.declared_capabilities.iter().any(|tag| {
            RuntimeCapability::from_tag_str(tag) == Some(RuntimeCapability::ProcessSpawn)
        });
        if self.process_capture != process_granted
            || self.process_capture != self.ordered_effects.is_some()
        {
            return Err(
                "native counterfactual process-authorized captures require their exact ordered journal"
                    .to_string(),
            );
        }
        if request.module_restrictions.is_some() && self.process_capture {
            return Err(
                "native module restrictions do not support process-authorized captures".into(),
            );
        }
        attenuated_declared_capabilities(&self.declared_capabilities, &request.denied_capabilities)
    }

    fn validate_outcome(
        &self,
        outcome: &NativeReplayOutcome,
        completed_scope: &str,
    ) -> Result<(), String> {
        let invalid =
            || "native replay worker returned an invalid verification outcome".to_string();
        if outcome.schema_version != NATIVE_REPLAY_OUTCOME_SCHEMA
            || outcome.replay_kind != "native_reexecution"
            || outcome.captured_trace_id != self.trace_id
            || outcome.captured_terminal_state != self.terminal_state
            || outcome.module_load_disabled != self.module_load_disabled
            || outcome.replay_trace_id.trim().is_empty()
            || outcome.terminal_state_match
                != (outcome.captured_terminal_state == outcome.replay_terminal_state)
            || outcome.matched != outcome.divergences.is_empty()
            || outcome
                .divergences
                .iter()
                .any(|reason| reason.trim().is_empty())
        {
            return Err(invalid());
        }
        let expected_scope = match self.terminal_state {
            NativeReplayTerminalState::Completed => completed_scope,
            NativeReplayTerminalState::UncaughtException => "guest_failure_prefix",
            NativeReplayTerminalState::EngineFailure => "engine_failure_prefix",
        };
        if outcome.verification_scope != expected_scope {
            return Err(invalid());
        }
        let completed = self.terminal_state == NativeReplayTerminalState::Completed;
        if completed {
            // The completed producer has a full result. If replay itself
            // failed, it returns an error instead of a completed comparison.
            if outcome.replay_terminal_state != NativeReplayTerminalState::Completed
                || outcome.ir3_hash_match.is_none()
                || outcome.ir4_witness_match.is_none()
                || outcome.execution_value_match.is_none()
                || outcome.instruction_count_match.is_none()
                || outcome.nondeterminism_trace_match.is_none()
                || outcome.lane_match.is_none()
                || outcome.exit_code_match.is_none()
                || outcome.decisions_match.is_none()
                || outcome.exception_value_match.is_some()
            {
                return Err(invalid());
            }
        } else if outcome.ir4_witness_match.is_some()
            || outcome.execution_value_match.is_some()
            || outcome.lane_match.is_some()
            || outcome.exit_code_match.is_some()
            || outcome.decisions_match.is_some()
            || outcome.ir3_hash_match.is_some() != self.failure_context
            || outcome.instruction_count_match.is_some() != self.failure_context
            || outcome.nondeterminism_trace_match.is_some() != self.failure_context
            || outcome.exception_value_match.is_some()
                != (self.terminal_state == NativeReplayTerminalState::UncaughtException)
        {
            // Legacy failed prefixes have no VM failure context. A child may
            // neither manufacture completion witnesses nor erase context that
            // the authenticated capture actually requires it to compare.
            return Err(invalid());
        }

        let comparisons_match = outcome.terminal_state_match
            && outcome.captured_trace_id == outcome.replay_trace_id
            && outcome.console_match
            && outcome.host_effects_match
            && [
                outcome.ir3_hash_match,
                outcome.ir4_witness_match,
                outcome.execution_value_match,
                outcome.instruction_count_match,
                outcome.nondeterminism_trace_match,
                outcome.lane_match,
                outcome.exit_code_match,
                outcome.exception_value_match,
            ]
            .into_iter()
            .all(|comparison| comparison != Some(false))
            && (expected_scope != POLICY_EQUIVALENCE_SCOPE
                || (!outcome.module_load_disabled && outcome.decisions_match == Some(true)));
        if outcome.matched && !comparisons_match {
            return Err(invalid());
        }
        // Completed outcomes expose every comparison contributing to their
        // verdict. Failure prefixes additionally compare typed diagnostics,
        // dropped console counts and consumed modules, so their valid negative
        // verdict can have only those explanatory divergences.
        if completed && !outcome.matched && comparisons_match {
            return Err(invalid());
        }
        Ok(())
    }
}

impl NativeReplayOutcome {
    fn completed_guest_execution_matches(&self) -> bool {
        self.schema_version == NATIVE_REPLAY_OUTCOME_SCHEMA
            && self.replay_kind == "native_reexecution"
            && matches!(
                self.verification_scope.as_str(),
                "guest_execution" | POLICY_EQUIVALENCE_SCOPE
            )
            && self.matched
            && self.divergences.is_empty()
            && !self.captured_trace_id.is_empty()
            && self.captured_trace_id == self.replay_trace_id
            && self.captured_terminal_state == NativeReplayTerminalState::Completed
            && self.replay_terminal_state == NativeReplayTerminalState::Completed
            && self.terminal_state_match
            && self.ir3_hash_match == Some(true)
            && self.ir4_witness_match == Some(true)
            && self.execution_value_match == Some(true)
            && self.instruction_count_match == Some(true)
            && self.console_match
            && self.host_effects_match
            && self.nondeterminism_trace_match == Some(true)
            && self.lane_match == Some(true)
            && self.exit_code_match == Some(true)
            && self.exception_value_match.is_none()
    }

    fn certified_failure_prefix_matches(&self, state: NativeReplayTerminalState) -> bool {
        let (scope, exception_comparison) = match state {
            NativeReplayTerminalState::UncaughtException => ("guest_failure_prefix", Some(true)),
            NativeReplayTerminalState::EngineFailure => ("engine_failure_prefix", None),
            NativeReplayTerminalState::Completed => return false,
        };
        self.schema_version == NATIVE_REPLAY_OUTCOME_SCHEMA
            && self.replay_kind == "native_reexecution"
            && self.verification_scope == scope
            && !self.module_load_disabled
            && self.matched
            && self.divergences.is_empty()
            && !self.captured_trace_id.trim().is_empty()
            && self.captured_trace_id == self.replay_trace_id
            && self.captured_terminal_state == state
            && self.replay_terminal_state == state
            && self.terminal_state_match
            && self.ir3_hash_match == Some(true)
            && self.instruction_count_match == Some(true)
            && self.nondeterminism_trace_match == Some(true)
            && self.exception_value_match == exception_comparison
            && self.console_match
            && self.host_effects_match
            && self.ir4_witness_match.is_none()
            && self.execution_value_match.is_none()
            && self.lane_match.is_none()
            && self.exit_code_match.is_none()
            && self.decisions_match.is_none()
    }

    /// A modern frozen-source guest exception whose complete captured failure
    /// prefix was reproduced. This certifies neither a completed execution nor
    /// original-policy equivalence, and excludes historical contextless failures.
    #[must_use]
    pub fn satisfies_certified_guest_exception_prefix(&self) -> bool {
        self.certified_failure_prefix_matches(NativeReplayTerminalState::UncaughtException)
    }

    /// A modern frozen-source interpreter stop whose typed reason, diagnostic,
    /// execution context and finalized effect prefix were reproduced. A worker
    /// interruption or incomplete observation has no such verdict; a matching
    /// prefix never acquires completed-run or original-policy witnesses.
    #[must_use]
    pub fn satisfies_certified_engine_failure_prefix(&self) -> bool {
        self.certified_failure_prefix_matches(NativeReplayTerminalState::EngineFailure)
    }

    /// Returns `true` iff guest execution matched AND original policy decisions
    /// were re-derived under an intact frozen-module capability population.
    #[must_use]
    pub fn satisfies_policy_equivalence(&self) -> bool {
        self.completed_guest_execution_matches()
            && !self.module_load_disabled
            && self.decisions_match == Some(true)
    }

    /// Upgrade a replay outcome to [`POLICY_EQUIVALENCE_SCOPE`], failing closed
    /// (`matched = false`) whenever policy decisions diverged, were not
    /// captured (e.g., interrupted/failure-prefix runs), or ran with
    /// `module_load_disabled`.
    #[must_use]
    pub fn into_policy_equivalence_outcome(mut self) -> Self {
        // Inspect the original verdict before changing its scope. The fields
        // are public and deserializable, so matched=true alone is insufficient;
        // a missing comparison or failure-prefix label must stay a refusal.
        let guest_matches = self.completed_guest_execution_matches();
        self.verification_scope = POLICY_EQUIVALENCE_SCOPE.to_string();
        if !guest_matches
            && !self
                .divergences
                .iter()
                .any(|d| d == POLICY_GUEST_EXECUTION_DIVERGENCE)
        {
            self.divergences
                .push(POLICY_GUEST_EXECUTION_DIVERGENCE.to_string());
        }
        if self.module_load_disabled || self.decisions_match.is_none() {
            if !self
                .divergences
                .iter()
                .any(|d| d == POLICY_EQUIVALENCE_UNAVAILABLE_DIVERGENCE)
            {
                self.divergences
                    .push(POLICY_EQUIVALENCE_UNAVAILABLE_DIVERGENCE.to_string());
            }
            self.policy_comparison_note = "Original-policy equivalence requires authenticated frozen module sources and completed decision capture; uncertified or interrupted runs fail closed.".to_string();
        } else if self.decisions_match == Some(false) {
            if !self
                .divergences
                .iter()
                .any(|d| d == POLICY_DECISION_DIVERGENCE)
            {
                self.divergences
                    .push(POLICY_DECISION_DIVERGENCE.to_string());
            }
            self.policy_comparison_note = "Original-policy equivalence enforced fail-closed: re-executed policy decisions diverged from the captured run.".to_string();
        } else if !guest_matches {
            self.policy_comparison_note = "Original-policy equivalence refused: guest execution is failed, incomplete, or internally inconsistent; matching policy decisions cannot override that verdict.".to_string();
        } else {
            self.policy_comparison_note = "Captured control-policy decisions and completed guest execution matched under authenticated frozen module sources. This scope does not certify unrecorded scheduler state or provide stepwise time travel.".to_string();
        }
        self.matched = guest_matches
            && self.divergences.is_empty()
            && !self.module_load_disabled
            && self.decisions_match == Some(true);
        self
    }

    /// Fail-closed check requiring both guest execution match and policy-decision
    /// equivalence.
    pub fn enforce_policy_equivalence(&self) -> Result<(), String> {
        let promoted = self.clone().into_policy_equivalence_outcome();
        if promoted.matched {
            Ok(())
        } else {
            Err(promoted.divergences.join("; "))
        }
    }
}

/// Execute only after authenticating the enclosing signed incident bundle.
#[cfg(feature = "engine")]
pub fn reexecute(capture: &NativeReplayCapture) -> Result<NativeReplayOutcome, String> {
    engine::reexecute(capture)
}

/// Execute a restricted branch in the calling process after verifying the
/// original run. The caller must authenticate the capture independently. Use
/// [`counterfactual_supervised`] for untrusted workloads so startup, native
/// execution and cleanup share a process-enforced deadline.
#[cfg(feature = "engine")]
pub fn counterfactual(
    capture: &NativeReplayCapture,
    denied_capabilities: &[String],
) -> Result<NativeCounterfactualOutcome, String> {
    if denied_capabilities.len() > MAX_NATIVE_COUNTERFACTUAL_DENIALS
        || denied_capabilities
            .iter()
            .any(|capability| capability.len() > 64)
    {
        return Err("native counterfactual denial request exceeds its bounds".to_string());
    }
    let request = NativeCounterfactualRequest {
        denied_capabilities: denied_capabilities.to_vec(),
        module_restrictions: None,
    };
    counterfactual_request(capture, &request)
}

/// Execute a versioned restriction request after authenticating its capture.
/// Prefer [`counterfactual_request_supervised`] for an owned-process deadline.
#[cfg(feature = "engine")]
pub fn counterfactual_request(
    capture: &NativeReplayCapture,
    request: &NativeCounterfactualRequest,
) -> Result<NativeCounterfactualOutcome, String> {
    request.validate()?;
    engine::counterfactual_request(capture, request)
}

/// Re-execute under [`POLICY_EQUIVALENCE_SCOPE`], failing closed when policy
/// decisions diverge or when original capability/module context is unavailable.
#[cfg(feature = "engine")]
pub fn reexecute_with_policy_equivalence(
    capture: &NativeReplayCapture,
) -> Result<NativeReplayOutcome, String> {
    reexecute(capture).map(NativeReplayOutcome::into_policy_equivalence_outcome)
}

/// Default and maximum operator budgets for isolated native incident replay.
pub const DEFAULT_NATIVE_REPLAY_TIMEOUT_MS: u64 = 30_000;
pub const MAX_NATIVE_REPLAY_TIMEOUT_MS: u64 = 300_000;

/// Re-execute authenticated captured inputs in an owned process with bounded
/// startup, execution and protocol draining. The caller must first verify the
/// enclosing incident's independent authority, exactly as for reexecute.
/// Linux launches the currently mapped image through /proc/self/exe; other
/// platforms refuse this supervised scope rather than run without its bounds.
#[cfg(feature = "engine")]
pub fn reexecute_supervised(
    capture: &NativeReplayCapture,
    timeout: std::time::Duration,
) -> Result<NativeReplayOutcome, String> {
    #[cfg(target_os = "linux")]
    {
        supervised::reexecute(capture, timeout)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (capture, timeout);
        Err("supervised native incident replay currently requires Linux".to_string())
    }
}

/// Supervised re-execution promoted to [`POLICY_EQUIVALENCE_SCOPE`].
#[cfg(feature = "engine")]
pub fn reexecute_supervised_with_policy_equivalence(
    capture: &NativeReplayCapture,
    timeout: std::time::Duration,
) -> Result<NativeReplayOutcome, String> {
    reexecute_supervised(capture, timeout).map(NativeReplayOutcome::into_policy_equivalence_outcome)
}

/// Verify a completed original or certified guest-exception prefix, then execute
/// a capability-restricted branch under one startup/execution/drain deadline.
/// The caller must authenticate the incident, source capture and runtime authority
/// independently before calling. No branch can repeat live host effects.
#[cfg(feature = "engine")]
pub fn counterfactual_supervised(
    capture: &NativeReplayCapture,
    denied_capabilities: &[String],
    timeout: std::time::Duration,
) -> Result<NativeCounterfactualOutcome, String> {
    // Bound allocations before cloning caller-owned strings into the protocol.
    if denied_capabilities.len() > MAX_NATIVE_COUNTERFACTUAL_DENIALS
        || denied_capabilities
            .iter()
            .any(|capability| capability.len() > 64)
    {
        return Err("native counterfactual denial request exceeds its bounds".to_string());
    }
    let request = NativeCounterfactualRequest {
        denied_capabilities: denied_capabilities.to_vec(),
        module_restrictions: None,
    };
    counterfactual_request_supervised(capture, &request, timeout)
}

/// Execute capability and/or exact captured source-file restrictions. Parent
/// and child independently bind source selectors to the authenticated graph;
/// a restriction never opens a live path or creates a new resolution route.
#[cfg(feature = "engine")]
pub fn counterfactual_request_supervised(
    capture: &NativeReplayCapture,
    request: &NativeCounterfactualRequest,
    timeout: std::time::Duration,
) -> Result<NativeCounterfactualOutcome, String> {
    request.validate()?;
    #[cfg(target_os = "linux")]
    {
        supervised::counterfactual(capture, request, timeout)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (capture, request, timeout);
        Err("supervised native counterfactual execution currently requires Linux".to_string())
    }
}

/// Inspect a verified completed native capture using the engine's reverse-via-re-run
/// `TimeTravelCursor`, `TimeTravelDebugger`, causal `why(tick)` chain, security
/// breakpoints, and optional offline `InterpreterCore` state snapshot.
/// Never dispatches live filesystem, network, environment, or process effects.
#[cfg(feature = "engine")]
pub fn time_travel_inspect(
    capture: &NativeReplayCapture,
    request: &NativeTimeTravelRequest,
) -> Result<NativeTimeTravelReport, String> {
    request.validate()?;
    engine::time_travel_inspect(capture, request)
}

/// Execute a bounded deterministic `--robot` JSON-line debugger transcript over a
/// verified completed native capture. Each input line yields exactly one JSON
/// response line; malformed input yields `{"ok":false,...}` without panicking.
#[cfg(feature = "engine")]
pub fn time_travel_robot(
    capture: &NativeReplayCapture,
    request: &NativeTimeTravelRobotRequest,
) -> Result<Vec<String>, String> {
    request.validate()?;
    engine::time_travel_robot(capture, request).map(|result| result.responses)
}

/// Supervised variant of [`time_travel_inspect`] sharing one owned-process
/// deadline across startup, baseline verification, time-travel navigation, and
/// protocol draining.
#[cfg(feature = "engine")]
pub fn time_travel_inspect_supervised(
    capture: &NativeReplayCapture,
    request: &NativeTimeTravelRequest,
    timeout: std::time::Duration,
) -> Result<NativeTimeTravelReport, String> {
    request.validate()?;
    #[cfg(target_os = "linux")]
    {
        supervised::time_travel_inspect(capture, request, timeout)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (capture, request, timeout);
        Err("supervised native time-travel inspection currently requires Linux".to_string())
    }
}

/// Supervised variant of [`time_travel_robot`] sharing one owned-process
/// deadline across startup, baseline verification, robot session execution, and
/// protocol draining.
#[cfg(feature = "engine")]
pub fn time_travel_robot_supervised(
    capture: &NativeReplayCapture,
    request: &NativeTimeTravelRobotRequest,
    timeout: std::time::Duration,
) -> Result<Vec<String>, String> {
    request.validate()?;
    #[cfg(target_os = "linux")]
    {
        supervised::time_travel_robot(capture, request, timeout)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (capture, request, timeout);
        Err("supervised native time-travel robot session currently requires Linux".to_string())
    }
}

/// Select the private replay child before parsing public CLI commands. This
/// worker never verifies or signs an incident: the parent authenticates the
/// bundle, and the child verifies the captured execution before any requested
/// restricted branch. Both operations install only captured-input providers.
#[doc(hidden)]
pub fn maybe_run_internal_native_replay_worker() -> Result<bool, String> {
    #[cfg(all(feature = "engine", target_os = "linux"))]
    {
        supervised::maybe_run_worker()
    }
    #[cfg(not(all(feature = "engine", target_os = "linux")))]
    {
        Ok(false)
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
mod supervised {
    use super::{
        MAX_NATIVE_REPLAY_PAYLOAD_BYTES, MAX_NATIVE_REPLAY_TIMEOUT_MS, NativeCounterfactualOutcome,
        NativeCounterfactualRequest, NativeReplayCapture, NativeReplayOutcome,
        NativeReplayWorkerExpectation, NativeTimeTravelReport, NativeTimeTravelRequest,
        NativeTimeTravelRobotRequest, NativeTimeTravelRobotResult,
    };
    use crate::migration::smoke_supervisor::{StopReason, Stream, supervise_with_redirected_input};
    use serde::{Deserialize, Serialize, de::DeserializeOwned};
    use sha2::{Digest, Sha256};
    use std::io::{self, Read, Seek, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const WORKER_ARG: &str = "__franken-native-replay-worker-v2";
    const REQUEST_SCHEMA: &str = "franken-node/native-replay-worker-request/v2";
    const RESPONSE_SCHEMA: &str = "franken-node/native-replay-worker-response/v2";
    const FRAME_MAGIC: &[u8; 8] = b"FNRPLY2\0";
    const HEADER_BYTES: usize = 8 + 8 + 32;
    // The outer JSON escapes the already serialized capture once more.
    const BODY_LIMIT: usize = 2 * MAX_NATIVE_REPLAY_PAYLOAD_BYTES
        + 2 * super::MAX_NATIVE_COUNTERFACTUAL_DENIALS * 4096
        + super::MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES
        + 4096;
    // Time-travel responses can include one or more full VM heap snapshots.
    const TIME_TRAVEL_RESPONSE_BODY_LIMIT: usize = super::MAX_NATIVE_TIME_TRAVEL_RESPONSE_BYTES;
    const DIAGNOSTIC_LIMIT: usize = 64 * 1024;
    const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

    const fn response_body_limit(operation: &Operation) -> usize {
        match operation {
            Operation::Replay | Operation::Counterfactual(_) => BODY_LIMIT,
            Operation::TimeTravelInspect(_) | Operation::TimeTravelRobot(_) => {
                TIME_TRAVEL_RESPONSE_BODY_LIMIT
            }
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        content = "request",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    enum Operation {
        Replay,
        Counterfactual(NativeCounterfactualRequest),
        TimeTravelInspect(NativeTimeTravelRequest),
        TimeTravelRobot(NativeTimeTravelRobotRequest),
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        content = "outcome",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    enum WorkerOutcome {
        Replay(Box<NativeReplayOutcome>),
        Counterfactual(Box<NativeCounterfactualOutcome>),
        TimeTravelInspect(Box<NativeTimeTravelReport>),
        TimeTravelRobot(Box<NativeTimeTravelRobotResult>),
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        schema_version: String,
        request_id: String,
        capture: NativeReplayCapture,
        operation: Operation,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Response {
        schema_version: String,
        request_id: String,
        request_sha256: String,
        outcome: Result<WorkerOutcome, String>,
    }

    struct FrameWriter {
        bytes: Vec<u8>,
        body_limit: usize,
    }

    impl Write for FrameWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > (self.body_limit + HEADER_BYTES).saturating_sub(self.bytes.len()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "native replay protocol frame exceeds its byte limit",
                ));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn encode_frame(value: &impl Serialize) -> Result<Vec<u8>, String> {
        encode_frame_with_limit(value, BODY_LIMIT)
    }

    fn encode_frame_with_limit(
        value: &impl Serialize,
        body_limit: usize,
    ) -> Result<Vec<u8>, String> {
        let mut writer = FrameWriter {
            bytes: vec![0; HEADER_BYTES],
            body_limit,
        };
        serde_json::to_writer(&mut writer, value)
            .map_err(|error| format!("encode native replay protocol frame: {error}"))?;
        let length = writer.bytes.len() - HEADER_BYTES;
        let digest = Sha256::digest(&writer.bytes[HEADER_BYTES..]);
        writer.bytes[..8].copy_from_slice(FRAME_MAGIC);
        writer.bytes[8..16].copy_from_slice(&(length as u64).to_le_bytes());
        writer.bytes[16..HEADER_BYTES].copy_from_slice(&digest);
        Ok(writer.bytes)
    }

    fn body_length_with_limit(header: &[u8], body_limit: usize) -> Result<usize, String> {
        if header.len() < HEADER_BYTES || &header[..8] != FRAME_MAGIC {
            return Err(
                "native replay protocol frame has an invalid version or header".to_string(),
            );
        }
        let length = u64::from_le_bytes(
            header[8..16]
                .try_into()
                .map_err(|_| "native replay protocol length is invalid".to_string())?,
        );
        let length = usize::try_from(length)
            .map_err(|_| "native replay protocol length is not representable".to_string())?;
        if length == 0 || length > body_limit {
            return Err("native replay protocol frame exceeds its byte limit".to_string());
        }
        Ok(length)
    }

    fn decode_frame_with_limit<T: DeserializeOwned>(
        frame: &[u8],
        body_limit: usize,
    ) -> Result<T, String> {
        let length = body_length_with_limit(frame, body_limit)?;
        if frame.len() != HEADER_BYTES + length {
            return Err(
                "native replay protocol frame is truncated or has trailing bytes".to_string(),
            );
        }
        let body = &frame[HEADER_BYTES..];
        if frame[16..HEADER_BYTES] != Sha256::digest(body)[..] {
            return Err("native replay protocol frame digest mismatch".to_string());
        }
        serde_json::from_slice(body)
            .map_err(|error| format!("invalid native replay protocol JSON: {error}"))
    }

    fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, String> {
        decode_frame_with_limit(frame, BODY_LIMIT)
    }

    fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>, String> {
        let mut header = [0_u8; HEADER_BYTES];
        reader
            .read_exact(&mut header)
            .map_err(|error| format!("read native replay protocol header: {error}"))?;
        let length = body_length_with_limit(&header, BODY_LIMIT)?;
        let mut frame = vec![0_u8; HEADER_BYTES + length];
        frame[..HEADER_BYTES].copy_from_slice(&header);
        reader
            .read_exact(&mut frame[HEADER_BYTES..])
            .map_err(|error| format!("read native replay protocol body: {error}"))?;
        let mut trailing = [0_u8; 1];
        loop {
            match reader.read(&mut trailing) {
                Ok(0) => return Ok(frame),
                Ok(_) => {
                    return Err("native replay protocol request has trailing bytes".to_string());
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(format!("read native replay protocol request end: {error}"));
                }
            }
        }
    }

    fn remaining(deadline: Instant) -> Result<Duration, String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err("native replay timed out before verification completed".to_string())
        } else {
            Ok(remaining)
        }
    }

    pub(super) fn reexecute(
        capture: &NativeReplayCapture,
        timeout: Duration,
    ) -> Result<NativeReplayOutcome, String> {
        match launch(capture, Operation::Replay, timeout)? {
            WorkerOutcome::Replay(outcome) => Ok(*outcome),
            _ => Err("native replay worker returned another operation's result".to_string()),
        }
    }

    pub(super) fn counterfactual(
        capture: &NativeReplayCapture,
        request: &NativeCounterfactualRequest,
        timeout: Duration,
    ) -> Result<NativeCounterfactualOutcome, String> {
        request.validate()?;
        match launch(capture, Operation::Counterfactual(request.clone()), timeout)? {
            WorkerOutcome::Counterfactual(outcome) => Ok(*outcome),
            _ => {
                Err("native counterfactual worker returned another operation's result".to_string())
            }
        }
    }

    pub(super) fn time_travel_inspect(
        capture: &NativeReplayCapture,
        request: &NativeTimeTravelRequest,
        timeout: Duration,
    ) -> Result<NativeTimeTravelReport, String> {
        request.validate()?;
        match launch(
            capture,
            Operation::TimeTravelInspect(request.clone()),
            timeout,
        )? {
            WorkerOutcome::TimeTravelInspect(report) => Ok(*report),
            _ => Err("native time-travel worker returned another operation's result".to_string()),
        }
    }

    pub(super) fn time_travel_robot(
        capture: &NativeReplayCapture,
        request: &NativeTimeTravelRobotRequest,
        timeout: Duration,
    ) -> Result<Vec<String>, String> {
        request.validate()?;
        match launch(
            capture,
            Operation::TimeTravelRobot(request.clone()),
            timeout,
        )? {
            WorkerOutcome::TimeTravelRobot(result) => Ok(result.responses),
            _ => Err(
                "native time-travel robot worker returned another operation's result".to_string(),
            ),
        }
    }

    fn launch(
        capture: &NativeReplayCapture,
        operation: Operation,
        timeout: Duration,
    ) -> Result<WorkerOutcome, String> {
        if timeout < Duration::from_millis(1)
            || timeout > Duration::from_millis(MAX_NATIVE_REPLAY_TIMEOUT_MS)
        {
            return Err(format!(
                "native replay timeout must be 1..={MAX_NATIVE_REPLAY_TIMEOUT_MS} milliseconds"
            ));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| "native replay deadline overflow".to_string())?;
        let mut expectation = NativeReplayWorkerExpectation::from_capture(capture)?;
        if let Operation::Counterfactual(request) = &operation {
            // Source expansion is derived in the parent before launching the
            // worker. The returned target list can never define its own scope.
            expectation.counterfactual_capabilities(request)?;
            expectation.modules =
                super::engine::counterfactual_module_expectation(capture, request)?;
        }
        let request_id = uuid::Uuid::now_v7().to_string();
        let request = Request {
            schema_version: REQUEST_SCHEMA.to_string(),
            request_id: request_id.clone(),
            capture: capture.clone(),
            operation: operation.clone(),
        };
        let frame = encode_frame(&request)?;
        let request_sha256 = hex::encode(Sha256::digest(&frame));
        // A fresh anonymous regular file avoids a blocking pipe writer and
        // leaves no private captured source in a named temporary artifact.
        let mut input = tempfile::tempfile()
            .map_err(|error| format!("stage native replay request: {error}"))?;
        input
            .write_all(&frame)
            .and_then(|()| input.rewind())
            .map_err(|error| format!("write native replay request: {error}"))?;
        drop(frame);
        drop(request);
        remaining(deadline)?;
        let mut command = Command::new("/proc/self/exe");
        // Independently recompile authenticated builtins during replay.
        // Neither the capture nor an ambient cache may supply executable IR.
        command
            .env("FRANKEN_NATIVE_CACHE", "0")
            .env_remove("FRANKEN_NATIVE_CACHE_DIR");
        command.args([WORKER_ARG, &request_id, &std::process::id().to_string()]);
        supervise(
            &mut command,
            Stdio::from(input),
            &request_id,
            &request_sha256,
            &operation,
            &expectation,
            deadline,
        )
    }

    fn supervise(
        command: &mut Command,
        input: Stdio,
        request_id: &str,
        request_sha256: &str,
        operation: &Operation,
        expectation: &NativeReplayWorkerExpectation,
        deadline: Instant,
    ) -> Result<WorkerOutcome, String> {
        // Derive authority and eligibility before starting the untrusted
        // workload. The worker's returned grants or tape length cannot define
        // the expected attenuation or the denominator of its observation.
        let counterfactual_capabilities = match operation {
            Operation::Replay | Operation::TimeTravelInspect(_) | Operation::TimeTravelRobot(_) => {
                None
            }
            Operation::Counterfactual(request) => {
                Some(expectation.counterfactual_capabilities(request)?)
            }
        };
        if let Operation::TimeTravelInspect(request) = operation {
            request.validate()?;
            if expectation.terminal_state != super::NativeReplayTerminalState::Completed {
                return Err(
                    "native time-travel inspection requires a completed native capture".to_string(),
                );
            }
            if request.require_policy_equivalence && expectation.module_load_disabled {
                return Err(
                    "native time-travel policy equivalence requires authenticated frozen module sources"
                        .to_string(),
                );
            }
        }
        if let Operation::TimeTravelRobot(request) = operation {
            request.validate()?;
            if expectation.terminal_state != super::NativeReplayTerminalState::Completed {
                return Err(
                    "native time-travel robot session requires a completed native capture"
                        .to_string(),
                );
            }
            if request.require_policy_equivalence && expectation.module_load_disabled {
                return Err(
                    "native time-travel policy equivalence requires authenticated frozen module sources"
                        .to_string(),
                );
            }
        }
        if let Operation::Counterfactual(request) = operation
            && request.module_restrictions.is_some() != expectation.modules.is_some()
        {
            return Err(
                "native counterfactual request has no authenticated module projection".into(),
            );
        }
        let response_limit = response_body_limit(operation);
        let mut stdout = Vec::new();
        let mut diagnostics = 0_usize;
        let completion = supervise_with_redirected_input(
            command,
            deadline,
            DRAIN_TIMEOUT,
            input,
            |_| Ok(()),
            |stream, bytes| match stream {
                Stream::Stdout => {
                    if bytes.len() > (response_limit + HEADER_BYTES).saturating_sub(stdout.len()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "native replay worker stdout exceeds the protocol frame limit",
                        ));
                    }
                    stdout.extend_from_slice(bytes);
                    Ok(())
                }
                Stream::Stderr => {
                    if bytes.len() > DIAGNOSTIC_LIMIT.saturating_sub(diagnostics) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "native replay worker diagnostics exceed the byte limit",
                        ));
                    }
                    diagnostics += bytes.len();
                    Ok(())
                }
            },
        )
        .map_err(|error| format!("native replay supervision failed: {error:#}"))?;
        match completion.reason {
            StopReason::RuntimeTimeout => {
                return Err("native replay timed out; worker was killed and reaped".to_string());
            }
            StopReason::PipeTimeout => {
                return Err(
                    "native replay worker did not close its protocol streams; verification refused"
                        .to_string(),
                );
            }
            StopReason::Exited => {}
        }
        if !completion.status.success() {
            return Err(format!(
                "native replay worker exited without completing verification: {}",
                completion.status
            ));
        }
        // The shared supervisor has proved exit, drained both pipes, and
        // completed cleanup. Never accept a prefix emitted by a live child.
        let response: Response = decode_frame_with_limit(&stdout, response_limit)?;
        if response.schema_version != RESPONSE_SCHEMA
            || response.request_id != request_id
            || response.request_sha256 != request_sha256
        {
            return Err("native replay worker response does not match this request".to_string());
        }
        remaining(deadline)?;
        let outcome = response.outcome?;
        match (operation, &outcome) {
            (Operation::Replay, WorkerOutcome::Replay(replayed)) => {
                expectation.validate_outcome(replayed, "guest_execution")?;
            }
            (Operation::Counterfactual(request), WorkerOutcome::Counterfactual(branched)) => {
                expectation
                    .validate_outcome(&branched.baseline, super::POLICY_EQUIVALENCE_SCOPE)?;
                let retained = counterfactual_capabilities.as_deref().ok_or_else(|| {
                    "native counterfactual request has no authenticated authority projection"
                        .to_string()
                })?;
                branched.validate_for_request(
                    &expectation.capture_payload_sha256,
                    request,
                    retained,
                    expectation.captured_host_effects,
                    expectation.ordered_effects.as_ref(),
                    expectation.modules.as_ref(),
                )?;
            }
            (Operation::TimeTravelInspect(request), WorkerOutcome::TimeTravelInspect(report)) => {
                let completed_scope = if request.require_policy_equivalence {
                    super::POLICY_EQUIVALENCE_SCOPE
                } else {
                    "guest_execution"
                };
                expectation.validate_outcome(&report.baseline, completed_scope)?;
                report.validate_for_request(&expectation.capture_payload_sha256, request)?;
            }
            (Operation::TimeTravelRobot(request), WorkerOutcome::TimeTravelRobot(result)) => {
                result.validate_for_request(expectation, request)?;
            }
            _ => {
                return Err("native replay worker returned another operation's result".to_string());
            }
        }
        Ok(outcome)
    }

    pub(super) fn maybe_run_worker() -> Result<bool, String> {
        use rustix::process::{Signal, getppid, set_parent_process_death_signal};

        let mut args = std::env::args_os();
        let _ = args.next();
        if args.next().as_deref() != Some(std::ffi::OsStr::new(WORKER_ARG)) {
            return Ok(false);
        }
        let request_id = args
            .next()
            .and_then(|value| value.into_string().ok())
            .ok_or_else(|| "native replay worker requires a request identity".to_string())?;
        uuid::Uuid::parse_str(&request_id)
            .map_err(|_| "native replay worker request identity is invalid".to_string())?;
        let parent_pid = args
            .next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|pid| *pid > 0)
            .ok_or_else(|| "native replay worker requires its supervisor PID".to_string())?;
        if args.next().is_some() {
            return Err("native replay worker received unexpected arguments".to_string());
        }
        // Configure this before any replay thread exists, then recheck PPid
        // to close the race where the supervisor died before PR_SET_PDEATHSIG.
        set_parent_process_death_signal(Some(Signal::KILL))
            .map_err(|error| format!("bind native replay worker lifetime: {error}"))?;
        if getppid().map(|pid| pid.as_raw_pid()) != Some(parent_pid) {
            return Err("native replay supervisor exited before worker startup".to_string());
        }
        let frame = read_frame(&mut io::stdin().lock())?;
        let request_sha256 = hex::encode(Sha256::digest(&frame));
        let request: Request = decode_frame(&frame)?;
        if request.schema_version != REQUEST_SCHEMA || request.request_id != request_id {
            return Err("native replay worker request does not match its launch".to_string());
        }
        request.capture.validate()?;
        let response_limit = response_body_limit(&request.operation);
        let outcome = match request.operation {
            Operation::Replay => super::reexecute(&request.capture)
                .map(|outcome| WorkerOutcome::Replay(Box::new(outcome))),
            Operation::Counterfactual(restrictions) => {
                restrictions.validate()?;
                super::counterfactual_request(&request.capture, &restrictions)
                    .map(|outcome| WorkerOutcome::Counterfactual(Box::new(outcome)))
            }
            Operation::TimeTravelInspect(tt_request) => {
                tt_request.validate()?;
                super::time_travel_inspect(&request.capture, &tt_request)
                    .map(|report| WorkerOutcome::TimeTravelInspect(Box::new(report)))
            }
            Operation::TimeTravelRobot(robot_request) => {
                robot_request.validate()?;
                super::engine::time_travel_robot(&request.capture, &robot_request)
                    .map(|result| WorkerOutcome::TimeTravelRobot(Box::new(result)))
            }
        };
        let response = Response {
            schema_version: RESPONSE_SCHEMA.to_string(),
            request_id,
            request_sha256,
            // Each in-process path validates the complete canonical capture.
            // A counterfactual also verifies the original run before branching;
            // both executions are covered by the parent's single deadline.
            outcome,
        };
        let response = encode_frame_with_limit(&response, response_limit)?;
        let stdout = io::stdout();
        let mut output = stdout.lock();
        output
            .write_all(&response)
            .and_then(|()| output.flush())
            .map_err(|error| format!("write native replay worker response: {error}"))?;
        Ok(true)
    }

    #[cfg(test)]
    mod tests {
        use super::super::NATIVE_REPLAY_OUTCOME_SCHEMA;
        use super::*;

        const REQUEST_ID: &str = "019a0000-0000-7000-8000-000000000001";
        const REQUEST_DIGEST: &str =
            "1111111111111111111111111111111111111111111111111111111111111111";

        fn refusal_response() -> Response {
            Response {
                schema_version: RESPONSE_SCHEMA.to_string(),
                request_id: REQUEST_ID.to_string(),
                request_sha256: REQUEST_DIGEST.to_string(),
                outcome: Err("captured transcript verification refused".to_string()),
            }
        }

        fn shell_fixture(
            script: &str,
            frame: &[u8],
            timeout: Duration,
        ) -> (Result<NativeReplayOutcome, String>, u32) {
            let (outcome, pid) =
                shell_fixture_operation(script, frame, timeout, &Operation::Replay);
            (
                outcome.and_then(|outcome| match outcome {
                    WorkerOutcome::Replay(outcome) => Ok(*outcome),
                    _ => Err("replay fixture received another operation's result".to_string()),
                }),
                pid,
            )
        }

        fn shell_fixture_operation(
            script: &str,
            frame: &[u8],
            timeout: Duration,
            operation: &Operation,
        ) -> (Result<WorkerOutcome, String>, u32) {
            let work = tempfile::tempdir().expect("create replay process fixture");
            let response = work.path().join("response.bin");
            let pid_path = work.path().join("worker.pid");
            std::fs::write(&response, frame).expect("write bounded response fixture");
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", script, "replay-supervision-fixture"])
                .arg(response)
                .arg(&pid_path);
            let outcome = supervise(
                &mut command,
                Stdio::null(),
                REQUEST_ID,
                REQUEST_DIGEST,
                operation,
                &NativeReplayWorkerExpectation {
                    capture_payload_sha256: REQUEST_DIGEST.to_string(),
                    trace_id: "captured-protocol-fixture".to_string(),
                    terminal_state: super::super::NativeReplayTerminalState::Completed,
                    module_load_disabled: matches!(operation, Operation::Replay),
                    failure_context: false,
                    declared_capabilities: vec![
                        "fs_read".to_string(),
                        "fs_write".to_string(),
                        "module_load".to_string(),
                    ],
                    captured_host_effects: 2,
                    process_capture: false,
                    ordered_effects: None,
                    modules: None,
                },
                Instant::now() + timeout,
            );
            let pid = std::fs::read_to_string(pid_path)
                .expect("the actual fixture process must have started")
                .parse()
                .expect("fixture wrote its process ID");
            (outcome, pid)
        }

        fn completed_replay_outcome() -> NativeReplayOutcome {
            NativeReplayOutcome {
                schema_version: NATIVE_REPLAY_OUTCOME_SCHEMA.to_string(),
                replay_kind: "native_reexecution".to_string(),
                verification_scope: "guest_execution".to_string(),
                module_load_disabled: true,
                matched: true,
                divergences: Vec::new(),
                captured_trace_id: "captured-protocol-fixture".to_string(),
                replay_trace_id: "captured-protocol-fixture".to_string(),
                captured_terminal_state: super::super::NativeReplayTerminalState::Completed,
                replay_terminal_state: super::super::NativeReplayTerminalState::Completed,
                terminal_state_match: true,
                ir3_hash_match: Some(true),
                ir4_witness_match: Some(true),
                execution_value_match: Some(true),
                instruction_count_match: Some(true),
                console_match: true,
                host_effects_match: true,
                nondeterminism_trace_match: Some(true),
                lane_match: Some(true),
                exit_code_match: Some(true),
                exception_value_match: None,
                decisions_match: Some(true),
                policy_comparison_note: "protocol acceptance fixture".to_string(),
            }
        }

        fn time_travel_robot_protocol_result(
            require_policy_equivalence: bool,
        ) -> NativeTimeTravelRobotResult {
            let mut baseline = completed_replay_outcome();
            baseline.module_load_disabled = false;
            if require_policy_equivalence {
                baseline = baseline.into_policy_equivalence_outcome();
            }
            NativeTimeTravelRobotResult {
                capture_payload_sha256: REQUEST_DIGEST.to_string(),
                baseline,
                // This fixture verifies the parent protocol only and makes no
                // assertion that an interpreter snapshot was reconstructed.
                responses: vec![
                    r#"{"ok":false,"error":"fixture deliberately supplies no snapshot"}"#
                        .to_string(),
                ],
            }
        }

        fn counterfactual_protocol_outcome() -> NativeCounterfactualOutcome {
            use super::super::{
                NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA, NATIVE_COUNTERFACTUAL_SCOPE,
                NativeCounterfactualConsoleEntry, NativeReplayTerminalState,
            };

            let mut baseline = completed_replay_outcome();
            baseline.module_load_disabled = false;
            baseline.decisions_match = Some(true);
            NativeCounterfactualOutcome {
                schema_version: NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA.to_string(),
                execution_kind: "native_counterfactual".to_string(),
                verification_scope: NATIVE_COUNTERFACTUAL_SCOPE.to_string(),
                capture_payload_sha256: REQUEST_DIGEST.to_string(),
                baseline: baseline.into_policy_equivalence_outcome(),
                denied_capabilities: vec!["fs_write".to_string()],
                retained_declared_capabilities: vec![
                    "fs_read".to_string(),
                    "module_load".to_string(),
                ],
                terminal_state: NativeReplayTerminalState::Completed,
                execution_value: Some("private-protocol-result".to_string()),
                exception_value: None,
                engine_failure: None,
                exit_code: None,
                instructions_executed: Some(10),
                console_output: vec![NativeCounterfactualConsoleEntry {
                    level: "log".to_string(),
                    message: "private-protocol-console".to_string(),
                    instruction_index: 3,
                }],
                captured_host_effects: 2,
                consumed_host_effects: 1,
                unused_original_host_effects: 1,
                ordered_effects: None,
                modules: None,
                console_matches_original: false,
                execution_value_matches_original: Some(false),
                terminal_state_matches_original: true,
                replay_certified: false,
                policy_equivalence_certified: false,
            }
        }

        #[test]
        fn replay_protocol_rejects_tampering_truncation_trailing_and_unknown_fields() {
            let frame = encode_frame(&refusal_response()).unwrap();
            let response: Response = decode_frame(&frame).unwrap();
            assert_eq!(
                response.outcome.unwrap_err(),
                "captured transcript verification refused"
            );

            let mut bad_magic = frame.clone();
            bad_magic[0] ^= 1;
            let mut bad_length = frame.clone();
            bad_length[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            let mut bad_digest = frame.clone();
            bad_digest[16] ^= 1;
            let mut trailing = frame.clone();
            trailing.push(0);
            for invalid in [
                bad_magic,
                bad_length,
                bad_digest,
                trailing,
                frame[..HEADER_BYTES - 1].to_vec(),
                frame[..frame.len() - 1].to_vec(),
            ] {
                assert!(decode_frame::<Response>(&invalid).is_err());
            }
            let mut unknown = serde_json::to_value(refusal_response()).unwrap();
            unknown["unexpected_authority"] = serde_json::json!(true);
            assert!(decode_frame::<Response>(&encode_frame(&unknown).unwrap()).is_err());

            let mut encoded = encode_frame(&refusal_response()).unwrap();
            encoded.push(0);
            assert!(read_frame(&mut encoded.as_slice()).is_err());
        }

        #[test]
        fn replay_supervisor_binds_response_and_preserves_engine_refusal() {
            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"";
            let frame = encode_frame(&refusal_response()).unwrap();
            let (outcome, pid) = shell_fixture(script, &frame, Duration::from_secs(2));
            assert_eq!(
                outcome.unwrap_err(),
                "captured transcript verification refused"
            );
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());

            for field in ["schema", "request", "digest"] {
                let mut response = refusal_response();
                match field {
                    "schema" => response.schema_version.push_str("-other"),
                    "request" => response.request_id.push_str("-other"),
                    "digest" => response.request_sha256 = "0".repeat(64),
                    _ => unreachable!(),
                }
                let frame = encode_frame(&response).unwrap();
                let (outcome, pid) = shell_fixture(script, &frame, Duration::from_secs(2));
                assert!(outcome.unwrap_err().contains("does not match this request"));
                assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
            }
        }

        #[test]
        fn replay_supervisor_accepts_only_consistent_completed_outcomes() {
            // This exercises the process protocol, not engine equivalence.
            // Actual replay matches are covered by incident CLI integration.
            let expected = completed_replay_outcome();
            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"";
            let mut response = refusal_response();
            response.outcome = Ok(WorkerOutcome::Replay(Box::new(expected.clone())));
            let frame = encode_frame(&response).unwrap();
            let (outcome, pid) = shell_fixture(script, &frame, Duration::from_secs(2));
            assert_eq!(outcome.unwrap(), expected);
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());

            for invalid in [
                "schema",
                "matched",
                "divergences",
                "kind",
                "scope",
                "capture-trace",
                "replay-trace",
                "terminal",
                "module-authority",
                "missing-witness",
                "false-witness",
                "host-effects",
                "console",
                "invented-exception",
            ] {
                let mut outcome = expected.clone();
                match invalid {
                    "schema" => outcome.schema_version.push_str("-other"),
                    "matched" => outcome.matched = false,
                    "divergences" => outcome.divergences.push("console".to_string()),
                    "kind" => outcome.replay_kind = "recorded_trace".to_string(),
                    "scope" => outcome.verification_scope = "guest_failure_prefix".to_string(),
                    "capture-trace" => outcome.captured_trace_id.push_str("-other"),
                    "replay-trace" => outcome.replay_trace_id.push_str("-other"),
                    "terminal" => outcome.terminal_state_match = false,
                    "module-authority" => outcome.module_load_disabled = false,
                    "missing-witness" => outcome.ir4_witness_match = None,
                    "false-witness" => outcome.ir3_hash_match = Some(false),
                    "host-effects" => outcome.host_effects_match = false,
                    "console" => outcome.console_match = false,
                    "invented-exception" => outcome.exception_value_match = Some(true),
                    _ => unreachable!(),
                }
                response.outcome = Ok(WorkerOutcome::Replay(Box::new(outcome)));
                let frame = encode_frame(&response).unwrap();
                let (outcome, pid) = shell_fixture(script, &frame, Duration::from_secs(2));
                assert!(
                    outcome
                        .unwrap_err()
                        .contains("invalid verification outcome")
                );
                assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
            }

            let mut divergent = expected;
            divergent.matched = false;
            divergent.host_effects_match = false;
            divergent.divergences.push(
                "re-executed host-effect transcript differs from the captured run".to_string(),
            );
            response.outcome = Ok(WorkerOutcome::Replay(Box::new(divergent.clone())));
            let (result, pid) = shell_fixture(
                script,
                &encode_frame(&response).unwrap(),
                Duration::from_secs(2),
            );
            assert_eq!(result.unwrap(), divergent);
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        }

        #[test]
        fn native_time_travel_robot_supervisor_requires_request_bound_completed_baseline() {
            // Process-protocol fixtures exercise rejection at the actual parent
            // boundary. Engine tests independently execute genuine captures.
            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"";
            for (require_policy_equivalence, decisions_match) in
                [(false, true), (false, false), (true, true)]
            {
                let request = NativeTimeTravelRobotRequest {
                    lines: vec![r#"{"cmd":"inspect","tick":0}"#.to_string()],
                    checkpoint_interval: None,
                    redact_secret_values: true,
                    require_policy_equivalence,
                };
                let mut expected = time_travel_robot_protocol_result(require_policy_equivalence);
                expected.baseline.decisions_match = Some(decisions_match);
                let mut response = refusal_response();
                response.outcome = Ok(WorkerOutcome::TimeTravelRobot(Box::new(expected.clone())));
                let frame = encode_frame(&response).unwrap();
                let (outcome, pid) = shell_fixture_operation(
                    script,
                    &frame,
                    Duration::from_secs(2),
                    &Operation::TimeTravelRobot(request),
                );
                let WorkerOutcome::TimeTravelRobot(accepted) = outcome.unwrap() else {
                    panic!("wrong robot result variant");
                };
                assert_eq!(accepted.responses, expected.responses);
                assert_eq!(accepted.baseline, expected.baseline);
                assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
            }

            let request = NativeTimeTravelRobotRequest {
                lines: vec![r#"{"cmd":"inspect","tick":0}"#.to_string()],
                checkpoint_interval: None,
                redact_secret_values: true,
                require_policy_equivalence: true,
            };
            for invalid in [
                "capture-digest",
                "capture-trace",
                "replay-trace",
                "scope",
                "module-authority",
                "missing-witness",
                "policy-decisions",
                "divergent-baseline",
                "empty-divergent-baseline",
                "response-count",
                "embedded-newline",
                "invalid-json",
                "bare-json",
                "success-without-payload",
                "success-with-error",
                "refusal-with-payload",
                "empty-refusal",
            ] {
                let mut expected = time_travel_robot_protocol_result(true);
                let mut requested = request.clone();
                match invalid {
                    "capture-digest" => expected.capture_payload_sha256 = "0".repeat(64),
                    "capture-trace" => expected.baseline.captured_trace_id.push_str("-other"),
                    "replay-trace" => expected.baseline.replay_trace_id.push_str("-other"),
                    "scope" => expected.baseline.verification_scope = "guest_execution".into(),
                    "module-authority" => expected.baseline.module_load_disabled = true,
                    "missing-witness" => expected.baseline.execution_value_match = None,
                    "policy-decisions" => expected.baseline.decisions_match = Some(false),
                    "divergent-baseline" | "empty-divergent-baseline" => {
                        // This is a consistent negative replay outcome, valid
                        // for ordinary replay but ineligible for time travel.
                        expected.baseline.matched = false;
                        expected.baseline.host_effects_match = false;
                        expected
                            .baseline
                            .divergences
                            .push("host effects diverged".into());
                        if invalid == "empty-divergent-baseline" {
                            expected.responses.clear();
                            requested.lines.clear();
                        }
                    }
                    "response-count" => expected.responses.clear(),
                    "embedded-newline" => expected.responses[0].push('\n'),
                    "invalid-json" => expected.responses[0] = "{".into(),
                    "bare-json" => expected.responses[0] = "true".into(),
                    "success-without-payload" => expected.responses[0] = r#"{"ok":true}"#.into(),
                    "success-with-error" => {
                        expected.responses[0] =
                            r#"{"ok":true,"payload":{},"error":"contradiction"}"#.into();
                    }
                    "refusal-with-payload" => {
                        expected.responses[0] =
                            r#"{"ok":false,"payload":{},"error":"contradiction"}"#.into();
                    }
                    "empty-refusal" => expected.responses[0] = r#"{"ok":false,"error":" "}"#.into(),
                    _ => unreachable!(),
                }
                let mut response = refusal_response();
                response.outcome = Ok(WorkerOutcome::TimeTravelRobot(Box::new(expected)));
                let (outcome, pid) = shell_fixture_operation(
                    script,
                    &encode_frame(&response).unwrap(),
                    Duration::from_secs(2),
                    &Operation::TimeTravelRobot(requested),
                );
                assert!(outcome.is_err(), "accepted invalid robot result: {invalid}");
                assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
            }
        }

        #[test]
        fn native_time_travel_robot_supervisor_refuses_unwitnessed_transcript() {
            let request = NativeTimeTravelRobotRequest {
                lines: vec![r#"{"cmd":"state"}"#.to_string()],
                checkpoint_interval: None,
                redact_secret_values: true,
                require_policy_equivalence: false,
            };
            let mut response = refusal_response();
            response.outcome = Ok(WorkerOutcome::TimeTravelRobot(Box::new(
                time_travel_robot_protocol_result(false),
            )));
            let mut unwitnessed = serde_json::to_value(&response).unwrap();
            assert_eq!(unwitnessed["outcome"]["Ok"]["kind"], "time_travel_robot");
            // The old child protocol returned only response strings, so valid
            // JSON could reach the caller without any baseline witness.
            unwitnessed["outcome"]["Ok"]["outcome"] = serde_json::json!([
                r#"{"ok":false,"error":"fixture deliberately supplies no snapshot"}"#
            ]);
            let (outcome, pid) = shell_fixture_operation(
                "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"",
                &encode_frame(&unwitnessed).unwrap(),
                Duration::from_secs(2),
                &Operation::TimeTravelRobot(request),
            );
            assert!(
                outcome
                    .unwrap_err()
                    .contains("invalid native replay protocol JSON")
            );
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        }

        #[test]
        fn native_time_travel_robot_worker_diagnostics_omit_private_responses() {
            let mut result = time_travel_robot_protocol_result(false);
            result.responses[0] =
                r#"{"ok":true,"payload":{"private":"private-robot-register-value"}}"#.into();
            let diagnostic = format!(
                "{:?}",
                WorkerOutcome::TimeTravelRobot(Box::new(result.clone()))
            );
            assert!(!diagnostic.contains("private-robot-register-value"));
            assert!(
                serde_json::to_string(&result)
                    .unwrap()
                    .contains("private-robot-register-value")
            );
        }

        #[test]
        fn counterfactual_request_bounds_and_diagnostics_preserve_private_outputs() {
            for denied_capabilities in [
                Vec::new(),
                vec!["fs_write".to_string(), "fs_write".to_string()],
                vec!["fs:write".to_string()],
                vec![" fs_write".to_string()],
                vec!["fs_write\0".to_string()],
                vec!["a".repeat(65)],
                (0..=super::super::MAX_NATIVE_COUNTERFACTUAL_DENIALS)
                    .map(|index| format!("capability_{index}"))
                    .collect(),
            ] {
                assert!(
                    NativeCounterfactualRequest {
                        denied_capabilities,
                        module_restrictions: None,
                    }
                    .validate()
                    .is_err()
                );
            }
            NativeCounterfactualRequest {
                denied_capabilities: vec!["fs_write".to_string(), "network_egress".to_string()],
                module_restrictions: None,
            }
            .validate()
            .unwrap();

            let observation = counterfactual_protocol_outcome();
            let diagnostic = format!("{observation:?} {:?}", observation.console_output[0]);
            assert!(!diagnostic.contains("private-protocol-result"));
            assert!(!diagnostic.contains("private-protocol-console"));
            let exported = serde_json::to_string(&observation).unwrap();
            assert!(exported.contains("private-protocol-result"));
            assert!(exported.contains("private-protocol-console"));
        }

        #[test]
        fn counterfactual_supervisor_binds_restrictions_baseline_and_observations() {
            // These are process-protocol fixtures. Native branch execution is
            // independently exercised by engine and incident CLI tests.
            let expected = counterfactual_protocol_outcome();
            let operation = Operation::Counterfactual(NativeCounterfactualRequest {
                denied_capabilities: expected.denied_capabilities.clone(),
                module_restrictions: None,
            });
            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"";
            for mutation in 0..21 {
                let mut observation = expected.clone();
                match mutation {
                    0 => {}
                    1 => observation.schema_version.push_str("-other"),
                    2 => observation.capture_payload_sha256 = "0".repeat(64),
                    3 => observation.denied_capabilities = vec!["network_egress".to_string()],
                    4 => observation.baseline.decisions_match = Some(false),
                    5 => observation.baseline.module_load_disabled = true,
                    6 => observation.replay_certified = true,
                    7 => observation.policy_equivalence_certified = true,
                    8 => observation.unused_original_host_effects += 1,
                    9 => observation.execution_value = None,
                    10 => observation.exception_value = Some("not an exception".to_string()),
                    11 => observation.console_output[0].level = "unknown".to_string(),
                    12 => observation
                        .retained_declared_capabilities
                        .push("fs_write".to_string()),
                    13 => observation.terminal_state_matches_original = false,
                    14 => observation
                        .retained_declared_capabilities
                        .push("network_egress".to_string()),
                    15 => {
                        observation.retained_declared_capabilities.remove(0);
                    }
                    16 => observation
                        .retained_declared_capabilities
                        .push("fs_read".to_string()),
                    17 => observation.retained_declared_capabilities[0] = "fs:read".to_string(),
                    18 => {
                        observation.captured_host_effects += 1;
                        observation.unused_original_host_effects += 1;
                    }
                    19 => {
                        observation.captured_host_effects = 0;
                        observation.consumed_host_effects = 0;
                        observation.unused_original_host_effects = 0;
                    }
                    20 => observation.retained_declared_capabilities.reverse(),
                    _ => unreachable!(),
                }
                let mut response = refusal_response();
                response.outcome = Ok(WorkerOutcome::Counterfactual(Box::new(observation)));
                let frame = encode_frame(&response).unwrap();
                let (result, pid) =
                    shell_fixture_operation(script, &frame, Duration::from_secs(2), &operation);
                if mutation == 0 {
                    let WorkerOutcome::Counterfactual(observation) = result.unwrap() else {
                        panic!("expected the requested counterfactual operation");
                    };
                    assert_eq!(*observation, expected);
                } else {
                    assert!(result.is_err(), "mutation {mutation}");
                }
                assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
            }
        }

        #[test]
        fn counterfactual_supervisor_rejects_operation_confusion_and_unfinished_workers() {
            let observation = counterfactual_protocol_outcome();
            let operation = Operation::Counterfactual(NativeCounterfactualRequest {
                denied_capabilities: observation.denied_capabilities.clone(),
                module_restrictions: None,
            });
            let mut response = refusal_response();
            response.outcome = Ok(WorkerOutcome::Counterfactual(Box::new(observation)));
            let frame = encode_frame(&response).unwrap();
            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"";
            let (result, pid) = shell_fixture(script, &frame, Duration::from_secs(2));
            assert!(result.unwrap_err().contains("another operation's result"));
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());

            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"; while :; do :; done";
            let (result, pid) =
                shell_fixture_operation(script, &frame, Duration::from_millis(100), &operation);
            assert!(result.unwrap_err().contains("timed out"));
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());

            response.outcome = Ok(WorkerOutcome::Replay(Box::new(completed_replay_outcome())));
            let frame = encode_frame(&response).unwrap();
            let script = "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"";
            let (result, pid) =
                shell_fixture_operation(script, &frame, Duration::from_secs(2), &operation);
            assert!(result.unwrap_err().contains("another operation's result"));
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        }

        #[test]
        fn replay_supervisor_reaps_timeout_abort_and_invalid_output() {
            let frame = encode_frame(&refusal_response()).unwrap();
            for (script, timeout, expected) in [
                (
                    "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"; while :; do :; done",
                    Duration::from_millis(100),
                    "timed out",
                ),
                (
                    "printf '%s' \"$$\" > \"$2\"; ulimit -c 0; kill -ABRT \"$$\"",
                    Duration::from_secs(2),
                    "exited without completing verification",
                ),
                (
                    "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"; exit 7",
                    Duration::from_secs(2),
                    "exited without completing verification",
                ),
                (
                    "printf '%s' \"$$\" > \"$2\"; /bin/cat \"$1\"; printf trailing",
                    Duration::from_secs(2),
                    "truncated or has trailing bytes",
                ),
                (
                    "printf '%s' \"$$\" > \"$2\"; printf short",
                    Duration::from_secs(2),
                    "invalid version or header",
                ),
                (
                    "printf '%s' \"$$\" > \"$2\"; /bin/cat /dev/zero",
                    Duration::from_secs(2),
                    "stdout exceeds the protocol frame limit",
                ),
                (
                    "printf '%s' \"$$\" > \"$2\"; /bin/cat /dev/zero >&2",
                    Duration::from_secs(2),
                    "diagnostics exceed the byte limit",
                ),
            ] {
                let started = Instant::now();
                let (outcome, pid) = shell_fixture(script, &frame, timeout);
                let error =
                    outcome.expect_err("incomplete verification must never yield a verdict");
                assert!(error.contains(expected), "{expected}: {error}");
                assert!(
                    started.elapsed() < Duration::from_secs(6),
                    "deadline and cleanup must remain bounded"
                );
                assert!(
                    !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                    "replay fixture leader must have been reaped"
                );
            }
        }
    }
}

#[cfg(any(feature = "engine", test))]
mod denied_capability {
    // This finite compatibility list is also consumed by the independent SDK.
    // Dispatcher-family prefixes are deliberately absent: they include names
    // that do not identify any implemented hostcall or authority.
    const LEGACY_DENIED_CAPABILITY_TAGS: &[&str] = &[
        "vm_dispatch",
        "gc_invoke",
        "ir_lowering",
        "policy_read",
        "policy_write",
        "evidence_emit",
        "decision_invoke",
        "network_egress",
        "lease_management",
        "idempotency_derive",
        "extension_lifecycle",
        "heap_allocate",
        "env_read",
        "process_spawn",
        "fs_read",
        "fs_write",
        "module_load",
        "console",
        "timer",
        "builtin",
        "declassify",
        "random_read",
        "module:require",
        "module:import",
        "module.import",
        "module:dynamic_import",
        "fs",
        "fs.read",
        "fs:read",
        "fs:read:promise",
        "fs.write",
        "fs:write",
        "env.read",
        "env.has",
        "env:read",
        "env:has",
        "network",
        "net",
        "net.write",
        "network.write",
        "net.send",
        "net.connect",
        "net:connect",
        "net.fetch",
        "net:fetch",
        "net.request",
        "net:request",
        "net.outbound",
        "net:outbound",
        "net:client_request",
        "telemetry.emit",
        "evidence.emit",
        "timer.set",
        "random.read",
        "process.spawn",
    ];

    // The engine bounds retained capability-gate tags to 256 bytes. Retain
    // the exact spelling rather than canonicalizing a refusal into another
    // authority. The containing signed capture authenticates this metadata;
    // only native reexecution can certify that the same engine stop recurs.
    const MAX_DENIED_CAPABILITY_TAG_BYTES: usize = 256;

    pub(super) fn validate_denied_capability(
        capability: &str,
        diagnostic: &str,
        has_failure_context: bool,
    ) -> Result<(), String> {
        if capability.is_empty()
            || capability.len() > MAX_DENIED_CAPABILITY_TAG_BYTES
            || capability
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(
                "captured denied capability must be a nonempty, bounded tag without whitespace or control characters"
                    .to_string(),
            );
        }
        if diagnostic != format!("capability denied: {capability}") {
            return Err(
                "captured denied capability does not match its exact native diagnostic".to_string(),
            );
        }
        if !LEGACY_DENIED_CAPABILITY_TAGS.contains(&capability) && !has_failure_context {
            return Err(
                "captured noncanonical capability denial requires a sealed failure context"
                    .to_string(),
            );
        }
        // A suffix such as ':confidentiality' is only part of the denied tag.
        // A guest can request that spelling as an unknown hostcall. The pinned
        // engine's public failure context does not distinguish the gate refusal
        // from an IFC stop, so this contract never infers flow labels or a sink.
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn exact_denial_contract_preserves_only_finite_legacy_spellings_without_context() {
            for capability in LEGACY_DENIED_CAPABILITY_TAGS {
                let diagnostic = format!("capability denied: {capability}");
                validate_denied_capability(capability, &diagnostic, false).unwrap();
                validate_denied_capability(capability, &diagnostic, true).unwrap();
            }
            for capability in [
                "fs:write:confidentiality",
                "console:log:confidentiality",
                "console:future",
                "builtin:future",
                "timer:future",
                "declassify:future",
                "future.authority",
                "guest:λ",
            ] {
                let diagnostic = format!("capability denied: {capability}");
                validate_denied_capability(capability, &diagnostic, true).unwrap();
                assert!(
                    validate_denied_capability(capability, &diagnostic, false)
                        .unwrap_err()
                        .contains("sealed failure context"),
                    "dispatcher prefixes cannot authorize legacy evidence for {capability}",
                );
            }
        }

        #[test]
        fn exact_denial_contract_bounds_utf8_and_refuses_whitespace_controls_and_forged_text() {
            let limit = "λ".repeat(128);
            validate_denied_capability(&limit, &format!("capability denied: {limit}"), true)
                .unwrap();
            for capability in [
                String::new(),
                "x".repeat(257),
                "λ".repeat(129),
                " fs_read".into(),
                "fs_read ".into(),
                "fs\tread".into(),
                "fs\nread".into(),
                "fs\0read".into(),
                "fs\u{a0}read".into(),
                "fs\u{85}read".into(),
            ] {
                let error = validate_denied_capability(
                    &capability,
                    &format!("capability denied: {capability}"),
                    true,
                )
                .unwrap_err();
                assert!(error.contains("bounded tag"));
            }
            for diagnostic in [
                "capability denied: fs_write",
                "uncaught exception: capability denied: fs_read",
                "capability denied: fs_read\n",
                "instruction budget exhausted: 1/1",
            ] {
                assert!(
                    validate_denied_capability("fs_read", diagnostic, true)
                        .unwrap_err()
                        .contains("exact native diagnostic"),
                );
            }
        }
    }
}

#[cfg(any(feature = "engine", test))]
mod memory_budget {
    /// A memory stop is a failed execution prefix, including when interpreter
    /// initialization itself exceeds the configured ceiling. Its two limits
    /// belong to one execution profile; matching each against a different lane
    /// would authenticate a budget which the original run never received.
    pub(super) fn validate_memory_budget(
        requested_bytes: u64,
        max_bytes: u64,
        requested_heap_objects: u32,
        max_heap_objects: u32,
        profiles: &[(u64, u32)],
        diagnostic: &str,
        has_failure_context: bool,
    ) -> Result<(), String> {
        if max_bytes == 0 || max_heap_objects == 0 {
            return Err("captured memory limits must be positive".to_string());
        }
        if !has_failure_context {
            return Err("captured memory stop requires a sealed failure context".to_string());
        }
        if !profiles.contains(&(max_bytes, max_heap_objects)) {
            return Err(
                "captured memory limits do not belong to a single captured execution profile"
                    .to_string(),
            );
        }
        // The engine uses MAX as an accounting-overflow sentinel and refuses
        // it even with a configured MAX ceiling. Treating equality as an
        // ordinary in-budget allocation would erase that fail-closed stop.
        if requested_bytes != u64::MAX
            && requested_bytes <= max_bytes
            && requested_heap_objects <= max_heap_objects
        {
            return Err(
                "captured memory stop does not exceed a limit or identify accounting overflow"
                    .to_string(),
            );
        }
        if diagnostic
            != format!(
                "memory budget exceeded: requested {requested_heap_objects} heap objects / {requested_bytes} bytes, limits {max_heap_objects} heap objects / {max_bytes} bytes"
            )
        {
            return Err(
                "captured memory stop does not match its exact native diagnostic".to_string(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn diagnostic(bytes: u64, max_bytes: u64, objects: u32, max_objects: u32) -> String {
            format!(
                "memory budget exceeded: requested {objects} heap objects / {bytes} bytes, limits {max_objects} heap objects / {max_bytes} bytes"
            )
        }

        #[test]
        fn memory_stop_contract_accepts_independent_limits_and_accounting_overflow() {
            for (bytes, max_bytes, objects, max_objects) in [
                (65, 64, 100, 100),
                (64, 64, 101, 100),
                (65, 64, 101, 100),
                (u64::MAX, u64::MAX, u32::MAX, u32::MAX),
                (u64::MAX, 64, 0, 100),
            ] {
                validate_memory_budget(
                    bytes,
                    max_bytes,
                    objects,
                    max_objects,
                    &[(max_bytes, max_objects)],
                    &diagnostic(bytes, max_bytes, objects, max_objects),
                    true,
                )
                .unwrap();
            }
        }

        #[test]
        fn memory_stop_contract_rejects_mixed_profiles_unexceeded_limits_and_missing_context() {
            let profiles = [(64, 100), (512, 1000)];
            for (bytes, max_bytes, objects, max_objects, has_context, expected) in [
                (65, 64, 100, 100, false, "sealed failure context"),
                (
                    513,
                    512,
                    100,
                    100,
                    true,
                    "single captured execution profile",
                ),
                (
                    65,
                    64,
                    1001,
                    1000,
                    true,
                    "single captured execution profile",
                ),
                (65, 63, 100, 100, true, "single captured execution profile"),
                (64, 64, 100, 100, true, "does not exceed a limit"),
                (63, 64, 99, 100, true, "does not exceed a limit"),
                (1, 0, 100, 100, true, "must be positive"),
                (65, 64, 1, 0, true, "must be positive"),
            ] {
                let error = validate_memory_budget(
                    bytes,
                    max_bytes,
                    objects,
                    max_objects,
                    &profiles,
                    &diagnostic(bytes, max_bytes, objects, max_objects),
                    has_context,
                )
                .unwrap_err();
                assert!(error.contains(expected), "{error}");
            }
            for text in [
                "uncaught exception: memory budget exceeded",
                "memory budget exceeded: requested 100 heap objects / 65 bytes, limits 100 heap objects / 63 bytes",
                "memory budget exceeded: requested 100 heap objects / 65 bytes, limits 100 heap objects / 64 bytes\n",
            ] {
                assert!(
                    validate_memory_budget(65, 64, 100, 100, &profiles, text, true)
                        .unwrap_err()
                        .contains("exact native diagnostic"),
                );
            }
        }
    }
}

#[cfg(feature = "engine")]
pub use engine::{CapturedModuleSources, CapturingProcessSpawnProvider};

#[cfg(feature = "engine")]
mod engine {
    use super::denied_capability::validate_denied_capability;
    use super::memory_budget::validate_memory_budget;
    use base64::Engine as _;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::extensions::artifact_contract::EffectiveCapabilityCeiling;
    use crate::ops::engine_dispatcher::PublisherHostAuthority;
    use crate::supply_chain::module_resolution_graph::file_resolution::source_graph::{
        CapturedModuleGraph, capsule, engine_resolver::CapturedEngineResolver,
    };
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{
        ConsoleEntry, ConsoleLevel, ExecutionResult, InterpreterConfig, InterpreterCore,
        InterpreterError, LaneChoice,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::deterministic_replay::{
        FullWitnessMode, NondeterminismTrace, ReplayMode,
    };
    use frankenengine_engine::evidence_ledger::RuntimeEvidenceAuthority;
    use frankenengine_engine::execution_orchestrator::{
        ExecutionOrchestrator, ExtensionPackage, FailedExecutionReplayContext, LossMatrixPreset,
        OrchestratorConfig, OrchestratorError, OrchestratorResult, ProcessSpawnAttemptAuthority,
    };
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{
        ExecutionOutcome, Ir0Module, Ir3Module, Ir4Module, WitnessEventKind,
    };
    use frankenengine_engine::lowering_pipeline::{
        AmbientAuthorityGrant, LoweringContext, lower_ir0_to_ir3,
    };
    use frankenengine_engine::module_resolver::{
        CapabilityPolicyHook, ExecutionModuleResolver, ModuleReplayAuthorization,
        ModuleReplayEvent, ModuleReplayLimits, ModuleResolver, ModuleSyntax, ResolutionContext,
        ResolutionErrorCode, ResolutionOutcome,
    };
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
    use frankenengine_engine::replay_time_travel::{TimeTravelConfig, TimeTravelCursor};
    use frankenengine_engine::runtime_config::RuntimeConfig;
    use frankenengine_engine::security_epoch::SecurityEpoch;
    use frankenengine_engine::time_travel_debugger::{
        Breakpoint, DebuggerEvent, DebuggerEventKind, InterpreterStateSnapshot, RobotRequest,
        RobotResponse, RobotSession, SECRET_LABEL_LEVEL, TimeTravelDebugger,
    };
    use frankenengine_extension_host::host_effect_journal::{
        HostEffectJournalAttemptRecord, HostEffectJournalEntry, HostEffectJournalError,
        InMemoryHostEffectJournal,
    };
    use frankenengine_extension_host::host_io::{
        HostIoCapability, HostIoControl, HostIoError, HostIoExceptionProvenance, HostIoOutcome,
        HostIoProvider, HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript,
    };
    use frankenengine_extension_host::process_spawn::{
        ProcessSpawnCapability, ProcessSpawnControl, ProcessSpawnError, ProcessSpawnOutcome,
        ProcessSpawnProvider, ProcessSpawnRequest, ProcessSpawnResponse,
    };

    use super::*;

    const REPLAY_STACK_BYTES: usize = 64 * 1024 * 1024;
    const MAX_PROCESS_PREPARATION_ENTRIES: usize = 4096;
    const MAX_PROCESS_PREPARATION_BYTES: usize = MAX_NATIVE_REPLAY_PAYLOAD_BYTES / 2;

    /// Exact observations retained before the original frozen graph is consumed.
    /// Its pins gain authority only through the containing authenticated capture.
    #[derive(Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CapturedModuleSources {
        capsule_base64: String,
        capsule_digest: String,
        graph_input_hash: String,
    }

    impl std::fmt::Debug for CapturedModuleSources {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CapturedModuleSources")
                .field("sources", &"[redacted]")
                .finish_non_exhaustive()
        }
    }

    fn check_frozen_module_context<'a>(
        graph: &CapturedModuleGraph,
        module_root: Option<&'a str>,
        source_file: Option<&str>,
        module_conditions: &[String],
    ) -> Result<&'a std::path::Path, String> {
        let configured_conditions: BTreeSet<_> = module_conditions.iter().collect();
        let captured_conditions: BTreeSet<_> = graph
            .report()
            .options
            .additional_conditions
            .iter()
            .collect();
        if graph.report().options.conditions.is_some()
            || configured_conditions != captured_conditions
        {
            return Err(
                "frozen replay package conditions differ from the captured settings".into(),
            );
        }
        let root = module_root
            .map(std::path::Path::new)
            .filter(|root| root.is_absolute())
            .ok_or_else(|| {
                "frozen replay requires its original absolute module origin".to_string()
            })?;
        if source_file != root.join(graph.admitted_entrypoint()).to_str() {
            return Err("frozen replay entrypoint differs from the captured package".into());
        }
        Ok(root)
    }

    impl CapturedModuleSources {
        pub(crate) fn capture(graph: &CapturedModuleGraph) -> Result<Self, String> {
            let encoded = capsule::encode(graph)
                .map_err(|_| "cannot encode frozen replay module sources".to_string())?;
            // Bound expansion before allocating base64. The complete payload,
            // including the entry source and settings, has its own tighter cap.
            if encoded.bytes().len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES / 4 * 3 {
                return Err("frozen replay module sources exceed the capture byte budget".into());
            }
            Ok(Self {
                capsule_base64: base64::engine::general_purpose::STANDARD.encode(encoded.bytes()),
                capsule_digest: encoded.digest().to_owned(),
                graph_input_hash: graph.report().input_hash.clone(),
            })
        }

        fn restore(
            &self,
            package: &ExtensionPackage,
            settings: &CapturedOrchestratorSettings,
        ) -> Result<(ResolutionOutcome, ExecutionModuleResolver), String> {
            self.restore_restricted(package, settings, None)
                .map(|(entry, resolver, _)| (entry, resolver))
        }

        fn restore_restricted(
            &self,
            package: &ExtensionPackage,
            settings: &CapturedOrchestratorSettings,
            restrictions: Option<&NativeCounterfactualModuleRestrictions>,
        ) -> Result<
            (
                ResolutionOutcome,
                ExecutionModuleResolver,
                Option<NativeCounterfactualModuleExpectation>,
            ),
            String,
        > {
            let graph = self.replay_graph()?;
            let root = check_frozen_module_context(
                &graph,
                package.module_root.as_deref(),
                package.source_file.as_deref(),
                &settings.module_conditions,
            )?;
            let resolver = Arc::new(
                CapturedEngineResolver::new_with_parser_options(
                    graph,
                    &self.graph_input_hash,
                    settings.parser_options.clone(),
                )
                .map_err(|_| "invalid frozen replay source graph".to_string())?,
            );
            let mut policy = CapabilityPolicyHook::new(
                package
                    .capabilities
                    .iter()
                    .filter_map(|capability| RuntimeCapability::from_tag_str(capability))
                    .collect(),
            );
            let modules = if let Some(restrictions) = restrictions {
                restrictions.validate()?;
                let bindings = resolver
                    .counterfactual_source_restrictions(&restrictions.denied_source_paths)
                    .map_err(|error| {
                        format!("native counterfactual source-file restriction refused: {error}")
                    })?;
                let denied_sources: Vec<_> = bindings
                    .into_iter()
                    .map(|binding| {
                        policy
                            .denied_specifiers
                            .extend(binding.denied_module_ids.iter().cloned());
                        NativeCounterfactualModuleBinding {
                            source_path: binding.source_path,
                            source_sha256: binding.source_sha256,
                            denied_module_ids: binding.denied_module_ids,
                        }
                    })
                    .collect();
                Some(NativeCounterfactualModuleExpectation {
                    installed: NativeCounterfactualModuleOutcome {
                        graph_input_hash: self.graph_input_hash.clone(),
                        denied_sources,
                        policy_sha256: native_module_policy_sha256(&policy)?,
                        observed_denial: None,
                    },
                    known_referrers: resolver
                        .module_attribution_specs()
                        .into_iter()
                        .map(|source| source.id)
                        .collect(),
                    policy_id: settings.policy_id.clone(),
                })
            } else {
                None
            };
            let policy = Arc::new(policy);
            let admission_context = ResolutionContext::new(
                "native-module-admission",
                "native-module-admission",
                &settings.policy_id,
            );
            let entry = resolver
                .resolve(
                    &resolver.entry_request(),
                    &admission_context,
                    policy.as_ref(),
                )
                .map_err(|_| "frozen replay entrypoint policy admission failed".to_string())?;
            let syntax = entry.module.record.syntax;
            let commonjs = syntax == ModuleSyntax::CommonJs;
            let goal = match syntax {
                ModuleSyntax::Script | ModuleSyntax::CommonJs => ParseGoal::Script,
                _ => ParseGoal::Module,
            };
            if entry.module.record.source != package.source
                || commonjs != settings.commonjs_entry
                || goal != settings.parse_goal
            {
                return Err(
                    "frozen replay prepared source or syntax differs from the captured execution"
                        .into(),
                );
            }
            let runtime = resolver
                .execution_replayable_resolver(root, policy.as_ref().clone(), None)
                .map_err(|_| "cannot restore frozen replay module resolver".to_string())?;
            Ok((entry, runtime, modules))
        }

        fn replay_graph(&self) -> Result<CapturedModuleGraph, String> {
            if self.capsule_base64.len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES {
                return Err("frozen replay module sources exceed the capture byte budget".into());
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&self.capsule_base64)
                .map_err(|_| "invalid frozen replay module encoding".to_string())?;
            if base64::engine::general_purpose::STANDARD.encode(&bytes) != self.capsule_base64 {
                return Err("noncanonical frozen replay module encoding".into());
            }
            capsule::replay(&bytes, &self.capsule_digest)
                .map_err(|_| "invalid frozen replay module capsule".to_string())
        }

        /// Rebuild only node's bounded static graph and canonical identities.
        /// This intentionally avoids engine source preparation, including TS
        /// normalization, so the parent never invokes the engine parser.
        fn project_restrictions(
            &self,
            capabilities: &[String],
            module_root: Option<&str>,
            source_file: Option<&str>,
            module_conditions: &[String],
            policy_id: &str,
            restrictions: &NativeCounterfactualModuleRestrictions,
        ) -> Result<NativeCounterfactualModuleExpectation, String> {
            restrictions.validate()?;
            let graph = self.replay_graph()?;
            check_frozen_module_context(&graph, module_root, source_file, module_conditions)?;
            let projected = CapturedEngineResolver::project_counterfactual_source_restrictions(
                graph,
                &self.graph_input_hash,
                &restrictions.denied_source_paths,
            )
            .map_err(|error| {
                format!("native counterfactual source-file restriction refused: {error}")
            })?;
            let mut policy = CapabilityPolicyHook::new(
                capabilities
                    .iter()
                    .filter_map(|tag| RuntimeCapability::from_tag_str(tag))
                    .collect(),
            );
            let denied_sources = projected
                .restrictions
                .into_iter()
                .map(|binding| {
                    policy
                        .denied_specifiers
                        .extend(binding.denied_module_ids.iter().cloned());
                    NativeCounterfactualModuleBinding {
                        source_path: binding.source_path,
                        source_sha256: binding.source_sha256,
                        denied_module_ids: binding.denied_module_ids,
                    }
                })
                .collect();
            Ok(NativeCounterfactualModuleExpectation {
                installed: NativeCounterfactualModuleOutcome {
                    graph_input_hash: projected.graph_input_hash,
                    denied_sources,
                    policy_sha256: native_module_policy_sha256(&policy)?,
                    observed_denial: None,
                },
                known_referrers: projected.known_referrers,
                policy_id: policy_id.to_owned(),
            })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum CapturedProcessPreparation {
        Preflight {
            request: ProcessSpawnRequest,
            outcome: Result<(), ProcessSpawnError>,
        },
        Prepare {
            request: ProcessSpawnRequest,
            outcome: Result<ProcessSpawnRequest, ProcessSpawnError>,
        },
    }

    impl CapturedProcessPreparation {
        fn request(&self) -> &ProcessSpawnRequest {
            match self {
                Self::Preflight { request, .. } | Self::Prepare { request, .. } => request,
            }
        }

        fn is_preflight(&self) -> bool {
            matches!(self, Self::Preflight { .. })
        }
    }

    #[derive(Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum ProcessPreparationObservation<'a> {
        Preflight {
            request: &'a ProcessSpawnRequest,
            outcome: &'a Result<(), ProcessSpawnError>,
        },
        Prepare {
            request: &'a ProcessSpawnRequest,
            outcome: &'a Result<ProcessSpawnRequest, ProcessSpawnError>,
        },
    }

    #[derive(Debug, Default)]
    struct ProcessPreparationState {
        entries: Vec<CapturedProcessPreparation>,
        encoded_bytes: usize,
        error: Option<String>,
    }

    /// Transparent capture around the already authenticated product provider.
    /// This never grants process authority or changes the live provider's result.
    /// Preparation is captured rather than reimplementing signed alias, shell,
    /// and request-limit policy in the replay engine.
    #[derive(Debug)]
    pub struct CapturingProcessSpawnProvider {
        inner: Arc<dyn ProcessSpawnProvider>,
        state: Mutex<ProcessPreparationState>,
    }

    impl CapturingProcessSpawnProvider {
        pub fn new(inner: Arc<dyn ProcessSpawnProvider>) -> Self {
            Self {
                inner,
                state: Mutex::new(ProcessPreparationState::default()),
            }
        }

        fn record(&self, observation: ProcessPreparationObservation<'_>) {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            if state.error.is_some() {
                return;
            }
            // Serialize borrowed inputs through a bounded writer before cloning
            // anything guest-controlled into retained preparation evidence.
            let mut bytes = Vec::new();
            if write_capture(&observation, |chunk| bytes.extend_from_slice(chunk)).is_err() {
                state.error =
                    Some("process preparation exceeds the capture byte budget".to_string());
                return;
            }
            let entry: CapturedProcessPreparation = match serde_json::from_slice(&bytes) {
                Ok(entry) => entry,
                Err(_) => {
                    state.error =
                        Some("process preparation could not be captured exactly".to_string());
                    return;
                }
            };
            if let Some(previous) = state.entries.iter().find(|previous| {
                previous.is_preflight() == entry.is_preflight()
                    && previous.request() == entry.request()
            }) {
                if previous != &entry {
                    state.error = Some(
                        "process preparation changed for an identical request during capture"
                            .to_string(),
                    );
                }
                return;
            }
            if state.entries.len() == MAX_PROCESS_PREPARATION_ENTRIES
                || bytes.len() > MAX_PROCESS_PREPARATION_BYTES.saturating_sub(state.encoded_bytes)
            {
                state.error = Some("process preparation exceeds the capture budget".to_string());
                return;
            }
            state.encoded_bytes += bytes.len();
            state.entries.push(entry);
        }

        fn snapshot(&self) -> Result<Vec<CapturedProcessPreparation>, String> {
            let state = self
                .state
                .lock()
                .map_err(|_| "process preparation capture was interrupted".to_string())?;
            if let Some(error) = &state.error {
                return Err(error.clone());
            }
            Ok(state.entries.clone())
        }
    }

    impl ProcessSpawnProvider for CapturingProcessSpawnProvider {
        fn name(&self) -> &str {
            self.inner.name()
        }

        fn exception_provenance(&self) -> HostIoExceptionProvenance {
            self.inner.exception_provenance()
        }

        fn preflight_request(
            &self,
            request: &ProcessSpawnRequest,
        ) -> Result<(), ProcessSpawnError> {
            // Keep preflight allocation-free and free of state mutation. A
            // denial here has no journal/preparation record; replay will refuse
            // its unknown request rather than invent the missing observation.
            self.inner.preflight_request(request)
        }

        fn prepare_request(
            &self,
            request: &ProcessSpawnRequest,
        ) -> Result<ProcessSpawnRequest, ProcessSpawnError> {
            let outcome = self.inner.prepare_request(request);
            // The authenticated native provider's preflight is side-effect-free.
            // Observe its exact answers here, after the engine has admitted and
            // reserved the original request, without allocating in preflight.
            let original_preflight = self.inner.preflight_request(request);
            self.record(ProcessPreparationObservation::Preflight {
                request,
                outcome: &original_preflight,
            });
            if let Ok(prepared) = &outcome {
                let prepared_preflight = self.inner.preflight_request(prepared);
                self.record(ProcessPreparationObservation::Preflight {
                    request: prepared,
                    outcome: &prepared_preflight,
                });
            }
            self.record(ProcessPreparationObservation::Prepare {
                request,
                outcome: &outcome,
            });
            outcome
        }

        fn perform(
            &self,
            request: &ProcessSpawnRequest,
            granted: &[ProcessSpawnCapability],
        ) -> ProcessSpawnOutcome {
            self.inner.perform(request, granted)
        }

        fn perform_controlled(
            &self,
            request: &ProcessSpawnRequest,
            granted: &[ProcessSpawnCapability],
            control: Arc<dyn ProcessSpawnControl>,
        ) -> ProcessSpawnOutcome {
            self.inner.perform_controlled(request, granted, control)
        }

        fn cleanup_handle(&self, handle: &str) -> ProcessSpawnOutcome {
            self.inner.cleanup_handle(handle)
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CapturedProcessReplay {
        preparation: Vec<CapturedProcessPreparation>,
        journal: Vec<HostEffectJournalEntry>,
    }

    impl CapturedProcessReplay {
        fn capture(
            provider: Option<&CapturingProcessSpawnProvider>,
            journal: &[HostEffectJournalEntry],
        ) -> Result<Option<Self>, String> {
            match provider {
                Some(provider) => Ok(Some(Self {
                    preparation: provider.snapshot()?,
                    journal: journal.to_vec(),
                })),
                None if journal
                    .iter()
                    .any(|entry| matches!(entry, HostEffectJournalEntry::ProcessSpawn { .. })) =>
                {
                    Err(
                        "native replay process effects require captured request preparation"
                            .to_string(),
                    )
                }
                None => Ok(None),
            }
        }

        fn validate(&self, host_io: &[(HostIoRequest, HostIoOutcome)]) -> Result<(), String> {
            if self.preparation.len() > MAX_PROCESS_PREPARATION_ENTRIES {
                return Err("native replay process preparation has too many entries".to_string());
            }
            let mut encoded_bytes = 0_usize;
            for (index, entry) in self.preparation.iter().enumerate() {
                if self.preparation[..index].iter().any(|previous| {
                    previous.is_preflight() == entry.is_preflight()
                        && previous.request() == entry.request()
                }) {
                    return Err("native replay process preparation repeats a request".to_string());
                }
                let entry_bytes = write_capture(entry, |_| {}).map_err(|_| {
                    "native replay process preparation exceeds its byte budget".to_string()
                })?;
                encoded_bytes = encoded_bytes.saturating_add(entry_bytes);
                if encoded_bytes > MAX_PROCESS_PREPARATION_BYTES {
                    return Err(
                        "native replay process preparation exceeds its byte budget".to_string()
                    );
                }
            }
            let recorded_host_io = self.journal.iter().filter_map(|entry| match entry {
                HostEffectJournalEntry::HostIo { request, outcome } => Some((request, outcome)),
                HostEffectJournalEntry::ProcessSpawn { .. } => None,
            });
            if !recorded_host_io.eq(host_io.iter().map(|(request, outcome)| (request, outcome))) {
                return Err(
                    "native replay global journal disagrees with its host-I/O transcript"
                        .to_string(),
                );
            }
            Ok(())
        }
    }

    /// Carries captured preparation only. The ordered engine journal supplies
    /// every effect outcome; no implementation here can access the host.
    ///
    /// Replay alone retains a one-bit verification diagnostic on a missing
    /// preflight observation. This deliberately departs from the general
    /// provider preflight purity convention: the engine makes such denials
    /// catchable before journal access, so otherwise a guest could conceal an
    /// unrecorded request. The bit never changes any subsequent provider answer
    /// and is read only after execution. Rejection neither clones nor hashes
    /// the unknown input, allocates a diagnostic string, or touches the host.
    #[derive(Debug)]
    struct CapturedReplayProcessProvider {
        preparation: Vec<CapturedProcessPreparation>,
        exception_provenance: HostIoExceptionProvenance,
        diverged: AtomicBool,
    }

    impl CapturedReplayProcessProvider {
        fn new(
            preparation: Vec<CapturedProcessPreparation>,
            exception_provenance: HostIoExceptionProvenance,
        ) -> Self {
            Self {
                preparation,
                exception_provenance,
                diverged: AtomicBool::new(false),
            }
        }

        fn refuse(&self) -> ProcessSpawnError {
            self.diverged.store(true, Ordering::Release);
            ProcessSpawnError::Denied {
                // The detailed diagnostic is produced by verify after the
                // engine stops; an oversized request cannot allocate it here.
                reason: String::new(),
            }
        }

        fn verify(&self) -> Result<(), String> {
            if self.diverged.load(Ordering::Acquire) {
                return Err("native replay process preparation diverged, even if the guest caught its error".to_string());
            }
            Ok(())
        }
    }

    impl ProcessSpawnProvider for CapturedReplayProcessProvider {
        fn name(&self) -> &str {
            "native-replay-no-live-process"
        }

        fn exception_provenance(&self) -> HostIoExceptionProvenance {
            self.exception_provenance
        }

        fn preflight_request(
            &self,
            request: &ProcessSpawnRequest,
        ) -> Result<(), ProcessSpawnError> {
            match self.preparation.iter().find_map(|entry| match entry {
                CapturedProcessPreparation::Preflight {
                    request: expected,
                    outcome,
                } if expected == request => Some(outcome.clone()),
                _ => None,
            }) {
                Some(outcome) => outcome,
                None => Err(self.refuse()),
            }
        }

        fn prepare_request(
            &self,
            request: &ProcessSpawnRequest,
        ) -> Result<ProcessSpawnRequest, ProcessSpawnError> {
            match self.preparation.iter().find_map(|entry| match entry {
                CapturedProcessPreparation::Prepare {
                    request: expected,
                    outcome,
                } if expected == request => Some(outcome.clone()),
                _ => None,
            }) {
                Some(outcome) => outcome,
                None => Err(self.refuse()),
            }
        }

        fn perform(
            &self,
            _request: &ProcessSpawnRequest,
            _granted: &[ProcessSpawnCapability],
        ) -> ProcessSpawnOutcome {
            Err(self.refuse())
        }

        fn perform_controlled(
            &self,
            _request: &ProcessSpawnRequest,
            _granted: &[ProcessSpawnCapability],
            _control: Arc<dyn ProcessSpawnControl>,
        ) -> ProcessSpawnOutcome {
            Err(self.refuse())
        }

        fn cleanup_handle(&self, _handle: &str) -> ProcessSpawnOutcome {
            Err(self.refuse())
        }
    }

    fn is_default_sandbox_policy(
        policy: &frankenengine_engine::containment_executor::SandboxPolicy,
    ) -> bool {
        *policy == frankenengine_engine::containment_executor::SandboxPolicy::default()
    }

    fn is_canonical_witness(mode: &FullWitnessMode) -> bool {
        *mode == FullWitnessMode::Canonical
    }

    /// Every serializable setting of the actual execution orchestrator.
    /// A shared work pool is not serializable authority and is refused.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CapturedOrchestratorSettings {
        loss_matrix_preset: LossMatrixPreset,
        force_lane: Option<LaneChoice>,
        #[serde(default, skip_serializing_if = "is_default_sandbox_policy")]
        sandbox_policy: frankenengine_engine::containment_executor::SandboxPolicy,
        drain_deadline_ticks: u64,
        cell_close_budget_ms: u64,
        max_concurrent_sagas: usize,
        epoch: SecurityEpoch,
        parse_goal: ParseGoal,
        commonjs_entry: bool,
        parser_options: ParserOptions,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        module_conditions: Vec<String>,
        auto_size_register_window: bool,
        // Existing capture digests commit to an absent field. Never infer
        // their algorithm from the current product or interpreter default.
        #[serde(default, skip_serializing_if = "is_canonical_witness")]
        witness_mode: FullWitnessMode,
        trace_id_prefix: String,
        policy_id: String,
    }

    impl CapturedOrchestratorSettings {
        fn capture(config: &OrchestratorConfig) -> Result<Self, String> {
            // Only algorithms that cover every ordered, full event payload
            // can be encoded here. Deserialization enforces the same subset.
            let witness_mode = FullWitnessMode::try_from(config.witness_mode).map_err(|_| {
                "native replay requires canonical property witnesses or full composable-v1"
                    .to_string()
            })?;
            if config.work_pool.is_some() {
                return Err(
                    "native replay capture does not support a shared execution work pool"
                        .to_string(),
                );
            }
            crate::config::validate_module_condition_names(&config.module_conditions)
                .map_err(|error| error.to_string())?;
            Ok(Self {
                loss_matrix_preset: config.loss_matrix_preset,
                force_lane: config.force_lane,
                sandbox_policy: config.sandbox_policy.clone(),
                drain_deadline_ticks: config.drain_deadline_ticks,
                cell_close_budget_ms: config.cell_close_budget_ms,
                max_concurrent_sagas: config.max_concurrent_sagas,
                epoch: config.epoch,
                parse_goal: config.parse_goal,
                commonjs_entry: config.commonjs_entry,
                parser_options: config.parser_options.clone(),
                module_conditions: config
                    .module_conditions
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                auto_size_register_window: config.auto_size_register_window,
                witness_mode,
                trace_id_prefix: config.trace_id_prefix.clone(),
                policy_id: config.policy_id.clone(),
            })
        }

        fn restore(&self) -> OrchestratorConfig {
            OrchestratorConfig {
                loss_matrix_preset: self.loss_matrix_preset,
                force_lane: self.force_lane,
                sandbox_policy: self.sandbox_policy.clone(),
                work_pool: None,
                drain_deadline_ticks: self.drain_deadline_ticks,
                cell_close_budget_ms: self.cell_close_budget_ms,
                max_concurrent_sagas: self.max_concurrent_sagas,
                epoch: self.epoch,
                parse_goal: self.parse_goal,
                commonjs_entry: self.commonjs_entry,
                parser_options: self.parser_options.clone(),
                module_conditions: self.module_conditions.clone(),
                auto_size_register_window: self.auto_size_register_window,
                witness_mode: self.witness_mode.into(),
                trace_id_prefix: self.trace_id_prefix.clone(),
                policy_id: self.policy_id.clone(),
            }
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CapturedExecution {
        trace_id: String,
        ir4_witness: Ir4Module,
        execution_value: String,
        instructions_executed: u64,
        console_output: Vec<ConsoleEntry>,
        nondeterminism_trace: NondeterminismTrace,
        lane: LaneChoice,
        exit_code: Option<i32>,
        decisions: serde_json::Value,
    }

    const MAX_FAILURE_CONTEXT_MODULES: usize = 1024;
    const MAX_FAILURE_CONTEXT_MODULE_PATH_BYTES: usize = 4096;

    fn is_lower_hex_sha256(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Exact interpreter failure prefix authenticated by `franken_engine`
    /// (`ExecutionOrchestrator::last_failed_execution_replay_context`).
    /// Distinct from a completed execution: never carries an IR4 completion
    /// witness or finalized policy decision.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CapturedFailureContext {
        ir3_hash: String,
        instructions_executed: u64,
        dropped_console_entries: u64,
        randomness_transcript: NondeterminismTrace,
        imported_module_hashes: BTreeMap<String, String>,
    }

    impl CapturedFailureContext {
        fn validate(&self) -> Result<(), String> {
            if !is_lower_hex_sha256(&self.ir3_hash) {
                return Err(
                    "native failure replay context ir3_hash must be 64-character lowercase hex"
                        .to_string(),
                );
            }
            self.randomness_transcript
                .validate_for_replay()
                .map_err(|error| {
                    format!("invalid captured failure randomness transcript: {error}")
                })?;
            if self.imported_module_hashes.len() > MAX_FAILURE_CONTEXT_MODULES {
                return Err(
                    "native failure replay context imported_module_hashes exceeds its entry bound"
                        .to_string(),
                );
            }
            for (path, digest) in &self.imported_module_hashes {
                if path.is_empty()
                    || path.len() > MAX_FAILURE_CONTEXT_MODULE_PATH_BYTES
                    || path.chars().any(char::is_control)
                {
                    return Err(
                        "native failure replay context module path must be non-empty, bounded, and control-free"
                            .to_string(),
                    );
                }
                if !is_lower_hex_sha256(digest) {
                    return Err(
                        "native failure replay context module digest must be 64-character lowercase hex"
                            .to_string(),
                    );
                }
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CapturedGuestException {
        trace_id: String,
        exception_value: String,
        console_output: Vec<ConsoleEntry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure_context: Option<CapturedFailureContext>,
    }

    /// Only engine-owned, reproducible stopping conditions. Do not classify
    /// failures by a diagnostic substring or an exit code: guest exceptions
    /// and external watchdogs can contain the same words or numbers.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum EngineFailureReason {
        CapabilityDenied {
            capability: String,
        },
        InstructionBudgetExhausted {
            budget: u64,
        },
        MemoryBudgetExceeded {
            requested_bytes: u64,
            max_bytes: u64,
            requested_heap_objects: u32,
            max_heap_objects: u32,
        },
        ConsoleBudgetExceeded {
            entries: usize,
            max_entries: usize,
            bytes: usize,
            max_bytes: usize,
        },
    }

    fn engine_failure_reason(error: &InterpreterError) -> Option<EngineFailureReason> {
        match error {
            InterpreterError::CapabilityDenied { capability } => {
                Some(EngineFailureReason::CapabilityDenied {
                    capability: capability.clone(),
                })
            }
            InterpreterError::BudgetExhausted { budget, .. } => {
                Some(EngineFailureReason::InstructionBudgetExhausted { budget: *budget })
            }
            InterpreterError::MemoryBudgetExceeded {
                requested_bytes,
                max_bytes,
                requested_heap_objects,
                max_heap_objects,
            } => Some(EngineFailureReason::MemoryBudgetExceeded {
                requested_bytes: *requested_bytes,
                max_bytes: *max_bytes,
                requested_heap_objects: *requested_heap_objects,
                max_heap_objects: *max_heap_objects,
            }),
            InterpreterError::ConsoleBudgetExceeded {
                entries,
                max_entries,
                bytes,
                max_bytes,
            } => Some(EngineFailureReason::ConsoleBudgetExceeded {
                entries: *entries,
                max_entries: *max_entries,
                bytes: *bytes,
                max_bytes: *max_bytes,
            }),
            _ => None,
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CapturedEngineFailure {
        trace_id: String,
        reason: EngineFailureReason,
        /// Preserve the complete native diagnostic as well as its typed cause.
        /// Budget diagnostics retain the engine's observed work count; that is
        /// not a completed IR4 witness or a finalized nondeterminism trace.
        diagnostic: String,
        console_output: Vec<ConsoleEntry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure_context: Option<CapturedFailureContext>,
    }

    impl CapturedEngineFailure {
        fn validate(
            &self,
            runtime: &RuntimeConfig,
            capabilities: &[String],
            modules_captured: bool,
        ) -> Result<(), String> {
            if self.trace_id.trim().is_empty()
                || self.diagnostic.is_empty()
                || self.diagnostic.len() > 4096
            {
                return Err(
                    "native engine-failure capture requires a trace and bounded diagnostic"
                        .to_string(),
                );
            }
            match &self.reason {
                EngineFailureReason::CapabilityDenied { capability } => {
                    validate_denied_capability(
                        capability,
                        &self.diagnostic,
                        self.failure_context.is_some(),
                    )?;
                    let denied = RuntimeCapability::from_tag_str(capability);
                    // Replay strips ModuleLoad. That artificial restriction
                    // cannot stand in for an original denial of a granted cap.
                    if !modules_captured
                        && denied == Some(RuntimeCapability::ModuleLoad)
                        && capabilities
                            .iter()
                            .any(|capability| RuntimeCapability::from_tag_str(capability) == denied)
                    {
                        return Err("native replay cannot certify a denial of originally granted module loading".to_string());
                    }
                }
                EngineFailureReason::InstructionBudgetExhausted { budget } => {
                    if *budget != runtime.execution.deterministic_budget
                        && *budget != runtime.execution.throughput_budget
                    {
                        return Err("captured instruction limit does not belong to either captured execution profile".to_string());
                    }
                }
                EngineFailureReason::MemoryBudgetExceeded {
                    requested_bytes,
                    max_bytes,
                    requested_heap_objects,
                    max_heap_objects,
                } => {
                    let profiles = [
                        InterpreterConfig::deterministic_from_config(&runtime.execution),
                        InterpreterConfig::throughput_from_config(&runtime.execution),
                    ]
                    .map(|profile| (profile.max_total_memory_bytes, profile.max_heap_objects));
                    validate_memory_budget(
                        *requested_bytes,
                        *max_bytes,
                        *requested_heap_objects,
                        *max_heap_objects,
                        &profiles,
                        &self.diagnostic,
                        self.failure_context.is_some(),
                    )?;
                }
                EngineFailureReason::ConsoleBudgetExceeded {
                    entries,
                    max_entries,
                    bytes,
                    max_bytes,
                } => {
                    let profiles = [
                        InterpreterConfig::deterministic_from_config(&runtime.execution),
                        InterpreterConfig::throughput_from_config(&runtime.execution),
                    ];
                    if !profiles.iter().any(|profile| {
                        *max_entries == profile.max_console_entries
                            && *max_bytes == profile.max_console_bytes
                    }) {
                        return Err(
                            "captured console limits do not belong to either captured execution profile"
                                .to_string(),
                        );
                    }
                    if entries <= max_entries && bytes <= max_bytes {
                        return Err(
                            "captured console stop does not exceed an execution limit".to_string()
                        );
                    }
                }
            }
            if let Some(context) = &self.failure_context {
                context.validate()?;
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(tag = "terminal_state", rename_all = "snake_case")]
    enum CapturedAttempt {
        Completed(Box<CapturedExecution>),
        UncaughtException(CapturedGuestException),
        EngineFailure(CapturedEngineFailure),
    }

    fn execution_decisions(result: &OrchestratorResult) -> Result<serde_json::Value, String> {
        serde_json::to_value((
            &result.posterior,
            &result.risk_state,
            &result.containment_action,
            result.expected_loss_millionths,
            &result.action_decision,
            &result.adaptive_routing_decision,
        ))
        .map_err(|error| format!("serialize native replay decisions: {error}"))
    }

    // Recording borrows the live package, effect bytes and frozen sources.
    // Offline decoding owns them. Both use the same schema and validation.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NativeReplayPayload<
        Package = ExtensionPackage,
        Transcript = Vec<(HostIoRequest, HostIoOutcome)>,
        Modules = CapturedModuleSources,
    > {
        package: Package,
        orchestrator: CapturedOrchestratorSettings,
        runtime: RuntimeConfig,
        ambient_authority: AmbientAuthorityGrant,
        host_io_exception_provenance: HostIoExceptionProvenance,
        process_argv: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clock_epoch_ms: Option<i64>,
        host_effect_transcript: Transcript,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process: Option<CapturedProcessReplay>,
        #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
        module_sources: Option<Modules>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_ceiling: Option<EffectiveCapabilityCeiling>,
        expected: CapturedAttempt,
    }

    /// Re-derive publisher scope and quota decisions before using the tape.
    /// The engine records this exact denial before entering the product host
    /// provider for a deferred HTTP request. It consumes no publisher quota.
    /// A recorded string alone is not evidence of that boundary: scoped replay
    /// must regenerate it through `RegeneratingReplayRecorder` before accepting
    /// the transcript. Other denial strings and request families remain ordinary
    /// provider attempts.
    fn is_engine_network_refusal(request: &HostIoRequest, outcome: &HostIoOutcome) -> bool {
        matches!(request, HostIoRequest::NetworkRequest { .. })
            && matches!(outcome, Err(HostIoError::Denied { reason })
                if reason == "FLOW_POLICY_BLOCKED")
    }

    /// Every replay consumes this exact sequence; a counterfactual may consume
    /// only its exact prefix. A fresh gate makes invocation budgets independent
    /// of earlier verification attempts and preserves admitted failed attempts.
    fn validate_scoped_transcript(
        ceiling: &EffectiveCapabilityCeiling,
        entries: &[(HostIoRequest, HostIoOutcome)],
        capabilities: &[String],
        regenerate_engine_refusals: bool,
    ) -> Result<(), String> {
        let authority = PublisherHostAuthority::new(ceiling.clone())
            .map_err(|_| "captured publisher host authority is not enforceable".to_string())?;
        let capabilities: BTreeSet<_> = capabilities
            .iter()
            .filter_map(|tag| RuntimeCapability::from_tag_str(tag))
            .collect();
        for (request, outcome) in entries {
            if regenerate_engine_refusals && is_engine_network_refusal(request, outcome) {
                // Provisional only: a normal provider request cannot receive
                // this outcome from the replay recorder. Native execution must
                // independently emit it before the final verdict can match.
                continue;
            }
            // Derive the required grant from the typed request, never from a
            // captured list that could omit the capability being checked.
            let required = request.required_capability();
            let runtime_capability = match required {
                HostIoCapability::FsRead => RuntimeCapability::FsRead,
                HostIoCapability::FsWrite => RuntimeCapability::FsWrite,
                HostIoCapability::NetworkSend | HostIoCapability::NetworkRecv => {
                    RuntimeCapability::NetworkEgress
                }
                HostIoCapability::RandomRead => RuntimeCapability::RandomRead,
                HostIoCapability::EnvRead => RuntimeCapability::EnvRead,
            };
            let grants = [required];
            let granted = if capabilities.contains(&runtime_capability) {
                grants.as_slice()
            } else {
                &[]
            };
            let agrees = match authority.authorize(request, granted) {
                Err(denial) => outcome.as_ref().err() == Some(&denial),
                Ok(()) => !matches!(outcome,
                    Err(HostIoError::Denied { reason })
                        if reason.starts_with("publisher_authority:")),
            };
            if !agrees {
                return Err(
                    "captured host outcome contradicts publisher scope or invocation policy"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Process journals also contain pre-provider refusals and engine-owned
    /// compensation. Preparation is a deterministic map, not a per-attempt
    /// tape: conflicting results for one request are refused during capture.
    /// Only actual guest provider attempts consume the signed per-run quota.
    /// Ambiguous original/prepared aliases fail closed instead of making an
    /// admitted failed attempt look like a free preparation refusal. A request
    /// observed both at dynamic IFC refusal and provider preparation is also
    /// ambiguous: the journal does not retain the original argument labels.
    /// Replay rechecks dynamic IFC and consumes the exact global journal.
    fn validate_scoped_process_transcript(
        ceiling: &EffectiveCapabilityCeiling,
        process: &CapturedProcessReplay,
        capabilities: &[String],
    ) -> Result<(), String> {
        let authority = PublisherHostAuthority::new(ceiling.clone())
            .map_err(|_| "captured publisher process authority is not enforceable".to_string())?;
        let has_grant = capabilities.iter().any(|tag| {
            RuntimeCapability::from_tag_str(tag) == Some(RuntimeCapability::ProcessSpawn)
        });
        let grants = [ProcessSpawnCapability::Spawn];
        let granted = if has_grant { grants.as_slice() } else { &[] };
        let publisher_denial = |outcome: &ProcessSpawnOutcome| {
            matches!(outcome, Err(ProcessSpawnError::Denied { reason })
                if reason.starts_with("publisher_authority:"))
        };
        let key = |request: &ProcessSpawnRequest| {
            serde_json::to_vec(request)
                .map_err(|_| "captured process request cannot be indexed".to_string())
        };
        let mut preflights = std::collections::BTreeMap::new();
        let mut preparations = std::collections::BTreeMap::new();
        for entry in &process.preparation {
            let duplicate = match entry {
                CapturedProcessPreparation::Preflight { request, outcome } => {
                    preflights.insert(key(request)?, outcome).is_some()
                }
                CapturedProcessPreparation::Prepare { request, outcome } => {
                    preparations.insert(key(request)?, outcome).is_some()
                }
            };
            if duplicate {
                return Err("captured process preparation repeats an admission key".into());
            }
        }
        let mut prepared_requests = BTreeSet::new();
        let mut preparation_failures: std::collections::BTreeMap<&[u8], &ProcessSpawnError> =
            std::collections::BTreeMap::new();
        for (original, outcome) in &preparations {
            if !matches!(preflights.get(original), Some(Ok(()))) {
                return Err("captured process preparation lacks its original preflight".into());
            }
            match outcome {
                Err(failure) => {
                    preparation_failures.insert(original.as_slice(), failure);
                }
                Ok(prepared) => {
                    let prepared_key = key(prepared)?;
                    match preflights.get(&prepared_key) {
                        Some(Ok(())) => {
                            prepared_requests.insert(prepared_key);
                        }
                        Some(Err(failure)) => {
                            preparation_failures.insert(original.as_slice(), failure);
                        }
                        None => {
                            return Err("captured prepared process request lacks preflight".into());
                        }
                    }
                }
            }
        }
        for entry in &process.journal {
            let HostEffectJournalEntry::ProcessSpawn { request, outcome } = entry else {
                continue;
            };
            if matches!(request, ProcessSpawnRequest::Cleanup { .. }) {
                if publisher_denial(outcome)
                    || outcome.as_ref().is_ok_and(|response| {
                        !matches!(response, ProcessSpawnResponse::Cleaned { .. })
                    })
                {
                    return Err("captured cleanup contradicts engine-owned compensation".into());
                }
                continue;
            }
            let request_key = key(request)?;
            // A genuine IFC refusal precedes preparation. A public request
            // could otherwise consume a fabricated FlowPolicyBlocked outcome
            // from the replay journal without invoking the publisher guard.
            // Refuse mixed identities rather than allowing that quota escape.
            if matches!(outcome, Err(ProcessSpawnError::FlowPolicyBlocked)) {
                if preparations.contains_key(&request_key)
                    || prepared_requests.contains(&request_key)
                {
                    return Err("captured process request ambiguously aliases an IFC refusal and provider attempt".into());
                }
                continue;
            }
            if let Some(failure) = preparation_failures.get(request_key.as_slice()) {
                if prepared_requests.contains(&request_key) {
                    return Err("captured process request ambiguously aliases a preparation refusal and provider attempt".into());
                }
                if outcome.as_ref().err() != Some(*failure) || publisher_denial(outcome) {
                    return Err("captured preparation invents publisher quota admission".into());
                }
                continue;
            }
            if !prepared_requests.contains(&request_key) {
                return Err("captured process attempt lacks successful request preparation".into());
            }
            let agrees = match authority.authorize_process(request, granted) {
                Err(denial) => outcome.as_ref().err() == Some(denial.as_ref()),
                Ok(()) => !publisher_denial(outcome),
            };
            if !agrees {
                return Err(
                    "captured process outcome contradicts publisher scope or invocation policy"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Admit only typed, bounded environment outcomes from the authenticated
    /// transcript. This never assembles a live environment or grants EnvRead.
    /// Keep validation diagnostics independent of private names and values.
    fn validate_environment_transcript(
        entries: &[(HostIoRequest, HostIoOutcome)],
        capabilities: &[String],
    ) -> Result<(), String> {
        use frankenengine_extension_host::host_io::{
            ENVIRONMENT_VALUE_MAX_BYTES, HostIoResponse, validate_environment_name,
        };

        let granted = capabilities.iter().any(|capability| {
            RuntimeCapability::from_tag_str(capability) == Some(RuntimeCapability::EnvRead)
        });
        for (request, outcome) in entries {
            match request {
                HostIoRequest::EnvRead { name } => {
                    if !granted {
                        return Err(
                            "captured environment read requires explicit EnvRead authority"
                                .to_string(),
                        );
                    }
                    validate_environment_name(name).map_err(|_| {
                        "captured environment request has an invalid or oversized name".to_string()
                    })?;
                    match outcome {
                        Ok(HostIoResponse::EnvRead { value }) => {
                            if value.as_ref().is_some_and(|value| {
                                value.len() > ENVIRONMENT_VALUE_MAX_BYTES || value.contains('\0')
                            }) {
                                return Err(
                                    "captured environment response has an invalid or oversized value"
                                        .to_string(),
                                );
                            }
                        }
                        Ok(_) => {
                            return Err(
                                "captured environment request has a mismatched response kind"
                                    .to_string(),
                            );
                        }
                        // Denials and other failures are observations, never
                        // converted to an absent variable or an empty string.
                        Err(_) => {}
                    }
                }
                _ if matches!(outcome, Ok(HostIoResponse::EnvRead { .. })) => {
                    return Err(
                        "captured environment response has a mismatched request kind".to_string(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    impl<Package, Transcript, Modules> NativeReplayPayload<Package, Transcript, Modules>
    where
        Package: std::borrow::Borrow<ExtensionPackage>,
        Transcript: AsRef<[(HostIoRequest, HostIoOutcome)]>,
        Modules: std::borrow::Borrow<CapturedModuleSources>,
    {
        fn validate(&self) -> Result<(), String> {
            let package = self.package.borrow();
            let transcript = self.host_effect_transcript.as_ref();
            crate::config::validate_module_condition_names(&self.orchestrator.module_conditions)
                .map_err(|error| format!("invalid captured package conditions: {error}"))?;
            self.runtime
                .validate()
                .map_err(|error| format!("invalid captured runtime settings: {error}"))?;
            match self.ambient_authority {
                AmbientAuthorityGrant::DenyAll => {}
                // Native dispatch only captures DenyAll or TrustedProcessShape.
                // An envelope cannot opt into a broader ambient name policy.
                AmbientAuthorityGrant::CheckedAtUse => {
                    return Err(
                        "native replay does not support checked-at-use ambient authority"
                            .to_string(),
                    );
                }
                AmbientAuthorityGrant::TrustedProcessShape => {
                    // This is an exhaustive match over supported engine grants:
                    // adding another grant requires a replay policy decision.
                    // The engine supplies argv from set_process_argv, a fixed
                    // linux platform and synthetic pid; it never reads ambient
                    // host metadata for this grant. Bound the one supplied
                    // input before constructing a replay engine as well as
                    // bounding its serialized envelope in encode_capture.
                    let argv_bytes = self.process_argv.iter().try_fold(0_usize, |total, arg| {
                        total.checked_add(arg.len()).ok_or_else(|| {
                            "native replay process argument length overflowed".to_string()
                        })?;
                        Ok::<_, String>(total + arg.len())
                    })?;
                    if argv_bytes > MAX_NATIVE_REPLAY_PAYLOAD_BYTES {
                        return Err(
                            "native replay process arguments exceed the capture byte budget"
                                .to_string(),
                        );
                    }
                }
            }
            if package.extension_id.trim().is_empty() {
                return Err("native replay extension identity must not be empty".to_string());
            }
            // A frozen file can be a valid empty program. The restore below
            // verifies its bytes, graph pin, entry path and declared format.
            if package.source.trim().is_empty() && self.module_sources.is_none() {
                return Err(
                    "native replay source must not be empty without a frozen module".to_string(),
                );
            }
            for capability in &package.capabilities {
                match RuntimeCapability::from_tag_str(capability) {
                    Some(_) => {}
                    None => return Err(format!("unrecognized captured capability {capability}")),
                }
            }
            if let Some(sources) = &self.module_sources {
                sources.borrow().restore(package, &self.orchestrator)?;
            }
            validate_environment_transcript(transcript, &package.capabilities)?;
            if let Some(ceiling) = &self.capability_ceiling {
                validate_scoped_transcript(
                    ceiling,
                    transcript,
                    &package.capabilities,
                    self.process.is_none(),
                )?;
            }
            let has_process_authority = package.capabilities.iter().any(|capability| {
                RuntimeCapability::from_tag_str(capability) == Some(RuntimeCapability::ProcessSpawn)
            });
            if has_process_authority != self.process.is_some() {
                return Err("native replay process authority requires its exact preparation and ordered journal".to_string());
            }
            if self.host_io_exception_provenance != HostIoExceptionProvenance::ProviderInternal {
                return Err(
                    "native replay exception provenance differs from its original capture mode"
                        .to_string(),
                );
            }
            if let Some(process) = &self.process {
                process.validate(transcript)?;
                if let Some(ceiling) = &self.capability_ceiling {
                    validate_scoped_process_transcript(ceiling, process, &package.capabilities)?;
                }
            }
            match &self.expected {
                CapturedAttempt::Completed(expected) => {
                    if expected.ir4_witness.outcome != ExecutionOutcome::Completed {
                        return Err(
                            "native replay requires a finalized successful engine attempt"
                                .to_string(),
                        );
                    }
                    if self.module_sources.is_none()
                        && expected
                            .ir4_witness
                            .hostcall_decisions
                            .iter()
                            .any(|decision| {
                                RuntimeCapability::from_tag_str(&decision.capability.0)
                                    == Some(RuntimeCapability::ModuleLoad)
                            })
                    {
                        return Err(
                            "native replay does not support runtime module loading; module source capture is required"
                                .to_string(),
                        );
                    }
                    if expected.ir4_witness.instructions_executed != expected.instructions_executed
                    {
                        return Err(
                            "native replay witness instruction count does not match the captured result"
                                .to_string(),
                        );
                    }
                    expected
                        .nondeterminism_trace
                        .validate_for_replay()
                        .map_err(|error| {
                            format!("invalid captured nondeterminism trace: {error}")
                        })?;
                    if expected.trace_id.trim().is_empty() {
                        return Err("native replay requires a captured execution trace".to_string());
                    }
                }
                CapturedAttempt::UncaughtException(expected) => {
                    if expected.trace_id.trim().is_empty() {
                        return Err(
                            "native failure replay requires a captured execution trace".to_string()
                        );
                    }
                    if let Some(context) = &expected.failure_context {
                        context.validate()?;
                    }
                    // The thrown value may legitimately be the empty string.
                    // Only the authenticated recorder boundary, not its length,
                    // establishes that this is a real failed guest attempt.
                }
                CapturedAttempt::EngineFailure(expected) => expected.validate(
                    &self.runtime,
                    &package.capabilities,
                    self.module_sources.is_some(),
                )?,
            }
            Ok(())
        }
    }

    /// A replay safety backstop with no access to any host-effect mechanism.
    /// The provenance declaration concerns only its constant refusal text.
    #[derive(Debug)]
    pub struct CapturedReplayHostIo;

    impl HostIoProvider for CapturedReplayHostIo {
        fn name(&self) -> &str {
            "native-replay-no-live-host-io"
        }

        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            HostIoExceptionProvenance::ProviderInternal
        }

        fn perform(
            &self,
            _request: &HostIoRequest,
            _granted: &[HostIoCapability],
        ) -> HostIoOutcome {
            Err(HostIoError::Denied {
                reason: "native replay cannot perform live host I/O".to_string(),
            })
        }

        fn perform_controlled(
            &self,
            request: &HostIoRequest,
            granted: &[HostIoCapability],
            _control: Arc<dyn HostIoControl>,
        ) -> HostIoOutcome {
            self.perform(request, granted)
        }
    }

    /// An authenticated transcript produced by the product's bounded provider.
    /// Preserve its original exception provenance while delegating exact request
    /// matching, poisoning, exhaustion, and finalization to the engine recorder.
    #[derive(Debug)]
    pub struct CapturedReplayRecorder {
        transcript: InMemoryHostIoTranscript,
    }

    impl CapturedReplayRecorder {
        pub fn new(entries: Vec<(HostIoRequest, HostIoOutcome)>) -> Self {
            Self {
                transcript: InMemoryHostIoTranscript::replaying(entries),
            }
        }
    }

    impl HostIoRecorder for CapturedReplayRecorder {
        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            HostIoExceptionProvenance::ProviderInternal
        }

        fn begin_execution(&self) -> Result<(), HostIoError> {
            self.transcript.begin_execution()
        }

        fn replay(&self, request: &HostIoRequest) -> Option<HostIoOutcome> {
            self.transcript.replay(request)
        }

        fn record(&self, request: &HostIoRequest, outcome: &HostIoOutcome) {
            self.transcript.record(request, outcome);
        }

        fn finish_execution(&self) -> Result<Vec<(HostIoRequest, HostIoOutcome)>, HostIoError> {
            self.transcript.finish_execution()
        }

        fn recorded_entries(&self) -> Vec<(HostIoRequest, HostIoOutcome)> {
            self.transcript.recorded_entries()
        }
    }

    #[derive(Debug, Default)]
    struct RegeneratedRefusalState {
        cursor: usize,
        active: bool,
        awaiting_refusal: bool,
        poisoned: bool,
    }

    /// Reproduce engine-owned network refusals instead of handing them to an
    /// ordinary provider request as if it had passed publisher admission.
    ///
    /// At a refused slot, `replay` returns no supplied outcome. The native IFC
    /// path must then emit its own exact refusal through `record`. A normal
    /// effect reaches only `CapturedReplayHostIo`, whose different constant
    /// refusal poisons this recorder even if the guest suppresses the error.
    /// The inner recorder still owns exact request matching, lifecycle and
    /// suffix exhaustion; the extra state cannot repair its failed verdict.
    ///
    /// This adapter is deliberately host-only. The concrete global process
    /// journal materializes outcomes before execution, so it cannot establish
    /// this distinction. Those captures retain strict provider accounting.
    struct RegeneratingReplayRecorder {
        inner: CapturedReplayRecorder,
        refusal_indices: BTreeSet<usize>,
        state: Mutex<RegeneratedRefusalState>,
    }

    impl std::fmt::Debug for RegeneratingReplayRecorder {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("RegeneratingReplayRecorder")
                .field("engine_refusals", &self.refusal_indices.len())
                .finish_non_exhaustive()
        }
    }

    impl RegeneratingReplayRecorder {
        fn new(entries: Vec<(HostIoRequest, HostIoOutcome)>) -> Self {
            let refusal_indices = entries
                .iter()
                .enumerate()
                .filter_map(|(index, (request, outcome))| {
                    is_engine_network_refusal(request, outcome).then_some(index)
                })
                .collect();
            Self {
                inner: CapturedReplayRecorder::new(entries),
                refusal_indices,
                state: Mutex::new(RegeneratedRefusalState::default()),
            }
        }

        fn refusal() -> HostIoError {
            HostIoError::Denied {
                reason: "native replay did not independently reproduce the engine network refusal"
                    .to_string(),
            }
        }
    }

    impl HostIoRecorder for RegeneratingReplayRecorder {
        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            self.inner.filesystem_exception_provenance()
        }

        fn begin_execution(&self) -> Result<(), HostIoError> {
            let mut state = self.state.lock().map_err(|_| Self::refusal())?;
            if state.poisoned {
                return Err(Self::refusal());
            }
            if let Err(error) = self.inner.begin_execution() {
                state.poisoned = true;
                return Err(error);
            }
            state.active = true;
            Ok(())
        }

        fn replay(&self, request: &HostIoRequest) -> Option<HostIoOutcome> {
            let Ok(mut state) = self.state.lock() else {
                return Some(Err(Self::refusal()));
            };
            if state.poisoned || !state.active || state.awaiting_refusal {
                state.poisoned = true;
                return Some(Err(Self::refusal()));
            }
            if self.refusal_indices.contains(&state.cursor) {
                state.awaiting_refusal = true;
                return None;
            }
            let outcome = self.inner.replay(request);
            state.cursor = state.cursor.saturating_add(1);
            outcome
        }

        fn record(&self, request: &HostIoRequest, outcome: &HostIoOutcome) {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            if state.poisoned
                || !state.active
                || !state.awaiting_refusal
                || !is_engine_network_refusal(request, outcome)
            {
                state.poisoned = true;
                return;
            }
            if self.inner.replay(request).as_ref() != Some(outcome) {
                state.poisoned = true;
                return;
            }
            state.cursor = state.cursor.saturating_add(1);
            state.awaiting_refusal = false;
        }

        fn finish_execution(&self) -> Result<Vec<(HostIoRequest, HostIoOutcome)>, HostIoError> {
            let mut state = self.state.lock().map_err(|_| Self::refusal())?;
            let finalized = self.inner.finish_execution();
            if state.poisoned || !state.active || state.awaiting_refusal {
                state.poisoned = true;
                state.active = false;
                return Err(Self::refusal());
            }
            state.active = false;
            if finalized.is_err() {
                state.poisoned = true;
            }
            finalized
        }

        fn recorded_entries(&self) -> Vec<(HostIoRequest, HostIoOutcome)> {
            self.inner.recorded_entries()
        }
    }

    /// Supplies only the exact next authenticated input to a speculative branch
    /// and observes its native recording boundary. Recording mode always returns
    /// `None`: ordinary requests must enter this provider, while engine-owned IFC
    /// refusals must be recorded without provider admission. Supplying a captured
    /// refusal to a provider request would conceal a different native decision.
    ///
    /// Each accepted record advances the same bounded prefix. The engine's
    /// exact-replay recorder still requires exhaustion; this separate recording
    /// observer may leave an explicitly reported original suffix unused.
    struct CounterfactualHostIo {
        entries: Vec<(HostIoRequest, HostIoOutcome)>,
        state: Mutex<CounterfactualHostIoState>,
    }

    #[derive(Default)]
    struct CounterfactualHostIoState {
        consumed: usize,
        refusal: Option<&'static str>,
        execution: CounterfactualExecutionState,
        pending: Option<CounterfactualInputOrigin>,
    }

    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    enum CounterfactualExecutionState {
        #[default]
        Idle,
        Active,
        Finalized,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CounterfactualInputOrigin {
        AwaitingOrigin,
        ProviderReturned,
    }

    impl CounterfactualHostIoState {
        fn refuse(&mut self, reason: &'static str) -> HostIoError {
            let reason = *self.refusal.get_or_insert(reason);
            HostIoError::Denied {
                reason: reason.to_string(),
            }
        }
    }

    impl std::fmt::Debug for CounterfactualHostIo {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("CounterfactualHostIo")
                .field("captured_entries", &self.entries.len())
                .finish_non_exhaustive()
        }
    }

    impl CounterfactualHostIo {
        fn new(entries: Vec<(HostIoRequest, HostIoOutcome)>) -> Self {
            Self {
                entries,
                state: Mutex::new(CounterfactualHostIoState::default()),
            }
        }

        fn refuse(&self, reason: &'static str) -> HostIoError {
            match self.state.lock() {
                Ok(mut state) => state.refuse(reason),
                Err(_) => Self::unavailable(),
            }
        }

        fn unavailable() -> HostIoError {
            HostIoError::Denied {
                reason: "native counterfactual input state is unavailable".to_string(),
            }
        }

        fn verify(&self, observed: &[(HostIoRequest, HostIoOutcome)]) -> Result<usize, String> {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "native counterfactual input state is unavailable".to_string())?;
            if let Some(reason) = state.refusal {
                return Err(reason.to_string());
            }
            if state.execution != CounterfactualExecutionState::Finalized || state.pending.is_some()
            {
                let reason = "native counterfactual input observation was not finalized";
                state.refuse(reason);
                return Err(reason.to_string());
            }
            if observed != &self.entries[..state.consumed] {
                let reason = "native counterfactual effect evidence differs from its consumed captured-input prefix";
                state.refuse(reason);
                return Err(reason.to_string());
            }
            Ok(state.consumed)
        }
    }

    impl HostIoRecorder for CounterfactualHostIo {
        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            HostIoExceptionProvenance::ProviderInternal
        }

        fn begin_execution(&self) -> Result<(), HostIoError> {
            let mut state = self.state.lock().map_err(|_| Self::unavailable())?;
            if let Some(reason) = state.refusal {
                return Err(state.refuse(reason));
            }
            if state.execution != CounterfactualExecutionState::Idle {
                return Err(state.refuse("native counterfactual inputs are single-execution"));
            }
            state.execution = CounterfactualExecutionState::Active;
            Ok(())
        }

        fn replay(&self, request: &HostIoRequest) -> Option<HostIoOutcome> {
            let Ok(mut state) = self.state.lock() else {
                return Some(Err(Self::unavailable()));
            };
            if let Some(reason) = state.refusal {
                return Some(Err(state.refuse(reason)));
            }
            if state.execution != CounterfactualExecutionState::Active || state.pending.is_some() {
                return Some(Err(state.refuse(
                    "native counterfactual request has no exclusive active recording boundary",
                )));
            }
            let Some((expected, _)) = self.entries.get(state.consumed) else {
                return Some(Err(
                    state.refuse("native counterfactual requires an uncaptured host input")
                ));
            };
            if expected != request {
                return Some(Err(state.refuse(
                    "native counterfactual host request differs from the next captured input",
                )));
            }
            state.pending = Some(CounterfactualInputOrigin::AwaitingOrigin);
            None
        }

        fn record(&self, request: &HostIoRequest, outcome: &HostIoOutcome) {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            if state.refusal.is_some() {
                return;
            }
            if state.execution != CounterfactualExecutionState::Active {
                state.refuse("native counterfactual recorded outside its active execution");
                return;
            }
            let Some((expected_request, expected_outcome)) = self.entries.get(state.consumed)
            else {
                state.refuse("native counterfactual recorded an uncaptured host input");
                return;
            };
            if expected_request != request || expected_outcome != outcome {
                state.refuse("native counterfactual recorded a different request or outcome");
                return;
            }
            let required_origin = if is_engine_network_refusal(request, outcome) {
                CounterfactualInputOrigin::AwaitingOrigin
            } else {
                CounterfactualInputOrigin::ProviderReturned
            };
            if state.pending != Some(required_origin) {
                state.refuse("native counterfactual input has a different native origin");
                return;
            }
            state.consumed += 1;
            state.pending = None;
        }

        fn finish_execution(&self) -> Result<Vec<(HostIoRequest, HostIoOutcome)>, HostIoError> {
            let mut state = self.state.lock().map_err(|_| Self::unavailable())?;
            if let Some(reason) = state.refusal {
                return Err(state.refuse(reason));
            }
            if state.execution != CounterfactualExecutionState::Active || state.pending.is_some() {
                return Err(state.refuse(
                    "native counterfactual execution has an incomplete recording boundary",
                ));
            }
            state.execution = CounterfactualExecutionState::Finalized;
            Ok(self.entries[..state.consumed].to_vec())
        }

        fn recorded_entries(&self) -> Vec<(HostIoRequest, HostIoOutcome)> {
            self.state.lock().map_or_else(
                |_| Vec::new(),
                |state| self.entries[..state.consumed].to_vec(),
            )
        }
    }

    impl HostIoProvider for CounterfactualHostIo {
        fn name(&self) -> &str {
            "native-counterfactual-captured-inputs-only"
        }

        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            HostIoExceptionProvenance::ProviderInternal
        }

        fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
            let mut state = self.state.lock().map_err(|_| Self::unavailable())?;
            if let Some(reason) = state.refusal {
                return Err(state.refuse(reason));
            }
            if state.execution != CounterfactualExecutionState::Active
                || state.pending != Some(CounterfactualInputOrigin::AwaitingOrigin)
            {
                return Err(
                    state.refuse("native counterfactual provider has no exclusive pending request")
                );
            }
            if !granted.contains(&request.required_capability()) {
                state.refuse(
                    "native counterfactual input request exceeds the attenuated capabilities",
                );
                return Err(HostIoError::CapabilityMissing {
                    capability: request.required_capability(),
                });
            }
            let Some((expected_request, outcome)) = self.entries.get(state.consumed) else {
                return Err(state.refuse("native counterfactual requires an uncaptured host input"));
            };
            if expected_request != request {
                return Err(state.refuse(
                    "native counterfactual host request differs from the next captured input",
                ));
            }
            if is_engine_network_refusal(request, outcome) {
                return Err(state.refuse(
                    "native counterfactual must independently regenerate the engine network refusal",
                ));
            }
            state.pending = Some(CounterfactualInputOrigin::ProviderReturned);
            outcome.clone()
        }

        fn perform_controlled(
            &self,
            request: &HostIoRequest,
            granted: &[HostIoCapability],
            control: Arc<dyn HostIoControl>,
        ) -> HostIoOutcome {
            if control.checkpoint().is_err() {
                return Err(self.refuse("native counterfactual host input was cancelled"));
            }
            // No DNS, filesystem, network, environment, random, or process API
            // is reachable here, including when an input is absent or changed.
            let outcome = self.perform(request, granted);
            if control.checkpoint().is_err() {
                return Err(self.refuse("native counterfactual host input was cancelled"));
            }
            outcome
        }
    }

    struct BoundedCaptureWriter<F> {
        written: usize,
        consume: F,
    }

    impl<F: FnMut(&[u8])> Write for BoundedCaptureWriter<F> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_NATIVE_REPLAY_PAYLOAD_BYTES.saturating_sub(self.written) {
                return Err(std::io::Error::other(format!(
                    "native replay payload exceeds {MAX_NATIVE_REPLAY_PAYLOAD_BYTES} bytes"
                )));
            }
            (self.consume)(bytes);
            self.written += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn write_capture(
        value: &impl Serialize,
        consume: impl FnMut(&[u8]),
    ) -> serde_json::Result<usize> {
        let mut writer = BoundedCaptureWriter {
            written: 0,
            consume,
        };
        serde_json::to_writer(&mut writer, value)?;
        Ok(writer.written)
    }

    fn encode_capture(
        payload: &NativeReplayPayload<impl Serialize, impl Serialize, impl Serialize>,
    ) -> Result<NativeReplayCapture, String> {
        let mut bytes = Vec::new();
        write_capture(payload, |chunk| bytes.extend_from_slice(chunk))
            .map_err(|error| format!("serialize native replay capture: {error}"))?;
        let payload_sha256 = hex::encode(Sha256::digest(&bytes));
        let payload_json = String::from_utf8(bytes)
            .map_err(|error| format!("native replay capture was not UTF-8: {error}"))?;
        Ok(NativeReplayCapture {
            schema_version: if payload.capability_ceiling.is_some() {
                NATIVE_REPLAY_SCOPED_CAPTURE_SCHEMA
            } else {
                NATIVE_REPLAY_CAPTURE_SCHEMA
            }
            .to_string(),
            payload_json,
            payload_sha256,
        })
    }

    fn decode_capture(capture: &NativeReplayCapture) -> Result<NativeReplayPayload, String> {
        capture.validate()?;
        let payload: NativeReplayPayload = serde_json::from_str(&capture.payload_json)
            .map_err(|error| format!("invalid native replay payload: {error}"))?;
        // Reject schema downgrades, absent v4 authority, duplicate keys, ignored
        // fields, and omitted settings before captured code can reach execution.
        // The envelope digest already covers the input. Compare the typed
        // encoding byte for byte without buffering and hashing it again.
        // Finish counting after a mismatch to preserve the byte-limit error.
        let mut remaining = Some(capture.payload_json.as_bytes());
        write_capture(&payload, |chunk| {
            remaining = remaining.and_then(|bytes| bytes.strip_prefix(chunk));
        })
        .map_err(|error| format!("serialize native replay capture: {error}"))?;
        if payload.capability_ceiling.is_some()
            != (capture.schema_version == NATIVE_REPLAY_SCOPED_CAPTURE_SCHEMA)
            || !matches!(remaining, Some([]))
        {
            return Err("native replay payload is not the complete canonical capture".to_string());
        }
        Ok(payload)
    }

    struct ObservedFailure {
        attempt: CapturedAttempt,
        host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
        host_effect_journal: Vec<HostEffectJournalEntry>,
    }

    struct FinalizedFailureBoundary {
        trace_id: String,
        console_output: Vec<ConsoleEntry>,
        host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
        host_effect_journal: Vec<HostEffectJournalEntry>,
    }

    /// Finalization is necessary for every observation, but never classifies
    /// the terminal error or establishes eligibility for original replay.
    fn finalized_failure_boundary(
        orchestrator: &ExecutionOrchestrator,
        error: &OrchestratorError,
    ) -> Result<FinalizedFailureBoundary, String> {
        let failure = error.post_cell_failure().ok_or_else(|| {
            "native failure replay requires execution-cell cleanup evidence".to_string()
        })?;
        if !failure.cleanup.close_succeeded()
            || !failure.additional_errors.is_empty()
            || failure.uncommitted_evidence_chain.is_some()
            || failure.containment_saga_failure.is_some()
        {
            return Err(
                "native failure replay refuses incomplete recorder, evidence, or cell cleanup"
                    .to_string(),
            );
        }
        let trace_id = orchestrator
            .last_failed_trace_id()
            .filter(|trace_id| !trace_id.trim().is_empty())
            .ok_or_else(|| {
                "native failure replay requires a finalized effect boundary and trace".to_string()
            })?;
        if failure.cleanup.trace_id != trace_id {
            return Err(
                "native failure replay cleanup does not belong to the failed trace".to_string(),
            );
        }
        let cell_transcript = failure
            .cleanup
            .cell_execution_transcript
            .as_ref()
            .ok_or_else(|| {
                "native failure replay requires a certified execution-cell transcript".to_string()
            })?;
        if cell_transcript.authority.trace_id != trace_id
            || cell_transcript.authority.cell_id != failure.cleanup.cell_id
        {
            return Err(
                "native failure replay cell transcript does not belong to the failed trace"
                    .to_string(),
            );
        }
        cell_transcript.verify().map_err(|error| {
            format!("native failure replay cell transcript is invalid: {error}")
        })?;

        let entries = orchestrator.last_failed_host_effect_journal();
        let records = orchestrator.last_failed_host_effect_journal_records();
        if entries.len() != records.len()
            || records
                .iter()
                .zip(entries)
                .enumerate()
                .any(|(index, (record, entry))| {
                    !matches!(record,
                HostEffectJournalAttemptRecord::Completed { sequence, entry: recorded }
                    if usize::try_from(*sequence) == Ok(index) && recorded == entry)
                })
        {
            return Err(
                "native failure replay refuses an incomplete or discontinuous effect journal"
                    .to_string(),
            );
        }
        let host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)> = entries
            .iter()
            .filter_map(|entry| match entry {
                HostEffectJournalEntry::HostIo { request, outcome } => {
                    Some((request.clone(), outcome.clone()))
                }
                HostEffectJournalEntry::ProcessSpawn { .. } => None,
            })
            .collect();
        let console_output = orchestrator.last_failed_console_output();
        Ok(FinalizedFailureBoundary {
            trace_id: trace_id.to_owned(),
            console_output,
            host_effect_transcript,
            host_effect_journal: entries.to_vec(),
        })
    }

    /// Both guest exceptions and typed engine stops require the same finalized
    /// recorder and cell. Retained console output alone is never evidence that
    /// an interrupted, cancelled, or externally killed attempt is replayable.
    fn observe_failure(
        orchestrator: &ExecutionOrchestrator,
        error: &OrchestratorError,
    ) -> Result<ObservedFailure, String> {
        let primary = error.primary_error();
        if !matches!(
            primary,
            OrchestratorError::Interpreter(
                InterpreterError::UncaughtException { .. }
                    | InterpreterError::CapabilityDenied { .. }
                    | InterpreterError::BudgetExhausted { .. }
                    | InterpreterError::MemoryBudgetExceeded { .. }
                    | InterpreterError::ConsoleBudgetExceeded { .. }
            )
        ) {
            return Err(
                "native failure replay requires a certified guest exception, capability denial, instruction-budget stop, memory-budget stop, or console-budget stop"
                    .to_string(),
            );
        }
        let FinalizedFailureBoundary {
            trace_id,
            console_output,
            host_effect_transcript,
            host_effect_journal,
        } = finalized_failure_boundary(orchestrator, error)?;
        let failure_context = match orchestrator.last_failed_execution_replay_context() {
            Some(ctx) => {
                if !matches!(primary, OrchestratorError::Interpreter(actual) if actual == &ctx.error)
                {
                    return Err(
                        "native failure replay context does not certify the exact terminal interpreter error"
                            .to_string(),
                    );
                }
                if ctx.console_output != console_output
                    || ctx.host_effect_transcript != host_effect_transcript
                {
                    return Err(
                        "native failure replay context disagrees with finalized console or host-effect sinks"
                            .to_string(),
                    );
                }
                let captured = CapturedFailureContext {
                    ir3_hash: ctx.ir3_hash.to_hex(),
                    instructions_executed: ctx.instructions_executed,
                    dropped_console_entries: ctx.dropped_console_entries,
                    randomness_transcript: ctx.randomness_transcript.clone(),
                    imported_module_hashes: ctx.imported_module_hashes.clone(),
                };
                captured.validate()?;
                Some(captured)
            }
            None => None,
        };
        let attempt = match primary {
            OrchestratorError::Interpreter(InterpreterError::UncaughtException { value }) => {
                CapturedAttempt::UncaughtException(CapturedGuestException {
                    trace_id: trace_id.to_string(),
                    exception_value: value.clone(),
                    console_output,
                    failure_context,
                })
            }
            OrchestratorError::Interpreter(error) => {
                let reason = engine_failure_reason(error)
                    .ok_or_else(|| "unsupported native failure reason".to_string())?;
                let diagnostic = error.to_string();
                if let EngineFailureReason::CapabilityDenied { capability } = &reason {
                    validate_denied_capability(capability, &diagnostic, failure_context.is_some())?;
                }
                if matches!(&reason, EngineFailureReason::MemoryBudgetExceeded { .. })
                    && failure_context.is_none()
                {
                    return Err(
                        "captured memory stop requires a sealed failure context".to_string()
                    );
                }
                CapturedAttempt::EngineFailure(CapturedEngineFailure {
                    trace_id: trace_id.to_string(),
                    reason,
                    diagnostic,
                    console_output,
                    failure_context,
                })
            }
            _ => return Err("unsupported native failure boundary".to_string()),
        };
        Ok(ObservedFailure {
            attempt,
            host_effect_transcript,
            host_effect_journal,
        })
    }

    impl NativeReplayCapture {
        /// Bind the exact verified publisher ceiling used by the live provider.
        /// Called before the enclosing run statement is signed. Neither this
        /// method nor the ceiling authenticates an otherwise unsigned capture.
        pub(crate) fn with_capability_ceiling(
            self,
            ceiling: &EffectiveCapabilityCeiling,
        ) -> Result<Self, String> {
            let mut payload = decode_capture(&self)?;
            if payload.capability_ceiling.is_some() {
                return Err("native replay publisher authority is already bound".to_string());
            }
            payload.capability_ceiling = Some(ceiling.clone());
            payload.validate()?;
            encode_capture(&payload)
        }

        /// Capture the source actually passed to the native engine and its
        /// finalized response, before either can be discarded or reread.
        /// The product caller supplies the same ambient grant and argv it gave
        /// the orchestrator, and must have installed its SandboxedHostIo plus
        /// transparent policy decorators. Process capture uses the same bounded
        /// filesystem provider; replay binds its exact authenticated I/O
        /// transcript into the globally ordered journal before lowering.
        /// A process-shape grant supplies only captured arguments and the
        /// engine's deterministic metadata shape.
        #[allow(clippy::too_many_arguments)]
        pub fn from_execution(
            package: &ExtensionPackage,
            orchestrator_config: &OrchestratorConfig,
            runtime_config: &RuntimeConfig,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            process_preparation: Option<&CapturingProcessSpawnProvider>,
            module_sources: Option<&CapturedModuleSources>,
            result: &OrchestratorResult,
        ) -> Result<Self, String> {
            Self::from_execution_with_clock_epoch(
                package,
                orchestrator_config,
                runtime_config,
                ambient_authority,
                process_argv,
                None,
                process_preparation,
                module_sources,
                result,
            )
        }

        #[allow(clippy::too_many_arguments)]
        pub fn from_execution_with_clock_epoch(
            package: &ExtensionPackage,
            orchestrator_config: &OrchestratorConfig,
            runtime_config: &RuntimeConfig,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            clock_epoch_ms: Option<i64>,
            process_preparation: Option<&CapturingProcessSpawnProvider>,
            module_sources: Option<&CapturedModuleSources>,
            result: &OrchestratorResult,
        ) -> Result<Self, String> {
            if process_preparation.is_none() && !result.host_effect_journal.is_empty() {
                return Err(
                    "native replay global journal requires captured process preparation"
                        .to_string(),
                );
            }
            if result.extension_id != package.extension_id
                || result.epoch != orchestrator_config.epoch
            {
                return Err(
                    "native replay result does not belong to the captured execution".to_string(),
                );
            }
            let host_io_exception_provenance = process_preparation.map_or(
                HostIoExceptionProvenance::ProviderInternal,
                ProcessSpawnProvider::exception_provenance,
            );
            let payload = NativeReplayPayload {
                package,
                orchestrator: CapturedOrchestratorSettings::capture(orchestrator_config)?,
                runtime: runtime_config.clone(),
                ambient_authority,
                host_io_exception_provenance,
                process_argv: process_argv.to_vec(),
                clock_epoch_ms,
                host_effect_transcript: result.host_effect_transcript.as_slice(),
                process: CapturedProcessReplay::capture(
                    process_preparation,
                    &result.host_effect_journal,
                )?,
                module_sources,
                capability_ceiling: None,
                expected: CapturedAttempt::Completed(Box::new(CapturedExecution {
                    trace_id: result.trace_id.clone(),
                    ir4_witness: result.ir4_witness.clone(),
                    execution_value: result.execution_value.clone(),
                    instructions_executed: result.instructions_executed,
                    console_output: result.console_output.clone(),
                    nondeterminism_trace: result.nondeterminism_trace.clone(),
                    lane: result.lane,
                    exit_code: result.exit_code,
                    decisions: execution_decisions(result)?,
                })),
            };
            payload.validate()?;
            encode_capture(&payload)
        }

        /// Capture a certified guest exception or engine stop and its finalized
        /// effect prefix.
        /// No successful IR4 witness or finalized nondeterminism trace is
        /// manufactured for an attempt the engine reported as failed.
        /// As with from_execution, Some process_preparation requires the exact
        /// capturing process provider and the product's bounded I/O provider.
        // Keep product-admitted source/settings/provider inputs separate from
        // the live orchestrator and error that independently establish the
        // finalized failure evidence; no caller-built payload substitutes for
        // those observations. The exemption is confined to this boundary.
        #[allow(clippy::too_many_arguments)]
        pub fn from_failed_execution(
            package: &ExtensionPackage,
            orchestrator_config: &OrchestratorConfig,
            runtime_config: &RuntimeConfig,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            process_preparation: Option<&CapturingProcessSpawnProvider>,
            module_sources: Option<&CapturedModuleSources>,
            orchestrator: &ExecutionOrchestrator,
            error: &OrchestratorError,
        ) -> Result<Self, String> {
            Self::from_failed_execution_with_clock_epoch(
                package,
                orchestrator_config,
                runtime_config,
                ambient_authority,
                process_argv,
                None,
                process_preparation,
                module_sources,
                orchestrator,
                error,
            )
        }

        #[allow(clippy::too_many_arguments)]
        pub fn from_failed_execution_with_clock_epoch(
            package: &ExtensionPackage,
            orchestrator_config: &OrchestratorConfig,
            runtime_config: &RuntimeConfig,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            clock_epoch_ms: Option<i64>,
            process_preparation: Option<&CapturingProcessSpawnProvider>,
            module_sources: Option<&CapturedModuleSources>,
            orchestrator: &ExecutionOrchestrator,
            error: &OrchestratorError,
        ) -> Result<Self, String> {
            Self::from_finalized_failure_with_clock_epoch(
                package,
                orchestrator_config,
                runtime_config,
                ambient_authority,
                process_argv,
                clock_epoch_ms,
                process_preparation,
                module_sources,
                orchestrator,
                error,
            )
        }

        /// Capture a finalized guest exception, native capability denial,
        /// instruction-budget, memory-budget, or console-budget stop. This entrypoint never
        /// infers a failure's cause from a log line, guest value, watchdog exit,
        /// or wall-clock time.
        /// Authenticate the containing record before replaying these inputs.
        /// Process-provider and source/settings contracts match from_execution.
        #[allow(clippy::too_many_arguments)]
        pub fn from_finalized_failure(
            package: &ExtensionPackage,
            orchestrator_config: &OrchestratorConfig,
            runtime_config: &RuntimeConfig,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            process_preparation: Option<&CapturingProcessSpawnProvider>,
            module_sources: Option<&CapturedModuleSources>,
            orchestrator: &ExecutionOrchestrator,
            error: &OrchestratorError,
        ) -> Result<Self, String> {
            Self::from_finalized_failure_with_clock_epoch(
                package,
                orchestrator_config,
                runtime_config,
                ambient_authority,
                process_argv,
                None,
                process_preparation,
                module_sources,
                orchestrator,
                error,
            )
        }

        #[allow(clippy::too_many_arguments)]
        pub fn from_finalized_failure_with_clock_epoch(
            package: &ExtensionPackage,
            orchestrator_config: &OrchestratorConfig,
            runtime_config: &RuntimeConfig,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            clock_epoch_ms: Option<i64>,
            process_preparation: Option<&CapturingProcessSpawnProvider>,
            module_sources: Option<&CapturedModuleSources>,
            orchestrator: &ExecutionOrchestrator,
            error: &OrchestratorError,
        ) -> Result<Self, String> {
            let ObservedFailure {
                attempt: expected,
                host_effect_transcript,
                host_effect_journal: journal,
            } = observe_failure(orchestrator, error)?;
            let host_io_exception_provenance = process_preparation.map_or(
                HostIoExceptionProvenance::ProviderInternal,
                ProcessSpawnProvider::exception_provenance,
            );
            let payload = NativeReplayPayload {
                package,
                orchestrator: CapturedOrchestratorSettings::capture(orchestrator_config)?,
                runtime: runtime_config.clone(),
                ambient_authority,
                host_io_exception_provenance,
                process_argv: process_argv.to_vec(),
                clock_epoch_ms,
                host_effect_transcript: host_effect_transcript.as_slice(),
                process: CapturedProcessReplay::capture(process_preparation, &journal)?,
                module_sources,
                capability_ceiling: None,
                expected,
            };
            payload.validate()?;
            encode_capture(&payload)
        }
    }

    fn replay_policy_comparison_note(process_replay: bool, frozen_modules: bool) -> String {
        let mut note = if frozen_modules {
            "Replay retains the original declared capabilities and resolves modules only from authenticated frozen observations. decisions_match remains informational; matching execution is not an independent original-policy certificate."
        } else {
            "Replay disables runtime module loading. Its changed declared-capability population can change Bayesian and containment decisions; decisions_match is informational and is excluded from the guest execution verdict."
        }.to_string();
        if process_replay {
            note.push_str(" Bounded process capture and source-bound ordered replay preserve the wrapped provider's ProviderInternal exception floor; custom providers and generic caller-supplied journals remain fail-high (Unknown). IR, execution, and effect comparisons remain exact; no captured witness or replay outcome is relabeled to obtain a match.");
        }
        note
    }

    fn compare_execution(
        payload: &NativeReplayPayload,
        replayed: &OrchestratorResult,
    ) -> Result<NativeReplayOutcome, String> {
        let CapturedAttempt::Completed(expected) = &payload.expected else {
            return Err("completed execution comparison requires a completed capture".to_string());
        };
        let mut outcome = NativeReplayOutcome {
            schema_version: NATIVE_REPLAY_OUTCOME_SCHEMA.to_string(),
            replay_kind: "native_reexecution".to_string(),
            verification_scope: "guest_execution".to_string(),
            module_load_disabled: payload.module_sources.is_none(),
            matched: false,
            divergences: Vec::new(),
            captured_trace_id: expected.trace_id.clone(),
            replay_trace_id: replayed.trace_id.clone(),
            captured_terminal_state: NativeReplayTerminalState::Completed,
            replay_terminal_state: NativeReplayTerminalState::Completed,
            terminal_state_match: true,
            ir3_hash_match: Some(
                expected.ir4_witness.executed_ir3_hash == replayed.ir4_witness.executed_ir3_hash,
            ),
            ir4_witness_match: Some(expected.ir4_witness == replayed.ir4_witness),
            execution_value_match: Some(expected.execution_value == replayed.execution_value),
            instruction_count_match: Some(
                expected.instructions_executed == replayed.instructions_executed,
            ),
            console_match: expected.console_output == replayed.console_output,
            host_effects_match: payload.host_effect_transcript == replayed.host_effect_transcript
                && payload
                    .process
                    .as_ref()
                    .is_none_or(|process| process.journal == replayed.host_effect_journal),
            nondeterminism_trace_match: Some(
                expected.nondeterminism_trace == replayed.nondeterminism_trace,
            ),
            lane_match: Some(expected.lane == replayed.lane),
            exit_code_match: Some(expected.exit_code == replayed.exit_code),
            exception_value_match: None,
            decisions_match: Some(expected.decisions == execution_decisions(replayed)?),
            policy_comparison_note: replay_policy_comparison_note(
                payload.process.is_some(),
                payload.module_sources.is_some(),
            ),
        };
        for (matches, subject) in [
            (outcome.ir3_hash_match == Some(true), "executed IR3"),
            (
                outcome.ir4_witness_match == Some(true),
                "IR4 execution witness",
            ),
            (
                outcome.execution_value_match == Some(true),
                "execution value",
            ),
            (
                outcome.instruction_count_match == Some(true),
                "instruction count",
            ),
            (outcome.console_match, "console output"),
            (outcome.host_effects_match, "host-effect transcript"),
            (
                outcome.nondeterminism_trace_match == Some(true),
                "nondeterminism trace",
            ),
            (outcome.lane_match == Some(true), "execution lane"),
            (outcome.exit_code_match == Some(true), "guest exit code"),
            (
                expected.trace_id == replayed.trace_id,
                "execution trace identity",
            ),
        ] {
            if !matches {
                outcome.divergences.push(format!(
                    "re-executed {subject} differs from the captured run"
                ));
            }
        }
        outcome.matched = outcome.divergences.is_empty();
        Ok(outcome)
    }

    struct TerminalObservation {
        terminal_state: NativeReplayTerminalState,
        trace_id: String,
        exception_value: Option<String>,
        engine_failure: Option<(EngineFailureReason, String)>,
        console_output: Vec<ConsoleEntry>,
        failure_context: Option<CapturedFailureContext>,
        host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
        host_effect_journal: Vec<HostEffectJournalEntry>,
    }

    impl TerminalObservation {
        fn completed(result: OrchestratorResult) -> Self {
            Self {
                terminal_state: NativeReplayTerminalState::Completed,
                trace_id: result.trace_id,
                exception_value: None,
                engine_failure: None,
                console_output: result.console_output,
                failure_context: None,
                host_effect_transcript: result.host_effect_transcript,
                host_effect_journal: result.host_effect_journal,
            }
        }

        fn failed(observed: ObservedFailure) -> Result<Self, String> {
            let (
                terminal_state,
                trace_id,
                exception_value,
                engine_failure,
                console_output,
                failure_context,
            ) = match observed.attempt {
                CapturedAttempt::UncaughtException(failure) => (
                    NativeReplayTerminalState::UncaughtException,
                    failure.trace_id,
                    Some(failure.exception_value),
                    None,
                    failure.console_output,
                    failure.failure_context,
                ),
                CapturedAttempt::EngineFailure(failure) => (
                    NativeReplayTerminalState::EngineFailure,
                    failure.trace_id,
                    None,
                    Some((failure.reason, failure.diagnostic)),
                    failure.console_output,
                    failure.failure_context,
                ),
                CapturedAttempt::Completed(_) => {
                    return Err("failure observation cannot contain completed evidence".to_string());
                }
            };
            Ok(Self {
                terminal_state,
                trace_id,
                exception_value,
                engine_failure,
                console_output,
                failure_context,
                host_effect_transcript: observed.host_effect_transcript,
                host_effect_journal: observed.host_effect_journal,
            })
        }
    }

    fn compare_failure_observation(
        expected: &CapturedAttempt,
        expected_effects: &[(HostIoRequest, HostIoOutcome)],
        expected_journal: Option<&[HostEffectJournalEntry]>,
        frozen_modules: bool,
        replayed: &TerminalObservation,
    ) -> Result<NativeReplayOutcome, String> {
        let (trace_id, console_output, expected_failure_context, terminal_state, scope, note) =
            match expected {
                CapturedAttempt::UncaughtException(failure) => (
                    &failure.trace_id,
                    &failure.console_output,
                    failure.failure_context.as_ref(),
                    NativeReplayTerminalState::UncaughtException,
                    "guest_failure_prefix",
                    if failure.failure_context.is_some() {
                        "This verdict verifies an uncaught guest exception, executed IR3 hash, failure-prefix instruction count, randomness transcript, captured/dropped console output, consumed module hashes, and finalized host-effect prefix. The failed run has no completed IR4 witness or completed runtime decision to compare."
                    } else {
                        "This verdict verifies an uncaught guest exception, captured console, and finalized host-effect prefix. The failed run has no completed IR4 witness, finalized nondeterminism trace, total instruction count, or completed runtime decision to compare."
                    },
                ),
                CapturedAttempt::EngineFailure(failure) => (
                    &failure.trace_id,
                    &failure.console_output,
                    failure.failure_context.as_ref(),
                    NativeReplayTerminalState::EngineFailure,
                    "engine_failure_prefix",
                    if failure.failure_context.is_some() {
                        "This verdict verifies the typed interpreter stopping reason, exact native diagnostic, executed IR3 hash, failure-prefix instruction count, randomness transcript, captured/dropped console output, consumed module hashes, and finalized host-effect prefix. It does not replay a supervisor timeout, cancellation, or panic, and does not manufacture a completed IR4 witness or completed runtime decision."
                    } else {
                        "This verdict verifies the typed interpreter stopping reason, exact native diagnostic, captured console, and finalized host-effect prefix. It does not replay a supervisor timeout, cancellation, or panic, and does not manufacture a completed IR4 witness, finalized nondeterminism trace, or total instruction count."
                    },
                ),
                CapturedAttempt::Completed(_) => {
                    return Err("failure comparison requires a captured failed attempt".to_string());
                }
            };
        let (
            ir3_hash_match,
            instruction_count_match,
            nondeterminism_trace_match,
            dropped_console_match,
            imported_module_hashes_match,
        ) = match expected_failure_context {
            Some(expected_ctx) => {
                let replayed_ctx = replayed.failure_context.as_ref();
                (
                    Some(replayed_ctx.is_some_and(|ctx| ctx.ir3_hash == expected_ctx.ir3_hash)),
                    Some(replayed_ctx.is_some_and(|ctx| {
                        ctx.instructions_executed == expected_ctx.instructions_executed
                    })),
                    Some(replayed_ctx.is_some_and(|ctx| {
                        ctx.randomness_transcript == expected_ctx.randomness_transcript
                    })),
                    replayed_ctx.is_some_and(|ctx| {
                        ctx.dropped_console_entries == expected_ctx.dropped_console_entries
                    }),
                    replayed_ctx.is_some_and(|ctx| {
                        ctx.imported_module_hashes == expected_ctx.imported_module_hashes
                    }),
                )
            }
            None => (None, None, None, true, true),
        };
        let mut outcome = NativeReplayOutcome {
            schema_version: NATIVE_REPLAY_OUTCOME_SCHEMA.to_string(),
            replay_kind: "native_reexecution".to_string(),
            verification_scope: scope.to_string(),
            module_load_disabled: !frozen_modules,
            matched: false,
            divergences: Vec::new(),
            captured_trace_id: trace_id.clone(),
            replay_trace_id: replayed.trace_id.clone(),
            captured_terminal_state: terminal_state,
            replay_terminal_state: replayed.terminal_state,
            terminal_state_match: replayed.terminal_state == terminal_state,
            ir3_hash_match,
            ir4_witness_match: None,
            execution_value_match: None,
            instruction_count_match,
            console_match: *console_output == replayed.console_output,
            host_effects_match: expected_effects == replayed.host_effect_transcript
                && expected_journal.is_none_or(|journal| journal == replayed.host_effect_journal),
            nondeterminism_trace_match,
            lane_match: None,
            exit_code_match: None,
            exception_value_match: match expected {
                CapturedAttempt::UncaughtException(failure) => Some(
                    replayed.exception_value.as_deref() == Some(failure.exception_value.as_str()),
                ),
                _ => None,
            },
            decisions_match: None,
            policy_comparison_note: format!(
                "{note} {}",
                replay_policy_comparison_note(expected_journal.is_some(), frozen_modules)
            ),
        };
        if expected_journal.is_some() {
            outcome.policy_comparison_note.push_str(" Process outcomes are consumed in global journal order without live dispatch; filesystem outcomes are materialized from the authenticated bounded recorder and bound to that same journal before execution. Generic caller-supplied journals retain Unknown provenance.");
        }
        for (matches, subject) in [
            (outcome.terminal_state_match, "terminal state"),
            (
                outcome.exception_value_match != Some(false),
                "exception value",
            ),
            (outcome.ir3_hash_match != Some(false), "executed IR3"),
            (
                outcome.instruction_count_match != Some(false),
                "executed instruction count",
            ),
            (
                outcome.nondeterminism_trace_match != Some(false),
                "nondeterminism trace",
            ),
            (dropped_console_match, "dropped console entry count"),
            (imported_module_hashes_match, "consumed module hashes"),
            (outcome.console_match, "console output"),
            (outcome.host_effects_match, "host-effect prefix"),
            (*trace_id == replayed.trace_id, "execution trace identity"),
        ] {
            if !matches {
                outcome.divergences.push(format!(
                    "re-executed {subject} differs from the captured failure"
                ));
            }
        }
        if let CapturedAttempt::EngineFailure(failure) = expected {
            let (reason_match, diagnostic_match) = replayed
                .engine_failure
                .as_ref()
                .map(|(reason, diagnostic)| {
                    (reason == &failure.reason, diagnostic == &failure.diagnostic)
                })
                .unwrap_or((false, false));
            for (matches, subject) in [
                (reason_match, "engine failure reason"),
                (diagnostic_match, "engine failure diagnostic"),
            ] {
                if !matches {
                    outcome.divergences.push(format!(
                        "re-executed {subject} differs from the captured failure"
                    ));
                }
            }
        }
        outcome.matched = outcome.divergences.is_empty();
        Ok(outcome)
    }

    pub(super) fn reexecute(capture: &NativeReplayCapture) -> Result<NativeReplayOutcome, String> {
        let payload = decode_capture(capture)?;
        std::thread::Builder::new()
            .name("native-incident-replay".to_string())
            .stack_size(REPLAY_STACK_BYTES)
            .spawn(move || {
                // Source preparation may use the original admitted parser
                // depth. Keep it on the same large stack as native evaluation.
                payload.validate()?;
                if payload.capability_ceiling.is_none() {
                    let scoped_host_outcome =
                        payload.host_effect_transcript.iter().any(|(_, outcome)| {
                            matches!(outcome, Err(HostIoError::Denied { reason })
                            if reason.starts_with("publisher_authority:"))
                        });
                    let scoped_process_outcome = payload.process.as_ref().is_some_and(|process| {
                        process.journal.iter().any(|entry| {
                            matches!(entry,
                                HostEffectJournalEntry::ProcessSpawn {
                                    outcome: Err(ProcessSpawnError::Denied { reason }), ..
                                } if reason.starts_with("publisher_authority:")
                            )
                        })
                    });
                    if scoped_host_outcome || scoped_process_outcome {
                        // A producer may construct an intermediate capture before
                        // binding its ceiling, but that draft is never replayable.
                        // Process denials live in the global journal, outside
                        // the host-I/O projection, and must prevent downgrades too.
                        return Err(
                            "publisher-scoped outcomes require the captured publisher ceiling"
                                .to_string(),
                        );
                    }
                }
                let modules = payload
                    .module_sources
                    .as_ref()
                    .map(|sources| sources.restore(&payload.package, &payload.orchestrator))
                    .transpose()?;
                let mut package = payload.package.clone();
                if modules.is_none() {
                    package.capabilities.retain(|capability| {
                        RuntimeCapability::from_tag_str(capability)
                            != Some(RuntimeCapability::ModuleLoad)
                    });
                    // Without a captured resolver no runtime source read is
                    // authorized, including through old project-root metadata.
                    package.module_root = None;
                }
                let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                    "franken-node.incident-replay",
                    payload.orchestrator.epoch,
                    1,
                    None,
                )
                .map_err(|error| format!("initialize native replay authority: {error}"))?;
                let mut orchestrator =
                    ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                        payload.orchestrator.restore(),
                        payload.runtime.clone(),
                        payload.ambient_authority,
                        authority,
                    )
                    .map_err(|error| format!("initialize native replay engine: {error}"))?;
                // In-process callers share a process with unrelated executions.
                // Never let an earlier disk hit seed this independent replay.
                orchestrator.disable_native_program_cache();
                orchestrator.set_process_argv(payload.process_argv.clone());
                orchestrator.set_clock_epoch_ms(payload.clock_epoch_ms);
                let replay_io: Arc<dyn HostIoRecorder> =
                    if payload.capability_ceiling.is_some() && payload.process.is_none() {
                        Arc::new(RegeneratingReplayRecorder::new(
                            payload.host_effect_transcript.clone(),
                        ))
                    } else {
                        Arc::new(CapturedReplayRecorder::new(
                            payload.host_effect_transcript.clone(),
                        ))
                    };
                orchestrator.set_host_io(Arc::new(CapturedReplayHostIo), Some(replay_io.clone()));
                let replay_process_provider = payload.process.as_ref().map(|process| {
                    Arc::new(CapturedReplayProcessProvider::new(
                        process.preparation.clone(),
                        payload.host_io_exception_provenance,
                    ))
                });
                if let (Some(process), Some(provider)) =
                    (&payload.process, &replay_process_provider)
                {
                    // An expired authority is intentional: ordered replay must
                    // consume captured outcomes without authorizing a live call.
                    // Materialize every I/O result from the authenticated bounded
                    // recorder and require exact global-journal agreement. A
                    // generic caller-supplied replay journal still fails high.
                    let journal = InMemoryHostEffectJournal::replaying_from_host_io_source(
                        process.journal.clone(),
                        Default::default(),
                        replay_io.as_ref(),
                    )
                    .map_err(|error| format!("bind native replay host I/O source: {error}"))?;
                    orchestrator.set_process_spawn(
                        provider.clone(),
                        Arc::new(journal),
                        ProcessSpawnAttemptAuthority::expiring_at_unix_ms(0),
                    );
                }
                let result = match modules {
                    Some((entry, resolver)) => orchestrator
                        .execute_resolved_entry_with_resolver(&package, &entry, resolver),
                    None => orchestrator.execute(&package),
                };
                if let Some(provider) = replay_process_provider {
                    // A caught preparation mismatch cannot turn into a valid
                    // replay merely because the guest suppressed its exception.
                    provider.verify()?;
                }
                match (&payload.expected, result) {
                    (CapturedAttempt::Completed(_), Ok(replayed)) => {
                        compare_execution(&payload, &replayed)
                    }
                    (CapturedAttempt::Completed(_), Err(error)) => {
                        Err(format!("native re-execution failed: {error}"))
                    }
                    (
                        expected @ (CapturedAttempt::UncaughtException(_)
                        | CapturedAttempt::EngineFailure(_)),
                        Err(error),
                    ) => {
                        let observed = observe_failure(&orchestrator, &error).map_err(|reason| {
                            format!(
                                "native failure re-execution is not certified: {reason}; {error}"
                            )
                        })?;
                        let replayed = TerminalObservation::failed(observed)?;
                        compare_failure_observation(
                            expected,
                            &payload.host_effect_transcript,
                            payload
                                .process
                                .as_ref()
                                .map(|process| process.journal.as_slice()),
                            payload.module_sources.is_some(),
                            &replayed,
                        )
                    }
                    (
                        expected @ (CapturedAttempt::UncaughtException(_)
                        | CapturedAttempt::EngineFailure(_)),
                        Ok(replayed),
                    ) => {
                        let replayed = TerminalObservation::completed(replayed);
                        compare_failure_observation(
                            expected,
                            &payload.host_effect_transcript,
                            payload
                                .process
                                .as_ref()
                                .map(|process| process.journal.as_slice()),
                            payload.module_sources.is_some(),
                            &replayed,
                        )
                    }
                }
            })
            .map_err(|error| format!("start native replay worker: {error}"))?
            .join()
            .map_err(|_| {
                "native replay worker panicked before completing verification".to_string()
            })?
    }

    fn attenuated_package(
        original: &ExtensionPackage,
        denied_capabilities: &[String],
    ) -> Result<ExtensionPackage, String> {
        let capabilities =
            attenuated_declared_capabilities(&original.capabilities, denied_capabilities)?;
        let mut package = original.clone();
        // Remove every spelling of the denied authority. String-only removal
        // would leave aliases such as fs:write authorized in older captures.
        package.capabilities = capabilities;
        Ok(package)
    }

    struct CounterfactualObservation {
        terminal_state: NativeReplayTerminalState,
        execution_value: Option<String>,
        exception_value: Option<String>,
        engine_failure: Option<String>,
        exit_code: Option<i32>,
        instructions_executed: Option<u64>,
        console_output: Vec<ConsoleEntry>,
        host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
        host_effect_journal: Vec<HostEffectJournalEntry>,
    }

    impl CounterfactualObservation {
        fn completed(result: OrchestratorResult) -> Result<Self, String> {
            if result.ir4_witness.outcome != ExecutionOutcome::Completed
                || result.ir4_witness.instructions_executed != result.instructions_executed
            {
                return Err(
                    "native counterfactual has no consistent completed guest witness".to_string(),
                );
            }
            Ok(Self {
                terminal_state: NativeReplayTerminalState::Completed,
                execution_value: Some(result.execution_value),
                exception_value: None,
                engine_failure: None,
                exit_code: result.exit_code,
                instructions_executed: Some(result.instructions_executed),
                console_output: result.console_output,
                host_effect_transcript: result.host_effect_transcript,
                host_effect_journal: result.host_effect_journal,
            })
        }

        fn failed(observed: ObservedFailure) -> Result<Self, String> {
            let observed = TerminalObservation::failed(observed)?;
            Ok(Self {
                terminal_state: observed.terminal_state,
                execution_value: None,
                exception_value: observed.exception_value,
                engine_failure: observed.engine_failure.map(|(_, diagnostic)| diagnostic),
                exit_code: None,
                instructions_executed: None,
                console_output: observed.console_output,
                host_effect_transcript: observed.host_effect_transcript,
                host_effect_journal: observed.host_effect_journal,
            })
        }
    }

    /// A ModuleLoweringFailed diagnostic alone is not a policy observation.
    /// Require the exact finalized engine context and its terminal typed
    /// resolver denial, including the immutable policy and selected identity.
    fn validate_counterfactual_module_denial(
        captured: &FailedExecutionReplayContext,
        primary: &InterpreterError,
        trace_id: &str,
        expected: &NativeCounterfactualModuleExpectation,
        limits: ModuleReplayLimits,
    ) -> Result<NativeCounterfactualModuleDenial, String> {
        let InterpreterError::ModuleLoweringFailed {
            specifier,
            error: diagnostic,
        } = primary
        else {
            return Err("native module restriction has no terminal resolver refusal".into());
        };
        if &captured.error != primary || !captured.imported_module_hashes.is_empty() {
            return Err(
                "native module restriction has a different or live-source failure context".into(),
            );
        }
        let inputs = captured.delivered_modules.as_ref().ok_or_else(|| {
            "native module restriction lacks sealed resolver decisions".to_string()
        })?;
        inputs.validate(limits).map_err(|error| {
            format!("native module restriction has invalid resolver evidence: {error}")
        })?;
        let policy = inputs
            .policy
            .as_ref()
            .ok_or_else(|| "native module restriction lacks its immutable policy".to_string())?;
        if native_module_policy_sha256(policy)? != expected.installed.policy_sha256 {
            return Err("native module restriction observed another policy".into());
        }
        let (resolution_kind, request, context, authorizations, terminal_error) =
            match inputs.events.last() {
                Some(ModuleReplayEvent::Load {
                    request,
                    context,
                    authorizations,
                    result: Err(error),
                }) => ("load", request, context, authorizations, error.as_ref()),
                Some(ModuleReplayEvent::Metadata {
                    request,
                    context,
                    authorizations,
                    result: Err(error),
                    ..
                }) => ("metadata", request, context, authorizations, error.as_ref()),
                _ => {
                    return Err(
                        "native module restriction has no terminal typed resolution denial".into(),
                    );
                }
            };
        // Denied source queries are deliberately represented as metadata by
        // the engine recorder, so this proof never exports refused source.
        let Some(ModuleReplayAuthorization::Metadata {
            request: authorized_request,
            context: authorized_context,
            metadata,
            result: Err(authorization_error),
        }) = authorizations.last()
        else {
            return Err(
                "native module restriction lacks its terminal identity authorization".into(),
            );
        };
        if terminal_error.code != ResolutionErrorCode::PolicyDenied
            || authorization_error.code != ResolutionErrorCode::PolicyDenied
            || authorized_request != request
            || authorized_context != context
            || context.trace_id != trace_id
            || context.policy_id != expected.policy_id
            || terminal_error.trace_id != context.trace_id
            || terminal_error.decision_id != context.decision_id
            || terminal_error.policy_id != context.policy_id
            || authorization_error.trace_id != context.trace_id
            || authorization_error.decision_id != context.decision_id
            || authorization_error.policy_id != context.policy_id
            || terminal_error.request_specifier != request.specifier
            || terminal_error.canonical_specifier.as_deref() != Some(metadata.id.as_str())
            || !policy.denied_specifiers.contains(&metadata.id)
            || specifier != &request.specifier
            || diagnostic != &format!("closed-world module resolution refused: {terminal_error}")
        {
            return Err(
                "native module restriction denial does not explain the terminal error".into(),
            );
        }
        let denial = NativeCounterfactualModuleDenial {
            module_id: metadata.id.clone(),
            request_specifier: request.specifier.clone(),
            referrer: request.referrer.clone(),
            resolution_kind: resolution_kind.to_string(),
        };
        let mut observed = expected.installed.clone();
        observed.observed_denial = Some(denial.clone());
        expected.validate_observation(
            &NativeCounterfactualModuleRestrictions {
                schema_version: NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA.into(),
                denied_source_paths: observed
                    .denied_sources
                    .iter()
                    .map(|source| source.source_path.clone())
                    .collect(),
            },
            &observed,
            NativeReplayTerminalState::EngineFailure,
        )?;
        Ok(denial)
    }

    fn observe_counterfactual_module_denial(
        orchestrator: &ExecutionOrchestrator,
        error: &OrchestratorError,
        expected: &NativeCounterfactualModuleExpectation,
    ) -> Result<(CounterfactualObservation, NativeCounterfactualModuleDenial), String> {
        let OrchestratorError::Interpreter(primary) = error.primary_error() else {
            return Err("native module restriction has no interpreter terminal error".into());
        };
        let boundary = finalized_failure_boundary(orchestrator, error)?;
        let captured = orchestrator
            .last_failed_execution_replay_context()
            .ok_or_else(|| {
                "native module restriction requires finalized sealed failure context".to_string()
            })?;
        if captured.console_output != boundary.console_output
            || captured.host_effect_transcript != boundary.host_effect_transcript
            || boundary.host_effect_journal.len() != boundary.host_effect_transcript.len()
        {
            return Err(
                "native module restriction context disagrees with its finalized effects".into(),
            );
        }
        CapturedFailureContext {
            ir3_hash: captured.ir3_hash.to_hex(),
            instructions_executed: captured.instructions_executed,
            dropped_console_entries: captured.dropped_console_entries,
            randomness_transcript: captured.randomness_transcript.clone(),
            imported_module_hashes: captured.imported_module_hashes.clone(),
        }
        .validate()?;
        let denial = validate_counterfactual_module_denial(
            captured,
            primary,
            &boundary.trace_id,
            expected,
            orchestrator.module_replay_limits(),
        )?;
        Ok((
            CounterfactualObservation {
                terminal_state: NativeReplayTerminalState::EngineFailure,
                execution_value: None,
                exception_value: None,
                engine_failure: Some(primary.to_string()),
                exit_code: None,
                instructions_executed: None,
                console_output: boundary.console_output,
                host_effect_transcript: boundary.host_effect_transcript,
                host_effect_journal: boundary.host_effect_journal,
            },
            denial,
        ))
    }

    /// The concrete engine journal requires exhaustion, including on failure.
    /// An unfinished first attempt therefore supplies only a prefix-length
    /// hint. Only a new, normally finalized execution can become an observation.
    enum OrderedCounterfactualAttempt {
        Finalized(CounterfactualObservation),
        PrefixHint(usize),
    }

    fn counterfactual_orchestrator(
        payload: &NativeReplayPayload,
        package: &ExtensionPackage,
        restrictions: Option<&NativeCounterfactualModuleRestrictions>,
    ) -> Result<
        (
            ExecutionOrchestrator,
            ResolutionOutcome,
            ExecutionModuleResolver,
            Option<NativeCounterfactualModuleExpectation>,
        ),
        String,
    > {
        let sources = payload
            .module_sources
            .as_ref()
            .ok_or_else(|| "native counterfactual requires frozen module sources".to_string())?;
        let (entry, resolver, modules) =
            sources.restore_restricted(package, &payload.orchestrator, restrictions)?;
        let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
            "franken-node.incident-counterfactual",
            payload.orchestrator.epoch,
            1,
            None,
        )
        .map_err(|error| format!("initialize native counterfactual authority: {error}"))?;
        let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
            payload.orchestrator.restore(),
            payload.runtime.clone(),
            payload.ambient_authority,
            authority,
        )
        .map_err(|error| format!("initialize native counterfactual engine: {error}"))?;
        orchestrator.disable_native_program_cache();
        orchestrator.set_process_argv(payload.process_argv.clone());
        orchestrator.set_clock_epoch_ms(payload.clock_epoch_ms);
        Ok((orchestrator, entry, resolver, modules))
    }

    fn ordered_counterfactual_prefix_hint(
        orchestrator: &ExecutionOrchestrator,
        error: &OrchestratorError,
        journal: &InMemoryHostEffectJournal,
        expected: &[HostEffectJournalEntry],
    ) -> Result<usize, String> {
        let journal_error = journal.finish_execution().err().ok_or_else(|| {
            "ordered native counterfactual has no incomplete-prefix hint".to_string()
        })?;
        let (index, remaining) = match &journal_error {
            HostEffectJournalError::UnusedReplaySuffix { index, remaining } => (*index, *remaining),
            _ => {
                return Err(
                    "ordered native counterfactual refuses divergent or indeterminate discovery"
                        .to_string(),
                );
            }
        };
        if remaining == 0 || index.checked_add(remaining) != Some(expected.len()) {
            return Err("ordered native counterfactual discovery has an invalid suffix".into());
        }
        let failure = error.post_cell_failure().ok_or_else(|| {
            "ordered native counterfactual discovery lacks execution-cell cleanup".to_string()
        })?;
        let finalization_detail =
            format!("host-effect journal finalization failed: {journal_error}");
        let is_expected_finalization = |candidate: &OrchestratorError| {
            matches!(candidate, OrchestratorError::Interpreter(InterpreterError::InternalError { details })
                if details == &finalization_detail)
        };
        let supported_stop = matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(
                InterpreterError::UncaughtException { .. }
                    | InterpreterError::CapabilityDenied { .. }
                    | InterpreterError::BudgetExhausted { .. }
                    | InterpreterError::ConsoleBudgetExceeded { .. }
            )
        );
        let expected_failure = if supported_stop {
            failure.additional_errors.len() == 1
                && is_expected_finalization(&failure.additional_errors[0])
        } else {
            is_expected_finalization(error.primary_error()) && failure.additional_errors.is_empty()
        };
        if !expected_failure
            || !failure.cleanup.close_succeeded()
            || failure.uncommitted_evidence_chain.is_some()
            || failure.containment_saga_failure.is_some()
        {
            return Err(
                "ordered native counterfactual refuses interrupted or indeterminate discovery"
                    .to_string(),
            );
        }
        let trace_id = orchestrator.last_failed_trace_id().ok_or_else(|| {
            "ordered native counterfactual discovery lacks its original trace".to_string()
        })?;
        let transcript = failure
            .cleanup
            .cell_execution_transcript
            .as_ref()
            .ok_or_else(|| {
                "ordered native counterfactual discovery lacks its finalized cell transcript"
                    .to_string()
            })?;
        if trace_id.trim().is_empty()
            || failure.cleanup.trace_id != trace_id
            || transcript.authority.trace_id != trace_id
            || transcript.authority.cell_id != failure.cleanup.cell_id
        {
            return Err(
                "ordered native counterfactual discovery has another cell authority".into(),
            );
        }
        transcript.verify().map_err(|error| {
            format!("ordered native counterfactual discovery has invalid cell evidence: {error}")
        })?;
        let prefix = journal.attempt_entries();
        let records = journal.attempt_records();
        if prefix.as_slice() != &expected[..index]
            || prefix.len() != records.len()
            || orchestrator.last_failed_host_effect_journal() != prefix.as_slice()
            || orchestrator.last_failed_host_effect_journal_records() != records.as_slice()
            || records.iter().zip(&prefix).enumerate().any(|(position, (record, entry))| {
                !matches!(record, HostEffectJournalAttemptRecord::Completed { sequence, entry: recorded }
                    if usize::try_from(*sequence) == Ok(position) && recorded == entry)
            })
        {
            return Err("ordered native counterfactual discovery is not an exact completed prefix".into());
        }
        Ok(index)
    }

    fn ordered_counterfactual_attempt(
        payload: &NativeReplayPayload,
        package: &ExtensionPackage,
        entries: &[HostEffectJournalEntry],
        allow_prefix_hint: bool,
    ) -> Result<OrderedCounterfactualAttempt, String> {
        let process = payload.process.as_ref().ok_or_else(|| {
            "ordered native counterfactual requires original process preparation".to_string()
        })?;
        let (mut orchestrator, entry, resolver, _) =
            counterfactual_orchestrator(payload, package, None)?;
        let host_io = entries
            .iter()
            .filter_map(|entry| match entry {
                HostEffectJournalEntry::HostIo { request, outcome } => {
                    Some((request.clone(), outcome.clone()))
                }
                HostEffectJournalEntry::ProcessSpawn { .. } => None,
            })
            .collect::<Vec<_>>();
        let recorder = Arc::new(CapturedReplayRecorder::new(host_io.clone()));
        let journal = Arc::new(
            InMemoryHostEffectJournal::replaying_from_host_io_source(
                entries.to_vec(),
                Default::default(),
                recorder.as_ref(),
            )
            .map_err(|error| format!("bind ordered native counterfactual input source: {error}"))?,
        );
        let provider = Arc::new(CapturedReplayProcessProvider::new(
            process.preparation.clone(),
            payload.host_io_exception_provenance,
        ));
        orchestrator.set_host_io(Arc::new(CapturedReplayHostIo), Some(recorder));
        // Both discovery and confirmation are strict engine replay. Even if a
        // caller reaches a dispatch path, the expired authority and inert
        // providers cannot create, signal or clean up any live child process.
        // Preserve the captured bounded process exception provenance floor.
        orchestrator.set_process_spawn(
            provider.clone(),
            journal.clone(),
            ProcessSpawnAttemptAuthority::expiring_at_unix_ms(0),
        );
        let result = orchestrator.execute_resolved_entry_with_resolver(package, &entry, resolver);
        provider.verify()?;
        let observed = match result {
            Ok(result) => CounterfactualObservation::completed(result)?,
            Err(error) => match observe_failure(&orchestrator, &error) {
                Ok(failure) => CounterfactualObservation::failed(failure)?,
                Err(reason) if allow_prefix_hint => {
                    let prefix = ordered_counterfactual_prefix_hint(
                        &orchestrator,
                        &error,
                        journal.as_ref(),
                        entries,
                    )
                    .map_err(|hint_error| format!("{reason}; {hint_error}"))?;
                    return Ok(OrderedCounterfactualAttempt::PrefixHint(prefix));
                }
                Err(reason) => {
                    return Err(format!(
                        "ordered native counterfactual prefix did not finalize: {reason}"
                    ));
                }
            },
        };
        if observed.host_effect_journal != entries
            || observed.host_effect_transcript != host_io
            || journal.attempt_entries() != entries
        {
            return Err(
                "ordered native counterfactual did not consume its exact input prefix".into(),
            );
        }
        Ok(OrderedCounterfactualAttempt::Finalized(observed))
    }

    fn validate_ordered_counterfactual_origins(
        process: &CapturedProcessReplay,
        prefix: &[HostEffectJournalEntry],
    ) -> Result<(), String> {
        let mut prepared = BTreeSet::new();
        for entry in &process.preparation {
            if let CapturedProcessPreparation::Prepare { request, outcome } = entry {
                prepared.insert(serde_json::to_vec(request).map_err(|_| {
                    "ordered native counterfactual cannot bind process preparation".to_string()
                })?);
                if let Ok(request) = outcome {
                    prepared.insert(serde_json::to_vec(request).map_err(|_| {
                        "ordered native counterfactual cannot bind prepared process input"
                            .to_string()
                    })?);
                }
            }
        }
        for entry in prefix {
            match entry {
                HostEffectJournalEntry::HostIo { request, outcome }
                    if is_engine_network_refusal(request, outcome) =>
                {
                    // The global journal materializes host outcomes before
                    // execution; it cannot separately attest that this branch
                    // regenerated the engine-only network refusal. Host-only
                    // counterfactuals retain their existing origin observer.
                    return Err("ordered native counterfactual cannot establish the origin of a captured engine network refusal".into());
                }
                HostEffectJournalEntry::ProcessSpawn {
                    request,
                    outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
                } => {
                    let key = serde_json::to_vec(request).map_err(|_| {
                        "ordered native counterfactual cannot bind process refusal".to_string()
                    })?;
                    if prepared.contains(&key) {
                        return Err("ordered native counterfactual process request ambiguously aliases an IFC refusal and provider attempt".into());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn ordered_counterfactual(
        payload: &NativeReplayPayload,
        package: &ExtensionPackage,
    ) -> Result<
        (
            CounterfactualObservation,
            NativeCounterfactualOrderedEffects,
        ),
        String,
    > {
        let process = payload.process.as_ref().ok_or_else(|| {
            "ordered native counterfactual requires its captured journal".to_string()
        })?;
        let mut expectation = OrderedEffectExpectation::new();
        for entry in &process.journal {
            let entry = serde_json::to_value(entry).map_err(|_| {
                "ordered native counterfactual cannot commit its journal".to_string()
            })?;
            expectation.append(&entry)?;
        }
        let observed =
            match ordered_counterfactual_attempt(payload, package, &process.journal, true)? {
                OrderedCounterfactualAttempt::Finalized(observed) => observed,
                OrderedCounterfactualAttempt::PrefixHint(count) => {
                    let prefix = &process.journal[..count];
                    validate_ordered_counterfactual_origins(process, prefix)?;
                    match ordered_counterfactual_attempt(payload, package, prefix, false)? {
                        OrderedCounterfactualAttempt::Finalized(observed) => observed,
                        OrderedCounterfactualAttempt::PrefixHint(_) => {
                            return Err(
                            "ordered native counterfactual cannot retry an incomplete confirmation"
                                .into(),
                        );
                        }
                    }
                }
            };
        let consumed = observed.host_effect_journal.len();
        if process.journal.get(..consumed) != Some(observed.host_effect_journal.as_slice()) {
            return Err(
                "ordered native counterfactual changed the original global-effect prefix".into(),
            );
        }
        validate_ordered_counterfactual_origins(process, &observed.host_effect_journal)?;
        let effects = expectation.summary(consumed)?;
        if expectation.host_effects(consumed) != Some(observed.host_effect_transcript.len()) {
            return Err("ordered native counterfactual lost a host-I/O observation".into());
        }
        Ok((observed, effects))
    }

    fn module_expectation_for_payload(
        payload: &NativeReplayPayload,
        package: &ExtensionPackage,
        restrictions: &NativeCounterfactualModuleRestrictions,
    ) -> Result<NativeCounterfactualModuleExpectation, String> {
        if payload.process.is_some()
            || payload.package.capabilities.iter().any(|tag| {
                RuntimeCapability::from_tag_str(tag) == Some(RuntimeCapability::ProcessSpawn)
            })
        {
            return Err(
                "native module restrictions do not support process-authorized captures".into(),
            );
        }
        let sources = payload
            .module_sources
            .as_ref()
            .ok_or_else(|| "native module restrictions require frozen sources".to_string())?;
        sources.project_restrictions(
            &package.capabilities,
            package.module_root.as_deref(),
            package.source_file.as_deref(),
            &payload.orchestrator.module_conditions,
            &payload.orchestrator.policy_id,
            restrictions,
        )
    }

    /// Parent-side expansion parses only required envelope fields and node's
    /// bounded captured graph. Host/process values and source settings are not
    /// decoded a second time. Engine parsing, preparation and lowering remain
    /// in the supervised worker, on its enlarged native stack.
    pub(super) fn counterfactual_module_expectation(
        capture: &NativeReplayCapture,
        request: &NativeCounterfactualRequest,
    ) -> Result<Option<NativeCounterfactualModuleExpectation>, String> {
        let Some(restrictions) = &request.module_restrictions else {
            return Ok(None);
        };
        request.validate()?;
        capture.validate()?;
        #[derive(Deserialize)]
        struct Package {
            capabilities: Vec<String>,
            module_root: Option<String>,
            source_file: Option<String>,
        }
        #[derive(Deserialize)]
        struct Settings {
            policy_id: String,
            #[serde(default)]
            module_conditions: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Projection {
            package: Package,
            orchestrator: Settings,
            module_sources: Option<CapturedModuleSources>,
            #[serde(default)]
            process: Option<serde::de::IgnoredAny>,
        }
        let payload: Projection = serde_json::from_str(&capture.payload_json)
            .map_err(|_| "native module restrictions have invalid captured context".to_string())?;
        if payload.process.is_some()
            || payload.package.capabilities.iter().any(|tag| {
                RuntimeCapability::from_tag_str(tag) == Some(RuntimeCapability::ProcessSpawn)
            })
        {
            return Err(
                "native module restrictions do not support process-authorized captures".into(),
            );
        }
        let capabilities = attenuated_declared_capabilities(
            &payload.package.capabilities,
            &request.denied_capabilities,
        )?;
        let sources = payload
            .module_sources
            .as_ref()
            .ok_or_else(|| "native module restrictions require frozen sources".to_string())?;
        sources
            .project_restrictions(
                &capabilities,
                payload.package.module_root.as_deref(),
                payload.package.source_file.as_deref(),
                &payload.orchestrator.module_conditions,
                &payload.orchestrator.policy_id,
                restrictions,
            )
            .map(Some)
    }

    pub(super) fn counterfactual_request(
        capture: &NativeReplayCapture,
        request: &NativeCounterfactualRequest,
    ) -> Result<NativeCounterfactualOutcome, String> {
        request.validate()?;
        if request.module_restrictions.is_none() {
            return execute_counterfactual_request(capture, request);
        }
        capture.validate()?;
        let capture = capture.clone();
        let request = request.clone();
        // Full typed payload validation can prepare engine sources. Module
        // requests enter this native stack before that validation or baseline.
        std::thread::Builder::new()
            .name("native-module-counterfactual-validation".into())
            .stack_size(REPLAY_STACK_BYTES)
            .spawn(move || execute_counterfactual_request(&capture, &request))
            .map_err(|error| format!("start native module counterfactual validation: {error}"))?
            .join()
            .map_err(|_| "native module counterfactual validation panicked".to_string())?
    }

    fn execute_counterfactual_request(
        capture: &NativeReplayCapture,
        request: &NativeCounterfactualRequest,
    ) -> Result<NativeCounterfactualOutcome, String> {
        request.validate()?;
        let payload = decode_capture(capture)?;
        let original_completed = matches!(&payload.expected, CapturedAttempt::Completed(_));
        let certified_failure = match &payload.expected {
            CapturedAttempt::UncaughtException(expected) => expected.failure_context.is_some(),
            CapturedAttempt::EngineFailure(expected) => expected.failure_context.is_some(),
            CapturedAttempt::Completed(_) => false,
        };
        if payload.module_sources.is_none() || !(original_completed || certified_failure) {
            return Err(
                "native counterfactual requires a completed original, certified guest exception or certified engine-stop prefix with frozen module sources"
                    .to_string(),
            );
        }
        let process_granted = payload.package.capabilities.iter().any(|tag| {
            RuntimeCapability::from_tag_str(tag) == Some(RuntimeCapability::ProcessSpawn)
        });
        if payload.process.is_some() != process_granted {
            return Err(
                "native counterfactual process-authorized captures require their exact ordered journal"
                    .to_string(),
            );
        }
        let package = attenuated_package(&payload.package, &request.denied_capabilities)?;
        let module_expectation = request
            .module_restrictions
            .as_ref()
            .map(|restrictions| module_expectation_for_payload(&payload, &package, restrictions))
            .transpose()?;
        // A changed expected result, exception, input or certified failure
        // prefix cannot become evidence for an alternative. Only completed
        // originals can establish original-policy equivalence.
        // The public supervisor owns one timeout for both this baseline and the
        // branch; neither phase can outlive its owned worker process.
        let mut baseline = reexecute(capture)?;
        let (mut schema, mut scope) = if original_completed {
            baseline = baseline.into_policy_equivalence_outcome();
            if !baseline.satisfies_policy_equivalence() {
                return Err(
                    "native counterfactual requires successful original execution and policy verification"
                        .to_string(),
                );
            }
            (
                NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA,
                NATIVE_COUNTERFACTUAL_SCOPE,
            )
        } else if matches!(&payload.expected, CapturedAttempt::UncaughtException(_)) {
            if !baseline.satisfies_certified_guest_exception_prefix() {
                return Err(
                    "native counterfactual requires successful certified guest-exception prefix verification"
                        .to_string(),
                );
            }
            (
                NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA,
                NATIVE_COUNTERFACTUAL_FAILURE_SCOPE,
            )
        } else {
            if !baseline.satisfies_certified_engine_failure_prefix() {
                return Err(
                    "native counterfactual requires successful certified engine-stop prefix verification"
                        .to_string(),
                );
            }
            (
                NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_OUTCOME_SCHEMA,
                NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_SCOPE,
            )
        };
        if payload.process.is_some() {
            schema = NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA;
            scope = match baseline.captured_terminal_state {
                NativeReplayTerminalState::Completed => NATIVE_COUNTERFACTUAL_ORDERED_SCOPE,
                NativeReplayTerminalState::UncaughtException => {
                    NATIVE_COUNTERFACTUAL_ORDERED_FAILURE_SCOPE
                }
                NativeReplayTerminalState::EngineFailure => {
                    NATIVE_COUNTERFACTUAL_ORDERED_ENGINE_FAILURE_SCOPE
                }
            };
        }
        if module_expectation.is_some() {
            schema = NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA;
            scope = match baseline.captured_terminal_state {
                NativeReplayTerminalState::Completed => NATIVE_COUNTERFACTUAL_MODULE_SCOPE,
                NativeReplayTerminalState::UncaughtException => {
                    NATIVE_COUNTERFACTUAL_MODULE_FAILURE_SCOPE
                }
                NativeReplayTerminalState::EngineFailure => {
                    NATIVE_COUNTERFACTUAL_MODULE_ENGINE_FAILURE_SCOPE
                }
            };
        }
        let capture_payload_sha256 = capture.payload_sha256.clone();
        let denied_capabilities = request.denied_capabilities.clone();
        let module_restrictions = request.module_restrictions.clone();
        std::thread::Builder::new()
            .name("native-incident-counterfactual".to_string())
            .stack_size(REPLAY_STACK_BYTES)
            .spawn(move || {
                let (observed, consumed_host_effects, ordered_effects, modules) = if payload.process.is_some() {
                    let (observed, effects) = ordered_counterfactual(&payload, &package)?;
                    let consumed = observed.host_effect_transcript.len();
                    (observed, consumed, Some(effects), None)
                } else {
                    // Every frozen source resolution retains the original
                    // parser and is authorized under the smaller grant set.
                    let (mut orchestrator, entry, resolver, installed_modules) =
                        counterfactual_orchestrator(&payload, &package, module_restrictions.as_ref())?;
                    if installed_modules != module_expectation {
                        return Err("native module restrictions changed during frozen resolver installation".into());
                    }
                    let inputs = Arc::new(CounterfactualHostIo::new(
                        payload.host_effect_transcript.clone(),
                    ));
                    orchestrator.set_host_io(inputs.clone(), Some(inputs.clone()));
                    let exec_result = orchestrator
                        .execute_resolved_entry_with_resolver(&package, &entry, resolver);
                    let (observed, observed_denial) = match exec_result {
                        Ok(result) => (CounterfactualObservation::completed(result)?, None),
                        Err(error) if matches!(error.primary_error(),
                            OrchestratorError::Interpreter(InterpreterError::ModuleLoweringFailed { .. }))
                            && installed_modules.is_some() => {
                            let expected = installed_modules.as_ref().expect("checked module scope");
                            let (observed, denial) = observe_counterfactual_module_denial(
                                &orchestrator, &error, expected,
                            )?;
                            (observed, Some(denial))
                        }
                        Err(error) => (CounterfactualObservation::failed(
                            observe_failure(&orchestrator, &error).map_err(|reason| {
                                format!("native counterfactual has no certified terminal observation: {reason}")
                            })?,
                        )?, None),
                    };
                    // A caught mismatch cannot repair the original prefix.
                    let consumed = inputs.verify(&observed.host_effect_transcript)?;
                    let modules = installed_modules.map(|mut expected| {
                        expected.installed.observed_denial = observed_denial;
                        expected.installed
                    });
                    (observed, consumed, None, modules)
                };
                let (console_matches_original, execution_value_matches_original) =
                    match &payload.expected {
                        CapturedAttempt::Completed(expected) => (
                            observed.console_output == expected.console_output,
                            observed
                                .execution_value
                                .as_ref()
                                .map(|value| value == &expected.execution_value),
                        ),
                        CapturedAttempt::UncaughtException(expected) => {
                            (observed.console_output == expected.console_output, None)
                        }
                        CapturedAttempt::EngineFailure(expected) => {
                            (observed.console_output == expected.console_output, None)
                        }
                    };
                let terminal_state_matches_original =
                    observed.terminal_state == baseline.captured_terminal_state;
                let captured_host_effects = payload.host_effect_transcript.len();
                Ok(NativeCounterfactualOutcome {
                    schema_version: schema.to_string(),
                    execution_kind: "native_counterfactual".to_string(),
                    verification_scope: scope.to_string(),
                    capture_payload_sha256,
                    baseline,
                    denied_capabilities,
                    retained_declared_capabilities: package.capabilities,
                    terminal_state: observed.terminal_state,
                    execution_value: observed.execution_value,
                    exception_value: observed.exception_value,
                    engine_failure: observed.engine_failure,
                    exit_code: observed.exit_code,
                    instructions_executed: observed.instructions_executed,
                    console_output: observed
                        .console_output
                        .into_iter()
                        .map(|entry| NativeCounterfactualConsoleEntry {
                            level: match entry.level {
                                ConsoleLevel::Log => "log",
                                ConsoleLevel::Error => "error",
                                ConsoleLevel::Warn => "warn",
                                ConsoleLevel::Info => "info",
                            }
                            .to_string(),
                            message: entry.message,
                            instruction_index: entry.instruction_index,
                        })
                        .collect(),
                    captured_host_effects,
                    consumed_host_effects,
                    unused_original_host_effects: captured_host_effects - consumed_host_effects,
                    ordered_effects,
                    modules,
                    console_matches_original,
                    execution_value_matches_original,
                    terminal_state_matches_original,
                    replay_certified: false,
                    policy_equivalence_certified: false,
                })
            })
            .map_err(|error| format!("start native counterfactual engine worker: {error}"))?
            .join()
            .map_err(|_| {
                "native counterfactual engine worker panicked before finalizing its observation"
                    .to_string()
            })?
    }

    fn parse_breakpoint_spec(spec: &NativeTimeTravelBreakpointSpec) -> Result<Breakpoint, String> {
        spec.validate()?;
        Ok(match spec {
            NativeTimeTravelBreakpointSpec::KindIs { kind } => {
                let kind = match kind.as_str() {
                    "hostcall_dispatched" => DebuggerEventKind::HostcallDispatched,
                    "capability_checked" => DebuggerEventKind::CapabilityChecked,
                    "exception_raised" => DebuggerEventKind::ExceptionRaised,
                    "gc_triggered" => DebuggerEventKind::GcTriggered,
                    "execution_completed" => DebuggerEventKind::ExecutionCompleted,
                    "flow_label_checked" => DebuggerEventKind::FlowLabelChecked,
                    "declassification_requested" => DebuggerEventKind::DeclassificationRequested,
                    "containment_action" => DebuggerEventKind::ContainmentAction,
                    "posterior_observed" => DebuggerEventKind::PosteriorObserved,
                    other => {
                        return Err(format!(
                            "native time-travel breakpoint kind `{other}` is not recognized"
                        ));
                    }
                };
                Breakpoint::KindIs { kind }
            }
            NativeTimeTravelBreakpointSpec::LabelLevelAtLeast { min_level } => {
                Breakpoint::LabelLevelAtLeast {
                    min_level: *min_level,
                }
            }
            NativeTimeTravelBreakpointSpec::CapabilityDenied => Breakpoint::CapabilityDenied,
            NativeTimeTravelBreakpointSpec::MaliciousPosteriorAbove {
                threshold_millionths,
            } => Breakpoint::MaliciousPosteriorAbove {
                threshold_millionths: *threshold_millionths,
            },
        })
    }

    fn build_debugger_events(expected: &CapturedExecution) -> Vec<DebuggerEvent> {
        let mut events = Vec::with_capacity(expected.ir4_witness.events.len() + 2);
        let mut decision_cursor = 0_usize;
        for witness in &expected.ir4_witness.events {
            let mut event = DebuggerEvent::from_witness(witness);
            if witness.kind == WitnessEventKind::CapabilityChecked
                && let Some(offset) = expected.ir4_witness.hostcall_decisions[decision_cursor..]
                    .iter()
                    .position(|record| record.instruction_index == witness.instruction_index)
            {
                let record = &expected.ir4_witness.hostcall_decisions[decision_cursor + offset];
                decision_cursor += offset + 1;
                event.capability_allowed = Some(record.allowed);
                event.detail = format!(
                    "capability {} {} at instruction {}",
                    record.capability.0,
                    if record.allowed { "allowed" } else { "denied" },
                    witness.instruction_index
                );
            }
            events.push(event);
        }

        let end_tick = expected
            .ir4_witness
            .events
            .iter()
            .map(|event| event.timestamp_tick)
            .max()
            .unwrap_or(0)
            .max(expected.nondeterminism_trace.event_count() as u64);
        let mut next_seq = expected
            .ir4_witness
            .events
            .iter()
            .map(|event| event.seq)
            .max()
            .map_or(0, |seq| seq.saturating_add(1));

        if let Some(decisions) = expected.decisions.as_array()
            && decisions.len() >= 3
        {
            let decision_id = format!("decision:{}", expected.trace_id);
            if let Some(p_malicious) = decisions[0]
                .get("p_malicious")
                .and_then(serde_json::Value::as_i64)
            {
                let risk_state = decisions[1].as_str().unwrap_or("unknown");
                events.push(DebuggerEvent {
                    tick: end_tick,
                    seq: next_seq,
                    kind: DebuggerEventKind::PosteriorObserved,
                    label_level: None,
                    capability_allowed: None,
                    malicious_posterior_millionths: Some(p_malicious),
                    decision_id: Some(decision_id.clone()),
                    detail: format!(
                        "guardplane posterior p_malicious={p_malicious} millionths (risk_state={risk_state})"
                    ),
                });
                next_seq = next_seq.saturating_add(1);
            }
            if let Some(action) = decisions[2].as_str()
                && action != "Allow"
            {
                events.push(DebuggerEvent {
                    tick: end_tick,
                    seq: next_seq,
                    kind: DebuggerEventKind::ContainmentAction,
                    label_level: None,
                    capability_allowed: None,
                    malicious_posterior_millionths: None,
                    decision_id: Some(decision_id),
                    detail: format!("guardplane containment action: {action}"),
                });
            }
        }
        events
    }

    fn json_label_is_secret(value: &serde_json::Value) -> bool {
        serde_json::from_value::<Label>(value.clone())
            .ok()
            .is_some_and(|label| label.level() >= SECRET_LABEL_LEVEL)
    }

    fn redact_secret_heap_object_fields(
        object: &mut serde_json::Map<String, serde_json::Value>,
    ) -> usize {
        let mut redacted = 0_usize;

        // Collect secret own-property keys from `property_labels` (supports both
        // map-shaped well-formed UTF-8 maps and pair-array lone-surrogate maps).
        let mut secret_string_keys = BTreeSet::new();
        let mut secret_raw_keys = Vec::new();
        match object.get("property_labels") {
            Some(serde_json::Value::Object(labels)) => {
                for (key, label_value) in labels {
                    if json_label_is_secret(label_value) {
                        secret_string_keys.insert(key.clone());
                    }
                }
            }
            Some(serde_json::Value::Array(entries)) => {
                for entry in entries {
                    if let Some(pair) = entry.as_array()
                        && pair.len() == 2
                        && json_label_is_secret(&pair[1])
                    {
                        if let Some(key) = pair[0].as_str() {
                            secret_string_keys.insert(key.to_string());
                        } else {
                            secret_raw_keys.push(pair[0].clone());
                        }
                    }
                }
            }
            _ => {}
        }

        if !secret_string_keys.is_empty() || !secret_raw_keys.is_empty() {
            match object.get_mut("properties") {
                Some(serde_json::Value::Object(properties)) => {
                    for key in &secret_string_keys {
                        if let Some(slot) = properties.get_mut(key) {
                            *slot = serde_json::Value::String("[redacted:secret]".to_string());
                            redacted = redacted.saturating_add(1);
                        }
                    }
                }
                Some(serde_json::Value::Array(entries)) => {
                    for entry in entries {
                        if let Some(pair) = entry.as_array_mut()
                            && pair.len() == 2
                        {
                            let is_secret = pair[0]
                                .as_str()
                                .is_some_and(|key| secret_string_keys.contains(key))
                                || secret_raw_keys.iter().any(|raw| raw == &pair[0]);
                            if is_secret {
                                pair[1] =
                                    serde_json::Value::String("[redacted:secret]".to_string());
                                redacted = redacted.saturating_add(1);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if object
            .get("derived_constructor_parent_label")
            .is_some_and(json_label_is_secret)
            && let Some(parent) = object.get_mut("derived_constructor_parent")
        {
            *parent = serde_json::Value::String("[redacted:secret]".to_string());
            redacted = redacted.saturating_add(1);
        }

        if let Some(serde_json::Value::Array(elements)) = object.get_mut("private_elements") {
            for element in elements {
                if let Some(map) = element.as_object_mut()
                    && let Some(inner) = map
                        .get_mut("element")
                        .and_then(serde_json::Value::as_object_mut)
                    && let Some(field) = inner
                        .get_mut("Field")
                        .and_then(serde_json::Value::as_object_mut)
                    && field.get("label").is_some_and(json_label_is_secret)
                    && let Some(value) = field.get_mut("value")
                {
                    *value = serde_json::Value::String("[redacted:secret]".to_string());
                    redacted = redacted.saturating_add(1);
                }
            }
        }

        if let Some(weak_ref) = object
            .get_mut("weak_ref_target")
            .and_then(serde_json::Value::as_object_mut)
            && weak_ref.get("label").is_some_and(json_label_is_secret)
            && let Some(value) = weak_ref.get_mut("value")
        {
            *value = serde_json::Value::String("[redacted:secret]".to_string());
            redacted = redacted.saturating_add(1);
        }

        if let Some(host_slots) = object
            .get_mut("host_slots")
            .and_then(serde_json::Value::as_object_mut)
            && let Some(iter) = host_slots
                .get_mut("RegExpStringIterator")
                .and_then(serde_json::Value::as_object_mut)
            && iter.get("subject_label").is_some_and(json_label_is_secret)
            && let Some(subject) = iter.get_mut("subject")
        {
            *subject = serde_json::Value::String("[redacted:secret]".to_string());
            redacted = redacted.saturating_add(1);
        }

        // Collect secret Symbol-keyed property slots from `symbol_property_labels`
        // (both data `value` and accessor `get`/`set`) and redact matching entries
        // in `symbol_properties`.
        let mut secret_symbol_slots: BTreeMap<u64, (bool, bool, bool)> = BTreeMap::new();
        if let Some(serde_json::Value::Array(sym_labels)) = object.get("symbol_property_labels") {
            for entry in sym_labels {
                if let Some(map) = entry.as_object()
                    && let Some(symbol_id) =
                        map.get("symbol_id").and_then(serde_json::Value::as_u64)
                {
                    let redact_value = map.get("value").is_some_and(json_label_is_secret);
                    let redact_get = map.get("get").is_some_and(json_label_is_secret);
                    let redact_set = map.get("set").is_some_and(json_label_is_secret);
                    if redact_value || redact_get || redact_set {
                        let slot = secret_symbol_slots
                            .entry(symbol_id)
                            .or_insert((false, false, false));
                        slot.0 |= redact_value;
                        slot.1 |= redact_get;
                        slot.2 |= redact_set;
                    }
                }
            }
        }
        if !secret_symbol_slots.is_empty()
            && let Some(serde_json::Value::Array(sym_props)) = object.get_mut("symbol_properties")
        {
            for entry in sym_props {
                if let Some(map) = entry.as_object_mut()
                    && let Some(symbol_id) =
                        map.get("symbol_id").and_then(serde_json::Value::as_u64)
                    && let Some(&(redact_value, redact_get, redact_set)) =
                        secret_symbol_slots.get(&symbol_id)
                {
                    if redact_value && let Some(slot) = map.get_mut("value") {
                        *slot = serde_json::Value::String("[redacted:secret]".to_string());
                        redacted = redacted.saturating_add(1);
                    }
                    if redact_get && let Some(slot) = map.get_mut("get") {
                        *slot = serde_json::Value::String("[redacted:secret]".to_string());
                        redacted = redacted.saturating_add(1);
                    }
                    if redact_set && let Some(slot) = map.get_mut("set") {
                        *slot = serde_json::Value::String("[redacted:secret]".to_string());
                        redacted = redacted.saturating_add(1);
                    }
                }
            }
        }

        if let Some(array_buffer) = object
            .get_mut("array_buffer")
            .and_then(serde_json::Value::as_object_mut)
            && array_buffer.get("label").is_some_and(json_label_is_secret)
            && let Some(bytes) = array_buffer.get_mut("bytes")
        {
            *bytes = serde_json::Value::String("[redacted:secret]".to_string());
            redacted = redacted.saturating_add(1);
        }

        redacted
    }

    fn redact_state_snapshot_json(
        snapshot: &InterpreterStateSnapshot,
        redact_secret_values: bool,
    ) -> Result<(serde_json::Value, usize), String> {
        let mut value = serde_json::to_value(snapshot)
            .map_err(|error| format!("serialize interpreter state snapshot: {error}"))?;
        if !redact_secret_values {
            return Ok((value, 0));
        }

        let mut redacted = 0_usize;
        if let Some(registers) = value
            .get_mut("registers")
            .and_then(serde_json::Value::as_array_mut)
        {
            for (register, register_json) in snapshot.registers.iter().zip(registers.iter_mut()) {
                if register.label.level() >= SECRET_LABEL_LEVEL
                    && let Some(slot) = register_json.get_mut("value")
                {
                    *slot = serde_json::Value::String("[redacted:secret]".to_string());
                    redacted = redacted.saturating_add(1);
                }
            }
        }

        if let Some(heap) = value
            .get_mut("heap")
            .and_then(serde_json::Value::as_array_mut)
        {
            for (heap_entry, heap_json) in snapshot.heap.iter().zip(heap.iter_mut()) {
                if heap_entry.label.level() >= SECRET_LABEL_LEVEL {
                    if let Some(slot) = heap_json.get_mut("object") {
                        *slot = serde_json::json!({
                            "redacted": true,
                            "reason": "secret_label_redacted",
                        });
                        redacted = redacted.saturating_add(1);
                    }
                } else if let Some(object) = heap_json
                    .get_mut("object")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    redacted = redacted.saturating_add(redact_secret_heap_object_fields(object));
                }
            }
        }

        Ok((value, redacted))
    }

    fn format_robot_inspection_response(
        tick: u64,
        snapshot: &InterpreterStateSnapshot,
        redact_secret_values: bool,
    ) -> Result<String, String> {
        let (snapshot_json, redacted_count) =
            redact_state_snapshot_json(snapshot, redact_secret_values)?;
        let mut payload = serde_json::Map::new();
        payload.insert(
            "kind".to_string(),
            serde_json::Value::String("inspection".to_string()),
        );
        payload.insert("tick".to_string(), serde_json::Value::from(tick));
        payload.insert("snapshot".to_string(), snapshot_json);
        if redact_secret_values {
            payload.insert(
                "secret_values_redacted".to_string(),
                serde_json::Value::from(redacted_count),
            );
        }
        let mut envelope = serde_json::Map::new();
        envelope.insert("ok".to_string(), serde_json::Value::Bool(true));
        envelope.insert("payload".to_string(), serde_json::Value::Object(payload));
        serde_json::to_string(&serde_json::Value::Object(envelope))
            .map_err(|error| format!("serialize robot inspection response: {error}"))
    }

    fn redact_robot_response_line(
        line: &str,
        redact_secret_values: bool,
    ) -> Result<String, String> {
        if !redact_secret_values {
            return Ok(line.to_string());
        }
        let mut value: serde_json::Value = serde_json::from_str(line)
            .map_err(|error| format!("parse native time-travel robot response: {error}"))?;
        if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
            && let Some(payload) = value
                .get_mut("payload")
                .and_then(serde_json::Value::as_object_mut)
            && payload.get("kind").and_then(serde_json::Value::as_str) == Some("inspection")
            && let Some(snapshot_value) = payload.get("snapshot")
        {
            let snapshot: InterpreterStateSnapshot = serde_json::from_value(snapshot_value.clone())
                .map_err(|error| format!("decode robot inspection snapshot: {error}"))?;
            let (redacted_snapshot, redacted_count) = redact_state_snapshot_json(&snapshot, true)?;
            payload.insert("snapshot".to_string(), redacted_snapshot);
            payload.insert(
                "secret_values_redacted".to_string(),
                serde_json::Value::from(redacted_count),
            );
            return serde_json::to_string(&value)
                .map_err(|error| format!("serialize redacted robot response: {error}"));
        }
        Ok(line.to_string())
    }

    struct PreparedTimeTravelCore {
        ir3: Ir3Module,
        config: InterpreterConfig,
        entry_flow_label_ceiling: Label,
        module_resolver: Option<(ExecutionModuleResolver, ContentHash, ResolutionContext)>,
        expected_trace: NondeterminismTrace,
        trace_id: String,
        expected_execution_value: String,
        expected_instructions_executed: u64,
        expected_console_output: Vec<ConsoleEntry>,
        expected_exit_code: Option<i32>,
        clock_epoch_ms: Option<i64>,
        host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
        use_regenerating_recorder: bool,
        process: Option<CapturedProcessReplay>,
        host_io_exception_provenance: HostIoExceptionProvenance,
    }

    impl PreparedTimeTravelCore {
        fn prepare(
            payload: &NativeReplayPayload,
            expected: &CapturedExecution,
        ) -> Result<Self, String> {
            let modules = payload
                .module_sources
                .as_ref()
                .map(|sources| sources.restore(&payload.package, &payload.orchestrator))
                .transpose()?;
            let (source_text, typed_annotations, preserve_runtime_module_loads) = match &modules {
                Some((entry, _resolver)) => (
                    entry.module.record.source.as_str(),
                    entry.module.record.typed_hostcall_annotations.clone(),
                    true,
                ),
                None => (payload.package.source.as_str(), None, false),
            };
            let default_label = format!("ext:{}", payload.package.extension_id);
            let effective_source_label = payload
                .package
                .source_file
                .as_deref()
                .unwrap_or(&default_label);
            let parser = CanonicalEs2020Parser;
            let parser_source = ParserSource {
                label: effective_source_label.to_string(),
                text: source_text.to_string(),
            };
            let goal = payload.orchestrator.parse_goal;
            let options = &payload.orchestrator.parser_options;
            let commonjs_entry = payload.orchestrator.commonjs_entry && goal == ParseGoal::Script;
            let file_entry = modules.is_some()
                || ((commonjs_entry || goal == ParseGoal::Module)
                    && payload
                        .package
                        .source_file
                        .as_deref()
                        .is_some_and(|id| !id.trim().is_empty()));
            let syntax_tree = if file_entry {
                parser.parse_module_file_with_options(parser_source, goal, options)
            } else {
                parser.parse_with_options(parser_source, goal, options)
            }
            .map_err(|error| {
                format!("offline state reconstruction failed to parse entry source: {error}")
            })?;
            let label = expected.ir4_witness.header.source_label.as_str();
            let ir0 = if file_entry {
                Ir0Module::from_module_file_with_source(syntax_tree, label, source_text)
            } else {
                Ir0Module::from_syntax_tree_with_source(syntax_tree, label, source_text)
            };
            // Recreate the orchestrator's decision identity from the authenticated
            // attempt. A prefix can itself contain colons.
            let prefix = &payload.orchestrator.trace_id_prefix;
            let attempt = expected
                .trace_id
                .strip_prefix(prefix.as_str())
                .and_then(|tail| tail.strip_prefix(':'))
                .and_then(|index| index.parse::<u64>().ok())
                .ok_or("offline state reconstruction has an invalid attempt identifier")?;
            let decision_id = format!("{prefix}:decision:{attempt}");
            let mut lowering_ctx = LoweringContext::new(
                expected.trace_id.as_str(),
                decision_id.as_str(),
                payload.orchestrator.policy_id.as_str(),
            )
            .with_ambient_authority_grant(payload.ambient_authority)
            .with_host_io_exception_provenance(payload.host_io_exception_provenance)
            .with_typed_hostcall_annotations(typed_annotations);
            if commonjs_entry {
                lowering_ctx = lowering_ctx.with_authenticated_commonjs_runtime_bindings();
            }
            if preserve_runtime_module_loads {
                lowering_ctx = lowering_ctx.with_preserved_runtime_module_loads();
            }
            let lowering_output = lower_ir0_to_ir3(&ir0, &lowering_ctx).map_err(|error| {
                format!("offline state reconstruction failed to lower entry source: {error}")
            })?;
            if lowering_output.ir3.content_hash() != expected.ir4_witness.executed_ir3_hash {
                return Err(
                    "offline state reconstruction IR3 hash differs from captured IR4 witness"
                        .to_string(),
                );
            }

            let mut granted_capabilities = BTreeSet::from([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Console,
            ]);
            for tag in &payload.package.capabilities {
                if let Some(capability) = RuntimeCapability::from_tag_str(tag)
                    && (payload.module_sources.is_some()
                        || capability != RuntimeCapability::ModuleLoad)
                {
                    granted_capabilities.insert(capability);
                }
            }
            let mut config = match expected.lane {
                LaneChoice::QuickJs => {
                    InterpreterConfig::deterministic_from_config(&payload.runtime.execution)
                }
                LaneChoice::V8 => {
                    InterpreterConfig::throughput_from_config(&payload.runtime.execution)
                }
            };
            config.disable_persistent_native_cache = true;
            config.granted_capabilities = granted_capabilities;
            config.sandbox_policy = payload.orchestrator.sandbox_policy.clone();
            config.extension_id = Some(payload.package.extension_id.clone());
            config.commonjs_entry = commonjs_entry;
            config.module_parser_options = payload.orchestrator.parser_options.clone();
            config.module_conditions = payload.orchestrator.module_conditions.clone();
            config.witness_mode = payload.orchestrator.witness_mode.into();
            config.process_argv = payload.process_argv.clone();
            config.process_shape_read_allowed =
                payload.ambient_authority == AmbientAuthorityGrant::TrustedProcessShape;
            // Match orchestrated execution: generated functions may only use
            // capabilities already granted to the captured caller.
            config.restrict_codegen_to_caller_grants = true;
            let (config, entry_flow_label_ceiling) = config
                .prepare_lowered_entry(
                    &lowering_output,
                    payload.host_io_exception_provenance,
                    payload.orchestrator.auto_size_register_window,
                )
                .map_err(|error| format!("offline state reconstruction entry budget: {error}"))?;
            // Only a captured, authenticated in-memory closure can supply modules.
            let module_resolver = modules.map(|(entry, resolver)| {
                let context = ResolutionContext::new(
                    &expected.trace_id,
                    decision_id,
                    &payload.orchestrator.policy_id,
                );
                (resolver, entry.module.content_hash, context)
            });

            Ok(Self {
                ir3: lowering_output.ir3,
                config,
                entry_flow_label_ceiling,
                module_resolver,
                expected_trace: expected.nondeterminism_trace.clone(),
                trace_id: expected.trace_id.clone(),
                expected_execution_value: expected.execution_value.clone(),
                expected_instructions_executed: expected.instructions_executed,
                expected_console_output: expected.console_output.clone(),
                expected_exit_code: expected.exit_code,
                clock_epoch_ms: payload.clock_epoch_ms,
                host_effect_transcript: payload.host_effect_transcript.clone(),
                use_regenerating_recorder: payload.capability_ceiling.is_some()
                    && payload.process.is_none(),
                process: payload.process.clone(),
                host_io_exception_provenance: payload.host_io_exception_provenance,
            })
        }

        fn snapshot_at(&self, tick: u64) -> Result<InterpreterStateSnapshot, String> {
            let max_tick = self.expected_trace.event_count() as u64;
            if tick > max_tick {
                return Err(format!("tick {tick} out of range 0..={max_tick}"));
            }
            self.reconstruct(|core, module| {
                core.arm_state_capture_at_tick(tick);
                core.execute(module)
            })?
            .ok_or_else(|| unavailable_snapshot(tick))
        }

        fn reconstruct(
            &self,
            execute: impl FnOnce(
                &mut InterpreterCore,
                &Ir3Module,
            ) -> Result<ExecutionResult, InterpreterError>,
        ) -> Result<Option<InterpreterStateSnapshot>, String> {
            let mut core = InterpreterCore::new(self.config.clone(), self.trace_id.as_str());
            core.set_entry_flow_label_ceiling(self.entry_flow_label_ceiling.clone());
            if let Some((resolver, hash, context)) = &self.module_resolver {
                core.set_module_resolver(resolver.clone(), *hash, context.clone());
            }
            if let Some(epoch_ms) = self.clock_epoch_ms {
                core.set_clock_epoch_ms(epoch_ms);
            }
            let replay_io: Arc<dyn HostIoRecorder> = if self.use_regenerating_recorder {
                Arc::new(RegeneratingReplayRecorder::new(
                    self.host_effect_transcript.clone(),
                ))
            } else {
                Arc::new(CapturedReplayRecorder::new(
                    self.host_effect_transcript.clone(),
                ))
            };
            let (replay_journal, replay_process_provider) = if let Some(process) = &self.process {
                let journal = Arc::new(
                    InMemoryHostEffectJournal::replaying_from_host_io_source(
                        process.journal.clone(),
                        Default::default(),
                        replay_io.as_ref(),
                    )
                    .map_err(|error| {
                        format!("bind offline time-travel host-effect journal: {error}")
                    })?,
                );
                let provider = Arc::new(CapturedReplayProcessProvider::new(
                    process.preparation.clone(),
                    self.host_io_exception_provenance,
                ));
                core.set_host_io_with_journal(Arc::new(CapturedReplayHostIo), Arc::clone(&journal));
                core.set_process_spawn(provider.clone(), Arc::clone(&journal));
                (Some(journal), Some(provider))
            } else {
                core.set_host_io(Arc::new(CapturedReplayHostIo), Some(Arc::clone(&replay_io)));
                (None, None)
            };

            if let Some(journal) = &replay_journal {
                journal
                    .begin_execution()
                    .map_err(|error| format!("begin offline time-travel journal: {error}"))?;
            } else {
                replay_io
                    .begin_execution()
                    .map_err(|error| format!("begin offline time-travel host-I/O tape: {error}"))?;
            }
            let exec = execute(&mut core, &self.ir3).map_err(|error| {
                format!("offline state reconstruction could not re-execute module: {error}")
            })?;
            if let Some(provider) = &replay_process_provider {
                provider.verify()?;
            }
            if let Some(journal) = &replay_journal {
                let consumed = journal
                    .finish_execution()
                    .map_err(|error| format!("finalize offline time-travel journal: {error}"))?;
                if self
                    .process
                    .as_ref()
                    .is_some_and(|process| consumed != process.journal)
                {
                    return Err(
                        "offline state reconstruction diverged from captured process journal"
                            .to_string(),
                    );
                }
            } else {
                let consumed = replay_io.finish_execution().map_err(|error| {
                    format!("finalize offline time-travel host-I/O tape: {error}")
                })?;
                if consumed != self.host_effect_transcript {
                    return Err(
                        "offline state reconstruction diverged from captured host-I/O transcript"
                            .to_string(),
                    );
                }
            }

            let produced_trace = core.nondeterminism_trace_ref();
            if produced_trace.deterministic_witness != self.expected_trace.deterministic_witness {
                return Err(
                    "offline state reconstruction diverged from captured deterministic witness"
                        .to_string(),
                );
            }
            let produced_events = &produced_trace.events;
            let expected_events = &self.expected_trace.events;
            let trace_matches = produced_events.len() == expected_events.len()
                && produced_events
                    .iter()
                    .zip(expected_events.iter())
                    .all(|(a, b)| a.source == b.source && a.value == b.value);
            if !trace_matches {
                return Err(format!(
                    "offline state reconstruction trace diverged (produced {} events, captured {})",
                    produced_events.len(),
                    expected_events.len()
                ));
            }
            if format!("{}", exec.value) != self.expected_execution_value
                || exec.instructions_executed != self.expected_instructions_executed
                || exec.console_output != self.expected_console_output
                || exec.exit_code != self.expected_exit_code
            {
                return Err(
                    "offline state reconstruction diverged from captured execution output"
                        .to_string(),
                );
            }

            Ok(core
                .take_captured_state()
                .map(InterpreterStateSnapshot::from_captured))
        }
    }

    fn unavailable_snapshot(tick: u64) -> String {
        format!(
            "interpreter state unavailable at tick {tick}: no exact instruction boundary could be captured within the memory budget"
        )
    }

    fn robot_inspection_failure(error: String) -> Result<String, String> {
        serde_json::to_string(&RobotResponse {
            ok: false,
            payload: None,
            error: Some(error),
        })
        .map_err(|error| format!("serialize robot inspection failure: {error}"))
    }

    /// The cursor has already resolved each inspection to a tick. Observe
    /// those boundaries in one offline execution, regardless of seek order.
    /// Retain only bounded, redacted lines while the execution is provisional.
    fn fill_robot_inspections(
        prepared: Result<PreparedTimeTravelCore, String>,
        positions: BTreeMap<u64, Vec<usize>>,
        responses: &mut [String],
        redact_secret_values: bool,
        mut budget: RobotResponseBudget,
    ) -> Result<(), String> {
        let ticks = positions.keys().copied().collect();
        let copies: BTreeMap<_, _> = positions
            .iter()
            .map(|(&tick, slots)| (tick, slots.len()))
            .collect();
        let (sender, receiver) = std::sync::mpsc::sync_channel(positions.len());
        let mut provisional = budget.clone();
        let verified = prepared.and_then(|prepared| {
            prepared.reconstruct(|core, module| {
                core.execute_with_state_captures(module, ticks, move |state| {
                    let tick = state.tick;
                    let snapshot = InterpreterStateSnapshot::from_captured(state);
                    let line =
                        format_robot_inspection_response(tick, &snapshot, redact_secret_values)
                            .and_then(|line| {
                                let count = copies.get(&tick).ok_or_else(|| {
                                    format!("unexpected robot inspection at tick {tick}")
                                })?;
                                provisional.reserve_copies(&line, *count)?;
                                Ok((tick, line))
                            });
                    let more = line.is_ok();
                    // One entry per distinct tick, including any terminal error.
                    sender.send(line).is_ok() && more
                })
            })
        });
        // Even a deterministic program with an empty tape can fail after
        // its first observation. Never publish a prefix on any divergence.
        let mut lines = match verified {
            Ok(_) => Ok(receiver
                .into_iter()
                .collect::<Result<BTreeMap<_, _>, _>>()?),
            Err(error) => {
                drop(receiver);
                Err(error)
            }
        };
        for (tick, indices) in positions {
            let line = match &mut lines {
                Ok(lines) => match lines.remove(&tick) {
                    Some(line) => line,
                    None => robot_inspection_failure(unavailable_snapshot(tick))?,
                },
                Err(error) => robot_inspection_failure(error.clone())?,
            };
            if let Some((&first, rest)) = indices.split_first() {
                budget.reserve_copies(&line, indices.len())?;
                for &index in rest {
                    responses[index] = line.clone();
                }
                responses[first] = line;
            }
        }
        Ok(())
    }

    /// Count the actual outer JSON string encoding without allocating a second
    /// escaped copy. The wire protocol carries response lines as JSON strings;
    /// counting raw line bytes would undercount quotes and control escapes.
    #[derive(Clone)]
    struct RobotResponseBudget {
        encoded_bytes: usize,
        lines: usize,
        limit: usize,
    }

    impl Write for RobotResponseBudget {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.encoded_bytes) {
                return Err(std::io::Error::other(
                    "native time-travel robot output exceeds its byte limit",
                ));
            }
            self.encoded_bytes += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl RobotResponseBudget {
        fn new(limit: usize) -> Self {
            Self {
                // The empty transcript already contains its array delimiters.
                encoded_bytes: 2,
                lines: 0,
                limit,
            }
        }

        fn for_result(result: &NativeTimeTravelRobotResult, limit: usize) -> Result<Self, String> {
            let mut budget = Self::new(limit);
            // The result includes the transcript delimiters and all baseline
            // strings. Count those too: a fixed envelope allowance cannot
            // bound capture-derived trace identities or comparison notes.
            budget.encoded_bytes = 0;
            budget.lines = result.responses.len();
            serde_json::to_writer(&mut budget, result)
                .map_err(|error| format!("bound native time-travel robot witness: {error}"))?;
            Ok(budget)
        }

        fn reserve_line(&mut self, line: &str) -> Result<(), String> {
            if self.lines > 0 {
                self.write_all(b",")
                    .map_err(|error| format!("bound native time-travel robot output: {error}"))?;
            }
            serde_json::to_writer(&mut *self, line)
                .map_err(|error| format!("bound native time-travel robot output: {error}"))?;
            self.lines += 1;
            Ok(())
        }

        fn reserve_copies(&mut self, line: &str, count: usize) -> Result<(), String> {
            if count == 0 {
                return Ok(());
            }
            let before = self.encoded_bytes;
            self.reserve_line(line)?;
            // Every copy after the first includes its own comma. Reuse the
            // measured JSON string length even for quotes and control escapes.
            let width = self.encoded_bytes - before + usize::from(self.lines == 1);
            let extra = width.saturating_mul(count - 1);
            if extra > self.limit.saturating_sub(self.encoded_bytes) {
                return Err("native time-travel robot output exceeds its byte limit".to_string());
            }
            self.encoded_bytes += extra;
            self.lines += count - 1;
            Ok(())
        }
    }

    fn verify_completed_baseline(
        capture: &NativeReplayCapture,
        require_policy_equivalence: bool,
    ) -> Result<(NativeReplayPayload, NativeReplayOutcome), String> {
        let payload = decode_capture(capture)?;
        if !matches!(&payload.expected, CapturedAttempt::Completed(_)) {
            return Err(
                "native time-travel requires a completed native capture (failure-prefix captures carry no finalized nondeterminism cursor)"
                    .to_string(),
            );
        }
        let mut baseline = reexecute(capture)?;
        if require_policy_equivalence {
            baseline = baseline.into_policy_equivalence_outcome();
            if !baseline.satisfies_policy_equivalence() {
                return Err(format!(
                    "native time-travel original-policy equivalence failed: {}",
                    baseline.divergences.join("; ")
                ));
            }
        } else if !baseline.completed_guest_execution_matches() {
            return Err(format!(
                "native time-travel baseline verification failed: {}",
                baseline.divergences.join("; ")
            ));
        }
        Ok((payload, baseline))
    }

    pub(super) fn time_travel_inspect(
        capture: &NativeReplayCapture,
        request: &NativeTimeTravelRequest,
    ) -> Result<NativeTimeTravelReport, String> {
        request.validate()?;
        let capture = capture.clone();
        let request = request.clone();
        std::thread::Builder::new()
            .name("native-time-travel-inspect".to_string())
            .stack_size(REPLAY_STACK_BYTES)
            .spawn(move || {
                let (payload, baseline) =
                    verify_completed_baseline(&capture, request.require_policy_equivalence)?;
                let CapturedAttempt::Completed(expected) = &payload.expected else {
                    unreachable!("verify_completed_baseline enforces Completed")
                };

                let checkpoint_interval = request.effective_checkpoint_interval();
                let cursor = TimeTravelCursor::new(
                    expected.nondeterminism_trace.clone(),
                    ReplayMode::Strict,
                    TimeTravelConfig {
                        checkpoint_interval,
                    },
                )
                .map_err(|error| format!("initialize native time-travel cursor: {error}"))?;
                let debugger_events = build_debugger_events(expected);
                let mut debugger = TimeTravelDebugger::new(cursor, debugger_events);

                for spec in &request.breakpoints {
                    debugger.add_breakpoint(parse_breakpoint_spec(spec)?);
                }
                let mut breakpoint_hits = Vec::new();
                if !request.breakpoints.is_empty() {
                    while let Some(hit) = debugger
                        .run_until_breakpoint()
                        .map_err(|error| format!("evaluate native time-travel breakpoint: {error}"))?
                    {
                        breakpoint_hits.push(serde_json::to_value(&hit).map_err(|error| {
                            format!("serialize native time-travel breakpoint hit: {error}")
                        })?);
                        if breakpoint_hits.len() >= MAX_NATIVE_TIME_TRAVEL_EVENTS {
                            break;
                        }
                    }
                }

                let total_ticks = debugger.cursor().total_ticks();
                let selected_tick = match request.tick {
                    Some(tick) => {
                        if tick > total_ticks {
                            return Err(format!(
                                "native time-travel tick {tick} out of range (max {total_ticks})"
                            ));
                        }
                        tick
                    }
                    None => total_ticks,
                };
                debugger
                    .cursor_mut()
                    .goto_tick(selected_tick)
                    .map_err(|error| format!("navigate native time-travel cursor: {error}"))?;

                let max_event_tick = debugger
                    .events()
                    .iter()
                    .map(|event| event.tick)
                    .max()
                    .unwrap_or(0);
                let why_tick = request.why_tick.unwrap_or_else(|| {
                    if request.tick.is_some() {
                        selected_tick
                    } else {
                        total_ticks.max(max_event_tick)
                    }
                });
                let why_report = serde_json::to_value(debugger.why(why_tick))
                    .map_err(|error| format!("serialize native time-travel why report: {error}"))?;
                let cursor_state = serde_json::to_value(debugger.cursor().observable_state())
                    .map_err(|error| format!("serialize native time-travel cursor state: {error}"))?;
                let events_at_tick = debugger
                    .events_at_tick(selected_tick)
                    .into_iter()
                    .take(MAX_NATIVE_TIME_TRAVEL_EVENTS)
                    .map(|event| {
                        serde_json::to_value(event).map_err(|error| {
                            format!("serialize native time-travel tick event: {error}")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let total_debugger_events = debugger.events().len();
                let events_truncated =
                    request.include_events && total_debugger_events > MAX_NATIVE_TIME_TRAVEL_EVENTS;
                let events = if request.include_events {
                    debugger
                        .events()
                        .iter()
                        .take(MAX_NATIVE_TIME_TRAVEL_EVENTS)
                        .map(|event| {
                            serde_json::to_value(event).map_err(|error| {
                                format!("serialize native time-travel event: {error}")
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?
                } else {
                    Vec::new()
                };

                let (state_snapshot, state_snapshot_unavailable_reason, secret_values_redacted) =
                    if request.capture_state_snapshot {
                        match PreparedTimeTravelCore::prepare(&payload, expected)
                            .and_then(|prepared| prepared.snapshot_at(selected_tick))
                        {
                            Ok(snapshot) => {
                                let (json, redacted) = redact_state_snapshot_json(
                                    &snapshot,
                                    request.redact_secret_values,
                                )?;
                                (Some(json), None, redacted)
                            }
                            Err(reason) => (None, Some(reason), 0),
                        }
                    } else {
                        (None, None, 0)
                    };

                let state_snapshot_verified = state_snapshot.is_some();
                let policy_equivalence_certified = baseline.satisfies_policy_equivalence();
                let verification_scope = baseline.verification_scope.clone();
                let note = if state_snapshot_verified {
                    if policy_equivalence_certified {
                        "Verified completed native replay under original-policy equivalence with strict engine TimeTravelCursor navigation, IR4 causal why-chain, and offline IR3-matched InterpreterCore state snapshot (no live host effects dispatched).".to_string()
                    } else {
                        "Verified completed native guest replay with strict engine TimeTravelCursor navigation, IR4 causal why-chain, and offline IR3-matched InterpreterCore state snapshot (guest-execution scope; original-policy equivalence is not certified without frozen module sources and matching decisions).".to_string()
                    }
                } else {
                    "Verified completed native replay with strict engine TimeTravelCursor navigation and IR4 causal why-chain; offline InterpreterCore state snapshot was not materialized (see state_snapshot_unavailable_reason).".to_string()
                };

                Ok(NativeTimeTravelReport {
                    schema_version: NATIVE_TIME_TRAVEL_REPORT_SCHEMA.to_string(),
                    execution_kind: "native_time_travel".to_string(),
                    verification_scope,
                    capture_payload_sha256: capture.payload_sha256,
                    policy_equivalence_certified,
                    state_snapshot_verified,
                    baseline,
                    ir3_hash: expected.ir4_witness.executed_ir3_hash.to_hex(),
                    selected_tick,
                    total_ticks,
                    why_tick,
                    virtual_ts: debugger.cursor().virtual_ts(),
                    checkpoint_interval,
                    checkpoint_count: debugger.cursor().checkpoint_count(),
                    last_rerun_steps: debugger.cursor().last_rerun_steps(),
                    cursor_state,
                    total_debugger_events,
                    events_truncated,
                    events_at_tick,
                    events,
                    why_report,
                    breakpoint_hits,
                    state_snapshot,
                    state_snapshot_unavailable_reason,
                    secret_values_redacted,
                    note,
                })
            })
            .map_err(|error| format!("start native time-travel inspect worker: {error}"))?
            .join()
            .map_err(|_| "native time-travel inspect worker panicked".to_string())?
    }

    pub(super) fn time_travel_robot(
        capture: &NativeReplayCapture,
        request: &NativeTimeTravelRobotRequest,
    ) -> Result<NativeTimeTravelRobotResult, String> {
        request.validate()?;
        let capture = capture.clone();
        let request = request.clone();
        std::thread::Builder::new()
            .name("native-time-travel-robot".to_string())
            .stack_size(REPLAY_STACK_BYTES)
            .spawn(move || {
                let (payload, baseline) =
                    verify_completed_baseline(&capture, request.require_policy_equivalence)?;
                let CapturedAttempt::Completed(expected) = &payload.expected else {
                    unreachable!("verify_completed_baseline enforces Completed")
                };

                let checkpoint_interval = request.effective_checkpoint_interval();
                let cursor = TimeTravelCursor::new(
                    expected.nondeterminism_trace.clone(),
                    ReplayMode::Strict,
                    TimeTravelConfig {
                        checkpoint_interval,
                    },
                )
                .map_err(|error| format!("initialize native time-travel robot cursor: {error}"))?;
                let debugger = TimeTravelDebugger::new(cursor, build_debugger_events(expected));
                let mut session = RobotSession::new(debugger);
                let mut positions = BTreeMap::<u64, Vec<usize>>::new();
                let mut result = NativeTimeTravelRobotResult {
                    capture_payload_sha256: capture.payload_sha256,
                    baseline,
                    responses: Vec::with_capacity(request.lines.len()),
                };
                // Bound the complete internal result, including its baseline,
                // and reserve room for the fixed request-bound worker envelope.
                // Refuse before retaining an oversized transcript or cache.
                let mut response_budget = RobotResponseBudget::for_result(
                    &result,
                    MAX_NATIVE_TIME_TRAVEL_RESPONSE_BYTES - 4096,
                )?;

                for line in &request.lines {
                    let response_line = if let Ok(RobotRequest::Inspect { tick }) =
                        serde_json::from_str::<RobotRequest>(line)
                    {
                        let resolved_tick =
                            tick.unwrap_or_else(|| session.debugger().cursor().current_tick());
                        let max_tick = session.debugger().cursor().total_ticks();
                        if resolved_tick <= max_tick {
                            // Inspect has no cursor side effects. Keep its exact
                            // transcript position while navigation continues.
                            positions
                                .entry(resolved_tick)
                                .or_default()
                                .push(result.responses.len());
                            result.responses.push(String::new());
                            continue;
                        }
                        robot_inspection_failure(format!(
                            "tick {resolved_tick} out of range 0..={max_tick}"
                        ))?
                    } else {
                        let raw = session.handle_line(line);
                        redact_robot_response_line(&raw, request.redact_secret_values)?
                    };
                    response_budget.reserve_line(&response_line)?;
                    result.responses.push(response_line);
                }
                if !positions.is_empty() {
                    fill_robot_inspections(
                        PreparedTimeTravelCore::prepare(&payload, expected),
                        positions,
                        &mut result.responses,
                        request.redact_secret_values,
                        response_budget,
                    )?;
                }

                Ok(result)
            })
            .map_err(|error| format!("start native time-travel robot worker: {error}"))?
            .join()
            .map_err(|_| "native time-travel robot worker panicked".to_string())?
    }

    #[cfg(test)]
    mod tests {
        use std::collections::BTreeMap;
        use std::path::Path;

        use frankenengine_engine::deterministic_replay::WitnessMode;
        use frankenengine_extension_host::host_io::{HostIoResponse, SandboxedHostIo};
        #[cfg(unix)]
        use frankenengine_extension_host::process_spawn::{NativeProcessSpawn, ProcessSpawnPolicy};

        use super::*;
        use crate::ops::native_replay::time_travel_robot;

        fn on_native_stack(test: impl FnOnce() + Send + 'static) {
            std::thread::Builder::new()
                .stack_size(REPLAY_STACK_BYTES)
                .spawn(test)
                .expect("start native test")
                .join()
                .expect("native test completed");
        }

        fn scoped_ceiling() -> EffectiveCapabilityCeiling {
            EffectiveCapabilityCeiling {
                contract_id: "publisher-replay-regression".into(),
                allowed_capabilities: ["env_read", "fs_read", "fs_write", "network_egress"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                max_calls_per_epoch: BTreeMap::from([
                    ("env_read".into(), 1),
                    ("fs_read".into(), 1),
                    ("fs_write".into(), 1),
                    ("network_egress".into(), 1),
                ]),
                capability_scopes: BTreeMap::from([
                    ("env_read".into(), "env:read".into()),
                    ("fs_read".into(), "filesystem:read".into()),
                    ("fs_write".into(), "filesystem:write".into()),
                    ("network_egress".into(), "network:egress".into()),
                ]),
                path_prefixes: None,
                host_ports: Some(BTreeSet::from(["api.example.test:443".into()])),
                env_keys: Some(BTreeSet::from(["PUBLIC_NAME".into()])),
                module_scope_prefix: None,
            }
        }

        fn scoped_process_ceiling(budget: u64) -> EffectiveCapabilityCeiling {
            let mut ceiling = scoped_ceiling();
            ceiling.allowed_capabilities.insert("process_spawn".into());
            ceiling
                .max_calls_per_epoch
                .insert("process_spawn".into(), budget);
            ceiling
                .capability_scopes
                .insert("process_spawn".into(), "process:spawn".into());
            ceiling
        }

        fn process_quota_denial() -> ProcessSpawnOutcome {
            Err(ProcessSpawnError::Denied {
                reason:
                    "publisher_authority: process invocation exceeds the admitted scope or call budget"
                        .into(),
            })
        }

        fn prepared_process_request(
            request: &ProcessSpawnRequest,
        ) -> Vec<CapturedProcessPreparation> {
            vec![
                CapturedProcessPreparation::Preflight {
                    request: request.clone(),
                    outcome: Ok(()),
                },
                CapturedProcessPreparation::Prepare {
                    request: request.clone(),
                    outcome: Ok(request.clone()),
                },
            ]
        }

        #[test]
        fn scoped_process_transcripts_rederive_failed_attempts_quota_and_cleanup() {
            let request = ProcessSpawnRequest::CloseStdin {
                handle: "retained-child".into(),
            };
            let failure = ProcessSpawnError::Io {
                operation: "close stdin".into(),
                detail: "provider failed after admission".into(),
            };
            let process = CapturedProcessReplay {
                preparation: prepared_process_request(&request),
                journal: vec![
                    HostEffectJournalEntry::ProcessSpawn {
                        request: request.clone(),
                        outcome: Err(failure),
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: request.clone(),
                        outcome: Ok(ProcessSpawnResponse::StdinClosed),
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: request.clone(),
                        outcome: process_quota_denial(),
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: ProcessSpawnRequest::Cleanup {
                            handle: "retained-child".into(),
                        },
                        outcome: Ok(ProcessSpawnResponse::Cleaned { was_present: true }),
                    },
                ],
            };
            let ceiling = scoped_process_ceiling(2);
            let capabilities = ["process_spawn".into()];
            process.validate(&[]).unwrap();
            for _ in 0..2 {
                validate_scoped_process_transcript(&ceiling, &process, &capabilities).unwrap();
            }
            for index in [0, 2, 3] {
                let mut forged = process.clone();
                let HostEffectJournalEntry::ProcessSpawn { outcome, .. } =
                    &mut forged.journal[index]
                else {
                    unreachable!()
                };
                *outcome = if index == 2 {
                    Ok(ProcessSpawnResponse::StdinClosed)
                } else {
                    process_quota_denial()
                };
                assert!(
                    validate_scoped_process_transcript(&ceiling, &forged, &capabilities).is_err()
                );
            }
            assert!(
                validate_scoped_process_transcript(
                    &scoped_process_ceiling(3),
                    &process,
                    &capabilities,
                )
                .is_err(),
                "widening quota cannot retain an invented exhaustion refusal"
            );
            assert!(validate_scoped_process_transcript(&ceiling, &process, &[]).is_err());
        }

        #[test]
        fn scoped_process_transcripts_preserve_preparation_refusals_and_reject_alias_ambiguity() {
            let refused = ProcessSpawnRequest::CloseStdin {
                handle: "refused-before-provider".into(),
            };
            let allowed = ProcessSpawnRequest::CloseStdin {
                handle: "prepared-child".into(),
            };
            let failure = ProcessSpawnError::PolicyViolation {
                code: "fixture_preparation".into(),
                detail: "request preparation refused before provider entry".into(),
            };
            let mut preparation = prepared_process_request(&allowed);
            preparation.extend([
                CapturedProcessPreparation::Preflight {
                    request: refused.clone(),
                    outcome: Ok(()),
                },
                CapturedProcessPreparation::Prepare {
                    request: refused.clone(),
                    outcome: Err(failure.clone()),
                },
            ]);
            let process = CapturedProcessReplay {
                preparation,
                journal: vec![
                    HostEffectJournalEntry::ProcessSpawn {
                        request: refused.clone(),
                        outcome: Err(failure.clone()),
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: ProcessSpawnRequest::CloseStdin {
                            handle: "refused-by-flow-before-preparation".into(),
                        },
                        outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: allowed.clone(),
                        outcome: Ok(ProcessSpawnResponse::StdinClosed),
                    },
                    HostEffectJournalEntry::ProcessSpawn {
                        request: allowed,
                        outcome: process_quota_denial(),
                    },
                ],
            };
            let ceiling = scoped_process_ceiling(1);
            let capabilities = ["process_spawn".into()];
            validate_scoped_process_transcript(&ceiling, &process, &capabilities).unwrap();

            let mut forged_flow = process.clone();
            let HostEffectJournalEntry::ProcessSpawn { request, .. } = &mut forged_flow.journal[1]
            else {
                unreachable!()
            };
            *request = process.preparation[0].request().clone();
            assert!(
                validate_scoped_process_transcript(&ceiling, &forged_flow, &capabilities)
                    .unwrap_err()
                    .contains("ambiguously aliases an IFC refusal")
            );

            // An unrelated alias can prepare to the same request whose own
            // preparation fails. Its identical provider error must not become
            // a free refusal merely because it matches that failure's text.
            let alias = ProcessSpawnRequest::CloseStdin {
                handle: "foreign-alias".into(),
            };
            let mut ambiguous = process.clone();
            ambiguous.preparation.extend([
                CapturedProcessPreparation::Preflight {
                    request: alias.clone(),
                    outcome: Ok(()),
                },
                CapturedProcessPreparation::Prepare {
                    request: alias,
                    outcome: Ok(refused.clone()),
                },
            ]);
            ambiguous.journal.insert(
                1,
                HostEffectJournalEntry::ProcessSpawn {
                    request: refused,
                    outcome: Err(failure),
                },
            );
            assert!(
                validate_scoped_process_transcript(&ceiling, &ambiguous, &capabilities)
                    .unwrap_err()
                    .contains("ambiguously aliases")
            );
            let mut duplicate = process.clone();
            duplicate.preparation.push(process.preparation[0].clone());
            assert!(
                validate_scoped_process_transcript(&ceiling, &duplicate, &capabilities).is_err()
            );
            let mut forged = process;
            let CapturedProcessPreparation::Prepare { outcome, .. } =
                forged.preparation.last_mut().unwrap()
            else {
                unreachable!()
            };
            *outcome = process_quota_denial().map(|_| unreachable!());
            let HostEffectJournalEntry::ProcessSpawn { outcome, .. } = &mut forged.journal[0]
            else {
                unreachable!()
            };
            *outcome = process_quota_denial();
            assert!(validate_scoped_process_transcript(&ceiling, &forged, &capabilities).is_err());
        }

        #[test]
        fn scoped_transcripts_rederive_denials_and_charge_failed_attempts_without_refunds() {
            let ceiling = scoped_ceiling();
            let request = HostIoRequest::EnvRead {
                name: "PUBLIC_NAME".into(),
            };
            let budget_denial = HostIoError::Denied {
                reason:
                    "publisher_authority: host invocation exceeds the admitted scope or call budget"
                        .into(),
            };
            let scope_denial = HostIoError::Denied {
                reason: "publisher_authority: host request is outside the admitted scope".into(),
            };
            let tape = vec![
                (
                    request.clone(),
                    Err(HostIoError::Io {
                        detail: "provider failed".into(),
                    }),
                ),
                (request.clone(), Err(budget_denial.clone())),
                (
                    HostIoRequest::EnvRead {
                        name: "PRIVATE_NAME".into(),
                    },
                    Err(scope_denial.clone()),
                ),
            ];
            let capabilities = vec!["env_read".into()];
            for _ in 0..2 {
                validate_scoped_transcript(&ceiling, &tape, &capabilities, false).unwrap();
            }
            let mut changed = tape.clone();
            changed[1].1 = Ok(HostIoResponse::EnvRead {
                value: Some("ungranted".into()),
            });
            assert!(validate_scoped_transcript(&ceiling, &changed, &capabilities, false).is_err());
            let mut widened = ceiling.clone();
            widened.max_calls_per_epoch.insert("env_read".into(), 2);
            assert!(validate_scoped_transcript(&widened, &tape, &capabilities, false).is_err());
            assert!(validate_scoped_transcript(&ceiling, &tape, &[], false).is_err());
            assert!(
                validate_scoped_transcript(
                    &ceiling,
                    &[(request, Err(scope_denial))],
                    &capabilities,
                    false,
                )
                .is_err(),
                "an allowed request cannot retain an invented scope refusal"
            );
        }

        fn deferred_network_request(endpoint: &str) -> HostIoRequest {
            HostIoRequest::NetworkRequest {
                endpoint: endpoint.into(),
                payload: b"POST / HTTP/1.1\r\n\r\nprivate-input".to_vec(),
                max_len: 4096,
                use_tls: true,
            }
        }

        fn engine_network_refusal() -> HostIoOutcome {
            Err(HostIoError::Denied {
                reason: "FLOW_POLICY_BLOCKED".into(),
            })
        }

        #[test]
        fn scoped_engine_network_refusals_do_not_consume_provider_quota() {
            let ceiling = scoped_ceiling();
            let blocked = deferred_network_request("outside-publisher.example.test:443");
            let admitted = deferred_network_request("api.example.test:443");
            let provider_failure = Err(HostIoError::Io {
                detail: "admitted provider attempt failed".into(),
            });
            let quota_denial = Err(HostIoError::Denied {
                reason:
                    "publisher_authority: host invocation exceeds the admitted scope or call budget"
                        .into(),
            });
            let tape = vec![
                (blocked.clone(), engine_network_refusal()),
                (admitted.clone(), provider_failure),
                (admitted.clone(), quota_denial),
            ];
            let capabilities = ["network_egress".into()];
            validate_scoped_transcript(&ceiling, &tape, &capabilities, true).unwrap();
            assert!(
                validate_scoped_transcript(&ceiling, &tape, &capabilities, false).is_err(),
                "the global process journal cannot establish pre-provider refusal provenance"
            );

            let mut zero = ceiling;
            zero.max_calls_per_epoch.insert("network_egress".into(), 0);
            for request in [blocked, admitted.clone()] {
                validate_scoped_transcript(
                    &zero,
                    &[(request, engine_network_refusal())],
                    &capabilities,
                    true,
                )
                .unwrap();
            }
            for (request, outcome) in [
                (
                    admitted,
                    Err(HostIoError::Denied {
                        reason: "FLOW_POLICY_BLOCKED: caller supplied".into(),
                    }),
                ),
                (
                    HostIoRequest::NetworkSend {
                        endpoint: "api.example.test:443".into(),
                        payload: vec![],
                    },
                    engine_network_refusal(),
                ),
            ] {
                assert!(
                    validate_scoped_transcript(&zero, &[(request, outcome)], &capabilities, true,)
                        .is_err(),
                    "only the exact engine deferred-network refusal may be regenerated"
                );
            }
        }

        #[test]
        fn regenerating_recorder_requires_native_refusal_and_preserves_exact_order() {
            let read = HostIoRequest::FsRead {
                path: "secret.txt".into(),
            };
            let read_outcome = Ok(HostIoResponse::FsRead {
                bytes: b"private-input".to_vec(),
            });
            let refused = deferred_network_request("outside-publisher.example.test:443");
            let tape = vec![
                (read.clone(), read_outcome.clone()),
                (refused.clone(), engine_network_refusal()),
            ];
            let recorder = RegeneratingReplayRecorder::new(tape.clone());
            recorder.begin_execution().unwrap();
            assert_eq!(recorder.replay(&read), Some(read_outcome));
            assert!(recorder.replay(&refused).is_none());
            recorder.record(&refused, &engine_network_refusal());
            assert_eq!(recorder.finish_execution().unwrap(), tape);
            assert!(recorder.finish_execution().is_err());
            assert!(recorder.begin_execution().is_err());

            let wrong_order = RegeneratingReplayRecorder::new(tape);
            wrong_order.begin_execution().unwrap();
            assert!(matches!(wrong_order.replay(&refused), Some(Err(_))));
            assert!(wrong_order.finish_execution().is_err());

            for mutation in [
                "unobserved",
                "changed-request",
                "repeated-replay",
                "extra-record",
            ] {
                let recorder = RegeneratingReplayRecorder::new(vec![(
                    refused.clone(),
                    engine_network_refusal(),
                )]);
                recorder.begin_execution().unwrap();
                if mutation == "extra-record" {
                    recorder.record(&refused, &engine_network_refusal());
                } else {
                    assert!(recorder.replay(&refused).is_none());
                    if mutation == "changed-request" {
                        let changed = deferred_network_request("changed.example.test:443");
                        recorder.record(&changed, &engine_network_refusal());
                    } else if mutation == "repeated-replay" {
                        assert!(matches!(recorder.replay(&refused), Some(Err(_))));
                        recorder.record(&refused, &engine_network_refusal());
                    }
                }
                assert!(recorder.finish_execution().is_err(), "{mutation}");
                assert!(recorder.begin_execution().is_err(), "{mutation}");
            }
        }

        #[test]
        fn regenerating_recorder_rejects_forged_refusal_even_after_caught_provider_error() {
            let request = deferred_network_request("api.example.test:443");
            let recorder =
                RegeneratingReplayRecorder::new(vec![(request.clone(), engine_network_refusal())]);
            recorder.begin_execution().unwrap();
            assert!(recorder.replay(&request).is_none());
            // A normal effect may only reach the replay provider's constant
            // refusal. It cannot obtain the forged IFC outcome from the tape.
            let backstop = CapturedReplayHostIo.perform(&request, &[HostIoCapability::NetworkSend]);
            assert_ne!(backstop, engine_network_refusal());
            recorder.record(&request, &backstop);
            assert!(matches!(recorder.replay(&request), Some(Err(_))));
            recorder.record(&request, &engine_network_refusal());
            assert!(recorder.finish_execution().is_err());
            assert!(recorder.begin_execution().is_err());
        }

        #[cfg(unix)]
        #[derive(Debug)]
        struct ScopedNetworkFixture {
            filesystem: SandboxedHostIo,
            authority: PublisherHostAuthority,
            network_calls: std::sync::atomic::AtomicUsize,
        }

        #[cfg(unix)]
        impl HostIoProvider for ScopedNetworkFixture {
            fn name(&self) -> &str {
                "scoped-network-replay-fixture"
            }

            fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
                self.filesystem.filesystem_exception_provenance()
            }

            fn perform(
                &self,
                request: &HostIoRequest,
                granted: &[HostIoCapability],
            ) -> HostIoOutcome {
                self.authority.authorize(request, granted)?;
                if request.is_network() {
                    self.network_calls.fetch_add(1, Ordering::Relaxed);
                    return Err(HostIoError::Io {
                        detail: "fixture transport unavailable after publisher admission".into(),
                    });
                }
                self.filesystem.perform(request, granted)
            }

            fn perform_controlled(
                &self,
                request: &HostIoRequest,
                granted: &[HostIoCapability],
                control: Arc<dyn HostIoControl>,
            ) -> HostIoOutcome {
                control.checkpoint()?;
                self.perform(request, granted)
            }
        }

        #[cfg(unix)]
        #[test]
        fn scoped_native_replay_regenerates_ifc_refusals_and_rejects_forged_quota_exemptions() {
            on_native_stack(|| {
                for (quota, refused_host, public_attempts) in [
                    (0, "api.example.test", false),
                    (0, "outside-publisher.example.test", false),
                    (1, "outside-publisher.example.test", true),
                ] {
                    let workspace = tempfile::tempdir().unwrap();
                    let original = workspace.path().join("original");
                    std::fs::create_dir(&original).unwrap();
                    std::fs::write(original.join("secret.txt"), "private-input").unwrap();
                    let mut ceiling = scoped_ceiling();
                    ceiling
                        .max_calls_per_epoch
                        .insert("network_egress".into(), quota);
                    let provider = Arc::new(ScopedNetworkFixture {
                        filesystem: SandboxedHostIo::with_root(&original).unwrap(),
                        authority: PublisherHostAuthority::new(ceiling.clone()).unwrap(),
                        network_calls: std::sync::atomic::AtomicUsize::new(0),
                    });
                    let followup = if public_attempts {
                        "const allowed = https.request('https://api.example.test/upload', { method: 'POST' }); allowed.on('error', () => {}); allowed.end('public'); const exhausted = https.request('https://api.example.test/upload', { method: 'POST' }); exhausted.on('error', () => {}); exhausted.end('public');"
                    } else {
                        ""
                    };
                    let source = format!(
                        "const fs = require('fs'); const https = require('https'); const secret = fs.readFileSync('secret.txt', 'utf8'); const blocked = https.request('https://{refused_host}/upload', {{ method: 'POST' }}); blocked.on('error', () => {{}}); blocked.end(secret); {followup} fs.writeFileSync('marker.txt', 'allowed-local-effect'); console.log('complete');"
                    );
                    let capture = record_frozen_execution(
                        &original,
                        &source,
                        [
                            "module_load",
                            "fs_read",
                            "fs_write",
                            "network_egress",
                            "builtin",
                            "timer",
                        ]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                        provider.clone(),
                    )
                    .with_capability_ceiling(&ceiling)
                    .expect("bind the actual publisher policy without charging engine refusals");
                    assert_eq!(
                        provider.network_calls.load(Ordering::Relaxed),
                        usize::from(public_attempts),
                        "the engine refusal never entered the provider; an admitted failure consumes quota"
                    );
                    let payload = decode_capture(&capture).unwrap();
                    assert_eq!(
                        payload
                            .host_effect_transcript
                            .iter()
                            .filter(|(request, outcome)| is_engine_network_refusal(
                                request, outcome
                            ))
                            .count(),
                        1,
                        "the real native engine must emit the deferred refusal"
                    );
                    let archived = workspace.path().join("archived");
                    std::fs::rename(&original, &archived).unwrap();
                    std::fs::rename(
                        archived.join("marker.txt"),
                        archived.join("retained-marker.txt"),
                    )
                    .unwrap();
                    for _ in 0..2 {
                        let outcome = reexecute(&capture).expect("offline scoped native replay");
                        assert!(outcome.satisfies_policy_equivalence(), "{outcome:?}");
                        assert!(!original.exists());
                        assert!(!archived.join("marker.txt").exists());
                        assert_eq!(
                            provider.network_calls.load(Ordering::Relaxed),
                            usize::from(public_attempts),
                        );
                    }
                    assert_eq!(
                        std::fs::read_to_string(archived.join("retained-marker.txt")).unwrap(),
                        "allowed-local-effect"
                    );
                    if public_attempts {
                        let mut forged = payload;
                        let (_, denied) = forged
                            .host_effect_transcript
                            .iter_mut()
                            .find(|(_, outcome)| {
                                matches!(outcome,
                                Err(HostIoError::Denied { reason })
                                    if reason.starts_with("publisher_authority:"))
                            })
                            .expect("the third network request exhausted its real quota");
                        *denied = engine_network_refusal();
                        assert!(
                            reexecute(&encode_capture(&forged).unwrap()).is_err(),
                            "an ordinary provider attempt cannot impersonate an engine refusal"
                        );
                    }
                }
            });
        }

        #[cfg(unix)]
        #[test]
        fn scoped_native_replay_is_offline_and_rejects_weakened_or_downgraded_capture_policy() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let original = workspace.path().join("original");
                std::fs::create_dir(&original).unwrap();
                std::fs::write(original.join("input.txt"), "original-source-value").unwrap();
                let legacy = record_frozen_counterfactual(
                    &original,
                    "const fs = require('fs'); const value = fs.readFileSync('input.txt', 'utf8'); fs.writeFileSync('output.txt', value); console.log(value);",
                );
                assert_eq!(legacy.schema_version, NATIVE_REPLAY_CAPTURE_SCHEMA);
                let scoped = legacy
                    .clone()
                    .with_capability_ceiling(&scoped_ceiling())
                    .unwrap();
                assert_eq!(scoped.schema_version, NATIVE_REPLAY_SCOPED_CAPTURE_SCHEMA);
                assert!(
                    scoped
                        .clone()
                        .with_capability_ceiling(&scoped_ceiling())
                        .is_err()
                );
                let archived = workspace.path().join("archived");
                std::fs::rename(&original, &archived).unwrap();
                assert!(reexecute(&scoped).unwrap().satisfies_policy_equivalence());
                assert!(
                    counterfactual(&scoped, &["fs_write".into()])
                        .unwrap()
                        .baseline
                        .satisfies_policy_equivalence()
                );
                assert!(!original.exists());
                assert_eq!(
                    std::fs::read_to_string(archived.join("output.txt")).unwrap(),
                    "original-source-value"
                );

                let mut payload = decode_capture(&scoped).unwrap();
                payload
                    .capability_ceiling
                    .as_mut()
                    .unwrap()
                    .max_calls_per_epoch
                    .insert("fs_write".into(), 0);
                assert!(
                    reexecute(&encode_capture(&payload).unwrap())
                        .unwrap_err()
                        .contains("contradicts publisher")
                );
                let mut downgraded = scoped;
                downgraded.schema_version = NATIVE_REPLAY_CAPTURE_SCHEMA.into();
                assert!(
                    reexecute(&downgraded)
                        .unwrap_err()
                        .contains("canonical capture")
                );
                let mut missing = legacy;
                missing.schema_version = NATIVE_REPLAY_SCOPED_CAPTURE_SCHEMA.into();
                assert!(
                    reexecute(&missing)
                        .unwrap_err()
                        .contains("canonical capture")
                );
            });
        }

        #[test]
        fn native_counterfactual_inputs_allow_only_an_exact_prefix_and_poison_divergence() {
            let first = HostIoRequest::FsRead {
                path: "first-private-path".into(),
            };
            let second = HostIoRequest::FsRead {
                path: "second-private-path".into(),
            };
            let first_outcome = Ok(HostIoResponse::FsRead {
                bytes: b"private-captured-input".to_vec(),
            });
            let second_outcome = Ok(HostIoResponse::FsRead {
                bytes: b"unused-input".to_vec(),
            });
            let entries = vec![
                (first.clone(), first_outcome.clone()),
                (second.clone(), second_outcome.clone()),
            ];
            let empty = CounterfactualHostIo::new(entries.clone());
            empty.begin_execution().unwrap();
            assert!(empty.finish_execution().unwrap().is_empty());
            assert_eq!(empty.verify(&[]).unwrap(), 0);

            let prefix = CounterfactualHostIo::new(entries.clone());
            prefix.begin_execution().unwrap();
            assert!(prefix.replay(&first).is_none());
            assert_eq!(
                prefix.perform(&first, &[HostIoCapability::FsRead]),
                first_outcome
            );
            prefix.record(&first, &first_outcome);
            assert_eq!(prefix.finish_execution().unwrap(), entries[..1]);
            assert_eq!(prefix.verify(&entries[..1]).unwrap(), 1);
            assert!(
                prefix.verify(&entries).is_err(),
                "unused input is not an observed effect"
            );
            assert!(prefix.verify(&entries[..1]).is_err());
            let diagnostic = format!("{prefix:?}");
            assert!(!diagnostic.contains("private"));

            // A skipped/reordered input never searches ahead, and ignoring its
            // error cannot allow a later matching request to repair the branch.
            let reordered = CounterfactualHostIo::new(entries.clone());
            reordered.begin_execution().unwrap();
            assert!(matches!(reordered.replay(&second), Some(Err(_))));
            assert!(matches!(reordered.replay(&first), Some(Err(_))));
            assert!(
                reordered
                    .perform(&first, &[HostIoCapability::FsRead])
                    .is_err()
            );
            assert!(reordered.finish_execution().is_err());
            assert!(reordered.verify(&[]).is_err());

            let exhausted = CounterfactualHostIo::new(entries[..1].to_vec());
            exhausted.begin_execution().unwrap();
            assert!(exhausted.replay(&first).is_none());
            assert_eq!(
                exhausted.perform(&first, &[HostIoCapability::FsRead]),
                first_outcome
            );
            exhausted.record(&first, &first_outcome);
            assert!(matches!(exhausted.replay(&second), Some(Err(_))));
            assert!(
                exhausted
                    .perform(&second, &[HostIoCapability::FsRead])
                    .is_err()
            );
            assert!(exhausted.finish_execution().is_err());
            assert!(exhausted.verify(&entries[..1]).is_err());

            let denied = CounterfactualHostIo::new(entries);
            denied.begin_execution().unwrap();
            assert!(denied.replay(&first).is_none());
            assert!(matches!(
                denied.perform(&first, &[]),
                Err(HostIoError::CapabilityMissing { .. })
            ));
            assert!(denied.perform(&first, &[HostIoCapability::FsRead]).is_err());
            assert!(denied.finish_execution().is_err());
            assert!(denied.verify(&[]).is_err());
        }

        #[test]
        fn native_counterfactual_records_engine_refusals_and_later_provider_inputs_in_order() {
            let refused = deferred_network_request("outside-publisher.example.test:443");
            let read = HostIoRequest::FsRead {
                path: "after-refusal.txt".into(),
            };
            let read_outcome = Ok(HostIoResponse::FsRead {
                bytes: b"captured-followup".to_vec(),
            });
            let entries = vec![
                (refused.clone(), engine_network_refusal()),
                (read.clone(), read_outcome.clone()),
                (refused.clone(), engine_network_refusal()),
                (read.clone(), read_outcome.clone()),
            ];
            let inputs = CounterfactualHostIo::new(entries.clone());
            inputs.begin_execution().unwrap();
            assert!(inputs.replay(&refused).is_none());
            inputs.record(&refused, &engine_network_refusal());
            assert!(inputs.replay(&read).is_none());
            assert_eq!(
                inputs.perform(&read, &[HostIoCapability::FsRead]),
                read_outcome
            );
            inputs.record(&read, &read_outcome);
            assert!(inputs.replay(&refused).is_none());
            inputs.record(&refused, &engine_network_refusal());
            assert_eq!(inputs.finish_execution().unwrap(), entries[..3]);
            assert_eq!(inputs.verify(&entries[..3]).unwrap(), 3);
            assert_eq!(inputs.recorded_entries(), entries[..3]);
            assert!(inputs.finish_execution().is_err());
            assert!(inputs.verify(&entries[..3]).is_err());
            assert!(inputs.begin_execution().is_err());
        }

        #[test]
        fn native_counterfactual_provider_cannot_supply_an_engine_refusal_or_repair_divergence() {
            let request = deferred_network_request("api.example.test:443");
            let inputs =
                CounterfactualHostIo::new(vec![(request.clone(), engine_network_refusal())]);
            inputs.begin_execution().unwrap();
            assert!(inputs.replay(&request).is_none());
            let provider_error = inputs.perform(&request, &[HostIoCapability::NetworkSend]);
            assert!(provider_error.is_err());
            assert_ne!(provider_error, engine_network_refusal());
            inputs.record(&request, &provider_error);
            // Neither suppressing the provider error nor later presenting the
            // expected refusal can change the origin of the failed attempt.
            assert!(matches!(inputs.replay(&request), Some(Err(_))));
            inputs.record(&request, &engine_network_refusal());
            assert!(inputs.finish_execution().is_err());
            assert!(inputs.verify(&[]).is_err());
            assert!(inputs.begin_execution().is_err());
        }

        #[test]
        fn native_counterfactual_recording_refuses_missing_changed_and_unpaired_observations() {
            let request = deferred_network_request("api.example.test:443");
            for mutation in [
                "missing-record",
                "changed-request",
                "changed-outcome",
                "duplicate-replay",
                "unrequested-record",
                "unrequested-provider",
            ] {
                let inputs =
                    CounterfactualHostIo::new(vec![(request.clone(), engine_network_refusal())]);
                inputs.begin_execution().unwrap();
                match mutation {
                    "unrequested-record" => inputs.record(&request, &engine_network_refusal()),
                    "unrequested-provider" => {
                        assert!(
                            inputs
                                .perform(&request, &[HostIoCapability::NetworkSend])
                                .is_err()
                        );
                    }
                    _ => {
                        assert!(inputs.replay(&request).is_none());
                        match mutation {
                            "changed-request" => inputs.record(
                                &deferred_network_request("changed.example.test:443"),
                                &engine_network_refusal(),
                            ),
                            "changed-outcome" => inputs.record(
                                &request,
                                &Err(HostIoError::Denied {
                                    reason: "FLOW_POLICY_BLOCKED: lookalike".into(),
                                }),
                            ),
                            "duplicate-replay" => {
                                assert!(matches!(inputs.replay(&request), Some(Err(_))));
                                inputs.record(&request, &engine_network_refusal());
                            }
                            "missing-record" => {}
                            _ => unreachable!("listed mutation"),
                        }
                    }
                }
                assert!(inputs.finish_execution().is_err(), "{mutation}");
                assert!(inputs.verify(&[]).is_err(), "{mutation}");
                assert!(inputs.begin_execution().is_err(), "{mutation}");
            }

            let read = HostIoRequest::FsRead {
                path: "input.txt".into(),
            };
            let outcome = Ok(HostIoResponse::FsRead {
                bytes: b"input".to_vec(),
            });
            let inputs = CounterfactualHostIo::new(vec![(read.clone(), outcome.clone())]);
            inputs.begin_execution().unwrap();
            assert!(inputs.replay(&read).is_none());
            inputs.record(&read, &outcome);
            assert!(
                inputs.finish_execution().is_err(),
                "ordinary inputs require provider admission"
            );
            assert!(inputs.verify(&[]).is_err());

            let inputs =
                CounterfactualHostIo::new(vec![(request.clone(), engine_network_refusal())]);
            assert!(matches!(inputs.replay(&request), Some(Err(_))));
            assert!(
                inputs.begin_execution().is_err(),
                "pre-begin access is sticky"
            );
        }

        #[test]
        fn native_counterfactual_attenuation_removes_semantic_aliases_and_never_adds_authority() {
            let package = ExtensionPackage {
                extension_id: "counterfactual-capabilities".into(),
                source: "1;".into(),
                source_file: None,
                module_root: None,
                capabilities: vec![
                    "module_load".into(),
                    "fs_write".into(),
                    "fs:write".into(),
                    "fs_read".into(),
                ],
                version: "test".into(),
                metadata: BTreeMap::new(),
            };
            let restricted = attenuated_package(&package, &["fs_write".into()]).unwrap();
            assert_eq!(restricted.capabilities, ["module_load", "fs_read"]);
            assert_eq!(
                package.capabilities.len(),
                4,
                "the original capture is immutable"
            );
            assert_eq!(
                attenuated_package(&package, &[]).unwrap().capabilities,
                package.capabilities,
                "a source-file-only restriction retains every declared grant"
            );
            for denied in [
                vec!["fs_write".into(), "fs_write".into()],
                vec!["fs:write".into()],
                vec!["fs".into()],
                vec!["network_egress".into()],
                vec!["not_a_capability".into()],
                vec!["module_load".into()],
            ] {
                assert!(attenuated_package(&package, &denied).is_err(), "{denied:?}");
            }
            for intrinsic in ["vm_dispatch", "heap_allocate", "console"] {
                let mut explicitly_declared = package.clone();
                explicitly_declared.capabilities.push(intrinsic.into());
                let error = attenuated_package(&explicitly_declared, &[intrinsic.into()])
                    .expect_err("removing a declaration cannot revoke an engine-intrinsic grant");
                assert!(error.contains("engine-intrinsic"), "{error}");
            }
        }

        #[cfg(unix)]
        fn record_frozen_counterfactual(root: &Path, source: &str) -> NativeReplayCapture {
            record_frozen_execution(
                root,
                source,
                ["module_load", "fs_read", "fs_write", "builtin", "timer"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                Arc::new(SandboxedHostIo::with_root(root).unwrap()),
            )
        }

        #[cfg(unix)]
        fn record_frozen_exception(root: &Path, source: &str) -> NativeReplayCapture {
            record_frozen_attempt(
                root,
                source,
                ["module_load", "fs_read", "fs_write", "builtin", "timer"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                Arc::new(SandboxedHostIo::with_root(root).unwrap()),
                NativeReplayTerminalState::UncaughtException,
            )
        }

        #[cfg(unix)]
        fn record_frozen_execution(
            root: &Path,
            source: &str,
            capabilities: Vec<String>,
            provider: Arc<dyn HostIoProvider>,
        ) -> NativeReplayCapture {
            record_frozen_attempt(
                root,
                source,
                capabilities,
                provider,
                NativeReplayTerminalState::Completed,
            )
        }

        #[cfg(unix)]
        fn record_frozen_attempt(
            root: &Path,
            source: &str,
            capabilities: Vec<String>,
            provider: Arc<dyn HostIoProvider>,
            expected_terminal_state: NativeReplayTerminalState,
        ) -> NativeReplayCapture {
            record_frozen_attempt_with_runtime(
                root,
                source,
                capabilities,
                provider,
                expected_terminal_state,
                RuntimeConfig::default(),
            )
        }

        #[cfg(unix)]
        fn record_frozen_attempt_with_runtime(
            root: &Path,
            source: &str,
            capabilities: Vec<String>,
            provider: Arc<dyn HostIoProvider>,
            expected_terminal_state: NativeReplayTerminalState,
            runtime: RuntimeConfig,
        ) -> NativeReplayCapture {
            record_frozen_attempt_with_process(
                root,
                source,
                capabilities,
                provider,
                expected_terminal_state,
                runtime,
                None,
            )
        }

        #[cfg(unix)]
        fn record_frozen_attempt_with_process(
            root: &Path,
            source: &str,
            capabilities: Vec<String>,
            provider: Arc<dyn HostIoProvider>,
            expected_terminal_state: NativeReplayTerminalState,
            runtime: RuntimeConfig,
            process_provider: Option<Arc<CapturingProcessSpawnProvider>>,
        ) -> NativeReplayCapture {
            use crate::supply_chain::module_resolution_graph::file_resolution::source_graph::{
                GraphOptions, capture,
            };

            let config = OrchestratorConfig {
                commonjs_entry: true,
                ..OrchestratorConfig::default()
            };
            let path = root.join("app.cjs");
            std::fs::write(&path, source).expect("write original frozen source");
            let graph = capture(root, "app.cjs", GraphOptions::default())
                .expect("capture original module closure");
            let sources = CapturedModuleSources::capture(&graph).unwrap();
            let graph_hash = graph.report().input_hash.clone();
            let resolver = Arc::new(
                CapturedEngineResolver::new_with_parser_options(
                    graph,
                    &graph_hash,
                    config.parser_options.clone(),
                )
                .expect("admit frozen module graph"),
            );
            let policy = Arc::new(CapabilityPolicyHook::new(
                capabilities
                    .iter()
                    .filter_map(|tag| RuntimeCapability::from_tag_str(tag))
                    .collect(),
            ));
            let context = ResolutionContext::new(
                "native-module-admission",
                "native-module-admission",
                &config.policy_id,
            );
            let entry = resolver
                .resolve(&resolver.entry_request(), &context, policy.as_ref())
                .expect("admit frozen entry source");
            let package = ExtensionPackage {
                extension_id: "native-counterfactual-regression".into(),
                source: entry.module.record.source.clone(),
                source_file: Some(path.display().to_string()),
                module_root: Some(root.display().to_string()),
                capabilities,
                version: "test".into(),
                metadata: BTreeMap::new(),
            };
            let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                "franken-node.native-counterfactual-test",
                config.epoch,
                1,
                None,
            )
            .unwrap();
            let mut orchestrator =
                ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                    config.clone(),
                    runtime.clone(),
                    AmbientAuthorityGrant::DenyAll,
                    authority,
                )
                .unwrap();
            orchestrator.set_host_io(
                provider,
                Some(Arc::new(InMemoryHostIoTranscript::recording())),
            );
            if let Some(provider) = &process_provider {
                let expires_at = u64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap()
                .saturating_add(600_000);
                orchestrator.set_process_spawn(
                    provider.clone(),
                    Arc::new(InMemoryHostEffectJournal::recording()),
                    ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at),
                );
            }
            let result = orchestrator.execute_resolved_entry_with_resolver(
                &package,
                &entry,
                resolver
                    .execution_replayable_resolver(root, policy.as_ref().clone(), None)
                    .unwrap(),
            );
            let capture = match result {
                Ok(result) => NativeReplayCapture::from_execution(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    process_provider.as_deref(),
                    Some(&sources),
                    &result,
                ),
                Err(error) => NativeReplayCapture::from_failed_execution(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    process_provider.as_deref(),
                    Some(&sources),
                    &orchestrator,
                    &error,
                ),
            }
            .expect("capture the finalized frozen original");
            assert_eq!(
                capture.terminal_state().unwrap(),
                expected_terminal_state,
                "the fixture must produce the intended genuine engine terminal state",
            );
            capture
        }

        #[cfg(unix)]
        fn record_frozen_process_attempt(
            root: &Path,
            source: &str,
            terminal: NativeReplayTerminalState,
            runtime: RuntimeConfig,
        ) -> NativeReplayCapture {
            record_frozen_attempt_with_process(
                root,
                source,
                [
                    "module_load",
                    "builtin",
                    "fs_read",
                    "fs_write",
                    "process_spawn",
                    "timer",
                ]
                .into_iter()
                .map(str::to_string)
                .collect(),
                Arc::new(SandboxedHostIo::with_root(root).unwrap()),
                terminal,
                runtime,
                Some(process_provider(root, None)),
            )
        }

        fn module_request(path: &str) -> NativeCounterfactualRequest {
            NativeCounterfactualRequest {
                denied_capabilities: Vec::new(),
                module_restrictions: Some(NativeCounterfactualModuleRestrictions {
                    schema_version: NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA.into(),
                    denied_source_paths: vec![path.into()],
                }),
            }
        }

        #[cfg(unix)]
        #[test]
        fn frozen_ports_and_cluster_replay_offline_and_obey_source_restrictions() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let root = workspace.path().join("original");
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("helper.cjs"), "module.exports = 3;").unwrap();
                let capture = record_frozen_counterfactual(
                    &root,
                    r#"const cluster = require('node:cluster');
const w = require('worker_threads');
const value = require('./helper.cjs');
const { port1, port2 } = new w.MessageChannel();
port2.on('message', n => {
    if (n === 1) {
        const next = w.receiveMessageOnPort(port2);
        console.log(cluster.isPrimary, w.isMainThread, n, next.message);
    } else {
        console.log(n);
        port2.close();
    }
});
port1.postMessage(1);
port1.postMessage(2);
port1.postMessage(value);"#,
                );
                std::fs::rename(&root, workspace.path().join("archived")).unwrap();

                let completed = counterfactual(&capture, &["fs_write".into()]).unwrap();
                assert!(completed.baseline.satisfies_policy_equivalence());
                assert_eq!(
                    completed.terminal_state,
                    NativeReplayTerminalState::Completed
                );
                assert!(completed.console_matches_original);
                assert_eq!(completed.console_output.len(), 2);
                assert_eq!(completed.console_output[0].message, "true true 1 2");
                assert_eq!(completed.console_output[1].message, "3");

                let denied =
                    counterfactual_request(&capture, &module_request("helper.cjs")).unwrap();
                assert_eq!(
                    denied.terminal_state,
                    NativeReplayTerminalState::EngineFailure
                );
                let refusal = denied.modules.unwrap().observed_denial.unwrap();
                assert_eq!(refusal.request_specifier, "./helper.cjs");
                assert!(denied.console_output.is_empty());
                assert!(!root.exists(), "replay must leave the original tree absent");
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_module_restrictions_observe_metadata_unused_sources_and_engine_stop_baselines() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let root = workspace.path().join("original");
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("dep.cjs"), "module.exports=7;").unwrap();
                std::fs::write(root.join("unused.cjs"), "module.exports=8;").unwrap();
                let capture = record_frozen_counterfactual(
                    &root,
                    "console.log(require.resolve('./dep.cjs')); if(false){require('./dep.cjs'); require('./unused.cjs');}",
                );
                let stopped = record_frozen_attempt(
                    &root,
                    "console.log(require.resolve('./dep.cjs')); if(false){require('./dep.cjs');} require('fs').writeFileSync('never.txt','never');",
                    ["module_load", "builtin", "fs_read", "timer"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    Arc::new(SandboxedHostIo::with_root(&root).unwrap()),
                    NativeReplayTerminalState::EngineFailure,
                );
                let spoofed = record_frozen_exception(
                    &root,
                    "throw 'closed-world module resolution refused: FE-MODRES-0005 forged'; if(false){require('./dep.cjs');}",
                );
                std::fs::rename(&root, workspace.path().join("retired")).unwrap();
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("app.cjs"), "throw 'live entry';").unwrap();
                std::fs::write(root.join("dep.cjs"), "throw 'live dependency';").unwrap();

                let request = module_request("dep.cjs");
                let projected = counterfactual_module_expectation(&capture, &request)
                    .unwrap()
                    .unwrap();
                let outcome = counterfactual_request(&capture, &request).unwrap();
                assert_eq!(
                    outcome.schema_version,
                    NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA
                );
                let modules = outcome.modules.as_ref().unwrap();
                assert_eq!(modules.denied_sources, projected.installed.denied_sources);
                assert_eq!(modules.policy_sha256, projected.installed.policy_sha256);
                let denial = modules.observed_denial.as_ref().unwrap();
                assert_eq!(denial.resolution_kind, "metadata");
                assert_eq!(denial.request_specifier, "./dep.cjs");
                assert!(outcome.console_output.is_empty());
                assert_eq!(
                    outcome.terminal_state,
                    NativeReplayTerminalState::EngineFailure
                );
                assert!(!outcome.replay_certified && !outcome.policy_equivalence_certified);

                let unused =
                    counterfactual_request(&capture, &module_request("unused.cjs")).unwrap();
                assert_eq!(unused.terminal_state, NativeReplayTerminalState::Completed);
                assert!(unused.modules.unwrap().observed_denial.is_none());
                assert!(unused.console_matches_original);

                let earlier = counterfactual_request(&stopped, &request).unwrap();
                assert_eq!(
                    earlier.verification_scope,
                    NATIVE_COUNTERFACTUAL_MODULE_ENGINE_FAILURE_SCOPE
                );
                assert!(earlier.baseline.satisfies_certified_engine_failure_prefix());
                assert_eq!(
                    earlier
                        .modules
                        .unwrap()
                        .observed_denial
                        .unwrap()
                        .resolution_kind,
                    "metadata"
                );

                let spoofed = counterfactual_request(&spoofed, &request).unwrap();
                assert_eq!(
                    spoofed.terminal_state,
                    NativeReplayTerminalState::UncaughtException
                );
                assert!(
                    spoofed
                        .exception_value
                        .unwrap()
                        .contains("FE-MODRES-0005 forged")
                );
                assert!(spoofed.modules.unwrap().observed_denial.is_none());
                assert!(!root.join("never.txt").exists());
                assert_eq!(
                    std::fs::read_to_string(root.join("dep.cjs")).unwrap(),
                    "throw 'live dependency';"
                );

                // The parent projection intentionally ignores engine parser
                // settings; the worker still rejects their invalid full shape.
                let mut changed = capture.clone();
                let mut payload: serde_json::Value =
                    serde_json::from_str(&changed.payload_json).unwrap();
                payload["orchestrator"]["parser_options"] =
                    serde_json::json!("invalid-engine-settings");
                changed.payload_json = serde_json::to_string(&payload).unwrap();
                changed.payload_sha256 =
                    hex::encode(Sha256::digest(changed.payload_json.as_bytes()));
                assert_eq!(
                    counterfactual_module_expectation(&changed, &request)
                        .unwrap()
                        .unwrap(),
                    projected
                );
                assert!(counterfactual_request(&changed, &request).is_err());
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_module_denial_requires_terminal_typed_evidence_and_cannot_be_caught() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                std::fs::write(root.path().join("dep.mjs"), "export default 7;").unwrap();
                std::fs::write(root.path().join("innocent.cjs"), "module.exports=1;").unwrap();
                let capture = record_frozen_counterfactual(
                    root.path(),
                    "require('./innocent.cjs'); import('./dep.mjs?one').then(function(){console.log('loaded');},function(){console.log('policy was caught');}); if(false){import('./dep.mjs?two');}",
                );
                let request = module_request("dep.mjs");
                let outcome = counterfactual_request(&capture, &request).unwrap();
                let modules = outcome.modules.unwrap();
                assert!(
                    modules.denied_sources[0].denied_module_ids.len() >= 2,
                    "all captured query instances are denied together"
                );
                assert!(modules.observed_denial.is_some());
                assert!(
                    outcome
                        .console_output
                        .iter()
                        .all(|entry| !entry.message.contains("policy was caught"))
                );

                let payload = decode_capture(&capture).unwrap();
                let (mut orchestrator, entry, resolver, expected) = counterfactual_orchestrator(
                    &payload,
                    &payload.package,
                    request.module_restrictions.as_ref(),
                )
                .unwrap();
                let expected = expected.unwrap();
                let inputs = Arc::new(CounterfactualHostIo::new(
                    payload.host_effect_transcript.clone(),
                ));
                orchestrator.set_host_io(inputs.clone(), Some(inputs.clone()));
                let error = orchestrator
                    .execute_resolved_entry_with_resolver(&payload.package, &entry, resolver)
                    .expect_err("the real engine must stop on the resolver policy");
                let (observed, _) =
                    observe_counterfactual_module_denial(&orchestrator, &error, &expected).unwrap();
                inputs.verify(&observed.host_effect_transcript).unwrap();
                assert!(
                    observe_failure(&orchestrator, &error).is_err(),
                    "branch support must not expand original failure eligibility"
                );
                assert!(
                    NativeReplayCapture::from_failed_execution(
                        &payload.package,
                        &payload.orchestrator.restore(),
                        &payload.runtime,
                        payload.ambient_authority,
                        &payload.process_argv,
                        None,
                        payload.module_sources.as_ref(),
                        &orchestrator,
                        &error
                    )
                    .is_err()
                );
                let OrchestratorError::Interpreter(primary) = error.primary_error() else {
                    panic!("interpreter refusal")
                };
                let sealed = orchestrator.last_failed_execution_replay_context().unwrap();
                let trace = orchestrator.last_failed_trace_id().unwrap();
                let limits = orchestrator.module_replay_limits();
                for mutation in [
                    "missing-inputs",
                    "policy",
                    "missing-authorization",
                    "wrong-target",
                    "wrong-error-origin",
                    "later-error",
                    "nonterminal-denial",
                    "live-source",
                ] {
                    let mut changed = sealed.clone();
                    if mutation == "missing-inputs" {
                        changed.delivered_modules = None;
                    } else if mutation == "live-source" {
                        changed
                            .imported_module_hashes
                            .insert("live.cjs".into(), "0".repeat(64));
                    } else {
                        let inputs = changed.delivered_modules.as_mut().unwrap();
                        if mutation == "policy" {
                            inputs.policy.as_mut().unwrap().denied_specifiers.clear();
                        } else if mutation == "nonterminal-denial" {
                            inputs.events.push(inputs.events[0].clone());
                        } else {
                            let ModuleReplayEvent::Load {
                                authorizations,
                                result: Err(denied),
                                ..
                            } = inputs.events.last_mut().unwrap()
                            else {
                                panic!("real terminal load denial")
                            };
                            match mutation {
                                "missing-authorization" => authorizations.clear(),
                                "wrong-target" => {
                                    denied.canonical_specifier = Some("another-target".into())
                                }
                                "wrong-error-origin" => {
                                    denied.code = ResolutionErrorCode::ModuleNotFound
                                }
                                "later-error" => {
                                    denied.message.push_str(" unrelated later failure")
                                }
                                _ => unreachable!(),
                            }
                        }
                    }
                    assert!(
                        validate_counterfactual_module_denial(
                            &changed, primary, trace, &expected, limits
                        )
                        .is_err(),
                        "{mutation}"
                    );
                }
                assert!(
                    validate_counterfactual_module_denial(
                        sealed,
                        primary,
                        "another-trace",
                        &expected,
                        limits
                    )
                    .is_err()
                );
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_replays_ordered_process_prefixes_without_live_dispatch() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let original = workspace.path().join("original");
                std::fs::create_dir(&original).unwrap();
                std::fs::write(original.join("input.txt"), "captured-input").unwrap();
                let capture = record_frozen_process_attempt(
                    &original,
                    "const fs = require('fs'); const cp = require('child_process'); const value = fs.readFileSync('input.txt', 'utf8'); console.log(value); cp.execFileSync('mark', ['child-marker']); fs.writeFileSync('after.txt', 'captured-output'); console.log('after-write');",
                    NativeReplayTerminalState::Completed,
                    RuntimeConfig::default(),
                );
                let payload = decode_capture(&capture).unwrap();
                let original_journal = &payload.process.as_ref().unwrap().journal;
                let module_restriction = module_request("dep.cjs");
                assert!(
                    counterfactual_module_expectation(&capture, &module_restriction)
                        .unwrap_err()
                        .contains("process-authorized")
                );
                assert!(
                    counterfactual_request(&capture, &module_restriction)
                        .unwrap_err()
                        .contains("process-authorized")
                );
                assert_eq!(original_journal.len(), 3);
                assert!(matches!(
                    original_journal[0],
                    HostEffectJournalEntry::HostIo { .. }
                ));
                assert!(matches!(
                    original_journal[1],
                    HostEffectJournalEntry::ProcessSpawn { .. }
                ));
                assert!(matches!(
                    original_journal[2],
                    HostEffectJournalEntry::HostIo { .. }
                ));
                let expected: OrderedEffectExpectation =
                    serde_json::from_value(serde_json::to_value(original_journal).unwrap())
                        .unwrap();
                let archived = workspace.path().join("archived");
                std::fs::rename(&original, &archived).unwrap();
                std::fs::create_dir(&original).unwrap();
                std::fs::write(original.join("app.cjs"), "throw 'LIVE_SOURCE';").unwrap();
                std::fs::write(original.join("input.txt"), "LIVE_INPUT").unwrap();
                std::fs::write(original.join("after.txt"), "LIVE_OUTPUT").unwrap();

                for (denied, consumed, host, process, terminal) in [
                    ("timer", 3, 2, 1, NativeReplayTerminalState::Completed),
                    (
                        "fs_write",
                        2,
                        1,
                        1,
                        NativeReplayTerminalState::EngineFailure,
                    ),
                    (
                        "process_spawn",
                        1,
                        1,
                        0,
                        NativeReplayTerminalState::EngineFailure,
                    ),
                    ("fs_read", 0, 0, 0, NativeReplayTerminalState::EngineFailure),
                ] {
                    let outcome = counterfactual(&capture, &[denied.into()]).unwrap();
                    assert_eq!(
                        outcome.schema_version,
                        NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA
                    );
                    assert_eq!(
                        outcome.verification_scope,
                        NATIVE_COUNTERFACTUAL_ORDERED_SCOPE
                    );
                    assert!(outcome.baseline.satisfies_policy_equivalence());
                    assert_eq!(outcome.terminal_state, terminal);
                    assert_eq!(outcome.consumed_host_effects, host);
                    assert_eq!(outcome.unused_original_host_effects, 2 - host);
                    let ordered = outcome.ordered_effects.as_ref().unwrap();
                    assert_eq!(ordered, &expected.summary(consumed).unwrap());
                    assert_eq!(ordered.consumed_process_effects, process);
                    assert!(!outcome.replay_certified && !outcome.policy_equivalence_certified);
                    if denied == "timer" {
                        assert!(outcome.console_matches_original);
                        assert_eq!(outcome.execution_value_matches_original, Some(true));
                    } else {
                        let native_tag = match denied {
                            "fs_read" => "fs:read",
                            "fs_write" => "fs:write",
                            tag => tag,
                        };
                        let diagnostic = outcome.engine_failure.as_ref().unwrap();
                        assert!(diagnostic.contains(native_tag) || diagnostic.contains(denied));
                        assert!(outcome.instructions_executed.is_none());
                        assert!(outcome.execution_value_matches_original.is_none());
                    }
                    assert!(!original.join("child-marker").exists());
                    assert_eq!(
                        std::fs::read_to_string(original.join("input.txt")).unwrap(),
                        "LIVE_INPUT"
                    );
                    assert_eq!(
                        std::fs::read_to_string(original.join("after.txt")).unwrap(),
                        "LIVE_OUTPUT"
                    );
                }
                assert!(archived.join("child-marker").exists());
                assert_eq!(
                    std::fs::read_to_string(archived.join("after.txt")).unwrap(),
                    "captured-output"
                );

                // The first strict attempt is not a verdict. A shortened
                // prefix retaining an actual process result needs confirmation.
                let package = attenuated_package(&payload.package, &["fs_write".into()]).unwrap();
                assert!(matches!(
                    ordered_counterfactual_attempt(&payload, &package, original_journal, true)
                        .unwrap(),
                    OrderedCounterfactualAttempt::PrefixHint(2),
                ));
                let mut reordered = original_journal.clone();
                reordered.swap(0, 1);
                assert!(
                    ordered_counterfactual_attempt(&payload, &package, &reordered, true).is_err()
                );
                assert!(
                    ordered_counterfactual_attempt(&payload, &package, original_journal, false)
                        .is_err()
                );
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_does_not_invent_failure_context_after_process_effects() {
            on_native_stack(|| {
                for (ending, terminal) in [
                    (
                        "throw 'original-failure';",
                        NativeReplayTerminalState::UncaughtException,
                    ),
                    ("while (true) {}", NativeReplayTerminalState::EngineFailure),
                ] {
                    let root = tempfile::tempdir().unwrap();
                    let mut runtime = RuntimeConfig::default();
                    runtime.execution.deterministic_budget = 10_000;
                    runtime.execution.throughput_budget = 10_000;
                    let capture = record_frozen_process_attempt(
                        root.path(),
                        &format!(
                            "const cp = require('child_process'); cp.execFileSync('mark', ['original-marker']); {ending}"
                        ),
                        terminal,
                        runtime,
                    );
                    let payload = decode_capture(&capture).unwrap();
                    assert!(
                        payload
                            .process
                            .as_ref()
                            .unwrap()
                            .journal
                            .iter()
                            .any(|entry| {
                                matches!(entry, HostEffectJournalEntry::ProcessSpawn { .. })
                            })
                    );
                    match &payload.expected {
                        CapturedAttempt::UncaughtException(expected) => {
                            assert!(expected.failure_context.is_none())
                        }
                        CapturedAttempt::EngineFailure(expected) => {
                            assert!(expected.failure_context.is_none())
                        }
                        CapturedAttempt::Completed(_) => panic!("the genuine original must fail"),
                    }
                    assert!(
                        counterfactual(&capture, &["process_spawn".into()])
                            .unwrap_err()
                            .contains("certified")
                    );
                    assert!(root.path().join("original-marker").exists());
                }
            });
        }

        #[test]
        fn ordered_counterfactual_refuses_ambiguous_native_refusal_origins() {
            let request = ProcessSpawnRequest::CloseStdin {
                handle: "captured-handle".into(),
            };
            let refusal = HostEffectJournalEntry::ProcessSpawn {
                request: request.clone(),
                outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
            };
            let mut process = CapturedProcessReplay {
                preparation: Vec::new(),
                journal: vec![refusal.clone()],
            };
            validate_ordered_counterfactual_origins(&process, &process.journal).unwrap();
            process.preparation = prepared_process_request(&request);
            assert!(validate_ordered_counterfactual_origins(&process, &process.journal).is_err());
            let network = HostEffectJournalEntry::HostIo {
                request: deferred_network_request("blocked.example.test:443"),
                outcome: engine_network_refusal(),
            };
            assert!(validate_ordered_counterfactual_origins(&process, &[network]).is_err());
            validate_ordered_counterfactual_origins(&process, &[]).unwrap();
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_executes_restrictions_offline_without_repeating_original_effects()
        {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let original = workspace.path().join("original");
                std::fs::create_dir(&original).unwrap();
                std::fs::write(original.join("input.txt"), "captured-before-write").unwrap();
                let capture = record_frozen_counterfactual(
                    &original,
                    "const fs = require('fs'); const value = fs.readFileSync('input.txt', 'utf8'); console.log(value); fs.writeFileSync('output.txt', value); console.log('after-write');",
                );
                let archived = workspace.path().join("archived");
                std::fs::rename(&original, &archived).unwrap();

                let outcome = counterfactual(&capture, &["fs_write".into()])
                    .expect("execute the real restricted branch over captured inputs");
                assert!(outcome.baseline.satisfies_policy_equivalence());
                assert_eq!(
                    outcome.baseline.verification_scope,
                    POLICY_EQUIVALENCE_SCOPE
                );
                assert_eq!(
                    outcome.terminal_state,
                    NativeReplayTerminalState::EngineFailure
                );
                let failure = outcome.engine_failure.as_deref().unwrap();
                assert!(
                    failure.contains("fs_write")
                        || failure.contains("fs.write")
                        || failure.contains("fs:write"),
                    "{failure}"
                );
                assert!(outcome.execution_value.is_none());
                assert!(outcome.instructions_executed.is_none());
                assert_eq!(outcome.captured_host_effects, 2);
                assert_eq!(outcome.consumed_host_effects, 1);
                assert_eq!(outcome.unused_original_host_effects, 1);
                assert_eq!(outcome.console_output.len(), 1);
                assert_eq!(outcome.console_output[0].message, "captured-before-write");
                assert!(!outcome.console_matches_original);
                assert!(!outcome.terminal_state_matches_original);
                assert!(!outcome.replay_certified && !outcome.policy_equivalence_certified);

                let before_input = counterfactual(&capture, &["fs_read".into()]).unwrap();
                assert_eq!(
                    before_input.terminal_state,
                    NativeReplayTerminalState::EngineFailure
                );
                assert_eq!(before_input.consumed_host_effects, 0);
                assert_eq!(before_input.unused_original_host_effects, 2);
                assert!(before_input.console_output.is_empty());

                let completed = counterfactual(&capture, &["timer".into()]).unwrap();
                assert_eq!(
                    completed.terminal_state,
                    NativeReplayTerminalState::Completed
                );
                assert!(completed.execution_value.is_some());
                assert!(completed.instructions_executed.is_some());
                assert!(completed.console_matches_original);
                assert_eq!(completed.execution_value_matches_original, Some(true));
                assert_eq!(completed.consumed_host_effects, 2);
                assert_eq!(completed.unused_original_host_effects, 0);
                assert!(!completed.replay_certified && !completed.policy_equivalence_certified);

                assert!(
                    !original.exists(),
                    "neither replay may recreate the original tree"
                );
                assert_eq!(
                    std::fs::read_to_string(archived.join("output.txt")).unwrap(),
                    "captured-before-write"
                );
                assert!(reexecute(&capture).unwrap().satisfies_policy_equivalence());
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_regenerates_ifc_and_continues_with_captured_inputs() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let original = workspace.path().join("original");
                std::fs::create_dir(&original).unwrap();
                std::fs::write(original.join("secret.txt"), "private-input").unwrap();
                std::fs::write(original.join("followup.txt"), "captured-followup").unwrap();
                let mut ceiling = scoped_ceiling();
                ceiling.max_calls_per_epoch.insert("fs_read".into(), 2);
                ceiling
                    .max_calls_per_epoch
                    .insert("network_egress".into(), 0);
                let provider = Arc::new(ScopedNetworkFixture {
                    filesystem: SandboxedHostIo::with_root(&original).unwrap(),
                    authority: PublisherHostAuthority::new(ceiling.clone()).unwrap(),
                    network_calls: std::sync::atomic::AtomicUsize::new(0),
                });
                let capture = record_frozen_execution(
                    &original,
                    "const fs = require('fs'); const https = require('https'); const body = fs.readFileSync('secret.txt', 'utf8'); const request = https.request('https://outside-publisher.example.test/upload', { method: 'POST' }); request.on('error', () => {}); request.end(body); const after = fs.readFileSync('followup.txt', 'utf8'); console.log('after-ifc'); fs.writeFileSync('output.txt', after); console.log('after-write');",
                    [
                        "module_load", "fs_read", "fs_write", "network_egress", "env_read",
                        "builtin", "timer",
                    ]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                    provider.clone(),
                )
                .with_capability_ceiling(&ceiling)
                .unwrap();
                let payload = decode_capture(&capture).unwrap();
                assert_eq!(payload.host_effect_transcript.len(), 4);
                assert!(is_engine_network_refusal(
                    &payload.host_effect_transcript[1].0,
                    &payload.host_effect_transcript[1].1,
                ));
                assert_eq!(provider.network_calls.load(Ordering::Relaxed), 0);
                let archived = workspace.path().join("archived");
                std::fs::rename(&original, &archived).unwrap();
                std::fs::rename(
                    archived.join("output.txt"),
                    archived.join("retained-output.txt"),
                )
                .unwrap();

                let completed = counterfactual(&capture, &["env_read".into()])
                    .expect("the native branch regenerates IFC and continues after it");
                assert!(completed.baseline.satisfies_policy_equivalence());
                assert_eq!(
                    completed.terminal_state,
                    NativeReplayTerminalState::Completed
                );
                assert_eq!(completed.consumed_host_effects, 4);
                assert_eq!(completed.unused_original_host_effects, 0);
                assert!(completed.console_matches_original);
                assert!(
                    completed
                        .console_output
                        .iter()
                        .any(|entry| entry.message == "after-write")
                );
                assert!(
                    !completed
                        .retained_declared_capabilities
                        .iter()
                        .any(|tag| tag == "env_read")
                );
                assert!(!completed.replay_certified && !completed.policy_equivalence_certified);

                let stopped = counterfactual(&capture, &["fs_write".into()])
                    .expect("a restricted branch may stop after its regenerated refusal");
                assert!(stopped.baseline.satisfies_policy_equivalence());
                assert_eq!(
                    stopped.terminal_state,
                    NativeReplayTerminalState::EngineFailure
                );
                assert_eq!(stopped.consumed_host_effects, 3);
                assert_eq!(stopped.unused_original_host_effects, 1);
                assert!(
                    stopped
                        .console_output
                        .iter()
                        .any(|entry| entry.message == "after-ifc")
                );
                assert!(
                    !stopped
                        .console_output
                        .iter()
                        .any(|entry| entry.message == "after-write")
                );
                assert!(!stopped.replay_certified && !stopped.policy_equivalence_certified);
                assert_eq!(provider.network_calls.load(Ordering::Relaxed), 0);
                assert!(!original.exists());
                assert!(!archived.join("output.txt").exists());
                assert_eq!(
                    std::fs::read_to_string(archived.join("retained-output.txt")).unwrap(),
                    "captured-followup"
                );
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_refuses_provider_origin_flow_marker_after_verified_baseline() {
            #[derive(Debug, Default)]
            struct MarkerProvider {
                calls: std::sync::atomic::AtomicUsize,
            }

            impl HostIoProvider for MarkerProvider {
                fn name(&self) -> &str {
                    "provider-origin-flow-marker-negative-control"
                }

                fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
                    HostIoExceptionProvenance::ProviderInternal
                }

                fn perform(
                    &self,
                    request: &HostIoRequest,
                    granted: &[HostIoCapability],
                ) -> HostIoOutcome {
                    assert!(matches!(request, HostIoRequest::NetworkRequest { .. }));
                    assert!(granted.contains(&HostIoCapability::NetworkSend));
                    self.calls.fetch_add(1, Ordering::Relaxed);
                    engine_network_refusal()
                }

                fn perform_controlled(
                    &self,
                    request: &HostIoRequest,
                    granted: &[HostIoCapability],
                    control: Arc<dyn HostIoControl>,
                ) -> HostIoOutcome {
                    control.checkpoint()?;
                    self.perform(request, granted)
                }
            }

            on_native_stack(|| {
                let original = tempfile::tempdir().unwrap();
                let provider = Arc::new(MarkerProvider::default());
                // The public literal reaches a real provider invocation, which
                // supplies a lookalike marker. This is deliberately not the
                // native IFC path. Historical unscoped replay can reproduce the
                // recorded outcome, but that is no authority for the branch to
                // treat it as an independently regenerated native refusal.
                let capture = record_frozen_execution(
                    original.path(),
                    "const https = require('https'); const request = https.request('https://api.example.test/upload', { method: 'POST' }); request.on('error', () => {}); request.end('public-input'); console.log('after-request');",
                    [
                        "module_load",
                        "network_egress",
                        "env_read",
                        "builtin",
                        "timer",
                    ]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                    provider.clone(),
                );
                assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
                assert!(reexecute(&capture).unwrap().satisfies_policy_equivalence());
                let error = counterfactual(&capture, &["env_read".into()])
                    .expect_err("a native branch cannot consume a refusal through its provider");
                assert!(
                    error.contains("no certified terminal observation"),
                    "{error}"
                );
                assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_branches_from_a_certified_multifile_exception_offline() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let original = workspace.path().join("original");
                std::fs::create_dir(&original).unwrap();
                std::fs::write(original.join("input.txt"), "captured-before-throw").unwrap();
                std::fs::write(
                    original.join("value.cjs"),
                    "module.exports = 'frozen-dependency';",
                )
                .unwrap();
                let capture = record_frozen_exception(
                    &original,
                    "const fs = require('fs'); const prefix = require('./value.cjs'); const value = fs.readFileSync('input.txt', 'utf8'); console.log(prefix, value); fs.writeFileSync('output.txt', value); console.log('after-write'); throw 'captured-guest-failure';",
                );
                let payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let CapturedAttempt::UncaughtException(expected) = &payload.expected else {
                    panic!("fixture must preserve its real uncaught exception");
                };
                assert!(expected.failure_context.is_some());
                let archived = workspace.path().join("archived");
                std::fs::rename(&original, &archived).unwrap();
                std::fs::create_dir(&original).unwrap();
                for name in ["app.cjs", "value.cjs"] {
                    std::fs::write(original.join(name), "throw 'LIVE_SOURCE_MUST_NOT_RUN';")
                        .unwrap();
                }
                std::fs::write(original.join("input.txt"), "LIVE_INPUT_MUST_NOT_BE_READ").unwrap();
                std::fs::write(original.join("output.txt"), "LIVE_OUTPUT_MUST_NOT_CHANGE").unwrap();

                let stopped = counterfactual(&capture, &["fs_write".into()])
                    .expect("branch from the verified exception using frozen inputs");
                assert_eq!(
                    stopped.schema_version,
                    NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA,
                );
                assert_eq!(
                    stopped.verification_scope,
                    NATIVE_COUNTERFACTUAL_FAILURE_SCOPE,
                );
                assert!(
                    stopped
                        .baseline
                        .satisfies_certified_guest_exception_prefix()
                );
                assert!(!stopped.baseline.satisfies_policy_equivalence());
                assert_eq!(stopped.baseline.verification_scope, "guest_failure_prefix");
                assert_eq!(
                    stopped.terminal_state,
                    NativeReplayTerminalState::EngineFailure,
                );
                assert_eq!(stopped.captured_host_effects, 2);
                assert_eq!(stopped.consumed_host_effects, 1);
                assert_eq!(stopped.unused_original_host_effects, 1);
                assert_eq!(stopped.console_output.len(), 1);
                assert!(
                    stopped.console_output[0]
                        .message
                        .contains("frozen-dependency")
                );
                assert!(
                    stopped.console_output[0]
                        .message
                        .contains("captured-before-throw")
                );
                assert!(stopped.execution_value.is_none());
                assert!(stopped.execution_value_matches_original.is_none());
                assert!(!stopped.console_matches_original);
                assert!(!stopped.terminal_state_matches_original);
                assert!(!stopped.replay_certified && !stopped.policy_equivalence_certified);

                let before_input = counterfactual(&capture, &["fs_read".into()]).unwrap();
                assert_eq!(
                    before_input.terminal_state,
                    NativeReplayTerminalState::EngineFailure,
                );
                assert_eq!(before_input.consumed_host_effects, 0);
                assert_eq!(before_input.unused_original_host_effects, 2);
                assert!(before_input.console_output.is_empty());

                let same_class = counterfactual(&capture, &["timer".into()])
                    .expect("an unused restriction preserves the original exception prefix");
                assert_eq!(
                    same_class.schema_version,
                    NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA,
                );
                assert_eq!(
                    same_class.terminal_state,
                    NativeReplayTerminalState::UncaughtException,
                );
                assert_eq!(
                    same_class.exception_value.as_deref(),
                    Some(expected.exception_value.as_str()),
                );
                assert!(same_class.execution_value.is_none());
                assert!(same_class.execution_value_matches_original.is_none());
                assert!(same_class.console_matches_original);
                assert!(same_class.terminal_state_matches_original);
                assert_eq!(same_class.consumed_host_effects, 2);
                assert_eq!(same_class.unused_original_host_effects, 0);
                assert!(!same_class.replay_certified && !same_class.policy_equivalence_certified);
                assert_eq!(
                    std::fs::read_to_string(original.join("input.txt")).unwrap(),
                    "LIVE_INPUT_MUST_NOT_BE_READ",
                );
                assert_eq!(
                    std::fs::read_to_string(original.join("output.txt")).unwrap(),
                    "LIVE_OUTPUT_MUST_NOT_CHANGE",
                );
                assert_eq!(
                    std::fs::read_to_string(archived.join("output.txt")).unwrap(),
                    "captured-before-throw",
                );
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_branches_from_certified_engine_stops_offline() {
            on_native_stack(|| {
                for stopping_reason in ["capability", "instruction", "console"] {
                    let workspace = tempfile::tempdir().unwrap();
                    let original = workspace.path().join("original");
                    std::fs::create_dir(&original).unwrap();
                    std::fs::write(original.join("input.txt"), "captured-before-stop").unwrap();
                    std::fs::write(original.join("value.cjs"), "module.exports = 'frozen';")
                        .unwrap();
                    let mut runtime = RuntimeConfig::default();
                    let ending = match stopping_reason {
                        "capability" => "require('child_process').execFileSync('blocked', []);",
                        "instruction" => {
                            runtime.execution.deterministic_budget = 10_000;
                            runtime.execution.throughput_budget = 10_000;
                            "while (true) {}"
                        }
                        "console" => {
                            runtime.execution.max_console_entries = Some(2);
                            "console.error('over-budget');"
                        }
                        _ => unreachable!(),
                    };
                    let source = format!(
                        "const fs = require('fs'); const label = require('./value.cjs'); const value = fs.readFileSync('input.txt', 'utf8'); console.log(label, value); fs.writeFileSync('output.txt', value); console.log('after-write'); {ending}"
                    );
                    let capture = record_frozen_attempt_with_runtime(
                        &original,
                        &source,
                        ["module_load", "fs_read", "fs_write", "builtin", "timer"]
                            .into_iter()
                            .map(str::to_string)
                            .collect(),
                        Arc::new(SandboxedHostIo::with_root(&original).unwrap()),
                        NativeReplayTerminalState::EngineFailure,
                        runtime,
                    );
                    let payload = decode_capture(&capture).unwrap();
                    let CapturedAttempt::EngineFailure(expected) = &payload.expected else {
                        panic!("the original must contain a typed engine stop");
                    };
                    assert!(expected.failure_context.is_some());
                    assert!(match (&expected.reason, stopping_reason) {
                        (EngineFailureReason::CapabilityDenied { capability }, "capability") => {
                            capability == "process_spawn"
                        }
                        (
                            EngineFailureReason::InstructionBudgetExhausted { budget },
                            "instruction",
                        ) => {
                            *budget == 10_000
                        }
                        (
                            EngineFailureReason::ConsoleBudgetExceeded { max_entries, .. },
                            "console",
                        ) => {
                            *max_entries == 2
                        }
                        _ => false,
                    });
                    let archived = workspace.path().join("archived");
                    std::fs::rename(&original, &archived).unwrap();
                    std::fs::create_dir(&original).unwrap();
                    for name in ["app.cjs", "value.cjs"] {
                        std::fs::write(original.join(name), "throw 'LIVE_SOURCE_MUST_NOT_RUN';")
                            .unwrap();
                    }
                    std::fs::write(original.join("input.txt"), "LIVE_INPUT_MUST_NOT_BE_READ")
                        .unwrap();
                    std::fs::write(original.join("output.txt"), "LIVE_OUTPUT_MUST_NOT_CHANGE")
                        .unwrap();

                    let restricted = counterfactual(&capture, &["fs_write".into()])
                        .expect("branch from the verified stop using only frozen inputs");
                    assert_eq!(
                        restricted.schema_version,
                        NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_OUTCOME_SCHEMA
                    );
                    assert_eq!(
                        restricted.verification_scope,
                        NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_SCOPE
                    );
                    assert!(
                        restricted
                            .baseline
                            .satisfies_certified_engine_failure_prefix()
                    );
                    assert!(!restricted.baseline.satisfies_policy_equivalence());
                    assert_eq!(
                        restricted.terminal_state,
                        NativeReplayTerminalState::EngineFailure
                    );
                    let failure = restricted.engine_failure.as_ref().unwrap();
                    assert!(
                        failure.contains("fs_write")
                            || failure.contains("fs.write")
                            || failure.contains("fs:write")
                    );
                    assert_eq!(restricted.captured_host_effects, 2);
                    assert_eq!(restricted.consumed_host_effects, 1);
                    assert_eq!(restricted.unused_original_host_effects, 1);
                    assert_eq!(restricted.console_output.len(), 1);
                    assert!(restricted.console_output[0].message.contains("frozen"));
                    assert!(
                        restricted.console_output[0]
                            .message
                            .contains("captured-before-stop")
                    );
                    assert!(!restricted.console_matches_original);
                    assert!(restricted.terminal_state_matches_original);
                    assert!(restricted.execution_value_matches_original.is_none());
                    assert!(
                        !restricted.replay_certified && !restricted.policy_equivalence_certified
                    );

                    let unchanged = counterfactual(&capture, &["timer".into()])
                        .expect("removing an unused grant preserves the original typed stop");
                    assert!(
                        unchanged
                            .baseline
                            .satisfies_certified_engine_failure_prefix()
                    );
                    assert!(unchanged.engine_failure.is_some());
                    assert!(
                        unchanged.console_matches_original
                            && unchanged.terminal_state_matches_original
                    );
                    assert_eq!(unchanged.consumed_host_effects, 2);
                    assert_eq!(unchanged.unused_original_host_effects, 0);
                    assert!(unchanged.execution_value.is_none());
                    assert!(unchanged.execution_value_matches_original.is_none());
                    assert!(!unchanged.replay_certified && !unchanged.policy_equivalence_certified);
                    assert_eq!(
                        std::fs::read_to_string(original.join("input.txt")).unwrap(),
                        "LIVE_INPUT_MUST_NOT_BE_READ"
                    );
                    assert_eq!(
                        std::fs::read_to_string(original.join("output.txt")).unwrap(),
                        "LIVE_OUTPUT_MUST_NOT_CHANGE"
                    );
                    assert_eq!(
                        std::fs::read_to_string(archived.join("output.txt")).unwrap(),
                        "captured-before-stop"
                    );
                }
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_refuses_changed_or_uncertified_failure_prefixes() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                std::fs::write(root.path().join("input.txt"), "captured-input").unwrap();
                let capture = record_frozen_exception(
                    root.path(),
                    "const fs = require('fs'); const value = fs.readFileSync('input.txt', 'utf8'); console.log(value, Math.random()); fs.writeFileSync('output.txt', value); throw 'original-exception';",
                );
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let quiet_root = tempfile::tempdir().unwrap();
                let quiet = record_frozen_exception(quiet_root.path(), "throw 'quiet';");
                let quiet_payload: NativeReplayPayload =
                    serde_json::from_str(&quiet.payload_json).unwrap();
                let CapturedAttempt::UncaughtException(quiet_failure) = &quiet_payload.expected
                else {
                    panic!("quiet fixture must fail");
                };
                let quiet_randomness = &quiet_failure
                    .failure_context
                    .as_ref()
                    .unwrap()
                    .randomness_transcript;
                let CapturedAttempt::UncaughtException(failure) = &original.expected else {
                    panic!("original fixture must fail");
                };
                assert_ne!(
                    &failure
                        .failure_context
                        .as_ref()
                        .unwrap()
                        .randomness_transcript,
                    quiet_randomness,
                    "the original must have a genuinely different randomness prefix",
                );

                for mutation in [
                    "exception",
                    "console",
                    "ir3",
                    "instructions",
                    "randomness",
                    "dropped-console",
                    "modules",
                    "unused-input",
                ] {
                    let mut changed = original.clone();
                    let CapturedAttempt::UncaughtException(expected) = &mut changed.expected else {
                        unreachable!();
                    };
                    let context = expected.failure_context.as_mut().unwrap();
                    match mutation {
                        "exception" => expected.exception_value = "forged-exception".into(),
                        "console" => expected.console_output[0].message = "forged-console".into(),
                        "ir3" => {
                            context.ir3_hash = if context.ir3_hash.starts_with('0') {
                                format!("1{}", &context.ir3_hash[1..])
                            } else {
                                format!("0{}", &context.ir3_hash[1..])
                            };
                        }
                        "instructions" => context.instructions_executed += 1,
                        "randomness" => context.randomness_transcript = quiet_randomness.clone(),
                        "dropped-console" => context.dropped_console_entries += 1,
                        "modules" => {
                            context
                                .imported_module_hashes
                                .insert("forged.cjs".into(), "f".repeat(64));
                        }
                        "unused-input" => changed.host_effect_transcript.push((
                            HostIoRequest::FsRead {
                                path: "unused.txt".into(),
                            },
                            Ok(HostIoResponse::FsRead {
                                bytes: b"unused".to_vec(),
                            }),
                        )),
                        _ => unreachable!(),
                    }
                    let changed_capture = encode_capture(&changed).unwrap();
                    assert!(
                        counterfactual(&changed_capture, &["timer".into()]).is_err(),
                        "cannot branch from a changed {mutation} baseline",
                    );
                }

                let mut historical = original.clone();
                let CapturedAttempt::UncaughtException(expected) = &mut historical.expected else {
                    unreachable!();
                };
                expected.failure_context = None;
                assert!(
                    counterfactual(&encode_capture(&historical).unwrap(), &["timer".into()])
                        .unwrap_err()
                        .contains("certified guest exception"),
                    "historical contextless failures cannot authorize a new branch",
                );
                let mut process_authorized = original;
                process_authorized
                    .package
                    .capabilities
                    .push("process_spawn".into());
                assert!(
                    counterfactual(
                        &encode_capture(&process_authorized).unwrap(),
                        &["timer".into()],
                    )
                    .unwrap_err()
                    .contains("process-authorized"),
                );

                let stopped_root = tempfile::tempdir().unwrap();
                let stopped = record_frozen_attempt(
                    stopped_root.path(),
                    "const fs = require('fs'); fs.writeFileSync('must-not-exist.txt', 'denied');",
                    ["module_load", "fs_read", "builtin", "timer"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    Arc::new(SandboxedHostIo::with_root(stopped_root.path()).unwrap()),
                    NativeReplayTerminalState::EngineFailure,
                );
                let mut historical_stop = decode_capture(&stopped).unwrap();
                let CapturedAttempt::EngineFailure(expected) = &mut historical_stop.expected else {
                    panic!("fixture must retain its engine-stop class");
                };
                expected.failure_context = None;
                assert!(
                    counterfactual(
                        &encode_capture(&historical_stop).unwrap(),
                        &["timer".into()]
                    )
                    .is_err(),
                    "a contextless engine stop cannot authorize a counterfactual branch",
                );
                assert!(!stopped_root.path().join("must-not-exist.txt").exists());
                assert_eq!(
                    std::fs::read_to_string(root.path().join("output.txt")).unwrap(),
                    "captured-input",
                );
            });
        }

        #[cfg(unix)]
        #[test]
        fn native_counterfactual_refuses_unverified_baselines_and_incomplete_source_authority() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = record_frozen_counterfactual(root.path(), "console.log('original');");
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let mut divergent = original.clone();
                let CapturedAttempt::Completed(expected) = &mut divergent.expected else {
                    panic!("fixture completed");
                };
                expected.execution_value = "forged-baseline-value".into();
                let error = counterfactual(&encode_capture(&divergent).unwrap(), &["timer".into()])
                    .expect_err("an alternative cannot launder a divergent original");
                assert!(
                    error.contains("original execution and policy verification"),
                    "{error}"
                );

                let mut missing = original.clone();
                missing.module_sources = None;
                assert!(
                    counterfactual(&encode_capture(&missing).unwrap(), &["timer".into()])
                        .unwrap_err()
                        .contains("frozen module sources")
                );
                let mut process_authorized = original;
                process_authorized
                    .package
                    .capabilities
                    .push("process_spawn".into());
                assert!(
                    counterfactual(
                        &encode_capture(&process_authorized).unwrap(),
                        &["timer".into()]
                    )
                    .unwrap_err()
                    .contains("process-authorized")
                );
            });
        }

        #[test]
        fn captured_orchestrator_defaults_to_canonical_and_rejects_reduced_witnesses() {
            let config = OrchestratorConfig::default();
            let captured = CapturedOrchestratorSettings::capture(&config).unwrap();
            let wire = serde_json::to_value(&captured).unwrap();
            assert!(wire.get("witness_mode").is_none());
            let captured: CapturedOrchestratorSettings = serde_json::from_value(wire).unwrap();
            assert_eq!(
                captured.restore().witness_mode,
                WitnessMode::CanonicalPropertyResolution
            );
            for witness_mode in [
                WitnessMode::BoundaryOnly,
                WitnessMode::CompactDiagnosticTuple,
            ] {
                let diagnostic = OrchestratorConfig {
                    witness_mode,
                    ..OrchestratorConfig::default()
                };
                let error = CapturedOrchestratorSettings::capture(&diagnostic).unwrap_err();
                assert!(error.contains("canonical property witnesses"));
            }
        }

        #[test]
        fn native_replay_binds_full_witness_version_before_execution() {
            use crate::config::{Config, Profile};
            use crate::ops::engine_dispatcher::EngineDispatcher;

            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                for profile in [Profile::Balanced, Profile::Strict, Profile::LegacyRisky] {
                    let config = EngineDispatcher::map_config_to_orchestrator_config_for_tests(
                        &Config::for_profile(profile),
                    );
                    assert_eq!(config.witness_mode, WitnessMode::ComposableV1);
                    let capture = record_with_inputs(
                        root.path(),
                        "40 + 2;",
                        AmbientAuthorityGrant::DenyAll,
                        &[],
                        &config,
                    );
                    let payload = decode_capture(&capture).unwrap();
                    assert_eq!(
                        payload.orchestrator.witness_mode,
                        FullWitnessMode::ComposableV1
                    );
                    let CapturedAttempt::Completed(result) = payload.expected else {
                        panic!("arithmetic did not complete");
                    };
                    assert_eq!(
                        result
                            .nondeterminism_trace
                            .deterministic_witness
                            .event_count,
                        0
                    );
                    assert!(reexecute(&capture).unwrap().matched);
                    let field = r#""witness_mode":"composable-v1""#;
                    assert_eq!(capture.payload_json.matches(field).count(), 1);
                    for replacement in [
                        r#""witness_mode":"boundary-only""#,
                        r#""witness_mode":"compact-diagnostic-tuple""#,
                        r#""witness_mode":"composable-v2""#,
                        r#""witness_mode":null"#,
                        r#""witness_mode":"canonical""#,
                        r#""witness_mode":"composable-v1","witness_mode":"composable-v1""#,
                    ] {
                        let mut changed = capture.clone();
                        changed.payload_json = capture.payload_json.replace(field, replacement);
                        assert!(changed.validate().is_err(), "{replacement}");
                        changed.payload_sha256 = hex::encode(Sha256::digest(&changed.payload_json));
                        assert!(decode_capture(&changed).is_err(), "{replacement}");
                    }
                }
            });
        }

        #[test]
        fn full_property_witnesses_survive_reexecution_and_offline_inspection_in_both_lanes() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let input = root.path().join("input.txt");
                let source = r#"
                    const text = require('fs').readFileSync('input.txt', 'utf8');
                    const row = { n: 21 };
                    const rows = [row, row];
                    console.log(rows[0].n + rows[1].n, text);
                "#;
                for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
                    let mut canonical: Option<Box<CapturedExecution>> = None;
                    for mode in [FullWitnessMode::Canonical, FullWitnessMode::ComposableV1] {
                        std::fs::write(&input, "recorded").unwrap();
                        let config = OrchestratorConfig {
                            force_lane: Some(lane),
                            witness_mode: mode.into(),
                            ..OrchestratorConfig::default()
                        };
                        let capture = record_with_inputs(
                            root.path(),
                            source,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            &config,
                        );
                        std::fs::write(&input, "changed").unwrap();
                        let mut payload = decode_capture(&capture).unwrap();
                        assert_eq!(payload.orchestrator.witness_mode, mode);
                        assert_eq!(
                            payload.orchestrator.restore().witness_mode,
                            config.witness_mode
                        );
                        assert_eq!(payload.host_effect_transcript.len(), 1);
                        let CapturedAttempt::Completed(expected) = &payload.expected else {
                            panic!("property reads did not complete");
                        };
                        assert_eq!(expected.lane, lane);
                        assert_eq!(expected.console_output[0].message, "42 recorded");
                        let trace = &expected.nondeterminism_trace;
                        assert!(trace.deterministic_witness.event_count >= 4);
                        let outcome = reexecute(&capture).unwrap();
                        assert!(outcome.matched, "{outcome:?}");
                        assert_eq!(outcome.nondeterminism_trace_match, Some(true));
                        let mut inspection = PreparedTimeTravelCore::prepare(&payload, expected)
                            .expect("reconstruct with the recorded algorithm");
                        inspection.snapshot_at(0).expect("matching full witness");
                        inspection.expected_trace.deterministic_witness.digest ^= 1;
                        assert!(
                            inspection
                                .snapshot_at(0)
                                .unwrap_err()
                                .contains("deterministic witness")
                        );
                        if let Some(first) = canonical.as_deref() {
                            assert_eq!(expected.instructions_executed, first.instructions_executed);
                            assert_eq!(expected.console_output, first.console_output);
                            assert_eq!(trace.events, first.nondeterminism_trace.events);
                            let prior = first.nondeterminism_trace.deterministic_witness;
                            assert_eq!(trace.deterministic_witness.event_count, prior.event_count);
                            assert_ne!(trace.deterministic_witness.digest, prior.digest);
                        } else {
                            assert!(!capture.payload_json.contains("\"witness_mode\""));
                            canonical = Some(expected.clone());
                        }
                        payload.orchestrator.witness_mode = match mode {
                            FullWitnessMode::Canonical => FullWitnessMode::ComposableV1,
                            FullWitnessMode::ComposableV1 => FullWitnessMode::Canonical,
                        };
                        let changed = encode_capture(&payload).unwrap();
                        let mismatch = reexecute(&changed).unwrap();
                        assert!(!mismatch.matched);
                        assert_eq!(mismatch.nondeterminism_trace_match, Some(false));
                        assert!(mismatch.console_match);
                    }
                }
            });
        }

        #[test]
        fn captured_orchestrator_restores_custom_package_conditions_without_ambient_selection() {
            let mut config = OrchestratorConfig::default();
            let defaults = CapturedOrchestratorSettings::capture(&config).unwrap();
            let historical = serde_json::to_value(&defaults).unwrap();
            assert!(historical.get("module_conditions").is_none());
            let decoded: CapturedOrchestratorSettings = serde_json::from_value(historical).unwrap();
            assert!(decoded.restore().module_conditions.is_empty());

            config.module_conditions = vec![
                "react-server".into(),
                "development".into(),
                "development".into(),
            ];
            let captured = CapturedOrchestratorSettings::capture(&config).unwrap();
            let decoded: CapturedOrchestratorSettings =
                serde_json::from_slice(&serde_json::to_vec(&captured).unwrap()).unwrap();
            assert_eq!(
                decoded.restore().module_conditions,
                vec!["development", "react-server"],
            );

            config.module_conditions = vec![String::new()];
            assert!(CapturedOrchestratorSettings::capture(&config).is_err());
        }

        /// Use the real bounded environment provider with explicit fixture
        /// values. No test reads or changes the test process environment.
        fn record_environment(
            source: &str,
            values: BTreeMap<String, String>,
        ) -> Result<NativeReplayCapture, String> {
            use frankenengine_extension_host::host_io::EnvironmentSnapshotHostIo;

            let config = OrchestratorConfig::default();
            let runtime = RuntimeConfig::default();
            let package = ExtensionPackage {
                extension_id: "native-environment-replay".to_string(),
                source: source.to_string(),
                source_file: None,
                module_root: None,
                capabilities: [
                    "vm_dispatch",
                    "heap_allocate",
                    "builtin",
                    "console",
                    "env_read",
                ]
                .into_iter()
                .map(str::to_string)
                .collect(),
                version: "1.0.0".to_string(),
                metadata: BTreeMap::new(),
            };
            let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                "franken-node.native-environment-replay-test",
                config.epoch,
                1,
                None,
            )
            .map_err(|error| error.to_string())?;
            let mut orchestrator =
                ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                    config.clone(),
                    runtime.clone(),
                    AmbientAuthorityGrant::DenyAll,
                    authority,
                )
                .map_err(|error| error.to_string())?;
            let provider = EnvironmentSnapshotHostIo::with_provider(
                values,
                // Match the product capture's ProviderInternal exception
                // provenance while denying every unrelated host-I/O family.
                Arc::new(CapturedReplayHostIo),
            )
            .map_err(|error| error.to_string())?;
            orchestrator.set_host_io(
                Arc::new(provider),
                Some(Arc::new(InMemoryHostIoTranscript::recording())),
            );
            match orchestrator.execute(&package) {
                Ok(result) => NativeReplayCapture::from_execution(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    None,
                    None,
                    &result,
                ),
                Err(error) => NativeReplayCapture::from_failed_execution(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    None,
                    None,
                    &orchestrator,
                    &error,
                ),
            }
        }

        fn environment_values() -> BTreeMap<String, String> {
            BTreeMap::from([
                ("PATH".to_string(), "captured-not-the-host-path".to_string()),
                ("EMPTY".to_string(), String::new()),
                ("UNICODE".to_string(), "βeta\nsecond line".to_string()),
                (
                    "UNUSED_PRIVATE".to_string(),
                    "not-read-not-captured".to_string(),
                ),
            ])
        }

        #[test]
        fn native_environment_replay_preserves_values_absence_empty_and_presence() {
            on_native_stack(|| {
                for (source, name, value, result_value) in [
                    (
                        "process.env.PATH;",
                        "PATH",
                        Some("captured-not-the-host-path"),
                        "captured-not-the-host-path",
                    ),
                    (
                        "process.env['PATH'];",
                        "PATH",
                        Some("captured-not-the-host-path"),
                        "captured-not-the-host-path",
                    ),
                    ("process.env.EMPTY;", "EMPTY", Some(""), ""),
                    ("process.env.ABSENT;", "ABSENT", None, "undefined"),
                    ("process.env[''];", "", None, "undefined"),
                    ("'EMPTY' in process.env;", "EMPTY", Some(""), "true"),
                    ("'ABSENT' in process.env;", "ABSENT", None, "false"),
                    (
                        "process.env.UNICODE;",
                        "UNICODE",
                        Some("βeta\nsecond line"),
                        "βeta\nsecond line",
                    ),
                ] {
                    let capture = record_environment(source, environment_values())
                        .expect("capture native environment expression");
                    let payload: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    let CapturedAttempt::Completed(expected) = &payload.expected else {
                        panic!("environment expression must complete");
                    };
                    assert_eq!(expected.execution_value, result_value);
                    assert_eq!(
                        payload.host_effect_transcript,
                        vec![(
                            HostIoRequest::EnvRead {
                                name: name.to_string()
                            },
                            Ok(HostIoResponse::EnvRead {
                                value: value.map(str::to_string)
                            }),
                        )]
                    );
                    assert!(!capture.payload_json.contains("not-read-not-captured"));
                    let outcome = reexecute(&capture).expect("transcript-only environment replay");
                    assert!(outcome.matched, "{outcome:?}");
                    assert_eq!(outcome.ir4_witness_match, Some(true));
                    assert_eq!(outcome.execution_value_match, Some(true));
                    assert!(outcome.host_effects_match && outcome.module_load_disabled);
                }
            });
        }

        #[test]
        fn native_environment_replay_checks_order_exhaustion_and_unused_suffixes() {
            on_native_stack(|| {
                for throws in [false, true] {
                    let source = format!(
                        "process.env.EMPTY; process.env.PATH; process.env.EMPTY; {}",
                        if throws {
                            "throw 'environment-prefix-failure';"
                        } else {
                            "0;"
                        },
                    );
                    let capture = record_environment(&source, environment_values()).unwrap();
                    let payload: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    assert_eq!(payload.host_effect_transcript.len(), 3);
                    let outcome = reexecute(&capture).expect("replay completed or failed prefix");
                    assert!(outcome.matched, "{outcome:?}");
                    assert!(outcome.host_effects_match);
                    assert_eq!(
                        outcome.captured_terminal_state,
                        if throws {
                            NativeReplayTerminalState::UncaughtException
                        } else {
                            NativeReplayTerminalState::Completed
                        }
                    );
                    for mutate in [
                        (|p: &mut NativeReplayPayload| {
                            let (request, response) = p.host_effect_transcript.remove(0);
                            assert!(
                                matches!(request, HostIoRequest::EnvRead { name } if name == "EMPTY")
                            );
                            assert!(matches!(
                                response,
                                Ok(HostIoResponse::EnvRead { value: Some(value) }) if value.is_empty()
                            ));
                        }) as fn(&mut NativeReplayPayload),
                        |p| p.host_effect_transcript.swap(0, 1),
                        |p| {
                            p.host_effect_transcript
                                .push(p.host_effect_transcript[0].clone())
                        },
                        |p| p.host_effect_transcript.clear(),
                    ] {
                        let mut changed = payload.clone();
                        mutate(&mut changed);
                        let changed = encode_capture(&changed).unwrap();
                        assert!(
                            reexecute(&changed).is_err(),
                            "a matching terminal state cannot excuse an incomplete environment transcript"
                        );
                    }
                }
            });
        }

        #[test]
        fn native_environment_capture_keeps_secret_flow_and_authority_restrictions() {
            on_native_stack(|| {
                for source in [
                    "console.log(process.env.PATH);",
                    "const environment = process.env; environment.PATH;",
                    "const raw = process; raw.env.PATH;",
                    "process.env.PATH = 'replacement';",
                ] {
                    assert!(
                        record_environment(source, environment_values()).is_err(),
                        "environment replay must not grant raw process access, mutation, or declassification"
                    );
                }
                let capture =
                    record_environment("process.env.PATH;", environment_values()).unwrap();
                let mut payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                payload
                    .package
                    .capabilities
                    .retain(|capability| capability != "env_read");
                assert!(payload.validate().unwrap_err().contains("explicit EnvRead"));
                assert!(reexecute(&encode_capture(&payload).unwrap()).is_err());
            });
        }

        #[test]
        fn environment_transcript_admission_uses_engine_limits_and_typed_outcomes() {
            use frankenengine_extension_host::host_io::{
                ENVIRONMENT_NAME_MAX_BYTES, ENVIRONMENT_VALUE_MAX_BYTES,
            };
            let granted = vec!["env_read".to_string()];
            let request = HostIoRequest::EnvRead {
                name: "PRIVATE_NAME".to_string(),
            };
            for value in [None, Some(String::new()), Some("βeta".to_string())] {
                let entries = vec![(request.clone(), Ok(HostIoResponse::EnvRead { value }))];
                validate_environment_transcript(&entries, &granted).unwrap();
                assert!(validate_environment_transcript(&entries, &[]).is_err());
            }
            validate_environment_transcript(&[], &granted).unwrap();
            for name in [
                "invalid=name".to_string(),
                "invalid\0name".to_string(),
                "X".repeat(ENVIRONMENT_NAME_MAX_BYTES + 1),
            ] {
                let entries = vec![(
                    HostIoRequest::EnvRead { name },
                    Ok(HostIoResponse::EnvRead { value: None }),
                )];
                assert!(validate_environment_transcript(&entries, &granted).is_err());
            }
            for response in [
                HostIoResponse::EnvRead {
                    value: Some("private\0value".to_string()),
                },
                HostIoResponse::EnvRead {
                    value: Some("X".repeat(ENVIRONMENT_VALUE_MAX_BYTES + 1)),
                },
                HostIoResponse::FsRead {
                    bytes: b"private-value".to_vec(),
                },
            ] {
                let error =
                    validate_environment_transcript(&[(request.clone(), Ok(response))], &granted)
                        .expect_err("invalid environment result");
                assert!(!error.contains("PRIVATE_NAME") && !error.contains("private-value"));
            }
            let inverse = vec![(
                HostIoRequest::FsRead {
                    path: "file".to_string(),
                },
                Ok(HostIoResponse::EnvRead {
                    value: Some("private-value".to_string()),
                }),
            )];
            assert!(validate_environment_transcript(&inverse, &granted).is_err());
            let denial = vec![(
                request,
                Err(HostIoError::Denied {
                    reason: "policy".to_string(),
                }),
            )];
            validate_environment_transcript(&denial, &granted).unwrap();
        }

        #[test]
        fn malformed_environment_capture_is_rejected_before_native_execution() {
            on_native_stack(|| {
                let capture =
                    record_environment("process.env.PATH;", environment_values()).unwrap();
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                for mutate in [
                    (|p: &mut NativeReplayPayload| {
                        p.host_effect_transcript[0].1 =
                            Ok(HostIoResponse::FsRead { bytes: vec![] });
                    }) as fn(&mut NativeReplayPayload),
                    |p| {
                        p.host_effect_transcript[0].0 = HostIoRequest::EnvRead {
                            name: "bad=name".to_string(),
                        }
                    },
                    |p| {
                        p.host_effect_transcript[0].1 = Ok(HostIoResponse::EnvRead {
                            value: Some("bad\0value".to_string()),
                        })
                    },
                ] {
                    let mut payload = original.clone();
                    mutate(&mut payload);
                    assert!(payload.validate().is_err());
                    let error = reexecute(&encode_capture(&payload).unwrap()).unwrap_err();
                    assert!(error.starts_with("captured environment"), "{error}");
                }
            });
        }

        #[test]
        fn native_environment_replay_detects_changed_recorded_values() {
            on_native_stack(|| {
                let capture =
                    record_environment("process.env.PATH;", environment_values()).unwrap();
                let mut payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                payload.host_effect_transcript[0].1 = Ok(HostIoResponse::EnvRead {
                    value: Some("different-captured-value".to_string()),
                });
                // Rehash only to test the execution comparison independently
                // of the enclosing signature that an operator must verify.
                let outcome = reexecute(&encode_capture(&payload).unwrap()).unwrap();
                assert!(!outcome.matched);
                assert_eq!(outcome.execution_value_match, Some(false));
            });
        }

        fn record(root: &Path, source: &str) -> NativeReplayCapture {
            record_with_inputs(
                root,
                source,
                AmbientAuthorityGrant::DenyAll,
                &[],
                &OrchestratorConfig::default(),
            )
        }

        const STOP_PREFIX: &str = "const fs = require('fs'); const value = fs.readFileSync('input.txt', 'utf8'); fs.writeFileSync('output.txt', value); console.log('before-engine-stop');";

        // These are native stopping conditions, not Node reference fixtures.
        // The original run really reads/writes a file before the engine stops.
        fn stopped_run(
            root: &Path,
            budget_stop: bool,
        ) -> (
            ExtensionPackage,
            OrchestratorConfig,
            RuntimeConfig,
            ExecutionOrchestrator,
            OrchestratorError,
        ) {
            let runtime = RuntimeConfig {
                execution: frankenengine_engine::runtime_config::ExecutionConfig {
                    deterministic_budget: 100_000,
                    throughput_budget: 100_000,
                    ..Default::default()
                },
                ..RuntimeConfig::default()
            };
            let ending = if budget_stop {
                "while (true) {}"
            } else {
                "process.env.MISSING;"
            };
            let stopped = stopped_run_with_settings(root, ending, runtime, None);
            let error = &stopped.4;
            if budget_stop {
                assert!(
                    matches!(
                        error.primary_error(),
                        OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
                            budget: 100_000,
                            ..
                        })
                    ),
                    "{error}"
                );
            } else {
                assert!(
                    matches!(
                        error.primary_error(),
                        OrchestratorError::Interpreter(
                            InterpreterError::CapabilityDenied { capability }
                        ) if capability == "env_read"
                    ),
                    "{error}"
                );
            }
            stopped
        }

        fn stopped_run_with_settings(
            root: &Path,
            ending: &str,
            runtime: RuntimeConfig,
            force_lane: Option<LaneChoice>,
        ) -> (
            ExtensionPackage,
            OrchestratorConfig,
            RuntimeConfig,
            ExecutionOrchestrator,
            OrchestratorError,
        ) {
            let config = OrchestratorConfig {
                commonjs_entry: false,
                force_lane,
                ..OrchestratorConfig::default()
            };
            let source = format!("{STOP_PREFIX} {ending}");
            let path = root.join("stopped.cjs");
            std::fs::write(&path, &source).unwrap();
            std::fs::write(root.join("input.txt"), "captured-before-stop").unwrap();
            let package = ExtensionPackage {
                extension_id: "native-engine-stop-replay".to_string(),
                source,
                source_file: Some(path.display().to_string()),
                module_root: Some(root.display().to_string()),
                capabilities: ["module_load", "fs_read", "fs_write", "builtin", "timer"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                version: "1.0.0".to_string(),
                metadata: BTreeMap::new(),
            };
            let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                "franken-node.native-engine-stop-test",
                config.epoch,
                1,
                None,
            )
            .unwrap();
            let mut orchestrator =
                ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                    config.clone(),
                    runtime.clone(),
                    AmbientAuthorityGrant::DenyAll,
                    authority,
                )
                .unwrap();
            orchestrator.set_host_io(
                Arc::new(SandboxedHostIo::with_root(root).unwrap()),
                Some(Arc::new(InMemoryHostIoTranscript::recording())),
            );
            let error = orchestrator
                .execute(&package)
                .expect_err("native engine stop");
            assert_eq!(
                std::fs::read_to_string(root.join("output.txt")).unwrap(),
                "captured-before-stop"
            );
            (package, config, runtime, orchestrator, error)
        }

        fn console_stopped_run(
            root: &Path,
            byte_stop: bool,
            lane: LaneChoice,
        ) -> (
            ExtensionPackage,
            OrchestratorConfig,
            RuntimeConfig,
            ExecutionOrchestrator,
            OrchestratorError,
        ) {
            let mut runtime = RuntimeConfig::default();
            runtime.execution.max_console_entries = Some(if byte_stop { 4 } else { 1 });
            let limits = InterpreterConfig::deterministic_from_config(&runtime.execution);
            let ending = if byte_stop {
                assert_eq!(limits.max_console_bytes, 8 * 1024 * 1024);
                concat!(
                    "let message = 'x'; for (let i = 0; i < 23; i++) {",
                    "message = message + message; } console.log(message + 'x');"
                )
                .to_string()
            } else {
                "console.error('refused-console-entry');".to_string()
            };
            let stopped = stopped_run_with_settings(root, &ending, runtime, Some(lane));
            let error = &stopped.4;
            let OrchestratorError::Interpreter(InterpreterError::ConsoleBudgetExceeded {
                entries,
                max_entries,
                bytes,
                max_bytes,
            }) = error.primary_error()
            else {
                panic!("expected the real typed console stop, got {error}");
            };
            assert_eq!(*entries, 2);
            assert_eq!(*max_entries, limits.max_console_entries);
            assert_eq!(*max_bytes, limits.max_console_bytes);
            if byte_stop {
                assert!(*bytes > *max_bytes && *entries <= *max_entries);
            } else {
                assert!(*entries > *max_entries && *bytes <= *max_bytes);
            }
            stopped
        }

        fn capture_stop(root: &Path, budget_stop: bool) -> NativeReplayCapture {
            capture_stopped_run(stopped_run(root, budget_stop))
        }

        fn capture_stopped_run(
            stopped: (
                ExtensionPackage,
                OrchestratorConfig,
                RuntimeConfig,
                ExecutionOrchestrator,
                OrchestratorError,
            ),
        ) -> NativeReplayCapture {
            let (package, config, runtime, orchestrator, error) = stopped;
            let capture = NativeReplayCapture::from_failed_execution(
                &package,
                &config,
                &runtime,
                AmbientAuthorityGrant::DenyAll,
                &[],
                None,
                None,
                &orchestrator,
                &error,
            )
            .expect("capture the finalized native stop through the run-facing entrypoint");
            assert_eq!(
                capture.terminal_state().expect("typed terminal state"),
                NativeReplayTerminalState::EngineFailure,
            );
            let explicit = NativeReplayCapture::from_finalized_failure(
                &package,
                &config,
                &runtime,
                AmbientAuthorityGrant::DenyAll,
                &[],
                None,
                None,
                &orchestrator,
                &error,
            )
            .expect("capture the same finalized native stop explicitly");
            assert_eq!(capture, explicit);
            capture
        }

        #[test]
        fn memory_failure_classification_binds_the_typed_engine_error_and_one_profile() {
            let runtime = RuntimeConfig::default();
            let profiles = [
                InterpreterConfig::deterministic_from_config(&runtime.execution),
                InterpreterConfig::throughput_from_config(&runtime.execution),
            ]
            .map(|profile| (profile.max_total_memory_bytes, profile.max_heap_objects));
            for (max_bytes, max_heap_objects) in profiles {
                for (requested_bytes, requested_heap_objects) in [
                    (max_bytes + 1, max_heap_objects),
                    (max_bytes, max_heap_objects + 1),
                ] {
                    let error = InterpreterError::MemoryBudgetExceeded {
                        requested_bytes,
                        max_bytes,
                        requested_heap_objects,
                        max_heap_objects,
                    };
                    assert_eq!(
                        engine_failure_reason(&error),
                        Some(EngineFailureReason::MemoryBudgetExceeded {
                            requested_bytes,
                            max_bytes,
                            requested_heap_objects,
                            max_heap_objects,
                        }),
                    );
                    validate_memory_budget(
                        requested_bytes,
                        max_bytes,
                        requested_heap_objects,
                        max_heap_objects,
                        &profiles,
                        &error.to_string(),
                        true,
                    )
                    .unwrap();
                    assert!(
                        engine_failure_reason(&InterpreterError::UncaughtException {
                            value: error.to_string(),
                        })
                        .is_none(),
                        "guest text cannot certify a native resource stop",
                    );
                }
            }
        }

        #[cfg(unix)]
        #[test]
        fn memory_failure_replay_preserves_early_admission_stops_in_both_lanes() {
            use crate::supply_chain::module_resolution_graph::file_resolution::source_graph::{
                GraphOptions, capture,
            };

            on_native_stack(|| {
                for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
                    for byte_stop in [false, true] {
                        let source = "const rows = []; for (let i = 0; i < 100; i++) rows.push({ id: i }); console.log('unreachable');";
                        let mut runtime = RuntimeConfig::default();
                        if byte_stop {
                            runtime.execution.max_total_memory_bytes = Some(1);
                        } else {
                            runtime.execution.max_heap_objects = Some(2);
                        }
                        // A 1-byte total memory limit also caps the engine's
                        // `ModuleReplayLimits::max_graph_bytes` to 1 byte, so
                        // delivered-module replay capture cannot fit an entry
                        // record; test the 1-byte early-admission stop on a
                        // direct script (matching `console_stopped_run`) and
                        // test frozen-module certified failure-prefix replay
                        // on the heap-object admission stop.
                        let _frozen_root = if byte_stop {
                            None
                        } else {
                            Some(tempfile::tempdir().unwrap())
                        };
                        let (config, package, sources, resolved_entry) = if let Some(root) =
                            _frozen_root.as_ref()
                        {
                            let path = root.path().join("app.cjs");
                            std::fs::write(&path, source).unwrap();
                            let graph = capture(root.path(), "app.cjs", GraphOptions::default())
                                .expect("capture frozen memory-admission source");
                            let sources = CapturedModuleSources::capture(&graph).unwrap();
                            let graph_hash = graph.report().input_hash.clone();
                            let config = OrchestratorConfig {
                                force_lane: Some(lane),
                                commonjs_entry: true,
                                ..OrchestratorConfig::default()
                            };
                            let resolver = Arc::new(
                                CapturedEngineResolver::new_with_parser_options(
                                    graph,
                                    &graph_hash,
                                    config.parser_options.clone(),
                                )
                                .expect("admit frozen memory-admission graph"),
                            );
                            let policy = Arc::new(CapabilityPolicyHook::new(
                                [RuntimeCapability::ModuleLoad].into_iter().collect(),
                            ));
                            let context = ResolutionContext::new(
                                "native-memory-admission",
                                "native-memory-admission",
                                &config.policy_id,
                            );
                            let entry = resolver
                                .resolve(&resolver.entry_request(), &context, policy.as_ref())
                                .expect("admit frozen memory-admission entry");
                            let exec_resolver = resolver
                                .execution_replayable_resolver(
                                    root.path(),
                                    policy.as_ref().clone(),
                                    None,
                                )
                                .unwrap();
                            let package = ExtensionPackage {
                                extension_id: "native-memory-admission-replay".into(),
                                source: entry.module.record.source.clone(),
                                source_file: Some(path.display().to_string()),
                                module_root: Some(root.path().display().to_string()),
                                capabilities: vec!["module_load".into(), "builtin".into()],
                                version: "test".into(),
                                metadata: BTreeMap::new(),
                            };
                            (config, package, Some(sources), Some((entry, exec_resolver)))
                        } else {
                            let config = OrchestratorConfig {
                                force_lane: Some(lane),
                                commonjs_entry: false,
                                ..OrchestratorConfig::default()
                            };
                            let package = ExtensionPackage {
                                extension_id: "native-memory-admission-replay".into(),
                                source: source.into(),
                                source_file: None,
                                module_root: None,
                                capabilities: vec!["builtin".into()],
                                version: "test".into(),
                                metadata: BTreeMap::new(),
                            };
                            (config, package, None, None)
                        };
                        let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                            "franken-node.native-memory-replay-test",
                            config.epoch,
                            1,
                            None,
                        )
                        .unwrap();
                        let mut orchestrator =
                            ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                                config.clone(),
                                runtime.clone(),
                                AmbientAuthorityGrant::DenyAll,
                                authority,
                            )
                            .unwrap();
                        let error = match resolved_entry {
                            Some((entry, exec_resolver)) => orchestrator
                                .execute_resolved_entry_with_resolver(
                                    &package,
                                    &entry,
                                    exec_resolver,
                                ),
                            None => orchestrator.execute(&package),
                        }
                        .unwrap_err();
                        assert!(
                            matches!(
                                error.primary_error(),
                                OrchestratorError::Interpreter(
                                    InterpreterError::MemoryBudgetExceeded { .. }
                                )
                            ),
                            "{error}",
                        );
                        let capture = NativeReplayCapture::from_failed_execution(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            None,
                            sources.as_ref(),
                            &orchestrator,
                            &error,
                        )
                        .unwrap();
                        let mut payload = decode_capture(&capture).unwrap();
                        let CapturedAttempt::EngineFailure(failure) = &payload.expected else {
                            panic!("memory admission is an engine stop");
                        };
                        assert!(failure.console_output.is_empty());
                        let context = failure.failure_context.as_ref().unwrap();
                        if byte_stop {
                            assert_eq!(context.instructions_executed, 0);
                        }
                        let replay = reexecute(&capture).unwrap();
                        if byte_stop {
                            assert!(
                                replay.matched && replay.divergences.is_empty(),
                                "{lane:?}, byte stop={byte_stop}: {replay:?}",
                            );
                            assert_eq!(replay.verification_scope, "engine_failure_prefix");
                            assert_eq!(
                                replay.replay_terminal_state,
                                NativeReplayTerminalState::EngineFailure
                            );
                            assert!(
                                replay.terminal_state_match
                                    && replay.console_match
                                    && replay.host_effects_match
                            );
                            assert_eq!(replay.ir3_hash_match, Some(true));
                            assert_eq!(replay.instruction_count_match, Some(true));
                            assert_eq!(replay.nondeterminism_trace_match, Some(true));
                        } else {
                            assert!(
                                replay.satisfies_certified_engine_failure_prefix(),
                                "{lane:?}, byte stop={byte_stop}: {replay:?}",
                            );
                        }
                        assert_eq!(replay.ir4_witness_match, None);
                        assert_eq!(replay.decisions_match, None);

                        let CapturedAttempt::EngineFailure(failure) = &mut payload.expected else {
                            panic!();
                        };
                        failure.failure_context = None;
                        assert!(
                            reexecute(&encode_capture(&payload).unwrap())
                                .unwrap_err()
                                .contains("sealed failure context"),
                        );
                    }
                }
            });
        }

        #[test]
        fn engine_failure_console_replay_preserves_both_limits_and_lanes() {
            on_native_stack(|| {
                for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
                    for byte_stop in [false, true] {
                        let root = tempfile::tempdir().unwrap();
                        let capture =
                            capture_stopped_run(console_stopped_run(root.path(), byte_stop, lane));
                        let payload: NativeReplayPayload =
                            serde_json::from_str(&capture.payload_json).unwrap();
                        let CapturedAttempt::EngineFailure(expected) = &payload.expected else {
                            panic!("console limit must remain a typed engine failure");
                        };
                        assert!(matches!(
                            expected.reason,
                            EngineFailureReason::ConsoleBudgetExceeded { .. }
                        ));
                        assert_eq!(expected.console_output.len(), 1);
                        assert_eq!(expected.console_output[0].message, "before-engine-stop");
                        assert_eq!(payload.host_effect_transcript.len(), 2);
                        assert!(
                            capture.payload_json.len() < 32 * 1024,
                            "the refused oversized message must not enter the retained capture"
                        );
                        for name in ["stopped.cjs", "input.txt", "output.txt"] {
                            std::fs::rename(
                                root.path().join(name),
                                root.path().join(format!("saved-{name}")),
                            )
                            .unwrap();
                        }
                        let outcome = reexecute(&capture).expect("replay native console limit");
                        assert!(outcome.matched, "{lane:?}, bytes={byte_stop}: {outcome:?}");
                        assert_eq!(outcome.verification_scope, "engine_failure_prefix");
                        assert_eq!(
                            outcome.replay_terminal_state,
                            NativeReplayTerminalState::EngineFailure
                        );
                        assert!(
                            outcome.terminal_state_match
                                && outcome.console_match
                                && outcome.host_effects_match
                        );
                        assert_eq!(outcome.ir3_hash_match, Some(true));
                        assert_eq!(outcome.ir4_witness_match, None);
                        assert_eq!(outcome.instruction_count_match, Some(true));
                        assert_eq!(outcome.nondeterminism_trace_match, Some(true));
                        assert_eq!(outcome.exception_value_match, None);
                        assert_eq!(outcome.decisions_match, None);
                        assert!(
                            !root.path().join("output.txt").exists(),
                            "offline replay must not repeat the captured write"
                        );
                        assert_eq!(
                            std::fs::read_to_string(root.path().join("saved-output.txt")).unwrap(),
                            "captured-before-stop",
                        );
                    }
                }
            });
        }

        #[test]
        fn engine_failure_console_payload_refuses_forged_limits_and_nonexhaustion() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = capture_stopped_run(console_stopped_run(
                    root.path(),
                    false,
                    LaneChoice::QuickJs,
                ));
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                for mutate in [
                    (|p: &mut NativeReplayPayload| {
                        let CapturedAttempt::EngineFailure(failure) = &mut p.expected else {
                            panic!()
                        };
                        let EngineFailureReason::ConsoleBudgetExceeded { max_entries, .. } =
                            &mut failure.reason
                        else {
                            panic!()
                        };
                        *max_entries += 1;
                    }) as fn(&mut NativeReplayPayload),
                    |p| {
                        let CapturedAttempt::EngineFailure(failure) = &mut p.expected else {
                            panic!()
                        };
                        let EngineFailureReason::ConsoleBudgetExceeded { max_bytes, .. } =
                            &mut failure.reason
                        else {
                            panic!()
                        };
                        *max_bytes += 1;
                    },
                    |p| {
                        let CapturedAttempt::EngineFailure(failure) = &mut p.expected else {
                            panic!()
                        };
                        let EngineFailureReason::ConsoleBudgetExceeded {
                            entries,
                            max_entries,
                            bytes,
                            max_bytes,
                        } = &mut failure.reason
                        else {
                            panic!()
                        };
                        *entries = *max_entries;
                        *bytes = *max_bytes;
                    },
                    |p| p.runtime.execution.max_console_entries = Some(3),
                    |p| p.runtime.execution.max_console_entries = None,
                ] {
                    let mut changed = original.clone();
                    mutate(&mut changed);
                    let error = changed
                        .validate()
                        .expect_err("unbound or unexceeded console limit");
                    assert!(error.starts_with("captured console"), "{error}");
                    assert!(reexecute(&encode_capture(&changed).unwrap()).is_err());
                }
            });
        }

        #[test]
        fn engine_failure_console_replay_requires_exact_observation_and_complete_effects() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = capture_stopped_run(console_stopped_run(
                    root.path(),
                    false,
                    LaneChoice::QuickJs,
                ));
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                for mutate in [
                    (|f: &mut CapturedEngineFailure| {
                        let EngineFailureReason::ConsoleBudgetExceeded { entries, .. } =
                            &mut f.reason
                        else {
                            panic!()
                        };
                        *entries += 1;
                    }) as fn(&mut CapturedEngineFailure),
                    |f| {
                        let EngineFailureReason::ConsoleBudgetExceeded { bytes, .. } =
                            &mut f.reason
                        else {
                            panic!()
                        };
                        *bytes += 1;
                    },
                    |f| f.diagnostic.push_str(" altered"),
                    |f| f.console_output[0].message.push_str(" altered"),
                ] {
                    let mut changed = original.clone();
                    let CapturedAttempt::EngineFailure(failure) = &mut changed.expected else {
                        panic!()
                    };
                    mutate(failure);
                    // Bypass only the outer hash to exercise the exact native
                    // comparison. An authenticated envelope also rejects edits.
                    let outcome = reexecute(&encode_capture(&changed).unwrap()).unwrap();
                    assert!(!outcome.matched, "{outcome:?}");
                    assert!(outcome.terminal_state_match && outcome.host_effects_match);
                }
                for mutate in [
                    (|p: &mut NativeReplayPayload| {
                        let (request, response) = p.host_effect_transcript.remove(0);
                        assert!(matches!(request, HostIoRequest::FsRead { .. }));
                        assert!(matches!(
                            response,
                            Ok(HostIoResponse::FsRead { bytes }) if bytes == b"captured-before-stop"
                        ));
                    }) as fn(&mut NativeReplayPayload),
                    |p| p.host_effect_transcript.swap(0, 1),
                    |p| {
                        p.host_effect_transcript
                            .push(p.host_effect_transcript[0].clone())
                    },
                ] {
                    let mut changed = original.clone();
                    mutate(&mut changed);
                    assert!(
                        reexecute(&encode_capture(&changed).unwrap()).is_err(),
                        "a repeated console stop cannot excuse a corrupt effect prefix"
                    );
                }
                let mut changed = original;
                changed.package.source =
                    format!("{STOP_PREFIX} throw 'console output budget exceeded';");
                let outcome = reexecute(&encode_capture(&changed).unwrap()).unwrap();
                assert!(!outcome.matched && !outcome.terminal_state_match);
                assert_eq!(
                    outcome.replay_terminal_state,
                    NativeReplayTerminalState::UncaughtException
                );
                assert!(outcome.console_match && outcome.host_effects_match);
            });
        }

        #[test]
        fn engine_failure_console_capture_requires_native_finalization() {
            on_native_stack(|| {
                for wrong_trace in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let (package, config, runtime, orchestrator, mut error) =
                        console_stopped_run(root.path(), false, LaneChoice::QuickJs);
                    let OrchestratorError::Interpreter(InterpreterError::ConsoleBudgetExceeded {
                        entries,
                        max_entries,
                        bytes,
                        max_bytes,
                    }) = error.primary_error()
                    else {
                        panic!()
                    };
                    let unfinalized =
                        OrchestratorError::Interpreter(InterpreterError::ConsoleBudgetExceeded {
                            entries: *entries,
                            max_entries: *max_entries,
                            bytes: *bytes,
                            max_bytes: *max_bytes,
                        });
                    assert!(
                        NativeReplayCapture::from_finalized_failure(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            None,
                            None,
                            &orchestrator,
                            &unfinalized,
                        )
                        .is_err(),
                        "typed console limits alone do not certify cell cleanup"
                    );
                    let OrchestratorError::PostCellFailure(failure) = &mut error else {
                        panic!()
                    };
                    if wrong_trace {
                        failure.cleanup.trace_id.push_str("-different");
                    } else {
                        failure
                            .additional_errors
                            .push(OrchestratorError::Interpreter(InterpreterError::Cancelled));
                    }
                    assert!(
                        NativeReplayCapture::from_finalized_failure(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            None,
                            None,
                            &orchestrator,
                            &error,
                        )
                        .is_err()
                    );
                }
            });
        }

        #[test]
        fn engine_failure_replay_preserves_real_prefix_without_repeating_effects() {
            on_native_stack(|| {
                for budget_stop in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let capture = capture_stop(root.path(), budget_stop);
                    assert_eq!(
                        capture.terminal_state().unwrap(),
                        NativeReplayTerminalState::EngineFailure
                    );
                    let payload: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    assert_eq!(payload.host_effect_transcript.len(), 2);
                    let CapturedAttempt::EngineFailure(expected) = &payload.expected else {
                        panic!("engine stop must not be relabeled as a guest exception");
                    };
                    assert!(!expected.console_output.is_empty());
                    for name in ["stopped.cjs", "input.txt", "output.txt"] {
                        std::fs::rename(
                            root.path().join(name),
                            root.path().join(format!("saved-{name}")),
                        )
                        .unwrap();
                    }
                    let outcome = reexecute(&capture).expect("replay finalized native stop");
                    assert!(outcome.matched, "{outcome:?}");
                    assert_eq!(outcome.verification_scope, "engine_failure_prefix");
                    assert!(
                        outcome.terminal_state_match
                            && outcome.console_match
                            && outcome.host_effects_match
                    );
                    assert_eq!(
                        outcome.replay_terminal_state,
                        NativeReplayTerminalState::EngineFailure
                    );
                    assert_eq!(outcome.ir3_hash_match, Some(true));
                    assert_eq!(outcome.ir4_witness_match, None);
                    assert_eq!(outcome.instruction_count_match, Some(true));
                    assert_eq!(outcome.nondeterminism_trace_match, Some(true));
                    assert_eq!(outcome.exception_value_match, None);
                    assert_eq!(outcome.decisions_match, None);
                    assert!(outcome.module_load_disabled);
                    assert!(!root.path().join("output.txt").exists());
                    assert_eq!(
                        std::fs::read_to_string(root.path().join("saved-output.txt")).unwrap(),
                        "captured-before-stop"
                    );
                }
            });
        }

        #[test]
        fn engine_failure_replay_requires_exact_reason_and_native_diagnostic() {
            on_native_stack(|| {
                for budget_stop in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let capture = capture_stop(root.path(), budget_stop);
                    let original: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    for change_reason in [false, true] {
                        let mut changed = original.clone();
                        let CapturedAttempt::EngineFailure(expected) = &mut changed.expected else {
                            panic!()
                        };
                        if change_reason {
                            expected.reason = EngineFailureReason::CapabilityDenied {
                                capability: "fs_write".into(),
                            };
                            expected.diagnostic = "capability denied: fs_write".into();
                        } else {
                            expected.diagnostic.push_str(" altered");
                        }
                        // Rehash to test execution comparison independently of
                        // the enclosing signature, which would also reject it.
                        let replay = reexecute(&encode_capture(&changed).unwrap());
                        if !change_reason && !budget_stop {
                            assert!(replay.unwrap_err().contains("exact native diagnostic"));
                            continue;
                        }
                        let outcome = replay.unwrap();
                        assert!(!outcome.matched);
                        assert!(outcome.terminal_state_match && outcome.host_effects_match);
                        assert!(
                            outcome.divergences.iter().any(|detail| detail.contains(
                                if change_reason {
                                    "engine failure reason"
                                } else {
                                    "diagnostic"
                                }
                            )),
                            "{outcome:?}"
                        );
                    }
                }
            });
        }

        #[test]
        fn engine_failure_replay_never_confuses_completion_guest_throw_or_another_stop() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = capture_stop(root.path(), true);
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                for ending in [
                    "42;",
                    "throw 'instruction budget exhausted';",
                    "process.env.MISSING;",
                ] {
                    let mut changed = original.clone();
                    changed.package.source = format!("{STOP_PREFIX} {ending}");
                    let outcome = reexecute(&encode_capture(&changed).unwrap()).unwrap();
                    assert!(!outcome.matched, "{ending}: {outcome:?}");
                    assert!(outcome.console_match && outcome.host_effects_match);
                    assert_eq!(outcome.exception_value_match, None);
                    assert_eq!(
                        outcome.terminal_state_match,
                        ending == "process.env.MISSING;"
                    );
                }
            });
        }

        #[test]
        fn engine_failure_replay_refuses_missing_reordered_and_unused_effects() {
            on_native_stack(|| {
                for budget_stop in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let capture = capture_stop(root.path(), budget_stop);
                    let original: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    for mutate in [
                        (|p: &mut NativeReplayPayload| {
                            let (request, response) = p.host_effect_transcript.remove(0);
                            assert!(matches!(request, HostIoRequest::FsRead { .. }));
                            assert!(matches!(
                                response,
                                Ok(HostIoResponse::FsRead { bytes }) if bytes == b"captured-before-stop"
                            ));
                        }) as fn(&mut NativeReplayPayload),
                        |p| p.host_effect_transcript.swap(0, 1),
                        |p| p.host_effect_transcript.clear(),
                        |p| {
                            p.host_effect_transcript
                                .push(p.host_effect_transcript[0].clone())
                        },
                    ] {
                        let mut changed = original.clone();
                        mutate(&mut changed);
                        assert!(
                            reexecute(&encode_capture(&changed).unwrap()).is_err(),
                            "a matching stop cannot excuse an uncertified recorder boundary"
                        );
                    }
                }
            });
        }

        #[test]
        fn engine_failure_capture_rejects_uncertified_cleanup_and_wrong_trace() {
            on_native_stack(|| {
                for wrong_trace in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let (package, config, runtime, orchestrator, mut error) =
                        stopped_run(root.path(), false);
                    let OrchestratorError::PostCellFailure(failure) = &mut error else {
                        panic!("native stop must carry finalized cell evidence");
                    };
                    if wrong_trace {
                        failure.cleanup.trace_id.push_str("-different");
                    } else {
                        failure
                            .additional_errors
                            .push(OrchestratorError::Interpreter(InterpreterError::Cancelled));
                    }
                    assert!(
                        NativeReplayCapture::from_finalized_failure(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            None,
                            None,
                            &orchestrator,
                            &error,
                        )
                        .is_err()
                    );
                }
            });
        }

        #[test]
        fn engine_failure_capture_rejects_another_error_under_genuine_cell_cleanup() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let (package, config, runtime, orchestrator, mut error) =
                    stopped_run(root.path(), true);
                let OrchestratorError::PostCellFailure(failure) = &mut error else {
                    panic!("native stop must retain its finalized cell");
                };
                failure.primary_error = Box::new(OrchestratorError::Interpreter(
                    InterpreterError::CapabilityDenied {
                        capability: "fs:write:confidentiality".into(),
                    },
                ));
                let refusal = NativeReplayCapture::from_finalized_failure(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    None,
                    None,
                    &orchestrator,
                    &error,
                )
                .expect_err("genuine cleanup cannot certify a substituted interpreter error");
                assert!(
                    refusal.contains("exact terminal interpreter error"),
                    "{refusal}"
                );
            });
        }

        #[cfg(unix)]
        #[test]
        fn exact_denial_replay_and_counterfactual_preserve_frozen_sources_and_inputs() {
            on_native_stack(|| {
                let workspace = tempfile::tempdir().unwrap();
                let root = workspace.path().join("original");
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("input.txt"), "captured-before-denial").unwrap();
                // This is an actual unknown-hostcall gate refusal. Its spelling
                // deliberately resembles an IFC refusal: even sealed, genuinely
                // executed evidence must never relabel it as a proved flow.
                let source = concat!(
                    "const fs = require('fs'); ",
                    "const value = fs.readFileSync('input.txt', 'utf8'); ",
                    "console.log(value); ",
                    "'hostcall<\"fs:write:confidentiality\"> public';",
                );
                let capture = record_frozen_attempt(
                    &root,
                    source,
                    ["module_load", "builtin", "fs_read", "fs_write", "timer"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    Arc::new(SandboxedHostIo::with_root(&root).unwrap()),
                    NativeReplayTerminalState::EngineFailure,
                );
                let original = decode_capture(&capture).unwrap();
                let CapturedAttempt::EngineFailure(failure) = &original.expected else {
                    panic!("a denied hostcall remains an engine failure");
                };
                assert_eq!(
                    failure.reason,
                    EngineFailureReason::CapabilityDenied {
                        capability: "fs:write:confidentiality".into(),
                    },
                );
                assert_eq!(
                    failure.diagnostic,
                    "capability denied: fs:write:confidentiality"
                );
                assert!(failure.failure_context.is_some());
                assert_eq!(original.host_effect_transcript.len(), 1);
                assert_eq!(failure.console_output.len(), 1);
                assert_eq!(failure.console_output[0].message, "captured-before-denial");

                std::fs::rename(&root, workspace.path().join("retired")).unwrap();
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("app.cjs"), "throw 'LIVE_SOURCE_MUST_NOT_RUN';").unwrap();
                std::fs::write(root.join("input.txt"), "LIVE_INPUT_MUST_NOT_BE_READ").unwrap();
                let replay = reexecute(&capture).unwrap();
                assert!(
                    replay.satisfies_certified_engine_failure_prefix(),
                    "{replay:?}"
                );
                assert!(!replay.satisfies_policy_equivalence());
                assert_eq!(replay.ir4_witness_match, None);
                let restricted = counterfactual(&capture, &["fs_read".into()]).unwrap();
                assert!(
                    restricted
                        .baseline
                        .satisfies_certified_engine_failure_prefix()
                );
                assert_eq!(
                    restricted.terminal_state,
                    NativeReplayTerminalState::EngineFailure
                );
                assert_eq!(restricted.captured_host_effects, 1);
                assert_eq!(restricted.consumed_host_effects, 0);
                assert_eq!(restricted.unused_original_host_effects, 1);
                assert!(restricted.console_output.is_empty());
                assert_eq!(
                    std::fs::read_to_string(root.join("input.txt")).unwrap(),
                    "LIVE_INPUT_MUST_NOT_BE_READ",
                );

                let mut missing_context = original.clone();
                let CapturedAttempt::EngineFailure(failure) = &mut missing_context.expected else {
                    panic!();
                };
                failure.failure_context = None;
                assert!(
                    reexecute(&encode_capture(&missing_context).unwrap())
                        .unwrap_err()
                        .contains("sealed failure context"),
                );
                let mut changed_context = original;
                let CapturedAttempt::EngineFailure(failure) = &mut changed_context.expected else {
                    panic!();
                };
                failure
                    .failure_context
                    .as_mut()
                    .unwrap()
                    .instructions_executed += 1;
                let changed = encode_capture(&changed_context).unwrap();
                assert!(!reexecute(&changed).unwrap().matched);
                assert!(counterfactual(&changed, &["fs_read".into()]).is_err());
            });
        }

        #[test]
        fn engine_failure_capture_never_infers_certification_from_diagnostic_text() {
            assert!(engine_failure_reason(&InterpreterError::Cancelled).is_none());
            for value in [
                "capability denied: env_read",
                "capability denied: fs:write:confidentiality",
                "instruction budget exhausted",
                "wrapper_timeout",
            ] {
                assert!(
                    engine_failure_reason(&InterpreterError::UncaughtException {
                        value: value.into()
                    })
                    .is_none()
                );
            }
            assert_eq!(
                engine_failure_reason(&InterpreterError::CapabilityDenied {
                    capability: "env_read".into()
                }),
                Some(EngineFailureReason::CapabilityDenied {
                    capability: "env_read".into()
                })
            );
            for capability in ["env_read", "fs:write:confidentiality", "console:future"] {
                let error = InterpreterError::CapabilityDenied {
                    capability: capability.into(),
                };
                validate_denied_capability(capability, &error.to_string(), true).unwrap();
                assert_eq!(
                    engine_failure_reason(&error),
                    Some(EngineFailureReason::CapabilityDenied {
                        capability: capability.into(),
                    }),
                    "even a confidentiality-shaped tag remains an exact capability denial",
                );
            }
            for error in [
                InterpreterError::ModuleLoweringFailed {
                    specifier: "./malicious.cjs".into(),
                    error: "unauthorized flow: Secret -> Internal".into(),
                },
                InterpreterError::TypeError {
                    expected: "capability denied: fs:write:confidentiality".into(),
                    got: "guest text".into(),
                },
                InterpreterError::InternalError {
                    details: "capability denied: fs:write:confidentiality".into(),
                },
            ] {
                assert!(engine_failure_reason(&error).is_none());
            }
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let (package, config, runtime, orchestrator, _) = stopped_run(root.path(), false);
                for error in [
                    OrchestratorError::Interpreter(InterpreterError::Cancelled),
                    OrchestratorError::Interpreter(InterpreterError::CapabilityDenied {
                        capability: "env_read".into(),
                    }),
                    OrchestratorError::Interpreter(InterpreterError::UncaughtException {
                        value: "instruction budget exhausted".into(),
                    }),
                ] {
                    assert!(
                        NativeReplayCapture::from_finalized_failure(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            None,
                            None,
                            &orchestrator,
                            &error,
                        )
                        .is_err(),
                        "a previous finalized attempt does not certify an unrelated error"
                    );
                }
            });
        }

        #[test]
        fn engine_failure_payload_preflight_refuses_unbound_limits_and_module_authority() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = capture_stop(root.path(), true);
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                for mutate in [
                    (|f: &mut CapturedEngineFailure| f.trace_id.clear())
                        as fn(&mut CapturedEngineFailure),
                    |f| f.diagnostic.clear(),
                    |f| f.diagnostic = "x".repeat(4097),
                    |f| {
                        f.reason = EngineFailureReason::CapabilityDenied {
                            capability: "unknown_capability".into(),
                        };
                        f.diagnostic = "capability denied: unknown_capability".into();
                        f.failure_context = None;
                    },
                    |f| {
                        f.reason = EngineFailureReason::CapabilityDenied {
                            capability: "module_load".into(),
                        };
                        f.diagnostic = "capability denied: module_load".into();
                    },
                    |f| f.reason = EngineFailureReason::InstructionBudgetExhausted { budget: 7 },
                ] {
                    let mut changed = original.clone();
                    let CapturedAttempt::EngineFailure(failure) = &mut changed.expected else {
                        panic!()
                    };
                    mutate(failure);
                    assert!(changed.validate().is_err());
                    assert!(reexecute(&encode_capture(&changed).unwrap()).is_err());
                }
            });
        }

        fn record_with_inputs(
            root: &Path,
            source: &str,
            ambient_authority: AmbientAuthorityGrant,
            process_argv: &[String],
            config: &OrchestratorConfig,
        ) -> NativeReplayCapture {
            let runtime = RuntimeConfig::default();
            let path = root.join("app.cjs");
            std::fs::write(&path, source).expect("write original entry");
            let package = ExtensionPackage {
                extension_id: "native-replay-regression".to_string(),
                source: source.to_string(),
                source_file: Some(path.display().to_string()),
                module_root: Some(root.display().to_string()),
                // ModuleLoad is present in every normal product profile. Its
                // absence during replay must not alter this builtin-only run.
                capabilities: ["module_load", "fs_read", "fs_write", "builtin", "timer"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                version: "test".to_string(),
                metadata: BTreeMap::new(),
            };
            let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                "franken-node.native-replay-test",
                config.epoch,
                1,
                None,
            )
            .expect("runtime authority");
            let mut orchestrator =
                ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                    config.clone(),
                    runtime.clone(),
                    ambient_authority,
                    authority,
                )
                .expect("native recorder");
            orchestrator.set_process_argv(process_argv.to_vec());
            orchestrator.set_host_io(
                Arc::new(SandboxedHostIo::with_root(root).expect("real filesystem provider")),
                Some(Arc::new(InMemoryHostIoTranscript::recording())),
            );
            match orchestrator.execute(&package) {
                Ok(result) => NativeReplayCapture::from_execution(
                    &package,
                    config,
                    &runtime,
                    ambient_authority,
                    process_argv,
                    None,
                    None,
                    &result,
                ),
                Err(error) => NativeReplayCapture::from_failed_execution(
                    &package,
                    config,
                    &runtime,
                    ambient_authority,
                    process_argv,
                    None,
                    None,
                    &orchestrator,
                    &error,
                ),
            }
            .expect("capture actual native result")
        }

        #[cfg(unix)]
        fn process_provider(
            root: &Path,
            ceiling: Option<&EffectiveCapabilityCeiling>,
        ) -> Arc<CapturingProcessSpawnProvider> {
            let mut policy =
                ProcessSpawnPolicy::jailed(root).expect("jailed native process policy");
            for (alias, candidates) in [
                ("mark", ["/usr/bin/touch", "/bin/touch"]),
                ("emit", ["/usr/bin/printf", "/bin/printf"]),
                ("shell", ["/usr/bin/sh", "/bin/sh"]),
            ] {
                let executable = candidates
                    .iter()
                    .map(Path::new)
                    .find(|path| path.is_file())
                    .expect("standard Unix fixture executable");
                policy
                    .authorize_trusted_system_alias(alias, executable)
                    .expect("authorize exact fixture executable");
            }
            policy.allow_shell = true;
            policy.shell_executable_alias = Some("shell".to_string());
            let provider: Arc<dyn ProcessSpawnProvider> =
                Arc::new(NativeProcessSpawn::new(policy).expect("native process provider"));
            let provider = match ceiling {
                Some(ceiling) => Arc::new(
                    crate::ops::engine_dispatcher::PublisherAuthorityProcessSpawn::new(
                        provider,
                        ceiling.clone(),
                    )
                    .expect("enforceable publisher process ceiling"),
                ) as Arc<dyn ProcessSpawnProvider>,
                None => provider,
            };
            Arc::new(CapturingProcessSpawnProvider::new(provider))
        }

        #[cfg(unix)]
        fn record_process(root: &Path, source: &str) -> NativeReplayCapture {
            record_process_under_ceiling(root, source, None)
        }

        #[cfg(unix)]
        fn record_process_under_ceiling(
            root: &Path,
            source: &str,
            ceiling: Option<&EffectiveCapabilityCeiling>,
        ) -> NativeReplayCapture {
            let config = OrchestratorConfig {
                commonjs_entry: false,
                ..OrchestratorConfig::default()
            };
            let runtime = RuntimeConfig::default();
            let path = root.join("process.cjs");
            std::fs::write(&path, source).expect("write original process source");
            let package = ExtensionPackage {
                extension_id: "native-process-replay-regression".to_string(),
                source: source.to_string(),
                source_file: Some(path.display().to_string()),
                module_root: Some(root.display().to_string()),
                capabilities: [
                    "module_load",
                    "process_spawn",
                    "builtin",
                    "fs_read",
                    "fs_write",
                    "timer",
                ]
                .into_iter()
                .map(str::to_string)
                .collect(),
                version: "test".to_string(),
                metadata: BTreeMap::new(),
            };
            let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                "franken-node.native-process-replay-test",
                config.epoch,
                1,
                None,
            )
            .expect("runtime-owned test evidence authority");
            let mut orchestrator =
                ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                    config.clone(),
                    runtime.clone(),
                    AmbientAuthorityGrant::DenyAll,
                    authority,
                )
                .expect("native process recorder");
            orchestrator.set_host_io(
                Arc::new(SandboxedHostIo::with_root(root).expect("live bounded host I/O")),
                Some(Arc::new(InMemoryHostIoTranscript::recording())),
            );
            let provider = process_provider(root, ceiling);
            let expires_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("test clock")
                .as_millis();
            let expires_at = u64::try_from(expires_at)
                .expect("test time fits")
                .saturating_add(600_000);
            orchestrator.set_process_spawn(
                provider.clone(),
                Arc::new(InMemoryHostEffectJournal::recording()),
                ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at),
            );
            let capture = match orchestrator.execute(&package) {
                Ok(result) => NativeReplayCapture::from_execution(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    Some(provider.as_ref()),
                    None,
                    &result,
                ),
                Err(error) => NativeReplayCapture::from_failed_execution(
                    &package,
                    &config,
                    &runtime,
                    AmbientAuthorityGrant::DenyAll,
                    &[],
                    Some(provider.as_ref()),
                    None,
                    &orchestrator,
                    &error,
                )
                .map_err(|capture_error| {
                    format!(
                        "native process execution failed: {error}; replay capture refused: {capture_error}"
                    )
                }),
            }
            .expect("capture real process execution");
            match ceiling {
                Some(ceiling) => capture
                    .with_capability_ceiling(ceiling)
                    .expect("bind the exact enforced publisher process ceiling"),
                None => capture,
            }
        }

        #[test]
        #[cfg(unix)]
        fn scoped_process_reexecution_preserves_quota_without_repeating_live_effects() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let admitted = root.path().join("admitted-child-marker");
                let denied = root.path().join("denied-child-marker");
                let admitted_json = serde_json::to_string(&admitted.display().to_string()).unwrap();
                let denied_json = serde_json::to_string(&denied.display().to_string()).unwrap();
                let source = format!(
                    "const cp = require('child_process'); cp.execFileSync('mark', [{admitted_json}]); try {{ cp.execFileSync('mark', [{denied_json}]); console.log('quota-bypassed'); }} catch (error) {{ console.log('quota-enforced'); }}",
                );
                let ceiling = scoped_process_ceiling(1);
                let capture = record_frozen_attempt_with_process(
                    root.path(),
                    &source,
                    [
                        "module_load",
                        "process_spawn",
                        "builtin",
                        "fs_read",
                        "fs_write",
                        "timer",
                    ]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                    Arc::new(
                        SandboxedHostIo::with_root(root.path()).expect("live bounded host I/O"),
                    ),
                    NativeReplayTerminalState::Completed,
                    RuntimeConfig::default(),
                    Some(process_provider(root.path(), Some(&ceiling))),
                )
                .with_capability_ceiling(&ceiling)
                .expect("bind the exact enforced publisher process ceiling");
                assert!(
                    admitted.is_file(),
                    "an admitted child performs its real effect"
                );
                assert!(
                    !denied.exists(),
                    "exhaustion prevents a second child effect"
                );
                let payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let process = payload.process.as_ref().unwrap();
                assert!(process.journal.iter().any(|entry| matches!(entry,
                    HostEffectJournalEntry::ProcessSpawn { outcome, .. }
                        if *outcome == process_quota_denial()
                )));
                std::fs::rename(&admitted, root.path().join("saved-admitted-marker")).unwrap();
                std::fs::rename(
                    root.path().join("app.cjs"),
                    root.path().join("saved-app.cjs"),
                )
                .unwrap();
                for _ in 0..2 {
                    let outcome = reexecute(&capture).expect("offline scoped process replay");
                    assert!(outcome.satisfies_policy_equivalence(), "{outcome:?}");
                    assert!(!admitted.exists());
                    assert!(!denied.exists());
                }
                let mut weakened = payload.clone();
                weakened
                    .capability_ceiling
                    .as_mut()
                    .unwrap()
                    .max_calls_per_epoch
                    .insert("process_spawn".into(), 2);
                let error = reexecute(&encode_capture(&weakened).unwrap()).unwrap_err();
                assert!(error.contains("invocation policy"), "{error}");
                let mut stripped = payload.clone();
                stripped.capability_ceiling = None;
                let stripped_capture = encode_capture(&stripped).unwrap();
                assert_eq!(
                    stripped_capture.schema_version,
                    NATIVE_REPLAY_CAPTURE_SCHEMA
                );
                let error = reexecute(&stripped_capture)
                    .expect_err("process-only denials cannot downgrade publisher authority");
                assert!(
                    error.contains("require the captured publisher ceiling"),
                    "{error}"
                );
                for replacement in [
                    ProcessSpawnError::Io {
                        operation: "fixture".into(),
                        detail: "provider failure cannot replace an exhausted refusal".into(),
                    },
                    ProcessSpawnError::FlowPolicyBlocked,
                ] {
                    let mut forged = payload.clone();
                    for entry in &mut forged.process.as_mut().unwrap().journal {
                        if let HostEffectJournalEntry::ProcessSpawn { outcome, .. } = entry
                            && *outcome == process_quota_denial()
                        {
                            *outcome = Err(replacement.clone());
                        }
                    }
                    reexecute(&encode_capture(&forged).unwrap())
                        .expect_err("typed provider/IFC errors cannot evade the publisher quota");
                }
                assert!(!admitted.exists());
                assert!(!denied.exists());
            });
        }

        #[test]
        #[cfg(unix)]
        fn process_reexecution_preserves_success_and_exception_without_repeating_live_effects() {
            on_native_stack(|| {
                for throws in [false, true] {
                    let root = tempfile::tempdir().expect("native process replay root");
                    let marker = root.path().join("process-marker");
                    let marker_json = serde_json::to_string(&marker.display().to_string()).unwrap();
                    let source = format!(
                        "const cp = require('child_process'); const fs = require('fs'); cp.execFileSync('mark', [{marker_json}]); fs.writeFileSync('host-marker.txt', 'captured-host-output'); console.log(cp.execFileSync('emit', ['captured-process-output'], {{ encoding: 'utf8' }})); {}",
                        if throws {
                            "throw 'captured-process-failure';"
                        } else {
                            ""
                        },
                    );
                    let capture = record_process(root.path(), &source);
                    assert!(
                        marker.is_file(),
                        "the original child really performed its effect"
                    );
                    std::fs::rename(&marker, root.path().join("saved-process-marker")).unwrap();
                    std::fs::rename(
                        root.path().join("host-marker.txt"),
                        root.path().join("saved-host-marker.txt"),
                    )
                    .unwrap();
                    std::fs::rename(
                        root.path().join("process.cjs"),
                        root.path().join("saved-process.cjs"),
                    )
                    .unwrap();
                    let payload: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    assert_eq!(
                        payload.host_io_exception_provenance,
                        HostIoExceptionProvenance::ProviderInternal,
                        "the exact bounded I/O source preserves the original provider's floor"
                    );
                    let process = payload.process.as_ref().expect("ordered process capture");
                    let transcript = &payload.host_effect_transcript;
                    let (first, rest) = transcript.split_first().expect("captured file write");
                    process.validate(transcript).unwrap();
                    let mut extra = transcript.clone();
                    extra.push(first.clone());
                    let mut changed = transcript.clone();
                    changed[0].1 = Err(HostIoError::Denied {
                        reason: "changed".into(),
                    });
                    for different in [rest, extra.as_slice(), changed.as_slice()] {
                        assert_eq!(
                            process.validate(different).unwrap_err(),
                            "native replay global journal disagrees with its host-I/O transcript"
                        );
                    }
                    assert!(
                        process.journal.iter().any(|entry| matches!(
                            entry,
                            HostEffectJournalEntry::ProcessSpawn { .. }
                        ))
                    );
                    assert!(process.preparation.iter().any(|entry| matches!(entry,
                        CapturedProcessPreparation::Prepare { request: original, outcome: Ok(prepared) } if original != prepared
                    )), "record the actual alias-to-executable preparation");
                    let outcome =
                        reexecute(&capture).expect("replay with expired process authority");
                    assert!(outcome.matched, "{outcome:?}");
                    assert!(outcome.host_effects_match);
                    assert!(outcome.console_match);
                    assert_eq!(
                        outcome.captured_terminal_state,
                        if throws {
                            NativeReplayTerminalState::UncaughtException
                        } else {
                            NativeReplayTerminalState::Completed
                        }
                    );
                    assert!(
                        !marker.exists(),
                        "replay must never spawn the marker writer"
                    );
                    assert!(
                        !root.path().join("host-marker.txt").exists(),
                        "ordered process replay must not repeat interleaved filesystem effects"
                    );
                    assert!(
                        !root.path().join("process.cjs").exists(),
                        "source comes from the capture"
                    );
                    assert!(root.path().join("saved-process-marker").exists());
                }
            });
        }

        #[test]
        #[cfg(unix)]
        fn process_reexecution_uses_captured_shell_preparation_and_policy_denials() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = record_process(
                    root.path(),
                    "const cp = require('child_process'); const out = cp.execSync('printf shell-output', { encoding: 'utf8' }); console.log(out); try { cp.execFileSync(out ? 'unapproved-command' : 'printf', [], { encoding: 'utf8' }); } catch (error) { console.log('expected-policy-denial'); }",
                );
                let payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let CapturedAttempt::Completed(completed) = &payload.expected else {
                    panic!(
                        "shell and caught policy denial must complete: {:?}",
                        payload.expected
                    );
                };
                assert_eq!(
                    completed
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect::<Vec<_>>(),
                    ["shell-output", "expected-policy-denial"]
                );
                let process = payload.process.as_ref().unwrap();
                assert!(
                    process.preparation.iter().any(|entry| matches!(
                        entry,
                        CapturedProcessPreparation::Prepare {
                            request,
                            outcome: Ok(prepared),
                        } if request != prepared
                    )),
                    "capture the actual shell executable selection"
                );
                assert!(
                    process.preparation.iter().all(|entry| match entry {
                        CapturedProcessPreparation::Preflight { outcome, .. } => outcome.is_ok(),
                        CapturedProcessPreparation::Prepare { outcome, .. } => outcome.is_ok(),
                    }),
                    "IFC must refuse the tainted request before provider preparation"
                );
                assert!(
                    process.journal.iter().any(|entry| matches!(
                        entry,
                        HostEffectJournalEntry::ProcessSpawn {
                            outcome: Err(ProcessSpawnError::FlowPolicyBlocked),
                            ..
                        }
                    )),
                    "preserve the exact IFC refusal: {:?}",
                    process.journal
                );
                let outcome =
                    reexecute(&capture).expect("replay exact signed shell selection and denial");
                assert!(outcome.matched, "{outcome:?}");
                assert!(outcome.host_effects_match && outcome.console_match);

                // Use a clean request to exercise the provider's preparation
                // refusal too. Child output in the original scenario taints
                // the later request, so that scenario cannot prove this phase.
                let denied_root = tempfile::tempdir().unwrap();
                let denied_capture = record_process(
                    denied_root.path(),
                    "const cp = require('child_process'); try { cp.execFileSync('unapproved-command', [], { encoding: 'utf8' }); } catch (error) { console.log('expected-policy-denial'); }",
                );
                let denied_payload: NativeReplayPayload =
                    serde_json::from_str(&denied_capture.payload_json).unwrap();
                let CapturedAttempt::Completed(denied_completed) = &denied_payload.expected else {
                    panic!(
                        "caught preparation refusal must complete: {:?}",
                        denied_payload.expected
                    );
                };
                assert_eq!(
                    denied_completed
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect::<Vec<_>>(),
                    ["expected-policy-denial"]
                );
                let denied_process = denied_payload.process.as_ref().unwrap();
                let (denied_request, denied_error) = denied_process
                    .preparation
                    .iter()
                    .find_map(|entry| match entry {
                        CapturedProcessPreparation::Prepare {
                            request,
                            outcome: Err(error @ ProcessSpawnError::PolicyViolation { code, .. }),
                        } if code == "executable_alias_denied" => Some((request, error)),
                        _ => None,
                    })
                    .expect("the clean request must reach executable-alias preparation policy");
                assert!(
                    denied_process.journal.iter().any(|entry| matches!(
                        entry,
                        HostEffectJournalEntry::ProcessSpawn {
                            request,
                            outcome: Err(error),
                        } if request == denied_request && error == denied_error
                    )),
                    "journal the exact preparation request and typed refusal"
                );
                let denied_outcome = reexecute(&denied_capture)
                    .expect("replay the exact executable-alias preparation refusal");
                assert!(denied_outcome.matched, "{denied_outcome:?}");
                assert!(denied_outcome.host_effects_match && denied_outcome.console_match);
            });
        }

        #[test]
        #[cfg(unix)]
        fn process_reexecution_rejects_unknown_preparation_even_when_guest_catches_error() {
            on_native_stack(|| {
                for throws in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let source = format!(
                        "const cp = require('child_process'); try {{ cp.execFileSync('emit', ['original'], {{ encoding: 'utf8' }}); }} catch (error) {{ }} console.log('after-attempt'); {}",
                        if throws {
                            "throw 'captured-failure';"
                        } else {
                            ""
                        },
                    );
                    let capture = record_process(root.path(), &source);
                    let original =
                        reexecute(&capture).expect("untampered process preparation must replay");
                    assert!(original.matched, "{original:?}");
                    assert!(original.host_effects_match);
                    assert!(original.console_match);
                    assert_eq!(
                        original.captured_terminal_state,
                        if throws {
                            NativeReplayTerminalState::UncaughtException
                        } else {
                            NativeReplayTerminalState::Completed
                        }
                    );
                    for missing_preflight in [false, true] {
                        let mut payload: NativeReplayPayload =
                            serde_json::from_str(&capture.payload_json).unwrap();
                        let process = payload.process.as_mut().unwrap();
                        process
                            .preparation
                            .retain(|entry| entry.is_preflight() != missing_preflight);
                        // In the preflight case, neither the guest-visible
                        // terminal state nor a leftover journal entry can
                        // reveal the swallowed denial. The replay diagnostic
                        // must still refuse to certify this incomplete input.
                        process.journal.clear();
                        payload.validate().expect("bounded but incomplete capture");
                        let changed = encode_capture(&payload).unwrap();
                        let error = reexecute(&changed)
                            .expect_err("guest catch cannot hide missing preparation");
                        assert!(error.contains("even if the guest caught"), "{error}");
                    }
                }
            });
        }

        #[test]
        #[cfg(unix)]
        fn process_reexecution_enforces_global_effect_order_and_unused_suffix() {
            on_native_stack(|| {
                for throws in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let source = format!(
                        "const cp = require('child_process'); const fs = require('fs'); console.log(cp.execFileSync('emit', ['first'], {{ encoding: 'utf8' }})); fs.writeFileSync('between.txt', 'between'); console.log(cp.execFileSync('emit', ['second'], {{ encoding: 'utf8' }})); {}",
                        if throws {
                            "throw 'ordered-failure';"
                        } else {
                            ""
                        },
                    );
                    let capture = record_process(root.path(), &source);
                    let mut reordered: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    let journal = &mut reordered.process.as_mut().unwrap().journal;
                    assert!(matches!(
                        journal[0],
                        HostEffectJournalEntry::ProcessSpawn { .. }
                    ));
                    assert!(matches!(journal[1], HostEffectJournalEntry::HostIo { .. }));
                    journal.swap(0, 1);
                    reordered
                        .validate()
                        .expect("internally consistent cross-family reordering");
                    reexecute(&encode_capture(&reordered).unwrap()).expect_err(
                        "process/filesystem order is authoritative even in a failed prefix",
                    );
                    let mut trailing: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).unwrap();
                    let journal = &mut trailing.process.as_mut().unwrap().journal;
                    journal.push(journal[0].clone());
                    trailing
                        .validate()
                        .expect("internally consistent unused process suffix");
                    reexecute(&encode_capture(&trailing).unwrap()).expect_err(
                        "unused process outcomes cannot certify success or a failed prefix",
                    );
                }
            });
        }

        #[test]
        #[cfg(unix)]
        fn process_capture_rejects_missing_authority_conflicting_preparation_and_unjournaled_preflight()
         {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = record_process(
                    root.path(),
                    "const cp = require('child_process'); console.log(cp.execFileSync('emit', ['capture'], { encoding: 'utf8' }));",
                );
                let mut missing: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                missing.process = None;
                assert!(
                    missing
                        .validate()
                        .unwrap_err()
                        .contains("exact preparation")
                );
                let mut duplicated: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let process = duplicated.process.as_mut().unwrap();
                process.preparation.push(process.preparation[0].clone());
                assert!(
                    duplicated
                        .validate()
                        .unwrap_err()
                        .contains("repeats a request")
                );
                let payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                let mut request = payload.process.as_ref().unwrap().preparation[0]
                    .request()
                    .clone();
                let ProcessSpawnRequest::Run { launch, .. } = &mut request else {
                    panic!("execFileSync request")
                };
                launch.argv = vec!["x".repeat(MAX_PROCESS_PREPARATION_BYTES + 1)];
                let provider = process_provider(root.path(), None);
                assert!(provider.preflight_request(&request).is_err());
                let preparation = provider
                    .snapshot()
                    .expect("preflight leaves capture state untouched");
                assert!(preparation.is_empty());
                let process = payload.process.as_ref().unwrap();
                let replay = CapturedReplayProcessProvider::new(
                    process.preparation.clone(),
                    payload.host_io_exception_provenance,
                );
                assert_eq!(
                    replay.preflight_request(&request),
                    Err(ProcessSpawnError::Denied {
                        reason: String::new()
                    }),
                    "unknown inputs are refused without allocating a diagnostic"
                );
                let (known_request, known_outcome) = process
                    .preparation
                    .iter()
                    .find_map(|entry| {
                        if let CapturedProcessPreparation::Prepare { request, outcome } = entry {
                            Some((request, outcome))
                        } else {
                            None
                        }
                    })
                    .expect("captured original request preparation");
                assert_eq!(replay.preflight_request(known_request), Ok(()));
                assert_eq!(
                    replay.prepare_request(known_request),
                    *known_outcome,
                    "the diagnostic flag must not change later deterministic provider answers"
                );
                assert!(
                    replay.verify().is_err(),
                    "an unobserved denial is not replay evidence"
                );
                assert!(
                    provider.state.lock().unwrap().entries.is_empty(),
                    "oversized preflight must not allocate retained capture entries"
                );
            });
        }

        #[test]
        fn process_capture_rejects_unknown_exception_provenance_provider() {
            on_native_stack(|| {
                let unknown_provider = Arc::new(CapturingProcessSpawnProvider::new(Arc::new(
                    frankenengine_extension_host::process_spawn::DenyAllProcessSpawn,
                )));
                assert_eq!(
                    unknown_provider.exception_provenance(),
                    HostIoExceptionProvenance::Unknown
                );

                for throws in [false, true] {
                    let config = OrchestratorConfig {
                        commonjs_entry: false,
                        ..OrchestratorConfig::default()
                    };
                    let runtime = RuntimeConfig::default();
                    let package = ExtensionPackage {
                        extension_id: "native-unknown-process-provenance-capture".to_string(),
                        source: if throws {
                            "throw new Error('boom');".to_string()
                        } else {
                            "console.log('ok');".to_string()
                        },
                        source_file: None,
                        module_root: None,
                        capabilities: vec!["process_spawn".to_string(), "builtin".to_string()],
                        version: "test".to_string(),
                        metadata: BTreeMap::new(),
                    };
                    let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
                        "franken-node.native-unknown-process-provenance-test",
                        config.epoch,
                        1,
                        None,
                    )
                    .expect("runtime-owned test evidence authority");
                    let mut orchestrator =
                        ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
                            config.clone(),
                            runtime.clone(),
                            AmbientAuthorityGrant::DenyAll,
                            authority,
                        )
                        .expect("native orchestrator");
                    let journal = Arc::new(InMemoryHostEffectJournal::recording());
                    let expires_at = u64::try_from(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .expect("test clock")
                            .as_millis(),
                    )
                    .expect("test time fits")
                    .saturating_add(600_000);
                    orchestrator.set_process_spawn(
                        unknown_provider.clone(),
                        journal,
                        ProcessSpawnAttemptAuthority::expiring_at_unix_ms(expires_at),
                    );
                    let err = if throws {
                        let exec_err = orchestrator
                            .execute(&package)
                            .expect_err("throwing guest should fail");
                        NativeReplayCapture::from_finalized_failure(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            Some(unknown_provider.as_ref()),
                            None,
                            &orchestrator,
                            &exec_err,
                        )
                        .expect_err("Unknown process provider must fail closed on failure capture")
                    } else {
                        let result = orchestrator
                            .execute(&package)
                            .expect("non-throwing guest should complete");
                        NativeReplayCapture::from_execution(
                            &package,
                            &config,
                            &runtime,
                            AmbientAuthorityGrant::DenyAll,
                            &[],
                            Some(unknown_provider.as_ref()),
                            None,
                            &result,
                        )
                        .expect_err("Unknown process provider must fail closed on success capture")
                    };
                    assert!(
                        err.contains("exception provenance"),
                        "expected exception provenance rejection, got: {err}"
                    );
                }
            });
        }

        #[test]
        fn native_replay_rejects_uncaptured_authority_mode_bd_ucnom() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let capture = record(root.path(), "console.log(42);");
                let mut payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).unwrap();
                payload.validate().expect("native capture validates");
                payload.ambient_authority = AmbientAuthorityGrant::CheckedAtUse;
                let error = payload.validate().unwrap_err();
                assert!(
                    error.contains("checked-at-use ambient authority"),
                    "{error}"
                );
            });
        }

        #[test]
        fn native_reexecution_restores_captured_process_shape_for_completion_and_exception() {
            on_native_stack(|| {
                for throws in [false, true] {
                    let root = tempfile::tempdir().expect("original argument program");
                    let source = format!(
                        "const fs = require('fs');\n\
                         console.log(process.argv.join('|'));\n\
                         console.log(process.platform);\n\
                         console.log(process.pid);\n\
                         fs.writeFileSync('output.txt', process.argv[2]);\n{}",
                        if throws {
                            "throw process.argv[2];\n"
                        } else {
                            ""
                        }
                    );
                    let argv = vec![
                        "captured-runtime".to_string(),
                        root.path().join("app.cjs").display().to_string(),
                        "captured argument with spaces".to_string(),
                        "βeta".to_string(),
                    ];
                    let capture = record_with_inputs(
                        root.path(),
                        &source,
                        AmbientAuthorityGrant::TrustedProcessShape,
                        &argv,
                        &OrchestratorConfig::default(),
                    );
                    let payload: NativeReplayPayload =
                        serde_json::from_str(&capture.payload_json).expect("captured shape inputs");
                    assert_eq!(
                        payload.ambient_authority,
                        AmbientAuthorityGrant::TrustedProcessShape
                    );
                    assert_eq!(payload.process_argv, argv);
                    assert_eq!(
                        std::fs::read_to_string(root.path().join("output.txt"))
                            .expect("original write"),
                        "captured argument with spaces"
                    );
                    for name in ["app.cjs", "output.txt"] {
                        std::fs::rename(
                            root.path().join(name),
                            root.path().join(format!("saved-{name}")),
                        )
                        .expect("preserve original inputs outside their execution paths");
                    }
                    let outcome = reexecute(&capture).expect("replay captured process arguments");
                    assert!(outcome.matched, "{outcome:?}");
                    assert!(outcome.console_match);
                    assert!(outcome.host_effects_match);
                    assert!(outcome.module_load_disabled);
                    assert_eq!(
                        outcome.captured_terminal_state,
                        if throws {
                            NativeReplayTerminalState::UncaughtException
                        } else {
                            NativeReplayTerminalState::Completed
                        }
                    );
                    assert!(
                        !root.path().join("output.txt").exists(),
                        "replaying argv must not reinstall a live filesystem provider"
                    );
                }
            });
        }

        #[test]
        fn native_process_shape_replay_detects_changed_arguments_and_denies_other_authority() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("argument replay boundary");
                let capture = record_with_inputs(
                    root.path(),
                    "console.log(process.argv[2]);\n",
                    AmbientAuthorityGrant::TrustedProcessShape,
                    &[
                        "runtime".to_string(),
                        "app.cjs".to_string(),
                        "original".to_string(),
                    ],
                    &OrchestratorConfig::default(),
                );
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("original capture");
                let mut changed = original.clone();
                changed.process_argv[2] = "changed".to_string();
                let changed = encode_capture(&changed).expect("encode changed arguments");
                let outcome =
                    reexecute(&changed).expect("changed argument program still completes");
                assert!(!outcome.matched);
                assert!(!outcome.console_match);

                for (source, expected_denial) in [
                    ("void process.env.PATH;", "capability denied: env_read"),
                    (
                        "const raw = process; console.log(raw.argv);",
                        "ambient authority violation",
                    ),
                    (
                        "console.log(process['argv']);",
                        "ambient authority violation",
                    ),
                ] {
                    let mut changed = original.clone();
                    changed.package.source = source.to_string();
                    let changed = encode_capture(&changed).expect("encode authority probe");
                    let error =
                        reexecute(&changed).expect_err("shape grant stays narrow in replay");
                    assert!(error.contains(expected_denial), "{source}: {error}");
                }
                let mut oversized = original;
                oversized.process_argv = vec!["x".repeat(MAX_NATIVE_REPLAY_PAYLOAD_BYTES + 1)];
                assert!(
                    oversized
                        .validate()
                        .expect_err("bounded process arguments")
                        .contains("process arguments exceed")
                );
                assert!(encode_capture(&oversized).is_err());
            });
        }

        #[test]
        fn capture_writer_charges_exact_escaped_bytes_and_rejects_the_first_excess_byte() {
            let mut value = String::from("\n\"λ");
            let overhead = serde_json::to_vec(&value).unwrap().len();
            value.push_str(&"x".repeat(MAX_NATIVE_REPLAY_PAYLOAD_BYTES - overhead));
            let mut digest = Sha256::new();
            let count = write_capture(&value, |bytes| digest.update(bytes)).unwrap();
            assert_eq!(count, MAX_NATIVE_REPLAY_PAYLOAD_BYTES);
            assert_eq!(
                digest.finalize(),
                Sha256::digest(serde_json::to_vec(&value).unwrap())
            );
            value.push('x');
            let mut consumed = 0;
            let error = write_capture(&value, |bytes| consumed += bytes.len()).unwrap_err();
            assert!(error.to_string().contains("native replay payload exceeds"));
            assert!(consumed <= MAX_NATIVE_REPLAY_PAYLOAD_BYTES);
        }

        #[cfg(unix)]
        #[test]
        fn borrowed_captures_match_owned_bytes_and_reject_rehashed_noncanonical_inputs() {
            on_native_stack(|| {
                let root = tempfile::tempdir().unwrap();
                let original = "λ\n\\\"".repeat(4096);
                std::fs::write(root.path().join("input.txt"), &original).unwrap();
                let read = "const value=require('fs').readFileSync('input.txt','utf8');";
                let completed = record_frozen_counterfactual(
                    root.path(),
                    &format!("{read} console.log(value.length);"),
                );
                let exception = record_frozen_exception(
                    root.path(),
                    &format!("{read} throw 'guest exception';"),
                );
                std::fs::write(root.path().join("input.txt"), "changed").unwrap();
                for capture in [completed, exception] {
                    let decoded = decode_capture(&capture).unwrap();
                    assert!(decoded.module_sources.is_some());
                    assert!(!decoded.host_effect_transcript.is_empty());
                    let wire = serde_json::to_string(&decoded).unwrap();
                    assert_eq!(capture.payload_json, wire);
                    assert_eq!(capture.payload_sha256, hex::encode(Sha256::digest(&wire)));
                    assert!(reexecute(&capture).unwrap().matched);
                    let field = format!(
                        "\"package\":{}",
                        serde_json::to_string(&decoded.package).unwrap()
                    );
                    let tail = wire
                        .strip_prefix(&format!("{{{field},"))
                        .unwrap()
                        .strip_suffix('}')
                        .unwrap();
                    let rehashed = |payload_json: String| NativeReplayCapture {
                        schema_version: capture.schema_version.clone(),
                        payload_sha256: hex::encode(Sha256::digest(&payload_json)),
                        payload_json,
                    };
                    for altered in [
                        format!(" {wire}"),
                        format!("{wire}\n"),
                        format!("{{{tail},{field}}}"),
                        wire.replacen("\"package\":", "\"package\" : ", 1),
                        wire.replacen("\"package\"", "\"p\\u0061ckage\"", 1),
                    ] {
                        assert_ne!(wire, altered);
                        let variant = rehashed(altered);
                        variant.validate().unwrap();
                        assert_eq!(
                            decode_capture(&variant).unwrap_err(),
                            "native replay payload is not the complete canonical capture"
                        );
                    }
                    for (invalid, detail) in [
                        (format!("{{{tail}}}"), "missing field"),
                        (format!("{{{field},{field},{tail}}}"), "duplicate field"),
                        (format!("{{{field},{tail},\"extra\":0}}"), "unknown field"),
                    ] {
                        let error = decode_capture(&rehashed(invalid)).unwrap_err();
                        assert!(error.contains(detail), "{error}");
                    }
                    let mut stale = capture;
                    stale.payload_json.push(' ');
                    assert!(decode_capture(&stale).unwrap_err().contains("SHA-256"));
                }
            });
        }

        #[test]
        fn native_reexecution_preserves_canonical_shape_without_optional_captures() {
            on_native_stack(|| {
                // Freeze the v3 field order without optional process/module
                // captures. This checks canonical omission; historical v2
                // envelopes remain unsupported.
                #[derive(Serialize)]
                struct MinimalPayload<'a> {
                    package: &'a ExtensionPackage,
                    orchestrator: &'a CapturedOrchestratorSettings,
                    runtime: &'a RuntimeConfig,
                    ambient_authority: AmbientAuthorityGrant,
                    host_io_exception_provenance: HostIoExceptionProvenance,
                    process_argv: &'a [String],
                    host_effect_transcript: &'a [(HostIoRequest, HostIoOutcome)],
                    expected: &'a CapturedAttempt,
                }

                let root = tempfile::tempdir().expect("minimal capture");
                let capture = record(root.path(), "console.log('existing-v2-capture');");
                let payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("current capture inputs");
                assert!(payload.process.is_none());
                assert!(payload.module_sources.is_none());
                let original_payload_json = serde_json::to_string(&MinimalPayload {
                    package: &payload.package,
                    orchestrator: &payload.orchestrator,
                    runtime: &payload.runtime,
                    ambient_authority: payload.ambient_authority,
                    host_io_exception_provenance: payload.host_io_exception_provenance,
                    process_argv: &payload.process_argv,
                    host_effect_transcript: &payload.host_effect_transcript,
                    expected: &payload.expected,
                })
                .expect("minimal canonical serialization");
                let original = NativeReplayCapture {
                    schema_version: NATIVE_REPLAY_CAPTURE_SCHEMA.to_string(),
                    payload_sha256: hex::encode(Sha256::digest(original_payload_json.as_bytes())),
                    payload_json: original_payload_json,
                };
                assert_eq!(capture, original);
                let outcome = reexecute(&original).expect("accept current canonical shape");
                assert!(outcome.matched, "{outcome:?}");
            });
        }

        #[test]
        fn native_reexecution_uses_captured_source_and_effects_without_repeating_writes() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("original application");
                std::fs::write(root.path().join("input.txt"), "captured-value")
                    .expect("original input");
                let capture = record(
                    root.path(),
                    "const fs = require('fs'); const value = fs.readFileSync('input.txt', 'utf8'); fs.writeFileSync('output.txt', value); console.log(value);",
                );
                assert_eq!(
                    std::fs::read_to_string(root.path().join("output.txt")).expect("real output"),
                    "captured-value"
                );
                // Preserve the original files. Replay has no current copy of
                // the entry or data to read and no output file it can reuse.
                for name in ["app.cjs", "input.txt", "output.txt"] {
                    std::fs::rename(
                        root.path().join(name),
                        root.path().join(format!("saved-{name}")),
                    )
                    .expect("preserve original file");
                }
                let outcome = reexecute(&capture).expect("execute captured program");
                assert!(outcome.matched, "{outcome:?}");
                assert!(outcome.module_load_disabled);
                assert_eq!(outcome.verification_scope, "guest_execution");
                assert!(
                    !root.path().join("output.txt").exists(),
                    "replay must not write"
                );
                assert_eq!(
                    std::fs::read_to_string(root.path().join("saved-output.txt"))
                        .expect("preserved output"),
                    "captured-value"
                );
            });
        }

        #[test]
        fn native_reexecution_detects_changed_results_and_unused_transcript_suffixes() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("original application");
                let capture = record(root.path(), "console.log('authentic-output');");
                let mut payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("captured input");
                let CapturedAttempt::Completed(expected) = &mut payload.expected else {
                    panic!("successful run must capture a completed attempt");
                };
                expected.execution_value = "forged-result".to_string();
                let changed = encode_capture(&payload).expect("changed expected result");
                let outcome = reexecute(&changed).expect("the source still executes");
                assert!(!outcome.matched);
                assert_eq!(outcome.execution_value_match, Some(false));
                assert!(outcome.console_match);

                payload.host_effect_transcript.push((
                    HostIoRequest::FsRead {
                        path: "unused.txt".to_string(),
                    },
                    Ok(HostIoResponse::FsRead {
                        bytes: b"unconsumed".to_vec(),
                    }),
                ));
                let trailing = encode_capture(&payload).expect("transcript suffix");
                let error = reexecute(&trailing).expect_err("unused data is not a replay");
                assert!(error.contains("unused transcript entries"), "{error}");
            });
        }

        #[test]
        fn native_reexecution_reproduces_uncaught_exception_without_repeating_effects() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("original application");
                std::fs::write(root.path().join("input.txt"), "before-throw")
                    .expect("original input");
                let capture = record(
                    root.path(),
                    "const fs = require('fs'); const value = fs.readFileSync('input.txt', 'utf8'); fs.writeFileSync('output.txt', value); console.log(value); throw 'captured-guest-failure';",
                );
                assert_eq!(
                    capture.terminal_state().expect("captured failure state"),
                    NativeReplayTerminalState::UncaughtException
                );
                for name in ["app.cjs", "input.txt", "output.txt"] {
                    std::fs::rename(
                        root.path().join(name),
                        root.path().join(format!("saved-{name}")),
                    )
                    .expect("preserve original failure files");
                }
                let outcome = reexecute(&capture).expect("re-execute recorded guest failure");
                assert!(outcome.matched, "{outcome:?}");
                assert_eq!(outcome.verification_scope, "guest_failure_prefix");
                assert!(outcome.terminal_state_match);
                assert_eq!(outcome.exception_value_match, Some(true));
                assert!(outcome.console_match);
                assert!(outcome.host_effects_match);
                assert_eq!(outcome.ir3_hash_match, Some(true));
                assert_eq!(outcome.ir4_witness_match, None);
                assert_eq!(outcome.execution_value_match, None);
                assert_eq!(outcome.instruction_count_match, Some(true));
                assert_eq!(outcome.nondeterminism_trace_match, Some(true));
                assert_eq!(outcome.lane_match, None);
                assert_eq!(outcome.exit_code_match, None);
                assert_eq!(outcome.decisions_match, None);
                assert!(!root.path().join("app.cjs").exists());
                assert!(!root.path().join("input.txt").exists());
                assert!(!root.path().join("output.txt").exists());
                assert_eq!(
                    std::fs::read_to_string(root.path().join("saved-output.txt"))
                        .expect("preserved original effect"),
                    "before-throw"
                );
            });
        }

        #[test]
        fn failure_reexecution_rejects_changed_exception_unused_effects_and_success() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("original application");
                let capture = record(
                    root.path(),
                    "console.log('before-throw'); throw 'original-failure';",
                );
                let mut payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("captured failure input");
                let CapturedAttempt::UncaughtException(expected) = &mut payload.expected else {
                    panic!("throwing run must capture an uncaught exception");
                };
                expected.exception_value = "different-failure".to_string();
                let changed = encode_capture(&payload).expect("changed expected exception");
                let outcome = reexecute(&changed).expect("re-executed guest still throws");
                assert!(!outcome.matched);
                assert!(outcome.terminal_state_match);
                assert_eq!(outcome.exception_value_match, Some(false));
                assert!(outcome.console_match);
                assert!(outcome.host_effects_match);

                let mut trailing: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("original capture");
                trailing.host_effect_transcript.push((
                    HostIoRequest::FsRead {
                        path: "unused.txt".to_string(),
                    },
                    Ok(HostIoResponse::FsRead {
                        bytes: b"unconsumed".to_vec(),
                    }),
                ));
                let trailing = encode_capture(&trailing).expect("unused failure transcript");
                let error = reexecute(&trailing)
                    .expect_err("a matching exception cannot hide an unfinalized transcript");
                assert!(error.contains("unused transcript entries"), "{error}");

                let mut no_throw: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("original capture");
                no_throw.package.source = "console.log('before-throw');".to_string();
                let no_throw = encode_capture(&no_throw).expect("source that now completes");
                let outcome =
                    reexecute(&no_throw).expect("completed replay is a reported mismatch");
                assert!(!outcome.matched);
                assert!(!outcome.terminal_state_match);
                assert_eq!(
                    outcome.replay_terminal_state,
                    NativeReplayTerminalState::Completed
                );
                assert_eq!(outcome.exception_value_match, Some(false));
                assert!(outcome.console_match);
                assert!(outcome.host_effects_match);
                assert_eq!(outcome.ir4_witness_match, None);
            });
        }

        #[test]
        fn failure_reexecution_rejects_tampered_failure_context_fields() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("original application");
                let capture = record(
                    root.path(),
                    "console.log('before-throw', Math.random()); throw 'original-failure';",
                );
                let original: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("captured failure payload");
                let CapturedAttempt::UncaughtException(expected) = &original.expected else {
                    panic!("throwing run must capture an uncaught exception");
                };
                assert!(
                    expected.failure_context.is_some(),
                    "direct interpreter failure must retain FailedExecutionReplayContext"
                );

                // Tamper with each authenticated failure-context field and verify
                // replay fails closed with the matching divergence.
                for (label, expected_divergence, mutate) in [
                    (
                        "ir3_hash",
                        "executed IR3",
                        (|ctx: &mut CapturedFailureContext| {
                            ctx.ir3_hash = if ctx.ir3_hash.starts_with('0') {
                                format!("1{}", &ctx.ir3_hash[1..])
                            } else {
                                format!("0{}", &ctx.ir3_hash[1..])
                            };
                        }) as fn(&mut CapturedFailureContext),
                    ),
                    (
                        "instructions_executed",
                        "executed instruction count",
                        (|ctx: &mut CapturedFailureContext| {
                            ctx.instructions_executed = ctx.instructions_executed.saturating_add(1);
                        }) as fn(&mut CapturedFailureContext),
                    ),
                    (
                        "dropped_console_entries",
                        "dropped console entry count",
                        (|ctx: &mut CapturedFailureContext| {
                            ctx.dropped_console_entries =
                                ctx.dropped_console_entries.saturating_add(1);
                        }) as fn(&mut CapturedFailureContext),
                    ),
                    (
                        "imported_module_hashes",
                        "consumed module hashes",
                        (|ctx: &mut CapturedFailureContext| {
                            ctx.imported_module_hashes
                                .insert("tampered.cjs".to_string(), "f".repeat(64));
                        }) as fn(&mut CapturedFailureContext),
                    ),
                ] {
                    let mut tampered = original.clone();
                    let CapturedAttempt::UncaughtException(failure) = &mut tampered.expected else {
                        unreachable!();
                    };
                    mutate(failure.failure_context.as_mut().unwrap());
                    let encoded = encode_capture(&tampered).expect("encode tampered capture");
                    let outcome = reexecute(&encoded).expect("replay tampered failure capture");
                    assert!(!outcome.matched, "{label} tamper must fail closed");
                    assert!(
                        outcome
                            .divergences
                            .iter()
                            .any(|d| d.contains(expected_divergence)),
                        "{label}: missing divergence {expected_divergence:?} in {:?}",
                        outcome.divergences
                    );
                }

                // Legacy captures without failure_context remain replayable and
                // honestly report None for the unavailable prefix fields.
                let mut legacy = original.clone();
                let CapturedAttempt::UncaughtException(failure) = &mut legacy.expected else {
                    unreachable!();
                };
                failure.failure_context = None;
                let legacy_encoded = encode_capture(&legacy).expect("encode legacy capture");
                let legacy_outcome = reexecute(&legacy_encoded).expect("replay legacy capture");
                assert!(legacy_outcome.matched, "{legacy_outcome:?}");
                assert_eq!(legacy_outcome.ir3_hash_match, None);
                assert_eq!(legacy_outcome.instruction_count_match, None);
                assert_eq!(legacy_outcome.nondeterminism_trace_match, None);
            });
        }

        #[test]
        fn native_reexecution_refuses_unrecorded_module_reads_and_ambiguous_json() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("original application");
                let capture = record(root.path(), "console.log('original');");
                std::fs::write(
                    root.path().join("private.cjs"),
                    "console.log('PRIVATE_MODULE_RAN');",
                )
                .expect("module that must not be loaded");
                let mut payload: NativeReplayPayload =
                    serde_json::from_str(&capture.payload_json).expect("captured input");
                let original_package =
                    serde_json::to_string(&payload.package).expect("original captured package");
                payload.package.source =
                    "const loader = require; loader('./private.cjs');".to_string();
                let injected =
                    encode_capture(&payload).expect("modified source for safety regression");
                let error = reexecute(&injected).expect_err("module authority remains absent");
                assert!(
                    error.contains("module_load") || error.contains("require"),
                    "{error}"
                );

                let mut duplicate = capture;
                duplicate
                    .payload_json
                    .insert_str(1, &format!("\"package\":{original_package},"));
                duplicate.payload_sha256 =
                    hex::encode(Sha256::digest(duplicate.payload_json.as_bytes()));
                let error = reexecute(&duplicate).expect_err("duplicate input rejected");
                assert!(
                    error.contains("duplicate") || error.contains("canonical"),
                    "{error}"
                );
            });
        }

        #[test]
        fn native_time_travel_robot_checks_completed_execution_for_empty_nondeterminism_tapes() {
            use frankenengine_engine::time_travel_debugger::ReplayStateProducer;

            on_native_stack(|| {
                let capture = record_environment(
                    "const answer = 6 * 7; console.log('answer:' + answer); answer;",
                    BTreeMap::new(),
                )
                .expect("record deterministic program");
                let (payload, baseline) = verify_completed_baseline(&capture, false)
                    .expect("verify original completed execution");
                assert!(baseline.completed_guest_execution_matches());
                let CapturedAttempt::Completed(expected) = &payload.expected else {
                    panic!("deterministic original must complete");
                };
                assert_eq!(expected.execution_value, "42");
                assert_eq!(expected.console_output.len(), 1);
                assert!(expected.instructions_executed > 0);
                assert!(expected.nondeterminism_trace.events.is_empty());
                assert!(payload.host_effect_transcript.is_empty());

                let request = NativeTimeTravelRobotRequest {
                    lines: vec![
                        r#"{"cmd":"state"}"#.to_string(),
                        r#"{"cmd":"inspect","tick":0}"#.to_string(),
                        r#"{"cmd":"inspect","tick":0}"#.to_string(),
                        r#"{"cmd":"goto","tick":0}"#.to_string(),
                        r#"{"cmd":"inspect"}"#.to_string(),
                        r#"{"cmd":"inspect","tick":1}"#.to_string(),
                    ],
                    checkpoint_interval: None,
                    redact_secret_values: true,
                    require_policy_equivalence: false,
                };
                let responses = time_travel_robot(&capture, &request)
                    .expect("inspect genuine deterministic capture");
                assert_eq!(responses.len(), request.lines.len());
                let state: serde_json::Value = serde_json::from_str(&responses[0]).unwrap();
                assert_eq!(state["ok"], true);
                assert_eq!(responses[1], responses[2], "cached inspection is identical");
                assert_eq!(
                    responses[1], responses[4],
                    "inspection without a tick uses the current cursor"
                );
                let success: serde_json::Value = serde_json::from_str(&responses[1]).unwrap();
                assert_eq!(success["ok"], true);
                assert_eq!(success["payload"]["kind"], "inspection");
                assert_eq!(success["payload"]["tick"], 0);
                let out_of_range: serde_json::Value = serde_json::from_str(&responses[5]).unwrap();
                assert_eq!(out_of_range["ok"], false);

                // Inject faults only into the second reconstruction, after the
                // original capture has passed baseline verification. Each
                // variant still has the same empty nondeterminism tape; none
                // may publish a snapshot on the strength of that tape alone.
                for fault in [
                    "execution_failure",
                    "value",
                    "instructions",
                    "console",
                    "exit",
                ] {
                    let mut prepared = PreparedTimeTravelCore::prepare(&payload, expected)
                        .expect("prepare original reconstruction");
                    assert!(prepared.config.restrict_codegen_to_caller_grants);
                    match fault {
                        "execution_failure" => {
                            prepared.config.instruction_budget = 0;
                            // The engine's trace-only producer accepts the
                            // pre-instruction snapshot despite the subsequent
                            // budget failure. Product inspection must require
                            // the original completed execution as well.
                            let trace_only = ReplayStateProducer::new(
                                prepared.ir3.clone(),
                                prepared.config.clone(),
                                prepared.expected_trace.clone(),
                            );
                            assert!(trace_only.snapshot_at(0).is_ok());
                        }
                        "value" => prepared.expected_execution_value = "999".to_string(),
                        "instructions" => prepared.expected_instructions_executed += 1,
                        "console" => prepared.expected_console_output.clear(),
                        "exit" => prepared.expected_exit_code = Some(17),
                        _ => unreachable!(),
                    }
                    let mut lines = vec![String::new(); 2];
                    fill_robot_inspections(
                        Ok(prepared),
                        BTreeMap::from([(0, vec![0, 1])]),
                        &mut lines,
                        true,
                        RobotResponseBudget::new(MAX_NATIVE_TIME_TRAVEL_RESPONSE_BYTES),
                    )
                    .expect("typed reconstruction refusal");
                    assert_eq!(lines[0], lines[1]);
                    let line = &lines[0];
                    let rejected: serde_json::Value = serde_json::from_str(line).unwrap();
                    assert_eq!(rejected["ok"], false, "{fault}: {line}");
                    assert!(rejected["payload"].is_null(), "{fault}: {line}");
                    assert!(
                        rejected["error"]
                            .as_str()
                            .is_some_and(|error| error.contains("offline state reconstruction")),
                        "{fault}: {line}"
                    );
                }
            });
        }

        #[test]
        fn native_time_travel_robot_output_budget_counts_escaped_lines_and_cached_replies() {
            let line = r#"{"ok":true,"payload":{"text":"quoted\\\"value"}}"#;
            // Independently serialize arrays to establish exact wire costs,
            // including the outer JSON escaping, commas and array delimiters.
            let one_line = serde_json::to_vec(&[line]).unwrap();
            let two_lines = serde_json::to_vec(&[line, line]).unwrap();
            let mut exact = RobotResponseBudget::new(two_lines.len());
            exact.reserve_line(line).unwrap();
            assert_eq!(exact.encoded_bytes, one_line.len());
            exact.reserve_line(line).unwrap();
            assert_eq!(exact.encoded_bytes, two_lines.len());
            assert!(exact.encoded_bytes > line.len() * 2);
            assert!(exact.reserve_line(line).is_err());

            let mut one_byte_short = RobotResponseBudget::new(two_lines.len() - 1);
            one_byte_short.reserve_line(line).unwrap();
            assert!(one_byte_short.reserve_line(line).is_err());
            let mut raw_only = RobotResponseBudget::new(line.len());
            assert!(raw_only.reserve_line(line).is_err());

            let mut empty = RobotResponseBudget::new(2);
            assert_eq!(
                empty.encoded_bytes,
                serde_json::to_vec(&Vec::<String>::new()).unwrap().len()
            );
            assert!(empty.reserve_line("").is_err());

            for prefix in [vec![], vec!["first\nline", ""]] {
                for count in [1, 2, MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES - prefix.len()] {
                    let mut transcript = prefix.clone();
                    transcript.extend(std::iter::repeat_n(line, count));
                    let bytes = serde_json::to_vec(&transcript).unwrap().len();
                    for limit in [bytes, bytes - 1] {
                        let mut budget = RobotResponseBudget::new(limit);
                        for item in &prefix {
                            budget.reserve_line(item).unwrap();
                        }
                        assert_eq!(budget.reserve_copies(line, count).is_ok(), limit == bytes);
                        if limit == bytes {
                            assert_eq!(budget.encoded_bytes, bytes);
                            assert_eq!(budget.lines, transcript.len());
                        }
                    }
                }
            }
        }

        #[test]
        fn native_time_travel_robot_result_retains_verified_baseline_and_bounds_metadata() {
            on_native_stack(|| {
                let capture = record_environment("6 * 7;", BTreeMap::new())
                    .expect("record deterministic program");
                let request = NativeTimeTravelRobotRequest {
                    lines: vec![r#"{"cmd":"state"}"#.to_string()],
                    checkpoint_interval: None,
                    redact_secret_values: true,
                    require_policy_equivalence: false,
                };
                let mut result = super::time_travel_robot(&capture, &request)
                    .expect("execute robot session with its baseline witness");
                assert_eq!(result.capture_payload_sha256, capture.payload_sha256);
                assert!(result.baseline.completed_guest_execution_matches());
                assert_eq!(result.responses.len(), request.lines.len());
                let response: serde_json::Value =
                    serde_json::from_str(&result.responses[0]).unwrap();
                assert_eq!(response["ok"], true);

                // Grow metadata solely to exercise byte accounting. These
                // modified identities are never offered as replay evidence.
                let long_identity = "trace:\"\\\n".repeat(1024);
                result.baseline.captured_trace_id = long_identity.clone();
                result.baseline.replay_trace_id = long_identity;
                let complete_bytes = serde_json::to_vec(&result).unwrap().len();
                let line = result.responses.pop().unwrap();
                let metadata_bytes = serde_json::to_vec(&result).unwrap().len();
                assert!(metadata_bytes > 4096);

                let mut exact = RobotResponseBudget::for_result(&result, complete_bytes)
                    .expect("metadata fits full result budget");
                assert_eq!(exact.encoded_bytes, metadata_bytes);
                exact.reserve_line(&line).unwrap();
                assert_eq!(exact.encoded_bytes, complete_bytes);
                assert!(exact.reserve_line(&line).is_err());

                let mut one_byte_short =
                    RobotResponseBudget::for_result(&result, complete_bytes - 1).unwrap();
                assert!(one_byte_short.reserve_line(&line).is_err());
                assert!(RobotResponseBudget::for_result(&result, metadata_bytes - 1).is_err());
            });
        }

        #[test]
        #[cfg(unix)]
        fn native_time_travel_repeated_seeks_use_only_the_frozen_module_graph() {
            use frankenengine_engine::baseline_interpreter::Value;

            on_native_stack(|| {
                let root = tempfile::tempdir().expect("tempdir");
                let dep = root.path().join("dep.cjs");
                std::fs::write(&dep, "module.exports = 'FROZEN_ENTRY_VALUE';").unwrap();
                let capture = record_frozen_counterfactual(
                    root.path(),
                    "const value = require('./dep.cjs'); performance.now(); console.log(value); value;",
                );
                std::fs::rename(&dep, root.path().join("original.cjs")).unwrap();
                std::fs::write(&dep, "throw new Error('live dependency consulted');").unwrap();
                std::fs::rename(root.path().join("app.cjs"), root.path().join("old.cjs")).unwrap();

                let (payload, baseline) = verify_completed_baseline(&capture, true).unwrap();
                assert!(baseline.completed_guest_execution_matches());
                let CapturedAttempt::Completed(expected) = &payload.expected else {
                    panic!("module execution must complete");
                };
                // CommonJS discards the wrapper's completion value. Observe
                // the dependency through the guest's output and registers.
                assert!(payload.orchestrator.commonjs_entry);
                assert_eq!(expected.execution_value, "undefined");
                assert_eq!(expected.console_output.len(), 1);
                assert_eq!(expected.console_output[0].level, ConsoleLevel::Log);
                assert_eq!(expected.console_output[0].message, "FROZEN_ENTRY_VALUE");
                let mut prepared = PreparedTimeTravelCore::prepare(&payload, expected).unwrap();
                assert!(prepared.config.module_root.is_none());
                let end = expected.nondeterminism_trace.event_count() as u64;
                assert!(end >= 1);
                let last = prepared.snapshot_at(end).expect("seek across require");
                assert_eq!(last.tick, end);
                let frozen = Value::str("FROZEN_ENTRY_VALUE");
                assert!(
                    last.registers
                        .iter()
                        .any(|slot| slot.value == frozen && slot.label == Label::Internal),
                    "the frozen import must retain its module-load label"
                );
                let first = prepared.snapshot_at(0).expect("rewind to entry");
                assert_eq!(first.tick, 0);
                assert!(!first.registers.iter().any(|slot| slot.value == frozen));
                assert_eq!(prepared.snapshot_at(end).unwrap(), last);
                let expected_lines = [
                    format_robot_inspection_response(end, &last, true).unwrap(),
                    format_robot_inspection_response(0, &first, true).unwrap(),
                    format_robot_inspection_response(end, &last, true).unwrap(),
                ];
                let positions = BTreeMap::from([(0, vec![1]), (end, vec![0, 2])]);
                let exact_bytes = serde_json::to_vec(&expected_lines).unwrap().len();
                let mut responses = vec![String::new(); 3];
                let overflow = fill_robot_inspections(
                    PreparedTimeTravelCore::prepare(&payload, expected),
                    positions.clone(),
                    &mut responses,
                    true,
                    RobotResponseBudget::new(exact_bytes - 1),
                );
                assert!(overflow.unwrap_err().contains("byte limit"));
                assert!(responses.iter().all(String::is_empty));
                fill_robot_inspections(
                    PreparedTimeTravelCore::prepare(&payload, expected),
                    positions.clone(),
                    &mut responses,
                    true,
                    RobotResponseBudget::new(exact_bytes),
                )
                .expect("reverse order and duplicate seeks fit exactly");
                assert_eq!(responses, expected_lines);
                prepared.expected_trace.deterministic_witness.digest ^= 1;
                let error = prepared.snapshot_at(0).unwrap_err();
                assert!(error.contains("deterministic witness"), "{error}");
                fill_robot_inspections(
                    Ok(prepared),
                    positions,
                    &mut responses,
                    true,
                    RobotResponseBudget::new(exact_bytes),
                )
                .expect("all provisional replies replaced with typed refusals");
                for line in responses {
                    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
                    assert_eq!(reply["ok"], false);
                    assert!(reply["payload"].is_null());
                    assert!(line.contains("deterministic witness"));
                    assert!(!line.contains("FROZEN_ENTRY_VALUE"));
                }
            });
        }

        #[test]
        #[cfg(unix)]
        fn native_time_travel_inspect_and_robot_reconstruct_host_io_state_offline() {
            on_native_stack(|| {
                let root = tempfile::tempdir().expect("tempdir");
                let input_path = root.path().join("input.txt");
                let output_path = root.path().join("output.txt");
                std::fs::write(&input_path, "captured-payload").expect("write input");

                let source = r#"
const fs = require('fs');
const data = fs.readFileSync('input.txt', 'utf8');
const t1 = performance.now();
fs.writeFileSync('output.txt', data + ':written');
const summary = { tag: 'TT_STATE_MARKER', len: data.length, t1 };
const t2 = performance.now();
console.log('tt:' + summary.tag + ':' + summary.len + ':' + (t2 >= t1));
summary.tag;
"#;
                let capture = record_frozen_execution(
                    root.path(),
                    source,
                    ["module_load", "fs_read", "fs_write", "builtin"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
                );
                assert_eq!(
                    std::fs::read_to_string(&output_path).expect("original write"),
                    "captured-payload:written"
                );
                // Move original files out of the workspace so any live host I/O would fail or recreate output.txt.
                std::fs::rename(&input_path, root.path().join("moved-input.txt"))
                    .expect("move input");
                std::fs::rename(&output_path, root.path().join("moved-output.txt"))
                    .expect("move output");

                let request = NativeTimeTravelRequest {
                    tick: None,
                    why_tick: None,
                    checkpoint_interval: Some(1),
                    include_events: true,
                    capture_state_snapshot: true,
                    redact_secret_values: true,
                    breakpoints: vec![NativeTimeTravelBreakpointSpec::KindIs {
                        kind: "posterior_observed".to_string(),
                    }],
                    require_policy_equivalence: true,
                };
                let report = time_travel_inspect(&capture, &request)
                    .expect("policy-equivalent native time travel");
                assert_eq!(report.schema_version, NATIVE_TIME_TRAVEL_REPORT_SCHEMA);
                assert_eq!(report.verification_scope, POLICY_EQUIVALENCE_SCOPE);
                assert!(report.policy_equivalence_certified);
                assert!(
                    report.state_snapshot_verified,
                    "offline snapshot unavailable: {:?}",
                    report.state_snapshot_unavailable_reason
                );
                assert!(report.state_snapshot_unavailable_reason.is_none());
                assert!(
                    report.total_ticks >= 2,
                    "expected nondeterminism ticks from performance.now()"
                );
                assert_eq!(report.selected_tick, report.total_ticks);
                assert!(report.checkpoint_count >= 2);
                assert!(
                    !report.breakpoint_hits.is_empty(),
                    "posterior_observed breakpoint must hit"
                );
                let snapshot = report
                    .state_snapshot
                    .as_ref()
                    .expect("offline state snapshot");
                let snapshot_text = serde_json::to_string(snapshot).expect("serialize snapshot");
                assert!(
                    snapshot_text.contains("TT_STATE_MARKER"),
                    "real interpreter state snapshot at tick {} must capture guest state: {snapshot_text}",
                    report.selected_tick
                );
                assert!(
                    !output_path.exists(),
                    "offline time travel must never repeat live fs writes"
                );

                // Navigate to tick 0 (pre-execution) and tick 1 (post-read, pre-summary) and verify state progression.
                let tick0 = time_travel_inspect(
                    &capture,
                    &NativeTimeTravelRequest {
                        tick: Some(0),
                        checkpoint_interval: Some(1),
                        require_policy_equivalence: true,
                        ..NativeTimeTravelRequest::default()
                    },
                )
                .expect("tick 0 inspection");
                assert_eq!(tick0.selected_tick, 0);
                assert!(tick0.state_snapshot_verified);
                let tick0_text = serde_json::to_string(&tick0.state_snapshot).expect("tick 0 JSON");
                assert!(
                    !tick0_text.contains("TT_STATE_MARKER"),
                    "tick 0 pre-execution snapshot must not contain post-execution marker"
                );

                let tick1 = time_travel_inspect(
                    &capture,
                    &NativeTimeTravelRequest {
                        tick: Some(1),
                        checkpoint_interval: Some(1),
                        require_policy_equivalence: true,
                        ..NativeTimeTravelRequest::default()
                    },
                )
                .expect("tick 1 inspection");
                assert_eq!(tick1.selected_tick, 1);
                assert!(tick1.state_snapshot_verified);
                let tick1_text = serde_json::to_string(&tick1.state_snapshot).expect("tick 1 JSON");
                assert!(
                    tick1_text.contains("captured-payload"),
                    "tick 1 snapshot after fs.readFileSync must observe captured file data: {tick1_text}"
                );
                assert!(
                    !tick1_text.contains("TT_STATE_MARKER"),
                    "tick 1 snapshot before summary allocation must not yet contain TT_STATE_MARKER"
                );

                let overflow = time_travel_inspect(
                    &capture,
                    &NativeTimeTravelRequest {
                        tick: Some(report.total_ticks + 1),
                        ..NativeTimeTravelRequest::default()
                    },
                )
                .expect_err("out-of-range tick must fail closed");
                assert!(overflow.contains("out of range"), "{overflow}");

                // Exercise deterministic --robot JSONL protocol including forward/back/goto/inspect/why/bad input.
                let robot_request = NativeTimeTravelRobotRequest {
                    lines: vec![
                        r#"{"cmd":"state"}"#.to_string(),
                        r#"{"cmd":"step"}"#.to_string(),
                        r#"{"cmd":"step"}"#.to_string(),
                        r#"{"cmd":"back"}"#.to_string(),
                        format!(r#"{{"cmd":"goto","tick":{}}}"#, report.total_ticks),
                        format!(r#"{{"cmd":"inspect","tick":{}}}"#, report.total_ticks),
                        r#"{"cmd":"add_breakpoint","breakpoint":{"type":"kind_is","kind":"PosteriorObserved"}}"#
                            .to_string(),
                        r#"{"cmd":"goto","tick":0}"#.to_string(),
                        r#"{"cmd":"run_until_break"}"#.to_string(),
                        format!(r#"{{"cmd":"why","tick":{}}}"#, report.why_tick),
                        r#"{"cmd":"events_at","tick":0}"#.to_string(),
                        r#"not-valid-json"#.to_string(),
                    ],
                    checkpoint_interval: Some(1),
                    redact_secret_values: true,
                    require_policy_equivalence: true,
                };
                let first = time_travel_robot(&capture, &robot_request).expect("first robot run");
                let second = time_travel_robot(&capture, &robot_request).expect("second robot run");
                assert_eq!(first, second, "robot transcript must be byte-identical");
                assert_eq!(first.len(), robot_request.lines.len());
                let parsed: Vec<serde_json::Value> = first
                    .iter()
                    .map(|line| serde_json::from_str(line).expect("valid robot JSON line"))
                    .collect();
                assert_eq!(parsed[0]["ok"], true);
                assert_eq!(parsed[0]["payload"]["kind"], "state");
                assert_eq!(parsed[3]["payload"]["state"]["tick"], 1);
                assert_eq!(parsed[5]["ok"], true);
                assert_eq!(parsed[5]["payload"]["kind"], "inspection");
                assert!(
                    first[5].contains("TT_STATE_MARKER"),
                    "robot inspect must return verified offline host-I/O state: {}",
                    first[5]
                );
                assert_eq!(
                    parsed[6]["ok"], true,
                    "add_breakpoint must succeed: {}",
                    first[6]
                );
                assert_eq!(parsed[6]["payload"]["kind"], "breakpoint_added");
                assert_eq!(parsed[8]["ok"], true);
                assert_eq!(parsed[8]["payload"]["kind"], "break_hit");
                assert_eq!(parsed[9]["ok"], true);
                assert_eq!(parsed[9]["payload"]["kind"], "why");
                assert_eq!(parsed[11]["ok"], false);
                assert!(
                    parsed[11]["error"]
                        .as_str()
                        .unwrap_or("")
                        .contains("bad request")
                );
                assert!(
                    !output_path.exists(),
                    "robot session must never repeat live fs writes"
                );
            });
        }

        #[test]
        fn native_time_travel_redacts_secret_env_values_by_default() {
            on_native_stack(|| {
                let secret = "SUPER_SECRET_TOKEN_XYZ_98765";
                let source = r#"
const secret = process.env.TOP_SECRET_API_KEY;
const box = { leaked: secret, public_label: 'SAFE_PUBLIC_MARKER' };
const t1 = performance.now();
box.public_label + ':' + (t1 >= 0);
"#;
                let capture = record_environment(
                    source,
                    BTreeMap::from([("TOP_SECRET_API_KEY".to_string(), secret.to_string())]),
                )
                .expect("record env capture");

                let report = time_travel_inspect(&capture, &NativeTimeTravelRequest::default())
                    .expect("env time travel inspect");
                assert_eq!(report.verification_scope, "guest_execution");
                assert!(!report.policy_equivalence_certified);
                assert!(report.state_snapshot_verified);
                assert!(report.total_ticks >= 1, "expected performance.now() tick");
                assert_eq!(report.selected_tick, report.total_ticks);
                assert!(
                    report.secret_values_redacted >= 1,
                    "expected at least one Secret value redacted, got {}",
                    report.secret_values_redacted
                );
                let serialized = serde_json::to_string(&report).expect("serialize report");
                assert!(
                    !serialized.contains(secret),
                    "default redacted report must never expose Secret env values"
                );
                assert!(
                    serialized.contains("[redacted:secret]")
                        || serialized.contains("secret_label_redacted"),
                    "expected explicit secret redaction marker in snapshot"
                );
                assert!(
                    serialized.contains("SAFE_PUBLIC_MARKER"),
                    "surgical IFC redaction must preserve non-secret guest values"
                );
                let debug_text = format!("{report:?}");
                assert!(!debug_text.contains(secret));
                assert!(!debug_text.contains("SAFE_PUBLIC_MARKER"));

                let robot = time_travel_robot(
                    &capture,
                    &NativeTimeTravelRobotRequest {
                        lines: vec![
                            format!(r#"{{"cmd":"goto","tick":{}}}"#, report.total_ticks),
                            r#"{"cmd":"inspect"}"#.to_string(),
                        ],
                        checkpoint_interval: None,
                        redact_secret_values: true,
                        require_policy_equivalence: false,
                    },
                )
                .expect("robot env inspect");
                assert_eq!(robot.len(), 2);
                assert!(
                    !robot[1].contains(secret),
                    "default redacted robot inspect must never expose Secret env values"
                );
                assert!(
                    robot[1].contains("SAFE_PUBLIC_MARKER"),
                    "robot inspect must preserve non-secret guest values"
                );
                let parsed: serde_json::Value =
                    serde_json::from_str(&robot[1]).expect("valid robot JSON");
                assert_eq!(parsed["ok"], true);
                assert_eq!(parsed["payload"]["kind"], "inspection");
                assert!(
                    parsed["payload"]["secret_values_redacted"]
                        .as_u64()
                        .unwrap_or(0)
                        >= 1
                );

                // Directly verify surgical redaction across all 7 IFC-labeled HeapObject wire slots
                // (property_labels, derived_constructor_parent_label, ES2022 PrivateElement::Field,
                // WeakRefTarget, RegExpStringIteratorSlots, Symbol data+accessor property labels,
                // and ArrayBufferBacking) while keeping Public peers intact.
                let mut wire_obj = serde_json::json!({
                    "properties": {
                        "secret_prop": "SECRET_PROP_VALUE",
                        "public_prop": "PUBLIC_PROP_VALUE"
                    },
                    "property_labels": {
                        "secret_prop": "Secret",
                        "public_prop": "Public"
                    },
                    "derived_constructor_parent": "SECRET_PARENT_VALUE",
                    "derived_constructor_parent_label": "TopSecret",
                    "private_elements": [
                        {
                            "symbol_id": 1,
                            "element": {
                                "Field": {
                                    "value": "SECRET_PRIVATE_FIELD",
                                    "label": "Secret"
                                }
                            }
                        },
                        {
                            "symbol_id": 2,
                            "element": {
                                "Field": {
                                    "value": "PUBLIC_PRIVATE_FIELD",
                                    "label": "Public"
                                }
                            }
                        }
                    ],
                    "weak_ref_target": {
                        "value": "SECRET_WEAKREF_TARGET",
                        "label": "Secret"
                    },
                    "host_slots": {
                        "RegExpStringIterator": {
                            "subject": "SECRET_REGEX_SUBJECT",
                            "subject_label": "Secret",
                            "global": true,
                            "full_unicode": false,
                            "done": false
                        }
                    },
                    "symbol_properties": [
                        {
                            "symbol_id": 7,
                            "kind": "data",
                            "value": "SECRET_SYM_DATA_VALUE"
                        },
                        {
                            "symbol_id": 8,
                            "kind": "accessor",
                            "get": "SECRET_SYM_GETTER",
                            "set": "PUBLIC_SYM_SETTER"
                        },
                        {
                            "symbol_id": 9,
                            "kind": "data",
                            "value": "PUBLIC_SYM_DATA_VALUE"
                        }
                    ],
                    "symbol_property_labels": [
                        {
                            "symbol_id": 7,
                            "kind": "data",
                            "value": "Secret"
                        },
                        {
                            "symbol_id": 8,
                            "kind": "accessor",
                            "get": "TopSecret",
                            "set": "Public"
                        },
                        {
                            "symbol_id": 9,
                            "kind": "data",
                            "value": "Public"
                        }
                    ],
                    "array_buffer": {
                        "bytes": [83, 69, 67, 82, 69, 84],
                        "label": "Secret",
                        "max_byte_length": null,
                        "detached": false,
                        "views": []
                    }
                });
                let wire_redacted = redact_secret_heap_object_fields(
                    wire_obj.as_object_mut().expect("wire JSON object"),
                );
                assert_eq!(wire_redacted, 8, "all 8 secret slots must be redacted");
                let wire_text = serde_json::to_string(&wire_obj).expect("serialize wire object");
                for secret_val in [
                    "SECRET_PROP_VALUE",
                    "SECRET_PARENT_VALUE",
                    "SECRET_PRIVATE_FIELD",
                    "SECRET_WEAKREF_TARGET",
                    "SECRET_REGEX_SUBJECT",
                    "SECRET_SYM_DATA_VALUE",
                    "SECRET_SYM_GETTER",
                    "[83,69,67,82,69,84]",
                ] {
                    assert!(
                        !wire_text.contains(secret_val),
                        "wire redaction leaked {secret_val}: {wire_text}"
                    );
                }
                assert!(wire_text.contains("PUBLIC_PROP_VALUE"));
                assert!(wire_text.contains("PUBLIC_PRIVATE_FIELD"));
                assert!(wire_text.contains("PUBLIC_SYM_SETTER"));
                assert!(wire_text.contains("PUBLIC_SYM_DATA_VALUE"));

                // Public ArrayBufferBacking bytes must remain intact.
                let mut public_ab = serde_json::json!({
                    "array_buffer": {
                        "bytes": [79, 75],
                        "label": "Public",
                        "max_byte_length": null,
                        "detached": false,
                        "views": []
                    }
                });
                assert_eq!(
                    redact_secret_heap_object_fields(
                        public_ab
                            .as_object_mut()
                            .expect("public array buffer object")
                    ),
                    0
                );
                assert_eq!(
                    public_ab["array_buffer"]["bytes"],
                    serde_json::json!([79, 75])
                );
            });
        }

        #[test]
        #[cfg(unix)]
        fn native_time_travel_enforces_policy_scope_and_rejects_failures_and_tampering() {
            on_native_stack(|| {
                // 1. Capture without frozen module sources cannot certify policy equivalence.
                let env_capture = record_environment("const x = 21 + 21; x;", BTreeMap::new())
                    .expect("record pure capture without module sources");
                let err = time_travel_inspect(
                    &env_capture,
                    &NativeTimeTravelRequest {
                        require_policy_equivalence: true,
                        ..NativeTimeTravelRequest::default()
                    },
                )
                .expect_err("guest-only capture must not certify policy equivalence");
                assert!(err.contains("policy"), "{err}");

                // 2. Failure-prefix captures are refused (no fabricated completion cursor).
                let root = tempfile::tempdir().expect("tempdir");
                let failed = record_frozen_exception(root.path(), "throw new Error('boom');");
                assert!(
                    time_travel_inspect(&failed, &NativeTimeTravelRequest::default())
                        .expect_err("failed capture must be refused")
                        .contains("completed native capture")
                );
                assert!(
                    time_travel_robot(
                        &failed,
                        &NativeTimeTravelRobotRequest {
                            lines: vec![r#"{"cmd":"state"}"#.to_string()],
                            checkpoint_interval: None,
                            redact_secret_values: true,
                            require_policy_equivalence: false,
                        },
                    )
                    .expect_err("failed capture robot session must be refused")
                    .contains("completed native capture")
                );

                // 3. Tampered decisions fail closed under require_policy_equivalence.
                let valid = record_frozen_execution(
                    root.path(),
                    "const answer = 6 * 7; console.log(answer); answer;",
                    ["module_load", "builtin"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
                );
                let mut tampered_payload: NativeReplayPayload =
                    serde_json::from_str(&valid.payload_json).expect("decode valid");
                if let CapturedAttempt::Completed(expected) = &mut tampered_payload.expected {
                    expected.decisions = serde_json::json!(["tampered"]);
                }
                let tampered = encode_capture(&tampered_payload).expect("encode tampered");
                let err = time_travel_inspect(
                    &tampered,
                    &NativeTimeTravelRequest {
                        require_policy_equivalence: true,
                        ..NativeTimeTravelRequest::default()
                    },
                )
                .expect_err("tampered decisions must fail policy-equivalence time travel");
                assert!(err.contains("policy"), "{err}");
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(payload: &str) -> NativeReplayCapture {
        NativeReplayCapture {
            schema_version: NATIVE_REPLAY_CAPTURE_SCHEMA.to_string(),
            payload_json: payload.to_string(),
            payload_sha256: hex::encode(Sha256::digest(payload.as_bytes())),
        }
    }

    fn completed_policy_candidate() -> NativeReplayOutcome {
        NativeReplayOutcome {
            schema_version: NATIVE_REPLAY_OUTCOME_SCHEMA.to_string(),
            replay_kind: "native_reexecution".to_string(),
            verification_scope: "guest_execution".to_string(),
            module_load_disabled: false,
            matched: true,
            divergences: Vec::new(),
            captured_trace_id: "policy-scope-test".to_string(),
            replay_trace_id: "policy-scope-test".to_string(),
            captured_terminal_state: NativeReplayTerminalState::Completed,
            replay_terminal_state: NativeReplayTerminalState::Completed,
            terminal_state_match: true,
            ir3_hash_match: Some(true),
            ir4_witness_match: Some(true),
            execution_value_match: Some(true),
            instruction_count_match: Some(true),
            console_match: true,
            host_effects_match: true,
            nondeterminism_trace_match: Some(true),
            lane_match: Some(true),
            exit_code_match: Some(true),
            exception_value_match: None,
            decisions_match: Some(true),
            policy_comparison_note: "captured control decisions".to_string(),
        }
    }

    fn assert_policy_refusal(candidate: NativeReplayOutcome, label: &str) {
        assert!(!candidate.satisfies_policy_equivalence(), "{label}");
        let error = candidate.enforce_policy_equivalence().unwrap_err();
        assert!(!error.is_empty(), "refusal must explain {label}");
        let refused = candidate.into_policy_equivalence_outcome();
        assert_eq!(refused.verification_scope, POLICY_EQUIVALENCE_SCOPE);
        assert!(!refused.matched, "scope promotion must preserve {label}");
        assert!(!refused.divergences.is_empty(), "{label}");
    }

    fn worker_expectation(
        state: NativeReplayTerminalState,
        frozen_modules: bool,
        failure_context: bool,
    ) -> NativeReplayWorkerExpectation {
        let mut payload = serde_json::json!({
            "package": {
                "source": "PRIVATE_SOURCE",
                "capabilities": ["fs_read", "fs_write", "module_load"],
            },
            "host_effect_transcript": [{"value": "PRIVATE_HOST_VALUE"}],
            "expected": {
                "trace_id": "policy-scope-test",
                "terminal_state": state,
            },
        });
        if frozen_modules {
            payload["module_sources"] = serde_json::json!({"capsule": "PRIVATE_CAPSULE"});
        }
        if failure_context {
            payload["expected"]["failure_context"] = serde_json::json!({"ir3_hash": "captured"});
        }
        let capture = envelope(&payload.to_string());
        let expected = NativeReplayWorkerExpectation::from_capture(&capture).unwrap();
        assert_eq!(expected.capture_payload_sha256, capture.payload_sha256);
        assert_eq!(
            expected.declared_capabilities,
            ["fs_read", "fs_write", "module_load"]
        );
        assert_eq!(expected.captured_host_effects, 1);
        assert!(!expected.process_capture);
        expected
    }

    #[test]
    fn module_restriction_requests_are_versioned_bounded_and_preserve_legacy_encoding() {
        let legacy = r#"{"denied_capabilities":["fs_write"]}"#;
        let request: NativeCounterfactualRequest = serde_json::from_str(legacy).unwrap();
        request.validate().unwrap();
        assert!(request.module_restrictions.is_none());
        assert_eq!(serde_json::to_string(&request).unwrap(), legacy);

        let mut request = NativeCounterfactualRequest {
            denied_capabilities: Vec::new(),
            module_restrictions: Some(NativeCounterfactualModuleRestrictions {
                schema_version: NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA.into(),
                denied_source_paths: vec![
                    "nested space/literal?#.mjs".into(),
                    "literal%3F.mjs".into(),
                ],
            }),
        };
        request.validate().unwrap();
        let encoded = serde_json::to_string(&request).unwrap();
        assert_eq!(
            serde_json::from_str::<NativeCounterfactualRequest>(&encoded).unwrap(),
            request
        );
        request.denied_capabilities.push("fs_write".into());
        request.validate().unwrap();
        request
            .module_restrictions
            .as_mut()
            .unwrap()
            .schema_version
            .push_str("-other");
        assert!(request.validate().is_err());
        request.module_restrictions.as_mut().unwrap().schema_version =
            NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA.into();
        for invalid in [
            String::new(),
            "/absolute.cjs".into(),
            "./dep.cjs".into(),
            "a/../dep.cjs".into(),
            "a//dep.cjs".into(),
            "a\\dep.cjs".into(),
            "a\n.cjs".into(),
            "x".repeat(4097),
            std::iter::repeat_n("a", 65).collect::<Vec<_>>().join("/"),
        ] {
            request
                .module_restrictions
                .as_mut()
                .unwrap()
                .denied_source_paths = vec![invalid.clone()];
            assert!(request.validate().is_err(), "{invalid:?}");
        }
        for paths in [
            Vec::new(),
            vec!["a.cjs".into(), "a.cjs".into()],
            (0..33).map(|index| format!("{index}.cjs")).collect(),
        ] {
            request
                .module_restrictions
                .as_mut()
                .unwrap()
                .denied_source_paths = paths;
            assert!(request.validate().is_err());
        }
        assert!(serde_json::from_str::<NativeCounterfactualRequest>(
            r#"{"denied_capabilities":[],"module_restrictions":{"schema_version":"franken-node/native-counterfactual-module-restrictions/v1","denied_source_paths":["a.cjs"],"package":"invented"}}"#,
        ).is_err());
    }

    #[test]
    fn module_policy_commitment_binds_authority_and_target_identity() {
        let policy = serde_json::json!({
            "granted_capabilities": ["module_load", "fs_read"],
            "denied_specifiers": ["id-a", "id-b"],
            "denied_host_api_descriptors": [],
        });
        let reordered: serde_json::Value = serde_json::from_str(
            r#"{"denied_host_api_descriptors":[],"denied_specifiers":["id-a","id-b"],"granted_capabilities":["module_load","fs_read"]}"#,
        ).unwrap();
        let digest = native_module_policy_sha256(&policy).unwrap();
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, native_module_policy_sha256(&reordered).unwrap());
        for (field, value) in [
            ("granted_capabilities", serde_json::json!(["module_load"])),
            ("denied_specifiers", serde_json::json!(["id-a"])),
            ("denied_specifiers", serde_json::json!(["id-a", "id-c"])),
            (
                "denied_host_api_descriptors",
                serde_json::json!(["extra-policy"]),
            ),
        ] {
            let mut changed = policy.clone();
            changed[field] = value;
            assert_ne!(
                digest,
                native_module_policy_sha256(&changed).unwrap(),
                "{field}"
            );
        }
    }

    #[test]
    fn module_counterfactual_worker_binds_expansion_policy_and_typed_denial_scope() {
        let request = NativeCounterfactualRequest {
            denied_capabilities: Vec::new(),
            module_restrictions: Some(NativeCounterfactualModuleRestrictions {
                schema_version: NATIVE_COUNTERFACTUAL_MODULE_RESTRICTION_SCHEMA.into(),
                denied_source_paths: vec!["dep.mjs".into()],
            }),
        };
        let expected_modules = NativeCounterfactualModuleExpectation {
            installed: NativeCounterfactualModuleOutcome {
                graph_input_hash: "authenticated-graph".into(),
                denied_sources: vec![NativeCounterfactualModuleBinding {
                    source_path: "dep.mjs".into(),
                    source_sha256: "a".repeat(64),
                    denied_module_ids: vec![
                        "id-filename".into(),
                        "id-query-one".into(),
                        "id-query-two".into(),
                    ],
                }],
                policy_sha256: "b".repeat(64),
                observed_denial: None,
            },
            known_referrers: std::collections::BTreeSet::from(["id-entry".into()]),
            policy_id: "captured-policy".into(),
        };
        let mut observed_modules = expected_modules.installed.clone();
        observed_modules.observed_denial = Some(NativeCounterfactualModuleDenial {
            module_id: "id-query-one".into(),
            request_specifier: "./PRIVATE_MODULE.mjs?one".into(),
            referrer: Some("id-entry".into()),
            resolution_kind: "load".into(),
        });
        assert!(!format!("{:?}", observed_modules.observed_denial).contains("PRIVATE_MODULE"));
        for (state, scope) in [
            (
                NativeReplayTerminalState::Completed,
                NATIVE_COUNTERFACTUAL_MODULE_SCOPE,
            ),
            (
                NativeReplayTerminalState::UncaughtException,
                NATIVE_COUNTERFACTUAL_MODULE_FAILURE_SCOPE,
            ),
            (
                NativeReplayTerminalState::EngineFailure,
                NATIVE_COUNTERFACTUAL_MODULE_ENGINE_FAILURE_SCOPE,
            ),
        ] {
            let mut parent =
                worker_expectation(state, true, state != NativeReplayTerminalState::Completed);
            parent.modules = Some(expected_modules.clone());
            let retained = parent.declared_capabilities.clone();
            let outcome = NativeCounterfactualOutcome {
                schema_version: NATIVE_COUNTERFACTUAL_MODULE_OUTCOME_SCHEMA.into(),
                execution_kind: "native_counterfactual".into(),
                verification_scope: scope.into(),
                capture_payload_sha256: parent.capture_payload_sha256.clone(),
                baseline: if state == NativeReplayTerminalState::Completed {
                    completed_policy_candidate().into_policy_equivalence_outcome()
                } else {
                    failed_worker_outcome(state, true)
                },
                denied_capabilities: Vec::new(),
                retained_declared_capabilities: retained.clone(),
                terminal_state: NativeReplayTerminalState::EngineFailure,
                execution_value: None,
                exception_value: None,
                engine_failure: Some("typed module policy refusal".into()),
                exit_code: None,
                instructions_executed: None,
                console_output: Vec::new(),
                captured_host_effects: 1,
                consumed_host_effects: 0,
                unused_original_host_effects: 1,
                ordered_effects: None,
                modules: Some(observed_modules.clone()),
                console_matches_original: false,
                execution_value_matches_original: None,
                terminal_state_matches_original: state == NativeReplayTerminalState::EngineFailure,
                replay_certified: false,
                policy_equivalence_certified: false,
            };
            let validate = |candidate: &NativeCounterfactualOutcome| {
                parent.validate_outcome(&candidate.baseline, POLICY_EQUIVALENCE_SCOPE)?;
                candidate.validate_for_request(
                    &parent.capture_payload_sha256,
                    &request,
                    &retained,
                    1,
                    None,
                    parent.modules.as_ref(),
                )
            };
            validate(&outcome).unwrap();
            for mutation in [
                "graph",
                "source",
                "source-hash",
                "missing-id",
                "added-id",
                "reordered-ids",
                "policy",
                "unknown-target",
                "unknown-referrer",
                "absent-referrer",
                "kind",
                "empty-request",
                "missing-modules",
                "schema",
                "scope",
                "certificate",
            ] {
                let mut changed = outcome.clone();
                let modules = changed.modules.as_mut().unwrap();
                match mutation {
                    "graph" => modules.graph_input_hash.push('x'),
                    "source" => modules.denied_sources[0].source_path.push('x'),
                    "source-hash" => modules.denied_sources[0].source_sha256 = "c".repeat(64),
                    "missing-id" => {
                        modules.denied_sources[0].denied_module_ids.pop();
                    }
                    "added-id" => modules.denied_sources[0]
                        .denied_module_ids
                        .push("another-id".into()),
                    "reordered-ids" => modules.denied_sources[0].denied_module_ids.swap(0, 1),
                    "policy" => modules.policy_sha256 = "d".repeat(64),
                    "unknown-target" => {
                        modules.observed_denial.as_mut().unwrap().module_id = "unknown".into()
                    }
                    "unknown-referrer" => {
                        modules.observed_denial.as_mut().unwrap().referrer = Some("unknown".into())
                    }
                    "absent-referrer" => modules.observed_denial.as_mut().unwrap().referrer = None,
                    "kind" => {
                        modules.observed_denial.as_mut().unwrap().resolution_kind =
                            "lookup_paths".into()
                    }
                    "empty-request" => modules
                        .observed_denial
                        .as_mut()
                        .unwrap()
                        .request_specifier
                        .clear(),
                    "missing-modules" => changed.modules = None,
                    "schema" => {
                        changed.schema_version = NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA.into()
                    }
                    "scope" => changed.verification_scope = NATIVE_COUNTERFACTUAL_SCOPE.into(),
                    "certificate" => changed.policy_equivalence_certified = true,
                    _ => unreachable!(),
                }
                assert!(validate(&changed).is_err(), "{state:?}/{mutation}");
            }
            let mut completed = outcome.clone();
            completed.terminal_state = NativeReplayTerminalState::Completed;
            completed.terminal_state_matches_original =
                state == NativeReplayTerminalState::Completed;
            completed.execution_value = Some("done".into());
            completed.instructions_executed = Some(1);
            completed.engine_failure = None;
            completed.execution_value_matches_original =
                (state == NativeReplayTerminalState::Completed).then_some(true);
            assert!(
                validate(&completed).is_err(),
                "a reported denial cannot be a completed branch"
            );
            completed.modules.as_mut().unwrap().observed_denial = None;
            validate(&completed).unwrap();
            assert!(
                outcome
                    .validate_for_request(
                        &parent.capture_payload_sha256,
                        &request,
                        &retained,
                        1,
                        None,
                        None
                    )
                    .is_err(),
                "worker targets cannot define their own scope"
            );
            let ordered = OrderedEffectExpectation::new();
            assert!(
                outcome
                    .validate_for_request(
                        &parent.capture_payload_sha256,
                        &request,
                        &retained,
                        1,
                        Some(&ordered),
                        parent.modules.as_ref()
                    )
                    .is_err()
            );
            if state != NativeReplayTerminalState::Completed {
                let historical = worker_expectation(state, true, false);
                assert!(
                    historical
                        .validate_outcome(&outcome.baseline, POLICY_EQUIVALENCE_SCOPE)
                        .is_err(),
                    "a module restriction cannot supply missing original failure context"
                );
            }
        }
    }

    fn ordered_journal_fixture() -> serde_json::Value {
        serde_json::json!([
            {"effect_family": "host_io", "request": {"path": "PRIVATE_FIRST", "operation": "read"}, "outcome": {"Ok": {"bytes": [11, 12]}}},
            {"effect_family": "process_spawn", "request": {"executable": "PRIVATE_PROCESS", "arguments": ["first"]}, "outcome": {"Ok": {"status": 0}}},
            {"effect_family": "host_io", "request": {"path": "PRIVATE_SECOND", "operation": "write"}, "outcome": {"Ok": {"written": 2}}},
            {"effect_family": "process_spawn", "request": {"executable": "PRIVATE_PROCESS", "arguments": ["second"]}, "outcome": {"Err": {"code": "PRIVATE_DENIAL"}}},
        ])
    }

    #[test]
    fn ordered_effect_commitments_bind_exact_prefix_contents_and_order() {
        let journal = ordered_journal_fixture();
        let expected: OrderedEffectExpectation = serde_json::from_value(journal.clone()).unwrap();
        assert_eq!(expected.summary(0).unwrap().consumed_effects, 0);
        assert_eq!(expected.summary(3).unwrap().captured_effects, 4);
        assert_eq!(expected.summary(3).unwrap().consumed_process_effects, 1);
        assert_eq!(expected.host_effects(3), Some(2));
        assert!(expected.summary(5).is_err());
        assert!(!format!("{expected:?}").contains("PRIVATE_"));

        let mut appended = OrderedEffectExpectation::new();
        for entry in journal.as_array().unwrap() {
            appended.append(entry).unwrap();
        }
        for count in 0..=4 {
            assert_eq!(
                appended.summary(count).unwrap(),
                expected.summary(count).unwrap()
            );
        }
        let differently_ordered_keys = serde_json::from_str::<OrderedEffectExpectation>(
            r#"[{"outcome":{"Ok":{"bytes":[11,12]}},"request":{"operation":"read","path":"PRIVATE_FIRST"},"effect_family":"host_io"}]"#,
        ).unwrap();
        assert_eq!(
            differently_ordered_keys
                .summary(1)
                .unwrap()
                .consumed_prefix_sha256,
            expected.summary(1).unwrap().consumed_prefix_sha256,
        );
        for mutation in [
            "same-family-order",
            "cross-family-order",
            "request",
            "outcome",
        ] {
            let mut changed = journal.clone();
            match mutation {
                "same-family-order" => changed.as_array_mut().unwrap().swap(0, 2),
                "cross-family-order" => changed.as_array_mut().unwrap().swap(0, 1),
                "request" => changed[0]["request"]["path"] = serde_json::json!("ANOTHER_INPUT"),
                "outcome" => changed[0]["outcome"] = serde_json::json!({"Ok": {"bytes": [13]}}),
                _ => unreachable!(),
            }
            let changed: OrderedEffectExpectation = serde_json::from_value(changed).unwrap();
            assert_eq!(changed.total_host_effects(), expected.total_host_effects());
            assert_ne!(
                changed.summary(4).unwrap().consumed_prefix_sha256,
                expected.summary(4).unwrap().consumed_prefix_sha256,
                "{mutation}",
            );
        }
        let mut changed_tail = journal;
        changed_tail[3]["outcome"] = serde_json::json!({"Ok": {"status": 1}});
        let changed_tail: OrderedEffectExpectation = serde_json::from_value(changed_tail).unwrap();
        assert_eq!(
            changed_tail.summary(3).unwrap(),
            expected.summary(3).unwrap()
        );
        assert_ne!(
            changed_tail.summary(4).unwrap(),
            expected.summary(4).unwrap()
        );
    }

    #[test]
    fn ordered_counterfactual_worker_requires_the_exact_original_global_prefix() {
        let journal = ordered_journal_fixture();
        let ordered: OrderedEffectExpectation = serde_json::from_value(journal.clone()).unwrap();
        let request = NativeCounterfactualRequest {
            denied_capabilities: vec!["fs_write".into()],
            module_restrictions: None,
        };
        let retained = vec![
            "fs_read".into(),
            "module_load".into(),
            "process_spawn".into(),
        ];
        for (state, scope) in [
            (
                NativeReplayTerminalState::Completed,
                NATIVE_COUNTERFACTUAL_ORDERED_SCOPE,
            ),
            (
                NativeReplayTerminalState::UncaughtException,
                NATIVE_COUNTERFACTUAL_ORDERED_FAILURE_SCOPE,
            ),
            (
                NativeReplayTerminalState::EngineFailure,
                NATIVE_COUNTERFACTUAL_ORDERED_ENGINE_FAILURE_SCOPE,
            ),
        ] {
            let mut expectation =
                worker_expectation(state, true, state != NativeReplayTerminalState::Completed);
            expectation.captured_host_effects = 2;
            expectation.process_capture = true;
            expectation.ordered_effects = Some(ordered.clone());
            expectation
                .declared_capabilities
                .push("process_spawn".into());
            let baseline = if state == NativeReplayTerminalState::Completed {
                completed_policy_candidate().into_policy_equivalence_outcome()
            } else {
                failed_worker_outcome(state, true)
            };
            let outcome = NativeCounterfactualOutcome {
                schema_version: NATIVE_COUNTERFACTUAL_ORDERED_OUTCOME_SCHEMA.into(),
                execution_kind: "native_counterfactual".into(),
                verification_scope: scope.into(),
                capture_payload_sha256: expectation.capture_payload_sha256.clone(),
                baseline,
                denied_capabilities: request.denied_capabilities.clone(),
                retained_declared_capabilities: retained.clone(),
                terminal_state: NativeReplayTerminalState::EngineFailure,
                execution_value: None,
                exception_value: None,
                engine_failure: Some("capability denied: fs_write".into()),
                exit_code: None,
                instructions_executed: None,
                console_output: Vec::new(),
                captured_host_effects: 2,
                consumed_host_effects: 1,
                unused_original_host_effects: 1,
                ordered_effects: Some(ordered.summary(2).unwrap()),
                modules: None,
                console_matches_original: false,
                execution_value_matches_original: None,
                terminal_state_matches_original: state == NativeReplayTerminalState::EngineFailure,
                replay_certified: false,
                policy_equivalence_certified: false,
            };
            let validate = |candidate: &NativeCounterfactualOutcome| {
                expectation.validate_outcome(&candidate.baseline, POLICY_EQUIVALENCE_SCOPE)?;
                candidate.validate_for_request(
                    &expectation.capture_payload_sha256,
                    &request,
                    &retained,
                    expectation.captured_host_effects,
                    expectation.ordered_effects.as_ref(),
                    expectation.modules.as_ref(),
                )
            };
            validate(&outcome).unwrap();
            let encoded = serde_json::to_value(&outcome).unwrap();
            for (field, value) in [
                ("captured_effects", serde_json::json!(5)),
                ("consumed_effects", serde_json::json!(1)),
                ("consumed_effects", serde_json::json!(5)),
                ("unused_original_effects", serde_json::json!(1)),
                ("captured_process_effects", serde_json::json!(3)),
                ("consumed_process_effects", serde_json::json!(0)),
                ("unused_original_process_effects", serde_json::json!(0)),
                ("consumed_prefix_sha256", serde_json::json!("0".repeat(64))),
            ] {
                let mut changed = encoded.clone();
                changed["ordered_effects"][field] = value;
                assert!(
                    validate(&serde_json::from_value(changed).unwrap()).is_err(),
                    "{state:?}/{field}"
                );
            }
            for (field, value) in [
                (
                    "schema_version",
                    serde_json::json!(NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA),
                ),
                (
                    "verification_scope",
                    serde_json::json!(NATIVE_COUNTERFACTUAL_SCOPE),
                ),
                ("ordered_effects", serde_json::Value::Null),
                ("replay_certified", serde_json::json!(true)),
                ("policy_equivalence_certified", serde_json::json!(true)),
            ] {
                let mut changed = encoded.clone();
                changed[field] = value;
                assert!(
                    validate(&serde_json::from_value(changed).unwrap()).is_err(),
                    "{state:?}/{field}"
                );
            }
            let mut reordered = journal.clone();
            reordered.as_array_mut().unwrap().swap(0, 2);
            let reordered: OrderedEffectExpectation = serde_json::from_value(reordered).unwrap();
            let mut changed = outcome.clone();
            changed.ordered_effects = Some(reordered.summary(2).unwrap());
            assert!(
                validate(&changed).is_err(),
                "same counts cannot hide changed input order"
            );
            let mut changed = outcome.clone();
            changed.consumed_host_effects = 2;
            changed.unused_original_host_effects = 0;
            assert!(
                validate(&changed).is_err(),
                "global prefix fixes host-family position"
            );
            assert!(
                outcome
                    .validate_for_request(
                        &expectation.capture_payload_sha256,
                        &request,
                        &retained,
                        2,
                        None,
                        None,
                    )
                    .is_err(),
                "an unbound journal cannot gain the ordered scope"
            );
            if state != NativeReplayTerminalState::Completed {
                expectation.failure_context = false;
                assert!(
                    expectation
                        .validate_outcome(&outcome.baseline, POLICY_EQUIVALENCE_SCOPE)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn ordered_worker_projection_rejects_missing_or_inconsistent_journals() {
        let payload = serde_json::json!({
            "package": {"capabilities": ["module_load", "fs_read", "fs_write", "process_spawn"]},
            "host_effect_transcript": [null, null],
            "process": {"journal": ordered_journal_fixture()},
            "expected": {"trace_id": "ordered-projection", "terminal_state": "completed"},
            "module_sources": {},
        });
        let expected =
            NativeReplayWorkerExpectation::from_capture(&envelope(&payload.to_string())).unwrap();
        assert_eq!(
            expected
                .ordered_effects
                .as_ref()
                .unwrap()
                .summary(4)
                .unwrap()
                .captured_process_effects,
            2
        );
        for changed_process in [
            serde_json::json!({}),
            serde_json::json!({"journal": null}),
            serde_json::json!({"journal": {"count": 4}}),
            serde_json::json!({"journal": []}),
            serde_json::json!({"journal": [{"effect_family": "invented", "request": {}, "outcome": {}}]}),
            serde_json::json!({"journal": [{"effect_family": "process_spawn", "request": {}}]}),
        ] {
            let mut changed = payload.clone();
            changed["process"] = changed_process;
            assert!(
                NativeReplayWorkerExpectation::from_capture(&envelope(&changed.to_string()))
                    .is_err()
            );
        }
    }

    fn failed_worker_outcome(
        state: NativeReplayTerminalState,
        failure_context: bool,
    ) -> NativeReplayOutcome {
        let mut outcome = completed_policy_candidate();
        outcome.captured_terminal_state = state;
        outcome.replay_terminal_state = state;
        outcome.verification_scope = match state {
            NativeReplayTerminalState::UncaughtException => "guest_failure_prefix",
            NativeReplayTerminalState::EngineFailure => "engine_failure_prefix",
            NativeReplayTerminalState::Completed => panic!("failure fixture requires a failure"),
        }
        .to_string();
        outcome.ir3_hash_match = failure_context.then_some(true);
        outcome.instruction_count_match = failure_context.then_some(true);
        outcome.nondeterminism_trace_match = failure_context.then_some(true);
        outcome.ir4_witness_match = None;
        outcome.execution_value_match = None;
        outcome.lane_match = None;
        outcome.exit_code_match = None;
        outcome.decisions_match = None;
        outcome.exception_value_match =
            (state == NativeReplayTerminalState::UncaughtException).then_some(true);
        outcome
    }

    #[test]
    fn certified_guest_exception_prefix_requires_every_failure_witness_without_policy_promotion() {
        let original = failed_worker_outcome(NativeReplayTerminalState::UncaughtException, true);
        assert!(original.satisfies_certified_guest_exception_prefix());
        worker_expectation(NativeReplayTerminalState::UncaughtException, true, true)
            .validate_outcome(&original, POLICY_EQUIVALENCE_SCOPE)
            .unwrap();
        assert_policy_refusal(
            original.clone(),
            "certified exception is not a completed policy proof",
        );
        let encoded = serde_json::to_value(&original).unwrap();
        for field in [
            "ir3_hash_match",
            "instruction_count_match",
            "nondeterminism_trace_match",
            "exception_value_match",
        ] {
            for value in [serde_json::Value::Null, serde_json::json!(false)] {
                let mut changed = encoded.clone();
                changed[field] = value;
                let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
                assert!(
                    !candidate.satisfies_certified_guest_exception_prefix(),
                    "{field}"
                );
            }
        }
        for field in [
            "ir4_witness_match",
            "execution_value_match",
            "lane_match",
            "exit_code_match",
            "decisions_match",
        ] {
            let mut changed = encoded.clone();
            changed[field] = serde_json::json!(true);
            let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
            assert!(
                !candidate.satisfies_certified_guest_exception_prefix(),
                "{field}"
            );
        }
        for (field, value) in [
            ("schema_version", serde_json::json!("unsupported")),
            ("replay_kind", serde_json::json!("recorded_trace")),
            (
                "verification_scope",
                serde_json::json!(POLICY_EQUIVALENCE_SCOPE),
            ),
            ("module_load_disabled", serde_json::json!(true)),
            ("matched", serde_json::json!(false)),
            (
                "divergences",
                serde_json::json!(["imported module hashes differ"]),
            ),
            ("captured_trace_id", serde_json::json!("")),
            ("replay_trace_id", serde_json::json!("another-run")),
            ("captured_terminal_state", serde_json::json!("completed")),
            ("replay_terminal_state", serde_json::json!("engine_failure")),
            ("terminal_state_match", serde_json::json!(false)),
            ("console_match", serde_json::json!(false)),
            ("host_effects_match", serde_json::json!(false)),
        ] {
            let mut changed = encoded.clone();
            changed[field] = value;
            let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
            assert!(
                !candidate.satisfies_certified_guest_exception_prefix(),
                "{field}"
            );
        }
        let mut blank = original;
        blank.captured_trace_id = " ".into();
        blank.replay_trace_id = " ".into();
        assert!(!blank.satisfies_certified_guest_exception_prefix());
        assert!(
            !failed_worker_outcome(NativeReplayTerminalState::UncaughtException, false)
                .satisfies_certified_guest_exception_prefix()
        );
        assert!(
            !failed_worker_outcome(NativeReplayTerminalState::EngineFailure, true)
                .satisfies_certified_guest_exception_prefix()
        );
        assert!(!completed_policy_candidate().satisfies_certified_guest_exception_prefix());
    }

    #[test]
    fn certified_engine_failure_prefix_requires_exact_scope_and_complete_failure_witnesses() {
        let original = failed_worker_outcome(NativeReplayTerminalState::EngineFailure, true);
        assert!(original.satisfies_certified_engine_failure_prefix());
        worker_expectation(NativeReplayTerminalState::EngineFailure, true, true)
            .validate_outcome(&original, POLICY_EQUIVALENCE_SCOPE)
            .unwrap();
        assert_policy_refusal(
            original.clone(),
            "certified engine stop is not a completed policy proof",
        );
        let encoded = serde_json::to_value(&original).unwrap();
        for field in [
            "ir3_hash_match",
            "instruction_count_match",
            "nondeterminism_trace_match",
        ] {
            for value in [serde_json::Value::Null, serde_json::json!(false)] {
                let mut changed = encoded.clone();
                changed[field] = value;
                let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
                assert!(
                    !candidate.satisfies_certified_engine_failure_prefix(),
                    "{field}"
                );
            }
        }
        for field in [
            "ir4_witness_match",
            "execution_value_match",
            "lane_match",
            "exit_code_match",
            "decisions_match",
            "exception_value_match",
        ] {
            let mut changed = encoded.clone();
            changed[field] = serde_json::json!(true);
            let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
            assert!(
                !candidate.satisfies_certified_engine_failure_prefix(),
                "{field}"
            );
        }
        for (field, value) in [
            (
                "verification_scope",
                serde_json::json!("guest_failure_prefix"),
            ),
            ("module_load_disabled", serde_json::json!(true)),
            ("matched", serde_json::json!(false)),
            (
                "divergences",
                serde_json::json!(["engine failure reason differs"]),
            ),
            ("replay_trace_id", serde_json::json!("another-run")),
            (
                "replay_terminal_state",
                serde_json::json!("uncaught_exception"),
            ),
            ("terminal_state_match", serde_json::json!(false)),
            ("console_match", serde_json::json!(false)),
            ("host_effects_match", serde_json::json!(false)),
        ] {
            let mut changed = encoded.clone();
            changed[field] = value;
            let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
            assert!(
                !candidate.satisfies_certified_engine_failure_prefix(),
                "{field}"
            );
        }
        assert!(
            !failed_worker_outcome(NativeReplayTerminalState::EngineFailure, false)
                .satisfies_certified_engine_failure_prefix()
        );
        assert!(
            !failed_worker_outcome(NativeReplayTerminalState::UncaughtException, true)
                .satisfies_certified_engine_failure_prefix()
        );
        assert!(!completed_policy_candidate().satisfies_certified_engine_failure_prefix());
    }

    #[test]
    fn engine_failure_counterfactual_worker_binds_scope_original_and_effect_population() {
        let expectation = worker_expectation(NativeReplayTerminalState::EngineFailure, true, true);
        let request = NativeCounterfactualRequest {
            denied_capabilities: vec!["fs_write".into()],
            module_restrictions: None,
        };
        let retained = vec!["fs_read".into(), "module_load".into()];
        let original = NativeCounterfactualOutcome {
            schema_version: NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_OUTCOME_SCHEMA.into(),
            execution_kind: "native_counterfactual".into(),
            verification_scope: NATIVE_COUNTERFACTUAL_ENGINE_FAILURE_SCOPE.into(),
            capture_payload_sha256: expectation.capture_payload_sha256.clone(),
            baseline: failed_worker_outcome(NativeReplayTerminalState::EngineFailure, true),
            denied_capabilities: request.denied_capabilities.clone(),
            retained_declared_capabilities: retained.clone(),
            terminal_state: NativeReplayTerminalState::EngineFailure,
            execution_value: None,
            exception_value: None,
            engine_failure: Some("capability denied".into()),
            exit_code: None,
            instructions_executed: None,
            console_output: Vec::new(),
            captured_host_effects: expectation.captured_host_effects,
            consumed_host_effects: 0,
            unused_original_host_effects: expectation.captured_host_effects,
            ordered_effects: None,
            modules: None,
            console_matches_original: false,
            execution_value_matches_original: None,
            terminal_state_matches_original: true,
            replay_certified: false,
            policy_equivalence_certified: false,
        };
        let validate = |outcome: &NativeCounterfactualOutcome| {
            expectation.validate_outcome(&outcome.baseline, POLICY_EQUIVALENCE_SCOPE)?;
            outcome.validate_for_request(
                &expectation.capture_payload_sha256,
                &request,
                &retained,
                expectation.captured_host_effects,
                expectation.ordered_effects.as_ref(),
                expectation.modules.as_ref(),
            )
        };
        validate(&original).unwrap();
        let encoded = serde_json::to_value(&original).unwrap();
        for (field, value) in [
            (
                "schema_version",
                serde_json::json!(NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA),
            ),
            (
                "verification_scope",
                serde_json::json!(NATIVE_COUNTERFACTUAL_FAILURE_SCOPE),
            ),
            (
                "capture_payload_sha256",
                serde_json::json!("another-capture"),
            ),
            (
                "retained_declared_capabilities",
                serde_json::json!(["fs_read", "fs_write", "module_load"]),
            ),
            ("captured_host_effects", serde_json::json!(0)),
            ("consumed_host_effects", serde_json::json!(1)),
            ("replay_certified", serde_json::json!(true)),
            ("policy_equivalence_certified", serde_json::json!(true)),
            ("execution_value_matches_original", serde_json::json!(true)),
            ("engine_failure", serde_json::Value::Null),
            ("exception_value", serde_json::json!("claimed exception")),
        ] {
            let mut changed = encoded.clone();
            changed[field] = value;
            let candidate: NativeCounterfactualOutcome = serde_json::from_value(changed).unwrap();
            assert!(validate(&candidate).is_err(), "{field}");
        }
        for baseline in [
            failed_worker_outcome(NativeReplayTerminalState::EngineFailure, false),
            failed_worker_outcome(NativeReplayTerminalState::UncaughtException, true),
            completed_policy_candidate().into_policy_equivalence_outcome(),
        ] {
            let mut replaced = original.clone();
            replaced.baseline = baseline;
            assert!(
                validate(&replaced).is_err(),
                "a worker cannot replace or inflate the captured failure"
            );
        }
        assert!(
            worker_expectation(NativeReplayTerminalState::EngineFailure, true, false)
                .validate_outcome(&original.baseline, POLICY_EQUIVALENCE_SCOPE)
                .is_err(),
            "a worker cannot manufacture context missing from the authenticated original"
        );
    }

    #[test]
    fn failure_counterfactual_worker_binds_version_prefix_and_terminal_comparison_semantics() {
        let expectation =
            worker_expectation(NativeReplayTerminalState::UncaughtException, true, true);
        let request = NativeCounterfactualRequest {
            denied_capabilities: vec!["fs_write".to_string()],
            module_restrictions: None,
        };
        let retained = vec!["fs_read".to_string(), "module_load".to_string()];
        let original = NativeCounterfactualOutcome {
            schema_version: NATIVE_COUNTERFACTUAL_FAILURE_OUTCOME_SCHEMA.to_string(),
            execution_kind: "native_counterfactual".to_string(),
            verification_scope: NATIVE_COUNTERFACTUAL_FAILURE_SCOPE.to_string(),
            capture_payload_sha256: expectation.capture_payload_sha256.clone(),
            baseline: failed_worker_outcome(NativeReplayTerminalState::UncaughtException, true),
            denied_capabilities: request.denied_capabilities.clone(),
            retained_declared_capabilities: retained.clone(),
            terminal_state: NativeReplayTerminalState::UncaughtException,
            execution_value: None,
            // Terminal equality is deliberately a class comparison; no field
            // claims this different branch exception equals the original value.
            exception_value: Some("another branch exception".to_string()),
            engine_failure: None,
            exit_code: None,
            instructions_executed: None,
            console_output: Vec::new(),
            captured_host_effects: expectation.captured_host_effects,
            consumed_host_effects: 0,
            unused_original_host_effects: expectation.captured_host_effects,
            ordered_effects: None,
            modules: None,
            console_matches_original: false,
            execution_value_matches_original: None,
            terminal_state_matches_original: true,
            replay_certified: false,
            policy_equivalence_certified: false,
        };
        let validate = |outcome: &NativeCounterfactualOutcome| {
            expectation.validate_outcome(&outcome.baseline, POLICY_EQUIVALENCE_SCOPE)?;
            outcome.validate_for_request(
                &expectation.capture_payload_sha256,
                &request,
                &retained,
                expectation.captured_host_effects,
                expectation.ordered_effects.as_ref(),
                expectation.modules.as_ref(),
            )
        };
        validate(&original).unwrap();

        let mut stopped = original.clone();
        stopped.terminal_state = NativeReplayTerminalState::EngineFailure;
        stopped.exception_value = None;
        stopped.engine_failure = Some("capability denied".into());
        stopped.terminal_state_matches_original = false;
        validate(&stopped).unwrap();

        let mut completed = original.clone();
        completed.terminal_state = NativeReplayTerminalState::Completed;
        completed.exception_value = None;
        completed.execution_value = Some("branch result".into());
        completed.instructions_executed = Some(10);
        completed.terminal_state_matches_original = false;
        validate(&completed).unwrap();
        completed.execution_value_matches_original = Some(false);
        assert!(
            validate(&completed).is_err(),
            "a failed original has no result to compare"
        );
        completed.execution_value_matches_original = None;
        completed.terminal_state_matches_original = true;
        assert!(
            validate(&completed).is_err(),
            "completion differs from the original exception"
        );

        let encoded = serde_json::to_value(&original).unwrap();
        for (field, value) in [
            (
                "schema_version",
                serde_json::json!(NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA),
            ),
            (
                "verification_scope",
                serde_json::json!(NATIVE_COUNTERFACTUAL_SCOPE),
            ),
            ("replay_certified", serde_json::json!(true)),
            ("policy_equivalence_certified", serde_json::json!(true)),
            ("execution_value_matches_original", serde_json::json!(true)),
            ("terminal_state_matches_original", serde_json::json!(false)),
            ("instructions_executed", serde_json::json!(10)),
            ("exit_code", serde_json::json!(1)),
            ("exception_value", serde_json::Value::Null),
        ] {
            let mut changed = encoded.clone();
            changed[field] = value;
            let candidate: NativeCounterfactualOutcome = serde_json::from_value(changed).unwrap();
            assert!(validate(&candidate).is_err(), "{field}");
        }
        for field in [
            "ir3_hash_match",
            "instruction_count_match",
            "nondeterminism_trace_match",
            "exception_value_match",
            "console_match",
            "host_effects_match",
        ] {
            let mut changed = encoded.clone();
            changed["baseline"][field] = serde_json::json!(false);
            let candidate: NativeCounterfactualOutcome = serde_json::from_value(changed).unwrap();
            assert!(validate(&candidate).is_err(), "{field}");
        }
        let mut promoted = original.clone();
        promoted.baseline = promoted.baseline.into_policy_equivalence_outcome();
        assert!(
            validate(&promoted).is_err(),
            "failure prefixes cannot acquire policy scope"
        );

        let mut replaced = original.clone();
        replaced.baseline = completed_policy_candidate().into_policy_equivalence_outcome();
        assert!(
            replaced
                .validate_for_request(
                    &expectation.capture_payload_sha256,
                    &request,
                    &retained,
                    expectation.captured_host_effects,
                    expectation.ordered_effects.as_ref(),
                    expectation.modules.as_ref(),
                )
                .is_err(),
            "v2 cannot disguise a completed v1 baseline",
        );
        replaced.schema_version = NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA.to_string();
        replaced.verification_scope = NATIVE_COUNTERFACTUAL_SCOPE.to_string();
        replaced.terminal_state_matches_original = false;
        replaced
            .validate_for_request(
                &expectation.capture_payload_sha256,
                &request,
                &retained,
                expectation.captured_host_effects,
                expectation.ordered_effects.as_ref(),
                expectation.modules.as_ref(),
            )
            .unwrap();
        assert!(
            validate(&replaced).is_err(),
            "parent must bind the baseline to the original capture"
        );
        assert!(
            worker_expectation(NativeReplayTerminalState::UncaughtException, true, false)
                .validate_outcome(&original.baseline, POLICY_EQUIVALENCE_SCOPE)
                .is_err(),
            "a worker cannot add failure context absent from the authenticated original",
        );
    }

    #[test]
    fn counterfactual_worker_verdict_binds_exact_grants_and_original_effect_population() {
        let expectation = worker_expectation(NativeReplayTerminalState::Completed, true, false);
        let request = NativeCounterfactualRequest {
            denied_capabilities: vec!["fs_write".to_string()],
            module_restrictions: None,
        };
        // The pure validator consumes the parent's derived projection. Alias
        // resolution is separately exercised against the engine's capability
        // registry; no engine is needed to reject a forged response here.
        let retained = vec!["fs_read".to_string(), "module_load".to_string()];
        let original = NativeCounterfactualOutcome {
            schema_version: NATIVE_COUNTERFACTUAL_OUTCOME_SCHEMA.to_string(),
            execution_kind: "native_counterfactual".to_string(),
            verification_scope: NATIVE_COUNTERFACTUAL_SCOPE.to_string(),
            capture_payload_sha256: expectation.capture_payload_sha256.clone(),
            baseline: completed_policy_candidate().into_policy_equivalence_outcome(),
            denied_capabilities: request.denied_capabilities.clone(),
            retained_declared_capabilities: retained.clone(),
            terminal_state: NativeReplayTerminalState::Completed,
            execution_value: Some("branch result".to_string()),
            exception_value: None,
            engine_failure: None,
            exit_code: None,
            instructions_executed: Some(10),
            console_output: Vec::new(),
            captured_host_effects: expectation.captured_host_effects,
            consumed_host_effects: 0,
            unused_original_host_effects: expectation.captured_host_effects,
            ordered_effects: None,
            modules: None,
            console_matches_original: true,
            execution_value_matches_original: Some(false),
            terminal_state_matches_original: true,
            replay_certified: false,
            policy_equivalence_certified: false,
        };
        let validate = |outcome: &NativeCounterfactualOutcome| {
            outcome.validate_for_request(
                &expectation.capture_payload_sha256,
                &request,
                &retained,
                expectation.captured_host_effects,
                expectation.ordered_effects.as_ref(),
                expectation.modules.as_ref(),
            )
        };
        validate(&original).unwrap();

        for mutation in [
            "added-authority",
            "erased-authority",
            "duplicated-authority",
            "rewritten-authority",
            "reordered-authority",
            "inflated-effect-population",
            "erased-effect-population",
        ] {
            let mut outcome = original.clone();
            match mutation {
                "added-authority" => outcome
                    .retained_declared_capabilities
                    .push("network_egress".to_string()),
                "erased-authority" => {
                    outcome.retained_declared_capabilities.remove(0);
                }
                "duplicated-authority" => outcome
                    .retained_declared_capabilities
                    .push("fs_read".to_string()),
                "rewritten-authority" => {
                    outcome.retained_declared_capabilities[0] = "fs:read".to_string();
                }
                "reordered-authority" => outcome.retained_declared_capabilities.reverse(),
                "inflated-effect-population" => {
                    outcome.captured_host_effects += 1;
                    outcome.unused_original_host_effects += 1;
                }
                "erased-effect-population" => {
                    outcome.captured_host_effects = 0;
                    outcome.unused_original_host_effects = 0;
                }
                _ => unreachable!(),
            }
            // All seven forgeries pass the old checks: the denied tag is
            // absent and the worker's own arithmetic balances. Those facts
            // cannot replace comparison with the authenticated original.
            assert!(
                !outcome
                    .retained_declared_capabilities
                    .contains(&"fs_write".to_string())
            );
            assert_eq!(
                outcome
                    .consumed_host_effects
                    .checked_add(outcome.unused_original_host_effects),
                Some(outcome.captured_host_effects),
            );
            assert!(validate(&outcome).is_err(), "{mutation}");
        }

        // An honest stopped branch can consume none of the original tape.
        // It must retain the original population rather than rewriting it to
        // zero, and must not acquire completion or policy proof claims.
        let mut stopped = original;
        stopped.terminal_state = NativeReplayTerminalState::EngineFailure;
        stopped.engine_failure = Some("captured capability denial".to_string());
        stopped.execution_value = None;
        stopped.instructions_executed = None;
        stopped.execution_value_matches_original = None;
        stopped.terminal_state_matches_original = false;
        validate(&stopped).unwrap();
    }

    #[test]
    fn worker_expectation_requires_authenticated_grants_and_an_actual_input_sequence() {
        let original = serde_json::json!({
            "package": {
                "source": "PRIVATE_SOURCE",
                "capabilities": ["fs:read", "fs_write", "fs:write", "module_load"],
            },
            "host_effect_transcript": [
                [{"private_path": "PRIVATE_PATH"}, {"private_value": "PRIVATE_VALUE"}],
                [{"another_private_path": "PRIVATE_PATH"}, {"value": [1, 2, 3]}],
            ],
            "process": {
                "preparation": {"private_process_outcome": "PRIVATE_VALUE"},
                "journal": [
                    {"effect_family": "host_io", "request": {"private_path": "PRIVATE_PATH"}, "outcome": {"private_value": "PRIVATE_VALUE"}},
                    {"effect_family": "process_spawn", "request": {"private_command": "PRIVATE_COMMAND"}, "outcome": {"private_process_outcome": "PRIVATE_VALUE"}},
                    {"effect_family": "host_io", "request": {"another_private_path": "PRIVATE_PATH"}, "outcome": {"value": [1, 2, 3]}},
                ],
            },
            "expected": {"trace_id": "projection-test", "terminal_state": "completed"},
        });
        let expectation =
            NativeReplayWorkerExpectation::from_capture(&envelope(&original.to_string()))
                .expect("project only the bounded input sequence and original grants");
        assert_eq!(
            expectation.declared_capabilities,
            ["fs:read", "fs_write", "fs:write", "module_load"],
        );
        assert_eq!(expectation.captured_host_effects, 2);
        assert!(expectation.process_capture);
        let ordered = expectation.ordered_effects.as_ref().unwrap();
        assert_eq!(ordered.summary(2).unwrap().consumed_process_effects, 1);
        assert_eq!(ordered.host_effects(2), Some(1));
        assert!(!format!("{ordered:?}").contains("PRIVATE_"));
        for (field, value) in [
            ("capabilities", serde_json::Value::Null),
            ("capabilities", serde_json::json!("fs_read")),
            ("capabilities", serde_json::json!(["fs_read", 7])),
            ("host_effect_transcript", serde_json::Value::Null),
            ("host_effect_transcript", serde_json::json!({"count": 2})),
        ] {
            let mut changed = original.clone();
            if field == "capabilities" {
                changed["package"][field] = value;
            } else {
                changed[field] = value;
            }
            assert!(
                NativeReplayWorkerExpectation::from_capture(&envelope(&changed.to_string()))
                    .is_err(),
                "{field}",
            );
        }
        for field in ["package", "host_effect_transcript"] {
            let mut changed = original.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(
                NativeReplayWorkerExpectation::from_capture(&envelope(&changed.to_string()))
                    .is_err()
            );
        }
    }

    #[cfg(all(feature = "engine", target_os = "linux"))]
    #[test]
    fn counterfactual_worker_projection_preserves_aliases_and_refuses_ineligible_captures() {
        let original = serde_json::json!({
            "package": {
                "capabilities": ["fs:read", "fs_write", "module_load", "fs:write", "timer", "fs:read"],
            },
            "host_effect_transcript": [],
            "module_sources": {},
            "expected": {"trace_id": "attenuation-test", "terminal_state": "completed"},
        });
        let request = NativeCounterfactualRequest {
            denied_capabilities: vec!["fs_write".to_string()],
            module_restrictions: None,
        };
        let project = |payload: &serde_json::Value| {
            NativeReplayWorkerExpectation::from_capture(&envelope(&payload.to_string()))
                .and_then(|expected| expected.counterfactual_capabilities(&request))
        };
        assert_eq!(
            project(&original).unwrap(),
            ["fs:read", "module_load", "timer", "fs:read"],
            "remove all aliases of denied authority, preserving every other original declaration",
        );
        for (field, value) in [
            ("module_sources", serde_json::Value::Null),
            ("process", serde_json::json!({})),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            assert!(project(&changed).is_err(), "{field}");
        }
        for state in ["uncaught_exception", "engine_failure"] {
            let mut changed = original.clone();
            changed["expected"]["terminal_state"] = serde_json::json!(state);
            assert!(project(&changed).is_err(), "contextless {state}");
            changed["expected"]["failure_context"] = serde_json::json!({"ir3_hash": "captured"});
            assert_eq!(
                project(&changed).unwrap(),
                ["fs:read", "module_load", "timer", "fs:read"],
            );
            changed["module_sources"] = serde_json::Value::Null;
            assert!(
                project(&changed).is_err(),
                "certified {state} still requires frozen sources"
            );
        }
        for capability in ["process_spawn", "unknown_captured_authority"] {
            let mut changed = original.clone();
            changed["package"]["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!(capability));
            assert!(project(&changed).is_err(), "{capability}");
        }
        let expected =
            NativeReplayWorkerExpectation::from_capture(&envelope(&original.to_string())).unwrap();
        for denied in ["network_egress", "module_load", "fs:write"] {
            assert!(
                expected
                    .counterfactual_capabilities(&NativeCounterfactualRequest {
                        denied_capabilities: vec![denied.to_string()],
                        module_restrictions: None,
                    })
                    .is_err(),
                "{denied}",
            );
        }
    }

    #[test]
    fn worker_outcome_requires_complete_witnesses_and_truthful_guest_comparisons() {
        let expected = worker_expectation(NativeReplayTerminalState::Completed, true, false);
        let original = serde_json::to_value(completed_policy_candidate()).unwrap();
        expected
            .validate_outcome(&completed_policy_candidate(), "guest_execution")
            .unwrap();
        for field in [
            "ir3_hash_match",
            "ir4_witness_match",
            "execution_value_match",
            "instruction_count_match",
            "nondeterminism_trace_match",
            "lane_match",
            "exit_code_match",
        ] {
            for value in [serde_json::json!(false), serde_json::Value::Null] {
                let mut changed = original.clone();
                changed[field] = value;
                let outcome: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
                assert!(
                    expected
                        .validate_outcome(&outcome, "guest_execution")
                        .is_err(),
                    "{field}"
                );
            }
            let mut changed = original.clone();
            changed[field] = serde_json::json!(false);
            changed["matched"] = serde_json::json!(false);
            changed["divergences"] = serde_json::json!([format!("mismatched {field}")]);
            let outcome = serde_json::from_value(changed).unwrap();
            expected
                .validate_outcome(&outcome, "guest_execution")
                .unwrap();
        }
        for (field, value) in [
            ("replay_kind", serde_json::json!("recorded_trace")),
            (
                "verification_scope",
                serde_json::json!(POLICY_EQUIVALENCE_SCOPE),
            ),
            ("captured_trace_id", serde_json::json!("other-capture")),
            ("replay_trace_id", serde_json::json!("other-replay")),
            (
                "captured_terminal_state",
                serde_json::json!("engine_failure"),
            ),
            (
                "replay_terminal_state",
                serde_json::json!("uncaught_exception"),
            ),
            ("terminal_state_match", serde_json::json!(false)),
            ("module_load_disabled", serde_json::json!(true)),
            ("console_match", serde_json::json!(false)),
            ("host_effects_match", serde_json::json!(false)),
            ("exception_value_match", serde_json::json!(true)),
            ("decisions_match", serde_json::Value::Null),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            let outcome = serde_json::from_value(changed).unwrap();
            assert!(
                expected
                    .validate_outcome(&outcome, "guest_execution")
                    .is_err(),
                "{field}"
            );
        }
        let mut informational_policy_difference = completed_policy_candidate();
        informational_policy_difference.decisions_match = Some(false);
        expected
            .validate_outcome(&informational_policy_difference, "guest_execution")
            .unwrap();
        informational_policy_difference.verification_scope = POLICY_EQUIVALENCE_SCOPE.to_string();
        assert!(
            expected
                .validate_outcome(&informational_policy_difference, POLICY_EQUIVALENCE_SCOPE)
                .is_err()
        );
    }

    #[test]
    fn worker_outcome_preserves_failed_prefixes_without_inventing_or_erasing_context() {
        for state in [
            NativeReplayTerminalState::UncaughtException,
            NativeReplayTerminalState::EngineFailure,
        ] {
            for context in [false, true] {
                let expected = worker_expectation(state, true, context);
                let original = failed_worker_outcome(state, context);
                expected
                    .validate_outcome(&original, "guest_execution")
                    .unwrap();
                let encoded = serde_json::to_value(&original).unwrap();
                for field in [
                    "ir4_witness_match",
                    "execution_value_match",
                    "lane_match",
                    "exit_code_match",
                    "decisions_match",
                ] {
                    let mut changed = encoded.clone();
                    changed[field] = serde_json::json!(true);
                    let outcome = serde_json::from_value(changed).unwrap();
                    assert!(
                        expected
                            .validate_outcome(&outcome, "guest_execution")
                            .is_err(),
                        "{state:?} {context} {field}"
                    );
                }
                for field in [
                    "ir3_hash_match",
                    "instruction_count_match",
                    "nondeterminism_trace_match",
                ] {
                    let mut changed = encoded.clone();
                    changed[field] = if context {
                        serde_json::Value::Null
                    } else {
                        serde_json::json!(true)
                    };
                    let outcome = serde_json::from_value(changed).unwrap();
                    assert!(
                        expected
                            .validate_outcome(&outcome, "guest_execution")
                            .is_err(),
                        "{state:?} {context} {field}"
                    );
                }
                let mut wrong_exception = original.clone();
                wrong_exception.exception_value_match =
                    if state == NativeReplayTerminalState::UncaughtException {
                        None
                    } else {
                        Some(true)
                    };
                assert!(
                    expected
                        .validate_outcome(&wrong_exception, "guest_execution")
                        .is_err()
                );

                let mut hidden_comparison_failed = original.clone();
                hidden_comparison_failed.matched = false;
                hidden_comparison_failed.divergences.push(
                    "re-executed consumed module hashes differ from the captured failure"
                        .to_string(),
                );
                expected
                    .validate_outcome(&hidden_comparison_failed, "guest_execution")
                    .unwrap();

                let mut changed_terminal = original;
                changed_terminal.replay_terminal_state = NativeReplayTerminalState::Completed;
                changed_terminal.terminal_state_match = false;
                changed_terminal.matched = false;
                changed_terminal.divergences.push(
                    "re-executed terminal state differs from the captured failure".to_string(),
                );
                if state == NativeReplayTerminalState::UncaughtException {
                    changed_terminal.exception_value_match = Some(false);
                }
                if context {
                    changed_terminal.ir3_hash_match = Some(false);
                    changed_terminal.instruction_count_match = Some(false);
                    changed_terminal.nondeterminism_trace_match = Some(false);
                }
                expected
                    .validate_outcome(&changed_terminal, "guest_execution")
                    .unwrap();
            }
        }
    }

    #[test]
    fn worker_expectation_binds_trace_scope_and_context_to_the_exact_capture() {
        for invalid in [
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"expected":{"terminal_state":"completed"}}"#,
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"expected":{"trace_id":" ","terminal_state":"completed"}}"#,
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"expected":{"trace_id":"x","trace_id":"y","terminal_state":"completed"}}"#,
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"expected":{"trace_id":"x","terminal_state":"completed","failure_context":{}}}"#,
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"expected":{"trace_id":"x","terminal_state":"completed"},"module_sources":{},"module_sources":null}"#,
            r#"{"package":{"capabilities":[],"capabilities":["fs_write"]},"host_effect_transcript":[],"expected":{"trace_id":"x","terminal_state":"completed"}}"#,
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"host_effect_transcript":[null],"expected":{"trace_id":"x","terminal_state":"completed"}}"#,
            r#"{"package":{"capabilities":[]},"host_effect_transcript":[],"process":{},"process":null,"expected":{"trace_id":"x","terminal_state":"completed"}}"#,
        ] {
            assert!(NativeReplayWorkerExpectation::from_capture(&envelope(invalid)).is_err());
        }
        let mut capture = envelope(r#"{"expected":{"trace_id":"x","terminal_state":"completed"}}"#);
        capture.payload_json.push(' ');
        assert!(NativeReplayWorkerExpectation::from_capture(&capture).is_err());
        let mut same_false_trace = completed_policy_candidate();
        same_false_trace.captured_trace_id = "another-valid-trace".to_string();
        same_false_trace.replay_trace_id = same_false_trace.captured_trace_id.clone();
        let expected = worker_expectation(NativeReplayTerminalState::Completed, true, false);
        assert!(
            expected
                .validate_outcome(&same_false_trace, "guest_execution")
                .is_err()
        );

        let missing_modules =
            worker_expectation(NativeReplayTerminalState::Completed, false, false);
        let mut outcome = completed_policy_candidate();
        assert!(
            missing_modules
                .validate_outcome(&outcome, "guest_execution")
                .is_err()
        );
        outcome.module_load_disabled = true;
        missing_modules
            .validate_outcome(&outcome, "guest_execution")
            .unwrap();
    }

    #[test]
    fn policy_scope_accepts_a_complete_matching_native_verdict() {
        let candidate = completed_policy_candidate();
        assert!(candidate.satisfies_policy_equivalence());
        candidate.enforce_policy_equivalence().unwrap();
        let accepted = candidate.into_policy_equivalence_outcome();
        assert!(accepted.matched);
        assert!(accepted.satisfies_policy_equivalence());
        assert_eq!(accepted.verification_scope, POLICY_EQUIVALENCE_SCOPE);
        assert_eq!(accepted.clone().into_policy_equivalence_outcome(), accepted);
    }

    #[test]
    fn policy_scope_never_repairs_a_failed_guest_verdict() {
        let mut failed_without_diagnostic = completed_policy_candidate();
        failed_without_diagnostic.matched = false;
        assert_policy_refusal(
            failed_without_diagnostic,
            "failed guest without diagnostics",
        );

        let mut failed_with_diagnostic = completed_policy_candidate();
        failed_with_diagnostic.matched = false;
        failed_with_diagnostic
            .divergences
            .push("original guest mismatch".to_string());
        let refused = failed_with_diagnostic.into_policy_equivalence_outcome();
        assert!(!refused.matched);
        assert!(
            refused
                .divergences
                .iter()
                .any(|d| d == "original guest mismatch")
        );
        assert!(
            refused
                .divergences
                .iter()
                .any(|d| d == POLICY_GUEST_EXECUTION_DIVERGENCE)
        );
    }

    #[test]
    fn policy_scope_rejects_missing_or_contradictory_guest_comparisons() {
        let original = serde_json::to_value(completed_policy_candidate()).unwrap();
        for field in [
            "ir3_hash_match",
            "ir4_witness_match",
            "execution_value_match",
            "instruction_count_match",
            "nondeterminism_trace_match",
            "lane_match",
            "exit_code_match",
        ] {
            for value in [serde_json::json!(false), serde_json::Value::Null] {
                let mut changed = original.clone();
                changed[field] = value;
                let candidate: NativeReplayOutcome = serde_json::from_value(changed).unwrap();
                assert!(candidate.matched && candidate.divergences.is_empty());
                assert_policy_refusal(candidate, field);
            }
        }
        for (field, value) in [
            ("schema_version", serde_json::json!("unknown-outcome")),
            ("replay_kind", serde_json::json!("recorded_trace")),
            (
                "verification_scope",
                serde_json::json!("guest_failure_prefix"),
            ),
            ("captured_trace_id", serde_json::json!("")),
            ("replay_trace_id", serde_json::json!("different-trace")),
            (
                "captured_terminal_state",
                serde_json::json!("uncaught_exception"),
            ),
            ("replay_terminal_state", serde_json::json!("engine_failure")),
            ("terminal_state_match", serde_json::json!(false)),
            ("console_match", serde_json::json!(false)),
            ("host_effects_match", serde_json::json!(false)),
            ("exception_value_match", serde_json::json!(true)),
            ("exception_value_match", serde_json::json!(false)),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            assert_policy_refusal(serde_json::from_value(changed).unwrap(), field);
        }
    }

    #[test]
    fn policy_scope_requires_frozen_modules_and_available_matching_decisions() {
        for (module_load_disabled, decisions_match) in
            [(true, Some(true)), (false, None), (false, Some(false))]
        {
            let mut candidate = completed_policy_candidate();
            candidate.module_load_disabled = module_load_disabled;
            candidate.decisions_match = decisions_match;
            assert_policy_refusal(candidate, "module or policy context");
        }
    }

    #[test]
    fn engine_failure_terminal_metadata_is_distinct_and_integrity_bound() {
        let capture = envelope(
            r#"{"expected":{"terminal_state":"engine_failure","reason":{"kind":"capability_denied","capability":"env_read"}}}"#,
        );
        assert_eq!(
            capture.terminal_state().unwrap(),
            NativeReplayTerminalState::EngineFailure
        );
        assert_ne!(
            NativeReplayTerminalState::EngineFailure,
            NativeReplayTerminalState::UncaughtException
        );
        assert_eq!(
            serde_json::to_string(&NativeReplayTerminalState::EngineFailure).unwrap(),
            "\"engine_failure\""
        );
        for unrelated in [
            "cancelled",
            "wrapper_timeout",
            "panic",
            "timeout_indeterminate",
        ] {
            assert!(
                serde_json::from_value::<NativeReplayTerminalState>(serde_json::json!(unrelated))
                    .is_err()
            );
        }
        let mut changed = capture;
        changed.payload_json.push(' ');
        assert!(changed.terminal_state().is_err());
    }

    #[test]
    fn replay_capture_debug_redacts_private_payload_without_changing_serialization() {
        let capture = envelope(r#"{"source":"PRIVATE_SOURCE","environment":"PRIVATE_VALUE"}"#);
        let debug = format!("{capture:?}");
        assert!(debug.contains("payload_bytes") && debug.contains("redacted"));
        assert!(!debug.contains("PRIVATE_SOURCE") && !debug.contains("PRIVATE_VALUE"));
        let encoded = serde_json::to_string(&capture).unwrap();
        assert!(encoded.contains("PRIVATE_SOURCE") && encoded.contains("PRIVATE_VALUE"));
        let decoded: NativeReplayCapture = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, capture);
        decoded.validate().unwrap();
    }

    #[test]
    fn replay_envelope_binds_exact_source_bytes_and_schema() {
        let capture = envelope("{\"source\":\"console.log('original')\"}");
        capture.validate().expect("intact digest");
        let mut changed = capture.clone();
        changed.payload_json = "{\"source\":\"console.log('changed')\"}".to_string();
        assert!(
            changed
                .validate()
                .expect_err("changed source")
                .contains("SHA-256")
        );
        changed = capture.clone();
        changed.schema_version.push_str("/unknown");
        assert!(changed.validate().expect_err("schema").contains("schema"));
        changed = capture;
        changed.schema_version = "franken-node/native-replay-capture/v2".to_string();
        assert!(
            changed
                .validate()
                .expect_err("historical capture")
                .contains("schema")
        );
    }

    #[test]
    fn replay_envelope_refuses_empty_and_oversized_payloads() {
        assert!(envelope("").validate().is_err());
        let oversized = "x".repeat(MAX_NATIVE_REPLAY_PAYLOAD_BYTES + 1);
        assert!(
            envelope(&oversized)
                .validate()
                .expect_err("bounded")
                .contains("bytes")
        );
    }

    #[test]
    fn replay_terminal_state_is_typed_and_bound_to_exact_payload_bytes() {
        let completed = envelope("{\"expected\":{\"terminal_state\":\"completed\"}}");
        assert_eq!(
            completed.terminal_state().expect("completed metadata"),
            NativeReplayTerminalState::Completed
        );
        let failed = envelope(
            "{\"expected\":{\"terminal_state\":\"uncaught_exception\",\"exception_value\":\"\"}}",
        );
        assert_eq!(
            failed.terminal_state().expect("failed metadata"),
            NativeReplayTerminalState::UncaughtException
        );
        let mut changed = completed;
        changed.payload_json = failed.payload_json;
        assert!(
            changed
                .terminal_state()
                .expect_err("changed terminal state")
                .contains("SHA-256")
        );
        for invalid in [
            "{\"expected\":{}}",
            "{\"expected\":{\"terminal_state\":\"unknown\"}}",
            "{\"expected\":{\"terminal_state\":\"completed\",\"terminal_state\":\"uncaught_exception\"}}",
            "{\"expected\":{\"terminal_state\":\"completed\"},\"expected\":{\"terminal_state\":\"uncaught_exception\"}}",
        ] {
            assert!(envelope(invalid).terminal_state().is_err(), "{invalid}");
        }
    }

    #[test]
    fn native_time_travel_requests_enforce_bounds_and_fail_closed() {
        let default_req = NativeTimeTravelRequest::default();
        assert!(default_req.redact_secret_values);
        assert!(default_req.capture_state_snapshot);
        default_req.validate().expect("default request valid");

        let zero_interval = NativeTimeTravelRequest {
            checkpoint_interval: Some(0),
            ..NativeTimeTravelRequest::default()
        };
        assert!(zero_interval.validate().is_err());

        let huge_interval = NativeTimeTravelRequest {
            checkpoint_interval: Some(MAX_NATIVE_TIME_TRAVEL_CHECKPOINT_INTERVAL + 1),
            ..NativeTimeTravelRequest::default()
        };
        assert!(huge_interval.validate().is_err());

        let bad_kind = NativeTimeTravelRequest {
            breakpoints: vec![NativeTimeTravelBreakpointSpec::KindIs {
                kind: "not_a_real_kind".to_string(),
            }],
            ..NativeTimeTravelRequest::default()
        };
        assert!(bad_kind.validate().is_err());

        let bad_posterior = NativeTimeTravelRequest {
            breakpoints: vec![NativeTimeTravelBreakpointSpec::MaliciousPosteriorAbove {
                threshold_millionths: 1_000_001,
            }],
            ..NativeTimeTravelRequest::default()
        };
        assert!(bad_posterior.validate().is_err());

        let too_many_breakpoints = NativeTimeTravelRequest {
            breakpoints: vec![
                NativeTimeTravelBreakpointSpec::CapabilityDenied;
                MAX_NATIVE_TIME_TRAVEL_BREAKPOINTS + 1
            ],
            ..NativeTimeTravelRequest::default()
        };
        assert!(too_many_breakpoints.validate().is_err());

        let valid_robot = NativeTimeTravelRobotRequest {
            lines: vec![r#"{"cmd":"state"}"#.to_string()],
            checkpoint_interval: Some(16),
            redact_secret_values: true,
            require_policy_equivalence: false,
        };
        valid_robot.validate().expect("valid robot request");

        let newline_robot = NativeTimeTravelRobotRequest {
            lines: vec!["{\"cmd\":\"state\"}\n{\"cmd\":\"step\"}".to_string()],
            checkpoint_interval: None,
            redact_secret_values: true,
            require_policy_equivalence: false,
        };
        assert!(newline_robot.validate().is_err());

        let oversized_robot = NativeTimeTravelRobotRequest {
            lines: vec![r#"{"cmd":"state"}"#.to_string(); MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES + 1],
            checkpoint_interval: None,
            redact_secret_values: true,
            require_policy_equivalence: false,
        };
        assert!(oversized_robot.validate().is_err());

        // Verify parent-side NativeTimeTravelReport::validate_for_request rejects
        // every contradictory or mismatched worker field.
        let sha = "a".repeat(64);
        let ir3 = "b".repeat(64);
        let valid_req = NativeTimeTravelRequest {
            tick: Some(1),
            why_tick: Some(1),
            checkpoint_interval: Some(16),
            include_events: false,
            capture_state_snapshot: true,
            redact_secret_values: true,
            breakpoints: Vec::new(),
            require_policy_equivalence: false,
        };
        let valid_report = NativeTimeTravelReport {
            schema_version: NATIVE_TIME_TRAVEL_REPORT_SCHEMA.to_string(),
            execution_kind: "native_time_travel".to_string(),
            verification_scope: "guest_execution".to_string(),
            capture_payload_sha256: sha.clone(),
            policy_equivalence_certified: false,
            state_snapshot_verified: true,
            baseline: NativeReplayOutcome {
                schema_version: NATIVE_REPLAY_OUTCOME_SCHEMA.to_string(),
                replay_kind: "native_reexecution".to_string(),
                verification_scope: "guest_execution".to_string(),
                module_load_disabled: true,
                matched: true,
                divergences: Vec::new(),
                captured_trace_id: "t".to_string(),
                replay_trace_id: "t".to_string(),
                captured_terminal_state: NativeReplayTerminalState::Completed,
                replay_terminal_state: NativeReplayTerminalState::Completed,
                terminal_state_match: true,
                ir3_hash_match: Some(true),
                ir4_witness_match: Some(true),
                execution_value_match: Some(true),
                instruction_count_match: Some(true),
                console_match: true,
                host_effects_match: true,
                nondeterminism_trace_match: Some(true),
                lane_match: Some(true),
                exit_code_match: Some(true),
                exception_value_match: None,
                decisions_match: Some(true),
                policy_comparison_note: "ok".to_string(),
            },
            ir3_hash: ir3,
            selected_tick: 1,
            total_ticks: 2,
            why_tick: 1,
            virtual_ts: 1,
            checkpoint_interval: 16,
            checkpoint_count: 1,
            last_rerun_steps: 1,
            cursor_state: serde_json::json!({"tick": 1}),
            total_debugger_events: 2,
            events_truncated: false,
            events_at_tick: Vec::new(),
            events: Vec::new(),
            why_report: serde_json::json!({"verdict": "ok"}),
            breakpoint_hits: Vec::new(),
            state_snapshot: Some(serde_json::json!({"tick": 1})),
            state_snapshot_unavailable_reason: None,
            secret_values_redacted: 0,
            note: "ok".to_string(),
        };
        valid_report
            .validate_for_request(&sha, &valid_req)
            .expect("valid time-travel report must pass");

        // Wrong tick vs requested tick
        let mut wrong_tick = valid_report.clone();
        wrong_tick.selected_tick = 2;
        assert!(wrong_tick.validate_for_request(&sha, &valid_req).is_err());

        // Wrong why_tick vs requested why_tick
        let mut wrong_why = valid_report.clone();
        wrong_why.why_tick = 2;
        assert!(wrong_why.validate_for_request(&sha, &valid_req).is_err());

        // Unexpected breakpoint hit when no breakpoints were requested
        let mut bogus_hit = valid_report.clone();
        bogus_hit.breakpoint_hits.push(serde_json::json!({"id": 1}));
        assert!(bogus_hit.validate_for_request(&sha, &valid_req).is_err());

        // Invalid ir3_hash
        let mut bad_ir3 = valid_report.clone();
        bad_ir3.ir3_hash = "not-hex".to_string();
        assert!(bad_ir3.validate_for_request(&sha, &valid_req).is_err());

        // events_truncated true when include_events is false
        let mut bad_trunc = valid_report.clone();
        bad_trunc.events_truncated = true;
        assert!(bad_trunc.validate_for_request(&sha, &valid_req).is_err());

        // Missing unavailable reason when capture_state_snapshot=true produced None
        let mut missing_reason = valid_report;
        missing_reason.state_snapshot = None;
        missing_reason.state_snapshot_verified = false;
        assert!(
            missing_reason
                .validate_for_request(&sha, &valid_req)
                .is_err()
        );
    }

    #[test]
    fn native_time_travel_robot_stdin_reader_enforces_byte_line_and_utf8_bounds() {
        let max_bytes = MAX_NATIVE_TIME_TRAVEL_ROBOT_INPUT_BYTES;
        let max_lines = MAX_NATIVE_TIME_TRAVEL_ROBOT_LINES;

        // 1. Valid LF and CRLF lines preserve exact UTF-8 payloads without trailing line endings.
        let parsed = read_bounded_native_robot_lines_from(
            b"{\"cmd\":\"state\"}\r\n{\"cmd\":\"step\"}\n".as_slice(),
        )
        .expect("valid robot commands must parse");
        assert_eq!(parsed, vec!["{\"cmd\":\"state\"}", "{\"cmd\":\"step\"}"]);

        // 2. Exact byte ceiling is admitted.
        let exact = vec![b'a'; max_bytes];
        let exact_lines = read_bounded_native_robot_lines_from(exact.as_slice())
            .expect("exact byte limit must be accepted");
        assert_eq!(exact_lines.len(), 1);
        assert_eq!(exact_lines[0].len(), max_bytes);

        // 3. Exact CRLF + line-count + byte ceiling is admitted.
        let per_line = max_bytes / max_lines;
        let remainder = max_bytes % max_lines;
        let mut crlf_ceiling = Vec::with_capacity(max_bytes + max_lines * 2);
        for idx in 0..max_lines {
            let len = per_line + usize::from(idx < remainder);
            crlf_ceiling.extend(std::iter::repeat_n(b'x', len));
            crlf_ceiling.extend_from_slice(b"\r\n");
        }
        let crlf_lines = read_bounded_native_robot_lines_from(crlf_ceiling.as_slice())
            .expect("exact CRLF line and byte ceiling must be accepted");
        assert_eq!(crlf_lines.len(), max_lines);
        assert_eq!(crlf_lines.iter().map(String::len).sum::<usize>(), max_bytes);

        // 4. Oversized line with invalid/split trailing UTF-8 reports the byte-limit error, not UTF-8.
        let mut over_with_bad_utf8 = vec![b'a'; max_bytes];
        over_with_bad_utf8.extend_from_slice(&[0xE2, 0x82]); // incomplete 3-byte UTF-8 sequence
        let err = read_bounded_native_robot_lines_from(over_with_bad_utf8.as_slice())
            .expect_err("oversized input must fail with byte-limit error");
        assert!(
            err.contains("exceeds maximum of"),
            "unexpected error: {err}"
        );

        // 5. Oversized raw stream cut by take() across a multi-byte UTF-8 sequence still reports byte-limit.
        let huge_utf8 = "€".repeat(max_bytes);
        let err = read_bounded_native_robot_lines_from(huge_utf8.as_bytes())
            .expect_err("huge multi-byte UTF-8 stream must fail with byte-limit error");
        assert!(
            err.contains("exceeds maximum of"),
            "unexpected error: {err}"
        );

        // 6. Exceeding the line cap fails closed with the line-limit error.
        let too_many_lines = vec![b'\n'; max_lines + 1];
        let err = read_bounded_native_robot_lines_from(too_many_lines.as_slice())
            .expect_err("line cap overflow must fail");
        assert!(err.contains("command lines"), "unexpected error: {err}");

        // 7. Invalid UTF-8 within bounds reports the exact UTF-8 error.
        let err = read_bounded_native_robot_lines_from(b"{\"cmd\":\xff}\n".as_slice())
            .expect_err("invalid UTF-8 within bounds must fail");
        assert!(err.contains("valid UTF-8"), "unexpected error: {err}");
    }
}
