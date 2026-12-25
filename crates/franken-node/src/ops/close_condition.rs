use anyhow::{Context, Result, bail};
use ed25519_dalek::Signer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::compat_corpus_run::{
    LockstepObservationKey, passing_lockstep_observations_are_consistent,
};

pub const CLOSE_CONDITION_RECEIPT_PATH: &str = "artifacts/oracle/close_condition_receipt.json";
const COMPATIBILITY_CORPUS_RESULTS_PATH: &str = "artifacts/13/compatibility_corpus_results.json";
const RELEASE_CORPUS_ROOT: &str = "crates/franken-node/tests/fixtures/compat_corpus";
const L1_PROOF_CARRYING_EFFECTS_PATH: &str = "proof_carrying_effects";
/// Acceptance invariant (bd-f5b04.2.4): every canonical first-tranche
/// operation must be BOTH parity-GREEN AND proof-carrying before L1 may
/// report GREEN. The subject list is owned by `schema_versions` so this
/// gate, the `api::compat_gate` contract layer (feature-gated behind
/// `control-plane`), and the Python CI mirror cannot drift independently.
const REQUIRED_L1_PROOF_CARRYING_EFFECT_SUBJECTS: &[&str] =
    crate::schema_versions::L1_PROOF_CARRYING_ACCEPTANCE_SUBJECTS;
const REQUIRED_L1_PROOF_CARRYING_EFFECT_RECEIPT_COUNT: u64 =
    REQUIRED_L1_PROOF_CARRYING_EFFECT_SUBJECTS.len() as u64;
const SECTION_10N_GATE_VERDICT_PATH: &str =
    "artifacts/section/10.N/gate_verdict/bd-1neb_section_gate.json";
/// bd-ry7d1: the L1 product verdict artifact — the SAME file the Python CI
/// gate (`scripts/check_oracle_close_condition.py`) reads. The Rust gate
/// consumes it too, so the two gates can no longer enforce the dual-oracle
/// close condition over disjoint input sets.
const L1_PRODUCT_VERDICT_PATH: &str = "artifacts/oracle/l1_product_verdict.json";
/// bd-reality-20260923-26n9r.50: the L2 engine-boundary verdict artifact — the
/// SAME file the Python CI gate (`scripts/check_oracle_close_condition.py`)
/// reads — plus its README-compatibility mirror. Consuming it here closes the
/// split-brain gap where `ops/close_condition.rs` previously emitted L2=GREEN
/// from static split-contract lints while the committed L2 engine-conformance
/// oracle was RED.
const L2_ENGINE_BOUNDARY_VERDICT_PATH: &str = "artifacts/oracle/l2_engine_boundary_verdict.json";
const L2_ENGINE_VERDICT_MIRROR_PATH: &str = "artifacts/oracle/l2_engine_verdict.json";
/// Public charter metric artifact referenced by README CLAIM-001 / PRODUCT_CHARTER §5.
/// Must stay bound to `COMPATIBILITY_CORPUS_RESULTS_PATH`; a GREEN label here
/// while the corpus is below threshold is fail-closed (bd-reality-20260820-w0fc6.1).
const PUBLIC_CORPUS_PASS_PATH: &str = "artifacts/compat/corpus_pass.json";
/// bd-ihusm: the only corpus provenance the L1 ship-gate accepts. A corpus
/// whose `corpus.provenance` is anything else (or absent) is treated as
/// unmeasured evidence and fails closed — synthesized/authored results can
/// never be consumed as a genuine compatibility pass rate.
pub const COMPATIBILITY_CORPUS_ONLINE_PROVENANCE: &str = "lockstep-oracle-run";
pub const COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION: &str = "ccg-runtime-observations-v1";
const CCG_RESULT_DIGEST_DOMAIN: &[u8] = b"ccg_corpus_result_digest_v1:";
const CCG_RUNTIME_OBSERVATIONS_DIGEST_DOMAIN: &[u8] = b"ccg_runtime_observations_digest_v1:";
const CLOSE_CONDITION_TIMESTAMP_ENV: &str = "FRANKEN_NODE_CLOSE_CONDITION_TIMESTAMP_UTC";
pub const MAX_CLOSE_CONDITION_CARGO_FILES: usize = 256;
pub const MAX_CLOSE_CONDITION_SCAN_FILES: usize = 4_096;
const CLOSE_CONDITION_RECEIPT_PREIMAGE_DOMAIN: &[u8] = b"close_condition_receipt_v1:";
pub const DSR_RELEASE_RECEIPT_SCHEMA: &str = crate::schema_versions::DSR_RELEASE_RECEIPT_V1;
pub const DSR_RELEASE_RECEIPT_PREIMAGE_DOMAIN: &[u8] = b"dsr_release_receipt_v1:";
pub const ORACLE_L1_CASE_DIGEST_DOMAIN: &[u8] = b"oracle_l1_case_observations_digest_v2:";
pub const ORACLE_L2_CASE_DIGEST_DOMAIN: &[u8] = b"oracle_l2_case_observations_digest_v1:";
pub const DSR_RELEASE_LINKAGE_SOURCE: &str = "dsr_authenticated_release_receipt";
pub const HISTORICAL_GH_ACTIONS_SOURCE: &str = "historical_github_actions_nonqualifying";
pub const DEFAULT_DSR_REPOSITORY: &str = "Dicklesworthstone/franken_node";
pub const DEFAULT_L2_CASE_LOG_PATH: &str = "artifacts/compat/test262_language_slice_cases.jsonl";
pub const PACKAGING_SOURCE_SIBLINGS_PATH: &str = "packaging/source-siblings.tsv";
pub const RELEASE_MIN_L1_CASES: u64 = 1_000;

/// Stable event codes for the acceptance-bar (dual-oracle close-condition)
/// gate. SIEM filters and CI log scrapers pin on these codes, not message
/// text; the code set only grows, existing codes never change meaning.
pub mod event_codes {
    /// The acceptance-bar gate was evaluated over all oracle dimensions.
    pub const ACCEPTANCE_GATE_EVALUATED: &str = "FN-ACCEPT-001";
    /// PASS: every dimension is GREEN — parity (lockstep) AND proof-carrying
    /// host-effect evidence both verified, plus the engine-boundary and
    /// release-policy dimensions.
    pub const ACCEPTANCE_GATE_PASS: &str = "FN-ACCEPT-002";
    /// FAIL-CLOSED: at least one dimension is RED; the composite verdict
    /// refuses. Parity-GREEN-but-unproven and proven-but-parity-RED both
    /// land here.
    pub const ACCEPTANCE_GATE_FAIL_CLOSED: &str = "FN-ACCEPT-003";
    /// One blocking finding behind a FAIL-CLOSED verdict (emitted once per
    /// finding, prefixed with the owning dimension).
    pub const ACCEPTANCE_GATE_BLOCKING_FINDING: &str = "FN-ACCEPT-004";
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OracleColor {
    Green,
    Red,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct L1ProductOracle {
    pub verdict: OracleColor,
    pub source_path: String,
    pub corpus_version: Option<String>,
    /// bd-ihusm: how the corpus results were produced. Surfaced so a consumer
    /// can see at a glance whether the pass rate came from a genuine oracle
    /// run or from authored/synthesized fixtures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_provenance: Option<String>,
    pub total_test_cases: u64,
    pub passed_test_cases: u64,
    pub failed_test_cases: u64,
    pub errored_test_cases: u64,
    pub skipped_test_cases: u64,
    pub pass_rate_pct: f64,
    pub required_pass_rate_pct: f64,
    pub blocking_findings: Vec<String>,
    /// Rows whose captured observations already satisfy the Node-canonical pass
    /// rule. May exceed `passed_test_cases` on a stale artifact; does not
    /// recategorize `child_process` native-eval aborts as pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_canonical_observation_passes: Option<u64>,
    /// Declared-fail rows whose observations already match Node. Informational;
    /// does not recategorize `child_process` native-eval aborts as pass.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_canonical_unscored_fail_ids: Vec<String>,
    /// Declared `child_process` fails whose franken leg did not match Node.
    /// Informational only; these remain fail and are never recategorized as pass.
    /// Counted from `per_test_results` where `api_family=child_process`,
    /// `status=fail`, and the row is not Node-canonical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_process_native_eval_aborts: Option<u64>,
}

/// Recompute the canonical content digest over a corpus's per-test results.
/// Both this gate and `scripts/check_compatibility_corpus_pass_gate.py` derive
/// the SAME bytes (domain-separated, field-separated, sorted) so a fabricated
/// or silently-edited `result_digest` fails closed.
pub fn compute_compatibility_corpus_result_digest(per_test_results: &[Value]) -> String {
    let mut rows: Vec<[String; 5]> = per_test_results
        .iter()
        .map(|row| {
            [
                get_str(row, &["test_id"]).unwrap_or_default().to_string(),
                get_str(row, &["api_family"])
                    .unwrap_or_default()
                    .to_string(),
                get_str(row, &["band"]).unwrap_or_default().to_string(),
                get_str(row, &["risk_band"]).unwrap_or_default().to_string(),
                get_str(row, &["status"]).unwrap_or_default().to_string(),
            ]
        })
        .collect();
    rows.sort();
    let mut hasher = Sha256::new();
    hasher.update(CCG_RESULT_DIGEST_DOMAIN);
    for row in &rows {
        for field in row {
            hasher.update(field.as_bytes());
            hasher.update([0x1f]);
        }
        hasher.update([0x1e]);
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Recompute the run-specific digest over privacy-bounded per-runtime
/// observations. Unlike `result_digest`, this intentionally includes elapsed
/// time and therefore binds one concrete execution rather than promising
/// cross-run byte identity.
pub fn compute_compatibility_corpus_runtime_observations_digest(
    per_test_results: &[Value],
    schema_version: &str,
    result_digest: &str,
    topology: &str,
    runtime_versions: &BTreeMap<String, String>,
) -> Result<String> {
    const OBSERVATION_KEYS: [&str; 10] = [
        "elapsed_ms",
        "exit_code",
        "stderr_bytes",
        "stderr_digest",
        "stderr_truncated",
        "stdout_bytes",
        "stdout_digest",
        "stdout_truncated",
        "termination_kind",
        "timed_out",
    ];
    if schema_version != COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION {
        bail!("unsupported runtime observations schema `{schema_version}`");
    }
    let expected_runtime_ids = match topology {
        "dyad" => BTreeSet::from(["bun", "franken-engine-native"]),
        "triad" => BTreeSet::from(["bun", "franken-engine-native", "node"]),
        _ => bail!("unsupported runtime observation topology `{topology}`"),
    };
    let declared_runtime_ids = runtime_versions
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if declared_runtime_ids != expected_runtime_ids {
        bail!(
            "runtime observation versions {:?} do not match {topology} topology {:?}",
            declared_runtime_ids,
            expected_runtime_ids
        );
    }

    #[derive(Eq, Ord, PartialEq, PartialOrd)]
    struct CanonicalObservation {
        test_id: String,
        runtime_id: String,
        stdout_digest: String,
        stderr_digest: String,
        stdout_bytes: u64,
        stderr_bytes: u64,
        stdout_truncated: bool,
        stderr_truncated: bool,
        exit_code: Option<i32>,
        termination_kind: String,
        timed_out: bool,
        elapsed_ms: u64,
    }

    let max_stream_bytes =
        u64::try_from(super::compat_corpus_run::MAX_LEG_OUTPUT_BYTES).unwrap_or(u64::MAX);
    let mut seen_test_ids = BTreeSet::new();
    let mut observations = Vec::<CanonicalObservation>::new();
    for row in per_test_results {
        let test_id = get_str(row, &["test_id"])
            .filter(|value| !value.is_empty())
            .context("runtime observation row is missing test_id")?;
        if !seen_test_ids.insert(test_id) {
            bail!("duplicate runtime observation test_id `{test_id}`");
        }
        let status = get_str(row, &["status"])
            .with_context(|| format!("runtime observation row `{test_id}` is missing status"))?;
        if status != "pass" && status != "fail" {
            bail!("runtime observation row `{test_id}` has invalid status `{status}`");
        }
        let mut fingerprints = BTreeMap::new();
        let runtime_observations = row
            .get("runtime_observations")
            .and_then(Value::as_object)
            .with_context(|| format!("runtime observation row `{test_id}` is missing an object"))?;
        let observed_runtime_ids = runtime_observations
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if observed_runtime_ids != expected_runtime_ids {
            bail!(
                "runtime observation row `{test_id}` keys {:?} do not match {topology} topology {:?}",
                observed_runtime_ids,
                expected_runtime_ids
            );
        }
        for (runtime_id, observation) in runtime_observations {
            let observation = observation.as_object().with_context(|| {
                format!("runtime observation `{test_id}`/`{runtime_id}` is not an object")
            })?;
            let keys = observation
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            let expected_keys = OBSERVATION_KEYS.into_iter().collect::<BTreeSet<_>>();
            if keys != expected_keys {
                bail!(
                    "runtime observation `{test_id}`/`{runtime_id}` keys {:?} do not match v1 schema {:?}",
                    keys,
                    expected_keys
                );
            }
            let string_field = |field: &str| -> Result<&str> {
                observation
                    .get(field)
                    .and_then(Value::as_str)
                    .with_context(|| {
                        format!(
                            "runtime observation `{test_id}`/`{runtime_id}` field `{field}` is not a string"
                        )
                    })
            };
            let digest_field = |field: &str| -> Result<String> {
                let value = string_field(field)?;
                let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
                    hex.len() == 64
                        && hex
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                });
                if !valid {
                    bail!(
                        "runtime observation `{test_id}`/`{runtime_id}` field `{field}` is not canonical lowercase sha256"
                    );
                }
                Ok(value.to_string())
            };
            let u64_field = |field: &str| -> Result<u64> {
                observation
                    .get(field)
                    .and_then(Value::as_u64)
                    .with_context(|| {
                        format!(
                            "runtime observation `{test_id}`/`{runtime_id}` field `{field}` is not u64"
                        )
                    })
            };
            let bool_field = |field: &str| -> Result<bool> {
                observation
                    .get(field)
                    .and_then(Value::as_bool)
                    .with_context(|| {
                        format!(
                            "runtime observation `{test_id}`/`{runtime_id}` field `{field}` is not boolean"
                        )
                    })
            };
            let exit_code = match observation.get("exit_code") {
                Some(Value::Null) => None,
                Some(value) => Some(i32::try_from(value.as_i64().with_context(|| {
                    format!(
                        "runtime observation `{test_id}`/`{runtime_id}` exit_code is not i32 or null"
                    )
                })?)
                .with_context(|| {
                    format!(
                        "runtime observation `{test_id}`/`{runtime_id}` exit_code is outside i32"
                    )
                })?),
                None => bail!(
                    "runtime observation `{test_id}`/`{runtime_id}` is missing exit_code"
                ),
            };
            let termination_kind = string_field("termination_kind")?.to_string();
            let timed_out = bool_field("timed_out")?;
            let termination_is_consistent = match termination_kind.as_str() {
                "timed_out" => timed_out,
                "exited" => !timed_out && exit_code.is_some(),
                "signal_or_unknown" => !timed_out && exit_code.is_none(),
                _ => false,
            };
            if !termination_is_consistent {
                bail!(
                    "runtime observation `{test_id}`/`{runtime_id}` has inconsistent termination state"
                );
            }
            let stdout_digest = digest_field("stdout_digest")?;
            let stderr_digest = digest_field("stderr_digest")?;
            let stdout_bytes = u64_field("stdout_bytes")?;
            let stderr_bytes = u64_field("stderr_bytes")?;
            let stdout_truncated = bool_field("stdout_truncated")?;
            let stderr_truncated = bool_field("stderr_truncated")?;
            let elapsed_ms = u64_field("elapsed_ms")?;
            if stdout_truncated != (stdout_bytes > max_stream_bytes)
                || stderr_truncated != (stderr_bytes > max_stream_bytes)
            {
                bail!(
                    "runtime observation `{test_id}`/`{runtime_id}` has inconsistent stream truncation state"
                );
            }
            if status == "pass" && (timed_out || stdout_truncated || stderr_truncated) {
                bail!(
                    "runtime observation row `{test_id}` cannot pass with timed-out or truncated evidence"
                );
            }
            fingerprints.insert(
                runtime_id.clone(),
                LockstepObservationKey {
                    stdout_digest: stdout_digest.clone(),
                    stderr_digest: stderr_digest.clone(),
                    stdout_bytes,
                    stderr_bytes,
                    stdout_truncated,
                    stderr_truncated,
                    exit_code,
                    termination_kind: termination_kind.clone(),
                    timed_out,
                },
            );
            observations.push(CanonicalObservation {
                test_id: test_id.to_string(),
                runtime_id: runtime_id.to_string(),
                stdout_digest,
                stderr_digest,
                stdout_bytes,
                stderr_bytes,
                stdout_truncated,
                stderr_truncated,
                exit_code,
                termination_kind,
                timed_out,
                elapsed_ms,
            });
        }
        if status == "pass"
            && let Err(reason) = passing_lockstep_observations_are_consistent(&fingerprints)
        {
            bail!("runtime observation row `{test_id}` {reason}");
        }
    }
    observations.sort();
    let mut hasher = Sha256::new();
    hasher.update(CCG_RUNTIME_OBSERVATIONS_DIGEST_DOMAIN);
    let mut hash_field = |label: &[u8], value: &[u8]| -> Result<()> {
        let label_len = u64::try_from(label.len()).context("observation digest label too long")?;
        let value_len = u64::try_from(value.len()).context("observation digest value too long")?;
        hasher.update(label_len.to_be_bytes());
        hasher.update(label);
        hasher.update(value_len.to_be_bytes());
        hasher.update(value);
        Ok(())
    };
    hash_field(b"schema_version", schema_version.as_bytes())?;
    hash_field(b"result_digest", result_digest.as_bytes())?;
    hash_field(b"topology", topology.as_bytes())?;
    for (runtime_id, version) in runtime_versions {
        hash_field(b"runtime_id", runtime_id.as_bytes())?;
        hash_field(b"runtime_version", version.as_bytes())?;
    }
    for observation in &observations {
        hash_field(b"test_id", observation.test_id.as_bytes())?;
        hash_field(b"runtime_id", observation.runtime_id.as_bytes())?;
        hash_field(b"stdout_digest", observation.stdout_digest.as_bytes())?;
        hash_field(b"stderr_digest", observation.stderr_digest.as_bytes())?;
        hash_field(b"stdout_bytes", &observation.stdout_bytes.to_be_bytes())?;
        hash_field(b"stderr_bytes", &observation.stderr_bytes.to_be_bytes())?;
        hash_field(
            b"stdout_truncated",
            &[u8::from(observation.stdout_truncated)],
        )?;
        hash_field(
            b"stderr_truncated",
            &[u8::from(observation.stderr_truncated)],
        )?;
        match observation.exit_code {
            Some(code) => {
                let mut encoded = [0_u8; 5];
                encoded[0] = 1;
                encoded[1..].copy_from_slice(&code.to_be_bytes());
                hash_field(b"exit_code", &encoded)?;
            }
            None => hash_field(b"exit_code", &[0])?,
        }
        hash_field(b"termination_kind", observation.termination_kind.as_bytes())?;
        hash_field(b"timed_out", &[u8::from(observation.timed_out)])?;
        hash_field(b"elapsed_ms", &observation.elapsed_ms.to_be_bytes())?;
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn lockstep_key_from_observation_json(value: &Value) -> Option<LockstepObservationKey> {
    Some(LockstepObservationKey {
        stdout_digest: value.get("stdout_digest")?.as_str()?.to_string(),
        stderr_digest: value.get("stderr_digest")?.as_str()?.to_string(),
        stdout_bytes: value.get("stdout_bytes")?.as_u64()?,
        stderr_bytes: value.get("stderr_bytes")?.as_u64()?,
        stdout_truncated: value.get("stdout_truncated")?.as_bool()?,
        stderr_truncated: value.get("stderr_truncated")?.as_bool()?,
        exit_code: match value.get("exit_code") {
            Some(Value::Null) | None => None,
            Some(code) => Some(i32::try_from(code.as_i64()?).ok()?),
        },
        termination_kind: value.get("termination_kind")?.as_str()?.to_string(),
        timed_out: value.get("timed_out")?.as_bool()?,
    })
}

/// True when captured triad/dyad observations already satisfy the Node-canonical
/// pass rule. Does not recategorize `child_process` native-eval aborts (franken
/// exit != 0 never matches Node's successful exit).
pub(crate) fn observations_are_node_canonical_pass(row: &Value) -> bool {
    let Some(observations) = row.get("runtime_observations").and_then(Value::as_object) else {
        return false;
    };
    let mut fingerprints = BTreeMap::new();
    for (runtime_id, observation) in observations {
        let Some(key) = lockstep_key_from_observation_json(observation) else {
            return false;
        };
        if key.timed_out || key.stdout_truncated || key.stderr_truncated {
            return false;
        }
        fingerprints.insert(runtime_id.clone(), key);
    }
    passing_lockstep_observations_are_consistent(&fingerprints).is_ok()
}

fn count_node_canonical_observation_passes(data: &Value) -> Option<u64> {
    let rows = data.get("per_test_results")?.as_array()?;
    u64::try_from(
        rows.iter()
            .filter(|row| observations_are_node_canonical_pass(row))
            .count(),
    )
    .ok()
}

fn count_child_process_native_eval_aborts(data: &Value) -> Option<u64> {
    let rows = data.get("per_test_results")?.as_array()?;
    u64::try_from(
        rows.iter()
            .filter(|row| {
                row.get("api_family").and_then(Value::as_str) == Some("child_process")
                    && row.get("status").and_then(Value::as_str) == Some("fail")
                    && !observations_are_node_canonical_pass(row)
            })
            .count(),
    )
    .ok()
}

fn node_canonical_unscored_fail_ids(data: &Value) -> Vec<String> {
    let Some(rows) = data.get("per_test_results").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = rows
        .iter()
        .filter_map(|row| {
            if row.get("status")?.as_str()? != "fail" {
                return None;
            }
            if !observations_are_node_canonical_pass(row) {
                return None;
            }
            Some(row.get("test_id")?.as_str()?.to_string())
        })
        .collect();
    ids.sort();
    ids
}

/// Validate and re-derive the complete run-specific observation binding from
/// a compatibility-corpus report. Shared by the product verifier and the L1
/// close-condition gate so topology and shape checks cannot drift.
pub fn validate_compatibility_corpus_runtime_observations(data: &Value) -> Result<String> {
    let corpus = data
        .get("corpus")
        .and_then(Value::as_object)
        .context("compatibility corpus metadata is missing")?;
    let schema_version = corpus
        .get("runtime_observations_schema_version")
        .and_then(Value::as_str)
        .context("runtime observations schema version is missing")?;
    let declared_digest = corpus
        .get("runtime_observations_digest")
        .and_then(Value::as_str)
        .context("runtime observations digest is missing")?;
    let result_digest = corpus
        .get("result_digest")
        .and_then(Value::as_str)
        .context("semantic result digest is missing")?;
    let topology = corpus
        .get("lockstep_topology")
        .and_then(Value::as_str)
        .context("lockstep topology is missing")?;
    let mut runtime_versions = BTreeMap::new();
    let references = corpus
        .get("reference_runtimes")
        .and_then(Value::as_array)
        .context("reference runtimes are missing")?;
    for runtime in references {
        let runtime_id = get_str(runtime, &["runtime_id"])
            .filter(|value| !value.is_empty())
            .context("reference runtime_id is missing")?;
        let version = get_str(runtime, &["version"])
            .filter(|value| !value.is_empty())
            .with_context(|| format!("reference runtime `{runtime_id}` version is missing"))?;
        if runtime_versions
            .insert(runtime_id.to_string(), version.to_string())
            .is_some()
        {
            bail!("duplicate runtime identity `{runtime_id}`");
        }
    }
    let product = corpus
        .get("product_runtime")
        .context("product runtime is missing")?;
    let product_runtime_id = get_str(product, &["runtime_id"])
        .filter(|value| !value.is_empty())
        .context("product runtime_id is missing")?;
    let product_version = get_str(product, &["version"])
        .filter(|value| !value.is_empty())
        .context("product runtime version is missing")?;
    if runtime_versions
        .insert(product_runtime_id.to_string(), product_version.to_string())
        .is_some()
    {
        bail!("duplicate runtime identity `{product_runtime_id}`");
    }
    let per_test_results = data
        .get("per_test_results")
        .and_then(Value::as_array)
        .context("per_test_results are missing")?;
    let recomputed = compute_compatibility_corpus_runtime_observations_digest(
        per_test_results,
        schema_version,
        result_digest,
        topology,
        &runtime_versions,
    )?;
    if !crate::security::constant_time::ct_eq(declared_digest, &recomputed) {
        bail!(
            "runtime observations digest `{declared_digest}` does not match recomputed `{recomputed}`"
        );
    }
    Ok(recomputed)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SplitContractCheck {
    pub id: String,
    pub status: OracleColor,
    pub details: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct L2EngineBoundaryOracle {
    pub verdict: OracleColor,
    pub source: String,
    pub contract_ref: String,
    pub checks: Vec<SplitContractCheck>,
    pub summary: SplitContractSummary,
    pub blocking_findings: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SplitContractSummary {
    pub total_checks: usize,
    pub passing_checks: usize,
    pub failing_checks: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrFiveRepoSourcePins {
    pub franken_node: String,
    pub franken_engine: String,
    pub frankentui: String,
    pub fastapi_rust: String,
    pub sqlmodel_rust: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrBuildMetadata {
    pub compiler: String,
    pub profile: String,
    pub binary_path: String,
    pub binary_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrL1OracleClaim {
    pub artifact_path: String,
    pub corpus_results_path: String,
    pub recomputed_digest: String,
    pub case_count: u64,
    pub verdict: OracleColor,
    pub consumed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrL2OracleClaim {
    pub artifact_path: String,
    pub case_log_path: String,
    pub recomputed_digest: String,
    pub case_count: u64,
    pub verdict: OracleColor,
    pub consumed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrOracleClaims {
    pub l1_product: DsrL1OracleClaim,
    pub l2_engine_boundary: DsrL2OracleClaim,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrReleaseReceiptCore {
    pub schema_version: String,
    pub provider: String,
    pub repository: String,
    pub run_id: String,
    pub attempt: u64,
    pub started_at_utc: String,
    pub completed_at_utc: String,
    pub run_status: String,
    pub source_pins: DsrFiveRepoSourcePins,
    pub build: DsrBuildMetadata,
    pub oracles: DsrOracleClaims,
    pub consumed_oracles: Vec<String>,
    pub verdict: OracleColor,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrReleaseReceiptSignature {
    pub algorithm: String,
    pub public_key_hex: String,
    pub key_id: String,
    pub signer_id: String,
    pub trust_scope: String,
    pub signed_payload_sha256: String,
    pub signature_hex: String,
}

impl std::fmt::Debug for DsrReleaseReceiptSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DsrReleaseReceiptSignature")
            .field("algorithm", &self.algorithm)
            .field("public_key_hex", &self.public_key_hex)
            .field("key_id", &self.key_id)
            .field("signer_id", &self.signer_id)
            .field("trust_scope", &self.trust_scope)
            .field("signed_payload_sha256", &self.signed_payload_sha256)
            .field("signature_hex", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrReleaseTamperEvidence {
    pub algorithm: String,
    pub canonicalization: String,
    pub hash_scope: String,
    pub sha256: String,
    pub signature: DsrReleaseReceiptSignature,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrReleaseReceipt {
    #[serde(flatten)]
    pub core: DsrReleaseReceiptCore,
    pub tamper_evidence: DsrReleaseTamperEvidence,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DsrReleaseLinkage {
    pub provider: String,
    pub repository: String,
    pub run_id: String,
    pub attempt: u64,
    pub started_at_utc: String,
    pub completed_at_utc: String,
    pub run_status: String,
    pub dsr_receipt_sha256: String,
    pub signer_key_id: String,
    pub signer_id: String,
    pub source_pins: DsrFiveRepoSourcePins,
    pub compiler: String,
    pub profile: String,
    pub binary_path: String,
    pub binary_sha256: String,
    /// Only digests computed from local observations belong in these fields.
    /// A signed claim alone cannot supply a missing measurement.
    pub l1_recomputed_digest: Option<String>,
    pub l2_recomputed_digest: Option<String>,
    pub consumption_authenticated: bool,
    pub receipt_verdict: OracleColor,
    pub qualifies_for_release: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CloseConditionEvalOptions<'a> {
    pub release_mode: bool,
    pub historical_mode: bool,
    pub release_run_url: Option<&'a str>,
    pub dsr_receipt_path: Option<&'a Path>,
    pub trusted_dsr_public_key_path: Option<&'a Path>,
    pub expected_dsr_run_id: Option<&'a str>,
    pub expected_dsr_attempt: Option<u64>,
    pub expected_repository: Option<&'a str>,
    pub expected_source_pins: Option<&'a DsrFiveRepoSourcePins>,
    pub expected_compiler: Option<&'a str>,
    pub expected_profile: Option<&'a str>,
    pub expected_binary_sha256: Option<&'a str>,
    pub max_age_hours: Option<f64>,
    pub l2_case_log_path: Option<&'a Path>,
    pub now_utc: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecomputedOracleDigest {
    pub digest: String,
    pub case_count: u64,
    pub passed_cases: u64,
    pub failed_cases: u64,
    pub verdict: OracleColor,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleasePolicyLinkage {
    pub verdict: OracleColor,
    pub source: String,
    pub ci_outputs_accessible: bool,
    pub ci_output_ref: Option<String>,
    pub consumed_oracles: Vec<String>,
    pub blocking_findings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsr_linkage: Option<DsrReleaseLinkage>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleasePolicyLinkageError {
    #[error("release-policy CI output not accessible: {detail}")]
    CiOutputNotAccessible { detail: String },
}

#[derive(Debug, thiserror::Error)]
enum CloseConditionScanError {
    #[error("{scan_kind} scan exceeded limit {limit} while visiting {path}")]
    LimitExceeded {
        scan_kind: &'static str,
        limit: usize,
        path: String,
    },
    #[error(transparent)]
    Walk(#[from] anyhow::Error),
}

pub struct CloseConditionSigningMaterial<'a> {
    pub signing_key: &'a ed25519_dalek::SigningKey,
    pub key_source: &'a str,
    pub signing_identity: &'a str,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct CloseConditionReceiptSignature {
    pub algorithm: String,
    pub public_key_hex: String,
    pub key_id: String,
    pub key_source: String,
    pub signing_identity: String,
    pub trust_scope: String,
    pub signed_payload_sha256: String,
    pub signature_hex: String,
}

impl std::fmt::Debug for CloseConditionReceiptSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloseConditionReceiptSignature")
            .field("algorithm", &self.algorithm)
            .field("public_key_hex", &self.public_key_hex)
            .field("key_id", &self.key_id)
            .field("key_source", &self.key_source)
            .field("signing_identity", &self.signing_identity)
            .field("trust_scope", &self.trust_scope)
            .field("signed_payload_sha256", &self.signed_payload_sha256)
            .field("signature_hex", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TamperEvidence {
    pub algorithm: String,
    pub canonicalization: String,
    pub hash_scope: String,
    pub sha256: String,
    pub signature: CloseConditionReceiptSignature,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloseConditionReceiptCore {
    pub schema_version: String,
    pub receipt_path: String,
    pub generated_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<crate::ops::SourceRevision>,
    #[serde(rename = "L1_product_oracle")]
    pub l1_product_oracle: L1ProductOracle,
    #[serde(rename = "L2_engine_boundary_oracle")]
    pub l2_engine_boundary_oracle: L2EngineBoundaryOracle,
    pub release_policy_linkage: ReleasePolicyLinkage,
    pub composite_verdict: OracleColor,
    pub failing_dimensions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloseConditionReceipt {
    #[serde(flatten)]
    pub core: CloseConditionReceiptCore,
    pub tamper_evidence: TamperEvidence,
}

/// Evaluate the dual-oracle close condition WITHOUT producing a signature.
///
/// This is the verdict-only diagnostic path (`doctor close-condition` with no
/// signing key configured): the operator gets the composite oracle color and
/// every dimension finding without provisioning Ed25519 material. Receipt
/// export remains the only path that requires signing.
pub fn evaluate_close_condition_core(
    root: &Path,
    release_run_url: Option<&str>,
) -> Result<CloseConditionReceiptCore> {
    evaluate_close_condition_core_with_options(
        root,
        &CloseConditionEvalOptions {
            release_run_url,
            ..CloseConditionEvalOptions::default()
        },
    )
}

pub fn evaluate_close_condition_core_with_options(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
) -> Result<CloseConditionReceiptCore> {
    if options.release_mode && options.historical_mode {
        bail!("--release-mode and --historical-mode are mutually exclusive");
    }
    if let Some(hours) = options.max_age_hours
        && (!hours.is_finite() || hours <= 0.0)
    {
        bail!("max_age_hours must be a finite number greater than zero");
    }

    let mut l1_product_oracle = evaluate_l1_product_oracle(root, options.release_mode);
    if options.release_mode && l1_product_oracle.total_test_cases < RELEASE_MIN_L1_CASES {
        l1_product_oracle.blocking_findings.push(format!(
            "release-mode requires at least {RELEASE_MIN_L1_CASES} L1 corpus cases, got {}",
            l1_product_oracle.total_test_cases
        ));
        l1_product_oracle.verdict = OracleColor::Red;
    }
    let l2_engine_boundary_oracle = evaluate_l2_engine_boundary_oracle(root, options)?;
    let release_policy_linkage = evaluate_release_policy_linkage_with_options(root, options)
        .context("failed evaluating release-policy linkage")?;

    let mut failing_dimensions = Vec::new();
    if l1_product_oracle.verdict != OracleColor::Green {
        failing_dimensions.push("L1_product_oracle".to_string());
    }
    if l2_engine_boundary_oracle.verdict != OracleColor::Green {
        failing_dimensions.push("L2_engine_boundary_oracle".to_string());
    }
    if release_policy_linkage.verdict != OracleColor::Green {
        failing_dimensions.push("release_policy_linkage".to_string());
    }

    let composite_verdict = if failing_dimensions.is_empty() {
        OracleColor::Green
    } else {
        OracleColor::Red
    };

    Ok(CloseConditionReceiptCore {
        schema_version: "oracle-close-condition-receipt/v1".to_string(),
        receipt_path: CLOSE_CONDITION_RECEIPT_PATH.to_string(),
        generated_at_utc: generated_at_utc(),
        source_revision: crate::ops::embedded_source_revision()?,
        l1_product_oracle,
        l2_engine_boundary_oracle,
        release_policy_linkage,
        composite_verdict,
        failing_dimensions,
    })
}

pub fn generate_close_condition_receipt(
    root: &Path,
    signing_material: &CloseConditionSigningMaterial<'_>,
    release_run_url: Option<&str>,
) -> Result<CloseConditionReceipt> {
    generate_close_condition_receipt_with_options(
        root,
        signing_material,
        &CloseConditionEvalOptions {
            release_run_url,
            ..CloseConditionEvalOptions::default()
        },
    )
}

pub fn generate_close_condition_receipt_with_options(
    root: &Path,
    signing_material: &CloseConditionSigningMaterial<'_>,
    options: &CloseConditionEvalOptions<'_>,
) -> Result<CloseConditionReceipt> {
    let core = evaluate_close_condition_core_with_options(root, options)?;
    let canonical = canonical_json_value(&serde_json::to_value(&core)?);
    let signed_preimage = close_condition_receipt_signed_preimage(&canonical);
    let payload_sha256 = hex::encode(Sha256::digest(&signed_preimage));
    let signature = signing_material.signing_key.sign(&signed_preimage);
    let verifying_key = signing_material.signing_key.verifying_key();
    let tamper_evidence = TamperEvidence {
        algorithm: "SHA-256".to_string(),
        canonicalization: "lexicographically-sorted-json-keys/no-whitespace".to_string(),
        hash_scope: "close_condition_receipt_v1_len_prefixed_core".to_string(),
        sha256: format!("sha256:{payload_sha256}"),
        signature: CloseConditionReceiptSignature {
            algorithm: "ed25519".to_string(),
            public_key_hex: hex::encode(verifying_key.to_bytes()),
            key_id: crate::supply_chain::artifact_signing::KeyId::from_verifying_key(
                &verifying_key,
            )
            .to_string(),
            key_source: signing_material.key_source.to_string(),
            signing_identity: signing_material.signing_identity.to_string(),
            trust_scope: "oracle_close_condition".to_string(),
            signed_payload_sha256: payload_sha256,
            signature_hex: hex::encode(signature.to_bytes()),
        },
    };

    Ok(CloseConditionReceipt {
        core,
        tamper_evidence,
    })
}

pub fn verify_close_condition_receipt_signature(
    receipt: &CloseConditionReceipt,
    trusted_key_id: &str,
) -> Result<()> {
    let signature = &receipt.tamper_evidence.signature;
    if !crate::security::constant_time::ct_eq(&signature.algorithm, "ed25519") {
        anyhow::bail!(
            "unsupported close-condition receipt signature algorithm {}",
            signature.algorithm
        );
    }
    if !crate::security::constant_time::ct_eq(&signature.key_id, trusted_key_id) {
        anyhow::bail!(
            "close-condition receipt key id {} is not trusted key id {}",
            signature.key_id,
            trusted_key_id
        );
    }

    let mut public_key_bytes = [0_u8; 32];
    hex::decode_to_slice(&signature.public_key_hex, &mut public_key_bytes)
        .context("close-condition receipt public key must be 32 bytes of hex")?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&public_key_bytes)
        .context("close-condition receipt public key is invalid")?;
    let derived_key_id =
        crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
            .to_string();
    if !crate::security::constant_time::ct_eq(&signature.key_id, &derived_key_id) {
        anyhow::bail!(
            "close-condition receipt key id {} does not match public key {}",
            signature.key_id,
            derived_key_id
        );
    }

    let canonical = canonical_json_value(&serde_json::to_value(&receipt.core)?);
    let signed_preimage = close_condition_receipt_signed_preimage(&canonical);
    let payload_sha256 = hex::encode(Sha256::digest(&signed_preimage));
    let expected_tamper_hash = format!("sha256:{payload_sha256}");
    if !crate::security::constant_time::ct_eq(
        &receipt.tamper_evidence.sha256,
        &expected_tamper_hash,
    ) {
        anyhow::bail!("close-condition receipt tamper hash does not match canonical payload");
    }
    if !crate::security::constant_time::ct_eq(&signature.signed_payload_sha256, &payload_sha256) {
        anyhow::bail!(
            "close-condition receipt signed payload hash does not match canonical payload"
        );
    }

    let mut signature_bytes = [0_u8; 64];
    hex::decode_to_slice(&signature.signature_hex, &mut signature_bytes)
        .context("close-condition receipt signature must be 64 bytes of hex")?;
    let signature = ed25519_dalek::Signature::from_bytes(&signature_bytes);
    // Use `verify_strict` (not `verify`) to reject malleable / non-canonical-s
    // signatures. The aca68213 / 71eee3b2 / fa77136c sweep hardened every
    // other Ed25519 verification seam in the crate to `verify_strict`; this
    // close-condition receipt site was missed by those passes. Signatures
    // produced by `Ed25519Scheme` / canonical signing helpers are always
    // canonical and continue to verify; only malleated duplicates (a
    // signature-forgery / replay-equivalence class — RFC 8032 §5.1.7) are
    // now rejected.
    verifying_key
        .verify_strict(&signed_preimage, &signature)
        .context("close-condition receipt signature verification failed")
}

pub fn write_close_condition_receipt(
    root: &Path,
    receipt: &CloseConditionReceipt,
) -> Result<PathBuf> {
    let path = root.join(CLOSE_CONDITION_RECEIPT_PATH);
    let parent = path
        .parent()
        .context("close-condition receipt path must have a parent")?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    fs::write(
        &path,
        format!("{}\n", render_close_condition_receipt_json(receipt)?),
    )
    .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(path)
}

pub fn render_close_condition_receipt_json(receipt: &CloseConditionReceipt) -> Result<String> {
    serde_json::to_string_pretty(receipt).context("failed to render close-condition receipt")
}

#[derive(Clone, Debug, Serialize)]
struct CloseConditionStructuredLogLine {
    timestamp: String,
    level: &'static str,
    event_code: &'static str,
    message: String,
    trace_id: String,
    span_id: &'static str,
    surface: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    dsr_run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dsr_attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dsr_signer_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dsr_signer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dsr_receipt_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l1_recomputed_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l2_recomputed_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    consumption_authenticated: Option<bool>,
}

fn close_condition_structured_log_line(
    receipt: &CloseConditionReceipt,
    trace_id: &str,
    level: &'static str,
    event_code: &'static str,
    message: String,
) -> CloseConditionStructuredLogLine {
    let dsr = receipt.core.release_policy_linkage.dsr_linkage.as_ref();
    CloseConditionStructuredLogLine {
        timestamp: receipt.core.generated_at_utc.clone(),
        level,
        event_code,
        message,
        trace_id: trace_id.to_string(),
        span_id: "doctor-close-condition",
        surface: "CLI-DOCTOR-CLOSE-CONDITION",
        dsr_run_id: dsr.map(|d| d.run_id.clone()),
        dsr_attempt: dsr.map(|d| d.attempt),
        dsr_signer_key_id: dsr.map(|d| d.signer_key_id.clone()),
        dsr_signer_id: dsr.map(|d| d.signer_id.clone()),
        dsr_receipt_sha256: dsr.map(|d| d.dsr_receipt_sha256.clone()),
        l1_recomputed_digest: dsr.and_then(|d| d.l1_recomputed_digest.clone()),
        l2_recomputed_digest: dsr.and_then(|d| d.l2_recomputed_digest.clone()),
        consumption_authenticated: dsr.map(|d| d.consumption_authenticated),
    }
}

/// Render the stable `FN-ACCEPT-*` acceptance-bar event stream for one
/// close-condition receipt as JSONL. Always emits `FN-ACCEPT-001`
/// (evaluated), then exactly one of `FN-ACCEPT-002` (PASS) or
/// `FN-ACCEPT-003` (FAIL-CLOSED), and one `FN-ACCEPT-004` line per
/// blocking finding when the gate refuses.
pub fn render_close_condition_structured_logs_jsonl(
    receipt: &CloseConditionReceipt,
    trace_id: &str,
) -> Result<String> {
    let core = &receipt.core;
    let mut lines = Vec::new();
    lines.push(close_condition_structured_log_line(
        receipt,
        trace_id,
        "info",
        event_codes::ACCEPTANCE_GATE_EVALUATED,
        format!(
            "acceptance-bar gate evaluated: L1_product_oracle={:?} L2_engine_boundary_oracle={:?} release_policy_linkage={:?}",
            core.l1_product_oracle.verdict,
            core.l2_engine_boundary_oracle.verdict,
            core.release_policy_linkage.verdict,
        ),
    ));

    if core.composite_verdict == OracleColor::Green {
        lines.push(close_condition_structured_log_line(
            receipt,
            trace_id,
            "info",
            event_codes::ACCEPTANCE_GATE_PASS,
            "acceptance-bar gate PASS: parity AND proof-carrying evidence verified across all dimensions".to_string(),
        ));
    } else {
        lines.push(close_condition_structured_log_line(
            receipt,
            trace_id,
            "error",
            event_codes::ACCEPTANCE_GATE_FAIL_CLOSED,
            format!(
                "acceptance-bar gate FAIL-CLOSED: failing dimensions [{}]",
                core.failing_dimensions.join(", ")
            ),
        ));
        let finding_groups = [
            (
                "L1_product_oracle",
                &core.l1_product_oracle.blocking_findings,
            ),
            (
                "L2_engine_boundary_oracle",
                &core.l2_engine_boundary_oracle.blocking_findings,
            ),
            (
                "release_policy_linkage",
                &core.release_policy_linkage.blocking_findings,
            ),
        ];
        for (dimension, findings) in finding_groups {
            for finding in findings {
                lines.push(close_condition_structured_log_line(
                    receipt,
                    trace_id,
                    "error",
                    event_codes::ACCEPTANCE_GATE_BLOCKING_FINDING,
                    format!("{dimension}: {finding}"),
                ));
            }
        }
    }

    let mut rendered = String::new();
    for line in &lines {
        rendered.push_str(
            &serde_json::to_string(line)
                .context("failed to render close-condition structured log line")?,
        );
        rendered.push('\n');
    }
    Ok(rendered)
}

fn generated_at_utc() -> String {
    std::env::var(CLOSE_CONDITION_TIMESTAMP_ENV).unwrap_or_else(|_| chrono::Utc::now().to_rfc3339())
}

fn evaluate_l1_product_oracle(root: &Path, release_mode: bool) -> L1ProductOracle {
    let source_path = COMPATIBILITY_CORPUS_RESULTS_PATH.to_string();
    let mut blocking_findings = Vec::new();
    let path = root.join(COMPATIBILITY_CORPUS_RESULTS_PATH);
    let data = match read_json_value(&path) {
        Ok(data) => data,
        Err(err) => {
            return L1ProductOracle {
                verdict: OracleColor::Red,
                source_path,
                corpus_version: None,
                corpus_provenance: None,
                total_test_cases: 0,
                passed_test_cases: 0,
                failed_test_cases: 0,
                errored_test_cases: 0,
                skipped_test_cases: 0,
                pass_rate_pct: 0.0,
                required_pass_rate_pct: 0.0,
                blocking_findings: vec![err],
                node_canonical_observation_passes: None,
                node_canonical_unscored_fail_ids: Vec::new(),
                child_process_native_eval_aborts: None,
            };
        }
    };

    let total_test_cases = get_u64(&data, &["totals", "total_test_cases"]).unwrap_or(0);
    let passed_test_cases = get_u64(&data, &["totals", "passed_test_cases"]).unwrap_or(0);
    let failed_test_cases = get_u64(&data, &["totals", "failed_test_cases"]).unwrap_or(0);
    let errored_test_cases = get_u64(&data, &["totals", "errored_test_cases"]).unwrap_or(0);
    let skipped_test_cases = get_u64(&data, &["totals", "skipped_test_cases"]).unwrap_or(0);
    let pass_rate_pct = get_f64(&data, &["totals", "overall_pass_rate_pct"]).unwrap_or(0.0);
    let mut thresholds_valid = true;
    let thresholds = super::compat_corpus_run::CorpusThresholds::from_report(Some(&data))
        .unwrap_or_else(|error| {
            thresholds_valid = false;
            blocking_findings.push(format!("invalid compatibility corpus thresholds: {error}"));
            Default::default()
        });
    let required_pass_rate_pct = thresholds.overall_pass_rate_min_pct;
    let corpus_version = get_str(&data, &["corpus", "corpus_version"]).map(ToString::to_string);
    let corpus_provenance = get_str(&data, &["corpus", "provenance"]).map(ToString::to_string);

    // bd-ihusm: the L1 pass rate is only real if the corpus attests a genuine
    // lockstep-oracle run AND its results are digest-bound. A corpus with
    // authored/synthesized (or absent) provenance, or whose `result_digest`
    // does not recompute from `per_test_results`, is refused — synthesized
    // totals can no longer be consumed as if real.
    let provenance_findings = validate_l1_corpus_provenance(&data, corpus_provenance.as_deref());
    let provenance_ok = provenance_findings.is_empty();
    blocking_findings.extend(provenance_findings);

    if total_test_cases == 0 {
        blocking_findings.push("compatibility corpus has zero test cases".to_string());
    }
    let measured_rate =
        super::compat_corpus_run::unrounded_pass_rate_pct(passed_test_cases, total_test_cases);
    if measured_rate < required_pass_rate_pct {
        blocking_findings.push(format!(
            "compatibility corpus pass rate {pass_rate_pct:.2}% is below required {required_pass_rate_pct:.2}% ({passed_test_cases}/{total_test_cases} passed)"
        ));
    }
    if errored_test_cases > 0 {
        blocking_findings.push(format!(
            "compatibility corpus has {errored_test_cases} errored test cases"
        ));
    }
    let sub_floor_findings = if release_mode && thresholds_valid {
        validate_release_corpus(root, &data, &thresholds)
            .err()
            .map_or_else(Vec::new, |error| vec![format!("{error:#}")])
    } else if thresholds_valid {
        validate_l1_corpus_declared_sub_floors(&data, &thresholds)
    } else {
        Vec::new()
    };
    let ci_gate_blocked = get_bool(&data, &["ci_gate", "threshold_met"]) == Some(false)
        || get_bool(&data, &["ci_gate", "release_blocked"]) == Some(true);
    let sub_floors_ok = thresholds_valid && sub_floor_findings.is_empty();
    blocking_findings.extend(sub_floor_findings);
    if ci_gate_blocked
        && measured_rate >= required_pass_rate_pct
        && errored_test_cases == 0
        && sub_floors_ok
    {
        blocking_findings.push(
            "compatibility corpus ci_gate reports threshold_met=false or release_blocked=true"
                .to_string(),
        );
    }
    let corpus_meets_floors = provenance_ok
        && thresholds_valid
        && total_test_cases > 0
        && measured_rate >= required_pass_rate_pct
        && errored_test_cases == 0
        && sub_floors_ok
        && !ci_gate_blocked;
    blocking_findings.extend(validate_l1_proof_carrying_effects(&data));
    blocking_findings.extend(validate_l1_verdict_artifact(
        root,
        &data,
        measured_rate,
        required_pass_rate_pct,
        corpus_meets_floors,
    ));
    blocking_findings.extend(validate_public_corpus_pass_artifact(
        root,
        measured_rate,
        required_pass_rate_pct,
        corpus_meets_floors,
    ));

    L1ProductOracle {
        verdict: if blocking_findings.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        },
        source_path,
        corpus_version,
        corpus_provenance,
        total_test_cases,
        passed_test_cases,
        failed_test_cases,
        errored_test_cases,
        skipped_test_cases,
        pass_rate_pct,
        required_pass_rate_pct,
        blocking_findings,
        node_canonical_observation_passes: count_node_canonical_observation_passes(&data),
        node_canonical_unscored_fail_ids: node_canonical_unscored_fail_ids(&data),
        child_process_native_eval_aborts: count_child_process_native_eval_aborts(&data),
    }
}

/// A producer cannot select its own fixture root, omit difficult cases or
/// switch off release floors by leaving thresholds out of the signed report.
fn validate_release_corpus(
    root: &Path,
    data: &Value,
    thresholds: &super::compat_corpus_run::CorpusThresholds,
) -> Result<()> {
    use super::compat_corpus_run::{
        capture_corpus, content_addressed_corpus_version, unrounded_pass_rate_pct,
    };

    if get_str(data, &["corpus", "provenance"]) != Some(COMPATIBILITY_CORPUS_ONLINE_PROVENANCE)
        || get_str(data, &["corpus", "lockstep_topology"]) != Some("triad")
        || get_str(data, &["corpus", "product_runtime", "runtime_id"])
            != Some("franken-engine-native")
        || get_bool(data, &["corpus", "product_runtime", "is_reference"]) != Some(false)
        || get_str(data, &["corpus", "product_runtime", "version"])
            .is_none_or(|s| s.trim().is_empty())
    {
        bail!("release corpus requires a measured Node, Bun and franken-engine-native triad");
    }
    if !matches!(
        get_str(data, &["corpus", "policy_mode"]),
        Some("balanced" | "strict")
    ) {
        bail!("release corpus requires balanced or strict policy");
    }
    let references = get_value(data, &["corpus", "reference_runtimes"])
        .and_then(Value::as_array)
        .context("missing release reference runtimes")?;
    if references.len() != 2
        || !["node", "bun"].iter().all(|&id| {
            references.iter().any(|runtime| {
                get_str(runtime, &["runtime_id"]) == Some(id)
                    && get_str(runtime, &["runtime_name"]) == Some(id)
                    && get_bool(runtime, &["is_reference"]) == Some(true)
                    && get_str(runtime, &["version"]).is_some_and(|s| !s.trim().is_empty())
            })
        })
    {
        bail!("release corpus requires pinned Node and Bun references");
    }
    let snapshot = capture_corpus(&root.join(RELEASE_CORPUS_ROOT))?;
    let version = content_addressed_corpus_version(&snapshot)?;
    if get_str(data, &["corpus", "corpus_version"]) != Some(version.as_str()) {
        bail!("release corpus_version does not match checkout inputs {version}");
    }
    let mut expected: BTreeMap<_, _> = snapshot
        .resolved_cases()
        .map(|case| (case.test_id.as_str(), case))
        .collect();
    let rows = data
        .get("per_test_results")
        .and_then(Value::as_array)
        .context("release corpus requires an array of measured cases")?;
    let mut passed = 0_u64;
    for row in rows {
        let id = get_str(row, &["test_id"]).context("missing release case ID")?;
        let case = expected
            .remove(id)
            .with_context(|| format!("unknown or duplicate release case {id}"))?;
        if get_str(row, &["api_family"]) != Some(case.api_family.as_str())
            || get_str(row, &["band"]) != Some(case.band.as_str())
            || get_str(row, &["risk_band"]) != Some(case.risk_band.as_str())
        {
            bail!("mislabeled release case {id}");
        }
        match get_str(row, &["status"]) {
            Some("pass") => passed = passed.saturating_add(1),
            Some("fail") => {}
            _ => bail!("release case {id} requires a measured pass or fail"),
        }
    }
    if let Some(first) = expected.keys().next() {
        bail!(
            "release corpus missing {} cases including {first}",
            expected.len()
        );
    }
    let total = u64::try_from(rows.len())?;
    if unrounded_pass_rate_pct(passed, total) < thresholds.overall_pass_rate_min_pct {
        bail!("release corpus below overall floor ({passed}/{total} passed)");
    }
    let findings = validate_l1_corpus_sub_floors(data, thresholds, true, true);
    if !findings.is_empty() {
        bail!("{}", findings.join(", "));
    }
    Ok(())
}

/// Re-derive per-family and per-band pass rates from `per_test_results`
/// whenever the corpus artifact declares `per_family_pass_rate_min_pct` or
/// `band_pass_rate_min_pct` under `thresholds`. This prevents a corpus that
/// meets the 95% overall floor while missing a charter band floor (such as
/// `core >= 99.0%`) or family floor (`>= 80.0%`) from slipping past L1 or
/// flagging an honest RED `corpus_pass.json` as inconsistent.
fn validate_l1_corpus_declared_sub_floors(
    data: &Value,
    thresholds: &super::compat_corpus_run::CorpusThresholds,
) -> Vec<String> {
    let check_families = get_value(data, &["thresholds", "per_family_pass_rate_min_pct"]).is_some();
    let check_bands = get_value(data, &["thresholds", "band_pass_rate_min_pct"]).is_some();
    validate_l1_corpus_sub_floors(data, thresholds, check_families, check_bands)
}

fn validate_l1_corpus_sub_floors(
    data: &Value,
    thresholds: &super::compat_corpus_run::CorpusThresholds,
    check_families: bool,
    check_bands: bool,
) -> Vec<String> {
    if !check_families && !check_bands {
        return Vec::new();
    }
    let Some(rows) = data.get("per_test_results").and_then(Value::as_array) else {
        return Vec::new();
    };
    if rows.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut family_counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut band_counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut missing_family_rows: u64 = 0;
    let mut missing_band_rows: u64 = 0;
    for row in rows {
        let passed = u64::from(get_str(row, &["status"]) == Some("pass"));
        if check_families {
            if let Some(family) = get_str(row, &["api_family"]).filter(|s| !s.is_empty()) {
                let entry = family_counts.entry(family.to_string()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(passed);
            } else {
                missing_family_rows = missing_family_rows.saturating_add(1);
            }
        }
        if check_bands {
            if let Some(band) = get_str(row, &["band"]).filter(|s| !s.is_empty()) {
                let entry = band_counts.entry(band.to_string()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(passed);
            } else {
                missing_band_rows = missing_band_rows.saturating_add(1);
            }
        }
    }
    if missing_family_rows > 0 {
        findings.push(format!(
            "compatibility corpus has {missing_family_rows} row(s) missing non-empty `api_family` while per_family_pass_rate_min_pct is declared"
        ));
    }
    if missing_band_rows > 0 {
        findings.push(format!(
            "compatibility corpus has {missing_band_rows} row(s) missing non-empty `band` while band_pass_rate_min_pct is declared"
        ));
    }

    if check_families {
        let family_floor = thresholds.per_family_pass_rate_min_pct;
        for (family, (total, passed)) in &family_counts {
            let rate = super::compat_corpus_run::unrounded_pass_rate_pct(*passed, *total);
            if rate < family_floor {
                findings.push(format!(
                    "compatibility corpus family `{family}` pass rate {rate:.2}% is below required {family_floor:.2}% ({passed}/{total} passed)"
                ));
            }
        }
    }

    if check_bands {
        for (band, &(total, _)) in &band_counts {
            if !thresholds.band_pass_rate_min_pct.contains_key(band) {
                findings.push(format!(
                    "compatibility corpus has {total} row(s) with undeclared band `{band}` while band_pass_rate_min_pct is declared"
                ));
            }
        }
        for (band, floor) in &thresholds.band_pass_rate_min_pct {
            match band_counts.get(band) {
                Some(&(total, passed)) if total > 0 => {
                    let rate = super::compat_corpus_run::unrounded_pass_rate_pct(passed, total);
                    if rate < *floor {
                        findings.push(format!(
                            "compatibility corpus band `{band}` pass rate {rate:.2}% is below required {floor:.2}% ({passed}/{total} passed)"
                        ));
                    }
                }
                _ => {
                    findings.push(format!(
                        "compatibility corpus band `{band}` has 0 test cases (required >= {floor:.2}%)"
                    ));
                }
            }
        }
    }

    findings
}

/// Evaluate whether a compatibility-corpus results JSON artifact satisfies its
/// L1 pass-rate floors (provenance, overall, declared per-family/band
/// sub-floors, zero errored cases, and non-blocked `ci_gate`), so evidence
/// producers like `ops proof-carrying-evidence --merge-corpus --merge-l1-verdict`
/// never stamp a RED corpus as L1 GREEN.
pub fn corpus_meets_l1_floors(corpus_path: &Path) -> Result<bool> {
    let data = read_json_value(corpus_path).map_err(anyhow::Error::msg)?;
    let thresholds = super::compat_corpus_run::CorpusThresholds::from_report(Some(&data))?;
    let corpus_provenance = get_str(&data, &["corpus", "provenance"]);
    let provenance_ok = validate_l1_corpus_provenance(&data, corpus_provenance).is_empty();
    let total_test_cases = get_u64(&data, &["totals", "total_test_cases"]).unwrap_or(0);
    let passed_test_cases = get_u64(&data, &["totals", "passed_test_cases"]).unwrap_or(0);
    let errored_test_cases = get_u64(&data, &["totals", "errored_test_cases"]).unwrap_or(0);
    let measured_rate =
        super::compat_corpus_run::unrounded_pass_rate_pct(passed_test_cases, total_test_cases);
    let sub_floors_ok = validate_l1_corpus_declared_sub_floors(&data, &thresholds).is_empty();
    let ci_gate_blocked = get_bool(&data, &["ci_gate", "threshold_met"]) == Some(false)
        || get_bool(&data, &["ci_gate", "release_blocked"]) == Some(true);
    Ok(provenance_ok
        && total_test_cases > 0
        && measured_rate >= thresholds.overall_pass_rate_min_pct
        && errored_test_cases == 0
        && sub_floors_ok
        && !ci_gate_blocked)
}

/// Determine the honest `"GREEN"` or `"RED"` verdict to record when merging
/// proof-carrying and lockstep evidence into `verdict_path`.
///
/// When `--merge-corpus` is supplied, the verdict is derived directly from
/// [`corpus_meets_l1_floors`]. When `--merge-corpus` is omitted, an existing
/// non-GREEN verdict artifact is preserved as `"RED"` rather than silently
/// promoted to `"GREEN"` without corpus evidence.
pub fn resolve_l1_merge_verdict(
    merge_corpus: Option<&Path>,
    verdict_path: &Path,
) -> Result<&'static str> {
    if let Some(corpus) = merge_corpus {
        return Ok(if corpus_meets_l1_floors(corpus)? {
            "GREEN"
        } else {
            "RED"
        });
    }
    let data = read_json_value(verdict_path).map_err(anyhow::Error::msg)?;
    if get_str(&data, &["verdict"]) == Some("GREEN") {
        Ok("GREEN")
    } else {
        Ok("RED")
    }
}

/// bd-ihusm: refuse a corpus that does not attest a genuine oracle run or
/// whose per-test results are not digest-bound. Fail-closed on every gap so a
/// synthesized artifact can never satisfy the L1 pass-rate leg.
fn validate_l1_corpus_provenance(data: &Value, provenance: Option<&str>) -> Vec<String> {
    let mut findings = Vec::new();
    match provenance {
        None => {
            findings.push(
                "compatibility corpus is missing `corpus.provenance`; L1 requires a genuine \
                 lockstep-oracle run (expected provenance `lockstep-oracle-run`)"
                    .to_string(),
            );
        }
        Some(value) if value != COMPATIBILITY_CORPUS_ONLINE_PROVENANCE => {
            findings.push(format!(
                "compatibility corpus provenance `{value}` is not a genuine oracle run; L1 \
                 refuses to consume it as a real pass rate (expected \
                 `{COMPATIBILITY_CORPUS_ONLINE_PROVENANCE}`)"
            ));
        }
        Some(_) => {}
    }

    // Bind the declared totals to the per-test results via a recomputed
    // digest, whatever the provenance claims. A genuine-run artifact must
    // carry per_test_results whose canonical digest matches `result_digest`.
    match data.get("per_test_results").and_then(Value::as_array) {
        None => findings.push(
            "compatibility corpus has no `per_test_results`; the pass rate cannot be \
             re-derived or digest-verified"
                .to_string(),
        ),
        Some(per_test_results) => {
            let recomputed = compute_compatibility_corpus_result_digest(per_test_results);
            match get_str(data, &["corpus", "result_digest"]) {
                None => findings.push(
                    "compatibility corpus is missing `corpus.result_digest`; results are not \
                     content-bound"
                        .to_string(),
                ),
                // Content-hash comparison uses the crate's constant-time helper
                // per the hardening watchlist, even though both operands are
                // public here.
                Some(declared) if !crate::security::constant_time::ct_eq(declared, &recomputed) => {
                    findings.push(format!(
                        "compatibility corpus result_digest `{declared}` does not match the \
                         digest recomputed from per_test_results `{recomputed}`"
                    ));
                }
                Some(_) => {}
            }

            let recomputed_passed = per_test_results
                .iter()
                .filter(|row| get_str(row, &["status"]) == Some("pass"))
                .count() as u64;
            let recomputed_failed = per_test_results
                .iter()
                .filter(|row| get_str(row, &["status"]) == Some("fail"))
                .count() as u64;
            let recomputed_errored = per_test_results
                .iter()
                .filter(|row| get_str(row, &["status"]) == Some("error"))
                .count() as u64;
            let recomputed_skipped = per_test_results
                .iter()
                .filter(|row| get_str(row, &["status"]) == Some("skip"))
                .count() as u64;
            let declared_passed = get_u64(data, &["totals", "passed_test_cases"]).unwrap_or(0);
            let declared_errored = get_u64(data, &["totals", "errored_test_cases"]).unwrap_or(0);
            let declared_total = get_u64(data, &["totals", "total_test_cases"]).unwrap_or(0);
            if per_test_results.len() as u64 != declared_total {
                findings.push(format!(
                    "compatibility corpus per_test_results count {} does not match declared \
                     total_test_cases {declared_total}",
                    per_test_results.len()
                ));
            }
            if recomputed_passed != declared_passed {
                findings.push(format!(
                    "compatibility corpus declared passed_test_cases {declared_passed} does not \
                     match the {recomputed_passed} passes in per_test_results"
                ));
            }
            if let Some(declared_failed) = get_u64(data, &["totals", "failed_test_cases"])
                && recomputed_failed != declared_failed
            {
                findings.push(format!(
                    "compatibility corpus declared failed_test_cases {declared_failed} does not \
                     match the {recomputed_failed} failures in per_test_results"
                ));
            }
            if recomputed_errored != declared_errored {
                findings.push(format!(
                    "compatibility corpus declared errored_test_cases {declared_errored} does not \
                     match the {recomputed_errored} errors in per_test_results"
                ));
            }
            if let Some(declared_skipped) = get_u64(data, &["totals", "skipped_test_cases"])
                && recomputed_skipped != declared_skipped
            {
                findings.push(format!(
                    "compatibility corpus declared skipped_test_cases {declared_skipped} does not \
                     match the {recomputed_skipped} skips in per_test_results"
                ));
            }
        }
    }
    if let Err(error) = validate_compatibility_corpus_runtime_observations(data) {
        findings.push(format!(
            "compatibility corpus runtime observations are not valid and content-bound: {error}"
        ));
    }
    findings
}

fn validate_l1_proof_carrying_effects(data: &Value) -> Vec<String> {
    let Some(summary) = get_value(data, &[L1_PROOF_CARRYING_EFFECTS_PATH]) else {
        return vec![format!(
            "proof-carrying host-effect evidence missing at {L1_PROOF_CARRYING_EFFECTS_PATH}"
        )];
    };
    if !summary.is_object() {
        return vec![format!(
            "proof-carrying host-effect evidence at {L1_PROOF_CARRYING_EFFECTS_PATH} must be an object"
        )];
    }

    let schema_version = get_str(data, &[L1_PROOF_CARRYING_EFFECTS_PATH, "schema_version"]);
    if schema_version == Some(crate::schema_versions::L1_PROOF_CARRYING_EFFECTS_V2) {
        return validate_l1_proof_carrying_effects_v2(summary);
    }

    // bd-qr5i2.4: v1 acceptance is retired. A declared-only summary (no
    // embedded receipt chain) can no longer pass the gate — regenerate the
    // artifact from a real run with `franken-node ops proof-carrying-evidence`.
    // The v1 schema id stays registered in `schema_versions` (registry is
    // append-only); only its ACCEPTANCE here is withdrawn.
    vec![format!(
        "proof-carrying evidence schema_version {schema_version:?} is unsupported: only {} is \
         accepted (v1 declared-summary acceptance retired; regenerate via `franken-node ops \
         proof-carrying-evidence`)",
        crate::schema_versions::L1_PROOF_CARRYING_EFFECTS_V2
    )]
}

/// v2 evidence: the gate does not trust the declared summary — it re-derives
/// chain integrity, per-receipt validity, subjects, and counts from the
/// embedded `receipt_chain_entries` and fails closed both on any
/// declared↔derived mismatch and on the acceptance requirements themselves
/// (evaluated over the DERIVED values only).
fn validate_l1_proof_carrying_effects_v2(summary: &Value) -> Vec<String> {
    use crate::runtime::effect_receipt::{
        EffectReceiptChain, EffectReceiptChainEntry, PolicyOutcome,
    };

    let Some(entries_value) = summary.get("receipt_chain_entries") else {
        return vec![
            "proof-carrying v2 evidence missing receipt_chain_entries; v2 requires the embedded receipt chain"
                .to_string(),
        ];
    };
    let entries: Vec<EffectReceiptChainEntry> = match serde_json::from_value(entries_value.clone())
    {
        Ok(entries) => entries,
        Err(err) => {
            return vec![format!(
                "proof-carrying v2 receipt_chain_entries failed to parse: {err}"
            )];
        }
    };

    let mut findings = Vec::new();

    let derived_chain_verified = match EffectReceiptChain::verify_entries_integrity(&entries) {
        Ok(()) => true,
        Err(err) => {
            findings.push(format!(
                "proof-carrying receipt chain failed re-derivation: {err}"
            ));
            false
        }
    };

    let mut derived_invalid: u64 = 0;
    let mut derived_verified: u64 = 0;
    let mut derived_subjects: std::collections::BTreeSet<&'static str> =
        std::collections::BTreeSet::new();
    for entry in &entries {
        if entry.receipt.validate().is_err() {
            derived_invalid = derived_invalid.saturating_add(1);
            continue;
        }
        // Denied receipts are legitimate ledger content (fail-closed proof
        // that nothing ran) but they do not evidence an executed subject.
        if !matches!(entry.receipt.policy_outcome, PolicyOutcome::Allowed { .. }) {
            continue;
        }
        if let Some(subject) = entry.receipt.effect_kind.l1_acceptance_subject()
            && REQUIRED_L1_PROOF_CARRYING_EFFECT_SUBJECTS.contains(&subject)
        {
            derived_subjects.insert(subject);
            derived_verified = derived_verified.saturating_add(1);
        }
    }

    // Declared summary fields must match the re-derived values exactly; an
    // artifact that overstates (or understates) its own evidence fails closed.
    let declared_subjects: std::collections::BTreeSet<String> = summary
        .get("verified_subjects")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let derived_subject_set: std::collections::BTreeSet<String> =
        derived_subjects.iter().map(ToString::to_string).collect();
    if declared_subjects != derived_subject_set {
        findings.push(format!(
            "declared verified_subjects {declared_subjects:?} do not match re-derived {derived_subject_set:?}"
        ));
    }
    let declared_verified = summary
        .get("effect_receipts_verified")
        .and_then(Value::as_u64);
    if declared_verified != Some(derived_verified) {
        findings.push(format!(
            "declared effect_receipts_verified {declared_verified:?} does not match re-derived {derived_verified}"
        ));
    }
    let declared_invalid = summary.get("invalid_receipts").and_then(Value::as_u64);
    if declared_invalid != Some(derived_invalid) {
        findings.push(format!(
            "declared invalid_receipts {declared_invalid:?} does not match re-derived {derived_invalid}"
        ));
    }
    let declared_chain_verified = summary
        .get("receipt_chain_verified")
        .and_then(Value::as_bool);
    if declared_chain_verified != Some(derived_chain_verified) {
        findings.push(format!(
            "declared receipt_chain_verified {declared_chain_verified:?} does not match re-derived {derived_chain_verified}"
        ));
    }

    // Acceptance requirements over the DERIVED values only.
    for subject in REQUIRED_L1_PROOF_CARRYING_EFFECT_SUBJECTS {
        if !derived_subjects.contains(subject) {
            findings.push(format!("proof-carrying evidence missing subject {subject}"));
        }
    }
    if derived_verified < REQUIRED_L1_PROOF_CARRYING_EFFECT_RECEIPT_COUNT {
        findings.push(format!(
            "proof-carrying effect receipt count {derived_verified} below required {REQUIRED_L1_PROOF_CARRYING_EFFECT_RECEIPT_COUNT}",
        ));
    }
    if derived_invalid != 0 {
        findings.push(format!(
            "proof-carrying evidence contains {derived_invalid} invalid receipt(s)"
        ));
    }

    findings
}

/// bd-ry7d1: the Rust gate consumes the SAME L1 product verdict artifact the
/// Python CI gate reads, and BINDS it to the corpus-results input — the two
/// gate implementations can no longer pass over drifted input sets.
///
/// Fail-closed findings when: the artifact is missing/unparseable, its
/// declared verdict is not GREEN, its `evidence.lockstep_verdict` block is
/// absent or does not re-derive (see [`validate_l1_lockstep_verdict`]), or
/// its `evidence.proof_carrying_effects` copy differs from the
/// corpus-results copy the pass-rate leg was evaluated against.
///
/// bd-reality-20260820-w0fc6.1: the artifact's self-label must match the
/// corpus pass-rate leg. Declaring GREEN while the measured rate is below
/// the required floor is fail-closed. Declaring RED while the corpus is
/// below the floor is honest and is not itself a finding.
fn validate_l1_verdict_artifact(
    root: &Path,
    corpus_data: &Value,
    pass_rate_pct: f64,
    required_pass_rate_pct: f64,
    corpus_meets_floors: bool,
) -> Vec<String> {
    let path = root.join(L1_PRODUCT_VERDICT_PATH);
    let data = match read_json_value(&path) {
        Ok(data) => data,
        Err(err) => {
            return vec![format!("L1 verdict artifact unreadable: {err}")];
        }
    };

    let mut findings = Vec::new();

    let declared_verdict = get_str(&data, &["verdict"]);
    match declared_verdict {
        Some("GREEN") if !corpus_meets_floors => {
            if pass_rate_pct < required_pass_rate_pct {
                findings.push(format!(
                    "L1 verdict artifact declares GREEN while compatibility corpus pass rate \
                     {pass_rate_pct:.2}% is below required {required_pass_rate_pct:.2}%"
                ));
            } else {
                findings.push(
                    "L1 verdict artifact declares GREEN while compatibility corpus fails \
                     provenance, declared band/family floors, or ci_gate release bar"
                        .to_string(),
                );
            }
        }
        Some("GREEN") => {}
        Some("RED" | "YELLOW") if !corpus_meets_floors => {}
        Some(other @ ("RED" | "YELLOW")) => {
            findings.push(format!(
                "L1 verdict artifact declares {other} while compatibility corpus meets floors \
                 (expected GREEN)"
            ));
        }
        other => {
            findings.push(format!(
                "L1 verdict artifact declares verdict {other:?}, expected GREEN, YELLOW, or RED"
            ));
        }
    }

    let notes = data.get("notes").and_then(Value::as_array);
    if notes.is_some_and(|items| {
        items.iter().any(|item| {
            item.as_str()
                .is_some_and(|note| note.to_ascii_lowercase().contains("backfill"))
        })
    }) {
        findings.push(
            "L1 verdict artifact notes admit a backfill; L1 refuses backfilled GREEN/RED \
             labels as close-condition evidence"
                .to_string(),
        );
    }

    let Some(evidence) = get_value(&data, &["evidence"]).filter(|value| value.is_object()) else {
        findings.push("L1 verdict artifact evidence object missing".to_string());
        return findings;
    };

    findings.extend(validate_l1_lockstep_verdict(
        evidence.get(crate::ops::proof_carrying_evidence::LOCKSTEP_VERDICT_KEY),
    ));

    // Cross-file binding: the verdict artifact and the corpus-results
    // artifact must carry the SAME proof-carrying evidence block, so the
    // Rust gate (corpus reader) and the Python gate (verdict reader) are
    // provably validating one evidence set, not two drifting copies.
    let corpus_proof = get_value(corpus_data, &[L1_PROOF_CARRYING_EFFECTS_PATH]);
    let artifact_proof = evidence.get(L1_PROOF_CARRYING_EFFECTS_PATH);
    match (corpus_proof, artifact_proof) {
        (_, None) => {
            findings.push(
                "L1 verdict artifact evidence.proof_carrying_effects missing (binding to the \
                 corpus-results copy is required)"
                    .to_string(),
            );
        }
        (None, Some(_)) => {
            // The corpus-side absence is already a blocking finding from
            // validate_l1_proof_carrying_effects; the binding cannot be
            // evaluated without it.
            findings.push(
                "L1 verdict artifact proof_carrying_effects binding unverifiable: corpus \
                 results carry no proof_carrying_effects block"
                    .to_string(),
            );
        }
        (Some(corpus_copy), Some(artifact_copy)) => {
            if corpus_copy != artifact_copy {
                findings.push(
                    "L1 verdict artifact proof_carrying_effects does not match the \
                     corpus-results copy (the two gate inputs have drifted; regenerate both \
                     via `franken-node ops proof-carrying-evidence --merge-corpus \
                     --merge-l1-verdict`)"
                        .to_string(),
                );
            }
        }
    }

    findings
}

/// bd-reality-20260820-w0fc6.1: bind the README-facing corpus_pass.json
/// charter metric to the same measured pass rate the L1 gate consumed.
fn validate_public_corpus_pass_artifact(
    root: &Path,
    pass_rate_pct: f64,
    required_pass_rate_pct: f64,
    corpus_meets_floors: bool,
) -> Vec<String> {
    let path = root.join(PUBLIC_CORPUS_PASS_PATH);
    let data = match read_json_value(&path) {
        Ok(data) => data,
        Err(err) => {
            return vec![format!(
                "public corpus_pass artifact unreadable at {PUBLIC_CORPUS_PASS_PATH}: {err}"
            )];
        }
    };

    let mut findings = Vec::new();
    let declared = get_str(&data, &["verdict"]).unwrap_or("");
    if declared.eq_ignore_ascii_case("pending") {
        findings.push(
            "public corpus_pass artifact verdict is pending; L1 requires a measured \
             observed_pct (GREEN or RED), not an unmeasured backfill"
                .to_string(),
        );
    }
    if data
        .get("notes")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.as_str()
                    .is_some_and(|note| note.to_ascii_lowercase().contains("backfill"))
            })
        })
    {
        findings.push(
            "public corpus_pass artifact notes admit a backfill; L1 refuses it as \
             charter-metric evidence"
                .to_string(),
        );
    }

    let observed = get_f64(&data, &["metric", "observed_pct"]);
    match observed {
        None => {
            findings.push("public corpus_pass artifact is missing metric.observed_pct".to_string())
        }
        Some(observed_pct) if (observed_pct - pass_rate_pct).abs() > 0.05 => {
            findings.push(format!(
                "public corpus_pass observed_pct {observed_pct:.2} does not match L1 corpus \
                 pass rate {pass_rate_pct:.2}"
            ));
        }
        Some(observed_pct) => {
            let expected = if corpus_meets_floors { "GREEN" } else { "RED" };
            if !declared.eq_ignore_ascii_case(expected) && !declared.eq_ignore_ascii_case("pending")
            {
                findings.push(format!(
                    "public corpus_pass verdict `{declared}` is inconsistent with observed_pct \
                     {observed_pct:.2}% vs required {required_pass_rate_pct:.2}% (expected {expected})"
                ));
            }
        }
    }
    findings
}

/// bd-ry7d1: validate the `lockstep_verdict` evidence block by RE-DERIVING
/// the verdict from the embedded `DivergenceReport` — a declared "pass" is
/// never trusted. The L1 acceptance bar over the DERIVED report:
/// ≥2 registered runtimes with ≥2 distinct executor names, at least one
/// reference (non-franken) and one non-reference (franken) leg, ≥1
/// cross-runtime check with every check outcome `Agree`, zero divergences,
/// and a `Pass` verdict consistent with all of the above. Every declared
/// summary field must equal its derived counterpart.
fn validate_l1_lockstep_verdict(block: Option<&Value>) -> Vec<String> {
    use crate::runtime::nversion_oracle::{CheckOutcome, OracleVerdict};

    let Some(block) = block else {
        return vec![
            "L1 verdict artifact evidence.lockstep_verdict missing; the L1 lockstep leg \
             requires a real lockstep-oracle verdict (regenerate via `franken-node ops \
             proof-carrying-evidence --merge-l1-verdict`)"
                .to_string(),
        ];
    };
    if !block.is_object() {
        return vec!["L1 lockstep_verdict evidence must be an object".to_string()];
    }

    let schema_version = get_str(block, &["schema_version"]);
    if schema_version != Some(crate::schema_versions::L1_LOCKSTEP_VERDICT_V1) {
        return vec![format!(
            "L1 lockstep_verdict schema_version {schema_version:?} is unsupported: only {} is \
             accepted",
            crate::schema_versions::L1_LOCKSTEP_VERDICT_V1
        )];
    }

    let Some(report_value) = block.get("report") else {
        return vec![
            "L1 lockstep_verdict missing embedded report; v1 requires the full divergence \
             report for re-derivation"
                .to_string(),
        ];
    };
    let report: crate::runtime::nversion_oracle::DivergenceReport =
        match serde_json::from_value(report_value.clone()) {
            Ok(report) => report,
            Err(err) => {
                return vec![format!(
                    "L1 lockstep_verdict embedded report failed to parse: {err}"
                )];
            }
        };

    let mut findings = Vec::new();

    if report.schema_version != crate::runtime::nversion_oracle::SCHEMA_VERSION {
        findings.push(format!(
            "L1 lockstep report schema_version {} is not the supported {}",
            report.schema_version,
            crate::runtime::nversion_oracle::SCHEMA_VERSION
        ));
    }

    // Runtime-set requirements: a real cross-check needs at least two
    // distinct executors, at least one independent reference runtime, and at
    // least one franken (non-reference) runtime under test.
    if report.runtimes.len() < 2 {
        findings.push(format!(
            "L1 lockstep report registered only {} runtime(s); a lockstep verdict requires at \
             least 2",
            report.runtimes.len()
        ));
    }
    let distinct_names: std::collections::BTreeSet<&str> = report
        .runtimes
        .values()
        .map(|entry| entry.runtime_name.as_str())
        .collect();
    if report.runtimes.len() >= 2 && distinct_names.len() < 2 {
        findings.push(
            "L1 lockstep report runtimes share one executor name; self-agreement is not a \
             cross-check"
                .to_string(),
        );
    }
    if !report.runtimes.values().any(|entry| entry.is_reference) {
        findings.push(
            "L1 lockstep report has no reference runtime leg (is_reference=true)".to_string(),
        );
    }
    if !report.runtimes.values().any(|entry| !entry.is_reference) {
        findings
            .push("L1 lockstep report has no franken runtime leg (is_reference=false)".to_string());
    }

    // Check requirements: at least one executed cross-check, every check
    // must have an outcome, and every outcome must be Agree.
    if report.checks.is_empty() {
        findings.push("L1 lockstep report contains no cross-runtime checks".to_string());
    }
    for check in &report.checks {
        match &check.outcome {
            Some(CheckOutcome::Agree { .. }) => {}
            Some(CheckOutcome::Diverge { .. }) => {
                findings.push(format!(
                    "L1 lockstep check {} diverged across runtimes",
                    check.check_id
                ));
            }
            None => {
                findings.push(format!(
                    "L1 lockstep check {} has no recorded outcome",
                    check.check_id
                ));
            }
        }
    }

    // Divergence + verdict requirements over the DERIVED report.
    if !report.divergences.is_empty() {
        findings.push(format!(
            "L1 lockstep report carries {} divergence(s); the L1 bar requires zero",
            report.divergences.len()
        ));
    }
    if report.verdict != OracleVerdict::Pass {
        findings.push(format!(
            "L1 lockstep report verdict is {} (not pass)",
            report.verdict.label()
        ));
    }

    // Declared summary fields must match the re-derived values exactly.
    let declared_verdict = get_str(block, &["oracle_verdict"]);
    if declared_verdict != Some(report.verdict.label()) {
        findings.push(format!(
            "L1 lockstep declared oracle_verdict {declared_verdict:?} does not match re-derived \
             {}",
            report.verdict.label()
        ));
    }
    let declared_trace = get_str(block, &["trace_id"]);
    if declared_trace != Some(report.trace_id.as_str()) {
        findings.push(format!(
            "L1 lockstep declared trace_id {declared_trace:?} does not match report trace_id {}",
            report.trace_id
        ));
    }
    let declared_runtimes: std::collections::BTreeSet<String> = block
        .get("runtimes")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let derived_runtimes: std::collections::BTreeSet<String> =
        report.runtimes.keys().cloned().collect();
    if declared_runtimes != derived_runtimes {
        findings.push(format!(
            "L1 lockstep declared runtimes {declared_runtimes:?} do not match re-derived \
             {derived_runtimes:?}"
        ));
    }
    let declared_checks = get_u64(block, &["checks_total"]);
    if declared_checks != Some(report.checks.len() as u64) {
        findings.push(format!(
            "L1 lockstep declared checks_total {declared_checks:?} does not match re-derived {}",
            report.checks.len()
        ));
    }
    let declared_divergences = get_u64(block, &["divergence_count"]);
    if declared_divergences != Some(report.divergences.len() as u64) {
        findings.push(format!(
            "L1 lockstep declared divergence_count {declared_divergences:?} does not match \
             re-derived {}",
            report.divergences.len()
        ));
    }

    findings
}

fn validate_l2_engine_verdict_artifact(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
) -> Vec<String> {
    let mut findings = Vec::new();
    let primary_path = root.join(L2_ENGINE_BOUNDARY_VERDICT_PATH);
    let mut data = match read_json_value(&primary_path) {
        Ok(value) => value,
        Err(detail) => {
            findings.push(format!(
                "L2 engine verdict artifact ({L2_ENGINE_BOUNDARY_VERDICT_PATH}) missing or unreadable: {detail}"
            ));
            return findings;
        }
    };

    let dimension = get_str(&data, &["dimension"]).unwrap_or("");
    if dimension != "l2_engine_boundary" {
        findings.push(format!(
            "L2 engine verdict artifact ({L2_ENGINE_BOUNDARY_VERDICT_PATH}) has unexpected dimension `{dimension}`, expected `l2_engine_boundary`"
        ));
    }

    let verdict = get_str(&data, &["verdict"]).unwrap_or("MISSING");
    let tests_passed = get_u64(&data, &["evidence", "tests_passed"]);
    let tests_failed = get_u64(&data, &["evidence", "tests_failed"]);
    if verdict != "GREEN" {
        let summary_suffix = data
            .get("blocking_findings")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(Value::as_str)
            .map(|first| format!(": {first}"))
            .unwrap_or_default();
        findings.push(format!(
            "L2 engine verdict artifact ({L2_ENGINE_BOUNDARY_VERDICT_PATH}) declares {verdict} (tests_passed={:?}, tests_failed={:?}){summary_suffix}",
            tests_passed, tests_failed
        ));
    }

    match (tests_passed, tests_failed) {
        (Some(passed), Some(failed)) => {
            if passed == 0 {
                findings.push(format!(
                    "L2 engine verdict artifact ({L2_ENGINE_BOUNDARY_VERDICT_PATH}) records 0 passing tests"
                ));
            }
            if failed > 0 {
                findings.push(format!(
                    "L2 engine verdict artifact ({L2_ENGINE_BOUNDARY_VERDICT_PATH}) records {failed} failing test(s); cannot declare L2 GREEN"
                ));
            }
        }
        _ => {
            findings.push(format!(
                "L2 engine verdict artifact ({L2_ENGINE_BOUNDARY_VERDICT_PATH}) is missing integer evidence.tests_passed/tests_failed"
            ));
        }
    }

    if let Some(slice) = data
        .get("evidence")
        .and_then(|evidence| evidence.get("test262_language_slice"))
    {
        let slice_executed = get_u64(slice, &["executed"]).unwrap_or(0);
        let slice_passed = get_u64(slice, &["franken_passed"]);
        let slice_failed = get_u64(slice, &["franken_failed"]);
        let slice_panics = get_u64(slice, &["franken_panics"]).unwrap_or(0);
        let slice_timeouts = get_u64(slice, &["franken_timed_out"]).unwrap_or(0);
        if slice_executed == 0 {
            findings.push("L2 test262_language_slice records 0 executed cases".to_string());
        }
        if slice_failed != Some(0) {
            findings.push(format!(
                "L2 test262_language_slice records franken_failed={slice_failed:?} (expected 0)"
            ));
        }
        if slice_panics > 0 || slice_timeouts > 0 {
            findings.push(format!(
                "L2 test262_language_slice records panics={slice_panics} timeouts={slice_timeouts}"
            ));
        }
        if slice_passed != tests_passed || slice_failed != tests_failed {
            findings.push(format!(
                "L2 test262_language_slice counts ({slice_passed:?}/{slice_failed:?}) disagree with evidence totals ({tests_passed:?}/{tests_failed:?})"
            ));
        }
    }

    if let Err(err) = validate_l2_details(root, &data) {
        findings.push(format!("L2 evidence.details_ref invalid: {err:#}"));
    }

    // A matching pair of summaries cannot establish what the runner observed.
    // Check the bytes and re-derive totals even outside /dsr release mode.
    if let Err(err) = resolve_l2_case_log_path(root, options, &data)
        .and_then(|path| recompute_l2_observations(&data, &path))
    {
        findings.push(format!("L2 case evidence invalid: {err:#}"));
    }

    let mirror_path = root.join(L2_ENGINE_VERDICT_MIRROR_PATH);
    match read_json_value(&mirror_path) {
        Ok(mut mirror) => {
            // Only the explanatory notes differ between the two publications.
            for doc in [&mut data, &mut mirror] {
                if let Some(fields) = doc.as_object_mut() {
                    fields.remove("notes");
                }
            }
            if mirror != data {
                findings.push(format!(
                    "L2 verdict mirror ({L2_ENGINE_VERDICT_MIRROR_PATH}) disagrees with primary ({L2_ENGINE_BOUNDARY_VERDICT_PATH})"
                ));
            }
        }
        Err(detail) => findings.push(format!(
            "L2 verdict mirror ({L2_ENGINE_VERDICT_MIRROR_PATH}) missing or unreadable: {detail}"
        )),
    }

    findings
}

fn validate_l2_details(root: &Path, data: &Value) -> Result<()> {
    let evidence = &data["evidence"];
    let Some(reference) = evidence.get("details_ref") else {
        return Ok(());
    };
    let path = reference
        .as_str()
        .filter(|s| is_safe_workspace_rel_path(s))
        .context("expected a safe workspace-relative path")?;
    let details = read_json_value(&root.join(path)).map_err(anyhow::Error::msg)?;
    for (count, field) in [
        ("franken_passed", "tests_passed"),
        ("franken_failed", "tests_failed"),
    ] {
        if get_u64(&details, &["totals", count]) != get_u64(evidence, &[field]) {
            bail!("{path} {count} disagrees with verdict {field}");
        }
    }
    let revision = &data["source_revision"];
    let slice = &evidence["test262_language_slice"];
    for (pin, expected) in [
        ("franken_node_git_sha", &revision["franken_node_commit"]),
        ("franken_engine_commit", &revision["franken_engine_commit"]),
        ("test262_commit", &slice["test262_commit"]),
    ] {
        if expected.as_str().is_none_or(|s| !is_lowercase_hex(s, 40))
            || details["provenance"][pin] != *expected
        {
            bail!("{path} has missing or inconsistent {pin}");
        }
    }
    if let Some(hash) = details.get("case_log_sha256")
        && hash != &evidence["case_log_sha256"]
    {
        bail!("{path} case_log_sha256 disagrees with verdict");
    }
    Ok(())
}

fn evaluate_l2_engine_boundary_oracle(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
) -> Result<L2EngineBoundaryOracle> {
    let checks = vec![
        check_no_local_engine_crates(root),
        check_engine_path_dependencies(root)?,
        check_no_engine_internal_imports(root)?,
        check_governance_docs(root),
    ];
    let mut blocking_findings = checks
        .iter()
        .filter(|check| check.status != OracleColor::Green)
        .map(|check| format!("{} failed", check.id))
        .collect::<Vec<_>>();
    blocking_findings.extend(validate_l2_engine_verdict_artifact(root, options));
    let summary = SplitContractSummary {
        total_checks: checks.len(),
        passing_checks: checks
            .iter()
            .filter(|check| check.status == OracleColor::Green)
            .count(),
        failing_checks: checks
            .iter()
            .filter(|check| check.status != OracleColor::Green)
            .count(),
    };

    Ok(L2EngineBoundaryOracle {
        verdict: if blocking_findings.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        },
        source: "engine_split_contract_check".to_string(),
        contract_ref: "docs/ENGINE_SPLIT_CONTRACT.md".to_string(),
        checks,
        summary,
        blocking_findings,
    })
}

fn hash_len_prefixed_str(hasher: &mut Sha256, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn is_lowercase_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_canonical_sha256(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| is_lowercase_hex(hex, 64))
}

fn is_safe_workspace_rel_path(value: &str) -> bool {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_control() || b == b'\\') {
        return false;
    }
    let path = Path::new(value);
    !path.is_absolute()
        && !path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
}

fn parse_oracle_color_str(value: &str) -> Result<OracleColor> {
    match value {
        "GREEN" => Ok(OracleColor::Green),
        "RED" => Ok(OracleColor::Red),
        other => bail!("unsupported oracle verdict `{other}` (expected GREEN or RED)"),
    }
}

fn oracle_color_as_str(color: &OracleColor) -> &'static str {
    match color {
        OracleColor::Green => "GREEN",
        OracleColor::Red => "RED",
    }
}

/// Load a trusted 32-byte Ed25519 verifying key from disk.
/// Accepts either a 64-character lowercase/uppercase hex UTF-8 file (optional
/// trailing whitespace) or a raw 32-byte binary key file.
pub fn load_trusted_ed25519_public_key(path: &Path) -> Result<ed25519_dalek::VerifyingKey> {
    let raw = fs::read(path).with_context(|| {
        format!(
            "failed reading trusted Ed25519 public key {}",
            path.display()
        )
    })?;
    let bytes: [u8; 32] = if raw.len() == 32 {
        let mut out = [0_u8; 32];
        out.copy_from_slice(&raw);
        out
    } else {
        let text = std::str::from_utf8(&raw).with_context(|| {
            format!(
                "trusted Ed25519 public key {} must be 32 raw bytes or 64 hex chars",
                path.display()
            )
        })?;
        let trimmed = text.trim();
        let mut out = [0_u8; 32];
        hex::decode_to_slice(trimmed, &mut out).with_context(|| {
            format!(
                "trusted Ed25519 public key {} must be 64 hex chars",
                path.display()
            )
        })?;
        out
    };
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .with_context(|| format!("invalid Ed25519 public key in {}", path.display()))
}

/// Canonical length-prefixed signed preimage for a `/dsr` release completion
/// receipt (`dsr_release_receipt_v1:`). Mirrored byte-for-byte in Python
/// `scripts/check_oracle_close_condition.py`.
pub fn dsr_release_receipt_signed_preimage(canonical_json: &str) -> Vec<u8> {
    let canonical_len = u64::try_from(canonical_json.len()).unwrap_or(u64::MAX);
    let mut preimage = Vec::with_capacity(
        DSR_RELEASE_RECEIPT_PREIMAGE_DOMAIN
            .len()
            .saturating_add(std::mem::size_of::<u64>())
            .saturating_add(canonical_json.len()),
    );
    preimage.extend_from_slice(DSR_RELEASE_RECEIPT_PREIMAGE_DOMAIN);
    preimage.extend_from_slice(&canonical_len.to_le_bytes());
    preimage.extend_from_slice(canonical_json.as_bytes());
    preimage
}

/// Sign a `/dsr` release completion receipt core with Ed25519.
pub fn sign_dsr_release_receipt(
    core: DsrReleaseReceiptCore,
    signing_key: &ed25519_dalek::SigningKey,
    signer_id: &str,
) -> Result<DsrReleaseReceipt> {
    if signer_id.trim().is_empty() {
        bail!("dsr receipt signer_id must be non-empty");
    }
    let canonical = canonical_json_value(&serde_json::to_value(&core)?);
    let signed_preimage = dsr_release_receipt_signed_preimage(&canonical);
    let payload_sha256 = hex::encode(Sha256::digest(&signed_preimage));
    let signature = signing_key.sign(&signed_preimage);
    let verifying_key = signing_key.verifying_key();
    let key_id = crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
        .to_string();
    Ok(DsrReleaseReceipt {
        core,
        tamper_evidence: DsrReleaseTamperEvidence {
            algorithm: "SHA-256".to_string(),
            canonicalization: "lexicographically-sorted-json-keys/no-whitespace".to_string(),
            hash_scope: "dsr_release_receipt_v1_len_prefixed_core".to_string(),
            sha256: format!("sha256:{payload_sha256}"),
            signature: DsrReleaseReceiptSignature {
                algorithm: "ed25519".to_string(),
                public_key_hex: hex::encode(verifying_key.to_bytes()),
                key_id,
                signer_id: signer_id.to_string(),
                trust_scope: "dsr_release_completion".to_string(),
                signed_payload_sha256: payload_sha256,
                signature_hex: hex::encode(signature.to_bytes()),
            },
        },
    })
}

/// Recompute the canonical L1 oracle input digest directly from raw
/// compatibility corpus rows (`per_test_results`) and the L1 verdict artifact.
/// Mirrored byte-for-byte in `scripts/check_oracle_close_condition.py`.
pub fn compute_l1_oracle_input_digest(
    corpus_path: &Path,
    l1_verdict_path: &Path,
) -> Result<RecomputedOracleDigest> {
    read_l1_oracle_input(corpus_path, l1_verdict_path).map(|(digest, _)| digest)
}

// Keep the exact document used to compute the digest for the release checks.
// A policy failure must not discard a successfully computed observation digest.
fn read_l1_oracle_input(
    corpus_path: &Path,
    l1_verdict_path: &Path,
) -> Result<(RecomputedOracleDigest, Value)> {
    let corpus_doc = read_json_value(corpus_path)
        .map_err(|detail| anyhow::anyhow!("L1 corpus results unreadable: {detail}"))?;
    let verdict_doc = read_json_value(l1_verdict_path)
        .map_err(|detail| anyhow::anyhow!("L1 verdict artifact unreadable: {detail}"))?;

    let per_tests = corpus_doc
        .get("per_test_results")
        .and_then(Value::as_array)
        .context("L1 corpus results missing per_test_results array")?;
    if per_tests.is_empty() {
        bail!("L1 corpus results per_test_results array must be non-empty");
    }
    let recomputed_result_digest = compute_compatibility_corpus_result_digest(per_tests);
    let declared_result_digest = get_str(&corpus_doc, &["corpus", "result_digest"])
        .context("L1 corpus results missing corpus.result_digest")?;
    if !crate::security::constant_time::ct_eq(&recomputed_result_digest, declared_result_digest) {
        bail!(
            "L1 corpus result_digest mismatch: declared `{declared_result_digest}` != recomputed `{recomputed_result_digest}`"
        );
    }

    let runtime_obs_digest = validate_compatibility_corpus_runtime_observations(&corpus_doc)
        .context("L1 runtime observations validation failed")?;

    let verdict_str =
        get_str(&verdict_doc, &["verdict"]).context("L1 verdict artifact missing verdict field")?;
    let verdict = parse_oracle_color_str(verdict_str)?;

    let total_cases = u64::try_from(per_tests.len()).unwrap_or(u64::MAX);
    let mut passed_cases = 0_u64;
    let mut failed_cases = 0_u64;
    for row in per_tests {
        match get_str(row, &["status"]) {
            Some("pass") => passed_cases = passed_cases.saturating_add(1),
            Some("fail") => failed_cases = failed_cases.saturating_add(1),
            _ => {}
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(ORACLE_L1_CASE_DIGEST_DOMAIN);
    for key in ["corpus_version", "policy_mode", "generated_at_utc"] {
        let value = get_str(&corpus_doc, &["corpus", key])
            .filter(|s| !s.trim().is_empty())
            .with_context(|| format!("L1 corpus results missing corpus.{key}"))?;
        hash_len_prefixed_str(&mut hasher, value);
    }
    hash_len_prefixed_str(&mut hasher, &recomputed_result_digest);
    hash_len_prefixed_str(&mut hasher, &runtime_obs_digest);
    hash_len_prefixed_str(&mut hasher, oracle_color_as_str(&verdict));
    hasher.update(total_cases.to_le_bytes());
    hasher.update(passed_cases.to_le_bytes());
    hasher.update(failed_cases.to_le_bytes());

    let digest = RecomputedOracleDigest {
        digest: format!("sha256:{}", hex::encode(hasher.finalize())),
        case_count: total_cases,
        passed_cases,
        failed_cases,
        verdict,
    };
    Ok((digest, corpus_doc))
}

fn validate_dsr_release_corpus(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
    corpus_doc: &Value,
) -> Result<()> {
    let thresholds = super::compat_corpus_run::CorpusThresholds::from_report(Some(corpus_doc))?;
    validate_release_corpus(root, corpus_doc, &thresholds)?;
    let generated = chrono::DateTime::parse_from_rfc3339(
        get_str(corpus_doc, &["corpus", "generated_at_utc"])
            .context("missing release corpus generated_at_utc")?,
    )?
    .with_timezone(&chrono::Utc);
    let age = options.now_utc.unwrap_or_else(chrono::Utc::now) - generated;
    if age < -chrono::Duration::minutes(5) {
        bail!("release corpus generated_at_utc is more than five minutes in the future");
    }
    if let Some(hours) = options.max_age_hours
        && age.to_std().is_ok_and(|d| d.as_secs_f64() > hours * 3600.0)
    {
        bail!("release corpus generated_at_utc is stale");
    }
    Ok(())
}

/// Recompute the canonical L2 oracle input digest directly from raw Test262
/// per-case JSONL observations and cross-check totals against
/// `l2_engine_boundary_verdict.json`. Mirrored byte-for-byte in
/// `scripts/check_oracle_close_condition.py`.
pub fn compute_l2_oracle_input_digest(
    l2_verdict_path: &Path,
    case_log_path: &Path,
) -> Result<RecomputedOracleDigest> {
    let verdict_doc = read_json_value(l2_verdict_path)
        .map_err(|detail| anyhow::anyhow!("L2 verdict artifact unreadable: {detail}"))?;
    recompute_l2_observations(&verdict_doc, case_log_path)
}

// Keep this in sync with _validate_l2_pass in scripts/check_oracle_close_condition.py.
// The log hash binds the bytes, but a pass still needs a matching process outcome.
fn validate_l2_pass(
    test_id: &str,
    negative: Option<&Value>,
    exit_code: Option<i64>,
    detail: &str,
    timed_out: bool,
) -> Result<()> {
    if timed_out {
        bail!("L2 case `{test_id}` claims a native pass after timeout");
    }
    let Some(negative) = negative.filter(|value| !value.is_null()) else {
        if exit_code != Some(0) || detail != "ok" {
            bail!("L2 case `{test_id}` claims a positive pass without exit 0 and ok");
        }
        return Ok(());
    };

    let phase = get_str(negative, &["phase"]).unwrap_or_default();
    let expected = get_str(negative, &["type"]).unwrap_or_default();
    let observed = detail
        .strip_prefix("negative_matched:")
        .and_then(|value| value.split_once(':'));
    if !matches!(phase, "parse" | "early" | "resolution" | "runtime")
        || !matches!(
            expected,
            "Error"
                | "EvalError"
                | "RangeError"
                | "ReferenceError"
                | "SyntaxError"
                | "TypeError"
                | "URIError"
                | "AggregateError"
                | "SuppressedError"
                | "Test262Error"
        )
        || exit_code != Some(1)
        || observed != Some((phase, expected))
    {
        bail!(
            "L2 case `{test_id}` claims a negative pass without the declared exception and exit 1"
        );
    }
    Ok(())
}

fn recompute_l2_observations(
    verdict_doc: &Value,
    case_log_path: &Path,
) -> Result<RecomputedOracleDigest> {
    let verdict_str =
        get_str(verdict_doc, &["verdict"]).context("L2 verdict artifact missing verdict field")?;
    let verdict = parse_oracle_color_str(verdict_str)?;
    let revision = &verdict_doc["source_revision"];
    if revision["schema_version"] != crate::ops::SOURCE_REVISION_SCHEMA
        || ["franken_node_commit", "franken_engine_commit"]
            .iter()
            .any(|key| {
                revision[*key]
                    .as_str()
                    .is_none_or(|s| !is_lowercase_hex(s, 40))
            })
    {
        bail!("L2 source_revision must identify both source commits");
    }
    let expected = get_str(verdict_doc, &["evidence", "case_log_sha256"])
        .filter(|s| is_lowercase_hex(s, 64))
        .context("L2 evidence.case_log_sha256 must be a lowercase 64-hex digest")?;
    let raw_jsonl = crate::bounded_read_to_string(case_log_path, 128 << 20).with_context(|| {
        format!(
            "failed reading L2 case observations JSONL {}",
            case_log_path.display()
        )
    })?;
    let actual = hex::encode(Sha256::digest(raw_jsonl.as_bytes()));
    if !crate::security::constant_time::ct_eq(expected, &actual) {
        bail!("L2 evidence.case_log_sha256 disagrees with raw case log ({actual})");
    }

    #[derive(Eq, Ord, PartialEq, PartialOrd)]
    struct L2CaseRow {
        test_id: String,
        subdir: String,
        node_pass: bool,
        node_detail: String,
        franken_pass: bool,
        franken_detail: String,
        franken_exit_code: Option<i64>,
        franken_timed_out: bool,
    }

    let mut seen_ids = BTreeSet::new();
    let mut rows = Vec::new();
    let mut franken_passed = 0_u64;
    let mut franken_failed = 0_u64;
    let mut franken_timed_out = 0_u64;

    for (line_idx, raw_line) in raw_jsonl.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item: Value = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "malformed JSON in {} at line {}",
                case_log_path.display(),
                line_idx + 1
            )
        })?;
        let obj = item.as_object().with_context(|| {
            format!(
                "L2 case row at line {} in {} must be a JSON object",
                line_idx + 1,
                case_log_path.display()
            )
        })?;
        let test_id = obj
            .get("test_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .with_context(|| {
                format!(
                    "L2 case row at line {} missing non-empty test_id",
                    line_idx + 1
                )
            })?
            .to_string();
        if !seen_ids.insert(test_id.clone()) {
            bail!(
                "duplicate L2 case test_id `{test_id}` in {}",
                case_log_path.display()
            );
        }
        let subdir = obj
            .get("subdir")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let node_pass = obj
            .get("node_pass")
            .and_then(Value::as_bool)
            .with_context(|| format!("L2 case `{test_id}` missing boolean node_pass"))?;
        let node_detail = obj
            .get("node_detail")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let franken_pass = obj
            .get("franken_pass")
            .and_then(Value::as_bool)
            .with_context(|| format!("L2 case `{test_id}` missing boolean franken_pass"))?;
        let franken_detail = obj
            .get("franken_detail")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let franken_exit_code = match obj.get("franken_exit_code") {
            Some(Value::Null) | None => None,
            Some(v) => Some(v.as_i64().with_context(|| {
                format!("L2 case `{test_id}` franken_exit_code must be integer or null")
            })?),
        };
        let timed_out = obj
            .get("franken_timed_out")
            .and_then(Value::as_bool)
            .with_context(|| format!("L2 case `{test_id}` missing boolean franken_timed_out"))?;
        let node_timed_out = match obj.get("node_timed_out") {
            None => false,
            Some(value) => value
                .as_bool()
                .with_context(|| format!("L2 case `{test_id}` has non-boolean node_timed_out"))?,
        };
        if (node_timed_out || node_detail == "timeout")
            && (node_pass || verdict == OracleColor::Green)
        {
            bail!("L2 case `{test_id}` Node timeout contradicts a pass or GREEN verdict");
        }

        if franken_pass {
            validate_l2_pass(
                &test_id,
                obj.get("negative"),
                franken_exit_code,
                &franken_detail,
                timed_out,
            )?;
            franken_passed = franken_passed.saturating_add(1);
        } else {
            franken_failed = franken_failed.saturating_add(1);
        }
        if timed_out {
            franken_timed_out = franken_timed_out.saturating_add(1);
        }
        rows.push(L2CaseRow {
            test_id,
            subdir,
            node_pass,
            node_detail,
            franken_pass,
            franken_detail,
            franken_exit_code,
            franken_timed_out: timed_out,
        });
    }

    if rows.is_empty() {
        bail!(
            "L2 case log {} contains zero case observations",
            case_log_path.display()
        );
    }
    rows.sort();

    let executed = u64::try_from(rows.len()).unwrap_or(u64::MAX);
    let declared_passed = get_u64(verdict_doc, &["evidence", "tests_passed"])
        .context("L2 verdict missing integer tests_passed")?;
    if declared_passed != franken_passed {
        bail!(
            "L2 verdict tests_passed={declared_passed} disagrees with recomputed case log passed={franken_passed}"
        );
    }
    let declared_failed = get_u64(verdict_doc, &["evidence", "tests_failed"])
        .context("L2 verdict missing integer tests_failed")?;
    if declared_failed != franken_failed {
        bail!(
            "L2 verdict tests_failed={declared_failed} disagrees with recomputed case log failed={franken_failed}"
        );
    }
    if verdict == OracleColor::Green && (franken_failed != 0 || franken_timed_out != 0) {
        bail!("L2 GREEN contradicts failures or timeouts in the case log");
    }
    if let Some(slice) = verdict_doc
        .get("evidence")
        .and_then(|e| e.get("test262_language_slice"))
    {
        for (field, actual) in [
            ("executed", executed),
            ("franken_passed", franken_passed),
            ("franken_failed", franken_failed),
            ("franken_timed_out", franken_timed_out),
        ] {
            if get_u64(slice, &[field]) != Some(actual) {
                bail!("L2 test262_language_slice {field} disagrees with recomputed {actual}");
            }
        }
        let panics = get_u64(slice, &["franken_panics"])
            .context("L2 test262_language_slice missing integer franken_panics")?;
        if verdict == OracleColor::Green && panics != 0 {
            bail!("L2 GREEN contradicts {panics} reported panics");
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(ORACLE_L2_CASE_DIGEST_DOMAIN);
    hash_len_prefixed_str(&mut hasher, oracle_color_as_str(&verdict));
    hasher.update(executed.to_le_bytes());
    hasher.update(franken_passed.to_le_bytes());
    hasher.update(franken_failed.to_le_bytes());
    hasher.update(franken_timed_out.to_le_bytes());
    for row in &rows {
        hasher.update(row.test_id.as_bytes());
        hasher.update([0x1f]);
        hasher.update(row.subdir.as_bytes());
        hasher.update([0x1f]);
        hasher.update(if row.node_pass { b"1" } else { b"0" });
        hasher.update([0x1f]);
        hasher.update(row.node_detail.as_bytes());
        hasher.update([0x1f]);
        hasher.update(if row.franken_pass { b"1" } else { b"0" });
        hasher.update([0x1f]);
        hasher.update(row.franken_detail.as_bytes());
        hasher.update([0x1f]);
        match row.franken_exit_code {
            Some(code) => hasher.update(code.to_string().as_bytes()),
            None => hasher.update(b"null"),
        }
        hasher.update([0x1f]);
        hasher.update(if row.franken_timed_out { b"1" } else { b"0" });
        hasher.update([0x1e]);
    }

    Ok(RecomputedOracleDigest {
        digest: format!("sha256:{}", hex::encode(hasher.finalize())),
        case_count: executed,
        passed_cases: franken_passed,
        failed_cases: franken_failed,
        verdict,
    })
}

fn load_sibling_pins_from_tsv(root: &Path) -> BTreeMap<String, String> {
    let mut pins = BTreeMap::new();
    let tsv_path = root.join(PACKAGING_SOURCE_SIBLINGS_PATH);
    let Ok(raw) = fs::read_to_string(&tsv_path) else {
        return pins;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(name), Some(sha), None) = (parts.next(), parts.next(), parts.next())
            && is_lowercase_hex(sha, 40)
        {
            pins.insert(name.to_string(), sha.to_string());
        }
    }
    pins
}

fn resolve_l2_case_log_path(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
    doc: &Value,
) -> Result<PathBuf> {
    if let Some(explicit) = options.l2_case_log_path {
        return Ok(if explicit.is_absolute() {
            explicit.to_path_buf()
        } else {
            root.join(explicit)
        });
    }
    if let Some(reference) = doc["evidence"].get("case_log_ref") {
        let case_log_ref = reference
            .as_str()
            .filter(|s| is_safe_workspace_rel_path(s))
            .context("L2 evidence.case_log_ref must be a safe workspace-relative path")?;
        return Ok(root.join(case_log_ref));
    }
    Ok(root.join(DEFAULT_L2_CASE_LOG_PATH))
}

fn verify_dsr_release_receipt_against_workspace(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
) -> std::result::Result<(DsrReleaseLinkage, Vec<String>), ReleasePolicyLinkageError> {
    let receipt_path = options.dsr_receipt_path.ok_or_else(|| {
        ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail:
                "release-mode requires --dsr-receipt pointing to a signed /dsr completion receipt"
                    .to_string(),
        }
    })?;
    let trusted_key_path = options.trusted_dsr_public_key_path.ok_or_else(|| {
        ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail: "signed /dsr receipt verification requires --trusted-dsr-public-key"
                .to_string(),
        }
    })?;

    let resolved_receipt_path = if receipt_path.is_absolute() {
        receipt_path.to_path_buf()
    } else {
        root.join(receipt_path)
    };
    let resolved_key_path = if trusted_key_path.is_absolute() {
        trusted_key_path.to_path_buf()
    } else {
        root.join(trusted_key_path)
    };

    let trusted_vk = load_trusted_ed25519_public_key(&resolved_key_path).map_err(|err| {
        ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail: format!("{err:#}"),
        }
    })?;
    let trusted_pub_hex = hex::encode(trusted_vk.to_bytes());
    let trusted_key_id =
        crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&trusted_vk).to_string();

    let raw_receipt = fs::read_to_string(&resolved_receipt_path).map_err(|err| {
        ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail: format!(
                "failed reading /dsr release receipt {}: {err}",
                resolved_receipt_path.display()
            ),
        }
    })?;
    let receipt: DsrReleaseReceipt = serde_json::from_str(&raw_receipt).map_err(|err| {
        ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail: format!(
                "failed parsing /dsr release receipt {}: {err}",
                resolved_receipt_path.display()
            ),
        }
    })?;

    let mut errors = Vec::new();
    let core = &receipt.core;
    let sig = &receipt.tamper_evidence.signature;

    // 1. Cryptographic signature & trusted-key anchor verification.
    let canonical = serde_json::to_value(core)
        .map(|v| canonical_json_value(&v))
        .map_err(|err| ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail: format!("failed serializing /dsr receipt core: {err}"),
        })?;
    let signed_preimage = dsr_release_receipt_signed_preimage(&canonical);
    let payload_sha256 = hex::encode(Sha256::digest(&signed_preimage));
    let expected_tamper_sha = format!("sha256:{payload_sha256}");

    if !crate::security::constant_time::ct_eq(&receipt.tamper_evidence.sha256, &expected_tamper_sha)
    {
        errors
            .push("/dsr receipt tamper_evidence.sha256 does not match canonical core".to_string());
    }
    if !crate::security::constant_time::ct_eq(&sig.signed_payload_sha256, &payload_sha256) {
        errors.push(
            "/dsr receipt signature.signed_payload_sha256 does not match canonical core"
                .to_string(),
        );
    }
    if !crate::security::constant_time::ct_eq(&sig.algorithm, "ed25519") {
        errors.push(format!(
            "/dsr receipt signature algorithm `{}` must be `ed25519`",
            sig.algorithm
        ));
    }
    if !crate::security::constant_time::ct_eq(&sig.trust_scope, "dsr_release_completion") {
        errors.push(format!(
            "/dsr receipt trust_scope `{}` must be `dsr_release_completion`",
            sig.trust_scope
        ));
    }
    if sig.signer_id.trim().is_empty() {
        errors.push("/dsr receipt signer_id must be non-empty".to_string());
    }
    if !crate::security::constant_time::ct_eq(&sig.public_key_hex, &trusted_pub_hex) {
        errors.push(format!(
            "/dsr receipt signer public key `{}` does not match trusted /dsr key `{trusted_pub_hex}`",
            sig.public_key_hex
        ));
    }
    if !crate::security::constant_time::ct_eq(&sig.key_id, &trusted_key_id) {
        errors.push(format!(
            "/dsr receipt signer key_id `{}` does not match trusted key_id `{trusted_key_id}`",
            sig.key_id
        ));
    }
    let mut sig_bytes = [0_u8; 64];
    match hex::decode_to_slice(&sig.signature_hex, &mut sig_bytes) {
        Ok(()) => {
            let parsed_sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            if let Err(err) = trusted_vk.verify_strict(&signed_preimage, &parsed_sig) {
                errors.push(format!(
                    "/dsr receipt Ed25519 signature verification failed: {err}"
                ));
            }
        }
        Err(_) => {
            errors.push("/dsr receipt signature_hex must be 64 lowercase-hex bytes".to_string());
        }
    }

    // 2. Schema, provider, repository, run_id, attempt, status, and timestamps.
    if core.schema_version != DSR_RELEASE_RECEIPT_SCHEMA {
        errors.push(format!(
            "/dsr receipt schema_version `{}` != expected `{DSR_RELEASE_RECEIPT_SCHEMA}`",
            core.schema_version
        ));
    }
    if core.provider != "dsr" {
        errors.push(format!(
            "/dsr receipt provider `{}` must be `dsr` (GitHub Actions URLs/providers are nonqualifying)",
            core.provider
        ));
    }
    let expected_repo = options
        .expected_repository
        .unwrap_or(DEFAULT_DSR_REPOSITORY);
    if core.repository.is_empty()
        || core.repository.split('/').count() != 2
        || core.repository != expected_repo
    {
        errors.push(format!(
            "/dsr receipt repository `{}` does not match expected `{expected_repo}`",
            core.repository
        ));
    }
    if core.run_id.trim().is_empty()
        || core
            .run_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        errors.push("/dsr receipt run_id must be a non-empty token without whitespace".to_string());
    } else if let Some(expected_run_id) = options.expected_dsr_run_id
        && !crate::security::constant_time::ct_eq(&core.run_id, expected_run_id)
    {
        errors.push(format!(
            "/dsr receipt run_id `{}` does not match expected `{expected_run_id}`",
            core.run_id
        ));
    }
    if core.attempt == 0 {
        errors.push("/dsr receipt attempt must be >= 1".to_string());
    } else if let Some(expected_attempt) = options.expected_dsr_attempt
        && core.attempt != expected_attempt
    {
        errors.push(format!(
            "/dsr receipt attempt {} does not match expected {expected_attempt}",
            core.attempt
        ));
    }
    if core.run_status != "completed" {
        errors.push(format!(
            "/dsr receipt run_status `{}` must be `completed`",
            core.run_status
        ));
    }

    let now = options.now_utc.unwrap_or_else(chrono::Utc::now);
    let parsed_start = chrono::DateTime::parse_from_rfc3339(&core.started_at_utc)
        .map(|dt| dt.with_timezone(&chrono::Utc));
    let parsed_end = chrono::DateTime::parse_from_rfc3339(&core.completed_at_utc)
        .map(|dt| dt.with_timezone(&chrono::Utc));
    match (parsed_start, parsed_end) {
        (Ok(start_dt), Ok(end_dt)) => {
            if end_dt < start_dt {
                errors.push("/dsr receipt completed_at_utc precedes started_at_utc".to_string());
            }
            if end_dt > now + chrono::Duration::minutes(5) {
                errors.push(format!(
                    "/dsr receipt completed_at_utc {} is more than five minutes in the future",
                    core.completed_at_utc
                ));
            }
            if let Some(max_age_hours) = options.max_age_hours {
                let age_secs = (now - end_dt).num_seconds();
                let clamped_secs =
                    i32::try_from(age_secs.clamp(i64::from(i32::MIN), i64::from(i32::MAX)))
                        .unwrap_or(i32::MAX);
                let age_hours = f64::from(clamped_secs) / 3600.0;
                if age_hours > max_age_hours {
                    errors.push(format!(
                        "/dsr receipt completed_at_utc is stale: age {age_hours:.2}h exceeds maximum {max_age_hours:.2}h"
                    ));
                }
            }
        }
        (Err(_), _) => {
            errors.push(format!(
                "/dsr receipt started_at_utc `{}` is not valid RFC3339",
                core.started_at_utc
            ));
        }
        (_, Err(_)) => {
            errors.push(format!(
                "/dsr receipt completed_at_utc `{}` is not valid RFC3339",
                core.completed_at_utc
            ));
        }
    }

    // 3. Exact five-repo source pins.
    let pin_entries = [
        ("franken_node", core.source_pins.franken_node.as_str()),
        ("franken_engine", core.source_pins.franken_engine.as_str()),
        ("frankentui", core.source_pins.frankentui.as_str()),
        ("fastapi_rust", core.source_pins.fastapi_rust.as_str()),
        ("sqlmodel_rust", core.source_pins.sqlmodel_rust.as_str()),
    ];
    for (name, sha) in pin_entries {
        if !is_lowercase_hex(sha, 40) {
            errors.push(format!(
                "/dsr receipt source_pins.{name} `{sha}` must be a lowercase 40-hex Git SHA"
            ));
        }
    }
    if let Some(expected_pins) = options.expected_source_pins {
        let expected_entries = [
            (
                "franken_node",
                core.source_pins.franken_node.as_str(),
                expected_pins.franken_node.as_str(),
            ),
            (
                "franken_engine",
                core.source_pins.franken_engine.as_str(),
                expected_pins.franken_engine.as_str(),
            ),
            (
                "frankentui",
                core.source_pins.frankentui.as_str(),
                expected_pins.frankentui.as_str(),
            ),
            (
                "fastapi_rust",
                core.source_pins.fastapi_rust.as_str(),
                expected_pins.fastapi_rust.as_str(),
            ),
            (
                "sqlmodel_rust",
                core.source_pins.sqlmodel_rust.as_str(),
                expected_pins.sqlmodel_rust.as_str(),
            ),
        ];
        for (name, actual, expected) in expected_entries {
            if !crate::security::constant_time::ct_eq(actual, expected) {
                errors.push(format!(
                    "/dsr receipt source_pins.{name} `{actual}` does not match expected `{expected}`"
                ));
            }
        }
    } else {
        let tsv_pins = load_sibling_pins_from_tsv(root);
        for (name, actual) in [
            ("frankentui", core.source_pins.frankentui.as_str()),
            ("fastapi_rust", core.source_pins.fastapi_rust.as_str()),
            ("sqlmodel_rust", core.source_pins.sqlmodel_rust.as_str()),
        ] {
            if let Some(expected) = tsv_pins.get(name)
                && !crate::security::constant_time::ct_eq(actual, expected)
            {
                errors.push(format!(
                    "/dsr receipt source_pins.{name} `{actual}` does not match {PACKAGING_SOURCE_SIBLINGS_PATH} pin `{expected}`"
                ));
            }
        }
        if let Ok(Some(embedded)) = crate::ops::embedded_source_revision() {
            if !crate::security::constant_time::ct_eq(
                &core.source_pins.franken_node,
                &embedded.franken_node_commit,
            ) {
                errors.push(format!(
                    "/dsr receipt source_pins.franken_node `{}` does not match embedded binary revision `{}`",
                    core.source_pins.franken_node, embedded.franken_node_commit
                ));
            }
            if !crate::security::constant_time::ct_eq(
                &core.source_pins.franken_engine,
                &embedded.franken_engine_commit,
            ) {
                errors.push(format!(
                    "/dsr receipt source_pins.franken_engine `{}` does not match embedded binary revision `{}`",
                    core.source_pins.franken_engine, embedded.franken_engine_commit
                ));
            }
        }
    }

    // 4. Build metadata checks.
    if core.build.compiler.trim().is_empty() {
        errors.push("/dsr receipt build.compiler must be non-empty".to_string());
    } else if let Some(expected_compiler) = options.expected_compiler
        && core.build.compiler != expected_compiler
    {
        errors.push(format!(
            "/dsr receipt build.compiler `{}` does not match expected `{expected_compiler}`",
            core.build.compiler
        ));
    }
    if core.build.profile.trim().is_empty() {
        errors.push("/dsr receipt build.profile must be non-empty".to_string());
    } else if let Some(expected_profile) = options.expected_profile
        && core.build.profile != expected_profile
    {
        errors.push(format!(
            "/dsr receipt build.profile `{}` does not match expected `{expected_profile}`",
            core.build.profile
        ));
    }
    if !is_safe_workspace_rel_path(&core.build.binary_path) {
        errors.push(format!(
            "/dsr receipt build.binary_path `{}` must be a safe workspace-relative path",
            core.build.binary_path
        ));
    }
    if !is_canonical_sha256(&core.build.binary_sha256) {
        errors.push(format!(
            "/dsr receipt build.binary_sha256 `{}` must be canonical sha256:<64-hex>",
            core.build.binary_sha256
        ));
    } else if let Some(expected_bin_sha) = options.expected_binary_sha256
        && !crate::security::constant_time::ct_eq(&core.build.binary_sha256, expected_bin_sha)
    {
        errors.push(format!(
            "/dsr receipt build.binary_sha256 `{}` does not match expected `{expected_bin_sha}`",
            core.build.binary_sha256
        ));
    }

    // 5. Consumed oracles & independently recomputed L1/L2 input digests.
    let expected_consumed = vec![
        "L1_product_oracle".to_string(),
        "L2_engine_boundary_oracle".to_string(),
    ];
    if core.consumed_oracles != expected_consumed {
        errors.push(format!(
            "/dsr receipt consumed_oracles {:?} must equal {:?}",
            core.consumed_oracles, expected_consumed
        ));
    }
    if !core.oracles.l1_product.consumed {
        errors.push("/dsr receipt did not consume L1_product_oracle".to_string());
    }
    if !core.oracles.l2_engine_boundary.consumed {
        errors.push("/dsr receipt did not consume L2_engine_boundary_oracle".to_string());
    }

    let l1_corpus_path = root.join(COMPATIBILITY_CORPUS_RESULTS_PATH);
    let l1_verdict_path = root.join(L1_PRODUCT_VERDICT_PATH);
    // Supplying a receipt directly also exposes qualifies_for_release.
    // Neither caller can opt a GREEN receipt out of checkout verification.
    let recomputed_l1 = match read_l1_oracle_input(&l1_corpus_path, &l1_verdict_path) {
        Ok((digest, corpus_doc)) => {
            if digest.case_count < RELEASE_MIN_L1_CASES
                && (core.verdict == OracleColor::Green
                    || (options.release_mode
                        && core.oracles.l1_product.verdict == OracleColor::Green))
            {
                errors.push(format!(
                    "/dsr receipt L1 case_count {} is below release minimum {RELEASE_MIN_L1_CASES}",
                    digest.case_count
                ));
            } else if core.verdict == OracleColor::Green
                && let Err(err) = validate_dsr_release_corpus(root, options, &corpus_doc)
            {
                errors.push(format!("failed validating L1 release corpus: {err:#}"));
            }
            if !crate::security::constant_time::ct_eq(
                &core.oracles.l1_product.recomputed_digest,
                &digest.digest,
            ) {
                errors.push(format!(
                    "/dsr receipt L1 recomputed_digest `{}` does not match live recomputed `{}`",
                    core.oracles.l1_product.recomputed_digest, digest.digest
                ));
            }
            if core.oracles.l1_product.case_count != digest.case_count {
                errors.push(format!(
                    "/dsr receipt L1 case_count {} does not match live corpus count {}",
                    core.oracles.l1_product.case_count, digest.case_count
                ));
            }
            if core.oracles.l1_product.verdict != digest.verdict {
                errors.push(format!(
                    "/dsr receipt L1 verdict {:?} does not match live L1 artifact verdict {:?}",
                    core.oracles.l1_product.verdict, digest.verdict
                ));
            }
            Some(digest)
        }
        Err(err) => {
            errors.push(format!(
                "failed recomputing L1 oracle input digest: {err:#}"
            ));
            None
        }
    };

    let l2_verdict_path = root.join(L2_ENGINE_BOUNDARY_VERDICT_PATH);
    let l2_result = read_json_value(&l2_verdict_path)
        .map_err(anyhow::Error::msg)
        .and_then(|doc| {
            let path = resolve_l2_case_log_path(root, options, &doc)?;
            if doc["source_revision"]["franken_node_commit"] != core.source_pins.franken_node
                || doc["source_revision"]["franken_engine_commit"]
                    != core.source_pins.franken_engine
            {
                errors.push("L2 source_revision disagrees with /dsr source pins".to_string());
            }
            recompute_l2_observations(&doc, &path)
        });
    let recomputed_l2 = match l2_result {
        Ok(digest) => {
            if !crate::security::constant_time::ct_eq(
                &core.oracles.l2_engine_boundary.recomputed_digest,
                &digest.digest,
            ) {
                errors.push(format!(
                    "/dsr receipt L2 recomputed_digest `{}` does not match live recomputed `{}`",
                    core.oracles.l2_engine_boundary.recomputed_digest, digest.digest
                ));
            }
            if core.oracles.l2_engine_boundary.case_count != digest.case_count {
                errors.push(format!(
                    "/dsr receipt L2 case_count {} does not match live case log count {}",
                    core.oracles.l2_engine_boundary.case_count, digest.case_count
                ));
            }
            if core.oracles.l2_engine_boundary.verdict != digest.verdict {
                errors.push(format!(
                    "/dsr receipt L2 verdict {:?} does not match live L2 artifact verdict {:?}",
                    core.oracles.l2_engine_boundary.verdict, digest.verdict
                ));
            }
            Some(digest)
        }
        Err(err) => {
            errors.push(format!(
                "failed recomputing L2 oracle input digest: {err:#}"
            ));
            None
        }
    };

    // 6. Verdict conjunction consistency: never allow a GREEN /dsr receipt over a RED oracle.
    let expected_receipt_verdict = if core.run_status == "completed"
        && core.oracles.l1_product.consumed
        && core.oracles.l2_engine_boundary.consumed
        && core.oracles.l1_product.verdict == OracleColor::Green
        && core.oracles.l2_engine_boundary.verdict == OracleColor::Green
    {
        OracleColor::Green
    } else {
        OracleColor::Red
    };
    if core.verdict != expected_receipt_verdict {
        errors.push(format!(
            "/dsr receipt verdict {:?} contradicts oracle verdicts (L1={:?}, L2={:?}, status={})",
            core.verdict,
            core.oracles.l1_product.verdict,
            core.oracles.l2_engine_boundary.verdict,
            core.run_status
        ));
    }

    let l1_below_min = options.release_mode
        && recomputed_l1
            .as_ref()
            .is_some_and(|d| d.case_count < RELEASE_MIN_L1_CASES);
    let consumption_authenticated = errors.is_empty();
    let qualifies_for_release =
        consumption_authenticated && core.verdict == OracleColor::Green && !l1_below_min;
    if l1_below_min
        && !errors.iter().any(|e| e.contains("below release minimum"))
        && let Some(d) = recomputed_l1.as_ref()
    {
        errors.push(format!(
            "/dsr receipt L1 case_count {} is below release minimum {RELEASE_MIN_L1_CASES}",
            d.case_count
        ));
    }
    if consumption_authenticated && core.verdict != OracleColor::Green {
        errors.push(format!(
            "authenticated /dsr run `{}` attempt {} honestly consumed measured RED oracle(s) (L1={:?}, L2={:?}); release verdict remains RED",
            core.run_id,
            core.attempt,
            core.oracles.l1_product.verdict,
            core.oracles.l2_engine_boundary.verdict
        ));
    }

    let linkage = DsrReleaseLinkage {
        provider: core.provider.clone(),
        repository: core.repository.clone(),
        run_id: core.run_id.clone(),
        attempt: core.attempt,
        started_at_utc: core.started_at_utc.clone(),
        completed_at_utc: core.completed_at_utc.clone(),
        run_status: core.run_status.clone(),
        dsr_receipt_sha256: expected_tamper_sha,
        signer_key_id: sig.key_id.clone(),
        signer_id: sig.signer_id.clone(),
        source_pins: core.source_pins.clone(),
        compiler: core.build.compiler.clone(),
        profile: core.build.profile.clone(),
        binary_path: core.build.binary_path.clone(),
        binary_sha256: core.build.binary_sha256.clone(),
        l1_recomputed_digest: recomputed_l1.map(|r| r.digest),
        l2_recomputed_digest: recomputed_l2.map(|r| r.digest),
        consumption_authenticated,
        receipt_verdict: core.verdict.clone(),
        qualifies_for_release,
    };

    Ok((linkage, errors))
}

fn evaluate_release_policy_linkage_with_options(
    root: &Path,
    options: &CloseConditionEvalOptions<'_>,
) -> std::result::Result<ReleasePolicyLinkage, ReleasePolicyLinkageError> {
    if let Some(release_run_url) = options.release_run_url {
        if !options.historical_mode {
            return Err(ReleasePolicyLinkageError::CiOutputNotAccessible {
                detail: "GitHub Actions release run URLs are nonqualifying under /dsr-only policy; supply --dsr-receipt and --trusted-dsr-public-key (or --historical-mode for read-only historical inspection)"
                    .to_string(),
            });
        }
        validate_historical_github_actions_run_url(release_run_url)
            .map_err(|detail| ReleasePolicyLinkageError::CiOutputNotAccessible { detail })?;
        return Ok(ReleasePolicyLinkage {
            verdict: OracleColor::Red,
            source: HISTORICAL_GH_ACTIONS_SOURCE.to_string(),
            ci_outputs_accessible: false,
            ci_output_ref: Some(release_run_url.to_string()),
            consumed_oracles: vec![
                "L1_product_oracle".to_string(),
                "L2_engine_boundary_oracle".to_string(),
            ],
            blocking_findings: vec![
                "historical GitHub Actions release URL is read-only and nonqualifying under /dsr-only policy"
                    .to_string(),
            ],
            dsr_linkage: None,
        });
    }

    if options.dsr_receipt_path.is_some() || options.release_mode {
        let (dsr_linkage, blocking_findings) =
            verify_dsr_release_receipt_against_workspace(root, options)?;
        let verdict = if dsr_linkage.qualifies_for_release && blocking_findings.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        };
        let ci_output_ref = format!(
            "dsr://{}/runs/{}/attempts/{}",
            dsr_linkage.repository, dsr_linkage.run_id, dsr_linkage.attempt
        );
        return Ok(ReleasePolicyLinkage {
            verdict,
            source: DSR_RELEASE_LINKAGE_SOURCE.to_string(),
            ci_outputs_accessible: dsr_linkage.consumption_authenticated,
            ci_output_ref: Some(ci_output_ref),
            consumed_oracles: vec![
                "L1_product_oracle".to_string(),
                "L2_engine_boundary_oracle".to_string(),
            ],
            blocking_findings,
            dsr_linkage: Some(dsr_linkage),
        });
    }

    let source_path = root.join(SECTION_10N_GATE_VERDICT_PATH);
    let data = read_json_value(&source_path)
        .map_err(|detail| ReleasePolicyLinkageError::CiOutputNotAccessible { detail })?;
    let oracle_check = data
        .get("checks")
        .and_then(Value::as_array)
        .and_then(|checks| {
            checks.iter().find(|check| {
                get_str(check, &["check_id"]) == Some("10N-ORACLE")
                    || get_str(check, &["name"]) == Some("Dual-Oracle Close Condition Gate")
            })
        })
        .ok_or_else(|| ReleasePolicyLinkageError::CiOutputNotAccessible {
            detail: format!(
                "{}: missing Dual-Oracle Close Condition Gate result",
                source_path.display()
            ),
        })?;

    let status = get_str(oracle_check, &["status"]).unwrap_or("FAIL");
    let verdict = if status == "PASS" {
        OracleColor::Green
    } else {
        OracleColor::Red
    };
    let blocking_findings = if verdict == OracleColor::Green {
        Vec::new()
    } else {
        vec![format!("CI gate output status is {status}, expected PASS")]
    };

    Ok(ReleasePolicyLinkage {
        verdict,
        source: "ci_gate_output".to_string(),
        ci_outputs_accessible: true,
        ci_output_ref: Some(SECTION_10N_GATE_VERDICT_PATH.to_string()),
        consumed_oracles: vec![
            "L1_product_oracle".to_string(),
            "L2_engine_boundary_oracle".to_string(),
        ],
        blocking_findings,
        dsr_linkage: None,
    })
}

fn validate_historical_github_actions_run_url(value: &str) -> std::result::Result<(), String> {
    let path = value
        .strip_prefix("https://github.com/")
        .ok_or_else(|| "historical release run URL must use https://github.com/".to_string())?;
    let segments = path.split('/').collect::<Vec<_>>();
    let valid = matches!(
        segments.as_slice(),
        [owner, repository, "actions", "runs", run_id, "attempts", attempt]
            if !owner.is_empty()
                && !repository.is_empty()
                && run_id.bytes().all(|byte| byte.is_ascii_digit())
                && !run_id.is_empty()
                && attempt.bytes().all(|byte| byte.is_ascii_digit())
                && !attempt.is_empty()
    );
    if !valid {
        return Err(
            "historical release run URL must identify an exact GitHub Actions run attempt"
                .to_string(),
        );
    }
    Ok(())
}

fn check_no_local_engine_crates(root: &Path) -> SplitContractCheck {
    let forbidden = ["crates/franken-engine", "crates/franken-extension-host"];
    let violations = forbidden
        .iter()
        .filter(|rel| root.join(rel).exists())
        .map(|rel| Value::String((*rel).to_string()))
        .collect::<Vec<_>>();

    SplitContractCheck {
        id: "SPLIT-NO-LOCAL".to_string(),
        status: if violations.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        },
        details: serde_json::json!({
            "checked": forbidden,
            "violations": violations,
        }),
    }
}

fn check_engine_path_dependencies(root: &Path) -> Result<SplitContractCheck> {
    let cargo_files = match collect_files_named(root, "Cargo.toml") {
        Ok(files) => files,
        Err(err @ CloseConditionScanError::LimitExceeded { .. }) => {
            return Ok(scan_limit_exceeded_check("SPLIT-PATH-DEPS", &err));
        }
        Err(err) => return Err(anyhow::Error::new(err)),
    };
    let engine_crates = ["frankenengine-engine", "frankenengine-extension-host"];
    let mut cargo_file_reports = Vec::new();
    let mut violations = Vec::new();

    for cargo_file in cargo_files {
        let content = fs::read_to_string(&cargo_file)
            .with_context(|| format!("failed to read {}", cargo_file.display()))?;
        let mut engine_deps = Vec::new();
        for crate_name in engine_crates {
            for path in engine_dependency_paths(&content, crate_name) {
                let valid = validate_engine_dependency_path(&cargo_file, &path);
                if !valid {
                    violations.push(serde_json::json!({
                        "file": relative_path(root, &cargo_file),
                        "crate": crate_name,
                        "path": path,
                    }));
                }
                engine_deps.push(serde_json::json!({
                    "crate": crate_name,
                    "path": path,
                    "valid": valid,
                }));
            }
        }

        if !engine_deps.is_empty() {
            cargo_file_reports.push(serde_json::json!({
                "path": relative_path(root, &cargo_file),
                "engine_deps": engine_deps,
            }));
        }
    }

    Ok(SplitContractCheck {
        id: "SPLIT-PATH-DEPS".to_string(),
        status: if violations.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        },
        details: serde_json::json!({
            "cargo_files": cargo_file_reports,
            "violations": violations,
        }),
    })
}

fn check_no_engine_internal_imports(root: &Path) -> Result<SplitContractCheck> {
    let rust_files = match collect_rust_files(root) {
        Ok(files) => files,
        Err(err @ CloseConditionScanError::LimitExceeded { .. }) => {
            return Ok(scan_limit_exceeded_check("SPLIT-NO-INTERNALS", &err));
        }
        Err(err) => return Err(anyhow::Error::new(err)),
    };
    let internal_patterns = [
        "use frankenengine_engine::internal",
        "use frankenengine_extension_host::internal",
        "mod franken_engine",
        "mod franken_extension_host",
    ];
    let mut violations = Vec::new();

    for rust_file in &rust_files {
        let content = fs::read_to_string(rust_file)
            .with_context(|| format!("failed to read {}", rust_file.display()))?;
        for line in content.lines() {
            let trimmed = line.trim_start();
            for pattern in internal_patterns {
                let matches_import = pattern.starts_with("use ")
                    && trimmed
                        .strip_prefix(pattern)
                        .is_some_and(matches_rust_statement_suffix);
                let matches_module = pattern.starts_with("mod ")
                    && trimmed
                        .strip_prefix(pattern)
                        .is_some_and(matches_rust_statement_suffix);
                if matches_import || matches_module {
                    violations.push(serde_json::json!({
                        "file": relative_path(root, rust_file),
                        "pattern": pattern,
                    }));
                }
            }
        }
    }

    Ok(SplitContractCheck {
        id: "SPLIT-NO-INTERNALS".to_string(),
        status: if violations.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        },
        details: serde_json::json!({
            "files_scanned": rust_files.len(),
            "violations": violations,
        }),
    })
}

fn check_governance_docs(root: &Path) -> SplitContractCheck {
    let docs = ["docs/ENGINE_SPLIT_CONTRACT.md", "docs/PRODUCT_CHARTER.md"];
    let mut doc_reports = Vec::new();
    let mut violations = Vec::new();
    for doc in docs {
        let path = root.join(doc);
        let exists = path.exists();
        if !exists {
            violations.push(serde_json::json!({
                "path": doc,
                "error": "missing",
            }));
        }
        doc_reports.push(serde_json::json!({
            "path": doc,
            "exists": exists,
        }));
    }

    let split_contract = root.join("docs/ENGINE_SPLIT_CONTRACT.md");
    if let Ok(content) = fs::read_to_string(&split_contract) {
        let content_lower = content.to_lowercase();
        for keyword in ["franken_engine", "MUST NOT", "path dependencies"] {
            if !content_lower.contains(&keyword.to_lowercase()) {
                violations.push(serde_json::json!({
                    "path": "docs/ENGINE_SPLIT_CONTRACT.md",
                    "missing_keyword": keyword,
                }));
            }
        }
    }

    SplitContractCheck {
        id: "SPLIT-GOVERNANCE".to_string(),
        status: if violations.is_empty() {
            OracleColor::Green
        } else {
            OracleColor::Red
        },
        details: serde_json::json!({
            "docs": doc_reports,
            "violations": violations,
        }),
    }
}

fn matches_rust_statement_suffix(suffix: &str) -> bool {
    suffix == ";"
        || suffix.starts_with("::")
        || suffix.chars().next().is_some_and(char::is_whitespace)
}

fn scan_limit_exceeded_check(id: &str, err: &CloseConditionScanError) -> SplitContractCheck {
    SplitContractCheck {
        id: id.to_string(),
        status: OracleColor::Red,
        details: serde_json::json!({
            "error": "close_condition_scan_limit_exceeded",
            "detail": err.to_string(),
        }),
    }
}

fn read_json_value(path: &Path) -> std::result::Result<Value, String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    serde_json::from_str(&raw).map_err(|err| format!("{}: {err}", path.display()))
}

fn get_value<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }
    Some(current)
}

fn get_u64(value: &Value, path: &[&str]) -> Option<u64> {
    get_value(value, path).and_then(Value::as_u64)
}

fn get_f64(value: &Value, path: &[&str]) -> Option<f64> {
    get_value(value, path).and_then(Value::as_f64)
}

fn get_str<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    get_value(value, path).and_then(Value::as_str)
}

fn get_bool(value: &Value, path: &[&str]) -> Option<bool> {
    get_value(value, path).and_then(Value::as_bool)
}

fn collect_files_named(
    root: &Path,
    name: &str,
) -> std::result::Result<Vec<PathBuf>, CloseConditionScanError> {
    let mut files = Vec::new();
    collect_files(root, root, &mut |path| {
        if path.file_name().and_then(|part| part.to_str()) == Some(name) {
            push_scanned_file(
                &mut files,
                path,
                MAX_CLOSE_CONDITION_CARGO_FILES,
                "cargo-manifest",
            )?;
        }
        Ok(())
    })?;
    Ok(files)
}

fn collect_rust_files(root: &Path) -> std::result::Result<Vec<PathBuf>, CloseConditionScanError> {
    let mut files = Vec::new();
    for rel in ["crates", "src"] {
        let base = root.join(rel);
        if base.exists() {
            collect_files(root, &base, &mut |path| {
                if path.extension().and_then(|part| part.to_str()) == Some("rs") {
                    push_scanned_file(
                        &mut files,
                        path,
                        MAX_CLOSE_CONDITION_SCAN_FILES,
                        "rust-source",
                    )?;
                }
                Ok(())
            })?;
        }
    }
    Ok(files)
}

fn push_scanned_file(
    files: &mut Vec<PathBuf>,
    path: &Path,
    limit: usize,
    scan_kind: &'static str,
) -> std::result::Result<(), CloseConditionScanError> {
    if files.len() >= limit {
        return Err(CloseConditionScanError::LimitExceeded {
            scan_kind,
            limit,
            path: path.display().to_string(),
        });
    }
    files.push(path.to_path_buf());
    Ok(())
}

fn collect_files(
    root: &Path,
    dir: &Path,
    visit: &mut impl FnMut(&Path) -> std::result::Result<(), CloseConditionScanError>,
) -> std::result::Result<(), CloseConditionScanError> {
    if should_skip_path(root, dir) {
        return Ok(());
    }
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let entry = entry.with_context(|| format!("failed to read entry in {}", dir.display()))?;
        let path = entry.path();
        if should_skip_path(root, &path) {
            continue;
        }
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to read file type for {}", path.display()))?;
        if file_type.is_dir() {
            collect_files(root, &path, visit)?;
        } else if file_type.is_file() {
            visit(&path)?;
        }
    }
    Ok(())
}

fn should_skip_path(root: &Path, path: &Path) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components().any(|component| {
        let part = component.as_os_str().to_string_lossy();
        matches!(
            part.as_ref(),
            "target" | ".beads" | ".git" | "artifacts" | ".rch-tmp"
        )
    })
}

fn engine_dependency_paths(content: &str, crate_name: &str) -> Vec<String> {
    let mut paths = Vec::new();

    // Parse TOML content properly instead of string scanning
    let parsed = match toml::from_str::<toml::Value>(content) {
        Ok(value) => value,
        Err(_) => return paths, // Invalid TOML, return empty
    };

    // Check dependencies sections
    let sections = ["dependencies", "dev-dependencies", "build-dependencies"];
    for section in sections {
        if let Some(deps) = parsed.get(section).and_then(|v| v.as_table())
            && let Some(dep) = deps.get(crate_name)
        {
            let path_value = match dep {
                // Handle both string and table forms:
                // crate_name = { path = "...", ... }
                toml::Value::Table(table) => table.get("path").and_then(|v| v.as_str()),
                // Simple string paths are not valid for engine dependencies
                _ => None,
            };

            if let Some(path) = path_value {
                paths.push(path.to_string());
            }
        }
    }

    paths
}

/// Validates that an engine dependency path is secure and points to an allowed location.
/// Manually validates path components to prevent traversal attacks and ensures
/// the canonical resolved path equals one of the allowed engine crate directories.
fn validate_engine_dependency_path(cargo_file: &Path, path_str: &str) -> bool {
    use std::path::{Component, Path};

    // First, validate that the path doesn't contain any traversal attempts
    let path = Path::new(path_str);

    let mut past_initial_dots = false;

    // Check each path component for traversal attempts
    for component in path.components() {
        match component {
            Component::ParentDir => {
                if past_initial_dots {
                    // Reject ".." components after normal directories to prevent internal traversal
                    return false;
                }
            }
            Component::CurDir => {
                if past_initial_dots {
                    return false;
                }
            }
            Component::Normal(_) => {
                past_initial_dots = true;
            }
            Component::Prefix(_) | Component::RootDir => {
                // Absolute paths or Windows prefixes are not allowed for dependencies
                return false;
            }
        }
    }

    // Resolve the path relative to the cargo file's directory
    let cargo_dir = cargo_file.parent().unwrap_or_else(|| Path::new("."));
    let resolved_path = cargo_dir.join(path);

    // Get the canonical path - but be careful about TOCTOU and symlink attacks
    let canonical_path = match resolved_path.canonicalize() {
        Ok(path) => path,
        Err(_) => {
            // If canonicalization fails, the path doesn't exist or is inaccessible
            // This is suspicious for a declared dependency, reject it
            return false;
        }
    };

    // Define the allowed canonical paths for engine dependencies
    // These should be absolute paths to the expected engine crate locations
    let allowed_paths = [
        "franken_engine/crates/franken-engine",
        "franken_engine/crates/franken-extension-host",
    ];

    // Check if the canonical path equals one of our allowed paths (strict equality, not suffix)
    // This prevents suffix bypass attacks like "frankenengine-engine_evil"
    let canonical_str = canonical_path.to_string_lossy();
    for allowed in &allowed_paths {
        // Use strict path component equality instead of suffix matching
        let normalized = canonical_str.replace('\\', "/");

        // Additional validation: ensure the path doesn't contain suspicious traversals
        // even after canonicalization (in case of complex symlink attacks)
        if normalized.contains("/../") || normalized.contains("/./") {
            continue;
        }

        // Check if the normalized canonical path ends with exactly the allowed path
        // with proper path separator boundaries to prevent suffix bypass
        if let Some(prefix_len) = normalized.len().checked_sub(allowed.len()) {
            let suffix = &normalized[prefix_len..];
            if suffix == *allowed
                && (prefix_len == 0 || normalized.as_bytes()[prefix_len - 1] == b'/')
            {
                return true;
            }
        }
    }

    // If we get here, the path doesn't point to an allowed engine crate
    false
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn canonical_json_value(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).expect("JSON scalar serialization should be infallible")
        }
        Value::Array(items) => {
            let rendered = items
                .iter()
                .map(canonical_json_value)
                .collect::<Vec<_>>()
                .join(",");
            format!("[{rendered}]")
        }
        Value::Object(map) => {
            let mut entries = map.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(key, _)| *key);
            let rendered = entries
                .into_iter()
                .map(|(key, value)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key)
                            .expect("JSON object key serialization should be infallible"),
                        canonical_json_value(value)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{rendered}}}")
        }
    }
}

/// The signed/tamper-evidence preimage over a receipt's canonical JSON:
/// domain separator, little-endian u64 length prefix, then the canonical
/// bytes. Public so conformance harnesses pin the EXACT production preimage
/// (bd-38iny) instead of re-implementing (and silently drifting from) it.
pub fn close_condition_receipt_signed_preimage(canonical_json: &str) -> Vec<u8> {
    let canonical_len = u64::try_from(canonical_json.len()).unwrap_or(u64::MAX);
    let mut preimage = Vec::with_capacity(
        CLOSE_CONDITION_RECEIPT_PREIMAGE_DOMAIN
            .len()
            .saturating_add(std::mem::size_of::<u64>())
            .saturating_add(canonical_json.len()),
    );
    preimage.extend_from_slice(CLOSE_CONDITION_RECEIPT_PREIMAGE_DOMAIN);
    preimage.extend_from_slice(&canonical_len.to_le_bytes());
    preimage.extend_from_slice(canonical_json.as_bytes());
    preimage
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tempfile::TempDir;

    fn successful_runtime_observations_json(elapsed_ms: u64) -> Value {
        let empty_digest = format!("sha256:{}", hex::encode(Sha256::digest([])));
        let observation = serde_json::json!({
            "stdout_digest": empty_digest,
            "stderr_digest": empty_digest,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": false,
            "stderr_truncated": false,
            "exit_code": 0,
            "termination_kind": "exited",
            "timed_out": false,
            "elapsed_ms": elapsed_ms,
        });
        serde_json::json!({
            "bun": observation.clone(),
            "franken-engine-native": observation,
        })
    }

    #[test]
    fn historical_github_actions_run_url_requires_exact_attempt_and_never_qualifies_release() {
        assert!(
            validate_historical_github_actions_run_url(
                "https://github.com/Dicklesworthstone/franken_node/actions/runs/123/attempts/2"
            )
            .is_ok()
        );
        for invalid in [
            "http://github.com/owner/repo/actions/runs/123/attempts/1",
            "https://example.com/owner/repo/actions/runs/123/attempts/1",
            "https://github.com/owner/repo/actions/runs/latest/attempts/1",
            "https://github.com/owner/repo/actions/runs/123",
        ] {
            assert!(
                validate_historical_github_actions_run_url(invalid).is_err(),
                "{invalid}"
            );
        }
        let tmp = TempDir::new().expect("temp dir");
        let err = evaluate_release_policy_linkage_with_options(
            tmp.path(),
            &CloseConditionEvalOptions {
                release_run_url: Some(
                    "https://github.com/Dicklesworthstone/franken_node/actions/runs/123/attempts/2",
                ),
                ..CloseConditionEvalOptions::default()
            },
        )
        .expect_err("GitHub Actions URL must be refused outside --historical-mode");
        assert!(err.to_string().contains("/dsr-only"));

        let hist = evaluate_release_policy_linkage_with_options(
            tmp.path(),
            &CloseConditionEvalOptions {
                historical_mode: true,
                release_run_url: Some(
                    "https://github.com/Dicklesworthstone/franken_node/actions/runs/123/attempts/2",
                ),
                ..CloseConditionEvalOptions::default()
            },
        )
        .expect("historical mode inspects legacy URL read-only");
        assert_eq!(hist.verdict, OracleColor::Red);
        assert_eq!(hist.source, HISTORICAL_GH_ACTIONS_SOURCE);
        assert!(!hist.ci_outputs_accessible);
    }

    fn corpus_totals_json(passed: u64, failed: u64, pass_rate_pct: f64) -> Value {
        // Honest fixture per the bd-ihusm gate: genuine-run provenance plus
        // per-test rows whose digest is recomputed through the PRODUCTION
        // digest function, so the declared totals re-derive and bind.
        let per_test_results: Vec<Value> = (0..passed)
            .map(|i| {
                serde_json::json!({
                    "test_id": format!("tc-pass-{i}"),
                    "api_family": "fs",
                    "band": "core",
                    "risk_band": "low",
                    "status": "pass",
                    "runtime_observations": successful_runtime_observations_json(i + 1),
                })
            })
            .chain((0..failed).map(|i| {
                serde_json::json!({
                    "test_id": format!("tc-fail-{i}"),
                    "api_family": "fs",
                    "band": "core",
                    "risk_band": "low",
                    "status": "fail",
                    "runtime_observations": successful_runtime_observations_json(i + passed + 1),
                })
            }))
            .collect();
        let result_digest = compute_compatibility_corpus_result_digest(&per_test_results);
        let runtime_versions = BTreeMap::from([
            ("bun".to_string(), "1.3.14-test".to_string()),
            (
                "franken-engine-native".to_string(),
                "0.1.0-test".to_string(),
            ),
        ]);
        let observations_digest = compute_compatibility_corpus_runtime_observations_digest(
            &per_test_results,
            COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
            &result_digest,
            "dyad",
            &runtime_versions,
        )
        .expect("fixture runtime observations digest");
        serde_json::json!({
            "corpus": {
                "corpus_version": "compat-corpus-test",
                "provenance": COMPATIBILITY_CORPUS_ONLINE_PROVENANCE,
                "result_digest": result_digest,
                "runtime_observations_schema_version": COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
                "runtime_observations_digest": observations_digest,
                "lockstep_topology": "dyad",
                "reference_runtimes": [{
                    "runtime_id": "bun",
                    "runtime_name": "bun",
                    "version": "1.3.14-test",
                    "is_reference": true,
                }],
                "product_runtime": {
                    "runtime_id": "franken-engine-native",
                    "runtime_name": "franken-engine-native",
                    "version": "0.1.0-test",
                    "is_reference": false,
                },
            },
            "thresholds": { "overall_pass_rate_min_pct": 95.0 },
            "totals": {
                "total_test_cases": passed + failed,
                "passed_test_cases": passed,
                "failed_test_cases": failed,
                "errored_test_cases": 0,
                "skipped_test_cases": 0,
                "overall_pass_rate_pct": pass_rate_pct,
            },
            "per_test_results": per_test_results,
        })
    }

    #[test]
    fn passing_corpus_refuses_timed_out_runtime_observation() {
        let mut data = corpus_totals_json(1, 0, 100.0);
        let observation = &mut data["per_test_results"][0]["runtime_observations"]["bun"];
        observation["exit_code"] = Value::Null;
        observation["termination_kind"] = serde_json::json!("timed_out");
        observation["timed_out"] = serde_json::json!(true);
        let error = validate_compatibility_corpus_runtime_observations(&data)
            .expect_err("passing timeout must fail closed");
        assert!(error.to_string().contains("cannot pass with timed-out"));
    }

    #[test]
    fn passing_corpus_refuses_divergent_runtime_observation() {
        let mut data = corpus_totals_json(1, 0, 100.0);
        data["per_test_results"][0]["runtime_observations"]["bun"]["stdout_digest"] =
            serde_json::json!(format!("sha256:{}", "1".repeat(64)));
        let error = validate_compatibility_corpus_runtime_observations(&data)
            .expect_err("passing divergence must fail closed");
        assert!(error.to_string().contains("cannot pass with divergent"));
    }

    fn triad_pass_rows(bun_digest: &str, franken_matches_node: bool) -> Vec<Value> {
        let node = successful_runtime_observations_json(1)["franken-engine-native"].clone();
        let mut bun = node.clone();
        bun["stdout_digest"] = serde_json::json!(bun_digest);
        let franken = if franken_matches_node {
            node.clone()
        } else {
            bun.clone()
        };
        vec![serde_json::json!({
            "test_id": "tc::net::0005",
            "api_family": "net",
            "band": "core",
            "risk_band": "critical",
            "status": "pass",
            "runtime_observations": {
                "bun": bun,
                "node": node,
                "franken-engine-native": franken,
            },
        })]
    }

    fn triad_runtime_versions() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("bun".to_string(), "1.3.14-test".to_string()),
            ("node".to_string(), "v22.14.0-test".to_string()),
            (
                "franken-engine-native".to_string(),
                "0.1.0-test".to_string(),
            ),
        ])
    }

    #[test]
    fn passing_triad_allows_bun_divergence_when_franken_matches_node() {
        let per_test_results = triad_pass_rows(&format!("sha256:{}", "b".repeat(64)), true);
        let result_digest = compute_compatibility_corpus_result_digest(&per_test_results);
        let observations_digest = compute_compatibility_corpus_runtime_observations_digest(
            &per_test_results,
            COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
            &result_digest,
            "triad",
            &triad_runtime_versions(),
        )
        .expect("Node-canonical bun-split must bind");
        let data = serde_json::json!({
            "corpus": {
                "result_digest": result_digest,
                "runtime_observations_schema_version": COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
                "runtime_observations_digest": observations_digest,
                "lockstep_topology": "triad",
                "reference_runtimes": [
                    {"runtime_id": "bun", "version": "1.3.14-test"},
                    {"runtime_id": "node", "version": "v22.14.0-test"}
                ],
                "product_runtime": {
                    "runtime_id": "franken-engine-native",
                    "version": "0.1.0-test"
                },
            },
            "per_test_results": per_test_results,
        });
        validate_compatibility_corpus_runtime_observations(&data)
            .expect("Node-canonical bun-split must validate");
    }

    #[test]
    fn node_canonical_observation_pass_does_not_recategorize_child_process_abort() {
        let mut matching = triad_pass_rows(&format!("sha256:{}", "b".repeat(64)), true);
        matching[0]["status"] = serde_json::json!("fail");
        assert!(
            super::observations_are_node_canonical_pass(&matching[0]),
            "franken matching node must be a Node-canonical pass even when status is still fail"
        );
        let counted = super::count_node_canonical_observation_passes(&serde_json::json!({
            "per_test_results": matching,
        }));
        assert_eq!(
            counted,
            Some(1),
            "stale fail status still counts as a Node-canonical observation pass"
        );
        assert_eq!(
            super::node_canonical_unscored_fail_ids(&serde_json::json!({
                "per_test_results": matching,
            })),
            vec!["tc::net::0005".to_string()],
            "stale Node-matching fail ids must be named without changing pass/fail"
        );
        assert_eq!(
            super::count_child_process_native_eval_aborts(&serde_json::json!({
                "per_test_results": matching,
            })),
            Some(0),
            "Node-matching net fail must not be counted as a child_process abort"
        );

        let mut abort = matching;
        abort[0]["api_family"] = serde_json::json!("child_process");
        abort[0]["runtime_observations"]["franken-engine-native"]["exit_code"] =
            serde_json::json!(1);
        abort[0]["runtime_observations"]["franken-engine-native"]["stdout_digest"] =
            serde_json::json!(format!("sha256:{}", "c".repeat(64)));
        assert!(
            !super::observations_are_node_canonical_pass(&abort[0]),
            "child_process native-eval abort must stay fail"
        );
        let abort_counted = super::count_node_canonical_observation_passes(&serde_json::json!({
            "per_test_results": abort,
        }));
        assert_eq!(
            abort_counted,
            Some(0),
            "child_process abort must not inflate node_canonical_observation_passes"
        );
        assert!(
            super::node_canonical_unscored_fail_ids(&serde_json::json!({
                "per_test_results": abort,
            }))
            .is_empty(),
            "child_process abort must not appear in node_canonical_unscored_fail_ids"
        );
        assert_eq!(
            super::count_child_process_native_eval_aborts(&serde_json::json!({
                "per_test_results": abort,
            })),
            Some(1),
            "child_process abort must stay counted as a native-eval abort, not a pass"
        );
    }

    #[test]
    fn passing_triad_refuses_when_franken_matches_only_bun() {
        let per_test_results = triad_pass_rows(&format!("sha256:{}", "b".repeat(64)), false);
        let error = compute_compatibility_corpus_runtime_observations_digest(
            &per_test_results,
            COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
            "sha256:deadbeef",
            "triad",
            &triad_runtime_versions(),
        )
        .expect_err("matching only Bun must stay fail-closed");
        assert!(
            error
                .to_string()
                .contains("unless franken matches the node reference"),
            "got {error}"
        );
    }

    #[test]
    fn runtime_observations_refuse_forged_over_cap_stream_state() {
        let mut data = corpus_totals_json(1, 0, 100.0);
        data["per_test_results"][0]["runtime_observations"]["bun"]["stdout_bytes"] =
            serde_json::json!(crate::ops::compat_corpus_run::MAX_LEG_OUTPUT_BYTES as u64 + 1);
        let error = validate_compatibility_corpus_runtime_observations(&data)
            .expect_err("over-cap stream without truncation must fail closed");
        assert!(error.to_string().contains("inconsistent stream truncation"));
    }

    #[test]
    fn runtime_observations_refuse_duplicate_test_ids() {
        let mut data = corpus_totals_json(1, 0, 100.0);
        let duplicate = data["per_test_results"][0].clone();
        data["per_test_results"]
            .as_array_mut()
            .expect("fixture per-test rows")
            .push(duplicate);
        let error = validate_compatibility_corpus_runtime_observations(&data)
            .expect_err("duplicate test ids must fail closed");
        assert!(
            error
                .to_string()
                .contains("duplicate runtime observation test_id")
        );
    }

    /// A genuine, re-derivable v2 evidence block built through the production
    /// chain API (no hand-written hashes) — the only accepted schema after
    /// bd-qr5i2.4 retired v1 declared-summary acceptance.
    fn valid_proof_carrying_effects_json() -> Value {
        use crate::runtime::effect_receipt::{EffectKind, EffectReceipt, EffectReceiptChain};
        use crate::storage::cas::content_hash;

        let mut chain = EffectReceiptChain::new();
        for (seq, kind) in [
            (0_u64, EffectKind::FsRead),
            (1, EffectKind::FsWrite),
            (2, EffectKind::HttpRequest),
        ] {
            let receipt = EffectReceipt::allowed(
                seq,
                "close-condition-inline-tests",
                kind,
                "cap-l1-acceptance",
                content_hash(b"pre-state"),
                content_hash(b"args"),
                content_hash(b"result"),
                content_hash(b"post-state"),
                1_774_000_000_000,
            );
            chain.append(receipt).expect("append acceptance receipt");
        }
        serde_json::json!({
            "schema_version": crate::schema_versions::L1_PROOF_CARRYING_EFFECTS_V2,
            "required_subjects": ["fs.read", "fs.write", "http.request"],
            "verified_subjects": ["fs.read", "fs.write", "http.request"],
            "effect_receipts_verified": 3,
            "invalid_receipts": 0,
            "receipt_chain_verified": true,
            "receipt_chain_entries": chain.entries(),
        })
    }

    fn corpus_with_valid_proof(passed: u64, failed: u64, pass_rate_pct: f64) -> Value {
        let mut data = corpus_totals_json(passed, failed, pass_rate_pct);
        data["proof_carrying_effects"] = valid_proof_carrying_effects_json();
        data
    }

    #[test]
    fn valid_proof_carrying_effects_evidence_yields_no_findings() {
        let data = corpus_with_valid_proof(100, 0, 100.0);
        assert!(validate_l1_proof_carrying_effects(&data).is_empty());
    }

    #[test]
    fn proof_carrying_effects_missing_evidence_fails_closed() {
        let data = corpus_totals_json(100, 0, 100.0);
        let findings = validate_l1_proof_carrying_effects(&data);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].contains("evidence missing"), "{findings:?}");
    }

    #[test]
    fn proof_carrying_effects_non_object_evidence_fails_closed() {
        let mut data = corpus_totals_json(100, 0, 100.0);
        data["proof_carrying_effects"] = serde_json::json!("trust me");
        let findings = validate_l1_proof_carrying_effects(&data);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].contains("must be an object"), "{findings:?}");
    }

    /// bd-qr5i2.4: v1 (and any other non-v2 schema) is refused outright —
    /// the declared-summary acceptance path is retired.
    #[test]
    fn proof_carrying_effects_retired_or_missing_schema_version_fails_closed() {
        for tamper in [
            Some(serde_json::json!(
                "franken-node/l1-proof-carrying-effects/v1"
            )),
            Some(serde_json::json!(
                "franken-node/l1-proof-carrying-effects/v0"
            )),
            None,
        ] {
            let mut data = corpus_with_valid_proof(100, 0, 100.0);
            let proof = data["proof_carrying_effects"].as_object_mut().unwrap();
            match tamper {
                Some(version) => {
                    proof.insert("schema_version".to_string(), version);
                }
                None => {
                    proof.remove("schema_version");
                }
            }
            let findings = validate_l1_proof_carrying_effects(&data);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(findings[0].contains("is unsupported"), "{findings:?}");
        }
    }

    /// Understating verified_subjects no longer slips through as a plain
    /// subject gap: the declared set disagrees with the re-derived one.
    #[test]
    fn proof_carrying_effects_declared_subject_mismatch_fails_closed() {
        for missing in REQUIRED_L1_PROOF_CARRYING_EFFECT_SUBJECTS {
            let mut data = corpus_with_valid_proof(100, 0, 100.0);
            let subjects = REQUIRED_L1_PROOF_CARRYING_EFFECT_SUBJECTS
                .iter()
                .filter(|subject| subject != &missing)
                .collect::<Vec<_>>();
            data["proof_carrying_effects"]["verified_subjects"] = serde_json::json!(subjects);
            let findings = validate_l1_proof_carrying_effects(&data);
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.contains("do not match re-derived")),
                "{findings:?}"
            );
        }
    }

    /// A declared count that disagrees with the re-derived count (inflated,
    /// deflated, or missing) fails closed as a mismatch.
    #[test]
    fn proof_carrying_effects_declared_count_mismatch_fails_closed() {
        for tamper in [Some(serde_json::json!(2)), Some(serde_json::json!(4)), None] {
            let mut data = corpus_with_valid_proof(100, 0, 100.0);
            let proof = data["proof_carrying_effects"].as_object_mut().unwrap();
            match tamper {
                Some(count) => {
                    proof.insert("effect_receipts_verified".to_string(), count);
                }
                None => {
                    proof.remove("effect_receipts_verified");
                }
            }
            let findings = validate_l1_proof_carrying_effects(&data);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(
                findings[0].contains("effect_receipts_verified")
                    && findings[0].contains("does not match re-derived"),
                "{findings:?}"
            );
        }
    }

    /// Declared invalid_receipts must equal the re-derived value (0 for a
    /// genuine chain); a nonzero or missing declaration is a mismatch.
    #[test]
    fn proof_carrying_effects_declared_invalid_mismatch_fails_closed() {
        for tamper in [Some(serde_json::json!(1)), None] {
            let mut data = corpus_with_valid_proof(100, 0, 100.0);
            let proof = data["proof_carrying_effects"].as_object_mut().unwrap();
            match tamper {
                Some(count) => {
                    proof.insert("invalid_receipts".to_string(), count);
                }
                None => {
                    proof.remove("invalid_receipts");
                }
            }
            let findings = validate_l1_proof_carrying_effects(&data);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(
                findings[0].contains("invalid_receipts")
                    && findings[0].contains("does not match re-derived"),
                "{findings:?}"
            );
        }
    }

    /// Declaring the chain unverified (or omitting the flag) while the
    /// embedded chain actually re-derives is itself a mismatch — the
    /// declared summary must be honest in both directions.
    #[test]
    fn proof_carrying_effects_declared_chain_flag_mismatch_fails_closed() {
        for tamper in [Some(serde_json::json!(false)), None] {
            let mut data = corpus_with_valid_proof(100, 0, 100.0);
            let proof = data["proof_carrying_effects"].as_object_mut().unwrap();
            match tamper {
                Some(flag) => {
                    proof.insert("receipt_chain_verified".to_string(), flag);
                }
                None => {
                    proof.remove("receipt_chain_verified");
                }
            }
            let findings = validate_l1_proof_carrying_effects(&data);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(
                findings[0].contains("receipt_chain_verified")
                    && findings[0].contains("does not match re-derived"),
                "{findings:?}"
            );
        }
    }

    /// Tampering with an embedded entry breaks re-derivation: the chain
    /// finding plus the now-dishonest declared flag both fail closed.
    #[test]
    fn proof_carrying_effects_tampered_entry_fails_rederivation() {
        let mut data = corpus_with_valid_proof(100, 0, 100.0);
        data["proof_carrying_effects"]["receipt_chain_entries"][1]["receipt"]["trace_id"] =
            serde_json::json!("rewritten-history");
        let findings = validate_l1_proof_carrying_effects(&data);
        assert!(
            findings
                .iter()
                .any(|finding| finding.contains("failed re-derivation")),
            "{findings:?}"
        );
    }

    fn write_corpus_fixture(root: &Path, data: &Value) {
        let path = root.join(COMPATIBILITY_CORPUS_RESULTS_PATH);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(data).unwrap()).unwrap();
        write_public_corpus_pass_fixture(root, data);
    }

    fn write_public_corpus_pass_fixture(root: &Path, data: &Value) {
        let pass_rate = get_f64(data, &["totals", "overall_pass_rate_pct"]).unwrap_or(0.0);
        let required = get_f64(data, &["thresholds", "overall_pass_rate_min_pct"]).unwrap_or(95.0);
        let verdict = if pass_rate >= required {
            "GREEN"
        } else {
            "RED"
        };
        let artifact = serde_json::json!({
            "gate": "compat_corpus_pass_gate",
            "verdict": verdict,
            "timestamp": "2026-08-20T00:00:00Z",
            "owner_track": "10.2",
            "metric": {
                "name": "targeted_compatibility_corpus_pass_rate",
                "target_pct": required,
                "observed_pct": pass_rate,
                "passed": pass_rate >= required,
            },
            "notes": [],
        });
        let path = root.join(PUBLIC_CORPUS_PASS_PATH);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&artifact).unwrap()).unwrap();
    }

    /// A lockstep verdict block whose embedded report is built through the
    /// REAL oracle API — internally consistent by construction, so the
    /// gate's re-derivation accepts it and every tamper test can start from
    /// a known-green baseline.
    fn valid_lockstep_verdict_json() -> Value {
        use crate::runtime::nversion_oracle::{BoundaryScope, RuntimeEntry, RuntimeOracle};

        let mut oracle = RuntimeOracle::new("l1-lockstep:close-condition-inline", 100);
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: "bun".to_string(),
                runtime_name: "bun".to_string(),
                version: "1.0-test".to_string(),
                is_reference: true,
            })
            .unwrap();
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: "franken-engine-native".to_string(),
                runtime_name: "franken-engine-native".to_string(),
                version: "0.1-test".to_string(),
                is_reference: false,
            })
            .unwrap();
        let mut outputs = std::collections::BTreeMap::new();
        outputs.insert("bun".to_string(), b"l1-lockstep:ok\n".to_vec());
        outputs.insert(
            "franken-engine-native".to_string(),
            b"l1-lockstep:ok\n".to_vec(),
        );
        oracle
            .run_cross_check(
                "l1-lockstep:close-condition-inline:check-0",
                BoundaryScope::IO,
                b"guest-src",
                &outputs,
            )
            .unwrap();
        let report = oracle.generate_report(1_774_000_000);
        serde_json::json!({
            "schema_version": crate::schema_versions::L1_LOCKSTEP_VERDICT_V1,
            "trace_id": report.trace_id,
            "produced_at": "2026-07-10T00:00:00+00:00",
            "producer": "close-condition-inline-tests",
            "guest_program_content_hash":
                crate::storage::cas::content_hash(b"guest-src").as_str(),
            "runtimes": report.runtimes.keys().cloned().collect::<Vec<_>>(),
            "oracle_verdict": report.verdict.label(),
            "checks_total": report.checks.len(),
            "divergence_count": report.divergences.len(),
            "report": report,
        })
    }

    /// A DIVERGED lockstep block (still internally consistent: declared
    /// summary matches the derived one) — must fail the gate's L1 bar.
    fn diverged_lockstep_verdict_json() -> Value {
        use crate::runtime::nversion_oracle::{
            BoundaryScope, RiskTier, RuntimeEntry, RuntimeOracle,
        };

        let mut oracle = RuntimeOracle::new("l1-lockstep:close-condition-diverged", 100);
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: "bun".to_string(),
                runtime_name: "bun".to_string(),
                version: "1.0-test".to_string(),
                is_reference: true,
            })
            .unwrap();
        oracle
            .register_runtime(RuntimeEntry {
                runtime_id: "franken-engine-native".to_string(),
                runtime_name: "franken-engine-native".to_string(),
                version: "0.1-test".to_string(),
                is_reference: false,
            })
            .unwrap();
        let mut outputs = std::collections::BTreeMap::new();
        outputs.insert("bun".to_string(), b"left\n".to_vec());
        outputs.insert("franken-engine-native".to_string(), b"right\n".to_vec());
        let check = oracle
            .run_cross_check(
                "l1-lockstep:close-condition-diverged:check-0",
                BoundaryScope::IO,
                b"guest-src",
                &outputs,
            )
            .unwrap();
        assert!(check.outcome.is_some());
        oracle.classify_divergence(
            "l1-lockstep:close-condition-diverged:div-0",
            "l1-lockstep:close-condition-diverged:check-0",
            BoundaryScope::IO,
            RiskTier::High,
            &outputs,
        );
        let report = oracle.generate_report(1_774_000_000);
        serde_json::json!({
            "schema_version": crate::schema_versions::L1_LOCKSTEP_VERDICT_V1,
            "trace_id": report.trace_id,
            "produced_at": "2026-07-10T00:00:00+00:00",
            "producer": "close-condition-inline-tests",
            "guest_program_content_hash":
                crate::storage::cas::content_hash(b"guest-src").as_str(),
            "runtimes": report.runtimes.keys().cloned().collect::<Vec<_>>(),
            "oracle_verdict": report.verdict.label(),
            "checks_total": report.checks.len(),
            "divergence_count": report.divergences.len(),
            "report": report,
        })
    }

    /// Write an L1 product verdict artifact fixture whose
    /// `proof_carrying_effects` copy is taken from the corpus fixture (so
    /// the cross-file binding holds by construction).
    fn write_l1_verdict_fixture(root: &Path, corpus_data: &Value, lockstep: Value) {
        let mut evidence = serde_json::Map::new();
        if let Some(proof) = corpus_data.get(L1_PROOF_CARRYING_EFFECTS_PATH) {
            evidence.insert(L1_PROOF_CARRYING_EFFECTS_PATH.to_string(), proof.clone());
        }
        evidence.insert(
            crate::ops::proof_carrying_evidence::LOCKSTEP_VERDICT_KEY.to_string(),
            lockstep,
        );
        let pass_rate = get_f64(corpus_data, &["totals", "overall_pass_rate_pct"]).unwrap_or(0.0);
        let required =
            get_f64(corpus_data, &["thresholds", "overall_pass_rate_min_pct"]).unwrap_or(95.0);
        let verdict = if pass_rate >= required {
            "GREEN"
        } else {
            "RED"
        };
        let artifact = serde_json::json!({
            "dimension": "l1_product",
            "verdict": verdict,
            "owner_track": "10.2",
            "timestamp": "2026-07-10T00:00:00+00:00",
            "evidence": Value::Object(evidence),
        });
        let path = root.join(L1_PRODUCT_VERDICT_PATH);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&artifact).unwrap()).unwrap();
    }

    /// Convenience: write both L1 gate inputs in their bound-together form.
    fn write_bound_l1_fixtures(root: &Path, corpus_data: &Value) {
        write_corpus_fixture(root, corpus_data);
        write_l1_verdict_fixture(root, corpus_data, valid_lockstep_verdict_json());
    }

    /// The acceptance-bar conjunction at the L1 unit level: GREEN iff
    /// parity passes AND proof-carrying evidence verifies; each arm missing
    /// independently forces RED (fail-closed), as does both missing.
    #[test]
    fn l1_oracle_verdict_is_conjunction_of_parity_and_proof() {
        // All legs satisfied (parity + proof + verdict artifact with a real
        // lockstep verdict, bound together) => GREEN.
        let temp = TempDir::new().unwrap();
        write_bound_l1_fixtures(temp.path(), &corpus_with_valid_proof(100, 0, 100.0));
        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Green, "{oracle:?}");
        assert!(oracle.blocking_findings.is_empty(), "{oracle:?}");

        // Parity GREEN but unproven => FAIL-CLOSED.
        let temp = TempDir::new().unwrap();
        write_bound_l1_fixtures(temp.path(), &corpus_totals_json(100, 0, 100.0));
        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("proof-carrying")),
            "{oracle:?}"
        );

        // Proven but parity RED => FAIL-CLOSED.
        let temp = TempDir::new().unwrap();
        write_bound_l1_fixtures(temp.path(), &corpus_with_valid_proof(90, 10, 90.0));
        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("pass rate")),
            "{oracle:?}"
        );
        assert!(
            !oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("proof-carrying")),
            "proof leg should be clean in this arm: {oracle:?}"
        );

        // Both legs missing => FAIL-CLOSED with findings from both legs.
        let temp = TempDir::new().unwrap();
        write_bound_l1_fixtures(temp.path(), &corpus_totals_json(0, 0, 0.0));
        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("zero test cases")),
            "{oracle:?}"
        );
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("proof-carrying")),
            "{oracle:?}"
        );
    }

    // ── bd-ry7d1: the L1 verdict artifact + lockstep leg + binding ──

    /// The L1 leg fails closed when the verdict artifact the Python gate
    /// reads is absent — the two gates must consume the same input set.
    #[test]
    fn l1_fails_closed_without_verdict_artifact() {
        let temp = TempDir::new().unwrap();
        write_corpus_fixture(temp.path(), &corpus_with_valid_proof(100, 0, 100.0));
        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("L1 verdict artifact unreadable")),
            "{oracle:?}"
        );
    }

    #[test]
    fn l1_fails_closed_when_verdict_artifact_declares_green_below_corpus_floor() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(50, 50, 50.0);
        write_corpus_fixture(temp.path(), &corpus);
        write_l1_verdict_fixture(temp.path(), &corpus, valid_lockstep_verdict_json());
        let path = temp.path().join(L1_PRODUCT_VERDICT_PATH);
        let mut artifact: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        artifact["verdict"] = serde_json::json!("GREEN");
        std::fs::write(&path, serde_json::to_string_pretty(&artifact).unwrap()).unwrap();

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding
                    .contains("declares GREEN while compatibility corpus pass rate")),
            "{oracle:?}"
        );
    }

    #[test]
    fn l1_fails_closed_when_public_corpus_pass_is_pending_backfill() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(50, 50, 50.0);
        write_bound_l1_fixtures(temp.path(), &corpus);
        let path = temp.path().join(PUBLIC_CORPUS_PASS_PATH);
        let pending = serde_json::json!({
            "gate": "compat_corpus_pass_gate",
            "verdict": "pending",
            "metric": { "observed_pct": null, "target_pct": 95.0 },
            "notes": ["Backfilled 2026-05-21 from the reality-check bridge plan."],
        });
        std::fs::write(&path, serde_json::to_string_pretty(&pending).unwrap()).unwrap();

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("pending")),
            "{oracle:?}"
        );
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("backfill")),
            "{oracle:?}"
        );
    }

    #[test]
    fn l1_fails_closed_when_lockstep_verdict_missing() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(100, 0, 100.0);
        write_corpus_fixture(temp.path(), &corpus);
        let artifact = serde_json::json!({
            "verdict": "GREEN",
            "evidence": {
                L1_PROOF_CARRYING_EFFECTS_PATH: corpus[L1_PROOF_CARRYING_EFFECTS_PATH].clone(),
            },
        });
        let path = temp.path().join(L1_PRODUCT_VERDICT_PATH);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&artifact).unwrap()).unwrap();

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("lockstep_verdict missing")),
            "{oracle:?}"
        );
    }

    /// A genuinely diverged oracle run (built through the real oracle API,
    /// declared summary honest) still fails the L1 bar: divergences,
    /// non-Agree check, and non-pass verdict each produce findings.
    #[test]
    fn l1_fails_closed_on_diverged_lockstep_report() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(100, 0, 100.0);
        write_corpus_fixture(temp.path(), &corpus);
        write_l1_verdict_fixture(temp.path(), &corpus, diverged_lockstep_verdict_json());

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        for needle in ["diverged across runtimes", "divergence(s)", "not pass"] {
            assert!(
                oracle
                    .blocking_findings
                    .iter()
                    .any(|finding| finding.contains(needle)),
                "expected finding containing {needle:?}: {oracle:?}"
            );
        }
    }

    /// A tampered declaration (report says pass, block claims something
    /// else — or vice versa) is caught by the declared↔derived cross-check.
    #[test]
    fn l1_fails_closed_on_declared_lockstep_mismatch() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(100, 0, 100.0);
        write_corpus_fixture(temp.path(), &corpus);
        let mut lockstep = valid_lockstep_verdict_json();
        lockstep["oracle_verdict"] = serde_json::json!("block_release");
        write_l1_verdict_fixture(temp.path(), &corpus, lockstep);

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("declared oracle_verdict")
                    && finding.contains("does not match re-derived")),
            "{oracle:?}"
        );
    }

    /// Two legs claiming the SAME executor cannot fake a cross-check. The
    /// oracle API itself refuses same-fingerprint registration
    /// (ERR_NVO_FINGERPRINT_COLLISION), so a self-agreeing report can only
    /// arrive as a hand-crafted artifact — exactly what the gate's
    /// re-derivation must catch, since the artifact JSON is
    /// attacker-controllable.
    #[test]
    fn l1_fails_closed_on_lockstep_self_agreement() {
        let mut lockstep = valid_lockstep_verdict_json();
        lockstep["report"]["runtimes"]["franken-engine-native"]["runtime_name"] =
            serde_json::json!("bun");

        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(100, 0, 100.0);
        write_corpus_fixture(temp.path(), &corpus);
        write_l1_verdict_fixture(temp.path(), &corpus, lockstep);

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("self-agreement")),
            "{oracle:?}"
        );
    }

    /// The cross-file binding: the verdict artifact's proof-carrying block
    /// must be value-identical to the corpus-results copy.
    #[test]
    fn l1_fails_closed_when_proof_copies_drift() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(100, 0, 100.0);
        write_corpus_fixture(temp.path(), &corpus);
        let mut drifted = corpus.clone();
        drifted["proof_carrying_effects"]["produced_at"] = serde_json::json!("2020-01-01");
        write_l1_verdict_fixture(temp.path(), &drifted, valid_lockstep_verdict_json());

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("does not match the corpus-results copy")),
            "{oracle:?}"
        );
    }

    /// Unsupported lockstep schema versions are refused outright.
    #[test]
    fn l1_fails_closed_on_unsupported_lockstep_schema() {
        let temp = TempDir::new().unwrap();
        let corpus = corpus_with_valid_proof(100, 0, 100.0);
        write_corpus_fixture(temp.path(), &corpus);
        let mut lockstep = valid_lockstep_verdict_json();
        lockstep["schema_version"] = serde_json::json!("franken-node/l1-lockstep-verdict/v0");
        write_l1_verdict_fixture(temp.path(), &corpus, lockstep);

        let oracle = evaluate_l1_product_oracle(temp.path(), false);
        assert_eq!(oracle.verdict, OracleColor::Red, "{oracle:?}");
        assert!(
            oracle
                .blocking_findings
                .iter()
                .any(|finding| finding.contains("schema_version")
                    && finding.contains("is unsupported")),
            "{oracle:?}"
        );
    }

    fn test_receipt(
        l1_verdict: OracleColor,
        l1_findings: Vec<String>,
        composite_verdict: OracleColor,
        failing_dimensions: Vec<String>,
    ) -> CloseConditionReceipt {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        let verifying_key = signing_key.verifying_key();
        CloseConditionReceipt {
            core: CloseConditionReceiptCore {
                schema_version: "oracle-close-condition-receipt/v1".to_string(),
                receipt_path: CLOSE_CONDITION_RECEIPT_PATH.to_string(),
                generated_at_utc: "2026-07-04T00:00:00Z".to_string(),
                source_revision: None,
                l1_product_oracle: L1ProductOracle {
                    verdict: l1_verdict,
                    source_path: COMPATIBILITY_CORPUS_RESULTS_PATH.to_string(),
                    corpus_version: Some("compat-corpus-test".to_string()),
                    corpus_provenance: Some(COMPATIBILITY_CORPUS_ONLINE_PROVENANCE.to_string()),
                    total_test_cases: 100,
                    passed_test_cases: 100,
                    failed_test_cases: 0,
                    errored_test_cases: 0,
                    skipped_test_cases: 0,
                    pass_rate_pct: 100.0,
                    required_pass_rate_pct: 95.0,
                    blocking_findings: l1_findings,
                    node_canonical_observation_passes: None,
                    node_canonical_unscored_fail_ids: Vec::new(),
                    child_process_native_eval_aborts: None,
                },
                l2_engine_boundary_oracle: L2EngineBoundaryOracle {
                    verdict: OracleColor::Green,
                    source: "engine_split_contract_check".to_string(),
                    contract_ref: "docs/ENGINE_SPLIT_CONTRACT.md".to_string(),
                    checks: Vec::new(),
                    summary: SplitContractSummary {
                        total_checks: 0,
                        passing_checks: 0,
                        failing_checks: 0,
                    },
                    blocking_findings: Vec::new(),
                },
                release_policy_linkage: ReleasePolicyLinkage {
                    verdict: OracleColor::Green,
                    source: "ci_gate_output".to_string(),
                    ci_outputs_accessible: true,
                    ci_output_ref: Some(SECTION_10N_GATE_VERDICT_PATH.to_string()),
                    consumed_oracles: vec![
                        "L1_product_oracle".to_string(),
                        "L2_engine_boundary_oracle".to_string(),
                    ],
                    blocking_findings: Vec::new(),
                    dsr_linkage: None,
                },
                composite_verdict,
                failing_dimensions,
            },
            tamper_evidence: TamperEvidence {
                algorithm: "SHA-256".to_string(),
                canonicalization: "lexicographically-sorted-json-keys/no-whitespace".to_string(),
                hash_scope: "close_condition_receipt_v1_len_prefixed_core".to_string(),
                sha256: "sha256:unused-in-log-render".to_string(),
                signature: CloseConditionReceiptSignature {
                    algorithm: "ed25519".to_string(),
                    public_key_hex: hex::encode(verifying_key.to_bytes()),
                    key_id: "test-key".to_string(),
                    key_source: "test".to_string(),
                    signing_identity: "oracle-close-condition".to_string(),
                    trust_scope: "oracle_close_condition".to_string(),
                    signed_payload_sha256: "unused".to_string(),
                    signature_hex: "unused".to_string(),
                },
            },
        }
    }

    fn parse_jsonl(rendered: &str) -> Vec<Value> {
        rendered
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn acceptance_gate_structured_logs_pass_emits_evaluated_then_pass() {
        let receipt = test_receipt(
            OracleColor::Green,
            Vec::new(),
            OracleColor::Green,
            Vec::new(),
        );
        let rendered =
            render_close_condition_structured_logs_jsonl(&receipt, "trace-accept-pass").unwrap();
        let lines = parse_jsonl(&rendered);
        assert_eq!(lines.len(), 2, "{rendered}");
        assert_eq!(
            lines[0]["event_code"],
            event_codes::ACCEPTANCE_GATE_EVALUATED
        );
        assert_eq!(lines[1]["event_code"], event_codes::ACCEPTANCE_GATE_PASS);
        assert_eq!(lines[1]["level"], "info");
        for line in &lines {
            assert_eq!(line["trace_id"], "trace-accept-pass");
            assert_eq!(line["surface"], "CLI-DOCTOR-CLOSE-CONDITION");
        }
    }

    #[test]
    fn acceptance_gate_structured_logs_fail_closed_emits_findings() {
        let receipt = test_receipt(
            OracleColor::Red,
            vec![
                "proof-carrying host-effect evidence missing at proof_carrying_effects".to_string(),
                "compatibility corpus pass rate 90.00% is below required 95.00%".to_string(),
            ],
            OracleColor::Red,
            vec!["L1_product_oracle".to_string()],
        );
        let rendered =
            render_close_condition_structured_logs_jsonl(&receipt, "trace-accept-fail").unwrap();
        let lines = parse_jsonl(&rendered);
        assert_eq!(lines.len(), 4, "{rendered}");
        assert_eq!(
            lines[0]["event_code"],
            event_codes::ACCEPTANCE_GATE_EVALUATED
        );
        assert_eq!(
            lines[1]["event_code"],
            event_codes::ACCEPTANCE_GATE_FAIL_CLOSED
        );
        assert_eq!(lines[1]["level"], "error");
        assert!(
            lines[1]["message"]
                .as_str()
                .unwrap()
                .contains("L1_product_oracle"),
            "{rendered}"
        );
        for finding_line in &lines[2..] {
            assert_eq!(
                finding_line["event_code"],
                event_codes::ACCEPTANCE_GATE_BLOCKING_FINDING
            );
            assert_eq!(finding_line["level"], "error");
        }
        assert!(
            lines[2]["message"]
                .as_str()
                .unwrap()
                .contains("proof-carrying"),
            "{rendered}"
        );
        assert!(
            lines[3]["message"].as_str().unwrap().contains("pass rate"),
            "{rendered}"
        );
    }

    #[test]
    fn test_engine_dependency_paths_proper_toml_parsing() {
        // Test that we properly parse TOML instead of using string scanning
        let content = r#"
[dependencies]
frankenengine-engine = { path = "../franken_engine/crates/franken-engine", version = "0.1.0" }
some-other-crate = "1.0.0"

[dev-dependencies]
frankenengine-extension-host = { path = "../franken_engine/crates/franken-extension-host" }
"#;

        let paths = engine_dependency_paths(content, "frankenengine-engine");
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], "../franken_engine/crates/franken-engine");

        let paths = engine_dependency_paths(content, "frankenengine-extension-host");
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], "../franken_engine/crates/franken-extension-host");

        // Should not find non-existent crates
        let paths = engine_dependency_paths(content, "non-existent-crate");
        assert_eq!(paths.len(), 0);
    }

    #[test]
    fn test_validate_engine_dependency_path_rejects_traversal_attacks() {
        let temp_dir = TempDir::new().unwrap();
        let cargo_file = temp_dir.path().join("Cargo.toml");
        std::fs::write(&cargo_file, "").unwrap();

        // BD-3K70D regression tests: path traversal attacks that should be rejected

        // Attack 1: "../../../franken_engine/crates/../../evil" - escapes and re-enters
        let malicious_path = "../../../franken_engine/crates/../../evil";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject path traversal attack: {}",
            malicious_path
        );

        // Attack 2: "../../../../evil" - attempts to escape entirely
        let malicious_path = "../../../../evil";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject path traversal attack: {}",
            malicious_path
        );

        // Attack 3: "./../../franken_engine/crates/../../../etc/passwd" - mixed traversal
        let malicious_path = "./../../franken_engine/crates/../../../etc/passwd";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject path traversal attack: {}",
            malicious_path
        );

        // Attack 4: Absolute paths should be rejected
        let malicious_path = "/franken_engine/crates/franken-engine";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject absolute path: {}",
            malicious_path
        );

        // Attack 5: Windows absolute paths should be rejected
        let malicious_path = "C:\\franken_engine\\crates\\franken-engine";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject Windows absolute path: {}",
            malicious_path
        );
    }

    #[test]
    fn test_validate_engine_dependency_path_rejects_substring_lookalikes() {
        let temp_dir = TempDir::new().unwrap();
        let cargo_file = temp_dir.path().join("Cargo.toml");
        std::fs::write(&cargo_file, "").unwrap();

        // BD-3K70D regression tests: substring look-alikes that should be rejected

        // Attack 6: "/not_franken_engine/crates_imposter/" - contains target substrings but wrong location
        let malicious_path = "../not_franken_engine/crates_imposter/franken-engine";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject substring look-alike: {}",
            malicious_path
        );

        // Attack 7: "franken_engine_crates" - looks similar but missing separator
        let malicious_path = "../franken_engine_crates/franken-engine";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject substring look-alike: {}",
            malicious_path
        );

        // Attack 8: "some_franken_engine/crates/" - contains target but with prefix
        let malicious_path = "../some_franken_engine/crates/franken-engine";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject substring look-alike with prefix: {}",
            malicious_path
        );

        // Attack 9: "franken_engine/crates_but_not_really/" - starts right but ends wrong
        let malicious_path = "../franken_engine/crates_but_not_really/franken-engine";
        assert!(
            !validate_engine_dependency_path(&cargo_file, malicious_path),
            "Should reject substring look-alike with suffix: {}",
            malicious_path
        );
    }

    #[test]
    fn test_validate_engine_dependency_path_allows_legitimate_paths() {
        // Create a temporary directory structure that simulates the expected layout
        let temp_dir = TempDir::new().unwrap();
        let cargo_file = temp_dir.path().join("test_crate").join("Cargo.toml");
        std::fs::create_dir_all(cargo_file.parent().unwrap()).unwrap();
        std::fs::write(&cargo_file, "").unwrap();

        // Create the expected franken_engine directory structure
        let franken_engine_dir = temp_dir.path().join("franken_engine").join("crates");
        std::fs::create_dir_all(&franken_engine_dir.join("franken-engine")).unwrap();
        std::fs::create_dir_all(&franken_engine_dir.join("franken-extension-host")).unwrap();

        // These legitimate paths should be allowed
        let legitimate_paths = [
            "../franken_engine/crates/franken-engine",
            "../franken_engine/crates/franken-extension-host",
        ];

        for legitimate_path in &legitimate_paths {
            assert!(
                validate_engine_dependency_path(&cargo_file, legitimate_path),
                "Should allow legitimate path: {}",
                legitimate_path
            );
        }
    }

    #[test]
    fn test_validate_engine_dependency_path_rejects_nonexistent_paths() {
        let temp_dir = TempDir::new().unwrap();
        let cargo_file = temp_dir.path().join("Cargo.toml");
        std::fs::write(&cargo_file, "").unwrap();

        // Paths that don't exist should be rejected (canonicalization will fail)
        let nonexistent_paths = [
            "../this/does/not/exist",
            "../franken_engine/crates/nonexistent-crate",
            "definitely/not/a/real/path",
        ];

        for nonexistent_path in &nonexistent_paths {
            assert!(
                !validate_engine_dependency_path(&cargo_file, nonexistent_path),
                "Should reject nonexistent path: {}",
                nonexistent_path
            );
        }
    }

    #[test]
    fn test_suffix_bypass_attack_bd_3iey5_regression() {
        // BD-3IEY5: Suffix bypass attack regression tests
        // Ensure paths with malicious suffixes are rejected even if they contain the allowed path as a suffix

        let temp_dir = TempDir::new().unwrap();
        let cargo_file = temp_dir.path().join("test_crate").join("Cargo.toml");
        std::fs::create_dir_all(cargo_file.parent().unwrap()).unwrap();
        std::fs::write(&cargo_file, "").unwrap();

        // Create legitimate engine directories
        let franken_engine_dir = temp_dir.path().join("franken_engine").join("crates");
        std::fs::create_dir_all(&franken_engine_dir.join("franken-engine")).unwrap();
        std::fs::create_dir_all(&franken_engine_dir.join("franken-extension-host")).unwrap();

        // Create malicious directories that contain the allowed path as a suffix
        std::fs::create_dir_all(&franken_engine_dir.join("franken-engine_evil")).unwrap();
        std::fs::create_dir_all(&franken_engine_dir.join("prefix_franken-engine")).unwrap();

        // Test 1: Legitimate path should pass
        assert!(
            validate_engine_dependency_path(&cargo_file, "../franken_engine/crates/franken-engine"),
            "Legitimate path should be allowed"
        );

        // Test 2: franken-engine_evil should be rejected (suffix bypass attack)
        assert!(
            !validate_engine_dependency_path(
                &cargo_file,
                "../franken_engine/crates/franken-engine_evil"
            ),
            "Should reject suffix bypass attack: franken-engine_evil"
        );

        // Test 3: prefix_franken-engine should be rejected (suffix bypass attack)
        assert!(
            !validate_engine_dependency_path(
                &cargo_file,
                "../franken_engine/crates/prefix_franken-engine"
            ),
            "Should reject suffix bypass attack: prefix_franken-engine"
        );

        // Test 4: Create traversal path that canonicalizes to legitimate location but has traversal
        // This tests that even after canonicalization, we still reject paths with traversal components
        let traversal_dir = temp_dir
            .path()
            .join("franken_engine")
            .join("crates")
            .join("dummy");
        std::fs::create_dir_all(&traversal_dir).unwrap();

        // This path: "../franken_engine/crates/dummy/../franken-engine"
        // Would canonicalize to the legitimate path but should be rejected due to traversal
        assert!(
            !validate_engine_dependency_path(
                &cargo_file,
                "../franken_engine/crates/dummy/../franken-engine"
            ),
            "Should reject path with traversal components even if it canonicalizes correctly"
        );

        // Test 5: Path that looks like "franken_engine/../../../etc" - should be rejected due to traversal
        // We don't need to create this path since the traversal check will reject it before canonicalization
        assert!(
            !validate_engine_dependency_path(&cargo_file, "../franken_engine/../../../etc"),
            "Should reject traversal attack attempting to escape to /etc"
        );

        // Test 6: Legitimate extension host should still work
        assert!(
            validate_engine_dependency_path(
                &cargo_file,
                "../franken_engine/crates/franken-extension-host"
            ),
            "Legitimate extension host path should be allowed"
        );
    }

    #[test]
    fn l1_close_condition_enforces_declared_band_and_family_floors() {
        let mut rows = Vec::new();
        // 100 core rows: 98 pass / 2 fail => 98.00% (< 99.00% core floor)
        for idx in 0..100 {
            rows.push(serde_json::json!({
                "test_id": format!("tc::fs::{idx:04}"),
                "api_family": "fs",
                "band": "core",
                "risk_band": "critical",
                "status": if idx < 98 { "pass" } else { "fail" },
            }));
        }
        // 10 edge rows: 10 pass (100% >= 90%)
        for idx in 0..10 {
            rows.push(serde_json::json!({
                "test_id": format!("tc::url::{idx:04}"),
                "api_family": "url",
                "band": "edge",
                "risk_band": "low",
                "status": "pass",
            }));
        }
        // 10 high-value rows: 10 pass (100% >= 95%)
        for idx in 0..10 {
            rows.push(serde_json::json!({
                "test_id": format!("tc::http::{idx:04}"),
                "api_family": "http",
                "band": "high-value",
                "risk_band": "medium",
                "status": "pass",
            }));
        }
        let doc = serde_json::json!({
            "thresholds": {
                "overall_pass_rate_min_pct": 95.0,
                "per_family_pass_rate_min_pct": 80.0,
                "band_pass_rate_min_pct": {
                    "core": 99.0,
                    "high-value": 95.0,
                    "edge": 90.0
                }
            },
            "per_test_results": rows,
        });
        let thresholds = super::super::compat_corpus_run::CorpusThresholds::from_report(Some(&doc))
            .expect("valid thresholds");
        let findings = validate_l1_corpus_declared_sub_floors(&doc, &thresholds);
        assert_eq!(
            findings.len(),
            1,
            "expected only core band finding: {findings:?}"
        );
        assert!(
            findings[0].contains("band `core` pass rate 98.00% is below required 99.00%"),
            "unexpected finding: {}",
            findings[0]
        );

        // Public corpus_pass.json declaring honest RED must produce ZERO findings
        // when corpus_meets_floors is false even though overall 98.33% >= 95.0%.
        let tmp = TempDir::new().expect("tempdir");
        let pub_dir = tmp.path().join("artifacts/compat");
        fs::create_dir_all(&pub_dir).expect("create artifacts/compat");
        let pub_path = pub_dir.join("corpus_pass.json");
        fs::write(
            &pub_path,
            serde_json::json!({
                "verdict": "RED",
                "metric": { "observed_pct": 98.33, "passed": false },
                "notes": []
            })
            .to_string(),
        )
        .expect("write honest RED corpus_pass");
        let red_findings = validate_public_corpus_pass_artifact(tmp.path(), 98.33, 95.0, false);
        assert!(
            red_findings.is_empty(),
            "honest RED corpus_pass must not trigger mismatch: {red_findings:?}"
        );

        // Dishonest GREEN corpus_pass.json must be rejected when band floors fail.
        fs::write(
            &pub_path,
            serde_json::json!({
                "verdict": "GREEN",
                "metric": { "observed_pct": 98.33, "passed": true },
                "notes": []
            })
            .to_string(),
        )
        .expect("write dishonest GREEN corpus_pass");
        let green_findings = validate_public_corpus_pass_artifact(tmp.path(), 98.33, 95.0, false);
        assert!(
            green_findings.iter().any(|f| f.contains("expected RED")),
            "dishonest GREEN corpus_pass must fail closed: {green_findings:?}"
        );

        // Family below 80% floor must also fail even if overall >= 95%.
        let mut family_rows = Vec::new();
        for idx in 0..100 {
            family_rows.push(serde_json::json!({
                "test_id": format!("tc::fs::{idx:04}"),
                "api_family": "fs",
                "band": "core",
                "risk_band": "low",
                "status": "pass",
            }));
        }
        for idx in 0..4 {
            family_rows.push(serde_json::json!({
                "test_id": format!("tc::crypto::{idx:04}"),
                "api_family": "crypto",
                "band": "high-value",
                "risk_band": "high",
                "status": if idx < 3 { "pass" } else { "fail" },
            }));
        }
        let family_doc = serde_json::json!({
            "thresholds": {
                "overall_pass_rate_min_pct": 95.0,
                "per_family_pass_rate_min_pct": 80.0
            },
            "per_test_results": family_rows,
        });
        let family_thresholds =
            super::super::compat_corpus_run::CorpusThresholds::from_report(Some(&family_doc))
                .expect("valid family thresholds");
        let family_findings =
            validate_l1_corpus_declared_sub_floors(&family_doc, &family_thresholds);
        assert!(
            family_findings
                .iter()
                .any(|f| f.contains("family `crypto` pass rate 75.00% is below required 80.00%")),
            "family floor violation must fail closed: {family_findings:?}"
        );

        // Missing/empty api_family or band rows must fail closed rather than dodging sub-floors.
        let unlabeled_doc = serde_json::json!({
            "thresholds": {
                "overall_pass_rate_min_pct": 95.0,
                "per_family_pass_rate_min_pct": 80.0,
                "band_pass_rate_min_pct": {
                    "core": 99.0,
                    "high-value": 95.0,
                    "edge": 90.0
                }
            },
            "per_test_results": [
                { "test_id": "tc::ok::1", "api_family": "fs", "band": "core", "status": "pass" },
                { "test_id": "tc::ok::2", "api_family": "url", "band": "edge", "status": "pass" },
                { "test_id": "tc::ok::3", "api_family": "http", "band": "high-value", "status": "pass" },
                { "test_id": "tc::bad::1", "api_family": "", "band": null, "status": "fail" }
            ],
        });
        let unlabeled_thresholds =
            super::super::compat_corpus_run::CorpusThresholds::from_report(Some(&unlabeled_doc))
                .expect("valid thresholds");
        let unlabeled_findings =
            validate_l1_corpus_declared_sub_floors(&unlabeled_doc, &unlabeled_thresholds);
        assert!(
            unlabeled_findings
                .iter()
                .any(|f| f.contains("missing non-empty `api_family`")),
            "empty api_family must fail closed: {unlabeled_findings:?}"
        );
        assert!(
            unlabeled_findings
                .iter()
                .any(|f| f.contains("missing non-empty `band`")),
            "null band must fail closed: {unlabeled_findings:?}"
        );

        // Undeclared band names must fail closed rather than dodging declared band floors.
        let bogus_band_doc = serde_json::json!({
            "thresholds": {
                "overall_pass_rate_min_pct": 95.0,
                "band_pass_rate_min_pct": {
                    "core": 99.0,
                    "high-value": 95.0,
                    "edge": 90.0
                }
            },
            "per_test_results": [
                { "test_id": "tc::ok::1", "api_family": "fs", "band": "core", "status": "pass" },
                { "test_id": "tc::ok::2", "api_family": "url", "band": "edge", "status": "pass" },
                { "test_id": "tc::ok::3", "api_family": "http", "band": "high-value", "status": "pass" },
                { "test_id": "tc::bad::2", "api_family": "fs", "band": "custom", "status": "fail" }
            ],
        });
        let bogus_band_thresholds =
            super::super::compat_corpus_run::CorpusThresholds::from_report(Some(&bogus_band_doc))
                .expect("valid thresholds");
        let bogus_band_findings =
            validate_l1_corpus_declared_sub_floors(&bogus_band_doc, &bogus_band_thresholds);
        assert!(
            bogus_band_findings
                .iter()
                .any(|f| f.contains("undeclared band `custom`")),
            "undeclared band must fail closed: {bogus_band_findings:?}"
        );

        // Tampered totals.errored_test_cases = 0 with status="error" rows must fail closed.
        let hidden_err_rows = vec![
            serde_json::json!({ "test_id": "tc::fs::0001", "api_family": "fs", "band": "core", "status": "pass" }),
            serde_json::json!({ "test_id": "tc::fs::0002", "api_family": "fs", "band": "core", "status": "error" }),
        ];
        let hidden_err_doc = serde_json::json!({
            "corpus": {
                "provenance": COMPATIBILITY_CORPUS_ONLINE_PROVENANCE,
                "result_digest": compute_compatibility_corpus_result_digest(&hidden_err_rows),
            },
            "totals": {
                "total_test_cases": 2,
                "passed_test_cases": 1,
                "failed_test_cases": 1,
                "errored_test_cases": 0,
            },
            "per_test_results": hidden_err_rows,
        });
        let hidden_err_findings = validate_l1_corpus_provenance(
            &hidden_err_doc,
            Some(COMPATIBILITY_CORPUS_ONLINE_PROVENANCE),
        );
        assert!(
            hidden_err_findings
                .iter()
                .any(|f| f.contains("declared errored_test_cases 0 does not match the 1 errors")),
            "hidden errored row must fail closed: {hidden_err_findings:?}"
        );
        assert!(
            hidden_err_findings
                .iter()
                .any(|f| f.contains("declared failed_test_cases 1 does not match the 0 failures")),
            "tampered failed_test_cases must fail closed: {hidden_err_findings:?}"
        );

        // When corpus_meets_floors is true, a RED or YELLOW L1 verdict artifact must fail closed.
        let oracle_dir = tmp.path().join("artifacts/oracle");
        fs::create_dir_all(&oracle_dir).expect("create artifacts/oracle");
        let l1_verdict_path = oracle_dir.join("l1_product_verdict.json");
        for stale in ["RED", "YELLOW"] {
            fs::write(
                &l1_verdict_path,
                serde_json::json!({ "verdict": stale, "evidence": {} }).to_string(),
            )
            .expect("write non-GREEN l1 verdict");
            let verdict_findings =
                validate_l1_verdict_artifact(tmp.path(), &serde_json::json!({}), 99.5, 95.0, true);
            assert!(
                verdict_findings.iter().any(|f| f.contains(&format!(
                    "L1 verdict artifact declares {stale} while compatibility corpus meets floors"
                ))),
                "{stale} verdict must block GREEN when corpus meets floors: {verdict_findings:?}"
            );
        }

        // resolve_l1_merge_verdict must preserve honest RED when --merge-corpus is omitted.
        fs::write(
            &l1_verdict_path,
            serde_json::json!({ "verdict": "RED" }).to_string(),
        )
        .expect("write RED l1 verdict");
        assert_eq!(
            resolve_l1_merge_verdict(None, &l1_verdict_path).expect("preserve RED"),
            "RED"
        );
        fs::write(
            &l1_verdict_path,
            serde_json::json!({ "verdict": "GREEN" }).to_string(),
        )
        .expect("write GREEN l1 verdict");
        assert_eq!(
            resolve_l1_merge_verdict(None, &l1_verdict_path).expect("keep existing GREEN"),
            "GREEN"
        );

        // Minimal synthetic fixture declaring ONLY overall_pass_rate_min_pct must emit no sub-floor findings.
        let minimal_doc = serde_json::json!({
            "thresholds": { "overall_pass_rate_min_pct": 95.0 },
            "per_test_results": rows,
        });
        let minimal_thresholds =
            super::super::compat_corpus_run::CorpusThresholds::from_report(Some(&minimal_doc))
                .expect("valid minimal thresholds");
        assert!(
            validate_l1_corpus_declared_sub_floors(&minimal_doc, &minimal_thresholds).is_empty()
        );
    }

    #[test]
    fn l2_engine_verdict_artifact_gate_fails_closed_on_missing_red_spoofed_or_drifted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let options = CloseConditionEvalOptions::default();
        let validate = || validate_l2_engine_verdict_artifact(tmp.path(), &options);

        // Missing primary L2 verdict artifact must fail closed.
        let missing = validate();
        assert!(
            missing.iter().any(|f| f.contains("missing or unreadable")),
            "missing L2 verdict must fail closed: {missing:?}"
        );

        let oracle_dir = tmp.path().join("artifacts/oracle");
        fs::create_dir_all(&oracle_dir).expect("create artifacts/oracle");
        let primary = oracle_dir.join("l2_engine_boundary_verdict.json");
        let mirror = oracle_dir.join("l2_engine_verdict.json");

        // RED L2 verdict artifact must fail closed.
        let red_doc = serde_json::json!({
            "dimension": "l2_engine_boundary",
            "verdict": "RED",
            "evidence": {
                "tests_passed": 943,
                "tests_failed": 257,
            },
            "blocking_findings": ["Test262 slice RED"],
        });
        fs::write(&primary, red_doc.to_string()).expect("write red primary");
        let red_findings = validate();
        assert!(
            red_findings.iter().any(|f| f.contains("declares RED")),
            "RED L2 verdict must fail closed: {red_findings:?}"
        );

        // Spoofed GREEN verdict with failing tests must fail closed.
        let spoofed_doc = serde_json::json!({
            "dimension": "l2_engine_boundary",
            "verdict": "GREEN",
            "evidence": {
                "tests_passed": 943,
                "tests_failed": 257,
            },
        });
        fs::write(&primary, spoofed_doc.to_string()).expect("write spoofed primary");
        let spoofed_findings = validate();
        assert!(
            spoofed_findings
                .iter()
                .any(|f| f.contains("records 257 failing test(s)")),
            "spoofed GREEN with failing tests must fail closed: {spoofed_findings:?}"
        );

        // A missing mirror alone must block an otherwise GREEN result.
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/oracle_gate/pass_v2");
        let log = "test262_language_slice_cases.jsonl";
        fs::copy(fixture.join(log), tmp.path().join(log)).expect("write case log");
        let green_doc =
            fs::read(fixture.join("l2_engine_boundary_verdict.json")).expect("green input");
        fs::write(&primary, &green_doc).expect("write green primary");
        let missing_mirror = validate();
        assert_eq!(missing_mirror.len(), 1, "{missing_mirror:?}");
        assert!(missing_mirror[0].contains("mirror"));

        // Valid GREEN primary with divergent RED mirror must fail closed.
        fs::write(&mirror, red_doc.to_string()).expect("write red mirror");
        let drift_findings = validate();
        assert!(
            drift_findings
                .iter()
                .any(|f| f.contains("disagrees with primary")),
            "mirror drift must fail closed: {drift_findings:?}"
        );

        // Matching GREEN primary + mirror must pass cleanly.
        fs::write(&mirror, &green_doc).expect("write green mirror");
        let valid = validate();
        assert!(valid.is_empty(), "matching GREEN L2 artifacts: {valid:?}");

        let mut drift: Value = serde_json::from_slice(&green_doc).expect("fixture");
        drift["source_revision"]["franken_node_commit"] = Value::String("a".repeat(40));
        fs::write(&mirror, drift.to_string()).expect("drift source pin");
        assert!(
            validate()
                .iter()
                .any(|f| f.contains("disagrees with primary"))
        );

        fs::write(&mirror, &green_doc).expect("restore matching mirror");
        let rows = fs::read_to_string(fixture.join(log)).expect("case log");
        fs::write(tmp.path().join(log), rows.replacen("\"ok\"", "\"oK\"", 1)).expect("tamper");
        assert!(validate().iter().any(|f| f.contains("case_log_sha256")));
    }

    #[test]
    fn l2_rechecks_process_outcomes_even_when_case_log_hash_matches() {
        let temp = TempDir::new().expect("L2 test root");
        let mut verdict = serde_json::json!({
            "verdict": "GREEN",
            "source_revision": {
                "schema_version": crate::ops::SOURCE_REVISION_SCHEMA,
                "franken_node_commit": "1".repeat(40),
                "franken_engine_commit": "2".repeat(40),
            },
            "evidence": {"tests_passed": 1, "tests_failed": 0}
        });
        let positive = serde_json::json!({
            "test_id": "language/case.js", "node_pass": true,
            "franken_pass": true, "franken_exit_code": 0,
            "franken_detail": "ok", "franken_timed_out": false
        });
        let mut negative = positive.clone();
        negative["negative"] = serde_json::json!({"phase": "parse", "type": "SyntaxError"});
        negative["franken_exit_code"] = Value::from(1);
        negative["franken_detail"] = Value::from("negative_matched:parse:SyntaxError");
        let mut runtime = negative.clone();
        runtime["negative"] = serde_json::json!({"phase": "runtime", "type": "ReferenceError"});
        runtime["franken_detail"] = Value::from("negative_matched:runtime:ReferenceError");

        let mut cases = vec![
            (positive.clone(), true),
            (negative.clone(), true),
            (runtime.clone(), true),
        ];
        for (base, key, value) in [
            (&positive, "franken_exit_code", Value::Null),
            (&positive, "franken_exit_code", Value::from(-9)),
            (&positive, "franken_exit_code", Value::from(1)),
            (
                &positive,
                "franken_detail",
                Value::from("unexpected_error:panic"),
            ),
            (&positive, "franken_timed_out", Value::Bool(true)),
            (&positive, "node_timed_out", Value::Bool(true)),
            (&positive, "node_timed_out", Value::from(0)),
            (&positive, "node_detail", Value::from("timeout")),
            (&negative, "negative", Value::Null),
            (&negative, "negative", serde_json::json!([])),
            (&negative, "franken_exit_code", Value::from(0)),
            (
                &negative,
                "franken_detail",
                Value::from("negative_matched:runtime:SyntaxError"),
            ),
            (
                &runtime,
                "franken_detail",
                Value::from("negative_matched:runtime:TypeError"),
            ),
            (&runtime, "franken_exit_code", Value::from(101)),
        ] {
            let mut row = base.clone();
            row[key] = value;
            cases.push((row, false));
        }
        for (index, (row, valid)) in cases.iter().enumerate() {
            let path = temp.path().join(format!("case-{index}.jsonl"));
            let bytes = serde_json::to_vec(row).expect("case bytes");
            verdict["evidence"]["case_log_sha256"] =
                Value::from(hex::encode(Sha256::digest(&bytes)));
            fs::write(&path, bytes).expect("case log");
            let result = recompute_l2_observations(&verdict, &path);
            assert_eq!(result.is_ok(), *valid, "unexpected disposition for {row}");
        }
    }

    // Real manifest capture, synthetic runtime observations. These are signed
    // reader controls only and must never be published as runtime evidence.
    fn dsr_test_corpus(root: &Path, count: u64) -> Value {
        use crate::ops::compat_corpus_run::{
            CORPUS_FIXTURE_SCHEMA_VERSION, capture_corpus, content_addressed_corpus_version,
        };
        let mut corpus = corpus_totals_json(count, 0, 100.0);
        let corpus_root = root.join(RELEASE_CORPUS_ROOT);
        let family = corpus_root.join("fs");
        fs::create_dir_all(&family).expect("fixture family");
        let mut cases = Vec::new();
        let rows = corpus["per_test_results"].as_array_mut().expect("rows");
        for (index, row) in rows.iter_mut().enumerate() {
            let file = format!("case-{index}.js");
            fs::write(family.join(&file), format!("console.log({index})")).expect("case file");
            row["band"] = Value::from(["core", "high-value", "edge"][index % 3]);
            row["runtime_observations"]["node"] = row["runtime_observations"]["bun"].clone();
            cases.push(serde_json::json!({
                "id": row["test_id"], "file": file,
                "band": row["band"], "risk_band": row["risk_band"],
            }));
        }
        let manifest = serde_json::json!({
            "schema_version": CORPUS_FIXTURE_SCHEMA_VERSION, "api_family": "fs", "cases": cases,
        });
        fs::write(family.join("manifest.json"), manifest.to_string()).expect("manifest");
        let digest = compute_compatibility_corpus_result_digest(rows);
        let observations = compute_compatibility_corpus_runtime_observations_digest(
            rows,
            COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
            &digest,
            "triad",
            &triad_runtime_versions(),
        )
        .expect("triad digest");
        let metadata = &mut corpus["corpus"];
        metadata["policy_mode"] = Value::from("balanced");
        metadata["generated_at_utc"] = Value::from("2026-12-13T15:08:00+00:00");
        metadata["lockstep_topology"] = Value::from("triad");
        metadata["reference_runtimes"]
            .as_array_mut()
            .expect("references")
            .push(serde_json::json!({
                "runtime_id": "node", "runtime_name": "node",
                "version": "v22.14.0-test", "is_reference": true,
            }));
        metadata["result_digest"] = Value::from(digest);
        metadata["runtime_observations_digest"] = Value::from(observations);
        if cfg!(unix) {
            let snapshot = capture_corpus(&corpus_root).expect("test corpus");
            metadata["corpus_version"] =
                Value::from(content_addressed_corpus_version(&snapshot).expect("version"));
        }
        corpus
    }

    #[test]
    fn l1_v2_input_digest_matches_python_vector() {
        let temp = TempDir::new().expect("temp dir");
        let mut corpus = dsr_test_corpus(temp.path(), 2);
        // Fix the version string for the encoding vector independently of
        // manifest serialization order. This exercises the digest only.
        corpus["corpus"]["corpus_version"] = Value::from("compat-corpus-test");
        let path = temp.path().join("corpus.json");
        let verdict = temp.path().join("verdict.json");
        fs::write(&path, corpus.to_string()).unwrap();
        fs::write(&verdict, r#"{"verdict":"GREEN"}"#).unwrap();
        let result = compute_l1_oracle_input_digest(&path, &verdict).expect("v2 digest");
        assert_eq!(
            result.digest,
            "sha256:750ff935ea8610c0addc95e83d644588843806caf45b037ff90ea25976d904d2"
        );
    }

    #[cfg(unix)]
    #[test]
    fn release_inventory_refuses_substitution_and_missing_implicit_floors() {
        let temp = TempDir::new().expect("temp dir");
        let mut corpus = dsr_test_corpus(temp.path(), 60);
        let floors = crate::ops::compat_corpus_run::CorpusThresholds::default();
        let check = |doc: &Value| validate_release_corpus(temp.path(), doc, &floors);
        check(&corpus).expect("full inventory");
        let mut permissive = corpus.clone();
        permissive["corpus"]["policy_mode"] = Value::from("legacy-risky");
        assert!(check(&permissive).is_err());
        for (field, invalid) in [
            ("test_id", "tc-pass-1"),
            ("test_id", "fictional"),
            ("api_family", "url"),
            ("band", "edge"),
            ("risk_band", "high"),
            ("status", "skip"),
        ] {
            let mut changed = corpus.clone();
            changed["per_test_results"][0][field] = Value::from(invalid);
            assert!(check(&changed).is_err(), "accepted invalid {field}");
        }
        let mut subset = corpus.clone();
        let rows = subset["per_test_results"].as_array_mut().unwrap();
        assert!(rows.pop().is_some());
        assert!(check(&subset).unwrap_err().to_string().contains("missing"));
        // 59/60 exceeds the overall minimum, but 19/20 misses the core floor.
        corpus["per_test_results"][0]["status"] = Value::from("fail");
        assert!(check(&corpus).unwrap_err().to_string().contains("core"));
    }

    fn write_dsr_test_workspace(
        root: &Path,
        l1_cases: u64,
        l2_green: bool,
    ) -> (DsrFiveRepoSourcePins, PathBuf, ed25519_dalek::SigningKey) {
        let oracle_dir = root.join("artifacts/oracle");
        let l1_dir = root.join("artifacts/13");
        let compat_dir = root.join("artifacts/compat");
        let pkg_dir = root.join("packaging");
        fs::create_dir_all(&oracle_dir).expect("oracle dir");
        fs::create_dir_all(&l1_dir).expect("l1 dir");
        fs::create_dir_all(&compat_dir).expect("compat dir");
        fs::create_dir_all(&pkg_dir).expect("packaging dir");

        let pins = DsrFiveRepoSourcePins {
            franken_node: "a".repeat(40),
            franken_engine: "b".repeat(40),
            frankentui: "c".repeat(40),
            fastapi_rust: "d".repeat(40),
            sqlmodel_rust: "e".repeat(40),
        };
        fs::write(
            pkg_dir.join("source-siblings.tsv"),
            format!(
                "frankentui\t{}\nfastapi_rust\t{}\nsqlmodel_rust\t{}\n",
                pins.frankentui, pins.fastapi_rust, pins.sqlmodel_rust
            ),
        )
        .expect("write siblings tsv");

        let corpus = dsr_test_corpus(root, l1_cases);
        fs::write(
            l1_dir.join("compatibility_corpus_results.json"),
            serde_json::to_string(&corpus).expect("serialize corpus"),
        )
        .expect("write corpus");

        let l1_verdict = serde_json::json!({
            "dimension": "l1_product",
            "verdict": "GREEN",
            "evidence": {
                "tests_passed": l1_cases,
                "tests_failed": 0,
            },
        });
        fs::write(
            oracle_dir.join("l1_product_verdict.json"),
            serde_json::to_string(&l1_verdict).expect("serialize l1 verdict"),
        )
        .expect("write l1 verdict");

        let (l2_verdict_str, l2_passed, l2_failed, second_pass, second_detail, second_code) =
            if l2_green {
                ("GREEN", 2_u64, 0_u64, true, "ok", 0_i64)
            } else {
                (
                    "RED",
                    1_u64,
                    1_u64,
                    false,
                    "unexpected_error:TypeError",
                    1_i64,
                )
            };
        let l2_jsonl = format!(
            "{}\n{}\n",
            serde_json::json!({
                "test_id": "language/z-case.js",
                "subdir": "z",
                "node_pass": true,
                "node_detail": "ok",
                "franken_pass": true,
                "franken_detail": "ok",
                "franken_exit_code": 0,
                "franken_timed_out": false
            }),
            serde_json::json!({
                "test_id": "language/a-case.js",
                "subdir": "a",
                "node_pass": true,
                "node_detail": "ok",
                "franken_pass": second_pass,
                "franken_detail": second_detail,
                "franken_exit_code": second_code,
                "franken_timed_out": false
            })
        );
        fs::write(
            compat_dir.join("test262_language_slice_cases.jsonl"),
            &l2_jsonl,
        )
        .expect("write l2 case log");

        let l2_doc = serde_json::json!({
            "dimension": "l2_engine_boundary",
            "verdict": l2_verdict_str,
            "source_revision": {
                "schema_version": crate::ops::SOURCE_REVISION_SCHEMA,
                "franken_node_commit": pins.franken_node,
                "franken_engine_commit": pins.franken_engine,
            },
            "evidence": {
                "tests_passed": l2_passed,
                "tests_failed": l2_failed,
                "case_log_ref": DEFAULT_L2_CASE_LOG_PATH,
                "case_log_sha256": hex::encode(Sha256::digest(l2_jsonl.as_bytes())),
                "test262_language_slice": {
                    "executed": 2,
                    "franken_passed": l2_passed,
                    "franken_failed": l2_failed,
                    "franken_panics": 0,
                    "franken_timed_out": 0
                }
            }
        });
        fs::write(
            oracle_dir.join("l2_engine_boundary_verdict.json"),
            serde_json::to_string(&l2_doc).expect("serialize l2"),
        )
        .expect("write l2 verdict");
        fs::write(
            oracle_dir.join("l2_engine_verdict.json"),
            serde_json::to_string(&l2_doc).expect("serialize l2 mirror"),
        )
        .expect("write l2 mirror");

        let dsr_key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
        let pub_path = root.join("dsr-trusted.pub");
        fs::write(
            &pub_path,
            format!("{}\n", hex::encode(dsr_key.verifying_key().to_bytes())),
        )
        .expect("write trusted dsr pubkey");

        (pins, pub_path, dsr_key)
    }

    fn build_signed_dsr_receipt(
        root: &Path,
        pins: &DsrFiveRepoSourcePins,
        signing_key: &ed25519_dalek::SigningKey,
        l2_green: bool,
    ) -> DsrReleaseReceipt {
        let l1 = compute_l1_oracle_input_digest(
            &root.join(COMPATIBILITY_CORPUS_RESULTS_PATH),
            &root.join(L1_PRODUCT_VERDICT_PATH),
        )
        .expect("recompute l1");
        let l2 = compute_l2_oracle_input_digest(
            &root.join(L2_ENGINE_BOUNDARY_VERDICT_PATH),
            &root.join(DEFAULT_L2_CASE_LOG_PATH),
        )
        .expect("recompute l2");
        let verdict = if l1.verdict == OracleColor::Green && l2.verdict == OracleColor::Green {
            OracleColor::Green
        } else {
            OracleColor::Red
        };
        assert_eq!(l2.verdict == OracleColor::Green, l2_green);
        let core = DsrReleaseReceiptCore {
            schema_version: DSR_RELEASE_RECEIPT_SCHEMA.to_string(),
            provider: "dsr".to_string(),
            repository: DEFAULT_DSR_REPOSITORY.to_string(),
            run_id: "dsr-20261213-r62".to_string(),
            attempt: 1,
            started_at_utc: "2026-12-13T15:00:00Z".to_string(),
            completed_at_utc: "2026-12-13T15:08:00Z".to_string(),
            run_status: "completed".to_string(),
            source_pins: pins.clone(),
            build: DsrBuildMetadata {
                compiler: "rustc 1.97.0-nightly (nightly-2026-09-21)".to_string(),
                profile: "release-enterprise".to_string(),
                binary_path: "target/release-enterprise/franken-node".to_string(),
                binary_sha256: format!("sha256:{}", "7".repeat(64)),
            },
            oracles: DsrOracleClaims {
                l1_product: DsrL1OracleClaim {
                    artifact_path: L1_PRODUCT_VERDICT_PATH.to_string(),
                    corpus_results_path: COMPATIBILITY_CORPUS_RESULTS_PATH.to_string(),
                    recomputed_digest: l1.digest,
                    case_count: l1.case_count,
                    verdict: l1.verdict,
                    consumed: true,
                },
                l2_engine_boundary: DsrL2OracleClaim {
                    artifact_path: L2_ENGINE_BOUNDARY_VERDICT_PATH.to_string(),
                    case_log_path: DEFAULT_L2_CASE_LOG_PATH.to_string(),
                    recomputed_digest: l2.digest,
                    case_count: l2.case_count,
                    verdict: l2.verdict,
                    consumed: true,
                },
            },
            consumed_oracles: vec![
                "L1_product_oracle".to_string(),
                "L2_engine_boundary_oracle".to_string(),
            ],
            verdict,
        };
        sign_dsr_release_receipt(core, signing_key, "dsr-owner-authority").expect("sign dsr")
    }

    #[test]
    fn dsr_oracle_digests_cross_language_parity_pin_r62() {
        let tmp = TempDir::new().expect("temp dir");
        write_dsr_test_workspace(tmp.path(), 2, false);
        let l2 = compute_l2_oracle_input_digest(
            &tmp.path().join(L2_ENGINE_BOUNDARY_VERDICT_PATH),
            &tmp.path().join(DEFAULT_L2_CASE_LOG_PATH),
        )
        .expect("recompute l2");
        assert_eq!(l2.case_count, 2);
        assert_eq!(l2.passed_cases, 1);
        assert_eq!(l2.failed_cases, 1);
        assert_eq!(l2.verdict, OracleColor::Red);
        assert_eq!(
            l2.digest, "sha256:1cbc121a31c45dfda70e2813b2d3340a665b50b9b9a428f1aed66ea213721694",
            "L2 recomputed case-observation digest must match Python cross-language pin"
        );
    }

    #[test]
    fn dsr_release_receipt_verifies_positive_authenticated_red_and_adversarial_controls() {
        let tmp = TempDir::new().expect("temp dir");
        let (pins, pub_path, dsr_key) = write_dsr_test_workspace(tmp.path(), 1_000, true);
        let receipt = build_signed_dsr_receipt(tmp.path(), &pins, &dsr_key, true);
        let receipt_path = tmp.path().join("dsr_receipt.json");
        fs::write(
            &receipt_path,
            serde_json::to_string_pretty(&receipt).expect("serialize dsr"),
        )
        .expect("write dsr receipt");

        let now = chrono::DateTime::parse_from_rfc3339("2026-12-13T15:30:00Z")
            .expect("now")
            .with_timezone(&chrono::Utc);
        let base_opts = CloseConditionEvalOptions {
            release_mode: true,
            historical_mode: false,
            release_run_url: None,
            dsr_receipt_path: Some(&receipt_path),
            trusted_dsr_public_key_path: Some(&pub_path),
            expected_dsr_run_id: Some("dsr-20261213-r62"),
            expected_dsr_attempt: Some(1),
            expected_repository: Some(DEFAULT_DSR_REPOSITORY),
            expected_source_pins: Some(&pins),
            expected_compiler: Some("rustc 1.97.0-nightly (nightly-2026-09-21)"),
            expected_profile: Some("release-enterprise"),
            expected_binary_sha256: None,
            max_age_hours: Some(6.0),
            l2_case_log_path: None,
            now_utc: Some(now),
        };

        // 1. Positive signed /dsr release linkage (L1 >= 1000 GREEN + L2 GREEN).
        let ok = evaluate_release_policy_linkage_with_options(tmp.path(), &base_opts)
            .expect("positive /dsr linkage");
        if cfg!(unix) {
            assert_eq!(ok.verdict, OracleColor::Green, "{:?}", ok.blocking_findings);
        } else {
            assert_eq!(ok.verdict, OracleColor::Red);
            assert!(
                ok.blocking_findings
                    .iter()
                    .any(|s| s.contains("corpus capture is unavailable"))
            );
        }
        assert_eq!(ok.source, DSR_RELEASE_LINKAGE_SOURCE);
        let dsr_meta = ok.dsr_linkage.as_ref().expect("dsr linkage metadata");
        assert_eq!(ok.ci_outputs_accessible, cfg!(unix));
        assert_eq!(dsr_meta.consumption_authenticated, cfg!(unix));
        assert_eq!(dsr_meta.qualifies_for_release, cfg!(unix));
        assert_eq!(dsr_meta.run_id, "dsr-20261213-r62");
        assert_eq!(dsr_meta.attempt, 1);

        // 2. Wrong/untrusted key must fail closed.
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[0x99_u8; 32]);
        let wrong_pub_path = tmp.path().join("wrong.pub");
        fs::write(
            &wrong_pub_path,
            format!("{}\n", hex::encode(wrong_key.verifying_key().to_bytes())),
        )
        .expect("write wrong pub");
        let mut wrong_key_opts = base_opts.clone();
        wrong_key_opts.trusted_dsr_public_key_path = Some(&wrong_pub_path);
        let wrong_key_res =
            evaluate_release_policy_linkage_with_options(tmp.path(), &wrong_key_opts)
                .expect("wrong key produces red linkage");
        assert_eq!(wrong_key_res.verdict, OracleColor::Red);
        assert!(!wrong_key_res.dsr_linkage.unwrap().consumption_authenticated);
        assert!(
            wrong_key_res
                .blocking_findings
                .iter()
                .any(|f| f.contains("does not match trusted /dsr key"))
        );

        // 3. Wrong attempt must fail closed.
        let mut wrong_attempt = base_opts.clone();
        wrong_attempt.expected_dsr_attempt = Some(2);
        let res = evaluate_release_policy_linkage_with_options(tmp.path(), &wrong_attempt)
            .expect("wrong attempt");
        assert_eq!(res.verdict, OracleColor::Red);
        assert!(
            res.blocking_findings
                .iter()
                .any(|f| f.contains("attempt 1 does not match expected 2"))
        );

        // 4. Changed fifth source pin (sqlmodel_rust) must fail closed.
        let mut bad_pins = pins.clone();
        bad_pins.sqlmodel_rust = "f".repeat(40);
        let mut bad_pin_opts = base_opts.clone();
        bad_pin_opts.expected_source_pins = Some(&bad_pins);
        let res = evaluate_release_policy_linkage_with_options(tmp.path(), &bad_pin_opts)
            .expect("bad pin");
        assert_eq!(res.verdict, OracleColor::Red);
        assert!(
            res.blocking_findings
                .iter()
                .any(|f| f.contains("source_pins.sqlmodel_rust"))
        );

        // 5. Stale receipt (> max_age_hours) must fail closed.
        let mut stale_opts = base_opts.clone();
        stale_opts.now_utc = Some(now + chrono::Duration::hours(8));
        let res =
            evaluate_release_policy_linkage_with_options(tmp.path(), &stale_opts).expect("stale");
        assert_eq!(res.verdict, OracleColor::Red);
        assert!(res.blocking_findings.iter().any(|f| f.contains("is stale")));

        // 6. Failed run_status must fail closed even when validly signed.
        let mut failed_core = receipt.core.clone();
        failed_core.run_status = "failed".to_string();
        failed_core.verdict = OracleColor::Red;
        let failed_receipt =
            sign_dsr_release_receipt(failed_core, &dsr_key, "dsr-owner-authority").expect("sign");
        let failed_path = tmp.path().join("dsr_failed.json");
        fs::write(
            &failed_path,
            serde_json::to_string(&failed_receipt).unwrap(),
        )
        .unwrap();
        let mut failed_opts = base_opts.clone();
        failed_opts.dsr_receipt_path = Some(&failed_path);
        let res = evaluate_release_policy_linkage_with_options(tmp.path(), &failed_opts)
            .expect("failed run");
        assert_eq!(res.verdict, OracleColor::Red);
        assert!(!res.dsr_linkage.unwrap().consumption_authenticated);
        assert!(
            res.blocking_findings
                .iter()
                .any(|f| f.contains("run_status `failed` must be `completed`"))
        );

        // 7. Incomplete consumption (l2.consumed == false) must fail closed.
        let mut unconsumed_core = receipt.core.clone();
        unconsumed_core.oracles.l2_engine_boundary.consumed = false;
        unconsumed_core.verdict = OracleColor::Red;
        let unconsumed_receipt =
            sign_dsr_release_receipt(unconsumed_core, &dsr_key, "dsr-owner-authority")
                .expect("sign");
        let unconsumed_path = tmp.path().join("dsr_unconsumed.json");
        fs::write(
            &unconsumed_path,
            serde_json::to_string(&unconsumed_receipt).unwrap(),
        )
        .unwrap();
        let mut unconsumed_opts = base_opts.clone();
        unconsumed_opts.dsr_receipt_path = Some(&unconsumed_path);
        let res = evaluate_release_policy_linkage_with_options(tmp.path(), &unconsumed_opts)
            .expect("unconsumed");
        assert_eq!(res.verdict, OracleColor::Red);
        assert!(!res.dsr_linkage.unwrap().consumption_authenticated);

        // A signed receipt cannot cover changed source bytes, even if the
        // inventory and all declared digests are unchanged.
        fs::write(
            tmp.path().join(RELEASE_CORPUS_ROOT).join("fs/case-0.js"),
            "throw 1",
        )
        .unwrap();
        let stale = evaluate_release_policy_linkage_with_options(tmp.path(), &base_opts)
            .expect("stale signed measurements");
        assert_eq!(stale.verdict, OracleColor::Red);
        let stale_link = stale.dsr_linkage.expect("stale linkage");
        assert!(!stale_link.qualifies_for_release);
        assert!(!stale_link.consumption_authenticated);
        assert_eq!(
            stale_link.l1_recomputed_digest,
            dsr_meta.l1_recomputed_digest
        );
        let mut direct = base_opts.clone();
        direct.release_mode = false;
        let direct = evaluate_release_policy_linkage_with_options(tmp.path(), &direct)
            .expect("direct receipt linkage");
        assert!(!direct.dsr_linkage.unwrap().qualifies_for_release);
        if cfg!(unix) {
            assert!(
                stale
                    .blocking_findings
                    .iter()
                    .any(|s| s.contains("corpus_version"))
            );
        }

        // 8. Authenticated consumption on a measured RED L2 oracle:
        //    consumption_authenticated=true, qualifies_for_release=false, verdict=RED.
        let red_tmp = TempDir::new().expect("red temp dir");
        let (red_pins, red_pub, red_key) = write_dsr_test_workspace(red_tmp.path(), 1_000, false);
        let red_receipt = build_signed_dsr_receipt(red_tmp.path(), &red_pins, &red_key, false);
        let red_path = red_tmp.path().join("dsr_red.json");
        fs::write(&red_path, serde_json::to_string(&red_receipt).unwrap()).unwrap();
        let red_opts = CloseConditionEvalOptions {
            release_mode: true,
            dsr_receipt_path: Some(&red_path),
            trusted_dsr_public_key_path: Some(&red_pub),
            expected_dsr_run_id: Some("dsr-20261213-r62"),
            expected_dsr_attempt: Some(1),
            expected_repository: Some(DEFAULT_DSR_REPOSITORY),
            expected_source_pins: Some(&red_pins),
            max_age_hours: Some(6.0),
            now_utc: Some(now),
            ..CloseConditionEvalOptions::default()
        };
        let red_res = evaluate_release_policy_linkage_with_options(red_tmp.path(), &red_opts)
            .expect("authenticated red");
        assert_eq!(red_res.verdict, OracleColor::Red);
        let red_meta = red_res.dsr_linkage.expect("red dsr linkage");
        assert!(red_meta.consumption_authenticated);
        assert!(!red_meta.qualifies_for_release);
        assert_eq!(red_meta.receipt_verdict, OracleColor::Red);

        // 9. Mixed/contradictory verdict (GREEN receipt claiming RED L2) must fail closed.
        let mut mixed_core = red_receipt.core.clone();
        mixed_core.verdict = OracleColor::Green;
        let mixed_receipt =
            sign_dsr_release_receipt(mixed_core, &red_key, "dsr-owner-authority").expect("sign");
        let mixed_path = red_tmp.path().join("dsr_mixed.json");
        fs::write(&mixed_path, serde_json::to_string(&mixed_receipt).unwrap()).unwrap();
        let mut mixed_opts = red_opts.clone();
        mixed_opts.dsr_receipt_path = Some(&mixed_path);
        let mixed_res = evaluate_release_policy_linkage_with_options(red_tmp.path(), &mixed_opts)
            .expect("mixed");
        assert_eq!(mixed_res.verdict, OracleColor::Red);
        assert!(!mixed_res.dsr_linkage.unwrap().consumption_authenticated);
        assert!(
            mixed_res
                .blocking_findings
                .iter()
                .any(|f| f.contains("contradicts oracle verdicts"))
        );

        // 10. L1 < 1000 cases in release_mode must fail closed even when validly signed.
        let small_tmp = TempDir::new().expect("small temp dir");
        let (small_pins, small_pub, small_key) =
            write_dsr_test_workspace(small_tmp.path(), 20, true);
        let small_receipt =
            build_signed_dsr_receipt(small_tmp.path(), &small_pins, &small_key, true);
        let small_path = small_tmp.path().join("dsr_small.json");
        fs::write(&small_path, serde_json::to_string(&small_receipt).unwrap()).unwrap();
        let small_opts = CloseConditionEvalOptions {
            release_mode: true,
            dsr_receipt_path: Some(&small_path),
            trusted_dsr_public_key_path: Some(&small_pub),
            expected_source_pins: Some(&small_pins),
            max_age_hours: Some(6.0),
            now_utc: Some(now),
            ..CloseConditionEvalOptions::default()
        };
        let small_res = evaluate_release_policy_linkage_with_options(small_tmp.path(), &small_opts)
            .expect("small corpus");
        assert_eq!(small_res.verdict, OracleColor::Red);
        assert!(
            small_res
                .blocking_findings
                .iter()
                .any(|f| f.contains("below release minimum 1000"))
        );
    }

    #[test]
    fn dsr_linkage_never_substitutes_claims_for_observations() {
        let tmp = TempDir::new().expect("workspace");
        let root = tmp.path();
        let (pins, key_path, key) = write_dsr_test_workspace(root, 3, false);
        let receipt = build_signed_dsr_receipt(root, &pins, &key, false);
        let mut core = receipt.core;
        let actual_l2 = core.oracles.l2_engine_boundary.recomputed_digest.clone();
        core.oracles.l2_engine_boundary.recomputed_digest = format!("sha256:{}", "0".repeat(64));
        core.source_pins.franken_engine = "f".repeat(40);
        let skewed = sign_dsr_release_receipt(core, &key, "test-only").expect("signed test vector");
        let path = root.join("skewed.json");
        fs::write(&path, serde_json::to_vec(&skewed).unwrap()).unwrap();
        let options = CloseConditionEvalOptions {
            dsr_receipt_path: Some(&path),
            trusted_dsr_public_key_path: Some(&key_path),
            expected_source_pins: Some(&pins),
            ..CloseConditionEvalOptions::default()
        };
        let evaluate = || {
            let (link, errors) =
                verify_dsr_release_receipt_against_workspace(root, &options).expect("linkage");
            assert!(!link.consumption_authenticated);
            assert!(!link.qualifies_for_release);
            (link, errors.join("\n"))
        };
        let (link, errors) = evaluate();
        assert!(errors.contains("L2 source_revision disagrees"), "{errors}");
        assert!(errors.contains("L2 recomputed_digest"), "{errors}");
        assert_eq!(
            link.l2_recomputed_digest.as_deref(),
            Some(actual_l2.as_str())
        );
        assert!(link.l1_recomputed_digest.is_some());

        fs::write(root.join(COMPATIBILITY_CORPUS_RESULTS_PATH), "{}").unwrap();
        let (link, errors) = evaluate();
        assert!(errors.contains("failed recomputing L1"), "{errors}");
        assert_eq!(link.l1_recomputed_digest, None);
        assert_eq!(link.l2_recomputed_digest, Some(actual_l2));

        fs::write(root.join(DEFAULT_L2_CASE_LOG_PATH), "{}\n").unwrap();
        let (link, errors) = evaluate();
        assert!(errors.contains("case_log_sha256"), "{errors}");
        assert_eq!(link.l1_recomputed_digest, None);
        assert_eq!(link.l2_recomputed_digest, None);
    }
}
