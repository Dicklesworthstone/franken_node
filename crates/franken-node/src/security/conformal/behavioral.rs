//! Signed benign-score envelopes for live BPET/DGIS advisories.
//!
//! Signatures authenticate the operator's labels and cohort assertion, not the
//! measurement process or exchangeability. A threshold provides a conditional
//! benign coverage bound; it is never a compromise probability or confidence.

use std::collections::BTreeSet;

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::{
    ConformalCalibrationError, ConformalCalibrationReceipt, ConformalReceiptSignature,
    ConformalScoreSample, MAX_BASIS_POINTS, calibrate_advisories_with_fallback, canonical_bytes,
    ordered_samples, sha256_prefixed,
};

pub const BEHAVIORAL_CALIBRATION_SCHEMA: &str = "franken-node/scoped-behavioral-calibration/v1";
pub const BEHAVIORAL_CALIBRATION_SCORER: &str = "franken-node/trust-graph-bpet-dgis-priority/v1";
pub const BEHAVIORAL_CALIBRATION_RISK_CLASS: &str = "bpet_dgis_fusion";
pub const MAX_BEHAVIORAL_CALIBRATION_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BEHAVIORAL_CALIBRATION_SAMPLES: usize = 4096;
const SIGNATURE_DOMAIN: &[u8] = b"franken-node/scoped-behavioral-calibration/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehavioralCalibrationScope {
    pub collector_key_id: String,
    pub workload_id: String,
    pub measurement_scope: String,
    pub calibration_cutoff_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopedBehavioralCalibration {
    pub schema_version: String,
    pub scorer_id: String,
    pub scorer_binary_sha256: String,
    pub scope: BehavioralCalibrationScope,
    pub samples: Vec<ConformalScoreSample>,
    pub receipt: ConformalCalibrationReceipt,
    pub payload_sha256: String,
    pub signature: ConformalReceiptSignature,
}

#[derive(Serialize)]
struct UnsignedPayload<'a> {
    schema_version: &'a str,
    scorer_id: &'a str,
    scorer_binary_sha256: &'a str,
    scope: &'a BehavioralCalibrationScope,
    samples: &'a [ConformalScoreSample],
    receipt: &'a ConformalCalibrationReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehavioralCalibrationSummary {
    pub payload_sha256: String,
    pub scorer_id: String,
    pub scorer_binary_sha256: String,
    pub scope: BehavioralCalibrationScope,
    pub sample_count: u64,
    pub min_samples_required: u64,
    pub target_alpha_bp: u16,
    pub conditional_benign_coverage_floor_bp: Option<u16>,
    pub evidence_scope: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehavioralCalibrationStatus {
    Assessed,
    CohortMismatch,
    CalibrationSampleReused,
    ObservationNotHeldOut,
    FutureObservation,
    InsufficientCalibrationSamples,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehavioralCalibrationDecision {
    WithinBenignCalibration,
    OutsideBenignCalibration,
    StrictReview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehavioralConformalAdvisory {
    pub calibration_payload_sha256: String,
    pub status: BehavioralCalibrationStatus,
    pub decision: Option<BehavioralCalibrationDecision>,
    pub observed_score_bp: u16,
    pub benign_score_ceiling_bp: Option<u16>,
    pub conditional_benign_coverage_floor_bp: Option<u16>,
}

/// Facts from the complete authenticated trajectory used by the scorer.
/// A fresh head cannot make a trajectory held out when older training
/// observations still contribute to its score.
pub struct BehavioralCalibrationCandidate<'a> {
    pub collector_key_id: &'a str,
    pub workload_id: &'a str,
    pub measurement_scope: &'a str,
    pub scoring_observation_ids: &'a [String],
    pub first_observed_at_epoch_secs: u64,
    pub observed_at_epoch_secs: u64,
    pub observed_score_bp: u16,
}

/// Only signature verification, exact scorer binding, and recomputation can
/// construct this token. Callers cannot assess an unverified envelope.
#[derive(Debug)]
pub struct VerifiedBehavioralCalibration<'a> {
    model: &'a ScopedBehavioralCalibration,
    now_epoch_secs: u64,
}

fn require(valid: bool, reason: &str) -> Result<(), ConformalCalibrationError> {
    if valid {
        Ok(())
    } else {
        Err(ConformalCalibrationError::InvalidScopedCalibration {
            reason: reason.to_string(),
        })
    }
}

fn is_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn signing_message(payload: &[u8]) -> Vec<u8> {
    let mut message = SIGNATURE_DOMAIN.to_vec();
    message.push(0);
    message.extend_from_slice(payload);
    message
}

impl ScopedBehavioralCalibration {
    fn payload_bytes(&self) -> Result<Vec<u8>, ConformalCalibrationError> {
        let payload = UnsignedPayload {
            schema_version: &self.schema_version,
            scorer_id: &self.scorer_id,
            scorer_binary_sha256: &self.scorer_binary_sha256,
            scope: &self.scope,
            samples: &self.samples,
            receipt: &self.receipt,
        };
        let value = serde_json::to_value(payload)
            .map_err(|source| ConformalCalibrationError::Serialize { source })?;
        Ok(canonical_bytes(&value))
    }

    fn generated_at_epoch_secs(&self) -> Result<u64, ConformalCalibrationError> {
        chrono::DateTime::parse_from_rfc3339(&self.receipt.generated_at)
            .ok()
            .and_then(|timestamp| u64::try_from(timestamp.timestamp()).ok())
            .ok_or_else(|| ConformalCalibrationError::InvalidScopedCalibration {
                reason: "generated_at must be an RFC3339 timestamp after the Unix epoch"
                    .to_string(),
            })
    }

    fn validate_structure(&self) -> Result<(), ConformalCalibrationError> {
        require(
            self.schema_version == BEHAVIORAL_CALIBRATION_SCHEMA,
            "unsupported schema",
        )?;
        require(
            self.scorer_id == BEHAVIORAL_CALIBRATION_SCORER,
            "unsupported scorer",
        )?;
        require(
            is_digest(&self.scorer_binary_sha256),
            "invalid scorer binary digest",
        )?;
        for identity in [&self.scope.collector_key_id, &self.scope.workload_id] {
            require(
                !identity.trim().is_empty()
                    && identity.len() <= 256
                    && !identity.chars().any(char::is_control),
                "collector and workload identities must be nonempty, bounded text",
            )?;
        }
        require(
            self.scope.measurement_scope == "isolated_package",
            "only isolated_package measurements have attributable behavioral scores",
        )?;
        let cutoff = self.scope.calibration_cutoff_epoch_secs;
        let expiry = self.scope.expires_at_epoch_secs;
        require(
            cutoff < expiry && expiry - cutoff <= 31 * 24 * 60 * 60,
            "calibration validity must be positive and at most 31 days",
        )?;
        require(
            !self.samples.is_empty() && self.samples.len() <= MAX_BEHAVIORAL_CALIBRATION_SAMPLES,
            "calibration requires 1..=4096 original benign scores",
        )?;
        require(
            self.samples.iter().all(|sample| {
                is_digest(&sample.sample_id)
                    && sample.risk_class == BEHAVIORAL_CALIBRATION_RISK_CLASS
                    && !sample.positive
                    && sample.score_bp <= MAX_BASIS_POINTS
            }),
            "samples must use observation digests, the fixed scorer risk class, and benign labels",
        )?;
        require(
            self.samples
                .windows(2)
                .all(|pair| pair[0].sample_id < pair[1].sample_id),
            "calibration samples must be sorted and unique",
        )?;
        let generated_at = self.generated_at_epoch_secs()?;
        require(
            generated_at >= cutoff && generated_at < expiry,
            "generated_at must fall between the calibration cutoff and expiry",
        )?;
        let encoded = serde_json::to_vec(self)
            .map_err(|source| ConformalCalibrationError::Serialize { source })?;
        require(
            encoded.len() <= MAX_BEHAVIORAL_CALIBRATION_BYTES,
            "calibration exceeds 4 MiB",
        )
    }

    /// Attest to original benign scores and all cohort/scorer metadata.
    /// Operators establish labels and sampling independently; issuance does
    /// not authenticate how scores were collected.
    pub fn issue(
        scope: BehavioralCalibrationScope,
        scorer_binary_sha256: String,
        samples: &[ConformalScoreSample],
        target_alpha_bp: u16,
        min_samples_required: u64,
        generated_at: &str,
        signing_key: &SigningKey,
    ) -> Result<Self, ConformalCalibrationError> {
        require(
            samples.len() <= MAX_BEHAVIORAL_CALIBRATION_SAMPLES,
            "calibration exceeds 4096 samples",
        )?;
        let samples = ordered_samples(samples)?;
        let receipt = calibrate_advisories_with_fallback(
            &samples,
            target_alpha_bp,
            min_samples_required,
            generated_at,
            &[],
            None,
            &[],
        )?;
        let mut model = Self {
            schema_version: BEHAVIORAL_CALIBRATION_SCHEMA.to_string(),
            scorer_id: BEHAVIORAL_CALIBRATION_SCORER.to_string(),
            scorer_binary_sha256,
            scope,
            samples,
            receipt,
            payload_sha256: String::new(),
            signature: ConformalReceiptSignature {
                algorithm: "ed25519".to_string(),
                signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
                signature_hex: String::new(),
            },
        };
        model.validate_structure()?;
        let payload = model.payload_bytes()?;
        model.payload_sha256 = sha256_prefixed(SIGNATURE_DOMAIN, &payload);
        model.signature.signature_hex =
            hex::encode(signing_key.sign(&signing_message(&payload)).to_bytes());
        model.validate_structure()?;
        Ok(model)
    }

    /// Authenticate an independent key, exact scorer binary, and validity
    /// interval, then recompute every receipt field from its original scores.
    pub fn verify<'a>(
        &'a self,
        trusted_key: &VerifyingKey,
        expected_binary_sha256: &str,
        now_epoch_secs: u64,
    ) -> Result<VerifiedBehavioralCalibration<'a>, ConformalCalibrationError> {
        self.validate_structure()?;
        require(
            self.scorer_binary_sha256 == expected_binary_sha256,
            "calibration scorer binary does not match the running binary",
        )?;
        require(
            self.generated_at_epoch_secs()? <= now_epoch_secs
                && self.scope.calibration_cutoff_epoch_secs <= now_epoch_secs
                && now_epoch_secs < self.scope.expires_at_epoch_secs,
            "calibration is future-dated or expired",
        )?;
        require(
            self.signature.algorithm == "ed25519"
                && self.signature.signer_public_key_hex == hex::encode(trusted_key.to_bytes())
                && self.signature.signature_hex.len() == 128,
            "calibration signer does not match the independent trust key",
        )?;
        let payload = self.payload_bytes()?;
        require(
            self.payload_sha256 == sha256_prefixed(SIGNATURE_DOMAIN, &payload),
            "calibration payload digest mismatch",
        )?;
        let signature_bytes: [u8; 64] = hex::decode(&self.signature.signature_hex)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| ConformalCalibrationError::InvalidScopedCalibration {
                reason: "invalid Ed25519 signature encoding".to_string(),
            })?;
        require(
            trusted_key
                .verify_strict(
                    &signing_message(&payload),
                    &ed25519_dalek::Signature::from_bytes(&signature_bytes),
                )
                .is_ok(),
            "calibration signature verification failed",
        )?;
        let expected_receipt = calibrate_advisories_with_fallback(
            &self.samples,
            self.receipt.target_alpha_bp,
            self.receipt.min_samples_required,
            &self.receipt.generated_at,
            &[],
            None,
            &[],
        )?;
        require(
            self.receipt == expected_receipt,
            "calibration receipt does not recompute from its signed original scores",
        )?;
        Ok(VerifiedBehavioralCalibration {
            model: self,
            now_epoch_secs,
        })
    }
}

impl VerifiedBehavioralCalibration<'_> {
    pub fn summary(&self) -> BehavioralCalibrationSummary {
        // Structure validation and exact recomputation require this one class.
        let policy = &self.model.receipt.class_policies[0];
        BehavioralCalibrationSummary {
            payload_sha256: self.model.payload_sha256.clone(),
            scorer_id: self.model.scorer_id.clone(),
            scorer_binary_sha256: self.model.scorer_binary_sha256.clone(),
            scope: self.model.scope.clone(),
            sample_count: policy.sample_count,
            min_samples_required: policy.min_samples_required,
            target_alpha_bp: self.model.receipt.target_alpha_bp,
            conditional_benign_coverage_floor_bp: policy
                .fallback_mode
                .is_none()
                .then_some(policy.quantile.finite_sample_coverage_floor_bp),
            evidence_scope: "operator_attested_benign_scores_conditional_on_exchangeability"
                .to_string(),
        }
    }

    pub fn assess(
        &self,
        candidate: &BehavioralCalibrationCandidate<'_>,
    ) -> Result<BehavioralConformalAdvisory, ConformalCalibrationError> {
        use BehavioralCalibrationDecision as Decision;
        use BehavioralCalibrationStatus as Status;

        require(
            !candidate.scoring_observation_ids.is_empty()
                && candidate.scoring_observation_ids.len() <= MAX_BEHAVIORAL_CALIBRATION_SAMPLES
                && candidate
                    .scoring_observation_ids
                    .iter()
                    .all(|id| is_digest(id))
                && candidate.first_observed_at_epoch_secs <= candidate.observed_at_epoch_secs,
            "invalid complete live trajectory identifiers or timestamps",
        )?;
        let input_ids: BTreeSet<&str> = candidate
            .scoring_observation_ids
            .iter()
            .map(String::as_str)
            .collect();
        require(
            input_ids.len() == candidate.scoring_observation_ids.len(),
            "duplicate live trajectory observation identifiers",
        )?;
        require(
            candidate.observed_score_bp <= MAX_BASIS_POINTS,
            "live score exceeds 10000 basis points",
        )?;
        let scope = &self.model.scope;
        let status = if candidate.collector_key_id != scope.collector_key_id
            || candidate.workload_id != scope.workload_id
            || candidate.measurement_scope != scope.measurement_scope
        {
            Status::CohortMismatch
        } else if self
            .model
            .samples
            .iter()
            .any(|sample| input_ids.contains(sample.sample_id.as_str()))
        {
            Status::CalibrationSampleReused
        } else if candidate.first_observed_at_epoch_secs <= scope.calibration_cutoff_epoch_secs {
            Status::ObservationNotHeldOut
        } else if candidate.observed_at_epoch_secs > self.now_epoch_secs {
            Status::FutureObservation
        } else {
            Status::Assessed
        };
        let mut advisory = BehavioralConformalAdvisory {
            calibration_payload_sha256: self.model.payload_sha256.clone(),
            status,
            decision: None,
            observed_score_bp: candidate.observed_score_bp,
            benign_score_ceiling_bp: None,
            conditional_benign_coverage_floor_bp: None,
        };
        if status != Status::Assessed {
            return Ok(advisory);
        }
        let policy = &self.model.receipt.class_policies[0];
        if policy.fallback_mode.is_some() {
            advisory.status = Status::InsufficientCalibrationSamples;
            advisory.decision = Some(Decision::StrictReview);
            return Ok(advisory);
        }
        advisory.decision = Some(
            if candidate.observed_score_bp <= policy.quantile.quantile_bp {
                Decision::WithinBenignCalibration
            } else {
                Decision::OutsideBenignCalibration
            },
        );
        advisory.benign_score_ceiling_bp = Some(policy.quantile.quantile_bp);
        advisory.conditional_benign_coverage_floor_bp =
            Some(policy.quantile.finite_sample_coverage_floor_bp);
        Ok(advisory)
    }
}

// The generic receipt types retain their historical permissive JSON contract.
// Only this new scoped document rejects duplicate keys and nested fields that
// would otherwise disappear before signature verification.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedCalibrationWire {
    schema_version: String,
    scorer_id: String,
    scorer_binary_sha256: String,
    scope: BehavioralCalibrationScope,
    samples: Vec<ConformalScoreSample>,
    receipt: ConformalCalibrationReceipt,
    payload_sha256: String,
    signature: ConformalReceiptSignature,
}

impl<'de> Deserialize<'de> for ScopedBehavioralCalibration {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let raw = UniqueJsonValue::deserialize(deserializer)?.0;
        let wire: ScopedCalibrationWire =
            serde_json::from_value(raw.clone()).map_err(D::Error::custom)?;
        let model = Self {
            schema_version: wire.schema_version,
            scorer_id: wire.scorer_id,
            scorer_binary_sha256: wire.scorer_binary_sha256,
            scope: wire.scope,
            samples: wire.samples,
            receipt: wire.receipt,
            payload_sha256: wire.payload_sha256,
            signature: wire.signature,
        };
        let typed = serde_json::to_value(&model).map_err(D::Error::custom)?;
        if raw != typed {
            return Err(D::Error::custom(
                "unknown or noncanonical nested calibration fields",
            ));
        }
        Ok(model)
    }
}

struct UniqueJsonValue(serde_json::Value);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueJsonVisitor;

        impl<'de> serde::de::Visitor<'de> for UniqueJsonVisitor {
            type Value = UniqueJsonValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("integer JSON with no duplicate object fields")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Bool(value)))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::from(value)))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::from(value)))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(
                    value.to_string(),
                )))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(value)))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueJsonValue(value)) =
                    sequence.next_element::<UniqueJsonValue>()?
                {
                    values.push(value);
                }
                Ok(UniqueJsonValue(serde_json::Value::Array(values)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error as _;

                let mut values = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(A::Error::custom("duplicate JSON object field"));
                    }
                    let UniqueJsonValue(value) = map.next_value::<UniqueJsonValue>()?;
                    values.insert(key, value);
                }
                Ok(UniqueJsonValue(serde_json::Value::Object(values)))
            }
        }

        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERATED_AT: &str = "2023-11-14T22:13:20Z";
    const NOW: u64 = 1_700_000_010;

    fn digest(value: u64) -> String {
        format!("sha256:{value:064x}")
    }

    fn scope() -> BehavioralCalibrationScope {
        BehavioralCalibrationScope {
            collector_key_id: "collector-fixture".to_string(),
            workload_id: "isolated-fixture-v1".to_string(),
            measurement_scope: "isolated_package".to_string(),
            calibration_cutoff_epoch_secs: 1_699_999_900,
            expires_at_epoch_secs: 1_700_003_600,
        }
    }

    fn samples(count: u64) -> Vec<ConformalScoreSample> {
        (1..=count)
            .map(|index| ConformalScoreSample {
                sample_id: digest(index),
                risk_class: BEHAVIORAL_CALIBRATION_RISK_CLASS.to_string(),
                score_bp: 1_000,
                positive: false,
            })
            .collect()
    }

    fn issue(count: u64) -> (ScopedBehavioralCalibration, SigningKey) {
        let key = SigningKey::from_bytes(&[87; 32]);
        let model = ScopedBehavioralCalibration::issue(
            scope(),
            digest(99),
            &samples(count),
            1_000,
            16,
            GENERATED_AT,
            &key,
        )
        .unwrap();
        (model, key)
    }

    fn candidate(ids: &[String], score: u16) -> BehavioralCalibrationCandidate<'_> {
        BehavioralCalibrationCandidate {
            collector_key_id: "collector-fixture",
            workload_id: "isolated-fixture-v1",
            measurement_scope: "isolated_package",
            scoring_observation_ids: ids,
            first_observed_at_epoch_secs: NOW - 10,
            observed_at_epoch_secs: NOW - 1,
            observed_score_bp: score,
        }
    }

    fn assess(
        model: &VerifiedBehavioralCalibration<'_>,
        score: u16,
    ) -> BehavioralConformalAdvisory {
        model
            .assess(&candidate(&[digest(500), digest(501)], score))
            .unwrap()
    }

    fn resign(model: &mut ScopedBehavioralCalibration, key: &SigningKey) {
        let payload = model.payload_bytes().unwrap();
        model.payload_sha256 = sha256_prefixed(SIGNATURE_DOMAIN, &payload);
        model.signature.signature_hex =
            hex::encode(key.sign(&signing_message(&payload)).to_bytes());
    }

    fn assert_unavailable(advisory: &BehavioralConformalAdvisory) {
        assert_eq!(advisory.decision, None);
        assert_eq!(advisory.benign_score_ceiling_bp, None);
        assert_eq!(advisory.conditional_benign_coverage_floor_bp, None);
    }

    #[test]
    fn signed_round_trip_recomputes_conditional_benign_advisories() {
        let (model, key) = issue(20);
        let parsed: ScopedBehavioralCalibration =
            serde_json::from_slice(&serde_json::to_vec(&model).unwrap()).unwrap();
        let verified = parsed
            .verify(&key.verifying_key(), &digest(99), NOW)
            .unwrap();
        let within = assess(&verified, 1_000);
        let outside = assess(&verified, 1_001);
        assert_eq!(within.status, BehavioralCalibrationStatus::Assessed);
        assert_eq!(
            within.decision,
            Some(BehavioralCalibrationDecision::WithinBenignCalibration)
        );
        assert_eq!(
            outside.decision,
            Some(BehavioralCalibrationDecision::OutsideBenignCalibration)
        );
        assert_eq!(within.benign_score_ceiling_bp, Some(1_000));
        // ceil((20+1) * 0.9) / (20+1) = 19/21, rounded down in basis points.
        assert_eq!(within.conditional_benign_coverage_floor_bp, Some(9_047));
        assert_eq!(
            verified.summary().conditional_benign_coverage_floor_bp,
            Some(9_047)
        );
        assert!(
            verified
                .summary()
                .evidence_scope
                .contains("operator_attested")
        );

        let mut reversed = samples(20);
        reversed.reverse();
        let reordered = ScopedBehavioralCalibration::issue(
            scope(),
            digest(99),
            &reversed,
            1_000,
            16,
            GENERATED_AT,
            &key,
        )
        .unwrap();
        assert_eq!(model, reordered);
    }

    #[test]
    fn independent_anchor_binary_and_validity_are_mandatory() {
        let (model, key) = issue(20);
        let other_key = SigningKey::from_bytes(&[88; 32]);
        assert!(
            model
                .verify(&other_key.verifying_key(), &digest(99), NOW)
                .is_err()
        );
        assert!(
            model
                .verify(&key.verifying_key(), &digest(100), NOW)
                .is_err()
        );
        assert!(
            model
                .verify(&key.verifying_key(), &digest(99), 1_699_999_999)
                .is_err()
        );
        assert!(
            model
                .verify(
                    &key.verifying_key(),
                    &digest(99),
                    model.scope.expires_at_epoch_secs
                )
                .is_err()
        );
        let mut tampered = model.clone();
        tampered.scope.workload_id.push_str("-other");
        assert!(
            tampered
                .verify(&key.verifying_key(), &digest(99), NOW)
                .is_err()
        );
        let mut tampered = model;
        tampered.signature.signature_hex = "00".repeat(64);
        assert!(
            tampered
                .verify(&key.verifying_key(), &digest(99), NOW)
                .is_err()
        );
    }

    #[test]
    fn signed_but_forged_arithmetic_and_policy_are_rejected() {
        let (model, key) = issue(20);
        let mut mutations = vec![model.clone(); 4];
        mutations[0].receipt.class_policies[0].quantile.quantile_bp = 9_999;
        mutations[1].receipt.artifact.sample_count = 10_000;
        mutations[2].receipt.class_policies[0].fallback_mode =
            Some("strict_conservative".to_string());
        mutations[3].receipt.class_policies[0]
            .quantile
            .finite_sample_coverage_floor_bp = 10_000;
        for mut tampered in mutations {
            // Even the trusted signer cannot authorize false arithmetic when
            // all cryptographic payload hashes and signatures are recomputed.
            resign(&mut tampered, &key);
            let error = tampered
                .verify(&key.verifying_key(), &digest(99), NOW)
                .unwrap_err();
            assert!(error.to_string().contains("recompute"), "{error}");
        }
    }

    #[test]
    fn whole_trajectory_must_be_held_out_even_after_a_fresh_head_is_appended() {
        let (model, key) = issue(20);
        let verified = model
            .verify(&key.verifying_key(), &digest(99), NOW)
            .unwrap();
        let fresh_ids = [digest(500), digest(501)];
        let mut input = candidate(&fresh_ids, 2_000);
        // The newest observation is after cutoff, but an earlier scored input
        // is not. Reject the aggregate instead of laundering it via a new head.
        input.first_observed_at_epoch_secs = model.scope.calibration_cutoff_epoch_secs;
        assert!(input.observed_at_epoch_secs > model.scope.calibration_cutoff_epoch_secs);
        let advisory = verified.assess(&input).unwrap();
        assert_eq!(
            advisory.status,
            BehavioralCalibrationStatus::ObservationNotHeldOut
        );
        assert_unavailable(&advisory);

        // A calibration ID anywhere in the retained trajectory, including an
        // interior observation followed by a fresh head, also refuses coverage.
        let reused_ids = [digest(500), digest(1), digest(501)];
        let advisory = verified.assess(&candidate(&reused_ids, 2_000)).unwrap();
        assert_eq!(
            advisory.status,
            BehavioralCalibrationStatus::CalibrationSampleReused
        );
        assert_unavailable(&advisory);
    }

    #[test]
    fn exact_cohort_and_live_time_are_required_without_fallback_claims() {
        let (model, key) = issue(20);
        let verified = model
            .verify(&key.verifying_key(), &digest(99), NOW)
            .unwrap();
        let ids = [digest(500), digest(501)];
        for changed in 0..3 {
            let mut input = candidate(&ids, 500);
            match changed {
                0 => input.collector_key_id = "other-collector",
                1 => input.workload_id = "other-workload",
                _ => input.measurement_scope = "whole_project",
            }
            let advisory = verified.assess(&input).unwrap();
            assert_eq!(advisory.status, BehavioralCalibrationStatus::CohortMismatch);
            assert_unavailable(&advisory);
        }
        let mut future = candidate(&ids, 500);
        future.observed_at_epoch_secs = NOW + 1;
        let advisory = verified.assess(&future).unwrap();
        assert_eq!(
            advisory.status,
            BehavioralCalibrationStatus::FutureObservation
        );
        assert_unavailable(&advisory);
        assert!(verified.assess(&candidate(&[], 500)).is_err());
        assert!(
            verified
                .assess(&candidate(&[digest(500), digest(500)], 500))
                .is_err()
        );
    }

    #[test]
    fn under_sampled_cohort_requires_strict_review_without_coverage() {
        let (model, key) = issue(2);
        let verified = model
            .verify(&key.verifying_key(), &digest(99), NOW)
            .unwrap();
        let advisory = assess(&verified, 0);
        assert_eq!(
            advisory.status,
            BehavioralCalibrationStatus::InsufficientCalibrationSamples
        );
        assert_eq!(
            advisory.decision,
            Some(BehavioralCalibrationDecision::StrictReview)
        );
        assert_eq!(advisory.benign_score_ceiling_bp, None);
        assert_eq!(advisory.conditional_benign_coverage_floor_bp, None);
        assert_eq!(
            verified.summary().conditional_benign_coverage_floor_bp,
            None
        );
    }

    #[test]
    fn scoped_json_rejects_nested_unknown_fields_and_duplicate_keys() {
        let (model, _) = issue(20);
        for pointer in [
            "/samples/0",
            "/scope",
            "/receipt",
            "/receipt/artifact",
            "/receipt/class_policies/0/quantile",
            "/signature",
        ] {
            let mut value = serde_json::to_value(&model).unwrap();
            value
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(
                    "discarded_unsigned_field".to_string(),
                    serde_json::json!(true),
                );
            assert!(
                serde_json::from_value::<ScopedBehavioralCalibration>(value).is_err(),
                "{pointer}"
            );
        }
        let encoded = serde_json::to_string(&model).unwrap();
        let needle = "\"score_bp\":1000";
        assert!(encoded.contains(needle));
        let duplicate = encoded.replacen(needle, "\"score_bp\":1000,\"score_bp\":1000", 1);
        let error = serde_json::from_str::<ScopedBehavioralCalibration>(&duplicate).unwrap_err();
        assert!(error.to_string().contains("duplicate"), "{error}");
        let mut explicit_null = serde_json::to_value(&model).unwrap();
        explicit_null["receipt"]["signature"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<ScopedBehavioralCalibration>(explicit_null).is_err());
    }

    #[test]
    fn producer_refuses_mixed_labels_unknown_scorers_duplicates_and_overlong_validity() {
        let key = SigningKey::from_bytes(&[87; 32]);
        let mut invalid_samples = samples(20);
        invalid_samples[0].positive = true;
        let mut wrong_class = samples(20);
        wrong_class[0].risk_class = "migration_fixture".to_string();
        let mut duplicate = samples(20);
        duplicate[1] = duplicate[0].clone();
        let mut arbitrary_id = samples(20);
        arbitrary_id[0].sample_id = "unbound-sample".to_string();
        for invalid in [invalid_samples, wrong_class, duplicate, arbitrary_id] {
            assert!(
                ScopedBehavioralCalibration::issue(
                    scope(),
                    digest(99),
                    &invalid,
                    1_000,
                    16,
                    GENERATED_AT,
                    &key,
                )
                .is_err()
            );
        }
        let mut too_long = scope();
        too_long.expires_at_epoch_secs += 32 * 24 * 60 * 60;
        assert!(
            ScopedBehavioralCalibration::issue(
                too_long,
                digest(99),
                &samples(20),
                1_000,
                16,
                GENERATED_AT,
                &key,
            )
            .is_err()
        );
        assert!(
            ScopedBehavioralCalibration::issue(
                scope(),
                digest(99),
                &samples(4097),
                1_000,
                16,
                GENERATED_AT,
                &key,
            )
            .is_err()
        );
    }
}
