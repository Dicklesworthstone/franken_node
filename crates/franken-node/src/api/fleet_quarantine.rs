//! Fleet quarantine/revocation API for bd-tg2.
//!
//! Provides zone/tenant-scoped quarantine, revocation, release, status,
//! and reconcile operations with convergence tracking.
//!
//! Routes:
//! - `POST   /v1/fleet/quarantine`      — quarantine an extension
//! - `POST   /v1/fleet/revoke`          — revoke an extension
//! - `POST   /v1/fleet/release`         — release quarantine for an incident
//! - `GET    /v1/fleet/status`           — fleet status for a zone
//! - `POST   /v1/fleet/reconcile`       — reconcile fleet state
//!
//! Invariants:
//! - INV-FLEET-ZONE-SCOPE   — every operation is scoped to a zone/tenant
//! - INV-FLEET-RECEIPT      — all operations produce signed decision receipts
//! - INV-FLEET-BOUNDED      — all collections are bounded with capacity eviction
//! - INV-FLEET-CONVERGENCE  — convergence state tracked with progress + ETA
//! - INV-FLEET-SAFE-START   — API starts in read-only mode, requires activation
//! - INV-FLEET-ROLLBACK     — release deterministically rolls back quarantine state

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use hex::FromHex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(any(test, feature = "control-plane"))]
use crate::control_plane::fleet_transport::FleetTargetKind;
use crate::control_plane::fleet_transport::{
    FileFleetTransport, FleetAction as PersistedFleetAction, FleetActionRecord,
    FleetTransport as PersistedFleetTransport, FleetTransportError as PersistedFleetTransportError,
};
use crate::push_bounded;

/// Maximum fleet control events before oldest are evicted.
const MAX_FLEET_EVENTS: usize = 4096;

/// Maximum incident handles retained before released entries are reclaimed.
#[cfg(any(test, feature = "control-plane"))]
const MAX_INCIDENTS: usize = 2048;

/// Maximum zone status entries before oldest are evicted.
#[cfg(any(test, feature = "control-plane"))]
const MAX_ZONE_STATUS: usize = 2048;

use super::error::ApiError;
use super::middleware::{AuthIdentity, TraceContext};
#[cfg(any(test, feature = "control-plane"))]
use super::middleware::{
    AuthMethod, EndpointGroup, EndpointLifecycle, PolicyHook, RouteMetadata, enforce_route_contract,
};
use super::trust_card_routes::ApiResponse;

// ── Event Codes ───────────────────────────────────────────────────────────

/// FLEET-001: Quarantine initiated for extension in zone.
pub const FLEET_QUARANTINE_INITIATED: &str = "FLEET-001";

/// FLEET-002: Revocation issued for extension.
pub const FLEET_REVOCATION_ISSUED: &str = "FLEET-002";

/// FLEET-003: Convergence progress updated.
#[cfg(feature = "control-plane")]
pub const FLEET_CONVERGENCE_PROGRESS: &str = "FLEET-003";

/// FLEET-004: Fleet released (quarantine rolled back).
pub const FLEET_RELEASED: &str = "FLEET-004";

/// FLEET-005: Reconcile completed.
pub const FLEET_RECONCILE_COMPLETED: &str = "FLEET-005";

// ── Error Codes ───────────────────────────────────────────────────────────

pub const FLEET_SCOPE_INVALID: &str = "FLEET_SCOPE_INVALID";
#[cfg(any(test, feature = "control-plane"))]
pub const FLEET_ZONE_UNREACHABLE: &str = "FLEET_ZONE_UNREACHABLE";
#[cfg(any(test, feature = "control-plane"))]
pub const FLEET_CONVERGENCE_TIMEOUT: &str = "FLEET_CONVERGENCE_TIMEOUT";
pub const FLEET_ROLLBACK_FAILED: &str = "FLEET_ROLLBACK_FAILED";
pub const FLEET_ROLLBACK_UNVERIFIED: &str = "FLEET_ROLLBACK_UNVERIFIED";
pub const FLEET_NOT_ACTIVATED: &str = "FLEET_NOT_ACTIVATED";
pub const FLEET_OPERATION_ID_EXHAUSTED: &str = "FLEET_OPERATION_ID_EXHAUSTED";
pub const FLEET_RECEIPT_SIGNING_MATERIAL_MISSING: &str = "FLEET_RECEIPT_SIGNING_MATERIAL_MISSING";
#[cfg(any(test, feature = "control-plane"))]
pub const FLEET_INCIDENT_CAPACITY_EXCEEDED: &str = "FLEET_INCIDENT_CAPACITY_EXCEEDED";
#[cfg(any(test, feature = "control-plane"))]
pub const FLEET_ZONE_STATUS_CAPACITY_EXCEEDED: &str = "FLEET_ZONE_STATUS_CAPACITY_EXCEEDED";

/// Internal failure (e.g., durable transport persistence error) raised from the
/// fleet control surface when a non-recoverable invariant is hit on the write path.
pub const FLEET_INTERNAL: &str = "FLEET_INTERNAL";

/// A submitted positive-validation attestation is forged, back-dated, future-dated,
/// signed by an untrusted validator, or otherwise fails verification on submission.
pub const FLEET_RELEASE_VALIDATION_INVALID: &str = "FLEET_RELEASE_VALIDATION_INVALID";
/// A validator equivocated: it signed two conflicting positive-validation
/// statements for the same canonical action (incident + control epoch).
pub const FLEET_VALIDATOR_EQUIVOCATION: &str = "FLEET_VALIDATOR_EQUIVOCATION";

const FLEET_DECISION_SIGNED_PAYLOAD_DOMAIN: &[u8] = b"fleet_decision_receipt_payload_v1:";

/// Domain separator binding the canonical positive-validation payload signed by
/// each fleet release validator. Distinct from the decision-receipt domain so a
/// decision-receipt signature can never be replayed as a positive validation.
const FLEET_RELEASE_VALIDATION_DOMAIN: &[u8] = b"fleet_release_positive_validation_v1:";

/// Default quorum threshold (k) required to release a quarantine/revocation when a
/// release-validation policy is configured without an explicit quorum.
const DEFAULT_RELEASE_VALIDATION_QUORUM: usize = 2;

/// Default maximum age of a positive validation before it is treated as stale.
const DEFAULT_RELEASE_VALIDATION_MAX_AGE_SECS: i64 = 3600;

/// Tolerated clock skew for validations dated slightly in the future.
const RELEASE_VALIDATION_FUTURE_SKEW_SECS: i64 = 60;

/// Bound on stored positive validations per incident and recorded fault receipts.
const MAX_RELEASE_VALIDATIONS_PER_INCIDENT: usize = 64;
const MAX_VALIDATOR_FAULT_RECEIPTS: usize = 256;

// ── Invariant Tags ────────────────────────────────────────────────────────

#[cfg(feature = "control-plane")]
pub const INV_FLEET_ZONE_SCOPE: &str = "INV-FLEET-ZONE-SCOPE";
#[cfg(feature = "control-plane")]
pub const INV_FLEET_RECEIPT: &str = "INV-FLEET-RECEIPT";
#[cfg(feature = "control-plane")]
pub const INV_FLEET_CONVERGENCE: &str = "INV-FLEET-CONVERGENCE";
#[cfg(feature = "control-plane")]
pub const INV_FLEET_SAFE_START: &str = "INV-FLEET-SAFE-START";
#[cfg(feature = "control-plane")]
pub const INV_FLEET_ROLLBACK: &str = "INV-FLEET-ROLLBACK";

// ── Domain Types ──────────────────────────────────────────────────────────

/// Quarantine scope limits blast-radius to zones/tenants.
/// Enforces INV-FLEET-ZONE-SCOPE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineScope {
    /// Zone identifier (required).
    pub zone_id: String,
    /// Optional tenant narrowing within zone.
    pub tenant_id: Option<String>,
    /// Blast-radius metadata: number of affected nodes.
    pub affected_nodes: u32,
    /// Human-readable reason for quarantine.
    pub reason: String,
}

/// Revocation scope with extension and zone targeting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationScope {
    /// Zone identifier (required).
    pub zone_id: String,
    /// Optional tenant narrowing.
    pub tenant_id: Option<String>,
    /// Severity of the revocation.
    pub severity: RevocationSeverity,
    /// Human-readable reason.
    pub reason: String,
}

/// Severity of a revocation action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationSeverity {
    /// Advisory only — logged but not enforced.
    Advisory,
    /// Mandatory — extension disabled immediately.
    Mandatory,
    /// Emergency — extension disabled + incident created.
    Emergency,
}

/// A fleet action requested by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetAction {
    /// Quarantine an extension in a scope.
    Quarantine {
        extension_id: String,
        scope: QuarantineScope,
    },
    /// Revoke an extension.
    Revoke {
        extension_id: String,
        scope: RevocationScope,
    },
    /// Release a quarantine incident.
    Release { incident_id: String },
    /// Publish a policy update for downstream fleet agents.
    PolicyUpdate {
        policy_version: String,
        summary: String,
    },
    /// Query fleet status for a zone.
    Status { zone_id: String },
    /// Reconcile fleet state across zones.
    Reconcile,
}

/// Result of a fleet action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetActionResult {
    /// Unique operation ID for tracking.
    pub operation_id: String,
    /// The action that was performed.
    pub action_type: String,
    /// Whether the action completed successfully.
    pub success: bool,
    /// Signed decision receipt (INV-FLEET-RECEIPT).
    pub receipt: DecisionReceipt,
    /// Convergence state for asynchronous actions.
    pub convergence: Option<ConvergenceState>,
    /// Trace ID for correlation.
    pub trace_id: String,
    /// Event code emitted.
    pub event_code: String,
}

/// Signed decision receipt for every fleet operation.
/// Enforces INV-FLEET-RECEIPT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceipt {
    /// Operation identifier this receipt authorizes.
    pub operation_id: String,
    /// Receipt identifier.
    pub receipt_id: String,
    /// Principal who issued the action.
    pub issuer: String,
    /// Timestamp of issuance.
    pub issued_at: String,
    /// Zone this receipt applies to.
    pub zone_id: String,
    /// Hash of the decision payload for tamper detection.
    pub payload_hash: String,
    /// Canonical action payload bound into `payload_hash` and the signature.
    pub decision_payload: DecisionReceiptPayload,
    /// Detached Ed25519 signature over the decision receipt fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<DecisionReceiptSignature>,
}

/// Canonical action payload bound into a fleet decision receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceiptPayload {
    /// Stable action type: quarantine, revoke, release, or reconcile.
    pub action_type: String,
    /// Extension subject for extension-scoped actions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<String>,
    /// Incident subject for incident-scoped actions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// Canonical scope snapshot for the decision.
    pub scope: DecisionReceiptScope,
    /// Human/operator reason bound to the decision.
    pub reason: String,
    /// Fleet event code emitted for this decision.
    pub event_code: String,
}

impl DecisionReceiptPayload {
    /// Creates a decision receipt payload for fleet quarantine action.
    ///
    /// Generates a tamper-evident payload for isolating an extension across fleet nodes
    /// to prevent further execution while preserving audit trail.
    ///
    /// ## Parameters
    /// - `extension_id`: Unique identifier of the extension to quarantine
    /// - `scope`: Quarantine scope defining zone, tenant, affected nodes, and reason
    ///
    /// ## Semantics
    /// - Action type: "quarantine"
    /// - Event code: [`FLEET_QUARANTINE_INITIATED`]
    /// - Subject: Extension (via `extension_id`)
    /// - Scope: Zone-based with optional tenant filtering
    ///
    /// ## Lifecycle
    /// 1. Fleet manager receives quarantine request
    /// 2. This payload is bound into a [`DecisionReceipt`] with cryptographic signature
    /// 3. Receipt is propagated to affected nodes for enforcement
    /// 4. Extension execution is suspended until release or rollback
    ///
    /// ## Related Types
    /// - [`QuarantineScope`]: Defines blast radius and reason
    /// - [`DecisionReceipt`]: Container with signature verification
    /// - [`FleetActionResult`]: Async result with convergence tracking
    ///
    /// # Examples
    /// ```ignore
    /// let scope = QuarantineScope {
    ///     zone_id: "prod-us-east".to_string(),
    ///     tenant_id: Some("tenant-a".to_string()),
    ///     affected_nodes: 12,
    ///     reason: "suspicious extension activity".to_string(),
    /// };
    /// let payload = DecisionReceiptPayload::quarantine("ext.audit", &scope);
    /// assert_eq!(payload.action_type, "quarantine");
    /// ```
    #[must_use]
    pub fn quarantine(extension_id: &str, scope: &QuarantineScope) -> Self {
        Self {
            action_type: "quarantine".to_string(),
            extension_id: Some(extension_id.to_string()),
            incident_id: None,
            scope: DecisionReceiptScope {
                zone_id: scope.zone_id.clone(),
                tenant_id: scope.tenant_id.clone(),
                affected_nodes: Some(scope.affected_nodes),
                revocation_severity: None,
            },
            reason: scope.reason.clone(),
            event_code: FLEET_QUARANTINE_INITIATED.to_string(),
        }
    }

    /// Creates a decision receipt payload for fleet revocation action.
    ///
    /// Generates a tamper-evident payload for permanently revoking an extension's
    /// execution privileges based on severity assessment.
    ///
    /// ## Parameters
    /// - `extension_id`: Unique identifier of the extension to revoke
    /// - `scope`: Revocation scope defining zone, tenant, severity, and reason
    ///
    /// ## Semantics
    /// - Action type: "revoke"
    /// - Event code: [`FLEET_REVOCATION_ISSUED`]
    /// - Subject: Extension (via `extension_id`)
    /// - Scope: Zone-based with severity-driven enforcement
    ///
    /// ## Lifecycle
    /// 1. Fleet manager assesses revocation severity and scope
    /// 2. This payload is bound into a [`DecisionReceipt`] with cryptographic signature
    /// 3. Receipt is distributed to enforcement points
    /// 4. Extension is permanently blocked (irreversible without manual intervention)
    ///
    /// ## Related Types
    /// - [`RevocationScope`]: Defines severity and enforcement scope
    /// - [`RevocationSeverity`]: Enumeration of revocation severity levels
    /// - [`DecisionReceipt`]: Signed container for audit and verification
    ///
    /// # Examples
    /// ```ignore
    /// let scope = RevocationScope {
    ///     zone_id: "prod-us-east".to_string(),
    ///     tenant_id: None,
    ///     severity: RevocationSeverity::Emergency,
    ///     reason: "publisher trust root revoked".to_string(),
    /// };
    /// let payload = DecisionReceiptPayload::revoke("ext.audit", &scope);
    /// assert_eq!(payload.event_code, FLEET_REVOCATION_ISSUED);
    /// ```
    #[must_use]
    pub fn revoke(extension_id: &str, scope: &RevocationScope) -> Self {
        Self {
            action_type: "revoke".to_string(),
            extension_id: Some(extension_id.to_string()),
            incident_id: None,
            scope: DecisionReceiptScope {
                zone_id: scope.zone_id.clone(),
                tenant_id: scope.tenant_id.clone(),
                affected_nodes: None,
                revocation_severity: Some(scope.severity),
            },
            reason: scope.reason.clone(),
            event_code: FLEET_REVOCATION_ISSUED.to_string(),
        }
    }

    /// Creates a decision receipt payload for fleet release action.
    ///
    /// Generates a tamper-evident payload for releasing quarantined resources
    /// after successful incident resolution or false positive determination.
    ///
    /// ## Parameters
    /// - `incident_id`: Unique identifier of the resolved incident
    /// - `zone_id`: Zone where quarantine should be lifted
    /// - `reason`: Human-readable justification for release
    ///
    /// ## Semantics
    /// - Action type: "release"
    /// - Event code: [`FLEET_RELEASED`]
    /// - Subject: Incident (via `incident_id`)
    /// - Scope: Zone-wide release of quarantine measures
    ///
    /// ## Lifecycle
    /// 1. Incident investigation completes successfully
    /// 2. This payload is bound into a [`DecisionReceipt`] with signature
    /// 3. Receipt authorizes lifting quarantine restrictions
    /// 4. Normal operations resume for affected resources
    ///
    /// ## Related Types
    /// - [`DecisionReceiptScope`]: Zone-scoped enforcement boundary
    /// - [`FleetActionResult`]: Contains convergence state for async release
    ///
    /// # Examples
    /// ```ignore
    /// let payload = DecisionReceiptPayload::release(
    ///     "inc-op-42",
    ///     "prod-us-east",
    ///     "false positive cleared",
    /// );
    /// assert_eq!(payload.incident_id.as_deref(), Some("inc-op-42"));
    /// ```
    #[must_use]
    pub fn release(incident_id: &str, zone_id: &str, reason: &str) -> Self {
        Self {
            action_type: "release".to_string(),
            extension_id: None,
            incident_id: Some(incident_id.to_string()),
            scope: DecisionReceiptScope::zone(zone_id),
            reason: reason.to_string(),
            event_code: FLEET_RELEASED.to_string(),
        }
    }

    /// Creates a decision receipt payload for fleet rollback action.
    ///
    /// Generates a tamper-evident payload for emergency rollback of fleet operations
    /// when incidents require immediate state restoration.
    ///
    /// ## Parameters
    /// - `incident_id`: Unique identifier of the triggering incident
    /// - `zone_id`: Zone requiring emergency rollback
    /// - `reason`: Human-readable justification for rollback action
    ///
    /// ## Semantics
    /// - Action type: "rollback"
    /// - Event code: "FLEET-ROLLBACK"
    /// - Subject: Incident (via `incident_id`)
    /// - Scope: Zone-wide state restoration
    ///
    /// ## Lifecycle
    /// 1. Critical incident detected requiring immediate state restoration
    /// 2. This payload is bound into a [`DecisionReceipt`] for authorization
    /// 3. Receipt triggers emergency rollback procedures
    /// 4. Fleet state is restored to last known-good configuration
    ///
    /// ## Safety
    /// Rollback operations are irreversible and may result in data loss.
    /// Use only when incident severity justifies potential data loss risk.
    ///
    /// ## Related Types
    /// - [`DecisionReceiptScope`]: Zone-scoped rollback boundary
    /// - [`FleetActionResult`]: Tracks rollback convergence state
    ///
    /// # Examples
    /// ```ignore
    /// let payload = DecisionReceiptPayload::rollback(
    ///     "inc-op-42",
    ///     "prod-us-east",
    ///     "rollback signed quarantine state",
    /// );
    /// assert_eq!(payload.action_type, "rollback");
    /// ```
    #[must_use]
    pub fn rollback(incident_id: &str, zone_id: &str, reason: &str) -> Self {
        Self {
            action_type: "rollback".to_string(),
            extension_id: None,
            incident_id: Some(incident_id.to_string()),
            scope: DecisionReceiptScope::zone(zone_id),
            reason: reason.to_string(),
            event_code: "FLEET-ROLLBACK".to_string(),
        }
    }

    /// Creates a decision receipt payload for fleet reconciliation action.
    ///
    /// Generates a tamper-evident payload for global fleet state reconciliation
    /// to ensure consistency across all zones and resolve drift.
    ///
    /// ## Semantics
    /// - Action type: "reconcile"
    /// - Event code: [`FLEET_RECONCILE_COMPLETED`]
    /// - Subject: Global fleet state (no specific extension or incident)
    /// - Scope: All zones ("all")
    ///
    /// ## Lifecycle
    /// 1. Fleet manager initiates periodic or emergency reconciliation
    /// 2. This payload is bound into a [`DecisionReceipt`] for audit trail
    /// 3. Receipt authorizes cross-zone consistency verification
    /// 4. State discrepancies are resolved and normalized
    ///
    /// ## Use Cases
    /// - Periodic maintenance reconciliation
    /// - Recovery from network partition events
    /// - Resolution of configuration drift
    /// - Post-incident state verification
    ///
    /// ## Related Types
    /// - [`DecisionReceiptScope`]: Global scope covering all zones
    /// - [`ConvergenceState`]: Tracks reconciliation progress across zones
    ///
    /// # Examples
    /// ```ignore
    /// let payload = DecisionReceiptPayload::reconcile();
    /// assert_eq!(payload.scope.zone_id, "all");
    /// ```
    #[must_use]
    pub fn reconcile() -> Self {
        Self {
            action_type: "reconcile".to_string(),
            extension_id: None,
            incident_id: None,
            scope: DecisionReceiptScope::zone("all"),
            reason: "fleet reconcile".to_string(),
            event_code: FLEET_RECONCILE_COMPLETED.to_string(),
        }
    }

    fn append_framed(&self, buffer: &mut Vec<u8>) {
        extend_len_prefixed(buffer, &self.action_type);
        extend_optional_len_prefixed(buffer, self.extension_id.as_deref());
        extend_optional_len_prefixed(buffer, self.incident_id.as_deref());
        self.scope.append_framed(buffer);
        extend_len_prefixed(buffer, &self.reason);
        extend_len_prefixed(buffer, &self.event_code);
    }
}

/// Canonical scope payload bound into a fleet decision receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceiptScope {
    /// Zone identifier for the decision scope.
    pub zone_id: String,
    /// Optional tenant narrowing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Affected node count when present in the source scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_nodes: Option<u32>,
    /// Revocation severity when present in the source scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_severity: Option<RevocationSeverity>,
}

impl DecisionReceiptScope {
    /// # Examples
    /// ```ignore
    /// let scope = DecisionReceiptScope::zone("prod-us-east");
    /// assert_eq!(scope.zone_id, "prod-us-east");
    /// assert!(scope.tenant_id.is_none());
    /// ```
    #[must_use]
    pub fn zone(zone_id: &str) -> Self {
        Self {
            zone_id: zone_id.to_string(),
            tenant_id: None,
            affected_nodes: None,
            revocation_severity: None,
        }
    }

    fn append_framed(&self, buffer: &mut Vec<u8>) {
        extend_len_prefixed(buffer, &self.zone_id);
        extend_optional_len_prefixed(buffer, self.tenant_id.as_deref());
        extend_optional_u32(buffer, self.affected_nodes);
        extend_optional_len_prefixed(
            buffer,
            self.revocation_severity.map(revocation_severity_tag),
        );
    }
}

/// Ed25519 signature envelope for fleet decision receipts.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceiptSignature {
    /// Signature algorithm.
    pub algorithm: String,
    /// Hex-encoded Ed25519 verifying key.
    pub public_key_hex: String,
    /// Stable key identifier derived from the verifying key.
    pub key_id: String,
    /// Where signing material was sourced from.
    pub key_source: String,
    /// Identity that produced the receipt signature.
    pub signing_identity: String,
    /// Scope the signature is valid for.
    pub trust_scope: String,
    /// SHA-256 of the signed receipt payload.
    pub signed_payload_sha256: String,
    /// Hex-encoded Ed25519 signature.
    pub signature_hex: String,
}

impl std::fmt::Debug for DecisionReceiptSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionReceiptSignature")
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

/// Trusted fleet decision-receipt verification root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDecisionTrustRoot {
    /// Stable key identifier derived from the verifying key.
    pub key_id: String,
    /// Hex-encoded Ed25519 verifying key.
    pub public_key_hex: String,
}

impl FleetDecisionTrustRoot {
    /// Build a fleet trust root from configured Ed25519 verifying-key material.
    ///
    /// # Examples
    /// ```ignore
    /// let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
    /// let trust_root = FleetDecisionTrustRoot::from_verifying_key(&signing_key.verifying_key());
    /// assert!(!trust_root.key_id.is_empty());
    /// ```
    #[must_use]
    pub fn from_verifying_key(verifying_key: &VerifyingKey) -> Self {
        Self {
            key_id: crate::supply_chain::artifact_signing::KeyId::from_verifying_key(verifying_key)
                .to_string(),
            public_key_hex: hex::encode(verifying_key.to_bytes()),
        }
    }
}

fn extend_len_prefixed(buffer: &mut Vec<u8>, field: &str) {
    let field_len = u64::try_from(field.len()).unwrap_or(u64::MAX);
    buffer.extend_from_slice(&field_len.to_le_bytes());
    buffer.extend_from_slice(field.as_bytes());
}

fn extend_optional_len_prefixed(buffer: &mut Vec<u8>, field: Option<&str>) {
    match field {
        Some(field) => {
            buffer.push(1);
            extend_len_prefixed(buffer, field);
        }
        None => buffer.push(0),
    }
}

fn extend_optional_u32(buffer: &mut Vec<u8>, value: Option<u32>) {
    match value {
        Some(value) => {
            buffer.push(1);
            buffer.extend_from_slice(&value.to_le_bytes());
        }
        None => buffer.push(0),
    }
}

fn revocation_severity_tag(severity: RevocationSeverity) -> &'static str {
    match severity {
        RevocationSeverity::Advisory => "advisory",
        RevocationSeverity::Mandatory => "mandatory",
        RevocationSeverity::Emergency => "emergency",
    }
}

/// Computes canonical hash of fleet decision receipt payload for tamper detection.
///
/// # Examples
/// ```ignore
/// let payload = DecisionReceiptPayload::reconcile();
/// let hash = canonical_decision_receipt_payload_hash(
///     "op-1",
///     "fleet-admin",
///     "all",
///     "2026-04-24T00:00:00Z",
///     &payload,
/// );
/// assert_eq!(hash.len(), 64);
/// ```
#[must_use]
pub fn canonical_decision_receipt_payload_hash(
    operation_id: &str,
    principal: &str,
    zone_id: &str,
    timestamp: &str,
    decision_payload: &DecisionReceiptPayload,
) -> String {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"fleet_receipt_v1:");
    for field in [operation_id, principal, zone_id, timestamp] {
        extend_len_prefixed(&mut payload, field);
    }
    decision_payload.append_framed(&mut payload);
    hex::encode(Sha256::digest(&payload))
}

/// Canonical, length-prefixed byte encoding of a decision receipt's signed
/// payload. This is the exact preimage over which the receipt signature is
/// computed, so external verifiers (and golden-vector conformance tests) can
/// reconstruct it deterministically. Exposed publicly as part of the receipt's
/// verifiable contract; the internal `append_framed` framing stays private.
pub fn decision_receipt_payload_bytes(receipt: &DecisionReceipt) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"franken_node_fleet_decision_receipt_v1:");
    for field in [
        receipt.operation_id.as_str(),
        receipt.receipt_id.as_str(),
        receipt.issuer.as_str(),
        receipt.issued_at.as_str(),
        receipt.zone_id.as_str(),
        receipt.payload_hash.as_str(),
    ] {
        extend_len_prefixed(&mut payload, field);
    }
    receipt.decision_payload.append_framed(&mut payload);
    payload
}

fn decision_receipt_signed_payload_sha256(payload: &[u8]) -> String {
    let mut payload_hasher = Sha256::new();
    payload_hasher.update(FLEET_DECISION_SIGNED_PAYLOAD_DOMAIN);
    payload_hasher.update((u64::try_from(payload.len()).unwrap_or(u64::MAX)).to_le_bytes());
    payload_hasher.update(payload);
    hex::encode(payload_hasher.finalize())
}

/// Create an Ed25519 signature envelope for a fleet decision receipt.
///
/// # Examples
/// ```ignore
/// let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]);
/// let mut receipt = DecisionReceipt {
///     operation_id: "op-1".to_string(),
///     receipt_id: "rcpt-op-1".to_string(),
///     issuer: "fleet-admin".to_string(),
///     issued_at: "2026-04-24T00:00:00Z".to_string(),
///     zone_id: "prod-us-east".to_string(),
///     payload_hash: canonical_decision_receipt_payload_hash(
///         "op-1",
///         "fleet-admin",
///         "prod-us-east",
///         "2026-04-24T00:00:00Z",
///         &DecisionReceiptPayload::reconcile(),
///     ),
///     decision_payload: DecisionReceiptPayload::reconcile(),
///     signature: None,
/// };
/// let signature = sign_decision_receipt(&receipt, &signing_key, "test", "fleet-control-plane");
/// receipt.signature = Some(signature);
/// assert!(receipt.signature.is_some());
/// ```
#[must_use]
pub fn sign_decision_receipt(
    receipt: &DecisionReceipt,
    signing_key: &ed25519_dalek::SigningKey,
    key_source: &str,
    signing_identity: &str,
) -> DecisionReceiptSignature {
    let payload = decision_receipt_payload_bytes(receipt);
    let signature = signing_key.sign(&payload);
    let verifying_key = signing_key.verifying_key();

    DecisionReceiptSignature {
        algorithm: "ed25519".to_string(),
        public_key_hex: hex::encode(verifying_key.to_bytes()),
        key_id: crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
            .to_string(),
        key_source: key_source.to_string(),
        signing_identity: signing_identity.to_string(),
        trust_scope: "fleet_decision".to_string(),
        signed_payload_sha256: decision_receipt_signed_payload_sha256(&payload),
        signature_hex: hex::encode(signature.to_bytes()),
    }
}

/// Verify the embedded Ed25519 signature on a fleet decision receipt.
///
/// # Examples
/// ```ignore
/// let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]);
/// let verifying_key = signing_key.verifying_key();
/// let decision_payload = DecisionReceiptPayload::reconcile();
/// let mut receipt = DecisionReceipt {
///     operation_id: "op-1".to_string(),
///     receipt_id: "rcpt-op-1".to_string(),
///     issuer: "fleet-admin".to_string(),
///     issued_at: "2026-04-24T00:00:00Z".to_string(),
///     zone_id: "all".to_string(),
///     payload_hash: canonical_decision_receipt_payload_hash(
///         "op-1",
///         "fleet-admin",
///         "all",
///         "2026-04-24T00:00:00Z",
///         &decision_payload,
///     ),
///     decision_payload,
///     signature: None,
/// };
/// receipt.signature = Some(sign_decision_receipt(
///     &receipt,
///     &signing_key,
///     "test",
///     "fleet-control-plane",
/// ));
/// let trust_root = FleetDecisionTrustRoot::from_verifying_key(&verifying_key);
/// assert!(verify_decision_receipt_signature_with_trust_roots(
///     &receipt,
///     &[trust_root],
/// ));
/// ```
#[must_use]
pub fn verify_decision_receipt_signature(receipt: &DecisionReceipt) -> bool {
    verify_decision_receipt_signature_with_trust_roots(receipt, &[])
}

/// Verify a fleet decision receipt against configured trusted fleet roots.
///
/// # Examples
/// ```ignore
/// let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11_u8; 32]);
/// let decision_payload = DecisionReceiptPayload::reconcile();
/// let mut receipt = DecisionReceipt {
///     operation_id: "op-1".to_string(),
///     receipt_id: "rcpt-op-1".to_string(),
///     issuer: "fleet-admin".to_string(),
///     issued_at: "2026-04-24T00:00:00Z".to_string(),
///     zone_id: "all".to_string(),
///     payload_hash: canonical_decision_receipt_payload_hash(
///         "op-1",
///         "fleet-admin",
///         "all",
///         "2026-04-24T00:00:00Z",
///         &decision_payload,
///     ),
///     decision_payload,
///     signature: None,
/// };
/// receipt.signature = Some(sign_decision_receipt(
///     &receipt,
///     &signing_key,
///     "test",
///     "fleet-control-plane",
/// ));
/// let trust_root =
///     FleetDecisionTrustRoot::from_verifying_key(&signing_key.verifying_key());
/// assert!(verify_decision_receipt_signature_with_trust_roots(
///     &receipt,
///     &[trust_root],
/// ));
/// ```
#[must_use]
pub fn verify_decision_receipt_signature_with_trust_roots(
    receipt: &DecisionReceipt,
    trust_roots: &[FleetDecisionTrustRoot],
) -> bool {
    let Some(signature) = &receipt.signature else {
        return false;
    };
    // Compute both ct_eq results before reducing with `||` so the operator's short-circuit
    // does not leak which signature header field mismatched.
    let algorithm_matches = crate::security::constant_time::ct_eq(&signature.algorithm, "ed25519");
    let trust_scope_matches =
        crate::security::constant_time::ct_eq(&signature.trust_scope, "fleet_decision");
    if !algorithm_matches || !trust_scope_matches {
        return false;
    }

    let Some(verifying_key) = trusted_receipt_verifying_key(signature, trust_roots) else {
        return false;
    };

    let expected_decision_payload_hash = canonical_decision_receipt_payload_hash(
        &receipt.operation_id,
        &receipt.issuer,
        &receipt.zone_id,
        &receipt.issued_at,
        &receipt.decision_payload,
    );
    if !crate::security::constant_time::ct_eq(
        &receipt.payload_hash,
        &expected_decision_payload_hash,
    ) {
        return false;
    }

    let payload = decision_receipt_payload_bytes(receipt);
    let expected_payload_hash = decision_receipt_signed_payload_sha256(&payload);
    if !crate::security::constant_time::ct_eq(
        &signature.signed_payload_sha256,
        &expected_payload_hash,
    ) {
        return false;
    }

    let Ok(receipt_signature_bytes) = Vec::from_hex(&signature.signature_hex) else {
        return false;
    };
    let Ok(receipt_signature) = Signature::from_slice(&receipt_signature_bytes) else {
        return false;
    };
    verifying_key
        .verify_strict(&payload, &receipt_signature)
        .is_ok()
}

fn trusted_receipt_verifying_key(
    signature: &DecisionReceiptSignature,
    trust_roots: &[FleetDecisionTrustRoot],
) -> Option<VerifyingKey> {
    if trust_roots.is_empty() {
        return None;
    }

    let signature_public_key = decode_ed25519_public_key_hex(&signature.public_key_hex)?;
    for trust_root in trust_roots {
        if trust_root.key_id.trim().is_empty() || trust_root.public_key_hex.trim().is_empty() {
            continue;
        }
        if !crate::security::constant_time::ct_eq(&signature.key_id, &trust_root.key_id) {
            continue;
        }

        let Some(trusted_public_key) = decode_ed25519_public_key_hex(&trust_root.public_key_hex)
        else {
            continue;
        };
        if !crate::security::constant_time::ct_eq_bytes(&signature_public_key, &trusted_public_key)
        {
            continue;
        }

        let Ok(verifying_key) = VerifyingKey::from_bytes(&trusted_public_key) else {
            continue;
        };
        let expected_key_id =
            crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
                .to_string();
        if !crate::security::constant_time::ct_eq(&trust_root.key_id, &expected_key_id) {
            continue;
        }
        return Some(verifying_key);
    }

    None
}

fn decode_ed25519_public_key_hex(public_key_hex: &str) -> Option<[u8; 32]> {
    <[u8; 32]>::from_hex(public_key_hex).ok()
}

// ── Accountable release: signed positive validations ──────────────────────

/// A signed attestation from a fleet validator that the trigger conditions for a
/// quarantine/revocation incident have been positively resolved.
///
/// Release from quarantine is no longer a local state mutation: it requires a
/// k-of-n quorum of these attestations, each independently signed over the
/// canonical action (incident + control epoch). Because the verdict is bound into
/// the signed payload, a validator that signs two conflicting statements for the
/// same canonical action produces a non-repudiable equivocation proof.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositiveValidation {
    /// Incident the validation attests to.
    pub incident_id: String,
    /// Extension whose trigger conditions are attested resolved.
    pub extension_id: String,
    /// Canonical action type being released ("quarantine" or "revoke").
    pub action_type: String,
    /// Zone the incident belongs to.
    pub zone_id: String,
    /// Control epoch binding the validation to a specific incarnation of the action.
    pub control_epoch: u64,
    /// Validator verdict: `true` attests the conditions are resolved.
    pub resolved: bool,
    /// RFC 3339 timestamp the validator issued the attestation.
    pub issued_at: String,
    /// Stable key identifier of the validator's verifying key.
    pub validator_key_id: String,
    /// Hex-encoded Ed25519 verifying key of the validator.
    pub public_key_hex: String,
    /// Hex-encoded Ed25519 signature over the canonical validation payload.
    pub signature_hex: String,
}

impl std::fmt::Debug for PositiveValidation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PositiveValidation")
            .field("incident_id", &self.incident_id)
            .field("extension_id", &self.extension_id)
            .field("action_type", &self.action_type)
            .field("zone_id", &self.zone_id)
            .field("control_epoch", &self.control_epoch)
            .field("resolved", &self.resolved)
            .field("issued_at", &self.issued_at)
            .field("validator_key_id", &self.validator_key_id)
            .field("public_key_hex", &self.public_key_hex)
            .field("signature_hex", &"[REDACTED]")
            .finish()
    }
}

impl PositiveValidation {
    /// Returns `true` when two validations bind the same canonical *semantics*
    /// (verdict + target action) for the same incident/epoch, ignoring the
    /// per-issue timestamp and signature. Two validations that agree semantically
    /// are refreshes; two that disagree are equivocation.
    fn semantics_agree(&self, other: &Self) -> bool {
        self.resolved == other.resolved
            && crate::security::constant_time::ct_eq(&self.extension_id, &other.extension_id)
            && crate::security::constant_time::ct_eq(&self.action_type, &other.action_type)
            && crate::security::constant_time::ct_eq(&self.zone_id, &other.zone_id)
    }
}

/// Canonical, length-prefixed, domain-separated byte encoding of the fields a
/// validator signs. The verdict and control epoch are bound so the signature
/// cannot be re-pointed at a different decision or verdict.
fn positive_validation_signed_bytes(
    incident_id: &str,
    extension_id: &str,
    action_type: &str,
    zone_id: &str,
    control_epoch: u64,
    resolved: bool,
    issued_at: &str,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(FLEET_RELEASE_VALIDATION_DOMAIN);
    for field in [incident_id, extension_id, action_type, zone_id, issued_at] {
        extend_len_prefixed(&mut payload, field);
    }
    payload.extend_from_slice(&control_epoch.to_le_bytes());
    payload.push(u8::from(resolved));
    payload
}

/// Produce a signed [`PositiveValidation`] from a validator's signing key.
///
/// # Examples
/// ```ignore
/// let signing_key = ed25519_dalek::SigningKey::from_bytes(&[3_u8; 32]);
/// let validation = sign_positive_validation(
///     &signing_key,
///     "inc-fleet-op-1",
///     "ext.audit",
///     "quarantine",
///     "prod-us-east",
///     0,
///     true,
///     "2026-06-09T00:00:00+00:00",
/// );
/// assert!(validation.resolved);
/// ```
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_positive_validation(
    signing_key: &ed25519_dalek::SigningKey,
    incident_id: &str,
    extension_id: &str,
    action_type: &str,
    zone_id: &str,
    control_epoch: u64,
    resolved: bool,
    issued_at: &str,
) -> PositiveValidation {
    let payload = positive_validation_signed_bytes(
        incident_id,
        extension_id,
        action_type,
        zone_id,
        control_epoch,
        resolved,
        issued_at,
    );
    let signature = signing_key.sign(&payload);
    let verifying_key = signing_key.verifying_key();
    PositiveValidation {
        incident_id: incident_id.to_string(),
        extension_id: extension_id.to_string(),
        action_type: action_type.to_string(),
        zone_id: zone_id.to_string(),
        control_epoch,
        resolved,
        issued_at: issued_at.to_string(),
        validator_key_id: crate::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &verifying_key,
        )
        .to_string(),
        public_key_hex: hex::encode(verifying_key.to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    }
}

/// Verify that a positive validation carries a valid Ed25519 signature produced by
/// one of the trusted validator roots. Returns `true` only when the embedded key
/// is in the trusted set AND the signature verifies over the canonical payload.
#[must_use]
fn verify_positive_validation_signature(
    validation: &PositiveValidation,
    trusted_validators: &[FleetDecisionTrustRoot],
) -> bool {
    let Some(verifying_key) = trusted_validator_verifying_key(validation, trusted_validators)
    else {
        return false;
    };
    let payload = positive_validation_signed_bytes(
        &validation.incident_id,
        &validation.extension_id,
        &validation.action_type,
        &validation.zone_id,
        validation.control_epoch,
        validation.resolved,
        &validation.issued_at,
    );
    let Ok(signature_bytes) = Vec::from_hex(&validation.signature_hex) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    verifying_key.verify_strict(&payload, &signature).is_ok()
}

/// Resolve the trusted verifying key for a validation, constant-time matching the
/// embedded key id and bytes against the configured validator roots.
fn trusted_validator_verifying_key(
    validation: &PositiveValidation,
    trusted_validators: &[FleetDecisionTrustRoot],
) -> Option<VerifyingKey> {
    if trusted_validators.is_empty() {
        return None;
    }
    let embedded_public_key = decode_ed25519_public_key_hex(&validation.public_key_hex)?;
    for validator in trusted_validators {
        if validator.key_id.trim().is_empty() || validator.public_key_hex.trim().is_empty() {
            continue;
        }
        if !crate::security::constant_time::ct_eq(&validation.validator_key_id, &validator.key_id) {
            continue;
        }
        let Some(trusted_public_key) = decode_ed25519_public_key_hex(&validator.public_key_hex)
        else {
            continue;
        };
        if !crate::security::constant_time::ct_eq_bytes(&embedded_public_key, &trusted_public_key) {
            continue;
        }
        let Ok(verifying_key) = VerifyingKey::from_bytes(&trusted_public_key) else {
            continue;
        };
        let expected_key_id =
            crate::supply_chain::artifact_signing::KeyId::from_verifying_key(&verifying_key)
                .to_string();
        if !crate::security::constant_time::ct_eq(&validator.key_id, &expected_key_id) {
            continue;
        }
        return Some(verifying_key);
    }
    None
}

/// Policy governing the accountable, k-of-n signed release path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseValidationPolicy {
    /// Number of distinct trusted validators (k) whose resolved attestations are
    /// required before a quarantine/revocation may be released.
    pub quorum_threshold: usize,
    /// Maximum age, in seconds, of a positive validation before it is stale.
    pub max_validation_age_secs: i64,
    /// The trusted validator roots (n) whose signatures are accepted.
    pub validators: Vec<FleetDecisionTrustRoot>,
}

impl ReleaseValidationPolicy {
    /// Build a release-validation policy from a set of validator verifying keys,
    /// using default quorum and freshness settings.
    ///
    /// # Examples
    /// ```ignore
    /// let key = ed25519_dalek::SigningKey::from_bytes(&[1_u8; 32]);
    /// let policy = ReleaseValidationPolicy::from_validator_keys(&[key.verifying_key()]);
    /// assert_eq!(policy.validators.len(), 1);
    /// ```
    #[must_use]
    pub fn from_validator_keys(keys: &[VerifyingKey]) -> Self {
        Self {
            quorum_threshold: DEFAULT_RELEASE_VALIDATION_QUORUM,
            max_validation_age_secs: DEFAULT_RELEASE_VALIDATION_MAX_AGE_SECS,
            validators: keys
                .iter()
                .map(FleetDecisionTrustRoot::from_verifying_key)
                .collect(),
        }
    }

    /// Override the quorum threshold (k).
    #[must_use]
    pub fn with_quorum(mut self, quorum_threshold: usize) -> Self {
        self.quorum_threshold = quorum_threshold;
        self
    }

    /// Override the maximum validation age in seconds.
    #[must_use]
    pub fn with_max_validation_age_secs(mut self, max_validation_age_secs: i64) -> Self {
        self.max_validation_age_secs = max_validation_age_secs;
        self
    }
}

/// A non-repudiable record that a validator equivocated by signing two conflicting
/// positive-validation statements for the same canonical action. The two embedded
/// self-signed validations are themselves the cryptographic proof of fault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorFaultReceipt {
    /// Stable fault classification ("validator_equivocation").
    pub fault_type: String,
    /// Key id of the equivocating validator.
    pub validator_key_id: String,
    /// Incident the conflicting validations targeted.
    pub incident_id: String,
    /// Control epoch the conflicting validations targeted.
    pub control_epoch: u64,
    /// When the equivocation was detected (RFC 3339).
    pub detected_at: String,
    /// The two mutually-conflicting, self-signed validations (the proof).
    pub conflicting: Vec<PositiveValidation>,
}

/// Convergence tracking for fleet propagation.
/// Enforces INV-FLEET-CONVERGENCE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceState {
    /// How many nodes have converged.
    pub converged_nodes: u32,
    /// Total nodes in scope.
    pub total_nodes: u32,
    /// Progress as percentage (0-100).
    pub progress_pct: u8,
    /// Estimated time to full convergence in seconds.
    pub eta_seconds: Option<u32>,
    /// Current convergence phase.
    pub phase: ConvergencePhase,
}

/// Phases of convergence propagation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConvergencePhase {
    /// Action not yet propagated.
    Pending,
    /// Propagation in progress.
    Propagating,
    /// All nodes converged.
    Converged,
    /// Convergence timed out (error state).
    TimedOut,
}

/// Fleet status for a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStatus {
    /// Zone identifier.
    pub zone_id: String,
    /// Number of active quarantines in this zone.
    pub active_quarantines: u32,
    /// Number of active revocations.
    pub active_revocations: u32,
    /// Number of healthy nodes.
    pub healthy_nodes: u32,
    /// Total nodes in zone.
    pub total_nodes: u32,
    /// Whether the API is activated (not in read-only safe-start mode).
    pub activated: bool,
    /// Pending convergence operations.
    pub pending_convergences: Vec<ConvergenceState>,
}

/// Shared node-health vocabulary for transport-backed fleet state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeHealth {
    Healthy,
    Degraded,
    Unreachable,
    Quarantined,
}

/// Per-node fleet heartbeat persisted by transport backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node_id: String,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub quarantine_version: u64,
    pub health: NodeHealth,
}

impl NodeStatus {
    /// # Examples
    /// ```ignore
    /// let status = NodeStatus::new(
    ///     "node-a",
    ///     chrono::Utc::now(),
    ///     7,
    ///     NodeHealth::Healthy,
    /// )?;
    /// assert_eq!(status.node_id, "node-a");
    /// # Ok::<(), FleetTransportError>(())
    /// ```
    pub fn new(
        node_id: impl Into<String>,
        last_seen: chrono::DateTime<chrono::Utc>,
        quarantine_version: u64,
        health: NodeHealth,
    ) -> Result<Self, FleetTransportError> {
        let status = Self {
            node_id: node_id.into(),
            last_seen,
            quarantine_version,
            health,
        };
        status.validate()?;
        Ok(status)
    }

    /// # Examples
    /// ```ignore
    /// let status = NodeStatus::new(
    ///     "node-a",
    ///     chrono::Utc::now(),
    ///     7,
    ///     NodeHealth::Healthy,
    /// )?;
    /// status.validate()?;
    /// # Ok::<(), FleetTransportError>(())
    /// ```
    pub fn validate(&self) -> Result<(), FleetTransportError> {
        validate_node_id(&self.node_id)?;
        Ok(())
    }
}

/// Action-log entry shared across transport implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetActionEnvelope {
    pub action_id: String,
    pub trace_id: String,
    pub zone_id: String,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub quarantine_version: u64,
    pub action: FleetAction,
}

impl FleetActionEnvelope {
    /// # Examples
    /// ```ignore
    /// let envelope = FleetActionEnvelope::new(
    ///     "act-1",
    ///     "trace-1",
    ///     "prod-us-east",
    ///     chrono::Utc::now(),
    ///     3,
    ///     FleetAction::Reconcile,
    /// )?;
    /// assert_eq!(envelope.zone_id, "prod-us-east");
    /// # Ok::<(), FleetTransportError>(())
    /// ```
    pub fn new(
        action_id: impl Into<String>,
        trace_id: impl Into<String>,
        zone_id: impl Into<String>,
        issued_at: chrono::DateTime<chrono::Utc>,
        quarantine_version: u64,
        action: FleetAction,
    ) -> Result<Self, FleetTransportError> {
        let envelope = Self {
            action_id: action_id.into(),
            trace_id: trace_id.into(),
            zone_id: zone_id.into(),
            issued_at,
            quarantine_version,
            action,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// # Examples
    /// ```ignore
    /// let envelope = FleetActionEnvelope::new(
    ///     "act-1",
    ///     "trace-1",
    ///     "prod-us-east",
    ///     chrono::Utc::now(),
    ///     3,
    ///     FleetAction::Status {
    ///         zone_id: "prod-us-east".to_string(),
    ///     },
    /// )?;
    /// envelope.validate()?;
    /// # Ok::<(), FleetTransportError>(())
    /// ```
    pub fn validate(&self) -> Result<(), FleetTransportError> {
        if self.action_id.trim().is_empty() {
            return Err(FleetTransportError::serialization(
                "fleet action envelope action_id must not be empty",
            ));
        }
        if self.trace_id.trim().is_empty() {
            return Err(FleetTransportError::serialization(
                "fleet action envelope trace_id must not be empty",
            ));
        }
        validate_zone_id_for_transport(&self.zone_id)?;

        match &self.action {
            FleetAction::Quarantine { scope, .. } => {
                validate_zone_id_for_transport(&scope.zone_id)?;
                if !crate::security::constant_time::ct_eq(&scope.zone_id, &self.zone_id) {
                    return Err(FleetTransportError::serialization(
                        "quarantine scope zone_id must match envelope zone_id",
                    ));
                }
            }
            FleetAction::Revoke { scope, .. } => {
                validate_zone_id_for_transport(&scope.zone_id)?;
                if !crate::security::constant_time::ct_eq(&scope.zone_id, &self.zone_id) {
                    return Err(FleetTransportError::serialization(
                        "revocation scope zone_id must match envelope zone_id",
                    ));
                }
            }
            FleetAction::Release { incident_id } => {
                if incident_id.trim().is_empty() {
                    return Err(FleetTransportError::serialization(
                        "release incident_id must not be empty",
                    ));
                }
            }
            FleetAction::PolicyUpdate {
                policy_version,
                summary,
            } => {
                if policy_version.trim().is_empty() {
                    return Err(FleetTransportError::serialization(
                        "policy update policy_version must not be empty",
                    ));
                }
                if summary.trim().is_empty() {
                    return Err(FleetTransportError::serialization(
                        "policy update summary must not be empty",
                    ));
                }
            }
            FleetAction::Status { zone_id } => {
                validate_zone_id_for_transport(zone_id)?;
            }
            FleetAction::Reconcile => {}
        }

        Ok(())
    }
}

pub const FLEET_TRANSPORT_SCHEMA_VERSION: &str = "fleet-transport-v1";

/// Canonical transport snapshot used by CLI/status surfaces and backend tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStateSnapshot {
    pub schema_version: String,
    pub actions: Vec<FleetActionEnvelope>,
    pub nodes: Vec<NodeStatus>,
}

impl Default for FleetStateSnapshot {
    fn default() -> Self {
        Self {
            schema_version: FLEET_TRANSPORT_SCHEMA_VERSION.to_string(),
            actions: Vec::new(),
            nodes: Vec::new(),
        }
    }
}

impl FleetStateSnapshot {
    /// # Examples
    /// ```ignore
    /// let snapshot = FleetStateSnapshot::default();
    /// snapshot.validate()?;
    /// # Ok::<(), FleetTransportError>(())
    /// ```
    pub fn validate(&self) -> Result<(), FleetTransportError> {
        if self.schema_version.trim().is_empty() {
            return Err(FleetTransportError::serialization(
                "fleet state snapshot schema_version must not be empty",
            ));
        }
        for action in &self.actions {
            action.validate()?;
        }
        for node in &self.nodes {
            node.validate()?;
        }
        Ok(())
    }
}

/// Stable filesystem layout for transport implementations that persist shared state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStateLayout {
    pub root_dir: PathBuf,
    pub actions_log_path: PathBuf,
    pub node_status_dir: PathBuf,
    pub lock_dir: PathBuf,
    pub policy_state_path: PathBuf,
}

impl FleetStateLayout {
    /// # Examples
    /// ```ignore
    /// let layout = FleetStateLayout::new("/tmp/fleet-state");
    /// assert!(layout.actions_log_path.ends_with("actions.jsonl"));
    /// ```
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let root_dir = root_dir.into();
        Self {
            actions_log_path: root_dir.join("actions.jsonl"),
            node_status_dir: root_dir.join("nodes"),
            lock_dir: root_dir.join("locks"),
            policy_state_path: root_dir.join("policy.json"),
            root_dir,
        }
    }

    /// # Examples
    /// ```ignore
    /// let tempdir = tempfile::tempdir()?;
    /// let layout = FleetStateLayout::new(tempdir.path());
    /// layout.create_all()?;
    /// assert!(layout.node_status_dir.exists());
    /// # Ok::<(), FleetTransportError>(())
    /// ```
    pub fn create_all(&self) -> Result<(), FleetTransportError> {
        std::fs::create_dir_all(&self.root_dir).map_err(|err| {
            FleetTransportError::io(format!(
                "failed creating fleet state root {}: {err}",
                self.root_dir.display()
            ))
        })?;
        std::fs::create_dir_all(&self.node_status_dir).map_err(|err| {
            FleetTransportError::io(format!(
                "failed creating fleet node-status directory {}: {err}",
                self.node_status_dir.display()
            ))
        })?;
        std::fs::create_dir_all(&self.lock_dir).map_err(|err| {
            FleetTransportError::io(format!(
                "failed creating fleet lock directory {}: {err}",
                self.lock_dir.display()
            ))
        })?;
        Ok(())
    }
}

/// Shared transport failure vocabulary for fleet backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetTransportError {
    IoError { detail: String },
    SerializationError { detail: String },
    LockContention { detail: String },
    StaleState { detail: String },
    NotInitialized { detail: String },
}

impl FleetTransportError {
    /// # Examples
    /// ```ignore
    /// let err = FleetTransportError::io("permission denied");
    /// assert_eq!(err.to_string(), "io error: permission denied");
    /// ```
    pub fn io(detail: impl Into<String>) -> Self {
        Self::IoError {
            detail: detail.into(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetTransportError::serialization("missing zone_id");
    /// assert_eq!(err.to_string(), "serialization error: missing zone_id");
    /// ```
    pub fn serialization(detail: impl Into<String>) -> Self {
        Self::SerializationError {
            detail: detail.into(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetTransportError::lock_contention("fleet-state lock busy");
    /// assert_eq!(err.to_string(), "lock contention: fleet-state lock busy");
    /// ```
    pub fn lock_contention(detail: impl Into<String>) -> Self {
        Self::LockContention {
            detail: detail.into(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetTransportError::stale_state("heartbeat older than threshold");
    /// assert_eq!(err.to_string(), "stale state: heartbeat older than threshold");
    /// ```
    pub fn stale_state(detail: impl Into<String>) -> Self {
        Self::StaleState {
            detail: detail.into(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetTransportError::not_initialized("call initialize before append_action");
    /// assert_eq!(err.to_string(), "not initialized: call initialize before append_action");
    /// ```
    pub fn not_initialized(detail: impl Into<String>) -> Self {
        Self::NotInitialized {
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for FleetTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IoError { detail } => write!(f, "io error: {detail}"),
            Self::SerializationError { detail } => write!(f, "serialization error: {detail}"),
            Self::LockContention { detail } => write!(f, "lock contention: {detail}"),
            Self::StaleState { detail } => write!(f, "stale state: {detail}"),
            Self::NotInitialized { detail } => write!(f, "not initialized: {detail}"),
        }
    }
}

impl std::error::Error for FleetTransportError {}

/// Object-safe transport contract for shared fleet state propagation.
pub trait FleetTransport: Send + Sync {
    fn initialize(&self) -> Result<(), FleetTransportError>;

    fn append_action(
        &self,
        action: &FleetActionEnvelope,
    ) -> Result<FleetActionEnvelope, FleetTransportError>;

    fn snapshot(&self) -> Result<FleetStateSnapshot, FleetTransportError>;

    fn record_node_status(&self, status: &NodeStatus) -> Result<NodeStatus, FleetTransportError>;

    fn list_stale_nodes(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        staleness_threshold: Duration,
    ) -> Result<Vec<NodeStatus>, FleetTransportError>;
}

fn validate_zone_id_for_transport(zone_id: &str) -> Result<(), FleetTransportError> {
    if zone_id.trim().is_empty() {
        return Err(FleetTransportError::serialization(
            "zone_id must not be empty",
        ));
    }
    Ok(())
}

fn validate_node_id(node_id: &str) -> Result<(), FleetTransportError> {
    let trimmed = node_id.trim();
    if trimmed.is_empty() {
        return Err(FleetTransportError::serialization(
            "node_id must not be empty",
        ));
    }
    if trimmed.len() > 128 {
        return Err(FleetTransportError::serialization(
            "node_id must be at most 128 characters",
        ));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(FleetTransportError::serialization(
            "node_id must not be `.` or `..`",
        ));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(FleetTransportError::serialization(
            "node_id must match [a-zA-Z0-9._-]{1,128}",
        ));
    }
    Ok(())
}

/// Handle for an incident created by quarantine/revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentHandle {
    /// Incident identifier.
    pub incident_id: String,
    /// Extension that triggered the incident.
    pub extension_id: String,
    /// Zone of the incident.
    pub zone_id: String,
    /// Timestamp of creation.
    pub created_at: String,
    /// Current incident status.
    pub status: IncidentStatus,
    /// Action type that created this incident ("quarantine" or "revoke").
    pub action_type: String,
}

/// Status of a quarantine/revocation incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncidentStatus {
    /// Incident is active.
    Active,
    /// Incident is being resolved.
    Resolving,
    /// Incident has been released/resolved.
    Released,
}

/// Fleet control error with stable error codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetControlError {
    /// Scope validation failed.
    ScopeInvalid { code: String, detail: String },
    /// Target zone is unreachable.
    #[cfg(any(test, feature = "control-plane"))]
    ZoneUnreachable { code: String, zone_id: String },
    /// Convergence timed out.
    #[cfg(any(test, feature = "control-plane"))]
    ConvergenceTimeout { code: String, elapsed_seconds: u32 },
    /// Rollback failed during release.
    RollbackFailed {
        code: String,
        incident_id: String,
        detail: String,
    },
    /// Convergence rollback receipt absent, stale, or invalid.
    RollbackUnverified {
        code: String,
        incident_id: String,
        detail: String,
    },
    /// API not activated (safe-start mode).
    NotActivated { code: String },
    /// Operation identifier space exhausted.
    OperationIdExhausted { code: String },
    /// Required decision-receipt signing material is unavailable.
    ReceiptSigningMaterialMissing { code: String },
    /// Incident registry is full of unreleased entries.
    #[cfg(any(test, feature = "control-plane"))]
    IncidentCapacityExceeded { code: String },
    /// Zone-status registry is full of live entries.
    #[cfg(any(test, feature = "control-plane"))]
    ZoneStatusCapacityExceeded { code: String },
    /// A submitted positive validation failed verification (forged signature,
    /// untrusted validator, stale/back-dated, or future-dated).
    ReleaseValidationInvalid {
        code: String,
        incident_id: String,
        detail: String,
    },
    /// A validator equivocated on the canonical release action; a fault receipt
    /// has been recorded.
    ValidatorEquivocation {
        code: String,
        validator_key_id: String,
        incident_id: String,
        detail: String,
    },
    /// Internal failure (durable transport, invariant violation) on the write path.
    Internal { code: String, detail: String },
}

impl FleetControlError {
    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::scope_invalid("zone_id must not be empty");
    /// assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    /// ```
    pub fn scope_invalid(detail: &str) -> Self {
        Self::ScopeInvalid {
            code: FLEET_SCOPE_INVALID.to_string(),
            detail: detail.to_string(),
        }
    }

    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::zone_unreachable("prod-us-east");
    /// assert_eq!(err.error_code(), FLEET_ZONE_UNREACHABLE);
    /// ```
    pub fn zone_unreachable(zone_id: &str) -> Self {
        Self::ZoneUnreachable {
            code: FLEET_ZONE_UNREACHABLE.to_string(),
            zone_id: zone_id.to_string(),
        }
    }

    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::convergence_timeout(120);
    /// assert_eq!(err.error_code(), FLEET_CONVERGENCE_TIMEOUT);
    /// ```
    pub fn convergence_timeout(elapsed: u32) -> Self {
        Self::ConvergenceTimeout {
            code: FLEET_CONVERGENCE_TIMEOUT.to_string(),
            elapsed_seconds: elapsed,
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::rollback_failed("inc-op-42", "receipt missing");
    /// assert_eq!(err.error_code(), FLEET_ROLLBACK_FAILED);
    /// ```
    pub fn rollback_failed(incident_id: &str, detail: &str) -> Self {
        Self::RollbackFailed {
            code: FLEET_ROLLBACK_FAILED.to_string(),
            incident_id: incident_id.to_string(),
            detail: detail.to_string(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::rollback_unverified("inc-op-42", "signature mismatch");
    /// assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);
    /// ```
    pub fn rollback_unverified(incident_id: &str, detail: &str) -> Self {
        Self::RollbackUnverified {
            code: FLEET_ROLLBACK_UNVERIFIED.to_string(),
            incident_id: incident_id.to_string(),
            detail: detail.to_string(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::not_activated();
    /// assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    /// ```
    pub fn not_activated() -> Self {
        Self::NotActivated {
            code: FLEET_NOT_ACTIVATED.to_string(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::operation_id_exhausted();
    /// assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
    /// ```
    pub fn operation_id_exhausted() -> Self {
        Self::OperationIdExhausted {
            code: FLEET_OPERATION_ID_EXHAUSTED.to_string(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::receipt_signing_material_missing();
    /// assert_eq!(err.error_code(), FLEET_RECEIPT_SIGNING_MATERIAL_MISSING);
    /// ```
    pub fn receipt_signing_material_missing() -> Self {
        Self::ReceiptSigningMaterialMissing {
            code: FLEET_RECEIPT_SIGNING_MATERIAL_MISSING.to_string(),
        }
    }

    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::incident_capacity_exceeded();
    /// assert_eq!(err.error_code(), FLEET_INCIDENT_CAPACITY_EXCEEDED);
    /// ```
    pub fn incident_capacity_exceeded() -> Self {
        Self::IncidentCapacityExceeded {
            code: FLEET_INCIDENT_CAPACITY_EXCEEDED.to_string(),
        }
    }

    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::zone_status_capacity_exceeded();
    /// assert_eq!(err.error_code(), FLEET_ZONE_STATUS_CAPACITY_EXCEEDED);
    /// ```
    pub fn zone_status_capacity_exceeded() -> Self {
        Self::ZoneStatusCapacityExceeded {
            code: FLEET_ZONE_STATUS_CAPACITY_EXCEEDED.to_string(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::release_validation_invalid("inc-op-42", "stale validation");
    /// assert_eq!(err.error_code(), FLEET_RELEASE_VALIDATION_INVALID);
    /// ```
    pub fn release_validation_invalid(incident_id: &str, detail: &str) -> Self {
        Self::ReleaseValidationInvalid {
            code: FLEET_RELEASE_VALIDATION_INVALID.to_string(),
            incident_id: incident_id.to_string(),
            detail: detail.to_string(),
        }
    }

    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::validator_equivocation("kid", "inc-op-42", "conflict");
    /// assert_eq!(err.error_code(), FLEET_VALIDATOR_EQUIVOCATION);
    /// ```
    pub fn validator_equivocation(validator_key_id: &str, incident_id: &str, detail: &str) -> Self {
        Self::ValidatorEquivocation {
            code: FLEET_VALIDATOR_EQUIVOCATION.to_string(),
            validator_key_id: validator_key_id.to_string(),
            incident_id: incident_id.to_string(),
            detail: detail.to_string(),
        }
    }

    /// Construct an `Internal` failure for durable-transport persistence errors and
    /// other write-path invariant violations that aren't covered by a more specific
    /// variant.
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::Internal {
            code: FLEET_INTERNAL.to_string(),
            detail: detail.into(),
        }
    }

    /// Return the stable error code for this error.
    ///
    /// # Examples
    /// ```ignore
    /// let err = FleetControlError::not_activated();
    /// assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    /// ```
    pub fn error_code(&self) -> &str {
        match self {
            Self::ScopeInvalid { code, .. } => code,
            #[cfg(any(test, feature = "control-plane"))]
            Self::ZoneUnreachable { code, .. } => code,
            #[cfg(any(test, feature = "control-plane"))]
            Self::ConvergenceTimeout { code, .. } => code,
            Self::RollbackFailed { code, .. } => code,
            Self::RollbackUnverified { code, .. } => code,
            Self::NotActivated { code } => code,
            Self::OperationIdExhausted { code } => code,
            Self::ReceiptSigningMaterialMissing { code } => code,
            #[cfg(any(test, feature = "control-plane"))]
            Self::IncidentCapacityExceeded { code } => code,
            #[cfg(any(test, feature = "control-plane"))]
            Self::ZoneStatusCapacityExceeded { code } => code,
            Self::ReleaseValidationInvalid { code, .. } => code,
            Self::ValidatorEquivocation { code, .. } => code,
            Self::Internal { code, .. } => code,
        }
    }
}

/// Structured event for fleet control audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetControlEvent {
    /// Event code (FLEET-001 through FLEET-005).
    pub event_code: String,
    /// Human-readable event name.
    pub event_name: String,
    /// Trace ID for distributed correlation.
    pub trace_id: String,
    /// Zone affected.
    pub zone_id: String,
    /// Optional extension affected.
    pub extension_id: Option<String>,
    /// Timestamp of the event.
    pub timestamp: String,
    /// Additional metadata.
    pub metadata: BTreeMap<String, String>,
}

impl FleetControlEvent {
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let event = FleetControlEvent::quarantine_initiated(
    ///     "trace-1",
    ///     "prod-us-east",
    ///     "ext.audit",
    /// );
    /// assert_eq!(event.event_code, FLEET_QUARANTINE_INITIATED);
    /// ```
    pub fn quarantine_initiated(trace_id: &str, zone_id: &str, extension_id: &str) -> Self {
        Self {
            event_code: FLEET_QUARANTINE_INITIATED.to_string(),
            event_name: "FLEET_QUARANTINE_INITIATED".to_string(),
            trace_id: trace_id.to_string(),
            zone_id: zone_id.to_string(),
            extension_id: Some(extension_id.to_string()),
            timestamp: chrono::Utc::now().to_rfc3339(),
            metadata: BTreeMap::new(),
        }
    }

    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let event = FleetControlEvent::revocation_issued(
    ///     "trace-1",
    ///     "prod-us-east",
    ///     "ext.audit",
    /// );
    /// assert_eq!(event.event_code, FLEET_REVOCATION_ISSUED);
    /// ```
    pub fn revocation_issued(trace_id: &str, zone_id: &str, extension_id: &str) -> Self {
        Self {
            event_code: FLEET_REVOCATION_ISSUED.to_string(),
            event_name: "FLEET_REVOCATION_ISSUED".to_string(),
            trace_id: trace_id.to_string(),
            zone_id: zone_id.to_string(),
            extension_id: Some(extension_id.to_string()),
            timestamp: chrono::Utc::now().to_rfc3339(),
            metadata: BTreeMap::new(),
        }
    }

    #[cfg(feature = "control-plane")]
    /// # Examples
    /// ```ignore
    /// let event = FleetControlEvent::convergence_progress("trace-1", "prod-us-east", 75);
    /// assert_eq!(event.metadata.get("progress_pct"), Some(&"75".to_string()));
    /// ```
    pub fn convergence_progress(trace_id: &str, zone_id: &str, progress_pct: u8) -> Self {
        let mut metadata = BTreeMap::new();
        metadata.insert("progress_pct".to_string(), progress_pct.to_string());
        Self {
            event_code: FLEET_CONVERGENCE_PROGRESS.to_string(),
            event_name: "FLEET_CONVERGENCE_PROGRESS".to_string(),
            trace_id: trace_id.to_string(),
            zone_id: zone_id.to_string(),
            extension_id: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            metadata,
        }
    }

    /// # Examples
    /// ```ignore
    /// let event = FleetControlEvent::fleet_released("trace-1", "prod-us-east", "inc-op-42");
    /// assert_eq!(event.event_code, FLEET_RELEASED);
    /// ```
    pub fn fleet_released(trace_id: &str, zone_id: &str, incident_id: &str) -> Self {
        let mut metadata = BTreeMap::new();
        metadata.insert("incident_id".to_string(), incident_id.to_string());
        Self {
            event_code: FLEET_RELEASED.to_string(),
            event_name: "FLEET_RELEASED".to_string(),
            trace_id: trace_id.to_string(),
            zone_id: zone_id.to_string(),
            extension_id: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            metadata,
        }
    }

    /// # Examples
    /// ```ignore
    /// let event = FleetControlEvent::reconcile_completed("trace-1", 3);
    /// assert_eq!(event.zone_id, "all");
    /// ```
    pub fn reconcile_completed(trace_id: &str, zone_count: usize) -> Self {
        let mut metadata = BTreeMap::new();
        metadata.insert("zone_count".to_string(), zone_count.to_string());
        Self {
            event_code: FLEET_RECONCILE_COMPLETED.to_string(),
            event_name: "FLEET_RECONCILE_COMPLETED".to_string(),
            trace_id: trace_id.to_string(),
            zone_id: "all".to_string(),
            extension_id: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            metadata,
        }
    }
}

// ── Fleet Control Manager ─────────────────────────────────────────────────

#[derive(Clone)]
struct FleetDecisionSigningMaterial {
    signing_key: ed25519_dalek::SigningKey,
    key_source: &'static str,
    signing_identity: &'static str,
}

impl FleetDecisionSigningMaterial {
    fn trust_root(&self) -> FleetDecisionTrustRoot {
        FleetDecisionTrustRoot::from_verifying_key(&self.signing_key.verifying_key())
    }
}

fn default_decision_signing_material() -> Option<FleetDecisionSigningMaterial> {
    #[cfg(test)]
    {
        Some(FleetDecisionSigningMaterial {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[24_u8; 32]),
            key_source: "test",
            signing_identity: "fleet-control-plane",
        })
    }
    #[cfg(not(test))]
    {
        None
    }
}

/// Central manager for fleet quarantine/revocation operations.
///
/// Starts in read-only mode (INV-FLEET-SAFE-START) and must be explicitly
/// activated before mutation operations are allowed.
pub struct FleetControlManager {
    /// Whether the API is activated (false = safe-start read-only mode).
    activated: bool,
    /// Incident handles keyed by incident_id; released entries are removed during release/reconcile.
    incidents: BTreeMap<String, IncidentHandle>,
    /// Convergence state keyed by quarantine incident_id for precise lifecycle cleanup.
    incident_convergences: BTreeMap<String, ConvergenceState>,
    /// Per-zone fleet status.
    zone_status: BTreeMap<String, FleetStatus>,
    /// Event log for audit trail.
    events: Vec<FleetControlEvent>,
    /// Counter for generating operation IDs.
    next_op_id: u64,
    /// Full UUID namespace unique to this manager incarnation. Keeping it
    /// separate from the control epoch prevents restarts and independent
    /// managers sharing a durable log from reusing operation identifiers.
    operation_namespace: u128,
    /// Control epoch bound into signed positive validations.
    op_epoch: u64,
    /// Set after the final unique operation ID has been allocated.
    operation_ids_exhausted: bool,
    /// Signing material required for every decision receipt.
    decision_signing_material: Option<FleetDecisionSigningMaterial>,
    /// Trusted roots accepted for verifying fleet decision receipts.
    decision_trust_roots: Vec<FleetDecisionTrustRoot>,
    /// Convergence rollback receipts keyed by incident_id for release verification.
    rollback_receipts: BTreeMap<String, DecisionReceipt>,
    /// File-based fleet transport for persistence (real channel + on-disk storage).
    fleet_transport: Option<FileFleetTransport>,
    /// Optional k-of-n signed positive-validation policy governing release. When
    /// absent, release stays fail-closed: no validations can be accepted.
    release_validation_policy: Option<ReleaseValidationPolicy>,
    /// Collected positive validations keyed by incident_id, deduplicated to one
    /// entry per validator key id.
    release_validations: BTreeMap<String, Vec<PositiveValidation>>,
    /// Non-repudiable equivocation fault receipts produced during validation intake.
    validator_fault_receipts: Vec<ValidatorFaultReceipt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OperationSlot {
    epoch: u64,
    namespace: u128,
    sequence: u64,
}

impl OperationSlot {
    fn operation_id(self) -> String {
        format!(
            "fleet-op-{:016x}-{:032x}-{:016x}",
            self.epoch, self.namespace, self.sequence
        )
    }
}

fn parse_operation_slot(operation_id: &str) -> Option<OperationSlot> {
    let raw = operation_id.strip_prefix("fleet-op-")?;
    match raw.split_once('-') {
        Some((epoch, remainder)) => {
            let (namespace, sequence) = match remainder.split_once('-') {
                Some((namespace, sequence)) => {
                    (u128::from_str_radix(namespace, 16).ok()?, sequence)
                }
                None => (0, remainder),
            };
            Some(OperationSlot {
                epoch: u64::from_str_radix(epoch, 16).ok()?,
                namespace,
                sequence: u64::from_str_radix(sequence, 16).ok()?,
            })
        }
        None => Some(OperationSlot {
            epoch: 0,
            namespace: 0,
            sequence: raw.parse().ok()?,
        }),
    }
}

fn incident_operation_slot(incident_id: &str) -> Option<OperationSlot> {
    parse_operation_slot(incident_id.strip_prefix("inc-")?)
}

/// Explicit owner for the fleet-control singleton state on the request path.
///
/// This remains a lock-wrapped owner while the request path is still simple:
/// direct method dispatch, bounded in-memory state, and no actor-style mailbox,
/// restart domain, or ad hoc request/reply protocol. Promote this surface only
/// if coordination topology, lifecycle semantics, or contention pressure become
/// the actual problem.
struct SharedFleetControlOwner {
    inner: Mutex<FleetControlManager>,
}

fn map_fleet_control_error(action: &str, trace: &TraceContext, err: FleetControlError) -> ApiError {
    match &err {
        FleetControlError::OperationIdExhausted { .. } => {
            return ApiError::Internal {
                detail: format!(
                    "{}: fleet control operation identifier space exhausted during {action}",
                    err.error_code()
                ),
                trace_id: trace.trace_id.clone(),
            };
        }
        FleetControlError::Internal { .. } => {
            return ApiError::Internal {
                detail: format!(
                    "{}: fleet control internal failure during {action}",
                    err.error_code()
                ),
                trace_id: trace.trace_id.clone(),
            };
        }
        _ => {}
    }

    let detail = match action {
        "release" => format!("{}: {err:?}", err.error_code()),
        "status" => format!("{}: {}", err.error_code(), "status failed"),
        _ => format!("{}: {action} failed", err.error_code()),
    };
    ApiError::BadRequest {
        detail,
        trace_id: trace.trace_id.clone(),
    }
}

impl SharedFleetControlOwner {
    fn new() -> Self {
        Self {
            inner: Mutex::new(FleetControlManager::new()),
        }
    }

    fn lock(&self, trace: &TraceContext) -> Result<MutexGuard<'_, FleetControlManager>, ApiError> {
        self.try_lock_with_timeout(trace, Duration::from_millis(200))
    }

    fn try_lock_with_timeout(
        &self,
        trace: &TraceContext,
        timeout: Duration,
    ) -> Result<MutexGuard<'_, FleetControlManager>, ApiError> {
        let start = std::time::Instant::now();
        let mut backoff = Duration::from_millis(1);

        loop {
            match self.inner.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => {
                    if start.elapsed() >= timeout {
                        return Err(ApiError::Internal {
                            detail: format!(
                                "fleet control manager lock timeout after {}ms",
                                timeout.as_millis()
                            ),
                            trace_id: trace.trace_id.clone(),
                        });
                    }
                    std::thread::sleep(backoff);
                    backoff = std::cmp::min(backoff * 2, Duration::from_millis(10));
                }
            }
        }
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn quarantine(
        &self,
        identity: &AuthIdentity,
        trace: &TraceContext,
        request: &QuarantineRequest,
    ) -> Result<FleetActionResult, ApiError> {
        let mut mgr = self.lock(trace)?;
        mgr.quarantine(&request.extension_id, &request.scope, identity, trace)
            .map_err(|e| map_fleet_control_error("quarantine", trace, e))
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn revoke(
        &self,
        identity: &AuthIdentity,
        trace: &TraceContext,
        request: &RevokeRequest,
    ) -> Result<FleetActionResult, ApiError> {
        let mut mgr = self.lock(trace)?;
        mgr.revoke(&request.extension_id, &request.scope, identity, trace)
            .map_err(|e| map_fleet_control_error("revocation", trace, e))
    }

    fn release(
        &self,
        identity: &AuthIdentity,
        trace: &TraceContext,
        incident_id: &str,
    ) -> Result<FleetActionResult, ApiError> {
        let mut mgr = self.lock(trace)?;
        mgr.release(incident_id, identity, trace)
            .map_err(|e| map_fleet_control_error("release", trace, e))
    }

    fn status(&self, trace: &TraceContext, zone_id: &str) -> Result<FleetStatus, ApiError> {
        let mgr = self.lock(trace)?;
        mgr.status(zone_id)
            .map_err(|e| map_fleet_control_error("status", trace, e))
    }

    fn reconcile(
        &self,
        identity: &AuthIdentity,
        trace: &TraceContext,
    ) -> Result<FleetActionResult, ApiError> {
        let mut mgr = self.lock(trace)?;
        mgr.reconcile(identity, trace)
            .map_err(|e| map_fleet_control_error("reconcile", trace, e))
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn reset_for_tests(&self) {
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = FleetControlManager::new();
    }
}

static SHARED_FLEET_CONTROL_MANAGER: OnceLock<SharedFleetControlOwner> = OnceLock::new();

fn shared_fleet_control_manager() -> &'static SharedFleetControlOwner {
    SHARED_FLEET_CONTROL_MANAGER.get_or_init(SharedFleetControlOwner::new)
}

/// Resets the global fleet control manager state for testing isolation.
#[cfg(any(test, feature = "control-plane"))]
/// # Examples
/// ```ignore
/// reset_shared_fleet_control_manager_for_tests();
/// ```
pub fn reset_shared_fleet_control_manager_for_tests() {
    shared_fleet_control_manager().reset_for_tests();
}

/// Activates the global fleet control manager for testing scenarios.
#[cfg(any(test, feature = "control-plane"))]
/// # Examples
/// ```ignore
/// activate_shared_fleet_control_manager_for_tests();
/// ```
pub fn activate_shared_fleet_control_manager_for_tests() {
    let mut guard = match shared_fleet_control_manager().inner.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.activate();
}

/// Replaces the global fleet control manager for tests that need a custom persistence seam.
#[cfg(any(test, feature = "control-plane"))]
/// # Examples
/// ```ignore
/// let manager = FleetControlManager::new();
/// replace_shared_fleet_control_manager_for_tests(manager);
/// ```
pub fn replace_shared_fleet_control_manager_for_tests(manager: FleetControlManager) {
    let mut guard = match shared_fleet_control_manager().inner.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = manager;
}

impl FleetControlManager {
    /// Create a new manager in safe-start (read-only) mode.
    /// INV-FLEET-SAFE-START: API starts read-only.
    ///
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// assert!(manager.decision_trust_roots().len() <= 1);
    /// ```
    pub fn new() -> Self {
        Self::with_optional_decision_signing_material(default_decision_signing_material())
    }

    fn with_optional_decision_signing_material(
        decision_signing_material: Option<FleetDecisionSigningMaterial>,
    ) -> Self {
        let decision_trust_roots = decision_signing_material
            .as_ref()
            .map(FleetDecisionSigningMaterial::trust_root)
            .into_iter()
            .collect();
        Self {
            activated: false,
            incidents: BTreeMap::new(),
            incident_convergences: BTreeMap::new(),
            zone_status: BTreeMap::new(),
            events: Vec::new(),
            next_op_id: 1,
            operation_namespace: uuid::Uuid::now_v7().as_u128(),
            op_epoch: 0,
            operation_ids_exhausted: false,
            decision_signing_material,
            decision_trust_roots,
            rollback_receipts: BTreeMap::new(),
            fleet_transport: None,
            release_validation_policy: None,
            release_validations: BTreeMap::new(),
            validator_fault_receipts: Vec::new(),
        }
    }

    /// Create a manager with file-based transport for real persistence.
    ///
    /// Replaces mock/in-memory transport with real file-based channel + on-disk persistence.
    ///
    /// # Arguments
    ///
    /// * `transport` - FileFleetTransport for persistence to disk
    /// * `signing_material` - Optional decision signing material for receipts
    ///
    /// # Examples
    /// ```ignore
    /// let transport = FileFleetTransport::new("/tmp/fleet".into())?;
    /// let manager = FleetControlManager::with_file_transport(transport, None);
    /// ```
    fn with_file_transport(
        mut transport: FileFleetTransport,
        signing_material: Option<FleetDecisionSigningMaterial>,
    ) -> Result<Self, PersistedFleetTransportError> {
        transport.initialize()?;
        let decision_trust_roots = signing_material
            .as_ref()
            .map(FleetDecisionSigningMaterial::trust_root)
            .into_iter()
            .collect();
        Ok(Self {
            activated: false,
            incidents: BTreeMap::new(),
            incident_convergences: BTreeMap::new(),
            zone_status: BTreeMap::new(),
            events: Vec::new(),
            next_op_id: 1,
            operation_namespace: uuid::Uuid::now_v7().as_u128(),
            op_epoch: 0,
            operation_ids_exhausted: false,
            decision_signing_material: signing_material,
            decision_trust_roots,
            rollback_receipts: BTreeMap::new(),
            fleet_transport: Some(transport),
            release_validation_policy: None,
            release_validations: BTreeMap::new(),
            validator_fault_receipts: Vec::new(),
        })
    }

    /// Create a manager with file-based transport plus explicit signing material for
    /// integration tests that must stay on the real persistence path.
    #[cfg(any(test, feature = "control-plane"))]
    pub fn with_file_transport_and_signing_key_for_tests(
        transport: FileFleetTransport,
        signing_key: ed25519_dalek::SigningKey,
        key_source: &'static str,
        signing_identity: &'static str,
    ) -> Result<Self, PersistedFleetTransportError> {
        Self::with_file_transport(
            transport,
            Some(FleetDecisionSigningMaterial {
                signing_key,
                key_source,
                signing_identity,
            }),
        )
    }

    /// Create a manager without decision-receipt signing material for fail-closed tests.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::without_decision_signing_material_for_tests();
    /// assert!(manager.decision_trust_roots().is_empty());
    /// ```
    pub fn without_decision_signing_material_for_tests() -> Self {
        Self::with_optional_decision_signing_material(None)
    }

    /// Remove decision-receipt signing material from an initialized manager for fail-closed tests.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.clear_decision_signing_material_for_tests();
    /// ```
    pub fn clear_decision_signing_material_for_tests(&mut self) {
        self.decision_signing_material = None;
    }

    /// Create a manager with explicit decision-receipt signing material.
    ///
    /// This keeps integration/conformance harnesses on the production signing
    /// path instead of relying on `cfg(test)` demo material.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let signing_key = ed25519_dalek::SigningKey::from_bytes(&[5_u8; 32]);
    /// let manager = FleetControlManager::with_decision_signing_key(
    ///     signing_key,
    ///     "fixture",
    ///     "fleet-admin",
    /// );
    /// assert_eq!(manager.decision_trust_roots().len(), 1);
    /// ```
    pub fn with_decision_signing_key(
        signing_key: ed25519_dalek::SigningKey,
        key_source: &'static str,
        signing_identity: &'static str,
    ) -> Self {
        Self::with_optional_decision_signing_material(Some(FleetDecisionSigningMaterial {
            signing_key,
            key_source,
            signing_identity,
        }))
    }

    /// Activate the fleet control API for mutations.
    /// Must be called before quarantine/revoke/release/reconcile.
    ///
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// ```
    pub fn activate(&mut self) {
        self.activated = true;
    }

    /// Check if the manager is activated.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// assert!(manager.is_activated());
    /// ```
    pub fn is_activated(&self) -> bool {
        self.activated
    }

    /// Trusted roots currently configured for decision-receipt verification.
    ///
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// let trust_roots = manager.decision_trust_roots();
    /// assert!(trust_roots.len() <= 1);
    /// ```
    #[must_use]
    pub fn decision_trust_roots(&self) -> &[FleetDecisionTrustRoot] {
        &self.decision_trust_roots
    }

    /// Verify a decision receipt against this manager's configured trust roots.
    ///
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// let identity = AuthIdentity {
    ///     principal: "fleet-admin-1".to_string(),
    ///     method: AuthMethod::MtlsClientCert,
    ///     roles: vec!["fleet-admin".to_string()],
    /// };
    /// let trace = TraceContext {
    ///     trace_id: "trace-fleet-verify-001".to_string(),
    ///     span_id: "0000000000000001".to_string(),
    ///     trace_flags: 1,
    /// };
    /// let receipt = manager.reconcile(&identity, &trace)?.receipt;
    /// let _verified = manager.verify_decision_receipt_signature(&receipt);
    /// # Ok::<(), FleetControlError>(())
    /// ```
    #[must_use]
    pub fn verify_decision_receipt_signature(&self, receipt: &DecisionReceipt) -> bool {
        verify_decision_receipt_signature_with_trust_roots(receipt, &self.decision_trust_roots)
    }

    /// Quarantine an extension within a scope.
    /// INV-FLEET-ZONE-SCOPE: scope must have a valid zone_id.
    /// INV-FLEET-RECEIPT: produces a signed decision receipt.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// let scope = QuarantineScope {
    ///     zone_id: "prod-us-east".to_string(),
    ///     tenant_id: None,
    ///     affected_nodes: 8,
    ///     reason: "contain extension drift".to_string(),
    /// };
    /// let identity = AuthIdentity {
    ///     principal: "fleet-admin-1".to_string(),
    ///     method: AuthMethod::MtlsClientCert,
    ///     roles: vec!["fleet-admin".to_string()],
    /// };
    /// let trace = TraceContext {
    ///     trace_id: "trace-fleet-quarantine-001".to_string(),
    ///     span_id: "0000000000000001".to_string(),
    ///     trace_flags: 1,
    /// };
    /// let result = manager.quarantine("ext.audit", &scope, &identity, &trace)?;
    /// assert_eq!(result.action_type, "quarantine");
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn quarantine(
        &mut self,
        extension_id: &str,
        scope: &QuarantineScope,
        identity: &AuthIdentity,
        trace: &TraceContext,
    ) -> Result<FleetActionResult, FleetControlError> {
        if !self.activated {
            return Err(FleetControlError::not_activated());
        }
        let zone_id = Self::validated_zone_id(&scope.zone_id)?;
        let _tenant_id = Self::validated_tenant_id(&scope.tenant_id)?;
        self.ensure_decision_signing_material()?;

        let planned_slot = self.peek_operation_slot()?;
        let planned_op_id = planned_slot.operation_id();
        let planned_incident_id = format!("inc-{planned_op_id}");
        let reclaimed_zone_key = self.prepare_zone_status_slot(zone_id)?;
        let reclaimed_incident_key = self.prepare_incident_slot(&planned_incident_id)?;
        let op_id = self.next_operation_id()?;
        debug_assert_eq!(op_id, planned_op_id);
        let now = chrono::Utc::now().to_rfc3339();
        let incident_id = format!("inc-{op_id}");

        // Build receipt (INV-FLEET-RECEIPT)
        let receipt = self.build_receipt(
            &op_id,
            &identity.principal,
            zone_id,
            &now,
            DecisionReceiptPayload::quarantine(extension_id, scope),
        )?;

        // Convergence state (INV-FLEET-CONVERGENCE)
        let total_nodes = scope.affected_nodes;
        let (progress_pct, eta_seconds, phase) = if total_nodes == 0 {
            (0, None, ConvergencePhase::Pending)
        } else {
            (
                0,
                Some(total_nodes.saturating_mul(2)),
                ConvergencePhase::Propagating,
            )
        };
        let convergence = ConvergenceState {
            converged_nodes: 0,
            total_nodes,
            progress_pct,
            eta_seconds,
            phase,
        };

        if let Some(ref mut transport) = self.fleet_transport {
            let action_record = FleetActionRecord {
                action_id: op_id.clone(),
                emitted_at: chrono::Utc::now(),
                action: PersistedFleetAction::Quarantine {
                    zone_id: zone_id.to_string(),
                    incident_id: incident_id.clone(),
                    target_id: extension_id.to_string(),
                    target_kind: FleetTargetKind::Extension,
                    reason: scope.reason.clone(),
                    quarantine_version: 1,
                },
            };
            transport.publish_action(&action_record).map_err(|e| {
                FleetControlError::internal(format!("Transport persistence failed: {}", e))
            })?;
        }

        // Create incident handle after durable publication succeeds so failed transport writes
        // do not leave in-memory quarantine state active without downstream propagation.
        let incident = IncidentHandle {
            incident_id: incident_id.clone(),
            extension_id: extension_id.to_string(),
            zone_id: zone_id.to_string(),
            created_at: now.clone(),
            status: IncidentStatus::Active,
            action_type: "quarantine".to_string(),
        };
        if let Some(reclaimed_zone_key) = reclaimed_zone_key {
            self.zone_status.remove(&reclaimed_zone_key);
        }
        if let Some(reclaimed_incident_key) = reclaimed_incident_key {
            self.incidents.remove(&reclaimed_incident_key);
            self.incident_convergences.remove(&reclaimed_incident_key);
        }
        self.incidents.insert(incident_id.clone(), incident);

        // Update zone status (bounded by MAX_ZONE_STATUS)
        let zone = self
            .zone_status
            .entry(zone_id.to_string())
            .or_insert_with(|| FleetStatus {
                zone_id: zone_id.to_string(),
                active_quarantines: 0,
                active_revocations: 0,
                healthy_nodes: scope.affected_nodes,
                total_nodes: scope.affected_nodes,
                activated: true,
                pending_convergences: Vec::new(),
            });
        zone.active_quarantines = zone.active_quarantines.saturating_add(1);
        self.incident_convergences
            .insert(incident_id.clone(), convergence.clone());
        self.sync_zone_pending_convergences(zone_id);

        let event = FleetControlEvent::quarantine_initiated(&trace.trace_id, zone_id, extension_id);
        push_bounded(&mut self.events, event, MAX_FLEET_EVENTS);

        Ok(FleetActionResult {
            operation_id: op_id,
            action_type: "quarantine".to_string(),
            success: true,
            receipt,
            convergence: Some(convergence),
            trace_id: trace.trace_id.clone(),
            event_code: FLEET_QUARANTINE_INITIATED.to_string(),
        })
    }

    /// Revoke an extension.
    /// INV-FLEET-ZONE-SCOPE: scope must have a valid zone_id.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// let scope = RevocationScope {
    ///     zone_id: "prod-us-east".to_string(),
    ///     tenant_id: None,
    ///     severity: RevocationSeverity::Mandatory,
    ///     reason: "publisher key rotated".to_string(),
    /// };
    /// let identity = AuthIdentity {
    ///     principal: "fleet-admin-1".to_string(),
    ///     method: AuthMethod::MtlsClientCert,
    ///     roles: vec!["fleet-admin".to_string()],
    /// };
    /// let trace = TraceContext {
    ///     trace_id: "trace-fleet-revoke-001".to_string(),
    ///     span_id: "0000000000000001".to_string(),
    ///     trace_flags: 1,
    /// };
    /// let result = manager.revoke("ext.audit", &scope, &identity, &trace)?;
    /// assert_eq!(result.action_type, "revoke");
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn revoke(
        &mut self,
        extension_id: &str,
        scope: &RevocationScope,
        identity: &AuthIdentity,
        trace: &TraceContext,
    ) -> Result<FleetActionResult, FleetControlError> {
        if !self.activated {
            return Err(FleetControlError::not_activated());
        }
        let zone_id = Self::validated_zone_id(&scope.zone_id)?;
        let _tenant_id = Self::validated_tenant_id(&scope.tenant_id)?;
        self.ensure_decision_signing_material()?;

        let planned_slot = self.peek_operation_slot()?;
        let planned_op_id = planned_slot.operation_id();
        let planned_incident_id = format!("inc-{planned_op_id}");
        let reclaimed_zone_key = self.prepare_zone_status_slot(zone_id)?;
        let reclaimed_incident_key = if matches!(scope.severity, RevocationSeverity::Emergency) {
            self.prepare_incident_slot(&planned_incident_id)?
        } else {
            None
        };
        let op_id = self.next_operation_id()?;
        debug_assert_eq!(op_id, planned_op_id);
        let now = chrono::Utc::now().to_rfc3339();
        let incident_id = format!("inc-{op_id}");

        // Update zone status (bounded by MAX_ZONE_STATUS)
        if let Some(reclaimed_zone_key) = reclaimed_zone_key {
            self.zone_status.remove(&reclaimed_zone_key);
        }
        let zone = self
            .zone_status
            .entry(zone_id.to_string())
            .or_insert_with(|| FleetStatus {
                zone_id: zone_id.to_string(),
                active_quarantines: 0,
                active_revocations: 0,
                healthy_nodes: 0,
                total_nodes: 0,
                activated: true,
                pending_convergences: Vec::new(),
            });
        zone.active_revocations = zone.active_revocations.saturating_add(1);

        let receipt = self.build_receipt(
            &op_id,
            &identity.principal,
            zone_id,
            &now,
            DecisionReceiptPayload::revoke(extension_id, scope),
        )?;

        // Emergency revocations create incidents
        if matches!(scope.severity, RevocationSeverity::Emergency) {
            let incident = IncidentHandle {
                incident_id: incident_id.clone(),
                extension_id: extension_id.to_string(),
                zone_id: zone_id.to_string(),
                created_at: now.clone(),
                status: IncidentStatus::Active,
                action_type: "revoke".to_string(),
            };
            if let Some(reclaimed_incident_key) = reclaimed_incident_key {
                self.incidents.remove(&reclaimed_incident_key);
                self.incident_convergences.remove(&reclaimed_incident_key);
            }
            self.incidents.insert(incident_id, incident);
        }

        let event = FleetControlEvent::revocation_issued(&trace.trace_id, zone_id, extension_id);
        push_bounded(&mut self.events, event, MAX_FLEET_EVENTS);

        Ok(FleetActionResult {
            operation_id: op_id,
            action_type: "revoke".to_string(),
            success: true,
            receipt,
            convergence: None,
            trace_id: trace.trace_id.clone(),
            event_code: FLEET_REVOCATION_ISSUED.to_string(),
        })
    }

    /// Release a quarantine incident, rolling back state.
    /// INV-FLEET-ROLLBACK: deterministic rollback with verification.
    ///
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// let identity = AuthIdentity {
    ///     principal: "fleet-admin-1".to_string(),
    ///     method: AuthMethod::MtlsClientCert,
    ///     roles: vec!["fleet-admin".to_string()],
    /// };
    /// let trace = TraceContext {
    ///     trace_id: "trace-fleet-release-001".to_string(),
    ///     span_id: "0000000000000001".to_string(),
    ///     trace_flags: 1,
    /// };
    /// let result = manager.release("inc-op-42", &identity, &trace)?;
    /// assert_eq!(result.action_type, "release");
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn release(
        &mut self,
        incident_id: &str,
        identity: &AuthIdentity,
        trace: &TraceContext,
    ) -> Result<FleetActionResult, FleetControlError> {
        if !self.activated {
            return Err(FleetControlError::not_activated());
        }

        let (zone_id, action_type) = {
            let incident = self.incidents.get(incident_id).ok_or_else(|| {
                FleetControlError::rollback_failed(incident_id, "incident not found")
            })?;

            if matches!(incident.status, IncidentStatus::Released) {
                return Err(FleetControlError::rollback_failed(
                    incident_id,
                    "incident already released",
                ));
            }

            (incident.zone_id.clone(), incident.action_type.clone())
        };

        // Validate that quarantine trigger conditions have been actually resolved
        // This replaces the flawed rollback receipt check which could be bypassed
        self.validate_quarantine_resolution(incident_id)?;

        self.ensure_decision_signing_material()?;

        let op_id = self.next_operation_id()?;
        let now = chrono::Utc::now().to_rfc3339();

        let receipt = self.build_receipt(
            &op_id,
            &identity.principal,
            &zone_id,
            &now,
            DecisionReceiptPayload::release(incident_id, &zone_id, "release incident"),
        )?;

        // Remove released incident handle so inverse reconcile restores map cardinality.
        self.incidents.remove(incident_id).ok_or_else(|| {
            FleetControlError::rollback_failed(incident_id, "incident disappeared during release")
        })?;

        // Decrement zone active count
        if let Some(zone) = self.zone_status.get_mut(&zone_id) {
            if crate::security::constant_time::ct_eq(&action_type, "quarantine") {
                zone.active_quarantines = zone.active_quarantines.saturating_sub(1);
            } else if crate::security::constant_time::ct_eq(&action_type, "revoke") {
                zone.active_revocations = zone.active_revocations.saturating_sub(1);
            }
        }
        self.incident_convergences.remove(incident_id);
        // Collected positive validations are scoped to a single incident incarnation;
        // drop them so a future incident reusing the id cannot inherit stale quorum.
        self.release_validations.remove(incident_id);
        self.sync_zone_pending_convergences(&zone_id);

        let event = FleetControlEvent::fleet_released(&trace.trace_id, &zone_id, incident_id);
        push_bounded(&mut self.events, event, MAX_FLEET_EVENTS);

        // Persist to file-based transport (real channel + on-disk persistence)
        if let Some(ref mut transport) = self.fleet_transport {
            let action_record = FleetActionRecord {
                action_id: op_id.clone(),
                emitted_at: chrono::Utc::now(),
                action: PersistedFleetAction::Release {
                    zone_id: zone_id.clone(),
                    incident_id: incident_id.to_string(),
                    reason: Some("Fleet quarantine release".to_string()),
                },
            };
            transport.publish_action(&action_record).map_err(|e| {
                FleetControlError::internal(format!("Transport persistence failed: {}", e))
            })?;
        }

        Ok(FleetActionResult {
            operation_id: op_id,
            action_type: "release".to_string(),
            success: true,
            receipt,
            convergence: None,
            trace_id: trace.trace_id.clone(),
            event_code: FLEET_RELEASED.to_string(),
        })
    }

    /// Get fleet status for a zone.
    /// Does not require activation (read-only, safe in safe-start mode).
    ///
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// let status = manager.status("prod-us-east")?;
    /// assert_eq!(status.zone_id, "prod-us-east");
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn status(&self, zone_id: &str) -> Result<FleetStatus, FleetControlError> {
        let zone_id = Self::validated_zone_id(zone_id)?;

        Ok(self
            .zone_status
            .get(zone_id)
            .cloned()
            .map(|mut status| {
                status.pending_convergences = self.pending_convergences_for_zone(zone_id);
                status
            })
            .unwrap_or_else(|| FleetStatus {
                zone_id: zone_id.to_string(),
                active_quarantines: 0,
                active_revocations: 0,
                healthy_nodes: 0,
                total_nodes: 0,
                activated: self.activated,
                pending_convergences: Vec::new(),
            }))
    }

    /// Reconcile fleet state across all zones.
    ///
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// let identity = AuthIdentity {
    ///     principal: "fleet-admin-1".to_string(),
    ///     method: AuthMethod::MtlsClientCert,
    ///     roles: vec!["fleet-admin".to_string()],
    /// };
    /// let trace = TraceContext {
    ///     trace_id: "trace-fleet-reconcile-001".to_string(),
    ///     span_id: "0000000000000001".to_string(),
    ///     trace_flags: 1,
    /// };
    /// let result = manager.reconcile(&identity, &trace)?;
    /// assert_eq!(result.action_type, "reconcile");
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn reconcile(
        &mut self,
        identity: &AuthIdentity,
        trace: &TraceContext,
    ) -> Result<FleetActionResult, FleetControlError> {
        if !self.activated {
            return Err(FleetControlError::not_activated());
        }
        self.ensure_decision_signing_material()?;

        let op_id = self.next_operation_id()?;
        let now = chrono::Utc::now().to_rfc3339();
        let zone_count = self.zone_status.len();

        // Clean up released incidents
        self.incidents
            .retain(|_, inc| !matches!(inc.status, IncidentStatus::Released));
        self.incident_convergences
            .retain(|incident_id, _| self.incidents.contains_key(incident_id));

        // Mark all remaining active incident convergences as fully converged
        for convergence in self.incident_convergences.values_mut() {
            convergence.converged_nodes = convergence.total_nodes;
            convergence.progress_pct = 100;
            convergence.eta_seconds = Some(0);
            convergence.phase = ConvergencePhase::Converged;
        }

        let zone_ids: Vec<String> = self.zone_status.keys().cloned().collect();
        for zone_id in zone_ids {
            self.sync_zone_pending_convergences(&zone_id);
        }

        let receipt = self.build_receipt(
            &op_id,
            &identity.principal,
            "all",
            &now,
            DecisionReceiptPayload::reconcile(),
        )?;

        let convergence = ConvergenceState {
            converged_nodes: u32::try_from(zone_count).unwrap_or(u32::MAX),
            total_nodes: u32::try_from(zone_count).unwrap_or(u32::MAX),
            progress_pct: 100,
            eta_seconds: Some(0),
            phase: ConvergencePhase::Converged,
        };

        let event = FleetControlEvent::reconcile_completed(&trace.trace_id, zone_count);
        push_bounded(&mut self.events, event, MAX_FLEET_EVENTS);

        Ok(FleetActionResult {
            operation_id: op_id,
            action_type: "reconcile".to_string(),
            success: true,
            receipt,
            convergence: Some(convergence),
            trace_id: trace.trace_id.clone(),
            event_code: FLEET_RECONCILE_COMPLETED.to_string(),
        })
    }

    /// Return all events in the audit trail.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// let _events = manager.events();
    /// ```
    pub fn events(&self) -> &[FleetControlEvent] {
        &self.events
    }

    /// Return all active incidents.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// let _incidents = manager.active_incidents();
    /// ```
    pub fn active_incidents(&self) -> Vec<&IncidentHandle> {
        self.incidents
            .values()
            .filter(|inc| matches!(inc.status, IncidentStatus::Active))
            .collect()
    }

    /// Return all zone IDs known to the manager.
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// let _zones = manager.zones();
    /// ```
    pub fn zones(&self) -> Vec<String> {
        self.zone_status.keys().cloned().collect()
    }

    /// Return the total number of incidents (all statuses).
    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// assert_eq!(manager.incident_count(), 0);
    /// ```
    pub fn incident_count(&self) -> usize {
        self.incidents.len()
    }

    // ── Internal helpers ──────────────────────────────────────────────────

    fn peek_operation_slot(&self) -> Result<OperationSlot, FleetControlError> {
        if self.operation_ids_exhausted {
            return Err(FleetControlError::operation_id_exhausted());
        }

        Ok(OperationSlot {
            epoch: self.op_epoch,
            namespace: self.operation_namespace,
            sequence: self.next_op_id,
        })
    }

    fn allocate_operation_slot(&mut self) -> Result<OperationSlot, FleetControlError> {
        if self.operation_ids_exhausted {
            return Err(FleetControlError::operation_id_exhausted());
        }

        let slot = OperationSlot {
            epoch: self.op_epoch,
            namespace: self.operation_namespace,
            sequence: self.next_op_id,
        };

        if self.next_op_id == u64::MAX {
            self.operation_ids_exhausted = true;
        } else {
            self.next_op_id = self.next_op_id.saturating_add(1);
        }

        Ok(slot)
    }

    fn next_operation_id(&mut self) -> Result<String, FleetControlError> {
        Ok(self.allocate_operation_slot()?.operation_id())
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn reclaimable_incident_key(&self) -> Option<String> {
        self.incidents
            .iter()
            .filter(|(_, incident)| matches!(incident.status, IncidentStatus::Released))
            .min_by_key(|(incident_id, _)| {
                incident_operation_slot(incident_id).unwrap_or(OperationSlot {
                    epoch: u64::MAX,
                    namespace: u128::MAX,
                    sequence: u64::MAX,
                })
            })
            .map(|(incident_id, _)| incident_id.clone())
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn reclaimable_zone_status_key(&self) -> Option<String> {
        self.zone_status
            .iter()
            .find(|(zone_id, status)| {
                status.active_quarantines == 0
                    && status.active_revocations == 0
                    && self.pending_convergences_for_zone(zone_id).is_empty()
                    && !self.zone_has_live_incident(zone_id)
            })
            .map(|(zone_id, _)| zone_id.clone())
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn zone_has_live_incident(&self, zone_id: &str) -> bool {
        self.incidents.values().any(|incident| {
            crate::security::constant_time::ct_eq(&incident.zone_id, zone_id)
                && !matches!(incident.status, IncidentStatus::Released)
        })
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn prepare_incident_slot(
        &self,
        incident_id: &str,
    ) -> Result<Option<String>, FleetControlError> {
        if self.incidents.len() < MAX_INCIDENTS || self.incidents.contains_key(incident_id) {
            return Ok(None);
        }

        self.reclaimable_incident_key()
            .map(Some)
            .ok_or_else(FleetControlError::incident_capacity_exceeded)
    }

    #[cfg(any(test, feature = "control-plane"))]
    fn prepare_zone_status_slot(&self, zone_id: &str) -> Result<Option<String>, FleetControlError> {
        if self.zone_status.len() < MAX_ZONE_STATUS || self.zone_status.contains_key(zone_id) {
            return Ok(None);
        }

        self.reclaimable_zone_status_key()
            .map(Some)
            .ok_or_else(FleetControlError::zone_status_capacity_exceeded)
    }

    fn pending_convergences_for_zone(&self, zone_id: &str) -> Vec<ConvergenceState> {
        let mut pending: Vec<(OperationSlot, ConvergenceState)> = self
            .incident_convergences
            .iter()
            .filter_map(|(incident_id, convergence)| {
                let incident = self.incidents.get(incident_id)?;
                if !crate::security::constant_time::ct_eq(&incident.zone_id, zone_id)
                    || matches!(incident.status, IncidentStatus::Released)
                    || !crate::security::constant_time::ct_eq(&incident.action_type, "quarantine")
                    || convergence.phase == ConvergencePhase::Converged
                {
                    return None;
                }
                Some((
                    incident_operation_slot(incident_id).unwrap_or(OperationSlot {
                        epoch: u64::MAX,
                        namespace: u128::MAX,
                        sequence: u64::MAX,
                    }),
                    convergence.clone(),
                ))
            })
            .collect();
        pending.sort_by_key(|(slot, _)| *slot);
        pending
            .into_iter()
            .map(|(_, convergence)| convergence)
            .collect()
    }

    fn sync_zone_pending_convergences(&mut self, zone_id: &str) {
        let pending = self.pending_convergences_for_zone(zone_id);
        if let Some(zone) = self.zone_status.get_mut(zone_id) {
            zone.pending_convergences = pending;
        }
    }

    /// bd-hstmy: Validates tenant_id when present for tenant isolation enforcement.
    /// When tenant_id is None, logs a warning about potential cross-tenant operation.
    fn validated_tenant_id(tenant_id: &Option<String>) -> Result<Option<&str>, FleetControlError> {
        match tenant_id.as_deref() {
            Some(tenant_id) => {
                let tenant_id = tenant_id.trim();
                if tenant_id.is_empty() {
                    return Err(FleetControlError::scope_invalid(
                        "tenant_id must not be empty when present",
                    ));
                }
                if tenant_id.len() > 128 {
                    return Err(FleetControlError::scope_invalid(
                        "tenant_id must be at most 128 characters",
                    ));
                }
                Ok(Some(tenant_id))
            }
            None => {
                // bd-hstmy: Log warning about potential tenant isolation gap
                tracing::warn!(
                    "Operation executing with tenant_id=None - may affect multiple tenants in multi-tenant deployment"
                );
                Ok(None)
            }
        }
    }

    fn validated_zone_id(zone_id: &str) -> Result<&str, FleetControlError> {
        let zone_id = zone_id.trim();
        if zone_id.is_empty() {
            return Err(FleetControlError::scope_invalid(
                "zone_id must not be empty",
            ));
        }
        if zone_id.len() > 128 {
            return Err(FleetControlError::scope_invalid(
                "zone_id must be at most 128 characters",
            ));
        }
        if matches!(zone_id, "." | "..") || zone_id.contains("..") {
            return Err(FleetControlError::scope_invalid(
                "zone_id must not include traversal segments",
            ));
        }
        if zone_id.contains('\0') {
            return Err(FleetControlError::scope_invalid(
                "zone_id must not contain null bytes",
            ));
        }
        if !zone_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(FleetControlError::scope_invalid(
                "zone_id must match [a-zA-Z0-9._-]{1,128}",
            ));
        }
        Ok(zone_id)
    }

    fn ensure_decision_signing_material(
        &self,
    ) -> Result<&FleetDecisionSigningMaterial, FleetControlError> {
        self.decision_signing_material
            .as_ref()
            .ok_or_else(FleetControlError::receipt_signing_material_missing)
    }

    fn build_receipt(
        &self,
        op_id: &str,
        principal: &str,
        zone_id: &str,
        timestamp: &str,
        decision_payload: DecisionReceiptPayload,
    ) -> Result<DecisionReceipt, FleetControlError> {
        let signing_material = self.ensure_decision_signing_material()?;
        let payload_hash = canonical_decision_receipt_payload_hash(
            op_id,
            principal,
            zone_id,
            timestamp,
            &decision_payload,
        );
        let mut receipt = DecisionReceipt {
            operation_id: op_id.to_string(),
            receipt_id: format!("rcpt-{op_id}"),
            issuer: principal.to_string(),
            issued_at: timestamp.to_string(),
            zone_id: zone_id.to_string(),
            payload_hash,
            decision_payload,
            signature: None,
        };
        receipt.signature = Some(sign_decision_receipt(
            &receipt,
            &signing_material.signing_key,
            signing_material.key_source,
            signing_material.signing_identity,
        ));
        Ok(receipt)
    }

    /// Verify convergence rollback receipt exists and is valid for incident release.
    /// Enforces INV-FLEET-ROLLBACK gate: release must NOT succeed if rollback receipt
    /// is absent, stale, or fails verification.
    ///
    /// NOTE: the live `release` path no longer calls this — it was deliberately
    /// replaced by `validate_quarantine_resolution` (see `release`, which notes
    /// the receipt check "could be bypassed"). Retained for the underlying
    /// `_at`/`_for_tests` verification surface; the real-clock wrapper currently
    /// has no caller (bd-saj9c).
    #[allow(dead_code)]
    fn verify_convergence_rollback_receipt(
        &self,
        incident_id: &str,
    ) -> Result<(), FleetControlError> {
        self.verify_convergence_rollback_receipt_at(incident_id, chrono::Utc::now())
    }

    #[cfg(any(test, feature = "control-plane"))]
    /// # Examples
    /// ```ignore
    /// let manager = FleetControlManager::new();
    /// manager.verify_convergence_rollback_receipt_at_for_tests(
    ///     "inc-op-42",
    ///     chrono::Utc::now(),
    /// )?;
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn verify_convergence_rollback_receipt_at_for_tests(
        &self,
        incident_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), FleetControlError> {
        self.verify_convergence_rollback_receipt_at(incident_id, now)
    }

    fn verify_convergence_rollback_receipt_at(
        &self,
        incident_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), FleetControlError> {
        let receipt = self.rollback_receipts.get(incident_id).ok_or_else(|| {
            FleetControlError::rollback_unverified(
                incident_id,
                "convergence rollback receipt not found",
            )
        })?;

        // Verify receipt signature using trust roots
        if !self.verify_decision_receipt_signature(receipt) {
            return Err(FleetControlError::rollback_unverified(
                incident_id,
                "convergence rollback receipt signature verification failed",
            ));
        }

        // Check receipt is not stale (issued within last 24 hours)
        let receipt_time =
            chrono::DateTime::parse_from_rfc3339(&receipt.issued_at).map_err(|_| {
                FleetControlError::rollback_unverified(
                    incident_id,
                    "convergence rollback receipt has invalid timestamp",
                )
            })?;

        let age = now.signed_duration_since(receipt_time.with_timezone(&chrono::Utc));
        if age >= chrono::Duration::hours(24) {
            return Err(FleetControlError::rollback_unverified(
                incident_id,
                "convergence rollback receipt is stale (at least 24 hours old)",
            ));
        }

        // Verify receipt is for rollback action
        if !crate::security::constant_time::ct_eq(&receipt.decision_payload.action_type, "rollback")
        {
            return Err(FleetControlError::rollback_unverified(
                incident_id,
                "receipt is not for rollback action",
            ));
        }

        Ok(())
    }

    /// Control epoch bound into positive validations for an incident. The full
    /// incident ID also binds the manager namespace and operation sequence, so
    /// validations cannot be replayed across manager restarts or re-quarantines
    /// even when the control epoch is unchanged.
    /// Deterministic control epoch a release validation must bind to for
    /// `incident_id`. This is the exact epoch [`Self::submit_release_validation`]
    /// checks `PositiveValidation::control_epoch` against, so it is exposed for
    /// external conformance harnesses (which can only reach the public API) that
    /// need to mint a correctly-bound positive validation to satisfy the
    /// release-validation quorum (bd-o776s).
    #[must_use]
    pub fn expected_control_epoch(incident_id: &str) -> u64 {
        incident_operation_slot(incident_id)
            .map(|slot| slot.epoch)
            .unwrap_or(0)
    }

    /// Configure the accountable k-of-n release-validation policy. Until this is
    /// set, the release path stays fail-closed and no validations are accepted.
    ///
    /// # Examples
    /// ```ignore
    /// let key = ed25519_dalek::SigningKey::from_bytes(&[1_u8; 32]);
    /// let policy = ReleaseValidationPolicy::from_validator_keys(&[key.verifying_key()]);
    /// let mut mgr = FleetControlManager::new();
    /// mgr.configure_release_validation(policy);
    /// ```
    pub fn configure_release_validation(&mut self, policy: ReleaseValidationPolicy) {
        self.release_validation_policy = Some(policy);
    }

    /// Effective release quorum (k). Zero when no policy is configured, which keeps
    /// release fail-closed (an unreachable threshold given zero trusted validators).
    fn release_validation_quorum(&self) -> usize {
        self.release_validation_policy
            .as_ref()
            .map(|policy| policy.quorum_threshold)
            .unwrap_or(0)
    }

    /// Recorded validator equivocation fault receipts.
    ///
    /// # Examples
    /// ```ignore
    /// let mgr = FleetControlManager::new();
    /// assert!(mgr.validator_fault_receipts().is_empty());
    /// ```
    #[must_use]
    pub fn validator_fault_receipts(&self) -> &[ValidatorFaultReceipt] {
        &self.validator_fault_receipts
    }

    /// Submit a signed positive validation for an incident's release.
    ///
    /// The validation is rejected (fail-closed) when: no release policy is
    /// configured, the signature is forged or signed by an untrusted validator,
    /// the binding fields do not match the incident, or the timestamp is stale
    /// (back-dated) or implausibly future-dated. If the same validator has already
    /// submitted a *conflicting* statement for the same canonical action, an
    /// equivocation fault receipt is recorded and the submission is rejected.
    pub fn submit_release_validation(
        &mut self,
        validation: PositiveValidation,
    ) -> Result<(), FleetControlError> {
        let incident_id = validation.incident_id.clone();

        let Some(policy) = self.release_validation_policy.as_ref() else {
            return Err(FleetControlError::release_validation_invalid(
                &incident_id,
                "release-validation policy is not configured",
            ));
        };
        let max_age_secs = policy.max_validation_age_secs;

        // The incident must exist and the validation must bind to it exactly.
        let incident = self.incidents.get(&incident_id).ok_or_else(|| {
            FleetControlError::release_validation_invalid(
                &incident_id,
                "incident not found for validation",
            )
        })?;
        let expected_epoch = Self::expected_control_epoch(&incident_id);
        if !crate::security::constant_time::ct_eq(&validation.extension_id, &incident.extension_id)
            || !crate::security::constant_time::ct_eq(
                &validation.action_type,
                &incident.action_type,
            )
            || !crate::security::constant_time::ct_eq(&validation.zone_id, &incident.zone_id)
            || validation.control_epoch != expected_epoch
        {
            return Err(FleetControlError::release_validation_invalid(
                &incident_id,
                "validation binding does not match the incident (extension/action/zone/epoch)",
            ));
        }

        // Cryptographic verification against the trusted validator set.
        if !verify_positive_validation_signature(&validation, &policy.validators) {
            return Err(FleetControlError::release_validation_invalid(
                &incident_id,
                "validation signature is invalid or signed by an untrusted validator",
            ));
        }

        // Freshness: reject back-dated (stale) and implausibly future-dated values.
        let issued_at = chrono::DateTime::parse_from_rfc3339(&validation.issued_at)
            .map_err(|_| {
                FleetControlError::release_validation_invalid(
                    &incident_id,
                    "validation issued_at is not a valid RFC 3339 timestamp",
                )
            })?
            .with_timezone(&chrono::Utc);
        let now = chrono::Utc::now();
        let age = now.signed_duration_since(issued_at);
        if age > chrono::Duration::seconds(max_age_secs) {
            return Err(FleetControlError::release_validation_invalid(
                &incident_id,
                "validation is stale/back-dated beyond the freshness window",
            ));
        }
        if age < chrono::Duration::seconds(-RELEASE_VALIDATION_FUTURE_SKEW_SECS) {
            return Err(FleetControlError::release_validation_invalid(
                &incident_id,
                "validation is dated implausibly far in the future",
            ));
        }

        // Equivocation / dedup against prior submissions by the same validator for
        // the same canonical action.
        let entry = self
            .release_validations
            .entry(incident_id.clone())
            .or_default();
        if let Some(pos) = entry.iter().position(|existing| {
            crate::security::constant_time::ct_eq(
                &existing.validator_key_id,
                &validation.validator_key_id,
            ) && existing.control_epoch == validation.control_epoch
        }) {
            let existing = &entry[pos];
            if !existing.semantics_agree(&validation) {
                let fault = ValidatorFaultReceipt {
                    fault_type: "validator_equivocation".to_string(),
                    validator_key_id: validation.validator_key_id.clone(),
                    incident_id: incident_id.clone(),
                    control_epoch: validation.control_epoch,
                    detected_at: now.to_rfc3339(),
                    conflicting: vec![existing.clone(), validation.clone()],
                };
                push_bounded(
                    &mut self.validator_fault_receipts,
                    fault,
                    MAX_VALIDATOR_FAULT_RECEIPTS,
                );
                return Err(FleetControlError::validator_equivocation(
                    &validation.validator_key_id,
                    &incident_id,
                    "validator signed conflicting positive validations for the same action",
                ));
            }
            // Same verdict, fresher signature: refresh in place (idempotent intake).
            entry[pos] = validation;
            return Ok(());
        }

        push_bounded(entry, validation, MAX_RELEASE_VALIDATIONS_PER_INCIDENT);
        Ok(())
    }

    /// Count distinct trusted validators that have submitted a fresh, matching,
    /// `resolved == true` attestation for the incident.
    fn collected_release_quorum(&self, incident_id: &str, max_age_secs: i64) -> usize {
        let now = chrono::Utc::now();
        let expected_epoch = Self::expected_control_epoch(incident_id);
        let mut counted: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        if let Some(validations) = self.release_validations.get(incident_id) {
            for validation in validations {
                if !validation.resolved || validation.control_epoch != expected_epoch {
                    continue;
                }
                let Ok(issued_at) = chrono::DateTime::parse_from_rfc3339(&validation.issued_at)
                else {
                    continue;
                };
                let age = now.signed_duration_since(issued_at.with_timezone(&chrono::Utc));
                if age > chrono::Duration::seconds(max_age_secs)
                    || age < chrono::Duration::seconds(-RELEASE_VALIDATION_FUTURE_SKEW_SECS)
                {
                    continue;
                }
                counted.insert(validation.validator_key_id.as_str());
            }
        }
        counted.len()
    }

    /// Validate that quarantine/revocation trigger conditions have been resolved by
    /// a k-of-n quorum of signed positive validations.
    ///
    /// Enforces fail-closed semantics: release is denied unless the configured
    /// quorum of distinct, trusted, fresh, `resolved` attestations has been
    /// collected for this incident. Replaces the prior unconditional denial and the
    /// earlier rollback-receipt approach (which could be bypassed by externally
    /// registered fabricated receipts).
    fn validate_quarantine_resolution(&self, incident_id: &str) -> Result<(), FleetControlError> {
        let incident = self.incidents.get(incident_id).ok_or_else(|| {
            FleetControlError::rollback_unverified(incident_id, "incident not found for validation")
        })?;

        let is_quarantine =
            crate::security::constant_time::ct_eq(&incident.action_type, "quarantine");
        let is_revoke = crate::security::constant_time::ct_eq(&incident.action_type, "revoke");
        if !is_quarantine && !is_revoke {
            // Unknown action types are denied fail-closed.
            return Err(FleetControlError::rollback_unverified(
                incident_id,
                &format!(
                    "unknown action type '{}' - release validation not supported",
                    incident.action_type
                ),
            ));
        }

        let required = self.release_validation_quorum();
        let max_age_secs = self
            .release_validation_policy
            .as_ref()
            .map(|policy| policy.max_validation_age_secs)
            .unwrap_or(DEFAULT_RELEASE_VALIDATION_MAX_AGE_SECS);
        let collected = self.collected_release_quorum(incident_id, max_age_secs);

        // Fail-closed: no policy configured (required == 0) is treated as an
        // unreachable quorum, and any shortfall denies release.
        if required == 0 || collected < required {
            let detail = if is_quarantine {
                format!(
                    "quarantine release requires positive validation that trigger conditions for extension '{}' are resolved - {}/{} signed validations collected",
                    incident.extension_id, collected, required
                )
            } else {
                format!(
                    "revocation release requires positive validation that revocation conditions for extension '{}' are resolved - {}/{} signed validations collected",
                    incident.extension_id, collected, required
                )
            };
            return Err(FleetControlError::rollback_unverified(incident_id, &detail));
        }

        Ok(())
    }

    /// Register convergence rollback receipt for an incident.
    /// Used by convergence rollback operations to enable subsequent release.
    ///
    /// # Examples
    /// ```ignore
    /// let mut manager = FleetControlManager::new();
    /// manager.activate();
    /// let identity = AuthIdentity {
    ///     principal: "fleet-admin-1".to_string(),
    ///     method: AuthMethod::MtlsClientCert,
    ///     roles: vec!["fleet-admin".to_string()],
    /// };
    /// let trace = TraceContext {
    ///     trace_id: "trace-fleet-rollback-001".to_string(),
    ///     span_id: "0000000000000001".to_string(),
    ///     trace_flags: 1,
    /// };
    /// let receipt = manager.reconcile(&identity, &trace)?.receipt;
    /// manager.register_rollback_receipt("inc-op-42", receipt);
    /// # Ok::<(), FleetControlError>(())
    /// ```
    pub fn register_rollback_receipt(&mut self, incident_id: &str, receipt: DecisionReceipt) {
        self.rollback_receipts
            .insert(incident_id.to_string(), receipt);
    }
}

impl Default for FleetControlManager {
    fn default() -> Self {
        Self::new()
    }
}

// ── Request / Response types for API handlers ─────────────────────────────

#[cfg(any(test, feature = "control-plane"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRequest {
    pub extension_id: String,
    pub scope: QuarantineScope,
}

#[cfg(any(test, feature = "control-plane"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub extension_id: String,
    pub scope: RevocationScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRequest {
    pub incident_id: String,
}

#[cfg(any(test, feature = "control-plane", feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRequest {
    pub zone_id: String,
}

#[cfg(feature = "control-plane")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileResult {
    pub zones_reconciled: usize,
    pub incidents_cleaned: usize,
    pub convergence: ConvergenceState,
}

// ── Route Metadata ────────────────────────────────────────────────────────

#[cfg(any(test, feature = "control-plane"))]
/// # Examples
/// ```ignore
/// let routes = quarantine_route_metadata();
/// assert!(routes.iter().any(|route| route.path == "/v1/fleet/quarantine"));
/// ```
pub fn quarantine_route_metadata() -> Vec<RouteMetadata> {
    vec![
        RouteMetadata {
            method: "POST".to_string(),
            path: "/v1/fleet/quarantine".to_string(),
            group: EndpointGroup::FleetControl,
            lifecycle: EndpointLifecycle::Stable,
            auth_method: AuthMethod::MtlsClientCert,
            policy_hook: PolicyHook {
                hook_id: "fleet.quarantine.execute".to_string(),
                required_roles: vec!["fleet-admin".to_string()],
            },
            trace_propagation: true,
        },
        RouteMetadata {
            method: "POST".to_string(),
            path: "/v1/fleet/revoke".to_string(),
            group: EndpointGroup::FleetControl,
            lifecycle: EndpointLifecycle::Stable,
            auth_method: AuthMethod::MtlsClientCert,
            policy_hook: PolicyHook {
                hook_id: "fleet.revoke.execute".to_string(),
                required_roles: vec!["fleet-admin".to_string()],
            },
            trace_propagation: true,
        },
        RouteMetadata {
            method: "POST".to_string(),
            path: "/v1/fleet/release".to_string(),
            group: EndpointGroup::FleetControl,
            lifecycle: EndpointLifecycle::Stable,
            auth_method: AuthMethod::MtlsClientCert,
            policy_hook: PolicyHook {
                hook_id: "fleet.release.execute".to_string(),
                required_roles: vec!["fleet-admin".to_string()],
            },
            trace_propagation: true,
        },
        RouteMetadata {
            method: "GET".to_string(),
            path: "/v1/fleet/status".to_string(),
            group: EndpointGroup::FleetControl,
            lifecycle: EndpointLifecycle::Stable,
            auth_method: AuthMethod::BearerToken,
            policy_hook: PolicyHook {
                hook_id: "fleet.status.read".to_string(),
                required_roles: vec!["operator".to_string(), "fleet-admin".to_string()],
            },
            trace_propagation: true,
        },
        RouteMetadata {
            method: "POST".to_string(),
            path: "/v1/fleet/reconcile".to_string(),
            group: EndpointGroup::FleetControl,
            lifecycle: EndpointLifecycle::Stable,
            auth_method: AuthMethod::MtlsClientCert,
            policy_hook: PolicyHook {
                hook_id: "fleet.reconcile.execute".to_string(),
                required_roles: vec!["fleet-admin".to_string()],
            },
            trace_propagation: true,
        },
    ]
}

#[cfg(any(test, feature = "control-plane"))]
fn enforce_handler_contract(
    identity: &AuthIdentity,
    trace: &TraceContext,
    method: &str,
    path: &str,
) -> Result<(), ApiError> {
    let route = quarantine_route_metadata()
        .into_iter()
        .find(|route| {
            crate::security::constant_time::ct_eq(&route.method, method)
                && crate::security::constant_time::ct_eq(&route.path, path)
        })
        .ok_or_else(|| ApiError::Internal {
            detail: format!("missing route metadata for {method} {path}"),
            trace_id: trace.trace_id.clone(),
        })?;
    enforce_route_contract(identity, &route, &trace.trace_id)
}

// ── API Handlers ──────────────────────────────────────────────────────────

/// Processes fleet quarantine requests to isolate problematic extensions.
#[cfg(any(test, feature = "control-plane"))]
/// # Examples
/// ```ignore
/// let identity = AuthIdentity {
///     principal: "fleet-admin-1".to_string(),
///     method: AuthMethod::MtlsClientCert,
///     roles: vec!["fleet-admin".to_string()],
/// };
/// let trace = TraceContext {
///     trace_id: "trace-fleet-handler-quarantine-001".to_string(),
///     span_id: "0000000000000001".to_string(),
///     trace_flags: 1,
/// };
/// let request = QuarantineRequest {
///     extension_id: "ext.audit".to_string(),
///     scope: QuarantineScope {
///         zone_id: "prod-us-east".to_string(),
///         tenant_id: None,
///         affected_nodes: 8,
///         reason: "suspicious behavior".to_string(),
///     },
/// };
/// let response = handle_quarantine(&identity, &trace, &request)?;
/// assert!(response.ok);
/// # Ok::<(), ApiError>(())
/// ```
pub fn handle_quarantine(
    identity: &AuthIdentity,
    trace: &TraceContext,
    request: &QuarantineRequest,
) -> Result<ApiResponse<FleetActionResult>, ApiError> {
    enforce_handler_contract(identity, trace, "POST", "/v1/fleet/quarantine")?;
    let result = shared_fleet_control_manager().quarantine(identity, trace, request)?;
    Ok(ApiResponse {
        ok: true,
        data: result,
        page: None,
    })
}

/// Processes fleet revocation requests to disable compromised extensions.
#[cfg(any(test, feature = "control-plane"))]
/// # Examples
/// ```ignore
/// let identity = AuthIdentity {
///     principal: "fleet-admin-1".to_string(),
///     method: AuthMethod::MtlsClientCert,
///     roles: vec!["fleet-admin".to_string()],
/// };
/// let trace = TraceContext {
///     trace_id: "trace-fleet-handler-revoke-001".to_string(),
///     span_id: "0000000000000001".to_string(),
///     trace_flags: 1,
/// };
/// let request = RevokeRequest {
///     extension_id: "ext.audit".to_string(),
///     scope: RevocationScope {
///         zone_id: "prod-us-east".to_string(),
///         tenant_id: None,
///         severity: RevocationSeverity::Mandatory,
///         reason: "malicious publisher signal".to_string(),
///     },
/// };
/// let response = handle_revoke(&identity, &trace, &request)?;
/// assert!(response.ok);
/// # Ok::<(), ApiError>(())
/// ```
pub fn handle_revoke(
    identity: &AuthIdentity,
    trace: &TraceContext,
    request: &RevokeRequest,
) -> Result<ApiResponse<FleetActionResult>, ApiError> {
    enforce_handler_contract(identity, trace, "POST", "/v1/fleet/revoke")?;
    let result = shared_fleet_control_manager().revoke(identity, trace, request)?;
    Ok(ApiResponse {
        ok: true,
        data: result,
        page: None,
    })
}

/// Processes fleet release requests to restore quarantined extensions.
///
/// # Examples
/// ```ignore
/// let identity = AuthIdentity {
///     principal: "fleet-admin-1".to_string(),
///     method: AuthMethod::MtlsClientCert,
///     roles: vec!["fleet-admin".to_string()],
/// };
/// let trace = TraceContext {
///     trace_id: "trace-fleet-handler-release-001".to_string(),
///     span_id: "0000000000000001".to_string(),
///     trace_flags: 1,
/// };
/// let request = ReleaseRequest {
///     incident_id: "inc-op-42".to_string(),
/// };
/// let response = handle_release(&identity, &trace, &request)?;
/// assert!(response.ok);
/// # Ok::<(), ApiError>(())
/// ```
pub fn handle_release(
    identity: &AuthIdentity,
    trace: &TraceContext,
    request: &ReleaseRequest,
) -> Result<ApiResponse<FleetActionResult>, ApiError> {
    #[cfg(any(test, feature = "control-plane"))]
    enforce_handler_contract(identity, trace, "POST", "/v1/fleet/release")?;
    let incident_id = request.incident_id.trim();
    if incident_id.is_empty() {
        return Err(ApiError::BadRequest {
            detail: format!("{}: incident_id must not be empty", FLEET_SCOPE_INVALID),
            trace_id: trace.trace_id.clone(),
        });
    }

    let result = shared_fleet_control_manager().release(identity, trace, incident_id)?;
    Ok(ApiResponse {
        ok: true,
        data: result,
        page: None,
    })
}

/// Return the current fleet status payload for a zone.
///
/// # Examples
/// ```ignore
/// let identity = AuthIdentity {
///     principal: "fleet-admin-1".to_string(),
///     method: AuthMethod::BearerToken,
///     roles: vec!["operator".to_string()],
/// };
/// let trace = TraceContext {
///     trace_id: "trace-fleet-handler-status-001".to_string(),
///     span_id: "0000000000000001".to_string(),
///     trace_flags: 1,
/// };
/// let response = handle_status(&identity, &trace, "prod-us-east")?;
/// assert!(response.ok);
/// # Ok::<(), ApiError>(())
/// ```
pub fn handle_status(
    _identity: &AuthIdentity,
    trace: &TraceContext,
    zone_id: &str,
) -> Result<ApiResponse<FleetStatus>, ApiError> {
    #[cfg(any(test, feature = "control-plane"))]
    enforce_handler_contract(_identity, trace, "GET", "/v1/fleet/status")?;
    let status = shared_fleet_control_manager().status(trace, zone_id)?;
    Ok(ApiResponse {
        ok: true,
        data: status,
        page: None,
    })
}

/// Reconcile the shared fleet manager and return convergence state.
///
/// # Examples
/// ```ignore
/// let identity = AuthIdentity {
///     principal: "fleet-admin-1".to_string(),
///     method: AuthMethod::MtlsClientCert,
///     roles: vec!["fleet-admin".to_string()],
/// };
/// let trace = TraceContext {
///     trace_id: "trace-fleet-handler-reconcile-001".to_string(),
///     span_id: "0000000000000001".to_string(),
///     trace_flags: 1,
/// };
/// let response = handle_reconcile(&identity, &trace)?;
/// assert!(response.ok);
/// # Ok::<(), ApiError>(())
/// ```
pub fn handle_reconcile(
    identity: &AuthIdentity,
    trace: &TraceContext,
) -> Result<ApiResponse<FleetActionResult>, ApiError> {
    #[cfg(any(test, feature = "control-plane"))]
    enforce_handler_contract(identity, trace, "POST", "/v1/fleet/reconcile")?;
    let result = shared_fleet_control_manager().reconcile(identity, trace)?;
    Ok(ApiResponse {
        ok: true,
        data: result,
        page: None,
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::super::middleware::AuthMethod;
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    fn lock_handler_test_state() -> MutexGuard<'static, ()> {
        static HANDLER_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        // Poison-tolerant: tests that deliberately panic while holding a lock
        // (e.g. the poison/recovery tests) must not cascade-fail every later
        // test that shares this serialization lock. Recover the guard instead.
        let guard = HANDLER_TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_shared_fleet_control_manager_for_tests();
        guard
    }

    fn admin_identity() -> AuthIdentity {
        AuthIdentity {
            principal: "fleet-admin-1".to_string(),
            method: AuthMethod::MtlsClientCert,
            roles: vec!["fleet-admin".to_string()],
        }
    }

    fn bearer_admin_identity() -> AuthIdentity {
        AuthIdentity {
            principal: "fleet-admin-1".to_string(),
            method: AuthMethod::BearerToken,
            roles: vec!["fleet-admin".to_string()],
        }
    }

    fn reader_identity() -> AuthIdentity {
        AuthIdentity {
            principal: "fleet-reader-1".to_string(),
            method: AuthMethod::BearerToken,
            roles: vec!["reader".to_string()],
        }
    }

    fn test_trace() -> TraceContext {
        TraceContext {
            trace_id: "test-trace-quarantine-001".to_string(),
            span_id: "0000000000000001".to_string(),
            trace_flags: 1,
        }
    }

    fn test_quarantine_scope() -> QuarantineScope {
        QuarantineScope {
            zone_id: "zone-us-east-1".to_string(),
            tenant_id: Some("tenant-acme".to_string()),
            affected_nodes: 5,
            reason: "suspected supply-chain compromise".to_string(),
        }
    }

    fn test_revocation_scope() -> RevocationScope {
        RevocationScope {
            zone_id: "zone-eu-west-1".to_string(),
            tenant_id: None,
            severity: RevocationSeverity::Mandatory,
            reason: "known CVE".to_string(),
        }
    }

    // ── Manager lifecycle tests ───────────────────────────────────────────

    #[test]
    fn new_manager_is_not_activated() {
        let mgr = FleetControlManager::new();
        assert!(!mgr.is_activated());
    }

    #[test]
    fn activate_enables_mutations() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        assert!(mgr.is_activated());
    }

    #[test]
    fn default_matches_new() {
        let a = FleetControlManager::new();
        let b = FleetControlManager::default();
        assert_eq!(a.is_activated(), b.is_activated());
        assert_eq!(a.incident_count(), b.incident_count());
    }

    // ── INV-FLEET-SAFE-START tests ────────────────────────────────────────

    #[test]
    fn quarantine_rejected_before_activation() {
        let mut mgr = FleetControlManager::new();
        let scope = test_quarantine_scope();
        let identity = admin_identity();
        let trace = test_trace();
        let err = mgr
            .quarantine("ext-1", &scope, &identity, &trace)
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    }

    #[test]
    fn revoke_rejected_before_activation() {
        let mut mgr = FleetControlManager::new();
        let scope = test_revocation_scope();
        let identity = admin_identity();
        let trace = test_trace();
        let err = mgr
            .revoke("ext-1", &scope, &identity, &trace)
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    }

    #[test]
    fn release_rejected_before_activation() {
        let mut mgr = FleetControlManager::new();
        let identity = admin_identity();
        let trace = test_trace();
        let err = mgr
            .release("inc-1", &identity, &trace)
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    }

    #[test]
    fn reconcile_rejected_before_activation() {
        let mut mgr = FleetControlManager::new();
        let identity = admin_identity();
        let trace = test_trace();
        let err = mgr.reconcile(&identity, &trace).expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    }

    #[test]
    fn status_allowed_before_activation() {
        let mgr = FleetControlManager::new();
        let status = mgr
            .status("zone-1")
            .expect("status should work in safe-start");
        assert!(!status.activated);
    }

    // ── INV-FLEET-ZONE-SCOPE tests ───────────────────────────────────────

    #[test]
    fn quarantine_rejects_empty_zone() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = QuarantineScope {
            zone_id: String::new(),
            tenant_id: None,
            affected_nodes: 1,
            reason: "test".to_string(),
        };
        let err = mgr
            .quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    #[test]
    fn quarantine_rejects_whitespace_only_zone() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = QuarantineScope {
            zone_id: "   ".to_string(),
            tenant_id: None,
            affected_nodes: 1,
            reason: "test".to_string(),
        };
        let err = mgr
            .quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    #[test]
    fn revoke_rejects_empty_zone() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = RevocationScope {
            zone_id: String::new(),
            tenant_id: None,
            severity: RevocationSeverity::Mandatory,
            reason: "test".to_string(),
        };
        let err = mgr
            .revoke("ext-1", &scope, &admin_identity(), &test_trace())
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    #[test]
    fn revoke_rejects_whitespace_only_zone() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = RevocationScope {
            zone_id: " \t ".to_string(),
            tenant_id: None,
            severity: RevocationSeverity::Mandatory,
            reason: "test".to_string(),
        };
        let err = mgr
            .revoke("ext-1", &scope, &admin_identity(), &test_trace())
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    #[test]
    fn status_rejects_empty_zone() {
        let mgr = FleetControlManager::new();
        let err = mgr.status("").expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    #[test]
    fn status_rejects_whitespace_only_zone() {
        let mgr = FleetControlManager::new();
        let err = mgr.status(" \n ").expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    // ── Quarantine tests ──────────────────────────────────────────────────

    #[test]
    fn quarantine_creates_incident() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        let result = mgr
            .quarantine("ext-malicious", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        assert!(result.success);
        assert_eq!(result.action_type, "quarantine");
        assert_eq!(result.event_code, FLEET_QUARANTINE_INITIATED);
        assert_eq!(mgr.incident_count(), 1);
    }

    #[test]
    fn quarantine_produces_receipt() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        let result = mgr
            .quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        assert!(result.receipt.receipt_id.starts_with("rcpt-"));
        assert_eq!(result.receipt.issuer, "fleet-admin-1");
        assert_eq!(result.receipt.zone_id, "zone-us-east-1");
        assert!(!result.receipt.payload_hash.is_empty());
    }

    #[test]
    fn quarantine_has_convergence_state() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        let result = mgr
            .quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        let conv = result.convergence.expect("should have convergence");
        assert_eq!(conv.total_nodes, 5);
        assert_eq!(conv.phase, ConvergencePhase::Propagating);
    }

    #[test]
    fn quarantine_updates_zone_status() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_quarantines, 1);
        assert_eq!(status.pending_convergences.len(), 1);
        assert_eq!(
            status.pending_convergences[0].phase,
            ConvergencePhase::Propagating
        );
    }

    #[test]
    fn quarantine_normalizes_padded_zone_id() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let mut scope = test_quarantine_scope();
        scope.zone_id = " zone-us-east-1 ".to_string();
        let result = mgr
            .quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert_eq!(result.receipt.zone_id, "zone-us-east-1");
        assert_eq!(mgr.events()[0].zone_id, "zone-us-east-1");
        assert_eq!(mgr.active_incidents()[0].zone_id, "zone-us-east-1");
        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.zone_id, "zone-us-east-1");
        assert_eq!(status.active_quarantines, 1);
    }

    #[test]
    fn quarantine_emits_event() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert_eq!(mgr.events().len(), 1);
        assert_eq!(mgr.events()[0].event_code, FLEET_QUARANTINE_INITIATED);
        assert_eq!(mgr.events()[0].zone_id, "zone-us-east-1");
    }

    #[test]
    fn quarantine_missing_decision_signing_material_fails_before_state_mutation() {
        let mut mgr = FleetControlManager::with_optional_decision_signing_material(None);
        mgr.activate();
        let scope = test_quarantine_scope();
        let next_op_id = mgr.next_op_id;

        let err = mgr
            .quarantine("ext-unsigned", &scope, &admin_identity(), &test_trace())
            .expect_err("quarantine must fail without decision signing material");

        assert_eq!(err.error_code(), FLEET_RECEIPT_SIGNING_MATERIAL_MISSING);
        assert_eq!(mgr.next_op_id, next_op_id);
        assert_eq!(mgr.incident_count(), 0);
        assert!(mgr.active_incidents().is_empty());
        assert!(mgr.zones().is_empty());
        assert!(mgr.events().is_empty());
        assert!(mgr.incident_convergences.is_empty());
    }

    #[test]
    fn quarantine_with_tenant_scope() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = QuarantineScope {
            zone_id: "zone-1".to_string(),
            tenant_id: Some("tenant-123".to_string()),
            affected_nodes: 3,
            reason: "test".to_string(),
        };
        let result = mgr
            .quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert!(result.success);
    }

    // ── Revocation tests ──────────────────────────────────────────────────

    #[test]
    fn revoke_succeeds() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_revocation_scope();
        let result = mgr
            .revoke("ext-bad", &scope, &admin_identity(), &test_trace())
            .expect("revoke should succeed");
        assert!(result.success);
        assert_eq!(result.action_type, "revoke");
        assert_eq!(result.event_code, FLEET_REVOCATION_ISSUED);
    }

    #[test]
    fn revoke_updates_zone_status() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_revocation_scope();
        mgr.revoke("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("revoke");
        let status = mgr.status("zone-eu-west-1").expect("status");
        assert_eq!(status.active_revocations, 1);
    }

    #[test]
    fn revoke_normalizes_padded_zone_id() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let mut scope = test_revocation_scope();
        scope.zone_id = " zone-eu-west-1\t".to_string();
        let result = mgr
            .revoke("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("revoke");
        assert_eq!(result.receipt.zone_id, "zone-eu-west-1");
        assert_eq!(mgr.events()[0].zone_id, "zone-eu-west-1");
        let status = mgr.status("zone-eu-west-1").expect("status");
        assert_eq!(status.zone_id, "zone-eu-west-1");
        assert_eq!(status.active_revocations, 1);
    }

    #[test]
    fn emergency_revocation_creates_incident() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = RevocationScope {
            zone_id: "zone-1".to_string(),
            tenant_id: None,
            severity: RevocationSeverity::Emergency,
            reason: "critical vulnerability".to_string(),
        };
        mgr.revoke("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("revoke");
        assert_eq!(mgr.incident_count(), 1);
    }

    #[test]
    fn advisory_revocation_no_incident() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = RevocationScope {
            zone_id: "zone-1".to_string(),
            tenant_id: None,
            severity: RevocationSeverity::Advisory,
            reason: "minor issue".to_string(),
        };
        mgr.revoke("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("revoke");
        assert_eq!(mgr.incident_count(), 0);
    }

    #[test]
    fn reclaimable_incident_key_uses_operation_order_not_lexicographic_key_order() {
        let mut mgr = FleetControlManager::new();
        mgr.incidents.insert(
            "inc-fleet-op-10".to_string(),
            IncidentHandle {
                incident_id: "inc-fleet-op-10".to_string(),
                extension_id: "ext-10".to_string(),
                zone_id: "zone-1".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                status: IncidentStatus::Released,
                action_type: "quarantine".to_string(),
            },
        );
        mgr.incidents.insert(
            "inc-fleet-op-2".to_string(),
            IncidentHandle {
                incident_id: "inc-fleet-op-2".to_string(),
                extension_id: "ext-2".to_string(),
                zone_id: "zone-1".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                status: IncidentStatus::Released,
                action_type: "quarantine".to_string(),
            },
        );

        assert_eq!(
            mgr.reclaimable_incident_key().as_deref(),
            Some("inc-fleet-op-2")
        );
    }

    #[test]
    fn quarantine_capacity_reclaims_oldest_released_incident_by_operation_order() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        for seq in 2..=(MAX_INCIDENTS as u64 + 1) {
            let incident_id = format!("inc-fleet-op-{seq}");
            mgr.incidents.insert(
                incident_id.clone(),
                IncidentHandle {
                    incident_id,
                    extension_id: format!("ext-{seq}"),
                    zone_id: "zone-us-east-1".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    status: IncidentStatus::Released,
                    action_type: "quarantine".to_string(),
                },
            );
        }
        mgr.next_op_id = MAX_INCIDENTS as u64 + 2;

        let scope = test_quarantine_scope();
        mgr.quarantine("ext-new", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");

        assert_eq!(mgr.incident_count(), MAX_INCIDENTS);
        assert!(!mgr.incidents.contains_key("inc-fleet-op-2"));
        assert!(mgr.incidents.contains_key("inc-fleet-op-10"));
    }

    #[test]
    fn incident_capacity_prefers_released_entries_over_live_ones() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        for seq in 2..=(MAX_INCIDENTS as u64) {
            let incident_id = format!("inc-fleet-op-{seq}");
            mgr.incidents.insert(
                incident_id.clone(),
                IncidentHandle {
                    incident_id,
                    extension_id: format!("ext-{seq}"),
                    zone_id: "zone-us-east-1".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    status: IncidentStatus::Active,
                    action_type: "quarantine".to_string(),
                },
            );
        }
        let released_id = format!("inc-fleet-op-{}", MAX_INCIDENTS as u64 + 1);
        mgr.incidents.insert(
            released_id.clone(),
            IncidentHandle {
                incident_id: released_id.clone(),
                extension_id: "ext-released".to_string(),
                zone_id: "zone-us-east-1".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                status: IncidentStatus::Released,
                action_type: "quarantine".to_string(),
            },
        );
        mgr.next_op_id = MAX_INCIDENTS as u64 + 2;

        let scope = test_quarantine_scope();
        mgr.quarantine("ext-new", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");

        assert_eq!(mgr.incident_count(), MAX_INCIDENTS);
        assert!(!mgr.incidents.contains_key(&released_id));
        assert!(mgr.incidents.contains_key("inc-fleet-op-2"));
    }

    #[test]
    fn quarantine_full_of_live_incidents_fails_closed() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        for seq in 2..=(MAX_INCIDENTS as u64 + 1) {
            let incident_id = format!("inc-fleet-op-{seq}");
            mgr.incidents.insert(
                incident_id.clone(),
                IncidentHandle {
                    incident_id,
                    extension_id: format!("ext-{seq}"),
                    zone_id: "zone-us-east-1".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    status: IncidentStatus::Active,
                    action_type: "quarantine".to_string(),
                },
            );
        }
        mgr.next_op_id = MAX_INCIDENTS as u64 + 2;
        let rejected_id = format!("inc-fleet-op-{}", MAX_INCIDENTS as u64 + 2);

        let scope = test_quarantine_scope();
        let err = mgr
            .quarantine("ext-new", &scope, &admin_identity(), &test_trace())
            .expect_err("full live registry must reject");

        assert_eq!(err.error_code(), FLEET_INCIDENT_CAPACITY_EXCEEDED);
        assert_eq!(mgr.next_op_id, MAX_INCIDENTS as u64 + 2);
        assert_eq!(mgr.incident_count(), MAX_INCIDENTS);
        assert!(mgr.incidents.contains_key("inc-fleet-op-2"));
        assert!(!mgr.incidents.contains_key(&rejected_id));
    }

    #[test]
    fn emergency_revoke_full_of_live_incidents_fails_closed() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        for seq in 2..=(MAX_INCIDENTS as u64 + 1) {
            let incident_id = format!("inc-fleet-op-{seq}");
            mgr.incidents.insert(
                incident_id.clone(),
                IncidentHandle {
                    incident_id,
                    extension_id: format!("ext-{seq}"),
                    zone_id: "zone-us-east-1".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    status: IncidentStatus::Active,
                    action_type: "quarantine".to_string(),
                },
            );
        }
        mgr.next_op_id = MAX_INCIDENTS as u64 + 2;
        let rejected_id = format!("inc-fleet-op-{}", MAX_INCIDENTS as u64 + 2);

        let scope = RevocationScope {
            zone_id: "zone-us-east-1".to_string(),
            tenant_id: None,
            severity: RevocationSeverity::Emergency,
            reason: "critical".to_string(),
        };
        let err = mgr
            .revoke("ext-new", &scope, &admin_identity(), &test_trace())
            .expect_err("full live registry must reject");

        assert_eq!(err.error_code(), FLEET_INCIDENT_CAPACITY_EXCEEDED);
        assert_eq!(mgr.next_op_id, MAX_INCIDENTS as u64 + 2);
        assert_eq!(mgr.incident_count(), MAX_INCIDENTS);
        assert!(mgr.incidents.contains_key("inc-fleet-op-2"));
        assert!(!mgr.incidents.contains_key(&rejected_id));
    }

    #[test]
    fn emergency_revoke_incident_capacity_failure_does_not_leak_zone_status() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        for seq in 2..=(MAX_INCIDENTS as u64 + 1) {
            let incident_id = format!("inc-fleet-op-{seq}");
            mgr.incidents.insert(
                incident_id.clone(),
                IncidentHandle {
                    incident_id,
                    extension_id: format!("ext-{seq}"),
                    zone_id: "zone-us-east-1".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    status: IncidentStatus::Active,
                    action_type: "quarantine".to_string(),
                },
            );
        }
        mgr.next_op_id = MAX_INCIDENTS as u64 + 2;

        let scope = RevocationScope {
            zone_id: "zone-us-east-1".to_string(),
            tenant_id: None,
            severity: RevocationSeverity::Emergency,
            reason: "critical".to_string(),
        };
        let err = mgr
            .revoke("ext-new", &scope, &admin_identity(), &test_trace())
            .expect_err("full live registry must reject");

        assert_eq!(err.error_code(), FLEET_INCIDENT_CAPACITY_EXCEEDED);
        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_revocations, 0);
    }

    #[test]
    fn zone_status_capacity_prefers_empty_zones_over_live_ones() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        mgr.zone_status.insert(
            "zone-empty".to_string(),
            FleetStatus {
                zone_id: "zone-empty".to_string(),
                active_quarantines: 0,
                active_revocations: 0,
                healthy_nodes: 0,
                total_nodes: 0,
                activated: true,
                pending_convergences: Vec::new(),
            },
        );
        for seq in 2..=MAX_ZONE_STATUS as u32 {
            let zone_id = format!("zone-live-{seq:04}");
            mgr.zone_status.insert(
                zone_id.clone(),
                FleetStatus {
                    zone_id,
                    active_quarantines: 1,
                    active_revocations: 0,
                    healthy_nodes: 5,
                    total_nodes: 5,
                    activated: true,
                    pending_convergences: Vec::new(),
                },
            );
        }

        let scope = QuarantineScope {
            zone_id: "zone-new".to_string(),
            tenant_id: None,
            affected_nodes: 5,
            reason: "test".to_string(),
        };
        mgr.quarantine("ext-new", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");

        assert!(!mgr.zone_status.contains_key("zone-empty"));
        assert!(mgr.zone_status.contains_key("zone-live-0002"));
        assert!(mgr.zone_status.contains_key("zone-new"));
    }

    #[test]
    fn zone_status_reclaim_ignores_zero_count_zone_with_live_incident_reference() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        mgr.zone_status.insert(
            "zone-empty".to_string(),
            FleetStatus {
                zone_id: "zone-empty".to_string(),
                active_quarantines: 0,
                active_revocations: 0,
                healthy_nodes: 0,
                total_nodes: 0,
                activated: true,
                pending_convergences: Vec::new(),
            },
        );
        mgr.zone_status.insert(
            "zone-drifted".to_string(),
            FleetStatus {
                zone_id: "zone-drifted".to_string(),
                active_quarantines: 0,
                active_revocations: 0,
                healthy_nodes: 0,
                total_nodes: 0,
                activated: true,
                pending_convergences: Vec::new(),
            },
        );
        mgr.incidents.insert(
            "inc-fleet-op-2".to_string(),
            IncidentHandle {
                incident_id: "inc-fleet-op-2".to_string(),
                extension_id: "ext-drifted".to_string(),
                zone_id: "zone-drifted".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                status: IncidentStatus::Active,
                action_type: "quarantine".to_string(),
            },
        );
        for seq in 3..=MAX_ZONE_STATUS as u32 {
            let zone_id = format!("zone-live-{seq:04}");
            mgr.zone_status.insert(
                zone_id.clone(),
                FleetStatus {
                    zone_id,
                    active_quarantines: 1,
                    active_revocations: 0,
                    healthy_nodes: 5,
                    total_nodes: 5,
                    activated: true,
                    pending_convergences: Vec::new(),
                },
            );
        }

        let scope = QuarantineScope {
            zone_id: "zone-new".to_string(),
            tenant_id: None,
            affected_nodes: 5,
            reason: "test".to_string(),
        };
        mgr.quarantine("ext-new", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");

        assert!(!mgr.zone_status.contains_key("zone-empty"));
        assert!(mgr.zone_status.contains_key("zone-drifted"));
        assert!(mgr.zone_status.contains_key("zone-new"));
    }

    #[test]
    fn quarantine_full_of_live_zone_status_entries_fails_closed_without_inserting_incident() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        for seq in 1..=MAX_ZONE_STATUS as u32 {
            let zone_id = format!("zone-live-{seq:04}");
            mgr.zone_status.insert(
                zone_id.clone(),
                FleetStatus {
                    zone_id,
                    active_quarantines: 1,
                    active_revocations: 0,
                    healthy_nodes: 5,
                    total_nodes: 5,
                    activated: true,
                    pending_convergences: Vec::new(),
                },
            );
        }

        let scope = QuarantineScope {
            zone_id: "zone-new".to_string(),
            tenant_id: None,
            affected_nodes: 5,
            reason: "test".to_string(),
        };
        let err = mgr
            .quarantine("ext-new", &scope, &admin_identity(), &test_trace())
            .expect_err("full live zone registry must reject");

        assert_eq!(err.error_code(), FLEET_ZONE_STATUS_CAPACITY_EXCEEDED);
        assert_eq!(mgr.next_op_id, 1);
        assert_eq!(mgr.incident_count(), 0);
        assert!(!mgr.zone_status.contains_key("zone-new"));
        assert!(mgr.zone_status.contains_key("zone-live-0001"));
    }

    #[test]
    fn revocation_severities() {
        let advisory = RevocationSeverity::Advisory;
        let mandatory = RevocationSeverity::Mandatory;
        let emergency = RevocationSeverity::Emergency;
        assert_ne!(advisory, mandatory);
        assert_ne!(mandatory, emergency);
        assert_ne!(advisory, emergency);
    }

    // ── Release tests ─────────────────────────────────────────────────────

    #[test]
    fn release_rolls_back_quarantine() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert_eq!(mgr.incident_count(), 1);

        let incidents: Vec<_> = mgr
            .active_incidents()
            .iter()
            .map(|i| i.incident_id.clone())
            .collect();
        // bd-o776s: release now requires a signed positive-validation quorum.
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &incidents[0]);
        let result = mgr
            .release(&incidents[0], &admin_identity(), &test_trace())
            .expect("release should succeed");
        assert!(result.success);
        assert_eq!(result.action_type, "release");
        assert_eq!(result.event_code, FLEET_RELEASED);
        assert_eq!(mgr.incident_count(), 0);
    }

    #[test]
    fn release_decrements_quarantine_count() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_quarantines, 1);

        let incidents: Vec<_> = mgr
            .active_incidents()
            .iter()
            .map(|i| i.incident_id.clone())
            .collect();
        // bd-o776s: satisfy release validation quorum before releasing.
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &incidents[0]);
        mgr.release(&incidents[0], &admin_identity(), &test_trace())
            .expect("release");
        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_quarantines, 0);
        assert!(status.pending_convergences.is_empty());
    }

    #[test]
    fn release_fails_closed_before_mutating_state_when_operation_ids_are_exhausted() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");

        let incident_id = mgr
            .active_incidents()
            .first()
            .expect("incident present")
            .incident_id
            .clone();
        // bd-o776s: clear the new release-validation gate (which now precedes the
        // op-id allocator) so the op-id-exhaustion check is what fails closed —
        // preserving this test's intent of asserting exhaustion fails before any
        // state mutation.
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &incident_id);
        mgr.operation_ids_exhausted = true;

        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("release should fail closed");
        assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);

        let incident = mgr.incidents.get(&incident_id).expect("incident retained");
        assert_eq!(incident.status, IncidentStatus::Active);

        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_quarantines, 1);
        assert_eq!(status.pending_convergences.len(), 1);
    }

    #[test]
    fn release_removes_matching_convergence_when_zone_has_multiple_quarantines() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let first_scope = QuarantineScope {
            zone_id: "zone-us-east-1".to_string(),
            tenant_id: None,
            affected_nodes: 3,
            reason: "first".to_string(),
        };
        let second_scope = QuarantineScope {
            zone_id: "zone-us-east-1".to_string(),
            tenant_id: None,
            affected_nodes: 7,
            reason: "second".to_string(),
        };
        mgr.quarantine("ext-1", &first_scope, &admin_identity(), &test_trace())
            .expect("first quarantine");
        mgr.quarantine("ext-2", &second_scope, &admin_identity(), &test_trace())
            .expect("second quarantine");

        let second_incident_id = mgr
            .active_incidents()
            .iter()
            .find(|incident| incident.extension_id == "ext-2")
            .expect("second incident present")
            .incident_id
            .clone();

        // bd-o776s: satisfy release validation quorum for the released incident.
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &second_incident_id);
        mgr.release(&second_incident_id, &admin_identity(), &test_trace())
            .expect("release second quarantine");

        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_quarantines, 1);
        assert_eq!(status.pending_convergences.len(), 1);
        assert_eq!(status.pending_convergences[0].total_nodes, 3);
        assert_eq!(status.pending_convergences[0].eta_seconds, Some(6));
    }

    #[test]
    fn release_nonexistent_incident_fails() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let err = mgr
            .release("inc-nonexistent", &admin_identity(), &test_trace())
            .expect_err("should fail");
        assert_eq!(err.error_code(), FLEET_ROLLBACK_FAILED);
    }

    #[test]
    fn release_fails_due_to_quarantine_trigger_conditions_unresolved() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Create a quarantine incident first
        let scope = test_quarantine_scope();
        let incidents = mgr
            .quarantine("ext-test", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");

        // Try to release without validating quarantine trigger conditions are resolved
        let err = mgr
            .release(
                &format!("inc-{}", incidents.operation_id),
                &admin_identity(),
                &test_trace(),
            )
            .expect_err("release should fail without quarantine condition validation");

        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);

        // Verify error details - should mention quarantine validation failure
        if let FleetControlError::RollbackUnverified {
            incident_id,
            detail,
            ..
        } = &err
        {
            assert_eq!(incident_id, &format!("inc-{}", incidents.operation_id));
            assert!(detail.contains("quarantine release requires positive validation"));
            assert!(detail.contains("ext-test")); // extension id should be mentioned
        }
        assert!(
            matches!(err, FleetControlError::RollbackUnverified { .. }),
            "Expected RollbackUnverified error, got: {err:?}"
        );
    }

    #[test]
    fn release_fails_even_with_rollback_receipt_due_to_validation_gap() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Create a quarantine incident first
        let scope = test_quarantine_scope();
        let incidents = mgr
            .quarantine("ext-test", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        let incident_id = format!("inc-{}", incidents.operation_id);

        // Create and register a valid rollback receipt (old bypass method)
        let rollback_receipt = mgr
            .build_receipt(
                "rollback-op-1",
                "admin",
                &scope.zone_id,
                &chrono::Utc::now().to_rfc3339(),
                DecisionReceiptPayload::rollback(&incident_id, &scope.zone_id, "test rollback"),
            )
            .expect("should build receipt");

        mgr.register_rollback_receipt(&incident_id, rollback_receipt);

        // Release should now FAIL despite having rollback receipt
        // because we now validate actual quarantine trigger conditions
        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("release should fail due to quarantine validation requirement");

        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);

        // Verify the error mentions quarantine validation, not rollback receipt
        if let FleetControlError::RollbackUnverified { detail, .. } = &err {
            assert!(detail.contains("quarantine release requires positive validation"));
        }
    }

    #[test]
    fn release_quarantine_rejected_while_trigger_conditions_persist() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Create a quarantine incident for a compromised extension
        let scope = QuarantineScope {
            zone_id: "zone-us-east-1".to_string(),
            tenant_id: None,
            affected_nodes: 3,
            reason: "extension ext-compromised detected malicious behavior".to_string(),
        };

        let incidents = mgr
            .quarantine("ext-compromised", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        let incident_id = format!("inc-{}", incidents.operation_id);

        // Attempt to release while trigger conditions (compromised extension) still persist
        // This should be rejected with fail-closed semantics
        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("release should be rejected while trigger conditions persist");

        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);

        // Verify the error specifically mentions validation requirement for the extension
        if let FleetControlError::RollbackUnverified {
            incident_id: returned_id,
            detail,
            ..
        } = &err
        {
            assert_eq!(returned_id, &incident_id);
            assert!(detail.contains("quarantine release requires positive validation"));
            assert!(detail.contains("ext-compromised")); // specific extension mentioned
            assert!(detail.contains("trigger conditions"));
        }

        // Verify incident remains active after failed release
        let active_incidents = mgr.active_incidents();
        assert_eq!(active_incidents.len(), 1);
        assert_eq!(active_incidents[0].incident_id, incident_id);
        assert_eq!(active_incidents[0].status, IncidentStatus::Active);
    }

    #[test]
    fn release_quarantine_validation_fails_before_signing_material_check() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        let quarantine = mgr
            .quarantine("ext-test", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        let incident_id = format!("inc-{}", quarantine.operation_id);
        let rollback_receipt = mgr
            .build_receipt(
                "rollback-op-missing-signing-material",
                "admin",
                &scope.zone_id,
                &chrono::Utc::now().to_rfc3339(),
                DecisionReceiptPayload::rollback(&incident_id, &scope.zone_id, "test rollback"),
            )
            .expect("should build rollback receipt");
        mgr.register_rollback_receipt(&incident_id, rollback_receipt);

        let incidents = mgr.incidents.clone();
        let incident_convergences = mgr.incident_convergences.clone();
        let zone_status = mgr.zone_status.clone();
        let events = mgr.events.clone();
        let rollback_receipts = mgr.rollback_receipts.clone();
        let next_op_id = mgr.next_op_id;
        mgr.decision_signing_material = None;

        // Release now fails at quarantine validation (earlier in pipeline)
        // rather than at signing material check - this is more secure
        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("release must fail at quarantine validation");

        // Should fail with quarantine validation error, not signing material error
        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);
        if let FleetControlError::RollbackUnverified { detail, .. } = &err {
            assert!(detail.contains("quarantine release requires positive validation"));
        }

        // State should remain unchanged (no mutations before validation failure)
        assert_eq!(mgr.next_op_id, next_op_id);
        assert_eq!(mgr.incidents, incidents);
        assert_eq!(mgr.incident_convergences, incident_convergences);
        assert_eq!(mgr.zone_status, zone_status);
        assert_eq!(mgr.events, events);
        assert_eq!(mgr.rollback_receipts, rollback_receipts);
    }

    // ── Accountable k-of-n signed release tests ─────────────────────────────

    fn validator_key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    /// Set up a manager with an active quarantine and a configured 2-of-3
    /// release-validation policy. Returns (manager, incident_id, validator keys).
    fn manager_with_quarantine_and_policy(
        quorum: usize,
    ) -> (FleetControlManager, String, Vec<ed25519_dalek::SigningKey>) {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let validators = vec![validator_key(101), validator_key(102), validator_key(103)];
        let policy = ReleaseValidationPolicy::from_validator_keys(
            &validators
                .iter()
                .map(ed25519_dalek::SigningKey::verifying_key)
                .collect::<Vec<_>>(),
        )
        .with_quorum(quorum);
        mgr.configure_release_validation(policy);

        let scope = test_quarantine_scope();
        let result = mgr
            .quarantine("ext-test", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        let incident_id = format!("inc-{}", result.operation_id);
        (mgr, incident_id, validators)
    }

    fn signed_validation_for(
        mgr: &FleetControlManager,
        key: &ed25519_dalek::SigningKey,
        incident_id: &str,
        resolved: bool,
    ) -> PositiveValidation {
        let incident = mgr.incidents.get(incident_id).expect("incident present");
        let epoch = FleetControlManager::expected_control_epoch(incident_id);
        sign_positive_validation(
            key,
            incident_id,
            &incident.extension_id,
            &incident.action_type,
            &incident.zone_id,
            epoch,
            resolved,
            &chrono::Utc::now().to_rfc3339(),
        )
    }

    /// bd-o776s: prod `release`/reconcile now refuses to roll back a quarantine
    /// until a configured k-of-n quorum of signed positive validations attests
    /// the trigger conditions are resolved. Install a 1-of-1 policy on `mgr` and
    /// return the lone trusted validator so a test can mint that attestation per
    /// incident before releasing.
    fn install_single_validator_release_policy(
        mgr: &mut FleetControlManager,
    ) -> ed25519_dalek::SigningKey {
        let validator = validator_key(101);
        let policy = ReleaseValidationPolicy::from_validator_keys(&[validator.verifying_key()])
            .with_quorum(1);
        mgr.configure_release_validation(policy);
        validator
    }

    /// Mint and submit the signed positive validation that satisfies the 1-of-1
    /// policy installed by [`install_single_validator_release_policy`] for
    /// `incident_id`, clearing prod's release-validation gate (bd-o776s).
    fn satisfy_release_validation(
        mgr: &mut FleetControlManager,
        validator: &ed25519_dalek::SigningKey,
        incident_id: &str,
    ) {
        let validation = signed_validation_for(mgr, validator, incident_id, true);
        mgr.submit_release_validation(validation)
            .expect("positive validation accepted");
    }

    #[test]
    fn release_succeeds_with_k_of_n_signed_validations() {
        let (mut mgr, incident_id, validators) = manager_with_quarantine_and_policy(2);

        // One validation: still short of quorum.
        let v0 = signed_validation_for(&mgr, &validators[0], &incident_id, true);
        mgr.submit_release_validation(v0)
            .expect("first validation accepted");
        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("release should fail below quorum");
        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);
        if let FleetControlError::RollbackUnverified { detail, .. } = &err {
            assert!(
                detail.contains("1/2 signed validations collected"),
                "{detail}"
            );
        }

        // Second distinct validator reaches quorum.
        let v1 = signed_validation_for(&mgr, &validators[1], &incident_id, true);
        mgr.submit_release_validation(v1)
            .expect("second validation accepted");
        let result = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect("release should succeed at quorum");
        assert_eq!(result.action_type, "release");
        assert!(mgr.active_incidents().is_empty());
        // Validations are cleaned up after release.
        assert!(mgr.release_validations.get(&incident_id).is_none());
    }

    #[test]
    fn duplicate_validator_does_not_double_count_toward_quorum() {
        let (mut mgr, incident_id, validators) = manager_with_quarantine_and_policy(2);
        let v0 = signed_validation_for(&mgr, &validators[0], &incident_id, true);
        let v0_again = signed_validation_for(&mgr, &validators[0], &incident_id, true);
        mgr.submit_release_validation(v0).expect("accepted");
        mgr.submit_release_validation(v0_again)
            .expect("idempotent refresh accepted");
        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("single validator cannot satisfy 2-of-n");
        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);
    }

    #[test]
    fn forged_signature_is_rejected() {
        let (mut mgr, incident_id, validators) = manager_with_quarantine_and_policy(1);
        let mut forged = signed_validation_for(&mgr, &validators[0], &incident_id, true);
        // Tamper with the verdict without re-signing → signature no longer matches.
        forged.signature_hex = hex::encode([7_u8; 64]);
        let err = mgr
            .submit_release_validation(forged)
            .expect_err("forged signature must be rejected");
        assert_eq!(err.error_code(), FLEET_RELEASE_VALIDATION_INVALID);
    }

    #[test]
    fn untrusted_validator_is_rejected() {
        let (mut mgr, incident_id, _validators) = manager_with_quarantine_and_policy(1);
        let outsider = validator_key(200); // not in the policy validator set
        let validation = signed_validation_for(&mgr, &outsider, &incident_id, true);
        let err = mgr
            .submit_release_validation(validation)
            .expect_err("untrusted validator must be rejected");
        assert_eq!(err.error_code(), FLEET_RELEASE_VALIDATION_INVALID);
    }

    #[test]
    fn back_dated_validation_is_rejected() {
        let (mut mgr, incident_id, validators) = manager_with_quarantine_and_policy(1);
        let incident = mgr.incidents.get(&incident_id).expect("incident").clone();
        let epoch = FleetControlManager::expected_control_epoch(&incident_id);
        let stale_ts = (chrono::Utc::now() - chrono::Duration::seconds(7200)).to_rfc3339();
        let validation = sign_positive_validation(
            &validators[0],
            &incident_id,
            &incident.extension_id,
            &incident.action_type,
            &incident.zone_id,
            epoch,
            true,
            &stale_ts,
        );
        let err = mgr
            .submit_release_validation(validation)
            .expect_err("back-dated validation must be rejected");
        assert_eq!(err.error_code(), FLEET_RELEASE_VALIDATION_INVALID);
        if let FleetControlError::ReleaseValidationInvalid { detail, .. } = &err {
            assert!(detail.contains("stale/back-dated"), "{detail}");
        }
    }

    #[test]
    fn equivocation_produces_fault_receipt() {
        let (mut mgr, incident_id, validators) = manager_with_quarantine_and_policy(1);
        // First: validator attests resolved = true.
        let resolved = signed_validation_for(&mgr, &validators[0], &incident_id, true);
        mgr.submit_release_validation(resolved)
            .expect("first attestation accepted");
        // Then the same validator signs the contradictory verdict for the same action.
        let contradiction = signed_validation_for(&mgr, &validators[0], &incident_id, false);
        let err = mgr
            .submit_release_validation(contradiction)
            .expect_err("conflicting verdict must be rejected as equivocation");
        assert_eq!(err.error_code(), FLEET_VALIDATOR_EQUIVOCATION);

        // A non-repudiable fault receipt was recorded with both signed statements.
        let faults = mgr.validator_fault_receipts();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].fault_type, "validator_equivocation");
        assert_eq!(faults[0].incident_id, incident_id);
        assert_eq!(faults[0].conflicting.len(), 2);
        assert_ne!(
            faults[0].conflicting[0].resolved,
            faults[0].conflicting[1].resolved
        );
    }

    #[test]
    fn validation_for_wrong_incident_binding_is_rejected() {
        let (mut mgr, incident_id, validators) = manager_with_quarantine_and_policy(1);
        let epoch = FleetControlManager::expected_control_epoch(&incident_id);
        // Sign a validation that binds a different extension than the incident's.
        let validation = sign_positive_validation(
            &validators[0],
            &incident_id,
            "ext-different",
            "quarantine",
            &mgr.incidents.get(&incident_id).unwrap().zone_id.clone(),
            epoch,
            true,
            &chrono::Utc::now().to_rfc3339(),
        );
        let err = mgr
            .submit_release_validation(validation)
            .expect_err("binding mismatch must be rejected");
        assert_eq!(err.error_code(), FLEET_RELEASE_VALIDATION_INVALID);
        if let FleetControlError::ReleaseValidationInvalid { detail, .. } = &err {
            assert!(detail.contains("binding does not match"), "{detail}");
        }
    }

    #[test]
    fn release_without_policy_stays_fail_closed() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        let result = mgr
            .quarantine("ext-test", &scope, &admin_identity(), &test_trace())
            .expect("quarantine should succeed");
        let incident_id = format!("inc-{}", result.operation_id);
        // No policy configured: even submitting is rejected, and release fails closed.
        let key = validator_key(101);
        let validation = signed_validation_for(&mgr, &key, &incident_id, true);
        let submit_err = mgr
            .submit_release_validation(validation)
            .expect_err("submission must fail without policy");
        assert_eq!(submit_err.error_code(), FLEET_RELEASE_VALIDATION_INVALID);
        let err = mgr
            .release(&incident_id, &admin_identity(), &test_trace())
            .expect_err("release must fail closed without policy");
        assert_eq!(err.error_code(), FLEET_ROLLBACK_UNVERIFIED);
    }

    // ── Status tests ──────────────────────────────────────────────────────

    #[test]
    fn status_unknown_zone_returns_defaults() {
        let mgr = FleetControlManager::new();
        let status = mgr.status("zone-unknown").expect("status");
        assert_eq!(status.zone_id, "zone-unknown");
        assert_eq!(status.active_quarantines, 0);
    }

    #[test]
    fn status_reflects_quarantine_count() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("q1");
        mgr.quarantine("ext-2", &scope, &admin_identity(), &test_trace())
            .expect("q2");
        let status = mgr.status("zone-us-east-1").expect("status");
        assert_eq!(status.active_quarantines, 2);
    }

    // ── Reconcile tests ───────────────────────────────────────────────────

    #[test]
    fn reconcile_cleans_released_incidents() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        let incidents: Vec<_> = mgr
            .active_incidents()
            .iter()
            .map(|i| i.incident_id.clone())
            .collect();
        // bd-o776s: satisfy release validation quorum before releasing.
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &incidents[0]);
        mgr.release(&incidents[0], &admin_identity(), &test_trace())
            .expect("release");

        let result = mgr
            .reconcile(&admin_identity(), &test_trace())
            .expect("reconcile");
        assert!(result.success);
        assert_eq!(result.action_type, "reconcile");
        assert_eq!(result.event_code, FLEET_RECONCILE_COMPLETED);
        // Released incident should be cleaned up
        assert_eq!(mgr.incident_count(), 0);
    }

    #[test]
    fn reconcile_clears_pending_convergences_from_status() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");

        let before = mgr
            .status("zone-us-east-1")
            .expect("status before reconcile");
        assert_eq!(before.pending_convergences.len(), 1);

        mgr.reconcile(&admin_identity(), &test_trace())
            .expect("reconcile");

        let after = mgr
            .status("zone-us-east-1")
            .expect("status after reconcile");
        assert_eq!(after.active_quarantines, 1);
        assert!(after.pending_convergences.is_empty());
    }

    #[test]
    fn reconcile_convergence_is_complete() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let result = mgr
            .reconcile(&admin_identity(), &test_trace())
            .expect("reconcile");
        let conv = result.convergence.expect("should have convergence");
        assert_eq!(conv.phase, ConvergencePhase::Converged);
        assert_eq!(conv.progress_pct, 100);
    }

    // ── Event audit trail tests ───────────────────────────────────────────

    #[test]
    fn events_accumulate() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let q_scope = test_quarantine_scope();
        let r_scope = test_revocation_scope();
        mgr.quarantine("ext-1", &q_scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        mgr.revoke("ext-2", &r_scope, &admin_identity(), &test_trace())
            .expect("revoke");
        assert_eq!(mgr.events().len(), 2);
        assert_eq!(mgr.events()[0].event_code, FLEET_QUARANTINE_INITIATED);
        assert_eq!(mgr.events()[1].event_code, FLEET_REVOCATION_ISSUED);
    }

    #[test]
    fn event_has_trace_id() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert_eq!(mgr.events()[0].trace_id, "test-trace-quarantine-001");
    }

    #[test]
    fn event_has_zone_id() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-1", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert_eq!(mgr.events()[0].zone_id, "zone-us-east-1");
    }

    #[test]
    fn event_has_extension_id() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-malware", &scope, &admin_identity(), &test_trace())
            .expect("quarantine");
        assert_eq!(
            mgr.events()[0].extension_id,
            Some("ext-malware".to_string())
        );
    }

    // ── FleetControlError tests ───────────────────────────────────────────

    #[test]
    fn error_scope_invalid() {
        let err = FleetControlError::scope_invalid("bad zone");
        assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
    }

    #[test]
    fn error_zone_unreachable() {
        let err = FleetControlError::zone_unreachable("zone-x");
        assert_eq!(err.error_code(), FLEET_ZONE_UNREACHABLE);
    }

    #[test]
    fn error_convergence_timeout() {
        let err = FleetControlError::convergence_timeout(30);
        assert_eq!(err.error_code(), FLEET_CONVERGENCE_TIMEOUT);
    }

    #[test]
    fn error_rollback_failed() {
        let err = FleetControlError::rollback_failed("inc-1", "disk full");
        assert_eq!(err.error_code(), FLEET_ROLLBACK_FAILED);
    }

    #[test]
    fn error_not_activated() {
        let err = FleetControlError::not_activated();
        assert_eq!(err.error_code(), FLEET_NOT_ACTIVATED);
    }

    #[test]
    fn error_operation_id_exhausted() {
        let err = FleetControlError::operation_id_exhausted();
        assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
    }

    #[test]
    fn error_incident_capacity_exceeded() {
        let err = FleetControlError::incident_capacity_exceeded();
        assert_eq!(err.error_code(), FLEET_INCIDENT_CAPACITY_EXCEEDED);
    }

    #[test]
    fn error_zone_status_capacity_exceeded() {
        let err = FleetControlError::zone_status_capacity_exceeded();
        assert_eq!(err.error_code(), FLEET_ZONE_STATUS_CAPACITY_EXCEEDED);
    }

    #[test]
    fn operation_id_exhaustion_maps_to_internal_api_error() {
        let err = map_fleet_control_error(
            "quarantine",
            &test_trace(),
            FleetControlError::operation_id_exhausted(),
        );
        assert!(matches!(err, ApiError::Internal { .. }));
        if let ApiError::Internal { detail, .. } = err {
            assert!(detail.contains(FLEET_OPERATION_ID_EXHAUSTED));
        }
    }

    #[test]
    fn durable_internal_failure_maps_to_internal_api_error() {
        let err = map_fleet_control_error(
            "reconcile",
            &test_trace(),
            FleetControlError::internal("persist action log failed"),
        );
        assert!(matches!(err, ApiError::Internal { .. }));
        if let ApiError::Internal { detail, .. } = err {
            assert!(detail.contains(FLEET_INTERNAL));
            assert!(detail.contains("reconcile"));
        }
    }

    // ── ConvergencePhase tests ────────────────────────────────────────────

    #[test]
    fn convergence_phases_distinct() {
        assert_ne!(ConvergencePhase::Pending, ConvergencePhase::Propagating);
        assert_ne!(ConvergencePhase::Propagating, ConvergencePhase::Converged);
        assert_ne!(ConvergencePhase::Converged, ConvergencePhase::TimedOut);
    }

    // ── IncidentStatus tests ──────────────────────────────────────────────

    #[test]
    fn incident_statuses_distinct() {
        assert_ne!(IncidentStatus::Active, IncidentStatus::Resolving);
        assert_ne!(IncidentStatus::Resolving, IncidentStatus::Released);
    }

    // ── Route metadata tests ──────────────────────────────────────────────

    #[test]
    fn route_metadata_has_five_endpoints() {
        let routes = quarantine_route_metadata();
        assert_eq!(routes.len(), 5);
        assert!(
            routes
                .iter()
                .all(|r| r.group == EndpointGroup::FleetControl)
        );
    }

    #[test]
    fn mutation_routes_require_mtls() {
        let routes = quarantine_route_metadata();
        let mutations: Vec<_> = routes
            .iter()
            .filter(|r| crate::security::constant_time::ct_eq(&r.method, "POST"))
            .collect();
        for route in mutations {
            assert_eq!(
                route.auth_method,
                AuthMethod::MtlsClientCert,
                "POST route {} should require mTLS",
                route.path
            );
        }
    }

    #[test]
    fn status_route_allows_bearer() {
        let routes = quarantine_route_metadata();
        let status = routes
            .iter()
            .find(|r| r.path.contains("status"))
            .expect("status route");
        assert_eq!(status.auth_method, AuthMethod::BearerToken);
    }

    #[test]
    fn all_routes_are_stable() {
        let routes = quarantine_route_metadata();
        for route in &routes {
            assert_eq!(route.lifecycle, EndpointLifecycle::Stable);
        }
    }

    // ── Handler tests ─────────────────────────────────────────────────────

    #[test]
    fn handle_quarantine_succeeds() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let request = QuarantineRequest {
            extension_id: "ext-1".to_string(),
            scope: test_quarantine_scope(),
        };
        let result = handle_quarantine(&admin_identity(), &test_trace(), &request)
            .expect("handle quarantine");
        assert!(result.ok);
        assert_eq!(result.data.action_type, "quarantine");
    }

    #[test]
    fn owner_quarantine_fails_closed_when_transport_persistence_breaks() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let root = tempdir.path().join("fleet-state");
        let transport = FileFleetTransport::new(root.clone());
        let signing_material = FleetDecisionSigningMaterial {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[31_u8; 32]),
            key_source: "test",
            signing_identity: "fleet-admin",
        };
        let mut manager =
            FleetControlManager::with_file_transport(transport, Some(signing_material))
                .expect("manager with transport");
        manager.activate();
        std::fs::remove_file(root.join("actions.jsonl")).expect("remove transport action log");

        let owner = SharedFleetControlOwner {
            inner: Mutex::new(manager),
        };
        let request = QuarantineRequest {
            extension_id: "ext-broken-transport".to_string(),
            scope: test_quarantine_scope(),
        };

        let err = owner
            .quarantine(&admin_identity(), &test_trace(), &request)
            .expect_err("broken transport must fail closed");
        assert!(
            matches!(&err, ApiError::Internal { detail, .. } if detail.contains(FLEET_INTERNAL)),
            "unexpected error: {err:?}"
        );

        let guard =
            crate::lock_utils::try_lock(&owner.inner, "fleet quarantine broken transport owner")
                .expect("fleet quarantine broken transport owner mutex should not be poisoned");
        assert_eq!(guard.incident_count(), 0);
        assert!(guard.zones().is_empty());
        assert!(guard.events().is_empty());
    }

    #[test]
    fn handle_revoke_succeeds() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let request = RevokeRequest {
            extension_id: "ext-1".to_string(),
            scope: test_revocation_scope(),
        };
        let result =
            handle_revoke(&admin_identity(), &test_trace(), &request).expect("handle revoke");
        assert!(result.ok);
        assert_eq!(result.data.action_type, "revoke");
    }

    #[test]
    fn handle_status_succeeds() {
        let _guard = lock_handler_test_state();
        let result = handle_status(&bearer_admin_identity(), &test_trace(), "zone-1")
            .expect("handle status");
        assert!(result.ok);
        assert_eq!(result.data.zone_id, "zone-1");
        assert!(!result.data.activated);
    }

    #[test]
    fn handle_status_rejects_empty_zone() {
        let _guard = lock_handler_test_state();
        let err =
            handle_status(&bearer_admin_identity(), &test_trace(), "").expect_err("empty zone");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_SCOPE_INVALID));
    }

    #[test]
    fn handle_status_rejects_whitespace_only_zone() {
        let _guard = lock_handler_test_state();
        let err =
            handle_status(&bearer_admin_identity(), &test_trace(), "   ").expect_err("blank zone");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_SCOPE_INVALID));
    }

    #[test]
    fn validated_zone_id_rejects_transport_unsafe_values() {
        let invalid_zone_ids = vec![
            "../zone-traversal".to_string(),
            "zone\0null".to_string(),
            "zone\r\nheader".to_string(),
            "zone\u{200D}admin".to_string(),
            format!("zone-{}", "x".repeat(200)),
        ];

        for zone_id in invalid_zone_ids {
            let err = FleetControlManager::validated_zone_id(&zone_id).expect_err("invalid zone");
            assert_eq!(err.error_code(), FLEET_SCOPE_INVALID);
        }

        assert_eq!(
            FleetControlManager::validated_zone_id(" zone-us-east-1 ").unwrap(),
            "zone-us-east-1"
        );
    }

    #[test]
    fn handle_reconcile_succeeds() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let result = handle_reconcile(&admin_identity(), &test_trace()).expect("handle reconcile");
        assert!(result.ok);
        assert_eq!(result.data.action_type, "reconcile");
    }

    #[test]
    fn handle_release_nonexistent_incident_returns_error() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let identity = admin_identity();
        let trace = TraceContext {
            trace_id: "🙂🙂🙂🙂🙂🙂🙂🙂🙂".to_string(),
            span_id: "0000000000000001".to_string(),
            trace_flags: 1,
        };
        let request = ReleaseRequest {
            incident_id: "🔥incident-with-unicode🔥".to_string(),
        };

        let err = handle_release(&identity, &trace, &request).expect_err("nonexistent incident");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_ROLLBACK_FAILED));
    }

    #[test]
    fn handle_release_rejects_empty_incident_id() {
        let _guard = lock_handler_test_state();
        let identity = admin_identity();
        let trace = test_trace();
        let request = ReleaseRequest {
            incident_id: "   ".to_string(),
        };
        let err = handle_release(&identity, &trace, &request).expect_err("empty incident");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_SCOPE_INVALID));
    }

    #[test]
    fn handler_status_reflects_prior_quarantine() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let request = QuarantineRequest {
            extension_id: "ext-1".to_string(),
            scope: test_quarantine_scope(),
        };
        handle_quarantine(&admin_identity(), &test_trace(), &request).expect("handle quarantine");

        let status = handle_status(&bearer_admin_identity(), &test_trace(), "zone-us-east-1")
            .expect("handle status");
        assert_eq!(status.data.active_quarantines, 1);
        assert!(status.data.activated);
        assert_eq!(status.data.pending_convergences.len(), 1);
        assert_eq!(
            status.data.pending_convergences[0].phase,
            ConvergencePhase::Propagating
        );
    }

    #[test]
    fn handler_status_reflects_prior_padded_zone_quarantine_canonically() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let request = QuarantineRequest {
            extension_id: "ext-1".to_string(),
            scope: QuarantineScope {
                zone_id: " zone-us-east-1 ".to_string(),
                ..test_quarantine_scope()
            },
        };
        handle_quarantine(&admin_identity(), &test_trace(), &request).expect("handle quarantine");

        let status = handle_status(&bearer_admin_identity(), &test_trace(), "zone-us-east-1")
            .expect("handle status");
        assert_eq!(status.data.zone_id, "zone-us-east-1");
        assert_eq!(status.data.active_quarantines, 1);
    }

    #[test]
    fn handle_quarantine_rejects_direct_non_mtls_identity() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let request = QuarantineRequest {
            extension_id: "ext-1".to_string(),
            scope: test_quarantine_scope(),
        };
        let err = handle_quarantine(&bearer_admin_identity(), &test_trace(), &request)
            .expect_err("quarantine should fail");
        assert!(
            // bd-o776s: prod enforce_route_contract now rejects a wrong auth
            // method with "authentication method not permitted for this
            // endpoint" (was "...route contract..."). Intent unchanged: a
            // non-mTLS identity must be rejected with AuthFailed.
            matches!(&err, ApiError::AuthFailed { detail, .. } if detail.contains("authentication method not permitted")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn handle_status_rejects_identity_without_read_role() {
        let _guard = lock_handler_test_state();
        let err = handle_status(&reader_identity(), &test_trace(), "zone-1")
            .expect_err("status should fail");
        assert!(
            matches!(
                &err,
                ApiError::PolicyDenied { policy_hook, .. }
                    if crate::security::constant_time::ct_eq(policy_hook, "fleet.status.read")
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn handler_release_succeeds_for_prior_quarantine_incident() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();
        let trace = test_trace();
        let request = QuarantineRequest {
            extension_id: "ext-1".to_string(),
            scope: test_quarantine_scope(),
        };
        handle_quarantine(&admin_identity(), &trace, &request).expect("handle quarantine");

        let incident_id = {
            let mgr = shared_fleet_control_manager()
                .lock(&trace)
                .expect("shared fleet manager");
            mgr.active_incidents()[0].incident_id.clone()
        };

        // bd-o776s: prod release now requires a signed positive-validation
        // quorum. Configure a 1-of-1 policy on the shared manager and submit the
        // attestation so the handler-level release clears the validation gate.
        {
            let mut mgr = shared_fleet_control_manager()
                .lock(&trace)
                .expect("shared fleet manager");
            let validator = install_single_validator_release_policy(&mut mgr);
            satisfy_release_validation(&mut mgr, &validator, &incident_id);
        }

        let release = handle_release(&admin_identity(), &trace, &ReleaseRequest { incident_id })
            .expect("handle release");
        assert_eq!(release.data.action_type, "release");
    }

    #[test]
    fn handle_quarantine_rejects_before_activation() {
        let _guard = lock_handler_test_state();
        let request = QuarantineRequest {
            extension_id: "ext-1".to_string(),
            scope: test_quarantine_scope(),
        };
        let err = handle_quarantine(&admin_identity(), &test_trace(), &request)
            .expect_err("unactivated quarantine should fail");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_NOT_ACTIVATED));
    }

    #[test]
    fn handle_revoke_rejects_before_activation() {
        let _guard = lock_handler_test_state();
        let request = RevokeRequest {
            extension_id: "ext-1".to_string(),
            scope: test_revocation_scope(),
        };
        let err =
            handle_revoke(&admin_identity(), &test_trace(), &request).expect_err("revoke fails");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_NOT_ACTIVATED));
    }

    #[test]
    fn handle_release_rejects_before_activation() {
        let _guard = lock_handler_test_state();
        let err = handle_release(
            &admin_identity(),
            &test_trace(),
            &ReleaseRequest {
                incident_id: "inc-1".to_string(),
            },
        )
        .expect_err("release fails");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_NOT_ACTIVATED));
    }

    #[test]
    fn handle_reconcile_rejects_before_activation() {
        let _guard = lock_handler_test_state();
        let err = handle_reconcile(&admin_identity(), &test_trace()).expect_err("reconcile fails");
        let detail = match err {
            ApiError::BadRequest { detail, .. } => detail,
            other => unreachable!("unexpected error: {other:?}"),
        };
        assert!(detail.contains(FLEET_NOT_ACTIVATED));
    }

    // ── Serde round-trip tests ────────────────────────────────────────────

    #[test]
    fn quarantine_scope_serde() {
        let scope = test_quarantine_scope();
        let json = serde_json::to_string(&scope).expect("serialize");
        let decoded: QuarantineScope = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(scope, decoded);
    }

    #[test]
    fn revocation_scope_serde() {
        let scope = test_revocation_scope();
        let json = serde_json::to_string(&scope).expect("serialize");
        let decoded: RevocationScope = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(scope, decoded);
    }

    #[test]
    fn fleet_action_result_serde() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        let result = mgr
            .quarantine(
                "ext-1",
                &test_quarantine_scope(),
                &admin_identity(),
                &test_trace(),
            )
            .expect("quarantine");
        let json = serde_json::to_string(&result).expect("serialize");
        let decoded: FleetActionResult = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(result.operation_id, decoded.operation_id);
    }

    #[test]
    fn fleet_control_event_serde() {
        let event = FleetControlEvent::quarantine_initiated("trace-1", "zone-1", "ext-1");
        let json = serde_json::to_string(&event).expect("serialize");
        let decoded: FleetControlEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(event.event_code, decoded.event_code);
    }

    #[test]
    fn fleet_status_serde() {
        let status = FleetStatus {
            zone_id: "zone-1".to_string(),
            active_quarantines: 2,
            active_revocations: 1,
            healthy_nodes: 8,
            total_nodes: 10,
            activated: true,
            pending_convergences: Vec::new(),
        };
        let json = serde_json::to_string(&status).expect("serialize");
        let decoded: FleetStatus = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(status, decoded);
    }

    #[test]
    fn decision_receipt_serde() {
        let decision_payload =
            DecisionReceiptPayload::release("inc-1", "zone-1", "serde round-trip release");
        let receipt = DecisionReceipt {
            operation_id: "op-1".to_string(),
            receipt_id: "rcpt-1".to_string(),
            issuer: "admin".to_string(),
            issued_at: "2026-02-21T00:00:00Z".to_string(),
            zone_id: "zone-1".to_string(),
            payload_hash: canonical_decision_receipt_payload_hash(
                "op-1",
                "admin",
                "zone-1",
                "2026-02-21T00:00:00Z",
                &decision_payload,
            ),
            decision_payload,
            signature: None,
        };
        let json = serde_json::to_string(&receipt).expect("serialize");
        let decoded: DecisionReceipt = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(receipt, decoded);
    }

    // ── Send + Sync assertions ────────────────────────────────────────────

    fn _assert_send<T: Send>() {}
    fn _assert_sync<T: Sync>() {}

    #[test]
    fn types_are_send_sync() {
        _assert_send::<QuarantineScope>();
        _assert_sync::<QuarantineScope>();
        _assert_send::<RevocationScope>();
        _assert_sync::<RevocationScope>();
        _assert_send::<FleetActionResult>();
        _assert_sync::<FleetActionResult>();
        _assert_send::<FleetControlEvent>();
        _assert_sync::<FleetControlEvent>();
        _assert_send::<FleetStatus>();
        _assert_sync::<FleetStatus>();
        _assert_send::<DecisionReceipt>();
        _assert_sync::<DecisionReceipt>();
        _assert_send::<IncidentHandle>();
        _assert_sync::<IncidentHandle>();
        _assert_send::<FleetControlError>();
        _assert_sync::<FleetControlError>();
    }

    // ── Multi-zone scenario test ──────────────────────────────────────────

    #[test]
    fn multi_zone_quarantine_and_release() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        let scope1 = QuarantineScope {
            zone_id: "zone-a".to_string(),
            tenant_id: None,
            affected_nodes: 3,
            reason: "test".to_string(),
        };
        let scope2 = QuarantineScope {
            zone_id: "zone-b".to_string(),
            tenant_id: None,
            affected_nodes: 5,
            reason: "test".to_string(),
        };

        mgr.quarantine("ext-1", &scope1, &admin_identity(), &test_trace())
            .expect("q1");
        mgr.quarantine("ext-2", &scope2, &admin_identity(), &test_trace())
            .expect("q2");

        assert_eq!(mgr.zones().len(), 2);
        assert_eq!(mgr.incident_count(), 2);

        let incidents: Vec<_> = mgr
            .active_incidents()
            .iter()
            .map(|i| i.incident_id.clone())
            .collect();
        // bd-o776s: satisfy release validation quorum before releasing.
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &incidents[0]);
        mgr.release(&incidents[0], &admin_identity(), &test_trace())
            .expect("release");
        assert_eq!(mgr.active_incidents().len(), 1);
    }

    #[test]
    fn operation_id_uses_terminal_value_before_failing_closed() {
        let mut mgr = FleetControlManager::new();
        mgr.next_op_id = u64::MAX;

        let final_id = mgr.next_operation_id().expect("final id");
        assert_eq!(
            final_id,
            format!(
                "fleet-op-0000000000000000-{:032x}-ffffffffffffffff",
                mgr.operation_namespace
            )
        );
        assert!(mgr.operation_ids_exhausted);
        assert_eq!(mgr.next_op_id, u64::MAX);
        assert_eq!(mgr.op_epoch, 0);

        let err = mgr
            .next_operation_id()
            .expect_err("allocator should fail after terminal id");
        assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
    }

    #[test]
    fn operation_id_allocation_fails_closed_after_absolute_exhaustion() {
        let mut mgr = FleetControlManager::new();
        mgr.op_epoch = u64::MAX;
        mgr.next_op_id = u64::MAX;

        let final_id = mgr.next_operation_id().expect("last id");
        assert_eq!(
            final_id,
            format!(
                "fleet-op-ffffffffffffffff-{:032x}-ffffffffffffffff",
                mgr.operation_namespace
            )
        );

        let err = mgr
            .next_operation_id()
            .expect_err("allocator should fail after last unique id");
        assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
    }

    #[test]
    fn quarantine_uses_terminal_operation_id_before_failing_closed() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        mgr.next_op_id = u64::MAX;
        let scope = test_quarantine_scope();

        let first = mgr
            .quarantine("ext-final", &scope, &admin_identity(), &test_trace())
            .expect("final quarantine");
        let expected_id = format!(
            "fleet-op-0000000000000000-{:032x}-ffffffffffffffff",
            mgr.operation_namespace
        );
        assert_eq!(first.operation_id, expected_id);
        assert_eq!(first.receipt.receipt_id, format!("rcpt-{expected_id}"));
        assert!(mgr.incidents.contains_key(&format!("inc-{expected_id}")));
        assert!(mgr.operation_ids_exhausted);

        let err = mgr
            .quarantine("ext-overflow", &scope, &admin_identity(), &test_trace())
            .expect_err("second quarantine should fail closed");
        assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
        assert_eq!(mgr.active_incidents().len(), 1);
    }

    #[test]
    fn quarantine_fails_closed_when_operation_ids_are_exhausted() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();
        mgr.op_epoch = u64::MAX;
        mgr.next_op_id = u64::MAX;
        let scope = test_quarantine_scope();

        mgr.quarantine("ext-final", &scope, &admin_identity(), &test_trace())
            .expect("final operation id should still work");
        let err = mgr
            .quarantine("ext-overflow", &scope, &admin_identity(), &test_trace())
            .expect_err("second quarantine should fail closed");
        assert_eq!(err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
        assert_eq!(mgr.active_incidents().len(), 1);
    }

    // ── Hash determinism test ─────────────────────────────────────────────

    fn test_decision_payload() -> DecisionReceiptPayload {
        DecisionReceiptPayload::release("inc-test", "zone-1", "test release")
    }

    fn test_decision_signing_key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn test_decision_trust_root(signing_key: &ed25519_dalek::SigningKey) -> FleetDecisionTrustRoot {
        FleetDecisionTrustRoot::from_verifying_key(&signing_key.verifying_key())
    }

    fn test_receipt_signed_by(
        operation_id: &str,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> DecisionReceipt {
        let issued_at = "2026-01-01T00:00:00Z";
        let decision_payload = test_decision_payload();
        let payload_hash = canonical_decision_receipt_payload_hash(
            operation_id,
            "admin",
            "zone-1",
            issued_at,
            &decision_payload,
        );
        let mut receipt = DecisionReceipt {
            operation_id: operation_id.to_string(),
            receipt_id: format!("rcpt-{operation_id}"),
            issuer: "admin".to_string(),
            issued_at: issued_at.to_string(),
            zone_id: "zone-1".to_string(),
            payload_hash,
            decision_payload,
            signature: None,
        };
        receipt.signature = Some(sign_decision_receipt(
            &receipt,
            signing_key,
            "test",
            "fleet-control-plane",
        ));
        receipt
    }

    #[test]
    fn receipt_hash_is_deterministic() {
        let mgr = FleetControlManager::new();
        let r1 = mgr
            .build_receipt(
                "op-1",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                test_decision_payload(),
            )
            .expect("receipt");
        let r2 = mgr
            .build_receipt(
                "op-1",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                test_decision_payload(),
            )
            .expect("receipt");
        assert_eq!(r1.payload_hash, r2.payload_hash);
        assert!(mgr.verify_decision_receipt_signature(&r1));
    }

    #[test]
    fn receipt_hash_changes_with_input() {
        let mgr = FleetControlManager::new();
        let r1 = mgr
            .build_receipt(
                "op-1",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                test_decision_payload(),
            )
            .expect("receipt");
        let r2 = mgr
            .build_receipt(
                "op-2",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                test_decision_payload(),
            )
            .expect("receipt");
        assert_ne!(r1.payload_hash, r2.payload_hash);
    }

    #[test]
    fn decision_receipt_signed_payload_hash_is_domain_separated() {
        let signing_key = test_decision_signing_key(24);
        let receipt = test_receipt_signed_by("op-domain-separated", &signing_key);
        let signature = receipt.signature.as_ref().expect("signature");
        let payload = decision_receipt_payload_bytes(&receipt);
        let legacy_hash = hex::encode(Sha256::digest(&payload));

        assert_ne!(
            signature.signed_payload_sha256, legacy_hash,
            "fleet decision receipts must not reuse the legacy bare payload hash"
        );

        let mut expected_hasher = Sha256::new();
        expected_hasher.update(FLEET_DECISION_SIGNED_PAYLOAD_DOMAIN);
        expected_hasher.update((u64::try_from(payload.len()).unwrap_or(u64::MAX)).to_le_bytes());
        expected_hasher.update(&payload);
        let expected_hash = hex::encode(expected_hasher.finalize());

        assert_eq!(signature.signed_payload_sha256, expected_hash);
    }

    #[test]
    fn receipt_hash_no_delimiter_collision() {
        let mgr = FleetControlManager::new();
        // Without length-prefixing, "a:b" + "c" and "a" + "b:c" could collide.
        let r1 = mgr
            .build_receipt("op", "admin:x", "zone", "ts", test_decision_payload())
            .expect("receipt");
        let r2 = mgr
            .build_receipt("op", "admin", "x:zone", "ts", test_decision_payload())
            .expect("receipt");
        assert_ne!(
            r1.payload_hash, r2.payload_hash,
            "length-prefixed encoding must prevent delimiter collision"
        );
    }

    #[test]
    fn unsigned_decision_receipt_is_rejected() {
        let mgr = FleetControlManager::new();
        let mut receipt = mgr
            .build_receipt(
                "op-unsigned",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                test_decision_payload(),
            )
            .expect("receipt");
        receipt.signature = None;

        assert!(!verify_decision_receipt_signature(&receipt));
    }

    #[test]
    fn tampered_decision_receipt_is_rejected() {
        let mgr = FleetControlManager::new();
        let mut receipt = mgr
            .build_receipt(
                "op-tampered",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                test_decision_payload(),
            )
            .expect("receipt");
        assert!(mgr.verify_decision_receipt_signature(&receipt));

        receipt.zone_id = "zone-2".to_string();

        assert!(!mgr.verify_decision_receipt_signature(&receipt));
    }

    #[test]
    fn decision_payload_action_type_tampering_is_rejected() {
        let mgr = FleetControlManager::new();
        let mut receipt = mgr
            .build_receipt(
                "op-action-tampered",
                "admin",
                "zone-1",
                "2026-01-01T00:00:00Z",
                DecisionReceiptPayload::quarantine("ext-1", &test_quarantine_scope()),
            )
            .expect("receipt");
        assert!(mgr.verify_decision_receipt_signature(&receipt));

        receipt.decision_payload.action_type = "release".to_string();

        assert!(!mgr.verify_decision_receipt_signature(&receipt));
    }

    #[test]
    fn self_signed_decision_receipt_is_rejected_without_trusted_root() {
        let attacker_key = test_decision_signing_key(42);
        let trusted_key = test_decision_signing_key(24);
        let trusted_root = test_decision_trust_root(&trusted_key);
        let receipt = test_receipt_signed_by("op-self-signed", &attacker_key);

        assert!(
            !verify_decision_receipt_signature(&receipt),
            "default verifier must fail closed without trusted roots"
        );
        assert!(
            !verify_decision_receipt_signature_with_trust_roots(&receipt, &[trusted_root]),
            "receipt signed by a key outside configured roots must be rejected"
        );
    }

    #[test]
    fn trusted_decision_receipt_is_accepted() {
        let trusted_key = test_decision_signing_key(24);
        let trusted_root = test_decision_trust_root(&trusted_key);
        let receipt = test_receipt_signed_by("op-trusted-root", &trusted_key);

        assert!(verify_decision_receipt_signature_with_trust_roots(
            &receipt,
            &[trusted_root]
        ));
    }

    #[test]
    fn rotated_decision_receipt_key_transition_is_enforced() {
        let old_key = test_decision_signing_key(24);
        let new_key = test_decision_signing_key(25);
        let old_root = test_decision_trust_root(&old_key);
        let new_root = test_decision_trust_root(&new_key);
        let old_receipt = test_receipt_signed_by("op-old-key", &old_key);
        let new_receipt = test_receipt_signed_by("op-new-key", &new_key);

        assert!(verify_decision_receipt_signature_with_trust_roots(
            &old_receipt,
            std::slice::from_ref(&old_root)
        ));
        assert!(!verify_decision_receipt_signature_with_trust_roots(
            &new_receipt,
            std::slice::from_ref(&old_root)
        ));
        assert!(verify_decision_receipt_signature_with_trust_roots(
            &new_receipt,
            &[old_root, new_root.clone()]
        ));
        assert!(!verify_decision_receipt_signature_with_trust_roots(
            &old_receipt,
            &[new_root]
        ));
    }

    #[derive(Debug)]
    struct RecordingFleetTransport {
        layout: FleetStateLayout,
        initialized: Mutex<bool>,
        actions: Mutex<Vec<FleetActionEnvelope>>,
        nodes: Mutex<BTreeMap<String, NodeStatus>>,
    }

    impl RecordingFleetTransport {
        fn new(root_dir: PathBuf) -> Self {
            Self {
                layout: FleetStateLayout::new(root_dir),
                initialized: Mutex::new(false),
                actions: Mutex::new(Vec::new()),
                nodes: Mutex::new(BTreeMap::new()),
            }
        }

        fn ensure_initialized(&self) -> Result<(), FleetTransportError> {
            let initialized = self
                .initialized
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("initialized lock poisoned"))?;
            if !*initialized {
                return Err(FleetTransportError::not_initialized(
                    "fleet transport initialize() must succeed before use",
                ));
            }
            Ok(())
        }
    }

    impl FleetTransport for RecordingFleetTransport {
        fn initialize(&self) -> Result<(), FleetTransportError> {
            self.layout.create_all()?;
            let mut initialized = self
                .initialized
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("initialized lock poisoned"))?;
            *initialized = true;
            Ok(())
        }

        fn append_action(
            &self,
            action: &FleetActionEnvelope,
        ) -> Result<FleetActionEnvelope, FleetTransportError> {
            self.ensure_initialized()?;
            action.validate()?;
            let mut actions = self
                .actions
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("actions lock poisoned"))?;
            push_bounded(&mut actions, action.clone(), MAX_FLEET_EVENTS);
            Ok(action.clone())
        }

        fn snapshot(&self) -> Result<FleetStateSnapshot, FleetTransportError> {
            self.ensure_initialized()?;
            let mut actions = self
                .actions
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("actions lock poisoned"))?
                .clone();
            actions.sort_by(|left, right| {
                left.quarantine_version
                    .cmp(&right.quarantine_version)
                    .then_with(|| left.action_id.cmp(&right.action_id))
            });

            let nodes = self
                .nodes
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("nodes lock poisoned"))?
                .values()
                .cloned()
                .collect();

            let snapshot = FleetStateSnapshot {
                schema_version: FLEET_TRANSPORT_SCHEMA_VERSION.to_string(),
                actions,
                nodes,
            };
            snapshot.validate()?;
            Ok(snapshot)
        }

        fn record_node_status(
            &self,
            status: &NodeStatus,
        ) -> Result<NodeStatus, FleetTransportError> {
            self.ensure_initialized()?;
            status.validate()?;
            let mut nodes = self
                .nodes
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("nodes lock poisoned"))?;
            nodes.insert(status.node_id.clone(), status.clone());
            Ok(status.clone())
        }

        fn list_stale_nodes(
            &self,
            now: chrono::DateTime<chrono::Utc>,
            staleness_threshold: Duration,
        ) -> Result<Vec<NodeStatus>, FleetTransportError> {
            self.ensure_initialized()?;
            let staleness_threshold =
                chrono::TimeDelta::from_std(staleness_threshold).map_err(|err| {
                    FleetTransportError::stale_state(format!(
                        "invalid fleet staleness threshold: {err}"
                    ))
                })?;

            let mut stale_nodes: Vec<NodeStatus> = self
                .nodes
                .lock()
                .map_err(|_| FleetTransportError::lock_contention("nodes lock poisoned"))?
                .values()
                .filter(|status| now.signed_duration_since(status.last_seen) > staleness_threshold)
                .cloned()
                .collect();
            stale_nodes.sort_by(|left, right| left.node_id.cmp(&right.node_id));
            Ok(stale_nodes)
        }
    }

    fn exercise_transport(
        transport: &dyn FleetTransport,
    ) -> Result<FleetStateSnapshot, FleetTransportError> {
        transport.initialize()?;
        let status = NodeStatus::new("node-1", chrono::Utc::now(), 7, NodeHealth::Healthy)?;
        transport.record_node_status(&status)?;
        transport.snapshot()
    }

    #[test]
    fn fleet_transport_trait_is_object_safe() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let transport = RecordingFleetTransport::new(tempdir.path().to_path_buf());

        let snapshot = exercise_transport(&transport).expect("exercise transport");
        assert_eq!(snapshot.nodes.len(), 1);
        assert_eq!(snapshot.nodes[0].node_id, "node-1");
    }

    #[test]
    fn initialize_creates_fleet_directory_structure_if_missing() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let root_dir = tempdir.path().join("fleet-state");
        let transport = RecordingFleetTransport::new(root_dir.clone());

        transport.initialize().expect("initialize transport");

        let layout = FleetStateLayout::new(root_dir);
        assert!(layout.root_dir.is_dir());
        assert!(layout.node_status_dir.is_dir());
        assert!(layout.lock_dir.is_dir());
    }

    #[test]
    fn node_status_rejects_invalid_node_ids() {
        for invalid in ["", ".", "..", "node/1", "node 1", "node:1", "node\t1"] {
            let err = NodeStatus::new(invalid, chrono::Utc::now(), 0, NodeHealth::Healthy)
                .expect_err("invalid node id must fail");
            assert!(matches!(
                err,
                FleetTransportError::SerializationError { .. }
            ));
        }

        let too_long = "a".repeat(129);
        let err = NodeStatus::new(too_long, chrono::Utc::now(), 0, NodeHealth::Healthy)
            .expect_err("too-long node id must fail");
        assert!(matches!(
            err,
            FleetTransportError::SerializationError { .. }
        ));
    }

    #[test]
    fn node_status_json_roundtrip_preserves_fields() {
        let status = NodeStatus::new(
            "node.alpha-1",
            chrono::DateTime::parse_from_rfc3339("2026-04-06T12:00:00Z")
                .expect("timestamp")
                .with_timezone(&chrono::Utc),
            11,
            NodeHealth::Quarantined,
        )
        .expect("node status");

        let json = serde_json::to_string(&status).expect("serialize node status");
        let decoded: NodeStatus = serde_json::from_str(&json).expect("deserialize node status");
        assert_eq!(decoded, status);
    }

    #[test]
    fn fleet_state_snapshot_roundtrip_preserves_policy_update_and_node_state() {
        let action = FleetActionEnvelope::new(
            "fleet-action-1",
            "trace-fleet-1",
            "zone-1",
            chrono::DateTime::parse_from_rfc3339("2026-04-06T12:00:00Z")
                .expect("timestamp")
                .with_timezone(&chrono::Utc),
            42,
            FleetAction::PolicyUpdate {
                policy_version: "strict@2026-04-06".to_string(),
                summary: "raise quarantine threshold and sync trust frontier".to_string(),
            },
        )
        .expect("action");
        let node = NodeStatus::new(
            "node-2",
            chrono::DateTime::parse_from_rfc3339("2026-04-06T12:05:00Z")
                .expect("timestamp")
                .with_timezone(&chrono::Utc),
            42,
            NodeHealth::Degraded,
        )
        .expect("node");
        let snapshot = FleetStateSnapshot {
            schema_version: FLEET_TRANSPORT_SCHEMA_VERSION.to_string(),
            actions: vec![action],
            nodes: vec![node],
        };

        snapshot.validate().expect("valid snapshot");
        let json = serde_json::to_string(&snapshot).expect("serialize snapshot");
        let decoded: FleetStateSnapshot =
            serde_json::from_str(&json).expect("deserialize snapshot");
        decoded.validate().expect("decoded snapshot");
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn list_stale_nodes_uses_last_seen_threshold() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let transport = RecordingFleetTransport::new(tempdir.path().to_path_buf());
        transport.initialize().expect("initialize transport");

        let now = chrono::DateTime::parse_from_rfc3339("2026-04-06T12:10:00Z")
            .expect("timestamp")
            .with_timezone(&chrono::Utc);
        let stale = NodeStatus::new(
            "node-stale",
            chrono::DateTime::parse_from_rfc3339("2026-04-06T12:00:00Z")
                .expect("timestamp")
                .with_timezone(&chrono::Utc),
            3,
            NodeHealth::Degraded,
        )
        .expect("stale node");
        let fresh = NodeStatus::new(
            "node-fresh",
            chrono::DateTime::parse_from_rfc3339("2026-04-06T12:09:30Z")
                .expect("timestamp")
                .with_timezone(&chrono::Utc),
            3,
            NodeHealth::Healthy,
        )
        .expect("fresh node");

        transport
            .record_node_status(&stale)
            .expect("record stale node");
        transport
            .record_node_status(&fresh)
            .expect("record fresh node");

        let stale_nodes = transport
            .list_stale_nodes(now, Duration::from_secs(60))
            .expect("stale nodes");
        assert_eq!(stale_nodes.len(), 1);
        assert_eq!(stale_nodes[0].node_id, "node-stale");
    }

    fn test_issued_at() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-04-06T12:00:00Z")
            .expect("timestamp")
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn action_envelope_rejects_empty_action_id() {
        let err = FleetActionEnvelope::new(
            "   ",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Reconcile,
        )
        .expect_err("empty action id must fail");

        assert!(matches!(
            err,
            FleetTransportError::SerializationError { .. }
        ));
    }

    #[test]
    fn action_envelope_rejects_empty_trace_id() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "\t",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Reconcile,
        )
        .expect_err("empty trace id must fail");

        assert!(matches!(
            err,
            FleetTransportError::SerializationError { .. }
        ));
    }

    #[test]
    fn action_envelope_rejects_quarantine_scope_zone_mismatch() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Quarantine {
                extension_id: "ext-1".to_string(),
                scope: QuarantineScope {
                    zone_id: "zone-2".to_string(),
                    tenant_id: None,
                    affected_nodes: 1,
                    reason: "mismatch should fail".to_string(),
                },
            },
        )
        .expect_err("scope zone mismatch must fail");

        assert!(err.to_string().contains("scope zone_id must match"));
    }

    #[test]
    fn action_envelope_rejects_revocation_scope_zone_mismatch() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Revoke {
                extension_id: "ext-1".to_string(),
                scope: RevocationScope {
                    zone_id: "zone-2".to_string(),
                    tenant_id: None,
                    severity: RevocationSeverity::Emergency,
                    reason: "mismatch should fail".to_string(),
                },
            },
        )
        .expect_err("revocation scope zone mismatch must fail");

        assert!(err.to_string().contains("scope zone_id must match"));
    }

    #[test]
    fn action_envelope_rejects_blank_release_incident_id() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Release {
                incident_id: " ".to_string(),
            },
        )
        .expect_err("blank release incident id must fail");

        assert!(err.to_string().contains("release incident_id"));
    }

    #[test]
    fn action_envelope_rejects_blank_policy_update_fields() {
        let blank_version = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::PolicyUpdate {
                policy_version: " ".to_string(),
                summary: "policy summary".to_string(),
            },
        )
        .expect_err("blank policy version must fail");
        assert!(blank_version.to_string().contains("policy_version"));

        let blank_summary = FleetActionEnvelope::new(
            "action-2",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::PolicyUpdate {
                policy_version: "strict@2026-04-06".to_string(),
                summary: "\n".to_string(),
            },
        )
        .expect_err("blank policy summary must fail");
        assert!(blank_summary.to_string().contains("summary"));
    }

    #[test]
    fn action_envelope_rejects_status_with_blank_zone_id() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Status {
                zone_id: " ".to_string(),
            },
        )
        .expect_err("blank status zone must fail");

        assert!(err.to_string().contains("zone_id"));
    }

    #[test]
    fn fleet_snapshot_validate_rejects_invalid_embedded_node() {
        let snapshot = FleetStateSnapshot {
            schema_version: FLEET_TRANSPORT_SCHEMA_VERSION.to_string(),
            actions: Vec::new(),
            nodes: vec![NodeStatus {
                node_id: "../node".to_string(),
                last_seen: test_issued_at(),
                quarantine_version: 1,
                health: NodeHealth::Healthy,
            }],
        };

        let err = snapshot
            .validate()
            .expect_err("invalid embedded node must fail snapshot validation");

        assert!(matches!(
            err,
            FleetTransportError::SerializationError { .. }
        ));
    }

    #[test]
    fn revocation_severity_deserialize_rejects_lowercase_label() {
        let result: Result<RevocationSeverity, _> = serde_json::from_str("\"emergency\"");

        assert!(result.is_err(), "severity labels must use canonical casing");
    }

    #[test]
    fn convergence_phase_deserialize_rejects_snake_case_label() {
        let result: Result<ConvergencePhase, _> = serde_json::from_str("\"timed_out\"");

        assert!(result.is_err(), "phase labels must use canonical casing");
    }

    #[test]
    fn node_health_deserialize_rejects_unknown_label() {
        let result: Result<NodeHealth, _> = serde_json::from_str("\"Recovering\"");

        assert!(result.is_err(), "unknown node health must fail closed");
    }

    #[test]
    fn quarantine_request_deserialize_rejects_missing_scope() {
        let raw = serde_json::json!({
            "extension_id": "ext-1"
        });

        let result: Result<QuarantineRequest, _> = serde_json::from_value(raw);

        assert!(result.is_err(), "quarantine scope is required");
    }

    #[test]
    fn revoke_request_deserialize_rejects_string_severity() {
        let raw = serde_json::json!({
            "extension_id": "ext-1",
            "scope": {
                "zone_id": "zone-1",
                "tenant_id": null,
                "severity": "emergency",
                "reason": "bad casing"
            }
        });

        let result: Result<RevokeRequest, _> = serde_json::from_value(raw);

        assert!(result.is_err(), "revocation severity must be canonical");
    }

    #[test]
    fn release_request_deserialize_rejects_numeric_incident_id() {
        let raw = serde_json::json!({
            "incident_id": 123_u64
        });

        let result: Result<ReleaseRequest, _> = serde_json::from_value(raw);

        assert!(result.is_err(), "incident_id must remain a string");
    }

    #[test]
    fn convergence_state_deserialize_rejects_progress_overflow() {
        let raw = serde_json::json!({
            "converged_nodes": 1_u32,
            "total_nodes": 1_u32,
            "progress_pct": 256_u16,
            "eta_seconds": null,
            "phase": "Converged"
        });

        let result: Result<ConvergenceState, _> = serde_json::from_value(raw);

        assert!(result.is_err(), "progress_pct must fit in u8");
    }

    #[test]
    fn fleet_snapshot_validate_rejects_invalid_embedded_action() {
        let action = FleetActionEnvelope {
            action_id: "action-1".to_string(),
            trace_id: "trace-fleet-1".to_string(),
            zone_id: "zone-1".to_string(),
            issued_at: test_issued_at(),
            quarantine_version: 1,
            action: FleetAction::Release {
                incident_id: " ".to_string(),
            },
        };
        let snapshot = FleetStateSnapshot {
            schema_version: FLEET_TRANSPORT_SCHEMA_VERSION.to_string(),
            actions: vec![action],
            nodes: Vec::new(),
        };

        let err = snapshot
            .validate()
            .expect_err("invalid embedded action must fail snapshot validation");

        assert!(matches!(
            err,
            FleetTransportError::SerializationError { .. }
        ));
    }

    #[test]
    fn negative_push_bounded_zero_capacity_clears_without_retaining_new_item() {
        let mut events = vec![
            FleetControlEvent::fleet_released("trace-1", "zone-1", "incident-1"),
            FleetControlEvent::fleet_released("trace-2", "zone-1", "incident-2"),
        ];

        push_bounded(
            &mut events,
            FleetControlEvent::fleet_released("trace-3", "zone-1", "incident-3"),
            0,
        );

        assert!(events.is_empty());
    }

    #[test]
    fn negative_push_bounded_overfull_input_keeps_newest_tail() {
        let mut events = vec![
            FleetControlEvent::fleet_released("trace-1", "zone-1", "incident-1"),
            FleetControlEvent::fleet_released("trace-2", "zone-1", "incident-2"),
            FleetControlEvent::fleet_released("trace-3", "zone-1", "incident-3"),
        ];

        push_bounded(
            &mut events,
            FleetControlEvent::fleet_released("trace-4", "zone-1", "incident-4"),
            2,
        );

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].trace_id, "trace-3");
        assert_eq!(events[1].trace_id, "trace-4");
    }

    #[test]
    fn negative_fleet_snapshot_validate_rejects_blank_schema_version() {
        let snapshot = FleetStateSnapshot {
            schema_version: String::new(),
            actions: Vec::new(),
            nodes: Vec::new(),
        };

        let err = snapshot
            .validate()
            .expect_err("blank schema version must fail");

        assert!(err.to_string().contains("schema_version"));
    }

    #[test]
    fn negative_fleet_snapshot_validate_rejects_whitespace_schema_version() {
        let snapshot = FleetStateSnapshot {
            schema_version: " \t\n ".to_string(),
            actions: Vec::new(),
            nodes: Vec::new(),
        };

        let err = snapshot
            .validate()
            .expect_err("whitespace schema version must fail");

        assert!(err.to_string().contains("schema_version"));
    }

    #[test]
    fn negative_action_envelope_rejects_blank_top_level_zone_id() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            " ",
            test_issued_at(),
            1,
            FleetAction::Reconcile,
        )
        .expect_err("blank envelope zone id must fail");

        assert!(err.to_string().contains("zone_id"));
    }

    #[test]
    fn negative_action_envelope_rejects_blank_quarantine_scope_zone_id() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Quarantine {
                extension_id: "ext-1".to_string(),
                scope: QuarantineScope {
                    zone_id: "\n".to_string(),
                    tenant_id: None,
                    affected_nodes: 1,
                    reason: "blank scope zone should fail".to_string(),
                },
            },
        )
        .expect_err("blank quarantine scope zone id must fail");

        assert!(err.to_string().contains("zone_id"));
    }

    #[test]
    fn negative_action_envelope_rejects_blank_revocation_scope_zone_id() {
        let err = FleetActionEnvelope::new(
            "action-1",
            "trace-fleet-1",
            "zone-1",
            test_issued_at(),
            1,
            FleetAction::Revoke {
                extension_id: "ext-1".to_string(),
                scope: RevocationScope {
                    zone_id: "\t".to_string(),
                    tenant_id: None,
                    severity: RevocationSeverity::Mandatory,
                    reason: "blank scope zone should fail".to_string(),
                },
            },
        )
        .expect_err("blank revocation scope zone id must fail");

        assert!(err.to_string().contains("zone_id"));
    }

    #[test]
    fn negative_status_request_deserialize_rejects_numeric_zone_id() {
        let raw = serde_json::json!({
            "zone_id": 42_u64
        });

        let result: Result<StatusRequest, _> = serde_json::from_value(raw);

        assert!(result.is_err(), "status zone_id must remain a string");
    }

    #[test]
    fn negative_quarantine_scope_deserialize_rejects_affected_nodes_overflow() {
        let raw = serde_json::json!({
            "zone_id": "zone-1",
            "tenant_id": null,
            "affected_nodes": 4_294_967_296_u64,
            "reason": "overflow should fail"
        });

        let result: Result<QuarantineScope, _> = serde_json::from_value(raw);

        assert!(result.is_err(), "affected_nodes must fit in u32");
    }

    // ── Comprehensive Edge Case Security Tests ────────────────────────────

    #[test]
    fn security_edge_case_unicode_injection_in_zone_identifiers() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Test Unicode normalization attacks and lookalike characters
        let malicious_zones = [
            "zone-αdmin",        // Greek alpha that looks like 'a'
            "zone-аdmin",        // Cyrillic 'a' that looks like Latin 'a'
            "zone\u{200D}admin", // Zero-width joiner injection
            "zone\u{202E}admin", // Right-to-left override
            "zone\u{FEFF}admin", // Byte order mark injection
            "zone\u{00A0}admin", // Non-breaking space
            "zone\u{3000}admin", // Ideographic space
            "zone‍admin",         // Zero-width joiner (visual)
        ];

        for malicious_zone in &malicious_zones {
            let scope = QuarantineScope {
                zone_id: malicious_zone.to_string(),
                tenant_id: None,
                affected_nodes: 1,
                reason: "unicode injection test".to_string(),
            };

            // Should either reject completely or normalize consistently
            if let Ok(result) =
                mgr.quarantine("ext-unicode-test", &scope, &admin_identity(), &test_trace())
            {
                // If accepted, verify zone ID is properly normalized
                assert!(
                    !result.receipt.zone_id.contains('\u{202E}'),
                    "RTL override must be stripped"
                );
                assert!(
                    !result.receipt.zone_id.contains('\u{200D}'),
                    "Zero-width joiner must be stripped"
                );
                assert!(
                    !result.receipt.zone_id.contains('\u{FEFF}'),
                    "BOM must be stripped"
                );
            }

            // Verify status lookups use consistent normalization
            let status_result = mgr.status(malicious_zone);
            if let Ok(status) = status_result {
                // Status should reflect normalized zone ID, not original
                assert!(!status.zone_id.contains('\u{202E}'));
                assert!(!status.zone_id.contains('\u{200D}'));
                assert!(!status.zone_id.contains('\u{FEFF}'));
            }
        }
    }

    #[test]
    fn security_edge_case_memory_exhaustion_through_massive_capacity_overflow() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Attempt to trigger memory exhaustion through large data structures
        let massive_reason = "A".repeat(1_000_000); // 1MB string
        let massive_extension = "ext-".to_string() + &"x".repeat(100_000); // ~100KB extension ID

        let scope = QuarantineScope {
            zone_id: "zone-memory-test".to_string(),
            tenant_id: Some("tenant-".to_string() + &"y".repeat(50_000)), // ~50KB tenant ID
            affected_nodes: u32::MAX,                                     // Maximum node count
            reason: massive_reason,
        };

        // Should fail closed rather than allocating unbounded memory
        let result = mgr.quarantine(&massive_extension, &scope, &admin_identity(), &test_trace());

        // Verify graceful degradation - either reject or bound the data
        match result {
            Ok(action_result) => {
                // If accepted, verify strings are bounded
                assert!(
                    action_result.receipt.payload_hash.len() < 10_000,
                    "Hash should be bounded"
                );
                assert!(
                    mgr.events().len() <= MAX_FLEET_EVENTS,
                    "Events should respect capacity"
                );
                assert!(
                    mgr.incidents.len() <= MAX_INCIDENTS,
                    "Incidents should respect capacity"
                );
            }
            Err(err) => {
                // Should fail with capacity/validation error, not panic
                assert!(matches!(
                    err.error_code(),
                    FLEET_SCOPE_INVALID
                        | FLEET_INCIDENT_CAPACITY_EXCEEDED
                        | FLEET_ZONE_STATUS_CAPACITY_EXCEEDED
                ));
            }
        }

        // Verify memory footprint stays bounded
        assert!(
            mgr.zone_status.len() <= MAX_ZONE_STATUS,
            "Zone status should respect capacity"
        );
    }

    #[test]
    fn security_edge_case_concurrent_access_race_conditions() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let mgr = Arc::new(std::sync::Mutex::new(FleetControlManager::new()));
        {
            let mut guard =
                crate::lock_utils::try_lock(mgr.as_ref(), "fleet quarantine activation manager")
                    .expect("fleet quarantine activation manager mutex should not be poisoned");
            guard.activate();
        }

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();

        // Spawn concurrent threads performing different operations
        for i in 0..4 {
            let mgr_clone = Arc::clone(&mgr);
            let barrier_clone = Arc::clone(&barrier);

            let handle = thread::spawn(move || {
                barrier_clone.wait(); // Synchronize start

                let scope = QuarantineScope {
                    zone_id: format!("zone-race-{}", i),
                    tenant_id: None,
                    affected_nodes: 1,
                    reason: format!("race condition test {}", i),
                };

                // Attempt concurrent operations that could race
                let mut results = Vec::new();
                for j in 0..10 {
                    let extension_id = format!("ext-{}-{}", i, j);
                    let mut guard = crate::lock_utils::try_lock(
                        mgr_clone.as_ref(),
                        "fleet quarantine concurrent manager",
                    )
                    .expect("fleet quarantine concurrent manager mutex should not be poisoned");
                    let result =
                        guard.quarantine(&extension_id, &scope, &admin_identity(), &test_trace());
                    results.push(result);
                }
                results
            });
            handles.push(handle);
        }

        // Collect all results
        let mut all_results = Vec::new();
        for handle in handles {
            let thread_results = handle.join().unwrap();
            all_results.extend(thread_results);
        }

        // Verify consistency - no double-allocation of operation IDs
        let mut operation_ids = std::collections::HashSet::new();
        for result in all_results {
            if let Ok(action_result) = result {
                assert!(
                    operation_ids.insert(action_result.operation_id.clone()),
                    "Operation ID {} was allocated twice - race condition detected",
                    action_result.operation_id
                );

                // Verify receipt IDs are also unique
                assert!(
                    action_result.receipt.receipt_id.starts_with("rcpt-"),
                    "Receipt ID format is consistent"
                );
            }
        }

        // Verify final state is consistent
        let guard = crate::lock_utils::try_lock(mgr.as_ref(), "fleet quarantine final manager")
            .expect("fleet quarantine final manager mutex should not be poisoned");
        assert!(
            guard.zones().len() <= 4,
            "Zone count should not exceed thread count"
        );
        assert!(
            guard.incident_count() <= 40,
            "Incident count should not exceed attempts"
        );
    }

    #[test]
    fn security_edge_case_malformed_request_validation_bypass() {
        let _guard = lock_handler_test_state();
        activate_shared_fleet_control_manager_for_tests();

        // Test malformed JSON that could bypass validation
        let malformed_requests = vec![
            // Missing required fields
            serde_json::json!({
                "extension_id": "ext-malformed"
                // Missing scope
            }),
            // Type confusion attacks
            serde_json::json!({
                "extension_id": 123, // Wrong type
                "scope": {
                    "zone_id": "zone-test",
                    "tenant_id": null,
                    "affected_nodes": "not-a-number", // Wrong type
                    "reason": "type confusion"
                }
            }),
            // Nested object injection
            serde_json::json!({
                "extension_id": "ext-test",
                "scope": {
                    "zone_id": "zone-test",
                    "tenant_id": null,
                    "affected_nodes": 1,
                    "reason": "nested test",
                    "__proto__": {"malicious": "field"}, // Prototype pollution attempt
                    "constructor": {"name": "evil"} // Constructor pollution attempt
                }
            }),
            // Array confusion
            serde_json::json!({
                "extension_id": ["ext", "array"], // Array instead of string
                "scope": {
                    "zone_id": "zone-test",
                    "tenant_id": null,
                    "affected_nodes": 1,
                    "reason": "array confusion"
                }
            }),
            // Extremely nested objects
            serde_json::json!({
                "extension_id": "ext-test",
                "scope": {
                    "zone_id": "zone-test",
                    "tenant_id": {"nested": {"deeply": {"malicious": "object"}}}, // Wrong type
                    "affected_nodes": 1,
                    "reason": "deep nesting"
                }
            }),
        ];

        for malformed in malformed_requests {
            let result: Result<QuarantineRequest, _> = serde_json::from_value(malformed.clone());

            match result {
                // Structurally-invalid payloads (missing the required `scope`,
                // wrong scalar types, an array/object where a string/number is
                // expected) are rejected at the serde boundary.
                Err(err) => {
                    // Verify error handling doesn't leak sensitive info.
                    let error_string = err.to_string();
                    assert!(
                        !error_string.contains("internal"),
                        "Error should not expose internals"
                    );
                    assert!(
                        !error_string.contains("debug"),
                        "Error should not expose debug info"
                    );
                }
                // bd-o776s: prototype-pollution / extra-key payloads (`__proto__`,
                // `constructor`) deserialize cleanly — serde is a transport codec
                // and ignores unknown fields, so the injection cannot reach the
                // fixed struct shape (unlike JS prototype pollution). Assert the
                // unknown keys were DROPPED (the struct holds only its declared,
                // benign fields) and the value round-trips without leaking the
                // injected payload. This preserves the original intent — that a
                // malformed request cannot smuggle extra state past validation.
                Ok(request) => {
                    let serialized =
                        serde_json::to_string(&request).expect("benign request should serialize");
                    assert!(
                        !serialized.contains("__proto__")
                            && !serialized.contains("constructor")
                            && !serialized.contains("malicious"),
                        "prototype-pollution keys must not survive into the struct: {}",
                        serialized
                    );
                    let deserialized: QuarantineRequest =
                        serde_json::from_str(&serialized).expect("round-trip should deserialize");
                    assert_eq!(
                        request, deserialized,
                        "benign-but-odd JSON must round-trip without corruption"
                    );
                }
            }
        }
    }

    #[test]
    fn security_edge_case_serialization_deserialization_attacks() {
        // Test various serialization attack vectors
        let attack_vectors = vec![
            // Null byte injection in strings
            serde_json::json!({
                "extension_id": "ext-test\0malicious",
                "scope": {
                    "zone_id": "zone-test\0evil",
                    "tenant_id": "tenant\0null",
                    "affected_nodes": 1,
                    "reason": "null\0byte\0injection"
                }
            }),
            // Control character injection
            serde_json::json!({
                "extension_id": "ext-test\x1b[31mevil\x1b[0m", // ANSI escape codes
                "scope": {
                    "zone_id": "zone-test\r\n", // CRLF injection
                    "tenant_id": null,
                    "affected_nodes": 1,
                    "reason": "control\x7fcharacters\x1f"
                }
            }),
            // Integer overflow/underflow
            serde_json::json!({
                "extension_id": "ext-test",
                "scope": {
                    "zone_id": "zone-test",
                    "tenant_id": null,
                    "affected_nodes": -1, // Negative number
                    "reason": "underflow test"
                }
            }),
            // Boolean confusion
            serde_json::json!({
                "extension_id": "ext-test",
                "scope": {
                    "zone_id": true, // Boolean instead of string
                    "tenant_id": false, // Boolean instead of optional string
                    "affected_nodes": 1,
                    "reason": "boolean confusion"
                }
            }),
        ];

        for attack_vector in attack_vectors {
            let result: Result<QuarantineRequest, _> =
                serde_json::from_value(attack_vector.clone());

            match result {
                // Type-confusion vectors (negative value for u32 `affected_nodes`,
                // bool for a string field) are rejected at the serde boundary.
                Err(_) => { /* rejected at the deserialization layer */ }
                // bd-o776s: content-injection vectors (NUL bytes / CRLF embedded
                // in otherwise-valid JSON strings) deserialize cleanly — serde is
                // a transport codec, not a validator. Prod rejects them at the
                // request-validation layer instead, so assert rejection there and
                // confirm serde round-trips the (structurally valid) payload
                // without corruption.
                Ok(request) => {
                    // bd-o776s: transport-unsafe content (NUL bytes, interior
                    // control chars) is rejected outright by `validated_zone_id`;
                    // trailing whitespace / CRLF is stripped by its leading
                    // `.trim()`. Either way the *validated* identifier must carry
                    // no transport-unsafe bytes — the raw payload never reaches a
                    // usable zone id. (Asserting a hard `.is_err()` here is wrong:
                    // a trailing-CRLF zone like "zone-test\r\n" sanitizes to the
                    // benign "zone-test" and validates Ok.)
                    match FleetControlManager::validated_zone_id(&request.scope.zone_id) {
                        Err(_) => {}
                        Ok(validated) => assert!(
                            !validated.bytes().any(|b| b < 0x20 || b == 0x7f),
                            "validated zone_id must not retain transport-unsafe bytes: {:?} (from {:?})",
                            validated,
                            attack_vector
                        ),
                    }

                    let serialized =
                        serde_json::to_string(&request).expect("Valid request should serialize");
                    let deserialized: QuarantineRequest = serde_json::from_str(&serialized)
                        .expect("Serialized data should deserialize");

                    // Verify no data corruption occurred
                    assert_eq!(request.extension_id, deserialized.extension_id);
                    assert_eq!(request.scope, deserialized.scope);
                }
            }
        }
    }

    #[test]
    fn security_edge_case_capacity_boundary_exploits() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Test boundary conditions around capacity limits

        // 1. Fill incident capacity to exactly at limit
        // bd-o776s: keep every incident in a SINGLE zone so the binding
        // constraint is incident capacity (this section's subject). With one
        // distinct zone per incident, zone-status capacity (same limit,
        // MAX_ZONE_STATUS) would be reached first and the overflow below would
        // surface FLEET_ZONE_STATUS_CAPACITY_EXCEEDED instead.
        for i in 0..MAX_INCIDENTS {
            let scope = QuarantineScope {
                zone_id: "zone-capacity".to_string(),
                tenant_id: None,
                affected_nodes: 1,
                reason: format!("capacity test {}", i),
            };

            mgr.quarantine(
                &format!("ext-{}", i),
                &scope,
                &admin_identity(),
                &test_trace(),
            )
            .expect("Should fit within capacity");
        }

        assert_eq!(mgr.incident_count(), MAX_INCIDENTS);

        // 2. Test one more should fail
        let overflow_scope = QuarantineScope {
            zone_id: "zone-overflow".to_string(),
            tenant_id: None,
            affected_nodes: 1,
            reason: "overflow attempt".to_string(),
        };

        let err = mgr
            .quarantine(
                "ext-overflow",
                &overflow_scope,
                &admin_identity(),
                &test_trace(),
            )
            .expect_err("Should fail at capacity limit");
        assert_eq!(err.error_code(), FLEET_INCIDENT_CAPACITY_EXCEEDED);

        // 3. Verify no partial state corruption
        assert_eq!(
            mgr.incident_count(),
            MAX_INCIDENTS,
            "Incident count should not change on failure"
        );
        assert!(
            !mgr.zone_status.contains_key("zone-overflow"),
            "Failed zone should not be added"
        );

        // 4. Test zone status capacity limits
        for i in MAX_INCIDENTS..MAX_INCIDENTS + MAX_ZONE_STATUS {
            let zone_id = format!("zone-status-{}", i);
            if mgr.zone_status.len() >= MAX_ZONE_STATUS {
                break;
            }

            // Try to add zone status entries via status queries
            let _ = mgr.status(&zone_id);
        }

        // Verify zone status respects capacity
        assert!(
            mgr.zone_status.len() <= MAX_ZONE_STATUS,
            "Zone status should respect capacity"
        );

        // 5. Test event capacity through reconcile operations
        let initial_event_count = mgr.events().len();
        for _ in 0..10 {
            let _ = mgr.reconcile(&admin_identity(), &test_trace());
        }

        // Events should be bounded
        assert!(
            mgr.events().len() <= MAX_FLEET_EVENTS,
            "Events should respect capacity"
        );
        assert!(
            mgr.events().len() >= initial_event_count,
            "Events should accumulate"
        );
    }

    #[test]
    fn security_edge_case_error_propagation_consistency() {
        let mut mgr = FleetControlManager::new();
        // Note: Don't activate to test safe-start mode errors

        // Test error consistency across different code paths
        let scope = test_quarantine_scope();
        let identity = admin_identity();
        let trace = test_trace();

        // 1. Test not-activated errors are consistent
        let quarantine_err = mgr
            .quarantine("ext-1", &scope, &identity, &trace)
            .expect_err("Should fail before activation");
        let revoke_err = mgr
            .revoke("ext-1", &test_revocation_scope(), &identity, &trace)
            .expect_err("Should fail before activation");
        let release_err = mgr
            .release("inc-fake", &identity, &trace)
            .expect_err("Should fail before activation");
        let reconcile_err = mgr
            .reconcile(&identity, &trace)
            .expect_err("Should fail before activation");

        // All should have same error code
        assert_eq!(quarantine_err.error_code(), FLEET_NOT_ACTIVATED);
        assert_eq!(revoke_err.error_code(), FLEET_NOT_ACTIVATED);
        assert_eq!(release_err.error_code(), FLEET_NOT_ACTIVATED);
        assert_eq!(reconcile_err.error_code(), FLEET_NOT_ACTIVATED);

        mgr.activate();

        // 2. Test scope validation errors are consistent
        let empty_scope = QuarantineScope {
            zone_id: String::new(),
            tenant_id: None,
            affected_nodes: 1,
            reason: "empty zone test".to_string(),
        };

        let empty_revoke_scope = RevocationScope {
            zone_id: String::new(),
            tenant_id: None,
            severity: RevocationSeverity::Mandatory,
            reason: "empty zone test".to_string(),
        };

        let quarantine_scope_err = mgr
            .quarantine("ext-1", &empty_scope, &identity, &trace)
            .expect_err("Should fail with empty zone");
        let revoke_scope_err = mgr
            .revoke("ext-1", &empty_revoke_scope, &identity, &trace)
            .expect_err("Should fail with empty zone");
        let status_err = mgr.status("").expect_err("Should fail with empty zone");

        // All should have same scope error code
        assert_eq!(quarantine_scope_err.error_code(), FLEET_SCOPE_INVALID);
        assert_eq!(revoke_scope_err.error_code(), FLEET_SCOPE_INVALID);
        assert_eq!(status_err.error_code(), FLEET_SCOPE_INVALID);

        // bd-o776s: release short-circuits on a missing incident BEFORE the
        // op-id allocator and now also requires a satisfied validation quorum, so
        // a fake incident id would surface FLEET_ROLLBACK_FAILED, not exhaustion.
        // Stand up a real, validation-satisfied incident so the release path
        // actually reaches the op-id-exhaustion check this section asserts on.
        let real_incident_id = {
            let result = mgr
                .quarantine("ext-real", &scope, &identity, &trace)
                .expect("quarantine to create real incident");
            format!("inc-{}", result.operation_id)
        };
        let validator = install_single_validator_release_policy(&mut mgr);
        satisfy_release_validation(&mut mgr, &validator, &real_incident_id);

        // 3. Test operation ID exhaustion errors are consistent
        mgr.operation_ids_exhausted = true;

        let quarantine_id_err = mgr
            .quarantine("ext-1", &scope, &identity, &trace)
            .expect_err("Should fail with exhausted IDs");
        let revoke_id_err = mgr
            .revoke("ext-1", &test_revocation_scope(), &identity, &trace)
            .expect_err("Should fail with exhausted IDs");
        let release_id_err = mgr
            .release(&real_incident_id, &identity, &trace)
            .expect_err("Should fail with exhausted IDs");
        let reconcile_id_err = mgr
            .reconcile(&identity, &trace)
            .expect_err("Should fail with exhausted IDs");

        // All should have same ID exhaustion error code
        assert_eq!(quarantine_id_err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
        assert_eq!(revoke_id_err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
        assert_eq!(release_id_err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
        assert_eq!(reconcile_id_err.error_code(), FLEET_OPERATION_ID_EXHAUSTED);
    }

    #[test]
    fn security_edge_case_state_corruption_resistance() {
        let mut mgr = FleetControlManager::new();
        mgr.activate();

        // Test resistance to state corruption under adversarial conditions

        // 1. Create some initial state
        let scope = test_quarantine_scope();
        mgr.quarantine("ext-initial", &scope, &admin_identity(), &test_trace())
            .expect("Initial quarantine");

        let initial_incident_count = mgr.incident_count();
        let initial_zone_count = mgr.zones().len();
        let initial_event_count = mgr.events().len();

        // 2. Attempt operations that could corrupt state

        // Try to add incidents beyond capacity
        let available_slots =
            (MAX_INCIDENTS - initial_incident_count).min(MAX_ZONE_STATUS - initial_zone_count);
        for i in initial_incident_count..MAX_INCIDENTS + 10 {
            let test_scope = QuarantineScope {
                zone_id: format!("zone-corruption-{}", i),
                tenant_id: None,
                affected_nodes: 1,
                reason: format!("corruption test {}", i),
            };

            let result = mgr.quarantine(
                &format!("ext-{}", i),
                &test_scope,
                &admin_identity(),
                &test_trace(),
            );
            assert_eq!(
                result.is_ok(),
                i - initial_incident_count < available_slots,
                "unexpected quarantine result for zone {i}: {result:?}"
            );
        }

        // Verify incident count never exceeds maximum
        assert!(
            mgr.incident_count() <= MAX_INCIDENTS,
            "Incident count should be bounded"
        );

        // 3. Try invalid releases that could corrupt incident state
        let fake_incident_ids = vec![
            "inc-nonexistent",
            "inc-fleet-op-999999999",
            "",
            "inc-fleet-op--1", // Negative operation ID
            "inc-fleet-op-overflow-attack",
            "inc-\0null-byte",
        ];

        for fake_id in fake_incident_ids {
            let result = mgr.release(fake_id, &admin_identity(), &test_trace());
            assert!(
                result.is_err(),
                "Release of fake incident {fake_id} should not succeed"
            );
        }

        // Verify incident count hasn't been corrupted by failed releases
        assert!(
            mgr.incident_count() <= MAX_INCIDENTS,
            "Failed releases should not corrupt incident count"
        );

        // 4. Test status queries for zones that could corrupt state
        let malicious_zones = vec![
            "../zone-traversal".to_string(),
            "/absolute/path/zone".to_string(),
            "zone\0null".to_string(),
            "zone\r\nheader-injection".to_string(),
            "zone".to_string() + &"x".repeat(10000), // Very long zone name
        ];

        for malicious_zone in malicious_zones {
            let result = mgr.status(&malicious_zone);
            // Either reject or handle safely
            if let Ok(status) = result {
                // If accepted, verify zone ID is sanitized
                assert!(
                    !status.zone_id.contains('\0'),
                    "Zone ID should not contain null bytes"
                );
                assert!(
                    !status.zone_id.contains(".."),
                    "Zone ID should not contain path traversal"
                );
                assert!(status.zone_id.len() < 1000, "Zone ID should be bounded");
            }
        }

        // 5. Verify overall state consistency after all attacks
        assert_eq!(
            mgr.incident_count(),
            initial_incident_count + available_slots
        );
        assert_eq!(mgr.zones().len(), initial_zone_count + available_slots);
        assert_eq!(
            mgr.events().len(),
            (initial_event_count + available_slots).min(MAX_FLEET_EVENTS)
        );
        assert!(
            mgr.zones().len() <= MAX_ZONE_STATUS,
            "Zone count should be bounded"
        );
        assert!(
            mgr.events().len() <= MAX_FLEET_EVENTS,
            "Event count should be bounded"
        );
        assert!(
            mgr.incident_count() <= MAX_INCIDENTS,
            "Incident count should be bounded"
        );

        // Verify internal consistency
        for incident in mgr.active_incidents() {
            assert!(
                !incident.incident_id.is_empty(),
                "Incident ID should not be empty"
            );
            assert!(!incident.zone_id.is_empty(), "Zone ID should not be empty");
            assert!(
                incident.incident_id.starts_with("inc-"),
                "Incident ID should have correct prefix"
            );
        }

        // Verify no state leakage in receipts
        if let Ok(test_result) =
            mgr.quarantine("ext-final", &scope, &admin_identity(), &test_trace())
        {
            assert!(
                !test_result.receipt.payload_hash.is_empty(),
                "Receipt hash should not be empty"
            );
            assert!(
                !test_result.receipt.receipt_id.contains("internal"),
                "Receipt should not leak internals"
            );
            assert!(
                test_result.receipt.receipt_id.starts_with("rcpt-"),
                "Receipt ID should have correct prefix"
            );
        }
    }

    #[test]
    fn action_type_comparison_timing_resistance() {
        // Regression test for bd-2x0hs: ensure action_type comparisons use constant-time
        // to prevent timing side-channel attacks where attackers could learn action types
        // based on comparison timing differences

        use crate::security::constant_time;

        // Test constant-time comparison for action types used in fleet operations
        let action_quarantine = "quarantine";
        let action_revoke = "revoke";
        let action_rollback = "rollback";
        let action_release = "release";

        // Test identical strings
        assert!(constant_time::ct_eq(action_quarantine, "quarantine"));
        assert!(constant_time::ct_eq(action_revoke, "revoke"));
        assert!(constant_time::ct_eq(action_rollback, "rollback"));
        assert!(constant_time::ct_eq(action_release, "release"));

        // Test first-character difference (timing must be constant regardless of difference position)
        assert!(!constant_time::ct_eq(action_quarantine, "xuarantine")); // q -> x
        assert!(!constant_time::ct_eq(action_revoke, "xevoke")); // r -> x
        assert!(!constant_time::ct_eq(action_rollback, "xollback")); // r -> x

        // Test last-character difference (timing must be constant regardless of difference position)
        assert!(!constant_time::ct_eq(action_quarantine, "quarantinx")); // e -> x
        assert!(!constant_time::ct_eq(action_revoke, "revokx")); // e -> x
        assert!(!constant_time::ct_eq(action_rollback, "rollbacx")); // k -> x

        // Test middle-character difference
        assert!(!constant_time::ct_eq(action_quarantine, "quarxntine")); // a -> x
        assert!(!constant_time::ct_eq(action_revoke, "rexoke")); // v -> x
        assert!(!constant_time::ct_eq(action_rollback, "rollxack")); // b -> x

        // Test length differences (should return false immediately but still be timing-safe)
        assert!(!constant_time::ct_eq(action_quarantine, "quarantin")); // shorter
        assert!(!constant_time::ct_eq(action_quarantine, "quarantines")); // longer
        assert!(!constant_time::ct_eq(action_revoke, "revok")); // shorter
        assert!(!constant_time::ct_eq(action_revoke, "revokes")); // longer

        // Test completely different strings of same length
        assert!(!constant_time::ct_eq(action_quarantine, "xxxxxxxxxx"));
        assert!(!constant_time::ct_eq(action_revoke, "xxxxxx"));
        assert!(!constant_time::ct_eq(action_rollback, "xxxxxxxxx"));

        // Test empty string edge cases
        assert!(!constant_time::ct_eq(action_quarantine, ""));
        assert!(!constant_time::ct_eq("", action_quarantine));
        assert!(constant_time::ct_eq("", ""));
    }

    #[test]
    fn redacted_debug_output_for_decision_receipt_signature() {
        let signature = DecisionReceiptSignature {
            algorithm: "ed25519".to_string(),
            public_key_hex: "deadbeef".repeat(8),
            key_id: "test-key-id".to_string(),
            key_source: "test-source".to_string(),
            signing_identity: "test-signer".to_string(),
            trust_scope: "fleet_decision".to_string(),
            signed_payload_sha256: "abcd1234".repeat(8),
            signature_hex: "sensitive_signature_data_abcdef".to_string(),
        };

        let debug_output = format!("{:?}", signature);

        // Critical: Verify signature_hex is redacted in debug output
        assert!(
            debug_output.contains("[REDACTED]"),
            "signature_hex must be redacted in debug output"
        );
        assert!(
            !debug_output.contains("sensitive_signature_data_abcdef"),
            "actual signature hex must not appear in debug output"
        );

        // Verify other fields are still visible
        assert!(debug_output.contains("test-key-id"));
        assert!(debug_output.contains("test-source"));
        assert!(debug_output.contains("test-signer"));
        assert!(debug_output.contains("fleet_decision"));
    }

    // Frozen SHA-256 hex over the canonical byte layout produced by
    // `canonical_decision_receipt_payload_hash` (fleet_quarantine.rs:657).
    // Any drift in the domain separator, length-prefix encoding, field order,
    // or the `Option<…>` framing inside `DecisionReceiptPayload::append_framed`
    // and `DecisionReceiptScope::append_framed` flips these hashes and fails
    // this test — which is the contract: every fleet node MUST hash an
    // identical logical receipt to identical bytes, otherwise cross-node
    // payload_hash verification breaks silently.
    //
    // Goldens were derived from the canonical-byte spec, not captured from a
    // prior run: `b"fleet_receipt_v1:" || LE64-len-prefixed(op_id, principal,
    // zone_id, timestamp) || payload.append_framed(…)`. If you intentionally
    // change the canonical layout, recompute both hashes and update them
    // together (a one-sided update means the layout split per branch — Option
    // None vs Option Some — and that is a real bug, not a churn fix).
    #[test]
    fn canonical_decision_receipt_payload_hash_frozen_layout_golden() {
        // Reconcile fixture exercises the all-None branches of every Option
        // (extension_id, incident_id, tenant_id, affected_nodes, severity).
        let reconcile_hash = canonical_decision_receipt_payload_hash(
            "op-golden-1",
            "fleet-admin",
            "all",
            "2026-04-24T00:00:00Z",
            &DecisionReceiptPayload::reconcile(),
        );
        assert_eq!(
            reconcile_hash, "66eb701efca443842beed029db6b67ef524fee415806173288de7cacc5bcea93",
            "canonical bytes for a reconcile receipt drifted — \
             either a Option=None framing byte changed or the domain \
             separator / field order moved"
        );
        assert_eq!(reconcile_hash.len(), 64);

        // Quarantine fixture exercises the Some(_) branches: extension_id,
        // tenant_id, and affected_nodes are populated, so this golden locks
        // the `1u8 + LE64-len + bytes` (Option<&str>) and `1u8 + LE32-value`
        // (Option<u32>) framings the all-None reconcile case cannot reach.
        let quarantine_hash = canonical_decision_receipt_payload_hash(
            "op-golden-2",
            "fleet-admin",
            "prod-us-east",
            "2026-04-24T00:00:00Z",
            &DecisionReceiptPayload::quarantine(
                "ext.audit",
                &QuarantineScope {
                    zone_id: "prod-us-east".to_string(),
                    tenant_id: Some("tenant-a".to_string()),
                    affected_nodes: 12,
                    reason: "suspicious extension activity".to_string(),
                },
            ),
        );
        assert_eq!(
            quarantine_hash, "43b1728d1ba2a39567545882ca2862f362e551446fddf383e271aad37a015378",
            "canonical bytes for a quarantine receipt drifted — \
             check the Option=Some framing (1u8 prefix + payload)"
        );
        assert_eq!(quarantine_hash.len(), 64);
        assert_ne!(
            reconcile_hash, quarantine_hash,
            "reconcile and quarantine fixtures must hash differently"
        );
    }

    /// Boundary testing for fleet quarantine capacity limits and edge cases.
    /// Tests the invariant INV-FLEET-BOUNDED: all collections are bounded with capacity eviction.
    mod boundary_tests {
        #[allow(unused_imports)]
        use super::*;

        // FIXME(bd-yom8c): the following boundary tests target the REMOVED
        // `FleetQuarantineApi` facade — FleetQuarantineApi::new(transport, key) -> Result,
        // .quarantine(QuarantineRequest), .get_status(StatusRequest),
        // .reconcile(ReconcileRequest { target_convergence, timeout_seconds }) returning a
        // response carrying convergence_progress / estimated_completion_seconds, plus a
        // `fleet.state` Mutex holding `fleet_events`, and DEFAULT_SIGNING_KEY /
        // test_transport_dir helpers. None of these exist in the current prod surface, which
        // is FleetControlManager (identity/trace-plumbed; status(zone_id) -> FleetStatus;
        // reconcile(&identity, &trace) -> FleetActionResult; events/zone_status/incidents
        // held directly, no `state` field and no convergence-response shape). The test intent
        // (convergence-progress / completion-ETA assertions) cannot be mapped to any current
        // API, so the cohort is gated verbatim until rewritten against FleetControlManager.
        #[cfg(any())]
        mod removed_fleet_quarantine_api_tests {
            use super::*;

            #[test]
            fn fleet_events_boundary_at_max_capacity() {
                let transport =
                    FileFleetTransport::new(test_transport_dir().join("events_boundary"));
                let mut fleet = FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                    .expect("fleet API init");

                // Add MAX_FLEET_EVENTS exactly
                for i in 0..MAX_FLEET_EVENTS {
                    let result = fleet.quarantine(QuarantineRequest {
                        extension_id: format!("test-ext-{}", i),
                        scope: QuarantineScope {
                            zone_id: "test-zone".to_string(),
                            tenant_id: Some("test-tenant".to_string()),
                            affected_nodes: 1,
                            reason: format!("boundary test event {}", i),
                        },
                    });
                    assert!(
                        result.is_ok(),
                        "quarantine {} should succeed within capacity",
                        i
                    );
                }

                // Verify we're at capacity
                let events_count = fleet.state.lock().unwrap().fleet_events.len();
                assert_eq!(
                    events_count, MAX_FLEET_EVENTS,
                    "should be at exact capacity"
                );

                // Add one more event to trigger eviction
                let overflow_result = fleet.quarantine(QuarantineRequest {
                    extension_id: "overflow-ext".to_string(),
                    scope: QuarantineScope {
                        zone_id: "test-zone".to_string(),
                        tenant_id: Some("test-tenant".to_string()),
                        affected_nodes: 1,
                        reason: "overflow event to test capacity eviction".to_string(),
                    },
                });

                assert!(
                    overflow_result.is_ok(),
                    "overflow quarantine should succeed with eviction"
                );

                // Verify capacity is maintained (oldest event evicted)
                let final_count = fleet.state.lock().unwrap().fleet_events.len();
                assert!(
                    final_count <= MAX_FLEET_EVENTS,
                    "capacity should be maintained after overflow, got {}",
                    final_count
                );
            }

            #[test]
            fn zone_status_boundary_at_max_capacity() {
                let transport =
                    FileFleetTransport::new(test_transport_dir().join("zone_status_boundary"));
                let mut fleet = FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                    .expect("fleet API init");

                // Add different zones up to MAX_ZONE_STATUS
                for i in 0..MAX_ZONE_STATUS {
                    let result = fleet.quarantine(QuarantineRequest {
                        extension_id: "test-ext".to_string(),
                        scope: QuarantineScope {
                            zone_id: format!("zone-{}", i),
                            tenant_id: Some("test-tenant".to_string()),
                            affected_nodes: 1,
                            reason: "zone status boundary test".to_string(),
                        },
                    });
                    assert!(result.is_ok(), "quarantine for zone {} should succeed", i);

                    // Check status to force zone status creation
                    let status_result = fleet.get_status(StatusRequest {
                        zone_id: format!("zone-{}", i),
                    });
                    assert!(
                        status_result.is_ok(),
                        "status check for zone {} should succeed",
                        i
                    );
                }

                // Verify we're near capacity for zone statuses
                let zone_count = fleet.state.lock().unwrap().zone_status.len();
                assert!(
                    zone_count <= MAX_ZONE_STATUS,
                    "zone status count should be within bounds"
                );

                // Add more zones to test eviction
                let overflow_result = fleet.quarantine(QuarantineRequest {
                    extension_id: "test-ext".to_string(),
                    scope: QuarantineScope {
                        zone_id: "overflow-zone".to_string(),
                        tenant_id: Some("test-tenant".to_string()),
                        affected_nodes: 1,
                        reason: "zone status overflow test".to_string(),
                    },
                });

                assert!(
                    overflow_result.is_ok(),
                    "overflow zone quarantine should succeed"
                );
            }

            #[test]
            fn incident_tracking_boundary_at_max_capacity() {
                let transport =
                    FileFleetTransport::new(test_transport_dir().join("incident_boundary"));
                let mut fleet = FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                    .expect("fleet API init");

                // Create incidents up to MAX_INCIDENTS
                for i in 0..MAX_INCIDENTS.min(100) {
                    // Limit to 100 for test speed
                    let quarantine_result = fleet.quarantine(QuarantineRequest {
                        extension_id: format!("ext-{}", i),
                        scope: QuarantineScope {
                            zone_id: format!("zone-{}", i % 10), // Cycle through zones
                            tenant_id: Some(format!("tenant-{}", i % 5)), // Cycle through tenants
                            affected_nodes: 1,
                            reason: format!("incident boundary test {}", i),
                        },
                    });
                    assert!(
                        quarantine_result.is_ok(),
                        "incident {} quarantine should succeed",
                        i
                    );
                }

                // Verify incident tracking is bounded
                let state = fleet.state.lock().unwrap();
                let incident_count = state.incidents.len();
                drop(state);

                assert!(
                    incident_count <= MAX_INCIDENTS,
                    "incident count should be bounded: got {}, max {}",
                    incident_count,
                    MAX_INCIDENTS
                );
            }

            #[test]
            fn quarantine_request_size_boundaries() {
                let transport =
                    FileFleetTransport::new(test_transport_dir().join("request_size_boundary"));
                let mut fleet = FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                    .expect("fleet API init");

                // Test minimum valid request
                let minimal_result = fleet.quarantine(QuarantineRequest {
                    extension_id: "a".to_string(),
                    scope: QuarantineScope {
                        zone_id: "z".to_string(),
                        tenant_id: None,
                        affected_nodes: 1,
                        reason: "x".to_string(),
                    },
                });
                assert!(minimal_result.is_ok(), "minimal request should succeed");

                // Test large but valid request
                let large_reason = "x".repeat(8192); // 8KB reason
                let large_result = fleet.quarantine(QuarantineRequest {
                    extension_id: "test-large-ext".to_string(),
                    scope: QuarantineScope {
                        zone_id: "test-large-zone".to_string(),
                        tenant_id: Some("test-large-tenant".to_string()),
                        affected_nodes: 1,
                        reason: large_reason,
                    },
                });
                assert!(large_result.is_ok(), "large request should succeed");

                // Test empty fields boundary
                let empty_ext_result = fleet.quarantine(QuarantineRequest {
                    extension_id: "".to_string(),
                    scope: QuarantineScope {
                        zone_id: "test-zone".to_string(),
                        tenant_id: Some("test-tenant".to_string()),
                        affected_nodes: 1,
                        reason: "empty extension test".to_string(),
                    },
                });
                // Should fail validation for empty extension_id
                assert!(empty_ext_result.is_err(), "empty extension_id should fail");

                let empty_zone_result = fleet.quarantine(QuarantineRequest {
                    extension_id: "test-ext".to_string(),
                    scope: QuarantineScope {
                        zone_id: "".to_string(),
                        tenant_id: Some("test-tenant".to_string()),
                        affected_nodes: 1,
                        reason: "empty zone test".to_string(),
                    },
                });
                // Should fail validation for empty zone_id
                assert!(empty_zone_result.is_err(), "empty zone_id should fail");
            }

            #[test]
            fn concurrent_access_boundary_conditions() {
                use std::sync::Arc;
                use std::thread;

                let transport =
                    FileFleetTransport::new(test_transport_dir().join("concurrent_boundary"));
                let fleet = Arc::new(Mutex::new(
                    FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                        .expect("fleet API init"),
                ));

                // Test concurrent quarantine operations
                let mut handles = Vec::new();
                for i in 0..10 {
                    let fleet_clone = fleet.clone();
                    let handle = thread::spawn(move || {
                        for j in 0..5 {
                            let mut fleet_guard = fleet_clone
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            let result = fleet_guard.quarantine(QuarantineRequest {
                                extension_id: format!("concurrent-ext-{}-{}", i, j),
                                scope: QuarantineScope {
                                    zone_id: format!("concurrent-zone-{}", i),
                                    tenant_id: Some(format!("concurrent-tenant-{}", i)),
                                    affected_nodes: 1,
                                    reason: format!("concurrent test {}-{}", i, j),
                                },
                            });
                            drop(fleet_guard);

                            // Allow some failures due to contention, but not all
                            if result.is_err() {
                                println!(
                                    "Concurrent quarantine {}-{} failed (expected under contention)",
                                    i, j
                                );
                            }
                        }
                    });
                    handles.push(handle);
                }

                // Wait for all threads to complete
                for handle in handles {
                    handle.join().expect("thread should complete");
                }

                // Verify fleet state remains consistent
                let final_fleet = fleet
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let events_count = final_fleet
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .fleet_events
                    .len();
                drop(final_fleet);

                assert!(
                    events_count <= MAX_FLEET_EVENTS,
                    "concurrent access should maintain capacity bounds"
                );
            }

            #[test]
            fn reconcile_boundary_with_large_convergence_gaps() {
                let transport =
                    FileFleetTransport::new(test_transport_dir().join("reconcile_boundary"));
                let mut fleet = FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                    .expect("fleet API init");

                // Create a scenario with many pending actions
                for i in 0..50 {
                    let result = fleet.quarantine(QuarantineRequest {
                        extension_id: format!("pending-ext-{}", i),
                        scope: QuarantineScope {
                            zone_id: format!("pending-zone-{}", i % 5),
                            tenant_id: Some(format!("pending-tenant-{}", i % 3)),
                            affected_nodes: 1,
                            reason: format!("pending reconcile test {}", i),
                        },
                    });
                    assert!(result.is_ok(), "pending quarantine {} should succeed", i);
                }

                // Test reconcile with large convergence gap
                let reconcile_result = fleet.reconcile(ReconcileRequest {
                    zone_id: "pending-zone-0".to_string(),
                    tenant_id: Some("pending-tenant-0".to_string()),
                    target_convergence: 100.0, // Request full convergence
                    timeout_seconds: Some(30),
                });

                assert!(
                    reconcile_result.is_ok(),
                    "reconcile should handle large convergence gap"
                );

                if let Ok(response) = reconcile_result {
                    // Verify convergence tracking is bounded
                    assert!(
                        response.convergence_progress >= 0.0,
                        "progress should be non-negative"
                    );
                    assert!(
                        response.convergence_progress <= 100.0,
                        "progress should not exceed 100%"
                    );

                    if let Some(eta_seconds) = response.estimated_completion_seconds {
                        assert!(eta_seconds >= 0, "ETA should be non-negative");
                        assert!(eta_seconds <= 3600, "ETA should be reasonable (<1 hour)");
                    }
                }
            }

            #[test]
            fn api_rate_limiting_boundary_behavior() {
                let transport =
                    FileFleetTransport::new(test_transport_dir().join("rate_limit_boundary"));
                let mut fleet = FleetQuarantineApi::new(transport, DEFAULT_SIGNING_KEY.to_string())
                    .expect("fleet API init");

                let start_time = std::time::Instant::now();
                let mut success_count = 0;
                let mut failure_count = 0;

                // Rapid-fire requests to test rate limiting behavior
                for i in 0..100 {
                    let result = fleet.quarantine(QuarantineRequest {
                        extension_id: format!("rate-test-ext-{}", i),
                        scope: QuarantineScope {
                            zone_id: "rate-test-zone".to_string(),
                            tenant_id: Some("rate-test-tenant".to_string()),
                            affected_nodes: 1,
                            reason: format!("rate limiting test {}", i),
                        },
                    });

                    match result {
                        Ok(_) => success_count += 1,
                        Err(ApiError::RateLimited { .. }) => failure_count += 1,
                        Err(e) => panic!("Unexpected error during rate limit test: {:?}", e),
                    }

                    // Early exit if we get consistent rate limiting
                    if failure_count > 10 {
                        break;
                    }
                }

                let duration = start_time.elapsed();
                println!(
                    "Rate limit test: {} successes, {} rate limited in {:?}",
                    success_count, failure_count, duration
                );

                // Verify that either rate limiting kicked in OR all succeeded quickly
                assert!(success_count > 0, "at least some requests should succeed");
                assert!(
                    duration.as_millis() < 5000,
                    "test should complete within reasonable time"
                );
            }
        } // end #[cfg(any())] mod removed_fleet_quarantine_api_tests (bd-yom8c)

        #[test]
        fn test_poison_recovery_in_concurrent_quarantine_threads() {
            // Regression test for bd-g6hkh: verify poison recovery works in fleet quarantine
            use std::sync::{Arc, Mutex};
            use std::thread;

            #[derive(Clone)]
            struct MockFleetState {
                counter: Arc<Mutex<i32>>,
            }

            impl MockFleetState {
                fn new() -> Self {
                    Self {
                        counter: Arc::new(Mutex::new(0)),
                    }
                }

                fn increment(&self) -> Result<i32, &'static str> {
                    let mut guard = self
                        .counter
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *guard += 1;
                    Ok(*guard)
                }
            }

            let mock_fleet = Arc::new(MockFleetState::new());
            let mut handles = vec![];

            // Spawn a thread that will panic while holding the lock
            let panic_fleet = Arc::clone(&mock_fleet);
            let panic_handle = thread::spawn(move || {
                let _guard = panic_fleet.counter.lock().unwrap();
                panic!("Deliberate panic while holding fleet lock");
            });

            // Wait for the panicking thread to finish and poison the mutex
            let _ = panic_handle.join();

            // Now spawn multiple threads using our poison recovery pattern
            for i in 0..5 {
                let fleet_clone = Arc::clone(&mock_fleet);
                let handle = thread::spawn(move || {
                    // This should work despite the poisoned mutex
                    let result = fleet_clone.increment();
                    assert!(
                        result.is_ok(),
                        "increment should succeed despite poison in thread {}",
                        i
                    );
                });
                handles.push(handle);
            }

            // All threads should complete successfully
            for handle in handles {
                handle
                    .join()
                    .expect("thread should complete despite poison");
            }

            // Verify the final state shows all increments worked
            let final_count = mock_fleet
                .counter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(
                *final_count, 5,
                "poison recovery should allow all increments"
            );
        }
    }
}
