//! RemoteCap Security Validation Conformance Harness
//!
//! Comprehensive conformance testing for the RemoteCap security validation system
//! covering all critical validation layers:
//! - Scope validation (operations + endpoint prefix matching)
//! - Signature verification (Ed25519 + HMAC with adversarial inputs)
//! - Expiry checking (time-based validation edge cases)
//! - Single-use and reusable tokens, including persisted replay markers
//! - Audit logging (proper event recording + denial tracking)
//! - Durable storage (marker contents and gate restart)
//!
//! Security focus: Ensure fail-closed semantics, prevent bypass attacks,
//! validate proper denial reasons, and verify audit trail completeness.

use std::fs;
use tempfile::TempDir;

use frankenengine_node::security::remote_cap::{
    CapabilityGate, CapabilityProvider, RemoteCap, RemoteCapError, RemoteOperation, RemoteScope,
};

// Test constants - aligned with security hardening patterns
const TEST_SECRET_MATERIAL: &str = "test-remote-cap-conformance-material-2026";
const BASE_EPOCH: u64 = 1_700_000_000; // Nov 2023 baseline
const VALID_DURATION_SECS: u64 = 3600; // 1 hour
const SHORT_DURATION_SECS: u64 = 60; // 1 minute for expiry tests
const TEST_ISSUER: &str = "test-conformance-issuer";

/// Comprehensive test vectors for RemoteCap validation conformance
#[derive(Debug, Clone)]
struct ValidationVector {
    name: String,
    description: String,
    scope_operations: Vec<RemoteOperation>,
    scope_endpoints: Vec<String>,
    requested_operation: RemoteOperation,
    requested_endpoint: String,
    issue_time: u64,
    validation_time: u64,
    duration_secs: u64,
    single_use: bool,
    expected_result: ExpectedResult,
}

#[derive(Debug, Clone, PartialEq)]
enum ExpectedResult {
    Allow,
    DenyScope { endpoint: String },
    DenyExpired,
    DenyNotYetValid,
    DenyReplay,
    DenySignature,
}

impl ValidationVector {
    fn new(
        name: &str,
        description: &str,
        scope_operations: Vec<RemoteOperation>,
        scope_endpoints: Vec<String>,
        requested_operation: RemoteOperation,
        requested_endpoint: &str,
        expected_result: ExpectedResult,
    ) -> Self {
        Self {
            name: name.to_string(),
            description: description.to_string(),
            scope_operations,
            scope_endpoints,
            requested_operation,
            requested_endpoint: requested_endpoint.to_string(),
            issue_time: BASE_EPOCH,
            validation_time: BASE_EPOCH + 30,
            duration_secs: VALID_DURATION_SECS,
            single_use: true,
            expected_result,
        }
    }

    fn with_timing(mut self, issue_time: u64, validation_time: u64, duration_secs: u64) -> Self {
        self.issue_time = issue_time;
        self.validation_time = validation_time;
        self.duration_secs = duration_secs;
        self
    }

    fn with_single_use(mut self, single_use: bool) -> Self {
        self.single_use = single_use;
        self
    }
}

/// One attempted operation must produce exactly one matching decision,
/// including for failures before the token can be consumed.
fn check_decision(
    gate: &mut CapabilityGate,
    cap: &RemoteCap,
    operation: RemoteOperation,
    endpoint: &str,
    now: u64,
    trace: &str,
    expected: &ExpectedResult,
) {
    let before = gate.audit_log().len();
    let result = gate.authorize_network(Some(cap), operation, endpoint, now, trace);
    let denial = match expected {
        ExpectedResult::Allow => {
            assert_eq!(result, Ok(()), "{trace}");
            None
        }
        ExpectedResult::DenyScope { endpoint } => {
            assert_eq!(
                result,
                Err(RemoteCapError::ScopeDenied {
                    operation,
                    endpoint: endpoint.clone(),
                }),
                "{trace}"
            );
            Some("REMOTECAP_SCOPE_DENIED")
        }
        ExpectedResult::DenyExpired => {
            assert_eq!(
                result,
                Err(RemoteCapError::Expired {
                    now_epoch_secs: now,
                    expires_at_epoch_secs: cap.expires_at_epoch_secs(),
                }),
                "{trace}"
            );
            Some("REMOTECAP_EXPIRED")
        }
        ExpectedResult::DenyNotYetValid => {
            assert_eq!(
                result,
                Err(RemoteCapError::NotYetValid {
                    now_epoch_secs: now,
                    issued_at_epoch_secs: cap.issued_at_epoch_secs(),
                }),
                "{trace}"
            );
            Some("REMOTECAP_NOT_YET_VALID")
        }
        ExpectedResult::DenyReplay => {
            assert_eq!(
                result,
                Err(RemoteCapError::ReplayDetected {
                    token_id: cap.token_id().to_owned(),
                }),
                "{trace}"
            );
            Some("REMOTECAP_REPLAY")
        }
        ExpectedResult::DenySignature => {
            assert_eq!(result, Err(RemoteCapError::InvalidSignature), "{trace}");
            Some("REMOTECAP_INVALID")
        }
    };
    assert_eq!(gate.audit_log().len(), before + 1, "{trace}");
    let event = &gate.audit_log()[before];
    let (code, legacy) = if denial.is_some() {
        ("REMOTECAP_DENIED", "RC_CHECK_DENIED")
    } else {
        ("REMOTECAP_CONSUMED", "RC_CHECK_PASSED")
    };
    assert_eq!(event.event_code, code, "{trace}");
    assert_eq!(event.legacy_event_code, legacy, "{trace}");
    assert_eq!(event.allowed, denial.is_none(), "{trace}");
    assert_eq!(event.denial_code.as_deref(), denial, "{trace}");
    assert_eq!(event.trace_id, trace);
    assert_eq!(event.timestamp_epoch_secs, now, "{trace}");
    assert_eq!(event.operation, Some(operation), "{trace}");
    assert_eq!(event.endpoint.as_deref(), Some(endpoint), "{trace}");
    assert_eq!(event.token_id.as_deref(), Some(cap.token_id()), "{trace}");
    assert_eq!(
        event.issuer_identity.as_deref(),
        Some(cap.issuer_identity()),
        "{trace}"
    );
    if let Err(error) = result {
        assert_eq!(Some(error.code()), denial, "{trace}");
    }
}

/// Generate comprehensive test vectors covering all validation scenarios
fn generate_validation_vectors() -> Vec<ValidationVector> {
    vec![
        // ============================================================
        // SCOPE VALIDATION TESTS
        // ============================================================

        // Basic scope matching - exact operation and endpoint prefix
        ValidationVector::new(
            "scope_exact_match",
            "Valid operation and endpoint within scope should be allowed",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::Allow,
        ),
        // Operation not in scope
        ValidationVector::new(
            "scope_operation_denied",
            "Operation not in scope should be denied with ScopeDenied",
            vec![RemoteOperation::FederationSync],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::DenyScope {
                endpoint: "https://api.example.com/data".to_string(),
            },
        ),
        // Endpoint not matching any prefix
        ValidationVector::new(
            "scope_endpoint_denied",
            "Endpoint not matching any prefix should be denied",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://trusted.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://malicious.example.com/data",
            ExpectedResult::DenyScope {
                endpoint: "https://malicious.example.com/data".to_string(),
            },
        ),
        // Multiple operations in scope
        ValidationVector::new(
            "scope_multiple_operations",
            "Multiple operations in scope should allow any of them",
            vec![
                RemoteOperation::NetworkEgress,
                RemoteOperation::FederationSync,
            ],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::FederationSync,
            "https://api.example.com/federation",
            ExpectedResult::Allow,
        ),
        // Multiple endpoint prefixes
        ValidationVector::new(
            "scope_multiple_endpoints",
            "Multiple endpoint prefixes should allow any matching prefix",
            vec![RemoteOperation::NetworkEgress],
            vec![
                "https://api.example.com/".to_string(),
                "https://backup.example.com/".to_string(),
            ],
            RemoteOperation::NetworkEgress,
            "https://backup.example.com/data",
            ExpectedResult::Allow,
        ),
        // Prefix matching boundary cases
        ValidationVector::new(
            "scope_prefix_boundary_exact",
            "Exact prefix match should be allowed",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/v1".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/v1",
            ExpectedResult::Allow,
        ),
        ValidationVector::new(
            "scope_prefix_boundary_substring",
            "Prefix substring attack should be prevented",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/v1".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/v1evil",
            // Path-segment (not raw-substring) matching: `/v1evil` must NOT match a
            // scope granting `/v1`. Prod fail-closes with ScopeDenied — the hardened,
            // correct behavior (vector description already says "should be prevented").
            ExpectedResult::DenyScope {
                endpoint: "https://api.example.com/v1evil".to_string(),
            },
        ),
        ValidationVector::new(
            "scope_prefix_boundary_sibling",
            "Sibling path attack should be prevented",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/admin/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/user/data",
            ExpectedResult::DenyScope {
                endpoint: "https://api.example.com/user/data".to_string(),
            },
        ),
        // Protocol/scheme sensitivity
        ValidationVector::new(
            "scope_protocol_mismatch",
            "Protocol mismatch should prevent access",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "http://api.example.com/data",
            ExpectedResult::DenyScope {
                endpoint: "http://api.example.com/data".to_string(),
            },
        ),
        // ============================================================
        // EXPIRY VALIDATION TESTS
        // ============================================================

        // Token not yet valid
        ValidationVector::new(
            "expiry_not_yet_valid",
            "Token used before issue time should be denied",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::DenyNotYetValid,
        )
        .with_timing(
            BASE_EPOCH + 100, // issued 100 seconds from base
            BASE_EPOCH + 50,  // validated 50 seconds from base (before issue)
            VALID_DURATION_SECS,
        ),
        // Token expired
        ValidationVector::new(
            "expiry_token_expired",
            "Expired token should be denied",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::DenyExpired,
        )
        .with_timing(
            BASE_EPOCH,          // issued at base
            BASE_EPOCH + 3700,   // validated after expiry
            SHORT_DURATION_SECS, // 60 second duration
        ),
        // Boundary case: validation exactly at issue time
        ValidationVector::new(
            "expiry_boundary_issue_time",
            "Validation exactly at issue time should be allowed",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::Allow,
        )
        .with_timing(
            BASE_EPOCH, // issued at base
            BASE_EPOCH, // validated at same time
            VALID_DURATION_SECS,
        ),
        // Boundary case: validation exactly at expiry time
        ValidationVector::new(
            "expiry_boundary_expiry_time",
            "Validation exactly at expiry time should be denied (fail-closed)",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::DenyExpired,
        )
        .with_timing(
            BASE_EPOCH,                       // issued at base
            BASE_EPOCH + SHORT_DURATION_SECS, // validated exactly at expiry
            SHORT_DURATION_SECS,
        ),
        // ============================================================
        // REPLAY PROTECTION TESTS
        // ============================================================

        // Single-use token reuse
        ValidationVector::new(
            "replay_single_use_reuse",
            "Single-use token should be denied on second use",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::DenyReplay,
        )
        .with_single_use(true),
        // Multi-use token should allow reuse
        ValidationVector::new(
            "replay_multi_use_allowed",
            "Multi-use token should allow multiple uses",
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            ExpectedResult::Allow,
        )
        .with_single_use(false),
    ]
}

fn check_vectors(group: &str, expected_count: usize) {
    let vectors = generate_validation_vectors();
    assert_eq!(vectors.len(), 15, "assign each vector to a group");
    let provider = CapabilityProvider::new(TEST_SECRET_MATERIAL).expect("provider");
    let mut count = 0;
    for vector in vectors.into_iter().filter(|v| v.name.starts_with(group)) {
        count += 1;
        println!("{} - {}", vector.name, vector.description);
        let scope = RemoteScope::new(vector.scope_operations, vector.scope_endpoints);
        let trace = format!("trace-{}", vector.name);
        let (cap, issue) = provider
            .issue(
                TEST_ISSUER,
                scope,
                vector.issue_time,
                vector.duration_secs,
                true,
                vector.single_use,
                &trace,
            )
            .expect("Token issuance should succeed");
        assert_eq!(issue.event_code, "REMOTECAP_ISSUED");
        assert_eq!(issue.trace_id, trace);
        assert_eq!(issue.token_id.as_deref(), Some(cap.token_id()));
        assert_eq!(cap.is_single_use(), vector.single_use);
        assert_eq!(cap.issued_at_epoch_secs(), vector.issue_time);
        assert_eq!(
            cap.expires_at_epoch_secs(),
            vector.issue_time + vector.duration_secs
        );
        let temp_dir = TempDir::new().expect("Temp directory creation should succeed");
        let mut gate =
            CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp_dir.path())
                .expect("Gate creation should succeed");

        let mut endpoint = vector.requested_endpoint.as_str();
        let mut now = vector.validation_time;
        if group == "replay_" {
            check_decision(
                &mut gate,
                &cap,
                vector.requested_operation,
                endpoint,
                now,
                &format!("{trace}-first"),
                &ExpectedResult::Allow,
            );
            now += 30;
            if !vector.single_use {
                endpoint = "https://api.example.com/other";
            }
        }
        check_decision(
            &mut gate,
            &cap,
            vector.requested_operation,
            endpoint,
            now,
            &format!("{trace}-validate"),
            &vector.expected_result,
        );
        let consumed = vector.single_use
            && matches!(
                vector.expected_result,
                ExpectedResult::Allow | ExpectedResult::DenyReplay
            );
        assert_eq!(
            fs::read_dir(temp_dir.path().join("consumed"))
                .expect("marker directory")
                .count(),
            usize::from(consumed),
            "{trace}"
        );
    }
    assert_eq!(count, expected_count, "{group}");
}

#[test]
fn test_scope_validation_comprehensive() {
    check_vectors("scope_", 9);
}

/// Test expiry validation with precise timing boundaries
#[test]
fn test_expiry_validation_boundaries() {
    check_vectors("expiry_", 4);
}

/// Test replay protection with single-use and multi-use tokens
#[test]
fn test_replay_protection_comprehensive() {
    check_vectors("replay_", 2);
}

#[test]
fn rejected_wire_signatures_leave_the_real_capability_unconsumed() {
    let temp = TempDir::new().expect("replay store");
    let mut gate =
        CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp.path()).expect("gate");
    let op = RemoteOperation::NetworkEgress;
    let endpoint = "https://api.example.com/data";
    let (cap, _) = CapabilityProvider::new(TEST_SECRET_MATERIAL)
        .expect("provider")
        .issue(
            TEST_ISSUER,
            RemoteScope::new(vec![op], vec!["https://api.example.com/".into()]),
            BASE_EPOCH,
            VALID_DURATION_SECS,
            true,
            true,
            "signature",
        )
        .expect("issue");
    for (trace, signature) in [
        ("bad-mac", "0".repeat(64)),
        ("malformed", "bad".to_string()),
        ("noncanonical", cap.signature().to_ascii_uppercase()),
    ] {
        let mut wire = serde_json::to_value(&cap).expect("wire token");
        wire["signature"] = signature.into();
        let rejected = serde_json::from_value(wire).expect("typed wire token");
        check_decision(
            &mut gate,
            &rejected,
            op,
            endpoint,
            BASE_EPOCH,
            trace,
            &ExpectedResult::DenySignature,
        );
    }
    assert_eq!(
        fs::read_dir(temp.path().join("consumed"))
            .expect("markers")
            .count(),
        0
    );
    check_decision(
        &mut gate,
        &cap,
        op,
        endpoint,
        BASE_EPOCH,
        "authentic",
        &ExpectedResult::Allow,
    );
}

/// Test audit logging completeness and accuracy
#[test]
fn test_audit_logging_comprehensive() {
    let temp_dir = TempDir::new().expect("Temp directory creation should succeed");
    let provider =
        CapabilityProvider::new(TEST_SECRET_MATERIAL).expect("Provider creation should succeed");

    // Test successful authorization audit
    {
        let scope = RemoteScope::new(
            vec![RemoteOperation::NetworkEgress],
            vec!["https://api.example.com/".to_string()],
        );

        let (cap, issue_event) = provider
            .issue(
                TEST_ISSUER,
                scope,
                BASE_EPOCH,
                VALID_DURATION_SECS,
                true,
                true,
                "trace-audit-success",
            )
            .expect("Token issuance should succeed");

        // Verify issue event
        assert_eq!(issue_event.event_code, "REMOTECAP_ISSUED");
        assert!(issue_event.allowed);
        assert_eq!(issue_event.issuer_identity.unwrap(), TEST_ISSUER);

        let mut gate =
            CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp_dir.path())
                .expect("Gate creation should succeed");

        let result = gate.authorize_network(
            Some(&cap),
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
            BASE_EPOCH + 30,
            "trace-audit-authorize",
        );
        assert!(result.is_ok(), "Authorization should succeed");

        // Check audit log contains both issue and authorize events
        let audit_events = gate.audit_log();
        assert!(
            audit_events.len() >= 1,
            "Should have at least one audit event"
        );

        let authorize_events: Vec<_> = audit_events
            .iter()
            .filter(|e| e.event_code.contains("CONSUMED"))
            .collect();
        assert!(
            !authorize_events.is_empty(),
            "Should have consume (authorize) events"
        );

        let last_event = authorize_events.last().unwrap();
        assert!(
            last_event.allowed,
            "Last authorize event should show allowed"
        );
        assert_eq!(last_event.operation, Some(RemoteOperation::NetworkEgress));
    }

    // Test denial audit events
    {
        let scope = RemoteScope::new(
            vec![RemoteOperation::FederationSync], // Different operation
            vec!["https://api.example.com/".to_string()],
        );

        let (cap, _) = provider
            .issue(
                TEST_ISSUER,
                scope,
                BASE_EPOCH,
                VALID_DURATION_SECS,
                true,
                true,
                "trace-audit-denial",
            )
            .expect("Token issuance should succeed");

        let mut gate =
            CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp_dir.path())
                .expect("Gate creation should succeed");

        let result = gate.authorize_network(
            Some(&cap),
            RemoteOperation::NetworkEgress, // Different from scope
            "https://api.example.com/data",
            BASE_EPOCH + 30,
            "trace-audit-scope-denial",
        );
        assert!(result.is_err(), "Authorization should be denied");

        // Check audit log contains denial event
        let audit_events = gate.audit_log();
        let denial_events: Vec<_> = audit_events.iter().filter(|e| !e.allowed).collect();
        assert!(!denial_events.is_empty(), "Should have denial events");

        let denial_event = denial_events.last().unwrap();
        assert!(
            !denial_event.allowed,
            "Denial event should show not allowed"
        );
        assert!(
            denial_event.denial_code.is_some(),
            "Should have denial code"
        );
        assert_eq!(denial_event.operation, Some(RemoteOperation::NetworkEgress));
    }
}

/// Verify the exact marker after authorization and read it from a new gate.
#[test]
fn test_durable_replay_store_fsync() {
    let temp_dir = TempDir::new().expect("Temp directory creation should succeed");
    let provider =
        CapabilityProvider::new(TEST_SECRET_MATERIAL).expect("Provider creation should succeed");

    let scope = RemoteScope::new(
        vec![RemoteOperation::NetworkEgress],
        vec!["https://api.example.com/".to_string()],
    );

    let (cap, _) = provider
        .issue(
            TEST_ISSUER,
            scope,
            BASE_EPOCH,
            VALID_DURATION_SECS,
            true, // operator_authorized (prod gates issuance on operator approval)
            true, // single_use to test replay store
            "trace-durable-replay",
        )
        .expect("Token issuance should succeed");

    let mut gate = CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp_dir.path())
        .expect("Gate creation should succeed");

    // First use - should create durable marker
    check_decision(
        &mut gate,
        &cap,
        RemoteOperation::NetworkEgress,
        "https://api.example.com/data",
        BASE_EPOCH + 30,
        "trace-durable-use",
        &ExpectedResult::Allow,
    );
    // Python struct.pack("<Q", n), hashlib.sha256 and hmac.digest over the
    // v1 transcripts give these values independently of the Rust producer.
    let consumed_dir = temp_dir.path().join("consumed");
    let marker =
        consumed_dir.join("e6211bd87b9caeafc48fe1c74cf04a307f15ba5ad5dc7c4cfd194cac8bb2766c.seen");
    let expected = concat!(
        "remote_cap_replay_marker_v1\n",
        "replay_key=e6211bd87b9caeafc48fe1c74cf04a307f15ba5ad5dc7c4cfd194cac8bb2766c\n",
        "token_id_len=64:a68b8ef6207c847fa2e820a0c098682ea4c31549b39d249c91dceec366003482\n",
        "issuer_len=23:test-conformance-issuer\n",
        "issued_at=1700000000\nexpires_at=1700003600\nsingle_use=true\n",
    );
    assert_eq!(fs::read_to_string(&marker).expect("on return"), expected);
    drop(gate);
    let mut gate2 =
        CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp_dir.path())
            .expect("Second gate creation should succeed");

    check_decision(
        &mut gate2,
        &cap,
        RemoteOperation::NetworkEgress,
        "https://api.example.com/data",
        BASE_EPOCH + 60,
        "trace-durable-replay-check",
        &ExpectedResult::DenyReplay,
    );
    assert_eq!(fs::read_to_string(&marker).expect("after replay"), expected);
    assert_eq!(fs::read_dir(consumed_dir).expect("markers").count(), 1);
}

/// Test golden reference behavior for canonical validation
#[test]
fn test_golden_reference_validation() {
    let temp_dir = TempDir::new().expect("Temp directory creation should succeed");
    let provider =
        CapabilityProvider::new(TEST_SECRET_MATERIAL).expect("Provider creation should succeed");

    // Create comprehensive golden test case
    let scope = RemoteScope::new(
        vec![
            RemoteOperation::NetworkEgress,
            RemoteOperation::FederationSync,
            RemoteOperation::RevocationFetch,
        ],
        vec![
            "https://api.example.com/".to_string(),
            "https://control.example.com/admin/".to_string(),
        ],
    );

    let (cap, issue_event) = provider
        .issue(
            "golden-test-issuer",
            scope,
            1_700_000_000, // Fixed timestamp for reproducibility
            3600,
            true,
            true,
            "golden-trace-id-12345",
        )
        .expect("Golden token issuance should succeed");

    // Frozen v1 HMAC and token identifier computed independently with
    // Python hashlib / hmac over this multi-operation scope.
    assert_eq!(
        cap.token_id(),
        "d41a22b93d5a663c90fbd994b61a23c136f34a8592e8e12be59a138fdb3d78d2"
    );
    assert_eq!(
        cap.signature(),
        "e43dffdc1a44093a96c9c1f59c12ad23fd4f8f4eaea7823cd6329c88048c7470"
    );
    assert_eq!(issue_event.event_code, "REMOTECAP_ISSUED");
    assert_eq!(issue_event.legacy_event_code, "RC_CAP_GRANTED");
    assert_eq!(issue_event.token_id.as_deref(), Some(cap.token_id()));
    assert_eq!(issue_event.trace_id, "golden-trace-id-12345");
    assert_eq!(provider.audit_log(), [issue_event]);

    let in_scope = [
        (
            RemoteOperation::NetworkEgress,
            "https://api.example.com/data",
        ),
        (
            RemoteOperation::NetworkEgress,
            "https://api.example.com/v2/users",
        ),
        (
            RemoteOperation::FederationSync,
            "https://api.example.com/federation",
        ),
        (
            RemoteOperation::FederationSync,
            "https://control.example.com/admin/sync",
        ),
        (
            RemoteOperation::RevocationFetch,
            "https://control.example.com/admin/revocations",
        ),
    ];

    let mut gate = CapabilityGate::with_durable_replay_store(TEST_SECRET_MATERIAL, temp_dir.path())
        .expect("Gate creation should succeed");

    for (i, (operation, endpoint)) in in_scope.into_iter().enumerate() {
        let expected = if i == 0 {
            ExpectedResult::Allow
        } else {
            ExpectedResult::DenyReplay
        };
        check_decision(
            &mut gate,
            &cap,
            operation,
            endpoint,
            BASE_EPOCH + 30,
            &format!("golden-in-scope-{i}"),
            &expected,
        );
    }

    // Test denial cases for golden reference
    let denial_cases = [
        (
            RemoteOperation::TelemetryExport,
            "https://api.example.com/data",
            "operation_not_in_scope",
        ),
        (
            RemoteOperation::NetworkEgress,
            "https://malicious.com/data",
            "endpoint_not_in_scope",
        ),
    ];

    for (i, (operation, endpoint, expected_reason)) in denial_cases.into_iter().enumerate() {
        // A fresh token isolates the scope denial from replay detection.
        let (denial_cap, _) = provider
            .issue(
                "golden-test-issuer",
                RemoteScope::new(
                    vec![
                        RemoteOperation::NetworkEgress,
                        RemoteOperation::FederationSync,
                    ],
                    vec!["https://api.example.com/".to_string()],
                ),
                1_700_000_000,
                3600,
                true,  // operator_authorized (prod gates issuance on operator approval)
                false, // multi-use for denial testing (single_use = false)
                &format!("golden-denial-{}", i),
            )
            .expect("Denial test token issuance should succeed");

        check_decision(
            &mut gate,
            &denial_cap,
            operation,
            endpoint,
            BASE_EPOCH + 30,
            expected_reason,
            &ExpectedResult::DenyScope {
                endpoint: endpoint.to_owned(),
            },
        );
    }
    let decisions: Vec<_> = gate
        .audit_log()
        .iter()
        .map(|event| (event.allowed, event.denial_code.as_deref()))
        .collect();
    assert_eq!(
        decisions,
        [
            (true, None),
            (false, Some("REMOTECAP_REPLAY")),
            (false, Some("REMOTECAP_REPLAY")),
            (false, Some("REMOTECAP_REPLAY")),
            (false, Some("REMOTECAP_REPLAY")),
            (false, Some("REMOTECAP_SCOPE_DENIED")),
            (false, Some("REMOTECAP_SCOPE_DENIED")),
        ]
    );
}
