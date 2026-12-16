//! Integration tests for bd-novi: Stable error code namespace.

use frankenengine_node::connector::error_code_registry::*;
use frankenengine_node::connector::error_surface::{ProductSurface, product_error};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn checklist() -> Value {
    serde_json::from_str(include_str!(
        "../../artifacts/10.16/fastapi_contract_checklist.json"
    ))
    .unwrap()
}

#[test]
fn inv_ecr_namespaced() {
    let mut r = ErrorCodeRegistry::new();
    let err = r
        .register(&ErrorCodeRegistration {
            code: "BAD_PREFIX_FOO".into(),
            severity: Severity::Transient,
            recovery: RecoveryInfo {
                retryable: true,
                retry_after_ms: None,
                recovery_hint: "hint".into(),
            },
            description: "test".into(),
            version: 1,
        })
        .unwrap_err();
    assert_eq!(err.code(), "ECR_INVALID_NAMESPACE");
}

#[test]
fn inv_ecr_unique() {
    let mut r = ErrorCodeRegistry::new();
    r.register(&ErrorCodeRegistration {
        code: "FRANKEN_PROTOCOL_DUP".into(),
        severity: Severity::Transient,
        recovery: RecoveryInfo {
            retryable: true,
            retry_after_ms: None,
            recovery_hint: "hint".into(),
        },
        description: "first".into(),
        version: 1,
    })
    .unwrap();
    let err = r
        .register(&ErrorCodeRegistration {
            code: "FRANKEN_PROTOCOL_DUP".into(),
            severity: Severity::Transient,
            recovery: RecoveryInfo {
                retryable: true,
                retry_after_ms: None,
                recovery_hint: "hint".into(),
            },
            description: "second".into(),
            version: 1,
        })
        .unwrap_err();
    assert_eq!(err.code(), "ECR_DUPLICATE_CODE");
}

#[test]
fn inv_ecr_recovery_present() {
    let r = ErrorCodeRegistry::product().unwrap();
    let transient = r.get("FRANKEN_PROTOCOL_AUTH_FAILED").unwrap();
    assert!(transient.recovery.retryable);
    assert!(transient.recovery.retry_after_ms.is_some());
    assert!(!transient.recovery.recovery_hint.is_empty());

    let fatal = r.get("FRANKEN_SECURITY_KEY_COMPROMISED").unwrap();
    assert!(!fatal.recovery.retryable);
}

#[test]
fn inv_ecr_frozen() {
    let mut r = ErrorCodeRegistry::product().unwrap();
    let err = r
        .register(&ErrorCodeRegistration {
            code: "FRANKEN_PROTOCOL_AUTH_FAILED".into(),
            severity: Severity::Fatal,
            recovery: RecoveryInfo {
                retryable: false,
                retry_after_ms: None,
                recovery_hint: "".into(),
            },
            description: "changed".into(),
            version: 2,
        })
        .unwrap_err();
    assert_eq!(err.code(), "ECR_FROZEN_CONFLICT");
}

#[test]
fn published_recovery_matches_the_registry_api_and_protocol() {
    let registry = ErrorCodeRegistry::product().unwrap();
    let published: Value = serde_json::from_str(include_str!(
        "../../artifacts/section_10_13/bd-novi/error_code_registry.json"
    ))
    .unwrap();
    let mut seen = BTreeSet::new();
    for row in published["error_codes"].as_array().unwrap() {
        let code = row["code"].as_str().unwrap();
        assert!(seen.insert(code), "duplicate {code}");
        let entry = registry.get(code).unwrap();
        assert!(entry.frozen);
        assert_eq!(
            row,
            &json!({
                "code": entry.code,
                "description": entry.description,
                "subsystem": entry.subsystem,
                "severity": entry.severity.to_string(),
                "retryable": entry.recovery.retryable,
                "retry_after_ms": entry.recovery.retry_after_ms,
                "recovery_hint": entry.recovery.recovery_hint,
                "version": entry.version,
                "frozen": entry.frozen,
            })
        );
        let error = product_error(
            &registry,
            ProductSurface::ControlPlane,
            code,
            "request failed",
            "trace-123",
            BTreeMap::new(),
        )
        .unwrap();
        let api = error.format_json_api();
        let frame = error.format_protocol_frame();
        assert_eq!(api["canonical_code"], code);
        assert_eq!(frame.canonical_code, code);
        assert_eq!(api["error_code"], frame.code);
        assert!(frame.code.starts_with("FN-CTRL-"));
        assert_eq!(frame.trace_id, "trace-123");
        assert_eq!(api["trace_id"], "trace-123");
        for field in ["retryable", "retry_after_ms", "recovery_hint"] {
            assert_eq!(api[field], row[field], "{code} {field}");
        }
        assert_eq!(row["retryable"], frame.retryable);
        assert_eq!(row["retry_after_ms"], json!(frame.retry_after_ms));
    }
    assert_eq!(seen.len(), 9);
    assert_eq!(registry.len(), seen.len());
    let contract = checklist();
    let mappings = contract["error_mapping"].as_array().unwrap();
    assert_eq!(mappings.len(), seen.len());
    for mapping in mappings {
        assert!(seen.remove(mapping["franken_node_error_code"].as_str().unwrap()));
        assert_eq!(mapping["response_schema"], "rfc7807");
    }
    assert!(seen.is_empty());
}

#[cfg(feature = "control-plane")]
#[test]
fn every_frozen_http_response_has_the_published_status_and_recovery() {
    use frankenengine_node::api::error::ProblemDetail;

    let registry = ErrorCodeRegistry::product().unwrap();
    let contract = checklist();
    let mappings = contract["error_mapping"].as_array().unwrap();
    for (code, status) in [
        ("FRANKEN_CAPABILITY_NOT_AVAILABLE", 503),
        ("FRANKEN_CAPABILITY_NOT_FOUND", 404),
        ("FRANKEN_CONNECTOR_LEASE_EXPIRED", 409),
        ("FRANKEN_EGRESS_TIMEOUT", 504),
        ("FRANKEN_PROTOCOL_AUTH_FAILED", 401),
        ("FRANKEN_PROTOCOL_AUTH_TIMEOUT", 504),
        ("FRANKEN_PROTOCOL_SEQUENCE_REGRESS", 409),
        ("FRANKEN_RUNTIME_INIT", 500),
        ("FRANKEN_SECURITY_KEY_COMPROMISED", 503),
    ] {
        let mapping = mappings
            .iter()
            .find(|row| row["franken_node_error_code"] == code)
            .unwrap();
        assert_eq!(mapping["http_status"], status, "{code}");
        let entry = registry.get(code).unwrap();
        let problem = ProblemDetail::from_registry_entry(
            entry,
            "request failed",
            "/v1/operator/status",
            "trace-123",
        );
        let encoded = problem.to_json().unwrap();
        let wire: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            serde_json::from_str::<ProblemDetail>(&encoded).unwrap(),
            problem
        );
        assert_eq!(wire["code"], code);
        let slug = code.to_ascii_lowercase().replace('_', "-");
        assert_eq!(wire["type"], format!("urn:franken-node:error:{slug}"));
        assert_eq!(wire["title"], entry.description);
        assert!(!entry.description.is_empty());
        assert_eq!(wire["status"], status, "{code}");
        assert_eq!(wire["detail"], "request failed");
        assert_eq!(wire["instance"], "/v1/operator/status");
        assert_eq!(wire["trace_id"], "trace-123");
        let recovery = &entry.recovery;
        if recovery.retryable {
            assert_eq!(wire["retryable"], true);
            assert_eq!(wire["retry_after_ms"], recovery.retry_after_ms.unwrap());
        } else {
            assert!(wire.get("retryable").is_none());
            assert!(wire.get("retry_after_ms").is_none());
        }
        if recovery.recovery_hint.is_empty() {
            assert!(wire.get("recovery_hint").is_none());
        } else {
            assert_eq!(wire["recovery_hint"], recovery.recovery_hint);
        }
    }
}

#[cfg(feature = "control-plane")]
#[test]
fn checklist_matches_every_registered_route_and_dispatched_catalog() {
    use frankenengine_node::api::service::http_server::dispatch_http_request;
    use frankenengine_node::api::service::{ServiceConfig, generate_endpoint_report};

    let report = generate_endpoint_report(&ServiceConfig::default());
    let registered: BTreeMap<_, _> = report
        .endpoints
        .iter()
        .map(|entry| (format!("{} {}", entry.method, entry.path), entry))
        .collect();
    assert_eq!(registered.len(), report.endpoints.len());
    assert_eq!(registered.len(), 26);
    let contract = checklist();
    let mut seen = BTreeSet::new();
    for group in contract["endpoint_groups"].as_array().unwrap() {
        for row in group["endpoints"].as_array().unwrap() {
            let route = row["endpoint"].as_str().unwrap();
            assert!(seen.insert(route), "duplicate {route}");
            let entry = registered[route];
            assert_eq!(group["group_name"], entry.group, "{route}");
            assert_eq!(row["auth_method"], entry.auth_method, "{route}");
            assert_eq!(row["policy_hook"], entry.policy_hook, "{route}");
            assert_eq!(row["lifecycle"], entry.lifecycle, "{route}");
            assert!(entry.trace_propagation, "{route}");
            assert_eq!(entry.conformance_status, "pass", "{route}");
        }
    }
    assert_eq!(seen.len(), registered.len());
    for (prefix, trace) in [("", "trace-1"), ("/api", "trace-2-\"\n")] {
        let path = format!("{prefix}/v1/catalog");
        let (status, mime, body) = dispatch_http_request("GET", &path, trace);
        assert_eq!(status, 200);
        assert_eq!(mime, "application/json");
        let catalog: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(catalog["endpoints"], json!(report.endpoints));
        assert_eq!(catalog["total_count"], registered.len());
        assert_eq!(catalog["trace_id"], trace);
        let health = if prefix.is_empty() {
            "/health"
        } else {
            "/api/v1/health"
        };
        let (status, mime, body) = dispatch_http_request("GET", health, trace);
        assert_eq!(status, 200);
        assert_eq!(mime, "application/json");
        let health: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["catalog_endpoint_count"], registered.len());
        assert_eq!(health["trace_id"], trace);
    }
}
