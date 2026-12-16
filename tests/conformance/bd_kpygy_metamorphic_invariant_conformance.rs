//! bd-kpygy checks the public report and the publication decision together.
//! The expected catalog comes from the connector contract (bd-1h6).

use frankenengine_node::conformance::connector_method_validator::{
    MethodDeclaration, MethodErrorCode, all_methods, required_methods, validate_contract,
};
use frankenengine_node::conformance::protocol_harness::{
    GateErrorCode, PolicyOverride, check_publication,
};
use std::collections::BTreeSet;

const ID: &str = "test-connector";
const NOW: &str = "2026-01-02T03:04:05Z";
const REQUIRED: [&str; 8] = [
    "handshake",
    "describe",
    "introspect",
    "capabilities",
    "configure",
    "invoke",
    "health",
    "shutdown",
];

fn declared(name: &str) -> MethodDeclaration {
    MethodDeclaration {
        name: name.into(),
        version: "1.0.0".into(),
        has_input_schema: true,
        has_output_schema: true,
    }
}

#[test]
fn bd_kpygy_metamorphic_invariants_coverage() {
    // ORDER-001/002 and IDEM-001. Exercise every subset, including the
    // complete, required-only, empty and optional-only contracts.
    let mut catalog = REQUIRED.to_vec();
    catalog.push("simulate");
    for mask in 0..(1_usize << catalog.len()) {
        let mut declarations: Vec<_> = catalog
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .map(|(_, name)| declared(name))
            .collect();
        let report = validate_contract(ID, &declarations);
        assert_eq!(report, validate_contract(ID, &declarations));
        declarations.reverse();
        assert_eq!(report, validate_contract(ID, &declarations), "mask {mask}");

        let skipped = usize::from(mask & (1 << REQUIRED.len()) == 0);
        let missing = catalog.len() - skipped - declarations.len();
        assert_eq!(report.methods.len(), 9);
        assert_eq!(report.summary.total_methods, 9);
        assert_eq!(report.summary.required_methods, 8);
        assert_eq!(report.summary.passing, declarations.len());
        assert_eq!(report.summary.failing, missing);
        assert_eq!(report.summary.skipped, skipped);
        assert_eq!(report.verdict, if missing == 0 { "PASS" } else { "FAIL" });
        let gate = check_publication(ID, &declarations, None, NOW);
        assert_eq!(gate.conformance_verdict, report.verdict);
        assert_eq!(
            gate.gate_decision,
            if missing == 0 { "ALLOW" } else { "BLOCK" }
        );
        assert!(!gate.override_applied);
    }
}

#[test]
fn bd_kpygy_name_format_coverage() {
    // SUBSET-001/002 and NAME-001/002/003.
    let required = required_methods();
    let all = all_methods();
    let req_set: BTreeSet<_> = required.iter().copied().collect();
    let all_set: BTreeSet<_> = all.iter().copied().collect();
    assert_eq!(required.len(), req_set.len());
    assert_eq!(all.len(), all_set.len());
    assert_eq!(req_set, BTreeSet::from(REQUIRED));
    assert!(req_set.is_subset(&all_set));
    assert_eq!(
        all_set.difference(&req_set).copied().collect::<Vec<_>>(),
        ["simulate"]
    );
    for name in all {
        let first = name.bytes().next().expect("nonempty method name");
        assert!(!first.is_ascii_digit());
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
        );
    }
}

#[test]
fn bd_kpygy_dedup_empty_handling_coverage() {
    // EMPTY-001/002. Every required method must have its own diagnostic.
    let empty = validate_contract(ID, &[]);
    assert_eq!(empty.verdict, "FAIL");
    assert_eq!(empty.summary.failing, 8);
    assert_eq!(empty.summary.skipped, 1);
    for method in empty.methods {
        if method.method == "simulate" {
            assert_eq!(method.status, "SKIP");
            assert!(method.errors.is_empty());
        } else {
            assert_eq!(method.status, "FAIL");
            assert_eq!(method.errors.len(), 1);
            assert_eq!(method.errors[0].code, MethodErrorCode::MethodMissing);
        }
    }

    // DEDUPE-001. Repeating an identical declaration, even among extension
    // methods, cannot change a row, diagnostic, version or count.
    let mut declarations = REQUIRED.map(declared).to_vec();
    let report = validate_contract(ID, &declarations);
    let mut extension = declared("custom");
    extension.has_input_schema = false;
    declarations.push(extension);
    declarations.extend(REQUIRED.map(declared));
    assert_eq!(report, validate_contract(ID, &declarations));
    assert_eq!(report.summary.passing, 8);
    assert_eq!(report.summary.skipped, 1);
    let unique: BTreeSet<_> = report.methods.iter().map(|m| &m.method).collect();
    assert_eq!(unique.len(), 9);
}

#[test]
fn bd_kpygy_full_conformance_suite() {
    // A passing last declaration must never hide an earlier violation.
    for name in REQUIRED.into_iter().chain(["simulate"]) {
        let mut valid = REQUIRED.map(declared).to_vec();
        valid.push(declared("simulate"));
        let mut wrong_version = declared(name);
        wrong_version.version = "2.0.0".into();
        let mut missing_input = declared(name);
        missing_input.has_input_schema = false;
        let mut missing_output = declared(name);
        missing_output.has_output_schema = false;
        let mut declarations = vec![wrong_version, missing_input, missing_output];
        declarations.extend(valid);

        let expected = validate_contract(ID, &declarations);
        assert_eq!(expected.verdict, "FAIL");
        assert_eq!(expected.summary.passing, 8);
        assert_eq!(expected.summary.failing, 1);
        let failed = expected
            .methods
            .iter()
            .find(|row| row.method == name)
            .expect("one row for each standard method");
        assert_eq!(failed.status, "FAIL");
        assert_eq!(failed.version_found.as_deref(), Some("2.0.0"));
        assert_eq!(failed.errors.len(), 2);
        assert_eq!(failed.errors[0].code, MethodErrorCode::VersionIncompatible);
        assert_eq!(failed.errors[1].code, MethodErrorCode::SchemaMismatch);
        assert!(failed.errors[1].message.contains("input and output"));
        for _ in 0..declarations.len() {
            declarations.rotate_left(1);
            assert_eq!(validate_contract(ID, &declarations), expected);
            let result = check_publication(ID, &declarations, None, NOW);
            assert_eq!(result.gate_decision, "BLOCK");
            assert_eq!(result.errors[0].code, GateErrorCode::PublicationBlocked);
        }

        let mut policy = PolicyOverride {
            override_id: "review-1".into(),
            connector_id: ID.into(),
            authorized_by: "reviewer".into(),
            reason: "Test a scoped decision for every reported violation".into(),
            expires_at: "2026-01-03T00:00:00Z".into(),
            scope: vec![format!("VERSION_INCOMPATIBLE:{name}")],
        };
        let partial = check_publication(ID, &declarations, Some(&policy), NOW);
        assert_eq!(partial.gate_decision, "BLOCK");
        assert_eq!(partial.errors[0].code, GateErrorCode::OverrideScopeMismatch);
        policy.scope.push(format!("SCHEMA_MISMATCH:{name}"));
        let covered = check_publication(ID, &declarations, Some(&policy), NOW);
        assert_eq!(covered.conformance_verdict, "FAIL");
        assert_eq!(covered.gate_decision, "ALLOW_OVERRIDE");
        assert!(covered.override_applied);
    }
}
