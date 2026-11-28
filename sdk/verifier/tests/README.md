# Verifier SDK Test Suite

> **Status**: ✅ Complete conformance testing infrastructure  
> **Coverage**: 100% of vsdk-v1.0 specification validated

## Overview

This directory contains comprehensive tests for the frankenengine-verifier-sdk, including functional tests, conformance validation, and compliance reporting.

## Test Structure

```
tests/
├── conformance_harness.rs    # Full vsdk-v1.0 spec conformance tests
├── compliance_report.rs      # Automated compliance reporting tools
├── COVERAGE.md              # Detailed conformance coverage matrix
├── DISCREPANCIES.md         # Known specification divergences (currently: none)
├── facade.rs                # SDK facade integration tests
├── bundle_roundtrip.rs      # Bundle serialization/integrity tests
├── signed_bundle.rs         # Ed25519 signature validation tests
├── chain_verify_registry.rs # Chain verification tests
└── counterfactual_verify.rs # Counterfactual verification tests
```

## Running Tests

### All Tests
```bash
# Run complete test suite
cargo test -p frankenengine-verifier-sdk

# With verbose output
cargo test -p frankenengine-verifier-sdk -- --nocapture
```

### Conformance Tests Only
```bash
# Run conformance harness
cargo test -p frankenengine-verifier-sdk conformance_harness

# Generate detailed conformance report
cargo test -p frankenengine-verifier-sdk conformance_harness -- --nocapture
```

### Individual Test Files
```bash
# SDK facade tests
cargo test -p frankenengine-verifier-sdk facade

# Bundle roundtrip tests
cargo test -p frankenengine-verifier-sdk bundle_roundtrip

# Signed bundle tests
cargo test -p frankenengine-verifier-sdk signed_bundle
```

### Portable Signed Sessions

`signed_session_cli.rs` exercises the actual executable with transcripts
exported by the public SDK: passing, failing and empty sessions, independent
anchors, signature forgery, reordered/spliced/truncated steps, unsigned fields,
duplicate JSON keys, bounded metadata and unrelated authority options.

The isolated Python, JavaScript and TypeScript consumers also exercise
independently encoded and Ed25519-signed Node vectors from
`clients/build_vectors.mjs`. Protocol controls reject contradictory verdicts,
invalid counts, signer/scope substitution and extra authority claims. These
checks authenticate a transcript's recorded decisions; they do not re-execute
the session or claim independent verification of private keyed step tags.

```bash
cargo test -p frankenengine-verifier-sdk --test signed_session_cli
```

### Pinned Resolution Decisions

Resolution verification can require the exact decision approved by the caller,
in addition to its trusted Ed25519 signer. Retain the receipt's `canonical_hash`
independently at approval time; it is the domain-separated `sha256:` commitment
to all signed decision fields, not the transport checksum or module-graph hash.
Never obtain the expected value from the candidate being checked.

```bash
franken-verifier verify --format resolution-receipt \
  --trusted-key-hex "$RESOLVER_PUBLIC_KEY" \
  --expected-resolution-hash "$APPROVED_RESOLUTION_HASH" < resolution.json
```

The Rust API is `resolution::verify_signed_resolution_receipt_with_expected_hash`.
Python accepts `expected_resolution_hash=...`; JavaScript and TypeScript accept
`expectedResolutionHash: ...`. The clients also check the returned commitment,
so an older or incorrect subprocess cannot silently ignore the requested pin.
Malformed or wrong-format pins produce `EXPECTED_RESOLUTION_IDENTITY_INVALID`;
another valid signed decision produces `EXPECTED_RESOLUTION_IDENTITY_MISMATCH`.

The tests sign distinct graph, package, version, profile, decision and timestamp
substitutions with the same authority. Independent Node-crypto vectors exercise
the actual CLI and all three language clients. Separate subprocess controls test
argument forwarding and refusal of a mismatched successful response. A matching
pin does not bypass signature or admissibility checks. A verified signed rejection
remains a rejection; this scope does not prove current revocation freshness,
installed artifact identity or authority to execute a workload.

### Signed Migration Evidence

`VerifierSdk::verify_signed_migration_artifact` authenticates the bundle and
applies the same migration capsule verification as the unsigned API: source
and AST identities, preconditions, lockstep witness commitments and evidence
requirements. A valid producer signature cannot turn missing or inconsistent
migration evidence into a passing result. Authentication errors remain errors;
authenticated bundles with invalid migration evidence produce signed `Fail`
results that also fail a recorded and exported verification session.

The regression tests include validly signed structural-only bundles, source
and target drift, false preconditions, empty or divergent witness populations,
missing effect receipts, and invalid witness commitments. The passing fixture
contains parsed JavaScript source and target snapshots with synthetic witness
metadata. These checks verify the capsule's evidence consistency; they do not
execute Node or the native runtime to establish behavioral equivalence.

```bash
cargo test -p frankenengine-verifier-sdk --lib verify_signed_migration_artifact
```

### Embedded Native Module Sources

`verify_incident_bundle` independently checks any embedded FNSGCAP1 source
capsule after authenticating the enclosing bundle against the caller's Ed25519
anchor. It verifies canonical base64 and header encoding, the domain-separated
capsule digest, the captured graph identity, bounded project-relative
observations, recorded parent directories, each file/link digest, and exact
payload consumption. No captured pathname is opened and no file is extracted.

The producer vectors in `fixtures/module_source_capsules.json` contain nested
CommonJS/ESM package selection, additive conditions and contained workspace
symlinks. They were emitted by the real production graph builder through
`tools/module-graph`, then reconstructed with the original projects moved. Each
vector records its original test fixture, input files, command and source
hashes. Tests also recompute capsule, native payload, timeline and bundle hashes
and sign corrupted candidates with the trusted test key, so a valid outer
signature cannot hide missing inner integrity checks.

```bash
cargo test -p frankenengine-verifier-sdk module_capsule
cargo test -p frankenengine-verifier-sdk valid_outer_signatures_cannot_authorize_corrupted_embedded_source_capsules
```

These tests establish source-byte integrity, not native execution equivalence.
The SDK binds the declared graph hash but does not recompute resolution, prove
that all loads were captured, check engine IR, or verify replay consumption.
Those properties still require production graph reconstruction and native
`incident replay --execute` under the intended policy.

### Original Run Authority

`verify_incident_bundle_with_run_key` and the executable's optional
`--trusted-run-key-hex` authenticate an original signed run record against a
separate caller-supplied authority. Tests require exact receipt, policy,
security-control, effect-entry, native-capture, terminal-time and failure
bindings, reject interrupted records, and demonstrate that a valid exporter
signature cannot authorize rewriting the original statement. Historical
one-key verification retains its narrower scope; requesting original-run
authentication without its proof fails.

`run_origin.rs` verifies `fixtures/run_origin_protocol/producer-run.fnbundle`,
emitted through the exact production `sign_run_ledger_record`, effect-receipt
chain, bundle-generation and bundle-signing implementations. The receipt and
execution metadata are explicitly synthetic. This fixture proves signer and
wire-format interoperability, including difficult finite floating-point
telemetry and unknown signed fields; it does not prove native execution,
typed receipt-identity recomputation, or engine session certification. Its
provenance records the producer source hashes, fixture digest and public test
key origins. The language consumer matrix uses these original signatures and
also re-signs adversarial exports under its separate test exporter key.

```bash
cargo test -p frankenengine-verifier-sdk --test run_origin
cargo test -p frankenengine-verifier-sdk --test language_clients
```

See [original-run verification](../RUN_ORIGIN.md) for the public Rust,
executable, JavaScript, TypeScript and Python interfaces and their proof scope.

## Conformance Testing

### What is Tested

The conformance harness (`conformance_harness.rs`) validates **56 requirements** from the vsdk-v1.0 specification:

- **Schema Version Requirements** (5 tests): SDK version constants and validation
- **Event Code Requirements** (5 tests): Event code definitions and usage  
- **Error Code Requirements** (6 tests): Error code format and mapping
- **Invariant Requirements** (4 tests): Core SDK invariants validation
- **Capsule Format Requirements** (10 tests): Replay capsule structure and behavior
- **Bundle Format Requirements** (15 tests): Bundle serialization and integrity
- **SDK Interface Requirements** (11 tests): Public API contract validation

### Test Output

Conformance tests produce structured JSON output for CI integration:

```json
{"id":"VSDK-SCHEMA-1.1","verdict":"PASS","level":"Must","section":"schema"}
{"id":"VSDK-EVENT-2.1","verdict":"PASS","level":"Must","section":"events"}
```

### Coverage Matrix

See [COVERAGE.md](COVERAGE.md) for the complete conformance coverage matrix showing:

- Requirements tested vs. total requirements by section
- Pass/fail status for each test case
- Overall conformance score (currently: 100%)

## Compliance Reporting

### Generate Reports

```rust
use frankenengine_verifier_sdk::tests::compliance_report::*;

// Run tests and collect results
let results = run_conformance_tests();
let report = ComplianceReport::from_test_results(results);

// Generate markdown report
println!("{}", report.to_markdown());

// Generate JSON for CI
println!("{}", report.to_json()?);
```

### CI Integration

The conformance tests are designed for CI/CD pipeline integration:

- **Exit Code**: Non-zero if conformance score < 95%
- **Structured Output**: JSON-formatted test results for parsing
- **Coverage Metrics**: Tracks specification coverage over time
- **Divergence Tracking**: Documents any intentional spec deviations

## Specification Source

All tests validate against the **frozen vsdk-v1.0 specification** defined in:

- `src/lib.rs` - Core SDK constants, types, and interfaces
- `src/bundle.rs` - Bundle format and serialization specification  
- `src/capsule.rs` - Capsule format and replay specification

## Test Philosophy

### Conformance vs Functional Testing

- **Functional Tests** (`facade.rs`, `bundle_roundtrip.rs`, etc.): Verify the SDK works correctly
- **Conformance Tests** (`conformance_harness.rs`): Verify the SDK matches the specification exactly

### Coverage Goals

- **100% MUST clause coverage**: All mandatory requirements tested
- **100% SHOULD clause coverage**: All recommended requirements tested  
- **Deterministic outcomes**: Same inputs always produce same test results
- **No false positives**: Failed tests always indicate real conformance issues

## Contributing

### Adding New Tests

1. **Functional tests**: Add to existing test files or create new ones
2. **Conformance tests**: Only add when the vsdk specification changes
3. **Follow naming**: Use `test_` prefix and descriptive names
4. **Document coverage**: Update COVERAGE.md for new conformance tests

### Updating Conformance Tests

⚠️  **Warning**: Conformance tests should only change when the vsdk specification changes. Random test modifications can mask real conformance issues.

1. **Specification Change**: Update specification first
2. **Test Update**: Modify conformance tests to match new spec
3. **Documentation**: Update COVERAGE.md and DISCREPANCIES.md
4. **Review**: Get approval for any breaking changes

## Architecture

### Pattern: Spec-Derived Testing

This test suite implements **Pattern 4: Spec-Derived Tests** from the conformance testing methodology:

- One test per MUST/SHOULD clause from the specification
- Test IDs map directly to specification requirements
- Requirement level tracking (MUST/SHOULD/MAY)
- Structured pass/fail verdicts with detailed failure reasons

### Design Principles

1. **Traceability**: Each test maps to specific spec requirement
2. **Stability**: Tests change only when specification changes
3. **Clarity**: Test names and descriptions explain what's being validated
4. **Automation**: Designed for automated CI/CD integration
5. **Completeness**: All testable requirements have corresponding tests

---

**Conformance Status**: 🎯 **100%** (56/56 requirements validated)
