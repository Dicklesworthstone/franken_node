# Adjacent Substrate Policy Contract (`bd-2owx`)

This document is the authoritative substrate policy for Section 10.16. It defines when `franken_node` modules must use adjacent substrates, when they should use them by default, and when optional use is acceptable with explicit rationale.

Sidecar manifest (CI-consumable): `artifacts/10.16/adjacent_substrate_policy_manifest.json`

## Canonical Scope Table

| Substrate | Version Constraint | Integration Plane |
|---|---|---|
| `frankentui` | `^0.1.0` | `presentation` |
| `frankensqlite` | `^0.1.0` | `persistence` |
| `sqlmodel_rust` | `^0.1.0` | `model` |
| `fastapi_rust` | `^0.1.0` | `service` |

## Tier Semantics

- `mandatory`: module scope is expected to bind this substrate directly; absence is a policy defect unless waived.
- `should_use`: default integration tier; deviations require documented rationale and owner review.
- `optional`: integration is permitted but not required for compliance.

Classification mode is `first_match`:
- checker evaluates `mandatory_modules`, then `should_use_modules`, then `optional_modules`
- first matching pattern is the effective tier

## Required Module Families

At minimum, policy classification covers:
- `crates/franken-node/src/connector/`
- `crates/franken-node/src/conformance/`
- `crates/franken-node/src/control_plane/`
- `crates/franken-node/src/runtime/`
- `crates/franken-node/src/security/`
- `crates/franken-node/src/supply_chain/`
- `crates/franken-node/src/cli.rs`
- `crates/franken-node/src/config.rs`

The sidecar manifest explicitly enumerates the complete `crates/franken-node/src/**/*.rs` inventory (539 source files across 40 directories, including `api/`, `atc/`, `bin/`, `claims/`, `config/`, `crypto/`, `dgis/`, `encoding/`, `extensions/`, `federation/`, `migration/`, `observability/`, `ops/`, `perf/`, `policy/`, `registry/`, `remote/`, `repair/`, `replay/`, `sdk/`, `storage/`, `test_strategies/`, `testing/`, `tools/`, `vef/`, `verifier_economy/`, and top-level files).

### Prohibition On Blanket Catch-All Wildcards

- Blanket catch-all patterns such as `crates/franken-node/src/**` or `**` are **forbidden** in `optional_modules`.
- Every module family and top-level `.rs` file must be explicitly enumerated in `mandatory_modules`, `should_use_modules`, or `optional_modules` so any newly added unreviewed module family or top-level source file fails `SUBSTRATE_POLICY_MODULE_UNMAPPED` immediately.
- Every file-level tier in `artifacts/10.16/substrate_dependency_matrix.json` is reconciled with zero mismatches against `artifacts/10.16/adjacent_substrate_policy_manifest.json` (`bd-reality-20260923-26n9r.78`).

## Exceptions And Waivers

Exceptions are declared in manifest `exceptions[]` entries with explicit governance metadata:
- `module`
- `substrate`
- `owner`
- `basis`
- `reason`
- `waiver_required`
- `expiry` (RFC 3339 UTC timestamp)

Preserved approved exceptions (aligned with `artifacts/10.16/substrate_dependency_matrix.json`):

| Module Pattern | Substrate | Owner | Waiver Required | Expiry | Basis |
|---|---|---|---|---|---|
| `crates/franken-node/src/encoding/**` | `frankentui` | `platform-runtime` | `false` | `2027-06-30T00:00:00Z` | Deterministic codec internals do not own presentation, persistence, or service surfaces. |
| `crates/franken-node/src/conformance/**` | `fastapi_rust` | `verification-eng` | `false` | `2027-06-30T00:00:00Z` | Conformance harness modules execute in-process and do not expose public HTTP service endpoints. |
| `crates/franken-node/src/verifier_economy/**` | `frankensqlite` | `trust-verification` | `true` | `2027-06-30T00:00:00Z` | Verifier economy package remains model-first while durable SQLite persistence integration is staged under `bd-159q`. |
| `crates/franken-node/src/repair/**` | `fastapi_rust` | `storage-recovery` | `true` | `2027-06-30T00:00:00Z` | Repair orchestration logic is invoked via internal coordinators rather than public service routes under `bd-159q`. |

Waiver workflow reference: `bd-159q`.

Required waiver metadata fields:
- `risk_analysis`
- `scope`
- `owner_signoff`
- `expiry`

## Event Codes

- `SUBSTRATE_POLICY_LOADED` (info)
- `SUBSTRATE_POLICY_MODULE_UNMAPPED` (error)
- `SUBSTRATE_POLICY_SCHEMA_INVALID` (error)

## Machine-Readable Contract Block

<!-- POLICY_CONTRACT_START -->
{
  "policy_id": "bd-2owx-adjacent-substrate-policy",
  "schema_version": "1.0.0",
  "manifest_path": "artifacts/10.16/adjacent_substrate_policy_manifest.json",
  "classification_mode": "first_match",
  "waiver_reference_bead": "bd-159q",
  "waiver_required_metadata": [
    "risk_analysis",
    "scope",
    "owner_signoff",
    "expiry"
  ],
  "event_codes": [
    "SUBSTRATE_POLICY_LOADED",
    "SUBSTRATE_POLICY_MODULE_UNMAPPED",
    "SUBSTRATE_POLICY_SCHEMA_INVALID"
  ],
  "substrates": [
    {
      "name": "frankentui",
      "version": "^0.1.0",
      "plane": "presentation"
    },
    {
      "name": "frankensqlite",
      "version": "^0.1.0",
      "plane": "persistence"
    },
    {
      "name": "sqlmodel_rust",
      "version": "^0.1.0",
      "plane": "model"
    },
    {
      "name": "fastapi_rust",
      "version": "^0.1.0",
      "plane": "service"
    }
  ],
  "policy_hash": "sha256:15f2f907bf40c1a4f6e1197f6c638c1abaf2db494978df7915d2b9e1c152eb3a"
}
<!-- POLICY_CONTRACT_END -->
