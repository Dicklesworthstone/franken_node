# Adjacent Substrate Dependency Map (`bd-28ld` / `bd-reality-20260923-26n9r.78`)

This document defines where adjacent substrates (`frankentui`, `frankensqlite`, `sqlmodel_rust`, `fastapi_rust`) and `asupersync::Cx` lifecycles are bound across the complete `crates/franken-node/src` inventory.

Integration type meanings:
- `mandatory`: required for this module family or live runtime adapter to satisfy Section 10.16 constraints.
- `should_use`: preferred default integration plane; deviations require documented review or approved exception.
- `optional`: permitted when a module exposes that plane without mandating direct binding (blanket 4-plane optional rows and `"auto-filled"` placeholders are forbidden).

Authoritative machine-readable artifacts:
- File- and directory-level matrix: `artifacts/10.16/substrate_dependency_matrix.json`
- Policy contract manifest: `artifacts/10.16/adjacent_substrate_policy_manifest.json`
- Policy narrative: `docs/architecture/adjacent_substrate_policy.md`

The matrix covers **100% of discovered paths** under `crates/franken-node/src` (**579 paths**: **40 directories** + **539 `*.rs` files**), including `bin/`, `testing/`, `test_strategies/`, `insta` snapshot directories, and all `#[cfg(feature = "...")]` / `#[cfg(test)]` surfaces. Every file-level classification is reconciled with zero mismatches against `artifacts/10.16/adjacent_substrate_policy_manifest.json`.

## Reconciled Coverage Summary & Digest

- `module_root`: `crates/franken-node/src`
- `module_count`: `579` (`40` directories, `539` `*.rs` files)
- `unmapped_modules`: `0`
- `stale_entries`: `0`
- `auto_filled_count`: `0`
- `blanket_4_optional_count`: `0`
- Plane / substrate bindings across matrix entries:
  - `presentation` (`frankentui`): `42`
  - `persistence` (`frankensqlite`): `255`
  - `model` (`sqlmodel_rust`): `468`
  - `service` (`fastapi_rust`): `198`
- Active `asupersync::Cx` lifecycle paths (`6`):
  - `crates/franken-node/src`
  - `crates/franken-node/src/control_plane`
  - `crates/franken-node/src/control_plane/fleet_http_server.rs`
  - `crates/franken-node/src/control_plane/fleet_policy_rollout.rs`
  - `crates/franken-node/src/control_plane/fleet_transport.rs`
  - `crates/franken-node/src/main.rs`
- `map_digest`: `sha256:210baf4594d4fb7319b937cc42ffd6a233f8e03d6dc087ea9312cd29771921bf`

## Complete Directory And Top-Level Module Map (All 40 Directories + 10 Top-Level Files)

| Module Path | Kind | `cfg` Gate | `Cx` Lifecycle | Disposition | Substrates & Tiers |
|---|---|---|---|---|---|
| `crates/franken-node/src` | directory | `default` | `active_cx_lifecycle` | `plane_adapter_consumer` | `frankentui:should_use`, `frankensqlite:should_use`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/api` | directory | `#[cfg(feature = "control-plane")]` | `sync_domain_logic` | `plane_adapter_consumer` | `fastapi_rust:mandatory`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/atc` | directory | `#[cfg(any(test, feature = "advanced-features"))]` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/bin` | directory | `[[bin]]` targets (`default` / `test-support` / `advanced-features`) | `sync_cli_boundary` | `bin_entrypoint` | none (see `collect_production_metrics.rs`: `sqlmodel_rust:should_use`, `frankentui:optional`) |
| `crates/franken-node/src/capacity_defaults.rs` | file | `default` | `sync_domain_logic` | `internal_pure_no_substrate` | none |
| `crates/franken-node/src/claims` | directory | `#[cfg(feature = "advanced-features")]` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/cli.rs` | file | `default` | `sync_domain_logic` | `plane_adapter_consumer` | `frankentui:mandatory`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/config` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:mandatory` |
| `crates/franken-node/src/config.rs` | file | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:mandatory` |
| `crates/franken-node/src/conformance` | directory | `#[cfg(feature = "advanced-features")]` | `sync_domain_logic` | `approved_exception` | none (`fastapi_rust` exception, `verification-eng`, expires `2027-06-30T00:00:00Z`) |
| `crates/franken-node/src/connector` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:mandatory`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/control_plane` | directory | `default` | `active_cx_lifecycle` | `domain_plane_contract` | `frankensqlite:mandatory`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` (`fleet_http_server.rs`: `fastapi_rust:mandatory`) |
| `crates/franken-node/src/crypto` | directory | `default` | `sync_domain_logic` | `internal_pure_no_substrate` | none |
| `crates/franken-node/src/dgis` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/encoding` | directory | `#[cfg(feature = "advanced-features")]` | `sync_domain_logic` | `approved_exception` | none (`frankentui` exception, `platform-runtime`, expires `2027-06-30T00:00:00Z`) |
| `crates/franken-node/src/extensions` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/federation` | directory | `#[cfg(feature = "advanced-features")]` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/lib.rs` | file | `default` | `sync_domain_logic` | `internal_pure_no_substrate` | none |
| `crates/franken-node/src/main.rs` | file | `[[bin]] default` | `active_cx_lifecycle` | `direct_substrate_binding` | `frankentui:should_use`, `frankensqlite:should_use`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/migration` | directory | `default` | `sync_domain_logic` | `plane_adapter_consumer` | `frankensqlite:should_use`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/observability` | directory | `default` | `sync_domain_logic` | `plane_adapter_consumer` | `frankensqlite:mandatory`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/operator_json_contracts.rs` | file | `default` | `sync_cli_boundary` | `domain_plane_contract` | `sqlmodel_rust:should_use`, `frankentui:should_use` |
| `crates/franken-node/src/ops` | directory | `default` | `sync_domain_logic` | `plane_adapter_consumer` | `frankensqlite:should_use`, `sqlmodel_rust:should_use` (durable stores `evidence_index.rs`, `native_session_inventory.rs`, `native_session_journal.rs`, `telemetry_bridge.rs`: `frankensqlite:mandatory`) |
| `crates/franken-node/src/perf` | directory | `#[cfg(feature = "advanced-features")]` | `sync_domain_logic` | `internal_pure_no_substrate` | none |
| `crates/franken-node/src/policy` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:mandatory`, `fastapi_rust:should_use` |
| `crates/franken-node/src/product_cli.rs` | file | `default` | `sync_cli_boundary` | `domain_plane_contract` | `frankentui:should_use` |
| `crates/franken-node/src/registry` | directory | `#[cfg(feature = "admin-tools")]` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:should_use`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/registry/snapshots` | directory | `#[cfg(test)]` (insta snapshots) | `test_or_conformance_harness` | `test_or_conformance_harness` | none |
| `crates/franken-node/src/remote` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:should_use`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/repair` | directory | `#[cfg(feature = "advanced-features")]` | `sync_domain_logic` | `approved_exception` | `sqlmodel_rust:should_use` (`fastapi_rust` exception, `storage-recovery`, `waiver_required=true`, expires `2027-06-30T00:00:00Z`) |
| `crates/franken-node/src/replay` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:should_use`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/runtime` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:should_use`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/runtime/speculation` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:should_use`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/schema_versions.rs` | file | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:mandatory` |
| `crates/franken-node/src/schema_versions_byte_layout_golden.rs` | file | `#[cfg(test)]` | `test_or_conformance_harness` | `test_or_conformance_harness` | none |
| `crates/franken-node/src/sdk` | directory | `#[cfg(feature = "verifier-tools")]` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/security` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/security/bpet` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/security/conformal` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/security/dgis` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` |
| `crates/franken-node/src/security/ssrf_policy` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use`, `fastapi_rust:should_use` |
| `crates/franken-node/src/storage` | directory | `default` | `sync_domain_logic` | `plane_adapter_consumer` | `frankensqlite:mandatory`, `sqlmodel_rust:should_use` (`models.rs`: `sqlmodel_rust:mandatory`) |
| `crates/franken-node/src/supply_chain` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `frankensqlite:should_use`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` (`trust_card_registry_store.rs`: `frankensqlite:mandatory`) |
| `crates/franken-node/src/supply_chain/snapshots` | directory | `#[cfg(test)]` (insta snapshots) | `test_or_conformance_harness` | `test_or_conformance_harness` | none |
| `crates/franken-node/src/test_strategies` | directory | `default` | `test_or_conformance_harness` | `test_or_conformance_harness` | none |
| `crates/franken-node/src/testing` | directory | `#[cfg(any(test, feature = "test-support"))]` | `test_or_conformance_harness` | `test_or_conformance_harness` | none |
| `crates/franken-node/src/tools` | directory | `default` | `sync_domain_logic` | `plane_adapter_consumer` | `frankensqlite:should_use`, `sqlmodel_rust:should_use`, `fastapi_rust:should_use` (`operator_screens.rs`: `frankentui:mandatory`) |
| `crates/franken-node/src/trust_observe_cli.rs` | file | `default` | `sync_cli_boundary` | `domain_plane_contract` | `frankentui:should_use`, `sqlmodel_rust:should_use` |
| `crates/franken-node/src/vef` | directory | `default` | `sync_domain_logic` | `domain_plane_contract` | `sqlmodel_rust:should_use` (`evidence_capsule.rs`, `receipt_chain.rs`, `verification_state.rs`: `frankensqlite:should_use`) |
| `crates/franken-node/src/verifier_economy` | directory | `#[cfg(feature = "verifier-tools")]` | `sync_domain_logic` | `approved_exception` | `sqlmodel_rust:should_use`, `fastapi_rust:should_use` (`frankensqlite` exception, `trust-verification`, `waiver_required=true`, expires `2027-06-30T00:00:00Z`) |

## Live Direct-Binding Consumers Per Plane

| Plane | Substrate | Primary Live Runtime Consumers |
|---|---|---|
| Presentation | `frankentui` | `tools/operator_screens.rs` (`doctor --screen`, `fleet status --screen`), `cli.rs`, `main.rs`, `operator_json_contracts.rs` |
| Persistence | `frankensqlite` | `storage/frankensqlite_adapter.rs`, `control_plane/fleet_transport_durable.rs`, `observability/evidence_ledger.rs`, `supply_chain/trust_card_registry_store.rs`, `ops/evidence_index.rs`, `ops/native_session_journal.rs`, `ops/native_session_inventory.rs`, `ops/telemetry_bridge.rs` |
| Model | `sqlmodel_rust` | `storage/models.rs`, `config.rs`, `config/timeouts.rs`, `schema_versions.rs`, `connector/schema_migration.rs`, `policy/**` |
| Service | `fastapi_rust` + `asupersync::Cx` | `control_plane/fleet_http_server.rs` (`franken-node fleet serve`), `control_plane/fleet_transport.rs`, `control_plane/fleet_policy_rollout.rs`, `api/**`, `main.rs` |

## Approved Exceptions (Preserved With Owner, Basis, And Expiry)

| Module Scope | Substrate | Owner | Waiver Required | Expiry | Basis |
|---|---|---|---|---|---|
| `crates/franken-node/src/encoding/**` | `frankentui` | `platform-runtime` | `false` | `2027-06-30T00:00:00Z` | Deterministic codec internals (canonical serializer, framing, CBOR/base64 helpers) do not own presentation, persistence, or service surfaces. |
| `crates/franken-node/src/conformance/**` | `fastapi_rust` | `verification-eng` | `false` | `2027-06-30T00:00:00Z` | Conformance harness modules execute in-process to validate runtime/storage/connector invariants and do not expose public HTTP service endpoints. |
| `crates/franken-node/src/verifier_economy/**` | `frankensqlite` | `trust-verification` | `true` | `2027-06-30T00:00:00Z` | Verifier economy package remains model-first while durable SQLite persistence integration is staged under `bd-159q`. |
| `crates/franken-node/src/repair/**` | `fastapi_rust` | `storage-recovery` | `true` | `2027-06-30T00:00:00Z` | Repair orchestration logic is invoked through internal control-plane/storage coordinators rather than public service routes under `bd-159q`. |

## Plane Diagram

```mermaid
flowchart LR
    P["presentation plane (frankentui)"]
    R["persistence plane (frankensqlite)"]
    M["model plane (sqlmodel_rust)"]
    S["service plane (fastapi_rust + asupersync Cx)"]

    CLI["main.rs + cli.rs + tools/operator_screens.rs"]
    API["api/ + control_plane/fleet_http_server.rs"]
    STOR["storage/ + observability/"]
    CONN["connector/ + control_plane/"]
    CFG["config.rs + config/ + schema_versions.rs + policy/"]
    OPS["ops/ + migration/ + replay/ + registry/ + runtime/"]
    SEC["security/ + supply_chain/ + remote/ + federation/ + sdk/"]
    MODEL["dgis/ + vef/ + claims/ + atc/ + extensions/"]
    EXC["Approved Exceptions: encoding/ + conformance/ + repair/ + verifier_economy/"]
    PURE["Internal Pure / Harnesses: crypto/ + perf/ + bin/ + testing/ + test_strategies/"]

    CLI --> P
    CLI --> M
    API --> S
    API --> M
    STOR --> R
    STOR --> M
    CONN --> R
    CONN --> M
    CONN --> S
    CFG --> M
    OPS --> R
    OPS --> M
    SEC --> M
    SEC --> S
    MODEL --> M
    EXC --> M
    PURE --> PURE
```

## Enforcement

Validation is automated by:
- `scripts/check_substrate_dependency_map.py` (with `--json`, `--jsonl-out`, `--self-test`)
- `scripts/check_adjacent_substrate_policy.py` (with `--json`, `--self-test`)
- `scripts/check_substrate_gate.py`
- `scripts/check_waiver_workflow.py`
- `scripts/check_cross_substrate_e2e.py`
- `tests/test_check_substrate_dependency_map.py`
- `tests/test_check_adjacent_substrate_policy.py`

The checkers fail closed if:
- any `*.rs` file or subdirectory under `crates/franken-node/src` is missing from the matrix or policy manifest
- any stale or duplicate path exists in the matrix
- any plane coverage drops to zero
- `unmapped_modules`, `coverage_summary`, or `map_digest` diverges from computed results
- any entry uses `"auto-filled"` or blank justification or assigns blanket `optional` across all 4 substrates
- `adjacent_substrate_policy_manifest.json` uses a blanket `"crates/franken-node/src/**"` / `"**"` catch-all in `optional_modules` or omits exception `owner`/`basis`/`expiry`
