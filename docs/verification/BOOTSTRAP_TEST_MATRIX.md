# Bootstrap Foundation Test Matrix

**Owner bead:** bd-jvzc
**Dependents:** bd-3k9t (foundation e2e scripts)
**Matrix version:** 1.0

## Purpose

Defines the complete test matrix for bootstrap capabilities (CLI, configuration,
source integrity, operator diagnostics) with deterministic fixture contracts.
Each test family maps to an owning bead and is consumed by the bootstrap verification gate.

## Test Families

### TF-CLI: CLI Bootstrap

**Owning beads:** bd-2lb (clap surface), bd-n9r (config system)

| ID | Scenario | Path type | Input fixture | Expected output | Seed |
|---|---|---|---|---|---|
| TF-CLI-001 | `franken-node --version` | Happy | none | version string on stdout, exit 0 | — |
| TF-CLI-002 | `franken-node --help` | Happy | none | usage text on stdout, exit 0 | — |
| TF-CLI-003 | `franken-node unknown-subcommand` | Error | none | error message on stderr, exit 2 | — |
| TF-CLI-004 | `franken-node --config missing.toml` | Error | `cli/missing_config.toml` (absent) | config-not-found error, exit 1 | — |
| TF-CLI-005 | `franken-node` (no args, no config) | Edge | none | default behavior or help, exit 0 | — |
| TF-CLI-006 | `franken-node --config valid.toml` | Happy | `cli/valid_config.toml` | config loaded successfully, exit 0 | — |
| TF-CLI-007 | `franken-node --config malformed.toml` | Adversarial | `cli/malformed_config.toml` | parse error with line number, exit 1 | — |

### TF-CONFIG: Configuration Resolution

**Owning beads:** bd-n9r (config system)

| ID | Scenario | Path type | Input fixture | Expected output | Seed |
|---|---|---|---|---|---|
| TF-CONFIG-001 | Default config resolution | Happy | none (uses built-in defaults) | default profile active | — |
| TF-CONFIG-002 | Profile override via env var | Happy | `config/env_override.env` | env profile values override defaults | — |
| TF-CONFIG-003 | Profile override via CLI flag | Happy | `config/base.toml` + `--profile legacy-risky` | legacy-risky profile merged over base | — |
| TF-CONFIG-004 | Precedence: CLI > env > file > default | Edge | `config/precedence_stack/` | CLI value wins | — |
| TF-CONFIG-005 | Unknown profile name | Error | `config/base.toml` + `--profile nonexistent` | profile-not-found error | — |
| TF-CONFIG-006 | Empty config file | Edge | `config/empty.toml` | defaults used, no crash | — |
| TF-CONFIG-007 | Config with extra unknown keys | Edge | `config/extra_keys.toml` | warning on stderr, valid keys parsed | — |
| TF-CONFIG-008 | Config with type mismatch | Adversarial | `config/type_mismatch.toml` | type error with field path | — |

### TF-SOURCE — Source checkout and lockfile integrity

Beads `bd-3k9t` and `bd-reality-20260923-26n9r.105` cover the source checks. The JSON matrix names each executable test. They use local Git repositories with a selected commit and a newer tip.

| ID | Scenario | Expected output |
|---|---|---|
| TF-SOURCE-001 | Materialize all required siblings | Each checkout uses the selected revision |
| TF-SOURCE-002 | Existing checkout at a different revision | Refusal leaves repositories intact |
| TF-SOURCE-003 | Missing Cargo manifest | Refusal without a receipt |
| TF-SOURCE-004 | Missing or duplicate lock entries | Refusal before checkout |
| TF-SOURCE-005 | Verify unchanged inputs | Identical receipts and no drift |
| TF-SOURCE-006 | Modify a lock and move the receipt | Guard exits 20 with modified, deleted and created entries |
| TF-SOURCE-007 | Verify offline with unreachable remotes | Unchanged inputs and identical receipt |
| TF-SOURCE-008 | Repeat checkout and verification | Byte-identical v1 identity over the original lock bytes |
| TF-SOURCE-009 | Verify without the engine checkout | Exit 1 without a receipt or a new checkout |

### TF-DIAG: Operator Diagnostics

**Owning beads:** bd-2a3 (workspace checks)

| ID | Scenario | Path type | Input fixture | Expected output | Seed |
|---|---|---|---|---|---|
| TF-DIAG-001 | Workspace health check pass | Happy | valid Cargo.toml workspace | all checks green | — |
| TF-DIAG-002 | Missing Cargo.toml | Error | absent workspace | clear error message | — |
| TF-DIAG-003 | Rust toolchain check | Happy | nightly toolchain installed | toolchain version reported | — |
| TF-DIAG-004 | rch connectivity check | Happy | rch daemon running | rch status green | — |
| TF-DIAG-005 | rch not available | Edge | rch daemon stopped | clear degraded-mode warning | — |

## Fixture Contract

### Deterministic rules

1. All fixtures use fixed seeds where randomness is involved.
2. No system clock dependency — timestamps are injected via fixtures.
3. File paths in fixtures use relative paths from the fixture root.
4. Expected outputs are byte-exact JSON (pretty-printed, sorted keys).

### Fixture directory layout

```
tests/fixtures/bootstrap/
  cli/
    valid_config.toml
    malformed_config.toml
  config/
    base.toml
    env_override.env
    empty.toml
    extra_keys.toml
    type_mismatch.toml
    precedence_stack/
  diag/
    (uses live workspace state, no fixtures needed)
```

### Replay instructions

```bash
# Check matrix structure and exercise the source test family.
python3 scripts/validate_bootstrap_test_matrix.py --json
python3 -m unittest tests.test_source_bootstrap.SourceBootstrapTests tests.test_transplant_lockfile_scripts.SourceLockfileTests

# Exercise the product harness with an existing build.
FRANKEN_NODE_BIN="$PWD/target/release-perf/franken-node" tests/e2e/foundation_bootstrap_suite.sh
python3 scripts/check_foundation_e2e_bundle.py --json
```

## Gate Consumption

The bootstrap verification gate (bd-3ohj) checks the required test family IDs,
the fixture contract, the stage order and the saved evidence. Run the tests
before the gate. The `--write` flag publishes its report to
`artifacts/bootstrap/bootstrap/gate_verdict/bd-3ohj_bootstrap_gate.json`.
