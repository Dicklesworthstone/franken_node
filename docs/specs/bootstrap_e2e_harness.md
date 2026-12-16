# Bootstrap Foundation E2E Harness (bd-3k9t)

## Purpose

`tests/e2e/foundation_bootstrap_suite.sh` provides a deterministic foundation-level E2E harness for bootstrap workflows and structured evidence generation.

The first four stages check the registered run command and live help,
configuration profiles, initialization and doctor diagnostics. The next three
use Git repositories created locally by `SourceBootstrapFixture`.

| Stage | Expected result |
|---|---|
| `source_verify_clean` | Offline verification produces the same receipt and unchanged file digests. |
| `source_verify_missing_sibling` | Verification exits 1 before it can create a checkout or receipt. |
| `source_lockfile_drift` | The command succeeds and the guard exits 20, identifying modified, missing and new files. |

Each source stage runs one named integration test. The test process must exit
zero and report one successful case. A skipped case fails verification.

It emits machine-readable stage results, replay inputs, and structured JSONL logs under:

- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_log.jsonl`
- `artifacts/section_bootstrap/bd-3k9t/stage_results.jsonl`
- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_summary.json`
- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_bundle.json`
- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_summary.md`

## Structured Event Codes

- `FB-E2E-001` suite start
- `FB-E2E-010` stage start
- `FB-E2E-020` stage completion
- `FB-E2E-099` suite verdict

Each event includes `trace_id`, `stage`, `category`, `status`, and command details for replay triage.

## Deterministic Stage Contract

- Stage list is fixed-order and stable.
- Stage pass/fail is deterministic by `(expected_exit, expected_pattern)`.
- Coverage must include at least one stage in each class:
  - `clean`
  - `degraded`
  - `drifted`

## Replay Inputs

The verifier checks the SHA-256 digest of every replay file in the bundle.
The profile snapshot captures public fields from the actual
`init --no-state --json` response and the order of its merge decisions.

- `artifacts/section_bootstrap/bd-n9r/resolved_config_snapshot.json`
- `artifacts/section_bootstrap/bd-32e/init_snapshots.json`
- `artifacts/section_bootstrap/bd-1pk/doctor_checks_matrix.json`
- `config/franken_node.profile_examples.toml`
- `scripts/bootstrap_source.sh`
- `scripts/lockfile_drift_guard.py`
- `tests/test_source_bootstrap.py`
- `tests/test_transplant_lockfile_scripts.py`

## CI Integration Note

Add this gate to bootstrap pipelines:

```bash
FRANKEN_NODE_BIN="$PWD/target/release-perf/franken-node" tests/e2e/foundation_bootstrap_suite.sh
python3 scripts/check_foundation_e2e_bundle.py --json
```

Pipeline behavior:

- Fail build if either command exits non-zero.
- Persist `artifacts/section_bootstrap/bd-3k9t/` as CI artifact payload.
- Use `foundation_e2e_bundle.json` as the machine-readable gate contract for downstream bootstrap verification (`bd-3ohj`).
