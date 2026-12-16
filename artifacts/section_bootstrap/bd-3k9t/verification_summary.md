# bd-3k9t Verification Summary

## Foundation run on 16 December 2026

The old harness passed four stages and failed two with exit 127 because the
vendored snapshot tools were retired. The new harness passed five clean,
one degraded and one drifted stage. The 12:59 UTC rerun used the RCH-built
`de4b8fc36` binary for run help, profile resolution and doctor. The three
source checks used real local Git inputs. Of eight replay inputs, only
`tests/test_transplant_lockfile_scripts.py` changed since the previous run.
The verifier rejected the old bundle against that file before the rerun.

The verifier passed 16 checks, its optimized Python self-test and nine
unit tests. With the executable absent, three of seven stages failed.
The verifier rejected that run on five checks.

## Original offloaded Cargo results from February 2026
- `cargo fmt --check`: exit `1`
- `cargo check --all-targets`: exit `101`
- `cargo clippy --all-targets -- -D warnings`: exit `101`

These cargo failures are baseline workspace issues outside `bd-3k9t` scope and are logged in:
- `artifacts/section_bootstrap/bd-3k9t/rch_cargo_fmt_check.log`
- `artifacts/section_bootstrap/bd-3k9t/rch_cargo_check.log`
- `artifacts/section_bootstrap/bd-3k9t/rch_cargo_clippy.log`

## Artifact Index
- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_log.jsonl`
- `artifacts/section_bootstrap/bd-3k9t/stage_results.jsonl`
- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_summary.json`
- `artifacts/section_bootstrap/bd-3k9t/foundation_e2e_bundle.json`
- `artifacts/section_bootstrap/bd-3k9t/check_report.json`
- `artifacts/section_bootstrap/bd-3k9t/verification_evidence.json`
