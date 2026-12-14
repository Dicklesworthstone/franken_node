# bd-3cs3 Verification Summary

## Scope
- Implemented/validated epoch-scoped + domain-scoped key derivation in `crates/franken-node/src/security/epoch_scoped_keys.rs`.
- Registered module export in `crates/franken-node/src/security/mod.rs`.
- Kept conformance vectors in `artifacts/10.14/epoch_key_vectors.json` (10 vectors).
- Extended conformance test coverage in `tests/conformance/epoch_key_derivation.rs` with a throughput budget test (`>= 10,000 keys/sec`).
- Added deterministic verifier + unit tests:
  - `scripts/check_epoch_scoped_keys.py`
  - `tests/test_check_epoch_scoped_keys.py`

## Verifier Results
- `python3 scripts/check_epoch_scoped_keys.py --json`: PASS (`24/24` checks)
- `python3 -m unittest tests/test_check_epoch_scoped_keys.py`: PASS (`6/6` tests)

## Offloaded Cargo Results (`rch`, Re-verified 2026-12-14)
- `rch exec --base f98b65b2e --clean-overlay --no-overlay -- cargo test -j 1 -p frankenengine-node --no-default-features --features control-plane --test epoch_key_derivation` (worker `hz4`): **PASS (`3 passed, 0 failed`)**
- `rustfmt --edition 2024 --check crates/franken-node/src/security/epoch_scoped_keys.rs tests/conformance/epoch_key_derivation.rs`: **PASS (exit 0)**
- `python3 scripts/check_section_10_14_gate.py --json`: **PASS (`52/52` beads)**

## Verdict
**PASS** — all bead-scoped static, Python, formatting, and remote Rust conformance checks pass with zero baseline blockers.

## Artifact Index
- `artifacts/section_10_14/bd-3cs3/check_report.json`
- `artifacts/section_10_14/bd-3cs3/unit_tests.txt`
- `artifacts/section_10_14/bd-3cs3/rch_epoch_key_conformance.log`
- `artifacts/section_10_14/bd-3cs3/rch_cargo_fmt_check.log`
- `artifacts/section_10_14/bd-3cs3/rch_cargo_check.log`
- `artifacts/section_10_14/bd-3cs3/rch_cargo_clippy.log`
- `artifacts/section_10_14/bd-3cs3/verification_evidence.json`
