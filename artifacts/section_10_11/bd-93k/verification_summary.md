# bd-93k: Verification Summary

## Checkpoint-Placement Contract for Long Orchestration Loops

### Implementation

- `crates/franken-node/src/runtime/checkpoint.rs`
- `crates/franken-node/src/runtime/checkpoint_guard.rs`
- `crates/franken-node/src/runtime/mod.rs` exports both modules
- `docs/specs/section_10_11/bd-93k_contract.md`

### Event Codes

- `FN-CK-001` / `CHECKPOINT_SAVE`
- `FN-CK-002` / `CHECKPOINT_RESTORE`
- `FN-CK-003` / `CHECKPOINT_HASH_CHAIN_FAILURE`
- `FN-CK-004` / `CHECKPOINT_RESUME`
- `FN-CK-005` / `CHECKPOINT_IDEMPOTENT_REUSE`
- `FN-CK-006` / `CHECKPOINT_WARNING`
- `FN-CK-007` / `CHECKPOINT_CONTRACT_VIOLATION`
- `FN-CK-008` / `CHECKPOINT_DECISION_STREAM_APPEND`

### Invariants

| ID | Status |
|---|---|
| `INV-CK-PLACEMENT` | Verified (iteration/time guard thresholds enforced) |
| `INV-CK-IDEMPOTENT` | Verified (identical save reuses same checkpoint ID) |
| `INV-CK-HASH-CHAIN` | Verified (tampered records are detected and skipped) |
| `INV-CK-RESUME` | Verified (restore returns latest valid checkpoint) |
| `INV-CK-AUDIT` | Verified (structured events emitted) |

### Verification Surfaces

- `scripts/check_checkpoint_placement.py`
- `tests/test_check_checkpoint_placement.py`
- Inline Rust tests in `checkpoint.rs` and `checkpoint_guard.rs`
- `artifacts/section_10_11/bd-93k/verification_evidence.json`

### Verification Results (Re-verified 2026-12-14, commit `2047fbf47`)

- PASS `python3 scripts/check_checkpoint_placement.py --self-test --json`
- PASS `python3 scripts/check_checkpoint_placement.py --json` (`13/13` checks)
- PASS `python3 -m pytest -q tests/test_check_checkpoint_placement.py` (`6` tests)
- PASS `rustfmt --edition 2024 --check crates/franken-node/src/runtime/checkpoint.rs crates/franken-node/src/runtime/checkpoint_guard.rs`
- PASS RCH inline `--lib` tests (`vmi1156319`, `RUSTFLAGS="--cfg franken_node_inline_tests"`): `runtime::checkpoint` (`41/41`) + `runtime::checkpoint_guard` (`39/39`) = **80 passed, 0 failed**
- PASS `python3 scripts/check_section_10_11_gate.py --json` (`52/52`)
