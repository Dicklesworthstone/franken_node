# bd-24k: Verification Summary

## Bounded Masking Helper for Tiny Atomic Product Operations

### Implementation

- **File:** `crates/franken-node/src/runtime/bounded_mask.rs`
- **Module wiring:** `crates/franken-node/src/runtime/mod.rs` exports `pub mod bounded_mask`
- **Core types:** `CapabilityContext`, `CancellationState`, `MaskPolicy`, `MaskError`, `MaskEvent`, `MaskInvocationReport`, `BoundedMask<T>`
- **Entry points:** `bounded_mask`, `bounded_mask_with_report`, `bounded_mask_with_policy`
- **Structured invocation event:** `bounded_mask.invocation`

### Event Codes

- `FN-BM-001` / `MASK_ENTER`
- `FN-BM-002` / `MASK_EXIT`
- `FN-BM-003` / `MASK_BUDGET_EXCEEDED`
- `FN-BM-004` / `MASK_NESTING_VIOLATION`
- `FN-BM-005` / `MASK_TIMEOUT_EXCEEDED`
- `FN-BM-006` / `MASK_CANCEL_DEFERRED`

### Invariants

| ID | Status |
|----|--------|
| `INV-BM-CX-FIRST` | Verified (context required for invocation path) |
| `INV-BM-CANCEL-DEFERRED` | Verified (deferred signals delivered on unmask) |
| `INV-BM-NON-NESTABLE` | Verified (nested masks panic with `MASK_NESTING_VIOLATION`) |
| `INV-BM-TIME-BOUNDED` | Verified (timeout errors emitted when budget exceeded) |
| `INV-BM-AUDIT` | Verified (events + invocation report emitted) |

### Verification Surfaces

- Script: `scripts/check_bounded_masking.py`
- Script unit tests: `tests/test_check_bounded_masking.py`
- Rust inline unit tests: `crates/franken-node/src/runtime/bounded_mask.rs`
- Evidence JSON: `artifacts/section_10_11/bd-24k/verification_evidence.json`

### Verification Results (Re-verified 2026-12-14, commit `2047fbf47`)

- PASS `python3 scripts/check_bounded_masking.py --json` (`15/15` checks)
- PASS `python3 -m unittest tests/test_check_bounded_masking.py` (`4` tests)
- PASS `rustfmt --edition 2024 --check crates/franken-node/src/runtime/bounded_mask.rs`
- PASS RCH inline `--lib` tests (`vmi1156319`, `RUSTFLAGS="--cfg franken_node_inline_tests"`): `runtime::bounded_mask` **40 passed, 0 failed**
- PASS `python3 scripts/check_section_10_11_gate.py --json` (`52/52`)
