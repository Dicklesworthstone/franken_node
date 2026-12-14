# bd-3hdv: Verification Summary

## Monotonic Control Epoch in Canonical Manifest State

### Implementation

- **File:** `crates/franken-node/src/control_plane/control_epoch.rs`
- **Module wired:** `control_plane/mod.rs` includes `pub mod control_epoch`
- **Types:** `ControlEpoch` (Copy + Ord + Hash + Serialize + Deserialize), `EpochTransition`, `EpochStore`, `EpochError`
- **Operations:** `epoch_advance`, `epoch_read`, `epoch_set`, `recover`, `committed_epoch`
- **Error codes:** `EPOCH_REGRESSION`, `EPOCH_OVERFLOW`, `EPOCH_INVALID_MANIFEST`
- **Event codes:** `EPOCH_ADVANCED`, `EPOCH_REGRESSION_REJECTED`, `EPOCH_READ`, `EPOCH_RECOVERED`

### Invariants

| ID | Status |
|----|--------|
| INV-EPOCH-MONOTONIC | Verified (1000-advance test, regression rejection) |
| INV-EPOCH-DURABLE | Verified (crash recovery simulation) |
| INV-EPOCH-SIGNED-EVENT | Verified (MAC computation + tamper detection) |
| INV-EPOCH-NO-GAP | Verified (sequential advance + gap rejection) |

### Verification Results (Re-verified 2026-12-14, commit `2047fbf47`)

| Check | Result |
|-------|--------|
| Python verification (`57/57` checks) | PASS |
| Python unit tests (`34/34` tests) | PASS |
| RCH inline Rust unit tests (`control_plane::control_epoch` on `vmi1156319`, `71/71`) | PASS |
| `rustfmt --edition 2024 --check` (`control_epoch.rs`) | PASS |
| Section 10.14 gate (`52/52` beads) | PASS |

### Notes

- Re-verified cleanly on `2026-12-14` at commit `2047fbf47` with zero blockers.
- Serde `Serialize + Deserialize` derives added to `ControlEpoch` and `EpochTransition` for serialization ergonomics
- `serde(transparent)` on `ControlEpoch` ensures it serializes as bare `u64`

### Downstream Unblocks

- bd-2xv8 (fail-closed validity window)
- bd-3cs3 (epoch-scoped key derivation)
- bd-2wsm (epoch transition barrier)
- bd-25nl (root-auth bootstrap)
- bd-22yy (DPOR exploration)
- bd-181w (10.15 epoch windows)
- bd-2gr (10.11 epoch integration)
