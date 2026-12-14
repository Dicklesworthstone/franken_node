# bd-2xv8 Verification Summary

## Outcome

Implemented fail-closed epoch validity-window enforcement and wired it into artifact ingestion so persistence cannot proceed without passing epoch checks.

## What Was Delivered

- `ValidityWindowPolicy` + `check_artifact_epoch(...)` reject future and expired epochs deterministically.
- Typed `EpochRejection` with stable rejection codes:
  - `EPOCH_REJECT_FUTURE`
  - `EPOCH_REJECT_EXPIRED`
- Structured telemetry payload `EpochArtifactEvent` with event codes:
  - `EPOCH_ARTIFACT_ACCEPTED`
  - `EPOCH_ARTIFACT_REJECTED`
- Artifact ingestion enforcement:
  - `ArtifactStore::persist(...)` now requires `artifact_epoch` and executes epoch-window validation before mutation.
- Added/updated tests in:
  - `crates/franken-node/src/control_plane/control_epoch.rs`
  - `crates/franken-node/src/connector/artifact_persistence.rs`
  - `tests/security/future_epoch_rejection.rs`
  - `tests/integration/artifact_replay_hooks.rs`

## Validation Commands (Re-verified 2026-12-14, commit `2047fbf47`)

- PASS: RCH inline `--lib` tests (`vmi1156319`, `RUSTFLAGS="--cfg franken_node_inline_tests"`): `control_plane::control_epoch` (`71/71`) + `connector::artifact_persistence` (`44/44`) = **115 passed, 0 failed**
- PASS: `rustfmt --edition 2024 --check` on `control_epoch.rs`, `artifact_persistence.rs`, `future_epoch_rejection.rs`, `artifact_replay_hooks.rs`
- PASS: `python3 scripts/check_section_10_14_gate.py --json` (`52/52` beads)

## Environment Notes

Re-verified cleanly on remote worker `vmi1156319` with pinned sibling dependencies; historical Feb 2026 RCH sync and formatting blockers are resolved.
