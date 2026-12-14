# bd-1dar Verification Summary

## Optional MMR checkpoints and inclusion/prefix proof APIs

- **Section:** 10.14
- **Status:** PASS (clean re-verification on `2026-12-14`, commit `2047fbf47`)
- **Agent:** CyanFinch (codex-cli, gpt-5-codex)
- **Date:** 2026-02-20

## Delivered

- `crates/franken-node/src/control_plane/mmr_proofs.rs`
- `crates/franken-node/src/control_plane/mod.rs` (module export)
- `tests/conformance/mmr_proof_verification.rs`
- `docs/specs/section_10_14/bd-1dar_contract.md`
- `artifacts/10.14/mmr_proof_vectors.json`
- `artifacts/section_10_14/bd-1dar/verification_evidence.json`

## API Surface Implemented

- `mmr_inclusion_proof(stream, checkpoint, seq)`
- `verify_inclusion(proof, root, marker_hash)`
- `mmr_prefix_proof(checkpoint_a, checkpoint_b)`
- `verify_prefix(proof, root_a, root_b)`
- `MmrCheckpoint::{enabled, disabled, set_enabled, append_marker_hash, rebuild_from_stream, sync_from_stream}`

## Key Behaviors

- Fail-closed disabled mode (`MMR_DISABLED`)
- Deterministic SHA-256 domain-separated hashing (`leaf:` and `node:`)
- Inclusion proof generation with `O(log N)` audit path
- Prefix proof generation for checkpoint-prefix relation
- Explicit error taxonomy for stale checkpoints, out-of-range sequence, proof mismatches

## Proof Vectors

- Inclusion vectors: **10**
- Prefix vectors: **5**
- Artifact: `artifacts/10.14/mmr_proof_vectors.json`

## Validation Notes (Re-verified 2026-12-14, commit `2047fbf47`)

All bead-specific structural, formatting, and remote Rust unit checks pass cleanly with zero external blockers:

1. RCH inline `--lib` tests (`vmi1156319`, `RUSTFLAGS="--cfg franken_node_inline_tests"`): `control_plane::mmr_proofs` -> **PASS (`41 passed, 0 failed`)**.
2. `rustfmt --edition 2024 --check crates/franken-node/src/control_plane/mmr_proofs.rs tests/conformance/mmr_proof_verification.rs` -> **PASS (exit 0)**.
3. `python3 scripts/check_section_10_14_gate.py --json` -> **PASS (`52/52` beads)**.

## Downstream Impact

This unblocks downstream work that depends on bd-1dar proof primitives (notably 10.14 section gate and marker-proof consumers), subject to global build/lint stabilization in shared dependencies.
