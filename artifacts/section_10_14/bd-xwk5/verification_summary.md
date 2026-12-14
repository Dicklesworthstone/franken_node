# bd-xwk5: Verification Summary

## Fork/Divergence Detection via Marker-ID Prefix Comparison

- **Section:** 10.14
- **Status:** PASS (clean re-verification on `2026-12-14`, commit `2047fbf47`)
- **Agent:** SilverBarn (codex-cli, gpt-5)
- **Date:** 2026-02-20

## Delivered

- Divergence data model and evidence types in `crates/franken-node/src/control_plane/marker_stream.rs`
- Deterministic logarithmic divergence finder `find_divergence_point(...)`
- Unit coverage for key acceptance scenarios in `crates/franken-node/src/control_plane/marker_stream.rs`
- Integration scenario file `tests/integration/marker_divergence_detection.rs`
- Contract/spec document `docs/specs/divergence_detection.md`
- Example scenarios artifact `artifacts/10.14/divergence_detection_examples.json`

## Acceptance Mapping

- **Exact boundary detection:** covered (0, 1000, and length-mismatch boundaries)
- **No-divergence behavior:** covered (identical streams)
- **No-common-prefix behavior:** covered (divergence at sequence 0)
- **Determinism/symmetry:** covered (A/B vs B/A invariants)
- **Logarithmic comparisons:** covered (`comparison_count <= ceil(log2(N))`)

## Command Evidence (Re-verified 2026-12-14, commit `2047fbf47`)

- `rch exec --worker vmi1156319 --base 2047fbf47 -- env RUSTFLAGS='--cfg franken_node_inline_tests' cargo test -j 1 -p frankenengine-node --no-default-features --features control-plane --lib -- control_plane::marker_stream` -> **PASS (`71 passed, 0 failed`)**
- `rustfmt --edition 2024 --check crates/franken-node/src/control_plane/marker_stream.rs tests/integration/marker_divergence_detection.rs` -> **PASS (exit 0)**
- `python3 scripts/check_section_10_14_gate.py --json` -> **PASS (`52/52` beads)**

## Notes

Re-verified cleanly on remote worker `vmi1156319` with pinned sibling dependencies; historical Feb 2026 worker/formatting blockers are resolved.
