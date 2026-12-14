# bd-lus Verification Summary

## Result
PASS (clean re-verification on `2026-12-14`, commit `2047fbf47`).

## Delivered
- `crates/franken-node/src/runtime/lane_router.rs`
- `crates/franken-node/src/runtime/bulkhead.rs`
- `crates/franken-node/src/config.rs` (runtime lane/bulkhead config integration)
- `docs/specs/section_10_11/bd-lus_contract.md`
- `scripts/check_scheduler_lanes.py`
- `tests/test_check_scheduler_lanes.py`
- `artifacts/section_10_11/bd-lus/check_report_scheduler_lanes.json`
- `artifacts/section_10_11/bd-lus/check_scheduler_lanes_self_test.exit`
- `artifacts/section_10_11/bd-lus/pytest_check_scheduler_lanes.exit`
- `artifacts/section_10_11/bd-lus/rch_cargo_check_all_targets.exit`
- `artifacts/section_10_11/bd-lus/rch_cargo_clippy_all_targets.exit`
- `artifacts/section_10_11/bd-lus/rch_cargo_fmt_check.exit`
- `artifacts/section_10_11/bd-lus/verification_evidence.json`

## Gate Results (Re-verified 2026-12-14, commit `2047fbf47`)
- `python3 scripts/check_scheduler_lanes.py --json` -> PASS (`18/18` checks).
- `python3 scripts/check_scheduler_lanes.py --self-test` -> PASS.
- `python3 -m pytest -q tests/test_check_scheduler_lanes.py` -> PASS (`10 passed`).
- `rustfmt --edition 2024 --check crates/franken-node/src/runtime/lane_router.rs crates/franken-node/src/runtime/bulkhead.rs` -> PASS.
- RCH inline `--lib` tests (`vmi1156319`, `RUSTFLAGS="--cfg franken_node_inline_tests"`): `runtime::lane_router` (`46/46`) + `runtime::bulkhead` (`37/37`) -> **83 passed, 0 failed**.
- `python3 scripts/check_section_10_11_gate.py --json` -> PASS (`52/52`).

## Highlights
- Product lane taxonomy implemented: `cancel`, `timed`, `realtime` (`ready` alias), `background`.
- Per-lane concurrency + overflow policy support (`reject`, `enqueue-with-timeout`, `shed-oldest`).
- Global bulkhead integrated with fail-fast `BULKHEAD_OVERLOAD` + retry hint.
- Runtime reload path for lane/bulkhead config (`LANE_CONFIG_RELOAD`).
- Deterministic lane/global metrics snapshot includes `p99_queue_wait_ms` and `bulkhead_rejections`.
- Gate validation now ignores Rust comments and requires real public constants, items, functions, enum variants, and the registered integration test shape before accepting marker coverage.
