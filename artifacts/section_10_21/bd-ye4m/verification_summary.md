# bd-ye4m - BPET Adversarial Evaluation Suite

## Verdict

`PASS` — all 7/7 gate checks passed, including executed `rch` Rust proof
(`bpet_adversarial_evolution_suite`: 14 passed, 0 failed at `f98b65b2e` on worker `hz3`)
and post-`d300790b9` scenario oracle parity in `scripts/check_bpet_adversarial_evolution.py`.

## Gate

`scripts/check_bpet_adversarial_evolution.py` verifies the real bd-ye4m
implementation surface shipped by sub-tasks 1-4:

- `crates/franken-node/src/security/bpet/adversarial_evolution.rs` (ST1, 1217 LOC, 24 unit tests)
- `crates/franken-node/src/security/bpet/adversarial_harness.rs` (ST2, 1221 LOC, 13 unit tests)
- `crates/franken-node/src/security/bpet/adversarial_scenarios.rs` (ST3, 649 LOC, 11 unit tests)
- `tests/security/adversarial_scenarios/*.json` (ST3, 8 fixtures, one per `AdversaryKind`)
- `tests/security/bpet_adversarial_evolution_suite.rs` (ST4, 491 LOC, 13 integration tests)
- `docs/security/bpet_adversarial_playbook.md` (ST5, this gate, 182 LOC)
- `crates/franken-node/Cargo.toml` (test registration)

Cumulative test count: **61 tests** (24 + 13 + 11 + 13).

## Static Evidence

- `scenario_fixture_count` - exactly 8 JSON fixtures (one per `AdversaryKind` variant).
- `scenario_schema` - each fixture parses + matches `kind` / `ramp` / `expected_verdict.kind` invariants:
  - `SlowRollDrift` / `linear` / `caught_late`
  - `CapabilityCreepDisguisedAsFeature` / `sigmoid` / `caught_early`
  - `EvictionViaTrustFlooding` / `stepped` / `caught_late`
  - `ManyTinyUpdates` / `linear` / `caught_early`
  - `MultiPersonaCoordination` / `exponential` / `caught_early`
  - `FalseRecoveryClaim` / `stepped` / `caught_late`
  - `IndirectViaDep` / `sigmoid` / `caught_late`
  - `SignatureRollover` / `exponential` / `caught_early`
- `evolution_source` - LOC > 1000 and all 8 `AdversaryKind` + 4 `RampCurve` variants present.
- `harness_source` - LOC > 1000 and `run_scenario` + `AdversarialHarness` + `DetectorThresholds` + `ScenarioVerdict` + `DetectionVerdict` exported.
- `integration_suite` - 13 `#[test]`s in `bpet_adversarial_evolution_suite.rs`, registered in `Cargo.toml`.
- `playbook` - `docs/security/bpet_adversarial_playbook.md` documents all 8 adversary kinds, all 4 ramp curves, and `DetectorThresholds`.

## Executed Full Proof (bd-reality-20260923-26n9r.98)

Executed on RCH worker `hz3` at base commit `f98b65b2e5e0993699b5505152d030293b3f5620`:

```bash
rch exec --base f98b65b2e --clean-overlay --no-overlay \
  --dependency-base "../frankentui=11b07d07c4ca469958d3a1a3acb7c1d0a8483b9d" \
  --dependency-base "../fastapi_rust=acd6a49d8e6c776cf234f9af66b0f0b6ce54709e" \
  --dependency-base "../franken_engine=f3313d2d2ad01e73afa05be3bbf302f01a8e0150" \
  --dependency-base "../sqlmodel_rust=6e8f370d2650e537c1a77b0cb3cf3f58ca6d0563" \
  -- cargo test -j 1 --config profile.dev.debug=0 --config build.incremental=false \
    -p frankenengine-node --no-default-features --test bpet_adversarial_evolution_suite
```

Result: `test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.58s`.
