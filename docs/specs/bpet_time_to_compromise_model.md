# BPET Survival and Hazard Model for Compromise-Propensity Progression

- **Bead ID:** `bd-1b9x` (Section `10.21` — Behavioral Phenotype Evolution Tracker)
- **Rust Implementation:** `crates/franken-node/src/security/bpet/hazard_model.rs`
- **Calibration Report Artifact:** `artifacts/10.21/bpet_hazard_calibration_report.json`

## 1. Discrete-Time Proportional-Hazard Formulation

`HazardModel` in `crates/franken-node/src/security/bpet/hazard_model.rs`
estimates the per-epoch hazard rate `h(t | x)` and cumulative compromise
probability over a horizon of `H` epochs:

- Linear risk predictor `eta = w_drift * drift_magnitude + w_creep * capability_creep + w_regime * regime_shift_score + w_fragility * maintainer_fragility`
- Per-epoch hazard `h(t | x) = clamp(1 - exp(-baseline_hazard * exp(eta)), 0.0, 1.0)`
- Horizon survival probability `S(H | x) = (1 - h(t | x))^H`
- Cumulative compromise probability `P_compromise(H | x) = 1 - S(H | x)`

## 2. Calibration & Invariants

- **INV-BPET-HAZARD-MONOTONE:** Holding covariates fixed, `P_compromise(H)` is
  monotonically non-decreasing in horizon `H` and covariate risk score `eta`.
- **INV-BPET-HAZARD-CALIBRATED:** Brier score and Expected Calibration Error
  (ECE) over held-out evaluation trajectories remain bounded (`brier <= 0.15`,
  `ece <= 0.10`), audited in `artifacts/10.21/bpet_hazard_calibration_report.json`.
- **INV-BPET-HAZARD-FAIL-CLOSED:** Non-finite covariates, negative horizons,
  or invalid baseline hazards fail closed (`HazardModelError`).
