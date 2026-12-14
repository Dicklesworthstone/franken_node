# ATC Poisoning-Resilient Aggregation and Outlier-Robust Global Prior Updates

- **Bead ID:** `bd-2ozr` (Section `10.19` — Adversarial Trust Commons Execution Track)
- **Rust Implementation:** `crates/franken-node/src/federation/atc_secure_aggregation.rs` (`RobustAggregator`)
- **Attack Test Suite:** `tests/security/atc_poisoning_attack_suite.rs`
- **Results Artifact:** `artifacts/10.19/atc_poisoning_resilience_results.json`

## 1. Threat Model

Adversarial or compromised ATC participants may submit poisoned risk signals
(extreme high/low values, label-flip attacks, or coordinated Sybil collusion)
attempting to bias ecosystem global priors toward false negatives (suppressing
malicious packages) or false positives (denial-of-service quarantines).

## 2. Robust Aggregation Guarantees

`RobustAggregator` in `crates/franken-node/src/federation/atc_secure_aggregation.rs`
enforces:

1. **Coordinate-Wise Trimmed Mean (`INV-ATC-POISON-TRIMMED-MEAN`):**
   Validates finite inputs in `[0.0, 1.0]`, sorts deterministically, trims the
   top `trim_fraction` and bottom `trim_fraction` tails, and computes the
   weighted trimmed mean over surviving inliers.
2. **MAD Outlier Detection (`INV-ATC-POISON-OUTLIER-BOUND`):**
   Computes median and median absolute deviation (MAD) to flag extreme
   submissions exceeding `outlier_mad_threshold` and record the observed
   adversarial fraction.
3. **Fail-Closed Threshold Breach (`INV-ATC-POISON-FAIL-CLOSED`):**
   When the flagged outlier fraction exceeds `max_byzantine_fraction` (default
   `0.25`, hard ceiling `< 0.50`) or fewer than `min_inliers` survive trimming,
   global prior publication halts fail-closed (`PoisoningThresholdBreached`) and
   preserves the previous verified global prior.
4. **Bounded Degradation:** Under bounded adversarial fractions
   `f <= max_byzantine_fraction`, aggregate drift from the honest-only mean is
   strictly bounded by policy `max_allowed_drift`.

## 3. Attack Scenarios Verified in `tests/security/atc_poisoning_attack_suite.rs`

1. Honest cohort baseline convergence (drift = `0.0`).
2. Bounded extreme-value poisoning (`20%` adversaries injecting `1.0` against
   honest `0.15` -> trimmed drift bounded `< 0.05`).
3. Label-flip suppression attack (`20%` adversaries injecting `0.0` against
   honest `0.88` -> threat signal preserved).
4. Coordinated Sybil/Byzantine threshold breach (`40%` adversaries > `25%`
   threshold -> fail-closed `PoisoningThresholdBreached`, zero prior update).
5. Non-finite (`NaN`/`Infinity`) and out-of-range (`< 0.0` or `> 1.0`) inputs
   rejected fail-closed before aggregation.
