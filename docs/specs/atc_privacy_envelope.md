# ATC Privacy Envelope Layer: Secure Aggregation & Differential Privacy Budget

- **Bead ID:** `bd-ukh7` (Section `10.19` — Adversarial Trust Commons Execution Track)
- **Rust Implementation:** `crates/franken-node/src/federation/atc_secure_aggregation.rs`
- **Budget Report Artifact:** `artifacts/10.19/atc_privacy_budget_report.json`

## 1. Security Model

The privacy envelope prevents the ATC aggregator from observing raw
per-participant signal values while enforcing a strict, deterministic
`(epsilon, delta)` differential-privacy budget across federation rounds:

1. **Pairwise Additive Masking (`INV-ATC-PRIV-MASK-CANCEL`):** Each pair of
   participants `(i, j)` in a cohort derives a deterministic zero-sum mask pair
   `+m_{i,j}` / `-m_{i,j}` via domain-separated SHA-256 (`b"atc_secagg_mask_v1:"`).
   Summing all masked contributions across the complete cohort cancels all
   pairwise masks identically, recovering the exact aggregate without exposing
   individual raw values to the aggregator.
2. **Minimum Cohort Threshold (`INV-ATC-PRIV-MIN-COHORT`):** Rounds with fewer
   than `min_cohort_size` (default `>= 3`, hard floor `>= 3`) distinct attested
   participants fail closed (`InsufficientCohort`) so no individual contribution
   can be isolated.
3. **Mask Integrity & Dropout Protection (`INV-ATC-PRIV-MASK-INTEGRITY`):**
   If a cohort member is missing or injects a corrupted/unbalanced mask, the
   round fails closed (`MaskMismatch`) rather than releasing a partially
   unmasked value.
4. **Deterministic DP Budget Accounting (`INV-ATC-PRIV-DP-BUDGET`):**
   `PrivacyBudgetLedger` tracks cumulative `(spent_epsilon, spent_delta)` per
   tenant/epoch window with strict composition (`spent + request <= max_budget`).
   Non-finite, negative, zero, or over-budget queries fail closed before any
   aggregate is released.
5. **Bounded Noise Calibration:** Release aggregates include deterministic
   Laplace/Gaussian-calibrated noise bounded by sensitivity `L1 / epsilon` and
   logged with the exact privacy ledger digest.

## 2. Event Codes

- `ATC-PRIV-001`: Secure aggregation cohort initialized
- `ATC-PRIV-002`: Masked contribution accepted
- `ATC-PRIV-003`: Pairwise masks cancelled and aggregate released
- `ATC-PRIV-004`: Differential privacy budget debited
- `ATC-PRIV-ERR-001`: Insufficient cohort size (fail-closed)
- `ATC-PRIV-ERR-002`: Mask balance verification failed (fail-closed)
- `ATC-PRIV-ERR-003`: Differential privacy budget exhausted (fail-closed)
- `ATC-PRIV-ERR-004`: Non-finite or out-of-range contribution rejected
