# DGIS Expected-Loss Cascade Economics and ROI-Aware Mitigation Ranking

- **Bead ID:** `bd-19k2` (Section `10.20` — Dependency Graph Immune System)
- **Rust Implementation:** `crates/franken-node/src/security/dgis/cascade_economics.rs`
- **Rankings Artifact:** `artifacts/10.20/dgis_economic_rankings.csv`

## 1. Expected-Loss Model

For each candidate dependency-graph node or chokepoint `u`, expected cascade
loss without intervention is:

`expected_loss_baseline(u) = compromise_probability(u) * (direct_asset_value(u) + blast_radius_nodes(u) * downstream_unit_loss(u))`

Applying a barrier mitigation `m` (`SandboxEscalation`, `CompositionFirewall`,
`VerifiedForkPin`, or `StagedRolloutFence`) with containment effectiveness
`reduction_fraction in (0.0, 1.0]` and implementation + operational cost
`mitigation_cost > 0.0` yields:

- `expected_loss_avoided = expected_loss_baseline * reduction_fraction`
- `net_expected_benefit = expected_loss_avoided - mitigation_cost`
- `roi_ratio = net_expected_benefit / mitigation_cost`

## 2. Invariants & Fail-Closed Rules

- **INV-DGIS-ECON-FINITE:** All probabilities, asset values, reduction ratios,
  and costs must be finite; `mitigation_cost <= 0.0` or probabilities outside
  `[0.0, 1.0]` fail closed (`CascadeEconomicsError`).
- **INV-DGIS-ECON-DETERMINISTIC-RANK:** Mitigations are ranked deterministically
  by descending `roi_ratio`, breaking ties by descending `expected_loss_avoided`
  and ascending `(node_id, mitigation_id)`.
- **INV-DGIS-ECON-BUDGET-BOUND:** Budget-constrained portfolio selection never
  exceeds `max_budget` and produces a domain-separated SHA-256 `ranking_hash`.
