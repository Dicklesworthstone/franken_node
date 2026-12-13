# bd-80g: Reference Capture Programs & Fixture Corpora

## Decision Rationale

The L1 lockstep oracle requires a comprehensive fixture corpus to measure compatibility. Reference capture programs generate these fixtures by executing API calls against Node.js and Bun, capturing inputs, outputs, and side effects as deterministic JSON fixtures.

## Scope

Build prioritized Node/Bun reference capture programs and fixture corpora per API band (CLI/process/fs/network/module/tooling).

## Architecture

### Capture Program Design

```
┌────────────────────────┐
│  Capture Orchestrator   │  ← Python: manages runs, validates output
├────────────────────────┤
│  Capture Templates (JS) │  ← Per-API scripts run against Node/Bun
├────────────────────────┤
│  Fixture Generator      │  ← Produces schema-valid JSON from captures
├────────────────────────┤
│  Corpus Validator       │  ← Validates corpus completeness per band
└────────────────────────┘
```

### Capture Template Structure

Each capture template is a JS file in `scripts/captures/` that:
1. Sets up preconditions (temp files, env vars, etc.)
2. Executes the target API
3. Captures return value, error, and side effects
4. Outputs structured JSON to stdout
5. Cleans up preconditions

### Fixture Corpus Organization

```
docs/fixtures/
├── core/           ← Phase 1: release-blocking
│   ├── fs/
│   ├── path/
│   ├── process/
│   └── buffer/
├── high_value/     ← Phase 2: ≥95% target
│   ├── http/
│   └── crypto/
├── edge/           ← Phase 3: best-effort
└── minimized/      ← Auto-generated regression fixtures
```

## Invariants

1. Every fixture validates against `schemas/compatibility_fixture.schema.json`.
2. Every capture template is idempotent and deterministic.
3. Fixture IDs follow the pattern `fixture:<family>:<api>:<scenario>`.
4. Core band fixtures exist for every API in the compatibility registry.
5. Corpus coverage is tracked per band with release gate thresholds.
6. Each fixture records its oracle source (runtime + version).

## Prioritization

| Phase | Band | Target Coverage | Release Gate |
|-------|------|----------------|--------------|
| 1 (Alpha) | core | ≥ 3 fixtures per API | 100% pass (dashboard contract) |
| 2 (Beta) | high-value | ≥ 3 fixtures per API | ≥ 95% pass |
| 3 (GA) | edge | ≥ 1 fixture per API | Best-effort (L1 gate ≥ 90%) |

## Dual-Contract Reconciliation with L1 Floors (`bd-reality-20260923-26n9r.76`)

This specification's **dashboard 100% core contract** (`core = 100%` pass AND
`>= 3` fixtures per core/high-value API) coexists alongside — and does NOT
replace or weaken — the separate **L1 lockstep corpus release floors**
(`overall >= 95%`, `core >= 99%`, `high-value >= 95%`, `edge >= 90%`, every
API family `>= 80%`). Both contracts are evaluated with exact **integer counts
and ceiling thresholds** (`ceil(pct * total / 100)`):

### Exact Integer Ceiling Thresholds for the 1046-Case Live Corpus Cut

| Scope | Denominator | L1 Floor | Dashboard `bd-80g` Contract |
|---|---|---|---|
| Overall (16 families) | `1046` | `ceil(0.95 * 1046) = 994 / 1046` | `>= 994 / 1046` |
| `core` band | `571` | `ceil(0.99 * 571) = 566 / 571` | **`571 / 571` (100%)** |
| `high-value` band | `377` | `ceil(0.95 * 377) = 359 / 377` | `>= 359 / 377` |
| `edge` band | `98` | `ceil(0.90 * 98) = 89 / 98` | best-effort (`>= 89 / 98` for L1) |
| `child_process` family | `50` (`29` core, `16` high-value, `5` edge) | `ceil(0.80 * 50) = 40 / 50` | `>= 40 / 50` + all `29` core |

### Overlapping-Floor Minimum Gains (Never Inferred as Actual Gains)

- **`legacy-risky` (`538/571` core, `2/50` `child_process`):**
  - Meeting **L1 floors alone** (`core >= 566/571`, `child_process >= 40/50`)
    requires **at least 38 targeted L1 gains** without regressions.
  - Meeting **both L1 floors and the `bd-80g` 100% core contract jointly**
    requires a **joint minimum of 42 gains without regressions**: all **33
    remaining core failures** (29 `child_process` core + **4 `crypto` core**)
    plus **9 additional non-core `child_process` gains** (of which **7 or more**
    must be `high-value` to satisfy the `high-value` ceiling floor).
- **Separate Policy Denominators Preserved:**
  - `balanced` retains its **85 core losses** (`486/571`) in its own policy
    denominator and dashboard view.
  - `strict` retains its **130 core losses** (`441/571`) in its own policy
    denominator and dashboard view.
  - Lower bounds are diagnostic requirements only; no gate may infer actual
    runtime gains from arithmetic projections.

## References

- [COMPATIBILITY_BANDS.md](../../COMPATIBILITY_BANDS.md)
- [COMPATIBILITY_REGISTRY.json](../../COMPATIBILITY_REGISTRY.json)
- [compatibility_fixture.schema.json](../../../schemas/compatibility_fixture.schema.json)
