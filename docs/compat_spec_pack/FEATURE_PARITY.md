# Feature Parity Tracker

> Reconciles Node.js (`v26.3.0`) and Bun (`1.4.4`) compatibility parity against
> the typed behavior registry, signed divergence ledger, committed 1046-case
> live fixture corpus across 16 API families, and per-policy dashboards
> (`legacy-risky`, `balanced`, `strict`). A passing fixture subset NEVER
> certifies an entire API surface.

**Status**: Live-reconciled against `docs/COMPATIBILITY_REGISTRY.json`, `docs/DIVERGENCE_LEDGER.json`, `crates/franken-node/tests/fixtures/compat_corpus` (1046 cases / 16 families), and `artifacts/dashboard/compatibility_dashboard.json` (`bd-reality-20260923-26n9r.76`)
**Authority**: [ADR-001: Hybrid Baseline Strategy](../adr/ADR-001-hybrid-baseline-strategy.md)
**Data Sources**: [COMPATIBILITY_REGISTRY.json](../COMPATIBILITY_REGISTRY.json), [DIVERGENCE_LEDGER.json](../DIVERGENCE_LEDGER.json), [compatibility_dashboard.json](../../artifacts/dashboard/compatibility_dashboard.json)

---

## 1. Overall Reconciliation Status

| Metric | Value | Notes |
|--------|-------|-------|
| Tracked typed registry behaviors | 24 | 16 measured subsets, 2 actual stubs (`process:env`, `module:resolve`), 6 signed unsafe divergences (`DIV-001..DIV-006`) |
| Whole-API certifications | 0 | `whole_api_certified` is strictly `false`; passing fixtures prove only their measured subset |
| Live fixture corpus size | 1046 cases / 16 families | `core`: 571, `high-value`: 377, `edge`: 98 |
| Committed L1 triad artifact (`artifacts/13/compatibility_corpus_results.json`) | 560 cases (`545/560`, 97.32%) | `core`: 249/254 (98.03% < 99% L1 floor), `verdict: RED`, `release_blocked: true` |
| Signed divergences linked to registry IDs | 6 / 6 (`DIV-001..DIV-006`) | Ed25519-signed; zero `null` `behavior_id` rows |
| Dashboard & public scoreboard digest | Shared SHA-256 (`artifacts/dashboard/compatibility_dashboard.json` & `compatibility_scoreboard.json`) | Routed to `/dsr` close-condition verification |

---

## 2. Live 1046-Case Corpus Breakdown by API Family & Band

| API Family | Total Fixtures | Core | High-Value | Edge | Registry Behavior Binding | Scope |
|------------|----------------|------|------------|------|---------------------------|-------|
| `buffer` | 70 | 45 | 19 | 6 | `compat:buffer:from` (3 fixtures) | `measured_subset` (native) |
| `child_process` | 50 | 29 | 16 | 5 | `compat:child_process:exec`, `compat:child_process:spawn` (`DIV-003`, `DIV-004`) | `policy_diverged_unsafe` (bridge) |
| `cluster` | 30 | 17 | 10 | 3 | `compat:cluster:fork` (3 fixtures) | `measured_subset` (bridge, pending) |
| `crypto` | 75 | 45 | 23 | 7 | `compat:crypto:createHash` (3 fixtures) | `measured_subset` (native, pending) |
| `events` | 65 | 41 | 18 | 6 | `compat:events:EventEmitter` (3 fixtures) | `measured_subset` (native) |
| `fs` | 90 | 53 | 28 | 9 | `compat:fs:readFile` (3), `compat:fs:writeFile` (3) | `measured_subset` (native) |
| `http` | 85 | 46 | 32 | 7 | `compat:http:request` (3), `compat:http:createServer` (1 — flagged `<3` floor) | `measured_subset` (native) |
| `net` | 65 | 32 | 24 | 9 | `compat:net:createServer` (3 fixtures) | `measured_subset` (native) |
| `os` | 55 | 35 | 15 | 5 | `compat:os:platform` (3 fixtures) | `measured_subset` (native) |
| `path` | 76 | 48 | 21 | 7 | `compat:path:join` (3 fixtures) | `measured_subset` (native) |
| `querystring` | 50 | 32 | 13 | 5 | `compat:querystring:parse` (3 fixtures) | `measured_subset` (native) |
| `stream` | 100 | 20 | 77 | 3 | `compat:stream:Readable` (3 fixtures) | `measured_subset` (native) |
| `timers` | 60 | 37 | 18 | 5 | `compat:timers:setTimeout` (3 fixtures) | `measured_subset` (native) |
| `tls` | 60 | 19 | 30 | 11 | `compat:tls:connect` (3 fixtures) | `measured_subset` (native) |
| `url` | 65 | 41 | 19 | 5 | `compat:url:URL` (3 fixtures) | `measured_subset` (native) |
| `zlib` | 50 | 31 | 14 | 5 | `compat:zlib:gzipSync` (3 fixtures) | `measured_subset` (native) |
| **Total Corpus** | **1046** | **571** | **377** | **98** | **16/16 families mapped** | **0 whole-API certified** |

### Unmapped Stubs & Diverged Surfaces Outside the 16 Corpus Families

| Operation ID | Family | Band | Shim Type | Scope | Notes |
|--------------|--------|------|-----------|-------|-------|
| `compat:process:env` | `process` | `core` | `stub` | `actual_stub` | Flagged unresolved: `fixture_ref: null`, `0` corpus fixtures |
| `compat:module:resolve` | `module` | `core` | `stub` | `actual_stub` | Flagged unresolved: `fixture_ref: null`, `0` corpus fixtures |
| `compat:process:binding` | `process` | `unsafe` | `stub` | `policy_diverged_unsafe` | Bound to signed `DIV-001` |
| `compat:vm:runInNewContext` | `vm` | `unsafe` | `bridge` | `policy_diverged_unsafe` | Bound to signed `DIV-002` |
| `compat:javascript:eval` | `javascript` | `unsafe` | `stub` | `policy_diverged_unsafe` | Bound to signed `DIV-005` |
| `compat:native_addons:require_native_addon` | `native_addons` | `unsafe` | `stub` | `policy_diverged_unsafe` | Bound to signed `DIV-006` |

---

## 3. Dual Release Gate Reconciliation & Per-Policy Integer Floors (1046-Case Cut)

Both contracts are enforced simultaneously without weakening either:
- **L1 Release Floors (integer ceilings):** overall `>= ceil(95% * 1046) = 994/1046`, `core >= ceil(99% * 571) = 566/571`, `high-value >= ceil(95% * 377) = 359/377`, `edge >= ceil(90% * 98) = 89/98`, every family `>= ceil(80% * N)` (`child_process >= 40/50`).
- **Dashboard `bd-80g` Core 100% Contract:** `core == 571/571` (`100%`) AND `>= 3` fixtures per core/high-value API.

| Policy Mode | Core Denominator | Observed Core Losses | L1 Core Gap (`566/571`) | Dashboard 100% Core Gap (`571/571`) | Joint Minimum Gains (No Regressions) |
|---|---|---|---|---|---|
| `legacy-risky` | `571` | `33` (`538/571`; `child_process 2/50`) | `>= 38` targeted L1 gains (`29` `child_process` core + `9` non-core `child_process`) | `33` core (`29` `child_process` + `4` `crypto`) | **42** (all `33` core including `4` `crypto` + `9` more `child_process`, `>= 7` `high-value`) |
| `balanced` | `571` | `85` (`486/571`, preserved in own denominator) | `80` core | `85` core | Measured independently under `balanced` |
| `strict` | `571` | `130` (`441/571`, preserved in own denominator) | `125` core | `130` core | Measured independently under `strict` |

---

## 4. Known Divergences

See [DIVERGENCE_LEDGER.json](../DIVERGENCE_LEDGER.json) for all 6 reviewed, Ed25519-signed divergences (`DIV-001` through `DIV-006`), each bound to a non-null `behavior_id` in [COMPATIBILITY_REGISTRY.json](../COMPATIBILITY_REGISTRY.json).

---

## 5. References

- [COMPATIBILITY_BANDS.md](../COMPATIBILITY_BANDS.md)
- [COMPATIBILITY_REGISTRY.json](../COMPATIBILITY_REGISTRY.json)
- [DIVERGENCE_LEDGER.json](../DIVERGENCE_LEDGER.json)
- [bd-80g_contract.md](../specs/section_10_2/bd-80g_contract.md)
- [PLAN_TO_PORT_NODE_BUN_SURFACES_TO_RUST.md](PLAN_TO_PORT_NODE_BUN_SURFACES_TO_RUST.md)
