#!/usr/bin/env python3
"""Compatibility Regression Dashboard Producer & Verifier (bd-reality-20260923-26n9r.76).

Connects:
- `docs/COMPATIBILITY_REGISTRY.json` (typed operations, fixture IDs, stubs vs subsets)
- `docs/DIVERGENCE_LEDGER.json` (reviewed Ed25519-signed divergences with behavior_ids)
- Live 1046-case / 16-family corpus (`crates/franken-node/tests/fixtures/compat_corpus`)
- Committed & live per-policy L1 triad observations (`legacy-risky`, `balanced`, `strict`)
- Retrievable dashboard (`artifacts/dashboard/compatibility_dashboard.json`) and
  public scoreboard (`artifacts/dashboard/compatibility_scoreboard.json`) routed to
  the EXACT SAME SHA-256 `dashboard_digest` consumed by `/dsr` release verification.

Enforces BOTH existing L1 integer ceiling floors (`overall >= 95%`, `core >= 99%`,
`high-value >= 95%`, `edge >= 90%`, family `>= 80%`) AND the separate `bd-80g`
dashboard 100% core + >=3 fixtures/API contract without weakening either.

Usage:
    python3 scripts/check_compat_dashboard.py [--json]
    python3 scripts/check_compat_dashboard.py --build [--json] [--jsonl-out PATH]
    python3 scripts/check_compat_dashboard.py --require-release-green [--json]
    python3 scripts/check_compat_dashboard.py --self-test [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging  # noqa: E402

SPEC_PATH = ROOT / "docs" / "COMPAT_DASHBOARD_SPEC.md"
SCHEMA_PATH = ROOT / "schemas" / "compat_dashboard.schema.json"
REGISTRY_PATH = ROOT / "docs" / "COMPATIBILITY_REGISTRY.json"
LEDGER_PATH = ROOT / "docs" / "DIVERGENCE_LEDGER.json"
CORPUS_DIR = ROOT / "crates" / "franken-node" / "tests" / "fixtures" / "compat_corpus"
DEFAULT_LEGACY_CORPUS_RESULTS = ROOT / "artifacts" / "13" / "compatibility_corpus_results.json"
DEFAULT_DASHBOARD_PATH = ROOT / "artifacts" / "dashboard" / "compatibility_dashboard.json"
DEFAULT_SCOREBOARD_PATH = ROOT / "artifacts" / "dashboard" / "compatibility_scoreboard.json"

REQUIRED_VIEWS = ["by api family", "by band", "trend", "regressions"]
VALID_POLICIES = ("legacy-risky", "balanced", "strict")
VALID_STATUSES = {"pass", "fail", "error", "skip"}
DASHBOARD_V2_SCHEMA = "franken-node/compatibility-dashboard/v2"
SCOREBOARD_SCHEMA = "franken-node/compatibility-scoreboard/v1"
DIGEST_DOMAIN = b"franken-node:compat-dashboard-digest:v2:"


# --------------------------------------------------------------------------- #
# Original 5 spec/schema checks (preserved intact for unit test compatibility)
# --------------------------------------------------------------------------- #
def check_spec_exists() -> dict:
    check = {"id": "DASH-SPEC", "status": "PASS", "details": {}}
    if not SPEC_PATH.exists():
        check["status"] = "FAIL"
        check["details"]["error"] = "COMPAT_DASHBOARD_SPEC.md not found"
    return check


def check_schema_exists() -> dict:
    check = {"id": "DASH-SCHEMA", "status": "PASS", "details": {}}
    if not SCHEMA_PATH.exists():
        check["status"] = "FAIL"
        check["details"]["error"] = "Schema not found"
    else:
        try:
            data = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
            check["details"]["required_fields"] = data.get("required", [])
        except json.JSONDecodeError:
            check["status"] = "FAIL"
    return check


def check_views() -> dict:
    check = {"id": "DASH-VIEWS", "status": "PASS", "details": {"views": {}}}
    if not SPEC_PATH.exists():
        check["status"] = "FAIL"
        return check

    text = SPEC_PATH.read_text(encoding="utf-8").lower()
    for view in REQUIRED_VIEWS:
        found = view in text
        check["details"]["views"][view] = found
        if not found:
            check["status"] = "FAIL"
    return check


def check_data_sources() -> dict:
    check = {"id": "DASH-SOURCES", "status": "PASS", "details": {}}
    if not SPEC_PATH.exists():
        check["status"] = "FAIL"
        return check

    text = SPEC_PATH.read_text(encoding="utf-8")
    has_registry = "COMPATIBILITY_REGISTRY" in text
    has_ledger = "DIVERGENCE_LEDGER" in text
    check["details"]["registry_referenced"] = has_registry
    check["details"]["ledger_referenced"] = has_ledger
    if not (has_registry and has_ledger):
        check["status"] = "FAIL"
    return check


def check_ci_integration() -> dict:
    check = {"id": "DASH-CI", "status": "PASS", "details": {}}
    if not SPEC_PATH.exists():
        check["status"] = "FAIL"
        return check

    text = SPEC_PATH.read_text(encoding="utf-8").lower()
    has_ci = "ci" in text and "pipeline" in text
    has_gate = "release gate" in text or ("release" in text and "block" in text)
    check["details"]["ci_documented"] = has_ci
    check["details"]["gate_documented"] = has_gate
    if not has_ci:
        check["status"] = "FAIL"
    return check


# --------------------------------------------------------------------------- #
# Exact integer ceiling floors, overlapping-floor algebra, per-policy views,
# 7d/30d comparable trends, digest routing, and JSONL audit emission
# --------------------------------------------------------------------------- #
def ceil_pct_threshold(total: int, pct: int) -> int:
    """Exact integer ceiling: ceil(total * pct / 100), matching Rust."""
    if total <= 0 or pct <= 0:
        return 0
    return (int(total) * int(pct) + 99) // 100


def canonical_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(DIGEST_DOMAIN + raw).hexdigest()


def scan_live_corpus_manifest(corpus_dir: Path = CORPUS_DIR) -> dict[str, Any]:
    total = 0
    by_band: Counter[str] = Counter()
    by_family: dict[str, dict[str, int]] = {}
    fixture_ids: set[str] = set()
    if corpus_dir.is_dir():
        for p in sorted(corpus_dir.rglob("*.json")):
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            cases = d.get("cases") or d.get("tests") or (d if isinstance(d, list) else [])
            if not (isinstance(cases, list) and cases and isinstance(cases[0], dict)):
                continue
            for c in cases:
                if not isinstance(c, dict):
                    continue
                tid = c.get("id") or c.get("test_id")
                if not isinstance(tid, str) or not tid:
                    continue
                fam = str(c.get("api_family") or d.get("api_family") or p.parent.name)
                band = str(c.get("band") or "unknown")
                total += 1
                fixture_ids.add(tid)
                by_band[band] += 1
                bucket = by_family.setdefault(fam, {"total": 0, "core": 0, "high-value": 0, "edge": 0})
                bucket["total"] += 1
                if band in bucket:
                    bucket[band] += 1

    return {
        "total_cases": total,
        "family_count": len(by_family),
        "bands": dict(sorted(by_band.items())),
        "families": dict(sorted(by_family.items())),
        "ceiling_thresholds": {
            "overall_95_min_passing": ceil_pct_threshold(total, 95),
            "core_99_l1_min_passing": ceil_pct_threshold(by_band.get("core", 0), 99),
            "core_100_dashboard_min_passing": by_band.get("core", 0),
            "high_value_95_min_passing": ceil_pct_threshold(by_band.get("high-value", 0), 95),
            "edge_90_min_passing": ceil_pct_threshold(by_band.get("edge", 0), 90),
            "family_80_min_passing": {
                fam: ceil_pct_threshold(vals["total"], 80) for fam, vals in sorted(by_family.items())
            },
        },
        "fixture_count_unique": len(fixture_ids),
    }


def _parse_rfc3339(ts: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def compute_trend_window(
    window_days: int,
    anchor_ts: str,
    policy_mode: str,
    corpus_version: str,
    reference_runtime_versions: dict[str, str],
    current_rate: float,
    history: list[dict[str, Any]],
) -> dict[str, Any]:
    anchor = _parse_rfc3339(anchor_ts)
    if anchor is None:
        raise ValueError(f"invalid RFC-3339 timestamp: {anchor_ts!r}")
    cutoff = anchor - timedelta(days=window_days)
    comparable: list[tuple[datetime, float]] = []
    skipped = 0
    for snap in history:
        if (
            snap.get("policy_mode") != policy_mode
            or snap.get("corpus_version") != corpus_version
            or snap.get("reference_runtime_versions") != reference_runtime_versions
        ):
            skipped += 1
            continue
        parsed = _parse_rfc3339(str(snap.get("timestamp", "")))
        if parsed is None:
            skipped += 1
            continue
        if cutoff <= parsed <= anchor:
            tot = int(snap.get("total", 0))
            pas = int(snap.get("passing", 0))
            comparable.append((parsed, (pas / tot) if tot > 0 else 0.0))

    comparable.sort(key=lambda item: item[0])
    delta = (current_rate - comparable[-1][1]) if comparable else None
    all_rates = [r for _, r in comparable] + [current_rate]
    return {
        "window_days": window_days,
        "comparable_points": len(all_rates),
        "skipped_incomparable_points": skipped,
        "avg_pass_rate": round(sum(all_rates) / len(all_rates), 6),
        "delta_from_previous": round(delta, 6) if delta is not None else None,
    }


def _band_target_v1(band: str) -> float:
    return {"core": 1.0, "high-value": 0.95, "edge": 0.90, "unsafe": 0.0}.get(band, 0.80)


def build_policy_view(
    *,
    policy_mode: str,
    corpus_version: str,
    reference_runtime_versions: dict[str, str],
    observations: list[dict[str, Any]],
    previous: list[dict[str, Any]] | None = None,
    history: list[dict[str, Any]] | None = None,
    apis_below_fixture_floor: list[str] | None = None,
    timestamp: str,
) -> dict[str, Any]:
    if policy_mode not in VALID_POLICIES:
        raise ValueError(f"unsupported policy_mode: {policy_mode!r}")
    if not observations:
        raise ValueError("observations must be non-empty")

    seen_ids: set[str] = set()
    raw_counts = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "errored": 0,
        "skipped": 0,
        "missing_or_skipped_reasons": {},
    }
    skip_reasons: Counter[str] = Counter()
    band_tot: dict[str, list[int]] = {}
    fam_tot: dict[str, list[int]] = {}
    fam_tested: Counter[str] = Counter()
    fam_core_losses: Counter[str] = Counter()
    band_tested: Counter[str] = Counter()
    band_failing: Counter[str] = Counter()
    fam_failing: Counter[str] = Counter()

    prev_map = {
        str(r.get("fixture_id") or r.get("test_id")): str(r.get("status", ""))
        for r in (previous or [])
    }
    regressions: list[dict[str, Any]] = []
    first_failures: list[dict[str, Any]] = []

    for row in observations:
        fid = str(row.get("fixture_id") or row.get("test_id") or "").strip()
        fam = str(row.get("api_family") or "").strip()
        band = str(row.get("band") or "").strip()
        status = str(row.get("status") or "").strip()
        if not fid or not fam or not band:
            raise ValueError(f"missing required fixture fields in {row!r}")
        if status not in VALID_STATUSES:
            raise ValueError(f"unsupported status {status!r} for {fid}")
        if fid in seen_ids:
            raise ValueError(f"duplicate fixture_id: {fid}")
        seen_ids.add(fid)

        raw_counts["total"] += 1
        bt = band_tot.setdefault(band, [0, 0])
        bt[0] += 1
        ft = fam_tot.setdefault(fam, [0, 0])
        ft[0] += 1

        if status == "pass":
            raw_counts["passed"] += 1
            bt[1] += 1
            ft[1] += 1
            band_tested[band] += 1
            fam_tested[fam] += 1
        elif status == "fail":
            raw_counts["failed"] += 1
            band_tested[band] += 1
            fam_tested[fam] += 1
            band_failing[band] += 1
            fam_failing[fam] += 1
            if band == "core":
                fam_core_losses[fam] += 1
        elif status == "error":
            raw_counts["errored"] += 1
            band_tested[band] += 1
            fam_tested[fam] += 1
            band_failing[band] += 1
            fam_failing[fam] += 1
            if band == "core":
                fam_core_losses[fam] += 1
        else:
            raw_counts["skipped"] += 1
            reason = str(row.get("skip_or_missing_reason") or "").strip() or "unspecified_skip_reason"
            skip_reasons[reason] += 1
            if band == "core":
                fam_core_losses[fam] += 1

        prior_first = row.get("prior_first_failed")
        prev_status = prev_map.get(fid)
        if prev_status == "pass" and status in ("fail", "error"):
            regressions.append(
                {
                    "fixture_id": fid,
                    "band": band,
                    "previously": prev_status,
                    "now": status,
                    "first_failed": str(prior_first) if prior_first else timestamp,
                }
            )
        if status != "pass":
            first_failures.append(
                {
                    "fixture_id": fid,
                    "band": band,
                    "previously": prev_status or ("fail" if prior_first else "pass"),
                    "now": status,
                    "first_failed": str(prior_first) if prior_first else timestamp,
                }
            )

    raw_counts["missing_or_skipped_reasons"] = dict(sorted(skip_reasons.items()))
    tested_total = raw_counts["total"] - raw_counts["skipped"]
    failing_total = raw_counts["failed"] + raw_counts["errored"]
    overall_v1_rate = (raw_counts["passed"] / tested_total) if tested_total > 0 else 0.0

    # Strict schemas/compat_dashboard.schema.json v1 view (6 keys exactly)
    dashboard_v1 = {
        "schema_version": "1.0",
        "timestamp": timestamp,
        "overall": {
            "total_behaviors": raw_counts["total"],
            "tested": tested_total,
            "passing": raw_counts["passed"],
            "failing": failing_total,
            "pass_rate": round(overall_v1_rate, 6),
        },
        "by_family": [
            {
                "family": fam,
                "total_behaviors": tot_p[0],
                "tested": fam_tested[fam],
                "passing": tot_p[1],
                "failing": fam_failing[fam],
                "pass_rate": round((tot_p[1] / fam_tested[fam]) if fam_tested[fam] > 0 else 0.0, 6),
            }
            for fam, tot_p in sorted(fam_tot.items())
        ],
        "by_band": [
            {
                "band": band,
                "total_fixtures": tot_p[0],
                "passing": tot_p[1],
                "failing": band_failing[band],
                "pass_rate": round((tot_p[1] / band_tested[band]) if band_tested[band] > 0 else 0.0, 6),
                "target": _band_target_v1(band),
                "meets_target": ((tot_p[1] / band_tested[band]) if band_tested[band] > 0 else 0.0)
                >= _band_target_v1(band),
            }
            for band, tot_p in sorted(band_tot.items())
        ],
        "regressions": regressions,
    }

    def mk_floor(scope: str, tot: int, pas: int, pct: int) -> dict[str, Any]:
        req = ceil_pct_threshold(tot, pct)
        deficit = max(0, req - pas)
        return {
            "scope": scope,
            "total": tot,
            "passing": pas,
            "required_min_passing": req,
            "deficit": deficit,
            "passed": pas >= req,
        }

    overall_f = mk_floor("overall", raw_counts["total"], raw_counts["passed"], 95)
    core_tot, core_pass = band_tot.get("core", [0, 0])
    hv_tot, hv_pass = band_tot.get("high-value", [0, 0])
    edge_tot, edge_pass = band_tot.get("edge", [0, 0])
    core_f = mk_floor("band:core", core_tot, core_pass, 99)
    hv_f = mk_floor("band:high-value", hv_tot, hv_pass, 95)
    edge_f = mk_floor("band:edge", edge_tot, edge_pass, 90)

    fam_floors: list[dict[str, Any]] = []
    fam_deficits: dict[str, int] = {}
    failing_scopes: list[str] = [
        f["scope"] for f in (overall_f, core_f, hv_f, edge_f) if not f["passed"]
    ]
    for fam, (tot, pas) in sorted(fam_tot.items()):
        ff = mk_floor(f"family:{fam}", tot, pas, 80)
        fam_floors.append(ff)
        if ff["deficit"] > 0:
            fam_deficits[fam] = ff["deficit"]
            failing_scopes.append(ff["scope"])

    l1_floors = {
        "overall": overall_f,
        "core": core_f,
        "high_value": hv_f,
        "edge": edge_f,
        "families": fam_floors,
        "l1_passed": len(failing_scopes) == 0,
        "failing_scopes": failing_scopes,
    }

    core_losses = core_tot - core_pass
    below_floor = sorted(apis_below_fixture_floor or [])
    dashboard_core_100 = {
        "core_total": core_tot,
        "core_passing": core_pass,
        "core_losses": core_losses,
        "required_core_passing": core_tot,
        "core_100_passed": core_losses == 0,
        "min_fixtures_per_api": 3,
        "apis_below_fixture_floor": below_floor,
        "contract_passed": core_losses == 0 and len(below_floor) == 0,
    }

    sum_band_l1_def = core_f["deficit"] + hv_f["deficit"] + edge_f["deficit"]
    sum_fam_def = sum(fam_deficits.values())
    min_l1 = max(overall_f["deficit"], sum_band_l1_def, sum_fam_def)

    residual_non_core_fam = 0
    for fam, fdef in fam_deficits.items():
        residual_non_core_fam += max(0, fdef - fam_core_losses[fam])
    non_core_band_need = hv_f["deficit"] + edge_f["deficit"]
    min_joint = max(overall_f["deficit"], core_losses + max(residual_non_core_fam, non_core_band_need))

    overlapping_gains = {
        "l1_core_deficit": core_f["deficit"],
        "dashboard_core_100_deficit": core_losses,
        "high_value_deficit": hv_f["deficit"],
        "edge_deficit": edge_f["deficit"],
        "overall_deficit": overall_f["deficit"],
        "family_deficits": fam_deficits,
        "min_targeted_l1_gains_no_regression": min_l1,
        "min_joint_gains_l1_plus_core100_no_regression": min_joint,
        "non_core_family_additional_gains_for_joint": residual_non_core_fam,
        "high_value_additional_gains_required": hv_f["deficit"],
        "gains_inferred": False,
    }

    raw_rate = raw_counts["passed"] / raw_counts["total"]
    trend_7d = compute_trend_window(
        7, timestamp, policy_mode, corpus_version, reference_runtime_versions, raw_rate, history or []
    )
    trend_30d = compute_trend_window(
        30, timestamp, policy_mode, corpus_version, reference_runtime_versions, raw_rate, history or []
    )

    view = {
        "policy_mode": policy_mode,
        "corpus_version": corpus_version,
        "reference_runtime_versions": reference_runtime_versions,
        "dashboard_v1": dashboard_v1,
        "raw_counts": raw_counts,
        "l1_floors": l1_floors,
        "dashboard_core_100": dashboard_core_100,
        "overlapping_gains": overlapping_gains,
        "trend_7d": trend_7d,
        "trend_30d": trend_30d,
        "first_failures": first_failures,
    }
    view["view_digest"] = canonical_digest(view)
    return view


def _load_corpus_results_as_observations(path: Path) -> tuple[str, str, dict[str, str], str, list[dict[str, Any]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    corpus = data.get("corpus") or {}
    policy_mode = str(corpus.get("policy_mode") or "legacy-risky")
    corpus_version = str(corpus.get("corpus_version") or "unknown")
    timestamp = str(corpus.get("generated_at_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    ref_vers: dict[str, str] = {}
    for ref in corpus.get("reference_runtimes") or []:
        if isinstance(ref, dict) and ref.get("runtime_id"):
            ref_vers[str(ref["runtime_id"])] = str(ref.get("version") or "unknown")
    if not ref_vers and corpus.get("reference_runtime"):
        ref_vers["reference"] = str(corpus["reference_runtime"])
    rows = data.get("per_test_results") or []
    return policy_mode, corpus_version, ref_vers, timestamp, rows


def classify_old_vs_new_decision(old_structural_pass: bool, new_release_pass: bool) -> str:
    if old_structural_pass and new_release_pass:
        return "both"
    if old_structural_pass and not new_release_pass:
        return "old_only"
    if (not old_structural_pass) and new_release_pass:
        return "new_only"
    return "neither"


def build_dashboard_and_scoreboard(
    *,
    policy_inputs: dict[str, Path] | None = None,
    registry_path: Path = REGISTRY_PATH,
    ledger_path: Path = LEDGER_PATH,
    corpus_dir: Path = CORPUS_DIR,
    history: list[dict[str, Any]] | None = None,
    jsonl_out: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    import scripts.check_compat_registry as reg_mod
    import scripts.check_divergence_ledger as div_mod

    reg_data = json.loads(registry_path.read_text(encoding="utf-8"))
    div_data = json.loads(ledger_path.read_text(encoding="utf-8"))
    reg_bind = reg_mod.check_corpus_and_divergence_bindings(reg_data, div_data)
    div_bind = div_mod.check_behavior_id_bindings(div_data, reg_data)
    div_sig = div_mod.check_signed_divergences(div_data)
    live_corpus = scan_live_corpus_manifest(corpus_dir)

    below_floor_apis = [
        item["id"] for item in reg_bind["details"].get("below_three_fixture_floor", [])
    ]

    if policy_inputs is None:
        policy_inputs = {}
        if DEFAULT_LEGACY_CORPUS_RESULTS.is_file():
            policy_inputs["legacy-risky"] = DEFAULT_LEGACY_CORPUS_RESULTS

    policies_block: dict[str, Any] = {}
    jsonl_lines: list[dict[str, Any]] = []
    corpus_ver = "compat-corpus-1046"
    gen_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for pol in VALID_POLICIES:
        in_path = policy_inputs.get(pol)
        if in_path is None or not in_path.is_file():
            policies_block[pol] = {
                "policy_mode": pol,
                "status": "missing_policy_observation",
                "reason": f"no live corpus observation supplied for policy {pol}; never inferred from another policy",
            }
            continue
        obs_pol, c_ver, ref_vers, obs_ts, rows = _load_corpus_results_as_observations(in_path)
        if obs_pol != pol:
            raise ValueError(f"policy mismatch: expected {pol}, artifact declares {obs_pol}")
        corpus_ver = c_ver
        view = build_policy_view(
            policy_mode=pol,
            corpus_version=c_ver,
            reference_runtime_versions=ref_vers,
            observations=rows,
            history=history or [],
            apis_below_fixture_floor=below_floor_apis,
            timestamp=obs_ts,
        )
        view["status"] = "observed"
        policies_block[pol] = view

        for r in rows:
            fid = str(r.get("fixture_id") or r.get("test_id") or "")
            st = str(r.get("status") or "")
            jsonl_lines.append(
                {
                    "record_type": "compat_observation",
                    "policy_mode": pol,
                    "corpus_version": c_ver,
                    "revisions": {
                        "franken_node": "0.2.0",
                        "references": ref_vers,
                    },
                    "fixture_id": fid,
                    "api_family": r.get("api_family"),
                    "band": r.get("band"),
                    "decision": st,
                    "prior_status": r.get("prior_status") or "none",
                    "scope": "measured_corpus_case",
                    "skip_or_missing_reason": r.get("skip_or_missing_reason"),
                    "digest": view["view_digest"],
                }
            )

    # Release qualification requires: registry & divergence bindings PASS, all 3 policies observed,
    # L1 floors PASS, AND bd-80g core 100% + >=3 fixtures/API PASS (never weakened!).
    release_blockers: list[str] = []
    if reg_bind["status"] != "PASS":
        release_blockers.append("registry_bindings_failed")
    if div_bind["status"] != "PASS" or div_sig["status"] != "PASS":
        release_blockers.append("divergence_ledger_binding_or_signature_failed")
    if reg_bind["details"].get("unresolved_stubs"):
        release_blockers.append(
            f"unresolved_registry_stubs:{len(reg_bind['details']['unresolved_stubs'])}"
        )
    if below_floor_apis:
        release_blockers.append(f"apis_below_3_fixture_floor:{','.join(below_floor_apis)}")

    for pol in VALID_POLICIES:
        pv = policies_block[pol]
        if pv.get("status") != "observed":
            release_blockers.append(f"missing_policy_observation:{pol}")
            continue
        if not pv["l1_floors"]["l1_passed"]:
            release_blockers.append(
                f"l1_floor_failed:{pol}:{','.join(pv['l1_floors']['failing_scopes'])}"
            )
        if not pv["dashboard_core_100"]["contract_passed"]:
            release_blockers.append(
                f"core_100_contract_failed:{pol}:core_losses={pv['dashboard_core_100']['core_losses']}"
            )

    release_pass = len(release_blockers) == 0
    decision_split = {
        "old_structural_pass": True,
        "new_release_pass": release_pass,
        "classification": classify_old_vs_new_decision(True, release_pass),
        "sets": {
            "old_only": [
                "structural_docs_green_with_5row_template_null_fixtures_and_red_core_band",
                "single_policy_legacy_risky_without_balanced_or_strict_denominators",
                "core_98pct_failing_both_99pct_l1_and_100pct_bd80g_contracts",
            ],
            "new_only": [],
            "both": [
                "all_3_policies_observed_l1_and_core100_green_signed_divergences_and_3_fixtures_per_api"
            ],
            "neither": [
                "malformed_schema_duplicate_fixture_ids_unknown_status_or_tampered_divergence_signature"
            ],
        },
    }

    dashboard_unsigned = {
        "schema_version": DASHBOARD_V2_SCHEMA,
        "bead_id": "bd-reality-20260923-26n9r.76",
        "generated_at": gen_ts,
        "corpus_version": corpus_ver,
        "live_corpus_1046_contract": live_corpus,
        "registry_binding": {
            "status": reg_bind["status"],
            "behavior_count": len(reg_data.get("behaviors", [])),
            "scope_counts": reg_bind["details"]["scope_counts"],
            "unresolved_stubs": reg_bind["details"]["unresolved_stubs"],
            "below_three_fixture_floor": reg_bind["details"]["below_three_fixture_floor"],
            "whole_api_certified_count": 0,
        },
        "divergence_ledger_binding": {
            "behavior_binding_status": div_bind["status"],
            "signature_status": div_sig["status"],
            "bound_entries": div_bind["details"]["bound"],
            "verified_signatures": div_sig["details"]["verified"],
        },
        "policies": policies_block,
        "release_qualification_verdict": "GREEN" if release_pass else "RED",
        "release_blocked": not release_pass,
        "release_blockers": release_blockers,
        "decision_split": decision_split,
    }
    digest = canonical_digest(dashboard_unsigned)
    dashboard = dict(dashboard_unsigned)
    dashboard["dashboard_digest"] = digest

    scoreboard = {
        "schema_version": SCOREBOARD_SCHEMA,
        "bead_id": "bd-reality-20260923-26n9r.76",
        "generated_at": gen_ts,
        "dashboard_artifact": "artifacts/dashboard/compatibility_dashboard.json",
        "dashboard_digest": digest,
        "corpus_version": corpus_ver,
        "live_corpus_total_cases": live_corpus["total_cases"],
        "live_corpus_families": live_corpus["family_count"],
        "release_qualification_verdict": dashboard["release_qualification_verdict"],
        "release_blocked": dashboard["release_blocked"],
        "release_blockers": release_blockers,
        "policy_summaries": {
            pol: (
                {
                    "status": "observed",
                    "total": pv["raw_counts"]["total"],
                    "passed": pv["raw_counts"]["passed"],
                    "failed": pv["raw_counts"]["failed"],
                    "errored": pv["raw_counts"]["errored"],
                    "skipped": pv["raw_counts"]["skipped"],
                    "core_passing": pv["l1_floors"]["core"]["passing"],
                    "core_total": pv["l1_floors"]["core"]["total"],
                    "core_losses": pv["dashboard_core_100"]["core_losses"],
                    "l1_passed": pv["l1_floors"]["l1_passed"],
                    "core_100_passed": pv["dashboard_core_100"]["core_100_passed"],
                    "view_digest": pv["view_digest"],
                }
                if pv.get("status") == "observed"
                else {"status": pv.get("status"), "reason": pv.get("reason")}
            )
            for pol, pv in policies_block.items()
        },
    }

    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        jsonl_lines.append(
            {
                "record_type": "compat_dashboard_summary",
                "revisions": {"corpus_version": corpus_ver},
                "decision": dashboard["release_qualification_verdict"],
                "prior_status": "old_structural_pass",
                "scope": "multi_policy_dashboard",
                "digest": digest,
                "release_blockers": release_blockers,
                "decision_split": decision_split["classification"],
            }
        )
        jsonl_out.write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in jsonl_lines) + "\n",
            encoding="utf-8",
        )

    return dashboard, scoreboard


def verify_dashboard_and_scoreboard_digest(
    dashboard_path: Path = DEFAULT_DASHBOARD_PATH,
    scoreboard_path: Path = DEFAULT_SCOREBOARD_PATH,
) -> dict[str, Any]:
    """Verify dashboard + scoreboard integrity and exact shared SHA-256 digest."""
    check = {"id": "DASH-DIGEST-ROUTING", "status": "PASS", "details": {"errors": []}}
    if not dashboard_path.is_file() or not scoreboard_path.is_file():
        check["status"] = "FAIL"
        check["details"]["errors"].append("dashboard or scoreboard artifact missing")
        return check
    try:
        dash = json.loads(dashboard_path.read_text(encoding="utf-8"))
        board = json.loads(scoreboard_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        check["status"] = "FAIL"
        check["details"]["errors"].append(f"json parse error: {exc}")
        return check

    unsigned = {k: v for k, v in dash.items() if k != "dashboard_digest"}
    recomp = canonical_digest(unsigned)
    dash_dig = str(dash.get("dashboard_digest", ""))
    board_dig = str(board.get("dashboard_digest", ""))
    check["details"]["recomputed_digest"] = recomp
    check["details"]["dashboard_digest"] = dash_dig
    check["details"]["scoreboard_digest"] = board_dig
    check["details"]["release_qualification_verdict"] = dash.get("release_qualification_verdict")
    if dash_dig != recomp:
        check["status"] = "FAIL"
        check["details"]["errors"].append("dashboard_digest does not match canonical payload")
    if board_dig != dash_dig:
        check["status"] = "FAIL"
        check["details"]["errors"].append("scoreboard dashboard_digest disagrees with dashboard artifact")
    if board.get("release_qualification_verdict") != dash.get("release_qualification_verdict"):
        check["status"] = "FAIL"
        check["details"]["errors"].append("scoreboard verdict disagrees with dashboard verdict")
    return check


def self_test() -> bool:
    import tempfile

    # 1. Exact 1046-case ceiling thresholds
    if (
        ceil_pct_threshold(1046, 95) != 994
        or ceil_pct_threshold(571, 99) != 566
        or ceil_pct_threshold(377, 95) != 359
        or ceil_pct_threshold(98, 90) != 89
        or ceil_pct_threshold(50, 80) != 40
    ):
        return False

    # 2. Overlapping floor math: 38 L1 targeted gains, 42 joint minimum (33 core + 9 non-core child_process, >=7 hv)
    obs: list[dict[str, Any]] = []
    def add_group(fam: str, band: str, total: int, fail_n: int) -> None:
        for i in range(total):
            obs.append(
                {
                    "fixture_id": f"tc::{fam}::{band}::{i:04d}",
                    "api_family": fam,
                    "band": band,
                    "status": "fail" if i < fail_n else "pass",
                }
            )
    add_group("child_process", "core", 29, 29)
    add_group("child_process", "high-value", 16, 16)
    add_group("child_process", "edge", 5, 3)
    add_group("crypto", "core", 45, 4)
    add_group("crypto", "high-value", 23, 0)
    add_group("crypto", "edge", 7, 0)
    add_group("fs", "core", 497, 0)
    add_group("http", "high-value", 338, 9)
    add_group("url", "edge", 86, 0)
    view = build_policy_view(
        policy_mode="legacy-risky",
        corpus_version="compat-corpus-1046",
        reference_runtime_versions={"node": "v26.3.0", "bun": "1.4.4"},
        observations=obs,
        timestamp="2026-12-13T18:00:00Z",
    )
    og = view["overlapping_gains"]
    if (
        og["min_targeted_l1_gains_no_regression"] != 38
        or og["min_joint_gains_l1_plus_core100_no_regression"] != 42
        or og["dashboard_core_100_deficit"] != 33
        or og["non_core_family_additional_gains_for_joint"] != 9
        or og["high_value_additional_gains_required"] != 7
        or og["gains_inferred"] is not False
    ):
        return False

    # 3. Duplicate ID & unknown status must fail closed
    try:
        build_policy_view(
            policy_mode="balanced",
            corpus_version="v1",
            reference_runtime_versions={"node": "v26.3.0"},
            observations=[
                {"fixture_id": "dup", "api_family": "fs", "band": "core", "status": "pass"},
                {"fixture_id": "dup", "api_family": "fs", "band": "core", "status": "pass"},
            ],
            timestamp="2026-12-13T18:00:00Z",
        )
        return False
    except ValueError:
        pass

    # 4. Digest mismatch must fail closed
    with tempfile.TemporaryDirectory(prefix="compat-dash-st-") as tmp:
        dp = Path(tmp) / "dash.json"
        sp = Path(tmp) / "board.json"
        dash, board = build_dashboard_and_scoreboard()
        dp.write_text(json.dumps(dash), encoding="utf-8")
        sp.write_text(json.dumps(board), encoding="utf-8")
        if verify_dashboard_and_scoreboard_digest(dp, sp)["status"] != "PASS":
            return False
        board["dashboard_digest"] = "sha256:" + "0" * 64
        sp.write_text(json.dumps(board), encoding="utf-8")
        if verify_dashboard_and_scoreboard_digest(dp, sp)["status"] != "FAIL":
            return False

    return True


def main() -> int:
    configure_test_logging("check_compat_dashboard")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--build", action="store_true", help="Build and write dashboard + scoreboard artifacts.")
    parser.add_argument("--legacy-input", type=Path, default=None)
    parser.add_argument("--balanced-input", type=Path, default=None)
    parser.add_argument("--strict-input", type=Path, default=None)
    parser.add_argument("--dashboard-out", type=Path, default=DEFAULT_DASHBOARD_PATH)
    parser.add_argument("--scoreboard-out", type=Path, default=DEFAULT_SCOREBOARD_PATH)
    parser.add_argument("--jsonl-out", type=Path, default=None)
    parser.add_argument("--require-release-green", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        ok = self_test()
        if args.json_output:
            print(json.dumps({"ok": ok, "self_test": "passed" if ok else "failed"}, indent=2))
        else:
            print("passed" if ok else "failed")
        return 0 if ok else 1

    timestamp = datetime.now(timezone.utc).isoformat()
    policy_inputs: dict[str, Path] | None = None
    if args.legacy_input or args.balanced_input or args.strict_input:
        policy_inputs = {}
        if args.legacy_input:
            policy_inputs["legacy-risky"] = args.legacy_input
        if args.balanced_input:
            policy_inputs["balanced"] = args.balanced_input
        if args.strict_input:
            policy_inputs["strict"] = args.strict_input

    dash_built: dict[str, Any] | None = None
    if args.build or policy_inputs is not None or args.jsonl_out is not None:
        dash_built, board_built = build_dashboard_and_scoreboard(
            policy_inputs=policy_inputs, jsonl_out=args.jsonl_out
        )
        if args.build:
            args.dashboard_out.parent.mkdir(parents=True, exist_ok=True)
            args.scoreboard_out.parent.mkdir(parents=True, exist_ok=True)
            args.dashboard_out.write_text(json.dumps(dash_built, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            args.scoreboard_out.write_text(json.dumps(board_built, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    checks = [
        check_spec_exists(),
        check_schema_exists(),
        check_views(),
        check_data_sources(),
        check_ci_integration(),
    ]
    if args.dashboard_out.is_file() and args.scoreboard_out.is_file():
        checks.append(verify_dashboard_and_scoreboard_digest(args.dashboard_out, args.scoreboard_out))
    elif dash_built is not None:
        checks.append(
            {
                "id": "DASH-DIGEST-ROUTING",
                "status": "PASS",
                "details": {
                    "dashboard_digest": dash_built["dashboard_digest"],
                    "release_qualification_verdict": dash_built["release_qualification_verdict"],
                },
            }
        )

    failing = [c for c in checks if c["status"] == "FAIL"]
    verdict = "PASS" if not failing else "FAIL"
    release_verdict = (
        dash_built["release_qualification_verdict"]
        if dash_built is not None
        else (
            json.loads(args.dashboard_out.read_text(encoding="utf-8")).get("release_qualification_verdict", "RED")
            if args.dashboard_out.is_file()
            else "RED"
        )
    )
    if args.require_release_green and release_verdict != "GREEN":
        verdict = "FAIL"

    report = {
        "gate": "compat_dashboard_verification",
        "section": "10.2",
        "verdict": verdict,
        "release_qualification_verdict": release_verdict,
        "timestamp": timestamp,
        "checks": checks,
        "summary": {
            "total_checks": len(checks),
            "passing_checks": len(checks) - len(failing),
            "failing_checks": len(failing),
        },
    }
    if dash_built is not None:
        report["dashboard_digest"] = dash_built["dashboard_digest"]
        report["release_blockers"] = dash_built["release_blockers"]

    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        print("=== Compat Dashboard Verifier ===")
        print(f"Timestamp: {timestamp}\n")
        for c in checks:
            print(f"  [{'OK' if c['status'] == 'PASS' else 'FAIL'}] {c['id']}")
        print(
            f"\nChecks: {report['summary']['passing_checks']}/{report['summary']['total_checks']} pass\n"
            f"Verdict: {verdict} (release_qualification={release_verdict})"
        )

    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
