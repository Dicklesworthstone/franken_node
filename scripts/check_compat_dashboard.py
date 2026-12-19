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
import hmac
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging  # noqa: E402
from scripts.check_compat_registry import (  # noqa: E402
    Fixture, read_fixture_index, read_json_object, release_corpus_snapshot,
)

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
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(DIGEST_DOMAIN + raw).hexdigest()


def _inventory(fixtures: dict[str, Fixture]) -> dict[str, Any]:
    total = len(fixtures)
    by_band: Counter[str] = Counter()
    by_family: dict[str, dict[str, int]] = {}
    for fixture in fixtures.values():
        fam, band = fixture.family, fixture.band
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
        "fixture_count_unique": total,
    }


def scan_live_corpus_manifest(corpus_dir: Path = CORPUS_DIR) -> dict[str, Any]:
    return _inventory(read_fixture_index(corpus_dir))


def _parse_rfc3339(ts: str) -> datetime | None:
    if not isinstance(ts, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", ts
    ):
        return None
    try:
        return datetime.fromisoformat(ts.upper().replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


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
    try:
        cutoff = anchor - timedelta(days=window_days)
    except OverflowError as error:
        raise ValueError("trend window outside the supported date range") from error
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
        if parsed is None or parsed >= anchor:
            skipped += 1
            continue
        if cutoff <= parsed:
            tot, pas = snap.get("total"), snap.get("passing")
            if type(tot) is not int or type(pas) is not int or not (tot > 0 and 0 <= pas <= tot):
                raise ValueError("invalid historical observation counts")
            comparable.append((parsed, pas / tot))

    comparable.sort(key=lambda item: item[0])
    if len({ts for ts, _ in comparable}) != len(comparable):
        raise ValueError("duplicate comparable observation timestamp")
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
    measurement: dict[str, Any] | None = None,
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

    prev_map = {}
    for row in previous or []:
        fid = row.get("fixture_id") or row.get("test_id")
        if not fid or fid in prev_map or row.get("status") not in VALID_STATUSES:
            raise ValueError(f"invalid or duplicate previous fixture_id: {fid}")
        prev_map[fid] = row["status"]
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
        if prev_status == "pass" and status != "pass":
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
                    "previously": prev_status or ("fail" if prior_first else "unknown"),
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
    if measurement is not None:
        view["measurement"] = measurement
    view["view_digest"] = canonical_digest(view)
    return view


def _read_run(path: Path) -> dict:
    """Validate measurements independently of whether the run met its floors."""
    from scripts.check_compatibility_corpus_pass_gate import (
        ONLINE_PROVENANCE, _canonical_sha256, compute_result_digest, compute_runtime_observations_digest,
    )
    from scripts.check_oracle_close_condition import _validate_release_runtime_triad

    data = read_json_object(path)
    errors = _validate_release_runtime_triad(data)
    if errors:
        raise ValueError("; ".join(errors))
    meta = data["corpus"]
    if (meta.get("provenance") != ONLINE_PROVENANCE or meta.get("policy_mode") not in VALID_POLICIES
            or not isinstance(meta.get("corpus_version"), str) or not meta["corpus_version"].strip()
            or _parse_rfc3339(meta.get("generated_at_utc")) is None):
        raise ValueError(f"missing or invalid corpus identity, policy or timestamp in {path.name}")
    provenance = data.get("run_provenance")
    if (not isinstance(provenance, dict) or provenance.get("policy_mode") != meta["policy_mode"]
            or not _canonical_sha256(provenance.get("binary_sha256"))
            or provenance.get("source_revision") != meta.get("source_revision")
            or meta["product_runtime"].get("runtime_name") != "franken-engine-native"
            or meta.get("franken_node_version") != meta["product_runtime"]["version"]):
        raise ValueError(f"missing or inconsistent run provenance for {path.name}")
    rows = data["per_test_results"]
    if not isinstance(rows, list) or not rows or not all(isinstance(row, dict) for row in rows):
        raise ValueError("expected nonempty per-test observations")
    if not hmac.compare_digest(compute_result_digest(rows), meta.get("result_digest", "")):
        raise ValueError("corpus result_digest mismatch")
    if not hmac.compare_digest(compute_runtime_observations_digest(data), meta.get("runtime_observations_digest", "")):
        raise ValueError("corpus runtime_observations_digest mismatch")
    counts = Counter(row["status"] for row in rows)
    totals = data["totals"]
    for key, actual in (("total", len(rows)), ("passed", counts["pass"]), ("failed", counts["fail"]),
                        ("skipped", counts["skip"]), ("errored", counts["error"])):
        declared = totals[f"{key}_test_cases"]
        if type(declared) is not int or declared != actual:
            raise ValueError(f"{key} count disagrees with observations")
    # Keep only the measured fields. A report cannot declare its own prior
    # status or first failure, or shadow test_id with a different fixture_id.
    cases = [{k: row[k] for k in ("test_id", "api_family", "band", "risk_band", "status")} for row in rows]
    return {
        "policy_mode": meta["policy_mode"], "corpus_version": meta["corpus_version"],
        "timestamp": meta["generated_at_utc"],
        "reference_runtime_versions": {r["runtime_id"]: r["version"] for r in meta["reference_runtimes"]},
        "product_version": meta["product_runtime"]["version"],
        "binary_sha256": provenance["binary_sha256"],
        "result_digest": meta["result_digest"], "runtime_observations_digest": meta["runtime_observations_digest"],
        "passing": counts["pass"], "total": len(rows), "cases": cases,
    }


def _join_history(run: dict, history: list[dict], fixtures: dict) -> tuple[list[dict], list[dict]]:
    """Keep gaps in the denominator until the fixture is observed again."""
    identity = ("policy_mode", "corpus_version", "reference_runtime_versions")
    prior = [snap for snap in history if all(snap[k] == run[k] for k in identity)]
    prior.sort(key=lambda snap: _parse_rfc3339(snap["timestamp"]))
    previous: dict[str, dict] = {}
    last = None
    for snap in [*prior, run]:
        stamp = _parse_rfc3339(snap["timestamp"])
        if last is not None and stamp <= last:
            raise ValueError("duplicate or non-historical comparable timestamp")
        last = stamp
        current = {}
        for case in snap["cases"]:
            fid = case["test_id"]
            fixture = fixtures.get(fid)
            if fixture is None or fixture[:3] != (case["api_family"], case["band"], case["risk_band"]):
                raise ValueError(f"unknown or mismatched corpus fixture: {fid}")
            current[fid] = dict(case)
        for fid, before in previous.items():
            if fid not in current:
                current[fid] = dict(before, status="skip", skip_or_missing_reason="missing_in_current_report")
            current[fid]["prior_status"] = before["status"]
            if current[fid]["status"] != "pass" and before["status"] != "pass":
                current[fid]["prior_first_failed"] = before["prior_first_failed"]
        if snap is run:
            return list(current.values()), list(previous.values())
        for row in current.values():
            if row["status"] != "pass":
                row.setdefault("prior_first_failed", snap["timestamp"])
        snap["total"] = len(current)
        previous = current
    raise ValueError("current run missing")


def classify_old_vs_new_decision(old_structural_pass: bool, new_release_pass: bool) -> str:
    if old_structural_pass and new_release_pass:
        return "both"
    if old_structural_pass and not new_release_pass:
        return "old_only"
    if (not old_structural_pass) and new_release_pass:
        return "new_only"
    return "neither"


def _bindings(registry_path: Path, ledger_path: Path, fixtures: dict[str, Fixture]) -> tuple[dict, dict, list[str]]:
    from scripts import check_compat_registry as registry, check_divergence_ledger as ledger

    reg = read_json_object(registry_path)
    div = read_json_object(ledger_path)
    bindings = registry.check_corpus_and_divergence_bindings(reg, div, fixtures=fixtures)
    linked = ledger.check_behavior_id_bindings(div, reg)
    reviewed = ledger.check_signed_divergences(div)
    summary = {
        "status": bindings["status"],
        "behavior_count": len(reg["behaviors"]),
        "scope_counts": bindings["details"]["scope_counts"],
        "unresolved_stubs": bindings["details"]["unresolved_stubs"],
        "below_three_fixture_floor": bindings["details"]["below_three_fixture_floor"],
        "whole_api_certified_count": sum(row.get("whole_api_certified") is True for row in reg["behaviors"]),
    }
    decisions = {
        "behavior_binding_status": linked["status"],
        "signature_status": reviewed["status"],
        "bound_entries": linked["details"]["bound"],
        "verified_signatures": reviewed["details"]["verified"],
    }
    blockers = []
    if not reg["behaviors"] or bindings["status"] != "PASS":
        blockers.append("registry_bindings_failed")
    if (linked["status"] != "PASS" or reviewed["status"] != "PASS"
            or decisions["verified_signatures"] < ledger.MIN_DIVERGENCE_ENTRIES
            or decisions["verified_signatures"] != decisions["bound_entries"]):
        blockers.append("divergence_ledger_binding_or_signature_failed")
    if summary["unresolved_stubs"]:
        blockers.append(f"unresolved_registry_stubs:{len(summary['unresolved_stubs'])}")
    below = [row["id"] for row in summary["below_three_fixture_floor"]]
    if below:
        blockers.append(f"apis_below_3_fixture_floor:{','.join(below)}")
    return summary, decisions, blockers


def build_dashboard_and_scoreboard(
    *,
    policy_inputs: dict[str, Path] | None = None,
    registry_path: Path = REGISTRY_PATH,
    ledger_path: Path = LEDGER_PATH,
    corpus_dir: Path = CORPUS_DIR,
    history_inputs: list[Path] | None = None,
    jsonl_out: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    fixtures = read_fixture_index(corpus_dir)
    registry, ledger, release_blockers = _bindings(registry_path, ledger_path, fixtures)
    live_corpus = _inventory(fixtures)
    history = [_read_run(path) for path in history_inputs or []]

    below_floor_apis = [item["id"] for item in registry["below_three_fixture_floor"]]

    if policy_inputs is None:
        policy_inputs = {"legacy-risky": DEFAULT_LEGACY_CORPUS_RESULTS}
    if not policy_inputs or set(policy_inputs) - set(VALID_POLICIES):
        raise ValueError("expected at least one known policy input")

    policies_block: dict[str, Any] = {}
    seen_measurements = set()
    jsonl_lines: list[dict[str, Any]] = []
    corpus_ver = None
    gen_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for pol in VALID_POLICIES:
        in_path = policy_inputs.get(pol)
        if in_path is None:
            policies_block[pol] = {
                "policy_mode": pol,
                "status": "missing_policy_observation",
                "reason": f"no live corpus observation supplied for policy {pol}; never inferred from another policy",
            }
            continue
        run = _read_run(in_path)
        obs_pol, c_ver = run["policy_mode"], run["corpus_version"]
        ref_vers, obs_ts = run["reference_runtime_versions"], run["timestamp"]
        if obs_pol != pol:
            raise ValueError(f"policy mismatch: expected {pol}, artifact declares {obs_pol}")
        if run["runtime_observations_digest"] in seen_measurements:
            raise ValueError("same runtime observations reused across policies")
        seen_measurements.add(run["runtime_observations_digest"])
        if corpus_ver is not None and c_ver != corpus_ver:
            raise ValueError("different corpus versions across current policies")
        corpus_ver = c_ver
        rows, previous = _join_history(run, history, fixtures)
        view = build_policy_view(
            policy_mode=pol,
            corpus_version=c_ver,
            reference_runtime_versions=ref_vers,
            observations=rows,
            previous=previous,
            history=history,
            measurement={k: run[k] for k in (
                "product_version", "binary_sha256", "result_digest", "runtime_observations_digest", "total",
            )},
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
                        "franken_node": run["product_version"],
                        "binary_sha256": run["binary_sha256"],
                        "references": ref_vers,
                    },
                    "fixture_id": fid,
                    "api_family": r.get("api_family"),
                    "band": r.get("band"),
                    "decision": st,
                    "prior_status": r.get("prior_status") or "none",
                    "scope": "missing_corpus_case" if st == "skip" else "measured_corpus_case",
                    "first_failed": (r.get("prior_first_failed") or obs_ts) if st != "pass" else None,
                    "skip_or_missing_reason": r.get("skip_or_missing_reason"),
                    "digest": view["view_digest"],
                }
            )

    # Release qualification requires: registry & divergence bindings PASS, all 3 policies observed,
    # L1 floors PASS, AND bd-80g core 100% + >=3 fixtures/API PASS (never weakened!).
    for pol in VALID_POLICIES:
        pv = policies_block[pol]
        if pv.get("status") != "observed":
            release_blockers.append(f"missing_policy_observation:{pol}")
            continue
        if pv["measurement"]["total"] != live_corpus["total_cases"] or pv["raw_counts"]["skipped"]:
            release_blockers.append(f"incomplete_corpus:{pol}")
        if ("reference_runtime_versions" in policies_block["legacy-risky"]
                and pv["reference_runtime_versions"] != policies_block["legacy-risky"]["reference_runtime_versions"]):
            release_blockers.append(f"incomparable_references:{pol}")
        baseline = policies_block["legacy-risky"].get("measurement")
        if baseline and any(pv["measurement"][k] != baseline[k] for k in ("binary_sha256", "product_version")):
            release_blockers.append(f"incomparable_product:{pol}")
        if not pv["l1_floors"]["l1_passed"]:
            release_blockers.append(
                f"l1_floor_failed:{pol}:{','.join(pv['l1_floors']['failing_scopes'])}"
            )
        if not pv["dashboard_core_100"]["contract_passed"]:
            release_blockers.append(
                f"core_100_contract_failed:{pol}:core_losses={pv['dashboard_core_100']['core_losses']}"
            )

    if not release_blockers:
        version, captured = release_corpus_snapshot(corpus_dir)
        if corpus_ver != version or captured != fixtures:
            release_blockers.append("stale_corpus_version")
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
        "registry_binding": registry,
        "divergence_ledger_binding": ledger,
        "policies": policies_block,
        "release_qualification_verdict": "GREEN" if release_pass else "RED",
        "release_blocked": not release_pass,
        "release_blockers": release_blockers,
        "decision_split": decision_split,
    }
    digest = canonical_digest(dashboard_unsigned)
    dashboard = dict(dashboard_unsigned)
    dashboard["dashboard_digest"] = digest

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

    return dashboard, _public_scoreboard(dashboard)


def _public_scoreboard(dashboard: dict) -> dict:
    """Derive every public field from the same digest-bound document."""
    summaries = {}
    for policy, view in dashboard["policies"].items():
        if view["status"] == "missing_policy_observation":
            summaries[policy] = {"status": view["status"], "reason": view["reason"]}
            continue
        if view["status"] != "observed":
            raise ValueError(f"unsupported observation status for {policy}")
        raw = view["raw_counts"]
        core = view["l1_floors"]["core"]
        summaries[policy] = {
            "status": "observed",
            **{k: raw[k] for k in ("total", "passed", "failed", "errored", "skipped")},
            "core_passing": core["passing"],
            "core_total": core["total"],
            "core_losses": view["dashboard_core_100"]["core_losses"],
            "l1_passed": view["l1_floors"]["l1_passed"],
            "core_100_passed": view["dashboard_core_100"]["core_100_passed"],
            "view_digest": view["view_digest"],
        }
    live = dashboard["live_corpus_1046_contract"]
    return {
        "schema_version": SCOREBOARD_SCHEMA,
        "dashboard_artifact": "artifacts/dashboard/compatibility_dashboard.json",
        **{k: dashboard[k] for k in (
            "bead_id", "generated_at", "dashboard_digest", "corpus_version",
            "release_qualification_verdict", "release_blocked", "release_blockers",
        )},
        "live_corpus_total_cases": live["total_cases"],
        "live_corpus_families": live["family_count"],
        "policy_summaries": summaries,
    }


def _validate_green_policy(policy: str, view: dict, dash: dict) -> None:
    """Recheck the integer floors against the full inventory, including every family."""
    from scripts.check_compatibility_corpus_pass_gate import _canonical_sha256

    inventory = dash["live_corpus_1046_contract"]
    counts = view["raw_counts"]
    refs = view["reference_runtime_versions"]
    measurement = view["measurement"]
    baseline = dash["policies"]["legacy-risky"]["measurement"]
    if (measurement["total"] != inventory["total_cases"]
            or not all(_canonical_sha256(measurement[k]) for k in (
                "result_digest", "runtime_observations_digest", "binary_sha256"))
            or not isinstance(measurement["product_version"], str) or not measurement["product_version"].strip()
            or any(measurement[k] != baseline[k] for k in ("binary_sha256", "product_version"))
            or set(refs) != {"node", "bun"} or not all(isinstance(v, str) and v.strip() for v in refs.values())
            or refs != dash["policies"]["legacy-risky"]["reference_runtime_versions"]
            or view["corpus_version"] != dash["corpus_version"]
            or counts["total"] != inventory["total_cases"] or counts["errored"] or counts["skipped"]
            or counts["passed"] < ceil_pct_threshold(counts["total"], 95)
            or view["l1_floors"]["l1_passed"] is not True
            or view["dashboard_core_100"]["contract_passed"] is not True
            or view["dashboard_core_100"]["core_losses"] != 0):
        raise ValueError(f"GREEN contradicts the observed policy {policy}")

    def check_groups(groups, label, expected, targets):
        if len(groups) != len(expected) or {g[label] for g in groups} != set(expected):
            raise ValueError(f"missing or duplicate {label} for {policy}")
        for group in groups:
            name, passing = group[label], group["passing"]
            total = expected[name]
            if (group["total_fixtures" if label == "band" else "total_behaviors"] != total
                    or type(passing) is not int
                    or not ceil_pct_threshold(total, targets.get(name, 80)) <= passing <= total):
                raise ValueError(f"invalid {label} floor for {policy}/{name}")
        if sum(g["passing"] for g in groups) != counts["passed"]:
            raise ValueError(f"{label} passes disagree with {policy} total")

    v1 = view["dashboard_v1"]
    check_groups(v1["by_band"], "band", inventory["bands"], {"core": 100, "high-value": 95, "edge": 90})
    check_groups(v1["by_family"], "family", {k: v["total"] for k, v in inventory["families"].items()}, {})


def _validate_green_bindings(dash: dict) -> None:
    # An unkeyed digest cannot attest to the registry or to a signature check.
    version, fixtures = release_corpus_snapshot(CORPUS_DIR)
    if dash["corpus_version"] != version:
        raise ValueError("GREEN disagrees with checkout corpus_version")
    if not hmac.compare_digest(canonical_digest(dash["live_corpus_1046_contract"]), canonical_digest(_inventory(fixtures))):
        raise ValueError("GREEN disagrees with the live corpus")
    registry, ledger, blockers = _bindings(REGISTRY_PATH, LEDGER_PATH, fixtures)
    published = [dash["registry_binding"], dash["divergence_ledger_binding"]]
    if blockers or not hmac.compare_digest(canonical_digest(published), canonical_digest([registry, ledger])):
        raise ValueError("GREEN contradicts live registry or divergence ledger")


def _validate_publication(dash: dict, board: dict, details: dict) -> None:
    if dash["schema_version"] != DASHBOARD_V2_SCHEMA or board["schema_version"] != SCOREBOARD_SCHEMA:
        raise ValueError("unrecognized dashboard or scoreboard schema")
    unsigned = {k: v for k, v in dash.items() if k != "dashboard_digest"}
    digest = canonical_digest(unsigned)
    details.update(recomputed_digest=digest, dashboard_digest=dash["dashboard_digest"],
                   scoreboard_digest=board["dashboard_digest"])
    if not hmac.compare_digest(digest, dash["dashboard_digest"]):
        raise ValueError("dashboard_digest does not match canonical payload")
    if not hmac.compare_digest(digest, board["dashboard_digest"]):
        raise ValueError("scoreboard dashboard_digest disagrees with dashboard artifact")
    # Compare canonical bytes via their digest. Python considers 0 and False equal.
    if not hmac.compare_digest(canonical_digest(board), canonical_digest(_public_scoreboard(dash))):
        raise ValueError("scoreboard does not match the dashboard projection")

    policies = dash["policies"]
    if set(policies) != set(VALID_POLICIES):
        raise ValueError("dashboard must account for all three policies")
    verdict = dash["release_qualification_verdict"]
    blockers = dash["release_blockers"]
    if (verdict not in ("RED", "GREEN") or dash["release_blocked"] is not (verdict == "RED")
            or not isinstance(blockers, list) or bool(blockers) != (verdict == "RED")):
        raise ValueError("contradictory release verdict and blockers")
    measured = set()
    for policy, view in policies.items():
        if view["policy_mode"] != policy:
            raise ValueError(f"mislabeled policy {policy}")
        if view["status"] != "observed":
            if verdict == "GREEN":
                raise ValueError(f"GREEN with missing observations for {policy}")
            continue
        payload = {k: v for k, v in view.items() if k not in ("status", "view_digest")}
        if not hmac.compare_digest(canonical_digest(payload), view["view_digest"]):
            raise ValueError(f"stale view digest for {policy}")
        counts = view["raw_counts"]
        keys = ("passed", "failed", "errored", "skipped")
        if (any(type(counts[k]) is not int or counts[k] < 0 for k in (*keys, "total"))
                or not counts["total"] or sum(counts[k] for k in keys) != counts["total"]):
            raise ValueError(f"inconsistent observation counts for {policy}")
        if verdict == "GREEN":
            _validate_green_policy(policy, view, dash)
            measured.add(view["measurement"]["runtime_observations_digest"])
    if verdict == "GREEN":
        if len(measured) != len(VALID_POLICIES):
            raise ValueError("GREEN requires separate measurements for each policy")
        _validate_green_bindings(dash)
    details["release_qualification_verdict"] = verdict


def verify_dashboard_and_scoreboard_digest(
    dashboard_path: Path = DEFAULT_DASHBOARD_PATH,
    scoreboard_path: Path = DEFAULT_SCOREBOARD_PATH,
) -> dict[str, Any]:
    """Verify the exact pair read by the CLI and the release consumer."""
    check = {"id": "DASH-DIGEST-ROUTING", "status": "PASS", "details": {"errors": []}}
    try:
        _validate_publication(read_json_object(dashboard_path), read_json_object(scoreboard_path), check["details"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        check["status"] = "FAIL"
        check["details"]["errors"].append(f"invalid dashboard or scoreboard: {error}")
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
    parser.add_argument("--history-input", type=Path, action="append", default=[],
                        help="Earlier raw compat-corpus-run report. Repeat for multiple snapshots.")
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

    checks = [
        check_spec_exists(),
        check_schema_exists(),
        check_views(),
        check_data_sources(),
        check_ci_integration(),
    ]
    dash_built: dict[str, Any] | None = None
    routing = {"id": "DASH-DIGEST-ROUTING", "status": "PASS", "details": {"errors": []}}
    try:
        if args.build or policy_inputs is not None or args.jsonl_out is not None or args.history_input:
            dash_built, board_built = build_dashboard_and_scoreboard(
                policy_inputs=policy_inputs, history_inputs=args.history_input, jsonl_out=args.jsonl_out
            )
            _validate_publication(dash_built, board_built, routing["details"])
            if args.build:
                args.dashboard_out.parent.mkdir(parents=True, exist_ok=True)
                args.scoreboard_out.parent.mkdir(parents=True, exist_ok=True)
                args.dashboard_out.write_text(json.dumps(dash_built, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                args.scoreboard_out.write_text(json.dumps(board_built, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # A standalone verification always requires both artifacts. A dry run
        # checks its own projection, never a different pair left on disk.
        if args.build or dash_built is None:
            routing = verify_dashboard_and_scoreboard_digest(args.dashboard_out, args.scoreboard_out)
            if dash_built is not None and routing["status"] == "PASS" and (
                routing["details"]["dashboard_digest"] != dash_built["dashboard_digest"]
            ):
                raise ValueError("published dashboard differs from this build")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        routing["status"] = "FAIL"
        routing["details"]["errors"].append(str(error))
    checks.append(routing)

    failing = [c for c in checks if c["status"] == "FAIL"]
    verdict = "PASS" if not failing else "FAIL"
    release_verdict = routing["details"].get("release_qualification_verdict", "RED") if not failing else "RED"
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
