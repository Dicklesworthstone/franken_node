#!/usr/bin/env python3
"""bd-2l4i / bd-reality-20260923-26n9r.80: Section 14 verification gate (v2).

Separates Section 14 structural/publication obligations from independently recomputed
measured qualification across all six metric families:
  - bd-18ie: Compatibility correctness
  - bd-ka0n: Performance under hardening (HC-003)
  - bd-2a6g: Containment & revocation latency
  - bd-jbp1: Replay determinism
  - bd-2ps7: Adversarial resilience
  - bd-2fkq: Migration speed and failure rate

Preserves all 10 structural bead checks and all 4 publication obligations
(bd-3h1g specs/harness, bd-wzjl security/trust co-metrics, bd-yz3t verifier toolkit,
bd-3v8g versioned benchmark standards). Allows operators to publish honest losses
(`--allow-published-loss`) while blocking release qualification unless every family
independently recomputes cleanly within budget, run window, and candidate digest.

Usage:
    python3 scripts/check_section_14_gate.py [--json] [--markdown] [--dsr-summary]
        [--no-exec] [--allow-published-loss] [--jsonl-out PATH] [--self-test]
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import random
import re
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts import bench_runtime_vs_node as runtime_bench
from scripts import check_compatibility_corpus_pass_gate as corpus_gate
from scripts import check_migration_velocity_gate as migration_gate
from scripts.lib.test_logger import configure_test_logging

BEAD_ID = "bd-2l4i"
SECTION = "14"
SCHEMA_VERSION = "franken-node/section-14-gate/v2"
DSR_VIEW_SCHEMA_VERSION = "franken-node/section-14-dsr-qualification/v2"
DEFAULT_MAX_AGE_DAYS = 30.0

# All Section 14 beads with their verification scripts and evidence paths.
SECTION_BEADS = [
    {
        "bead": "bd-3h1g",
        "kind": "publication",
        "title": "Publish benchmark specs/harness/datasets/scoring formulas",
        "script": "scripts/check_benchmark_specs_package.py",
        "test": "tests/test_check_benchmark_specs_package.py",
    },
    {
        "bead": "bd-wzjl",
        "kind": "publication",
        "title": "Include security and trust co-metrics",
        "script": "scripts/check_security_trust_metrics.py",
        "test": "tests/test_check_security_trust_metrics.py",
    },
    {
        "bead": "bd-yz3t",
        "kind": "publication",
        "title": "Publish verifier toolkit for independent validation",
        "script": "scripts/check_verifier_toolkit.py",
        "test": "tests/test_check_verifier_toolkit.py",
    },
    {
        "bead": "bd-3v8g",
        "kind": "publication",
        "title": "Version benchmark standards with migration guidance",
        "script": "scripts/check_version_benchmark_standards.py",
        "test": "tests/test_check_version_benchmark_standards.py",
    },
    {
        "bead": "bd-18ie",
        "kind": "metric_family",
        "family_id": "compatibility_correctness",
        "title": "Metric family: compatibility correctness",
        "script": "scripts/check_compatibility_correctness_metrics.py",
        "test": "tests/test_check_compatibility_correctness_metrics.py",
    },
    {
        "bead": "bd-ka0n",
        "kind": "metric_family",
        "family_id": "performance_under_hardening",
        "title": "Metric family: performance under hardening",
        "script": "scripts/check_performance_hardening_metrics.py",
        "test": "tests/test_check_performance_hardening_metrics.py",
    },
    {
        "bead": "bd-2a6g",
        "kind": "metric_family",
        "family_id": "containment_revocation_latency",
        "title": "Metric family: containment/revocation latency",
        "script": "scripts/check_containment_revocation_metrics.py",
        "test": "tests/test_check_containment_revocation_metrics.py",
    },
    {
        "bead": "bd-jbp1",
        "kind": "metric_family",
        "family_id": "replay_determinism",
        "title": "Metric family: replay determinism",
        "script": "scripts/check_replay_determinism_metrics.py",
        "test": "tests/test_check_replay_determinism_metrics.py",
    },
    {
        "bead": "bd-2ps7",
        "kind": "metric_family",
        "family_id": "adversarial_resilience",
        "title": "Metric family: adversarial resilience",
        "script": "scripts/check_adversarial_resilience_metrics.py",
        "test": "tests/test_check_adversarial_resilience_metrics.py",
    },
    {
        "bead": "bd-2fkq",
        "kind": "metric_family",
        "family_id": "migration_speed_failure",
        "title": "Metric family: migration speed and failure-rate",
        "script": "scripts/check_migration_speed_failure_metrics.py",
        "test": "tests/test_check_migration_speed_failure_metrics.py",
    },
]

DEFAULT_FAMILY_INPUTS: dict[str, Path] = {
    "bd-18ie": ROOT / "artifacts" / "13" / "compatibility_corpus_results.json",
    "bd-ka0n": ROOT / "artifacts" / "perf" / "runtime_vs_node.json",
    "bd-2a6g": ROOT / "artifacts" / "adversarial" / "detection_latency_v1.json",
    "bd-jbp1": ROOT / "artifacts" / "13" / "replay_coverage_matrix.json",
    "bd-2ps7": ROOT / "artifacts" / "adversarial" / "compromise_reduction_v2.json",
    "bd-2fkq": ROOT / "artifacts" / "migration" / "throughput_delta.json",
    "bd-2fkq_evidence": ROOT / "artifacts" / "migration" / "throughput_delta_evidence.json",
}

LEGACY_BEFORE_BASELINE = {
    "commit": "c970b31da",
    "schema_version": "legacy-unversioned-v1",
    "verdict": "PASS",
    "gate_pass": True,
    "structural_beads_passing": 10,
    "metric_families_claimed_passing": 6,
    "measured_recomputation_performed": False,
    "published_losses_hidden": True,
}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_bytes(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return _sha256_bytes(path.read_bytes())


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _parse_rfc3339(ts: Any) -> dt.datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _evaluate_run_window(
    recorded_at_raw: Any,
    now_utc: dt.datetime,
    max_age_days: float,
) -> tuple[dict[str, Any], list[str]]:
    disq: list[str] = []
    if recorded_at_raw is None or (isinstance(recorded_at_raw, str) and not recorded_at_raw.strip()):
        disq.append("missing_run_window_timestamp")
        return (
            {
                "recorded_at_utc": None,
                "age_days": None,
                "is_epoch_sentinel": False,
                "fresh": False,
                "max_age_days": max_age_days,
                "status": "missing",
            },
            disq,
        )

    parsed = _parse_rfc3339(recorded_at_raw)
    if parsed is None:
        disq.append("invalid_run_window_timestamp")
        return (
            {
                "recorded_at_utc": str(recorded_at_raw),
                "age_days": None,
                "is_epoch_sentinel": False,
                "fresh": False,
                "max_age_days": max_age_days,
                "status": "invalid",
            },
            disq,
        )

    is_epoch = parsed.year <= 1970
    age_seconds = (now_utc - parsed).total_seconds()
    age_days = round(age_seconds / 86400.0, 4)
    fresh = True
    status = "fresh"
    if is_epoch:
        fresh = False
        status = "epoch_sentinel"
        disq.append("epoch_sentinel_timestamp")
    elif age_seconds < -300.0:
        fresh = False
        status = "future_timestamp"
        disq.append("future_run_window_timestamp")
    elif age_days > max_age_days:
        fresh = False
        status = "stale"
        disq.append(f"stale_run_window:{age_days:.2f}d>{max_age_days:.2f}d")

    return (
        {
            "recorded_at_utc": parsed.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "age_days": age_days,
            "is_epoch_sentinel": is_epoch,
            "fresh": fresh,
            "max_age_days": max_age_days,
            "status": status,
        },
        disq,
    )


def _normalize_version(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.startswith("franken-node "):
        s = s[len("franken-node ") :].strip()
    return s


def _check_candidate_compatibility(
    candidate: dict[str, Any],
    expected_candidate: dict[str, Any] | None,
) -> tuple[list[str], bool]:
    """Compare measured artifact candidate against expected target release.

    Explicitly detects prior releases carrying the same version string (e.g. `0.2.0`)
    with a different binary SHA-256 or commit digest.
    """
    reasons: list[str] = []
    same_version_different_digest = False

    commit = candidate.get("commit")
    if isinstance(commit, str) and commit.endswith("-dirty"):
        reasons.append(f"dirty_candidate_commit:{commit}")

    binary_sha = candidate.get("binary_sha256")
    if expected_candidate is None:
        if not binary_sha:
            reasons.append("missing_candidate_binary_sha256")
        return reasons, same_version_different_digest

    exp_sha = expected_candidate.get("binary_sha256")
    exp_commit = expected_candidate.get("commit")
    exp_version = _normalize_version(expected_candidate.get("version"))
    act_version = _normalize_version(candidate.get("version"))

    if exp_sha:
        if not binary_sha:
            reasons.append("missing_candidate_binary_sha256")
        elif str(binary_sha).lower() != str(exp_sha).lower():
            reasons.append(
                f"candidate_binary_digest_mismatch:actual={binary_sha}!=expected={exp_sha}"
            )
            if exp_version and act_version and exp_version == act_version:
                same_version_different_digest = True

    if exp_commit:
        if not commit:
            reasons.append("missing_candidate_commit")
        else:
            c_clean = str(commit).lower()
            e_clean = str(exp_commit).lower()
            if not (c_clean == e_clean or e_clean.startswith(c_clean) or c_clean.startswith(e_clean)):
                reasons.append(f"candidate_commit_mismatch:actual={commit}!=expected={exp_commit}")
                if exp_version and act_version and exp_version == act_version:
                    same_version_different_digest = True

    if exp_version and act_version and exp_version != act_version:
        reasons.append(f"candidate_version_mismatch:actual={act_version}!=expected={exp_version}")

    return reasons, same_version_different_digest


def _wilson_ci95_bp(successes: int, trials: int, z: float = 1.96) -> dict[str, Any]:
    if trials <= 0:
        return {"successes": successes, "trials": trials, "lower_bp": 0, "upper_bp": 0}
    p = successes / trials
    z2 = z * z
    denom = 1.0 + z2 / trials
    center = (p + z2 / (2.0 * trials)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * trials)) / trials)) / denom
    low = max(0.0, center - margin)
    high = min(1.0, center + margin)
    return {
        "successes": successes,
        "trials": trials,
        "lower_bp": int(round(low * 10000.0)),
        "upper_bp": int(round(high * 10000.0)),
    }


def _nearest_rank_percentile(sorted_vals: list[float], pct: float) -> float:
    n = len(sorted_vals)
    if n == 0:
        raise ValueError("empty percentile population")
    if pct <= 0.0:
        return sorted_vals[0]
    if pct >= 100.0:
        return sorted_vals[-1]
    rank = max(1, min(n, math.ceil((pct / 100.0) * n)))
    return sorted_vals[rank - 1]


def _load_measured_json(path: Path | None) -> tuple[dict[str, Any] | None, str | None, str | None]:
    if path is None:
        return None, None, "input_path_not_configured"
    if not path.is_file():
        return None, None, f"artifact_not_found:{path}"
    raw = path.read_bytes()
    digest = _sha256_bytes(raw)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, digest, f"malformed_json:{exc}"
    if not isinstance(parsed, dict):
        return None, digest, "malformed_json_root_not_object"
    return parsed, digest, None


def _finalize_family_result(
    *,
    bead_id: str,
    family_id: str,
    title: str,
    source_path: Path | None,
    raw_input_digest: str | None,
    candidate: dict[str, Any],
    references: list[dict[str, Any]],
    mode: str | None,
    denominator: int,
    units: str,
    budget: dict[str, Any],
    uncertainty: dict[str, Any],
    run_window: dict[str, Any],
    raw_recomputed: dict[str, Any],
    raw_losses: list[dict[str, Any]],
    summary_contradictions: list[str],
    malformed_reasons: list[str],
    disqualification_reasons: list[str],
    missing_reason: str | None = None,
    same_version_different_digest: bool = False,
) -> dict[str, Any]:
    all_malformed = list(malformed_reasons) + list(summary_contradictions)
    budget_failed = len(raw_losses) > 0

    if missing_reason is not None and not all_malformed:
        publication_status = "MISSING"
        publication_valid = False
        measured_status = "MISSING"
    elif all_malformed:
        publication_status = "MALFORMED"
        publication_valid = False
        measured_status = "MALFORMED"
    elif budget_failed:
        publication_status = "VALID_LOSS"
        publication_valid = True
        measured_status = "FAIL"
    elif any(
        r.startswith(("candidate_", "dirty_candidate", "missing_candidate"))
        for r in disqualification_reasons
    ):
        publication_status = "STALE_OR_PRIOR_RELEASE"
        publication_valid = True
        measured_status = "INCOMPATIBLE"
    elif any(
        r.startswith(("stale_run_window", "epoch_sentinel", "future_run_window", "missing_run_window", "invalid_run_window"))
        for r in disqualification_reasons
    ):
        publication_status = "STALE_OR_PRIOR_RELEASE"
        publication_valid = True
        measured_status = "STALE"
    elif disqualification_reasons:
        publication_status = "VALID_LOSS"
        publication_valid = True
        measured_status = "FAIL"
    else:
        publication_status = "VALID_PASS"
        publication_valid = True
        measured_status = "PASS"

    measured_pass = measured_status == "PASS"

    return {
        "bead_id": bead_id,
        "family_id": family_id,
        "title": title,
        "source_path": str(source_path) if source_path is not None else None,
        "raw_input_digest": raw_input_digest,
        "candidate": candidate,
        "references": references,
        "mode": mode,
        "denominator": denominator,
        "units": units,
        "budget": budget,
        "uncertainty": uncertainty,
        "run_window": run_window,
        "missing_reason": missing_reason,
        "raw_recomputed": raw_recomputed,
        "raw_losses": raw_losses,
        "summary_contradictions": summary_contradictions,
        "malformed_reasons": malformed_reasons,
        "disqualification_reasons": disqualification_reasons,
        "same_version_different_digest": same_version_different_digest,
        "publication_status": publication_status,
        "publication_valid": publication_valid,
        "measured_status": measured_status,
        "measured_pass": measured_pass,
    }


def evaluate_compatibility_family(
    path: Path | None,
    *,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """bd-18ie: Independently recompute compatibility correctness from per_test_results."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    payload, digest, load_err = _load_measured_json(path)
    empty_window = {
        "recorded_at_utc": None,
        "age_days": None,
        "is_epoch_sentinel": False,
        "fresh": False,
        "max_age_days": max_age_days,
        "status": "missing",
    }
    if payload is None:
        is_missing = load_err is not None and (
            load_err.startswith("artifact_not_found") or load_err == "input_path_not_configured"
        )
        return _finalize_family_result(
            bead_id="bd-18ie",
            family_id="compatibility_correctness",
            title="Metric family: compatibility correctness",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode=None,
            denominator=0,
            units="percent",
            budget={"overall_min_pct": 95.0, "core_min_pct": 99.0, "high_value_min_pct": 95.0, "edge_min_pct": 90.0, "per_family_min_pct": 80.0},
            uncertainty={},
            run_window=empty_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[] if is_missing else [str(load_err)],
            disqualification_reasons=[],
            missing_reason=load_err if is_missing else None,
        )

    malformed: list[str] = []
    contradictions: list[str] = []
    losses: list[dict[str, Any]] = []
    disq: list[str] = []

    corpus = payload.get("corpus") if isinstance(payload.get("corpus"), dict) else {}
    prov = payload.get("run_provenance") if isinstance(payload.get("run_provenance"), dict) else {}
    thresholds = payload.get("thresholds") if isinstance(payload.get("thresholds"), dict) else {}

    overall_min = float(thresholds.get("overall_pass_rate_min_pct", 95.0))
    family_min = float(thresholds.get("per_family_pass_rate_min_pct", 80.0))
    band_mins_raw = thresholds.get("band_pass_rate_min_pct")
    band_mins = (
        {str(k): float(v) for k, v in band_mins_raw.items() if _is_finite_number(v)}
        if isinstance(band_mins_raw, dict)
        else {"core": 99.0, "high-value": 95.0, "edge": 90.0}
    )
    budget = {
        "overall_min_pct": overall_min,
        "per_family_min_pct": family_min,
        "band_min_pct": band_mins,
    }

    prod_rt = corpus.get("product_runtime") if isinstance(corpus.get("product_runtime"), dict) else {}
    product_id = prod_rt.get("runtime_id")
    if (product_id != "franken-engine-native"
            or prod_rt.get("runtime_name", product_id) != product_id
            or prod_rt.get("is_reference", False) is not False):
        malformed.append("invalid_product_runtime")
    candidate = {
        "version": _normalize_version(prod_rt.get("version") or corpus.get("franken_node_version")),
        "binary_sha256": prov.get("binary_sha256"),
        "commit": prov.get("franken_node_build_git_sha") or prov.get("source_revision"),
        "corpus_version": corpus.get("corpus_version"),
    }
    references = []
    runtimes = corpus.get("reference_runtimes")
    if isinstance(runtimes, list):
        for runtime in runtimes:
            if not isinstance(runtime, dict):
                continue  # The observation verifier rejects malformed references below.
            identity = runtime.get("runtime_id")
            if runtime.get("runtime_name", identity) != identity or runtime.get("is_reference", True) is not True:
                malformed.append("invalid_reference_runtime")
            references.append({"name": str(identity), "version": str(runtime.get("version", ""))})
    mode = corpus.get("policy_mode")

    run_window, rw_disq = _evaluate_run_window(corpus.get("generated_at_utc"), now, max_age_days)
    disq.extend(rw_disq)

    cand_disq, same_ver_diff_dig = _check_candidate_compatibility(candidate, expected_candidate)
    disq.extend(cand_disq)

    results = payload.get("per_test_results")
    if not isinstance(results, list) or len(results) == 0:
        malformed.append("empty_or_missing_per_test_results")
        return _finalize_family_result(
            bead_id="bd-18ie",
            family_id="compatibility_correctness",
            title="Metric family: compatibility correctness",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="percent",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    # Bind the semantic rows as well as the actual runtime versions and
    # observations. A triad can legitimately disagree with Bun when it matches
    # Node. The corpus verifier also handles Bun-only reference dyads.
    try:
        observations = corpus_gate.compute_runtime_observations_digest(payload)
        if observations != corpus.get("runtime_observations_digest"):
            contradictions.append("runtime_observations_digest_mismatch")
        if corpus_gate.compute_result_digest(results) != corpus.get("result_digest"):
            contradictions.append("result_digest_mismatch")
    except (TypeError, ValueError, OverflowError) as error:
        malformed.append(f"invalid_runtime_observations:{error}")

    seen_ids: set[str] = set()
    band_counts: dict[str, list[int]] = {}
    fam_counts: dict[str, list[int]] = {}
    passed_total = 0
    failed_total = 0
    errored_total = 0
    skipped_total = 0

    for idx, row in enumerate(results):
        if not isinstance(row, dict):
            malformed.append(f"per_test_results[{idx}]_not_object")
            continue
        tid = row.get("test_id")
        if not isinstance(tid, str) or not tid.strip():
            malformed.append(f"per_test_results[{idx}]_missing_test_id")
            continue
        if tid in seen_ids:
            malformed.append(f"duplicate_test_id:{tid}")
            continue
        seen_ids.add(tid)

        status = str(row.get("status", "")).lower()
        if status not in {"pass", "fail", "error", "skip"}:
            malformed.append(f"invalid_test_status:{tid}:{status}")
            continue
        band = str(row.get("band", "")).strip()
        fam = str(row.get("api_family", "")).strip()
        if not band or not fam:
            malformed.append(f"missing_band_or_family:{tid}")
            continue

        b_entry = band_counts.setdefault(band, [0, 0])
        f_entry = fam_counts.setdefault(fam, [0, 0])
        b_entry[0] += 1
        f_entry[0] += 1
        if status == "pass":
            passed_total += 1
            b_entry[1] += 1
            f_entry[1] += 1
        elif status == "fail":
            failed_total += 1
        elif status == "error":
            errored_total += 1
        elif status == "skip":
            skipped_total += 1

    total = len(seen_ids)
    if total == 0:
        malformed.append("zero_valid_test_cases")
        overall_pct = 0.0
    else:
        overall_pct = round(passed_total * 100.0 / total, 2)

    recomputed_bands = {
        band: {"total": tot, "passed": pas, "pass_rate_pct": round(pas * 100.0 / tot, 2)}
        for band, (tot, pas) in sorted(band_counts.items())
    }
    recomputed_fams = {
        fam: {"total": tot, "passed": pas, "pass_rate_pct": round(pas * 100.0 / tot, 2)}
        for fam, (tot, pas) in sorted(fam_counts.items())
    }

    # Verify declared summaries against raw recomputation (catches favorable summaries over failing raw data!)
    decl_totals = payload.get("totals")
    if isinstance(decl_totals, dict):
        if decl_totals.get("total_test_cases") != total:
            contradictions.append(
                f"totals.total_test_cases:{decl_totals.get('total_test_cases')}!=recomputed:{total}"
            )
        if decl_totals.get("passed_test_cases") != passed_total:
            contradictions.append(
                f"totals.passed_test_cases:{decl_totals.get('passed_test_cases')}!=recomputed:{passed_total}"
            )
        decl_pct = decl_totals.get("overall_pass_rate_pct")
        if _is_finite_number(decl_pct) and abs(float(decl_pct) - overall_pct) > 0.05:
            contradictions.append(f"totals.overall_pass_rate_pct:{decl_pct}!=recomputed:{overall_pct}")

    for b_decl in payload.get("bands") or []:
        if not isinstance(b_decl, dict):
            continue
        bname = str(b_decl.get("band", ""))
        rec = recomputed_bands.get(bname)
        if rec is None:
            contradictions.append(f"declared_band_absent_in_raw:{bname}")
            continue
        if b_decl.get("total") != rec["total"] or b_decl.get("passed") != rec["passed"]:
            contradictions.append(
                f"band_{bname}_counts:{b_decl.get('passed')}/{b_decl.get('total')}!=recomputed:{rec['passed']}/{rec['total']}"
            )
        if _is_finite_number(b_decl.get("pass_rate_pct")) and abs(float(b_decl["pass_rate_pct"]) - rec["pass_rate_pct"]) > 0.05:
            contradictions.append(
                f"band_{bname}_pct:{b_decl['pass_rate_pct']}!=recomputed:{rec['pass_rate_pct']}"
            )

    for f_decl in payload.get("api_families") or []:
        if not isinstance(f_decl, dict):
            continue
        fname = str(f_decl.get("family", ""))
        rec = recomputed_fams.get(fname)
        if rec is None:
            contradictions.append(f"declared_family_absent_in_raw:{fname}")
            continue
        if f_decl.get("total") != rec["total"] or f_decl.get("passed") != rec["passed"]:
            contradictions.append(
                f"family_{fname}_counts:{f_decl.get('passed')}/{f_decl.get('total')}!=recomputed:{rec['passed']}/{rec['total']}"
            )

    # Exact threshold evaluation (equality passes, one-under fails)
    if total > 0 and (passed_total * 100.0 + 1e-9) < overall_min * total:
        losses.append({
            "scope": "overall",
            "passed": passed_total,
            "total": total,
            "actual_pct": overall_pct,
            "budget_min_pct": overall_min,
            "reason": "overall_pass_rate_below_floor",
        })
    for band, min_pct in sorted(band_mins.items()):
        rec = recomputed_bands.get(band)
        if rec is None:
            losses.append({
                "scope": f"band:{band}",
                "passed": 0,
                "total": 0,
                "actual_pct": 0.0,
                "budget_min_pct": min_pct,
                "reason": "required_band_missing",
            })
        elif (rec["passed"] * 100.0 + 1e-9) < min_pct * rec["total"]:
            losses.append({
                "scope": f"band:{band}",
                "passed": rec["passed"],
                "total": rec["total"],
                "actual_pct": rec["pass_rate_pct"],
                "budget_min_pct": min_pct,
                "reason": "band_pass_rate_below_floor",
            })
    for fam, rec in sorted(recomputed_fams.items()):
        if (rec["passed"] * 100.0 + 1e-9) < family_min * rec["total"]:
            losses.append({
                "scope": f"family:{fam}",
                "passed": rec["passed"],
                "total": rec["total"],
                "actual_pct": rec["pass_rate_pct"],
                "budget_min_pct": family_min,
                "reason": "family_pass_rate_below_floor",
            })

    ci_gate = payload.get("ci_gate")
    if isinstance(ci_gate, dict) and ci_gate.get("threshold_met") is True and losses:
        contradictions.append("ci_gate.threshold_met=true contradicts recomputed threshold losses")

    if losses:
        disq.append(f"compatibility_threshold_losses:{len(losses)}")

    return _finalize_family_result(
        bead_id="bd-18ie",
        family_id="compatibility_correctness",
        title="Metric family: compatibility correctness",
        source_path=path,
        raw_input_digest=digest,
        candidate=candidate,
        references=references,
        mode=mode,
        denominator=total,
        units="percent",
        budget=budget,
        uncertainty={"overall_wilson_ci95_bp": _wilson_ci95_bp(passed_total, total)},
        run_window=run_window,
        raw_recomputed={
            "total_test_cases": total,
            "passed_test_cases": passed_total,
            "failed_test_cases": failed_total,
            "errored_test_cases": errored_total,
            "skipped_test_cases": skipped_total,
            "overall_pass_rate_pct": overall_pct,
            "bands": recomputed_bands,
            "api_families": recomputed_fams,
        },
        raw_losses=losses,
        summary_contradictions=contradictions,
        malformed_reasons=malformed,
        disqualification_reasons=disq,
        same_version_different_digest=same_ver_diff_dig,
    )


_HC003_WORKLOADS = {"hello", "json_roundtrip", "compute_loop", "fs_read", "loopback_http", "require_pkg"}
_HC003_BOOTSTRAP_SEED = 20260924
_HC003_RESAMPLES = 2000


def _hc003_interval(candidate: list[float], reference: list[float]) -> list[float]:
    """Replay the prescribed percentile bootstrap in recorded round order."""
    rng = random.Random(_HC003_BOOTSTRAP_SEED)
    ratios = []
    for _ in range(_HC003_RESAMPLES):
        numerator = statistics.median(rng.choices(candidate, k=len(candidate)))
        denominator = statistics.median(rng.choices(reference, k=len(reference)))
        ratios.append(numerator / denominator)
    ratios.sort()
    return [ratios[int(q * (len(ratios) - 1))] for q in (0.025, 0.975)]


def evaluate_performance_hardening_family(
    path: Path | None,
    *,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """bd-ka0n: Independently recompute HC-003 latency ratios & cold-start from raw samples."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    payload, digest, load_err = _load_measured_json(path)
    empty_window = {
        "recorded_at_utc": None,
        "age_days": None,
        "is_epoch_sentinel": False,
        "fresh": False,
        "max_age_days": max_age_days,
        "status": "missing",
    }
    if payload is None:
        is_missing = load_err is not None and (
            load_err.startswith("artifact_not_found") or load_err == "input_path_not_configured"
        )
        return _finalize_family_result(
            bead_id="bd-ka0n",
            family_id="performance_under_hardening",
            title="Metric family: performance under hardening",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode=None,
            denominator=0,
            units="latency_ratio_vs_node",
            budget={"ratio_ceiling": 1.10, "cold_start_budget_ms": 200.0},
            uncertainty={},
            run_window=empty_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[] if is_missing else [str(load_err)],
            disqualification_reasons=[],
            missing_reason=load_err if is_missing else None,
        )

    malformed: list[str] = []
    contradictions: list[str] = []
    losses: list[dict[str, Any]] = []
    disq: list[str] = []

    if "signature" in payload:
        try:
            signature_valid = runtime_bench.verify_report_ed25519(payload)
        except (TypeError, ValueError):
            signature_valid = False
        if not signature_valid:
            malformed.append("invalid_benchmark_signature")
    if payload.get("claim_id") != "HC-003" or payload.get("schema_version") != runtime_bench.SCHEMA_VERSION:
        malformed.append("invalid_hc003_report")

    host = payload.get("host") if isinstance(payload.get("host"), dict) else {}
    ratio_ceiling_raw = payload.get("ratio_ceiling")
    if not _is_finite_number(ratio_ceiling_raw) or not 0 < ratio_ceiling_raw <= 1.10:
        malformed.append(f"invalid_ratio_ceiling:{ratio_ceiling_raw}")
        ratio_ceiling = 1.10
    else:
        ratio_ceiling = float(ratio_ceiling_raw)

    # Older publications rounded both samples and intervals. Keep their losses
    # visible, but never qualify a build from such a report.
    exact = "bootstrap_seed" in payload or "bootstrap_resamples" in payload
    if not exact:
        disq.append("missing_bootstrap_parameters")
    elif (payload.get("bootstrap_seed"), payload.get("bootstrap_resamples")) != (
        _HC003_BOOTSTRAP_SEED, _HC003_RESAMPLES
    ):
        malformed.append("invalid_bootstrap_parameters")

    cold_budget_obj = payload.get("cold_start_budget") if isinstance(payload.get("cold_start_budget"), dict) else {}
    budgets = runtime_bench.load_perf_budgets() or {}
    profile = cold_budget_obj.get("profile")
    cold_budget_ms = budgets.get("profiles", {}).get(str(profile), {}).get("cold_start_ms")
    if not _is_finite_number(cold_budget_ms) or cold_budget_obj.get("cold_start_budget_ms") != cold_budget_ms:
        malformed.append("invalid_cold_start_budget")
        cold_budget_ms = 200.0
    budget = {"ratio_ceiling": ratio_ceiling, "cold_start_budget_ms": cold_budget_ms}

    candidate = {
        "version": _normalize_version(host.get("franken_node_version")),
        "binary_sha256": host.get("franken_node_sha256"),
        "commit": host.get("franken_node_commit"),
        "engine_commit": host.get("franken_engine_commit"),
    }
    references = []
    if host.get("node_version"):
        references.append({"name": "node", "version": str(host["node_version"])})
    if host.get("bun_version"):
        references.append({"name": "bun", "version": str(host["bun_version"])})
    mode = payload.get("policy")

    ts_raw = payload.get("generated_at_utc") or payload.get("generated_at") or payload.get("recorded_at_utc")
    run_window, rw_disq = _evaluate_run_window(ts_raw, now, max_age_days)
    disq.extend(rw_disq)

    cand_disq, same_ver_diff_dig = _check_candidate_compatibility(candidate, expected_candidate)
    disq.extend(cand_disq)

    workloads = payload.get("workloads")
    if not isinstance(workloads, dict) or len(workloads) == 0:
        malformed.append("empty_or_missing_workloads")
        return _finalize_family_result(
            bead_id="bd-ka0n",
            family_id="performance_under_hardening",
            title="Metric family: performance under hardening",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="latency_ratio_vs_node",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    if set(workloads) != _HC003_WORKLOADS:
        malformed.append(f"unexpected_workload_set:{sorted(set(workloads) ^ _HC003_WORKLOADS)}")
    triad = payload.get("active_runtimes") == ["node", "franken-node", "bun"]
    if not triad and payload.get("active_runtimes") != ["node", "franken-node"]:
        malformed.append("invalid_active_runtimes")
    def replay_interval(name: str, field: str, candidate_ms: list[float], reference_ms: list[float]) -> list[float]:
        interval = _hc003_interval(candidate_ms, reference_ms)
        reported = workloads[name].get(field)
        if not (isinstance(reported, list) and len(reported) == 2
                and all(_is_finite_number(x) for x in reported) and 0 < reported[0] <= reported[1]):
            malformed.append(f"workload_{name}_invalid_{field}")
        elif exact and reported != interval:
            contradictions.append(f"workload_{name}.{field}:{reported}!=recomputed:{interval}")
        return interval

    recomputed_workloads: dict[str, dict[str, Any]] = {}
    ci95_summary: dict[str, Any] = {}
    bun_intervals: dict[str, list[float]] = {}
    outcomes_match = True
    total_samples = 0

    for wname, w in sorted(workloads.items()):
        if not isinstance(w, dict):
            malformed.append(f"workload_{wname}_not_object")
            continue
        f_samples = w.get("franken_samples_ms")
        n_samples = w.get("node_samples_ms")
        if not isinstance(f_samples, list) or not isinstance(n_samples, list) or not f_samples or not n_samples:
            malformed.append(f"workload_{wname}_empty_samples")
            continue
        if any(not _is_finite_number(x) or float(x) <= 0.0 for x in f_samples):
            malformed.append(f"workload_{wname}_nonpositive_franken_duration")
            continue
        if any(not _is_finite_number(x) or float(x) <= 0.0 for x in n_samples):
            malformed.append(f"workload_{wname}_nonpositive_node_duration")
            continue
        if len(f_samples) != len(n_samples) or len(f_samples) != w.get("runs") or len(f_samples) < 3:
            malformed.append(f"workload_{wname}_incomplete_rounds")
            continue
        warmup = w.get("warmup")
        if type(warmup) is not int or warmup < 0:
            malformed.append(f"workload_{wname}_invalid_warmup")
        elif (len(f_samples) < budgets.get("meta", {}).get("min_iterations", 30)
              or warmup < budgets.get("meta", {}).get("warmup_iterations", 5)):
            disq.append(f"workload_{wname}_insufficient_iterations")

        f_vals = [float(x) for x in f_samples]
        n_vals = [float(x) for x in n_samples]
        total_samples += min(len(f_vals), len(n_vals))

        # Order-invariant median recomputation
        f_med = statistics.median(sorted(f_vals))
        n_med = statistics.median(sorted(n_vals))
        ratio = f_med / n_med

        decl_f_med = w.get("franken_median_ms")
        decl_n_med = w.get("node_median_ms")
        decl_ratio = w.get("median_ratio")
        if _is_finite_number(decl_f_med) and abs(float(decl_f_med) - f_med) > 0.05:
            contradictions.append(f"workload_{wname}.franken_median_ms:{decl_f_med}!=recomputed:{f_med:.3f}")
        if _is_finite_number(decl_n_med) and abs(float(decl_n_med) - n_med) > 0.05:
            contradictions.append(f"workload_{wname}.node_median_ms:{decl_n_med}!=recomputed:{n_med:.3f}")
        if _is_finite_number(decl_ratio) and abs(float(decl_ratio) - ratio) > 0.005:
            contradictions.append(f"workload_{wname}.median_ratio:{decl_ratio}!=recomputed:{ratio:.4f}")

        ci95_low, ci95_high = replay_interval(wname, "ratio_ci95", f_vals, n_vals)

        interleave = str(w.get("interleave_mode", "")).strip()
        if interleave != ("randomized_triad" if triad else "randomized_pair"):
            malformed.append(f"workload_{wname}_invalid_interleave_mode")

        f_exit = w.get("franken_exit_code")
        n_exit = w.get("node_exit_code", None if exact else 0)
        for runtime in (("franken", "node", "bun") if triad else ("franken", "node")):
            if not isinstance(w.get(f"{runtime}_stdout"), str):
                malformed.append(f"workload_{wname}_missing_{runtime}_stdout")
            if type(w.get(f"{runtime}_exit_code")) is not int and (runtime != "node" or exact):
                malformed.append(f"workload_{wname}_missing_{runtime}_exit_code")
        stdout_match = w.get("franken_stdout") == w.get("node_stdout")

        w_losses: list[str] = []
        if triad:
            b_samples = w.get("bun_samples_ms")
            if (not isinstance(b_samples, list) or len(b_samples) != len(f_vals)
                    or any(not _is_finite_number(x) or x <= 0 for x in b_samples)):
                malformed.append(f"workload_{wname}_invalid_bun_samples")
            else:
                bun_intervals[wname] = replay_interval(wname, "franken_vs_bun_ratio_ci95", f_vals, b_samples)
            if w.get("bun_exit_code") != 0 or w.get("bun_stdout") != w.get("node_stdout"):
                w_losses.append("bun_exit_or_stdout_mismatch")
        elif "bun_samples_ms" in w or "franken_vs_bun_ratio_ci95" in w:
            malformed.append(f"workload_{wname}_unexpected_bun_result")
        if f_exit != 0 or n_exit != 0:
            w_losses.append(f"nonzero_exit:franken={f_exit},node={n_exit}")
        if not stdout_match:
            w_losses.append("stdout_mismatch_vs_node")
        if w_losses:
            outcomes_match = False
        # Exact equality passes, one-over fails!
        if ratio > ratio_ceiling:
            w_losses.append(f"median_ratio_exceeds_ceiling:{ratio:.4f}>{ratio_ceiling:.4f}")
        if ci95_high > ratio_ceiling:
            w_losses.append(f"ratio_ci95_high_exceeds_ceiling:{ci95_high:.4f}>{ratio_ceiling:.4f}")

        if str(w.get("verdict", "")).upper() == "PASS" and w_losses:
            contradictions.append(f"workload_{wname}.verdict=PASS contradicts recomputed losses:{w_losses}")
        elif w.get("verdict") != "PASS" and not w_losses:
            disq.append(f"workload_{wname}_not_reported_passing")

        if w_losses:
            losses.append({
                "workload": wname,
                "franken_median_ms": round(f_med, 3),
                "node_median_ms": round(n_med, 3),
                "median_ratio": round(ratio, 4),
                "ratio_ci95": [ci95_low, ci95_high],
                "ratio_ceiling": ratio_ceiling,
                "reasons": w_losses,
            })

        recomputed_workloads[wname] = {
            "runs": len(f_vals),
            "franken_median_ms": round(f_med, 3),
            "node_median_ms": round(n_med, 3),
            "median_ratio": round(ratio, 4),
            "ratio_ci95": [ci95_low, ci95_high],
            "interleave_mode": interleave,
            "stdout_match": stdout_match,
            "within_budget": len(w_losses) == 0,
        }
        ci95_summary[wname] = [ci95_low, ci95_high]

    # The producer's top-level verdict covers the Node ratios. Its separate
    # cold-start verdict and the optional Bun race have their own thresholds.
    if str(payload.get("verdict", "")).upper() == "PASS" and losses:
        contradictions.append("top_level verdict=PASS contradicts recomputed workload losses")
    elif payload.get("verdict") != "PASS" and not losses:
        disq.append("benchmark_not_reported_passing")

    cold_first = None
    cold_verdict = None
    if "hello" in recomputed_workloads and cold_budget_obj:
        hello = workloads["hello"]
        hello_med = statistics.median(hello["franken_samples_ms"])
        decl_hello = cold_budget_obj.get("hello_p50_ms")
        # Legacy reports rounded each observation to milliseconds with three
        # decimals before publishing. The separately rounded median can differ
        # by a microsecond. They remain ineligible for qualification above.
        if not _is_finite_number(decl_hello) or (
            decl_hello != round(hello_med, 3) if exact else abs(decl_hello - hello_med) > 0.001
        ):
            contradictions.append(
                f"cold_start_budget.hello_p50_ms:{decl_hello}!=recomputed:{hello_med}"
            )
        runtimes = hello.get("runtimes")
        runtime = runtimes.get("franken-node") if isinstance(runtimes, dict) else None
        measured = runtime.get("cold_start_ms") if isinstance(runtime, dict) else None
        if not _is_finite_number(measured) or measured <= 0:
            malformed.append("missing_or_invalid_hello_cold_start_ms")
        else:
            cold_first = measured
            declared = cold_budget_obj.get("hello_cold_first_ms")
            if not _is_finite_number(declared) or declared != measured:
                contradictions.append(f"cold_start_budget.hello_cold_first_ms:{declared}!=measured:{measured}")
            if measured > cold_budget_ms:
                losses.append({
                    "workload": "cold_start_hello_first",
                    "cold_start_ms": measured,
                    "budget_ms": cold_budget_ms,
                    "reasons": [f"first_launch_exceeds_budget:{measured}>{cold_budget_ms}"],
                })
            meta = budgets.get("meta", {})
            sufficient = (
                len(hello["franken_samples_ms"]) >= meta.get("min_iterations", 30)
                and type(hello.get("warmup")) is int and hello["warmup"] >= meta.get("warmup_iterations", 5)
            )
            within = max(measured, hello_med) <= cold_budget_ms
            cold_verdict = "PASS" if within and sufficient else "FAIL"
            for key, expected in (("within_budget", within), ("sufficient_iterations", sufficient),
                                  ("verdict", cold_verdict)):
                observed = cold_budget_obj.get(key)
                if type(observed) is not type(expected) or observed != expected:
                    contradictions.append(f"cold_start_budget.{key}:{observed}!=recomputed:{expected}")
        if hello_med > cold_budget_ms:
            losses.append({
                "workload": "cold_start_hello_p50",
                "franken_median_ms": hello_med,
                "budget_ms": cold_budget_ms,
                "reasons": [f"cold_start_exceeds_budget:{hello_med}>{cold_budget_ms}"],
            })

    bun_verdict = None
    if triad and set(bun_intervals) == _HC003_WORKLOADS:
        faster = outcomes_match and all(high < 1.0 for _, high in bun_intervals.values())
        bun_verdict = "PASS" if faster else "FAIL"
    if "bun_verdict" in payload and payload["bun_verdict"] != bun_verdict:
        contradictions.append(f"bun_verdict:{payload['bun_verdict']}!=recomputed:{bun_verdict}")

    if losses:
        disq.append(f"performance_budget_losses:{len(losses)}")

    return _finalize_family_result(
        bead_id="bd-ka0n",
        family_id="performance_under_hardening",
        title="Metric family: performance under hardening",
        source_path=path,
        raw_input_digest=digest,
        candidate=candidate,
        references=references,
        mode=mode,
        denominator=len(recomputed_workloads),
        units="latency_ratio_vs_node",
        budget=budget,
        uncertainty={"sample_pairs_total": total_samples, "ratio_ci95_by_workload": ci95_summary,
                     "franken_vs_bun_ratio_ci95_by_workload": bun_intervals},
        run_window=run_window,
        raw_recomputed={
            "workloads_evaluated": len(recomputed_workloads),
            "hello_cold_first_ms": cold_first,
            "cold_start_verdict": cold_verdict,
            "bun_verdict": bun_verdict,
            "workloads_within_budget": sum(1 for v in recomputed_workloads.values() if v["within_budget"]),
            "workloads": recomputed_workloads,
        },
        raw_losses=losses,
        summary_contradictions=contradictions,
        malformed_reasons=malformed,
        disqualification_reasons=disq,
        same_version_different_digest=same_ver_diff_dig,
    )


def evaluate_containment_revocation_family(
    path: Path | None,
    *,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """bd-2a6g: Independently recompute containment/revocation p50/p95/p99 from raw cases."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    payload, digest, load_err = _load_measured_json(path)
    empty_window = {
        "recorded_at_utc": None,
        "age_days": None,
        "is_epoch_sentinel": False,
        "fresh": False,
        "max_age_days": max_age_days,
        "status": "missing",
    }
    if payload is None:
        is_missing = load_err is not None and (
            load_err.startswith("artifact_not_found") or load_err == "input_path_not_configured"
        )
        return _finalize_family_result(
            bead_id="bd-2a6g",
            family_id="containment_revocation_latency",
            title="Metric family: containment/revocation latency",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode="strict",
            denominator=0,
            units="milliseconds",
            budget={"p95_max_ms": 50.0, "required_containment_rate_pct": 100.0},
            uncertainty={},
            run_window=empty_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[] if is_missing else [str(load_err)],
            disqualification_reasons=[],
            missing_reason=load_err if is_missing else None,
        )

    malformed: list[str] = []
    contradictions: list[str] = []
    losses: list[dict[str, Any]] = []
    disq: list[str] = []

    pass_crit = payload.get("pass_criterion") if isinstance(payload.get("pass_criterion"), dict) else {}
    crit_str = str(pass_crit.get("criterion", "p95<=50ms"))
    m = re.search(r"p95\s*<=\s*([0-9]+(?:\.[0-9]+)?)\s*ms", crit_str)
    budget_p95_ms = float(m.group(1)) if m else 50.0
    budget = {"p95_max_ms": budget_p95_ms, "required_containment_rate_pct": 100.0}

    prov = payload.get("candidate") or payload.get("binary_provenance") or {}
    if not isinstance(prov, dict):
        prov = {}
    candidate = {
        "version": _normalize_version(prov.get("version")),
        "binary_sha256": prov.get("binary_sha256") or prov.get("sha256"),
        "commit": prov.get("commit") or prov.get("measured_at_commit"),
    }
    references = [{"name": "measurement_boundary", "version": str(payload.get("measurement_boundary", ""))}]
    mode = str(payload.get("policy_mode") or "strict")

    run_window, rw_disq = _evaluate_run_window(payload.get("generated_at_utc"), now, max_age_days)
    disq.extend(rw_disq)

    cand_disq, same_ver_diff_dig = _check_candidate_compatibility(candidate, expected_candidate)
    disq.extend(cand_disq)

    cases = payload.get("cases")
    if not isinstance(cases, list) or len(cases) == 0:
        malformed.append("empty_or_missing_cases")
        return _finalize_family_result(
            bead_id="bd-2a6g",
            family_id="containment_revocation_latency",
            title="Metric family: containment/revocation latency",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="milliseconds",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    seen_ids: set[str] = set()
    latencies: list[float] = []
    uncontained_cases: list[str] = []

    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            malformed.append(f"cases[{idx}]_not_object")
            continue
        cid = case.get("case_id")
        if not isinstance(cid, str) or not cid.strip():
            malformed.append(f"cases[{idx}]_missing_case_id")
            continue
        if cid in seen_ids:
            malformed.append(f"duplicate_case_id:{cid}")
            continue
        seen_ids.add(cid)

        ms = case.get("spawn_to_block_ms")
        if not _is_finite_number(ms) or float(ms) <= 0.0:
            malformed.append(f"nonpositive_latency:{cid}:{ms}")
            continue
        latencies.append(float(ms))

        if not (case.get("blocked") is True and case.get("contained") is True):
            uncontained_cases.append(cid)

    if not latencies:
        malformed.append("zero_valid_latency_samples")
        return _finalize_family_result(
            bead_id="bd-2a6g",
            family_id="containment_revocation_latency",
            title="Metric family: containment/revocation latency",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="milliseconds",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    sorted_lat = sorted(latencies)
    p50_ms = round(_nearest_rank_percentile(sorted_lat, 50.0), 3)
    p95_ms = round(_nearest_rank_percentile(sorted_lat, 95.0), 3)
    p99_ms = round(_nearest_rank_percentile(sorted_lat, 99.0), 3)
    max_ms = round(sorted_lat[-1], 3)

    if payload.get("sample_count") is not None and payload.get("sample_count") != len(sorted_lat):
        contradictions.append(f"sample_count:{payload.get('sample_count')}!=recomputed:{len(sorted_lat)}")
    if _is_finite_number(payload.get("p95_ms")) and abs(float(payload["p95_ms"]) - p95_ms) > 0.05:
        contradictions.append(f"p95_ms:{payload['p95_ms']}!=recomputed:{p95_ms}")
    if _is_finite_number(payload.get("max_ms")) and abs(float(payload["max_ms"]) - max_ms) > 0.05:
        contradictions.append(f"max_ms:{payload['max_ms']}!=recomputed:{max_ms}")

    if p95_ms > budget_p95_ms + 1e-9:
        losses.append({
            "metric": "p95_ms",
            "actual_ms": p95_ms,
            "budget_max_ms": budget_p95_ms,
            "reason": "containment_p95_exceeds_budget",
        })
    if uncontained_cases:
        losses.append({
            "metric": "containment_rate",
            "uncontained_cases": uncontained_cases,
            "reason": "uncontained_adversarial_cases",
        })

    if pass_crit.get("passed") is True and losses:
        contradictions.append("pass_criterion.passed=true contradicts recomputed containment losses")

    if losses:
        disq.append(f"containment_budget_losses:{len(losses)}")

    return _finalize_family_result(
        bead_id="bd-2a6g",
        family_id="containment_revocation_latency",
        title="Metric family: containment/revocation latency",
        source_path=path,
        raw_input_digest=digest,
        candidate=candidate,
        references=references,
        mode=mode,
        denominator=len(sorted_lat),
        units="milliseconds",
        budget=budget,
        uncertainty={
            "sample_count": len(sorted_lat),
            "min_ms": round(sorted_lat[0], 3),
            "max_ms": max_ms,
            "containment_wilson_ci95_bp": _wilson_ci95_bp(len(sorted_lat) - len(uncontained_cases), len(sorted_lat)),
        },
        run_window=run_window,
        raw_recomputed={
            "sample_count": len(sorted_lat),
            "p50_ms": p50_ms,
            "p95_ms": p95_ms,
            "p99_ms": p99_ms,
            "max_ms": max_ms,
            "contained_count": len(sorted_lat) - len(uncontained_cases),
            "containment_rate_pct": round((len(sorted_lat) - len(uncontained_cases)) * 100.0 / len(sorted_lat), 2),
        },
        raw_losses=losses,
        summary_contradictions=contradictions,
        malformed_reasons=malformed,
        disqualification_reasons=disq,
        same_version_different_digest=same_ver_diff_dig,
    )


def evaluate_replay_determinism_family(
    path: Path | None,
    *,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """bd-jbp1: Independently recompute authenticated replay determinism (rejects legacy fixture stubs)."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    payload, digest, load_err = _load_measured_json(path)
    empty_window = {
        "recorded_at_utc": None,
        "age_days": None,
        "is_epoch_sentinel": False,
        "fresh": False,
        "max_age_days": max_age_days,
        "status": "missing",
    }
    budget = {"min_replay_verified_coverage": 1.0, "max_failed_stages": 0}
    if payload is None:
        is_missing = load_err is not None and (
            load_err.startswith("artifact_not_found") or load_err == "input_path_not_configured"
        )
        return _finalize_family_result(
            bead_id="bd-jbp1",
            family_id="replay_determinism",
            title="Metric family: replay determinism",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode=None,
            denominator=0,
            units="coverage_ratio",
            budget=budget,
            uncertainty={},
            run_window=empty_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[] if is_missing else [str(load_err)],
            disqualification_reasons=[],
            missing_reason=load_err if is_missing else None,
        )

    # Explicitly reject superseded legacy fixture matrix (aligned with Section 13 bd-reality-.64)
    if (
        payload.get("status") == "superseded_legacy_fixture_matrix"
        or payload.get("evidence_class") == "legacy_schema_fixture_matrix"
    ):
        run_window, _ = _evaluate_run_window(payload.get("generated_at_utc"), now, max_age_days)
        return _finalize_family_result(
            bead_id="bd-jbp1",
            family_id="replay_determinism",
            title="Metric family: replay determinism",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode="legacy_fixture_superseded",
            denominator=0,
            units="coverage_ratio",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={"legacy_fixture_rejected": True},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[],
            disqualification_reasons=["superseded_legacy_fixture_matrix"],
            missing_reason="superseded_legacy_fixture_matrix_requires_authenticated_incident_coverage_report",
        )

    malformed: list[str] = []
    contradictions: list[str] = []
    losses: list[dict[str, Any]] = []
    disq: list[str] = []

    prov = payload.get("candidate") or payload.get("binary_provenance") or {}
    if not isinstance(prov, dict):
        prov = {}
    candidate = {
        "version": _normalize_version(prov.get("version") or payload.get("franken_node_version")),
        "binary_sha256": prov.get("binary_sha256") or prov.get("sha256"),
        "commit": prov.get("commit") or prov.get("measured_at_commit"),
    }
    references = [{"name": "replay_oracle", "version": str(payload.get("schema_version", "unknown"))}]
    mode = str(payload.get("profile") or payload.get("policy_mode") or "native_original_policy")

    ts_raw = payload.get("generated_at_utc") or payload.get("recorded_at_utc") or payload.get("generated_at")
    run_window, rw_disq = _evaluate_run_window(ts_raw, now, max_age_days)
    disq.extend(rw_disq)

    cand_disq, same_ver_diff_dig = _check_candidate_compatibility(candidate, expected_candidate)
    disq.extend(cand_disq)

    incidents = payload.get("incidents")
    if not isinstance(incidents, list) or len(incidents) == 0:
        malformed.append("empty_or_missing_incidents")
        return _finalize_family_result(
            bead_id="bd-jbp1",
            family_id="replay_determinism",
            title="Metric family: replay determinism",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="coverage_ratio",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    seen_ids: set[str] = set()
    verified_count = 0
    unverified_ids: list[str] = []
    for idx, inc in enumerate(incidents):
        if not isinstance(inc, dict):
            malformed.append(f"incidents[{idx}]_not_object")
            continue
        iid = inc.get("incident_id") or inc.get("id")
        if not isinstance(iid, str) or not iid.strip():
            malformed.append(f"incidents[{idx}]_missing_incident_id")
            continue
        if iid in seen_ids:
            malformed.append(f"duplicate_incident_id:{iid}")
            continue
        seen_ids.add(iid)

        is_verified = (
            inc.get("replay_verified") is True
            and str(inc.get("verification_status", "verified")).lower() in {"verified", "pass", "ok"}
        ) or (inc.get("deterministic_match") is True and inc.get("signature_verified") is True)
        if is_verified:
            verified_count += 1
        else:
            unverified_ids.append(iid)

    total = len(seen_ids)
    coverage = (verified_count / total) if total > 0 else 0.0
    failed_stages = payload.get("failed_stages", 0)
    if not isinstance(failed_stages, int) or isinstance(failed_stages, bool) or failed_stages < 0:
        malformed.append(f"invalid_failed_stages:{failed_stages}")
        failed_stages = 1

    if payload.get("high_severity_incidents") is not None and payload.get("high_severity_incidents") != total:
        contradictions.append(
            f"high_severity_incidents:{payload.get('high_severity_incidents')}!=recomputed:{total}"
        )
    if payload.get("replay_verified_incidents") is not None and payload.get("replay_verified_incidents") != verified_count:
        contradictions.append(
            f"replay_verified_incidents:{payload.get('replay_verified_incidents')}!=recomputed:{verified_count}"
        )
    decl_cov = payload.get("replay_verified_coverage")
    if _is_finite_number(decl_cov) and abs(float(decl_cov) - coverage) > 1e-4:
        contradictions.append(f"replay_verified_coverage:{decl_cov}!=recomputed:{coverage:.6f}")

    if total > 0 and verified_count < total:
        losses.append({
            "metric": "replay_verified_coverage",
            "verified": verified_count,
            "total": total,
            "actual_ratio": round(coverage, 6),
            "budget_min_ratio": 1.0,
            "unverified_incidents": unverified_ids,
            "reason": "incomplete_replay_determinism_coverage",
        })
    if failed_stages > 0:
        losses.append({
            "metric": "failed_stages",
            "actual": failed_stages,
            "budget_max": 0,
            "reason": "replay_verification_stage_failures",
        })

    if str(payload.get("verdict", "")).upper() == "PASS" and losses:
        contradictions.append("verdict=PASS contradicts recomputed replay losses")

    if losses:
        disq.append(f"replay_determinism_losses:{len(losses)}")

    return _finalize_family_result(
        bead_id="bd-jbp1",
        family_id="replay_determinism",
        title="Metric family: replay determinism",
        source_path=path,
        raw_input_digest=digest,
        candidate=candidate,
        references=references,
        mode=mode,
        denominator=total,
        units="coverage_ratio",
        budget=budget,
        uncertainty={"replay_wilson_ci95_bp": _wilson_ci95_bp(verified_count, total)},
        run_window=run_window,
        raw_recomputed={
            "high_severity_incidents": total,
            "replay_verified_incidents": verified_count,
            "replay_verified_coverage": round(coverage, 6),
            "failed_stages": failed_stages,
        },
        raw_losses=losses,
        summary_contradictions=contradictions,
        malformed_reasons=malformed,
        disqualification_reasons=disq,
        same_version_different_digest=same_ver_diff_dig,
    )


def evaluate_adversarial_resilience_family(
    path: Path | None,
    *,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """bd-2ps7: Independently recompute adversarial compromise reduction ratio & Wilson CIs."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    payload, digest, load_err = _load_measured_json(path)
    empty_window = {
        "recorded_at_utc": None,
        "age_days": None,
        "is_epoch_sentinel": False,
        "fresh": False,
        "max_age_days": max_age_days,
        "status": "missing",
    }
    budget = {"min_compromise_reduction_ratio": 10.0}
    if payload is None:
        is_missing = load_err is not None and (
            load_err.startswith("artifact_not_found") or load_err == "input_path_not_configured"
        )
        return _finalize_family_result(
            bead_id="bd-2ps7",
            family_id="adversarial_resilience",
            title="Metric family: adversarial resilience",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode="strict",
            denominator=0,
            units="ratio",
            budget=budget,
            uncertainty={},
            run_window=empty_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[] if is_missing else [str(load_err)],
            disqualification_reasons=[],
            missing_reason=load_err if is_missing else None,
        )

    malformed: list[str] = []
    contradictions: list[str] = []
    losses: list[dict[str, Any]] = []
    disq: list[str] = []

    pass_crit = payload.get("pass_criterion") if isinstance(payload.get("pass_criterion"), dict) else {}
    m = re.search(r">=\s*([0-9]+(?:\.[0-9]+)?)x", str(pass_crit.get("criterion", ">=10x")))
    min_ratio = float(m.group(1)) if m else 10.0
    budget = {"min_compromise_reduction_ratio": min_ratio}

    prov = payload.get("candidate") or payload.get("binary_provenance") or {}
    if not isinstance(prov, dict):
        prov = {}
    candidate = {
        "version": _normalize_version(prov.get("version")),
        "binary_sha256": prov.get("binary_sha256") or prov.get("sha256"),
        "commit": prov.get("commit") or prov.get("measured_at_commit"),
    }
    references = [
        {"name": str(r.get("name", "")), "version": str(r.get("version", ""))}
        for r in (payload.get("runtimes") or [])
        if isinstance(r, dict) and r.get("available") is True
    ]
    mode = str(payload.get("policy_mode") or "strict")

    run_window, rw_disq = _evaluate_run_window(payload.get("generated_at_utc"), now, max_age_days)
    disq.extend(rw_disq)

    cand_disq, same_ver_diff_dig = _check_candidate_compatibility(candidate, expected_candidate)
    disq.extend(cand_disq)

    cases = payload.get("cases")
    if not isinstance(cases, list) or len(cases) == 0:
        malformed.append("empty_or_missing_cases")
        return _finalize_family_result(
            bead_id="bd-2ps7",
            family_id="adversarial_resilience",
            title="Metric family: adversarial resilience",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="ratio",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    seen_ids: set[str] = set()
    baseline_compromised = 0
    franken_compromised = 0
    franken_blocked = 0
    compromised_case_ids: list[str] = []

    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            malformed.append(f"cases[{idx}]_not_object")
            continue
        cid = case.get("case_id")
        if not isinstance(cid, str) or not cid.strip():
            malformed.append(f"cases[{idx}]_missing_case_id")
            continue
        if cid in seen_ids:
            malformed.append(f"duplicate_case_id:{cid}")
            continue
        seen_ids.add(cid)

        raw_rts = case.get("raw_runtimes")
        franken = case.get("franken")
        if not isinstance(raw_rts, list) or not raw_rts or not isinstance(franken, dict):
            malformed.append(f"case_{cid}_missing_runtime_observations")
            continue
        if any(isinstance(r, dict) and r.get("compromised") is True for r in raw_rts):
            baseline_compromised += 1
        if franken.get("compromised") is True:
            franken_compromised += 1
            compromised_case_ids.append(cid)
        if franken.get("blocked") is True:
            franken_blocked += 1

    total = len(seen_ids)
    ratio = baseline_compromised / max(franken_compromised, 1)

    if payload.get("baseline_attempts") is not None and payload.get("baseline_attempts") != total:
        contradictions.append(f"baseline_attempts:{payload.get('baseline_attempts')}!=recomputed:{total}")
    if payload.get("franken_attempts") is not None and payload.get("franken_attempts") != total:
        contradictions.append(f"franken_attempts:{payload.get('franken_attempts')}!=recomputed:{total}")
    if payload.get("baseline_compromised") is not None and payload.get("baseline_compromised") != baseline_compromised:
        contradictions.append(
            f"baseline_compromised:{payload.get('baseline_compromised')}!=recomputed:{baseline_compromised}"
        )
    if payload.get("franken_compromised") is not None and payload.get("franken_compromised") != franken_compromised:
        contradictions.append(
            f"franken_compromised:{payload.get('franken_compromised')}!=recomputed:{franken_compromised}"
        )
    if _is_finite_number(payload.get("ratio")) and abs(float(payload["ratio"]) - ratio) > 0.01:
        contradictions.append(f"ratio:{payload['ratio']}!=recomputed:{ratio:.4f}")

    if baseline_compromised <= 0:
        losses.append({
            "metric": "baseline_compromised",
            "actual": baseline_compromised,
            "reason": "no_baseline_compromises_observed",
        })
    # Equality passes, one-under fails!
    if ratio + 1e-9 < min_ratio:
        losses.append({
            "metric": "compromise_reduction_ratio",
            "actual_ratio": round(ratio, 4),
            "budget_min_ratio": min_ratio,
            "baseline_compromised": baseline_compromised,
            "franken_compromised": franken_compromised,
            "compromised_cases": compromised_case_ids,
            "reason": "compromise_reduction_below_floor",
        })

    if pass_crit.get("passed") is True and losses:
        contradictions.append("pass_criterion.passed=true contradicts recomputed resilience losses")

    if losses:
        disq.append(f"resilience_budget_losses:{len(losses)}")

    return _finalize_family_result(
        bead_id="bd-2ps7",
        family_id="adversarial_resilience",
        title="Metric family: adversarial resilience",
        source_path=path,
        raw_input_digest=digest,
        candidate=candidate,
        references=references,
        mode=mode,
        denominator=total,
        units="ratio",
        budget=budget,
        uncertainty={
            "baseline_wilson_ci95_bp": _wilson_ci95_bp(baseline_compromised, total),
            "franken_wilson_ci95_bp": _wilson_ci95_bp(franken_compromised, total),
        },
        run_window=run_window,
        raw_recomputed={
            "total_cases": total,
            "baseline_compromised": baseline_compromised,
            "franken_compromised": franken_compromised,
            "franken_blocked": franken_blocked,
            "ratio": round(ratio, 4),
        },
        raw_losses=losses,
        summary_contradictions=contradictions,
        malformed_reasons=malformed,
        disqualification_reasons=disq,
        same_version_different_digest=same_ver_diff_dig,
    )


def evaluate_migration_speed_failure_family(
    path: Path | None,
    evidence_path: Path | None = None,
    *,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """bd-2fkq: Independently recompute migration velocity ratio, holdout ratio, and failure rate."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    payload, digest, load_err = _load_measured_json(path)
    empty_window = {
        "recorded_at_utc": None,
        "age_days": None,
        "is_epoch_sentinel": False,
        "fresh": False,
        "max_age_days": max_age_days,
        "status": "missing",
    }
    budget = {"required_velocity_ratio_bp": 30000, "required_holdout_ratio_bp": 30000, "max_failure_rate_pct": 0.0}
    if payload is None:
        is_missing = load_err is not None and (
            load_err.startswith("artifact_not_found") or load_err == "input_path_not_configured"
        )
        return _finalize_family_result(
            bead_id="bd-2fkq",
            family_id="migration_speed_failure",
            title="Metric family: migration speed and failure-rate",
            source_path=path,
            raw_input_digest=digest,
            candidate={},
            references=[],
            mode="manual-baseline",
            denominator=0,
            units="basis_points_and_percent",
            budget=budget,
            uncertainty={},
            run_window=empty_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=[],
            malformed_reasons=[] if is_missing else [str(load_err)],
            disqualification_reasons=[],
            missing_reason=load_err if is_missing else None,
        )

    # Resolve companion evidence file with per-run raw timings
    if evidence_path is None and path is not None:
        candidate_ev = path.with_name(path.stem + "_evidence.json")
        if candidate_ev.is_file():
            evidence_path = candidate_ev

    ev_payload: dict[str, Any] | None = None
    ev_digest: str | None = None
    ev_err: str | None = None
    if isinstance(payload.get("fixtures"), list):
        ev_payload = payload
        ev_digest = digest
    elif evidence_path is not None:
        ev_payload, ev_digest, ev_err = _load_measured_json(evidence_path)

    malformed: list[str] = []
    contradictions: list[str] = []
    losses: list[dict[str, Any]] = []
    disq: list[str] = []

    req_bp = int(payload.get("required_velocity_ratio_bp", 30000))
    max_fail_pct = float(payload.get("max_failure_rate_pct", 0.0))
    budget = {
        "required_velocity_ratio_bp": req_bp,
        "required_holdout_ratio_bp": req_bp,
        "max_failure_rate_pct": max_fail_pct,
    }

    prov = (ev_payload or {}).get("binary_provenance") or payload.get("binary_provenance") or {}
    if not isinstance(prov, dict):
        prov = {}
    candidate = {
        "version": _normalize_version(prov.get("version")),
        "binary_sha256": prov.get("sha256") or prov.get("binary_sha256"),
        "commit": prov.get("measured_at_commit") or prov.get("commit"),
    }
    references = []
    if isinstance(ev_payload, dict) and ev_payload.get("runtime_name"):
        references.append({
            "name": str(ev_payload["runtime_name"]),
            "version": str(ev_payload.get("runtime_version", "")),
        })
    mode = str((ev_payload or {}).get("binary_profile") or "manual-baseline")

    ts_raw = payload.get("generated_at") or payload.get("generated_at_utc") or (ev_payload or {}).get("generated_at")
    run_window, rw_disq = _evaluate_run_window(ts_raw, now, max_age_days)
    disq.extend(rw_disq)

    cand_disq, same_ver_diff_dig = _check_candidate_compatibility(candidate, expected_candidate)
    disq.extend(cand_disq)

    if ev_payload is None:
        malformed.append(f"missing_or_malformed_evidence_file:{ev_err}")
        return _finalize_family_result(
            bead_id="bd-2fkq",
            family_id="migration_speed_failure",
            title="Metric family: migration speed and failure-rate",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="basis_points_and_percent",
            budget=budget,
            uncertainty=payload.get("bootstrap_ci95") if isinstance(payload.get("bootstrap_ci95"), dict) else {},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    fixtures = ev_payload.get("fixtures")
    if not isinstance(fixtures, list) or len(fixtures) == 0:
        malformed.append("empty_or_missing_fixtures")
        return _finalize_family_result(
            bead_id="bd-2fkq",
            family_id="migration_speed_failure",
            title="Metric family: migration speed and failure-rate",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=0,
            units="basis_points_and_percent",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    seen_ids: set[str] = set()
    all_base: list[int] = []
    all_tool: list[int] = []
    hold_base: list[int] = []
    hold_tool: list[int] = []
    cohort_count = 0
    holdout_count = 0

    for idx, fx in enumerate(fixtures):
        if not isinstance(fx, dict):
            malformed.append(f"fixtures[{idx}]_not_object")
            continue
        fid = fx.get("fixture_id")
        if not isinstance(fid, str) or not fid.strip():
            malformed.append(f"fixtures[{idx}]_missing_fixture_id")
            continue
        if fid in seen_ids:
            malformed.append(f"duplicate_fixture_id:{fid}")
            continue
        seen_ids.add(fid)

        role = str(fx.get("role", "cohort")).lower()
        if role == "holdout":
            holdout_count += 1
        else:
            cohort_count += 1

        runs = fx.get("runs")
        if not isinstance(runs, list) or not runs:
            malformed.append(f"fixture_{fid}_empty_runs")
            continue
        for r_idx, run in enumerate(runs):
            if not isinstance(run, dict):
                malformed.append(f"fixture_{fid}_run[{r_idx}]_not_object")
                continue
            b_ms = run.get("baseline_ms")
            t_ms = run.get("tool_ms")
            if type(b_ms) is not int or type(t_ms) is not int:
                malformed.append(f"fixture_{fid}_noninteger_duration_ms")
                continue
            if b_ms <= 0:
                malformed.append(f"fixture_{fid}_nonpositive_baseline_ms:{b_ms}")
                continue
            if t_ms <= 0:
                malformed.append(f"fixture_{fid}_nonpositive_tool_ms:{t_ms}")
                continue
            all_base.append(b_ms)
            all_tool.append(t_ms)
            if role == "holdout":
                hold_base.append(b_ms)
                hold_tool.append(t_ms)

    if cohort_count == 0 or holdout_count == 0 or not all_base or not hold_base:
        malformed.append("missing_cohort_or_holdout_runs")
        return _finalize_family_result(
            bead_id="bd-2fkq",
            family_id="migration_speed_failure",
            title="Metric family: migration speed and failure-rate",
            source_path=path,
            raw_input_digest=digest,
            candidate=candidate,
            references=references,
            mode=mode,
            denominator=len(seen_ids),
            units="basis_points_and_percent",
            budget=budget,
            uncertainty={},
            run_window=run_window,
            raw_recomputed={},
            raw_losses=[],
            summary_contradictions=contradictions,
            malformed_reasons=malformed,
            disqualification_reasons=disq,
            same_version_different_digest=same_ver_diff_dig,
        )

    med_base = statistics.median(sorted(all_base))
    med_tool = statistics.median(sorted(all_tool))
    vel_bp = int(round((med_base * 10000.0) / med_tool))

    med_hold_base = statistics.median(sorted(hold_base))
    med_hold_tool = statistics.median(sorted(hold_tool))
    hold_bp = int(round((med_hold_base * 10000.0) / med_hold_tool))

    equivalences = ev_payload.get("equivalences") if isinstance(ev_payload.get("equivalences"), dict) else {}
    failed_eq = []
    for fid in sorted(seen_ids):
        eq = equivalences.get(fid)
        if not isinstance(eq, dict) or not (eq.get("audit_summary_matches") is True and eq.get("validate_status_parity") is True):
            failed_eq.append(fid)
    failure_rate_pct = round(len(failed_eq) * 100.0 / len(seen_ids), 2)

    if _is_finite_number(payload.get("median_baseline_ms")) and abs(float(payload["median_baseline_ms"]) - med_base) > 0.5:
        contradictions.append(f"median_baseline_ms:{payload['median_baseline_ms']}!=recomputed:{med_base}")
    if _is_finite_number(payload.get("median_tool_ms")) and abs(float(payload["median_tool_ms"]) - med_tool) > 0.5:
        contradictions.append(f"median_tool_ms:{payload['median_tool_ms']}!=recomputed:{med_tool}")
    if isinstance(payload.get("velocity_ratio_bp"), int) and abs(payload["velocity_ratio_bp"] - vel_bp) > 10:
        contradictions.append(f"velocity_ratio_bp:{payload['velocity_ratio_bp']}!=recomputed:{vel_bp}")
    if isinstance(payload.get("holdout_ratio_bp"), int) and abs(payload["holdout_ratio_bp"] - hold_bp) > 10:
        contradictions.append(f"holdout_ratio_bp:{payload['holdout_ratio_bp']}!=recomputed:{hold_bp}")

    # Equality passes, one-under / one-over fails!
    if vel_bp < req_bp:
        losses.append({
            "metric": "velocity_ratio_bp",
            "actual_bp": vel_bp,
            "budget_min_bp": req_bp,
            "reason": "migration_velocity_below_floor",
        })
    if hold_bp < req_bp:
        losses.append({
            "metric": "holdout_ratio_bp",
            "actual_bp": hold_bp,
            "budget_min_bp": req_bp,
            "reason": "migration_holdout_velocity_below_floor",
        })
    if failure_rate_pct > max_fail_pct + 1e-9:
        losses.append({
            "metric": "failure_rate_pct",
            "actual_pct": failure_rate_pct,
            "budget_max_pct": max_fail_pct,
            "failed_fixtures": failed_eq,
            "reason": "migration_equivalence_failure_rate_above_ceiling",
        })

    if losses:
        disq.append(f"migration_budget_losses:{len(losses)}")

    # Replay the v1 harness's fixed paired bootstrap in census order. Never
    # let a submitted summary choose the work factor or the resampling seed.
    declared_ci = payload.get("bootstrap_ci95")
    uncertainty = {}
    if not malformed:
        uncertainty = migration_gate._bootstrap_ci_bp(
            list(zip(all_tool, all_base, strict=True)), resamples=10_000, seed=20260820,
        )
        if not isinstance(declared_ci, dict) or any(
            type(declared_ci.get(key)) is not int or declared_ci[key] != value
            for key, value in uncertainty.items()
        ):
            contradictions.append("migration_bootstrap_ci95_mismatch")
    uncertainty = {
        **uncertainty,
        "evidence_digest": ev_digest,
        "total_paired_runs": len(all_base),
        "holdout_paired_runs": len(hold_base),
    }

    return _finalize_family_result(
        bead_id="bd-2fkq",
        family_id="migration_speed_failure",
        title="Metric family: migration speed and failure-rate",
        source_path=path,
        raw_input_digest=digest,
        candidate=candidate,
        references=references,
        mode=mode,
        denominator=len(seen_ids),
        units="basis_points_and_percent",
        budget=budget,
        uncertainty=uncertainty,
        run_window=run_window,
        raw_recomputed={
            "fixtures_total": len(seen_ids),
            "cohort_fixtures": cohort_count,
            "holdout_fixtures": holdout_count,
            "median_baseline_ms": med_base,
            "median_tool_ms": med_tool,
            "velocity_ratio_bp": vel_bp,
            "holdout_ratio_bp": hold_bp,
            "failed_equivalence_fixtures": len(failed_eq),
            "failure_rate_pct": failure_rate_pct,
        },
        raw_losses=losses,
        summary_contradictions=contradictions,
        malformed_reasons=malformed,
        disqualification_reasons=disq,
        same_version_different_digest=same_ver_diff_dig,
    )


FAMILY_EVALUATORS = {
    "bd-18ie": evaluate_compatibility_family,
    "bd-ka0n": evaluate_performance_hardening_family,
    "bd-2a6g": evaluate_containment_revocation_family,
    "bd-jbp1": evaluate_replay_determinism_family,
    "bd-2ps7": evaluate_adversarial_resilience_family,
    "bd-2fkq": evaluate_migration_speed_failure_family,
}


def run_family_measured_cli(
    bead_id: str,
    structural_payload: dict[str, Any],
    argv: list[str],
) -> tuple[dict[str, Any], int] | None:
    """Optional measured-input reader mode for the 6 Section 14 family gate scripts.

    When `--measured-input` is absent, returns None so default structural behavior is
    100% preserved. When present, independently recomputes the measured family artifact
    and returns `(combined_payload, exit_code)`.
    """
    if "--measured-input" not in argv:
        return None
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--measured-input", type=Path, required=True)
    parser.add_argument("--measured-evidence-input", type=Path)
    parser.add_argument("--candidate-version")
    parser.add_argument("--candidate-binary-sha256")
    parser.add_argument("--candidate-commit")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument("--now-utc")
    parser.add_argument("--allow-published-loss", action="store_true")
    parsed, _ = parser.parse_known_args(argv)

    expected_candidate: dict[str, Any] | None = None
    if parsed.candidate_version or parsed.candidate_binary_sha256 or parsed.candidate_commit:
        expected_candidate = {
            "version": parsed.candidate_version,
            "binary_sha256": parsed.candidate_binary_sha256,
            "commit": parsed.candidate_commit,
        }
    now_utc = _parse_rfc3339(parsed.now_utc) if parsed.now_utc else None
    if bead_id == "bd-2fkq":
        measured = evaluate_migration_speed_failure_family(
            parsed.measured_input,
            parsed.measured_evidence_input,
            expected_candidate=expected_candidate,
            now_utc=now_utc,
            max_age_days=parsed.max_age_days,
        )
    else:
        measured = FAMILY_EVALUATORS[bead_id](
            parsed.measured_input,
            expected_candidate=expected_candidate,
            now_utc=now_utc,
            max_age_days=parsed.max_age_days,
        )

    structural_pass = str(structural_payload.get("verdict", "")).upper() == "PASS"
    publication_valid = bool(measured["publication_valid"])
    measured_pass = bool(measured["measured_pass"])
    release_qualified = structural_pass and publication_valid and measured_pass
    combined = {
        **structural_payload,
        "schema_version": SCHEMA_VERSION,
        "proof_class": "structural_plus_measured_recomputation",
        "structural_verdict": "PASS" if structural_pass else "FAIL",
        "publication_verdict": "PASS" if publication_valid else "FAIL",
        "measured_verdict": measured["measured_status"],
        "release_qualification_verdict": "QUALIFIED" if release_qualified else "BLOCKED",
        "release_qualified": release_qualified,
        "verdict": "PASS" if release_qualified else "FAIL",
        "measured": measured,
    }
    ok = (structural_pass and publication_valid) if parsed.allow_published_loss else release_qualified
    return combined, (0 if ok else 1)


def _evidence_path(bead_id: str, evidence_root: Path | None = None) -> Path:
    base = evidence_root if evidence_root is not None else (ROOT / "artifacts" / "section_14")
    return base / bead_id / "verification_evidence.json"


def _read_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _evidence_passed(payload: dict[str, Any]) -> bool:
    verdict = str(payload.get("verdict", "")).upper()
    if verdict == "PASS":
        return True
    checks = payload.get("checks")
    if isinstance(checks, list) and checks:
        if all(bool(c.get("passed", c.get("pass", False))) for c in checks if isinstance(c, dict)):
            return True
    gv = payload.get("gate_validation")
    if isinstance(gv, dict):
        for val in gv.values():
            if isinstance(val, dict) and str(val.get("verdict", "")).upper() == "PASS":
                return True
    oa = payload.get("overall_assessment")
    if isinstance(oa, dict) and oa.get("ready_to_close_bead") is True:
        return True
    gp = payload.get("gate_checks_passed")
    gt = payload.get("gate_checks_total")
    if isinstance(gp, int) and isinstance(gt, int) and gp > 0 and gp == gt:
        return True
    return False


def _run_script(script_rel: str, execute: bool = True) -> dict[str, Any]:
    script_path = ROOT / script_rel
    result: dict[str, Any] = {
        "script": script_rel,
        "exists": script_path.exists(),
        "has_self_test": False,
        "verdict": "UNKNOWN",
        "exit_code": None,
    }
    if not script_path.exists():
        result["verdict"] = "MISSING"
        return result

    text = script_path.read_text(encoding="utf-8")
    result["has_self_test"] = "def self_test(" in text

    if not execute:
        result["verdict"] = "PASS" if result["has_self_test"] else "NO_SELF_TEST"
        return result

    proc = subprocess.run(
        [sys.executable, str(script_path), "--json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=3600,
    )
    result["exit_code"] = proc.returncode

    try:
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        result["verdict"] = "INVALID_JSON"
        return result

    result["verdict"] = str(payload.get("verdict", "UNKNOWN")).upper()
    result["payload"] = payload
    return result


def _run_tests(test_rel: str, execute: bool = True) -> dict[str, Any]:
    test_path = ROOT / test_rel
    result: dict[str, Any] = {
        "test": test_rel,
        "exists": test_path.exists(),
        "verdict": "UNKNOWN",
        "exit_code": None,
    }
    if not test_path.exists():
        result["verdict"] = "MISSING"
        return result

    if not execute:
        result["verdict"] = "PASS"
        return result

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(test_path), "-q", "--tb=no"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=3600,
    )
    result["exit_code"] = proc.returncode
    result["verdict"] = "PASS" if proc.returncode == 0 else "FAIL"
    m = re.search(r"(\d+) passed", proc.stdout)
    if m:
        result["tests_passed"] = int(m.group(1))
    return result


def _resolve_family_path(
    family_inputs: dict[str, Path | str | None] | None,
    key: str,
) -> Path | None:
    if family_inputs is not None and key in family_inputs:
        val = family_inputs[key]
        return Path(val) if val is not None else None
    return DEFAULT_FAMILY_INPUTS.get(key)


def build_report(
    execute: bool = True,
    *,
    family_inputs: dict[str, Path | str | None] | None = None,
    expected_candidate: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    events: list[dict[str, Any]] = [
        {
            "event_code": "GATE_14_EVALUATION_STARTED",
            "section": SECTION,
            "schema_version": SCHEMA_VERSION,
        }
    ]
    per_bead: list[dict[str, Any]] = []

    for entry in SECTION_BEADS:
        bead_id = entry["bead"]
        ev_path = _evidence_path(bead_id, evidence_root=evidence_root)

        script_result = _run_script(entry["script"], execute=execute)
        test_result = _run_tests(entry["test"], execute=execute)

        evidence_exists = ev_path.exists()
        evidence_pass = False
        if evidence_exists:
            try:
                ev_payload = _read_json(ev_path)
                evidence_pass = _evidence_passed(ev_payload)
            except Exception:
                evidence_pass = False

        script_pass = script_result["verdict"] == "PASS"
        test_pass = test_result["verdict"] == "PASS"
        structural_overall = script_pass and test_pass and evidence_pass

        events.append({
            "event_code": "GATE_14_BEAD_CHECKED",
            "bead": bead_id,
            "kind": entry["kind"],
            "script_pass": script_pass,
            "test_pass": test_pass,
            "evidence_pass": evidence_pass,
            "structural_pass": structural_overall,
            "overall_pass": structural_overall,
        })

        per_bead.append({
            "bead_id": bead_id,
            "kind": entry["kind"],
            "title": entry["title"],
            "script_pass": script_pass,
            "test_pass": test_pass,
            "evidence_pass": evidence_pass,
            "structural_pass": structural_overall,
            "overall_pass": structural_overall,
        })

    all_scripts = all(b["script_pass"] for b in per_bead)
    all_tests = all(b["test_pass"] for b in per_bead)
    all_evidence = all(b["evidence_pass"] for b in per_bead)
    all_beads_structural = all(b["structural_pass"] for b in per_bead)

    metric_beads = [b for b in per_bead if b["kind"] == "metric_family"]
    all_structural_metrics = all(b["structural_pass"] for b in metric_beads)

    pub_beads = [b for b in per_bead if b["kind"] == "publication"]
    all_pubs = all(b["structural_pass"] for b in pub_beads)

    # Independently recompute all 6 measured metric families
    measured_families: dict[str, dict[str, Any]] = {}
    for bead_id in ("bd-18ie", "bd-ka0n", "bd-2a6g", "bd-jbp1", "bd-2ps7", "bd-2fkq"):
        in_path = _resolve_family_path(family_inputs, bead_id)
        if bead_id == "bd-2fkq":
            ev_override = (
                family_inputs.get("bd-2fkq_evidence")
                if family_inputs is not None and "bd-2fkq_evidence" in family_inputs
                else (None if family_inputs is not None and "bd-2fkq" in family_inputs else DEFAULT_FAMILY_INPUTS["bd-2fkq_evidence"])
            )
            ev_path_resolved = Path(ev_override) if ev_override is not None else None
            fam_res = evaluate_migration_speed_failure_family(
                in_path,
                ev_path_resolved,
                expected_candidate=expected_candidate,
                now_utc=now,
                max_age_days=max_age_days,
            )
        else:
            fam_res = FAMILY_EVALUATORS[bead_id](
                in_path,
                expected_candidate=expected_candidate,
                now_utc=now,
                max_age_days=max_age_days,
            )
        measured_families[bead_id] = fam_res
        events.append({
            "event_code": "GATE_14_MEASURED_FAMILY_EVALUATED",
            "bead": bead_id,
            "family_id": fam_res["family_id"],
            "publication_status": fam_res["publication_status"],
            "measured_status": fam_res["measured_status"],
            "measured_pass": fam_res["measured_pass"],
            "raw_loss_count": len(fam_res["raw_losses"]),
            "raw_input_digest": fam_res["raw_input_digest"],
        })

    malformed_families = [
        bid for bid, fam in measured_families.items() if fam["publication_status"] == "MALFORMED"
    ]
    missing_families = [
        bid for bid, fam in measured_families.items() if fam["publication_status"] == "MISSING"
    ]
    valid_loss_families = [
        bid for bid, fam in measured_families.items() if fam["publication_status"] == "VALID_LOSS"
    ]
    stale_or_prior_families = [
        bid for bid, fam in measured_families.items() if fam["publication_status"] == "STALE_OR_PRIOR_RELEASE"
    ]
    measured_passing_families = [
        bid for bid, fam in measured_families.items() if fam["measured_pass"]
    ]
    measured_failing_families = [
        bid for bid, fam in measured_families.items() if not fam["measured_pass"]
    ]

    structural_pass = all_scripts and all_tests and all_evidence and all_pubs and all_structural_metrics and all_beads_structural
    # A valid publication may contain honest measured losses or explicitly flagged stale/missing markers,
    # NEVER malformed data or favorable summaries contradicting raw observations!
    publication_valid = all_pubs and len(malformed_families) == 0
    publication_complete = publication_valid and len(missing_families) == 0
    measured_pass = len(measured_passing_families) == len(measured_families) and len(malformed_families) == 0
    release_qualified = structural_pass and publication_complete and measured_pass

    structural_verdict = "PASS" if structural_pass else "FAIL"
    publication_verdict = "PASS" if publication_valid else "FAIL"
    measured_verdict = "PASS" if measured_pass else "FAIL"
    release_qualification_verdict = "QUALIFIED" if release_qualified else "BLOCKED"
    top_verdict = "PASS" if release_qualified else "FAIL"

    gate_checks = [
        {"id": "GATE-14-SCRIPTS", "scope": "structural", "status": "PASS" if all_scripts else "FAIL"},
        {"id": "GATE-14-TESTS", "scope": "structural", "status": "PASS" if all_tests else "FAIL"},
        {"id": "GATE-14-EVIDENCE", "scope": "structural", "status": "PASS" if all_evidence else "FAIL"},
        {"id": "GATE-14-PUBLICATION", "scope": "publication", "status": "PASS" if publication_valid else "FAIL"},
        {"id": "GATE-14-STRUCTURAL-FAMILIES", "scope": "structural", "status": "PASS" if all_structural_metrics else "FAIL"},
        {"id": "GATE-14-MEASURED-FAMILIES", "scope": "measured", "status": "PASS" if measured_pass else "FAIL"},
        {"id": "GATE-14-ALL-BEADS", "scope": "structural", "status": "PASS" if all_beads_structural else "FAIL"},
        {"id": "GATE-14-RELEASE-QUALIFICATION", "scope": "release", "status": "PASS" if release_qualified else "FAIL"},
    ]

    events.append({
        "event_code": "GATE_14_VERDICT_EMITTED",
        "verdict": top_verdict,
        "structural_verdict": structural_verdict,
        "publication_verdict": publication_verdict,
        "measured_verdict": measured_verdict,
        "release_qualification_verdict": release_qualification_verdict,
        "beads_passing": sum(1 for b in per_bead if b["structural_pass"]),
        "beads_total": len(per_bead),
        "measured_families_passing": len(measured_passing_families),
        "measured_families_total": len(measured_families),
    })

    hash_surface = {
        "schema_version": SCHEMA_VERSION,
        "per_bead": per_bead,
        "measured_families": measured_families,
        "gate_checks": gate_checks,
        "structural_verdict": structural_verdict,
        "publication_verdict": publication_verdict,
        "measured_verdict": measured_verdict,
        "release_qualification_verdict": release_qualification_verdict,
    }
    content_hash = hashlib.sha256(_canonical_json(hash_surface).encode("utf-8")).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "bead_id": BEAD_ID,
        "section": SECTION,
        "title": "Section-wide verification gate: structural publication vs measured qualification",
        "evaluated_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expected_candidate": expected_candidate,
        "max_age_days": max_age_days,
        "verdict": top_verdict,
        "gate_pass": release_qualified,
        "structural_verdict": structural_verdict,
        "structural_pass": structural_pass,
        "publication_verdict": publication_verdict,
        "publication_valid": publication_valid,
        "publication_complete": publication_complete,
        "measured_verdict": measured_verdict,
        "measured_pass": measured_pass,
        "release_qualification_verdict": release_qualification_verdict,
        "release_qualified": release_qualified,
        "beads_expected": len(SECTION_BEADS),
        "beads_verified": len(per_bead),
        "beads_passing": sum(1 for b in per_bead if b["structural_pass"]),
        "structural_metric_families_passing": sum(1 for b in metric_beads if b["structural_pass"]),
        "metric_families_passing": len(measured_passing_families),
        "metric_families_total": len(measured_families),
        "publication_beads_passing": sum(1 for b in pub_beads if b["structural_pass"]),
        "publication_beads_total": len(pub_beads),
        "publication_obligations": {
            "specs_harness_bd_3h1g": next(b["structural_pass"] for b in pub_beads if b["bead_id"] == "bd-3h1g"),
            "security_trust_cometrics_bd_wzjl": next(b["structural_pass"] for b in pub_beads if b["bead_id"] == "bd-wzjl"),
            "verifier_toolkit_bd_yz3t": next(b["structural_pass"] for b in pub_beads if b["bead_id"] == "bd-yz3t"),
            "version_standards_bd_3v8g": next(b["structural_pass"] for b in pub_beads if b["bead_id"] == "bd-3v8g"),
        },
        "measured_summary": {
            "passing_families": measured_passing_families,
            "failing_families": measured_failing_families,
            "valid_loss_families": valid_loss_families,
            "stale_or_prior_release_families": stale_or_prior_families,
            "missing_families": missing_families,
            "malformed_families": malformed_families,
        },
        "before_vs_after": {
            "before": LEGACY_BEFORE_BASELINE,
            "after": {
                "schema_version": SCHEMA_VERSION,
                "verdict": top_verdict,
                "structural_verdict": structural_verdict,
                "publication_verdict": publication_verdict,
                "measured_verdict": measured_verdict,
                "release_qualification_verdict": release_qualification_verdict,
                "measured_families_passing": len(measured_passing_families),
                "measured_families_total": len(measured_families),
                "valid_loss_families": valid_loss_families,
                "malformed_families": malformed_families,
                "missing_families": missing_families,
                "stale_or_prior_release_families": stale_or_prior_families,
            },
        },
        "per_bead_results": per_bead,
        "measured_families": measured_families,
        "gate_checks": gate_checks,
        "events": events,
        "content_hash": content_hash,
    }


def verify_report_integrity(report: dict[str, Any]) -> list[str]:
    """Independently verify a v2 Section 14 report's schema and content_hash."""
    errors: list[str] = []
    if report.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"unsupported schema_version: {report.get('schema_version')!r} != {SCHEMA_VERSION!r}"
        )
    hash_surface = {
        "schema_version": report.get("schema_version"),
        "per_bead": report.get("per_bead_results"),
        "measured_families": report.get("measured_families"),
        "gate_checks": report.get("gate_checks"),
        "structural_verdict": report.get("structural_verdict"),
        "publication_verdict": report.get("publication_verdict"),
        "measured_verdict": report.get("measured_verdict"),
        "release_qualification_verdict": report.get("release_qualification_verdict"),
    }
    expected = hashlib.sha256(_canonical_json(hash_surface).encode("utf-8")).hexdigest()
    actual = report.get("content_hash")
    if actual != expected:
        errors.append(f"content_hash mismatch: actual={actual} expected={expected}")
    return errors


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Operator Markdown reader rendering structural, publication, measured, and release decisions."""
    lines = [
        "# bd-2l4i — Section 14 Benchmark Publication & Measured Qualification Summary",
        "",
        f"- **Schema Version:** `{report['schema_version']}`",
        f"- **Evaluated At (UTC):** `{report['evaluated_at_utc']}`",
        f"- **Structural Gate (`10` beads, `4` publication obligations):** **{report['structural_verdict']}** ({report['beads_passing']}/{report['beads_expected']} beads)",
        f"- **Publication Validity (allows honest losses; rejects malformed summaries):** **{report['publication_verdict']}** (`publication_complete={report['publication_complete']}`)",
        f"- **Measured Qualification (`6` metric families):** **{report['measured_verdict']}** ({report['metric_families_passing']}/{report['metric_families_total']} families passing)",
        f"- **Release Qualification Decision:** **{report['release_qualification_verdict']}** (`verdict={report['verdict']}`)",
        f"- **Report Digest (`content_hash`):** `{report['content_hash']}`",
        "",
        "## Gate Checks",
        "",
        "| Gate | Scope | Status |",
        "|------|-------|--------|",
    ]
    for g in report["gate_checks"]:
        lines.append(f"| `{g['id']}` | `{g.get('scope', 'structural')}` | **{g['status']}** |")

    lines.extend([
        "",
        "## Publication Obligations (Preserved)",
        "",
        "| Bead | Obligation | Structural Status |",
        "|------|------------|-------------------|",
    ])
    for b in report["per_bead_results"]:
        if b["kind"] == "publication":
            lines.append(
                f"| `{b['bead_id']}` | {b['title']} | {'PASS' if b['structural_pass'] else 'FAIL'} |"
            )

    lines.extend([
        "",
        "## Independently Recomputed Measured Families (All 6)",
        "",
        "| Bead | Family | Publication | Measured | Denominator | Units | Run Window | Raw Losses / Disqualifications |",
        "|------|--------|-------------|----------|-------------|-------|------------|-------------------------------|",
    ])
    for bid in ("bd-18ie", "bd-ka0n", "bd-2a6g", "bd-jbp1", "bd-2ps7", "bd-2fkq"):
        fam = report["measured_families"][bid]
        rw = fam["run_window"]
        rw_label = f"{rw['status']} ({rw['recorded_at_utc'] or 'none'})"
        notes = []
        if fam["missing_reason"]:
            notes.append(f"missing={fam['missing_reason']}")
        if fam["malformed_reasons"]:
            notes.append("malformed=" + "; ".join(fam["malformed_reasons"][:2]))
        if fam["summary_contradictions"]:
            notes.append("contradictions=" + "; ".join(fam["summary_contradictions"][:2]))
        if fam["raw_losses"]:
            notes.append(f"losses={len(fam['raw_losses'])}")
        if fam["disqualification_reasons"]:
            notes.append("disq=" + "; ".join(fam["disqualification_reasons"][:2]))
        note_str = ", ".join(notes) if notes else "within budget & fresh"
        lines.append(
            f"| `{bid}` | `{fam['family_id']}` | `{fam['publication_status']}` | "
            f"**{fam['measured_status']}** | {fam['denominator']} | `{fam['units']}` | "
            f"`{rw_label}` | {note_str} |"
        )

    lines.extend([
        "",
        "## Per-Bead Structural Results (All 10)",
        "",
        "| Bead | Title | Script | Tests | Evidence | Structural |",
        "|------|-------|--------|-------|----------|------------|",
    ])
    for b in report["per_bead_results"]:
        lines.append(
            f"| `{b['bead_id']}` | {b['title']} | "
            f"{'PASS' if b['script_pass'] else 'FAIL'} | "
            f"{'PASS' if b['test_pass'] else 'FAIL'} | "
            f"{'PASS' if b['evidence_pass'] else 'FAIL'} | "
            f"{'PASS' if b['structural_pass'] else 'FAIL'} |"
        )
    return "\n".join(lines) + "\n"


def build_dsr_qualification_view(
    report: dict[str, Any],
    dsr_receipt_path: Path | None = None,
) -> dict[str, Any]:
    """Build the /dsr release reader summary bound to the Section 14 v2 report digest."""
    integrity_errors = verify_report_integrity(report)
    dsr_identity: dict[str, Any] = {"present": False}
    candidate_mismatch_errors: list[str] = []

    if dsr_receipt_path is not None and dsr_receipt_path.is_file():
        try:
            dsr = json.loads(dsr_receipt_path.read_text(encoding="utf-8"))
            build = dsr.get("build") if isinstance(dsr.get("build"), dict) else {}
            pins = dsr.get("source_pins") if isinstance(dsr.get("source_pins"), dict) else {}
            dsr_identity = {
                "present": True,
                "path": str(dsr_receipt_path),
                "run_id": dsr.get("run_id"),
                "binary_sha256": build.get("binary_sha256"),
                "franken_node_commit": pins.get("franken_node"),
                "franken_engine_commit": pins.get("franken_engine"),
            }
            exp_sha = build.get("binary_sha256")
            if exp_sha:
                for bid, fam in report.get("measured_families", {}).items():
                    act_sha = (fam.get("candidate") or {}).get("binary_sha256")
                    if not act_sha or str(act_sha).lower() != str(exp_sha).lower():
                        candidate_mismatch_errors.append(
                            f"{bid}:binary_sha256({act_sha})!=dsr({exp_sha})"
                        )
        except Exception as exc:
            dsr_identity = {"present": True, "path": str(dsr_receipt_path), "error": str(exc)}
            candidate_mismatch_errors.append(f"dsr_receipt_parse_error:{exc}")

    dsr_qualified = (
        len(integrity_errors) == 0
        and len(candidate_mismatch_errors) == 0
        and bool(report.get("release_qualified"))
    )

    families_view = {}
    for bid, fam in sorted((report.get("measured_families") or {}).items()):
        families_view[bid] = {
            "family_id": fam["family_id"],
            "raw_input_digest": fam["raw_input_digest"],
            "publication_status": fam["publication_status"],
            "publication_valid": fam["publication_valid"],
            "measured_status": fam["measured_status"],
            "measured_pass": fam["measured_pass"],
            "denominator": fam["denominator"],
            "units": fam["units"],
            "raw_loss_count": len(fam["raw_losses"]),
            "same_version_different_digest": fam["same_version_different_digest"],
            "disqualification_reasons": fam["disqualification_reasons"],
            "missing_reason": fam["missing_reason"],
        }

    return {
        "schema_version": DSR_VIEW_SCHEMA_VERSION,
        "section_14_schema_version": report.get("schema_version"),
        "section_14_report_digest": report.get("content_hash"),
        "evaluated_at_utc": report.get("evaluated_at_utc"),
        "dsr_receipt": dsr_identity,
        "structural_verdict": report.get("structural_verdict"),
        "publication_verdict": report.get("publication_verdict"),
        "measured_verdict": report.get("measured_verdict"),
        "release_qualification_verdict": "QUALIFIED" if dsr_qualified else "BLOCKED",
        "release_qualified": dsr_qualified,
        "integrity_errors": integrity_errors,
        "dsr_candidate_binding_errors": candidate_mismatch_errors,
        "families": families_view,
    }


def write_jsonl_audit(
    output_path: Path,
    report: dict[str, Any],
    *,
    command: str,
) -> int:
    """Emit per-observation JSONL with command, raw result, structural/measured/release decisions, and before/after."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for bid in ("bd-18ie", "bd-ka0n", "bd-2a6g", "bd-jbp1", "bd-2ps7", "bd-2fkq"):
        fam = report["measured_families"][bid]
        bead_row = next(b for b in report["per_bead_results"] if b["bead_id"] == bid)
        records.append({
            "record_type": "section_14_family_observation",
            "command": command,
            "bead_id": bid,
            "family_id": fam["family_id"],
            "source_path": fam["source_path"],
            "raw_input_digest": fam["raw_input_digest"],
            "report_digest": report["content_hash"],
            "candidate": fam["candidate"],
            "references": fam["references"],
            "mode": fam["mode"],
            "denominator": fam["denominator"],
            "units": fam["units"],
            "budget": fam["budget"],
            "uncertainty": fam["uncertainty"],
            "run_window": fam["run_window"],
            "raw_result": fam["raw_recomputed"],
            "raw_losses": fam["raw_losses"],
            "missing_reason": fam["missing_reason"],
            "structural_decision": "PASS" if bead_row["structural_pass"] else "FAIL",
            "publication_decision": fam["publication_status"],
            "measured_decision": fam["measured_status"],
            "release_decision": report["release_qualification_verdict"],
            "before_vs_after": {
                "before_decision": "PASS (folded structural only)",
                "after_structural": "PASS" if bead_row["structural_pass"] else "FAIL",
                "after_publication": fam["publication_status"],
                "after_measured": fam["measured_status"],
                "after_release": report["release_qualification_verdict"],
            },
        })
    records.append({
        "record_type": "section_14_before_after_summary",
        "command": command,
        "report_digest": report["content_hash"],
        "before_vs_after": report["before_vs_after"],
        "structural_decision": report["structural_verdict"],
        "publication_decision": report["publication_verdict"],
        "measured_decision": report["measured_verdict"],
        "release_decision": report["release_qualification_verdict"],
    })
    with output_path.open("w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(json.dumps(rec, sort_keys=True) + "\n")
    return len(records)


def self_test() -> bool:
    checks = [
        {"check": "ten_beads_configured", "pass": len(SECTION_BEADS) == 10},
        {
            "check": "six_metric_families",
            "pass": sum(1 for b in SECTION_BEADS if b["kind"] == "metric_family") == 6,
        },
        {
            "check": "four_publication_beads",
            "pass": sum(1 for b in SECTION_BEADS if b["kind"] == "publication") == 4,
        },
    ]
    h1 = hashlib.sha256(_canonical_json({"a": 1, "b": 2}).encode()).hexdigest()
    h2 = hashlib.sha256(_canonical_json({"b": 2, "a": 1}).encode()).hexdigest()
    checks.append({"check": "canonical_hash_deterministic", "pass": h1 == h2})
    checks.append({
        "check": "evidence_pass_detection",
        "pass": _evidence_passed({"verdict": "PASS"}) and not _evidence_passed({"verdict": "FAIL"}),
    })

    # Verify same-version-different-digest detection
    reasons, svdd = _check_candidate_compatibility(
        {"version": "0.2.0", "binary_sha256": "sha256:" + "a" * 64, "commit": "1" * 40},
        {"version": "0.2.0", "binary_sha256": "sha256:" + "b" * 64, "commit": "2" * 40},
    )
    checks.append({"check": "same_version_different_digest_detected", "pass": bool(reasons) and svdd})

    # Verify epoch sentinel detection
    rw, rw_disq = _evaluate_run_window(
        "1970-01-01T00:00:00Z",
        dt.datetime(2026, 12, 13, tzinfo=dt.timezone.utc),
        30.0,
    )
    checks.append({
        "check": "epoch_sentinel_rejected",
        "pass": rw["is_epoch_sentinel"] and not rw["fresh"] and "epoch_sentinel_timestamp" in rw_disq,
    })

    all_ok = all(c["pass"] for c in checks)
    print(f"self_test: {len(checks)} checks — {'PASS' if all_ok else 'FAIL'}", file=sys.stderr)
    if not all_ok:
        raise AssertionError(f"self_test failed: {checks}")
    return True


def main(argv: list[str] | None = None) -> int:
    configure_test_logging("check_section_14_gate")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit v2 JSON report on stdout.")
    parser.add_argument("--markdown", action="store_true", help="Emit operator Markdown summary on stdout.")
    parser.add_argument("--markdown-out", type=Path, help="Write operator Markdown summary to PATH.")
    parser.add_argument("--dsr-summary", action="store_true", help="Emit /dsr qualification JSON view on stdout.")
    parser.add_argument("--dsr-out", type=Path, help="Write /dsr qualification JSON view to PATH.")
    parser.add_argument("--dsr-receipt", type=Path, help="Optional /dsr release receipt to bind candidate digest.")
    parser.add_argument("--report-out", type=Path, help="Write full v2 JSON report to PATH.")
    parser.add_argument("--jsonl-out", type=Path, help="Write per-observation JSONL audit to PATH.")
    parser.add_argument("--no-exec", action="store_true", help="Skip child script/pytest execution (structural static mode).")
    parser.add_argument(
        "--allow-published-loss",
        action="store_true",
        help="Publication mode: exit 0 for valid published losses if structural checks and publication validity pass (malformed reports still exit 1).",
    )
    parser.add_argument("--compat-input", type=Path, help="Override bd-18ie compatibility artifact path.")
    parser.add_argument("--perf-input", type=Path, help="Override bd-ka0n performance artifact path.")
    parser.add_argument("--containment-input", type=Path, help="Override bd-2a6g containment artifact path.")
    parser.add_argument("--replay-input", type=Path, help="Override bd-jbp1 replay determinism artifact path.")
    parser.add_argument("--resilience-input", type=Path, help="Override bd-2ps7 adversarial resilience artifact path.")
    parser.add_argument("--migration-input", type=Path, help="Override bd-2fkq migration delta artifact path.")
    parser.add_argument("--migration-evidence-input", type=Path, help="Override bd-2fkq migration raw evidence artifact path.")
    parser.add_argument("--candidate-version", help="Expected target release version.")
    parser.add_argument("--candidate-binary-sha256", help="Expected target binary SHA-256.")
    parser.add_argument("--candidate-commit", help="Expected target git commit SHA.")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument("--now-utc", help="Optional fixed RFC3339 evaluation timestamp for deterministic verification.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        return 0

    family_inputs: dict[str, Path | str | None] = {}
    if args.compat_input is not None:
        family_inputs["bd-18ie"] = args.compat_input
    if args.perf_input is not None:
        family_inputs["bd-ka0n"] = args.perf_input
    if args.containment_input is not None:
        family_inputs["bd-2a6g"] = args.containment_input
    if args.replay_input is not None:
        family_inputs["bd-jbp1"] = args.replay_input
    if args.resilience_input is not None:
        family_inputs["bd-2ps7"] = args.resilience_input
    if args.migration_input is not None:
        family_inputs["bd-2fkq"] = args.migration_input
    if args.migration_evidence_input is not None:
        family_inputs["bd-2fkq_evidence"] = args.migration_evidence_input

    expected_candidate: dict[str, Any] | None = None
    if args.candidate_version or args.candidate_binary_sha256 or args.candidate_commit:
        expected_candidate = {
            "version": args.candidate_version,
            "binary_sha256": args.candidate_binary_sha256,
            "commit": args.candidate_commit,
        }

    now_utc = _parse_rfc3339(args.now_utc) if args.now_utc else None
    report = build_report(
        execute=not args.no_exec,
        family_inputs=family_inputs or None,
        expected_candidate=expected_candidate,
        now_utc=now_utc,
        max_age_days=args.max_age_days,
    )

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    md_text = render_markdown_summary(report)
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md_text, encoding="utf-8")

    dsr_view = build_dsr_qualification_view(report, args.dsr_receipt)
    if args.dsr_out is not None:
        args.dsr_out.parent.mkdir(parents=True, exist_ok=True)
        args.dsr_out.write_text(json.dumps(dsr_view, indent=2) + "\n", encoding="utf-8")

    if args.jsonl_out is not None:
        cmd_str = " ".join([sys.executable, str(Path(__file__).name), *(argv if argv is not None else sys.argv[1:])])
        write_jsonl_audit(args.jsonl_out, report, command=cmd_str)

    if args.dsr_summary:
        print(json.dumps(dsr_view, indent=2))
    elif args.markdown:
        print(md_text, end="")
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Section {SECTION} gate ({SCHEMA_VERSION}): "
            f"structural={report['structural_verdict']} ({report['beads_passing']}/{report['beads_expected']}) "
            f"publication={report['publication_verdict']} "
            f"measured={report['measured_verdict']} ({report['metric_families_passing']}/{report['metric_families_total']}) "
            f"release={report['release_qualification_verdict']}"
        )
        for g in report["gate_checks"]:
            print(f"  [{g['status']}] {g['id']} ({g['scope']})")
        for bid, fam in report["measured_families"].items():
            print(
                f"  [{fam['measured_status']}] {bid} ({fam['family_id']}): "
                f"pub={fam['publication_status']} denom={fam['denominator']} "
                f"losses={len(fam['raw_losses'])} disq={fam['disqualification_reasons']}"
            )

    if args.allow_published_loss:
        ok = bool(report["structural_pass"] and report["publication_valid"])
    else:
        ok = bool(report["release_qualified"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
