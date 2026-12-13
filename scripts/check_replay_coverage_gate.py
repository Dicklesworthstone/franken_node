#!/usr/bin/env python3
"""Verify bd-2l1k: concrete target gate for 100% replay artifact coverage."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging

SPEC = ROOT / "docs" / "specs" / "section_13" / "bd-2l1k_contract.md"
MATRIX = ROOT / "artifacts" / "13" / "replay_coverage_matrix.json"
AUTHENTICATED_COVERAGE_REPORT = ROOT / "artifacts" / "13" / "authenticated_incident_coverage.json"
AUTHENTICATED_COVERAGE_SCHEMA = "franken-node/ops-incident-coverage-cli/v3"
AUTHENTICATED_REPLAY_SCOPE = "authenticated_original_policy_replay_execution"
VALID_REPLAY_VERIFICATION_SCOPES = frozenset({"completed", "engine_failure_prefix"})
INCIDENT_IDENTITY_DIGEST_DOMAIN = b"franken_node_incident_identity_v1:"
DEFAULT_MAX_AGE_HOURS = 168.0
FUTURE_SKEW_SECONDS = 300.0

REQUIRED_INCIDENT_TYPES = {
    "rce",
    "privilege_escalation",
    "data_exfiltration",
    "sandbox_escape",
    "trust_system_bypass",
    "supply_chain_compromise",
    "denial_of_service",
    "memory_corruption",
}

REQUIRED_EVENT_CODES = {
    "RCG-001",
    "RCG-002",
    "RCG-003",
    "RCG-004",
    "RCG-005",
    "RCG-006",
    "RCG-007",
}

CHECKS: list[dict[str, Any]] = []


def _check(name: str, passed: bool, detail: str = "") -> dict[str, Any]:
    entry = {
        "check": name,
        "pass": bool(passed),
        "detail": detail or ("found" if passed else "NOT FOUND"),
    }
    CHECKS.append(entry)
    return entry


def _trace_id(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _safe_rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _parse_iso8601(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp missing explicit UTC offset: {value!r}")
    return parsed.astimezone(timezone.utc)


def compute_incident_identity_digest(
    incident_id: str,
    run_receipt_id: str | None,
    receipt_hash: str | None,
    chain_head_hash: str | None,
) -> str:
    """Mirror `tools::replay_bundle::compute_incident_identity_digest` byte-for-byte."""
    hasher = hashlib.sha256()
    hasher.update(INCIDENT_IDENTITY_DIGEST_DOMAIN)
    for field in (
        incident_id,
        run_receipt_id or "",
        receipt_hash or "",
        chain_head_hash or "",
    ):
        encoded = field.encode("utf-8")
        hasher.update(len(encoded).to_bytes(8, "little"))
        hasher.update(encoded)
    return f"sha256:{hasher.hexdigest()}"


def _is_canonical_sha256(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:") or len(value) != 71:
        return False
    return all(ch in "0123456789abcdef" for ch in value[7:])


def _validate_freshness(
    raw_ts: object,
    *,
    label: str,
    now_utc: datetime,
    max_age_hours: float,
) -> tuple[float | None, str | None]:
    if not isinstance(max_age_hours, (int, float)) or isinstance(max_age_hours, bool) or not math.isfinite(max_age_hours) or max_age_hours <= 0:
        return None, f"{label} invalid max_age_hours={max_age_hours!r} (must be finite > 0)"
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None, f"{label} missing non-empty RFC3339 UTC timestamp"
    try:
        observed = _parse_iso8601(raw_ts.strip())
    except Exception as exc:
        return None, f"{label} invalid RFC3339 UTC timestamp ({exc})"
    delta_secs = (now_utc - observed).total_seconds()
    if delta_secs < -FUTURE_SKEW_SECONDS:
        return None, f"{label} {raw_ts!r} is more than {int(FUTURE_SKEW_SECONDS)}s in the future"
    age_secs = max(0.0, delta_secs)
    if age_secs > max_age_hours * 3600.0:
        return (
            age_secs,
            f"{label} {raw_ts!r} is stale: age {age_secs / 3600.0:.2f}h exceeds max_age_hours {max_age_hours:.2f}h",
        )
    return age_secs, None


def verify_authenticated_incident_coverage(
    coverage_report_path: Path | None,
    *,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate live `franken-node ops incident-coverage --verify-replay --json` evidence.

    Blocks missing, empty, stale, unknown, unauthenticated, duplicate-counted, unbundled,
    or replay-divergent populations (bd-reality-20260923-26n9r.64).
    """
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    result: dict[str, Any] = {
        "present": False,
        "report_path": _safe_rel(coverage_report_path) if coverage_report_path is not None else None,
        "verdict": "FAIL",
        "qualifies_for_section_13": False,
        "distinct_eligible_count": 0,
        "verified_replays": 0,
        "coverage_ratio": None,
        "population_authenticated": False,
        "population_fresh": False,
        "retained_population_complete": False,
        "native_reexecution_performed": False,
        "identity_digests": [],
        "inclusion_reasons": [],
        "failed_stages": {},
        "errors": [],
    }
    if coverage_report_path is None or not coverage_report_path.is_file():
        result["errors"] = [
            "authenticated incident coverage report missing: "
            f"{_safe_rel(coverage_report_path) if coverage_report_path else '<none>'} "
            "(run `franken-node ops incident-coverage --verify-replay --min-coverage 1 --max-age-hours <H> --json`)"
        ]
        return result

    result["present"] = True
    try:
        report = _load_json(coverage_report_path)
    except Exception as exc:
        result["errors"] = [f"authenticated incident coverage report is malformed: {exc}"]
        return result

    errors: list[str] = []
    if report.get("schema_version") != AUTHENTICATED_COVERAGE_SCHEMA:
        errors.append(
            f"coverage report schema_version {report.get('schema_version')!r} != {AUTHENTICATED_COVERAGE_SCHEMA!r}"
        )
    if report.get("command") != "ops.incident-coverage":
        errors.append(f"coverage report command {report.get('command')!r} != 'ops.incident-coverage'")

    _, gen_err = _validate_freshness(
        report.get("generated_at_utc"),
        label="coverage report generated_at_utc",
        now_utc=now_utc,
        max_age_hours=max_age_hours,
    )
    if gen_err is not None:
        errors.append(gen_err)

    pop_auth = report.get("population_authenticated") is True
    pop_complete = report.get("retained_population_complete") is True
    pop_fresh_declared = report.get("population_fresh") is True
    reexec = report.get("native_reexecution_performed") is True
    result["population_authenticated"] = pop_auth
    result["retained_population_complete"] = pop_complete
    result["native_reexecution_performed"] = reexec

    if not pop_auth:
        errors.append("incident population is not authenticated (population_authenticated != true)")
    if not pop_complete:
        errors.append("retained incident population is incomplete (retained_population_complete != true)")
    if not pop_fresh_declared:
        errors.append("incident population freshness check did not pass (population_fresh != true)")
    if not reexec:
        errors.append(
            "original-policy native replay execution was not performed (native_reexecution_performed != true)"
        )
    if report.get("replay_scope") != AUTHENTICATED_REPLAY_SCOPE:
        errors.append(
            f"replay_scope {report.get('replay_scope')!r} != {AUTHENTICATED_REPLAY_SCOPE!r}"
        )
    if report.get("source_errors") != []:
        errors.append(f"coverage report contains source_errors: {len(report.get('source_errors') or [])}")
    if report.get("freshness_errors") not in ([], None):
        errors.append(
            f"coverage report contains freshness_errors: {len(report.get('freshness_errors') or [])}"
        )
    if report.get("unreadable_receipts") != 0:
        errors.append(f"coverage report contains unreadable_receipts={report.get('unreadable_receipts')!r}")
    if report.get("unresolved_native_sessions") != 0:
        errors.append(
            f"coverage report contains unresolved_native_sessions={report.get('unresolved_native_sessions')!r}"
        )

    eligible = report.get("eligible_incidents")
    if not isinstance(eligible, list) or len(eligible) == 0:
        errors.append("eligible high-severity incident population is empty (zero eligible incidents cannot qualify)")
        eligible = []

    declared_high_sev = report.get("high_severity_events")
    declared_distinct = report.get("distinct_eligible_count")
    if not isinstance(declared_high_sev, int) or isinstance(declared_high_sev, bool) or declared_high_sev <= 0:
        errors.append(f"high_severity_events must be positive int, got {declared_high_sev!r}")
    elif len(eligible) != declared_high_sev:
        errors.append(
            f"eligible_incidents count {len(eligible)} disagrees with high_severity_events {declared_high_sev}"
        )
    if declared_distinct != len(eligible):
        errors.append(
            f"distinct_eligible_count {declared_distinct!r} disagrees with eligible_incidents length {len(eligible)}"
        )

    seen_incident_ids: set[str] = set()
    seen_receipt_ids: set[str] = set()
    seen_digests: set[str] = set()
    all_reasons: set[str] = set()
    failed_stages: dict[str, int] = {}
    verified_count = 0
    freshness_ok = gen_err is None and pop_fresh_declared

    for idx, item in enumerate(eligible):
        if not isinstance(item, dict):
            errors.append(f"eligible_incidents[{idx}] must be an object")
            continue
        inc_id = item.get("incident_id")
        if not isinstance(inc_id, str) or not inc_id.strip():
            errors.append(f"eligible_incidents[{idx}] missing non-empty incident_id")
            continue
        if inc_id in seen_incident_ids:
            errors.append(f"duplicate incident_id {inc_id!r} in eligible_incidents (double counting forbidden)")
        seen_incident_ids.add(inc_id)

        run_rid = item.get("run_receipt_id")
        if isinstance(run_rid, str) and run_rid.strip():
            if run_rid in seen_receipt_ids:
                errors.append(
                    f"duplicate run_receipt_id {run_rid!r} across eligible_incidents (double counting forbidden)"
                )
            seen_receipt_ids.add(run_rid)

        digest = item.get("identity_digest")
        if not _is_canonical_sha256(digest):
            errors.append(f"incident {inc_id} missing canonical sha256 identity_digest")
        else:
            if "receipt_hash" in item or "chain_head_hash" in item:
                expected_digest = compute_incident_identity_digest(
                    inc_id,
                    run_rid if isinstance(run_rid, str) else None,
                    item.get("receipt_hash") if isinstance(item.get("receipt_hash"), str) else None,
                    item.get("chain_head_hash") if isinstance(item.get("chain_head_hash"), str) else None,
                )
                if digest != expected_digest:
                    errors.append(
                        f"incident {inc_id} identity_digest {digest} != recomputed {expected_digest}"
                    )
            if digest in seen_digests:
                errors.append(f"duplicate identity_digest {digest} in eligible_incidents")
            seen_digests.add(digest)

        reasons = item.get("inclusion_reasons")
        if not isinstance(reasons, list) or not reasons or not all(isinstance(r, str) and r for r in reasons):
            errors.append(f"incident {inc_id} missing non-empty inclusion_reasons")
        else:
            all_reasons.update(reasons)

        _, ev_fresh_err = _validate_freshness(
            item.get("event_timestamp_utc"),
            label=f"incident {inc_id} event_timestamp_utc",
            now_utc=now_utc,
            max_age_hours=max_age_hours,
        )
        if ev_fresh_err is not None:
            freshness_ok = False
            errors.append(ev_fresh_err)

        stage = item.get("failed_stage")
        if isinstance(stage, str) and stage:
            failed_stages[stage] = failed_stages.get(stage, 0) + 1
            errors.append(f"incident {inc_id} failed at stage {stage!r}")

        incident_verified = (
            item.get("captured") is True
            and item.get("bundled") is True
            and item.get("native_inputs_bound") is True
            and item.get("replay_executed") is True
            and item.get("replay_matched") is True
            and item.get("replay_verification_scope") in VALID_REPLAY_VERIFICATION_SCOPES
            and stage is None
        )
        if incident_verified:
            verified_count += 1
        else:
            errors.append(
                f"incident {inc_id} lacks verified matching original-policy replay "
                f"(captured={item.get('captured')}, bundled={item.get('bundled')}, "
                f"inputs={item.get('native_inputs_bound')}, executed={item.get('replay_executed')}, "
                f"matched={item.get('replay_matched')}, scope={item.get('replay_verification_scope')!r})"
            )

    if report.get("verified_replays") != verified_count:
        errors.append(
            f"declared verified_replays {report.get('verified_replays')!r} disagrees with recomputed {verified_count}"
        )
    if report.get("failed_stages") not in ({}, None):
        errors.append(f"coverage report contains non-empty failed_stages: {report.get('failed_stages')!r}")
    if report.get("verdict") != "PASS":
        errors.append(f"coverage report verdict is {report.get('verdict')!r}, expected 'PASS'")

    distinct_count = len(eligible)
    ratio = round(verified_count / distinct_count, 4) if distinct_count > 0 else None
    decl_verified_cov = report.get("replay_verified_coverage")
    if ratio is not None and decl_verified_cov is not None:
        if (
            not isinstance(decl_verified_cov, (int, float))
            or isinstance(decl_verified_cov, bool)
            or not math.isfinite(decl_verified_cov)
            or abs(float(decl_verified_cov) - ratio) > 1e-4
        ):
            errors.append(
                f"declared replay_verified_coverage {decl_verified_cov!r} disagrees with recomputed {ratio}"
            )
    if ratio is None or ratio < 1.0:
        errors.append(
            f"verified replay coverage ratio {ratio} is below required 1.0 "
            f"({verified_count}/{distinct_count})"
        )

    qualifies = len(errors) == 0 and distinct_count > 0 and verified_count == distinct_count
    result.update(
        {
            "verdict": "PASS" if qualifies else "FAIL",
            "qualifies_for_section_13": qualifies,
            "distinct_eligible_count": distinct_count,
            "verified_replays": verified_count,
            "coverage_ratio": ratio,
            "population_fresh": freshness_ok,
            "identity_digests": sorted(seen_digests),
            "inclusion_reasons": sorted(all_reasons),
            "failed_stages": failed_stages,
            "errors": errors,
        }
    )
    return result


def _record_required_fields() -> tuple[str, ...]:
    return (
        "incident_type",
        "artifact_path",
        "last_verified_utc",
        "deterministic_runs",
        "deterministic_match",
        "initial_state_snapshot",
        "input_sequence",
        "expected_behavior_trace",
        "actual_behavior_trace",
        "divergence_point",
        "reproduction_command",
        "discovered_at_utc",
    )


def _validate_record(record: dict[str, Any], idx: int, errors: list[str]) -> None:
    for field in _record_required_fields():
        if field not in record:
            errors.append(f"replay_artifacts[{idx}] missing field: {field}")

    incident_type = record.get("incident_type")
    if not isinstance(incident_type, str) or not incident_type:
        errors.append(f"replay_artifacts[{idx}].incident_type must be non-empty string")

    artifact_path = record.get("artifact_path")
    if not isinstance(artifact_path, str) or not artifact_path:
        errors.append(f"replay_artifacts[{idx}].artifact_path must be non-empty string")

    for field in (
        "initial_state_snapshot",
        "divergence_point",
        "reproduction_command",
        "last_verified_utc",
        "discovered_at_utc",
    ):
        value = record.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"replay_artifacts[{idx}].{field} must be non-empty string")

    for field in (
        "input_sequence",
        "expected_behavior_trace",
        "actual_behavior_trace",
    ):
        value = record.get(field)
        if not isinstance(value, list) or len(value) == 0:
            errors.append(f"replay_artifacts[{idx}].{field} must be non-empty list")

    runs = record.get("deterministic_runs")
    if not isinstance(runs, int) or runs < 10:
        errors.append(f"replay_artifacts[{idx}].deterministic_runs must be >= 10")

    match = record.get("deterministic_match")
    if not isinstance(match, bool) or not match:
        errors.append(f"replay_artifacts[{idx}].deterministic_match must be true")

    command = record.get("reproduction_command")
    if isinstance(command, str) and not command.startswith("python3 "):
        errors.append(
            f"replay_artifacts[{idx}].reproduction_command must start with 'python3 '"
        )

    try:
        discovered = _parse_iso8601(str(record.get("discovered_at_utc")))
        verified = _parse_iso8601(str(record.get("last_verified_utc")))
        if verified < discovered:
            errors.append(
                f"replay_artifacts[{idx}] last_verified_utc must be >= discovered_at_utc"
            )
    except Exception:
        errors.append(f"replay_artifacts[{idx}] timestamps must be valid RFC-3339 UTC values")


def _load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("JSON root must be object")
    return payload


def _resolve_artifact_path(raw_path: str, matrix_path: Path) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate

    repo_relative = ROOT / raw_path
    if repo_relative.is_file():
        return repo_relative

    return matrix_path.parent / raw_path


def run_legacy_structural_checks(
    spec_path: Path = SPEC, matrix_path: Path = MATRIX
) -> dict[str, Any]:
    """Preserve the legacy 8-incident-type structural contract check separately.

    A superseded legacy fixture matrix NEVER qualifies Section 13 live replay coverage.
    """
    CHECKS.clear()
    events: list[dict[str, Any]] = []

    _check("file: spec contract", spec_path.is_file(), _safe_rel(spec_path))
    _check("file: replay coverage matrix", matrix_path.is_file(), _safe_rel(matrix_path))

    spec_text = ""
    if spec_path.is_file():
        spec_text = spec_path.read_text(encoding="utf-8")
    _check("spec threshold 100% coverage", "100%" in spec_text or "1.0" in spec_text)
    _check(
        "spec incident enumeration",
        all(incident in spec_text for incident in REQUIRED_INCIDENT_TYPES),
    )
    _check("spec event codes", all(code in spec_text for code in REQUIRED_EVENT_CODES))

    matrix: dict[str, Any] = {}
    parse_error = ""
    if matrix_path.is_file():
        try:
            matrix = _load_json(matrix_path)
        except Exception as exc:
            parse_error = str(exc)

    _check("matrix parse", parse_error == "", parse_error or "ok")
    if parse_error:
        total = len(CHECKS)
        passed = sum(1 for check in CHECKS if check["pass"])
        failed = total - passed
        return {
            "bead_id": "bd-2l1k",
            "title": "Replay coverage gate (100%)",
            "section": "13",
            "mode": "legacy_structural_only",
            "legacy_fixture_superseded": True,
            "legacy_structural_verdict": "FAIL",
            "qualifies_for_section_13": False,
            "verdict": "FAIL",
            "total": total,
            "passed": passed,
            "failed": failed,
            "checks": list(CHECKS),
            "events": [],
        }

    legacy_superseded = (
        matrix.get("status") == "superseded_legacy_fixture_matrix"
        or matrix.get("evidence_class") == "legacy_schema_fixture_matrix"
    )

    required_top = (
        "bead_id",
        "generated_at_utc",
        "trace_id",
        "minimum_required_coverage_ratio",
        "new_incident_type_sla_days",
        "required_incident_types",
        "replay_artifacts",
        "coverage_summary",
    )
    missing_top = [field for field in required_top if field not in matrix]
    _check(
        "matrix required top-level fields",
        len(missing_top) == 0,
        "missing: " + ", ".join(missing_top) if missing_top else "ok",
    )

    _check("matrix bead id", matrix.get("bead_id") == "bd-2l1k")

    timestamp_ok = False
    generated_at = matrix.get("generated_at_utc")
    if isinstance(generated_at, str) and generated_at:
        try:
            _parse_iso8601(generated_at)
            timestamp_ok = True
        except Exception:
            timestamp_ok = False
    _check("matrix timestamp valid RFC3339 UTC", timestamp_ok)

    required_incidents = matrix.get("required_incident_types", [])
    required_incidents_ok = isinstance(required_incidents, list)
    _check("required_incident_types is list", required_incidents_ok)
    required_set = {value for value in required_incidents if isinstance(value, str)}
    missing_required = sorted(REQUIRED_INCIDENT_TYPES - required_set)
    _check(
        "required incident types covered",
        len(missing_required) == 0,
        "missing: " + ", ".join(missing_required) if missing_required else "ok",
    )

    records = matrix.get("replay_artifacts", [])
    records_ok = isinstance(records, list)
    _check("replay_artifacts is list", records_ok)
    if not records_ok:
        records = []

    record_errors: list[str] = []
    seen_incidents: set[str] = set()
    duplicate_incidents: set[str] = set()

    sla_days = matrix.get("new_incident_type_sla_days", 14)
    if not isinstance(sla_days, (int, float)) or sla_days <= 0:
        _check("new incident SLA days valid", False, f"value={sla_days}")
        sla_days = 14
    else:
        _check("new incident SLA days valid", True, f"value={sla_days}")

    artifact_missing_paths: list[str] = []
    content_incomplete = False
    determinism_issue = False
    sla_issue = False

    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            record_errors.append(f"replay_artifacts[{idx}] must be object")
            continue
        _validate_record(record, idx, record_errors)

        incident = record.get("incident_type")
        if isinstance(incident, str):
            if incident in seen_incidents:
                duplicate_incidents.add(incident)
            seen_incidents.add(incident)

        path = record.get("artifact_path")
        if isinstance(path, str):
            artifact_file = _resolve_artifact_path(path, matrix_path)
            if not artifact_file.is_file():
                artifact_missing_paths.append(path)

        runs = record.get("deterministic_runs")
        match = record.get("deterministic_match")
        if not isinstance(runs, int) or runs < 10 or match is not True:
            determinism_issue = True

        required_content_fields = (
            "initial_state_snapshot",
            "input_sequence",
            "expected_behavior_trace",
            "actual_behavior_trace",
            "divergence_point",
        )
        if any(
            (field not in record)
            or (
                isinstance(record.get(field), list)
                and len(record.get(field, [])) == 0
            )
            or (
                isinstance(record.get(field), str)
                and not str(record.get(field)).strip()
            )
            for field in required_content_fields
        ):
            content_incomplete = True

        try:
            discovered = _parse_iso8601(str(record.get("discovered_at_utc")))
            verified = _parse_iso8601(str(record.get("last_verified_utc")))
            delta_days = (verified - discovered).total_seconds() / 86400.0
            if delta_days > float(sla_days):
                sla_issue = True
        except Exception:
            sla_issue = True

    if duplicate_incidents:
        record_errors.append("duplicate incident records: " + ", ".join(sorted(duplicate_incidents)))

    _check(
        "replay artifact record schema",
        len(record_errors) == 0,
        "; ".join(record_errors[:5]) if record_errors else "ok",
    )

    _check(
        "artifact files exist",
        len(artifact_missing_paths) == 0,
        "missing: " + ", ".join(artifact_missing_paths[:5]) if artifact_missing_paths else "ok",
    )

    covered_required = sorted(REQUIRED_INCIDENT_TYPES.intersection(seen_incidents))
    missing_coverage = sorted(REQUIRED_INCIDENT_TYPES - set(covered_required))
    _check(
        "100% required incident coverage",
        len(missing_coverage) == 0,
        "missing: " + ", ".join(missing_coverage) if missing_coverage else "ok",
    )

    _check(
        "replay artifact content completeness",
        not content_incomplete,
        "required replay content missing" if content_incomplete else "ok",
    )

    _check(
        "deterministic replay requirements",
        not determinism_issue,
        "deterministic_runs < 10 or deterministic_match=false" if determinism_issue else "ok",
    )

    _check(
        "new incident SLA met",
        not sla_issue,
        f"required <= {sla_days} days",
    )

    required_count = len(REQUIRED_INCIDENT_TYPES)
    covered_count = len(covered_required)
    coverage_ratio = covered_count / required_count if required_count > 0 else 0.0

    summary = matrix.get("coverage_summary", {})
    summary_ok = isinstance(summary, dict)
    _check("coverage_summary is object", summary_ok)

    declared_required = summary.get("required_count") if summary_ok else None
    declared_covered = summary.get("covered_count") if summary_ok else None
    declared_ratio = summary.get("coverage_ratio") if summary_ok else None

    _check(
        "summary required_count matches",
        declared_required == required_count,
        f"declared={declared_required}, computed={required_count}",
    )
    _check(
        "summary covered_count matches",
        declared_covered == covered_count,
        f"declared={declared_covered}, computed={covered_count}",
    )
    _check(
        "summary coverage_ratio matches",
        isinstance(declared_ratio, (int, float)) and abs(float(declared_ratio) - coverage_ratio) <= 1e-9,
        f"declared={declared_ratio}, computed={coverage_ratio:.4f}",
    )

    threshold = matrix.get("minimum_required_coverage_ratio", 1.0)
    threshold_ok = isinstance(threshold, (int, float)) and coverage_ratio >= float(threshold)
    _check(
        "coverage ratio threshold met",
        threshold_ok,
        f"ratio={coverage_ratio:.4f}, threshold={threshold}",
    )

    # Determinism under reordered matrix records.
    reordered_incidents = [
        record.get("incident_type")
        for record in reversed(records)
        if isinstance(record, dict) and isinstance(record.get("incident_type"), str)
    ]
    reordered_covered_count = len(REQUIRED_INCIDENT_TYPES.intersection(reordered_incidents))
    reordered_ratio = (
        reordered_covered_count / required_count if required_count > 0 else 0.0
    )
    determinism_ok = reordered_covered_count == covered_count and abs(reordered_ratio - coverage_ratio) <= 1e-9
    _check(
        "determinism under reordering",
        determinism_ok,
        f"ratio={coverage_ratio:.4f}, reordered_ratio={reordered_ratio:.4f}",
    )

    # Adversarial perturbation: remove one incident from coverage and expect threshold miss.
    perturbed_covered = max(0, covered_count - 1)
    perturbed_ratio = perturbed_covered / required_count if required_count > 0 else 0.0
    adversarial_expected_fail = perturbed_ratio < float(threshold) if isinstance(threshold, (int, float)) else False
    _check(
        "adversarial perturbation flips threshold",
        adversarial_expected_fail,
        f"perturbed_ratio={perturbed_ratio:.4f}, threshold={threshold}",
    )

    trace = matrix.get("trace_id")
    if not isinstance(trace, str) or not trace:
        trace = _trace_id(matrix)

    events.append(
        {
            "event_code": "RCG-001",
            "trace_id": trace,
            "message": (
                "Replay coverage metrics computed "
                f"(required={required_count}, covered={covered_count}, ratio={coverage_ratio:.4f})."
            ),
        }
    )

    events.append(
        {
            "event_code": "RCG-002" if threshold_ok and covered_count == required_count else "RCG-003",
            "trace_id": trace,
            "message": "Replay coverage gate passed." if threshold_ok and covered_count == required_count else "Replay coverage gate failed.",
        }
    )

    if missing_coverage:
        events.append(
            {
                "event_code": "RCG-004",
                "trace_id": trace,
                "message": "Missing required incident-type coverage.",
            }
        )

    if content_incomplete or artifact_missing_paths:
        events.append(
            {
                "event_code": "RCG-005",
                "trace_id": trace,
                "message": "Replay artifact content/completeness violation.",
            }
        )

    events.append(
        {
            "event_code": "RCG-006",
            "trace_id": trace,
            "message": "Determinism validation executed.",
        }
    )
    events.append(
        {
            "event_code": "RCG-007",
            "trace_id": trace,
            "message": "New-incident SLA validation executed.",
        }
    )

    legacy_verdict = "PASS" if all(check["pass"] for check in CHECKS) else "FAIL"
    total = len(CHECKS)
    passed = sum(1 for check in CHECKS if check["pass"])
    failed = total - passed

    return {
        "bead_id": "bd-2l1k",
        "title": "Replay coverage gate (100%) — legacy structural schema check",
        "section": "13",
        "mode": "legacy_structural_only",
        "trace_id": trace,
        "legacy_fixture_superseded": legacy_superseded,
        "legacy_structural_verdict": legacy_verdict,
        "qualifies_for_section_13": False,
        "verdict": legacy_verdict,
        "total": total,
        "passed": passed,
        "failed": failed,
        "computed": {
            "required_count": required_count,
            "covered_count": covered_count,
            "legacy_fixture_coverage_ratio": round(coverage_ratio, 4),
            "coverage_ratio": None,
            "minimum_required_coverage_ratio": threshold,
            "missing_incident_types": missing_coverage,
            "sla_days": sla_days,
        },
        "checks": list(CHECKS),
        "events": events,
    }


def run_checks(
    spec_path: Path = SPEC,
    matrix_path: Path = MATRIX,
    *,
    coverage_report_path: Path | None = AUTHENTICATED_COVERAGE_REPORT,
    legacy_structural_only: bool = False,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run Section 13 replay coverage verification (bd-reality-20260923-26n9r.64).

    By default, requires BOTH the preserved legacy structural check AND a fresh,
    authenticated, non-empty `ops incident-coverage --verify-replay` population where
    100% of distinct eligible high-severity incidents have verified matching original-policy
    replay. Superseded legacy fixture matrices NEVER qualify Section 13 on their own.
    """
    legacy = run_legacy_structural_checks(spec_path=spec_path, matrix_path=matrix_path)
    if legacy_structural_only:
        return legacy

    auth = verify_authenticated_incident_coverage(
        coverage_report_path,
        max_age_hours=max_age_hours,
        now=now,
    )
    checks = list(legacy["checks"])
    legacy_only_blocked = legacy.get("legacy_fixture_superseded", False) and not auth["qualifies_for_section_13"]
    checks.append(
        {
            "check": "superseded legacy fixture cannot substitute for authenticated replay",
            "pass": not legacy_only_blocked,
            "detail": (
                "superseded legacy fixture matrix rejected as Section 13 qualification evidence"
                if legacy_only_blocked
                else "ok"
            ),
        }
    )
    checks.append(
        {
            "check": "authenticated high-severity original-policy replay coverage == 100%",
            "pass": auth["qualifies_for_section_13"],
            "detail": (
                f"verified={auth['verified_replays']}/{auth['distinct_eligible_count']} ratio={auth['coverage_ratio']}"
                if auth["qualifies_for_section_13"]
                else "; ".join(auth["errors"][:5])
            ),
        }
    )

    qualifies = legacy["legacy_structural_verdict"] == "PASS" and auth["qualifies_for_section_13"]
    verdict = "PASS" if qualifies else "FAIL"
    total = len(checks)
    passed = sum(1 for c in checks if c["pass"])
    failed = total - passed
    legacy_computed = legacy.get("computed", {})
    trace = legacy.get("trace_id")
    events = [
        ev
        for ev in legacy.get("events", [])
        if ev.get("event_code") not in ("RCG-002", "RCG-003")
    ]
    events.append(
        {
            "event_code": "RCG-002" if qualifies else "RCG-003",
            "trace_id": trace,
            "message": (
                "Authenticated Section 13 replay coverage gate passed "
                f"(verified={auth['verified_replays']}/{auth['distinct_eligible_count']}, "
                f"ratio={auth['coverage_ratio']})."
                if qualifies
                else "Authenticated Section 13 replay coverage gate failed: "
                + ("; ".join(auth["errors"][:3]) if auth["errors"] else "legacy structural check failed")
            ),
        }
    )
    return {
        "bead_id": "bd-2l1k",
        "title": "Replay coverage gate (100% authenticated high-severity replay)",
        "section": "13",
        "mode": "authenticated_section_13",
        "trace_id": trace,
        "legacy_fixture_superseded": legacy.get("legacy_fixture_superseded", False),
        "legacy_structural_verdict": legacy["legacy_structural_verdict"],
        "authenticated_coverage_verdict": auth["verdict"],
        "qualifies_for_section_13": qualifies,
        "verdict": verdict,
        "total": total,
        "passed": passed,
        "failed": failed,
        "computed": {
            "required_count": legacy_computed.get("required_count"),
            "covered_count": legacy_computed.get("covered_count"),
            "legacy_fixture_coverage_ratio": legacy_computed.get("legacy_fixture_coverage_ratio"),
            "distinct_eligible_count": auth["distinct_eligible_count"],
            "verified_replays": auth["verified_replays"],
            "coverage_ratio": auth["coverage_ratio"],
            "minimum_required_coverage_ratio": 1.0,
            "missing_incident_types": legacy_computed.get("missing_incident_types", []),
            "sla_days": legacy_computed.get("sla_days"),
        },
        "authenticated_coverage": auth,
        "checks": checks,
        "events": events,
    }


def replay_incident(incident_type: str, matrix_path: Path = MATRIX) -> dict[str, Any]:
    try:
        matrix = _load_json(matrix_path)
    except Exception as exc:
        return {"ok": False, "error": f"failed to load matrix: {exc}"}

    records = matrix.get("replay_artifacts")
    if not isinstance(records, list):
        return {"ok": False, "error": "replay_artifacts must be list"}

    target = None
    for record in records:
        if isinstance(record, dict) and record.get("incident_type") == incident_type:
            target = record
            break

    if target is None:
        return {"ok": False, "error": f"incident_type not found: {incident_type}"}

    artifact_path = _resolve_artifact_path(str(target.get("artifact_path")), matrix_path)
    if not artifact_path.is_file():
        return {
            "ok": False,
            "error": "artifact file not found",
            "artifact_path": _safe_rel(artifact_path),
        }

    try:
        artifact = _load_json(artifact_path)
    except Exception as exc:
        return {"ok": False, "error": f"failed to load artifact: {exc}"}

    deterministic = (
        target.get("deterministic_match") is True
        and isinstance(target.get("deterministic_runs"), int)
        and int(target.get("deterministic_runs")) >= 10
    )

    expected_trace = target.get("expected_behavior_trace")
    actual_trace = target.get("actual_behavior_trace")
    traces_match = expected_trace == actual_trace

    return {
        "ok": True,
        "incident_type": incident_type,
        "artifact_path": _safe_rel(artifact_path),
        "deterministic": deterministic,
        "deterministic_runs": target.get("deterministic_runs"),
        "trace_match": traces_match,
        "divergence_point": target.get("divergence_point"),
        "artifact_snapshot": artifact.get("initial_state_snapshot"),
    }


def _sample_authenticated_coverage_report(
    now_iso: str,
    *,
    incident_id: str = "INC-RUN-self-test-fswrite",
    receipt_id: str = "rcpt-self-test-001",
    receipt_hash: str = "sha256:" + "a" * 64,
    chain_head: str = "sha256:" + "0" * 64,
    replay_matched: bool = True,
    replay_scope: str = "engine_failure_prefix",
) -> dict[str, Any]:
    digest = compute_incident_identity_digest(incident_id, receipt_id, receipt_hash, chain_head)
    verified = 1 if replay_matched else 0
    return {
        "schema_version": AUTHENTICATED_COVERAGE_SCHEMA,
        "command": "ops.incident-coverage",
        "generated_at_utc": now_iso,
        "receipts_scanned": 1,
        "unreadable_receipts": 0,
        "authenticated_receipts": 1,
        "inventory_runs": 1,
        "population_authenticated": True,
        "population_fresh": True,
        "freshness_errors": [],
        "retained_population_complete": True,
        "unresolved_native_sessions": 0,
        "source_errors": [],
        "high_severity_events": 1,
        "distinct_eligible_count": 1,
        "duplicate_events_deduplicated": 1,
        "captured": 1,
        "bundled": 1,
        "replayable": 1,
        "verified_replays": verified,
        "replay_verified_coverage": 1.0 if replay_matched else 0.0,
        "replay_coverage": 1.0 if replay_matched else 0.0,
        "replay_scope": AUTHENTICATED_REPLAY_SCOPE,
        "native_reexecution_performed": True,
        "eligible_incidents": [
            {
                "incident_id": incident_id,
                "run_receipt_id": receipt_id,
                "receipt_hash": receipt_hash,
                "chain_head_hash": chain_head,
                "identity_digest": digest,
                "inclusion_reasons": [
                    "early_security_or_capability_denial",
                    "manual_high_severity_promotion",
                ],
                "merged_source_count": 2,
                "event_timestamp_utc": now_iso,
                "freshness_age_seconds": 1.0,
                "captured": True,
                "bundled": True,
                "native_inputs_bound": True,
                "replay_executed": True,
                "replay_matched": replay_matched,
                "replay_verification_scope": replay_scope,
                "failed_stage": None if replay_matched else "replay_divergence",
            }
        ],
        "excluded_events": [],
        "failed_stages": {} if replay_matched else {"replay_divergence": 1},
        "verdict": "PASS" if replay_matched else "FAIL",
    }


def self_test() -> bool:
    with tempfile.TemporaryDirectory(prefix="bd-2l1k-self-test-") as tmp:
        root = Path(tmp)
        spec = root / "spec.md"
        matrix_path = root / "matrix.json"
        coverage_path = root / "authenticated_incident_coverage.json"
        artifacts_dir = root / "artifacts"
        artifacts_dir.mkdir(parents=True, exist_ok=True)

        spec.write_text(
            "\n".join(
                [
                    "# test spec",
                    "100%",
                    *sorted(REQUIRED_INCIDENT_TYPES),
                    *sorted(REQUIRED_EVENT_CODES),
                ]
            ),
            encoding="utf-8",
        )

        required = sorted(REQUIRED_INCIDENT_TYPES)
        records = []
        for idx, incident in enumerate(required):
            artifact_rel = f"artifacts/{incident}.json"
            artifact_abs = root / artifact_rel
            artifact_abs.write_text(
                json.dumps(
                    {
                        "incident_type": incident,
                        "initial_state_snapshot": f"snap-{incident}",
                        "input_sequence": ["seed", "execute", "trace"],
                        "expected_behavior_trace": ["a", "b", "c"],
                        "actual_behavior_trace": ["a", "b", "c"],
                        "divergence_point": "none",
                        "last_verified_utc": "2026-02-21T00:00:00Z",
                        "deterministic_runs": 10,
                        "deterministic_match": True,
                        "reproduction_command": f"python3 script.py --incident {incident}",
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            records.append(
                {
                    "incident_type": incident,
                    "artifact_path": artifact_rel,
                    "last_verified_utc": "2026-02-21T00:00:00Z",
                    "deterministic_runs": 10,
                    "deterministic_match": True,
                    "initial_state_snapshot": f"snap-{incident}",
                    "input_sequence": ["seed", "execute", "trace"],
                    "expected_behavior_trace": ["a", "b", "c"],
                    "actual_behavior_trace": ["a", "b", "c"],
                    "divergence_point": "none",
                    "reproduction_command": f"python3 script.py --incident {incident}",
                    "discovered_at_utc": f"2026-02-{10 + idx:02d}T00:00:00Z",
                }
            )

        matrix = {
            "bead_id": "bd-2l1k",
            "status": "superseded_legacy_fixture_matrix",
            "generated_at_utc": "2026-02-21T00:00:00Z",
            "trace_id": "self-test-trace",
            "minimum_required_coverage_ratio": 1.0,
            "new_incident_type_sla_days": 14,
            "required_incident_types": required,
            "replay_artifacts": records,
            "coverage_summary": {
                "required_count": len(required),
                "covered_count": len(required),
                "coverage_ratio": 1.0,
            },
        }
        matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

        # 1. Superseded legacy matrix alone must FAIL Section 13 while passing legacy structural check.
        legacy_only = run_checks(spec_path=spec, matrix_path=matrix_path, legacy_structural_only=True)
        if legacy_only["legacy_structural_verdict"] != "PASS" or legacy_only["qualifies_for_section_13"]:
            return False
        missing_auth = run_checks(
            spec_path=spec,
            matrix_path=matrix_path,
            coverage_report_path=root / "missing_coverage.json",
        )
        if missing_auth["verdict"] != "FAIL" or missing_auth["qualifies_for_section_13"]:
            return False

        # 2. Fresh authenticated original-policy replay coverage == 100% PASSES!
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        coverage_path.write_text(
            json.dumps(_sample_authenticated_coverage_report(now_iso), indent=2),
            encoding="utf-8",
        )
        pass_result = run_checks(
            spec_path=spec,
            matrix_path=matrix_path,
            coverage_report_path=coverage_path,
            now=now_dt,
        )
        if pass_result["verdict"] != "PASS" or not pass_result["qualifies_for_section_13"]:
            return False

        # 3. Replay divergence fails closed!
        coverage_path.write_text(
            json.dumps(_sample_authenticated_coverage_report(now_iso, replay_matched=False), indent=2),
            encoding="utf-8",
        )
        div_result = run_checks(
            spec_path=spec,
            matrix_path=matrix_path,
            coverage_report_path=coverage_path,
            now=now_dt,
        )
        if div_result["verdict"] != "FAIL":
            return False

        # 4. Perturb legacy matrix by dropping one required incident coverage -> FAIL.
        coverage_path.write_text(
            json.dumps(_sample_authenticated_coverage_report(now_iso), indent=2),
            encoding="utf-8",
        )
        data = json.loads(matrix_path.read_text(encoding="utf-8"))
        data["replay_artifacts"] = data["replay_artifacts"][:-1]
        data["coverage_summary"]["covered_count"] = len(data["replay_artifacts"])
        data["coverage_summary"]["coverage_ratio"] = round(
            len(data["replay_artifacts"]) / len(required),
            4,
        )
        matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        fail_result = run_checks(
            spec_path=spec,
            matrix_path=matrix_path,
            coverage_report_path=coverage_path,
            now=now_dt,
        )
        return fail_result["verdict"] == "FAIL"


def _append_jsonl(path: Path | None, record: dict[str, Any]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def main() -> int:
    logger = configure_test_logging("check_replay_coverage_gate")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test and exit.")
    parser.add_argument("--matrix", default=str(MATRIX), help="Override legacy replay matrix path.")
    parser.add_argument(
        "--coverage-report",
        default=str(AUTHENTICATED_COVERAGE_REPORT),
        help="Path to live `franken-node ops incident-coverage --verify-replay --json` report.",
    )
    parser.add_argument(
        "--legacy-structural-only",
        action="store_true",
        help="Run only the preserved legacy structural schema check (never qualifies Section 13).",
    )
    parser.add_argument(
        "--max-age-hours",
        type=float,
        default=DEFAULT_MAX_AGE_HOURS,
        help="Maximum permitted age (hours) for authenticated incident coverage evidence.",
    )
    parser.add_argument(
        "--jsonl-out",
        type=Path,
        help="Append redacted structured JSONL audit row to this path.",
    )
    parser.add_argument("--replay-incident", help="Replay one incident_type from legacy matrix.")
    args = parser.parse_args()

    matrix_path = Path(args.matrix)

    if args.self_test:
        ok = self_test()
        payload = {"ok": ok, "self_test": "passed" if ok else "failed"}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(payload["self_test"])
        return 0 if ok else 1

    if args.replay_incident:
        payload = replay_incident(args.replay_incident, matrix_path=matrix_path)
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(payload)
        return 0 if payload.get("ok") else 1

    result = run_checks(
        matrix_path=matrix_path,
        coverage_report_path=Path(args.coverage_report),
        legacy_structural_only=args.legacy_structural_only,
        max_age_hours=args.max_age_hours,
    )
    auth = result.get("authenticated_coverage") or {}
    _append_jsonl(
        args.jsonl_out,
        {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "bead_id": "bd-2l1k",
            "mode": result.get("mode"),
            "qualifies_for_section_13": result.get("qualifies_for_section_13", False),
            "legacy_structural_verdict": result.get("legacy_structural_verdict"),
            "distinct_eligible_count": auth.get("distinct_eligible_count", 0),
            "verified_replays": auth.get("verified_replays", 0),
            "coverage_ratio": auth.get("coverage_ratio"),
            "identity_digests": auth.get("identity_digests", []),
            "inclusion_reasons": auth.get("inclusion_reasons", []),
            "failed_stages": auth.get("failed_stages", {}),
            "population_fresh": auth.get("population_fresh", False),
            "verdict": result["verdict"],
            "errors": auth.get("errors", []),
        },
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{result['verdict']}] {result['title']}")
        print(f"passed={result['passed']} failed={result['failed']} total={result['total']}")
        for check in result["checks"]:
            status = "PASS" if check["pass"] else "FAIL"
            print(f"- {status}: {check['check']} ({check['detail']})")

    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
