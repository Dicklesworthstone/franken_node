#!/usr/bin/env python3
"""TNR CI verification and evidence-honesty gate.

This gate fails closed when a reproduction report claims PASS without
executed evidence, when its transcript or metrics artifacts are missing, or
when those artifacts no longer match the report they are meant to prove.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging  # noqa: E402
from scripts import reproduce  # noqa: E402

DEFAULT_REPORT_PATH = ROOT / "reproduction_report.json"
DEFAULT_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "tnr-ci-verification-gate.yml"

TRANSCRIPT_SCHEMA = "tnr-reproduction-transcript-event.v1"
METRICS_SCHEMA = "tnr-reproduction-metrics.v1"
REPORT_SCHEMA = reproduce.SCHEMA_VERSION


def _same(a: Any, b: Any) -> bool:
    # Python's ordinary equality also equates true with 1 and false with 0.
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_rel(path: Path, root: Path = ROOT) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _load_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, f"missing JSON artifact: {_safe_rel(path)}"
    try:
        payload = reproduce.strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"invalid JSON artifact {_safe_rel(path)}: {exc}"
    if not isinstance(payload, dict):
        return None, f"JSON artifact must be an object: {_safe_rel(path)}"
    return payload, None


def _load_jsonl(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    if not path.is_file():
        return rows, [f"missing JSONL artifact: {_safe_rel(path)}"]
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return [], [f"unreadable transcript: {exc}"]
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            payload = reproduce.strict_json(line)
        except ValueError as exc:
            errors.append(f"{_safe_rel(path)}:{line_number} invalid JSONL row: {exc}")
            continue
        if not isinstance(payload, dict):
            errors.append(f"{_safe_rel(path)}:{line_number} JSONL row must be an object")
            continue
        rows.append(payload)
    if not rows and not errors:
        errors.append(f"JSONL artifact has no rows: {_safe_rel(path)}")
    return rows, errors


def _report_digest(report: dict[str, Any]) -> str:
    digest_payload = {
        key: value
        for key, value in report.items()
        if key != "artifact_paths"
    }
    canonical = json.dumps(
        digest_payload,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _claim_result_counts(claims: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for claim in claims:
        result_kind = str(claim.get("result_kind", "unknown"))
        counts[result_kind] = counts.get(result_kind, 0) + 1
    return counts


def _finished_events(report: dict[str, Any]) -> list[dict[str, Any]]:
    events = report.get("execution_log", [])
    if not isinstance(events, list):
        return []
    return [
        event
        for event in events
        if isinstance(event, dict) and event.get("event") == "claim_execution_finished"
    ]


def validate_report_honesty(
    report: dict[str, Any],
    *,
    allow_planned: bool = False,
) -> list[str]:
    errors: list[str] = []
    if report.get("schema_version") != REPORT_SCHEMA:
        errors.append(f"report.schema_version must be {REPORT_SCHEMA}")
    if "revision_drift" in report:
        errors.append("source revision changed during the campaign")

    run_mode = report.get("run_mode")
    verdict = report.get("verdict")
    claims_raw = report.get("claims")
    if not isinstance(claims_raw, list):
        errors.append("report.claims must be a list")
        claims: list[dict[str, Any]] = []
    else:
        claims = [claim for claim in claims_raw if isinstance(claim, dict)]
        if len(claims) != len(claims_raw):
            errors.append("report.claims entries must all be objects")

    if not isinstance(report.get("execution_log"), list):
        errors.append("report.execution_log must be a list")
    ids = [claim.get("claim_id") for claim in claims]
    if not ids or not all(isinstance(i, str) and i for i in ids) or len(set(ids)) != len(ids):
        errors.append("expected nonempty, unique claim IDs")
    if type(report.get("claim_count")) is not int or report["claim_count"] != len(claims):
        errors.append("claim count must match selected claims")

    if run_mode == "plan":
        if verdict == "PASS":
            errors.append("planned reports must never report PASS")
        if verdict != "PLANNED":
            errors.append("planned reports must use verdict PLANNED")
        if not allow_planned:
            errors.append(
                "planned report is non-evidence; pass --allow-planned "
                "only for dry-run CI checks"
            )
        if any(k in report for k in ("artifact_paths", "passed_count", "failed_count",
                                     "missing_evidence_count", "error_count", "environment")):
            errors.append("planned report contains execution results")
        for claim in claims:
            claim_id = claim.get("claim_id", "unknown")
            if claim.get("execution_state") != "planned":
                errors.append(f"{claim_id} planned report claim must use execution_state=planned")
            if claim.get("result_kind") != "not_run":
                errors.append(f"{claim_id} planned report claim must use result_kind=not_run")
            if any(k in claim for k in ("exit_code", "measured_value", "procedure_result",
                                         "stdout_sha256", "stderr_sha256", "duration_seconds",
                                         "runtime_measurement", "runtime_sha256")):
                errors.append(f"{claim_id} planned claim contains a measurement")
        return errors

    if run_mode != "executed":
        errors.append("report.run_mode must be either plan or executed")
        return errors

    if verdict not in ("PASS", "FAIL", "INCOMPLETE", "ERROR"):
        errors.append("invalid executed verdict")

    counts = _claim_result_counts(claims)
    passed_count = counts.get("pass", 0)
    failed_count = counts.get("fail", 0)
    error_count = counts.get("error", 0)
    missing_count = counts.get("missing_evidence", 0)

    expected_counts = {
        "claim_count": len(claims),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "error_count": error_count,
        "missing_evidence_count": missing_count,
    }
    for field, expected in expected_counts.items():
        if not _same(report.get(field), expected):
            errors.append(f"report.{field} must be {expected}, got {report.get(field)!r}")

    if verdict == "PASS" and (failed_count or error_count or passed_count != len(claims)):
        errors.append("PASS report must have every claim passing and zero failed/error claims")
    if verdict == "FAIL" and failed_count == 0:
        errors.append("FAIL report must contain at least one failed claim")
    if verdict == "ERROR" and error_count == 0 and "revision_drift" not in report:
        errors.append("ERROR report must contain at least one error claim")
    expected_verdict = (
        "ERROR" if error_count or "revision_drift" in report
        else "FAIL" if failed_count else "INCOMPLETE" if missing_count else "PASS"
    )
    if verdict != expected_verdict:
        errors.append(f"claim outcomes require verdict {expected_verdict}")

    finished_events = _finished_events(report)
    if [event.get("claim_id") for event in finished_events] != ids:
        errors.append("expected exactly one ordered completion event per claim")
    for claim in claims:
        claim_id = str(claim.get("claim_id", "unknown"))
        execution_state = claim.get("execution_state")
        result_kind = claim.get("result_kind")
        if result_kind == "pass":
            if execution_state != "executed":
                errors.append(f"{claim_id} reports pass without execution_state=executed")
            if not _same(claim.get("exit_code"), 0):
                errors.append(f"{claim_id} reports pass without exit_code=0")
            for field in ("command", "resolved_procedure_ref", "measured_value", "duration_seconds"):
                if field not in claim:
                    errors.append(f"{claim_id} reports pass without {field}")
            matching_events = [
                event
                for event in finished_events
                if event.get("claim_id") == claim_id
                and event.get("execution_state") == "executed"
                and event.get("result_kind") == "pass"
                and event.get("exit_code") == 0
            ]
            if not matching_events:
                errors.append(f"{claim_id} reports pass without a matching executed transcript event")
        elif result_kind == "missing_evidence":
            if execution_state not in ("executed", "skipped"):
                errors.append(f"{claim_id} invalid missing evidence state")
        elif result_kind in ("fail", "error"):
            if execution_state not in ("executed", "error"):
                errors.append(
                    f"{claim_id} {result_kind} claim has invalid "
                    f"execution_state={execution_state!r}"
                )
        elif result_kind == "not_run":
            errors.append(f"{claim_id} executed report contains non-evidence not_run claim")
        else:
            errors.append(f"{claim_id} has invalid result_kind={result_kind!r}")

    return errors


def validate_evidence_artifacts(
    report: dict[str, Any],
    *,
    project_root: Path = ROOT,
) -> list[str]:
    errors: list[str] = []
    if report.get("run_mode") != "executed":
        return errors

    artifact_paths = report.get("artifact_paths")
    if not isinstance(artifact_paths, dict):
        return ["executed report must include artifact_paths"]

    transcript_ref = artifact_paths.get("transcript_jsonl")
    metrics_ref = artifact_paths.get("metrics_json")
    if not isinstance(transcript_ref, str) or not transcript_ref.strip():
        errors.append("artifact_paths.transcript_jsonl must be a non-empty string")
    if not isinstance(metrics_ref, str) or not metrics_ref.strip():
        errors.append("artifact_paths.metrics_json must be a non-empty string")
    if errors:
        return errors

    if (transcript_ref != str(reproduce.ARTIFACT_DIR_REL / reproduce.TRANSCRIPT_FILENAME)
            or metrics_ref != str(reproduce.ARTIFACT_DIR_REL / reproduce.METRICS_FILENAME)):
        return ["companion artifacts must be in the report's own evidence directory"]
    try:
        transcript_path = reproduce._local_file(transcript_ref, project_root.resolve())
        metrics_path = reproduce._local_file(metrics_ref, project_root.resolve())
    except (OSError, ValueError, RuntimeError) as exc:
        return [str(exc)]

    rows, row_errors = _load_jsonl(transcript_path)
    errors.extend(row_errors)
    execution_log = report.get("execution_log", [])
    if isinstance(execution_log, list) and rows:
        if len(rows) != len(execution_log):
            errors.append(
                "transcript row count must match report.execution_log "
                f"({len(rows)} != {len(execution_log)})"
            )
        for index, row in enumerate(rows):
            if row.get("schema_version") != TRANSCRIPT_SCHEMA:
                errors.append(f"transcript row {index} has invalid schema_version")
            if not _same(row.get("event_index"), index):
                errors.append(f"transcript row {index} has invalid event_index")
            if row.get("run_mode") != report["run_mode"] or row.get("report_timestamp") != report.get("timestamp"):
                errors.append(f"transcript row {index} has wrong report identity")
            if index < len(execution_log) and not _same(row.get("event"), execution_log[index]):
                errors.append(f"transcript row {index} does not match report.execution_log")

    metrics, metrics_error = _load_json(metrics_path)
    if metrics_error:
        errors.append(metrics_error)
        return errors
    if metrics is None:
        errors.append("metrics artifact did not load")
        return errors

    if metrics.get("schema_version") != METRICS_SCHEMA:
        errors.append(f"metrics.schema_version must be {METRICS_SCHEMA}")
    expected_digest = _report_digest(report)
    observed_digest = str(metrics.get("report_digest_sha256", ""))
    if not observed_digest.isascii() or not hmac.compare_digest(observed_digest, expected_digest):
        errors.append("metrics.report_digest_sha256 does not match the report")

    for field in (
        "run_mode",
        "verdict",
        "claim_count",
        "passed_count",
        "failed_count",
        "error_count",
        "missing_evidence_count",
        "duration_seconds",
    ):
        if not _same(metrics.get(field), report.get(field)):
            errors.append(f"metrics.{field} must match report.{field}")

    if isinstance(execution_log, list) and not _same(metrics.get("execution_event_count"), len(execution_log)):
        errors.append("metrics.execution_event_count must match report.execution_log length")

    claims = report.get("claims")
    if not isinstance(claims, list) or not all(isinstance(c, dict) for c in claims):
        return errors + ["invalid claims for metrics"]
    if not _same(metrics.get("claim_result_counts"), _claim_result_counts(claims)):
        errors.append("metrics.claim_result_counts must match report claims")
    categories: dict[str, int] = {}
    for claim in claims:
        category = str(claim.get("category"))
        categories[category] = categories.get(category, 0) + 1
    if not _same(metrics.get("claim_category_counts"), categories):
        errors.append("metrics categories disagree with report")
    if (metrics.get("claim_ids") != [c.get("claim_id") for c in claims]
            or metrics.get("report_timestamp") != report.get("timestamp")
            or metrics.get("report_schema_version") != report.get("schema_version")):
        errors.append("metrics report identity or claim order mismatch")

    return errors


def _validate_events(report: dict[str, Any], registry_size: int) -> list[str]:
    """Reconstruct the required event sequence independently of the transcript."""
    events = report["execution_log"]
    selected = report["claim_filter"]
    executed = report["run_mode"] == "executed"
    expected = [
        ("startup", "run_started", {"run_mode": report["run_mode"], "skip_install": report["skip_install"],
                                    **({"claim_filter": selected} if selected else {})}),
        ("startup", "claims_loaded", {"claim_count": registry_size, "claims_path": "docs/headline_claims.toml"}),
    ]
    if selected:
        expected.append(("startup", "claim_filter_applied", {"claim_filter": selected, "claim_count": 1}))
    if executed:
        env = report["environment"]
        keys = {"cpu", "os", "memory_gb", "python_version", "rust_version", "cargo_version",
                "node_version", "bun_version"}
        if not isinstance(env, dict) or not all(isinstance(env.get(k), str) and env[k] for k in keys):
            return ["incomplete environment fingerprint"]
        expected.append(("environment", "environment_captured", {
            "fingerprint_keys": sorted(env), "detail": "captured environment fingerprint for executed reproduction",
        }))
    summary = {"claim_count": report["claim_count"], "verdict": report["verdict"]}
    for row in report["claims"]:
        if executed:
            expected.append(("claim", "claim_execution_started", {
                k: row[k] for k in ("claim_id", "harness_kind", "measurement_key")
            }))
            expected.append(("claim", "claim_execution_finished", reproduce._finished_event(row)))
        else:
            expected.append(("planning", "claim_planned", {
                k: row[k] for k in ("claim_id", "detail", "execution_state", "result_kind", "command",
                                    "resolved_procedure_ref")
            }))
    if executed:
        for key in ("passed_count", "failed_count", "error_count", "missing_evidence_count"):
            summary[key] = report[key]
        summary["report_path"] = "reproduction_report.json"
    expected.append(("reporting", "report_ready" if executed else "plan_completed", summary))
    if len(events) != len(expected):
        return ["incomplete or extra events for this selection"]
    previous = None
    for event, (phase, name, fields) in zip(events, expected, strict=True):
        when = datetime.fromisoformat(event["timestamp"])
        if when.tzinfo is None or (previous and when < previous):
            return [f"{name} has a missing time zone or out-of-order timestamp"]
        previous = when
        if not _same(event, {"timestamp": event["timestamp"], "phase": phase, "event": name, **fields}):
            return [f"mismatched {name} event for {fields.get('claim_id', 'campaign')}"]
    return []


def validate_campaign(report: dict[str, Any], project_root: Path, evidence: Path) -> list[str]:
    """Reconcile the selected registry rows, current inputs and captured producer bytes."""
    project_root = project_root.resolve()
    errors = []
    try:
        registry = reproduce._parse_claims_toml(project_root / "docs/headline_claims.toml")
        if not _same(report.get("campaign"), reproduce.campaign_pins(registry, project_root)):
            return ["stale or absent campaign pins"]
        selected = report.get("claim_filter")
        mappings = [c for c in registry if selected is None or c["claim_id"] == selected]
        rows = report["claims"]
        if not mappings or [c["claim_id"] for c in mappings] != [r["claim_id"] for r in rows]:
            return ["report omits, repeats or reorders the selected registry claims"]
        errors.extend(_validate_events(report, len(registry)))
        executed = report["run_mode"] == "executed"
        if executed:
            total = report["duration_seconds"]
            if type(total) not in (int, float) or not math.isfinite(total) or total < 0:
                return ["invalid report duration"]
        for mapping, row in zip(mappings, rows, strict=True):
            cid = mapping["claim_id"]
            command, procedure = reproduce._claim_command(mapping, root=project_root)
            expected = reproduce._base_claim_result(mapping)
            expected.update(
                resolved_procedure_ref=mapping["procedure_ref"],
                procedure_sha256=reproduce._sha256(procedure),
                inputs_sha256=reproduce.input_hashes(mapping, project_root),
            )
            for key, value in expected.items():
                if not _same(row.get(key), value):
                    errors.append(f"{cid} mismatched {key}")
            if "runtime_probe" not in mapping and any(
                k in row for k in ("runtime_probe", "runtime_measurement", "runtime_sha256")
            ):
                errors.append(f"{cid} unexpected runtime probe")
            # Never execute a command taken from a report.
            if not isinstance(row.get("command"), str):
                return [f"{cid} missing command"]
            argv = shlex.split(row["command"])
            if argv != command:
                errors.append(f"{cid} command differs from mapped procedure")
            if not executed:
                continue
            elapsed = row["duration_seconds"]
            if (type(elapsed) not in (int, float) or not math.isfinite(elapsed)
                    or not 0 <= elapsed <= total + 0.01):
                errors.append(f"{cid} invalid elapsed time")
            started = datetime.fromisoformat(row["started_at"])
            finished = datetime.fromisoformat(row["finished_at"])
            if (started.tzinfo is None or not datetime.fromisoformat(report["execution_log"][0]["timestamp"])
                    <= started <= finished <= datetime.fromisoformat(report["timestamp"])):
                errors.append(f"{cid} measurement falls outside the reported run")
            if row["execution_state"] == "skipped":
                if (mapping["evidence_kind"] != "module_tests" or row["result_kind"] != "missing_evidence"
                        or row.get("detail") not in ("missing_sbh", "missing_rch", "disk_preflight_unavailable",
                                                    "disk_preflight_refused")
                        or any(k in row for k in ("exit_code", "stdout_sha256", "measured_value", "procedure_result"))):
                    errors.append(f"{cid} invalid non-execution")
                continue
            if row["execution_state"] != "executed" or row["result_kind"] == "error":
                errors.append(f"{cid} did not provide a valid procedure result")
                # Keep the error disqualifying. Still verify the raw data when
                # a separate installed measurement reported the failure.
                if "runtime_probe" not in mapping or "runtime_sha256" not in row:
                    continue
            output = reproduce._local_file(str(reproduce.ARTIFACT_DIR_REL / f"{cid}.json"), evidence)
            raw = output.read_bytes()
            if row["stdout_sha256"] != hashlib.sha256(raw).hexdigest():
                errors.append(f"{cid} producer output digest mismatch")
                continue
            payload = reproduce.read_output(raw)
            derived = reproduce.assess_output(mapping, payload, row["exit_code"],
                                               row["started_at"], row["finished_at"], project_root)
            if "runtime_probe" in mapping:
                probe = reproduce._local_file(str(reproduce.ARTIFACT_DIR_REL / f"{cid}.runtime.json"), evidence)
                derived = reproduce.assess_runtime(
                    mapping, derived, probe.read_bytes(), row["started_at"], elapsed, project_root,
                )
            for key, value in derived.items():
                if not _same(row.get(key), value):
                    errors.append(f"{cid} producer output contradicts {key}")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, OSError, RuntimeError,
            OverflowError, subprocess.SubprocessError) as exc:
        errors.append(f"invalid campaign evidence: {exc}")
    return errors


def validate_workflow(workflow_path: Path = DEFAULT_WORKFLOW_PATH) -> list[str]:
    if not workflow_path.is_file():
        return [f"missing CI workflow: {_safe_rel(workflow_path)}"]
    text = workflow_path.read_text(encoding="utf-8")
    required_markers = {
        "reproduction harness unit tests": "tests/test_reproduce.py",
        "gate unit tests": "tests/test_check_tnr_ci_verification_gate.py",
        "observability registry unit tests": "tests/test_check_tnr_observability_contract.py",
        "observability registry gate": "scripts/check_tnr_observability_contract.py",
        "verification target selftest": "scripts/verify_all_verification_targets.sh --selftest",
        "dry-run honesty check": "--allow-planned",
        "executed reproduction run": "--skip-install --json",
        "gate invocation": "scripts/check_tnr_ci_verification_gate.py",
        "transcript artifact": "reproduction_transcript.jsonl",
        "metrics artifact": "reproduction_metrics_snapshot.json",
        "artifact upload": "actions/upload-artifact",
    }
    errors = [
        f"workflow missing {label}: {marker}"
        for label, marker in required_markers.items()
        if marker not in text
    ]
    return errors


def run_checks(
    *,
    report_path: Path = DEFAULT_REPORT_PATH,
    workflow_path: Path = DEFAULT_WORKFLOW_PATH,
    project_root: Path = ROOT,
    allow_planned: bool = False,
    require_artifacts: bool = True,
    require_workflow: bool = True,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    report, load_error = _load_json(report_path)
    if load_error:
        checks.append({"name": "report_loads", "status": "FAIL", "detail": load_error})
        report = {}
    else:
        checks.append({
            "name": "report_loads",
            "status": "PASS",
            "detail": _safe_rel(report_path, project_root),
        })

    honesty_errors = validate_report_honesty(report, allow_planned=allow_planned)
    if not honesty_errors:
        honesty_errors.extend(validate_campaign(report, project_root, report_path.resolve().parent))
    checks.append({
        "name": "report_honesty",
        "status": "PASS" if not honesty_errors else "FAIL",
        "detail": honesty_errors,
    })

    artifact_errors = []
    if report and not require_artifacts and report.get("run_mode") == "executed":
        artifact_errors = ["executed reports require transcript and metrics validation"]
    elif report and require_artifacts:
        artifact_errors = validate_evidence_artifacts(report, project_root=report_path.resolve().parent)
    checks.append({
        "name": "evidence_artifacts",
        "status": "PASS" if not artifact_errors else "FAIL",
        "detail": artifact_errors,
    })

    workflow_errors = []
    if require_workflow:
        workflow_errors = validate_workflow(workflow_path)
    checks.append({
        "name": "ci_workflow_wiring",
        "status": "PASS" if not workflow_errors else "FAIL",
        "detail": workflow_errors,
    })

    failing = [check for check in checks if check["status"] == "FAIL"]
    return {
        "gate": "tnr_ci_verification_gate",
        "schema_version": "tnr-ci-verification-gate.v1",
        "timestamp": _utc_now_iso(),
        "verdict": "PASS" if not failing else "FAIL",
        "reproduction_verdict": report.get("verdict"),
        "run_mode": report.get("run_mode"),
        "claim_filter": report.get("claim_filter"),
        "integrity_only": True,
        "report_path": _safe_rel(report_path, project_root),
        "checks": checks,
        "summary": {
            "total_checks": len(checks),
            "passing_checks": len(checks) - len(failing),
            "failing_checks": len(failing),
        },
    }


def main(argv: list[str] | None = None) -> int:
    logger = configure_test_logging("check_tnr_ci_verification_gate")
    parser = argparse.ArgumentParser(description="TNR CI verification evidence gate")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--workflow", type=Path, default=DEFAULT_WORKFLOW_PATH)
    parser.add_argument(
        "--allow-planned",
        action="store_true",
        help="permit dry-run PLANNED reports",
    )
    parser.add_argument("--no-artifacts", action="store_true", help="only allowed for non-evidence planning")
    parser.add_argument("--no-workflow", action="store_true", help="skip workflow wiring validation")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)

    logger.info("starting tnr ci verification gate", extra={"report": str(args.report)})
    result = run_checks(
        report_path=args.report,
        workflow_path=args.workflow,
        project_root=ROOT,
        allow_planned=args.allow_planned,
        require_artifacts=not args.no_artifacts,
        require_workflow=not args.no_workflow,
    )

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("=== TNR CI Verification Gate ===")
        for check in result["checks"]:
            print(f"  [{'OK' if check['status'] == 'PASS' else 'FAIL'}] {check['name']}")
            detail = check.get("detail")
            if detail:
                if isinstance(detail, list):
                    for entry in detail:
                        print(f"    - {entry}")
                else:
                    print(f"    {detail}")
        print(f"Integrity verdict: {result['verdict']}")
        print(f"Reproduction verdict: {result['reproduction_verdict']}")

    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
