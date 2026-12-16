#!/usr/bin/env python3
"""bd-3k9t verifier: foundation E2E suite bundle + structured logs."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging


HARNESS = ROOT / "tests" / "e2e" / "foundation_bootstrap_suite.sh"
SUMMARY_JSON = ROOT / "artifacts" / "section_bootstrap" / "bd-3k9t" / "foundation_e2e_summary.json"
BUNDLE_JSON = ROOT / "artifacts" / "section_bootstrap" / "bd-3k9t" / "foundation_e2e_bundle.json"
LOG_JSONL = ROOT / "artifacts" / "section_bootstrap" / "bd-3k9t" / "foundation_e2e_log.jsonl"
STAGES_JSONL = LOG_JSONL.with_name("stage_results.jsonl")

SOURCE_CASES = {
    "source_verify_clean": "tests.test_transplant_lockfile_scripts.SourceLockfileTests.test_verify_passes_on_clean_snapshot",
    "source_verify_missing_sibling": "tests.test_source_bootstrap.SourceBootstrapTests.test_missing_verify_only_dependency_does_not_start_a_checkout",
    "source_lockfile_drift": "tests.test_transplant_lockfile_scripts.SourceLockfileTests.test_verify_reports_mismatch_missing_and_extra",
}
STAGE_COMMANDS = {
    "run_surface_contract": 'grep -Fq "Run(RunArgs)" crates/franken-node/src/cli.rs && "${FRANKEN_NODE_BIN:-target/debug/franken-node}" run --help',
    "config_profile_resolution": "tests/e2e/config_profile_resolution.sh",
    "init_profile_bootstrap": "tests/e2e/init_profile_bootstrap.sh",
    "doctor_command_diagnostics": "tests/e2e/doctor_command_diagnostics.sh",
    **{stage: f"python3 -m unittest -v {case}" for stage, case in SOURCE_CASES.items()},
}
REQUIRED_STAGE_IDS = list(STAGE_COMMANDS)
REPLAY_INPUTS = [
    "artifacts/section_bootstrap/bd-n9r/resolved_config_snapshot.json",
    "artifacts/section_bootstrap/bd-32e/init_snapshots.json",
    "artifacts/section_bootstrap/bd-1pk/doctor_checks_matrix.json",
    "config/franken_node.profile_examples.toml",
    "scripts/bootstrap_source.sh",
    "scripts/lockfile_drift_guard.py",
    "tests/test_source_bootstrap.py",
    "tests/test_transplant_lockfile_scripts.py",
]

def check_file(path: Path, check_id: str, label: str) -> dict[str, Any]:
    ok = path.is_file()
    rel = path.relative_to(ROOT) if ok else path
    return {
        "id": check_id,
        "check": label,
        "pass": ok,
        "detail": f"exists: {rel}" if ok else f"missing: {rel}",
    }


def _load_json(path: Path) -> tuple[bool, Any]:
    if not path.is_file():
        return False, None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return isinstance(value, dict), value
    except (OSError, ValueError):
        return False, None


def _load_jsonl(path: Path) -> tuple[bool, list[dict[str, Any]]]:
    if not path.is_file():
        return False, []
    try:
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, ValueError):
        return False, []
    if not rows or not all(isinstance(row, dict) for row in rows):
        return False, []
    return True, rows


def _stage_passed(stage: str, row: dict[str, Any]) -> bool:
    category = {"source_verify_missing_sibling": "degraded", "source_lockfile_drift": "drifted"}.get(stage, "clean")
    pattern = "^OK$" if stage in SOURCE_CASES else "^Usage: franken-node run " if stage == "run_surface_contract" else None
    return (
        row.get("stage_id") == stage
        and row.get("category") == category
        and row.get("command") == STAGE_COMMANDS[stage]
        and row.get("expected_pattern") == pattern
        and all(type(row.get(key)) is int and row[key] == 0 for key in ("expected_exit", "actual_exit"))
        and row.get("pattern_matched") is True
        and row.get("status") == "pass"
    )


def _stage_output_matches(stage: str, row: dict[str, Any]) -> bool:
    output = LOG_JSONL.parent / "stage_outputs"
    for kind in ("stdout", "stderr"):
        path = output / f"{stage}.{kind}"
        if row.get(f"{kind}_path") != path.relative_to(ROOT).as_posix() or not path.is_file():
            return False
    try:
        if stage in SOURCE_CASES:
            lines = (output / f"{stage}.stderr").read_text(encoding="utf-8").splitlines()
            return (
                any(f"({SOURCE_CASES[stage]}) ... ok" in line for line in lines)
                and any(line.startswith("Ran 1 test in ") for line in lines)
                and lines[-1:] == ["OK"]
            )
        if stage == "run_surface_contract":
            lines = (output / f"{stage}.stdout").read_text(encoding="utf-8").splitlines()
            return any(line.startswith("Usage: franken-node run ") for line in lines)
    except (OSError, UnicodeError):
        return False
    return True


def _evaluate(summary: dict[str, Any], bundle: dict[str, Any], logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    stage_results = bundle.get("stage_results")
    if not isinstance(stage_results, list):
        stage_results = []

    stage_ids = [row.get("stage_id") for row in stage_results if isinstance(row, dict)]
    missing_stage_ids = [sid for sid in REQUIRED_STAGE_IDS if sid not in stage_ids]

    checks.append(
        {
            "id": "FBE2E-BEAD-ID",
            "check": "summary bead_id is bd-3k9t",
            "pass": summary.get("bead_id") == "bd-3k9t",
            "detail": str(summary.get("bead_id")),
        }
    )
    checks.append(
        {
            "id": "FBE2E-VERDICT",
            "check": "bundle and summary agree on every successful stage",
            "pass": (
                summary.get("verdict") == "PASS"
                and summary.get("stage_order") == REQUIRED_STAGE_IDS
                and summary.get("missing_stage_ids") == []
                and summary.get("pass_count") == len(REQUIRED_STAGE_IDS)
                and type(summary.get("fail_count")) is int and summary["fail_count"] == 0
                and bundle.get("bead_id") == "bd-3k9t"
                and bundle.get("summary") == summary
            ),
            "detail": str(summary.get("verdict")),
        }
    )
    checks.append(
        {
            "id": "FBE2E-STAGE-COUNT",
            "check": "summary and bundle contain the complete stage count",
            "pass": summary.get("stage_count") == len(stage_results) == len(REQUIRED_STAGE_IDS),
            "detail": f"count={len(stage_results)}",
        }
    )
    checks.append(
        {
            "id": "FBE2E-REQUIRED-STAGES",
            "check": "every stage ran its required command once in order and passed",
            "pass": (
                stage_ids == REQUIRED_STAGE_IDS
                and len(stage_results) == len(REQUIRED_STAGE_IDS)
                and all(_stage_passed(stage, row) for stage, row in zip(REQUIRED_STAGE_IDS, stage_results))
            ),
            "detail": f"missing={missing_stage_ids}, order={stage_ids}",
        }
    )

    coverage = summary.get("coverage", {})
    expected_coverage = {"clean": 5, "degraded": 1, "drifted": 1}
    journeys = summary.get("required_journeys", {})
    checks.append(
        {
            "id": "FBE2E-COVERAGE",
            "check": "coverage matches the observed clean, degraded and drifted journeys",
            "pass": (
                coverage == expected_coverage
                and all(type(value) is int for value in coverage.values())
                and all(sum(isinstance(row, dict) and row.get("category") == key for row in stage_results) == count
                        for key, count in expected_coverage.items())
                and isinstance(journeys, dict)
                and all(journeys.get(key) is True for key in ("run", "config", "init", "doctor", "source_integrity"))
            ),
            "detail": str(coverage),
        }
    )

    observed = [(row.get("event_code"), row.get("stage"), row.get("status"), row.get("exit_code"))
                for row in logs if isinstance(row, dict)]
    expected = [("FB-E2E-001", "suite", "start", None)]
    for stage in REQUIRED_STAGE_IDS:
        expected.extend([("FB-E2E-010", stage, "start", None), ("FB-E2E-020", stage, "pass", 0)])
    expected.append(("FB-E2E-099", "suite", "pass", 0))
    checks.append(
        {
            "id": "FBE2E-EVENT-CODES",
            "check": "suite and stage starts and completions agree with the bundle",
            "pass": (
                observed == expected and len(logs) == len(expected)
                and all(row.get("command") == STAGE_COMMANDS[stage]
                        for row, (_, stage, _, _) in zip(logs, expected) if stage != "suite")
            ),
            "detail": f"events={len(logs)}",
        }
    )

    trace = summary.get("trace_id")
    checks.append(
        {
            "id": "FBE2E-TRACE-ID",
            "check": "structured logs use a single trace correlation id",
            "pass": (
                isinstance(trace, str) and bool(trace.strip()) and bundle.get("trace_id") == trace
                and bool(logs) and all(isinstance(row, dict) and row.get("trace_id") == trace for row in logs)
            ),
            "detail": f"trace_id={trace}",
        }
    )

    rows_ok, recorded = _load_jsonl(STAGES_JSONL)
    invalid_outputs = [
        stage for stage, row in zip(REQUIRED_STAGE_IDS, stage_results)
        if not isinstance(row, dict) or not _stage_output_matches(stage, row)
    ]
    checks.append(
        {
            "id": "FBE2E-STAGE-ARTIFACTS",
            "check": "stage log and captured outputs support all reported outcomes",
            "pass": rows_ok and recorded == stage_results and not invalid_outputs,
            "detail": f"rows_match={recorded == stage_results}, invalid_outputs={invalid_outputs}",
        }
    )

    replay_inputs = bundle.get("replay_inputs")
    recorded_hashes = bundle.get("replay_sha256")
    if not isinstance(recorded_hashes, dict):
        recorded_hashes = {}
    invalid_inputs = []
    for rel in REPLAY_INPUTS:
        try:
            digest = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        except OSError:
            invalid_inputs.append(rel)
            continue
        if recorded_hashes.get(rel) != digest:
            invalid_inputs.append(rel)
    checks.append(
        {
            "id": "FBE2E-REPLAY-INPUTS",
            "check": "all required replay files match their recorded SHA-256 digests",
            "pass": replay_inputs == REPLAY_INPUTS and set(recorded_hashes) == set(REPLAY_INPUTS) and not invalid_inputs,
            "detail": f"inputs_match={replay_inputs == REPLAY_INPUTS}, missing_or_changed={invalid_inputs}",
        }
    )

    return checks


def run_checks() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    checks.append(check_file(HARNESS, "FBE2E-FILE-HARNESS", "foundation harness script exists"))
    checks.append(check_file(SUMMARY_JSON, "FBE2E-FILE-SUMMARY", "summary json exists"))
    checks.append(check_file(BUNDLE_JSON, "FBE2E-FILE-BUNDLE", "bundle json exists"))
    checks.append(check_file(LOG_JSONL, "FBE2E-FILE-LOG", "jsonl log exists"))

    summary_ok, summary = _load_json(SUMMARY_JSON)
    bundle_ok, bundle = _load_json(BUNDLE_JSON)
    log_ok, logs = _load_jsonl(LOG_JSONL)

    checks.append(
        {
            "id": "FBE2E-SUMMARY-JSON",
            "check": "summary json parses",
            "pass": summary_ok,
            "detail": "valid" if summary_ok else "invalid/missing",
        }
    )
    checks.append(
        {
            "id": "FBE2E-BUNDLE-JSON",
            "check": "bundle json parses",
            "pass": bundle_ok,
            "detail": "valid" if bundle_ok else "invalid/missing",
        }
    )
    checks.append(
        {
            "id": "FBE2E-LOG-JSONL",
            "check": "jsonl log parses",
            "pass": log_ok,
            "detail": f"rows={len(logs)}" if log_ok else "invalid/missing",
        }
    )

    if summary_ok and bundle_ok and log_ok:
        checks.extend(_evaluate(summary, bundle, logs))

    passed = sum(1 for c in checks if c["pass"])
    total = len(checks)
    return {
        "bead": "bd-3k9t",
        "title": "Foundation e2e scripts with structured log bundles",
        "section": "bootstrap",
        "verdict": "PASS" if passed == total else "FAIL",
        "summary": {
            "passing_checks": passed,
            "failing_checks": total - passed,
            "total_checks": total,
        },
        "checks": checks,
    }


def self_test() -> None:
    report = run_checks()
    failed = [check["id"] for check in report["checks"] if not check["pass"]]
    if failed:
        raise RuntimeError(f"invalid foundation evidence: {failed}")
    _, summary = _load_json(SUMMARY_JSON)
    _, bundle = _load_json(BUNDLE_JSON)
    _, logs = _load_jsonl(LOG_JSONL)
    # Keep the successful summary intact. An unexecuted stage must still fail.
    bundle["stage_results"][-1]["actual_exit"] = 127
    rejected = {check["id"] for check in _evaluate(summary, bundle, logs) if not check["pass"]}
    if not {"FBE2E-REQUIRED-STAGES", "FBE2E-STAGE-ARTIFACTS"} <= rejected:
        raise RuntimeError("foundation verifier accepted a missing command")
    print(f"self_test passed: {len(report['checks'])} checks and missing-command rejection")


def main() -> int:
    logger = configure_test_logging("check_foundation_e2e_bundle")
    if "--self-test" in sys.argv:
        self_test()
        return 0

    report = run_checks()
    if "--json" in sys.argv:
        print(json.dumps(report, indent=2))
    else:
        print(f"bd-3k9t verdict: {report['verdict']}")
        print(
            f"checks: {report['summary']['passing_checks']}/"
            f"{report['summary']['total_checks']} passed"
        )
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
