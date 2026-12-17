#!/usr/bin/env python3
"""
Section 10.3 Verification Gate.

Usage:
    python3 scripts/gate_section_10_3.py [--json]
"""

import json
import os
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scripts.lib.test_logger import configure_test_logging

ROOT = Path(__file__).resolve().parent.parent

SECTION_SCRIPTS = [
    {"bead": "bd-2a0", "name": "Project Scanner", "script": "scripts/check_project_scanner.py"},
    {"bead": "bd-33x", "name": "Risk Scorer", "script": "scripts/check_risk_scorer.py"},
    {"bead": "bd-2ew", "name": "Rewrite Engine", "script": "scripts/check_rewrite_engine.py"},
    {"bead": "bd-2st", "name": "Migration Validation", "script": "scripts/check_migration_validation.py"},
    {"bead": "bd-3dn", "name": "Rollout Planner", "script": "scripts/check_rollout_planner.py"},
    {"bead": "bd-12f", "name": "Confidence Report", "script": "scripts/check_confidence_report.py"},
    {"bead": "bd-hg1", "name": "Migrate Report", "script": "scripts/check_migrate_report.py"},
    {"bead": "bd-3f9", "name": "Failure Replay", "script": "scripts/check_failure_replay.py"},
]

SECTION_TESTS = [f"tests/test_{Path(entry['script']).name}" for entry in SECTION_SCRIPTS]
EVIDENCE_DIRS = [entry["bead"] for entry in SECTION_SCRIPTS]


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate report key")
    return fields


def report_result(path: Path, payload: str, *, returncode: int = 0) -> dict:
    if returncode:
        return {"status": "FAIL", "error": f"{path.name} exited {returncode}"}
    try:
        report = json.loads(payload, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as exc:
        return {"status": "FAIL", "error": f"{path.name} returned invalid JSON: {exc}"}
    expected = path.stem.removeprefix("check_") + "_verification"
    checks = report.get("checks") if isinstance(report, dict) else None
    summary = report.get("summary") if isinstance(report, dict) else None
    if (not isinstance(checks, list) or not checks
            or report.get("section") != "10.3" or report.get("gate") != expected
            or report.get("verdict") != "PASS"
            or not all(isinstance(row, dict) and row.get("status") == "PASS"
                       and isinstance(row.get("id"), str) and row["id"].strip()
                       for row in checks)
            or len({row["id"] for row in checks}) != len(checks)
            or not isinstance(summary, dict)
            or not all(type(count) is int for count in summary.values())
            or summary != {
                "total_checks": len(checks), "passing_checks": len(checks), "failing_checks": 0,
            }):
        return {"status": "FAIL", "error": f"{path.name} has incomplete or failing checks"}
    return {"status": "PASS", "passing_checks": len(checks)}


def run_script(script_path: str) -> dict:
    full_path = ROOT / script_path
    if not full_path.exists():
        return {"status": "FAIL", "error": f"Not found: {script_path}"}
    try:
        result = subprocess.run(
            [sys.executable, str(full_path), "--json"],
            capture_output=True,
            text=True,
            timeout=3600,
            cwd=str(ROOT),
            check=False,
        )
        return report_result(full_path, result.stdout, returncode=result.returncode)
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return {"status": "FAIL", "error": str(e)}


def _pytest(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "--color=no", *args],
        capture_output=True, text=True, timeout=3600, cwd=ROOT, check=False,
        env={**os.environ, "PYTEST_ADDOPTS": ""},
    )


def _run_group(ids: list[str]) -> dict:
    if not ids or len(ids) != len(set(ids)):
        return {"status": "FAIL", "error": "Empty or duplicate migration test selection"}
    result = _pytest("-v", "--tb=short", *ids)
    passed = re.findall(r"^(tests/.+?::.+?) PASSED(?:\s|$)", result.stdout, re.MULTILINE)
    if result.returncode or Counter(passed) != Counter(ids):
        return {
            "status": "FAIL", "missing": sorted(set(ids) - set(passed)),
            "returncode": result.returncode, "detail": (result.stdout + result.stderr)[-2048:],
        }
    return {"status": "PASS", "passed": len(passed)}


def run_tests(test_files: list[str]) -> dict:
    missing = [test for test in test_files if not (ROOT / test).is_file()]
    if missing or not test_files:
        return {"status": "FAIL", "error": "Missing migration test files", "missing": missing}
    try:
        collection = _pytest("--collect-only", "-q", *test_files)
        ids = [
            line for line in collection.stdout.splitlines()
            if line.startswith("tests/") and "::" in line
        ]
        totals = re.findall(r"^(\d+) tests? collected in ", collection.stdout, re.MULTILINE)
        if (collection.returncode or not ids or totals != [str(len(ids))]
                or len(set(ids)) != len(ids)
                or {item.partition("::")[0] for item in ids} != set(test_files)):
            return {"status": "FAIL", "error": "Incomplete migration test collection",
                    "detail": (collection.stdout + collection.stderr)[-2048:]}

        # Live migration tests hash both executables before and after each
        # run. Distribute independent cases without caching those measurements.
        cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
        workers = min(5, cpus or 1, len(ids))
        groups = [ids[i::workers] for i in range(workers)]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run_group, groups))
        passed = sum(group.get("passed", 0) for group in results)
        return {
            "status": "PASS" if passed == len(ids) else "FAIL",
            "summary": f"{passed}/{len(ids)} tests verified in {workers} groups",
            "collected": len(ids), "passed": passed, "groups": results,
        }
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return {"status": "FAIL", "error": str(e)}


def check_evidence(root: Path = ROOT) -> dict:
    """Validate archived verdicts independently of today's live executions."""
    check = {"status": "PASS", "details": {}}
    for entry in SECTION_SCRIPTS:
        bead = entry["bead"]
        path = root / "artifacts" / "section_10_3" / bead / "verification_evidence.json"
        valid = False
        if path.is_file() and not path.is_symlink():
            try:
                report = report_result(Path(entry["script"]), path.read_text(encoding="utf-8"))
                valid = report["status"] == "PASS"
            except (OSError, UnicodeError):
                pass
        check["details"][bead] = valid
        if not valid:
            check["status"] = "FAIL"
    return check


def main():
    logger = configure_test_logging("gate_section_10_3")
    logger.info("starting section 10.3 verification gate")
    json_output = "--json" in sys.argv
    timestamp = datetime.now(timezone.utc).isoformat()

    script_results = []
    for entry in SECTION_SCRIPTS:
        r = run_script(entry["script"])
        script_results.append({"bead": entry["bead"], "name": entry["name"], **r})

    test_result = run_tests(SECTION_TESTS)
    evidence_result = check_evidence()

    script_pass = all(r["status"] == "PASS" for r in script_results)
    verdict = "PASS" if all([script_pass, test_result["status"] == "PASS", evidence_result["status"] == "PASS"]) else "FAIL"

    report = {
        "gate": "section_10_3_verification", "section": "10.3", "verdict": verdict, "timestamp": timestamp,
        "verification_scripts": {"total": len(script_results), "passing": sum(1 for r in script_results if r["status"] == "PASS"), "results": script_results},
        "unit_tests": test_result, "evidence_artifacts": evidence_result,
    }

    if json_output:
        print(json.dumps(report, indent=2))
    else:
        print("=== Section 10.3 Verification Gate ===")
        for r in script_results:
            print(f"  [{'OK' if r['status'] == 'PASS' else 'FAIL'}] {r['bead']}: {r['name']}")
        print(f"\n{test_result.get('summary', '')}")
        print(f"\nScripts: {sum(1 for r in script_results if r['status'] == 'PASS')}/{len(script_results)} pass")
        print(f"Verdict: {verdict}")

    sys.exit(0 if verdict == "PASS" else 1)


if __name__ == "__main__":
    main()
