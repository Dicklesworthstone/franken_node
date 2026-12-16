#!/usr/bin/env python3
"""Verification script for bd-2k74: Per-peer admission budgets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.check_inline_lib_tests import run_inline_module_tests  # noqa: E402
from scripts.lib.test_logger import configure_test_logging  # noqa: E402

IMPL_PATH = ROOT / "crates/franken-node/src/connector/admission_budget.rs"
REPORT_PATH = ROOT / "artifacts/section_10_13/bd-2k74/admission_budget_violation_report.json"
INTEGRATION_PATH = ROOT / "tests/integration/admission_budget_enforcement.rs"
SPEC_PATH = ROOT / "docs/specs/section_10_13/bd-2k74_contract.md"
EVIDENCE_PATH = ROOT / "artifacts/section_10_13/bd-2k74/verification_evidence.json"
JSON_DECODER = json.JSONDecoder()


def read_utf8(path: Path) -> str | None:
    """Read a UTF-8 text file and return None for missing/unreadable paths."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def load_json_object(path: Path) -> tuple[dict[str, object] | None, str | None]:
    """Load a JSON object and return an explanatory error for invalid artifacts."""
    try:
        raw = path.read_text(encoding="utf-8")
        parsed = JSON_DECODER.decode(raw)
    except OSError as exc:
        return None, f"unable to read {path}: {exc}"
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON in {path}: {exc}"

    if not isinstance(parsed, dict):
        return None, f"expected JSON object in {path}"
    return parsed, None


def record_check(
    checks: list[dict[str, str]],
    check_id: str,
    description: str,
    status: str,
    details: str | None = None,
    *,
    emit_human: bool,
) -> bool:
    entry = {"id": check_id, "description": description, "status": status}
    if details:
        entry["details"] = details
    checks.append(entry)
    if emit_human:
        print(f"  [{status}] {check_id}: {description}")
        if details:
            print(f"         {details}")
    return status == "PASS"


def check(
    checks: list[dict[str, str]],
    check_id: str,
    description: str,
    passed: bool,
    details: str | None = None,
    *,
    emit_human: bool,
) -> bool:
    return record_check(
        checks,
        check_id,
        description,
        "PASS" if passed else "FAIL",
        details,
        emit_human=emit_human,
    )


def should_run_rust_tests(args: argparse.Namespace) -> bool:
    return args.run_rust_tests or not args.structural_only


def compute_verdict(*, failing: int, skipped: int, mode: str) -> str:
    if failing > 0:
        return "FAIL"
    if skipped > 0:
        return "PARTIAL" if mode == "structural" else "FAIL"
    return "PASS"


def build_evidence(checks: list[dict[str, str]], mode: str) -> dict[str, object]:
    passing = sum(1 for check_entry in checks if check_entry["status"] == "PASS")
    failing = sum(1 for check_entry in checks if check_entry["status"] == "FAIL")
    skipped = sum(1 for check_entry in checks if check_entry["status"] == "SKIP")
    total = len(checks)
    return {
        "gate": "admission_budget_verification",
        "bead": "bd-2k74",
        "section": "10.13",
        "mode": mode,
        "verdict": compute_verdict(failing=failing, skipped=skipped, mode=mode),
        "checks": checks,
        "summary": {
            "total_checks": total,
            "passing_checks": passing,
            "failing_checks": failing,
            "skipped_checks": skipped,
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit evidence JSON to stdout")
    parser.add_argument(
        "--run-rust-tests",
        action="store_true",
        help="run the expensive rch cargo test proof even in JSON mode",
    )
    parser.add_argument(
        "--structural-only",
        action="store_true",
        help="skip the expensive Rust test proof and only validate checked-in structure",
    )
    parser.add_argument(
        "--write-evidence",
        action="store_true",
        help="write artifacts/section_10_13/bd-2k74/verification_evidence.json; human mode writes by default",
    )
    args = parser.parse_args(argv)
    if args.run_rust_tests and args.structural_only:
        parser.error("--run-rust-tests and --structural-only are mutually exclusive")
    return args


def run_checks(*, run_tests: bool, emit_human: bool) -> dict[str, object]:
    checks: list[dict[str, str]] = []
    if emit_human:
        print("bd-2k74: Per-Peer Admission Budgets - Verification\n")

    content = read_utf8(IMPL_PATH)
    impl_exists = content is not None
    if content is not None:
        has_budget = "struct AdmissionBudget" in content
        has_usage = "struct PeerUsage" in content
        has_request = "struct AdmissionRequest" in content
        has_verdict = "struct AdmissionVerdict" in content
        has_tracker = "struct AdmissionBudgetTracker" in content
        has_check = "fn check_admission" in content
        has_admit = "fn admit" in content
        all_types = has_budget and has_usage and has_request and has_verdict and has_tracker and has_check and has_admit
    else:
        all_types = False
    check(
        checks,
        "PAB-IMPL",
        "Implementation with all required types",
        impl_exists and all_types,
        emit_human=emit_human,
    )

    if content is not None:
        errors = ["PAB_BYTES_EXCEEDED", "PAB_SYMBOLS_EXCEEDED", "PAB_AUTH_EXCEEDED",
                  "PAB_INFLIGHT_EXCEEDED", "PAB_CPU_EXCEEDED", "PAB_INVALID_BUDGET"]
        found = [error_code for error_code in errors if error_code in content]
        check(
            checks,
            "PAB-ERRORS",
            "All 6 error codes present",
            len(found) == 6,
            f"found {len(found)}/6",
            emit_human=emit_human,
        )
        dimensions = ["bytes", "symbols", "failed_auth", "inflight_decode", "decode_cpu"]
        found_dimensions = [dimension for dimension in dimensions if dimension in content]
        check(
            checks,
            "PAB-DIMENSIONS",
            "All 5 admission dimensions present",
            len(found_dimensions) == 5,
            f"found {len(found_dimensions)}/5",
            emit_human=emit_human,
        )
    else:
        check(checks, "PAB-ERRORS", "Error codes", False, emit_human=emit_human)
        check(checks, "PAB-DIMENSIONS", "All 5 admission dimensions present", False, emit_human=emit_human)

    report_valid = False
    report_details = None
    report_data, report_error = load_json_object(REPORT_PATH)
    if report_data is not None:
        scenarios = report_data.get("scenarios")
        scenario_count = len(scenarios) if isinstance(scenarios, list) else 0
        verdicts = [scenario.get("verdict") for scenario in scenarios if isinstance(scenario, dict)] if isinstance(scenarios, list) else []
        report_valid = scenario_count >= 3 and "REJECT" in verdicts
        report_details = f"found {scenario_count} scenarios"
    elif report_error:
        report_details = report_error
    check(
        checks,
        "PAB-REPORT",
        "Admission budget violation report",
        report_valid,
        report_details,
        emit_human=emit_human,
    )

    integration_content = read_utf8(INTEGRATION_PATH)
    integ_exists = integration_content is not None
    if integration_content is not None:
        has_enforced = "inv_pab_enforced" in integration_content
        has_bounded = "inv_pab_bounded" in integration_content
        has_audit = "inv_pab_auditable" in integration_content
        has_det = "inv_pab_deterministic" in integration_content
    else:
        has_enforced = has_bounded = has_audit = has_det = False
    check(
        checks,
        "PAB-INTEG",
        "Integration tests cover all 4 invariants",
        integ_exists and has_enforced and has_bounded and has_audit and has_det,
        emit_human=emit_human,
    )

    if run_tests:
        tests_pass, details = run_inline_module_tests(ROOT, "connector::admission_budget")
        check(
            checks,
            "PAB-TESTS",
            "Rust unit tests pass",
            tests_pass,
            details,
            emit_human=emit_human,
        )
    else:
        record_check(
            checks,
            "PAB-TESTS",
            "Rust unit tests pass",
            "SKIP",
            "not run in structural mode; use --run-rust-tests for the full proof",
            emit_human=emit_human,
        )

    spec_content = read_utf8(SPEC_PATH)
    spec_exists = spec_content is not None
    if spec_content is not None:
        has_invariants = "INV-PAB" in spec_content
        has_types = "AdmissionBudget" in spec_content and "PeerUsage" in spec_content
    else:
        has_invariants = has_types = False
    check(
        checks,
        "PAB-SPEC",
        "Specification with invariants and types",
        spec_exists and has_invariants and has_types,
        emit_human=emit_human,
    )

    evidence = build_evidence(checks, "full" if run_tests else "structural")
    if emit_human:
        summary = evidence["summary"]
        print(
            f"\nResult: {summary['passing_checks']}/{summary['total_checks']} checks passed"
            f" ({summary['skipped_checks']} skipped)"
        )
    return evidence


def write_evidence(path: Path, evidence: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    run_tests = should_run_rust_tests(args)
    write_artifact = args.write_evidence or not args.json
    logger = configure_test_logging("check_admission_budget")
    logger.info(
        "starting verification",
        extra={"json_mode": args.json, "run_rust_tests": run_tests, "write_evidence": write_artifact},
    )

    evidence = run_checks(run_tests=run_tests, emit_human=not args.json)

    if write_artifact:
        write_evidence(EVIDENCE_PATH, evidence)

    if args.json:
        print(json.dumps(evidence, indent=2))

    return 0 if evidence["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
