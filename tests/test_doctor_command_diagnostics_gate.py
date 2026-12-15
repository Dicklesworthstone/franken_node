#!/usr/bin/env python3
"""Tests for bd-1pk doctor diagnostics gate."""

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests" / "e2e" / "doctor_command_diagnostics.sh"


@pytest.fixture(scope="module")
def gate_dir(tmp_path_factory) -> Path:
    output = tmp_path_factory.mktemp("doctor-diagnostics")
    subprocess.run([str(SCRIPT)], check=True, cwd=ROOT, timeout=3600,
                   env=dict(os.environ, FRANKEN_NODE_GATE_OUT_DIR=str(output)))
    return output


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_gate_script_exists_and_executable() -> None:
    assert SCRIPT.exists()
    assert os.access(SCRIPT, os.X_OK)


def test_gate_runs_and_emits_pass_verdict(gate_dir) -> None:
    payload = load_json(gate_dir / "doctor_contract_checks.json")
    assert payload["bead_id"] == "bd-1pk"
    assert payload["verdict"] == "PASS"
    assert payload["checks_passed"] == payload["checks_total"]


def test_expected_contract_checks_are_present(gate_dir) -> None:
    payload = load_json(gate_dir / "doctor_contract_checks.json")
    checks = {entry["check"]: entry for entry in payload["checks"]}

    for check_name in (
        "doctor_args_json_flag",
        "doctor_args_trace_id_flag",
        "doctor_report_has_structured_logs",
        "doctor_report_has_merge_decisions",
        "doctor_builder_with_cwd",
        "doctor_json_output_path",
        "doctor_human_output_path",
        "doctor_code_order_deterministic",
        "contract_has_matrix_and_schema",
        "matrix_written",
        "healthy_report_written",
        "degraded_report_written",
        "failure_report_written",
        "healthy_report_deterministic_hash",
        "doctor_dispatch",
        "policy_pass_statuses",
        "policy_warn_statuses",
        "policy_block_statuses",
        "policy_invalid_statuses",
    ):
        assert check_name in checks
        assert checks[check_name]["passed"], f"failed check: {check_name}"


def test_sample_reports_match_expected_overall_states(gate_dir) -> None:
    matrix = load_json(gate_dir / "doctor_checks_matrix.json")
    healthy = load_json(gate_dir / "doctor_report_healthy.json")
    degraded = load_json(gate_dir / "doctor_report_degraded.json")
    failure = load_json(gate_dir / "doctor_report_failure.json")

    assert matrix["schema_version"] == "doctor-check-matrix-v1"
    assert [row["code"] for row in matrix["checks"]] == [
        "DR-CONFIG-001", "DR-CONFIG-002", "DR-PROFILE-003", "DR-TRUST-004",
        "DR-MIGRATE-005", "DR-OBS-006", "DR-ENV-007", "DR-CONFIG-008",
        "DR-POLICY-009", "DR-POLICY-010", "DR-POLICY-011",
    ]

    assert healthy["overall_status"] == "pass", [
        (row["code"], row["message"]) for row in healthy["checks"] if row["status"] != "pass"
    ]
    assert healthy["status_counts"]["fail"] == 0
    assert healthy["status_counts"]["warn"] == 0

    assert degraded["overall_status"] == "warn"
    assert degraded["status_counts"]["warn"] > 0
    assert degraded["status_counts"]["fail"] == 0

    assert failure["overall_status"] == "fail"
    assert failure["status_counts"]["fail"] >= 1
    assert any(check["code"] == "DR-ENV-007" and check["status"] == "fail" for check in failure["checks"])
