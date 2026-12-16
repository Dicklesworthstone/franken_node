#!/usr/bin/env python3
"""Tests for bd-n9r e2e config precedence gate."""

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests" / "e2e" / "config_profile_resolution.sh"


@pytest.fixture(scope="module")
def gate_dir(tmp_path_factory) -> Path:
    output = tmp_path_factory.mktemp("config-resolution")
    subprocess.run([str(SCRIPT)], check=True, cwd=ROOT, timeout=60,
                   env=dict(os.environ, FRANKEN_NODE_GATE_OUT_DIR=str(output)))
    return output


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_gate_script_exists_and_executable():
    assert SCRIPT.exists()
    assert os.access(SCRIPT, os.X_OK)


def test_gate_runs_and_emits_pass_verdict(gate_dir):
    payload = load_json(gate_dir / "contract_checks.json")
    assert payload["bead_id"] == "bd-n9r"
    assert payload["verdict"] == "PASS"
    assert payload["checks_passed"] == payload["checks_total"]


def test_expected_contract_checks_are_present(gate_dir):
    payload = load_json(gate_dir / "contract_checks.json")
    checks = {entry["check"]: entry for entry in payload["checks"]}

    for check_name in (
        "resolver_entrypoint",
        "env_override_layer",
        "merge_decision_struct",
        "main_init_uses_resolver",
        "main_doctor_uses_resolver",
        "main_doctor_outputs_decisions",
        "cli_init_config_option",
        "cli_doctor_config_option",
        "cli_profile_options",
        "contract_precedence_doc",
        "snapshot_written",
        "snapshot_sha256",
        "live_init_report",
        "live_profile_precedence",
        "live_override_order",
    ):
        assert check_name in checks
        assert checks[check_name]["passed"], f"failed check: {check_name}"


def test_snapshot_has_deterministic_precedence_shape(gate_dir):
    snapshot = load_json(gate_dir / "resolved_config_snapshot.json")

    assert snapshot["schema_version"] == "config-resolution-snapshot-v1"
    assert snapshot["source_precedence"] == "CLI > env > profile-block > file-base > defaults"
    assert snapshot["selected_profile"] == "legacy-risky"

    resolved = snapshot["resolved_config"]
    assert resolved["profile"] == "legacy-risky"
    assert resolved["compatibility"]["mode"] == "legacy-risky"
    assert resolved["compatibility"]["emit_divergence_receipts"] is False
    assert resolved["migration"]["autofix"] is False
    assert resolved["migration"]["require_lockstep_validation"] is True
    assert resolved["registry"]["require_signatures"] is False
    assert resolved["registry"]["require_provenance"] is False
    assert resolved["registry"]["minimum_assurance_level"] == 4
    assert resolved["registry"]["builder_identity"] == "builder.local"
    assert resolved["fleet"]["state_dir"] == ".franken-node/state/fleet"
    assert set(resolved["security"]) == {"max_degraded_duration_secs"}
    assert [(row["stage"], row["value"]) for row in snapshot["assurance_decisions"]] == [
        ("file", "3"), ("profile", "1"), ("env", "4"),
    ]


def test_snapshot_is_reproducible_without_ambient_overrides(gate_dir, tmp_path):
    env = dict(os.environ, FRANKEN_NODE_GATE_OUT_DIR=str(tmp_path),
               FRANKEN_NODE_MIGRATION_AUTOFIX="invalid-boolean", FRANKEN_NODE_PROFILE="strict")
    if env.get("FRANKEN_NODE_BIN"):
        env["FRANKEN_NODE_BIN"] = str((ROOT / env["FRANKEN_NODE_BIN"]).resolve())
    subprocess.run([str(SCRIPT)], cwd=tmp_path, env=env, check=True, timeout=60)
    observed = (tmp_path / "resolved_config_snapshot.json").read_bytes()
    assert observed == (gate_dir / "resolved_config_snapshot.json").read_bytes()
    report = load_json(tmp_path / "contract_checks.json")
    checksum = next(check["detail"] for check in report["checks"] if check["check"] == "snapshot_sha256")
    assert checksum == hashlib.sha256(observed).hexdigest()


def test_missing_binary_cannot_produce_a_simulated_pass(tmp_path):
    env = dict(os.environ, FRANKEN_NODE_GATE_OUT_DIR=str(tmp_path),
               FRANKEN_NODE_BIN=str(tmp_path / "absent"))
    result = subprocess.run([str(SCRIPT)], cwd=ROOT, env=env, capture_output=True, timeout=60)
    assert result.returncode != 0
    assert not (tmp_path / "resolved_config_snapshot.json").exists()
    events = [json.loads(row) for row in (tmp_path / "config_resolution_log.jsonl").read_bytes().splitlines()]
    assert events[-1]["event_code"] == "CFG-E2E-099"
    assert events[-1]["status"] == "fail"
