#!/usr/bin/env python3
"""Tests for bd-1pk doctor diagnostics gate."""

import json
import os
import secrets
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests" / "e2e" / "doctor_command_diagnostics.sh"


@pytest.fixture(scope="module")
def coordinator(tmp_path_factory):
    """Run the actual readiness service with a private database and archive."""
    root = tmp_path_factory.mktemp("doctor-coordination")
    am = shutil.which("am")
    assert am, "the live coordination gate requires the Agent Mail CLI"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    url = f"http://127.0.0.1:{port}"
    env = {
        "PATH": os.environ["PATH"], "HOME": str(root),
        "DATABASE_URL": f"sqlite:///{root}/mail.sqlite3",
        "STORAGE_ROOT": str(root / "archive"),
        "HTTP_BEARER_TOKEN": secrets.token_hex(32),
        "HTTP_HOST": "127.0.0.1", "HTTP_PORT": port,
    }

    def run(*args):
        return json.loads(subprocess.check_output(
            [am, *args, "--project", str(root), "--format", "json"],
            cwd=root, env=env, timeout=60,
        ))

    for name in ("GreenLake", "BlueOak"):
        session = run("macros", "start-session", "--program", "codex-cli",
                      "--model", "doctor-e2e", "--agent-name", name,
                      "--reserve", f"{name}.rs", "--reserve-reason", "diagnostics")
        assert session["agent"]["name"] == name
    run("mail", "send", "--from", "GreenLake", "--to", "BlueOak",
        "--subject", "Doctor probe", "--body", "Ready for the workspace probe")
    archive = root / "archive" / "projects" / session["project"]["slug"]
    assert any((archive / "messages").rglob("*.md"))
    assert len(list((archive / "file_reservations").glob("id-*.json"))) == 2
    with (root / "service.log").open("w") as log, subprocess.Popen(
        [am, "serve-http", "--host", "127.0.0.1", "--port", port, "--no-tui"],
        cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
    ) as server:
        try:
            loopback = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and server.poll() is None:
                try:
                    with loopback.open(url + "/health", timeout=2) as response:
                        if json.load(response)["status"] == "ready":
                            break
                except (urllib.error.URLError, TimeoutError):
                    pass
                time.sleep(0.2)
            else:
                pytest.fail(f"Agent Mail readiness failed, see {log.name}")
            yield {
                "FRANKEN_NODE_AGENT_MAIL_HEALTH_URL": url + "/health",
                "FRANKEN_NODE_AGENT_MAIL_RESERVATIONS_URL":
                    url + "/mail/api/file-reservations/active/count",
                "FRANKEN_NODE_AGENT_MAIL_PROJECT_ARCHIVE": str(archive),
                "NO_PROXY": "127.0.0.1",
                "no_proxy": "127.0.0.1",
            }
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()


@pytest.fixture(scope="module")
def gate_dir(tmp_path_factory, coordinator) -> Path:
    output = tmp_path_factory.mktemp("doctor-diagnostics")
    subprocess.run([str(SCRIPT)], check=True, cwd=ROOT, timeout=3600,
                   env=dict(os.environ, **coordinator, FRANKEN_NODE_GATE_OUT_DIR=str(output)))
    return output


@pytest.fixture(scope="module")
def doctor_binary(gate_dir) -> Path:
    # Resolve once after the gate has built or exercised the requested CLI.
    configured = os.environ.get("FRANKEN_NODE_BIN") or "target/debug/franken-node"
    binary = (ROOT / configured).resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        pytest.fail(f"expected an executable franken-node file at {binary}")
    return binary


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
        "healthy_configured_project",
        "degraded_configured_project",
        "failure_configured_project",
        "invalid_configured_project",
    ):
        assert check_name in checks
        assert checks[check_name]["passed"], f"failed check: {check_name}"


def test_sample_reports_match_expected_overall_states(gate_dir) -> None:
    matrix = load_json(gate_dir / "doctor_checks_matrix.json")
    healthy = load_json(gate_dir / "doctor_report_healthy.json")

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


def test_real_reservation_count_and_liveness_without_readiness(
    gate_dir, doctor_binary, coordinator,
) -> None:
    def pressure(health):
        result = subprocess.run(
            [str(doctor_binary), "doctor", "workspace-pressure", "--json"],
            cwd=gate_dir / "doctor-project", capture_output=True, check=True, timeout=60,
            env={**os.environ, **coordinator, "FRANKEN_NODE_AGENT_MAIL_HEALTH_URL": health},
        )
        return json.loads(result.stdout)

    url = coordinator["FRANKEN_NODE_AGENT_MAIL_HEALTH_URL"]
    live = pressure(url)
    assert live["resources"]["active_reservations"] == 2
    assert live["resources"]["coordination_healthy"] is True
    # A running HTTP server alone does not establish access to the mailbox.
    liveness = pressure(url + "/liveness")
    assert liveness["resources"]["active_reservations"] == 2
    assert liveness["resources"]["coordination_healthy"] is False
    assert liveness["status"] in {"degraded", "critical"}


def test_policy_warning_and_block_are_distinct_from_environment_failure(gate_dir) -> None:
    degraded = load_json(gate_dir / "doctor_report_degraded.json")
    failure = load_json(gate_dir / "doctor_report_failure.json")
    assert degraded["overall_status"] == "warn"
    assert degraded["status_counts"]["warn"] > 0
    assert degraded["status_counts"]["fail"] == 0
    assert any(row["code"] == "DR-POLICY-009" and row["status"] == "warn"
               for row in degraded["checks"])

    assert failure["overall_status"] == "fail"
    assert failure["status_counts"]["fail"] == 2
    assert [row["code"] for row in failure["checks"] if row["status"] == "fail"] == [
        "DR-POLICY-009", "DR-POLICY-010"
    ]


def test_cwd_io_error_fails_the_real_cli_even_with_passing_policy(
    gate_dir, doctor_binary, coordinator,
) -> None:
    # Linux syscall fault injection keeps the project and parent cwd intact.
    tracer = shutil.which("strace")
    assert tracer, "the getcwd failure drill requires strace with syscall injection"
    trace = gate_dir / "cwd-error.trace"
    result = subprocess.run(
        [
            tracer, "-qq", "-e", "trace=getcwd", "--inject=getcwd:error=EIO",
            "-o", str(trace), str(doctor_binary), "doctor", "--json",
            "--config", str(ROOT / "config/franken_node.profile_examples.toml"),
            "--profile", "balanced", "--trace-id", "doctor-cwd-error",
            "--policy-activation-input",
            str(ROOT / "fixtures/policy_activation/doctor_policy_activation_pass.json"),
        ],
        cwd=gate_dir / "doctor-project", capture_output=True, text=True, timeout=60,
        env=dict(os.environ, **coordinator, FRANKEN_NODE_BENCHMARK_SUMMARY_PATH=str(
            ROOT / "artifacts/category_shift/latest_benchmark_summary.json"
        )),
    )
    assert result.returncode == 1, result.stderr
    assert any(line.startswith("getcwd(") and "EIO" in line and "INJECTED" in line
               for line in trace.read_text(encoding="utf-8").splitlines())
    failure = json.loads(result.stdout)
    assert failure["trace_id"] == "doctor-cwd-error"
    assert failure["overall_status"] == "fail"
    assert failure["status_counts"]["fail"] == 1
    assert [row["code"] for row in failure["checks"] if row["status"] == "fail"] == [
        "DR-ENV-007"
    ]
    assert failure["policy_activation"]["decision_outcome"]["reason"] == "TopCandidateAccepted"
