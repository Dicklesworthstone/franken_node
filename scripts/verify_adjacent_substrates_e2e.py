#!/usr/bin/env python3
"""Real-tree 4-plane adjacent-substrate E2E verifier (bd-reality-20260923-26n9r.78).

Exercises all four adjacent-substrate planes on the real franken-node binary through
process restart and SIGTERM cancellation, while verifying complete 579-path dependency
map & policy coverage and retaining structured JSONL audit records:
  - presentation: frankentui (`doctor --screen`, `fleet status --screen` across restart)
  - model:        sqlmodel_rust (`doctor --json`, `fleet status --json`, typed config/schema)
  - persistence:  frankensqlite (WAL-durable fleet SQLite store surviving SIGTERM + restart)
  - service:      fastapi_rust + asupersync::Cx (`fleet serve` HTTP API + SIGTERM drain + restart)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import check_adjacent_substrate_policy as policy_checker
from scripts import check_substrate_dependency_map as map_checker

BASELINE_BEFORE = {
    "commit": "c970b31da",
    "discovered_module_count": 579,
    "mapped_module_count": 328,
    "unmapped_module_count": 251,
    "error_count": 252,
    "warning_count": 1,
    "auto_filled_count": 218,
    "policy_blanket_optional_wildcards": 4,
}


def _sha256_text(text: str) -> str:
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def _http_json(
    url: str,
    method: str = "GET",
    token: str | None = None,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    headers: dict[str, str] = {"Accept": "application/json"}
    data: bytes | None = None
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"raw": body}
        return exc.code, parsed


def _start_fleet_serve(
    binary: Path,
    config_path: Path,
    token_path: Path,
    generate_token: bool,
    cwd: Path,
) -> tuple[subprocess.Popen[str], str, dict[str, Any]]:
    cmd = [
        str(binary),
        "fleet",
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--token-file",
        str(token_path),
        "--json",
    ]
    if generate_token:
        cmd.append("--generate-token")
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 20.0
    listening_event: dict[str, Any] | None = None
    seen_lines: list[str] = []
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(
                    f"fleet serve exited early (rc={proc.returncode}); stdout={seen_lines!r} stderr={err!r}"
                )
            time.sleep(0.05)
            continue
        seen_lines.append(line.strip())
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if parsed.get("event") == "FLEET_HTTP_LISTENING" or parsed.get("event_code") == "FLEET_HTTP_LISTENING":
            listening_event = parsed
            break
    if listening_event is None:
        proc.terminate()
        raise RuntimeError(f"fleet serve did not emit FLEET_HTTP_LISTENING: {seen_lines!r}")
    bind_addr = (
        listening_event.get("bound_addr")
        or listening_event.get("bind")
        or listening_event.get("listen_addr")
        or listening_event.get("addr")
    )
    if not isinstance(bind_addr, str) or ":" not in bind_addr:
        proc.terminate()
        raise RuntimeError(f"unexpected listening event payload: {listening_event!r}")
    return proc, f"http://{bind_addr}", listening_event


def _stop_fleet_serve_sigterm(proc: subprocess.Popen[str]) -> tuple[int, list[dict[str, Any]], str]:
    proc.send_signal(signal.SIGTERM)
    try:
        stdout_rest, stderr_rest = proc.communicate(timeout=15.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout_rest, stderr_rest = proc.communicate(timeout=5.0)
        raise RuntimeError(f"fleet serve hung after SIGTERM; stderr={stderr_rest!r}")
    events: list[dict[str, Any]] = []
    for line in stdout_rest.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                events.append(parsed)
        except json.JSONDecodeError:
            pass
    return proc.returncode, events, stderr_rest


def _run_cmd(cmd: list[str], cwd: Path, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _find_sqlite_dbs(state_dir: Path) -> list[dict[str, Any]]:
    dbs: list[dict[str, Any]] = []
    for cand in sorted(state_dir.rglob("*")):
        if not cand.is_file():
            continue
        if cand.suffix in (".db", ".sqlite", ".sqlite3") or cand.name.endswith(".sqlite"):
            try:
                conn = sqlite3.connect(f"file:{cand}?mode=ro", uri=True)
                try:
                    tables = [
                        row[0]
                        for row in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                        ).fetchall()
                    ]
                    row_counts = {}
                    for tbl in tables:
                        if tbl.startswith("sqlite_"):
                            continue
                        row_counts[tbl] = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
                    journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                    dbs.append(
                        {
                            "file": cand.name,
                            "size_bytes": cand.stat().st_size,
                            "journal_mode": journal_mode,
                            "tables": tables,
                            "row_counts": row_counts,
                        }
                    )
                finally:
                    conn.close()
            except sqlite3.Error:
                continue
    return dbs


def run_e2e(binary: Path, jsonl_out: Path | None = None) -> dict[str, Any]:
    binary = binary.resolve()
    if not binary.is_file():
        raise FileNotFoundError(f"franken-node binary not found: {binary}")

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Real-tree dependency map + policy audit
    matrix_path = ROOT / "artifacts" / "10.16" / "substrate_dependency_matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    discovered = map_checker.discover_modules(str(ROOT / "crates" / "franken-node" / "src"))
    # Normalize discovered paths relative to ROOT
    discovered_rel = {
        "module_root": "crates/franken-node/src",
        "directories": [
            Path(p).relative_to(ROOT).as_posix() for p in discovered["directories"]
        ],
        "files": [Path(p).relative_to(ROOT).as_posix() for p in discovered["files"]],
        "all_paths": [Path(p).relative_to(ROOT).as_posix() for p in discovered["all_paths"]],
    }
    map_ok, map_report = map_checker.evaluate_map(matrix, discovered_rel)
    policy_report = policy_checker.run_all()

    after_metrics = {
        "discovered_module_count": map_report["discovered_module_count"],
        "mapped_module_count": map_report["mapped_module_count"],
        "unmapped_module_count": len(map_report["unmapped_modules"]),
        "stale_entry_count": len(map_report["stale_entries"]),
        "error_count": len(map_report["errors"]),
        "warning_count": len(map_report["warnings"]),
        "auto_filled_count": sum(
            1
            for entry in matrix["modules"]
            if str(entry.get("justification", "")).strip().lower() == "auto-filled"
        ),
        "blanket_4_optional_count": sum(
            1
            for entry in matrix["modules"]
            if len(entry.get("substrates", [])) == 4
            and all(s.get("integration_type") == "optional" for s in entry["substrates"])
        ),
        "map_digest": map_report["computed_map_digest"],
        "policy_passed": policy_report["passed"],
        "policy_total": policy_report["total"],
        "policy_verdict": policy_report["verdict"],
        "policy_unmapped": policy_report["metrics"].get("unmapped_count"),
        "policy_blanket_optional_wildcards": len(
            policy_checker.find_blanket_optional_wildcards(
                json.loads(policy_checker.MANIFEST_PATH.read_text(encoding="utf-8"))
            )
        ),
    }

    workflows: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="franken-substrate-e2e-") as tmp:
        tmp_dir = Path(tmp)
        state_dir = tmp_dir / "fleet_state"
        state_dir.mkdir(parents=True, exist_ok=True)
        token_path = tmp_dir / "fleet.token"
        cfg_path = tmp_dir / "franken_node.toml"
        cfg_path.write_text(
            f'profile = "strict"\n\n[fleet]\nstate_dir = "{state_dir.as_posix()}"\nconvergence_timeout_seconds = 30\n',
            encoding="utf-8",
        )

        # Plane 1: Model plane (sqlmodel_rust) across process restart
        doc_run1 = _run_cmd(
            [str(binary), "doctor", "--config", str(cfg_path), "--json", "--trace-id", "sub-e2e-model-1"],
            cwd=tmp_dir,
        )
        doc_run2 = _run_cmd(
            [str(binary), "doctor", "--config", str(cfg_path), "--json", "--trace-id", "sub-e2e-model-2"],
            cwd=tmp_dir,
        )
        doc_json1 = json.loads(doc_run1.stdout) if doc_run1.returncode == 0 else {}
        doc_json2 = json.loads(doc_run2.stdout) if doc_run2.returncode == 0 else {}
        model_pass = (
            doc_run1.returncode == 0
            and doc_run2.returncode == 0
            and doc_json1.get("selected_profile") == "strict"
            and doc_json2.get("selected_profile") == "strict"
            and doc_json1.get("schema_version") == doc_json2.get("schema_version")
            and bool(doc_json1.get("checks"))
        )
        workflows["model_sqlmodel_rust"] = {
            "plane": "model",
            "substrate": "sqlmodel_rust",
            "pass": model_pass,
            "run1_rc": doc_run1.returncode,
            "run2_rc": doc_run2.returncode,
            "schema_version": doc_json1.get("schema_version"),
            "selected_profile": doc_json1.get("selected_profile"),
            "check_count": len(doc_json1.get("checks", [])),
            "restart_schema_match": doc_json1.get("schema_version") == doc_json2.get("schema_version"),
            "evidence": [
                "crates/franken-node/src/config.rs",
                "crates/franken-node/src/schema_versions.rs",
                "crates/franken-node/src/storage/models.rs",
            ],
        }

        # Plane 2: Presentation plane (frankentui) deterministic rendering across restart
        scr_run1 = _run_cmd(
            [str(binary), "doctor", "--config", str(cfg_path), "--screen", "--trace-id", "sub-e2e-ui"],
            cwd=tmp_dir,
            env_extra={"COLUMNS": "100"},
        )
        scr_run2 = _run_cmd(
            [str(binary), "doctor", "--config", str(cfg_path), "--screen", "--trace-id", "sub-e2e-ui"],
            cwd=tmp_dir,
            env_extra={"COLUMNS": "100"},
        )
        fleet_scr_before = _run_cmd(
            [str(binary), "fleet", "status", "--screen"],
            cwd=tmp_dir,
            env_extra={"COLUMNS": "100"},
        )
        has_box_chars = any(ch in scr_run1.stdout for ch in ("┌", "─", "│", "└"))
        no_raw_ansi = "\x1b[" not in scr_run1.stdout and "\x1b[" not in fleet_scr_before.stdout
        ui_deterministic = scr_run1.stdout == scr_run2.stdout and len(scr_run1.stdout.strip()) > 0
        workflows["presentation_frankentui_initial"] = {
            "plane": "presentation",
            "substrate": "frankentui",
            "pass": (
                scr_run1.returncode == 0
                and scr_run2.returncode == 0
                and fleet_scr_before.returncode == 0
                and has_box_chars
                and no_raw_ansi
                and ui_deterministic
            ),
            "doctor_screen_rc": [scr_run1.returncode, scr_run2.returncode],
            "fleet_screen_before_rc": fleet_scr_before.returncode,
            "has_box_drawing_panels": has_box_chars,
            "no_raw_ansi_escape": no_raw_ansi,
            "restart_deterministic_match": ui_deterministic,
            "doctor_screen_sha256": _sha256_text(scr_run1.stdout),
            "fleet_screen_before_sha256": _sha256_text(fleet_scr_before.stdout),
            "evidence": [
                "crates/franken-node/src/tools/operator_screens.rs",
                "crates/franken-node/src/cli.rs",
                "crates/franken-node/src/main.rs",
            ],
        }

        # Plane 3 + 4: Service plane (fastapi_rust + asupersync::Cx) & Persistence plane (frankensqlite)
        # Live fleet serve -> unauthorized 401 -> health -> POST action -> GET actions -> SIGTERM drain
        # -> inspect SQLite on disk -> RESTART fleet serve -> verify state persisted -> SIGTERM drain
        proc1, base_url1, listen1 = _start_fleet_serve(
            binary, cfg_path, token_path, generate_token=True, cwd=tmp_dir
        )
        token = token_path.read_text(encoding="utf-8").strip()

        unauth_status, unauth_body = _http_json(f"{base_url1}/v2/fleet/state")
        health_status, health_body = _http_json(f"{base_url1}/v2/fleet/health")

        action_id = "act-substrate-e2e-001"
        action_payload = {
            "action_id": action_id,
            "emitted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": {
                "kind": "quarantine",
                "zone_id": "prod-us-east",
                "incident_id": "inc-substrate-e2e-001",
                "target_id": "pkg-demo-extension",
                "target_kind": "extension",
                "reason": "adjacent-substrate 4-plane e2e verification",
                "quarantine_version": 1,
            },
        }
        post_status, post_body = _http_json(
            f"{base_url1}/v2/fleet/actions",
            method="POST",
            token=token,
            payload=action_payload,
        )
        list1_status, list1_body = _http_json(
            f"{base_url1}/v2/fleet/actions",
            method="GET",
            token=token,
        )
        sigterm1_rc, sigterm1_events, sigterm1_stderr = _stop_fleet_serve_sigterm(proc1)
        shutdown1_seen = any(
            ev.get("event") == "FLEET_HTTP_SHUTDOWN" or ev.get("event_code") == "FLEET_HTTP_SHUTDOWN"
            for ev in sigterm1_events
        )

        sqlite_dbs_after_sigterm1 = _find_sqlite_dbs(state_dir)

        # Restart live fleet serve against the SAME durable SQLite store
        proc2, base_url2, listen2 = _start_fleet_serve(
            binary, cfg_path, token_path, generate_token=False, cwd=tmp_dir
        )
        list2_status, list2_body = _http_json(
            f"{base_url2}/v2/fleet/actions",
            method="GET",
            token=token,
        )
        state2_status, state2_body = _http_json(
            f"{base_url2}/v2/fleet/state",
            method="GET",
            token=token,
        )
        sigterm2_rc, sigterm2_events, sigterm2_stderr = _stop_fleet_serve_sigterm(proc2)
        shutdown2_seen = any(
            ev.get("event") == "FLEET_HTTP_SHUTDOWN" or ev.get("event_code") == "FLEET_HTTP_SHUTDOWN"
            for ev in sigterm2_events
        )

        # Post-restart CLI model + frankentui screen check reflecting durable SQLite state
        fleet_json_after = _run_cmd(
            [str(binary), "fleet", "status", "--json"],
            cwd=tmp_dir,
        )
        fleet_scr_after = _run_cmd(
            [str(binary), "fleet", "status", "--screen"],
            cwd=tmp_dir,
            env_extra={"COLUMNS": "100"},
        )
        fleet_status_parsed = (
            json.loads(fleet_json_after.stdout) if fleet_json_after.returncode == 0 else {}
        )

        actions_after_restart = [
            item.get("action_id")
            for item in (list2_body.get("actions") or [])
            if isinstance(item, dict)
        ]
        service_pass = (
            unauth_status == 401
            and health_status == 200
            and health_body.get("service") == "franken-node-fleet-control-plane"
            and health_body.get("store") == "frankensqlite_durable"
            and post_status == 201
            and post_body.get("accepted") == action_id
            and list1_status == 200
            and sigterm1_rc == 0
            and shutdown1_seen
            and list2_status == 200
            and state2_status == 200
            and action_id in actions_after_restart
            and sigterm2_rc == 0
            and shutdown2_seen
        )
        workflows["service_fastapi_rust_asupersync_cx"] = {
            "plane": "service",
            "substrate": "fastapi_rust",
            "cx_runtime": "asupersync",
            "pass": service_pass,
            "unauth_status": unauth_status,
            "health_status": health_status,
            "health_store": health_body.get("store"),
            "post_action_status": post_status,
            "post_accepted": post_body.get("accepted"),
            "sigterm1_rc": sigterm1_rc,
            "sigterm1_shutdown_event": shutdown1_seen,
            "restart_list_status": list2_status,
            "restart_state_status": state2_status,
            "action_persisted_across_restart": action_id in actions_after_restart,
            "sigterm2_rc": sigterm2_rc,
            "sigterm2_shutdown_event": shutdown2_seen,
            "listen_events": [listen1, listen2],
            "sigterm1_stderr": sigterm1_stderr.strip(),
            "sigterm2_stderr": sigterm2_stderr.strip(),
            "evidence": [
                "crates/franken-node/src/control_plane/fleet_http_server.rs",
                "crates/franken-node/src/control_plane/fleet_transport.rs",
                "crates/franken-node/src/main.rs",
            ],
        }

        has_nonempty_sqlite = any(
            sum(db["row_counts"].values()) > 0 for db in sqlite_dbs_after_sigterm1
        )
        screen_changed_after_mutation = (
            fleet_scr_after.returncode == 0
            and fleet_scr_after.stdout != fleet_scr_before.stdout
            and "\x1b[" not in fleet_scr_after.stdout
        )
        persistence_pass = (
            bool(sqlite_dbs_after_sigterm1)
            and has_nonempty_sqlite
            and action_id in actions_after_restart
            and fleet_json_after.returncode == 0
            and screen_changed_after_mutation
        )
        workflows["persistence_frankensqlite_durable_restart"] = {
            "plane": "persistence",
            "substrate": "frankensqlite",
            "pass": persistence_pass,
            "sqlite_dbs": sqlite_dbs_after_sigterm1,
            "action_persisted_across_restart": action_id in actions_after_restart,
            "fleet_status_json_rc": fleet_json_after.returncode,
            "fleet_status_json_keys": sorted(fleet_status_parsed.keys()),
            "fleet_screen_after_rc": fleet_scr_after.returncode,
            "fleet_screen_reflected_persisted_mutation": screen_changed_after_mutation,
            "fleet_screen_after_sha256": _sha256_text(fleet_scr_after.stdout),
            "evidence": [
                "crates/franken-node/src/control_plane/fleet_transport_durable.rs",
                "crates/franken-node/src/storage/frankensqlite_adapter.rs",
                "crates/franken-node/src/tools/operator_screens.rs",
            ],
        }

    overall_pass = (
        map_ok
        and policy_report["overall_pass"]
        and all(wf["pass"] for wf in workflows.values())
    )
    summary = {
        "bead_id": "bd-reality-20260923-26n9r.78",
        "started_at": started_at,
        "binary": str(binary),
        "overall_pass": overall_pass,
        "before_vs_after": {
            "before": BASELINE_BEFORE,
            "after": after_metrics,
        },
        "workflows": workflows,
    }

    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        path_records = map_checker.write_jsonl_audit(
            jsonl_out, matrix, discovered_rel, map_report
        )
        with jsonl_out.open("a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "record_type": "before_after_audit",
                        "before": BASELINE_BEFORE,
                        "after": after_metrics,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            for name, wf in workflows.items():
                handle.write(
                    json.dumps(
                        {
                            "record_type": "plane_e2e_workflow",
                            "workflow": name,
                            **wf,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
        summary["jsonl_audit_path"] = str(jsonl_out)
        summary["jsonl_path_records"] = path_records
        summary["jsonl_total_records"] = path_records + 1 + len(workflows)

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bin",
        default=str(ROOT / "target" / "debug" / "franken-node"),
        help="Path to compiled franken-node binary.",
    )
    parser.add_argument(
        "--jsonl-out",
        default="",
        help="Optional path to retain per-path + before/after + 4-plane E2E JSONL audit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary.",
    )
    args = parser.parse_args()

    jsonl_path = Path(args.jsonl_out) if args.jsonl_out else None
    result = run_e2e(Path(args.bin), jsonl_path)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"{'PASS' if result['overall_pass'] else 'FAIL'}: "
            f"map={result['before_vs_after']['after']['mapped_module_count']}/"
            f"{result['before_vs_after']['after']['discovered_module_count']} "
            f"policy={result['before_vs_after']['after']['policy_passed']}/"
            f"{result['before_vs_after']['after']['policy_total']}"
        )
        for name, wf in result["workflows"].items():
            print(f"  [{'PASS' if wf['pass'] else 'FAIL'}] {name} ({wf['plane']} / {wf['substrate']})")
    return 0 if result["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
