"""Installed CLI observations for compatibility, trust and migration.

Only generated projects are executed. Never run a command or open a project
named by an imported report. Keep config, keys, guest output, rewrite preimages
and registry bytes inside the private workspace.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import tomllib
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

API = "api_floor_matrix"
TRUST = "card_signature_and_revocation"
MIGRATION = "migrated_tree_and_rollback"
PROBES = {
    "scripts/check_compatibility_corpus_pass_gate.py": API,
    "scripts/check_trust_card.py": TRUST,
    "scripts/check_migration_pathways.py": MIGRATION,
}
EXTENSION = "npm:local-utility"
CONSUMER = {
    "package.json": b'{"name":"consumer","version":"1.0.0","main":"index.js",'
                    b'"dependencies":{"local-utility":"1.0.0"}}\n',
    "index.js": b'console.log("guest-admitted");\n',
}
SOURCE = {
    "package.json": b'{"engines":{},"name":"probe-app","scripts":{"start":"node index.js"},"version":"1.0.0"}\n',
    "package-lock.json": b'{"lockfileVersion":3,"packages":{"":{}}}\n',
    "index.js": b'console.log("launch-ok");\n',
    "a.test.js": b"console.log(6 * 7);\n",
    "b.test.js": b"console.log('second');\n",
}
INSTALLED = {
    **SOURCE,
    "package.json": b'''{
  "engines": {
    "node": ">=20 <23"
  },
  "name": "probe-app",
  "scripts": {
    "start": "franken-node run --console-only index.js"
  },
  "version": "1.0.0"
}
''',
}
TESTS = {"a.test.js": b"42\n", "b.test.js": b"second\n"}
STATE = {".franken-node", ".migrate-backup"}
CONFIG = {"franken_node.toml", "franken_node.profile_examples.toml"}
HEX = re.compile("[0-9a-f]{64}")
TRANSACTION = re.compile(r"txn-[A-Za-z0-9_-]{1,128}")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def inventory_digest(obj: dict) -> str:
    return _digest(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def corpus_files(corpus: str, root: Path) -> list[str]:
    names = subprocess.run(
        ["git", "--literal-pathspecs", "ls-tree", "-r", "--name-only", "-z", "HEAD", "--", corpus],
        cwd=root, capture_output=True, check=True, timeout=15,
    ).stdout
    files = [os.fsdecode(n) for n in names.split(b"\0") if n]
    if not files:
        raise ValueError("empty compatibility inventory")
    return files


def _capture(claim: dict, root: Path) -> tuple[dict, dict, str]:
    from scripts.reproduce import _local_file, strict_json

    corpus = claim["corpus_root"]
    files = {ref: _local_file(ref, root).read_bytes() for ref in corpus_files(corpus, root)}
    cases = {}
    for ref, raw in files.items():
        path = Path(ref)
        if path.name != "manifest.json" or path.parent.parent != Path(corpus):
            continue
        manifest = strict_json(raw)
        for case in manifest["cases"]:
            key = case["id"]
            if not isinstance(key, str) or not key or key in cases:
                raise ValueError("empty or duplicate compatibility case")
            for name in (case["file"], *case.get("project_files", [])):
                if str(path.parent / name) not in files:
                    raise ValueError("untracked compatibility case input")
            cases[key] = (manifest["api_family"], case["band"], case["risk_band"])
    if not cases:
        raise ValueError("no declared compatibility cases")
    return files, cases, inventory_digest(_manifest(files))


def _api_command(profile: str) -> list[str]:
    return ["native", "ops", "compat-corpus-run", "--corpus-root", "corpus", "--policy", profile,
            "--require-node-reference", "--out", "results.json", "--json"]


def _case_digests(observation: dict, rows: list[dict]) -> dict[str, str]:
    context = _pick(observation, "started_at", "profile", "inputs", "binaries")
    return {row["test_id"]: inventory_digest({"run": context, "case": row}) for row in rows}


def measure_api(claim: dict, started: str, deadline: float, root: Path, expected_digest: str) -> dict:
    from scripts.reproduce import read_output

    files, _, digest = _capture(claim, root)
    if digest != expected_digest:
        raise ValueError("corpus changed before execution")
    profile = claim["campaign"]["profile"]
    paths = _executables(API)
    pins = _pins(paths)
    result = {"probe": API, "profile": profile, "started_at": started, "binaries": pins,
              "inputs": digest, "stages": []}
    if None in pins.values():
        return result
    with tempfile.TemporaryDirectory(prefix="franken-triad-") as directory:
        work = Path(directory)
        for ref, raw in files.items():
            path = work / "corpus" / Path(ref).relative_to(claim["corpus_root"])
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as handle:
                handle.write(raw)
        command = _api_command(profile)
        before = time.monotonic()
        completed = subprocess.run(
            [paths["native"], *command[1:]], cwd=work, capture_output=True, env=_environment(work, paths),
            timeout=max(0, deadline - before),
        )
        response = read_output(completed.stdout or completed.stderr)
        stage = {"stage": API, "command": command, "exit_code": completed.returncode,
                 "duration_us": int((time.monotonic() - before) * 1_000_000),
                 "stdout_sha256": _digest(completed.stdout), "stderr_sha256": _digest(completed.stderr)}
        if completed.returncode:
            stage["error"] = _pick(response, "schema_version", "command", "ok")
            stage["reason"] = ("unsupported_project_schema" if "compat-corpus-fixture-v2" in
                               str(response.get("error")) else "corpus_runner_failed")
        else:
            stage["summary"] = response
            data = read_output((work / "results.json").read_bytes())
            # Failure reasons may contain guest output or absolute host paths.
            for failure in data["failing_tests_tracking"]:
                failure["reason_sha256"] = _digest(failure.pop("reason").encode())
            stage["report"] = data
            stage["case_sha256"] = _case_digests(result, data["per_test_results"])
        result["stages"].append(stage)
    if _pins(_executables(API)) != pins:
        raise ValueError("compatibility executable changed during the probe")
    return result


def _api_results(data: dict, cases: dict, version: str) -> tuple[list[str], dict]:
    """Keep the live oracle and the existing charter floors authoritative."""
    from scripts import check_compatibility_corpus_pass_gate as gate

    corpus = data["corpus"]
    rows = data["per_test_results"]
    actual = {r["test_id"]: (r["api_family"], r["band"], r["risk_band"]) for r in rows}
    if (len(rows) != len(cases) or actual != cases or corpus["corpus_version"] != version
            or corpus["lockstep_topology"] != "triad" or corpus["runner"] != "franken-node ops compat-corpus-run"
            or corpus["provenance"] != gate.ONLINE_PROVENANCE):
        raise ValueError("different compatibility inventory, reference topology or producer")
    if (gate.compute_result_digest(rows) != corpus["result_digest"]
            or gate.compute_runtime_observations_digest(data) != corpus["runtime_observations_digest"]):
        raise ValueError("corpus or runtime observations digest mismatch")
    checks = gate.check_report(data, max(gate.DEFAULT_MIN_CASES, len(cases)))
    failed = [check["check"] for check in checks if not check["pass"]]
    return failed, gate.evaluate_gate(data)


def assess_api(observation: dict, claim: dict, campaign: dict, started: str, duration: float, root: Path) -> dict:
    _, cases, digest = _capture(claim, root)
    pins = _pins(_executables(API))
    stages = observation["stages"]
    if (observation["inputs"] != digest or observation["binaries"] != pins or observation["started_at"] != started
            or observation["probe"] != API or observation["profile"] != campaign["profile"]):
        raise ValueError("different compatibility input, invocation or executable")
    summary = {"required": len(cases), "executed": 0, "failures": [], "pin_mismatches": [], "binaries": pins}
    if None in pins.values() and stages == []:
        summary["pin_mismatches"] = [k for k, v in pins.items() if not v]
        return dict(summary, result_kind="missing_evidence")
    stage, = stages
    if (None in pins.values() or len(set(pins.values())) != 3 or stage["stage"] != API
            or stage["command"] != _api_command(campaign["profile"]) or type(stage["exit_code"]) is not int
            or type(stage["duration_us"]) is not int or not 0 <= stage["duration_us"] <= duration * 1e6 + 1
            or not HEX.fullmatch(stage["stdout_sha256"]) or not HEX.fullmatch(stage["stderr_sha256"])):
        raise ValueError("invalid compatibility run")
    if stage["exit_code"] != 0:
        if (stage["reason"] not in ("unsupported_project_schema", "corpus_runner_failed")
                or any(k in stage for k in ("report", "summary", "case_sha256"))
                or stage["error"].get("ok") is not False
                or stage["error"].get("command") != "ops.compat-corpus-run"):
            raise ValueError("contradictory compatibility runner error")
        return dict(summary, result_kind="error", failures=[stage["reason"]])
    data = stage["report"]
    output = stage["summary"]
    corpus = data["corpus"]
    provenance = data["run_provenance"]
    generated = datetime.fromisoformat(corpus["generated_at_utc"])
    start = datetime.fromisoformat(started)
    if (not start <= generated <= start + timedelta(seconds=duration)
            or "error" in stage or "reason" in stage
            or stage["case_sha256"] != _case_digests(observation, data["per_test_results"])
            or output["schema_version"] != "franken-node/ops-compat-corpus-run-cli/v1"
            or output["command"] != "ops.compat-corpus-run" or output["out"] != "results.json"
            or any(output[k] != corpus[k] for k in ("corpus_version", "reference_runtimes", "lockstep_topology"))
            or any(inventory_digest(output[k]) != inventory_digest(data[k]) for k in ("totals", "ci_gate"))
            or any(type(data["totals"][k]) is not int for k in (
                "total_test_cases", "passed_test_cases", "failed_test_cases", "errored_test_cases", "skipped_test_cases",
            ))
            or provenance["binary_sha256"] != "sha256:" + pins["native"]
            or provenance["policy_mode"] != campaign["profile"] or corpus["policy_mode"] != campaign["profile"]):
        raise ValueError("stale or contradictory compatibility report")
    failed, gate = _api_results(data, cases, claim["corpus_version"])
    revision = provenance.get("source_revision") or {}
    if (not revision or revision != corpus.get("source_revision")
            or revision.get("schema_version") != "franken-node/source-revision/v1"
            or revision.get("franken_node_commit") != campaign["revision"]
            or not campaign["engine_revision"] or revision.get("franken_engine_commit") != campaign["engine_revision"]
            or provenance.get("franken_node_build_git_sha") != campaign["revision"]):
        summary["pin_mismatches"].append("source_revision")
    for ref in corpus["reference_runtimes"]:
        key = ref["runtime_id"] + "_version"
        if ref["version"] != campaign[key]:
            summary["pin_mismatches"].append(key)
    return dict(summary, executed=len(cases), failures=failed, totals=data["totals"],
                low_bands=gate["low_bands"], low_families=gate["low_families"],
                result_kind="fail" if failed else "missing_evidence" if summary["pin_mismatches"] else "pass")


def _manifest(files: dict[str, bytes]) -> dict[str, str]:
    return {name: _digest(content) for name, content in files.items()}


def _tree(project: Path) -> dict[str, str]:
    # The fixture is flat. Unexpected directories, redirects and special
    # files are mismatches, never follow them to obtain a digest.
    result = {}
    for path in project.iterdir():
        if path.is_symlink() or not path.is_file():
            if path.name in STATE and not path.is_symlink() and path.is_dir():
                continue
            raise ValueError("unexpected project entry")
        result[path.name] = _digest(path.read_bytes())
    return result


def _commands(probe: str, profile: str, transaction: str = "") -> dict[str, list[str]]:
    run = ["native", "run", "--policy", profile, "--json"]
    init = ["native", "init", "--profile", profile, "--out-dir", ".", "--json"]
    if probe == TRUST:
        show = ["native", "trust-card", "show", EXTENSION, "--json"]
        return {
            "scan": [*init, "--scan"],
            "active": show,
            "admitted": [*run, "."],
            "tampered": show,
            "revoke": ["native", "trust", "revoke", EXTENSION, "--json"],
            "reopened": show,
            "denied": [*run, "."],
        }
    if probe != MIGRATION:
        raise ValueError("unknown runtime probe")
    rollback = ["native", "migrate", "rollback", ".", "--json"]
    return {
        "init": [*init, "--no-state"],
        "original": ["node", "index.js"],
        "preview": ["native", "migrate", "rewrite", ".", "--json"],
        "install": ["native", "migrate", "rewrite", ".", "--apply", "--verify", "--json"],
        "installed": [*run, "index.js"],
        "history": rollback,
        "preflight": [*rollback, "--transaction", transaction],
        "restore": [*rollback, "--transaction", transaction, "--apply"],
        "restored": [*run, "index.js"],
        "final": rollback,
    }


def _executables(probe: str) -> dict[str, Path | None]:
    from scripts import bench_runtime_vs_node as bench

    paths = {"native": bench.resolve_binary(bench.default_binary_path())}
    if probe in (MIGRATION, API):
        for role, name in (("node", shutil.which("node")), ("bun", bench.resolve_bun("bun"))):
            paths[role] = bench.resolve_binary(Path(name)) if name else None
    return paths


def _pins(paths: dict[str, Path | None]) -> dict[str, str | None]:
    from scripts import bench_runtime_vs_node as bench

    return {k: bench.sha256_file(v).removeprefix("sha256:") if v else None for k, v in paths.items()}


def _tamper(project: Path, target: Path, signature: str) -> None:
    """Corrupt one signed field in an isolated consistent copy, including WAL state."""
    relative = Path(".franken-node/state/trust-card-registry.v1.db")
    (target / relative).parent.mkdir(parents=True)
    for name in (*CONSUMER, "franken_node.toml"):
        shutil.copyfile(project / name, target / name)
    with closing(sqlite3.connect((project / relative).as_uri() + "?mode=ro", uri=True)) as source, \
            closing(sqlite3.connect(target / relative)) as copy:
        source.backup(copy)
        snapshot, = copy.execute("SELECT canonical_json FROM registry_state WHERE slot='snapshot'").fetchone()
        if not HEX.fullmatch(signature) or snapshot.count(signature) != 1:
            raise ValueError("cannot identify signed card in the registry")
        changed = f"{int(signature[0], 16) ^ 1:x}" + signature[1:]
        with copy:
            copy.execute("UPDATE registry_state SET canonical_json=? WHERE slot='snapshot'",
                         (snapshot.replace(signature, changed),))


def _pick(data: dict, *names: str) -> dict:
    return {key: data.get(key) for key in names}


def _guest(data: dict) -> dict:
    dispatch = data.get("dispatch") or {}
    output = dispatch.get("captured_output") or {}
    return {
        "success": data.get("success"), "policy": (data.get("preflight") or {}).get("policy_mode"),
        **_pick(dispatch, "runtime", "used_fallback_runtime", "exit_code"),
        **{stream: _digest(output[stream].encode()) if isinstance(output.get(stream), str) else None
           for stream in ("stdout", "stderr")},
    }


def _trust(stage: str, data: dict, project: Path) -> dict:
    if stage == "scan":
        return _pick(data.get("trust_scan") or {}, "scanned_dependencies", "created_cards")
    if stage in ("active", "revoke", "reopened"):
        with (project / "franken_node.toml").open("rb") as stream:
            secret = tomllib.load(stream)["trust"]["registry_signing_key"]
        key = base64.b64decode(secret, validate=True)
        message = b"trust_card_registry_sig_v1:" + data.get("card_hash", "").encode()
        valid = hmac.compare_digest(hmac.digest(key, message, "sha256").hex(), data.get("registry_signature", ""))
        return {
            **_pick(data, "card_hash", "previous_version_hash", "trust_card_version", "active_quarantine"),
            **_pick(data.get("extension") or {}, "extension_id", "version"),
            "status": (data.get("revocation_status") or {}).get("status"),
            "valid_signature": valid and len(key) == 32,
        }
    if stage == "tampered":
        return {**_pick(data, "ok", "command"),
                "error_sha256": _digest(data.get("error", "").encode())}
    verdict = (data.get("preflight", {}) if stage == "admitted" else data).get("verdict") or {}
    facts = {
        "status": verdict.get("status"),
        "results": [_pick(item, "extension_id", "status", "trust_card_version")
                    for item in verdict.get("results", [])],
    }
    if stage == "admitted":
        return {**facts, **_guest(data), "checked": verdict.get("checked")}
    return {
        **facts, "policy": data.get("policy_mode"),
        "violations": [_pick(item, "extension_id", "kind") for item in verdict.get("violations", [])],
        "dispatched": "dispatch" in data,
        **_pick(data.get("receipt") or {}, "action_name", "decision"),
    }


ROLES = ("node", "bun", "native")
COUNTERS = ("failed", "reference_failures", "reference_divergences", "native_divergences", "errored", "skipped")


def _suite(report: dict) -> dict:
    cases = []
    for case in report.get("cases", []):
        row = _pick(case, "test", "expected_exit_code", "outcome")
        for role in ROLES:
            observation = case.get(role) or {}
            row[role] = {
                **_pick(observation, "exit_code", "signal", "stdout", "stderr"),
                "changed_paths": (observation.get("workspace_delta") or {}).get("changed_paths"),
            }
        cases.append(row)
    return {
        **_pick(report, "verdict", "filesystem_comparison", "distinct_reference_binaries",
                "total_tests", "passed", *COUNTERS),
        "runtimes": {k: (report.get(k + "_runtime") or {}).get("sha256") for k in ROLES},
        "cases": cases,
        "clean": report.get("errors") == [] and all(
            c.get("errors") == [] and c.get("divergences") == [] for c in report.get("cases", [])
        ),
    }


def _migration(stage: str, data: dict) -> dict:
    if stage == "init":
        return {}
    if stage == "original":
        return _pick(data, "stdout", "stderr")
    if stage == "preview":
        return _pick(data, "rewrites_planned", "rewrites_applied", "manual_review_items")
    if stage == "install":
        return {
            "status": data.get("status"), "clean": data.get("errors") == [],
            **_pick(data.get("rewrite") or {}, "rewrites_planned", "rewrites_applied", "manual_review_items"),
            "suite": _suite(data["product_validation"]) if data.get("product_validation") else None,
            "transaction": data.get("transaction"),
        }
    if stage in ("installed", "restored"):
        return _guest(data)
    facts = {"status": data.get("status"), "clean": data.get("errors") == [],
             "pending": data.get("pending_transaction_id")}
    if stage in ("history", "final"):
        return {**facts, "history": data.get("history")}
    return {
        **facts, "transaction": data.get("transaction"), "apply": data.get("apply_requested"),
        "files": [_pick(f, "path", "original_sha256", "rewritten_sha256", "preflight_state", "error")
                  for f in data.get("files", [])],
    }


def _environment(work: Path, paths: dict) -> dict:
    return {
        "PATH": os.pathsep.join([str(p.parent) for role, p in paths.items() if role != "native"] + [os.defpath]),
        "HOME": str(work), "TMPDIR": str(work),
        "XDG_STATE_HOME": str(work / "state"), "XDG_CONFIG_HOME": str(work / "config"),
    }


def measure(probe: str, profile: str, started: str, deadline: float) -> dict:
    """Run each command in a fresh process against the same disposable project."""
    from scripts import bench_runtime_vs_node as bench
    from scripts.reproduce import read_output

    paths = _executables(probe)
    pins = _pins(paths)
    files = CONSUMER if probe == TRUST else SOURCE
    result = {
        "probe": probe, "profile": profile, "started_at": started, "binaries": pins,
        "inputs": _manifest(files), "stages": [],
    }
    if None in pins.values():
        return result
    result["revisions"] = list(bench._compiled_revisions(paths["native"]))
    with tempfile.TemporaryDirectory(prefix="franken-reproduction-") as directory:
        work = Path(directory)
        project = work / "app"
        project.mkdir()
        for name, body in files.items():
            (project / name).write_bytes(body)
        env = _environment(work, paths)
        if probe == MIGRATION:
            env["FRANKEN_NODE_CHECKED_REWRITE_BUN_BIN"] = str(paths["bun"])
            result["versions"] = {}
            for role in ("node", "bun"):
                version = subprocess.run([paths[role], "--version"], env=env, cwd=work, capture_output=True,
                                         timeout=max(0, deadline - time.monotonic()), check=True)
                result["versions"][role] = version.stdout.decode().strip()
        transaction = ""
        for stage in _commands(probe, profile):
            command = _commands(probe, profile, transaction)[stage]
            role, *args = command
            before = time.monotonic()
            completed = subprocess.run(
                [paths[role], *args], env=env, cwd=work / "tampered" if stage == "tampered" else project,
                timeout=max(0, deadline - before), capture_output=True,
            )
            row = {
                "stage": stage, "command": command, "exit_code": completed.returncode,
                "duration_us": int((time.monotonic() - before) * 1_000_000),
                "stdout_sha256": _digest(completed.stdout), "stderr_sha256": _digest(completed.stderr),
            }
            if role == "node":
                data = {"stdout": row["stdout_sha256"], "stderr": row["stderr_sha256"]}
            else:
                # The CLI emits some denials on stderr. Only accept structured
                # JSON and the specific denial, never just a failing exit.
                data = read_output(completed.stdout or completed.stderr)
            if probe == TRUST:
                row["facts"] = _trust(stage, data, project)
                if stage == "active" and row["facts"]["valid_signature"]:
                    try:
                        _tamper(project, work / "tampered", data["registry_signature"])
                    except sqlite3.Error as exc:
                        raise ValueError("unable to copy isolated trust registry") from exc
            else:
                row["facts"] = _migration(stage, data)
                row["tree"] = _tree(project)
            result["stages"].append(row)
            if stage == "active" and not row["facts"]["valid_signature"]:
                break
            if stage == "history":
                history = data.get("history") or []
                if len(history) != 1 or not TRANSACTION.fullmatch(history[0]["transaction_id"]):
                    break
                transaction = history[0]["transaction_id"]
            if completed.returncode and stage not in ("denied", "tampered"):
                break
    if _pins(_executables(probe)) != pins:
        raise ValueError("runtime executable changed during the probe")
    return result


def _expected_guest(profile: str, output: bytes) -> dict:
    return {
        "success": True, "policy": profile, "runtime": "franken_engine", "used_fallback_runtime": False,
        "exit_code": 0, "stdout": _digest(output), "stderr": _digest(b""),
    }


def _trust_expectations(profile: str, facts: dict) -> dict:
    first = facts.get("active", {}).get("card_hash")
    second = facts.get("revoke", {}).get("card_hash")
    base = {"extension_id": EXTENSION, "version": "1.0.0", "valid_signature": True}
    revoked = {
        **base, "status": "revoked", "trust_card_version": 2, "active_quarantine": True,
        "card_hash": second,
        "previous_version_hash": first,
    }
    return {
        "scan": {"scanned_dependencies": 1, "created_cards": 1},
        "active": {
            **base, "status": "active", "trust_card_version": 1, "active_quarantine": False,
            "card_hash": first, "previous_version_hash": None,
        },
        "admitted": {
            **_expected_guest(profile, b"guest-admitted\n"), "status": "passed", "checked": 1,
            "results": [{"extension_id": EXTENSION, "status": "trusted", "trust_card_version": 1}],
        },
        "tampered": {
            "ok": False, "command": "trust-card.show",
            "error_sha256": _digest(f"trust card signature verification failed for extension `{EXTENSION}`".encode()),
        },
        "revoke": revoked, "reopened": revoked,
        "denied": {
            "status": "blocked", "policy": profile, "dispatched": False,
            "results": [{"extension_id": EXTENSION, "status": "revoked", "trust_card_version": 2}],
            "violations": [{"extension_id": EXTENSION, "kind": "revoked"}],
            "action_name": "run_preflight_trust_gate", "decision": "denied",
        },
    }


def _migration_expectations(profile: str, pins: dict, transaction: dict) -> dict:
    cases = []
    for name, stdout in TESTS.items():
        expected = {
            "exit_code": 0, "signal": None, "changed_paths": 0,
            "stdout": {"bytes": len(stdout), "sha256": _digest(stdout)},
            "stderr": {"bytes": 0, "sha256": _digest(b"")},
        }
        cases.append({
            "test": name, "expected_exit_code": 0, "outcome": "MATCH", **dict.fromkeys(ROLES, expected),
        })
    suite = {
        "verdict": "PASS", "filesystem_comparison": True, "distinct_reference_binaries": True,
        "total_tests": len(TESTS), "passed": len(TESTS), **dict.fromkeys(COUNTERS, 0),
        "runtimes": pins, "cases": cases, "clean": True,
    }
    preview = {"rewrites_planned": 1, "rewrites_applied": 0, "manual_review_items": 0}
    before = {**transaction, "state": "APPLIED"}
    after = {**transaction, "state": "ROLLED_BACK"}
    changed = [{
        "path": "package.json", "original_sha256": _digest(SOURCE["package.json"]),
        "rewritten_sha256": _digest(INSTALLED["package.json"]), "preflight_state": "rewritten", "error": None,
    }]
    clean = {"clean": True, "pending": None}
    guest = _expected_guest(profile, b"launch-ok\n")
    return {
        "init": {},
        "original": _pick(guest, "stdout", "stderr"),
        "preview": preview,
        "install": {
            **preview, "status": "APPLIED", "clean": True, "rewrites_applied": 1,
            "transaction": transaction, "suite": suite,
        },
        "installed": guest,
        "history": {**clean, "status": "HISTORY", "history": [before]},
        "preflight": {**clean, "status": "READY", "transaction": before, "apply": False, "files": changed},
        "restore": {**clean, "status": "ROLLED_BACK", "transaction": after, "apply": True, "files": changed},
        "restored": guest,
        "final": {**clean, "status": "HISTORY", "history": [after]},
    }


def assess(observation: dict, probe: str, campaign: dict, started: str, duration: float) -> dict[str, Any]:
    """Reconcile the redacted observations against the original input and local executables."""
    profile = campaign["profile"]
    pins = _pins(_executables(probe))
    expected_inputs = _manifest(CONSUMER if probe == TRUST else SOURCE)
    if (observation["probe"] != probe or observation["profile"] != profile
            or observation["started_at"] != started or observation["binaries"] != pins
            or observation["inputs"] != expected_inputs):
        raise ValueError("copied or stale runtime observation")
    stages = observation["stages"]
    names = list(_commands(probe, profile))
    if not isinstance(stages, list) or [row["stage"] for row in stages] != names[:len(stages)]:
        raise ValueError("unexpected runtime stage order or inventory")
    summary = {
        "required": len(names), "executed": len(stages), "unexecuted": names[len(stages):],
        "binaries": pins, "failures": [], "pin_mismatches": [],
    }
    if None in pins.values():
        if stages:
            raise ValueError("runtime evidence without a local executable")
        summary["pin_mismatches"] = [k for k, v in pins.items() if not v]
        return dict(summary, result_kind="missing_evidence")
    if not stages or len(set(pins.values())) != len(pins):
        raise ValueError("missing stages or duplicate runtime hashes")
    commits = observation["revisions"]
    if not isinstance(commits, list) or len(commits) != 2:
        raise ValueError("invalid candidate revisions")
    for key, actual in zip(("revision", "engine_revision"), commits, strict=True):
        if not actual or actual != campaign[key]:
            summary["pin_mismatches"].append(key)
    facts = {row["stage"]: row["facts"] for row in stages}
    failures = summary["failures"]
    transaction = ""
    if probe == TRUST:
        expected = _trust_expectations(profile, facts)
        for stage in ("active", "revoke"):
            if stage in facts and not HEX.fullmatch(str(facts[stage].get("card_hash"))):
                failures.append(stage + ".card_hash")
        if "revoke" in facts and facts["active"]["card_hash"] == facts["revoke"]["card_hash"]:
            failures.append("revoke.unchanged")
    else:
        for role in ("node", "bun"):
            if observation["versions"][role] != campaign[role + "_version"]:
                summary["pin_mismatches"].append(role + "_version")
        history = facts.get("history", {}).get("history") or []
        receipt = {}
        if history:
            transaction = history[0]["transaction_id"]
            digest = history[0]["journal_sha256"]
            if not TRANSACTION.fullmatch(transaction) or not HEX.fullmatch(digest):
                raise ValueError("invalid rollback journal identity")
            receipt = {"transaction_id": transaction, "journal_sha256": digest, "files": 1}
        expected = _migration_expectations(profile, pins, receipt)
        config = _pick(stages[0]["tree"], *CONFIG)
        if not all(HEX.fullmatch(str(v)) for v in config.values()):
            failures.append("init.config")
    commands = _commands(probe, profile, transaction)
    elapsed = 0
    for row in stages:
        name = row["stage"]
        if (row["command"] != commands[name] or type(row["duration_us"]) is not int or row["duration_us"] < 0
                or type(row["exit_code"]) is not int or not HEX.fullmatch(row["stdout_sha256"])
                or not HEX.fullmatch(row["stderr_sha256"])):
            raise ValueError(f"invalid {name} runtime record")
        elapsed += row["duration_us"]
        if row["exit_code"] != (1 if name in ("tampered", "denied") else 0):
            failures.append(name + ".exit")
        # Compare typed JSON. A boolean in a count field must fail even for 0/1.
        if json.dumps(row["facts"], sort_keys=True) != json.dumps(expected[name], sort_keys=True):
            failures.append(name + ".facts")
            if name == "install":
                actual = row["facts"].get("suite") or {}
                cases = actual.get("cases", [])
                for index, required in enumerate(expected["install"]["suite"]["cases"]):
                    if index >= len(cases) or json.dumps(cases[index], sort_keys=True) != json.dumps(required, sort_keys=True):
                        failures.append("install." + required["test"])
        if probe == MIGRATION:
            migrated = name in ("install", "installed", "history", "preflight")
            if row["tree"] != {**config, **_manifest(INSTALLED if migrated else SOURCE)}:
                failures.append(name + ".tree")
    if elapsed > duration * 1_000_000 + 1:
        raise ValueError("runtime stages exceed the recorded duration")
    if len(stages) != len(names) and not failures:
        raise ValueError("truncated runtime observations")
    status = "fail" if failures else "missing_evidence" if summary["pin_mismatches"] else "pass"
    return dict(summary, result_kind=status)
