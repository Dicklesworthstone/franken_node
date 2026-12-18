#!/usr/bin/env python3
"""Compare observed build/profile behavior offline, without selecting a policy or skipping tests."""

from __future__ import annotations

import argparse
import hashlib
import io
import itertools
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import uuid
import zipfile

if __package__:
    from . import project_compat_runner as projects
    from .runtime_invoke_watchdog import cancellation_signals, supervise
else:
    import project_compat_runner as projects
    from runtime_invoke_watchdog import cancellation_signals, supervise


QUESTIONS = ("assert", "scanner", "http", "write", "control", "resolve", "entropy", "stream")
PROFILES = ("strict", "balanced", "legacy-risky")
REFERENCES = ("node", "bun")
TRIALS = (1, 2, 3)
CLAIM = "bd-reality-20260923-26n9r.146"
SCHEMA = "franken-node/compat-diagnostics/v1"
MAX_BUILDS = 8
SHA = re.compile("[0-9a-f]{64}")
STREAM = projects.ROOT / "crates/franken-node/tests/fixtures/compat_corpus/stream_ext/0095_stream_pipeline_four_stage.js"
SCANNER = {
    "app.cjs": b'// http.createServer()\nconsole.log("http.createServer()");\n',
    "package.json": b'{"name":"audit-case","version":"1.0.0","main":"app.cjs"}\n',
    "package-lock.json": b'{"name":"audit-case","version":"1.0.0","lockfileVersion":3,'
                         b'"packages":{"":{"name":"audit-case","version":"1.0.0"}}}\n',
}
GUEST = {
    "fixture.cjs": b"module.exports = 41;\n",
    "control.cjs": b'console.log(require("./fixture.cjs") + 1);\n',
    "assert.cjs": b'const a = require("node:assert"); a.strictEqual(2 + 2, 4); console.log("assert-ok");\n',
    "resolve.cjs": b'console.log(require.resolve("./fixture.cjs").endsWith("fixture.cjs"));\n',
    "entropy.cjs": b'const c = require("node:crypto"); console.log(c.randomBytes(1).length);\n',
    "stream.cjs": STREAM.read_bytes(),
    "http.cjs": b"""const http=require('http');
const srv=http.createServer((req,res)=>{res.end('hello-body');});
srv.listen(0,'127.0.0.1',()=>{
  http.get({host:'127.0.0.1',port:srv.address().port,path:'/'},res=>{
    let b='';res.on('data',c=>b+=c);res.on('end',()=>{console.log('body:'+b);srv.close();});
  });
});
""",
    "write.cjs": b'const fs = require("node:fs"); fs.writeFileSync("result.txt","probe"); console.log("saved");\n',
}
OUTPUT = {
    "control": "42\n", "assert": "assert-ok\n", "resolve": "true\n", "entropy": "1\n",
    "stream": "err:true\n[HELLO][WORLD]\n", "http": "body:hello-body\n", "write": "saved\n",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def solve(matrix: dict[str, tuple]) -> dict:
    """Find every minimum hitting set of the pairwise observed differences."""
    if not 2 <= len(matrix) <= MAX_BUILDS * len(PROFILES):
        raise ValueError("expected between 2 and 24 distinct configurations")
    for row in matrix.values():
        if len(row) != len(QUESTIONS) or any(v is not None and not isinstance(v, bool) for v in row):
            raise ValueError("expected eight boolean or unknown answers")
    pairs = list(itertools.combinations(matrix, 2))
    witnesses = []
    for a, b in pairs:
        witnesses.append(tuple(q for q, x, y in zip(QUESTIONS, matrix[a], matrix[b], strict=True)
                               if x is not None and y is not None and x != y))
    unresolved = [p for p, w in zip(pairs, witnesses) if not w]
    minimum = []
    examined = 0
    # Removing a column cannot supply a missing witness, even if a different
    # configuration happened to answer that question.
    if not unresolved:
        for width in range(1, len(QUESTIONS) + 1):
            for subset in itertools.combinations(QUESTIONS, width):
                examined += 1
                chosen = set(subset)
                if all(not chosen.isdisjoint(w) for w in witnesses):
                    minimum.append({
                        "questions": subset,
                        "distance": min(len(chosen.intersection(w)) for w in witnesses),
                        "lost_if_removed": {
                            q: [p for p, w in zip(pairs, witnesses) if chosen.intersection(w) == {q}]
                            for q in subset
                        },
                    })
            if minimum:
                break
    complete = all(None not in row for row in matrix.values())
    return {
        "answers": matrix, "complete": complete, "pairs": len(pairs),
        "separated": len(pairs) - len(unresolved), "unresolved": unresolved,
        "witnesses": [{"pair": p, "questions": w} for p, w in zip(pairs, witnesses)],
        "minimum_hamming_distance": min(map(len, witnesses)) if complete else None,
        "lost_if_removed": {q: [p for p, w in zip(pairs, witnesses) if w == (q,)] for q in QUESTIONS},
        "minimum_sets": minimum, "subsets_examined": examined,
    }


def _failure(error: str) -> str:
    # These are descriptive reasons only. Text never establishes dispatch.
    for marker, reason in (
        ("capability denied: fs:write", "write_denied"),
        ("capability denied: builtin:HttpCreateServer", "loopback_denied"),
        ("capability denied: random_read", "entropy_denied"),
        ("capability denied: console:log:confidentiality", "confidential_output_denied"),
        ("unauthorized flow detected", "information_flow_denied"),
        ("module resolution failed for 'node:assert'", "assert_module_unavailable"),
        ("type error: expected function, got undefined", "missing_function"),
        ("call stack overflow:", "stack_overflow"),
    ):
        if marker in error:
            return reason
    return "unrecognized_failure"


def _streams(stdout: bytes, stderr: bytes, result: str | None) -> dict:
    return {"stdout_sha256": sha(stdout), "stderr_sha256": sha(stderr), "result_sha256": result}


def _expected(case: str) -> dict:
    return _streams(OUTPUT[case].encode(), b"", sha(b"probe") if case == "write" else None)


def _args(case: str, profile: str) -> list[str]:
    if case == "scanner":
        return ["migrate", "kit-plan", "--project-path", ".", "--json"]
    if profile == "reference":
        return [case + ".cjs"]
    return ["run", case + ".cjs", "--policy", profile, "--json"]


def _inputs(case: str) -> str:
    files = SCANNER if case == "scanner" else GUEST
    return sha(canonical({name: sha(content) for name, content in files.items()}))


def _question(row: dict, references: list[dict]) -> tuple[bool | None, str]:
    """An observed refusal is a mismatch with the references, not a policy verdict."""
    case = row["case"]
    if row.get("blocker"):
        return None, row["blocker"]
    if case == "scanner":
        count = row.get("apis_detected")
        if row["exit"] == 2 and row.get("reason") == "unsupported_kit_plan" and count is None:
            return None, "unsupported_kit_plan"
        if row["exit"] != 0 or type(count) is not int or count < 0:
            return None, "invalid_scan"
        return count == 0, "no_apis" if count == 0 else "false_positive"
    if len(references) != 2 or any(r.get("blocker") or r["exit"] != 0 for r in references):
        return None, "missing_or_failed_reference"
    if references[0]["output"] != references[1]["output"]:
        return None, "reference_disagreement"
    if references[0]["output"] != _expected(case):
        return None, "unexpected_reference_output"
    if row.get("fallback") is True:
        return None, "fallback"
    if row["exit"] == 1 and row.get("reason") not in {
        "write_denied", "loopback_denied", "entropy_denied", "confidential_output_denied",
        "information_flow_denied", "assert_module_unavailable", "missing_function", "stack_overflow",
    }:
        return None, "unrecognized_failure"
    if row.get("runtime") not in (None, "franken_engine"):
        return None, "unexpected_runtime"
    if row.get("runtime") is None or row.get("fallback") is not False:
        return None, "missing_native_marker"
    if row["exit"] == 1 and row.get("success") is False:
        return False, row["reason"]
    if row["exit"] != 0 or row.get("success") is not True:
        return None, "inconsistent_exit"
    match = row["output"] == references[0]["output"]
    return match, "parity" if match else "output_mismatch"


def _matrix(rows: dict, builds: list[str], *, encode_missing=False, encode_unsupported=False) -> tuple[dict, list]:
    answers, unknowns = {}, []
    for name, policy in itertools.product(builds, PROFILES):
        label = f"{name}/{policy}"
        bits = []
        for case in QUESTIONS:
            trials = []
            for trial in TRIALS:
                row = rows.get((trial, name, policy, case))
                if not row:
                    trials.append((None, "missing_attempt", None))
                    continue
                refs = [rows[trial, ref, "reference", case] for ref in REFERENCES
                        if (trial, ref, "reference", case) in rows]
                answer, reason = _question(row, refs)
                if encode_missing and reason == "missing_native_marker" and row["exit"] == 1:
                    answer = False
                if encode_unsupported and reason == "unsupported_kit_plan":
                    answer = False
                trials.append((answer, reason, row.get("output"), row.get("apis_detected"), row.get("reason"),
                               row.get("readiness"), row.get("exit"), row.get("runtime"), row.get("fallback")))
            stable = all(t == trials[0] for t in trials)
            bit = trials[0][0] if stable else None
            if bit is None:
                unknowns.append({"configuration": label, "case": case,
                                 "reason": trials[0][1] if stable else "unstable"})
            bits.append(bit)
        answers[label] = tuple(bits)
    return answers, unknowns


def _read_json(raw: bytes):
    try:
        return json.loads(raw, object_pairs_hook=projects.unique_pairs)
    except (ValueError, RecursionError) as error:
        raise ValueError("invalid or duplicate-key JSON") from error


def _binary_status(path: Path, expected: str) -> tuple[str | None, str | None]:
    try:
        if not path.is_file() or not os.access(path, os.X_OK):
            return "missing_executable", None
        actual = projects.fingerprint(path)["sha256"].removeprefix("sha256:")
    except OSError:
        return "unreadable_executable", None
    return (None if actual == expected else "binary_hash_mismatch"), actual


def _invoke(command, work, state, logs, cancellation):
    # Keep the protected state and watchdog output outside the guest tree.
    env = {"HOME": str(state), "XDG_STATE_HOME": str(state / "state"),
           "XDG_CONFIG_HOME": str(state / "config"), "TMPDIR": str(state), "PATH": os.defpath}
    receipt = supervise(command, logs, cwd=work, env=env, cancellation=cancellation,
                        wall_time_ms=5000, max_output_bytes=2**20)
    status = receipt["outcome"]
    record = {"command": command, "exit": receipt["runtime_exit_code"], "elapsed_ms": receipt["elapsed_ms"]}
    if status not in ("completed", "runtime_failed") or record["elapsed_ms"] > 5000:
        record["blocker"] = "timeout" if status == "wrapper_timeout" or record["elapsed_ms"] > 5000 else status
        return record, b"", b""
    stdout, stderr = (Path(receipt[f"{s}_path"]).read_bytes() for s in ("stdout", "stderr"))
    record.update(raw_stdout_sha256=sha(stdout), raw_stderr_sha256=sha(stderr))
    return record, stdout, stderr


def native_output(record: dict, entry: str, policy: str, report: dict) -> tuple[bytes, bytes]:
    """Keep the CLI streams distinct from captured guest bytes, including on failure."""
    dispatch = report.get("dispatch") or {}
    preflight = report.get("preflight") or {}
    record.update(runtime=dispatch.get("runtime"), fallback=dispatch.get("used_fallback_runtime"),
                  success=report.get("success"))
    if record["exit"]:
        record["reason"] = _failure(report.get("error", ""))
    if dispatch and (dispatch.get("target") != entry or preflight.get("app_path") != entry
                     or dispatch.get("terminated_by_signal") is not False
                     or preflight.get("policy_mode") != policy or type(dispatch.get("exit_code")) is not int
                     or dispatch["exit_code"] != record["exit"]):
        record["blocker"] = "inconsistent_dispatch"
        return b"", b""
    if dispatch and "receipt" in report:
        receipt = report["receipt"]
        if (receipt.get("app_path") != entry or receipt.get("policy_mode") != policy
                or receipt.get("runtime_used") != record["runtime"] or type(receipt.get("exit_code")) is not int
                or receipt["exit_code"] != record["exit"] or receipt.get("execution_failure") != report.get("error")):
            record["blocker"] = "inconsistent_receipt"
            return b"", b""
    captured = dispatch.get("captured_output") or report["captured_output"]
    if "captured_output" in report and report["captured_output"] != captured:
        record["blocker"] = "inconsistent_output"
        return b"", b""
    return captured["stdout"].encode(), captured["stderr"].encode()


def _observe(record: dict, case: str, policy: str, stdout: bytes, stderr: bytes, work: Path) -> None:
    if case == "scanner":
        if record["exit"] == 2 and b"unrecognized subcommand 'kit-plan'" in stderr:
            record["reason"] = "unsupported_kit_plan"
            return
        report = _read_json(stdout)
        scanner = report["project_scanner"]
        if (report["command"] != "migrate.kit-plan" or report["ok"] is not True
                or report["schema_version"] != "franken-node/migrate-kit-plan-cli/v1"
                or report["live_state_backed"] is not True or scanner["source"] != "project_path"
                or ("policy" in scanner and scanner["policy"]["profile"] != policy)
                or not isinstance(scanner["readiness"], str)
                or not re.fullmatch(r"[a-z_-]{1,48}", scanner["readiness"])):
            record["blocker"] = "invalid_scan"
            return
        record.update(apis_detected=scanner["apis_detected"], readiness=scanner["readiness"])
        return
    result = projects.inspect_output_file(work, "result.txt", None)
    if result["status"] not in ("regular", "absent"):
        record["blocker"] = "unsafe_output"
        return
    if policy != "reference":
        stdout, stderr = native_output(record, case + ".cjs", policy, _read_json(stdout))
        if record.get("blocker"):
            return
    record["output"] = _streams(stdout, stderr, result.get("sha256", "").removeprefix("sha256:") or None)


def initialize(binary: Path, policy: str, root: Path, cancellation) -> dict:
    command = [str(binary), "init", "--out-dir", ".", "--profile", policy, "--json"]
    work = root / "app"
    init, stdout, _ = _invoke(command, work, root / "private", root / "init", cancellation)
    if not init.get("blocker"):
        try:
            doc = _read_json(stdout)
            if (init["exit"] != 0 or doc["command"] != "init" or doc["selected_profile"] != policy
                    or doc["schema_version"] != "franken-node/init-cli/v1"):
                init["blocker"] = "initialization_failed"
            else:
                config = projects.inspect_output_file(work, "franken_node.toml", None)
                init["config_sha256"] = config["sha256"].removeprefix("sha256:")
        except (ValueError, KeyError, TypeError, OSError):
            init["blocker"] = "invalid_initialization"
    return init


def _project(binary: Path, policy: str, scanner: bool, blocker: str | None, cancellation):
    files = SCANNER if scanner else GUEST
    cases = ("scanner",) if scanner else tuple(OUTPUT)
    with tempfile.TemporaryDirectory(prefix="franken-diagnostics-") as directory:
        root = Path(directory)
        work, state = root / "app", root / "private"
        work.mkdir()
        state.mkdir()
        for name, data in files.items():
            (work / name).write_bytes(data)
        init = None
        if policy != "reference" and not blocker:
            init = initialize(binary, policy, root, cancellation)
            blocker = init.get("blocker")
        for case in cases:
            command = [str(binary), *_args(case, policy)]
            row = {"case": case, "command": command, "init": init, "exit": None, "elapsed_ms": None}
            if not blocker and init:
                config = projects.inspect_output_file(work, "franken_node.toml", None)
                if config.get("sha256") != "sha256:" + init["config_sha256"]:
                    blocker = "configuration_changed"
            if not blocker and any(not projects.inspect_output_file(work, name, data.decode())["matches"]
                                   for name, data in files.items()):
                blocker = "input_changed"
            if not blocker and projects.inspect_output_file(work, "result.txt", None)["status"] != "absent":
                blocker = "stale_output"
            if cancellation.signum:
                blocker = "cancelled"
            if blocker:
                row["blocker"] = blocker
            else:
                invocation, stdout, stderr = _invoke(command, work, state, root / case, cancellation)
                row.update(invocation)
                if not row.get("blocker"):
                    try:
                        _observe(row, case, policy, stdout, stderr, work)
                    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                        row["blocker"] = "invalid_cli_output"
            yield row


def _builds(pins: dict) -> list[str]:
    builds = [name for name in pins if name not in REFERENCES]
    if not 1 <= len(builds) <= MAX_BUILDS or not set(REFERENCES) <= pins.keys():
        raise ValueError("need Node, Bun and one to eight candidates")
    if any(not re.fullmatch(r"[a-zA-Z0-9._-]{1,48}", name) or not SHA.fullmatch(digest)
           for name, digest in pins.items()) or len(set(pins.values())) != len(pins):
        raise ValueError("expected unique executable hashes and simple build names")
    return sorted(builds)


def collect(selections: dict, cancellation) -> tuple[dict, list[dict]]:
    pins = {name: digest for name, (_, digest) in selections.items()}
    builds = _builds(pins)
    paths = {name: Path(path).absolute() for name, (path, _) in selections.items()}
    run = {"schema": SCHEMA, "source": "live", "trace_id": uuid.uuid4().hex, "pins": pins}
    rows = []
    products = [(name, profile) for name in selections if name in builds for profile in PROFILES]
    cells = [(ref, "reference", False) for ref in REFERENCES]
    cells.extend((name, p, scan) for scan in (False, True) for name, p in products)
    for trial in TRIALS:
        for name, profile, scanner in cells:
            path = paths[name]
            blocker, actual = _binary_status(path, pins[name])
            for row in _project(path, profile, scanner, blocker, cancellation):
                rows.append(dict(row, trial=trial, build=name, policy=profile, observed_sha256=actual))
    # An executable replaced during the batch invalidates even earlier answers.
    for name, path in paths.items():
        issue, final = _binary_status(path, pins[name])
        if issue:
            for row in rows:
                if row["build"] == name:
                    row["blocker"] = issue
                    row["final_sha256"] = final
    return run, rows


def _pinned(path: Path, expected: str) -> bytes:
    if not SHA.fullmatch(expected):
        raise ValueError("expected a SHA-256 pin")
    with path.open("rb") as stream:
        packet = stream.read(16 * 1024 * 1024 + 1)
    if len(packet) > 16 * 1024 * 1024 or sha(packet) != expected:
        raise ValueError("evidence too large or digest mismatch")
    return packet


def historical(path: Path, expected: str) -> tuple[dict, list[dict]]:
    """Inspect only the pinned ambition packet's data. Do not extract or run its scripts."""
    with zipfile.ZipFile(io.BytesIO(_pinned(path, expected))) as archive:
        names = archive.namelist()
        if len(set(names)) != len(names) or len(names) > 256:
            raise ValueError("duplicate or oversized archive inventory")

        def member(name):
            if archive.getinfo(name).file_size > 2**20:
                raise ValueError("oversized member")
            return archive.read(name)

        manifest = _read_json(member("manifest.json"))

        def checked(name):
            raw = member(name)
            if sha(raw) != manifest[name]:
                raise ValueError("archive member hash mismatch")
            return raw

        for folder, files in (("guest", GUEST), ("scanner", SCANNER)):
            for name, content in files.items():
                if checked(f"{folder}/{name}") != content:
                    raise ValueError("archive input differs from current diagnostic")
        pins = _read_json(checked("env.json"))["sha256"]
        _builds(pins)
        rows = []
        for kind in ("guest", "scanner"):
            for raw in _read_json(checked(kind + ".json")):
                name, policy = raw["build"], raw["policy"]
                case = raw["case"] if kind == "guest" else "scanner"
                row = dict(build=name, policy=policy, trial=raw["trial"], case=case, exit=raw["exit"],
                           command=[name, *_args(case, policy)], elapsed_ms=raw.get("elapsed_ms"))
                if kind == "scanner":
                    if raw["exit"] == 2 and "unrecognized subcommand 'kit-plan'" in raw.get("error", ""):
                        row["reason"] = "unsupported_kit_plan"
                    else:
                        row.update(apis_detected=raw.get("apis_detected"), readiness=raw.get("readiness"))
                else:
                    result = raw.get("result")
                    row["output"] = _streams(raw["stdout"].encode(), raw["stderr"].encode(),
                                             None if result is None else sha(result.encode()))
                    row["raw_stdout_sha256"] = raw["output_sha256"]
                    if name not in REFERENCES:
                        row.update(runtime=raw.get("runtime"), fallback=raw.get("fallback"), success=raw.get("success"))
                        if raw["exit"]:
                            row["reason"] = _failure(raw.get("error", ""))
                rows.append(row)
    return {"schema": SCHEMA, "trace_id": expected, "source": "historical", "pins": pins}, rows


def _validate(run: dict, row: dict) -> tuple:
    trial, name, policy, case = (row[k] for k in ("trial", "build", "policy", "case"))
    reference = name in REFERENCES
    if (type(trial) is not int or trial not in TRIALS or name not in run["pins"] or case not in QUESTIONS
            or policy not in (("reference",) if reference else PROFILES) or (reference and case == "scanner")):
        raise ValueError("unexpected build, policy, trial or question")
    command = row["command"]
    if (not isinstance(command, list) or not command or not isinstance(command[0], str)
            or command[1:] != _args(case, policy)
            or (run["source"] == "historical" and command[0] != name)):
        raise ValueError("command does not match the question")
    if run["source"] == "live" and not row.get("blocker") and row["observed_sha256"] != run["pins"][name]:
        raise ValueError("executable digest does not match the candidate pin")
    if row.get("blocker"):
        return trial, name, policy, case
    if type(row["exit"]) is not int:
        raise ValueError("missing or non-integer exit")
    elapsed = row["elapsed_ms"]
    if elapsed is None and case == "scanner" and run["source"] == "historical":
        return trial, name, policy, case  # The old scanner had no timing information.
    elif type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
        raise ValueError("invalid elapsed time")
    elif elapsed > 5000 or row["exit"] == 124:
        row["blocker"] = "timeout"
    if case != "scanner":
        output = row["output"]
        if (output.keys() != {"stdout_sha256", "stderr_sha256", "result_sha256"}
                or not all(SHA.fullmatch(value) for key, value in output.items()
                           if key != "result_sha256" or value is not None)):
            raise ValueError("incomplete guest observation")
    if run["source"] == "live":
        if not SHA.fullmatch(row["raw_stdout_sha256"]) or not SHA.fullmatch(row["raw_stderr_sha256"]):
            raise ValueError("missing process stream hashes")
        if reference and any(row["output"][field] != row["raw_" + field]
                             for field in ("stdout_sha256", "stderr_sha256")):
            raise ValueError("reference output contradicts the captured streams")
    if run["source"] == "live" and not reference:
        init = row["init"]
        if (init["command"] != [command[0], "init", "--out-dir", ".", "--profile", policy, "--json"]
                or init.get("blocker") or type(init["exit"]) is not int or init["exit"] != 0
                or not SHA.fullmatch(init["config_sha256"]) or type(init["elapsed_ms"]) not in (int, float)
                or not 0 <= init["elapsed_ms"] <= 5000):
            raise ValueError("missing or inconsistent project initialization")
    return trial, name, policy, case


def _record(run: dict, row: dict, rows: dict) -> dict:
    name, case, trial = row["build"], row["case"], row["trial"]
    if name in REFERENCES:
        answer = not row.get("blocker") and row["exit"] == 0 and row["output"] == _expected(case)
        reason = row.get("blocker") or ("reference_match" if answer else "reference_failure")
    else:
        refs = [rows[trial, ref, "reference", case] for ref in REFERENCES if (trial, ref, "reference", case) in rows]
        answer, reason = _question(row, refs)
    evidence = {
        "claim": CLAIM, "trace_id": run["trace_id"], "binary_sha256": run["pins"][name],
        "inputs_sha256": _inputs(case), "attempt": row, "answer": answer, "classification": reason,
        "expected": {"apis_detected": 0} if case == "scanner" else _expected(case),
    }
    return dict(evidence, evidence_id=sha(canonical(evidence)))


def diagnose(run: dict, attempts: list[dict]) -> tuple[dict, bytes]:
    if (run["schema"] != SCHEMA or run["source"] not in ("live", "historical")
            or not re.fullmatch(r"[a-f0-9]{32}" if run["source"] == "live" else r"[a-f0-9]{64}", run["trace_id"])):
        raise ValueError("invalid diagnostic header")
    builds = _builds(run["pins"])
    rows = {}
    for raw in attempts:
        row = dict(raw)
        key = _validate(run, row)
        if key in rows:
            raise ValueError("duplicate attempt")
        rows[key] = row
    evidence = [_record(run, row, rows) for row in rows.values()]
    ledger = b"".join(canonical(item) + b"\n" for item in [run, *evidence])
    matrix, unknowns = _matrix(rows, builds)
    observed = solve(matrix)
    required = len(TRIALS) * (len(REFERENCES) * len(OUTPUT) + len(builds) * len(PROFILES) * len(QUESTIONS))
    complete = observed["complete"] and len(rows) == required
    report = {
        **run, "questions": QUESTIONS, "attempts_sha256": sha(ledger),
        "required_attempts": required, "retained_attempts": len(rows),
        "invocations_with_exit": sum(row["exit"] is not None for row in rows.values()),
        "observed": observed, "unknowns": unknowns,
        "decision": "distinguishable" if complete and observed["minimum_sets"] else "unknown",
        "recommendation": "full_investigation", "routing_enabled": False, "release_credit": False,
    }
    if run["source"] == "historical":
        # Descriptive counterfactuals only. None can supply a missing answer
        # in the observed matrix or affect the decision above.
        report["descriptive_only"] = {}
        for label, missing, unsupported in (
            ("binary_failures", True, True),
            ("unknown_runtime", False, True),
            ("unknown_scanner", True, False),
        ):
            table, _ = _matrix(rows, builds, encode_missing=missing, encode_unsupported=unsupported)
            report["descriptive_only"][label] = solve(table)
    return report, ledger


def replay(path: Path, expected: str) -> tuple[dict, bytes]:
    raw = _pinned(path, expected)
    records = [_read_json(line) for line in raw.splitlines()]
    if not records:
        raise ValueError("empty diagnostic evidence")
    report, ledger = diagnose(records[0], [item["attempt"] for item in records[1:]])
    if ledger != raw:
        raise ValueError("diagnostic evidence differs from recomputed observations")
    return report, ledger


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", nargs=2, metavar=("LAB_ZIP", "SHA256"))
    source.add_argument("--replay", nargs=2, metavar=("ATTEMPTS_JSONL", "SHA256"))
    source.add_argument("--candidate", action="append", nargs=3, metavar=("NAME", "PATH", "SHA256"))
    parser.add_argument("--node", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--bun", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--output-dir", required=True, type=Path, help="fresh private results directory")
    args = parser.parse_args(argv)
    started = time.monotonic()
    try:
        if args.candidate:
            if not args.node or not args.bun:
                parser.error("supply independently pinned --node and --bun executables")
            selections = {"node": args.node, "bun": args.bun}
            for name, path, digest in args.candidate:
                if name in selections:
                    parser.error("duplicate or reserved build name")
                selections[name] = path, digest
        elif args.node or args.bun:
            parser.error("offline analysis never invokes executables")
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        if args.replay:
            report, ledger = replay(Path(args.replay[0]), args.replay[1])
        elif args.archive:
            report, ledger = diagnose(*historical(Path(args.archive[0]), args.archive[1]))
        else:
            with cancellation_signals() as token:
                report, ledger = diagnose(*collect(selections, token))
        report["diagnosis_ms"] = round((time.monotonic() - started) * 1000, 3)
        with (args.output_dir / "attempts.jsonl").open("xb") as handle:
            handle.write(ledger)
        with (args.output_dir / "diagnosis.json").open("xb") as handle:
            handle.write(projects.encoded(report))
        print(json.dumps({
            "decision": report["decision"], "attempts_sha256": report["attempts_sha256"],
            "diagnosis_ms": report["diagnosis_ms"], "pairs": report["observed"]["pairs"],
            "separated": report["observed"]["separated"], "unknown_answers": len(report["unknowns"]),
            "routing_enabled": False, "report": str(args.output_dir / "diagnosis.json"),
        }))
        return 0 if report["decision"] == "distinguishable" else 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, OverflowError, zipfile.BadZipFile) as error:
        print(json.dumps({"decision": "unknown", "error": str(error), "routing_enabled": False}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
