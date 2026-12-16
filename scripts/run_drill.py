#!/usr/bin/env python3
"""Exercise operator runbooks against the installed CLI in isolated staging projects."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scripts.lib.test_logger import configure_test_logging  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK_DIR = ROOT / "fixtures" / "runbooks"

REQUIRED_PHASES = ["containment", "investigation", "repair", "verification", "rollback"]
SCHEMA = "franken-node/operator-drill/v2"
RUN = ("run", "app.js", "--runtime", "franken-engine", "--capture-replay", "--frozen-modules")
OPERATOR = ("--operator-id", "staging-operator")
LOG = logging.getLogger("run_drill")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_runbook(runbook_id: str) -> dict:
    for candidate in sorted(RUNBOOK_DIR.glob("rb_*.json")):
        try:
            with candidate.open(encoding="utf-8") as source:
                payload = json.load(source)
        except json.JSONDecodeError as error:
            raise ValueError(f"{candidate.name} is invalid at line {error.lineno}") from error
        if not isinstance(payload, dict):
            raise ValueError(f"{candidate.name} must contain a runbook object")
        if payload.get("runbook_id") == runbook_id:
            payload["_path"] = str(candidate.relative_to(ROOT))
            return payload
    raise FileNotFoundError(f"runbook_id not found: {runbook_id}")


class Project:
    """Keep signing material, operator state, guest files and fleet actions local to a drill."""

    def __init__(self, binary, root, name="controller", dependencies=()):
        self.binary = binary
        self.root = root
        self.path = root / name
        self.path.mkdir(mode=0o700)
        home = root / f"{name}-home"
        home.mkdir(mode=0o700)
        # In particular, never inherit a fleet URL, key, environment profile,
        # user config, or proof worker executor from the operator.
        self.env = {
            "PATH": os.defpath, "HOME": str(home), "TMPDIR": str(root),
            "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_CACHE_HOME": str(home / "cache"),
            "FRANKEN_NODE_FLEET_STATE_DIR": str(root / "fleet"),
            "FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS": "15",
        }
        (self.path / "app.js").write_text('console.log("drill-verified");\n', encoding="utf-8")
        if dependencies:
            (self.path / "package.json").write_text(json.dumps({
                "name": name, "version": "1.0.0",
                "dependencies": dict.fromkeys(dependencies, "1.0.0"),
            }), encoding="utf-8")
        self.cli("init", "--profile", "balanced", "--out-dir", ".")
        if dependencies and self.cli("trust", "scan")["created_cards"] != len(dependencies):
            raise ValueError("incomplete staging registry")

    def cli(self, *args, exit_code=0):
        result = subprocess.run(
            [self.binary, *args, "--json"], cwd=self.path, env=self.env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        )
        if result.returncode != exit_code:
            raise ValueError(f"{args[:2]} exited {result.returncode}, expected {exit_code}")
        try:
            report = json.loads(result.stdout)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError(f"{args[:2]} did not return valid JSON") from error
        if not isinstance(report, dict):
            raise ValueError(f"{args[:2]} returned a non-object report")
        return report

    def hold(self, reason, data, *details):
        self.cli("safe-mode", "enter", *OPERATOR, "--reason", reason,
                 "--trust-state-hash", hashlib.sha256(data).hexdigest(), *details)
        blocked = self.cli(*RUN, exit_code=1)
        return (self.cli("safe-mode", "status")["status"]["safe_mode_active"] is True
                and "blocked by active safe mode" in blocked["error"])

    def resume(self):
        refusal = self.cli("safe-mode", "exit", *OPERATOR, "--confirm", exit_code=1)
        if "exit precondition failed" not in refusal["error"]:
            raise ValueError("incomplete exit did not fail its preconditions")
        self.cli("safe-mode", "exit", *OPERATOR, "--confirm", "--trust-state-consistent",
                 "--no-unresolved-incidents", "--evidence-ledger-intact")
        return self.cli(*RUN)["dispatch"]["captured_output"]["stdout"]


def _integrity(binary, root, *, receipt):
    p = Project(binary, root)
    run = p.cli(*RUN)
    rid = run["receipt"]["receipt_id"]
    directory = "execution-receipts" if receipt else "run-ledgers"
    record, = (p.path / ".franken-node/state" / directory).glob(f"*/{rid}.json")
    original = record.read_bytes()
    try:
        divergent = json.loads(original)
    except json.JSONDecodeError as error:
        raise ValueError(f"unreadable staging {directory} record before injection") from error
    if receipt:
        divergent["receipt_hash"] = "0" * 64
        expected = "does not match the authenticated complete receipt snapshot"
    else:
        divergent["policy_mode"] = "strict"
        expected = "policy_mode does not match"
    record.rename(root / "backup")
    record.write_text(json.dumps(divergent), encoding="utf-8")
    capture = ("incident", "capture", "--from-run", rid)
    error = p.cli(*capture, exit_code=1)["error"]
    yield {"authentication_failed": "failed authentication" in error,
           "new_runs_blocked": p.hold("trust-corruption", original, "--inconsistency", directory)}
    yield {"divergence_identified": expected in error, "changed": record.read_bytes() != original}
    record.rename(root / "divergent")
    shutil.copyfile(root / "backup", record)
    repaired = p.cli(*capture)
    yield {"snapshot_restored": record.read_bytes() == original, "binding": repaired["verification"]["receipt_binding"]}
    yield {"signature": repaired["verification"]["signature"], "chain": repaired["verification"]["chain"],
           "resumed": p.resume()}
    # A bad resync must fail too. Recover independently from the retained copy.
    record.rename(root / "repaired")
    shutil.copyfile(root / "divergent", record)
    rejected = p.cli(*capture, exit_code=1)
    record.rename(root / "rejected")
    shutil.copyfile(root / "backup", record)
    yield {"bad_resync_rejected": expected in rejected["error"],
           "backup_chain": p.cli(*capture)["verification"]["chain"]}


def _revocations(binary, root):
    names = [f"subject-{i}" for i in range(200)]
    p = Project(binary, root, dependencies=[*names, "control"])
    yield {"new_runs_blocked": p.hold("explicit-flag", b"revocation-burst")}
    registry = ("trust", "list")
    yield {"initially_active": sum(card["revocation_status"]["status"] == "active"
                                   for card in p.cli(*registry)["cards"])}
    # Stage bounded batches. This exercises the operator procedure, not a
    # claim that the product independently enforces a global rate limit.
    batches = []
    for index, name in enumerate(names, 1):
        card = p.cli("trust", "revoke", f"npm:{name}")
        if (card["extension"]["extension_id"] != f"npm:{name}"
                or card["revocation_status"]["status"] != "revoked"):
            raise ValueError(f"revocation did not take effect for {name}")
        if index % 50 == 0:
            count = sum(card["revocation_status"]["status"] == "revoked" for card in p.cli(*registry)["cards"])
            if count != index:
                raise ValueError(f"staging revocation count diverged after {index} requests")
            batches.append(count)
    yield {"batch_totals": batches}
    p.cli("trust", "quarantine", "--artifact", "npm:control")
    blocked = p.cli("trust", "list")["cards"]
    yield {"controlled_hold": any(card["extension"]["extension_id"] == "npm:control"
                                  and card["active_quarantine"] for card in blocked)}
    release = p.cli("trust", "release", "--artifact", "npm:control", *OPERATOR, "--reason", "false-positive")
    states = {c["extension"]["extension_id"]: c["revocation_status"]["status"]
              for c in p.cli(*registry)["cards"]}
    yield {"released": release["released_local_quarantines"], "control": states["npm:control"],
           "preserved": sum(states[f"npm:{name}"] == "revoked" for name in names)}


def _fleet(binary, root):
    p = Project(binary, root, dependencies=["subject"])
    nodes = [Project(binary, root, f"node-{i}", ["subject"]) for i in range(3)]

    def poll():
        for node in nodes:
            result = node.cli("fleet", "agent", "--node-id", node.path.name, "--zone", "staging", "--once")
            if result["node_health"] != "healthy" or result["transport"] != "file":
                raise ValueError("staging agent failed to reconcile")
        return p.cli("fleet", "status")["status"]

    poll()
    quarantine = ("trust", "quarantine", "--artifact", "npm:subject")
    incident = p.cli(*quarantine)["fleet_incident_id"]
    yield {"active": poll()["active_quarantines"]}
    status = p.cli("fleet", "status")
    yield {"incident_matched": status["active_incidents"][0]["incident_id"] == incident,
           "converged": status["status"]["pending_convergences"][0]["converged_nodes"]}
    with ThreadPoolExecutor(max_workers=1) as pool:
        release = pool.submit(p.cli, "fleet", "release", "--incident", incident)
        while not release.done():
            poll()
    yield {"active": release.result()["status"]["active_quarantines"]}
    status = poll()
    yield {"healthy": status["healthy_nodes"], "active": status["active_quarantines"]}
    p.cli("trust", "release", "--artifact", "npm:subject", *OPERATOR, "--reason", "remediated")
    p.cli(*quarantine)
    yield {"requarantined": poll()["active_quarantines"]}


def _epoch(binary, root):
    p = Project(binary, root)
    epoch = ("runtime", "epoch", "--local-epoch", "18", "--peer-epoch")
    mismatch = p.cli(*epoch, "19")
    yield {"verdict": mismatch["verdict"], "new_runs_blocked": p.hold(
        "epoch-mismatch", b"18", "--local-epoch", "18", "--peer-epoch", "19")}
    yield {"delta": mismatch["epoch_delta"], "live_node": mismatch["live_node"]}
    yield {"retry": p.cli("runtime", "epoch", "--local-epoch", "19", "--peer-epoch", "19")["verdict"]}
    yield {"resumed": p.resume()}
    yield {"previous_epoch": p.cli(*epoch, "18")["verdict"]}


def _proofs(binary, root):
    p = Project(binary, root)
    for down, path in [(True, "outage.json"), (False, "drained.json")]:
        (p.path / path).write_text(json.dumps({
            "rch_workers": [{"worker_id": "staging", "reachable": not down,
                             "mode": "unavailable" if down else "remote",
                             "required_toolchains": ["stable"], "observed_toolchains": [] if down else ["stable"]}],
            "proof_statuses": [{
                "schema_version": "franken-node/validation-broker/status/v1",
                "bead_id": "bd-nr4", "thread_id": "bd-nr4", "request_id": "r1", "queue_id": "q1",
                "status": "queued" if down else "passed", "proof_source": "broker_queue",
                "queue_state": "queued" if down else "completed", "deduplicated": False,
                "queue_depth": int(down), "observed_at": _now(),
            }],
        }), encoding="utf-8")
    queue = ("proofs", "queue", "status", "--input")
    start = p.cli(*queue, "outage.json")
    yield {"status": start["status"], "queued": start["proof_counts"]["queued"]}
    restart = ("proofs", "workers", "restart", "--worker-id", "staging", *OPERATOR,
               "--reason", "outage", "--confirm", "--operator-role")
    refusal = p.cli(*restart, "reader", "--input", "outage.json", exit_code=1)
    yield {"degraded": start["summary"]["degraded_workers"], "refusal": refusal["reason_code"]}
    request = p.cli(*restart, "pipeline_admin", "--input", "outage.json")
    yield {"decision": request["decision"], "workers": request["selected_workers"],
           "executed": request["restart_executed"]}
    end = p.cli(*queue, "drained.json")
    yield {"status": end["status"], "passed": end["proof_counts"]["passed"], "depth": end["summary"]["queue_depth"]}
    yield {"refusal": p.cli(*restart, "pipeline_admin", "--input", "drained.json", exit_code=1)["reason_code"]}


SCENARIOS = {
    "RB-001": (lambda b, r: _integrity(b, r, receipt=True), "Receipt hash corruption and operator safe mode"),
    "RB-002": (_revocations, "Staged revocations and selective local hold release"),
    "RB-003": (_fleet, "Three file-transport agents and operator quarantine"),
    "RB-004": (_epoch, "Integer epoch simulation and operator safe mode"),
    "RB-005": (lambda b, r: _integrity(b, r, receipt=False), "Conflicting signed ledger copy and snapshot restore"),
    "RB-006": (_proofs, "Broker snapshots and restart requests without execution"),
}
_INTEGRITY = [
    {"authentication_failed": True, "new_runs_blocked": True},
    {"divergence_identified": True, "changed": True},
    {"snapshot_restored": True, "binding": "authenticated"},
    {"signature": "valid", "chain": "valid", "resumed": "drill-verified\n"},
    {"bad_resync_rejected": True, "backup_chain": "valid"},
]
EXPECTED = {
    "RB-001": _INTEGRITY,
    "RB-002": [
        {"new_runs_blocked": True}, {"initially_active": 201}, {"batch_totals": [50, 100, 150, 200]},
        {"controlled_hold": True}, {"released": 1, "control": "active", "preserved": 200},
    ],
    "RB-003": [
        {"active": 1}, {"incident_matched": True, "converged": 3},
        {"active": 0}, {"healthy": 3, "active": 0}, {"requarantined": 1},
    ],
    "RB-004": [
        {"verdict": "mismatch", "new_runs_blocked": True}, {"delta": 1, "live_node": False},
        {"retry": "matched"}, {"resumed": "drill-verified\n"}, {"previous_epoch": "matched"},
    ],
    "RB-005": _INTEGRITY,
    "RB-006": [
        {"status": "degraded", "queued": 1},
        {"degraded": 1, "refusal": "ERR_PROOF_RESTART_PERMISSION_DENIED"},
        {"decision": "accepted", "workers": ["staging"], "executed": False},
        {"status": "healthy", "passed": 1, "depth": 0},
        {"refusal": "ERR_PROOF_RESTART_WORKER_NOT_DEGRADED"},
    ],
}


def agrees(actual, expected):
    # Boolean false must not satisfy a zero count, or vice versa.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def execute_drill(runbook, binary, digest):
    rid = runbook["runbook_id"]
    exercise, scope = SCENARIOS[rid]
    trace = str(uuid.uuid4())
    report = {
        "schema_version": SCHEMA, "trace_id": trace, "runbook_id": rid,
        "runbook_sha256": hashlib.sha256((ROOT / runbook["_path"]).read_bytes()).hexdigest(),
        "binary_sha256": digest, "scope": scope, "status": "FAIL",
        "started_at": _now(), "events": [],
    }
    try:
        with tempfile.TemporaryDirectory(prefix="franken-drill-") as directory:
            results = exercise(binary, Path(directory).resolve())
            for phase, observed, expected in zip(REQUIRED_PHASES, results, EXPECTED[rid], strict=True):
                if not runbook["steps"].get(phase):
                    raise ValueError(f"missing {phase} instructions")
                passed = agrees(observed, expected)
                report["events"].append({"phase": phase, "observed": observed, "passed": passed})
                LOG.info("%s %s %s passed=%s", trace, rid, phase, passed)
                if not passed:
                    raise ValueError(f"unexpected {phase} observations")
        report["status"] = "PASS"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    report["completed_at"] = _now()
    return report


def self_test(binary, digest) -> tuple[bool, list[dict]]:
    report = execute_drill(load_runbook("RB-001"), binary, digest)
    checks = [
        {"check": "self: status", "pass": report.get("status") == "PASS"},
        {"check": "self: phases", "pass": [e["phase"] for e in report["events"]] == REQUIRED_PHASES},
        {"check": "self: steps_executed", "pass": sum(e["passed"] for e in report["events"]) == 5},
    ]
    return all(item["pass"] for item in checks), checks


def main() -> int:
    logger = configure_test_logging("run_drill")
    logger.info("starting run_drill", extra={"argv": sys.argv[1:]})
    parser = argparse.ArgumentParser(description=__doc__)
    task = parser.add_mutually_exclusive_group(required=True)
    task.add_argument("--runbook-id", choices=SCENARIOS)
    task.add_argument("--all", action="store_true", help="Exercise all six scenarios")
    task.add_argument("--self-test", action="store_true", help="Run harness self-test")
    parser.add_argument("--bin", default=os.environ.get("FRANKEN_NODE_BIN", "franken-node"))
    parser.add_argument("--output", help="Optional output JSON path")
    parser.add_argument("--json", action="store_true", help="Print JSON report")
    args = parser.parse_args()
    found = shutil.which(args.bin)
    if not found:
        parser.error("provide a real executable via --bin or FRANKEN_NODE_BIN")
    binary = Path(found).resolve(strict=True)
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()

    if args.self_test:
        ok, checks = self_test(binary, digest)
        payload = {
            "self_test_passed": ok,
            "checks_total": len(checks),
            "checks_passing": sum(1 for c in checks if c["pass"]),
            "checks_failing": sum(1 for c in checks if not c["pass"]),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("PASS" if ok else "FAIL")
            for check in checks:
                status = "PASS" if check["pass"] else "FAIL"
                print(f"[{status}] {check['check']}")
        return 0 if ok else 1

    ids = SCENARIOS if args.all else [args.runbook_id]
    try:
        results = [execute_drill(load_runbook(rid), binary, digest) for rid in ids]
    except (OSError, ValueError) as error:
        parser.error(str(error))
    report = {"drills": results} if args.all else results[0]

    if args.output:
        out_path = Path(args.output)
        if not out_path.is_absolute():
            out_path = ROOT / out_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for result in results:
            print(f"{result['status']} {result['runbook_id']} {result.get('error', '')}".rstrip())

    return 0 if all(row["status"] == "PASS" for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
