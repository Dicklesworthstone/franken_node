"""Bounded recovery schedules and live CLI projections for bd-reality-20260923-26n9r.153.

python3 tests/e2e/recovery_attempts.py --bin target/debug/franken-node --output-dir NEW
Add --advice for the live recovery preflight and digest binding checks (.142).
Only export attempts.jsonl and model.json. The private fixture tree contains keys.
The explorer models one intent. An explicit new run starts a different operation.
"""
import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
from threading import Barrier, Lock
import time
from typing import NamedTuple


class State(NamedTuple):
    # The first two fields are independent durable attempt IDs for one operation.
    a: str = "unused"
    b: str = "unused"
    intent: bool = False
    restarted: bool = False
    unresolved_at_restart: str = ""
    rotated: bool = False
    expired: bool = False
    cancelled: bool = False
    held: bool = False
    inbox: str = ""  # volatile delivery, distinct from a persisted acknowledgement


HIDDEN = {"queued", "dropped", "applied"}
WRITTEN = {"applied", "acked", "observed", "both", "verified"}
FREE = {"unused", "proved_empty"}
BLOCKERS = ("rotated", "expired", "cancelled", "held")
MUTANTS = {
    "double_reserve": "single_use",
    "retry_silence": "unresolved_prior_attempt",
    "skip_rotated": "rotated",
    "skip_expired": "expired",
    "skip_cancelled": "cancelled",
    "skip_held": "held",
    "accept_stale": "stale_ack",
    "repeat_ack": "duplicate_ack",
    "accept_other": "wrong_intent",
    "lose_request": "lost_on_restart",
    "ignore_late": "lost_late_append",
    "trust_ack": "unverified_success",
}


def projection(s):
    # Only the provider knows if an unacknowledged call will still take effect.
    return tuple("unknown" if phase in HIDDEN else phase for phase in s[:2])


def decision(s):
    view = projection(s)
    if not s.intent:
        return "await_intent"
    if "verified" in view:
        return "complete"
    if any(p in {"unknown", "acked", "observed", "both"} for p in view):
        return "hold_and_reconcile"
    if any(getattr(s, guard) for guard in BLOCKERS):
        return "blocked"
    if "reserved" in view:
        return "admit_reserved"
    return "reserve" if "unused" in view else "attempts_exhausted"


def transitions(s, mutant):
    if not s.intent:
        yield "intent", s._replace(intent=True)
        return
    for guard in BLOCKERS:
        if not getattr(s, guard):
            yield guard, s._replace(**{guard: True})
    if not s.restarted:
        unresolved = next((name for name in ("a", "b") if getattr(s, name) in HIDDEN), "")
        resumed = s._replace(restarted=True, unresolved_at_restart=unresolved, inbox="")
        if mutant == "lose_request" and s.a == "queued":
            resumed = resumed._replace(a="unused")
        yield "restart", resumed

    live = not any(getattr(s, g) for g in BLOCKERS)
    for name, other in (("a", "b"), ("b", "a")):
        phase = getattr(s, name)
        peer = getattr(s, other)

        def step(action, target, **extra):
            return name + "." + action, s._replace(**{name: target}, **extra)

        if phase == "unused" and live:
            reusable = peer in FREE or mutant == "double_reserve"
            if mutant == "retry_silence" and s.unresolved_at_restart == other and peer in HIDDEN:
                reusable = True
            if reusable:
                yield step("reserve", "reserved")
        if phase == "reserved":
            if not any(getattr(s, g) and mutant != "skip_" + g for g in BLOCKERS):
                yield step("admit", "queued")
            # Authenticated failure before dispatch, no outstanding provider call.
            yield step("prove_not_dispatched", "proved_empty")
        if phase == "queued":
            # Neither a local hold nor process loss retracts an admitted call.
            ignored = mutant == "ignore_late" and s.held and s.unresolved_at_restart == name
            yield step("append", "dropped" if ignored else "applied")
            yield step("provider_drop", "dropped")
        if phase == "dropped":
            yield step("authenticate_empty", "proved_empty")
        if phase in {"applied", "acked"}:
            yield step("observe", "both" if phase == "acked" else "observed")
        if phase in {"applied", "observed"}:
            yield step("deliver_ack", phase, inbox=name)
            if s.inbox == name and not s.rotated:
                yield step("persist_ack", "both" if phase == "observed" else "acked", inbox="")
            if s.rotated and s.inbox == name:
                yield step("stale_ack", "acked" if mutant == "accept_stale" else phase, inbox="")
        if phase in {"acked", "both", "verified"}:
            yield step("duplicate_ack", "verified" if mutant == "repeat_ack" else phase)
        if phase in {"observed", "both"} or (phase == "acked" and mutant == "trust_ack"):
            # Independent verification of the signed postcondition can resolve a lost ACK.
            yield step("verify", "verified", inbox="")
        if phase in HIDDEN:
            yield step("foreign_ack", "acked" if mutant == "accept_other" else phase)


def violation(s, event, t):
    """Check history and provider facts independently of the admission predicate."""
    if event == "restart" and s[:2] != t[:2]:
        return "lost_on_restart"
    if event.endswith(".append") and getattr(t, event[0]) != "applied":
        return "lost_late_append"
    if event.endswith((".admit", ".reserve")):
        for guard in BLOCKERS:
            if getattr(s, guard):
                return guard
        peer = s.b if event.startswith("a.") else s.a
        if peer in HIDDEN:
            return "unresolved_prior_attempt"
        if peer not in FREE:
            return "single_use"
    if event.endswith(".foreign_ack") and s != t:
        return "wrong_intent"
    if event.endswith(".duplicate_ack") and s != t:
        return "duplicate_ack"
    if event.endswith(".stale_ack") and s[:2] != t[:2]:
        return "stale_ack"
    if sum(p in WRITTEN for p in t[:2]) > 1:
        return "duplicate_append"
    for old, new in zip(s[:2], t[:2]):
        if old in WRITTEN and new not in WRITTEN:
            return "forgot_effect"
        if new == "verified" and old not in ("observed", "both", "verified"):
            return "unverified_success"
        if old == "queued" and new not in ("queued", "applied", "dropped"):
            return "lost_provider_call"
        if new == "proved_empty" and old not in ("reserved", "dropped", "proved_empty"):
            return "unproved_empty"
    if any(p in HIDDEN for p in t[:2]) and decision(t) != "hold_and_reconcile":
        return "unsafe_silence"
    return None


def path_to(parents, state):
    events = []
    while parents[state]:
        state, event = parents[state]
        events.append(event)
    return events[::-1]


def explore(mutant, limit, deadline):
    initial = State()
    parents = {initial: None}
    todo = deque([initial])
    counts = Counter()
    edges = 0
    while todo:
        s = todo[0]
        counts[decision(s)] += 1
        for event, t in transitions(s, mutant):
            if time.monotonic() >= deadline or (t not in parents and len(parents) >= limit):
                # Include the partially expanded state so the current edge is replayable.
                return dict(status="incomplete", states=len(parents), edges=edges,
                            frontier=list(todo), next_edge=[event, t], trace=path_to(parents, s))
            edges += 1
            problem = violation(s, event, t)
            if problem:
                return dict(status="counterexample", states=len(parents), edges=edges,
                            violation=problem, trace=path_to(parents, s) + [event], final=t)
            if t not in parents:
                parents[t] = s, event
                todo.append(t)
        todo.popleft()
    return dict(status="exhausted", states=len(parents), edges=edges, decisions=counts)


PREFIX = "intent a.reserve a.admit "
WITNESSES = {
    "drop": (PREFIX + "restart held a.provider_drop", "hold_and_reconcile"),
    "lost": (PREFIX + "a.append restart held", "hold_and_reconcile"),
    "late": (PREFIX + "restart held a.append", "hold_and_reconcile"),
    "unavailable": (PREFIX + "restart held", "hold_and_reconcile"),
    "empty_then_progress": (PREFIX + "restart a.provider_drop a.authenticate_empty "
                            "b.reserve b.admit b.append b.observe b.verify", "complete"),
    "delayed_ack": (PREFIX + "a.append a.deliver_ack restart a.deliver_ack a.persist_ack "
                     "a.duplicate_ack a.observe a.verify", "complete"),
    "observe_after_restart": (PREFIX + "a.append restart a.observe a.verify", "complete"),
    "late_after_cancel": (PREFIX + "cancelled restart held a.append", "hold_and_reconcile"),
}


def model(limit, seconds):
    deadline = time.monotonic() + seconds
    base = explore(None, limit, deadline)
    result = dict(status="incomplete", limit=limit, seconds=seconds, fields=State._fields,
                  reference=base, mutants={}, witnesses={})
    if base["status"] != "exhausted":
        return result
    for mutant, expected in MUTANTS.items():
        run = explore(mutant, limit, deadline)
        result["mutants"][mutant] = run
        if run.get("violation") != expected:
            return result
        state = State()
        for event in run["trace"]:
            state = dict(transitions(state, mutant))[event]
        if state != run["final"]:
            raise ValueError("counterexample does not replay")
    for name, (trace, expected) in WITNESSES.items():
        state = State()
        for event in trace.split():
            state = dict(transitions(state, None))[event]
        result["witnesses"][name] = dict(trace=trace.split(), final=state, decision=decision(state))
        if decision(state) != expected:
            return result
    result["status"] = "complete"
    return result


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def file_digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class Failed(Exception):
    """Only fixed, non-sensitive reasons are included in exported rows."""


def require(condition, reason):
    if not condition:
        raise Failed(reason)


class Trial:
    def __init__(self, base, trace, binary, timeout, log):
        self.trace, self.binary, self.timeout, self.log = trace, binary, timeout, log
        self.root = base / trace
        self.root.mkdir(mode=0o700)
        self.env = dict(PATH=os.defpath, HOME=str(self.root), LANG="C", HOSTNAME="test-publisher",
                        FRANKEN_NODE_BUILDER_ID="test-publisher",
                        XDG_STATE_HOME=str(self.root / "state"),
                        XDG_CONFIG_HOME=str(self.root / "config"),
                        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.inputs = {"script": file_digest(Path(__file__))}
        self.pin = file_digest(binary) if binary.is_file() else None
        self.git = shutil.which("git", path=self.env["PATH"])
        self.git_pin = file_digest(Path(self.git)) if self.git else None
        self.index = 0
        self.lock = Lock()

    def track(self, *files):
        for path in files:
            self.inputs[str(path.relative_to(self.root))] = file_digest(path)

    def call(self, cwd, args, expected, check=None, interrupt=None, exit_code=0, text=False):
        """Keep exit, input pins and failure evidence even if the command produced no JSON."""
        with self.lock:
            self.index += 1
            number = self.index
        git = args[0] == "git"
        cmd = [self.git or "git", *args[1:]] if git else [str(self.binary), *args]
        if not git and not text:
            cmd.append("--json")
        pretty = [str(x).replace(str(self.root), "$FIXTURE").replace(str(self.binary), "$BIN")
                  for x in cmd]
        advice = self.trace in ("safe-mode", "parser", "pinned")
        row = dict(claim_id="bd-reality-20260923-26n9r." + ("142" if advice else "153"),
                   trace_id=self.trace, evidence_id=f"{self.trace}-{number}",
                   policy_id="franken-node/recovery-preflight/v1" if advice else "authenticated-recovery-v1",
                   argv=pretty, cwd=str(cwd.relative_to(self.root)), binary_sha256=self.pin,
                   executable_sha256=self.git_pin if git else self.pin,
                   inputs_sha256=dict(self.inputs), expected=expected, observed="missing",
                   reason="missing executable", exit=None, passed=False)
        start = time.monotonic()
        child = None
        try:
            child = subprocess.Popen(cmd, cwd=cwd, env=self.env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if interrupt:
                interrupt(child, row, start + self.timeout)
            out, err = child.communicate(timeout=max(0, self.timeout - (time.monotonic() - start)))
            row.update(exit=child.returncode, stdout_sha256=digest(out), stderr_sha256=digest(err),
                       observed="exited")
            require(child.returncode == (-signal.SIGKILL if interrupt else exit_code), "unexpected exit")
            value = None
            if text:
                value = (out + err).decode()
            elif not git and not interrupt:
                value = json.loads(out)
                require(isinstance(value, dict), "expected JSON object")
            if check:
                check(value, row)
            outcome = "interrupted" if interrupt else "refused" if exit_code else "ok"
            row.update(passed=True, reason="matched", observed=outcome)
            return value
        except (subprocess.TimeoutExpired, TimeoutError):
            row.update(reason="deadline", observed="timeout")
            raise Failed("deadline") from None
        except Failed as exc:
            row.update(reason=str(exc), observed="mismatch")
            raise
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
            row.update(reason=type(exc).__name__, observed="missing" if child is None else "invalid")
            raise Failed(type(exc).__name__) from None
        finally:
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            if child is not None:
                row["exit"] = child.returncode
            row["elapsed_ms"] = round(1000 * (time.monotonic() - start), 3)
            with self.lock:
                print(json.dumps(row, sort_keys=True), file=self.log, flush=True)

    def init(self, cwd, config):
        policy = cwd / "bootstrap.toml"
        policy.write_text(config)
        self.track(policy)
        self.call(cwd, ["init", "--config", policy.name, "--out-dir", "."], "initialize policy")
        self.track(cwd / "franken_node.toml")


def append(sink):
    with sink.open("ab") as f:
        f.write(b"x")
        f.flush()
        os.fsync(f.fileno())


def interrupted(trial):
    """An HTTP request survives local process loss without any reply from the sink."""
    guest = trial.root / "guest"
    guest.mkdir()
    sink = trial.root / "sink"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        entry = guest / "app.js"
        entry.write_text(f"require('http').get('http://127.0.0.1:{port}/append', "
                         "(res) => { console.log(res.body); });\n")
        trial.track(entry)
        trial.init(guest, 'profile="legacy-risky"\n[[security.network_policy.allowlist]]\n'
                         f'host="127.0.0.1"\nport={port}\nreason="private test sink"\n')

        def cut(child, row, deadline):
            def remaining():
                seconds = deadline - time.monotonic()
                if seconds <= 0:
                    raise TimeoutError
                return seconds

            listener.settimeout(remaining())
            with listener.accept()[0] as stream:
                stream.settimeout(remaining())
                request = stream.makefile("rb")
                with request:
                    data = request.read(4096)  # guest half-closes the request before waiting
                require(data.startswith(b"GET /append HTTP/1.1\r\n") and data.endswith(b"\r\n\r\n"),
                        "unexpected request")
                row["request_sha256"] = digest(data)
                if trial.trace == "lost":
                    append(sink)
                # Signal only the supervisor we just launched, after admission, before any reply.
                require(child.poll() is None, "supervisor exited before interruption")
                child.kill()
                child.wait(timeout=remaining())

        trial.call(guest, ["run", entry.name, "--frozen-modules"], "interrupt before response",
                   interrupt=cut)
        first = None
        for read in range(2):
            if read and trial.trace == "late":
                append(sink)
            expected_count = int(trial.trace == "lost" or (read and trial.trace == "late"))

            def inspect(report, row):
                nonlocal first
                require(report["scope"] == "authenticated_local_supervisor_observation"
                        and report["source_errors"] == [] and len(report["records"]) == 1,
                        "missing or ambiguous evidence")
                record = report["records"][0]
                journal = record["durable_journal"]
                identity = [record["admission"]["session_nonce"], journal["head_record_sha256"]]
                if first is None:
                    first = json.dumps(identity).encode()
                payload = sink.read_bytes() if sink.exists() else b""
                row.update(status=record["status"], admitted=journal["admitted_provider_calls"],
                           returned=journal["returned_provider_calls"],
                           indeterminate=journal["indeterminate_provider_calls"],
                           identity_sha256=digest(json.dumps(identity).encode()),
                           append_bytes=len(payload))
                require(payload == b"x" * expected_count, "wrong external effect count")
                require(all(identity) and hmac.compare_digest(first, json.dumps(identity).encode()),
                        "changed session or journal")
                require(record["status"] == "pending_liveness_unknown" and record["outcome"] is None
                        and row["admitted"] == 1 and row["returned"] == 0 and row["indeterminate"] == 1
                        and report["quiescence_certified"] is False
                        and report["replay_certified"] is False,
                        "missing response must remain indeterminate")
                listener.setblocking(False)
                try:
                    extra, _ = listener.accept()
                except BlockingIOError:
                    return
                extra.close()
                raise Failed("unexpected second request")

            trial.call(guest, ["incident", "sessions"], f"pending with {expected_count} append", inspect)


def snapshot(root):
    return {str(p.relative_to(root)): (file_digest(p), p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


def inspect_advice(trial, project, action, reason, pending_digest=None):
    before = snapshot(project / ".franken-node")
    args = ["doctor", "expected-loss-actions", "--operator", "ops-1", "--top-k", "10"]

    def inspect(value, row):
        row["unchanged"] = before == snapshot(project / ".franken-node")
        require(row["unchanged"], "inspection changed project state")
        if isinstance(value, str):
            row["unsupported_rollback"] = "deploy rollback" in value
            require(not row["unsupported_rollback"] and reason in value, "wrong human advice")
            return
        recs = value["response"]["recommendations"]
        rec = next((r for r in recs if r["action_id"] == action), None)
        require(rec is not None, "missing recommendation")
        row["rollback_validated"] = rec["rollback_validated"]
        require(row["rollback_validated"] is False, "advice validates unsupported inverse")
        advice = next((g for g in value["recovery_guidance"] if g["action_id"] == action), None)
        require(advice is not None and advice["reason_code"] == reason, "wrong reason")
        check = advice["recovery_preflights"][0]
        row["decision"] = check["decision"]
        require(check["schema_version"] == row["policy_id"] and row["decision"] == "no_inverse"
                and check["satisfied_mask"] == 0 and check["observations"]["typed_inverse"] is False
                and check["required_stages"] == [] and check["guard_order"] == [
                    "typed_inverse", "authorized_actor_and_scope", "signed_prior_target",
                    "fresh_state_and_epoch", "applicable_approval", "compatible_holds", "unused_nonce",
                ], "unexpected preflight")
        if pending_digest is not None:
            pending = value["workspace_telemetry"]["pending_activations"]["app"]
            require(pending["transaction_digest"] == pending_digest
                    and pending["planned_rollback"] is False, "ordinary intent misidentified")
            expected = ["franken-node", "deploy", "status", "--json", "--", "app"]
        else:
            expected = ["franken-node", "safe-mode", "status", "--json"]
        require(advice["inspection_argv"] == [expected], "unexpected inspection command")

    failed = False
    for human in (False, True):
        try:
            trial.call(project, args, reason, inspect, text=human)
        except Failed:
            failed = True
    return not failed


def safe_mode(trial):
    project = trial.root / "project"
    project.mkdir()
    trial.init(project, 'profile="balanced"\n')
    trial.call(project, ["safe-mode", "enter", "--reason", "explicit-flag", "--trust-state-hash",
                         "0" * 64, "--operator-id", "ops-1"], "enter safe mode")
    trial.track(project / ".franken-node/safe-mode/state.json")
    ok = inspect_advice(trial, project, "doctor-live-safe-mode-containment",
                        "SAFE_MODE_NO_VERIFIED_INVERSE")
    require(ok, "safe-mode guidance failed")


def parser_checks(trial):
    def help_text(value, row):
        commands = {line.split()[0] for line in value.splitlines() if line.startswith("  ") and line.strip()}
        require({"reconcile", "status"} <= commands and "rollback" not in commands, "wrong deploy help")

    def unsupported(value, row):
        require("unrecognized subcommand" in value and "rollback" in value,
                "unsupported inverse accepted")

    def supported(value, row):
        require("--expected-pending-digest" in value and "--operator-id" in value, "missing pin option")

    def supervised(value, row):
        require("--probe-rollback" in value and "--follow-activation" in value, "missing rollback probe")

    failed = False
    for tail, title, check, code in (
        (["--help"], "deploy help", help_text, 0),
        (["rollback"], "unsupported rollback", unsupported, 2),
        (["rollback", "--json"], "unsupported rollback with JSON requested", unsupported, 2),
        (["reconcile", "--help"], "pinned reconcile option", supported, 0),
        (["supervise", "--help"], "rollback probe option", supervised, 0),
    ):
        try:
            trial.call(trial.root, ["deploy", *tail], title, check, text=True, exit_code=code)
        except Failed:
            failed = True
    require(not failed, "parser contract failed")


def deployed(trial):
    """Signed deployment control. Reconciliation alone is never a workload grant."""
    operator, publisher = trial.root / "operator", trial.root / "publisher"
    release = operator / "releases" / "1.0.0"
    operator.mkdir()
    publisher.mkdir()
    trial.init(operator, 'profile="balanced"\n')
    release.mkdir(parents=True)
    (release / "app.js").write_text("require('fs').appendFileSync('attempts.txt', 'x');\n")
    (release / "package.json").write_text('{"name":"deployed-app","version":"1.0.0"}\n')
    trial.track(release / "app.js", release / "package.json")
    trial.init(release, 'profile="legacy-risky"\n')
    # Public test vector used by deployment_crash_loop_recovery_e2e.rs, never operator material.
    (publisher / "publisher.ed25519").write_text("2a" * 32)
    public = publisher / "publisher.pub"
    public.write_text("197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61")
    (publisher / ".gitignore").write_text("publisher.*\n*.capsule\n.franken-node/\n")
    trial.track(public, publisher / ".gitignore")
    for args in (["init", "-q", "-b", "main"],
                 ["remote", "add", "origin", "https://example.com/acme/app.git"],
                 ["add", ".gitignore"],
                 ["-c", "user.name=Publisher", "-c", "user.email=publisher@example.com",
                  "commit", "-qm", "test publisher"]):
        trial.call(publisher, ["git", *args], "prepare isolated publisher")
    trial.call(publisher, ["verify", "source-graph", str(release), "app.js",
                           "--write-source-capsule", "app.capsule"], "capture exact source")
    trial.track(publisher / "app.capsule")

    def signed(report, row):
        path = Path(report["manifest_path"])
        require(not path.is_absolute() and ".." not in path.parts and (publisher / path).is_file(),
                "invalid signed manifest location")

    published = trial.call(publisher, ["registry", "publish", "app.capsule", "--version", "1.0.0",
                                       "--signing-key", "publisher.ed25519"], "sign source capsule", signed)
    manifest = publisher / published["manifest_path"]
    trial.track(manifest)
    trial.call(operator, ["deploy", "install", "app", "--release-dir", str(release),
                          "--entrypoint", "app.js", "--registry-artifact", str(manifest),
                          "--publisher-public-key", str(public)], "admit signed release")
    sink = release / "attempts.txt"
    state = operator / ".franken-node/state/deployments/app"
    history = state / "activations"
    intent = state / "transactions/0000000001.json"

    def interrupted_activation(report, row):
        require(report["ok"] is False and intent.is_file() and not (state / "active.json").exists()
                and not any(history.iterdir()), "activation did not stop after signed intent")
        row["intent_sha256"] = file_digest(intent)

    # Fault only the new fixture's history writer. The transaction writer remains live.
    history.mkdir(exist_ok=True)
    history.chmod(0o500)
    try:
        trial.call(operator, ["deploy", "activate", "app", "--release", "1.0.0",
                              "--operator-id", "ops-1"], "interrupted after intent",
                   interrupted_activation, exit_code=1)
    finally:
        history.chmod(0o700)
    original = file_digest(intent)
    trial.track(intent)

    def pending(report, row):
        row["pending"] = report["pending_activation"]["activation"]["release_id"]
        require(row["pending"] == "1.0.0" and report["active"] is None
                and report["activations"] == [] and report["releases"][0]["healthy_runs"] == 0
                and not sink.exists(), "pending activation claimed work")

    def blocked(report, row):
        require(report["ok"] is False and "run" not in report and not sink.exists()
                and file_digest(intent) == original, "guest launched or intent changed while pending")

    observed = trial.call(operator, ["deploy", "status", "app"], "pending, no health", pending)
    trial.call(operator, ["deploy", "run", "app"], "blocked pending activation", blocked, exit_code=1)

    if trial.trace == "pinned":
        pin = observed["pending_activation"]["transaction_digest"]
        ok = inspect_advice(trial, operator, "doctor-live-deploy-reconcile",
                            "DEPLOYMENT_NO_VERIFIED_INVERSE", pin)
        command = ["deploy", "reconcile", "app", "--operator-id", "ops-1", "--expected-pending-digest"]

        def mismatch(report, row):
            require(report["ok"] is False and "pending activation identity changed" in report["error"]
                    and file_digest(intent) == original and not sink.exists(), "wrong pin refusal")

        def winner(report, row):
            require(report["reconciled"] is True and report["expected_pending_digest"] == pin
                    and report["activation"]["release_id"] == "1.0.0"
                    and report["recovery_stage"] is None
                    and report["workload_started"] is False and not sink.exists(), "wrong pinned result")

        def ordinary(report, row):
            require(report["ok"] is False and "not a rollback activation" in report["error"]
                    and "attempts" not in report and not sink.exists(), "ordinary activation probed")

        try:
            trial.call(operator, [*command, "sha256:" + "0" * 64], "stale pin refused", mismatch, exit_code=1)
        except Failed:
            ok = False
        trial.call(operator, [*command, pin], "exact intent committed once", winner)
        trial.call(operator, [*command, pin], "consumed pin refused", mismatch, exit_code=1)
        trial.call(operator, ["deploy", "supervise", "app", "--probe-rollback", pin,
                              "--max-runs", "1", "--post-rollback-probes", "1"],
                   "ordinary activation refused", ordinary, exit_code=1)
        require(ok, "pending inspection or stale pin failed")
        return

    start = Barrier(2, timeout=trial.timeout)

    def reconcile(actor):
        def verify(report, row):
            row.update(reconciled=report["reconciled"], workload_started=report["workload_started"])
            require(row["workload_started"] is False and not sink.exists()
                    and file_digest(intent) == original, "reconciliation changed intent or ran guest")
            if row["reconciled"] is True:
                require(report["activation"]["sequence"] == 1
                        and report["activation"]["release_id"] == "1.0.0", "wrong commit")
            else:
                require(row["reconciled"] is False and report["activation"] is None,
                        "unexpected competing activation")

        start.wait()
        return trial.call(operator, ["deploy", "reconcile", "app", "--operator-id", actor],
                          "finish same intent or observe winner", verify)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(reconcile, ("ops-a", "ops-b")))
    wins = sum(r["reconciled"] for r in responses)

    def healthy(report, row):
        row.update(phase=report["phase"], verified=report["observation_authentication"]["verified"])
        require(row["phase"] == "healthy" and row["verified"] is True, "unauthenticated run")
        require(sink.read_bytes() == b"x", "expected exactly one append from explicit intent")

    def reconciled(report, row):
        row.update(reconciled=report["reconciled"], workload_started=report["workload_started"])
        require(row["reconciled"] is False and row["workload_started"] is False
                and report["activation"] is None and "run" not in report, "unexpected activation")

    for count in (0, 1):
        if count:
            trial.call(operator, ["deploy", "run", "app"], "explicit healthy run", healthy)
        trial.call(operator, ["deploy", "reconcile", "app", "--operator-id", f"ops-{count}"],
                   "no pending activation or workload", reconciled)

        def status(report, row):
            payload = sink.read_bytes() if sink.exists() else b""
            row.update(healthy_runs=report["releases"][0]["healthy_runs"],
                       activations=len(report["activations"]), append_bytes=len(payload), winners=wins)
            require(wins == 1 and file_digest(intent) == original
                    and report["active"]["release_id"] == "1.0.0" and row["activations"] == 1
                    and report["pending_activation"] is None and report["recoveries"] == []
                    and row["healthy_runs"] == count and payload == b"x" * count
                    and sink.exists() == bool(count), "activation, health or append drift")

        trial.call(operator, ["deploy", "status", "app"], f"one activation, {count} healthy run", status)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--model-only", action="store_true")
    mode.add_argument("--bin", type=Path)
    parser.add_argument("--advice", action="store_true", help="exercise doctor and pinned reconcile")
    parser.add_argument("--output-dir", type=Path, required=True, help="new, private fixture directory")
    parser.add_argument("--limit", type=int, default=100_000)
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--command-timeout", type=float, default=15)
    args = parser.parse_args()
    if args.advice and args.model_only:
        parser.error("--advice requires --bin")
    if not (1 <= args.limit <= 100_000 and 0 < args.seconds <= 30
            and 0 < args.command_timeout <= 300):
        parser.error("limits are 1..100000 states, (0,30] model seconds and (0,300] CLI seconds")
    base = args.output_dir.resolve()
    base.mkdir(mode=0o700)
    result = model(args.limit, args.seconds)
    with (base / "model.json").open("x") as out:
        json.dump(result, out, sort_keys=True, indent=2)
    print("model", result["status"], result["reference"]["states"], "states",
          result["reference"]["edges"], "edges")
    ok = result["status"] == "complete"
    if not args.model_only:
        with (base / "attempts.jsonl").open("x") as log:
            cases = ["drop", "lost", "late", "deployment"]
            if args.advice:
                cases.extend(["safe-mode", "parser", "pinned"])
            for case in cases:
                trial = Trial(base, case, args.bin.resolve(), args.command_timeout, log)
                try:
                    if case == "safe-mode":
                        safe_mode(trial)
                    elif case == "parser":
                        parser_checks(trial)
                    elif case in ("deployment", "pinned"):
                        deployed(trial)
                    else:
                        interrupted(trial)
                    print(case, "passed")
                except Failed as exc:
                    print(case, "failed", exc)
                    ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
