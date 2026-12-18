"""Pairwise separation, missing evidence and opt-in installed diagnostics."""

import hashlib
import io
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from scripts import compat_diagnostics as diag


class TestSeparation(unittest.TestCase):
    def test_all_ties_in_declared_order_and_loss_on_removal(self):
        table = {
            "a": (False, False, False, True, True, True, True, True),
            "b": (True, False, True, True, True, True, True, True),
            "c": (False, True, False, True, True, True, True, True),
            "d": (True, True, True, True, True, True, True, True),
        }
        result = diag.solve(table)
        self.assertEqual(result["pairs"], 6)
        self.assertEqual(result["minimum_hamming_distance"], 1)
        self.assertEqual([s["questions"] for s in result["minimum_sets"]],
                         [("assert", "scanner"), ("scanner", "http")])
        self.assertEqual(result["lost_if_removed"]["scanner"], [("a", "c"), ("b", "d")])
        self.assertEqual(result["lost_if_removed"]["http"], [])
        self.assertEqual(result["minimum_sets"][0]["lost_if_removed"]["assert"], [("a", "b"), ("c", "d")])
        # A single bit flip can make one configuration look exactly like another.
        table["a"] = (False, True, False, True, True, True, True, True)
        result = diag.solve(table)
        self.assertEqual(result["minimum_hamming_distance"], 0)
        self.assertEqual(result["unresolved"], [("a", "c")])
        self.assertEqual(result["minimum_sets"], [])

    def test_search_budget_and_impossible_inputs(self):
        # Each of eight witnesses is the only one separating its row from zero.
        table = {str(i): tuple(i == j for j in range(8)) for i in range(-1, 8)}
        result = diag.solve(table)
        self.assertEqual(result["subsets_examined"], 255)
        self.assertEqual(result["pairs"], 36)
        self.assertEqual(len(result["minimum_sets"]), 1)
        self.assertEqual(len(result["minimum_sets"][0]["questions"]), 8)
        for bad in ((), (False,) * 9, (True,) * 7, (1,) * 8, ("?",) * 8):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                diag.solve({"a": bad, "b": table["0"]})
        with self.assertRaises(ValueError):
            diag.solve({str(i): table["0"] for i in range(25)})

    def test_unknown_is_never_a_witness_in_either_direction(self):
        table = {
            "a": (True, None, False, None, None, None, None, None),
            "b": (None, True, False, None, None, None, None, None),
            "c": (True, False, True, None, None, None, None, None),
        }
        result = diag.solve(table)
        self.assertEqual(result["unresolved"], [("a", "b")])
        self.assertEqual(result["separated"], 2)
        self.assertEqual(result["witnesses"][1]["questions"], ("http",))
        self.assertEqual(result["subsets_examined"], 0)
        self.assertIsNone(result["minimum_hamming_distance"])
        self.assertFalse(result["complete"])


class TestObservations(unittest.TestCase):
    def test_guest_observation_requires_the_requested_target_and_profile(self):
        dispatch = dict(runtime="franken_engine", used_fallback_runtime=False, target="control.cjs",
                        exit_code=0, terminated_by_signal=False, captured_output={"stdout": "42\n", "stderr": ""})
        with tempfile.TemporaryDirectory() as temp:
            for change, profile in (({"target": "other.cjs"}, "strict"), ({"exit_code": False}, "strict"),
                                    ({"terminated_by_signal": True}, "strict"), ({}, "balanced")):
                report = dict(success=True, preflight={"policy_mode": profile, "app_path": "control.cjs"},
                              dispatch=dict(dispatch, **change))
                row = {"exit": 0}
                diag._observe(row, "control", "strict", diag.canonical(report), b"", Path(temp))
                self.assertEqual(row["blocker"], "inconsistent_dispatch")
            report = dict(success=True, preflight={"policy_mode": "strict", "app_path": "control.cjs"},
                          dispatch=dispatch, receipt={"app_path": "control.cjs", "policy_mode": "strict",
                                                     "runtime_used": "node", "exit_code": 0})
            row = {"exit": 0}
            diag._observe(row, "control", "strict", diag.canonical(report), b"", Path(temp))
            self.assertEqual(row["blocker"], "inconsistent_receipt")

    def test_scanner_rejects_wrong_policy_and_unverified_results(self):
        scanner = {"source": "project_path", "apis_detected": 0, "readiness": "ready", "policy": {"profile": "strict"}}
        report = {"schema_version": "franken-node/migrate-kit-plan-cli/v1", "command": "migrate.kit-plan",
                  "ok": True, "live_state_backed": True, "project_scanner": scanner}
        for change, profile in (({}, "balanced"), ({"live_state_backed": 1}, "strict"), ({"ok": False}, "strict")):
            row = {"exit": 0}
            diag._observe(row, "scanner", profile, diag.canonical(dict(report, **change)), b"", Path.cwd())
            self.assertEqual(row["blocker"], "invalid_scan")

    def test_missing_and_disagreeing_references_timeout_and_fallback(self):
        out = diag._streams(b"saved\n", b"", hashlib.sha256(b"probe").hexdigest())
        ref = {"exit": 0, "output": out}
        product = dict(ref, case="write", runtime="franken_engine", fallback=False, success=True)
        self.assertEqual(diag._question(product, [ref, ref]), (True, "parity"))
        for change in ({"stderr_sha256": "0" * 64}, {"result_sha256": None}, {"stdout_sha256": "f" * 64}):
            different = dict(out, **change)
            self.assertEqual(diag._question(product, [ref, dict(ref, output=different)]),
                             (None, "reference_disagreement"))
            self.assertEqual(diag._question(dict(product, output=different), [ref, ref]),
                             (False, "output_mismatch"))
        self.assertIsNone(diag._question(product, [ref])[0])
        for change in ({"runtime": None}, {"runtime": "node"}, {"fallback": None}, {"fallback": True},
                       {"exit": 1, "reason": "unrecognized_failure", "success": False}, {"blocker": "timeout"}):
            self.assertIsNone(diag._question(dict(product, **change), [ref, ref])[0])

    def test_scanner_rejection_is_not_a_positive_finding(self):
        question = {"case": "scanner", "exit": 0}
        self.assertEqual(diag._question(dict(question, apis_detected=0), []), (True, "no_apis"))
        self.assertEqual(diag._question(dict(question, apis_detected=1), []), (False, "false_positive"))
        self.assertEqual(diag._question(dict(question, exit=2, reason="unsupported_kit_plan"), []),
                         (None, "unsupported_kit_plan"))
        for count in (False, -1, "0", None):
            self.assertIsNone(diag._question(dict(question, apis_detected=count), [])[0])

    def test_missing_attempts_duplicates_and_unstable_trials(self):
        run = {"schema": diag.SCHEMA, "source": "historical", "trace_id": "a" * 64,
               "pins": {"node": "0" * 64, "bun": "1" * 64, "test": "2" * 64}}
        trials = [{"trial": n, "build": "test", "policy": "balanced", "case": "scanner",
                   "exit": 0, "apis_detected": int(n == 2), "elapsed_ms": None,
                   "command": ["test", "migrate", "kit-plan", "--project-path", ".", "--json"]}
                  for n in (1, 2, 3)]
        report, _ = diag.diagnose(run, trials)
        self.assertEqual(report["decision"], "unknown")
        self.assertIn({"case": "scanner", "configuration": "test/balanced", "reason": "unstable"},
                      report["unknowns"])
        self.assertIsNone(report["observed"]["answers"]["test/strict"][1])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            diag.diagnose(run, trials + trials)
        with self.assertRaisesRegex(ValueError, "command"):
            diag.diagnose(run, [dict(trials[0], command=["test", "migrate", "scan-sources", "--help"])])
        with self.assertRaises(ValueError):
            diag.diagnose(dict(run, pins={**run["pins"], "other": "2" * 64}), trials)

    def test_stale_output_and_changed_hash_are_not_reused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "attempts.jsonl"
            path.write_bytes(b"old")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                diag.replay(path, hashlib.sha256(b"new").hexdigest())
            failure, observed = diag._binary_status(Path(sys.executable), "0" * 64)
            self.assertEqual(failure, "binary_hash_mismatch")
            self.assertEqual(observed, hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest())
            self.assertEqual(diag._binary_status(Path(temp) / "missing", "0" * 64), ("missing_executable", None))

    def test_hash_refusal_retains_each_attempt_without_executing_a_wrong_program(self):
        from scripts.runtime_invoke_watchdog import Cancellation

        specs = {name: (sys.executable, pin * 64) for name, pin in zip(("node", "bun", "product"), "123")}
        report, raw = diag.diagnose(*diag.collect(specs, Cancellation()))
        self.assertEqual(report["decision"], "unknown")
        self.assertEqual(report["required_attempts"], 114)
        self.assertEqual(report["retained_attempts"], 114)
        self.assertEqual(report["invocations_with_exit"], 0)
        self.assertEqual(raw.count(b'"classification":"binary_hash_mismatch"'), 114)

    def test_timeout_and_partial_unknowns_are_not_distinguishing_features(self):
        run = {"source": "historical", "pins": {"test": "1" * 64}}
        row = dict(trial=1, build="test", policy="strict", case="scanner", elapsed_ms=5001,
                   command=["test", "migrate", "kit-plan", "--project-path", ".", "--json"],
                   apis_detected=0, exit=0)
        diag._validate(run, row)
        self.assertEqual(diag._question(row, []), (None, "timeout"))
        with self.assertRaises(ValueError):
            diag._read_json(b'{"exit": 1, "exit": 0}')


class TestInstalled(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("FRANKEN_DIAGNOSTICS_SHA256"), "opt in with independently trusted pins")
    def test_live_and_offline_replay_with_real_references(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "observations"
            cli = ["--output-dir", str(target)]
            binaries = {"node": shutil.which("node"), "bun": shutil.which("bun"),
                        "candidate": os.environ["FRANKEN_NODE_BIN"]}
            pins = os.environ["FRANKEN_DIAGNOSTICS_SHA256"].split(",")
            for (name, path), pin in zip(binaries.items(), pins, strict=True):
                self.assertIsNotNone(path)
                cli.append("--" + name)
                if name == "candidate":
                    cli.append("installed")
                cli.extend([path, pin])
            with redirect_stdout(io.StringIO()):
                self.assertIn(diag.main(cli), (0, 1))
            raw = (target / "attempts.jsonl").read_bytes()
            rows = [diag._read_json(line) for line in raw.splitlines()[1:]]
            self.assertEqual(len(rows), 114)
            self.assertEqual(sum(r["classification"] == "reference_match" for r in rows), 42)
            self.assertEqual(sum(r["attempt"]["case"] == "control" and r["classification"] == "parity"
                                 for r in rows), 9)
            for private in (b"registry_signing_key", b"authorized_api_keys", b"hello-body", b"assert-ok"):
                self.assertNotIn(private, raw)
            replayed, _ = diag.replay(target / "attempts.jsonl", hashlib.sha256(raw).hexdigest())
            original = diag._read_json((target / "diagnosis.json").read_bytes())
            self.assertEqual(diag.canonical(replayed["observed"]), diag.canonical(original["observed"]))
            self.assertFalse(replayed["routing_enabled"])
            self.assertFalse(replayed["release_credit"])
            with redirect_stderr(io.StringIO()):
                self.assertEqual(diag.main(cli), 2)
            self.assertEqual((target / "attempts.jsonl").read_bytes(), raw)
            # Re-hashing the edited file cannot bless a false interpretation.
            rows[0]["classification"] = "output_mismatch"
            altered = b"\n".join([raw.splitlines()[0], *(diag.canonical(row) for row in rows)]) + b"\n"
            path = Path(temp) / "altered.jsonl"
            path.write_bytes(altered)
            with self.assertRaisesRegex(ValueError, "recomputed"):
                diag.replay(path, hashlib.sha256(altered).hexdigest())
