"""Unit and adversarial tests for scripts/check_claims_registry_gates.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_claims_registry_gates.py"

spec = importlib.util.spec_from_file_location("check_claims_registry_gates", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TestCheckClaimsRegistryGates(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_deadline_stops_the_grandchild_holding_a_lock(self) -> None:
        import fcntl

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            child = scripts / "hold.py"
            child.write_text(
                "import fcntl, time\n"
                "with open('held', 'xb') as lock:\n"
                "    fcntl.flock(lock, fcntl.LOCK_EX)\n"
                "    lock.write(b'ready')\n"
                "    lock.flush()\n"
                "    time.sleep(60)\n"
            )
            parent = scripts / "gate.py"
            parent.write_text(
                "import subprocess, sys\n"
                "subprocess.run([sys.executable, 'scripts/hold.py'], check=True)\n"
            )
            passed, detail = mod.execute_python_gate(parent, timeout_sec=1)
            self.assertFalse(passed)
            self.assertIn("wrapper_timeout", detail)
            with (root / "held").open("rb") as lock:
                self.assertEqual(lock.read(), b"ready")
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_child_exit_and_report_must_agree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for index, (report, code, expected) in enumerate((
                ('{"verdict":"PASS"}', 0, True),
                ('{"drift_count":0}', 0, True),
                ('{"verdict":"PASS","checks":[{"passed":true}]}', 0, True),
                ('{"verdict":"PASS"}', 124, False),
                ('{"verdict":"RED"}', 0, False),
                ('{"verdict":"FAIL","verdict":"PASS"}', 0, False),
                ('corrupt {"verdict":"PASS"}', 0, False),
                ('{"verdict":"PASS","checks":[{"passed":false}]}', 0, False),
                ('{"verdict":"PASS","checks":[{"pass":false}]}', 0, False),
                ('{"verdict":"PASS","checks":[{"pass":0}]}', 0, False),
                ('{"verdict":"PASS","checks":[{"passed":false,"passed":true}]}', 0, False),
                ('{"verdict":"PASS","checks":[{}]}', 0, False),
                ('{"verdict":"PASS","checks":{}}', 0, False),
                ('{"verdict":"PASS","checks":[]}', 0, False),
                ('{"drift_count":0,"drift":["missing"]}', 0, False),
                ('{"drift_count":1}', 0, False),
                ('{"drift_count":false}', 0, False),
                ('{"verdict":"UNKNOWN"}', 0, False),
                ('{"message":"not ready"}', 0, False),
                ('{"all_passed":false}', 0, False),
                ('{"verdict":', 0, False),
                ('', 0, False),
            )):
                script = Path(directory) / f"gate{index}.py"
                script.write_text(f"print({report!r})\nraise SystemExit({code})\n")
                passed, detail = mod.execute_python_gate(script)
                self.assertEqual(passed, expected, (report, code, detail))
                self.assertIn(f"rc={code}", detail)

    def test_text_fallback_requires_an_unsupported_json_option(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "text.py"
            script.write_text("import argparse\nargparse.ArgumentParser().parse_args()\nprint('ok')\n")
            self.assertEqual(mod.execute_python_gate(script), (True, "rc=0"))

    def test_live_claims_registry_passes(self) -> None:
        report = mod.run_checks()
        self.assertTrue(report["overall_pass"], json.dumps(report, indent=2))
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["summary"]["failing"], 0)

    def test_verified_claim_with_failing_gate_fails_closed(self) -> None:
        live = (ROOT / "docs" / "CLAIMS_REGISTRY.md").read_text(encoding="utf-8")
        # Flip CLAIM-003 (whose check_compromise_reduction_gate.py currently fails closed)
        # back to Status: verified and confirm our validator catches the lie immediately.
        tampered = live.replace(
            "- **Status**: pending (local 2026-09-29 snapshot measured 20.0×",
            "- **Status**: verified (tampered test; local 2026-09-29 snapshot measured 20.0×",
            1,
        )
        self.assertNotEqual(live, tampered)
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "CLAIMS_REGISTRY.md"
            reg_path.write_text(tampered, encoding="utf-8")
            report = mod.run_checks(registry_path=reg_path, repo_root=ROOT)
        self.assertFalse(report["overall_pass"])
        failing_names = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn(
            "CLAIM-003:verified_gate_passes:scripts/check_compromise_reduction_gate.py",
            failing_names,
        )

    def test_missing_charter_claim_022_fails_closed(self) -> None:
        live = (ROOT / "docs" / "CLAIMS_REGISTRY.md").read_text(encoding="utf-8")
        idx = live.index("### CLAIM-022:")
        truncated = live[:idx]
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "CLAIMS_REGISTRY.md"
            reg_path.write_text(truncated, encoding="utf-8")
            report = mod.run_checks(registry_path=reg_path, repo_root=ROOT)
        self.assertFalse(report["overall_pass"])
        failing_names = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("charter_claim_present:CLAIM-022", failing_names)

    def test_missing_referenced_gate_script_fails_closed(self) -> None:
        live = (ROOT / "docs" / "CLAIMS_REGISTRY.md").read_text(encoding="utf-8")
        tampered = live.replace(
            "scripts/check_independent_replications_gate.py",
            "scripts/check_nonexistent_replication_gate.py",
        )
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "CLAIMS_REGISTRY.md"
            reg_path.write_text(tampered, encoding="utf-8")
            report = mod.run_checks(registry_path=reg_path, repo_root=ROOT)
        self.assertFalse(report["overall_pass"])
        failing_names = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn(
            "CLAIM-022:gate_script_exists:scripts/check_nonexistent_replication_gate.py",
            failing_names,
        )

    def test_cli_json_and_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "PASS")

        st = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(st.returncode, 0, st.stderr)
        self.assertTrue(json.loads(st.stdout)["self_test_passed"])


if __name__ == "__main__":
    unittest.main()
