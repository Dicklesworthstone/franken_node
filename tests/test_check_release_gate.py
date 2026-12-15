"""Unit tests for scripts/check_release_gate.py (bd-h93z)."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_release_gate",
    ROOT / "scripts" / "check_release_gate.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestReleaseGate(unittest.TestCase):
    def test_repo_artifacts_pass(self) -> None:
        report = mod.run_checks()
        self.assertEqual(report["bead_id"], "bd-h93z")
        self.assertEqual(report["verdict"], "PASS")

    def test_sample_inputs_belong_to_the_selected_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_path = root / "sample.json"
            spec_path = root / "spec.md"
            sample = mod.write_sample_report(report_path, spec_path)
            for entry in sample["artifact_statuses"]:
                self.assertTrue((root / entry["path"]).is_file())
            self.assertEqual(mod.run_checks(spec_path, report_path)["verdict"], "PASS")

            # A signed report copied without its inputs must not borrow repository files.
            orphan = root / "incomplete" / "artifacts" / "10.15" / "report.json"
            orphan.parent.mkdir(parents=True)
            orphan.write_bytes(report_path.read_bytes())
            result = mod.run_checks(spec_path, orphan)
            self.assertEqual(result["verdict"], "FAIL")
            failed = {check["check"] for check in result["checks"] if not check["pass"]}
            self.assertTrue({"artifact " + t for t in mod.REQUIRED_ARTIFACT_TYPES} <= failed)

            for flag in ("present", "schema_valid", "signed"):
                with self.subTest(flag=flag):
                    entry = dict(sample["artifact_statuses"][0], **{flag: "false"})
                    self.assertFalse(mod._artifact_pass(entry, root)[0])

    def test_tampered_signature_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bd-h93z-test-") as tmp:
            base = Path(tmp)
            spec_path, report_path, _ = mod._signed_report_fixture(base, tamper_signature=True)
            report = mod.run_checks(spec_path, report_path)

        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "signature verification" and not check["pass"]
                for check in report["checks"]
            )
        )

    def test_missing_artifact_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bd-h93z-test-") as tmp:
            base = Path(tmp)
            spec_path, report_path, _ = mod._signed_report_fixture(base, missing_artifact=True)
            report = mod.run_checks(spec_path, report_path)

        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "artifact dpor_results" and not check["pass"]
                for check in report["checks"]
            )
        )

    def test_expired_waiver_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bd-h93z-test-") as tmp:
            base = Path(tmp)
            spec_path, report_path, _ = mod._signed_report_fixture(base, expired_waiver=True)
            report = mod.run_checks(spec_path, report_path)

        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "waiver validity" and not check["pass"]
                for check in report["checks"]
            )
        )

    def test_self_test(self) -> None:
        self.assertTrue(mod.self_test())


if __name__ == "__main__":
    unittest.main()
