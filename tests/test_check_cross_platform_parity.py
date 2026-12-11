#!/usr/bin/env python3
"""Unit tests for scripts/check_cross_platform_parity.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_cross_platform_parity as gate  # noqa: E402


class TestCheckCrossPlatformParity(unittest.TestCase):
    def test_repo_parity_matrix_passes_strict(self) -> None:
        report = gate.evaluate_parity(strict=True)
        self.assertEqual(report["verdict"], "PASS", report)
        self.assertEqual(report["undocumented_files"], [])
        self.assertEqual(report["stale_spec_files"], [])
        self.assertEqual(report["count_drifts"], [])
        self.assertEqual(report["observed_file_count"], 20)
        self.assertEqual(report["observed_total_gates"], 348)

    def test_detects_undocumented_linux_gate_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "src"
            src.mkdir()
            (src / "new_gate.rs").write_text(
                '#[cfg(target_os = "linux")]\nfn linux_only() {}\n',
                encoding="utf-8",
            )
            spec = td_path / "parity.md"
            spec.write_text(
                "<!-- PARITY_MATRIX_START -->\n"
                "| File | Total | Linux | Not-Linux | Category | Non-Linux Contract | Rationale |\n"
                "|---|---:|---:|---:|---|---|---|\n"
                "<!-- PARITY_MATRIX_END -->\n",
                encoding="utf-8",
            )
            report = gate.evaluate_parity(src_root=src, spec_path=spec, repo_root=td_path, strict=True)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["undocumented_files"], ["src/new_gate.rs"])

    def test_detects_count_drift_in_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "src"
            src.mkdir()
            (src / "mod.rs").write_text(
                '#[cfg(target_os = "linux")]\nfn a() {}\n#[cfg(not(target_os = "linux"))]\nfn a() {}\n',
                encoding="utf-8",
            )
            spec = td_path / "parity.md"
            spec.write_text(
                "<!-- PARITY_MATRIX_START -->\n"
                "| File | Total | Linux | Not-Linux | Category | Non-Linux Contract | Rationale |\n"
                "|---|---:|---:|---:|---|---|---|\n"
                "| `src/mod.rs` | 1 | 1 | 0 | `kernel_and_containment` | `fail_closed_non_linux` | test |\n"
                "<!-- PARITY_MATRIX_END -->\n",
                encoding="utf-8",
            )
            non_strict = gate.evaluate_parity(src_root=src, spec_path=spec, repo_root=td_path, strict=False)
            self.assertEqual(non_strict["verdict"], "PASS")
            strict_res = gate.evaluate_parity(src_root=src, spec_path=spec, repo_root=td_path, strict=True)
            self.assertEqual(strict_res["verdict"], "FAIL")
            self.assertEqual(len(strict_res["count_drifts"]), 1)

    def test_cli_json_and_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_cross_platform_parity.py"), "--strict", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "PASS")

        st = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_cross_platform_parity.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(st.returncode, 0, st.stdout + st.stderr)


if __name__ == "__main__":
    unittest.main()
