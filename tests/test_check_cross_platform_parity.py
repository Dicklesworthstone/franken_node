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
        self.assertEqual(report["observed_file_count"], 28)
        self.assertEqual(report["observed_total_gates"], 428)
        dispatcher = "crates/franken-node/src/ops/engine_dispatcher.rs"
        inventory = "crates/franken-node/src/ops/native_session_inventory.rs"
        isolation = "crates/franken-node/src/security/isolation_backend.rs"
        capture = "crates/franken-node/src/supply_chain/module_file_resolution.rs"
        capsule = "crates/franken-node/src/supply_chain/module_graph_capsule.rs"
        observed = gate.scan_source_gates()
        self.assertEqual(
            observed[capsule],
            {"total": 3, "linux": 3, "not_linux": 0},
        )
        self.assertEqual(
            observed[capture],
            {"total": 2, "linux": 2, "not_linux": 0},
        )
        self.assertEqual(
            observed[dispatcher],
            {"total": 116, "linux": 102, "not_linux": 14},
        )
        self.assertEqual(
            observed[inventory],
            {"total": 7, "linux": 6, "not_linux": 1},
        )
        self.assertEqual(
            observed[isolation],
            {"total": 25, "linux": 22, "not_linux": 3},
        )

    def test_compound_cfgs_count_negations_per_operand(self) -> None:
        cases = [
            ('#[cfg(not(any(unix, target_os = "linux")))]', 1),
            ('#[cfg(not(all(feature = ")", /* ) */ target_os = "linux")))]', 1),
            ('#[cfg(not(not(target_os = "linux")))]', 0),
            ('#[cfg(any(not(unix), target_os = "linux"))]', 0),
            ('#[cfg_attr(not /* ( */ (target_os = "linux"), cold)]', 1),
            ('cfg!(not(any(unix,\n target_os = "linux")))', 1),
        ]
        for condition, expected in cases:
            with self.subTest(condition=condition):
                self.assertEqual(gate._negated_linux_count(condition), expected)

    def test_strict_gate_rejects_reversed_compound_polarity_at_equal_total(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            item = src / "mod.rs"
            spec = root / "parity.md"
            spec.write_text(
                "<!-- PARITY_MATRIX_START -->\n"
                "| `src/mod.rs` | 1 | 0 | 1 | `kernel_and_containment` | `cross_platform_fallback` | test |\n"
                "<!-- PARITY_MATRIX_END -->\n",
                encoding="utf-8",
            )
            item.write_text('#[cfg(not(any(target_os = "linux", target_os = "android")))]\nfn a() {}\n')
            self.assertEqual(gate.evaluate_parity(src, spec, root, strict=True)["verdict"], "PASS")
            for predicate in ('any(target_os = "linux", target_os = "android")',
                              'not(not(target_os = "linux"))'):
                with self.subTest(predicate=predicate):
                    item.write_text(f"#[cfg({predicate})]\nfn a() {{}}\n")
                    report = gate.evaluate_parity(src, spec, root, strict=True)
                    self.assertEqual(report["verdict"], "FAIL")
                    self.assertEqual(report["count_drifts"][0]["observed"],
                                     {"total": 1, "linux": 1, "not_linux": 0})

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
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as error:
            self.fail(f"invalid parity report ({error}) {proc.stdout[:200]!r}")
        self.assertEqual(payload["verdict"], "PASS")
        self.assertIs(payload["strict"], True)
        self.assertEqual(payload["count_drifts"], [])

        st = subprocess.run(
            [sys.executable, "-O", str(ROOT / "scripts" / "check_cross_platform_parity.py"), "--self-test"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(st.returncode, 0, st.stdout + st.stderr)
        self.assertIn("self-test PASSED", st.stdout)


if __name__ == "__main__":
    unittest.main()
