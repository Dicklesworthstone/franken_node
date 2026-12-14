"""Unit tests for scripts/check_cx_first_policy.py (bd-2g6r / bd-reality-20260923-26n9r.70)."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import check_cx_first_policy as mod  # noqa: E402


class TestCheckCxFirstPolicy(unittest.TestCase):
    def test_self_test_passes(self) -> None:
        res = mod.self_test()
        self.assertEqual(res["verdict"], "PASS", res)

    def test_live_repository_passes_cli_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_cx_first_policy.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["checks_passed"], payload["checks_total"])
        self.assertEqual(payload["violations"], 0)
        self.assertEqual(payload["expired_exceptions"], 0)

    def test_detects_missing_cx_violation_and_accepts_cx_refs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "crates/franken-node/src/connector").mkdir(parents=True)
            (root / "tools/lints").mkdir(parents=True)
            (root / "tools/lints/cx_first_allowlist.toml").write_text("exceptions = []\n", encoding="utf-8")
            (root / "crates/franken-node/src/connector/mod.rs").write_text(
                "\n".join(
                    [
                        "pub async fn good_imm(cx: &Cx) {}",
                        "pub async fn good_mut(&self, cx: &'a mut crate::Cx, x: u32) {}",
                        "pub async fn bad_no_cx(&self, x: u32) {}",
                        "// pub async fn commented_out(x: u32) {}",
                    ]
                ),
                encoding="utf-8",
            )
            scan = mod.scan_repo_cx_first(root, today=dt.date(2026, 6, 1))
            self.assertEqual(scan["total_functions_checked"], 3)
            self.assertEqual(scan["compliant_functions"], 2)
            self.assertEqual(scan["violations"], 1)
            self.assertEqual(
                scan["violation_details"][0]["function_path"],
                "crates/franken-node/src/connector/mod.rs::bad_no_cx",
            )

    def test_expired_allowlist_entry_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "crates/franken-node/src/connector").mkdir(parents=True)
            (root / "tools/lints").mkdir(parents=True)
            (root / "tools/lints/cx_first_allowlist.toml").write_text(
                "\n".join(
                    [
                        "[[exceptions]]",
                        'function_path = "crates/franken-node/src/connector/a.rs::legacy"',
                        'reason = "migration"',
                        'expires_on = "2026-01-01"',
                    ]
                ),
                encoding="utf-8",
            )
            (root / "crates/franken-node/src/connector/a.rs").write_text(
                "pub async fn legacy(x: u32) {}\n", encoding="utf-8"
            )
            scan = mod.scan_repo_cx_first(root, today=dt.date(2026, 6, 1))
            self.assertEqual(scan["expired_exceptions"], 1)
            self.assertEqual(scan["violations"], 1)

    def test_malformed_allowlist_entry_missing_expiry_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tools/lints").mkdir(parents=True)
            (root / "tools/lints/cx_first_allowlist.toml").write_text(
                '[[exceptions]]\nfunction_path = "x::y"\nreason = "no date"\n',
                encoding="utf-8",
            )
            _, _, errors = mod.load_allowlist(
                root / "tools/lints/cx_first_allowlist.toml", dt.date(2026, 6, 1)
            )
            self.assertTrue(any("missing `expires_on`" in e for e in errors), errors)

    def test_deterministic_sorted_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "crates/franken-node/src/connector").mkdir(parents=True)
            (root / "tools/lints").mkdir(parents=True)
            (root / "tools/lints/cx_first_allowlist.toml").write_text("exceptions = []\n", encoding="utf-8")
            (root / "crates/franken-node/src/connector/z.rs").write_text("pub async fn z_fn(x: u8) {}\n", encoding="utf-8")
            (root / "crates/franken-node/src/connector/a.rs").write_text("pub async fn a_fn(x: u8) {}\n", encoding="utf-8")
            scan = mod.scan_repo_cx_first(root, today=dt.date(2026, 6, 1))
            paths = [v["function_path"] for v in scan["violation_details"]]
            self.assertEqual(paths, sorted(paths))


if __name__ == "__main__":
    unittest.main()
