#!/usr/bin/env python3
"""Unit tests for scripts/check_binary_size_budget.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_binary_size_budget as gate  # noqa: E402


class TestCheckBinarySizeBudget(unittest.TestCase):
    def setUp(self) -> None:
        self.profiles = gate.load_profiles(ROOT / "packaging" / "profiles.toml")

    def test_loads_packaging_profiles_budgets(self) -> None:
        self.assertEqual(self.profiles["local"]["max_binary_mb"], 25.0)
        self.assertTrue(self.profiles["local"]["strip_debug_symbols"])
        self.assertEqual(self.profiles["dev"]["max_binary_mb"], 60.0)
        self.assertFalse(self.profiles["dev"]["strip_debug_symbols"])
        self.assertEqual(self.profiles["enterprise"]["max_binary_mb"], 80.0)
        self.assertTrue(self.profiles["enterprise"]["strip_debug_symbols"])

    def test_passes_within_budget_stripped_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "franken-node"
            bin_path.write_bytes(b"NOTELF" + b"\x00" * (1024 * 1024))
            res = gate.evaluate_binary(bin_path, "local", self.profiles)
            self.assertTrue(res["pass"])
            self.assertEqual(res["violations"], [])

    def test_fails_closed_on_size_budget_breach(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "franken-node"
            with bin_path.open("wb") as fh:
                fh.truncate(81 * gate.BYTES_PER_MIB)
            res = gate.evaluate_binary(bin_path, "enterprise", self.profiles)
            self.assertFalse(res["pass"])
            self.assertTrue(any(v["code"] == "BSB-001" for v in res["violations"]))

    def test_fails_closed_on_unstripped_symbols_when_strip_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "franken-node"
            bin_path.write_bytes(b"\x7fELF" + b"\x00" * (10 * gate.BYTES_PER_MIB))
            fake_elf = {
                "format": "elf",
                "sections": {".text": 8 * gate.BYTES_PER_MIB, ".symtab": 1 * gate.BYTES_PER_MIB, ".strtab": 1 * gate.BYTES_PER_MIB},
                "top_sections": [],
                "strippable_bytes": 2 * gate.BYTES_PER_MIB,
                "has_symtab": True,
                "has_debug_sections": False,
            }
            with mock.patch.object(gate, "inspect_elf_sections", return_value=fake_elf):
                res_ent = gate.evaluate_binary(bin_path, "enterprise", self.profiles)
                self.assertFalse(res_ent["pass"])
                self.assertTrue(any(v["code"] == "BSB-002" for v in res_ent["violations"]))

                res_dev = gate.evaluate_binary(bin_path, "dev", self.profiles)
                self.assertTrue(res_dev["pass"])

    def test_fails_closed_on_missing_binary_and_unknown_profile(self) -> None:
        res_missing = gate.evaluate_binary(Path("/nonexistent/franken-node"), "local", self.profiles)
        self.assertFalse(res_missing["pass"])
        self.assertEqual(res_missing["error_code"], "ERR_BINARY_MISSING")

        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "franken-node"
            bin_path.write_bytes(b"ok")
            res_unknown = gate.evaluate_binary(bin_path, "mystery", self.profiles)
            self.assertFalse(res_unknown["pass"])
            self.assertEqual(res_unknown["error_code"], "ERR_UNKNOWN_PROFILE")

    def test_cli_json_and_jsonl_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "franken-node"
            bin_path.write_bytes(b"NOTELF" + b"\x00" * 4096)
            jsonl_path = Path(td) / "events.jsonl"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_binary_size_budget.py"),
                    "--bin",
                    str(bin_path),
                    "--all-profiles",
                    "--json",
                    "--jsonl",
                    str(jsonl_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "PASS")
            self.assertEqual(len(payload["results"]), 3)
            logged = json.loads(jsonl_path.read_text(encoding="utf-8").strip())
            self.assertEqual(logged["verdict"], "PASS")

    def test_self_test_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_binary_size_budget.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
