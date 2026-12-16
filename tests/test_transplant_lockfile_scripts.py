#!/usr/bin/env python3
"""Exercise source identity and drift after the vendored snapshot was retired.

The installer now compares two bootstrap receipts over the same Git inputs.
Run both passes against real local repositories and check the exact wire bytes.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

if __package__:
    from .test_source_bootstrap import SCRIPT, SourceBootstrapFixture, git
else:
    from test_source_bootstrap import SCRIPT, SourceBootstrapFixture, git

DRIFT_GUARD = SCRIPT.with_name("lockfile_drift_guard.py")


class SourceLockfileTests(SourceBootstrapFixture):
    def guard(self, inputs: list[Path], command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(DRIFT_GUARD), "--root", str(self.root), "--json",
             *(arg for path in inputs for arg in ("--lockfile", str(path))),
             "--", *command],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_generate_is_deterministic_for_equivalent_inputs(self) -> None:
        # A non-default manifest order and a final line without a newline
        # must bind the original bytes and retain every sibling exactly once.
        order = ["sqlmodel_rust", "frankentui", "fastapi_rust"]
        rows = [f"{repo}\t{self.pins[repo]}" for repo in order]
        raw = ("# selected dependencies\n\n" + "\n".join(rows)).encode()
        self.lock.write_bytes(raw)
        self.commit_workspace()
        node = git(self.workspace, "rev-parse", "HEAD", env=self.env)
        expected = "\n".join([
            "# franken-node/source-inputs/v1",
            f"# source-siblings-sha256\t{hashlib.sha256(raw).hexdigest()}",
            f"franken_node\t{node}",
            f"franken_engine\t{self.pins['franken_engine']}",
            *rows, "",
        ]).encode()
        self.assert_success(self.run_bootstrap())
        self.assertEqual(self.receipt.read_bytes(), expected)
        second = self.root / "verified.tsv"
        self.assert_success(self.run_bootstrap("--verify-only", receipt=second))
        self.assertEqual(second.read_bytes(), expected)

    def test_verify_passes_on_clean_snapshot(self) -> None:
        self.assert_success(self.run_bootstrap())
        verified = self.root / "after.tsv"
        inputs = [self.lock, self.receipt]
        expected = [hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs]
        result = self.guard(inputs, [
            "bash", str(SCRIPT), "--workspace", str(self.workspace), "--verify-only",
            "--engine-ref", self.pins["franken_engine"], "--receipt", str(verified),
        ])
        self.assert_success(result)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["changed_paths"], [])
        self.assertEqual(verified.read_bytes(), self.receipt.read_bytes())
        for path, digest, entry in zip(inputs, expected, payload["lockfiles"], strict=True):
            self.assertEqual(entry["path"], path.relative_to(self.root).as_posix())
            self.assertEqual(entry["status"], "unchanged")
            self.assertEqual(entry["before_sha256"], digest)
            self.assertEqual(entry["after_sha256"], digest)

    def test_verify_reports_mismatch_missing_and_extra(self) -> None:
        self.assert_success(self.run_bootstrap())
        before = self.receipt.read_bytes()
        original_lock = self.lock.read_bytes()
        moved = self.root / "moved.tsv"
        # A successful command can change several files and keep their sizes.
        # Move the receipt within the fixture so the original bytes survive.
        result = self.guard([self.lock, self.receipt, moved], [
            sys.executable, "-c",
            "from pathlib import Path\n"
            "p = Path('build/franken_node/packaging/source-siblings.tsv')\n"
            "p.write_bytes(b'!' + p.read_bytes()[1:])\n"
            "Path('inputs.tsv').rename('moved.tsv')",
        ])
        self.assertEqual(result.returncode, 20, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "FAIL")
        self.assertEqual(payload["command_exit_code"], 0)
        self.assertEqual(payload["guard_exit_code"], 20)
        self.assertEqual(payload["changed_paths"], [
            self.lock.relative_to(self.root).as_posix(), "inputs.tsv", "moved.tsv",
        ])
        modified, missing, extra = payload["lockfiles"]
        self.assertEqual(modified["status"], "modified")
        self.assertEqual(modified["before_sha256"], hashlib.sha256(original_lock).hexdigest())
        self.assertEqual(modified["after_sha256"], hashlib.sha256(b"!" + original_lock[1:]).hexdigest())
        self.assertEqual(missing["status"], "deleted")
        self.assertEqual(missing["before_sha256"], hashlib.sha256(before).hexdigest())
        self.assertIsNone(missing["after_sha256"])
        self.assertEqual(extra["status"], "created")
        self.assertIsNone(extra["before_sha256"])
        self.assertEqual(extra["after_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(moved.read_bytes(), before)

    def test_generate_rejects_unresolved_engine_identity(self) -> None:
        # Receipts pin exact commits and carry no mutable generation time.
        self.assert_success(self.run_bootstrap())
        original = self.receipt.read_bytes()
        for ref in ("recorded", self.pins["franken_engine"][:12], "a" * 39 + "g"):
            with self.subTest(ref=ref):
                result = self.run_bootstrap("--verify-only", engine=ref, receipt=self.root / "bad.tsv")
                self.assert_failure(result, "--verify-only requires the resolved engine commit")
                self.assertFalse((self.root / "bad.tsv").exists())
                self.assertEqual(self.receipt.read_bytes(), original)

    def test_generate_fails_when_manifest_lists_missing_file(self) -> None:
        self.assert_success(self.run_bootstrap())
        sibling = self.parent / "sqlmodel_rust"
        manifest = sibling / "crates/sqlmodel-schema/Cargo.toml"
        manifest.rename(manifest.with_name("absent.toml"))
        git(sibling, "add", ".", env=self.env)
        git(sibling, "commit", "--quiet", "-m", "incomplete sibling", env=self.env)
        self.pins["sqlmodel_rust"] = git(sibling, "rev-parse", "HEAD", env=self.env)
        self.lock.write_text(self.lock_text())
        self.commit_workspace()
        after = self.root / "partial.tsv"
        result = self.run_bootstrap("--verify-only", receipt=after)
        self.assert_failure(result, "sqlmodel_rust does not provide required Cargo manifest")
        self.assertIn("crates/sqlmodel-schema/Cargo.toml", result.stderr)
        self.assertFalse(after.exists())

    def test_verify_reports_parse_error_for_malformed_entry(self) -> None:
        self.assert_success(self.run_bootstrap())
        original = self.receipt.read_bytes()
        good = self.lock_text()
        pin = self.pins["fastapi_rust"]
        for replacement, message in (
            (pin + "\tignored", "exactly two tab-separated fields"),
            (pin[:-1] + "z", "fastapi_rust requires an immutable lowercase commit SHA"),
        ):
            with self.subTest(replacement=replacement):
                self.lock.write_text(good.replace(pin, replacement))
                self.commit_workspace()
                after = self.root / "malformed.tsv"
                self.assert_failure(self.run_bootstrap("--verify-only", receipt=after), message)
                self.assertFalse(after.exists())
                self.assertEqual(self.receipt.read_bytes(), original)

    def test_verify_rejects_incomplete_or_duplicate_inventory(self) -> None:
        self.assert_success(self.run_bootstrap())
        good = self.lock_text()
        row = f"fastapi_rust\t{self.pins['fastapi_rust']}\n"
        for content, message in (
            (good.replace(row, ""), "source lock omits fastapi_rust"),
            (good + row, "duplicate sibling: fastapi_rust"),
            (good.replace(row, f"frankentui\t{self.pins['frankentui']}\n"),
             "duplicate sibling: frankentui"),
        ):
            with self.subTest(content=content):
                self.lock.write_text(content)
                self.commit_workspace()
                after = self.root / "incomplete.tsv"
                self.assert_failure(self.run_bootstrap("--verify-only", receipt=after), message)
                self.assertFalse(after.exists())


if __name__ == "__main__":
    unittest.main()
