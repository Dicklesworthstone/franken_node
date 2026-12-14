#!/usr/bin/env python3
"""Unit and repository E2E tests for scripts/check_spec_evidence_references.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_spec_evidence_references as mod  # noqa: E402


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _base_fixture(root: Path) -> dict:
    _write(
        root,
        "docs/specs/example_contract.md",
        "\n".join(
            [
                "# Example Contract",
                "- Current gate: `scripts/check_example.py`",
                "- Current test: `tests/test_check_example.py`",
                "- Renamed gate: `scripts/check_renamed.py` supersedes `scripts/check_legacy.py`.",
                "- Historical lab: `tests/lab/new_lab.rs` supersedes `tests/lab/old_lab.rs`.",
                "- Generated report: `artifacts/example/out.json` produced by `scripts/gen_example.py`.",
                "- Template glob ignored: `fixtures/example/*.json` and `artifacts/run_<ts>.jsonl`.",
            ]
        ),
    )
    _write(root, "scripts/check_example.py", "print('ok')\n")
    _write(root, "tests/test_check_example.py", "def test_example(): assert True\n")
    _write(root, "scripts/check_renamed.py", "print('renamed')\n")
    _write(root, "tests/lab/new_lab.rs", "fn main() {}\n")
    _write(root, "scripts/gen_example.py", "print('gen')\n")
    _write(root, "artifacts/example/out.json", '{"status": "ok"}\n')
    manifest = {
        "schema_version": "franken-node/spec-evidence-dispositions/v1",
        "before_after": {
            "baseline_commit": "deadbeef",
            "before_missing_paths": ["scripts/check_legacy.py", "tests/lab/old_lab.rs"],
        },
        "entries": [
            {
                "spec": "docs/specs/example_contract.md",
                "path": "scripts/check_example.py",
                "scope": "bounded_c970b31da",
                "disposition": "current",
                "owner": "example_team",
                "successor_paths": ["scripts/check_example.py"],
                "spec_cited_successors": ["scripts/check_example.py"],
                "expected_proof": "check_example enforces contract",
                "equivalent_tests": ["tests/test_check_example.py"],
                "verification_command": "python3 scripts/check_example.py",
            },
            {
                "spec": "docs/specs/example_contract.md",
                "path": "scripts/check_legacy.py",
                "scope": "bounded_c970b31da",
                "disposition": "historical",
                "owner": "example_team",
                "successor_paths": ["scripts/check_renamed.py"],
                "spec_cited_successors": ["scripts/check_renamed.py"],
                "expected_proof": "check_renamed preserves check_legacy invariants",
                "equivalent_tests": ["tests/test_check_example.py"],
                "verification_command": "python3 scripts/check_renamed.py",
            },
            {
                "spec": "docs/specs/example_contract.md",
                "path": "tests/lab/old_lab.rs",
                "scope": "bounded_c970b31da",
                "disposition": "historical",
                "owner": "example_team",
                "successor_paths": ["tests/lab/new_lab.rs"],
                "spec_cited_successors": ["tests/lab/new_lab.rs"],
                "expected_proof": "new_lab covers old_lab scenarios",
                "equivalent_tests": ["tests/lab/new_lab.rs"],
                "verification_command": "cargo test --test new_lab",
            },
            {
                "spec": "docs/specs/example_contract.md",
                "path": "artifacts/example/out.json",
                "scope": "extended_runtime_generated",
                "disposition": "generated",
                "owner": "example_team",
                "successor_paths": ["scripts/gen_example.py"],
                "spec_cited_successors": ["scripts/gen_example.py"],
                "requires_present_on_disk": True,
                "expected_proof": "out.json generated reproducibly by gen_example.py",
                "equivalent_tests": ["tests/test_check_example.py"],
                "verification_command": "python3 scripts/gen_example.py",
            },
        ],
    }
    _write(root, mod.DEFAULT_DISPOSITIONS_REL, json.dumps(manifest, indent=2))
    return manifest


class TestPathExtraction(unittest.TestCase):
    def test_extracts_bounded_literals_and_separates_templates(self) -> None:
        bt = chr(96)
        text = (
            f"Valid: {bt}scripts/check_a.py{bt}, {bt}crates/franken-node/src/lib.rs{bt}, "
            f"{bt}docs/specs/x.md{bt}, {bt}artifacts/a.json{bt}, {bt}artifacts/b.jsonl{bt}, "
            f"{bt}docs/a.toml{bt}, {bt}scripts/run.sh{bt}. "
            f"Templates: {bt}fixtures/crdt/*.json{bt}, {bt}artifacts/run_<ts>.jsonl{bt}. "
            f"Outside prefix: {bt}tools/lints/cx_first_policy.rs{bt}."
        )
        literals, templates = mod.extract_bounded_literal_paths(text)
        self.assertEqual(
            literals,
            [
                "artifacts/a.json",
                "artifacts/b.jsonl",
                "crates/franken-node/src/lib.rs",
                "docs/a.toml",
                "docs/specs/x.md",
                "scripts/check_a.py",
                "scripts/run.sh",
            ],
        )
        self.assertEqual(
            templates,
            ["artifacts/run_<ts>.jsonl", "fixtures/crdt/*.json"],
        )


class TestIsolatedDispositions(unittest.TestCase):
    def test_self_test_passes(self) -> None:
        res = mod.self_test()
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["passed"], res["total"])

    def test_valid_current_renamed_historical_and_generated_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _base_fixture(root)
            report, records = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(len(records), 4)
            required_keys = {
                "spec",
                "path",
                "disposition",
                "expected_proof",
                "command",
                "digest",
                "verdict",
            }
            for rec in records:
                self.assertTrue(required_keys.issubset(rec.keys()))
                self.assertEqual(rec["verdict"], "PASS")
                self.assertEqual(len(rec["digest"]), 64)

    def test_missing_current_target_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _base_fixture(root)
            (root / "scripts/check_example.py").unlink()
            report, _ = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertIn("scripts/check_example.py", report["before_after"]["after_rejected_set"])

    def test_broken_untracked_link_without_disposition_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _base_fixture(root)
            p = root / "docs/specs/example_contract.md"
            p.write_text(p.read_text() + "\n- Broken: `scripts/does_not_exist.py`\n")
            report, records = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertTrue(
                any(
                    r["path"] == "scripts/does_not_exist.py"
                    and r["disposition"] == "unresolved"
                    and r["verdict"] == "FAIL"
                    for r in records
                )
            )

    def test_mismatched_uncited_historical_successor_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest = _base_fixture(root)
            _write(root, "scripts/unrelated_gate.py", "print('unrelated')\n")
            manifest["entries"][1]["successor_paths"] = ["scripts/unrelated_gate.py"]
            manifest["entries"][1]["spec_cited_successors"] = ["scripts/unrelated_gate.py"]
            _write(root, mod.DEFAULT_DISPOSITIONS_REL, json.dumps(manifest, indent=2))
            report, records = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "FAIL")
            failed = [r for r in records if r["path"] == "scripts/check_legacy.py"][0]
            self.assertEqual(failed["verdict"], "FAIL")
            self.assertTrue(any("mismatched successor" in e for e in failed["errors"]))

    def test_vacuous_successor_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _base_fixture(root)
            _write(root, "scripts/check_renamed.py", "   \n\t\n")
            report, records = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "FAIL")
            failed = [r for r in records if r["path"] == "scripts/check_legacy.py"][0]
            self.assertEqual(failed["verdict"], "FAIL")
            self.assertTrue(any("vacuous" in e for e in failed["errors"]))

    def test_missing_generated_output_fails_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _base_fixture(root)
            (root / "artifacts/example/out.json").unlink()
            report, records = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "FAIL")
            failed = [r for r in records if r["path"] == "artifacts/example/out.json"][0]
            self.assertEqual(failed["verdict"], "FAIL")
            self.assertTrue(any("missing required generated output" in e for e in failed["errors"]))

    def test_unresolved_disposition_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest = _base_fixture(root)
            manifest["entries"][1]["disposition"] = "unresolved"
            _write(root, mod.DEFAULT_DISPOSITIONS_REL, json.dumps(manifest, indent=2))
            report, _ = mod.audit_repository(root, use_git=False)
            self.assertEqual(report["verdict"], "FAIL")


class TestRepositoryE2E(unittest.TestCase):
    def test_actual_repository_tracked_specs_pass_and_emit_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jsonl_path = Path(td) / "audit.jsonl"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_spec_evidence_references.py"),
                    "--jsonl-out",
                    str(jsonl_path),
                    "--json",
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertEqual(report["verdict"], "PASS")
            self.assertGreaterEqual(report["spec_files_scanned"], 404)
            self.assertEqual(len(report["before_after"]["before_rejected_set"]), 11)
            self.assertEqual(len(report["before_after"]["after_accepted_set"]), 11)
            self.assertEqual(report["before_after"]["after_rejected_set"], [])
            self.assertEqual(
                report["before_after"]["after_accepted_current"],
                ["scripts/check_cx_first_policy.py", "tests/test_check_cx_first_policy.py"],
            )
            lines = [json.loads(line) for line in jsonl_path.read_text().splitlines() if line.strip()]
            self.assertGreaterEqual(len(lines), 13)
            for row in lines:
                self.assertEqual(row["verdict"], "PASS")
                for field in ("spec", "path", "disposition", "expected_proof", "command", "digest", "verdict"):
                    self.assertIn(field, row)
                    self.assertTrue(row[field], f"empty {field} in {row}")


if __name__ == "__main__":
    unittest.main()
