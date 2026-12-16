"""Unit tests for scripts/check_jcq1z_metamorphic_restoration.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_jcq1z_metamorphic_restoration as mod  # noqa: E402

MANIFEST = "crates/franken-node/Cargo.toml"
STRESS_TARGET = "integration_connector_lifecycle_stress"
STRESS_FILE = f"crates/franken-node/tests/{STRESS_TARGET}.rs"
TARGET_FEATURES = {
    STRESS_TARGET: ["control-plane"],
    "connector_jcq1z_lifecycle_stress": ["control-plane"],
    "remote_cap_jcq1z_real_enforcement": ["remote-ops"],
    "session_auth_jcq1z_real_service": ["test-support"],
    "vef_receipt_jcq1z_real_service": [],
}


def _write(root: Path, rel_path: str, text: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _minimal_root(root: Path) -> None:
    manifest = """[package]
name = "frankenengine-node"
autotests = false

[features]
control-plane = []
remote-ops = []
test-support = []
"""
    for name, features in TARGET_FEATURES.items():
        manifest += f"""
[[test]]
name = "{name}"
path = "tests/{name}.rs"
required-features = {json.dumps(features)}
"""
        rel_path = f"crates/franken-node/tests/{name}.rs"
        _write(root, rel_path, (ROOT / rel_path).read_text(encoding="utf-8"))
    _write(root, MANIFEST, manifest)
    quarantine = []
    for rel_path in mod.LEGACY_TEST_FILES:
        if rel_path == STRESS_FILE:
            continue
        quarantine.append(rel_path)
        _write(
            root,
            rel_path,
            """//! Historical unregistered test draft.
fn historical_source_only_fixture() {}
""",
        )
    _write(root, ".ubsignore", "\n".join(quarantine) + "\n")
    _write(
        root,
        ".beads/issues.jsonl",
        json.dumps(_restoration_bead("open"))
        + "\n",
    )


def _restoration_bead(status: str) -> dict[str, object]:
    return {
        "id": mod.RESTORATION_BEAD,
        "title": f"[follow-up] {mod.RESTORATION_TITLE_FRAGMENT}",
        "status": status,
        "dependencies": [
            {
                "issue_id": mod.RESTORATION_BEAD,
                "depends_on_id": mod.PARENT_BEAD,
                "type": "parent-child",
            }
        ],
    }


def _replacement_bead(spec: dict[str, object], status: str = "open") -> dict[str, object]:
    legacy_files = tuple(str(path) for path in spec["legacy_files"])
    return {
        "id": spec["id"],
        "title": f"[bd-jcq1z split] {spec['title_fragment']}",
        "description": (
            "Replacement split with rch proof required; source-only drafts are "
            f"not cited as passing coverage. Covers: {' '.join(legacy_files)}"
        ),
        "status": status,
        "dependencies": [
            {
                "issue_id": spec["id"],
                "depends_on_id": mod.RESTORATION_BEAD,
                "type": "parent-child",
            }
        ],
    }


def _write_beads(root: Path, beads: list[dict[str, object]]) -> None:
    _write(
        root,
        ".beads/issues.jsonl",
        "".join(json.dumps(bead) + "\n" for bead in beads),
    )


class RealRepositoryTests(unittest.TestCase):
    def test_real_repository_guard_passes(self) -> None:
        result = mod.run_checks()
        self.assertEqual(result["verdict"], "PASS", self._failures(result))
        self.assertEqual(result["restoration_bead_id"], mod.RESTORATION_BEAD)
        self.assertEqual(len(result["legacy_test_files"]), 7)
        self.assertIn(STRESS_FILE, result["legacy_test_files"])
        self.assertEqual(
            {check["check_id"] for check in result["checks"]
             if check["check_id"].startswith("live Cargo test target: ")},
            {f"live Cargo test target: {name}" for name in TARGET_FEATURES},
        )

    def _failures(self, result: dict[str, object]) -> str:
        checks = result["checks"]
        if not isinstance(checks, list):
            return f"checks field is not a list: {checks!r}"
        return "\n".join(
            f"{check['check_id']}: {check['detail']}"
            for check in checks
            if isinstance(check, dict) and not check["pass"]
        )


class FixtureFailureTests(unittest.TestCase):
    def test_cargo_registration_of_legacy_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            crate_path = mod._crate_test_path(mod.LEGACY_TEST_FILES[0])
            _write(
                root,
                MANIFEST,
                (root / MANIFEST).read_text() + f"""

[[test]]
name = "bad_legacy_registration"
path = "{crate_path}"
""",
            )

            result = mod.run_checks(root)

        self.assertEqual(result["verdict"], "FAIL")
        failing = [
            check
            for check in result["checks"]
            if not check["pass"] and "not registered in Cargo" in check["check_id"]
        ]
        self.assertEqual(len(failing), 1)
        self.assertEqual(result["failed"], 1)

    def test_all_six_quarantined_sources_reject_aliased_registration(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            manifest = (root / MANIFEST).read_text()
            for rel_path in (root / ".ubsignore").read_text().splitlines():
                with self.subTest(path=rel_path):
                    alias = f"tests/../tests/{Path(rel_path).name}"
                    extra = f"\n[[bin]]\nname='alias'\npath='{alias}'\n"
                    _write(root, MANIFEST, manifest + extra)
                    result = mod.run_checks(root)
                    self.assertEqual(
                        [c["check_id"] for c in result["checks"] if not c["pass"]],
                        [f"legacy test not registered in Cargo: {rel_path}"],
                    )

    def test_each_live_target_must_be_executable_with_its_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            manifest = (root / MANIFEST).read_text()
            for name in TARGET_FEATURES:
                marker = f'path = "tests/{name}.rs"'
                for defect in ("test = false", "harness = false", "wrong path", "wrong feature"):
                    with self.subTest(target=name, defect=defect):
                        if defect == "wrong path":
                            changed = manifest.replace(marker, 'path = "tests/other.rs"')
                        elif defect == "wrong feature":
                            features = json.dumps(TARGET_FEATURES[name])
                            changed = manifest.replace(
                                f"{marker}\nrequired-features = {features}",
                                f'{marker}\nrequired-features = ["extra"]',
                            )
                        else:
                            changed = manifest.replace(marker, f"{marker}\n{defect}")
                        _write(root, MANIFEST, changed)
                        result = mod.run_checks(root)
                        self.assertEqual(
                            [c["check_id"] for c in result["checks"] if not c["pass"]],
                            [f"live Cargo test target: {name}"],
                        )

    def test_restored_target_cannot_disappear_or_be_double_registered(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            manifest = (root / MANIFEST).read_text()
            before, rest = manifest.split("[[test]]", 1)
            _, later = rest.split("[[test]]", 1)
            for label, changed in (
                ("absent", before + "[[test]]" + later),
                ("duplicate", manifest + f"\n[[test]]\nname='duplicate'\npath='tests/{STRESS_TARGET}.rs'\n"),
            ):
                with self.subTest(defect=label):
                    _write(root, MANIFEST, changed)
                    result = mod.run_checks(root)
                    self.assertEqual(
                        [c["check_id"] for c in result["checks"] if not c["pass"]],
                        [f"live Cargo test target: {STRESS_TARGET}"],
                    )

    def test_live_tests_cannot_be_hidden_by_ubs_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            patterns = (root / ".ubsignore").read_text()
            for pattern, expected in ((STRESS_FILE, 1), ("crates/franken-node/tests/*.rs", 5)):
                with self.subTest(pattern=pattern):
                    _write(root, ".ubsignore", patterns + pattern + "\n")
                    result = mod.run_checks(root)
                    self.assertEqual(result["failed"], expected)
                    self.assertIn(
                        f"live test included in UBS scan: {STRESS_FILE}",
                        [c["check_id"] for c in result["checks"] if not c["pass"]],
                    )

    def test_invalid_manifest_and_commented_autotests_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            manifest = (root / MANIFEST).read_text()
            for changed in (manifest + "[[broken", manifest.replace("autotests", "# autotests")):
                with self.subTest(tail=changed[-12:]):
                    _write(root, MANIFEST, changed)
                    self.assertEqual(mod.run_checks(root)["verdict"], "FAIL")

    def test_missing_follow_up_bead_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            _write(root, ".beads/issues.jsonl", "")

            result = mod.run_checks(root)

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(any(
            check["check_id"] == "follow-up bead exists" and not check["pass"]
            for check in result["checks"]
        ))

    def test_missing_ubsignore_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            entries = (root / ".ubsignore").read_text().splitlines()
            _write(root, ".ubsignore", "\n".join(entries[:-1]) + "\n")

            result = mod.run_checks(root)

        self.assertEqual(result["verdict"], "FAIL")
        failing_ids = {
            check["check_id"]
            for check in result["checks"]
            if not check["pass"]
        }
        self.assertIn(
            f"legacy test excluded from UBS live-code scan: {mod.LEGACY_TEST_FILES[-1]}",
            failing_ids,
        )

    def test_closed_follow_up_with_replacement_split_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            _write_beads(
                root,
                [_restoration_bead("closed")]
                + [_replacement_bead(spec) for spec in mod.REPLACEMENT_BEADS],
            )

            result = mod.run_checks(root)

        self.assertEqual(result["verdict"], "PASS", result)

    def test_completed_replacement_bead_still_satisfies_parent_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            replacement_beads = []
            for index, spec in enumerate(mod.REPLACEMENT_BEADS):
                replacement_beads.append(
                    _replacement_bead(spec, status="closed" if index == 0 else "open")
                )
            _write_beads(root, [_restoration_bead("closed")] + replacement_beads)

            result = mod.run_checks(root)

        self.assertEqual(result["verdict"], "PASS", result)

    def test_closed_follow_up_missing_replacement_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _minimal_root(root)
            _write_beads(
                root,
                [_restoration_bead("closed")]
                + [_replacement_bead(spec) for spec in mod.REPLACEMENT_BEADS[:-1]],
            )

            result = mod.run_checks(root)

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(any(
            check["check_id"] == "replacement bead exists: bd-jcq1z.2.4"
            and not check["pass"]
            for check in result["checks"]
        ))


if __name__ == "__main__":
    unittest.main()
