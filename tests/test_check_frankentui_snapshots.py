from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from scripts import check_frankentui_snapshots as gate


class FrankentuiSnapshotCheckerTests(unittest.TestCase):
    def setUp(self):
        self.inventory = gate.load_inventory(gate.DEFAULT_INVENTORY)
        self.report = gate.load_json(gate.DEFAULT_REPORT)
        self.source = gate.registered_test_source().read_text(encoding="utf-8")

    def rejected(self, reason, *, report=None, source=None, directory=gate.DEFAULT_SNAPSHOT_DIR):
        ok, result = gate.evaluate(
            self.inventory, self.report if report is None else report,
            self.source if source is None else source, directory,
        )
        self.assertFalse(ok)
        self.assertTrue(any(reason in e for e in result["errors"]), result["errors"])

    def test_load_inventory_returns_unique_surface_names(self):
        self.assertEqual(len(set(self.inventory)), 12)
        self.assertIn("main_panel_render", self.inventory)
        self.assertIn("main_table_render", self.inventory)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.csv"
            for body in ("", "table\ntable\n", "../outside\n", "a,b\n"):
                with self.subTest(body=body):
                    path.write_text("surface_name\n" + body, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        gate.load_inventory(path)

    def test_evaluate_passes_for_valid_report(self):
        self.assertEqual(gate.registered_test_source(), gate.DEFAULT_TEST_SOURCE)
        ok, payload = gate.evaluate(self.inventory, self.report, self.source, gate.DEFAULT_SNAPSHOT_DIR)
        self.assertTrue(ok, payload["errors"])
        self.assertEqual(payload["errors"], [])
        self.assertEqual(payload["interaction_replay_count"], 4)
        self.assertEqual(len(payload["events"]), 16)

    def test_registration_rejects_disabled_or_commented_out_module(self):
        target = gate.SNAPSHOT_TARGET
        declaration = f'[[test]]\nname = "{target}"\npath = "tests/{target}.rs"\n'
        variants = [
            ("", ""),
            (declaration + "test = false\n", ""),
            (declaration + 'required-features = ["absent"]\n', ""),
            (declaration, "/*"),
            (declaration, "#[cfg(any())]"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (toml, prefix) in enumerate(variants):
                with self.subTest(case=idx):
                    root = Path(tmp) / str(idx)
                    crate = root / "crates/franken-node"
                    (crate / "tests").mkdir(parents=True)
                    (crate / "Cargo.toml").write_text(toml, encoding="utf-8")
                    (crate / f"tests/{target}.rs").write_text(
                        prefix + '\n#[path = "../../../tests/tui/frankentui_snapshots.rs"]\n'
                        'mod frankentui_snapshots;\n' + ("*/" if prefix == "/*" else ""),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ValueError):
                        gate.registered_test_source(root)

    def test_malformed_reports_name_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            for idx, data in enumerate(("{", "[]", "false")):
                report = Path(tmp) / f"bad-{idx}.json"
                report.write_text(data, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, report.name):
                    gate.load_json(report)

    def test_evaluate_fails_on_new_snapshot_status(self):
        self.report["snapshots"][0]["status"] = "new"
        self.rejected("unapproved new snapshot")
        self.report["snapshots"][0]["status"] = "fail"
        self.rejected("snapshot failed")

    def test_evaluate_fails_on_missing_pattern_coverage(self):
        self.report["interaction_replays"].pop()
        self.rejected("missing mandatory interaction patterns")

    def test_evaluate_fails_if_baseline_snapshot_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for baseline in gate.DEFAULT_SNAPSHOT_DIR.glob("*.snap"):
                if baseline.name != "main_table_render.snap":
                    (directory / baseline.name).write_bytes(baseline.read_bytes())
            self.rejected("baseline snapshot missing", directory=directory)
            (directory / "main_table_render.snap").write_bytes(b"unexpected replacement\n")
            self.rejected("Rust fixture digest", directory=directory)

    def test_only_exact_rows_and_boolean_results_count(self):
        for field, value in (("final_snapshot_match", "false"), ("final_snapshot_match", 1),
                             ("steps_count", 0), ("status", "fail"), ("replay_name", "wrong")):
            with self.subTest(field=field, value=value):
                bad = copy.deepcopy(self.report)
                bad["interaction_replays"][0][field] = value
                self.rejected("interaction replay failed", report=bad)
        for field in ("test_name", "baseline_path", "diff_path"):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.report)
                bad["snapshots"][0][field] = "wrong"
                self.rejected("incorrect surface test", report=bad)
        for key in ("snapshots", "interaction_replays"):
            with self.subTest(key=key):
                bad = copy.deepcopy(self.report)
                bad[key].insert(0, {**bad[key][0], "status": "fail"})
                self.rejected("duplicate", report=bad)
        self.report["summary"]["snapshot_fail"] = False
        self.rejected("report.summary")
        self.report["terminal"]["seed"] = "changed"
        self.rejected("terminal")

    def test_comments_and_unasserted_screens_cannot_supply_coverage(self):
        self.rejected("missing Rust snapshot assertions", source="/*\n" + self.source + "\n*/")
        for text, reason in [
            ('snapshot_test!(snapshot_main_panel_render, "main_panel_render");', "incorrect surface"),
            ('assert_eq!(sim["final_screen"], SCREEN);', "missing Rust snapshot assertions"),
            ("fn replay_navigation_cycle_matches_snapshot()", "interaction replay failed"),
        ]:
            with self.subTest(text=text):
                self.assertIn(text, self.source)
                self.rejected(reason, source=self.source.replace(text, f"/* {text} */"))

    def test_self_test_passes(self):
        gate.self_test()


if __name__ == "__main__":
    unittest.main()
