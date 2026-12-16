"""Unit tests for scripts/check_frankentui_contract.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_frankentui_contract",
    ROOT / "scripts" / "check_frankentui_contract.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestFixturePaths(TestCase):
    def test_contract_and_checklist_exist(self) -> None:
        self.assertTrue(mod.CONTRACT_PATH.is_file())
        self.assertTrue(mod.CHECKLIST_PATH.is_file())

    def test_required_event_codes_declared(self) -> None:
        self.assertIn("FRANKENTUI_CONTRACT_LOADED", mod.REQUIRED_EVENT_CODES)
        self.assertIn("FRANKENTUI_COMPONENT_UNMAPPED", mod.REQUIRED_EVENT_CODES)
        self.assertIn("FRANKENTUI_STYLING_VIOLATION", mod.REQUIRED_EVENT_CODES)


class TestDiscovery(TestCase):
    def test_discover_output_modules_finds_main(self) -> None:
        modules = mod.discover_output_modules(mod.MODULE_ROOT)
        self.assertIn("crates/franken-node/src/main.rs", modules)
        self.assertGreaterEqual(len(modules), 1)
        for path in ("cli.rs", "cli_handlers/shared.rs", "tools/operator_screens.rs",
                     "api/middleware.rs", "ops/native_replay.rs"):
            self.assertIn("crates/franken-node/src/" + path, modules)

    def test_discovery_separates_redirects_and_examples_from_output(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / mod.SOURCE_DIR
            src.mkdir(parents=True)
            cases = {
                "live": 'fn a(){eprint /* diagnostic */ !("warn");}',
                "also": '#[test] fn a(){} fn b(){ std::dbg!(2); }',
                "redirect": 'fn a(){child. /* forward */ stderr(Stdio::piped());}',
                "sink": 'fn a(){write!(io::stdout().lock(), "x");}',
                "helper": 'fn a(){emit_audit_diagnostic(foo);}',
                "conditional": '#[cfg(any(test, feature="a"))] fn a(){println!("x");}',
                "examples": r'''/// eprintln!("diagnostic")
                    fn a() {let message = r#"print!(); io::stderr();"#;}
                    #[cfg(all(test, unix))] fn b() {dbg!(1);}
                    #[test] fn c() {println!("test");}''',
            }
            for name, body in cases.items():
                (src / f"{name}.rs").write_text(body, encoding="utf-8")
            self.assertEqual(
                [Path(p).stem for p in mod.discover_output_modules(src, root)],
                ["also", "conditional", "helper", "live", "sink"],
            )


class TestVerification(TestCase):
    def test_run_checks_passes(self) -> None:
        ok, report = mod.run_checks()
        self.assertTrue(ok)
        self.assertEqual(report["bead_id"], "bd-34ll")
        self.assertFalse(report["errors"])

    def test_self_test_passes(self) -> None:
        ok, payload = mod.self_test()
        self.assertTrue(ok)
        self.assertEqual(payload["self_test"], "passed")

    def test_contract_uses_supplied_tree_and_enforces_every_group_member(self) -> None:
        spec = mod.load_checklist(mod.CHECKLIST_PATH)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / mod.SOURCE_DIR
            src.mkdir(parents=True)
            entry = src / "cli.rs"
            entry.write_text("enum Command {}", encoding="utf-8")
            guard = src / "guard.rs"
            guard.write_text(r'#[test] fn t(){println!("\x1b[m");} fn f(){dbg!(2);}', encoding="utf-8")
            hook = root / "checks.rs"
            hook.write_text('#[test]\nfn exact(){ assert!(enabled()); }', encoding="utf-8")
            spec["components"] = spec["components"][:1]
            component = spec["components"][0]
            member = guard.relative_to(root).as_posix()
            component.update(additional_modules=[member], snapshot_hook="checks.rs::exact")
            manifest = root / "checklist.json"

            def check():
                manifest.write_text(json.dumps(spec), encoding="utf-8")
                return mod.run_checks(manifest, mod.CONTRACT_PATH, src)

            ok, report = check()
            self.assertTrue(ok, report)
            self.assertEqual(report["mapped_component_count"], 2)
            for paths, reason in [
                ([], "output module not mapped"),
                ([member, member], "duplicate module"),
                ([member, "crates/franken-node/src/unknown.rs"], "missing or invalid"),
                ([member, "crates/franken-node/src/../src/cli.rs"], "missing or invalid"),
                ([member, None], "invalid source module"),
            ]:
                with self.subTest(paths=paths):
                    component["additional_modules"] = paths
                    ok, report = check()
                    self.assertFalse(ok)
                    self.assertTrue(any(reason in e for e in report["errors"]), report)
            component["additional_modules"] = [member]
            for content, expected in [
                (r'fn f(){println!(r"\x1b[0m");}', True),
                (r'fn f(){println!("\\x1b[0m");}', True),
                (r'fn f(){println!(concat!("\u{0_01B}", "[31m"));}', False),
                (r'fn f(){let x=b"\x1B[31m";}', False),
                ('fn f(){let x=r"\x1b[H";}', False),
                (r'#[cfg(test)] fn t(){} fn f(){print!("\x1b[");}', False),
            ]:
                with self.subTest(content=content):
                    guard.write_text(content, encoding="utf-8")
                    ok, report = check()
                    self.assertEqual(ok, expected, report)
                    bad = [event["module"] for event in report["events"]
                           if event["event_code"] == "FRANKENTUI_STYLING_VIOLATION"]
                    self.assertEqual(bad, [] if expected else [member])

            guard.write_text('fn out(){println!("ok");}', encoding="utf-8")
            for body in ('fn exact(){}', '/*\n#[test]\nfn exact(){}\n*/',
                         '#[test]\nfn almost(){}', 'const S: &str = "\n#[test]\nfn exact(){}\n";'):
                with self.subTest(body=body):
                    hook.write_text(body, encoding="utf-8")
                    ok, report = check()
                    self.assertFalse(ok)
                    self.assertTrue(any("snapshot_hook" in e for e in report["errors"]))

    def test_pending_checklist_item_is_rejected(self) -> None:
        checklist = mod.load_checklist(mod.CHECKLIST_PATH)
        checklist["checklist"][0]["status"] = "pending"

        with TemporaryDirectory(prefix="frankentui-test-") as tmp:
            tmp_path = Path(tmp)
            checklist_path = tmp_path / "checklist.json"
            checklist_path.write_text(json.dumps(checklist, indent=2), encoding="utf-8")

            ok, report = mod.run_checks(
                checklist_path=checklist_path,
                contract_path=mod.CONTRACT_PATH,
                module_root=mod.MODULE_ROOT,
            )

        self.assertFalse(ok)
        self.assertTrue(any("pending checklist requirements" in err for err in report["errors"]))


if __name__ == "__main__":
    main()
