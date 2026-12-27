"""Runner tests with command adapters and a separate opt-in native file check."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path, PurePosixPath
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
NATIVE_BIN = os.environ.get("FRANKEN_NODE_BIN")
sys.path.insert(0, str(ROOT))
from scripts import project_compat_runner as runner


def case(name: str = "answer", entry: str = "main.js") -> dict:
    return {"id": name, "category": "commonjs", "entry": entry,
            "files": {entry: "console.log(require('./answer.js'));\n",
                      "answer.js": "module.exports = 42;\n"},
            "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0}}


def corpus(*cases: dict) -> dict:
    return {"schema_version": runner.SCHEMA, "cases": list(cases) or [case()]}


def contract(path: Path, sources: list[str]) -> Path:
    value = {key: val for key, val in case().items() if key != "files"}
    path.write_bytes(runner.encoded({**value, "schema_version": runner.CAPTURE_SCHEMA, "sources": sources}))
    return path


class OfflinePackageProbeTests(unittest.TestCase):
    def test_refuses_aliased_references_before_setup(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "records.jsonl"
            tree = Path(td) / "node_modules"
            tree.mkdir()
            node = str(runner.executable("node"))
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/probe_npm_ecosystem.sh"), "--bin", sys.executable,
                 "--node", node, "--bun", node, "--node-modules-dir", str(tree), "--out-jsonl", str(target)],
                cwd=td, env={"PATH": os.environ["PATH"]}, text=True, capture_output=True, timeout=15, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Node and Bun references must be different runtime binaries", result.stderr)
            self.assertFalse(target.exists())

    def test_refuses_bad_inputs_before_running_any_package_or_installer(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            packages = root / "node_modules"
            package = packages / "ms"
            package.mkdir(parents=True)
            output = root / "observations.jsonl"

            def refuse(reason, *, target=output, **overrides):
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/probe_npm_ecosystem.sh"),
                     "--bin", sys.executable, "--node-modules-dir", str(packages),
                     "--out-jsonl", str(target)],
                    cwd=root, env={"PATH": os.environ["PATH"], **overrides},
                    text=True, capture_output=True, timeout=15, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
                self.assertFalse(target.exists())

            refuse("cannot read ms@2.1.3 manifest")
            refuse("outside the package tree", target=package / "results.jsonl")
            refuse("unset ambient runtime overrides", NODE_OPTIONS="--expose-gc")
            (package / "package.json").write_text('{"name":"ms","version":"2.1.2"}')
            refuse("expected ms@2.1.3")
            # A normal executable link is safe to copy. Its target must stay
            # within the fixture even when the file is outside the direct pins.
            executables = packages / ".bin"
            executables.mkdir()
            (package / "cli.js").write_text("console.log('unreachable');")
            (executables / "cli").symlink_to("../ms/cli.js")
            refuse("expected ms@2.1.3")
            (root / "outside.js").write_text("console.log('outside');")
            (executables / "escape").symlink_to("../../outside.js")
            refuse("unsafe symbolic link")


class ValidationTests(unittest.TestCase):
    def test_worker_timing_preserves_the_control_race_and_rejects_bad_ordering(self):
        worker = {"supervisor_pid": 101, "worker_pid": 102, "control_observed_ms": 8,
                  "deadline_observed_ms": None, "reaped_before_control": False,
                  "cancel_sent_ms": 10, "forced_cleanup_requested_ms": 16,
                  "reaped_ms": 18, "outcome_observed_ms": 20}
        view = {"worker_lifecycle": worker, "outcome_kind": "interrupted", "cancel_to_reap_ms": 8,
                "process_observation": "worker_reaped"}
        timing = runner.worker_timing(view, 101)
        self.assertEqual(timing["cancel_to_reap_ms"], 8)
        self.assertNotIn("worker_pid", timing)
        self.assertNotIn("supervisor_pid", timing)
        self.assertIsNone(runner.worker_timing(view, 102))
        # Exercise only the redaction of a failed command. No diagnostic
        # can turn the failed audit into a completed worker observation.
        journal = {"session_nonce": "session", "indeterminate_provider_calls": 1,
                   "admitted_provider_calls": 2, "returned_provider_calls": 1}
        failed = dict(view, schema_version="franken-node/runtime-worker-audit-cli/v1",
                      command="runtime.supervision-audit", source="authenticated_native_session",
                      ok=False, session_nonce="session", external_outcomes="not_established",
                      incomplete_reasons=["terminal_effects_unproven", "outstanding_provider_calls"],
                      provider_journal=journal, detail="private operator detail")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_bytes(runner.encoded(failed))
            summary = runner.incomplete_worker_observation(path, "supervision-audit", "session", 101)
            self.assertEqual(summary, dict(timing, external_outcomes="not_established", indeterminate_provider_calls=1))
            self.assertEqual(runner.incomplete_worker_observation(path, "supervision-audit", "other", 101), {})
            journal["returned_provider_calls"] = 2
            path.write_bytes(runner.encoded(failed))
            summary = runner.incomplete_worker_observation(path, "supervision-audit", "session", 101)
            self.assertNotIn("indeterminate_provider_calls", summary)
        for field, value in (("deadline_observed_ms", 9), ("reaped_before_control", True),
                             ("cancel_sent_ms", 7), ("forced_cleanup_requested_ms", 19),
                             ("forced_cleanup_requested_ms", 9), ("reaped_ms", None),
                             ("outcome_observed_ms", 17), ("outcome_observed_ms", 2**32 - 1)):
            with self.subTest(field=field, value=value), patch.dict(worker, {field: value}):
                self.assertIsNone(runner.worker_timing(view, 101))
        view["outcome_kind"] = "control_stopped"
        self.assertIsNone(runner.worker_timing(view, 101))
        worker["forced_cleanup_requested_ms"] = None
        self.assertEqual(runner.worker_timing(view, 101)["reaped_ms"], 18)
        worker.update(reaped_before_control=True, cancel_sent_ms=None, control_observed_ms=18)
        self.assertIsNone(runner.worker_timing(view, 101))
        view["cancel_to_reap_ms"] = None
        self.assertIsNone(runner.worker_timing(view, 101)["cancel_sent_ms"])

    def test_bun_consumes_only_an_immediate_separator_after_the_entry(self):
        value = case()
        value["conditions"] = ["development"]
        for args in ([], ["--flag"], ["a", "--", "b"], ["--"], ["--", "--", "a b"]):
            with self.subTest(args=args):
                value["args"] = args
                binary = Path("renamed-runtime")
                prefix = [str(binary), "--conditions=development", "./main.js"]
                self.assertEqual(runner.reference_command(binary, value), prefix + args)
                command = runner.reference_command(binary, value, bun=True)
                self.assertEqual(command[:3], prefix)
                self.assertEqual(command[3:], (["--"] if args and args[0] == "--" else []) + args)
                self.assertEqual(value["args"], args)

    def test_entry_traverses_workspace_and_private_dependency_links(self):
        value = case()
        value["files"].update({"packages/app/package.json": "{}",
                               "packages/lib/package.json": "{}",
                               "packages/lib/main.cjs": ""})
        value["package_links"] = {"node_modules/app": "packages/app",
                                  "packages/app/node_modules/lib": "packages/lib"}
        value["entry"] = "node_modules/app/node_modules/lib/main.cjs"
        runner.validate_corpus(corpus(value))
        self.assertEqual(runner.reference_command(Path("node"), value)[1], "./" + value["entry"])
        value["entry"] = "node_modules/app/node_modules/lib/missing.cjs"
        with self.assertRaisesRegex(ValueError, "entry must name"):
            runner.validate_corpus(corpus(value))

    def test_virtual_store_requires_physical_package_targets(self):
        value = case()
        for target in ("node_modules/ordinary", "node_modules/.pnpm",
                       "node_modules/.pnpm/p@1", "node_modules/.pnpm/p@1/node_modules/.bin/p"):
            with self.subTest(target=target):
                value["files"][target + "/package.json"] = "{}"
                value["package_links"] = {"node_modules/p": target}
                with self.assertRaisesRegex(ValueError, "invalid local package link"):
                    runner.validate_corpus(corpus(value))
                del value["files"][target + "/package.json"]
        physical = "node_modules/.pnpm/p@1/node_modules/p"
        value["files"][physical + "/package.json"] = "{}"
        value["package_links"] = {"node_modules/p": physical, physical: "packages/p"}
        value["files"]["packages/p/package.json"] = "{}"
        with self.assertRaisesRegex(ValueError, "collision"):
            runner.validate_corpus(corpus(value))

    def test_local_links_require_disjoint_install_paths_and_captured_targets(self):
        value = case()
        value["files"]["packages/p/package.json"] = "{}"
        for link, target in [
            ("node_modules/p", "packages/missing"), ("node_modules/p", "../p"),
            ("node_modules/p", "/tmp/p"), ("lib/p", "packages/p"),
            ("node_modules/.bin/p", "packages/p"), ("node_modules/p/nested", "packages/p"),
            ("node_modules/p", "node_modules/other"),
        ]:
            value["package_links"] = {link: target}
            with self.subTest(link=link, target=target), self.assertRaises(ValueError):
                runner.validate_corpus(corpus(value))
        value["package_links"] = {"node_modules/@scope/p": "packages/p"}
        runner.validate_corpus(corpus(value))
        value["files"]["packages/p/index.cjs"] = ""
        for entry in ("node_modules/@scope/p", "node_modules/@scope/p/index.cjs"):
            value["entry"] = entry
            runner.validate_corpus(corpus(value))
            self.assertEqual(runner.reference_command(Path("node"), value)[1], "./" + entry)
        for entry in ("node_modules/@scope/prefix", "node_modules/@scope/p/missing.js",
                      "node_modules/@scope/p/package.json"):
            value["entry"] = entry
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                runner.validate_corpus(corpus(value))
        value["entry"] = "main.js"
        for conflict in ("node_modules", "node_modules/@scope", "node_modules/@scope/p",
                         "node_modules/@scope/p/index.js"):
            value["files"][conflict] = ""
            with self.subTest(conflict=conflict), self.assertRaises(ValueError):
                runner.validate_corpus(corpus(value))
            del value["files"][conflict]

    def test_directory_namespace_scope_uses_captured_paths_not_filename_suffixes(self):
        fixture = {
            "id": "directory-scope", "category": "directory-entry", "entry": "app.js",
            "files": {"app.js/index.cjs": "console.log(42);", "packages/tool/package.json": "{}",
                      "packages/tool/index.cjs": "console.log(42);"},
            "package_links": {"node_modules/@scope/tool": "packages/tool"},
            "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0},
        }
        for entry, expected in [
            ("app.js", ["app.js/.franken-node"]),
            ("node_modules/@scope/tool", ["packages/tool/.franken-node"]),
            ("node_modules/@scope/tool/index.cjs", []),
            ("packages/tool/index.cjs", []),
            (".", []),
        ]:
            with self.subTest(entry=entry):
                fixture["entry"] = entry
                runner.validate_corpus(corpus(fixture))
                self.assertEqual(runner.directory_entry_namespace_paths(fixture), expected)

    def test_equal_delta_hashes_do_not_establish_equivalence_under_different_scopes(self):
        observation = {"filesystem_delta": {"status": "complete", "sha256": "raw",
                        "comparison_delta": {"sha256": "same"},
                        "comparison_scope": {
                            "basis": "captured_directory_operand",
                            "observer_exclusions": list(runner.workspace_effects.EXCLUSIONS),
                            "excluded_paths": ["app/.franken-node"],
                            "excluded_boundary_types": ["absent", "directory"],
                            "excluded_change_authorship": "not_established",
                        }}}
        other = json.loads(json.dumps(observation))
        other["filesystem_delta"]["sha256"] = "different raw observations"
        self.assertFalse(runner.filesystem_mismatch(observation, other))
        other["filesystem_delta"]["comparison_scope"]["excluded_paths"] = ["other/.franken-node"]
        self.assertTrue(runner.filesystem_mismatch(observation, other))
        other["filesystem_delta"].pop("comparison_scope")
        self.assertTrue(runner.filesystem_mismatch(observation, other))
        observation["filesystem_delta"].pop("comparison_scope")
        self.assertTrue(runner.filesystem_mismatch(observation, other))
        for scope in [
            None, {}, {"excluded_paths": []},
            {"basis": "captured_directory_operand",
             "observer_exclusions": list(runner.workspace_effects.EXCLUSIONS),
             "excluded_paths": ["../app/.franken-node"],
             "excluded_boundary_types": ["absent", "directory"],
             "excluded_change_authorship": "not_established"},
        ]:
            with self.subTest(scope=scope):
                observation["filesystem_delta"]["comparison_scope"] = scope
                other["filesystem_delta"]["comparison_scope"] = scope
                self.assertTrue(runner.filesystem_mismatch(observation, other))
        for side in (observation, other):
            side["filesystem_delta"].pop("comparison_scope")
            side["filesystem_delta"].pop("comparison_delta")
        self.assertTrue(runner.filesystem_mismatch(observation, other))
        other["filesystem_delta"]["sha256"] = "raw"
        self.assertFalse(runner.filesystem_mismatch(observation, other))

    def test_capture_preserves_bounded_package_conditions(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            value = case()
            for path, source in value["files"].items():
                (root / path).write_text(source)
            request = contract(root / "request.json", list(value["files"]))
            spec = json.loads(request.read_bytes())
            spec["conditions"] = ["development", "-literal"]
            request.write_bytes(runner.encoded(spec))
            captured = runner.capture_project(root, request)
            self.assertEqual(captured["cases"][0]["conditions"], spec["conditions"])
            for invalid in ("dev", [None], [""], ["a\n"], ["\x85"], ["é" * 65], ["a"] * 63):
                captured["cases"][0]["conditions"] = invalid
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "condition"):
                    runner.validate_corpus(captured)

    def test_valid_project_and_stable_fingerprint(self):
        value = corpus()
        self.assertEqual(runner.validate_corpus(value), value)
        reordered = {"cases": value["cases"], "schema_version": runner.SCHEMA}
        self.assertEqual(runner.digest(runner.encoded(value)), runner.digest(runner.encoded(reordered)))

    def test_unsafe_paths(self):
        for path in ("../secret", "/absolute.js", "a/../../b", "a//b", "./main.js",
                     "a\\b", "C:/drive.js", "", "a/./b", ".git/config", ".franken-node/state"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                runner.relative_path(path)

    def test_directory_entry_must_be_part_of_the_captured_tree(self):
        value = case()
        value["files"] = {"apps/main/index.js": "", "settings.json": "{}"}
        for entry in (".", "apps", "apps/main", "apps/main/index.js"):
            with self.subTest(entry=entry):
                value["entry"] = entry
                runner.validate_corpus(corpus(value))
        for entry in ("app", "apps/m", "apps/missing", "apps/../apps/main",
                      "/apps/main", "settings.json", "./apps", ".git"):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                value["entry"] = entry
                runner.validate_corpus(corpus(value))

    def test_typescript_capture_retains_entry_suffix_and_original_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for suffix in (".ts", ".mts", ".cts"):
                entry = "src/app" + suffix
                with self.subTest(entry=entry):
                    project = root / suffix[1:]
                    (project / "src").mkdir(parents=True)
                    source = b"const answer: number = 42;\r\nconsole.log(answer);\r\n"
                    (project / entry).write_bytes(source)
                    spec = {**case(entry=entry), "schema_version": runner.CAPTURE_SCHEMA,
                            "sources": ["src"]}
                    del spec["files"]
                    request = root / "capture.json"
                    request.write_bytes(runner.encoded(spec))
                    captured = runner.capture_project(project, request)["cases"][0]
                    self.assertEqual(captured["entry"], entry)
                    self.assertEqual(captured["files"][entry].encode(), source)

    def test_invalid_corpora(self):
        invalid = [corpus(case(), case()), {"schema_version": runner.SCHEMA, "cases": []}]
        for mutate in (
            lambda c: c["cases"][0].update(entry="absent.js"),
            lambda c: c["cases"][0].update(args="--bad"),
            lambda c: c["cases"][0].update(unknown=True),
            lambda c: c["cases"][0]["expected"].update(exit_code=True),
            lambda c: c["cases"][0]["expected"].update(exit_code=-1),
            lambda c: c["cases"][0]["files"].update({"answer.js/child": "collision"}),
            lambda c: c["cases"][0]["files"].update({"large.js": "x" * (runner.MAX_PROJECT_BYTES + 1)}),
        ):
            value = corpus()
            mutate(value)
            invalid.append(value)
        for value in invalid:
            with self.subTest(value=str(value)[:100]), self.assertRaises(ValueError):
                runner.validate_corpus(value)

    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "corpus.json"
            path.write_text('{"schema_version":"x","schema_version":"y","cases":[]}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                runner.load_corpus(path)

    def test_missing_binary_does_not_fallback(self):
        with self.assertRaisesRegex(ValueError, "executable not found"):
            runner.executable("/definitely-not-installed/franken-node")

    def test_project_capture_enforces_tree_and_byte_bounds(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir()
            (project / "main.js").write_bytes(b"42\r\n")
            (project / "empty").mkdir()
            (project / "outside").symlink_to(root)
            os.mkfifo(project / "pipe")
            for sources in (["../outside"], [".git"], ["main.js", "main.js"],
                            ["empty", "empty/file"], ["empty"],
                            ["outside"], ["outside/project/main.js"], ["pipe"], ["absent"]):
                with self.subTest(sources=sources), self.assertRaises((OSError, ValueError)):
                    runner.capture_project(project, contract(root / "case.json", sources))
            with patch.object(runner, "MAX_PROJECT_BYTES", 3), self.assertRaisesRegex(ValueError, "byte limit"):
                runner.capture_project(project, contract(root / "case.json", ["main.js"]))
            (project / "src").mkdir()
            (project / "src" / "a").write_text("one")
            (project / "src" / "b").write_text("two")
            with patch.object(runner, "MAX_FILES", 1), self.assertRaisesRegex(ValueError, "file count"):
                runner.capture_project(project, contract(root / "case.json", ["src"]))
            request = contract(root / "case.json", ["src", "main.js"])
            with patch.object(runner, "MAX_PROJECT_BYTES", 10):
                captured = runner.capture_project(project, request)
                self.assertEqual(captured["cases"][0]["files"], {"main.js": "42\r\n", "src/a": "one", "src/b": "two"})
            with patch.object(runner, "MAX_PROJECT_BYTES", 9), self.assertRaisesRegex(ValueError, "byte limit"):
                runner.capture_project(project, request)

    def test_binary_capture_round_trips_without_changing_text_representation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            contents = {"main.js": b"// text\r\n", "invalid.bin": b"\xff\x80", "nul": b"a\0b"}
            for path, data in contents.items():
                (root / path).write_bytes(data)
            captured = runner.capture_project(root, contract(root / "contract.json", list(contents)))
            fixture = captured["cases"][0]
            self.assertEqual(fixture["files"], {"main.js": "// text\r\n",
                             "invalid.bin": {"base64": "/4A="}, "nul": {"base64": "YQBi"}})
            staged = root / "copy"
            runner.stage(fixture, staged)
            for path, data in contents.items():
                self.assertEqual((staged / path).read_bytes(), data)

    def test_binary_content_validation_and_limits(self):
        with patch.object(runner, "MAX_PROJECT_BYTES", 2):
            self.assertEqual(runner.content_bytes({"base64": "AP8="}, "data"), b"\x00\xff")
            for invalid in ("AAAA", "AP9=", "AA", "%%==", "é", "AQI=\n", None):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    runner.content_bytes({"base64": invalid}, "data")
            with self.assertRaises(ValueError):
                runner.content_bytes({"base64": "", "length": 0}, "data")
        fixture = case()
        fixture["files"] = {"main.js": "", "a": {"base64": "AP8="}, "b": {"base64": "AP8="}}
        with patch.object(runner, "MAX_PROJECT_BYTES", 3), self.assertRaisesRegex(ValueError, "project exceeds"):
            runner.validate_corpus(corpus(fixture))

    def test_project_capture_rejects_replaced_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "main.js").write_text("original")
            (root / "replacement").write_text("changed!")
            request = contract(root / "case.json", ["main.js"])
            real_open = os.open

            def replace_before_open(path, *args, **kwargs):
                if path == "main.js" and kwargs.get("dir_fd") is not None:
                    (root / "replacement").replace(root / "main.js")
                return real_open(path, *args, **kwargs)

            with patch.object(os, "open", side_effect=replace_before_open), self.assertRaisesRegex(ValueError, "changed"):
                runner.capture_project(root, request)

    def test_committed_project_collection_is_executable(self):
        directory = ROOT / "fixtures/compatibility/projects"
        combined = runner.load_corpus_directory(directory)
        manifests = [runner.load_corpus(path) for path in sorted(directory.glob("*.json"))]
        self.assertEqual(combined["cases"], [case for value in manifests for case in value["cases"]])
        self.assertGreater(len(combined["cases"]), len(runner.load_corpus(runner.DEFAULT_CORPUS)["cases"]))

    def test_directory_keeps_manifest_order_and_rejects_duplicate_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "b.json").write_bytes(runner.encoded(corpus(case("second"))))
            (root / "a.json").write_bytes(runner.encoded(corpus(case("first"))))
            combined = runner.load_corpus_directory(root)
            self.assertEqual([value["id"] for value in combined["cases"]], ["first", "second"])
            self.assertEqual(combined["cases"][0]["expected"], case("first")["expected"])
            (root / "b.json").write_bytes(runner.encoded(corpus(case("first"))))
            with self.assertRaisesRegex(ValueError, "duplicate case id"):
                runner.load_corpus_directory(root)

    def test_directory_refuses_empty_invalid_or_oversized_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "JSON manifests"):
                runner.load_corpus_directory(root)
            path = root / "invalid.json"
            path.write_text("{}")
            with self.assertRaisesRegex(ValueError, "missing"):
                runner.load_corpus_directory(root)
            path.write_bytes(runner.encoded(corpus(case("first"), case("second"))))
            with patch.object(runner, "MAX_CASES", 1):
                with self.assertRaisesRegex(ValueError, "cases"):
                    runner.load_corpus_directory(root)

    def test_shared_project_collection_preserves_files_links_and_order(self):
        source = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("workspace-links.corpus.json"))["cases"][0]
        snapshot = {key: source[key] for key in ("files", "package_links")}
        metadata = {k: v for k, v in source.items() if k not in snapshot}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("b", "a"):
                shared = {"schema_version": runner.SHARED_SCHEMA, "project": snapshot,
                          "cases": [{**metadata, "id": name}]}
                (root / f"{name}.json").write_bytes(runner.encoded(shared))
            combined = runner.load_corpus_directory(root)
            self.assertEqual(combined["project"], snapshot)
            expected = [{**source, "id": name} for name in ("a", "b")]
            self.assertEqual(runner.project_cases(combined), expected)
            (root / "c.json").write_bytes(runner.encoded(corpus(case("other"))))
            mixed = runner.load_corpus_directory(root)
            self.assertEqual(mixed["schema_version"], runner.SCHEMA)
            self.assertEqual(mixed["cases"], [*expected, case("other")])
            with patch.object(runner, "MAX_MANIFEST_BYTES", len(runner.encoded(mixed)) - 1):
                with self.assertRaisesRegex(ValueError, "manifest exceeds"):
                    runner.load_corpus_directory(root)


@unittest.skipUnless(os.name == "posix" and shutil.which("node"), "requires POSIX and Node reference")
class ExecutionTests(unittest.TestCase):
    def test_pnpm_capture_retains_transitive_version_after_relocation(self):
        fixture = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("workspace-links.corpus.json"))["cases"][1]
        source = self.root / "source"
        for name, content in fixture["files"].items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        raw_links = {
            "node_modules/service": ".pnpm/service@1.0.0/node_modules/service",
            "node_modules/@fixture/value": "../.pnpm/@fixture+value@2.0.0/node_modules/@fixture/value",
            "node_modules/.pnpm/service@1.0.0/node_modules/@fixture/value":
                "../../../@fixture+value@1.0.0/node_modules/@fixture/value",
        }
        for name, raw in raw_links.items():
            link = source / name
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(raw)
        spec = {k: v for k, v in fixture.items() if k not in ("files", "package_links")}
        request = self.root / "capture.json"
        request.write_bytes(runner.encoded({**spec, "schema_version": runner.CAPTURE_SCHEMA,
                                            "sources": ["main.mjs", "node_modules"]}))
        captured = runner.capture_project(source, request)
        self.assertEqual(captured["cases"], [fixture])
        source.rename(self.root / "archived-source")
        destination = self.root / "replay"
        runner.stage(captured["cases"][0], destination)
        for name, raw in raw_links.items():
            self.assertEqual(os.readlink(destination / name), raw)
        result = subprocess.run([self.node, "./main.mjs"], cwd=destination, capture_output=True,
                                timeout=10, check=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"service-v1 app-v2\n", b""))

    def test_npm_workspace_capture_replays_after_source_moves(self):
        fixture = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("workspace-links.corpus.json"))["cases"][0]
        source = self.root / "source"
        # Lay out physical packages independently, then create the links an
        # offline npm workspace install produces. Capture must never follow them.
        for name, content in fixture["files"].items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        installed = source / "node_modules"
        (installed / "@demo").mkdir(parents=True)
        (installed / "counter").symlink_to("../packages/counter")
        worker = installed / "@demo/worker"
        worker.symlink_to("../../packages/worker")
        request = self.root / "capture.json"
        spec = {k: v for k, v in fixture.items() if k not in ("files", "package_links")}
        sources = ["package.json", "main.cjs", "packages", "node_modules"]
        request.write_bytes(runner.encoded({**spec, "schema_version": runner.CAPTURE_SCHEMA,
                                            "sources": sources}))
        captured = runner.capture_project(source, request)
        self.assertEqual(captured["cases"], [fixture])
        worker.unlink()
        worker.symlink_to(source / "packages/worker")
        with self.assertRaises(ValueError):
            runner.capture_project(source, request)
        source.rename(self.root / "archived-source")
        destination = self.root / "fresh-project"
        runner.stage(captured["cases"][0], destination)
        result = subprocess.run([self.node, "main.cjs"], cwd=destination, capture_output=True,
                                timeout=10, check=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"42\n", b""))

    def setUp(self):
        overrides = {key: "" for key in os.environ if key.startswith("FRANKEN_NODE_")}
        overrides.update({key: "" for key in ("NODE_OPTIONS", "NODE_PATH", "BUN_OPTIONS",
                                             "LD_PRELOAD", "DYLD_INSERT_LIBRARIES")})
        environment = patch.dict(os.environ, overrides)
        environment.start()
        self.addCleanup(environment.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.native = self.root / "candidate-test-double"
        # An explicitly synthetic command adapter. This does not execute JS and
        # its PASS results test the harness, not franken-engine compatibility.
        self.native.write_text(f"#!{sys.executable}\n" + '''
import json, pathlib, sys, time
if sys.argv[1:] == ['ops', 'health-check', '--json']:
    print(json.dumps({"schema_version": "franken-node/ops-health-check-cli/v1",
                      "command": "ops.health-check", "git_sha": "1" * 40,
                      "pass": False, "source_revision": {
                          "schema_version": "franken-node/source-revision/v1",
                          "franken_node_commit": "1" * 40, "franken_engine_commit": "2" * 40}}))
    raise SystemExit(0)
if sys.argv[1:] == ['--version']:
    print('candidate-test-double 1')
    raise SystemExit(0)
if sys.argv[1] == 'init':
    assert sys.argv[2:] == ['--profile', 'balanced', '--out-dir', '.']
    raise SystemExit(0)
assert sys.argv[1] == 'run'
assert sys.argv[3:8] == ['--policy', 'balanced', '--runtime', 'franken-engine', '--console-only']
entry = pathlib.Path(sys.argv[2]).name
if entry == 'hang.js':
    time.sleep(20)
if entry == 'flood.js':
    print('x' * 8192)
elif entry == 'wrong.js':
    print('wrong')
elif entry == 'exit.js':
    sys.stderr.write('expected failure\\n')
    raise SystemExit(7)
elif entry == 'isolated.js':
    print(0 if pathlib.Path('reference-created.txt').exists() else 42)
elif entry == 'triad-isolated.js':
    print(0 if pathlib.Path('other-runtime.txt').exists() else 42)
    pathlib.Path('other-runtime.txt').write_text('created')
else:
    print(42)
''')
        self.native.chmod(0o700)
        self.node = runner.executable("node")
        self.bun = self.root / "bun-reference-test-double"
        # A distinct executable wrapper around real Node. It only tests triad
        # orchestration and disagreement classification; it is NOT Bun evidence.
        self.bun.write_text(
            f"#!{sys.executable}\nimport os, sys\n"
            f"os.execv({str(self.node)!r}, [{str(self.node)!r}, *sys.argv[1:]])\n")
        self.bun.chmod(0o700)

    def run_cases(self, *cases, **kwargs):
        return runner.run_corpus(corpus(*cases), self.native, self.node,
                                 self.root / "artifacts", **kwargs)

    def run_triad(self, *cases, bun=None, **kwargs):
        return runner.run_corpus(corpus(*cases), self.native, self.node,
                                 self.root / "artifacts", bun=bun or self.bun, **kwargs)

    def test_case_jobs_reject_invalid_bounds_and_ambiguous_staging_before_launch(self):
        for count in (True, 0, -1, 9, 1.5, "2", None):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "--jobs"):
                self.run_cases(case(), jobs=count)
        with self.assertRaisesRegex(ValueError, "--prepare-only"):
            self.run_cases(case(), prepare_only=True, jobs=2)
        with self.assertRaisesRegex(ValueError, "node_modules"):
            self.run_cases(case(), case("node_modules"), jobs=2)
        with patch("sys.stdout"):
            self.assertEqual(runner.main(["--jobs", "2", "--jobs", "3", "--bin", str(self.native),
                                          "--artifacts-dir", str(self.root / "artifacts")]), 2)
        self.assertFalse((self.root / "artifacts").exists())

    def test_parallel_checkpoint_preserves_a_later_failure_before_the_first_case_finishes(self):
        # A real Node guest waits for the coordinator's publication, not for
        # a timing guess. Serial scheduling or ordered future.result() blocks it.
        first = case("first")
        first["files"]["main.js"] = """
const fs = require('fs');
const deadline = Date.now() + 5000;
const poll = setInterval(() => {
    const report = JSON.parse(fs.readFileSync('../../../report.json', 'utf8'));
    if (report.results.some(r => r.id === 'later' && r.verdict === 'FAIL')) {
        clearInterval(poll);
        console.log(42);
    } else if (Date.now() > deadline) {
        throw Error('later failure was not checkpointed');
    }
}, 10);
"""
        report = self.run_cases(first, case("later", "wrong.js"), case("last"), jobs=2)
        self.assertEqual(report["verdict"], "FAIL")
        expected = [("first", "PASS"), ("later", "FAIL"), ("last", "PASS")]
        self.assertEqual([(r["id"], r["verdict"]) for r in report["results"]], expected)
        self.assertEqual(report["results"][1]["candidate"]["differences"], ["stdout"])
        stored = self.root / "artifacts"
        self.assertEqual(json.loads((stored / "report.json").read_bytes()), report)
        data = (stored / "observations.jsonl").read_bytes()
        self.assertEqual(report["transcript"]["sha256"], "sha256:" + hashlib.sha256(data).hexdigest())
        rows = list(map(json.loads, data.splitlines()))
        self.assertEqual([(r["id"], r["verdict"]) for r in rows], expected)
        self.assertTrue(all(r["case_jobs"] == 2 for r in rows))

    @unittest.skipUnless(os.name == "posix", "requires POSIX process-group cancellation")
    def test_parallel_cli_cancellation_reaps_both_references_and_keeps_unstarted_case(self):
        selected = [case(name) for name in ("left", "right", "waiting")]
        for item in selected:
            item["files"]["main.js"] = "console.log('started'); setInterval(() => {}, 1000);"
        manifest = self.root / "cases.json"
        manifest.write_bytes(runner.encoded(corpus(*selected)))
        dest = self.root / "cancel"
        command = [sys.executable, str(runner.__file__), "--corpus", str(manifest),
                   "--jobs", "2", "--node", str(self.node), "--bin", str(self.native),
                   "--artifacts-dir", str(dest)]
        active = [dest / name / "reference/execution" for name in ("left", "right")]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 8
                while not all((p / "stdout.log").exists() and (p / "stdout.log").read_bytes()
                              for p in active):
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail("both Node processes must be running before cancellation")
                    time.sleep(0.01)
                self.assertFalse((dest / "waiting").exists())
            finally:
                process.terminate()
                stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 1, stderr)
        report = json.loads(stdout)
        self.assertEqual(report["verdict"], "CANCELLED")
        self.assertEqual(report["passing_cases"], 0)
        self.assertFalse((dest / "waiting").exists())
        for folder in active:
            receipt = json.loads((folder / "watchdog.json").read_bytes())
            self.assertEqual(receipt["outcome"], "cancelled")
            self.assertTrue(receipt["cleanup"]["leader_reaped"])
            self.assertFalse((folder.parent.parent / "candidate").exists())
        rows = list(map(json.loads, (dest / "observations.jsonl").read_bytes().splitlines()))
        self.assertEqual([(r["id"], r["verdict"]) for r in rows],
                         [("left", "CANCELLED"), ("right", "CANCELLED"), ("waiting", "NOT_RUN")])

    @unittest.skipUnless(NATIVE_BIN, "set FRANKEN_NODE_BIN for real signed runs")
    def test_parallel_native_matrix_keeps_project_keys_grants_and_policy_rows_separate(self):
        binary = runner.executable(NATIVE_BIN)
        dest = self.root / "matrix"
        source = corpus(case("one"), case("two"))
        report = runner.run_corpus(source, binary, self.node, dest, jobs=2, policy="all",
                                   verify_native_ledger=True, verify_native_graph=True,
                                   grant_outputs=[("two", "only-here.txt")])
        self.assertEqual(report["verdict"], "PASS", report.get("native_ledger_counts"))
        path = dest / "report.json"
        saved = path.read_bytes()
        self.assertEqual(json.loads(saved), report)
        self.assertEqual(saved.count(b"\n"), 1)
        baseline = runner.load_reference_baseline(path, bun=False)
        self.assertEqual(baseline["sha256"], "sha256:" + hashlib.sha256(saved).hexdigest())
        self.assertEqual(baseline["references"]["reference"]["sha256"], report["reference"]["sha256"])
        rows = list(map(json.loads, (dest / "observations.jsonl").read_bytes().splitlines()))
        self.assertEqual([(r["id"], r["policy"]) for r in rows],
                         [(name, policy) for name in ("one", "two") for policy in runner.POLICIES])
        keys = set()
        for row in rows:
            self.assertEqual(row["requested_output_count"], int(row["id"] == "two"))
            leg = row["candidate"]
            self.assertEqual(leg["native_ledger"]["status"], "matched")
            self.assertTrue(leg["worker_audit"]["capsule_matched"])
            self.assertEqual(leg["native_receipt"]["status"], "matched")
            project = dest / row["id"] / row["policy"] / "candidate/project"
            keys.add(runner.project_public_key(project))
        self.assertEqual(len(keys), 6)

    def write_directory_candidate_adapter(self, *, execute_guest=True):
        # This synthetic adapter creates namespace artifacts and optionally
        # launches real Node. It tests runner accounting, never native behavior.
        self.native.write_text(f"#!{sys.executable}\n" + """
import os, pathlib, sys
if sys.argv[1] == '--version':
    print('directory candidate test double')
elif sys.argv[1] == 'init':
    pathlib.Path('.franken-node').mkdir()
else:
    entry = pathlib.Path(sys.argv[2])
    if entry.is_dir():
        state = entry.resolve() / '.franken-node' / 'state'
        state.mkdir(parents=True, exist_ok=True)
        (state / 'receipt.json').write_text('synthetic namespace artifact')
    if EXECUTE_GUEST:
        os.execv(NODE, [NODE, sys.argv[2]])
    else:
        print(42)
""".replace("EXECUTE_GUEST", repr(execute_guest)).replace("NODE", repr(str(self.node))))

    def test_frozen_module_symlinks_opt_in_only_affects_linked_native_cases(self):
        linked = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("workspace-links.corpus.json"))["cases"][0]
        manifest = self.root / "cases.json"
        manifest.write_bytes(runner.encoded(corpus(linked, case())))
        self.native.write_text(
            f"#!{sys.executable}\nimport sys\n"
            "if sys.argv[1] == '--version': print('test candidate')\n"
            "elif sys.argv[1] == 'run': print(42)\n")
        for enabled, policy in ((False, "balanced"), (True, "all")):
            with self.subTest(enabled=enabled, policy=policy):
                destination = self.root / policy
                command = ["--corpus", str(manifest), "--bin", str(self.native),
                           "--node", str(self.node), "--artifacts-dir", str(destination),
                           "--policy", policy]
                if enabled:
                    command.append("--frozen-module-symlinks")
                with patch("sys.stdout"):
                    self.assertEqual(runner.main(command), 0)
                report = json.loads((destination / "report.json").read_text())
                self.assertEqual(report["frozen_module_symlinks_requested"], enabled)
                for row in report["results"]:
                    expected = enabled and row["id"] == linked["id"]
                    refs = json.loads(Path(row["reference"]["receipt_path"]).read_text())["command"]
                    self.assertNotIn("--frozen-modules", refs)
                    self.assertNotIn("--frozen-module-symlinks", refs)
                    if policy == "all":
                        self.assertEqual(set(row["profiles"]), set(runner.POLICIES))
                    observations = row["profiles"].values() if policy == "all" else [row]
                    for item in observations:
                        candidate = item["candidate"]
                        self.assertEqual(candidate["frozen_module_symlinks_override"], expected)
                        actual = json.loads(Path(candidate["receipt_path"]).read_text())["command"]
                        for flag in ("--frozen-modules", "--frozen-module-symlinks"):
                            self.assertEqual(actual.count(flag), int(expected))

    def test_native_graph_pin_requires_one_case_and_canonical_digest_before_staging(self):
        for pin in ("", "a" * 64, "sha256:" + "A" * 64, "sha256:" + "b" * 63, 23):
            with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "--frozen-module-graph-hash"):
                self.run_cases(case(), frozen_module_graph_hash=pin)
        with self.assertRaisesRegex(ValueError, "one selected case"):
            self.run_cases(case(), case("other"), frozen_module_graph_hash="sha256:" + "d" * 64)
        self.assertFalse((self.root / "artifacts").exists())

    def test_graph_review_failure_stops_all_guests_including_references(self):
        for name, output, status in (
                ("duplicate", '{"value":1,"value":2}', "invalid"),
                ("empty", '{}', "invalid"),
                ("truncated", 'x' * 8192, "execution_incomplete")):
            with self.subTest(name=name):
                self.native.write_text(f"""#!{sys.executable}
import sys
if sys.argv[1:] == ["--version"]:
    print("review adapter 1")
else:
    assert sys.argv[1:] == ["verify", "source-graph", "--json", "--", ".", "main.js"]
    print({output!r})
""")
                artifacts = self.root / name
                report = runner.run_corpus(corpus(), self.native, self.node, artifacts,
                                           policy="all", bun=self.bun, max_output_bytes=1024,
                                           verify_module_graph=True)
                self.assertEqual(report["verdict"], "FAIL")
                self.assertEqual(report["results"][0]["module_graph_review"]["status"], status)
                self.assertTrue(all(s["failing_cases"] == 1 for s in report["policy_summaries"].values()))
                self.assertEqual({p.name for p in (artifacts / "answer").iterdir()}, {"case.json", "graph-review"})
                rows = [json.loads(line) for line in (artifacts / "observations.jsonl").read_bytes().splitlines()]
                self.assertEqual([r["policy"] for r in rows], list(runner.POLICIES))
                for row in rows:
                    self.assertEqual((row["verdict"], row["phase"]), ("ERROR", "module_graph_review"))
                    self.assertEqual(row["references"], {})
                    self.assertNotIn("candidate", row)
                    self.assertNotIn("receipt_path", row["module_graph_review"]["observation"])
                    self.assertNotIn(str(self.root), json.dumps(row))

    def test_graph_review_cancellation_retains_the_watchdog_observation(self):
        cancellation = runner.Cancellation()
        cancellation.request(15)
        row = runner.run_case(case(), self.native, {"reference": self.node}, self.root / "review",
                              "all", {"cancellation": cancellation}, verify_module_graph=True)
        self.assertEqual(row["verdict"], "CANCELLED")
        self.assertEqual(row["module_graph_review"]["observation"]["outcome"], "cancelled")
        self.assertNotIn("reference", row)
        self.assertFalse((self.root / "review/balanced").exists())

    def test_native_graph_never_replaces_static_review_or_runs_after_cancellation(self):
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            self.run_cases(case(), verify_module_graph=True, verify_native_replay=True)
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            self.run_cases(case(), verify_module_graph=True, verify_native_graph=True)
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            runner.run_case(case(), self.native, {"reference": self.node}, self.root / "artifacts",
                            "balanced", {"cancellation": runner.Cancellation()},
                            verify_module_graph=True, verify_native_graph=True)
        self.assertFalse((self.root / "artifacts").exists())
        cancellation = runner.Cancellation()
        cancellation.request(15)
        row = runner.run_case(case(), self.native, {"reference": self.node}, self.root / "review",
                              "all", {"cancellation": cancellation}, verify_native_graph=True)
        self.assertEqual(row["verdict"], "CANCELLED")
        self.assertEqual(row["module_graph_review"]["observation"]["outcome"], "cancelled")
        self.assertNotIn("replay", row["module_graph_review"])
        self.assertNotIn("reference", row)

    @unittest.skipUnless(os.name == "posix", "private capsule files require Unix")
    def test_native_graph_requires_one_private_regular_capsule(self):
        capsule = self.root / "source.capsule"
        capsule.write_bytes(b"FNSGCAP1\x02\0\0\0{}")
        capsule.chmod(0o644)
        with self.assertRaises(ValueError):
            runner.capsule_commitment(capsule)
        capsule.chmod(0o600)
        link = self.root / "symlink"
        link.symlink_to(capsule)
        with self.assertRaises(OSError):
            runner.capsule_commitment(link)
        os.link(capsule, self.root / "hardlink")
        with self.assertRaises(ValueError):
            runner.capsule_commitment(capsule)

    def test_scan_requires_a_complete_installed_capture(self):
        with self.assertRaisesRegex(ValueError, "--scan-installed"):
            self.run_cases(case(), scan_installed=True)
        self.assertFalse((self.root / "artifacts").exists())

    def test_worker_audit_never_passes_on_output_alone(self):
        self.write_no_receipt_adapter()
        report = self.run_cases(case(), audit_native_worker=True)
        row = json.loads((self.root / "artifacts/observations.jsonl").read_bytes())
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual((row["verdict"], row["phase"]), ("ERROR", "candidate_observation"))
        self.assertTrue(row["audit_native_worker"] and row["native_receipt_required"])
        self.assertEqual(row["candidate"]["differences"], ["native_receipt", "worker_audit"])
        self.assertEqual(row["candidate"]["worker_audit"]["status"], "invalid")

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real worker audits")
    def test_native_worker_audit_matches_supervisor_and_real_local_provider_calls(self):
        project = case()
        project["files"]["main.js"] = (
            "require('node:fs').writeFileSync('report.txt','done'); console.log(42);")
        project["expected"]["files"] = {"report.txt": "done"}
        dest = self.root / "observed"
        report = runner.run_corpus(corpus(project), runner.executable(NATIVE_BIN), self.node, dest,
                                   grant_outputs=[("answer", "report.txt")], audit_native_worker=True)
        self.assertEqual(report["verdict"], "PASS", report["results"])
        base = dest / "answer/candidate"
        self.assertEqual((base / "project/report.txt").read_bytes(), b"done")
        pid = runner.read_manifest(base / "execution/watchdog.json")["runtime_pid"]
        row = json.loads((dest / "observations.jsonl").read_bytes())
        audit = row["candidate"]["worker_audit"]
        self.assertEqual(audit["status"], "matched")
        self.assertGreater(audit["returned_provider_calls"], 0)
        self.assertNotIn("runtime_pid", row["candidate"])
        observations = {}
        for name, summary in audit["observations"].items():
            path = base / "worker-audit" / name / "stdout.log"
            observations[name] = runner.read_manifest(path)
            self.assertEqual(summary["stdout_sha256"], runner.digest(path.read_bytes()))
        inventory = observations.pop("inventory")
        session, = inventory["records"]
        discovery = observations.pop("incident-sessions")
        retained, = discovery["records"]
        admission, outcome = session["admission"], session["outcome"]
        self.assertEqual(audit["retained_session_status"], "matched")
        self.assertEqual((retained["admission"], retained["outcome"]), (admission, outcome))
        self.assertFalse(retained["outcome_recovered_from_receipt"])
        self.assertEqual(retained["status"], "terminal_observation")
        self.assertEqual(audit["external_outcomes"], "not_established")
        self.assertLessEqual(audit["reaped_ms"], audit["outcome_observed_ms"])
        self.assertIsNone(audit["cancel_to_reap_ms"])
        self.assertEqual(audit["session_sha256"], runner.digest(admission["session_nonce"].encode()))
        for private in (admission["session_nonce"], admission["product_root_key_id"],
                        retained["outcome_receipt_path"], str(self.root)):
            self.assertNotIn(private, json.dumps(row))
        self.assertEqual(set(observations), {"supervision-audit", "region-quiescence-audit"})
        for view in observations.values():
            self.assertEqual(view["session_nonce"], admission["session_nonce"])
            self.assertEqual(view["worker_lifecycle"]["supervisor_pid"], pid)
            self.assertEqual(view["worker_lifecycle"]["reaped_ms"], audit["reaped_ms"])
            self.assertEqual(view["worker_lifecycle"]["outcome_observed_ms"], audit["outcome_observed_ms"])
            self.assertEqual(view["provider_journal"]["returned_provider_calls"], audit["returned_provider_calls"])
            self.assertEqual(view["provider_journal"]["head_record_sha256"],
                             retained["durable_journal"]["head_record_sha256"])
            self.assertFalse(view["quiescence_certified"])
            self.assertEqual(view["external_outcomes"], "not_established")
        self.assertFalse(runner.worker_views_match(observations, admission, outcome, pid + 1))
        for field, value in (("effect_count", outcome["effects"]["effect_count"] + 7),
                             ("failed_count", False), ("allowed_count", -1),
                             ("ledger_sha256", "unavailable"), ("chain_head_hash", "")):
            with self.subTest(field=field), patch.dict(outcome["effects"], {field: value}), \
                    patch.dict(retained["outcome"]["effects"], {field: value}):
                self.assertEqual(runner.retained_worker_status(inventory, discovery), "mismatch")
                self.assertFalse(runner.worker_views_match(observations, admission, outcome, pid))
        for doc, key, value, status in (
                (inventory, "total_stored_sessions", 2, "mismatch"),
                (inventory, "terminal_sessions", True, "invalid"),
                (inventory, "untracked_identity_captures", ["unaccounted"], "incomplete"),
                (discovery, "source_errors", ["missing_outcome"], "incomplete"),
                (discovery, "records", [], "mismatch"),
                (discovery, "records", [retained, retained], "mismatch"),
                (discovery, "session_filter", admission["session_nonce"], "mismatch"),
                (discovery, "quiescence_certified", True, "mismatch"),
                (retained, "outcome_recovered_from_receipt", True, "recovered"),
                (retained, "outcome", None, "mismatch"),
                (retained, "durable_journal", None, "incomplete"),
                (retained["admission"], "security_epoch", False, "mismatch")):
            with self.subTest(field=key), patch.dict(doc, {key: value}):
                self.assertEqual(runner.retained_worker_status(inventory, discovery), status)
        for key, value in (("session_nonce", "unrelated"), ("source", "synthetic_self_test_fixture"),
                           ("cancel_to_reap_ms", 0), ("restart_window", 10),
                           ("historical_completeness", True), ("incomplete_reasons", ["missing_signed_outcome"])):
            with self.subTest(field=key), patch.dict(observations["region-quiescence-audit"], {key: value}):
                self.assertFalse(runner.worker_views_match(observations, admission, outcome, pid))
        # A common producer can return identical but inconsistent views.
        for field, key, value in (("worker_lifecycle", "reaped_ms", None),
                                  ("worker_lifecycle", "deadline_observed_ms", 1),
                                  ("worker_lifecycle", "cancel_sent_ms", 0),
                                  ("worker_lifecycle", "reaped_before_control", True),
                                  ("provider_journal", "record_count", 1),
                                  ("provider_journal", "event_count", 0),
                                  ("provider_journal", "replay_certified", True),
                                  ("provider_journal", "trailing_partial_record", True)):
            with self.subTest(field=key), patch.dict(observations["supervision-audit"][field], {key: value}), \
                    patch.dict(observations["region-quiescence-audit"][field], {key: value}):
                self.assertFalse(runner.worker_views_match(observations, admission, outcome, pid))
        for view in observations.values():
            view["provider_journal"]["indeterminate_provider_calls"] = 1
        self.assertFalse(runner.worker_views_match(observations, admission, outcome, pid))

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real worker audits")
    def test_native_worker_audit_of_denied_write_does_not_pass_the_guest(self):
        project = case()
        project["files"]["main.js"] = (
            "require('node:fs').writeFileSync('report.txt','done'); console.log(42);")
        dest = self.root / "denied"
        report = runner.run_corpus(corpus(project), runner.executable(NATIVE_BIN), self.node, dest,
                                   audit_native_worker=True)
        row, = report["results"]
        self.assertEqual(row["reference"]["differences"], [])
        self.assertEqual(row["verdict"], "FAIL", row)
        self.assertFalse((dest / "answer/candidate/project/report.txt").exists())
        audit = row["candidate"]["worker_audit"]
        self.assertEqual((audit["status"], audit["outcome_kind"]), ("matched", "execution_failed"))
        self.assertIn("native_execution_failure", row["candidate"]["differences"])
        self.assertNotIn("worker_audit", row["candidate"]["differences"])
        self.assertEqual(audit["retained_session_status"], "matched")

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real worker audits")
    def test_native_worker_audit_rejects_mixed_retained_history_after_matching_execution(self):
        binary = runner.executable(NATIVE_BIN)
        first = self.root / "first"
        report = runner.run_corpus(corpus(), binary, self.node, first, audit_native_worker=True)
        self.assertEqual(report["verdict"], "PASS", report["results"])
        read = runner.read_manifest
        previous = read(first / "answer/candidate/worker-audit/incident-sessions/stdout.log")["records"][0]

        def altered_discovery(path):
            doc = read(path)
            if fault == "ledger" and path.parent.name in ("inventory", "incident-sessions"):
                doc["records"][0]["outcome"]["effects"]["effect_count"] += 7
                return doc
            if path.parent.name == "incident-sessions":
                record, = doc["records"]
                if fault == "mixed":
                    record["admission"] = previous["admission"]
                elif fault == "missing":
                    record["outcome"] = None
                elif fault == "partial":
                    record["durable_journal"]["trailing_partial_record"] = True
                elif fault == "malformed":
                    raise ValueError("unreadable discovery")
                else:
                    record["durable_journal"]["head_record_sha256"] = previous["durable_journal"]["head_record_sha256"]
            return doc

        for fault, status in (("mixed", "mismatch"), ("missing", "mismatch"), ("ledger", "mismatch"),
                              ("malformed", "invalid"),
                              ("partial", "journal_mismatch"), ("journal", "journal_mismatch")):
            with self.subTest(fault=fault), patch.object(runner, "read_manifest", altered_discovery):
                dest = self.root / fault
                result = runner.run_corpus(corpus(), binary, self.node, dest, audit_native_worker=True)
                self.assertEqual(result["verdict"], "FAIL", result["results"])
                row = json.loads((dest / "observations.jsonl").read_bytes())
                self.assertEqual((row["verdict"], row["phase"]), ("ERROR", "candidate_observation"))
                self.assertEqual(row["candidate"]["differences"], ["worker_audit"])
                audit = row["candidate"]["worker_audit"]
                self.assertEqual(audit["retained_session_status"], status)
                self.assertEqual(set(audit["observations"]), {
                    "inventory", "incident-sessions", "supervision-audit", "region-quiescence-audit"})
                self.assertNotIn(previous["admission"]["session_nonce"], json.dumps(row))

    def test_inconsistent_offline_scan_stops_native_setup(self):
        project = case()
        project["files"].update({"package.json": "{}", "package-lock.json": '{"lockfileVersion":3,"packages":{"":{}}}'})
        project["node_modules_sha256"] = runner.locked.tree_digest({})
        # A zero exit cannot stand in for the selected policy's offline scan.
        self.native.write_text(f"#!{sys.executable}\n" + """
import json, os, sys
if sys.argv[1:] == ["--version"]:
    print("scan adapter 1")
else:
    assert sys.argv[1:] == ["init", "--profile", "balanced", "--out-dir", ".", "--scan", "--json"]
    print(json.dumps({"schema_version":"franken-node/init-cli/v1", "command":"init", "selected_profile":"balanced",
                      "trust_scan":{"schema_version":"franken-node/trust-scan-cli/v1", "command":"trust_scan",
                                    "project_root":os.getcwd(), "deep":False, "audit":False, "refresh":False,
                                    "scanned_dependencies":1, "created_cards":1, "refreshed_cards":0,
                                    "skipped_existing":0, "lockfile_entries":0, "items":[], "warnings":[]}}))
""")
        report = self.run_cases(project, scan_installed=True)
        self.assertTrue(report["native_receipt_required"])
        self.assertEqual(report["verdict"], "FAIL")
        row = json.loads((self.root / "artifacts/observations.jsonl").read_bytes())
        self.assertEqual((row["verdict"], row["phase"]), ("ERROR", "setup"))
        self.assertEqual(row["setup"]["trust_scan"]["status"], "invalid")
        self.assertEqual(row["references"], {})
        self.assertFalse((self.root / "artifacts" / row["id"] / "reference").exists())
        self.assertNotIn("candidate", row)

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_compares_builtin_and_sealed_denial_without_claiming_static_resolution(self):
        states = {"builtin-through-dependency": "runtime_required",
                  "package-exports-encapsulation": "unresolved"}
        binary = runner.executable(NATIVE_BIN)
        static = runner.run_corpus(runner.load_corpus(runner.DEFAULT_CORPUS), binary, self.node,
                                   self.root / "static", selected=list(states), verify_module_graph=True)
        for result in static["results"]:
            self.assertEqual(result["module_graph_review"]["status"], "unresolved")
            self.assertNotIn("reference", result)
        dest = self.root / "native"
        with patch("sys.stdout"):
            status = runner.main(["--bin", NATIVE_BIN, "--node", str(self.node), "--verify-native-graph",
                                  "--artifacts-dir", str(dest), "--case", "builtin-through-dependency",
                                  "--case", "package-exports-encapsulation"])
        report = runner.read_manifest(dest / "report.json")
        self.assertEqual(status, 0, report["results"])
        self.assertEqual(report["selection_sha256"], static["selection_sha256"])
        self.assertEqual(report["passing_cases"], 2)
        for line in (dest / "observations.jsonl").read_bytes().splitlines():
            row = json.loads(line)
            self.assertNotIn(str(self.root), line.decode())
            self.assertTrue(row["verify_native_graph"] and row["audit_native_worker"])
            self.assertNotIn("verify_module_graph", row)
            review = row["module_graph_review"]
            folder = dest / row["id"]
            graph = runner.read_manifest(folder / "graph-review/replay/execution/stdout.log")
            self.assertFalse(graph["execution_performed"])
            self.assertIs(review["fully_resolved"], False)
            self.assertEqual(review["incomplete_requests"], {states[row["id"]]: 1})
            self.assertEqual((review["observation"]["exit_code"], review["replay"]["exit_code"]), (0, 1))
            self.assertEqual(review["input_hash"], graph["input_hash"])
            self.assertIs(review["capsule_closure_verified"], True)
            raw = (folder / "graph-review/source.capsule").read_bytes()
            body = b"franken-node/module-source-capsule/v1\0" + len(raw).to_bytes(8, "little") + raw
            inventory = runner.read_manifest(folder / "candidate/worker-audit/inventory/stdout.log")
            self.assertEqual(review["capsule"], {"capsule_digest": "sha256:" + hashlib.sha256(body).hexdigest(),
                                                 "capsule_bytes": len(raw), "graph_input_hash": graph["input_hash"]})
            self.assertEqual(inventory["records"][0]["admission"]["source_capsule"], review["capsule"])
            self.assertIs(row["candidate"]["worker_audit"]["capsule_matched"], True)
            self.assertEqual(row["candidate"]["native_module_graph"]["graph_input_hash"], graph["input_hash"])

    def test_native_ledger_is_a_comparison_option_only(self):
        with self.assertRaisesRegex(ValueError, "--prepare-only"):
            self.run_cases(prepare_only=True, verify_native_ledger=True)
        self.assertFalse((self.root / "artifacts").exists())
        with patch.dict(sys.modules, {"sqlite3": None}):
            with self.assertRaisesRegex(ValueError, "requires Python sqlite3"):
                self.run_cases(verify_native_ledger=True)
            self.assertFalse((self.root / "artifacts").exists())
            ordinary = self.run_cases()
        self.assertNotIn("native_ledger_counts", ordinary)
        self.assertNotIn("native_ledger", ordinary["results"][0]["candidate"])

    @unittest.skipUnless(os.name == "posix", "requires no-follow directory handles")
    def test_native_ledger_requires_one_private_bounded_store(self):
        state = self.root / ".franken-node/state"
        state.mkdir(parents=True)
        read = runner.run_ledger.snapshot
        self.assertIsNone(read(self.root, PurePosixPath(".")))
        database = state / "evidence-ledger.db"
        database.write_bytes(b"root")
        for fault in ("duplicate", "orphan-wal", "symlink", "hardlink", "journal", "oversize"):
            with self.subTest(fault=fault):
                nested = self.root / fault / ".franken-node/state"
                nested.mkdir(parents=True)
                path = nested / database.name
                if fault == "duplicate":
                    path.write_bytes(b"second")
                elif fault == "orphan-wal":
                    (nested / "evidence-ledger.db-wal").write_bytes(b"wal")
                elif fault == "symlink":
                    path.symlink_to(database)
                elif fault == "hardlink":
                    source = nested / "other"
                    source.write_bytes(b"other")
                    path.hardlink_to(source)
                elif fault == "journal":
                    (nested / "evidence-ledger.db-journal").write_bytes(b"rollback")
                else:
                    with path.open("xb") as target:
                        target.truncate(runner.run_ledger.MAX_BYTES + 1)
                with self.assertRaises((ValueError, runner.locked.Refusal)):
                    read(self.root, PurePosixPath(fault))
                if fault != "duplicate":
                    with self.assertRaises((ValueError, runner.locked.Refusal)):
                        read(self.root / fault, PurePosixPath("."))

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real ledger verification")
    def test_native_ledger_rejects_changed_or_incomplete_decisions(self):
        import sqlite3

        binary = runner.executable(NATIVE_BIN)
        verify = runner.verify_project_ledger
        extract = runner.run_ledger.single_entry

        def perturb_copy(path, cancellation):
            # Only change the verification copy. Leave the actual runtime's
            # evidence in place and use the real verifier on the changed input.
            if fault in ("duplicate", "tamper"):
                with closing(sqlite3.connect(path)) as db, db:
                    if fault == "duplicate":
                        db.execute("INSERT INTO evidence_entries(recorded_at, entry_json) "
                                   "SELECT recorded_at, entry_json FROM evidence_entries")
                    else:
                        doc = json.loads(db.execute("SELECT entry_json FROM evidence_entries").fetchone()[0])
                        doc["payload"]["receipt_hash"] = "sha256:" + "0" * 64
                        db.execute("UPDATE evidence_entries SET entry_json=?", (json.dumps(doc),))
            raw = extract(path, cancellation)
            if fault == "substitution":
                doc = json.loads(raw)
                doc["payload"]["profile"] = "strict"
                return json.dumps(doc).encode()
            return raw

        def verify_with_fault(binary, candidate, limits, leg, entry_dir, entry, policy, window, key):
            if fault == "cancel":
                limits["cancellation"].request(15)
            elif fault == "truncated":
                limits = {**limits, "max_output_bytes": 4}
            elif fault == "wrong-key":
                key = "0" * 64
            elif fault == "wrong-entry":
                entry = "./different.js"
            elif fault == "wrong-policy":
                policy = "strict"
            elif fault == "wrong-receipt":
                leg = {**leg, "native_receipt": {"status": "matched", "sha256": "sha256:" + "0" * 64}}
            elif fault == "stale":
                window = (window[1] + 1, window[1] + 2)
            return verify(binary, candidate, limits, leg, entry_dir, entry, policy, window, key)

        for fault in ("wrong-entry", "wrong-policy", "wrong-receipt", "stale", "wrong-key", "duplicate",
                      "tamper", "substitution", "cancel", "truncated"):
            with (self.subTest(fault=fault),
                  patch.object(runner, "verify_project_ledger", side_effect=verify_with_fault),
                  patch.object(runner.run_ledger, "single_entry", side_effect=perturb_copy)):
                dest = self.root / fault
                report = runner.run_corpus(corpus(), binary, self.node, dest, verify_native_ledger=True)
                row, = report["results"]
                self.assertEqual(report["verdict"], "CANCELLED" if fault == "cancel" else "FAIL")
                self.assertEqual(row["verdict"], "ERROR")
                self.assertEqual(row["candidate"]["differences"], ["native_ledger"])
                self.assertEqual(row["candidate"]["native_receipt"]["status"], "matched")
                evidence = row["candidate"]["native_ledger"]
                expected = {"cancel": "cancelled", "truncated": "incomplete"}.get(fault, "invalid")
                self.assertEqual(evidence["status"], expected)
                self.assertEqual(report["native_ledger_counts"]["balanced"][expected], 1)
                self.assertNotIn("head_hash", evidence)
                if fault in ("wrong-key", "tamper"):
                    self.assertEqual(evidence["database"]["exit_code"], 1)
                elif fault == "substitution":
                    self.assertEqual(evidence["database"]["exit_code"], 0)
                    self.assertEqual(evidence["decision"]["exit_code"], 1)
                elif fault == "truncated":
                    self.assertEqual(evidence["database"]["stdout_bytes"], 4)
                elif fault in ("wrong-entry", "wrong-policy", "wrong-receipt", "stale"):
                    self.assertEqual(evidence["decision"]["exit_code"], 0)

    def test_process_shape_requires_explicit_distinct_selected_ids_before_staging(self):
        source = corpus(case("one"), case("two"))
        dest = self.root / "invalid"
        for requested in (["two"], ["missing"], ["one", "one"], [""], [True], "one"):
            with self.subTest(requested=requested), self.assertRaisesRegex(ValueError, "grant-process-shape"):
                runner.run_corpus(source, self.native, self.node, dest, selected=["one"],
                                  grant_process_shape=requested)
            self.assertFalse(dest.exists())
        with patch.dict(os.environ, {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}):
            with self.assertRaisesRegex(ValueError, "unset ambient runtime overrides"):
                runner.run_corpus(source, self.native, self.node, dest, grant_process_shape=["one"])
        self.assertFalse(dest.exists())
        source["cases"][0]["grant_process_shape"] = True
        with self.assertRaises(ValueError):
            runner.validate_corpus(source)

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for native process grants")
    def test_native_process_shape_scopes_arguments_and_checks_profile_defaults(self):
        binary = runner.executable(NATIVE_BIN)
        first = case("granted")
        first["args"] = ["private-argument", "42"]
        first["files"]["answer.js"] = "module.exports = process.argv[3];\n"
        # Both entries execute the same dependency with the same arguments.
        source = corpus(first, {**first, "id": "default"})
        dest = self.root / "matrix"
        report = runner.run_corpus(source, binary, self.node, dest, policy="all",
                                   grant_process_shape=["granted"])
        self.assertTrue(report["native_receipt_required"])
        self.assertNotIn("filesystem_comparison", report)
        self.assertEqual(dest.stat().st_mode & 0o077, 0)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["process_shape_grants"], ["granted"])
        observations = (dest / "observations.jsonl").read_text()
        self.assertNotIn("private-argument", observations)
        self.assertNotIn("private-argument", (dest / "report.json").read_text())
        rows = list(map(json.loads, observations.splitlines()))
        self.assertEqual({(r["id"], r["policy"]) for r in rows},
                         {(key, policy) for key in ("granted", "default") for policy in runner.POLICIES})
        for row in rows:
            requested = row["id"] == "granted"
            allowed = requested or row["policy"] == "legacy-risky"
            self.assertIs(row["process_shape_grant_requested"], requested)
            self.assertEqual(row["process_shape_grants_sha256"], report["process_shape_grants_sha256"])
            receipt = row["candidate"]["native_receipt"]
            self.assertEqual(receipt["status"], "matched")
            self.assertIs(receipt["process_shape_read_allowed"], allowed)
            self.assertEqual(row["verdict"], "PASS" if allowed else "FAIL")
            if not allowed:
                self.assertTrue(receipt["execution_failed"])
        for name, wrong in (("granted", False), ("default", True)):
            project = dest / name / "balanced/candidate/project"
            result = runner.observe_native_receipt(project, first["entry"], "balanced",
                                                   next(r["candidate"]["exit_code"] for r in rows
                                                        if r["id"] == name and r["policy"] == "balanced"),
                                                   [], [], (0, time.time_ns()), expected_process_shape=wrong)
            self.assertEqual(result["status"], "mismatch")

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for native process grants")
    def test_native_process_shape_rechecks_preparation_receipts_and_replay_arguments(self):
        source = self.root / "input.json"
        first = case("cli")
        first["files"]["cli.js"] = first["files"]["main.js"]
        first["files"]["main.js"] = "console.log(process.argv[2]);\n"
        first["args"] = ["42", "--private-value"]
        source.write_bytes(runner.encoded(corpus(first, {**first, "id": "plain", "entry": "cli.js", "args": []})))
        prep, dest = self.root / "prep", self.root / "checked"
        common = ["--bin", NATIVE_BIN, "--node", str(self.node)]
        grant = ["--grant-process-shape", "cli"]
        with patch("sys.stdout"):
            self.assertEqual(runner.main([*common, "--corpus", str(source), "--case", "cli", "--case", "plain",
                                          *grant, "--prepare-only", "--artifacts-dir", str(prep)]), 0)
        data = (prep / "preparation.json").read_bytes()
        self.assertIs(json.loads(data)["execution_performed"], False)
        prepared = ["--prepared-project", str(prep), "sha256:" + hashlib.sha256(data).hexdigest()]
        for changed in ([], ["--grant-process-shape", "plain"], [*grant, "--grant-process-shape", "plain"]):
            with self.subTest(changed=changed), patch("sys.stdout"):
                self.assertEqual(runner.main([*common, *prepared, *changed, "--artifacts-dir", str(dest)]), 2)
            self.assertFalse(dest.exists())
        with patch("sys.stdout"):
            self.assertEqual(runner.main([*common, *prepared, *grant, "--verify-native-ledger",
                                          "--verify-native-replay", "--artifacts-dir", str(dest)]), 0)
        report = runner.read_manifest(dest / "report.json")
        self.assertEqual(report["native_ledger_counts"]["balanced"]["matched"], 2)
        self.assertEqual(report["native_replay_counts"]["balanced"]["matched"], 2)
        self.assertNotIn("--private-value", (dest / "observations.jsonl").read_text())
        leg = report["results"][0]["candidate"]
        candidate = dest / "cli/candidate"
        run_key = (candidate / "replay/run.pub").read_text().strip()
        with self.assertRaisesRegex(ValueError, "process authority or arguments"):
            runner.replay_inputs(candidate, candidate / "project", leg, run_key, ["42"])
        stale = {**leg, "native_receipt": {**leg["native_receipt"], "process_shape_read_allowed": False}}
        with self.assertRaisesRegex(ValueError, "process authority or arguments"):
            runner.replay_inputs(candidate, candidate / "project", stale, run_key, first["args"])

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real incident replay")
    def test_native_replay_checks_authenticated_timeline_policy_and_isolated_execution(self):
        dest = self.root / "private"
        write = "filesystem-json-roundtrip"
        nested = "directory-esm-package-scope"
        with patch("sys.stdout"):
            status = runner.main(["--bin", NATIVE_BIN, "--node", str(self.node), "--verify-native-replay",
                                  "--verify-native-ledger",
                                  "--corpus-dir", str(runner.DEFAULT_CORPUS.parent), "--case", nested,
                                  "--case", write, "--grant-output", write, "result.json",
                                  "--artifacts-dir", str(dest)])
        self.assertEqual(status, 0)
        self.assertEqual(dest.stat().st_mode & 0o077, 0)
        counts = runner.read_manifest(dest / "report.json")["native_replay_counts"]["balanced"]
        self.assertEqual((counts["matched"], sum(counts.values())), (2, 2))
        observations = (dest / "observations.jsonl").read_text()
        self.assertNotIn(str(dest), observations)
        self.assertNotIn("payload_json", observations)
        self.assertNotIn("writer.cjs", observations)
        rows = {r["id"]: r for r in map(json.loads, observations.splitlines())}
        self.assertEqual(set(rows), {write, nested})
        for name, count in ((write, 2), (nested, 1)):
            row = rows[name]
            self.assertTrue(all(row[key] for key in ("verify_native_replay", "verify_native_graph",
                                                     "audit_native_worker", "filesystem_comparison")))
            leg = row["candidate"]
            self.assertTrue(row["verify_native_ledger"])
            self.assertEqual(leg["native_ledger"]["status"], "matched")
            summary = leg["native_replay"]
            self.assertEqual((summary["status"], summary["event_count"]), ("matched", count))
            self.assertEqual(summary["verification_scope"], "guest_execution_and_policy")
            self.assertEqual(set(summary["observations"]), {"capture", "provision", "bundle", "execute"})
            candidate = dest / name / "candidate"
            replay = candidate / "replay"
            project = candidate / "project"
            if name == nested:
                project /= "packages/app"
            else:
                self.assertEqual((project / "result.json").read_bytes(), b'{"answer":42}\n')
            self.assertEqual(list((replay / "workspace").iterdir()), [])
            self.assertEqual(list(project.glob("*.fnbundle")), [])
            package, = replay.glob("*.fnbundle")
            self.assertEqual(summary["bundle_sha256"], "sha256:" + hashlib.sha256(package.read_bytes()).hexdigest())
            keys = {key: (replay / (key + ".pub")).read_text().strip() for key in ("export", "run", "runtime")}
            self.assertEqual(len(set(keys.values())), 3)
            for key in keys.values():
                self.assertNotIn(key, observations)
            inputs = runner.replay_inputs(candidate, project, leg, keys["run"])
            self.assertNotIn(inputs.session["admission"]["session_nonce"], observations)
            with self.assertRaisesRegex(ValueError, "changed run identity"):
                runner.replay_inputs(candidate, project, leg, keys["export"])
            stale = json.loads(json.dumps(leg))
            stale["worker_audit"]["observations"]["incident-sessions"]["stdout_sha256"] = "sha256:" + "0" * 64
            with self.assertRaisesRegex(ValueError, "changed authenticated session"):
                runner.replay_inputs(candidate, project, stale, keys["run"])
            read_store = runner.read_receipt_store

            def change_payload(*args, **kwargs):
                day, filename, raw = read_store(*args, **kwargs)
                if kwargs.get("ledger"):
                    record = json.loads(raw)
                    record["native_replay"]["payload_json"] += " "
                    raw = runner.encoded(record)
                return day, filename, raw

            with patch.object(runner, "read_receipt_store", side_effect=change_payload):
                with self.assertRaisesRegex(ValueError, "inconsistent native replay capture"):
                    runner.replay_inputs(candidate, project, leg, keys["run"])
            report = runner.read_manifest(replay / "execute/stdout.log")
            expected = (package.stem, inputs)
            self.assertEqual(report["run_origin"]["receipt_id"], inputs.origin["receipt_id"])
            self.assertEqual(len(report["timeline"]), count)
            for field, value in (("timeline", []), ("run_origin_verified", 1), ("runtime_origin_verified", False),
                                 ("replay_kind", "timeline"), ("incident_id", "INC-RUN-other")):
                self.assertFalse(runner.replay_matches({**report, field: value}, *expected), field)
            for field in ("decisions_match", "console_match", "host_effects_match", "nondeterminism_trace_match",
                          "exception_value_match", "captured_trace_id", "replay_trace_id"):
                altered = {**report, "execution_result": {**report["execution_result"], field: False}}
                self.assertFalse(runner.replay_matches(altered, *expected), field)
            report["timeline"][0]["payload"] = {}
            self.assertFalse(runner.replay_matches(report, *expected))
            report.pop("timeline")
            self.assertFalse(runner.replay_matches(report, *expected))
            argv = runner.read_manifest(replay / "execute/watchdog.json")["command"]
            self.assertIn("--execute", argv)
            self.assertIn("--require-policy-equivalence", argv)
            argv[argv.index("--trusted-run-public-key") + 1] = str(replay / "export.pub")
            refused = subprocess.run(argv, cwd=replay / "workspace", env={"HOME": str(replay / "home")},
                                     capture_output=True, timeout=15, check=False)
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse(json.loads(refused.stdout)["ok"])
            self.assertEqual(list((replay / "workspace").iterdir()), [])

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real incident replay")
    def test_native_replay_preserves_buffered_events_across_modules(self):
        projects = runner.load_corpus(ROOT / "fixtures/compatibility/event-projects.json")
        report = runner.run_corpus(
            projects, runner.executable(NATIVE_BIN), self.node, self.root / "buffered",
            bun=runner.executable("bun") if shutil.which("bun") else None,
            verify_native_graph=True, verify_native_replay=True, verify_native_ledger=True,
            compare_filesystem=True,
        )
        self.assertEqual(report["verdict"], "PASS", report["results"])
        routes = {"events-refill": 2, "events-handoff-error": 3}
        self.assertCountEqual([row["id"] for row in report["results"]], routes.keys())
        for row in report["results"]:
            with self.subTest(project=row["id"]):
                leg = row["candidate"]
                for check in ("native_module_graph", "worker_audit", "native_ledger", "native_replay"):
                    self.assertEqual(leg[check]["status"], "matched", check)
                self.assertEqual(leg["native_module_graph"]["routes"], routes[row["id"]])
                self.assertEqual(leg["native_replay"]["verification_scope"], "guest_execution_and_policy")
                self.assertEqual(leg["native_replay"]["event_count"], 1)

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real incident replay")
    def test_native_mime_replays_header_files_and_preserves_rejected_publication(self):
        projects = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("util-mime.corpus.json"))
        rejected = "mime-parameter-rejection-preserves-publication"
        # Permit both publication paths in this private test copy. A denied
        # write must not mask a parser that accepted the invalid parameter.
        outputs = {
            "mime-commonjs-content-manifest": (["manifest.json"], 2),
            "mime-esm-captured-class-and-quoted-profile": (["headers.txt", "receipt.json"], 2),
            rejected: (["rejection.txt", "published.txt", "unexpected-success.txt"], 1),
            "mime-live-parameter-registry": (["parameters.json"], 1),
        }
        root = self.root / "mime"
        report = runner.run_corpus(
            projects, runner.executable(NATIVE_BIN), self.node, root, policy="strict",
            bun=runner.executable("bun") if shutil.which("bun") else None,
            grant_outputs=[(name, path) for name, (paths, _) in outputs.items() for path in paths],
            verify_native_graph=True, verify_native_ledger=True, verify_native_replay=True,
            compare_filesystem=True,
        )
        self.assertEqual(report["verdict"], "PASS", report["results"])
        self.assertCountEqual([row["id"] for row in report["results"]], outputs)
        for row in report["results"]:
            with self.subTest(project=row["id"]):
                leg = row["candidate"]
                for check in ("native_module_graph", "output_grant_receipt", "worker_audit",
                              "native_receipt", "native_ledger", "native_replay"):
                    self.assertEqual(leg[check]["status"], "matched", check)
                self.assertEqual(leg["native_replay"]["verification_scope"], "guest_execution_and_policy")
                self.assertEqual(leg["native_replay"]["event_count"], outputs[row["id"]][1])
        project = root / rejected / "candidate/project"
        self.assertEqual((project / "published.txt").read_bytes(), b"previous release\n")
        self.assertFalse((project / "unexpected-success.txt").exists())
        self.assertEqual((project / "rejection.txt").read_bytes(), b"ERR_INVALID_MIME_SYNTAX\n")

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real incident replay")
    def test_native_dotenv_replays_ordered_configuration_files(self):
        projects = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("dotenv.corpus.json"))
        outputs = {"commonjs-package-dotenv-layers": ("config.json", 3),
                   "esm-package-dotenv-conditional-export": ("result.json", 2)}
        expected = {case["id"]: case["expected"]["files"] for case in projects["cases"]
                    if case["id"] in outputs}
        root = self.root / "configuration"
        # Node publishes parsed keys in lexical order. Check actual file
        # bytes, including literal shell text and the final newline.
        report = runner.run_corpus(
            projects, runner.executable(NATIVE_BIN), self.node, root, policy="strict",
            selected=list(outputs), grant_outputs=[(name, dest) for name, (dest, _) in outputs.items()],
            verify_native_graph=True, verify_native_ledger=True, verify_native_replay=True,
            compare_filesystem=True,
        )
        self.assertEqual(report["verdict"], "PASS", report["results"])
        self.assertCountEqual([row["id"] for row in report["results"]], outputs)
        for row in report["results"]:
            name = row["id"]
            with self.subTest(project=name):
                dest, effects = outputs[name]
                project = root / name / "candidate/project"
                self.assertEqual((project / dest).read_bytes(), expected[name][dest].encode())
                self.assertFalse((project / "unexpected.txt").exists())
                leg = row["candidate"]
                for check in ("native_module_graph", "worker_audit", "native_ledger", "native_replay"):
                    self.assertEqual(leg[check]["status"], "matched", check)
                self.assertEqual(leg["native_replay"]["verification_scope"], "guest_execution_and_policy")
                self.assertEqual(leg["native_replay"]["event_count"], effects)

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real incident replay")
    def test_native_vector_io_replays_only_the_authorized_window(self):
        project = {
            "id": "file-vectors", "category": "filesystem-integration", "entry": "main.cjs",
            "files": {"main.cjs": """const fs = require('node:fs');
const src = Uint8Array.from([45,65,66,67,68,69,70,71,45]);
const parts = [new DataView(src.buffer, 1, 1), new Uint16Array(src.buffer, 2, 2),
               new Uint8Array(0), src.subarray(6, 8)];
const out = new Uint8Array(11).fill(45);
const targets = [out.subarray(2, 4), new DataView(out.buffer, 4, 4), out.subarray(8, 10)];
const fd = fs.openSync('vector.bin', 'w+');
try {
  const written = fs.writevSync(fd, parts, 0);
  const read = fs.readvSync(fd, targets, 1);
  const eof = fs.readvSync(fd, targets, 7);
  console.log(written, read, eof, Buffer.from(out.buffer).toString());
} finally { fs.closeSync(fd); }
"""},
            "expected": {"exit_code": 0, "stdout": "7 6 0 --BCDEFG---\n", "stderr": "",
                         "files": {"vector.bin": "ABCDEFG"}},
        }
        binary = runner.executable(NATIVE_BIN)
        for granted in (False, True):
            root = self.root / ("granted" if granted else "denied")
            report = runner.run_corpus(
                corpus(project), binary, self.node, root, policy="strict",
                bun=runner.executable("bun") if shutil.which("bun") else None,
                grant_outputs=[("file-vectors", "vector.bin")] if granted else [],
                verify_native_graph=True, verify_native_ledger=True, verify_native_replay=True,
                compare_filesystem=True,
            )
            row, = report["results"]
            leg = row["candidate"]
            folder = root / "file-vectors/candidate"
            target = folder / "project/vector.bin"
            if not granted:
                self.assertEqual(row["verdict"], "FAIL", row)
                self.assertIn("capability denied: fs:write", (folder / "execution/stderr.log").read_text())
                self.assertFalse(target.exists())
                self.assertEqual(leg["native_replay"]["status"], "ineligible")
                continue
            self.assertEqual(row["verdict"], "PASS", row)
            self.assertEqual(target.read_bytes(), b"ABCDEFG")
            for check in ("native_module_graph", "worker_audit", "native_ledger", "native_replay"):
                self.assertEqual(leg[check]["status"], "matched", check)
            # One open, one vector write, two reads (including EOF), one close.
            self.assertEqual(leg["native_replay"]["event_count"], 5)
            self.assertTrue(leg["native_replay"]["workspace_empty"])

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real incident replay")
    def test_native_replay_opt_in_denial_and_incomplete_verification(self):
        binary = runner.executable(NATIVE_BIN)
        control = self.root / "control"
        ordinary = runner.run_corpus(corpus(), binary, self.node, control, verify_native_graph=True)
        self.assertEqual(ordinary["verdict"], "PASS")
        self.assertNotIn("verify_native_replay", ordinary)
        self.assertNotIn("native_replay_counts", ordinary)
        candidate = control / "answer/candidate"
        self.assertFalse((candidate / "replay").exists())
        ledger, = (candidate / "project/.franken-node/state/run-ledgers").glob("*/*.json")
        self.assertIsNone(runner.read_manifest(ledger).get("native_replay"))
        denied = case("denied")
        denied["files"]["main.js"] = "require('node:fs').writeFileSync('report.txt','done'); console.log(42);"
        dest = self.root / "denied"
        failure = runner.run_corpus(corpus(denied), binary, self.node, dest, verify_native_replay=True)
        row, = failure["results"]
        self.assertEqual(row["verdict"], "FAIL", row)
        self.assertEqual(row["candidate"]["native_replay"]["status"], "ineligible")
        self.assertFalse((dest / "denied/candidate/replay").exists())
        self.assertFalse((dest / "denied/candidate/project/report.txt").exists())

        with patch.object(runner, "project_public_key", side_effect=FileNotFoundError):
            refused = runner.run_corpus(corpus(), binary, self.node, self.root / "no-authority",
                                        policy="all", verify_native_replay=True)
        for profile in runner.POLICIES:
            row = refused["results"][0]["profiles"][profile]
            self.assertEqual(row["verdict"], "ERROR")
            self.assertNotIn("candidate", row)
            self.assertFalse((self.root / "no-authority/answer" / profile / "candidate/execution").exists())
            self.assertEqual(refused["native_replay_counts"][profile]["unobserved"], 1)

        # Stop just after capture or perturb the final observation of a real execution.
        read = runner.read_manifest
        cancelled = runner.Cancellation()

        def intercept(path):
            doc = read(path)
            if path.parent.name == "execute":
                doc["execution_result"]["decisions_match"] = False
            if path.parent.name == "capture" and interrupt:
                cancelled.request(15)
            return doc

        for interrupt in (False, True):
            dest = self.root / ("cancel" if interrupt else "policy")
            with patch.object(runner, "read_manifest", side_effect=intercept):
                result = runner.run_corpus(corpus(), binary, self.node, dest, verify_native_replay=True,
                                           cancellation=cancelled)
            row, = result["results"]
            self.assertEqual(result["verdict"], "CANCELLED" if interrupt else "FAIL")
            self.assertEqual(row["verdict"], "ERROR")
            self.assertEqual(row["candidate"]["differences"], ["native_replay"])
            replay = row["candidate"]["native_replay"]
            expected = "cancelled" if interrupt else "invalid"
            self.assertEqual(replay["status"], expected)
            self.assertEqual(result["native_replay_counts"]["balanced"][expected], 1)
            self.assertIn("capture", replay["observations"])
            self.assertEqual("execute" in replay["observations"], not interrupt)

        # A long effect timeline exceeds the stream limit while graph and
        # worker summaries fit. A truncated execute report cannot certify it.
        reads = case("reads")
        reads["files"]["main.js"] = (
            "const fs = require('node:fs'); for (let i=0; i<10; i++) fs.readFileSync('input.txt'); console.log(42);")
        reads["files"]["input.txt"] = "value"
        result = runner.run_corpus(corpus(reads), binary, self.node, self.root / "short",
                                   verify_native_replay=True, max_output_bytes=8192)
        row, = result["results"]
        self.assertEqual(row["verdict"], "ERROR")
        replay = row["candidate"]["native_replay"]
        self.assertEqual((replay["status"], replay["phase"]), ("incomplete", "execute"))
        self.assertEqual(replay["observations"]["execute"]["stdout_bytes"], 8192)
        self.assertEqual(result["native_replay_counts"]["balanced"]["incomplete"], 1)

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_rejections_stop_before_any_guest(self):
        for name, source, pin in (
                ("static", "import './absent.mjs'", None),
                ("computed", "const request = process.argv[2]; require(request)", None),
                ("unsupported", "require('node:nonexistent-fixture-builtin')", None),
                ("stale", "require('node:path')", "sha256:" + "0" * 64)):
            with self.subTest(name=name):
                entry = "main.mjs" if name == "static" else "main.cjs"
                fixture = case(name, entry)
                fixture["files"][entry] = source
                dest = self.root / name
                report = runner.run_corpus(corpus(fixture), runner.executable(NATIVE_BIN), self.node, dest,
                                           policy="all", bun=self.bun, verify_native_graph=True,
                                           frozen_module_graph_hash=pin)
                result, = report["results"]
                self.assertEqual(result["verdict"], "ERROR", result)
                self.assertEqual(result["module_graph_review"]["status"],
                                 "pin_mismatch" if pin else "export_failed")
                self.assertEqual({p.name for p in (dest / name).iterdir()}, {"case.json", "graph-review"})

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_refuses_replay_substitution_and_wrong_exit_before_references(self):
        supervise = runner.supervise
        binary = runner.executable(NATIVE_BIN)
        for fault, status in (("digest", "capsule_mismatch"), ("closure", "invalid_export"),
                              ("substitute", "replay_mismatch"), ("exit", "replay_failed"),
                              ("cancel", "replay_failed")):
            with self.subTest(fault=fault):
                dest = self.root / fault
                cancellation = runner.Cancellation()

                def interrupt_replay(command, *args, **kwargs):
                    if "--write-source-capsule" in command and fault in ("digest", "closure"):
                        receipt = supervise(command, *args, **kwargs)
                        exported = runner.read_manifest(Path(receipt["stdout_path"]))
                        if fault == "digest":
                            exported["capsule_digest"] = "sha256:" + "0" * 64
                        else:
                            exported["capsule_closure_verified"] = 1
                        altered = dest / "altered.json"
                        altered.write_text(json.dumps(exported))
                        return {**receipt, "stdout_path": str(altered)}
                    if "--replay-source-capsule" not in command:
                        return supervise(command, *args, **kwargs)
                    if fault == "cancel":
                        cancellation.request(15)
                    receipt = supervise(command, *args, **kwargs)
                    if fault == "substitute":
                        graph = runner.read_manifest(Path(receipt["stdout_path"]))
                        # JSON number zero compares equal to False in Python.
                        graph["execution_performed"] = 0
                        altered = dest / "altered.json"
                        altered.write_text(json.dumps(graph))
                        return {**receipt, "stdout_path": str(altered)}
                    if fault == "exit":
                        return {**receipt, "runtime_exit_code": 1, "outcome": "runtime_failed"}
                    return receipt

                with patch.object(runner, "supervise", interrupt_replay):
                    row = runner.run_case(case(), binary, {"reference": self.node}, dest, "balanced",
                                          {"cancellation": cancellation}, verify_native_graph=True)
                self.assertEqual(row["verdict"], "CANCELLED" if fault == "cancel" else "ERROR")
                self.assertEqual(row["module_graph_review"]["status"], status)
                self.assertEqual("replay" in row["module_graph_review"], fault not in ("digest", "closure"))
                self.assertNotIn("reference", row)
                self.assertNotIn("candidate", row)

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_keeps_both_audits_when_the_worker_fails_or_effects_are_incomplete(self):
        dest = self.root / "writes"
        copy = "directory-discovery-copy-build"
        denied = "filesystem-json-roundtrip"
        report = runner.run_corpus(runner.load_corpus(runner.DEFAULT_CORPUS), runner.executable(NATIVE_BIN),
                                   self.node, dest, selected=[copy, denied], verify_native_graph=True,
                                   stage_output_dirs=[(copy, "generated")], grant_output_roots=[(copy, "generated")])
        rows = {r["id"]: r for r in report["results"]}
        self.assertEqual(rows[denied]["verdict"], "FAIL", rows[denied])
        self.assertIn("native_execution_failure", rows[denied]["candidate"]["differences"])
        for name in (copy, denied):
            audit = rows[name]["candidate"]["worker_audit"]
            self.assertTrue(audit["capsule_matched"])
            self.assertEqual(set(audit["observations"]), {
                "inventory", "incident-sessions", "supervision-audit", "region-quiescence-audit"})
        # A provider may eventually avoid its failed probes. Until then an
        # exact filesystem match must still leave the case unverified.
        for name in ("supervision-audit", "region-quiescence-audit"):
            path = dest / copy / "candidate/worker-audit" / name / "stdout.log"
            view = runner.read_manifest(path)
            audit = rows[copy]["candidate"]["worker_audit"]
            if view["failed_effect_count"]:
                self.assertEqual(rows[copy]["verdict"], "ERROR")
                self.assertEqual(audit["status"], "incomplete")
                self.assertEqual(audit["observations"][name]["failed_effect_count"], view["failed_effect_count"])
                self.assertEqual(audit["observations"][name]["external_outcomes"], "not_established")
                self.assertEqual(audit["observations"][name]["reaped_ms"], view["worker_lifecycle"]["reaped_ms"])
            else:
                self.assertEqual(rows[copy]["verdict"], "PASS")

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_rejects_substituted_admission_even_when_output_and_graph_match(self):
        read = runner.read_manifest

        def altered_inventory(path):
            document = read(path)
            if path.parent.name == "inventory":
                document["records"][0]["admission"]["source_capsule"]["capsule_digest"] = "sha256:" + "f" * 64
            return document

        with patch.object(runner, "read_manifest", altered_inventory):
            report = runner.run_corpus(corpus(), runner.executable(NATIVE_BIN), self.node,
                                       self.root / "altered", verify_native_graph=True)
        result, = report["results"]
        self.assertEqual(result["verdict"], "ERROR", result)
        self.assertEqual(result["candidate"]["native_module_graph"]["status"], "matched")
        self.assertEqual(result["candidate"]["differences"], ["worker_audit"])
        self.assertEqual(result["candidate"]["worker_audit"]["status"], "capsule_mismatch")

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_review_tracks_each_package_root_and_condition_set(self):
        nested = case("nested", "packages/demo/src/main.js")
        nested["files"] = {"packages/demo/package.json": '{"type":"commonjs"}',
                           "packages/demo/src/main.js": "console.log(require('../answer'))",
                           "packages/demo/answer.js": "module.exports = 42"}
        cases = [nested]
        for name in ("directory-entry", "workspace-links", "package-conditions"):
            cases.extend(runner.load_corpus(runner.DEFAULT_CORPUS.with_name(name + ".corpus.json"))["cases"])
        manifest = self.root / "projects.json"
        manifest.write_bytes(runner.encoded(corpus(*cases)))
        artifacts = self.root / "graphs"
        with patch("sys.stdout"):
            status = runner.main(["--corpus", str(manifest), "--bin", NATIVE_BIN, "--node", str(self.node),
                                  "--verify-module-graph", "--frozen-module-symlinks",
                                  "--artifacts-dir", str(artifacts)])
        report = runner.read_manifest(artifacts / "report.json")
        self.assertEqual(status, 0, report["results"])
        self.assertEqual(report["passing_cases"], len(cases))
        hashes = set()
        for fixture, row in zip(cases, report["results"], strict=True):
            folder = artifacts / fixture["id"]
            review = row["module_graph_review"]
            graph = runner.read_manifest(folder / "graph-review/execution/stdout.log")
            self.assertEqual(review["status"], "matched")
            self.assertFalse(graph["execution_performed"])
            self.assertEqual(graph["options"].get("additional_conditions", []), sorted(fixture.get("conditions", [])))
            self.assertEqual(review["contained_symlinks"], bool(fixture.get("package_links")))
            self.assertEqual(review["input_hash"], graph["input_hash"])
            hashes.add(review["input_hash"])
            command = runner.read_manifest(folder / "candidate/execution/watchdog.json")["command"]
            self.assertEqual(command[command.index("--frozen-module-graph-hash") + 1], graph["input_hash"])
            self.assertEqual(row["candidate"]["native_module_graph"]["graph_input_hash"], graph["input_hash"])
            self.assertEqual(row["candidate"]["native_receipt"]["status"], "matched")
        self.assertEqual(len(hashes), len(cases))
        review = report["results"][0]["module_graph_review"]
        self.assertEqual((review["project_root"], review["entry"]), ("packages/demo", "src/main.js"))
        native = runner.run_corpus(corpus(*cases), runner.executable(NATIVE_BIN), self.node,
                                   self.root / "native", verify_native_graph=True, frozen_module_symlinks=True)
        self.assertEqual(native["passing_cases"], len(cases), native["results"])
        for static, observed in zip(report["results"], native["results"], strict=True):
            self.assertEqual(static["module_graph_review"]["input_hash"],
                             observed["module_graph_review"]["input_hash"])
            self.assertTrue(observed["candidate"]["worker_audit"]["capsule_matched"])

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real graph review")
    def test_native_graph_review_refuses_unresolved_imports_and_stale_operator_pins(self):
        missing = case("missing")
        missing["files"].pop("answer.js")
        stale = "sha256:" + "0" * 64
        original = case()
        for fixture, pin, reason in ((missing, None, "unresolved"), (original, stale, "pin_mismatch")):
            artifacts = self.root / reason
            report = runner.run_corpus(corpus(fixture), runner.executable(NATIVE_BIN), self.node, artifacts,
                                       verify_module_graph=True, frozen_module_graph_hash=pin)
            self.assertEqual(report["verdict"], "FAIL", report["results"])
            row = json.loads((artifacts / "observations.jsonl").read_bytes())
            self.assertEqual(row["module_graph_review"]["status"], reason)
            if reason == "unresolved":
                self.assertEqual(row["module_graph_review"]["incomplete_requests"], {"unresolved": 1})
            self.assertNotEqual(row["module_graph_review"]["input_hash"], pin)
            self.assertEqual(row.get("frozen_module_graph_hash"), pin)
            self.assertFalse((artifacts / fixture["id"] / "reference").exists())
            self.assertFalse((artifacts / fixture["id"] / "candidate").exists())
        graph = runner.read_manifest(self.root / "pin_mismatch/answer/graph-review/execution/stdout.log")
        original["files"]["answer.js"] += "// changed\n"
        self.assertEqual(runner.check_source_graph(graph, original, False, None)["status"], "input_mismatch")
        graph["input_hash"] = stale
        self.assertEqual(runner.check_source_graph(graph, case(), False, stale)["status"], "invalid")

    def test_graph_pin_only_reaches_native_command_and_requires_evidence(self):
        self.write_no_receipt_adapter()
        fixture = case()
        fixture["args"] = ["--frozen-modules", "guest"]
        manifest = self.root / "projects.json"
        manifest.write_bytes(runner.encoded(corpus(case("other"), fixture)))
        pin = "sha256:" + "b" * 64
        for flag, value in (("--frozen-modules", []), ("--frozen-module-graph-hash", [pin])):
            dest = self.root / flag
            with self.subTest(flag=flag), patch("sys.stdout"):
                status = runner.main(["--corpus", str(manifest), "--bin", str(self.native),
                                      "--node", str(self.node), "--artifacts-dir", str(dest),
                                      "--case", "answer", flag, *value])
                self.assertEqual(status, 1)
                report = json.loads((dest / "report.json").read_bytes())
                row = json.loads((dest / "observations.jsonl").read_bytes())
                for doc in (report, row):
                    self.assertTrue(doc["native_receipt_required"])
                    self.assertTrue(doc["frozen_modules_requested"])
                    self.assertEqual(doc.get("frozen_module_graph_hash"), pin if value else None)
                self.assertEqual(row["candidate"]["native_receipt"]["status"], "missing")
                self.assertEqual((row["verdict"], row["phase"]), ("ERROR", "candidate_observation"))
                result, = report["results"]
                native = json.loads(Path(result["candidate"]["receipt_path"]).read_bytes())["command"]
                reference = json.loads(Path(result["reference"]["receipt_path"]).read_bytes())["command"]
                self.assertEqual(reference[1:], ["./main.js", *fixture["args"]])
                options = native[:native.index("--")]
                self.assertEqual(native[len(options) + 1:], fixture["args"])
                self.assertEqual(options.count("--frozen-modules"), 1)
                self.assertNotIn("--frozen-module-symlinks", options)
                self.assertEqual(options.count("--frozen-module-graph-hash"), int(bool(value)))
                if value:
                    self.assertEqual(options[-2:], [flag, pin])

    def test_filesystem_delta_detects_undeclared_changes_with_identical_console(self):
        fixture = case()
        fixture["files"]["main.js"] = """
const fs = require('node:fs');
fs.mkdirSync('dist');
fs.writeFileSync('dist/data', Buffer.from([0, 255]));
fs.renameSync('answer.js', 'moved.cjs');
fs.symlinkSync('missing-target', 'current');
fs.chmodSync('main.js', 0o700);
console.log(42);
"""
        report = self.run_cases(fixture, compare_filesystem=True)
        self.assertEqual(report["verdict"], "FAIL")
        row = report["results"][0]
        self.assertEqual(row["candidate"]["differences"], ["filesystem_delta"])
        observed = row["reference"]["filesystem_delta"]
        data = Path(observed["artifact"]).read_bytes()
        self.assertEqual(observed["sha256"], runner.digest(data))
        delta = json.loads(data)
        self.assertEqual(set(delta), {"answer.js", "moved.cjs", "dist", "dist/data", "current", "main.js"})
        self.assertIsNone(delta["answer.js"]["after"])
        self.assertEqual(delta["moved.cjs"]["after"], delta["answer.js"]["before"])
        self.assertEqual(delta["dist"]["after"]["kind"], "directory")
        self.assertEqual(delta["dist/data"]["after"]["sha256"], runner.digest(b"\x00\xff").split(":")[1])
        self.assertEqual(delta["current"]["after"]["kind"], "symlink")
        self.assertEqual(delta["main.js"]["after"]["mode"], 0o700)
        self.assertEqual(row["candidate"]["filesystem_delta"]["changed_paths"], 0)

    def test_filesystem_comparison_uses_post_init_baseline_for_each_policy(self):
        self.native.write_text(f"#!{sys.executable}\n" + """
import os, pathlib, sys
if sys.argv[1] == '--version':
    print('candidate adapter')
elif sys.argv[1] == 'init':
    pathlib.Path('init-config').write_text(sys.argv[3])
    pathlib.Path('.franken-node').mkdir()
else:
    pathlib.Path('.franken-node/receipt').write_text('native bookkeeping')
    os.execv(NODE, [NODE, sys.argv[2]])
""".replace("NODE", repr(str(self.node))))
        fixture = case()
        fixture["files"]["main.js"] = "require('node:fs').writeFileSync('result', '42');console.log(42);"
        output = self.root / "artifacts"
        manifest = self.root / "corpus.json"
        manifest.write_bytes(runner.encoded(corpus(fixture)))
        with patch("sys.stdout"):
            self.assertEqual(runner.main(["--corpus", str(manifest), "--bin", str(self.native),
                                         "--node", str(self.node), "--policy", "all", "--compare-filesystem",
                                         "--artifacts-dir", str(output)]), 0)
        report = json.loads((output / "report.json").read_bytes())
        self.assertIn(".franken-node", report["filesystem_comparison"]["excluded"])
        row = report["results"][0]
        reference = row["reference"]["filesystem_delta"]
        self.assertEqual(reference["changed_paths"], 1)
        for profile in runner.POLICIES:
            candidate = row["profiles"][profile]["candidate"]["filesystem_delta"]
            self.assertEqual(candidate["sha256"], reference["sha256"])
            self.assertNotEqual(candidate["artifact"], reference["artifact"])

    def test_directory_entry_projection_retains_raw_namespace_changes_in_every_profile(self):
        self.write_directory_candidate_adapter()
        fixtures = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("directory-entry.corpus.json"))["cases"]
        report = runner.run_corpus(corpus(*fixtures), self.native, self.node,
                                   self.root / "artifacts", policy="all", compare_filesystem=True)
        self.assertEqual(report["verdict"], "PASS", report)
        self.assertEqual(report["corpus_case_count"], 5)
        self.assertFalse(report["filesystem_comparison"]["file_entry_project_root_inference"])
        self.assertIn("explicitly reported comparison projection", report["claim_scope"])
        by_id = {fixture["id"]: fixture for fixture in fixtures}
        for row in report["results"]:
            entry = by_id[row["id"]]["entry"]
            reference = row["reference"]["filesystem_delta"]
            self.assertEqual(reference["changed_paths"], 0)
            for profile in runner.POLICIES:
                with self.subTest(case=row["id"], profile=profile):
                    measured = row["profiles"][profile]["candidate"]["filesystem_delta"]
                    self.assertEqual(measured["comparison_scope"], reference["comparison_scope"])
                    self.assertEqual(measured["comparison_delta"]["sha256"], reference["comparison_delta"]["sha256"])
                    self.assertEqual(measured["comparison_delta"]["changed_paths"], 0)
                    raw_bytes = Path(measured["artifact"]).read_bytes()
                    self.assertEqual(measured["sha256"], runner.digest(raw_bytes))
                    if entry == ".":
                        self.assertEqual(measured["changed_paths"], 0)
                        self.assertEqual(measured["comparison_scope"]["excluded_paths"], [])
                    else:
                        namespace = entry + "/.franken-node"
                        self.assertEqual(measured["comparison_scope"]["excluded_paths"], [namespace])
                        self.assertNotEqual(measured["sha256"], reference["sha256"])
                        raw = json.loads(raw_bytes)
                        self.assertEqual(set(raw), {namespace, namespace + "/state", namespace + "/state/receipt.json"})
                        self.assertEqual(measured["changed_paths"], 3)
                        excluded = measured["excluded_namespace_delta"]
                        excluded_bytes = Path(excluded["artifact"]).read_bytes()
                        self.assertEqual(excluded["sha256"], runner.digest(excluded_bytes))
                        self.assertEqual(json.loads(excluded_bytes), raw)

    def test_directory_projection_preserves_real_mutations_and_sibling_namespaces(self):
        self.write_directory_candidate_adapter(execute_guest=False)
        fixture = {
            "id": "directory-output", "category": "directory-entry", "entry": "app",
            "files": {"app/index.js": """
const fs = require('node:fs');
fs.mkdirSync('app/generated');
fs.writeFileSync('app/generated/data', 'output');
fs.mkdirSync('other/.franken-node');
fs.writeFileSync('other/.franken-node/data', 'observable');
fs.writeFileSync('app/.franken-node-output', 'observable prefix');
console.log(42);
""", "other/keep.txt": "input"},
            "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0},
        }
        report = self.run_cases(fixture, compare_filesystem=True)
        self.assertEqual(report["verdict"], "FAIL", report)
        row = report["results"][0]
        self.assertEqual(row["candidate"]["differences"], ["filesystem_delta"])
        reference = row["reference"]["filesystem_delta"]
        compared = json.loads(Path(reference["comparison_delta"]["artifact"]).read_bytes())
        self.assertEqual(set(compared), {"app/generated", "app/generated/data", "other/.franken-node",
                                        "other/.franken-node/data", "app/.franken-node-output"})
        self.assertEqual(compared["app/generated"]["after"]["kind"], "directory")
        self.assertEqual(reference["excluded_namespace_delta"]["changed_paths"], 0)

    def test_reference_namespace_changes_are_retained_without_authorship_claims(self):
        self.write_directory_candidate_adapter(execute_guest=False)
        fixture = {
            "id": "reference-namespace", "category": "directory-entry", "entry": "app",
            "files": {"app/index.js": """
const fs = require('node:fs');
fs.mkdirSync('app/.franken-node');
fs.writeFileSync('app/.franken-node/guest-created', 'reference guest');
console.log(42);
"""},
            "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0},
        }
        report = self.run_cases(fixture, compare_filesystem=True)
        self.assertEqual(report["verdict"], "PASS", report)
        row = report["results"][0]
        reference = row["reference"]["filesystem_delta"]
        candidate = row["candidate"]["filesystem_delta"]
        self.assertNotEqual(reference["sha256"], candidate["sha256"])
        for role in (reference, candidate):
            self.assertGreater(role["changed_paths"], 0)
            self.assertEqual(role["comparison_delta"]["changed_paths"], 0)
            self.assertEqual(role["comparison_scope"]["excluded_change_authorship"], "not_established")
        excluded = json.loads(Path(reference["excluded_namespace_delta"]["artifact"]).read_bytes())
        self.assertIn("app/.franken-node/guest-created", excluded)

    def test_directory_namespace_file_and_symlink_boundaries_remain_divergences(self):
        self.write_directory_candidate_adapter(execute_guest=False)
        for kind, action in [
            ("file", "fs.writeFileSync('app/.franken-node', 'guest file');"),
            ("symlink", "fs.symlinkSync('../other', 'app/.franken-node');"),
        ]:
            with self.subTest(kind=kind):
                fixture = {
                    "id": "namespace-" + kind, "category": "directory-entry", "entry": "app",
                    "files": {"app/index.js": "const fs = require('node:fs');" + action + "console.log(42);",
                              "other/input": "retained"},
                    "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0},
                }
                report = runner.run_corpus(corpus(fixture), self.native, self.node,
                                           self.root / kind, compare_filesystem=True)
                self.assertEqual(report["verdict"], "FAIL", report)
                row = report["results"][0]
                self.assertEqual(row["candidate"]["differences"], ["filesystem_delta"])
                measured = row["reference"]["filesystem_delta"]
                compared = json.loads(Path(measured["comparison_delta"]["artifact"]).read_bytes())
                self.assertEqual(compared["app/.franken-node"]["after"]["kind"], kind)
                self.assertEqual(measured["excluded_namespace_delta"]["changed_paths"], 0)

    def test_linked_directory_projection_uses_the_captured_physical_target(self):
        self.write_directory_candidate_adapter()
        fixture = {
            "id": "linked-directory-scope", "category": "directory-entry", "entry": "node_modules/@scope/app",
            "files": {"packages/app/package.json": '{"main":"index.cjs"}',
                      "packages/app/index.cjs": "console.log(42);"},
            "package_links": {"node_modules/@scope/app": "packages/app"},
            "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0},
        }
        report = self.run_cases(fixture, compare_filesystem=True, frozen_module_symlinks=True)
        self.assertEqual(report["verdict"], "PASS", report)
        row = report["results"][0]
        for role in ("reference", "candidate"):
            measured = row[role]["filesystem_delta"]
            self.assertEqual(measured["comparison_scope"]["excluded_paths"], ["packages/app/.franken-node"])
            self.assertEqual(measured["comparison_delta"]["changed_paths"], 0)
        candidate = row["candidate"]["filesystem_delta"]
        raw = json.loads(Path(candidate["artifact"]).read_bytes())
        self.assertIn("packages/app/.franken-node/state/receipt.json", raw)
        self.assertNotIn("node_modules/@scope/app/.franken-node", raw)

    def test_file_entry_does_not_infer_a_nested_namespace_exclusion(self):
        self.write_directory_candidate_adapter(execute_guest=False)
        fixture = {
            "id": "file-entry-namespace", "category": "commonjs", "entry": "app/index.js",
            "files": {"app/package.json": "{}", "app/index.js": """
const fs = require('node:fs');
fs.mkdirSync('app/.franken-node');
fs.writeFileSync('app/.franken-node/guest-created', 'observable');
console.log(42);
"""},
            "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0},
        }
        report = self.run_cases(fixture, compare_filesystem=True)
        self.assertEqual(report["verdict"], "FAIL", report)
        row = report["results"][0]
        self.assertEqual(row["candidate"]["differences"], ["filesystem_delta"])
        reference = row["reference"]["filesystem_delta"]
        self.assertEqual(reference["comparison_scope"]["excluded_paths"], [])
        self.assertEqual(reference["comparison_delta"]["sha256"], reference["sha256"])

    def test_filesystem_disagreement_between_references_is_inconclusive(self):
        self.bun.write_text(f"#!{sys.executable}\nimport sys\nfrom pathlib import Path\n"
                            "if sys.argv[1] == '--version': print('synthetic reference')\n"
                            "else: Path('extra').write_text('changed'); print(42)\n")
        report = self.run_triad(case(), compare_filesystem=True)
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertEqual(report["results"][0]["reference_disagreements"], ["filesystem_delta"])

    def test_incomplete_filesystem_evidence_is_error_and_later_cases_run(self):
        fixture = case("too-large")
        fixture["files"]["main.js"] = "require('node:fs').writeFileSync('output', 'x'.repeat(1025));console.log(42);"
        with patch.object(runner.workspace_effects, "MAX_BYTES", 1024):
            report = self.run_cases(fixture, case("later"), compare_filesystem=True)
        self.assertEqual([row["verdict"] for row in report["results"]], ["ERROR", "PASS"])
        observed = report["results"][0]["reference"]["filesystem_delta"]
        self.assertEqual(observed["status"], "incomplete")
        self.assertIn("byte limit", observed["detail"])
        self.assertNotIn("sha256", observed)
        self.assertEqual(report["transcript"]["phase_counts"]["balanced"],
                         {"reference_observation": 1, "match": 1})

    def test_real_node_multifile_reference_and_candidate_command(self):
        report = self.run_cases(case())
        self.assertEqual(report["verdict"], "PASS", report)
        self.assertEqual(report["passing_cases"], 1)
        self.assertEqual(report["candidate"], runner.fingerprint(self.native))
        snapshot = runner.load_corpus(self.root / "artifacts/corpus.json")
        self.assertEqual(snapshot, corpus())
        self.assertEqual(report["corpus_sha256"], runner.digest(runner.encoded(snapshot)))
        receipt = json.loads((self.root / "artifacts/answer/candidate/execution/watchdog.json").read_text())
        self.assertIn("franken-engine", receipt["command"])
        self.assertTrue(receipt["output_complete"])
        version = report["runtime_versions"]["reference"]
        self.assertTrue(version["valid"])
        self.assertEqual(version["stdout"].encode(),
                         subprocess.check_output([str(self.node), "--version"], timeout=5))
        version_receipt = json.loads(Path(version["receipt_path"]).read_text())
        self.assertEqual(version_receipt["command"], [str(self.node), "--version"])
        self.assertEqual(report["provenance_errors"], [])
        self.assertEqual(report["watchdog"], runner.fingerprint(ROOT / "scripts/runtime_invoke_watchdog.py"))
        self.assertLessEqual(report["started_at"], report["finished_at"])
        self.assertTrue(report["host"]["system"])
        self.assertEqual(report["candidate_source_binding"], "not_established_by_this_runner")

    def test_conditional_package_capture_selects_reference_branch_and_places_guest_args(self):
        path = runner.DEFAULT_CORPUS.with_name("package-conditions.corpus.json")
        selected = runner.load_corpus(path)["cases"][0]
        selected["args"] = ["--conditions=guest-only"]
        report = self.run_triad(selected)
        row = report["results"][0]
        # The synthetic candidate emits 42. Both references must still run
        # the captured branch and their actual observations remain available.
        self.assertEqual(row["verdict"], "FAIL")
        flags = ["--conditions=development", "--conditions=worker"]
        for role in ("reference", "bun"):
            self.assertEqual(row[role]["differences"], [])
            command = json.loads(Path(row[role]["receipt_path"]).read_bytes())["command"]
            self.assertEqual(command[1:], [*flags, "./app.mjs", "--conditions=guest-only"])
        native = json.loads(Path(row["candidate"]["receipt_path"]).read_bytes())["command"]
        self.assertEqual(native[-4:], [*flags, "--", "--conditions=guest-only"])

    def test_source_pinned_campaign_records_matching_probe_before_execution(self):
        report = self.run_cases(case(), expected_source=["1" * 40, "2" * 40])
        self.assertEqual(report["verdict"], "PASS", report)
        self.assertEqual(report["candidate_source_binding"], "matched_embedded_revisions")
        probe = report["source_probe"]
        self.assertTrue(probe["matched"])
        self.assertEqual(probe["observed"], probe["expected"])
        self.assertEqual(json.loads(Path(probe["receipt_path"]).read_text())["command"],
                         [str(self.native), "ops", "health-check", "--json"])

    def test_engine_mismatch_stops_before_staging_any_project(self):
        report = self.run_cases(case(), expected_source=["1" * 40, "3" * 40])
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["source_probe"]["matched"])
        self.assertEqual(report["results"], [])
        self.assertFalse((self.root / "artifacts/answer").exists())
        record = json.loads((self.root / "artifacts/observations.jsonl").read_bytes())
        self.assertEqual((record["phase"], record["verdict"]), ("not_run", "NOT_RUN"))
        self.assertEqual(record["campaign_verdict"], "FAIL")
        self.assertTrue(record["provenance_error_count"])
        self.assertIsNone(record["source"])
        self.assertNotIn("candidate", record)
        self.assertEqual(record["references"], {})

    def test_missing_embedded_pair_cannot_qualify_by_git_sha_alone(self):
        self.native.write_text(self.native.read_text().replace('"source_revision": {', '"ignored": {'))
        report = self.run_cases(case(), expected_source=["1" * 40, "2" * 40])
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["source_probe"]["git_sha"], "1" * 40)
        self.assertIsNone(report["source_probe"]["observed"])
        self.assertEqual(report["results"], [])

    def test_incomplete_or_abbreviated_source_pins_refused_before_campaign(self):
        for pins in (["1" * 40], ["1" * 12, "2" * 40], ["1" * 40, "A" * 40]):
            with self.subTest(pins=pins), self.assertRaisesRegex(ValueError, "--expect-source"):
                self.run_cases(case(), expected_source=pins)
        self.assertFalse((self.root / "artifacts").exists())

    def test_directory_operand_reaches_each_runtime_without_preresolution(self):
        root = case("root-directory")
        root.update(entry=".", files={"index.js": "console.log(42);"})
        nested = case("nested-directory")
        nested.update(entry="app", files={"app/package.json": '{"main":"start.cjs"}',
                                          "app/start.cjs": "console.log(42);"})
        report = self.run_triad(root, nested)
        self.assertEqual(report["verdict"], "PASS", report)
        for value, operand in ((root, "."), (nested, "./app")):
            for role in ("reference", "bun", "candidate"):
                with self.subTest(case=value["id"], role=role):
                    receipt = self.root / "artifacts" / value["id"] / role / "execution/watchdog.json"
                    argv = json.loads(receipt.read_text())["command"]
                    self.assertEqual(argv[2 if role == "candidate" else 1], operand)

    def test_verified_empty_installation_is_replayed_without_claiming_another_cache_check(self):
        project = self.root / "application"
        runner.stage(case(), project)
        # Node looks here even with NODE_PATH unset. A missing optional
        # dependency must stay missing on both capture and replay.
        home = self.root / "home"
        (home / ".node_modules").mkdir(parents=True)
        (home / ".node_modules/ambient-optional.js").write_text("module.exports = 0;")
        (project / "main.js").write_text("""
try {
    console.log(require('ambient-optional'));
} catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error;
    console.log(require('./answer.js'));
}
""")
        environment = patch.dict(os.environ, {"HOME": str(home)})
        environment.start()
        self.addCleanup(environment.stop)
        (project / "package.json").write_text("{}")
        (project / "npm-shrinkwrap.json").write_text('{"lockfileVersion":3,"packages":{"":{}}}')
        (project / "node_modules").mkdir()
        request = contract(self.root / "capture.json", ["main.js", "answer.js"])
        cache = self.root / "absent-cache"
        artifacts = self.root / "observed"
        args = ["--bin", str(self.native), "--node", str(self.node)]
        with patch("sys.stdout"):
            status = runner.main([*args, "--project-dir", str(project), "--project-contract", str(request),
                                  "--verify-installed-cache", str(cache), "--artifacts-dir", str(artifacts)])
        self.assertEqual(status, 0)
        self.assertFalse(cache.exists())
        report = json.loads((artifacts / "report.json").read_bytes())
        verified = report["installed_dependencies"]
        self.assertEqual(verified["lock"], "npm-shrinkwrap.json")
        self.assertEqual((verified["package_count"], verified["file_count"]), (0, 0))
        self.assertEqual(verified["tree_sha256"], hashlib.sha256(b"franken-node/npm-install-tree/v1\0").hexdigest())
        record = json.loads((artifacts / "observations.jsonl").read_bytes())
        self.assertEqual(record["installed_dependencies"], verified)
        project.rename(self.root / "offline")
        corpus_path = artifacts / "corpus.json"
        replay = self.root / "replay"
        with patch("sys.stdout"):
            self.assertEqual(runner.main([*args, "--corpus", str(corpus_path),
                                          "--expect-corpus-sha256", report["corpus_sha256"],
                                          "--artifacts-dir", str(replay)]), 0)
            self.assertEqual(runner.main([*args, "--corpus", str(corpus_path),
                                          "--verify-installed-cache", str(cache),
                                          "--artifacts-dir", str(self.root / "invalid")]), 2)
        self.assertFalse((self.root / "invalid").exists())
        for root in (artifacts, replay):
            for role in ("reference", "candidate"):
                modules = root / "answer" / role / "project" / "node_modules"
                self.assertEqual(list(modules.iterdir()), [])
        self.assertNotIn("installed_dependencies", json.loads((replay / "report.json").read_bytes()))
        self.assertNotIn("installed_dependencies", json.loads((replay / "observations.jsonl").read_bytes()))

    def test_candidate_initialization_must_preserve_the_captured_dependency_tree(self):
        # A harness-only adapter adds an extra resolution candidate without
        # editing any listed file. No guest should run in this workspace.
        self.native.write_text(f"#!{sys.executable}\n" + """
from pathlib import Path
import sys
if sys.argv[1] == "--version":
    print("test adapter")
elif sys.argv[1] == "init":
    target = Path("node_modules") if Path.cwd().parents[2].name == "inside" else Path("../node_modules")
    target.mkdir(exist_ok=True)
    (target / "extra.js").write_text("module.exports = 42;")
else:
    Path("entered").touch()
""")
        project = self.root / "application"
        runner.stage(case(), project)
        (project / "package.json").write_text("{}")
        (project / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{"":{}}}')
        (project / "node_modules").mkdir()
        request = contract(self.root / "capture.json", ["main.js", "answer.js"])
        captured = runner.capture_project(project, request, include_installed=True)
        for location in ("inside", "ancestor"):
            with self.subTest(location=location):
                artifacts = self.root / location
                report = runner.run_corpus(captured, self.native, self.node, artifacts,
                                           installed_project=(project, self.root / "absent-cache"))
                row = report["results"][0]
                self.assertEqual(row["verdict"], "ERROR")
                self.assertIn("changed installed dependencies", row["detail"])
                self.assertNotIn("candidate", row)
                self.assertFalse((artifacts / "answer/candidate/project/entered").exists())

    def test_candidate_initialization_cannot_make_a_captured_command_executable(self):
        project = case()
        project["files"].update({"package.json": "{}", "package-lock.json": '{"lockfileVersion":3}',
                                 "node_modules/example/bin/tool.js": "console.log(42)"})
        project["node_modules_sha256"] = runner.locked.tree_digest(runner.captured_modules(project["files"]))
        # A harness adapter changes only mode bits, leaving the content digest intact.
        self.native.write_text(f"#!{sys.executable}\n" + """
from pathlib import Path
import sys
if sys.argv[1] == "--version":
    print("test adapter")
elif sys.argv[1] == "init":
    Path("node_modules/example/bin/tool.js").chmod(0o700)
else:
    Path("entered").touch()
""")
        report = self.run_cases(project)
        row, = report["results"]
        self.assertEqual(row["verdict"], "ERROR")
        self.assertIn("changed installed dependencies", row["detail"])
        self.assertNotIn("candidate", row)
        self.assertFalse((self.root / "artifacts/answer/candidate/project/entered").exists())

    def test_project_capture_executes_installed_package_and_replays_without_source(self):
        package = runner.load_corpus(runner.DEFAULT_CORPUS.with_name("npm-packages.corpus.json"))["cases"][0]
        project = self.root / "application"
        runner.stage(package, project)
        (project / "main.js").write_bytes(b"console.log(require('is-number')('42') ? 42 : 0);\r\n")
        (project / "unselected.txt").write_text("never captured")
        request = contract(self.root / "capture.json", ["main.js", "package.json", "node_modules/is-number"])
        args = ["--bin", str(self.native), "--node", str(self.node), "--bun", str(self.bun)]
        artifacts = self.root / "captured"
        with patch("sys.stdout"):
            status = runner.main([*args, "--project-dir", str(project), "--project-contract", str(request),
                                  "--artifacts-dir", str(artifacts)])
        self.assertEqual(status, 0)
        report = json.loads((artifacts / "report.json").read_bytes())
        self.assertEqual(report["results"][0]["reference"]["differences"], [])
        captured = runner.load_corpus(artifacts / "corpus.json")
        files = captured["cases"][0]["files"]
        expected = {"main.js", "package.json", *(name for name in package["files"] if name.startswith("node_modules/is-number/"))}
        self.assertEqual(set(files), expected)
        for name in files:
            self.assertEqual(files[name].encode("utf-8"), (project / name).read_bytes())
        self.assertEqual(report["corpus_sha256"], runner.digest(runner.encoded(captured)))
        self.assertEqual(report["results"][0]["case_sha256"], runner.digest(runner.encoded(captured["cases"][0])))
        (project / "main.js").write_text("console.log(0);")
        with patch("sys.stdout"):
            self.assertEqual(runner.main([*args, "--project-dir", str(project), "--project-contract", str(request),
                                          "--expect-corpus-sha256", report["corpus_sha256"],
                                          "--artifacts-dir", str(self.root / "stale")]), 2)
        self.assertFalse((self.root / "stale").exists())
        project.rename(self.root / "unavailable")
        self.assertEqual(runner.run_corpus(captured, self.native, self.node, self.root / "replay",
                                           expected_corpus_sha256=report["corpus_sha256"])["verdict"], "PASS")

    def test_three_runtime_reference_agreement_is_recorded(self):
        report = self.run_triad(case())
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["oracle"], "node-bun-native")
        self.assertEqual(report["reference"], runner.fingerprint(self.node))
        self.assertEqual(report["bun_reference"], runner.fingerprint(self.bun))
        result = report["results"][0]
        self.assertEqual(result["reference_disagreements"], [])
        self.assertEqual(result["bun"]["differences"], [])
        self.assertTrue((self.root / "artifacts/answer/reference/project/main.js").is_file())
        self.assertTrue((self.root / "artifacts/answer/bun/project/main.js").is_file())
        self.assertTrue((self.root / "artifacts/answer/candidate/project/main.js").is_file())

    def test_newer_node_disagreement_reaches_cli_and_baseline(self):
        # Only the primary reference is a real Node binary here. Make the
        # additional reference disagree on a file while every stream matches.
        current = self.root / "node-current-test-double"
        current.write_text(f"#!{sys.executable}\nimport sys\nfrom pathlib import Path\n"
                           "if sys.argv[1:] == ['--version']:\n    print('v999.0.0')\n"
                           "else:\n    Path('marker').write_text('extra')\n    print(42)\n")
        current.chmod(0o700)
        value = case()
        value["expected"]["files"] = {"marker": None}
        manifest = self.root / "manifest.json"
        manifest.write_bytes(runner.encoded(corpus(value)))
        artifacts = self.root / "comparison"
        with patch("sys.stdout"):
            status = runner.main(["--corpus", str(manifest), "--bin", str(self.native),
                                  "--node", str(self.node), "--node-current", str(current),
                                  "--bun", str(self.bun), "--artifacts-dir", str(artifacts)])
        self.assertEqual(status, 1)
        report_path = artifacts / "report.json"
        report = json.loads(report_path.read_bytes())
        self.assertEqual(report["oracle"], "node-node-current-bun-native")
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        row = report["results"][0]
        self.assertEqual(row["disagreements_with_primary_node"], {"node_current": ["files"], "bun": []})
        self.assertEqual(row["reference_disagreements"], ["files"])
        self.assertEqual(row["candidate"]["differences"], [])
        self.assertEqual(row["node_current"]["differences"], ["file:marker"])
        baseline = runner.load_reference_baseline(report_path, bun=True, node_current=True)
        self.assertEqual(baseline["references"]["node_current"]["sha256"], runner.fingerprint(current)["sha256"])
        with self.assertRaisesRegex(ValueError, "same reference roles"):
            runner.load_reference_baseline(report_path, bun=True)
        with current.open("a") as out:
            out.write("# replacement build\n")
        rerun = self.run_triad(value, node_current=current, baseline_report=report_path)
        self.assertEqual(rerun["results"], [])
        self.assertEqual([r["role"] for r in rerun["reference_baseline"]["drift"]], ["node_current"])

    def test_two_binaries_from_the_same_node_major_refuse_before_execution(self):
        report = self.run_cases(case(), node_current=self.bun)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["results"], [])
        self.assertIn("newer Node major", report["provenance_errors"][0])
        self.assertFalse((self.root / "artifacts/answer").exists())

    def test_policy_matrix_runs_each_reference_once_and_isolates_candidate_profiles(self):
        self.native.write_text(f"#!{sys.executable}\n" + '''
import os, pathlib, sys
if sys.argv[1:] == ["--version"]:
    print("profile-sensitive test candidate")
elif sys.argv[1] == "init":
    profile = sys.argv[sys.argv.index("--profile") + 1]
    for marker in [pathlib.Path("profile.txt"), pathlib.Path(os.environ["XDG_STATE_HOME"]) / "profile.txt"]:
        with marker.open("x") as output:
            output.write(profile)
else:
    profile = sys.argv[sys.argv.index("--policy") + 1]
    assert pathlib.Path("profile.txt").read_text() == profile
    assert (pathlib.Path(os.environ["XDG_STATE_HOME"]) / "profile.txt").read_text() == profile
    print(0 if profile == "strict" else 42)
''')
        manifest = self.root / "corpus.json"
        manifest.write_bytes(runner.encoded(corpus(case("chosen"), case("omitted"))))
        artifacts = self.root / "matrix"
        with patch("sys.stdout"):
            status = runner.main(["--corpus", str(manifest), "--bin", str(self.native),
                                  "--node", str(self.node), "--bun", str(self.bun), "--policy", "all",
                                  "--artifacts-dir", str(artifacts), "--case", "chosen"])
        self.assertEqual(status, 1)
        commands = [json.loads(path.read_text())["command"] for path in artifacts.rglob("watchdog.json")]
        self.assertEqual(commands.count([str(self.node), "./main.js"]), 1)
        self.assertEqual(commands.count([str(self.bun), "./main.js"]), 1)
        report = json.loads((artifacts / "report.json").read_text())
        self.assertEqual(report["schema_version"], runner.MATRIX_REPORT_SCHEMA)
        self.assertEqual((report["corpus_case_count"], report["selected_case_count"]), (2, 1))
        self.assertEqual(report["headline_policy"], "balanced")
        self.assertEqual(report["verdict"], "FAIL")
        summaries = report["policy_summaries"]
        self.assertEqual({p: s["verdict"] for p, s in summaries.items()},
                         {"balanced": "PASS", "strict": "FAIL", "legacy-risky": "PASS"})
        self.assertEqual(summaries["strict"]["failing_cases"], 1)
        self.assertEqual(summaries["balanced"]["categories"]["commonjs"]["passed"], 1)
        row = report["results"][0]
        self.assertEqual(row["verdict"], "FAIL")
        records = [json.loads(line) for line in (artifacts / "observations.jsonl").read_bytes().splitlines()]
        self.assertEqual([(r["policy"], r["verdict"], r["phase"]) for r in records], [
            ("balanced", "PASS", "match"), ("strict", "FAIL", "candidate_comparison"),
            ("legacy-risky", "PASS", "match"),
        ])
        for item in records:
            self.assertEqual(item["candidate"]["stdout_sha256"],
                             row["profiles"][item["policy"]]["candidate"]["stdout_sha256"])
        for profile, measurement in row["profiles"].items():
            receipt = json.loads(Path(measurement["candidate"]["receipt_path"]).read_text())
            self.assertEqual(receipt["command"][3:8], ["--policy", profile, "--runtime", "franken-engine", "--console-only"])
            self.assertEqual(measurement["candidate"]["differences"], ["stdout"] if profile == "strict" else [])
        self.assertEqual(runner.load_reference_baseline(artifacts / "report.json", True)["references"]["bun"]["sha256"],
                         runner.fingerprint(self.bun)["sha256"])

    def test_policy_matrix_retains_setup_error_and_continues_other_profiles(self):
        self.native.write_text(f"#!{sys.executable}\n" + '''
import sys
if sys.argv[1:] == ["--version"]:
    print("setup failure test candidate")
elif sys.argv[1] == "init":
    raise SystemExit(7 if "balanced" in sys.argv else 0)
else:
    print(42)
''')
        report = self.run_cases(case(), policy="all")
        row = report["results"][0]
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(row["reference"]["differences"], [])
        self.assertEqual(row["verdict"], "ERROR")
        balanced = row["profiles"]["balanced"]
        self.assertEqual((balanced["verdict"], balanced["setup"]["exit_code"]), ("ERROR", 7))
        self.assertNotIn("candidate", balanced)
        self.assertEqual(report["transcript"]["phase_counts"]["balanced"], {"setup": 1})
        self.assertEqual(row["profiles"]["strict"]["verdict"], "PASS")
        self.assertEqual(row["profiles"]["legacy-risky"]["verdict"], "PASS")

    def test_policy_matrix_disagreement_applies_to_every_profile(self):
        self.native.write_text(f"#!{sys.executable}\nimport sys\n"
                               "if sys.argv[1] != 'init': print(42)\n")
        self.bun.write_text(f"#!{sys.executable}\nprint(41)\n")
        report = self.run_triad(case(), policy="all")
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertEqual(report["inconclusive_cases"], 1)
        self.assertEqual(report["results"][0]["reference_disagreements"], ["stdout"])
        self.assertTrue(all(row["inconclusive_cases"] == 1 and row["verdict"] == "INCONCLUSIVE"
                            for row in report["policy_summaries"].values()))
        self.assertEqual(report["transcript"]["phase_counts"],
                         {policy: {"reference_disagreement": 1} for policy in runner.POLICIES})

    def test_matrix_requires_complete_campaign_and_valid_final_binary_identity(self):
        self.native.write_text(f"#!{sys.executable}\nimport sys\n"
                               "if sys.argv[1] != 'init': print(42)\n")
        first = self.run_cases(case(), policy="all")
        self.assertEqual(first["verdict"], "PASS")
        self.assertEqual(len(first["policy_summaries"]), 3)
        self.assertEqual(first["passing_cases"], 1)
        self.assertTrue(all(row["verdict"] == "PASS" for row in first["policy_summaries"].values()))
        with self.native.open("a") as script:
            script.write("if sys.argv[1:3] == ['run', './main.js'] and 'legacy-risky' in sys.argv:\n"
                         "    with open(__file__, 'a') as target: target.write('\\n# changed late\\n')\n")
        second = runner.run_corpus(corpus(), self.native, self.node, self.root / "changed", policy="all")
        self.assertEqual(second["verdict"], "FAIL")
        self.assertIn("candidate binary changed during campaign", second["provenance_errors"])
        self.assertTrue(all(row["verdict"] == "FAIL" for row in second["policy_summaries"].values()))
        self.assertEqual(second["results"][0]["verdict"], "PASS")
        for line in (self.root / "changed/observations.jsonl").read_bytes().splitlines():
            record = json.loads(line)
            self.assertEqual(record["verdict"], "PASS")
            self.assertEqual(record["campaign_verdict"], "FAIL")
            self.assertEqual(record["provenance_error_count"], 1)

    def test_bun_reference_disagreement_is_inconclusive_not_native_failure(self):
        disagreeing = self.root / "bun-disagreement-test-double"
        disagreeing.write_text(f"#!{sys.executable}\nprint('41')\n")
        disagreeing.chmod(0o700)
        report = self.run_triad(case(), bun=disagreeing)
        result = report["results"][0]
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertEqual(report["inconclusive_cases"], 1)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertEqual(result["reference"]["differences"], [])
        self.assertEqual(result["candidate"]["differences"], [])
        self.assertEqual(result["bun"]["differences"], ["stdout"])
        self.assertEqual(result["reference_disagreements"], ["stdout"])

    def test_definite_failure_outranks_unrelated_reference_inconclusive(self):
        bun = self.root / "mixed-outcome-bun-test-double"
        bun.write_text(
            f"#!{sys.executable}\nimport os, pathlib, sys\n"
            f"node={str(self.node)!r}\n"
            "if pathlib.Path(sys.argv[1]).name == 'disagree.js':\n"
            "    print('41')\n"
            "else:\n"
            "    os.execv(node, [node, *sys.argv[1:]])\n")
        bun.chmod(0o700)
        report = self.run_triad(case("uncertain", "disagree.js"),
                                case("native-bad", "wrong.js"), bun=bun)
        self.assertEqual([row["verdict"] for row in report["results"]],
                         ["INCONCLUSIVE", "FAIL"])
        self.assertEqual(report["inconclusive_cases"], 1)
        self.assertEqual(report["failing_cases"], 1)
        self.assertEqual(report["verdict"], "FAIL")

    def test_agreeing_references_with_wrong_golden_are_reference_failed(self):
        value = case()
        value["expected"]["stdout"] = "wrong golden\n"
        report = self.run_triad(value)
        result = report["results"][0]
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(result["verdict"], "REFERENCE_FAILED")
        self.assertEqual(result["reference_disagreements"], [])
        self.assertEqual(result["reference"]["differences"], ["stdout"])
        self.assertEqual(result["bun"]["differences"], ["stdout"])

    def test_mismatch_does_not_skip_following_case(self):
        report = self.run_cases(case("bad", "wrong.js"), case("good"))
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual([row["verdict"] for row in report["results"]], ["FAIL", "PASS"])
        self.assertEqual(report["results"][0]["candidate"]["differences"], ["stdout"])

    def test_directory_cli_executes_every_manifest_and_keeps_failure(self):
        manifests = self.root / "manifests"
        manifests.mkdir()
        (manifests / "a.json").write_bytes(runner.encoded(corpus(case("bad", "wrong.js"))))
        (manifests / "b.json").write_bytes(runner.encoded(corpus(case("good"))))
        artifacts = self.root / "collection-results"
        with patch("sys.stdout"):
            status = runner.main(["--corpus-dir", str(manifests), "--bin", str(self.native),
                                  "--node", str(self.node), "--artifacts-dir", str(artifacts)])
        report = json.loads((artifacts / "report.json").read_text())
        self.assertEqual(status, 1)
        self.assertEqual(report["corpus_case_count"], 2)
        self.assertEqual([row["verdict"] for row in report["results"]], ["FAIL", "PASS"])
        self.assertEqual(len(runner.load_corpus(artifacts / "corpus.json")["cases"]), 2)

    def test_reference_must_match_golden_not_only_candidate(self):
        value = case()
        value["expected"]["stdout"] = "incorrect golden\n"
        report = self.run_cases(value)
        self.assertEqual(report["results"][0]["verdict"], "REFERENCE_FAILED")
        self.assertEqual(report["passing_cases"], 0)

    def test_expected_nonzero_is_observable(self):
        value = case(entry="exit.js")
        value["files"]["exit.js"] = "process.stderr.write('expected failure\\n'); process.exit(7);\n"
        value["expected"] = {"stdout": "", "stderr": "expected failure\n", "exit_code": 7}
        report = self.run_cases(value)
        self.assertEqual(report["verdict"], "PASS", report)

    def test_timeout_is_not_an_expected_exit(self):
        report = self.run_cases(case(entry="hang.js"), wall_time_ms=1500)
        result = report["results"][0]
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["candidate"]["outcome"], "wrapper_timeout")
        self.assertIn("execution_incomplete", result["candidate"]["differences"])
        self.assertEqual(report["transcript"]["phase_counts"]["balanced"], {"candidate_execution": 1})

    def test_parallel_deadline_and_quota_preserve_the_other_project(self):
        report = self.run_cases(case("timeout", "hang.js"), case("overflow", "flood.js"),
                                case("other"), jobs=2, wall_time_ms=1500, max_output_bytes=64)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual([(r["id"], r["candidate"]["outcome"]) for r in report["results"]],
                         [("timeout", "wrapper_timeout"), ("overflow", "output_limit_exceeded"),
                          ("other", "completed")])
        self.assertEqual(report["transcript"]["phase_counts"]["balanced"],
                         {"candidate_execution": 2, "match": 1})
        self.assertEqual((report["passing_cases"], report["failing_cases"]), (1, 2))

    def test_output_quota_fails_closed(self):
        report = self.run_cases(case(entry="flood.js"), max_output_bytes=64)
        result = report["results"][0]
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["candidate"]["outcome"], "output_limit_exceeded")
        self.assertLessEqual(result["candidate"]["stdout_bytes"], 64)

    def test_reference_mutations_do_not_seed_candidate(self):
        value = case(entry="isolated.js")
        value["files"]["isolated.js"] = (
            "require('fs').writeFileSync('reference-created.txt', 'secret'); console.log(42);\n")
        self.assertEqual(self.run_cases(value)["verdict"], "PASS")
        base = self.root / "artifacts/answer"
        self.assertTrue((base / "reference/project/reference-created.txt").exists())
        self.assertFalse((base / "candidate/project/reference-created.txt").exists())

    def test_three_runtime_workspaces_are_mutation_isolated(self):
        value = case(entry="triad-isolated.js")
        value["files"]["triad-isolated.js"] = (
            "const fs=require('fs');"
            "console.log(fs.existsSync('other-runtime.txt')?0:42);"
            "fs.writeFileSync('other-runtime.txt','created');\n")
        report = self.run_triad(value)
        self.assertEqual(report["verdict"], "PASS", report)
        base = self.root / "artifacts/answer"
        for runtime in ("reference", "bun", "candidate"):
            self.assertTrue((base / runtime / "project/other-runtime.txt").is_file())

    def test_identical_binary_rejected(self):
        with self.assertRaisesRegex(ValueError, "different runtime binaries"):
            runner.run_corpus(corpus(), self.node, self.node, self.root / "artifacts")

    def test_node_and_bun_must_be_distinct_binaries(self):
        with self.assertRaisesRegex(ValueError, "Node and Bun references"):
            runner.run_corpus(corpus(), self.native, self.node, self.root / "artifacts",
                              bun=self.node)
        self.assertFalse((self.root / "artifacts").exists())

    def test_candidate_and_bun_must_be_distinct_binaries(self):
        with self.assertRaisesRegex(ValueError, "candidate and Bun"):
            runner.run_corpus(corpus(), self.native, self.node, self.root / "artifacts",
                              bun=self.native)
        self.assertFalse((self.root / "artifacts").exists())

    def test_unknown_selection_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown case ids"):
            self.run_cases(case(), selected=["typo"])
        self.assertFalse((self.root / "artifacts").exists())

    def test_existing_artifact_directory_not_reused(self):
        (self.root / "artifacts").mkdir()
        with self.assertRaises(FileExistsError):
            self.run_cases(case())

    def test_selection_keeps_full_corpus_denominator(self):
        report = self.run_cases(case("first"), case("second"), selected=["second"])
        self.assertEqual(report["corpus_case_count"], 2)
        self.assertEqual(report["selected_case_count"], 1)
        self.assertEqual([row["id"] for row in report["results"]], ["second"])

    def test_selection_pin_rejects_same_size_substitutions_before_staging(self):
        fixtures = corpus(case("first"), case("second"), case("third"))
        report = runner.run_corpus(fixtures, self.native, self.node, self.root / "original",
                                   selected=["second", "first"])
        self.assertEqual([entry["id"] for entry in report["selection"]], ["first", "second"])
        pin = report["selection_sha256"]
        repeat = runner.run_corpus(fixtures, self.native, self.node, self.root / "repeat",
                                   selected=["first", "second"], expected_selection_sha256=pin)
        self.assertEqual(repeat["verdict"], "PASS")
        for selected in (["first", "third"], ["first", "first"]):
            with self.subTest(selected=selected), self.assertRaisesRegex(ValueError, "selection"):
                runner.run_corpus(fixtures, self.native, self.node, self.root / "wrong",
                                  selected=selected, expected_selection_sha256=pin)
            self.assertFalse((self.root / "wrong").exists())
        fixtures["cases"][1]["files"]["answer.js"] = "module.exports = 41;"
        with self.assertRaisesRegex(ValueError, "selection digest"):
            runner.run_corpus(fixtures, self.native, self.node, self.root / "edited",
                              selected=["first", "second"], expected_selection_sha256=pin)
        self.assertFalse((self.root / "edited").exists())

    def test_output_authority_is_explicit_and_scoped_to_selected_cases(self):
        selected = case()
        selected["expected"]["files"] = {"result.txt": "ok\n", "temp.txt": None}
        self.assertEqual(runner.requested_outputs([selected], []), {})
        for grants in ([("second", "result.txt")], [("answer", "../outside")],
                       [("answer", "main.js")], [("answer", "result.txt")] * 2):
            with self.subTest(grants=grants), self.assertRaises(ValueError):
                self.run_cases(selected, case("second"), selected=["answer"], grant_outputs=grants)
            self.assertFalse((self.root / "artifacts").exists())
        selected["files"]["franken_node.toml"] = 'profile = "strict"\n'
        with self.assertRaisesRegex(ValueError, "captured project configuration"):
            self.run_cases(selected, grant_outputs=[("answer", "result.txt")])
        self.assertFalse((self.root / "artifacts").exists())

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_missing_private_config_stops_only_the_case_requesting_grants(self):
        selected = case()
        selected["expected"]["files"] = {"requested.txt": None}
        # This command adapter returns success at init without creating a config.
        report = self.run_cases(selected, case("second"), grant_outputs=[("answer", "requested.txt")])
        first, second = report["results"]
        self.assertEqual(first["verdict"], "ERROR")
        self.assertIn("output configuration failed", first["detail"])
        self.assertNotIn("candidate", first)
        self.assertEqual(second["verdict"], "PASS")
        records = (self.root / "artifacts/observations.jsonl").read_text()
        self.assertNotIn("requested.txt", records)
        self.assertEqual([json.loads(r)["requested_output_count"] for r in records.splitlines()], [1, 0])

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_correct_bytes_without_a_native_grant_receipt_cannot_pass(self):
        # A command adapter can write the right file by ignoring every
        # permission option. Exercise that failure with the actual Node guest.
        self.native.write_text(f"""#!{sys.executable}
import os, pathlib, sys
if sys.argv[1] == '--version':
    print('no receipt adapter')
elif sys.argv[1] == 'init':
    pathlib.Path('franken_node.toml').touch()
    pathlib.Path('.franken-node/state/execution-receipts').mkdir(parents=True)
else:
    os.execv({str(self.node)!r}, ['node', sys.argv[2]])
""")
        project = case()
        project["files"]["main.js"] = "require('fs').writeFileSync('report','ok'); console.log(42);"
        project["expected"]["files"] = {"report": "ok"}
        report = self.run_cases(project, grant_outputs=[("answer", "report")])
        self.assertEqual(report["verdict"], "FAIL")
        result = report["results"][0]["candidate"]
        self.assertTrue(result["files"]["report"]["matches"])
        self.assertEqual(result["differences"], ["output_grant_receipt"])
        self.assertEqual(result["output_grant_receipt"], {"status": "missing"})
        record = json.loads((self.root / "artifacts/observations.jsonl").read_bytes())
        self.assertEqual(record["candidate"]["output_grant_receipt"], {"status": "missing"})
        self.assertEqual(record["phase"], "candidate_comparison")

    def write_no_receipt_adapter(self):
        self.native.write_text(f"""#!{sys.executable}
import pathlib, sys
if sys.argv[1] == '--version':
    print('no receipt adapter')
elif sys.argv[1] == 'init':
    pathlib.Path('.franken-node/state/execution-receipts').mkdir(parents=True)
else:
    print(0 if sys.argv[2] == './wrong.js' else 42)
""")

    def test_receipt_requirement_preserves_guest_and_reference_failures(self):
        self.write_no_receipt_adapter()
        bad_contract = case("bad-contract")
        bad_contract["expected"]["stdout"] = "0\n"
        manifest = self.root / "projects.json"
        manifest.write_bytes(runner.encoded(corpus(case(), case("wrong", "wrong.js"), bad_contract)))
        artifacts = self.root / "checked"
        with patch("sys.stdout"):
            status = runner.main(["--corpus", str(manifest), "--bin", str(self.native), "--node", str(self.node),
                                  "--require-native-receipt", "--artifacts-dir", str(artifacts)])
        self.assertEqual(status, 1)
        report = json.loads((artifacts / "report.json").read_bytes())
        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(report["native_receipt_required"])
        rows = [json.loads(line) for line in (artifacts / "observations.jsonl").read_bytes().splitlines()]
        self.assertEqual([(r["verdict"], r["phase"]) for r in rows], [
            ("ERROR", "candidate_observation"), ("FAIL", "candidate_comparison"),
            ("REFERENCE_FAILED", "reference_expectation")])
        self.assertEqual(rows[0]["candidate"]["differences"], ["native_receipt"])
        self.assertEqual(rows[1]["candidate"]["differences"], ["native_receipt", "stdout"])
        for row in rows:
            self.assertTrue(row["native_receipt_required"])
            self.assertEqual(row["candidate"]["native_receipt"], {"status": "missing"})
            self.assertNotIn("native_receipt", row["references"]["reference"])
            self.assertNotIn("output_grant_receipt", row["candidate"])

    def test_receipt_present_at_init_stops_before_execution(self):
        self.native.write_text(f"""#!{sys.executable}
import pathlib, sys
if sys.argv[1] == '--version':
    print('prepopulated receipt adapter')
elif sys.argv[1] == 'init':
    day = pathlib.Path('.franken-node/state/execution-receipts/2026-01-01')
    day.mkdir(parents=True)
    (day / '423307a6-96cf-8288-99bf-956b55cc9f2d.json').write_text('{{}}')
else:
    print(42)
""")
        result = self.run_cases(case(), require_native_receipt=True)["results"][0]
        self.assertEqual(result["verdict"], "ERROR")
        self.assertIn("empty receipt store", result["detail"])
        self.assertNotIn("candidate", result)
        self.assertFalse((self.root / "artifacts/answer/candidate/execution").exists())

    def test_receipt_consistency_checks_invocation_not_just_a_valid_checksum(self):
        # A synthetic v1 core isolates the reader's checks. The installer suite
        # separately checks actual CLI receipts and digests for every profile.
        identity = "423307a6-96cf-8288-99bf-956b55cc9f2d"
        core = dict(receipt_id=identity, schema_version="franken-node/run-execution-receipt/v1",
                    profile="balanced", policy_mode="balanced", runtime_used="franken_engine",
                    app_path="./main.js", exit_code=0, start_time_utc="2026-01-01T23:59:59.999999999Z",
                    end_time_utc="2026-01-02T00:00:00.000000001+00:00")
        midnight = 1767312000 * 10**9
        window = (midnight - 1, midnight + 1)
        receipt = self.root / ".franken-node/state/execution-receipts/2026-01-02" / (identity + ".json")
        receipt.parent.mkdir(parents=True)

        def observe(*, frozen=False, pin=None, observed_exit=0, **changes):
            doc = {**core, **changes}
            payload = json.dumps(doc, separators=(",", ":")).encode()
            doc["receipt_hash"] = "sha256:" + hashlib.sha256(b"run_execution_receipt_v1:" + payload).hexdigest()
            receipt.write_text(json.dumps(doc, indent=2))
            return runner.observe_native_receipt(self.root, "./main.js", "balanced", observed_exit, [], [], window,
                                                 frozen_modules=frozen, frozen_module_graph_hash=pin)

        matched = observe()
        self.assertEqual(matched, {"status": "matched",
                                   "sha256": "sha256:" + hashlib.sha256(receipt.read_bytes()).hexdigest()})
        pin = "sha256:" + "c" * 64
        graph = dict(graph_input_hash=pin, entrypoint="main.js", modules=2, routes=1, contained_symlinks=False)
        self.assertEqual(observe(frozen=True)["native_module_graph"], {"status": "missing"})
        self.assertNotIn("native_module_graph", observe(native_module_graph=graph))
        self.assertNotIn("native_module_graph", observe(pin=pin, policy_mode="strict", native_module_graph=graph))
        accepted = observe(pin=pin, native_module_graph=graph)["native_module_graph"]
        self.assertEqual(accepted, {"status": "matched", "graph_input_hash": pin,
                                    "modules": 2, "routes": 1, "contained_symlinks": False})
        for change in (dict(modules=0), dict(modules=True), dict(routes=-1), dict(routes=False),
                       dict(entrypoint=""), dict(graph_input_hash="sha256:bad"), dict(contained_symlinks=0)):
            with self.subTest(change=change):
                result = observe(frozen=True, native_module_graph={**graph, **change})
                self.assertEqual(result["native_module_graph"], {"status": "invalid"})
        for change in (dict(graph_input_hash="sha256:" + "d" * 64), dict(contained_symlinks=True),
                       dict(script_entry=True)):
            with self.subTest(change=change):
                result = observe(pin=pin, native_module_graph={**graph, **change})
                self.assertEqual(result["native_module_graph"]["status"], "mismatch")
        for change in (dict(runtime_used="node"), dict(app_path="./other.js"), dict(profile="strict"),
                       dict(policy_mode="strict"), dict(receipt_id="wrong"), dict(exit_code=False),
                       dict(start_time_utc="2026-01-01T23:59:59.999999998Z"),
                       dict(end_time_utc="2026-01-02T00:00:00.000000002Z"),
                       dict(end_time_utc=core["start_time_utc"]),
                       dict(start_time_utc=core["end_time_utc"], end_time_utc="2026-01-02T00:00:00Z"),
                       dict(filesystem_write_policy={"granted": True, "roots": ["out"]})):
            with self.subTest(change=change):
                self.assertEqual(observe(**change)["status"], "mismatch")
        for stamp in ("2026-01-02T00:00:00", "2026-02-31T00:00:00Z", None, 123):
            self.assertEqual(observe(end_time_utc=stamp)["status"], "invalid")
        for field in ("execution_failure", "interruption_evidence"):
            failed = observe(**{field: "guest details"})
            self.assertTrue(failed["execution_failed"])
            self.assertNotIn("guest details", json.dumps(failed))
            stale = observe(start_time_utc="2025-12-31T23:59:59Z", **{field: "guest details"})
            self.assertEqual(stale["status"], "mismatch")
            self.assertNotIn("execution_failed", stale)
        gate = {"stage": "capability_gate"}
        denial = {"stage": "recorded_denial", "sequence": 0}
        failure = dict(execution_failure="guest details", exit_code=1, observed_exit=1,
                       host_policy={"capabilities": ["fs_write"]}, write_refusal=denial)
        self.assertEqual(runner.receipt_write_refusal(failure), denial)
        # A recorded denial additionally requires this receipt's terminal
        # ledger entry. A self-consistent execution receipt alone cannot bind it.
        self.assertEqual(observe(**failure)["status"], "invalid")
        self.assertNotIn("write_refusal", observe(**failure))
        self.assertNotIn("write_refusal", observe(**failure, policy_mode="strict"))
        self.assertNotIn("write_refusal", observe(execution_failure="capability denied: fs_write"))
        for invalid in [None, gate, {"stage": "recorded_denial"}, {**denial, "path": "/private"},
                        *({**denial, "sequence": n} for n in (False, -1, 2**64, 1.5))]:
            with self.subTest(refusal=invalid):
                result = observe(**{**failure, "write_refusal": invalid})
                self.assertEqual(result["status"], "invalid")
                self.assertNotIn("write_refusal", result)
                self.assertNotIn("guest details", json.dumps(result))
        blocked = {**failure, "host_policy": {"capabilities": ["fs_read"]}, "write_refusal": gate}
        self.assertEqual(observe(**blocked)["write_refusal"], gate)
        for changes in (dict(exit_code=0, observed_exit=0), dict(execution_failure=""),
                        dict(host_policy=None), dict(write_refusal=denial), dict(write_refusal={**gate, "sequence": 0})):
            self.assertEqual(observe(**{**blocked, **changes})["status"], "invalid")
        observe()
        receipt.write_bytes(receipt.read_bytes().replace(b"balanced", b"strict"))
        self.assertEqual(runner.observe_native_receipt(self.root, "./main.js", "strict", 0, [], [],
                                                       window)["status"], "invalid")

    def test_receipt_search_is_bounded_to_physical_entry_ancestors(self):
        relative = Path(".franken-node/state/execution-receipts")
        filename = "2026-01-01/423307a6-96cf-8288-99bf-956b55cc9f2d.json"
        (self.root / relative).mkdir(parents=True)
        store = self.root / "packages/tool" / relative
        receipt = store / filename
        receipt.parent.mkdir(parents=True)
        receipt.write_bytes(b"nested")
        entry_dir = PurePosixPath("packages/tool/src")
        (self.root / entry_dir).mkdir()
        self.assertIsNone(runner.scoped_run_receipt(self.root, PurePosixPath("packages")))
        self.assertEqual(runner.scoped_run_receipt(self.root, entry_dir)[2], b"nested")
        with self.assertRaisesRegex(ValueError, "project-root"):
            runner.scoped_run_receipt(self.root, entry_dir, root_only=True)
        (self.root / "link").symlink_to("packages")
        with self.assertRaises(OSError):
            runner.scoped_run_receipt(self.root, PurePosixPath("link/tool"))
        other = self.root / relative / filename
        other.parent.mkdir()
        other.write_bytes(b"root")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            runner.scoped_run_receipt(self.root, entry_dir)

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_output_config_does_not_follow_links_or_modify_shared_files(self):
        private = self.root / "franken_node.toml"
        shared = self.root / "shared"
        shared.write_bytes(b"untouched")
        private.symlink_to(shared)
        with self.assertRaises(OSError):
            runner.output_arguments(self.root, ["output.txt"], [])
        other = self.root / "other"
        other.mkdir()
        (other / "franken_node.toml").hardlink_to(shared)
        with self.assertRaises(ValueError):
            runner.output_arguments(other, ["output.txt"], [])
        self.assertEqual(shared.read_bytes(), b"untouched")

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_command_output_arguments_keep_the_original_config_and_literal_values(self):
        private = self.root / "franken_node.toml"
        private.write_bytes(b'profile = "strict"\n')
        self.assertEqual(
            runner.output_arguments(self.root, ["--other", "x=y", "final output"], ["dist"]),
            ["--grant-output=--other", "--grant-output=x=y", "--grant-output=final output",
             "--grant-output-root=dist"],
        )
        self.assertEqual(private.read_bytes(), b'profile = "strict"\n')

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_output_directory_scope_rejects_conflicts_before_launch(self):
        selected = case()
        selected["files"]["src/input.txt"] = "untouched"
        selected["files"]["packages/a/package.json"] = '{"name":"a"}'
        selected["files"]["packages/a/index.js"] = "module.exports=1;"
        selected["package_links"] = {"node_modules/a": "packages/a"}
        runner.validate_corpus(corpus(selected))
        for staged, roots, files in [
                (["../outside"], [], []), (["out"], ["out"], ["out/report"]),
                (["main.js/x"], [], []), (["src"], [], []), (["dist"], ["other"], []),
                (["out", "out/sub"], [], []), (["out", "out"], [], []),
                ([".franken-node"], [], []), (["no/node_modules/pkg"], [], []),
                (["node_modules/a/new"], [], []), (["franken_node.toml"], [], []),
                (["out"], ["out", "out"], []), (["out/sub"], [], ["out"]),
                ([], ["src"], []), (["out"], ["out"], [f"file{i}" for i in range(64)])]:
            with self.subTest(staged=staged, roots=roots, files=files), self.assertRaises(ValueError):
                self.run_cases(selected, stage_output_dirs=[("answer", d) for d in staged],
                               grant_output_roots=[("answer", d) for d in roots],
                               grant_outputs=[("answer", f) for f in files])
            self.assertFalse((self.root / "artifacts").exists())
        with self.assertRaisesRegex(ValueError, "selected case"):
            self.run_cases(selected, stage_output_dirs=[("missing", "out")])
        selected["expected"]["files"] = {"src/input.txt": "untouched"}
        self.assertEqual(runner.requested_output_directories(
            [selected], {}, [], [("answer", "src")]), ({}, {"answer": ["src"]}))

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_output_scope_drift_stops_before_probing_executables(self):
        unknown = self.root / "no-executable"
        artifacts = self.root / "artifacts"
        planned = [("answer", "out")]
        for option, kwargs in [
                ("output-grants", dict(grant_outputs=[("answer", "result.txt")], expected_output_grants_sha256="none")),
                ("output-grants", dict(stage_output_dirs=planned, grant_output_roots=planned,
                                expected_output_grants_sha256="none")),
                ("output-grants", dict(expected_output_grants_sha256="sha256:" + "0" * 64)),
                ("staged-output-dirs", dict(stage_output_dirs=planned, expected_staged_output_dirs_sha256="none")),
                ("staged-output-dirs", dict(expected_staged_output_dirs_sha256="sha256:" + "0" * 64))]:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, f"--expect-{option}-sha256"):
                runner.run_corpus(corpus(), unknown, unknown, artifacts, **kwargs)
            self.assertFalse(artifacts.exists())

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_collection_output_scope_pins_real_projects_and_separates_directory_access(self):
        projects = runner.load_corpus_directory(runner.DEFAULT_CORPUS.parent)
        path = ROOT / "fixtures/compatibility/project-output-scope.json"
        pin = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        selected, _, selection_hash = runner.select_cases(projects, (), None)
        requests = runner.read_output_scope(path, pin, runner.digest(runner.encoded(projects)), selection_hash)
        scope = runner.output_scope(selected, *requests, None, None)
        self.assertEqual(scope["output_grants"]["filesystem-json-roundtrip"], ["result.json"])
        self.assertEqual(scope["output_grants"]["buffer-validation-framed-records"], ["classifications.json"])
        self.assertNotIn("buffer-validation-framed-records", scope["output_roots"])
        self.assertNotIn("binary-filter-frame-and-payload", scope["output_grants"])
        self.assertEqual(scope["staged_output_dirs"]["directory-discovery-copy-build"], ["generated"])
        self.assertNotIn("directory-discovery-copy-build", scope["output_roots"])
        self.assertEqual(scope["output_grants"]["directory-discovery-copy-build"],
                         ["generated/a.txt", "generated/b.txt"])
        self.assertEqual(scope["output_roots"]["filesystem-copy-package-template"], ["generated"])
        for case_id, name in requests[0] + requests[2]:
            with self.subTest(case_id=case_id, name=name):
                self.assertNotIn("node_modules", PurePosixPath(name).parts)
                self.assertNotIn(PurePosixPath(name).suffix, {".js", ".cjs", ".mjs", ".toml"})
                self.assertNotIn(PurePosixPath(name).name, {"package.json", "package-lock.json"})

    def test_output_scope_cli_does_not_silently_replace_a_previous_pin(self):
        target = self.root / "unstarted"
        option = ["--output-scope", "missing.json", "sha256:" + "a" * 64]
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/project_compat_runner.py"), "--bin", str(self.native),
             "--artifacts-dir", str(target), *option, *option], capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("only once", json.loads(result.stdout)["detail"])
        self.assertFalse(target.exists())

    @unittest.skipUnless(os.name == "posix", "Unix output admission")
    def test_pinned_output_scope_refuses_drift_and_malformed_requests_before_probes(self):
        projects = corpus(case(), case("other"))
        path = self.root / "scope.json"
        unknown = self.root / "missing-executable"
        target = self.root / "unstarted"
        doc = {
            "schema_version": "franken-node/project-output-scope/v1",
            "corpus_sha256": runner.digest(runner.encoded(projects)),
            "selection_sha256": runner.select_cases(projects, ["answer"], None)[2],
            "output_grants": {"answer": ["result.txt"]},
            "output_roots": {"answer": ["out"]},
            "staged_output_dirs": {"answer": ["out"]},
        }

        def refuse(message, data, *, approved=None, source=projects, selected=("answer",), **kwargs):
            path.write_bytes(data)
            pin = "sha256:" + hashlib.sha256(data if approved is None else approved).hexdigest()
            with self.assertRaisesRegex(ValueError, message):
                runner.run_corpus(source, unknown, unknown, target, selected=selected,
                                  output_scope_file=(path, pin), **kwargs)
            self.assertFalse(target.exists())

        raw = runner.encoded(doc)
        refuse("file digest", raw + b" ", approved=raw)
        refuse("file digest", b"{broken", approved=raw)
        refuse("corpus and selection", raw, selected=("other",))
        changed = corpus(case(), case("other"))
        changed["cases"][1]["files"]["main.js"] = "throw Error('unselected');"
        refuse("corpus and selection", raw, source=changed)
        for option in ("grant_outputs", "grant_output_roots", "stage_output_dirs"):
            refuse("cannot be combined", raw, **{option: [("answer", "extra")]})
        refuse("--expect-output-grants-sha256", raw, expected_output_grants_sha256="none")
        refuse("--expect-staged-output-dirs-sha256", raw, expected_staged_output_dirs_sha256="none")
        refuse("duplicate JSON key", b'{"output_grants":{"answer":["first"],"answer":["second"]}}')
        refuse("size limit", b" " * (runner.MAX_MANIFEST_BYTES + 1))
        # Iterative JSON decoders reach the schema check. Recursive ones
        # reject this earlier at their nesting limit.
        refuse("nesting|must be an object", b"[" * 5000 + b"]" * 5000)
        for message, changes in [
                ("unsupported", {"schema_version": "future"}),
                ("unknown", {"additional_roots": {}}),
                ("no requests", {"output_grants": {}, "staged_output_dirs": {}, "output_roots": {}}),
                ("case map", {"output_roots": []}),
                ("1..64 paths", {"output_grants": {"answer": "foo"}}),
                ("1..64 paths", {"output_grants": {"other": []}}),
                ("NUL-free string", {"output_grants": {"answer": [True]}}),
                ("unsafe project path", {"output_grants": {"answer": ["../outside"]}}),
                ("selected case", {"output_grants": {"other": ["unused"]}}),
                ("expected file assertion", {"output_grants": {"answer": ["answer.js"]}}),
                ("duplicate", {"output_grants": {"answer": ["a", "a"]}}),
                ("overlaps", {"output_grants": {"answer": ["out/first"]}}),
                ("64-entry", {"output_grants": {"answer": [f"file{i}" for i in range(64)]}}),
                ("captured directory", {"output_roots": {"answer": ["not-staged"]}})]:
            with self.subTest(changes=changes):
                refuse(message, runner.encoded({**doc, **changes}))

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN, "set FRANKEN_NODE_BIN for real Unix output admission")
    def test_native_pinned_output_scope_replays_direct_grants_and_receipts(self):
        project = case()
        project["files"]["main.js"] = (
            "const fs=require('node:fs'); fs.writeFileSync('out/data.txt','raw'); "
            "fs.writeFileSync('summary.txt',fs.readFileSync('out/data.txt')); console.log(42);")
        project["expected"]["files"] = {"out/data.txt": "raw", "summary.txt": "raw", "other.txt": None}
        binary = runner.executable(NATIVE_BIN)
        direct = runner.run_corpus(corpus(project), binary, self.node, self.root / "direct",
                                   grant_outputs=[("answer", "summary.txt")],
                                   stage_output_dirs=[("answer", "out")], grant_output_roots=[("answer", "out")])
        self.assertEqual(direct["verdict"], "PASS", direct["results"])
        self.assertNotIn("output_scope_sha256", direct)
        fields = ("corpus_sha256", "selection_sha256", "output_grants", "staged_output_dirs", "output_roots")
        doc = {field: direct[field] for field in fields}
        path = self.root / "private-scope.json"
        path.write_text(json.dumps({**doc, "schema_version": "franken-node/project-output-scope/v1"}))
        pin = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        target = self.root / "replay"
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/project_compat_runner.py"), "--bin", str(binary),
             "--node", str(self.node), "--corpus", str(self.root / "direct/corpus.json"),
             "--artifacts-dir", str(target), "--output-scope", str(path), pin,
             "--expect-output-grants-sha256", direct["output_grants_sha256"],
             "--expect-staged-output-dirs-sha256", direct["staged_output_dirs_sha256"],
             "--verify-native-graph"], capture_output=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, (result.stderr, result.stdout[-1600:]))
        report = json.loads(result.stdout)
        self.assertEqual(report["output_scope_sha256"], pin)
        self.assertEqual({field: report[field] for field in fields}, doc)
        self.assertEqual(report["verdict"], "PASS")
        row = json.loads((target / "observations.jsonl").read_bytes())
        self.assertEqual(row["output_scope_sha256"], pin)
        self.assertNotIn(str(path), json.dumps(row))
        self.assertEqual(row["candidate"]["output_grant_receipt"]["status"], "matched")
        self.assertEqual(row["candidate"]["worker_audit"]["status"], "matched")
        for role in ("reference", "candidate"):
            workspace = target / "answer" / role / "project"
            self.assertEqual((workspace / "out/data.txt").read_bytes(), b"raw")
            self.assertEqual((workspace / "summary.txt").read_bytes(), b"raw")
            self.assertFalse((workspace / "other.txt").exists())

    def test_empty_output_directory_is_shared_but_does_not_grant_authority(self):
        project = case()
        project["files"]["main.js"] = (
            "const fs=require('fs'); console.log(fs.readdirSync('out').length===0?42:0);")
        expected = "sha256:" + hashlib.sha256(b'{\n  "answer": [\n    "out"\n  ]\n}\n').hexdigest()
        report = self.run_cases(project, case("second"), stage_output_dirs=[("answer", "out")],
                                expected_output_grants_sha256="none", expected_staged_output_dirs_sha256=expected)
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["staged_output_dirs_sha256"], expected)
        self.assertEqual(report["staged_output_dirs"], {"answer": ["out"]})
        self.assertNotIn("output_grants", report)
        base = self.root / "artifacts"
        for role in ["reference", "candidate"]:
            self.assertTrue((base / "answer" / role / "project/out").is_dir())
            self.assertFalse((base / "second" / role / "project/out").exists())
        rows = [json.loads(l) for l in (base / "observations.jsonl").read_text().splitlines()]
        self.assertEqual([r["staged_output_dir_count"] for r in rows], [1, 0])
        self.assertTrue(all(r["requested_root_count"] == 0 for r in rows))
        self.assertTrue(all(r["output_grants_sha256"] is None for r in rows))
        self.assertTrue(all(r["filesystem_comparison"] for r in rows))

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN,
                         "set FRANKEN_NODE_BIN for real Unix directory admission")
    def test_native_output_root_grants_authority_separately_from_workspace_preparation(self):
        binary = runner.executable(NATIVE_BIN)
        project = case()
        project["files"]["main.js"] = (
            "const fs=require('fs'); fs.writeFileSync('out/new.txt','ok'); "
            "fs.renameSync('out/new.txt','out/final.txt'); console.log(42);")
        project["expected"]["files"] = {"out/new.txt": None, "out/final.txt": "ok"}
        staged = [("answer", "out")]
        control = runner.run_corpus(corpus(project), binary, self.node, self.root / "control",
                                    stage_output_dirs=staged)
        self.assertEqual(control["verdict"], "FAIL", control["results"])
        self.assertEqual(control["results"][0]["reference"]["differences"], [])
        self.assertFalse((self.root / "control/answer/candidate/project/out/final.txt").exists())
        artifacts = self.root / "authorized"
        report = runner.run_corpus(corpus(project), binary, self.node, artifacts,
                                   stage_output_dirs=staged, grant_output_roots=staged,
                                   policy="all", require_native_receipt=True, wall_time_ms=10000)
        self.assertEqual(report["staged_output_dirs_sha256"], control["staged_output_dirs_sha256"])
        self.assertEqual(report["selection_sha256"], control["selection_sha256"])
        self.assertEqual(report["output_roots"], {"answer": ["out"]})
        self.assertEqual(report["verdict"], "PASS", report["policy_summaries"])
        for policy in runner.POLICIES:
            root = artifacts / "answer" / policy / "candidate/project"
            self.assertEqual((root / "out/final.txt").read_bytes(), b"ok")
            self.assertFalse((root / "out/new.txt").exists())
            records = list((root / ".franken-node/state/execution-receipts").glob("*/*.json"))
            self.assertEqual(len(records), 1)
            self.assertEqual(json.loads(records[0].read_bytes())["filesystem_write_policy"],
                             {"granted": True, "roots": ["out"]})
        rows = [json.loads(l) for l in (artifacts / "observations.jsonl").read_text().splitlines()]
        self.assertEqual({r["policy"] for r in rows}, set(runner.POLICIES))
        for row in rows:
            self.assertEqual(row["requested_root_count"], 1)
            self.assertEqual(row["requested_output_count"], 0)
            self.assertEqual(row["output_grants_sha256"], report["output_grants_sha256"])
            self.assertEqual(row["candidate"]["output_grant_receipt"]["status"], "matched")
            self.assertEqual(row["candidate"]["native_receipt"], row["candidate"]["output_grant_receipt"])

    @unittest.skipUnless(os.name == "posix" and NATIVE_BIN,
                         "set FRANKEN_NODE_BIN for real Unix output admission")
    def test_native_named_file_grant_leaves_unlisted_outputs_denied(self):
        binary = runner.executable(NATIVE_BIN)
        project = case()
        project["files"]["main.js"] = (
            "const fs = require('node:fs'); fs.writeFileSync('report.txt', 'done'); console.log(42);")
        project["expected"]["files"] = {"report.txt": "done", "other.txt": None}
        for label, paths in (("default", []), ("other", ["other.txt"]), ("exact", ["report.txt"])):
            with self.subTest(label=label):
                artifacts = self.root / label
                report = runner.run_corpus(corpus(project), binary, self.node, artifacts,
                                           grant_outputs=[("answer", name) for name in paths],
                                           compare_filesystem=True, require_native_receipt=True, audit_native_worker=True)
                row = report["results"][0]
                self.assertEqual(row["reference"]["differences"], [])
                record = json.loads((artifacts / "observations.jsonl").read_bytes())
                self.assertEqual(record["requested_output_count"], len(paths))
                if paths:
                    self.assertEqual(report["output_grants"], {"answer": paths})
                    digest = hashlib.sha256(runner.encoded({"answer": paths})).hexdigest()
                    self.assertEqual(record["output_grants_sha256"], "sha256:" + digest)
                    self.assertEqual(record["candidate"]["output_grant_receipt"]["status"], "matched")
                else:
                    self.assertIsNone(record["output_grants_sha256"])
                    self.assertNotIn("output_grant_receipt", record["candidate"])
                self.assertEqual(row["candidate"]["files"]["other.txt"]["status"], "absent")
                if label == "exact":
                    self.assertEqual(report["verdict"], "PASS", row["candidate"]["differences"])
                    self.assertNotIn("write_refusal", record["candidate"]["native_receipt"])
                    self.assertEqual((artifacts / "answer/candidate/project/report.txt").read_bytes(), b"done")
                    project_root = artifacts / "answer/candidate/project"
                    store = Path(".franken-node/state/execution-receipts")
                    receipt, = (project_root / store).glob("*/*.json")
                    raw = receipt.read_bytes()
                    self.assertEqual(record["candidate"]["output_grant_receipt"]["sha256"],
                                     "sha256:" + hashlib.sha256(raw).hexdigest())
                    window = (0, time.time_ns())
                    for entry, policy, code, names in [
                            ("./other.js", "balanced", 0, paths), ("./main.js", "strict", 0, paths),
                            ("./main.js", "balanced", 7, paths), ("./main.js", "balanced", 0, ["other.txt"])]:
                        observed = runner.observe_native_receipt(project_root, entry, policy, code, names, [], window)
                        self.assertEqual(observed["status"], "mismatch")
                    for kind in ("tamper", "symlink", "ambiguous", "duplicate-key"):
                        copy = self.root / kind
                        dest = copy / receipt.relative_to(project_root)
                        dest.parent.mkdir(parents=True)
                        if kind == "tamper":
                            changed = json.loads(raw)
                            changed["duration_ms"] += 1
                            dest.write_text(json.dumps(changed))
                        elif kind == "symlink":
                            dest.symlink_to(receipt)
                        elif kind == "ambiguous":
                            dest.write_bytes(raw)
                            dest.with_name("another.json").write_bytes(raw)
                        else:
                            dest.write_bytes(b'{"profile":"balanced",' + raw[1:])
                        observed = runner.observe_native_receipt(copy, "./main.js", "balanced", 0, paths, [], window)
                        self.assertEqual(observed["status"], "invalid", kind)
                else:
                    self.assertEqual(report["verdict"], "FAIL")
                    self.assertIn("file:report.txt", row["candidate"]["differences"])
                    candidate = artifacts / "answer/candidate"
                    self.assertEqual(row["candidate"]["files"]["report.txt"]["status"], "absent")
                    self.assertFalse((candidate / "project/report.txt").exists())
                    self.assertNotEqual(row["candidate"]["exit_code"], 0)
                    stderr = (candidate / "execution/stderr.log").read_bytes()
                    # The initial capability check and the per-file scope
                    # check identify the rejected write at different layers.
                    capability = b"fs:write" if label == "default" else b"fs_write"
                    self.assertIn(b"capability denied: " + capability, stderr)
                    receipt, = (candidate / "project/.franken-node/state/execution-receipts").glob("*/*.json")
                    refusal = json.loads(receipt.read_bytes())["write_refusal"]
                    self.assertEqual(record["candidate"]["native_receipt"]["write_refusal"], refusal)
                    if label == "default":
                        self.assertEqual(refusal, {"stage": "capability_gate"})
                        self.assertNotIn("write_refusal_ledger_sha256", record["candidate"]["native_receipt"])
                    else:
                        self.assertEqual(refusal["stage"], "recorded_denial")
                        self.assertIs(type(refusal["sequence"]), int)
                        self.assertEqual(record["candidate"]["output_grant_receipt"]["write_refusal"], refusal)
                        self.assertTrue(record["candidate"]["worker_audit"]["write_refusal_ledger_matched"])
                        ledger, = (candidate / "project/.franken-node/state/run-ledgers").glob("*/*.json")
                        envelope = json.loads(ledger.read_bytes())
                        effects = envelope["host_effect_ledger"]
                        self.assertEqual(refusal["sequence"], len(effects["entries"]) - 1)
                        self.assertEqual(effects["entries"][-1]["receipt"]["effect_kind"], "fs_write")
                        self.assertEqual(effects["entries"][-1]["receipt"]["policy_outcome"]["outcome"], "denied")
                        inventory = json.loads((candidate / "worker-audit/inventory/stdout.log").read_bytes())
                        commitment = inventory["records"][0]["outcome"]["effects"]["ledger_sha256"]
                        self.assertEqual(record["candidate"]["native_receipt"]["write_refusal_ledger_sha256"],
                                         "sha256:" + commitment)
                        snapshot = json.loads(receipt.read_bytes())
                        day = ledger.parent.name
                        changes = [
                            ("receipt_hash",), ("receipt_snapshot", "app_path"),
                            ("host_effect_ledger", "denied_count"),
                            ("host_effect_ledger", "entries", -1, "index"),
                            ("host_effect_ledger", "entries", -1, "receipt", "seq"),
                            ("host_effect_ledger", "entries", -1, "receipt", "effect_kind"),
                            ("host_effect_ledger", "entries", -1, "receipt", "policy_outcome", "outcome"),
                        ]
                        for keys in changes:
                            altered = json.loads(ledger.read_bytes())
                            parent = altered
                            for key in keys[:-1]:
                                parent = parent[key]
                            parent[keys[-1]] = False
                            observed = (day, ledger.name, runner.encoded(altered))
                            with self.subTest(field=keys), self.assertRaises(ValueError):
                                runner.recorded_denial_evidence(observed, day, ledger.name, snapshot, refusal["sequence"])
                        with self.assertRaises(ValueError):
                            runner.recorded_denial_evidence((day, ledger.name, ledger.read_bytes()),
                                                            day, ledger.name, snapshot, 999999)

    def test_transcript_reconciles_every_policy_with_measured_streams_and_effects(self):
        sample = case()
        sample["args"] = ["private-argument"]
        sample["files"]["main.js"] = (
            "require('node:fs').writeFileSync('private-file', 'private-content'); console.log(42);")
        report = self.run_cases(sample, case("second"), policy="all", compare_filesystem=True,
                                expected_source=["1" * 40, "2" * 40])
        info = report["transcript"]
        data = (self.root / "artifacts" / info["file"]).read_bytes()
        self.assertEqual(info["sha256"], "sha256:" + hashlib.sha256(data).hexdigest())
        self.assertTrue(data.endswith(b"\n"))
        for secret in (str(self.root).encode(), b"private-argument", b"private-file", b"private-content"):
            self.assertNotIn(secret, data)
        records = [json.loads(line) for line in data.splitlines()]
        self.assertEqual(info["rows"], 6)
        self.assertEqual([(r["id"], r["policy"]) for r in records],
                         [(name, policy) for name in ("answer", "second") for policy in runner.POLICIES])
        for item in records:
            row = next(row for row in report["results"] if row["id"] == item["id"])
            self.assertEqual(item["case_sha256"], row["case_sha256"])
            self.assertEqual(item["source"]["franken_node_commit"], "1" * 40)
            self.assertEqual(item["selection_sha256"], report["selection_sha256"])
            self.assertEqual(item["runtime_sha256"]["reference"], report["reference"]["sha256"])
            self.assertEqual(item["references"]["reference"]["stdout_sha256"],
                             "sha256:" + hashlib.sha256(b"42\n").hexdigest())
            # The default command adapter requires balanced at init. The
            # other policies must retain that refusal and no candidate run.
            if item["policy"] != "balanced":
                self.assertEqual((item["phase"], item["verdict"]), ("setup", "ERROR"))
                self.assertNotEqual(item["setup"]["exit_code"], 0)
                self.assertNotIn("candidate", item)
                continue
            expected = row["profiles"][item["policy"]]["candidate"]
            self.assertEqual(item["candidate"]["filesystem_sha256"], expected["filesystem_delta"]["sha256"])
            self.assertEqual(item["candidate"]["elapsed_ms"], expected["elapsed_ms"])
            if item["id"] == "answer":
                self.assertEqual((item["phase"], item["verdict"]), ("candidate_comparison", "FAIL"))
                self.assertIn("filesystem_delta", item["candidate"]["differences"])
            else:
                self.assertEqual((item["phase"], item["verdict"]), ("match", "PASS"))

    def test_runtime_metadata_cannot_collide_with_a_valid_case_id(self):
        report = self.run_cases(case("versions"))
        self.assertEqual(report["verdict"], "PASS")
        self.assertTrue((self.root / "artifacts/versions/case.json").is_file())
        self.assertTrue((self.root / "artifacts/.runtime-versions/reference/execution/watchdog.json").is_file())

    def test_file_mismatch_fails_even_when_console_matches(self):
        value = case()
        value["files"]["main.js"] = (
            "require('fs').writeFileSync('result.txt', '42'); console.log(42);\n")
        value["expected"]["files"] = {"result.txt": "42"}
        report = self.run_cases(value)
        result = report["results"][0]
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["reference"]["differences"], [])
        self.assertEqual(result["candidate"]["differences"], ["file:result.txt"])

    def test_bun_only_file_difference_is_inconclusive(self):
        value = case()
        value["files"]["main.js"] = (
            "require('fs').writeFileSync('result.txt', '42'); console.log(42);\n")
        value["expected"]["files"] = {"result.txt": "42"}
        bun = self.root / "bun-file-disagreement"
        bun.write_text(
            f"#!{sys.executable}\nfrom pathlib import Path\n"
            "Path('result.txt').write_text('different')\nprint(42)\n")
        bun.chmod(0o700)
        report = self.run_triad(value, bun=bun)
        result = report["results"][0]
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertEqual(result["reference_disagreements"], ["files"])
        self.assertEqual(result["reference"]["differences"], [])
        self.assertEqual(result["bun"]["differences"], ["file:result.txt"])

    def test_setup_failure_is_not_a_comparison_pass(self):
        self.native.write_text(f"#!{sys.executable}\nimport sys\n"
                               "if sys.argv[1:] == ['--version']:\n"
                               "    print('setup-failure-test-double'); raise SystemExit(0)\n"
                               "raise SystemExit(7)\n")
        report = self.run_cases(case())
        result = report["results"][0]
        self.assertEqual(result["verdict"], "ERROR")
        self.assertEqual(result["setup"]["exit_code"], 7)
        self.assertNotIn("candidate", result)
        self.assertEqual(result["reference"]["differences"], [])
        self.assertTrue(Path(result["reference"]["receipt_path"]).is_file())

    def test_setup_cannot_replace_fixture_source(self):
        self.native.write_text(f"#!{sys.executable}\n" +
                               "import sys\nfrom pathlib import Path\n"
                               "if sys.argv[1:] == ['--version']:\n"
                               "    print('setup-mutation-test-double'); raise SystemExit(0)\n"
                               "Path('main.js').write_text('changed')\n")
        result = self.run_cases(case())["results"][0]
        self.assertEqual(result["verdict"], "ERROR")
        self.assertIn("changed fixture input", result["detail"])
        self.assertEqual(result["reference"]["differences"], [])

    def test_failed_setup_retains_both_references_and_continues_next_case(self):
        self.native.write_text(f"#!{sys.executable}\n" + '''
import pathlib, sys
if sys.argv[1:] == ['--version']:
    print('selective-setup-failure-test-double')
elif sys.argv[1] == 'init':
    if pathlib.Path('fail-init.txt').exists():
        sys.stderr.write('intentional initialization failure\\n')
        raise SystemExit(7)
else:
    print(42)
''')
        failed = case("setup-bad")
        failed["files"]["fail-init.txt"] = "fail only this candidate setup\n"
        report = self.run_triad(failed, case("later-good"))
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["corpus_case_count"], 2)
        self.assertEqual(report["selected_case_count"], 2)
        self.assertEqual(report["failing_cases"], 1)
        self.assertEqual(report["passing_cases"], 1)
        self.assertEqual([row["verdict"] for row in report["results"]], ["ERROR", "PASS"])
        result = report["results"][0]
        self.assertEqual(result["setup"]["exit_code"], 7)
        self.assertNotIn("candidate", result)
        for role in ("reference", "bun"):
            self.assertEqual(result[role]["differences"], [])
            receipt = Path(result[role]["receipt_path"])
            self.assertTrue(receipt.is_file())
            observed = json.loads(receipt.read_text())
            self.assertEqual(Path(observed["stdout_path"]).read_bytes(), b"42\n")

    def test_digest_pin_rejects_changed_inputs_before_execution(self):
        for pin in ("sha256:" + "0" * 64, "sha256:invalid-\u2603"):
            with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "corpus digest does not match"):
                self.run_cases(case(), expected_corpus_sha256=pin)
            self.assertFalse((self.root / "artifacts").exists())

    def test_frozen_corpus_can_be_rerun_with_its_digest(self):
        first = self.run_cases(case())
        captured = runner.load_corpus(self.root / "artifacts/corpus.json")
        second = runner.run_corpus(captured, self.native, self.node, self.root / "rerun",
                                   expected_corpus_sha256=first["corpus_sha256"])
        self.assertEqual(second["verdict"], "PASS")
        self.assertEqual(second["results"][0]["case_sha256"], first["results"][0]["case_sha256"])

    def test_script_flags_stay_after_native_argument_separator(self):
        value = case()
        value["args"] = ["--runtime", "node", "--policy", "legacy-risky", "a b"]
        self.assertEqual(self.run_cases(value)["verdict"], "PASS")
        receipt = json.loads((self.root / "artifacts/answer/candidate/execution/watchdog.json").read_text())
        command = receipt["command"]
        separator = command.index("--")
        self.assertEqual(command[separator + 1:], value["args"])
        self.assertEqual(command[command.index("--runtime") + 1], "franken-engine")

    def test_script_arguments_are_identical_for_both_references(self):
        value = case()
        value["args"] = ["--flag", "a b"]
        report = self.run_triad(value)
        self.assertEqual(report["verdict"], "PASS")
        base = self.root / "artifacts/answer"
        node_receipt = json.loads((base / "reference/execution/watchdog.json").read_text())
        bun_receipt = json.loads((base / "bun/execution/watchdog.json").read_text())
        self.assertEqual(node_receipt["command"][2:], value["args"])
        self.assertEqual(bun_receipt["command"][2:], value["args"])

    def test_cancellation_never_passes_an_empty_run(self):
        cancellation = runner.Cancellation()
        cancellation.request(15)
        report = self.run_cases(case(), cancellation=cancellation)
        self.assertEqual(report["verdict"], "CANCELLED")
        self.assertEqual(report["results"], [])

    def test_unchanged_baseline_allows_new_candidate_without_reference_drift(self):
        original = self.run_triad(case())
        self.assertEqual(original["verdict"], "PASS", original)
        baseline = self.root / "artifacts/report.json"
        before = baseline.read_bytes()
        with self.native.open("a") as target:
            target.write("\n# different candidate build\n")
        report = runner.run_corpus(corpus(), self.native, self.node, self.root / "rerun",
                                   bun=self.bun, baseline_report=baseline)
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["reference_baseline"]["drift"], [])
        self.assertEqual(report["reference_baseline"]["sha256"], runner.digest(before))
        self.assertEqual(baseline.read_bytes(), before)

    def test_matrix_baseline_budget_counts_the_actual_bytes_including_whitespace(self):
        report = self.run_triad(case(), policy="all")
        path = self.root / "artifacts/report.json"
        saved = path.read_bytes()
        self.assertEqual(json.loads(saved), report)
        at_limit = self.root / "at-limit.json"
        at_limit.write_bytes(saved.ljust(runner.MAX_MANIFEST_BYTES, b" "))
        self.assertEqual(runner.load_reference_baseline(at_limit, bun=True)["references"],
                         runner.load_reference_baseline(path, bun=True)["references"])
        over_limit = self.root / "over-limit.json"
        over_limit.write_bytes(at_limit.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "baseline report exceeds size limit"):
            runner.load_reference_baseline(over_limit, bun=True)

    def test_cli_baseline_flags_retain_the_explicit_change_record(self):
        self.run_triad(case())
        manifest = self.root / "manifest.json"
        manifest.write_bytes(runner.encoded(corpus()))
        baseline = self.root / "artifacts/report.json"
        with self.bun.open("a") as target:
            target.write("\n# reference replacement\n")
        arguments = ["--corpus", str(manifest), "--bin", str(self.native),
                     "--node", str(self.node), "--bun", str(self.bun),
                     "--baseline-report", str(baseline)]
        with patch("sys.stdout"):
            self.assertEqual(runner.main(arguments + ["--artifacts-dir", str(self.root / "denied")]), 1)
            self.assertEqual(runner.main(arguments + ["--artifacts-dir", str(self.root / "accepted"),
                                                     "--reference-change", "Intentional CLI reference update"]), 0)
        denied = json.loads((self.root / "denied/report.json").read_text())
        accepted = json.loads((self.root / "accepted/report.json").read_text())
        self.assertEqual(denied["results"], [])
        self.assertEqual(accepted["reference_baseline"]["reference_change"], "Intentional CLI reference update")
        self.assertEqual([row["verdict"] for row in accepted["results"]], ["PASS"])

    def test_reference_binary_drift_refuses_before_cases_and_requires_explicit_reason(self):
        self.run_triad(case())
        baseline = self.root / "artifacts/report.json"
        before = baseline.read_bytes()
        with self.bun.open("a") as target:
            target.write("\n# changed reference bytes, same version\n")
        denied = runner.run_corpus(corpus(), self.native, self.node, self.root / "denied",
                                   bun=self.bun, baseline_report=baseline)
        self.assertEqual(denied["verdict"], "FAIL")
        self.assertEqual(denied["results"], [])
        self.assertFalse((self.root / "denied/answer").exists())
        drift = denied["reference_baseline"]["drift"]
        self.assertEqual([row["role"] for row in drift], ["bun"])
        self.assertEqual(drift[0]["previous"]["stdout"], drift[0]["current"]["stdout"])
        self.assertNotEqual(drift[0]["previous"]["sha256"], drift[0]["current"]["sha256"])
        accepted = runner.run_corpus(corpus(), self.native, self.node, self.root / "accepted",
                                     bun=self.bun, baseline_report=baseline,
                                     reference_change="Intentional reference replacement under review")
        self.assertEqual(accepted["verdict"], "PASS", accepted)
        self.assertEqual(accepted["reference_baseline"]["drift"], drift)
        self.assertIn("under review", accepted["reference_baseline"]["reference_change"])
        self.assertEqual(baseline.read_bytes(), before)

    def test_version_drift_with_identical_reference_bytes_is_refused(self):
        state = self.root / "version-state"
        state.write_text("reference-version-1")
        self.bun.write_text(f"#!{sys.executable}\nimport os, pathlib, sys\n"
                            "if sys.argv[1:] == ['--version']:\n"
                            f"    print(pathlib.Path({str(state)!r}).read_text()); raise SystemExit(0)\n"
                            f"os.execv({str(self.node)!r}, [{str(self.node)!r}, *sys.argv[1:]])\n")
        self.run_triad(case())
        state.write_text("reference-version-2")
        report = runner.run_corpus(corpus(), self.native, self.node, self.root / "rerun",
                                   bun=self.bun, baseline_report=self.root / "artifacts/report.json")
        self.assertEqual(report["verdict"], "FAIL")
        drift = report["reference_baseline"]["drift"][0]
        self.assertEqual(drift["previous"]["sha256"], drift["current"]["sha256"])
        self.assertNotEqual(drift["previous"]["stdout"], drift["current"]["stdout"])
        self.assertEqual(report["results"], [])

    def test_invalid_baseline_and_role_downgrade_are_rejected_before_execution(self):
        self.run_triad(case())
        with self.assertRaisesRegex(ValueError, "same reference roles"):
            runner.run_corpus(corpus(), self.native, self.node, self.root / "rerun",
                              baseline_report=self.root / "artifacts/report.json")
        self.assertFalse((self.root / "rerun").exists())
        for value in ([], {}, {"schema_version": runner.REPORT_SCHEMA, "oracle": "node-native"},
                      {"schema_version": runner.REPORT_SCHEMA, "oracle": "node-native", "runtime_versions": []}):
            baseline = self.root / "invalid-report.json"
            baseline.write_bytes(runner.encoded(value))
            with self.subTest(value=value), self.assertRaises(ValueError):
                runner.run_corpus(corpus(), self.native, self.node, self.root / "rerun",
                                  baseline_report=baseline)
            self.assertFalse((self.root / "rerun").exists())
        baseline.write_text('{"schema_version":"duplicate","schema_version":"duplicate"}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            runner.run_corpus(corpus(), self.native, self.node, self.root / "rerun",
                              baseline_report=baseline)
        self.assertFalse((self.root / "rerun").exists())

    def test_change_reason_cannot_bypass_failed_probe_or_case_mismatch(self):
        self.run_cases(case())
        baseline = self.root / "artifacts/report.json"
        bad_case = runner.run_corpus(corpus(case(entry="wrong.js")), self.native, self.node,
                                     self.root / "bad-case", baseline_report=baseline,
                                     reference_change="Explicit change cannot approve a mismatch")
        self.assertEqual(bad_case["verdict"], "FAIL")
        self.assertEqual(bad_case["results"][0]["verdict"], "FAIL")
        self.native.write_text(f"#!{sys.executable}\nraise SystemExit(7)\n")
        bad_probe = runner.run_corpus(corpus(), self.native, self.node, self.root / "bad-probe",
                                      baseline_report=baseline, reference_change="Still fails closed")
        self.assertEqual(bad_probe["verdict"], "FAIL")
        self.assertEqual(bad_probe["results"], [])
        self.assertFalse(bad_probe["runtime_versions"]["candidate"]["valid"])

    def test_empty_or_unanchored_change_reason_is_rejected(self):
        for reason in ("", "   ", "no baseline"):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "baseline"):
                self.run_cases(case(), reference_change=reason)
            self.assertFalse((self.root / "artifacts").exists())

    def test_invalid_utf8_or_empty_version_output_never_passes(self):
        for name, body in (("empty", "pass"),
                           ("invalid-utf8", "import sys; sys.stdout.buffer.write(bytes([255]))")):
            self.native.write_text(f"#!{sys.executable}\n{body}\n")
            report = runner.run_corpus(corpus(), self.native, self.node, self.root / name)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["results"], [])
            self.assertFalse(report["runtime_versions"]["candidate"]["valid"])
            self.assertTrue(Path(report["runtime_versions"]["candidate"]["receipt_path"]).is_file())

    def test_version_probe_cannot_change_the_binary_being_measured(self):
        self.native.write_text(f"#!{sys.executable}\nimport pathlib\n"
                               "with pathlib.Path(__file__).open('a') as target:\n"
                               "    target.write('\\n# changed during probe\\n')\n"
                               "print('mutating-version-test-double')\n")
        report = self.run_cases(case())
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["results"], [])
        self.assertIn("candidate binary changed during version probe", report["provenance_errors"])

    def test_version_probes_retain_deadline_and_quota_failures(self):
        for name, body, limits in (
                ("deadline", "import time; time.sleep(20)", {"wall_time_ms": 1500}),
                ("quota", "print('x' * 8192)", {"max_output_bytes": 64})):
            self.native.write_text(f"#!{sys.executable}\n{body}\n")
            report = runner.run_corpus(corpus(), self.native, self.node, self.root / name, **limits)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["results"], [])
            version = report["runtime_versions"]["candidate"]
            self.assertFalse(version["valid"])
            self.assertEqual(version["outcome"], "wrapper_timeout" if name == "deadline" else "output_limit_exceeded")

    def test_binary_changed_during_campaign_cannot_pass(self):
        self.native.write_text(f"#!{sys.executable}\nimport pathlib, sys\n"
                               "if sys.argv[1] == 'init':\n"
                               "    with pathlib.Path(__file__).open('a') as target:\n"
                               "        target.write('\\n# changed after version probe\\n')\n"
                               "    raise SystemExit(0)\n"
                               "print(42)\n")
        report = self.run_cases(case())
        self.assertEqual(report["results"][0]["verdict"], "PASS")
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("candidate binary changed during campaign", report["provenance_errors"])

    def test_candidate_receives_isolated_state_home_outside_project(self):
        self.native.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('candidate-state-check 1')\n"
            "    raise SystemExit(0)\n"
            "state_home = pathlib.Path(os.environ['XDG_STATE_HOME']).resolve()\n"
            "cwd = pathlib.Path.cwd().resolve()\n"
            "assert state_home.is_dir()\n"
            "assert not state_home.is_relative_to(cwd)\n"
            "if sys.argv[1] == 'init':\n"
            "    (state_home / 'init.marker').write_text('ok')\n"
            "    raise SystemExit(0)\n"
            "assert (state_home / 'init.marker').read_text() == 'ok'\n"
            "print(42)\n"
        )
        report = self.run_cases(case())
        self.assertEqual(report["verdict"], "PASS", report)
        self.assertTrue((self.root / "artifacts/answer/candidate/state/init.marker").is_file())


if __name__ == "__main__":
    unittest.main()
