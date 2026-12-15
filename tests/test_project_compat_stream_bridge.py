"""Complete package workflows for the canonical engine Node/Web adapters.

Run the supervised projects with explicit, per-case output permissions.

    FRANKEN_NODE_BIN=target/release/franken-node python3 -m pytest tests/test_project_compat_stream_bridge.py

No adapter substitution or reference-runtime fallback is used by this test.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "fixtures/compatibility/projects/stream_bridge.corpus.json"


def clean_environment():
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("FRANKEN_NODE_") or key in {
            "NODE_OPTIONS", "NODE_PATH", "BUN_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"
        }:
            env.pop(key)
    return env


class StreamBridgeProjectTests(unittest.TestCase):
    def test_projects_require_completion_and_observable_file_results(self):
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.assertEqual(corpus["schema_version"], "franken-node/project-compat-corpus/v1")
        self.assertEqual(len(corpus["cases"]), 4)
        self.assertEqual(len({case["id"] for case in corpus["cases"]}), 4)
        self.assertEqual({case["entry"] for case in corpus["cases"]}, {"main.cjs", "main.mjs"})
        for case in corpus["cases"]:
            self.assertGreater(len(case["files"]), 1)
            self.assertTrue(case["expected"]["files"])
            self.assertIn("COMPLETE", case["expected"]["stdout"])
            self.assertEqual(case["expected"]["stderr"], "")
            self.assertEqual(case["expected"]["exit_code"], 0)

    @unittest.skipUnless(shutil.which("node"), "requires Node with stream adapters")
    def test_reference_runs_complete_packages_and_checks_files(self):
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="stream-bridge-reference-") as tmp:
            for case in corpus["cases"]:
                with self.subTest(case=case["id"]):
                    workspace = Path(tmp) / case["id"]
                    for name, text in case["files"].items():
                        target = workspace / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(text.encode("utf-8"))
                    result = subprocess.run(
                        [shutil.which("node"), "./" + case["entry"]], cwd=workspace,
                        env=clean_environment(), capture_output=True, timeout=15, check=False,
                    )
                    expected = case["expected"]
                    self.assertEqual(result.returncode, expected["exit_code"], result.stderr)
                    self.assertEqual(result.stdout, expected["stdout"].encode("utf-8"))
                    self.assertEqual(result.stderr, expected["stderr"].encode("utf-8"))
                    for name, content in expected["files"].items():
                        target = workspace / name
                        self.assertFalse(target.is_symlink(), name)
                        if content is None:
                            self.assertFalse(target.exists(), name)
                        else:
                            self.assertTrue(target.is_file(), name)
                            self.assertEqual(target.read_bytes(), content.encode("utf-8"), name)

    @unittest.skipUnless(os.environ.get("FRANKEN_NODE_BIN") and shutil.which("node"),
                         "set FRANKEN_NODE_BIN for actual native product execution")
    def test_native_product_uses_the_existing_supervised_runner(self):
        binary = shutil.which(os.environ["FRANKEN_NODE_BIN"])
        self.assertIsNotNone(binary, "configured native binary must exist and be executable")
        with tempfile.TemporaryDirectory(prefix="stream-bridge-native-") as tmp:
            command = [sys.executable, str(ROOT / "scripts/project_compat_runner.py"),
                       "--corpus", str(CORPUS), "--bin", str(Path(binary).resolve()),
                       "--node", shutil.which("node"), "--policy", "balanced",
                       "--grant-output", "bridge-package-file-text-roundtrip", "output.txt",
                       "--grant-output", "bridge-esm-package-byte-source", "result.txt",
                       "--grant-output", "bridge-package-sink-error-cleanup", "accepted.txt",
                       "--grant-output", "bridge-package-sink-error-cleanup", "cleanup.txt",
                       "--grant-output", "bridge-package-abort-stalled-source", "cancelled.txt",
                       "--artifacts-dir", str(Path(tmp) / "evidence")]
            if shutil.which("bun"):
                command.extend(["--bun", shutil.which("bun")])
            result = subprocess.run(command, cwd=ROOT, env=clean_environment(),
                                    capture_output=True, timeout=180, check=False)
            self.assertIn(result.returncode, (0, 1), result.stderr)
            report = json.loads(result.stdout)
            for row in report["results"]:
                with self.subTest(case=row["id"]):
                    self.assertEqual(row["reference_disagreements"], [])
                    self.assertEqual(row["candidate"]["differences"], [])
                    self.assertEqual(row["candidate"]["output_grant_receipt"]["status"], "matched")
            self.assertEqual(result.returncode, 0, report["transcript"]["phase_counts"])
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["passing_cases"], 4)
            self.assertEqual(report["selected_case_count"], 4)


if __name__ == "__main__":
    unittest.main()
