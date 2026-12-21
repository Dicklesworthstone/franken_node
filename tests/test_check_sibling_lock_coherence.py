"""Unit and adversarial tests for scripts/check_sibling_lock_coherence.py."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_sibling_lock_coherence.py"

spec = importlib.util.spec_from_file_location("check_sibling_lock_coherence", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TestCheckSiblingLockCoherence(unittest.TestCase):
    def test_live_workspace_passes(self) -> None:
        report = mod.run_checks()
        self.assertTrue(report["overall_pass"], json.dumps(report, indent=2))
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["locked_metadata_status"], "not_run")
        self.assertEqual(report["summary"]["failing"], 0)

    def test_locked_offline_uses_selected_workspace_and_detects_sibling_drift(self) -> None:
        # A local path-only workspace lets Cargo exercise the lock without
        # requiring registry contents or editing the repository's siblings.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "product"
            root.mkdir()
            packages = ("asupersync", "fastapi-http", "fastapi-core", "franken-kernel",
                        "franken-decision", "franken-evidence", "fsqlite-error")
            for name in (*packages, "frankenengine-node"):
                directory = root if name == "frankenengine-node" else base / name
                (directory / "src").mkdir(parents=True)
                (directory / "src/lib.rs").touch()
                manifest = f'[package]\nname = "{name}"\nversion = "0.7.0"\nedition = "2021"\n'
                if directory == root:
                    manifest += "[workspace]\n[dependencies]\n"
                    manifest += "".join(f'{dep} = {{ path = "../{dep}" }}\n' for dep in packages)
                elif name == "fastapi-http":
                    manifest += '[dependencies]\nasupersync = { path = "../asupersync" }\n'
                (directory / "Cargo.toml").write_text(manifest, encoding="utf-8")
            subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root,
                           capture_output=True, check=True, timeout=30)
            lock = root / "Cargo.lock"
            original = lock.read_bytes()
            # Neither the caller's override nor an alternate workspace pin
            # should select a different resolver for the same lock.
            (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "stable"\n', encoding="utf-8")
            env = dict(os.environ, RUSTUP_TOOLCHAIN="stable", RUSTUP_AUTO_INSTALL="0")
            command = [sys.executable, str(SCRIPT), "--cargo-lock", str(lock),
                       "--no-local-git", "--locked-offline", "--json", "--structured-logs-jsonl"]
            clean = subprocess.run(command, env=env, capture_output=True, timeout=30, check=False)
            self.assertEqual(clean.returncode, 0, (clean.stdout, clean.stderr))
            report = json.loads(clean.stdout)
            self.assertEqual(report["locked_metadata_status"], "coherent")
            check = report["checks"][-1]
            self.assertEqual(check["workspace_root"], str(root.resolve()))
            self.assertEqual(check["lock_sha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(check["resolved_packages"], 8)
            self.assertEqual(check["workspace_members"], 1)
            channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
            self.assertEqual(check["toolchain"], channel)
            event = json.loads(clean.stderr.splitlines()[-2])
            self.assertEqual(event, {"event_code": "SIBLING_LOCK_CHECK", **check})
            # Resolve the reference commands from the real project directory
            # without a command-line or environment toolchain override.
            reference = env.copy()
            reference.pop("RUSTUP_TOOLCHAIN")
            for tool in ("cargo", "rustc"):
                version = subprocess.check_output([tool, "--version"], env=reference,
                                                  cwd=ROOT, timeout=15, text=True).strip()
                self.assertEqual(check[f"{tool}_version"], version)
                self.assertIn("-nightly", version)
            human = subprocess.check_output(command[:-2], env=env, timeout=30, text=True)
            for key in ("toolchain", "cargo_version", "rustc_version"):
                self.assertIn(check[key], human)
            self.assertEqual(lock.read_bytes(), original)
            mismatch = mod.check_locked_offline(lock, hashlib.sha256(original + b"\n").hexdigest())
            self.assertFalse(mismatch["pass"])
            self.assertIn("changed during verification", mismatch["detail"])

            changed = base / "fastapi-http/Cargo.toml"
            changed.write_text(changed.read_text().replace("0.7.0", "0.7.1"))
            drift = subprocess.run(command, env=env, capture_output=True, timeout=30, check=False)
            self.assertEqual(drift.returncode, 1, (drift.stdout, drift.stderr))
            failed = json.loads(drift.stdout)
            self.assertEqual(failed["checks"][:-1], report["checks"][:-1])
            self.assertEqual(failed["locked_metadata_status"], "failed")
            self.assertEqual(failed["failure_code"], "ERR_SIBLING_LOCK_COHERENCE:cargo_metadata:locked_offline")
            self.assertIn("--locked", failed["checks"][-1]["detail"])
            self.assertEqual(failed["checks"][-1]["toolchain"], channel)
            self.assertEqual(json.loads(drift.stderr.splitlines()[-1])["failure_code"], failed["failure_code"])
            self.assertEqual(lock.read_bytes(), original)

    def test_locked_offline_requires_a_dated_repository_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "Cargo.lock"
            lock.write_bytes(b"version = 4\n")
            (root / "Cargo.toml").write_text("[workspace]\n")
            digest = hashlib.sha256(lock.read_bytes()).hexdigest()
            for pin in (None, b"[", b"[toolchain]", b'[toolchain]\nchannel = "nightly"',
                        b'[toolchain]\nchannel = "nightly-2026-02-31"', b"[toolchain]\nchannel = 1"):
                with self.subTest(pin=pin), mock.patch.object(mod, "ROOT", root):
                    if pin is not None:
                        (root / "rust-toolchain.toml").write_bytes(pin)
                    result = mod.check_locked_offline(lock, digest)
                    self.assertFalse(result["pass"])
                    self.assertIn("rust-toolchain.toml", result["detail"])
                    self.assertEqual(lock.read_bytes(), b"version = 4\n")

    def test_locked_offline_never_falls_back_to_the_callers_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("Cargo.lock", "alternate.lock"):
                with self.subTest(name=name):
                    lock = Path(tmp) / name
                    shutil.copyfile(ROOT / "Cargo.lock", lock)
                    result = mod.run_checks(cargo_lock=lock, check_local_git=False, locked_offline=True)
                    self.assertFalse(result["overall_pass"])
                    self.assertEqual(result["locked_metadata_status"], "failed")
                    self.assertIn("cargo_metadata:locked_offline", result["failure_code"])

    def test_bad_lock_returns_a_structured_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "Cargo.lock"
            for content in (b"[[package", b"package = [1]", b"[[package]]\ndependencies = 1", b"\xff"):
                with self.subTest(content=content):
                    lock.write_bytes(content)
                    result = mod.run_checks(cargo_lock=lock, check_local_git=False, locked_offline=True)
                    self.assertFalse(result["overall_pass"])
                    self.assertEqual(result["failure_code"], "ERR_SIBLING_LOCK_COHERENCE:cargo_lock:parse")
                    self.assertEqual(result["locked_metadata_status"], "failed")
                    self.assertEqual(lock.read_bytes(), content)

    def test_self_test_honors_strict_mode(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test", "--strict-single-gen", "--no-local-git", "--json"],
            capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["self_test_passed"])
        self.assertGreater(report["checks_failing"], 0)

    def test_node_fastapi_split_or_fourth_asupersync_generation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "Cargo.lock"
            lock_path.write_text(
                """
version = 4

[[package]]
name = "asupersync"
version = "0.2.9"

[[package]]
name = "asupersync"
version = "0.3.10"

[[package]]
name = "asupersync"
version = "0.6.2"

[[package]]
name = "asupersync"
version = "0.7.0"

[[package]]
name = "fastapi-core"
version = "0.6.0"

[[package]]
name = "fastapi-http"
version = "0.6.0"
dependencies = ["asupersync 0.7.0"]

[[package]]
name = "franken-kernel"
version = "0.2.9"

[[package]]
name = "franken-decision"
version = "0.2.9"

[[package]]
name = "franken-evidence"
version = "0.2.9"

[[package]]
name = "fsqlite-error"
version = "0.4.1"

[[package]]
name = "frankenengine-node"
version = "0.2.0"
dependencies = ["asupersync 0.6.2"]
""".lstrip(),
                encoding="utf-8",
            )
            report = mod.run_checks(cargo_lock=lock_path, check_local_git=False)
        self.assertFalse(report["overall_pass"])
        failed = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("cargo_lock:frankenengine_node_asupersync_0_7", failed)
        self.assertIn("cargo_lock:node_and_fastapi_share_asupersync", failed)
        self.assertIn("cargo_lock:generation_bound:asupersync", failed)

    def test_coverage_exit_zero_masking_and_non_blocking_census_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "workflows"
            wf_dir.mkdir()
            for wf in mod.REQUIRED_MAIN_PUSH_WORKFLOWS:
                shutil.copy2(ROOT / ".github" / "workflows" / wf, wf_dir / wf)

            cov = (wf_dir / "coverage-report.yml").read_text(encoding="utf-8")
            (wf_dir / "coverage-report.yml").write_text(
                cov.replace(
                    '            exit "${status:-1}"\n          fi',
                    '            exit "${status:-1}"\n          fi\n          exit 0',
                ),
                encoding="utf-8",
            )
            vt = (wf_dir / "verification-target-compile-gate.yml").read_text(encoding="utf-8")
            (wf_dir / "verification-target-compile-gate.yml").write_text(
                vt.replace('BLOCKING: "1"', 'BLOCKING: "0"'),
                encoding="utf-8",
            )
            report = mod.run_checks(workflows_dir=wf_dir, check_local_git=False)
        self.assertFalse(report["overall_pass"])
        failed = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("coverage_report:no_exit_zero_masking", failed)
        self.assertIn("verification_target_compile_gate:blocking_enabled", failed)

    def test_malformed_siblings_tsv_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tsv = Path(tmp) / "source-siblings.tsv"
            tsv.write_text("frankentui\tmain\nfastapi_rust\t" + "a" * 40 + "\n", encoding="utf-8")
            report = mod.run_checks(siblings_tsv=tsv, check_local_git=False)
        self.assertFalse(report["overall_pass"])
        failed = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("siblings_tsv_well_formed", failed)
        self.assertIn("sibling_pinned:sqlmodel_rust", failed)

    def test_duplicate_fastapi_or_fsqlite_generation_and_engine_pin_drift_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "Cargo.lock"
            lock_path.write_text(
                """
version = 4

[[package]]
name = "asupersync"
version = "0.7.0"

[[package]]
name = "fastapi-core"
version = "0.5.0"

[[package]]
name = "fastapi-core"
version = "0.6.0"

[[package]]
name = "fastapi-http"
version = "0.6.0"
dependencies = ["asupersync 0.7.0"]

[[package]]
name = "franken-kernel"
version = "0.7.0"

[[package]]
name = "franken-decision"
version = "0.7.0"

[[package]]
name = "franken-evidence"
version = "0.7.0"

[[package]]
name = "fsqlite-error"
version = "0.1.19"

[[package]]
name = "fsqlite-error"
version = "0.4.1"

[[package]]
name = "frankenengine-node"
version = "0.2.0"
dependencies = ["asupersync 0.7.0"]
""".lstrip(),
                encoding="utf-8",
            )
            wf_dir = Path(tmp) / "workflows"
            wf_dir.mkdir()
            for wf in mod.REQUIRED_MAIN_PUSH_WORKFLOWS:
                shutil.copy2(ROOT / ".github" / "workflows" / wf, wf_dir / wf)
            mutants_path = wf_dir / "mutants-gate.yml"
            live_refs = mod._extract_engine_refs(mutants_path)
            self.assertTrue(live_refs, "mutants-gate.yml must contain an engine ref")
            mutants_path.write_text(
                mutants_path.read_text(encoding="utf-8").replace(
                    live_refs[0],
                    "1" * 40,
                ),
                encoding="utf-8",
            )
            report = mod.run_checks(
                cargo_lock=lock_path,
                workflows_dir=wf_dir,
                check_local_git=False,
            )
        self.assertFalse(report["overall_pass"])
        self.assertEqual(report["locked_metadata_status"], "drift_detected")
        self.assertIsNotNone(report["failure_code"])
        failed = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("cargo_lock:generation_bound:fastapi-core", failed)
        self.assertIn("cargo_lock:generation_bound:fsqlite-error", failed)
        self.assertIn("engine_pin:workflow_matches_action:mutants-gate.yml", failed)

    def test_release_pin_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "workflows"
            shutil.copytree(ROOT / ".github" / "workflows", wf_dir)
            dist_path = wf_dir / "dist.yml"
            data = mod.yaml.safe_load(dist_path.read_text(encoding="utf-8"))
            data["env"]["FRANKEN_ENGINE_REVISION"] = "b" * 40
            dist_path.write_text(mod.yaml.safe_dump(data), encoding="utf-8")
            checks, _ = mod.check_engine_pin_coherence(
                wf_dir, check_local_git=False
            )
        failed = {c["check"] for c in checks if not c["pass"]}
        self.assertIn("engine_pin:workflow_matches_action:dist.yml", failed)

    def test_missing_required_pin_owner_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            checks, _ = mod.check_engine_pin_coherence(
                Path(tmp), check_local_git=False
            )
        failed = {c["check"] for c in checks if not c["pass"]}
        for name in mod.ENGINE_PINNED_WORKFLOWS:
            self.assertIn(f"engine_pin:workflow_matches_action:{name}", failed)

    def test_new_workflow_pin_is_checked_without_an_allowlist_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "workflows"
            shutil.copytree(ROOT / ".github" / "workflows", wf_dir)
            extra = wf_dir / "new-engine-build.yaml"
            extra.write_text(
                "jobs:\n  check:\n    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with:\n"
                "          repository: Dicklesworthstone/franken_engine\n"
                "          ref: " + "b" * 40 + "\n",
                encoding="utf-8",
            )
            checks, _ = mod.check_engine_pin_coherence(
                wf_dir, check_local_git=False
            )
        failed = {c["check"] for c in checks if not c["pass"]}
        self.assertIn(
            "engine_pin:workflow_matches_action:new-engine-build.yaml", failed
        )

    def test_engine_ref_extraction_resolves_scoped_env_and_quoted_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workflow.yml"
            path.write_text(
                "env:\n  PIN: " + "a" * 40 + "\n"
                "jobs:\n"
                "  inherited:\n"
                "    steps:\n"
                '      - run: bash bootstrap --engine-ref "$PIN"\n'
                "      - uses: actions/checkout@v4\n"
                "        with:\n"
                "          repository: Dicklesworthstone/franken_engine\n"
                "          ref: $" + "{{ env.PIN }}\n"
                "  overridden:\n"
                "    env:\n      PIN: " + "b" * 40 + "\n"
                "    steps:\n"
                '      - run: bash bootstrap --engine-ref="$' + '{PIN}"\n'
                "      - env:\n          PIN: " + "c" * 40 + "\n"
                '        run: bash bootstrap --engine-ref "$PIN"\n'
                '      - run: bash bootstrap --engine-ref "' + "d" * 40 + '"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                mod._extract_engine_refs(path),
                ["a" * 40, "a" * 40, "b" * 40, "c" * 40, "d" * 40],
            )

    def test_unresolved_engine_variables_and_missing_checkout_refs_fail_closed(self) -> None:
        cases = (
            {"run": 'bash bootstrap --engine-ref "$MISSING"'},
            {"run": "bash bootstrap --engine-ref '$PIN'"},
            {"run": "bash bootstrap --engine-ref"},
            {"run": "bash bootstrap --engine-ref $" + "{{ inputs.pin }}"},
            {"run": 'bash bootstrap --engine-ref "' + "a" * 40 + '"suffix'},
            {"run": 'bash bootstrap --engine-ref "$PIN"suffix'},
            {"run": 'bash bootstrap --engine-ref "${PIN}"/suffix'},
            {
                "uses": "actions/checkout@v4",
                "with": {"repository": "Dicklesworthstone/franken_engine"},
            },
            {
                "uses": "actions/checkout@v4",
                "with": {
                    "repository": "Dicklesworthstone/franken_engine",
                    "ref": "$PIN",
                },
            },
        )
        cases += tuple(
            step
            for invalid_ref in (" " + "a" * 40, "a" * 40 + " ", "a" * 40 + "\n")
            for step in (
                {
                    "env": {"PIN": invalid_ref},
                    "run": 'bash bootstrap --engine-ref "$PIN"',
                },
                {"run": f'bash bootstrap --engine-ref "{invalid_ref}"'},
                {
                    "uses": "actions/checkout@v4",
                    "with": {
                        "repository": "Dicklesworthstone/franken_engine",
                        "ref": invalid_ref,
                    },
                },
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "workflows"
            wf_dir.mkdir()
            action = Path(tmp) / "action.yml"
            action.write_text(
                "runs:\n  using: composite\n  steps:\n"
                "    - run: bash bootstrap --engine-ref " + "a" * 40 + "\n",
                encoding="utf-8",
            )
            path = wf_dir / "extra.yml"
            for step in cases:
                with self.subTest(step=step):
                    path.write_text(
                        mod.yaml.safe_dump(
                            {
                                "env": {"PIN": "a" * 40},
                                "jobs": {"check": {"steps": [step]}},
                            }
                        ),
                        encoding="utf-8",
                    )
                    refs = mod._extract_engine_refs(path)
                    self.assertTrue(refs, "an unresolved selection must not disappear")
                    checks, _ = mod.check_engine_pin_coherence(
                        wf_dir, action_yml=action, check_local_git=False
                    )
                    check = next(
                        c for c in checks
                        if c["check"] == "engine_pin:workflow_matches_action:extra.yml"
                    )
                    self.assertFalse(check["pass"], refs)

    def test_canonical_action_pin_rejects_whitespace_and_newlines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / "workflows"
            wf_dir.mkdir()
            action = root / "action.yml"
            for invalid_ref in (" " + "a" * 40, "a" * 40 + " ", "a" * 40 + "\n"):
                with self.subTest(ref=invalid_ref):
                    action.write_text(
                        mod.yaml.safe_dump(
                            {
                                "runs": {
                                    "using": "composite",
                                    "steps": [
                                        {"run": f'bash bootstrap --engine-ref "{invalid_ref}"'}
                                    ],
                                }
                            }
                        ),
                        encoding="utf-8",
                    )
                    checks, canonical = mod.check_engine_pin_coherence(
                        wf_dir, action_yml=action, check_local_git=False
                    )
                    self.assertIsNone(canonical)
                    check = next(
                        c for c in checks
                        if c["check"] == "engine_pin:franken_siblings_action_sha40"
                    )
                    self.assertFalse(check["pass"])

    def test_step_env_override_cannot_hide_a_different_engine_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / "workflows"
            shutil.copytree(ROOT / ".github" / "workflows", wf_dir)
            dist_path = wf_dir / "dist.yml"
            data = mod.yaml.safe_load(dist_path.read_text(encoding="utf-8"))
            step = next(
                step
                for step in data["jobs"]["release-certification"]["steps"]
                if "--engine-ref" in step.get("run", "")
            )
            step["env"] = {"FRANKEN_ENGINE_REVISION": "b" * 40}
            dist_path.write_text(mod.yaml.safe_dump(data), encoding="utf-8")
            checks, _ = mod.check_engine_pin_coherence(
                wf_dir, check_local_git=False
            )
        failed = {c["check"] for c in checks if not c["pass"]}
        self.assertIn("engine_pin:workflow_matches_action:dist.yml", failed)

    def test_pinned_commit_must_provide_clock_and_failure_replay_apis(self) -> None:
        # Use tiny real Git commits instead of requiring a historical upstream
        # object, so this regression always executes in a shallow CI checkout.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            product = root / "franken_node"
            engine = root / "franken_engine"
            engine.mkdir()

            def git(*args: str) -> str:
                proc = subprocess.run(
                    ["git", "-C", str(engine), *args],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return proc.stdout.strip()

            git("init", "--quiet")
            git("config", "user.name", "Sibling gate fixture")
            git("config", "user.email", "sibling-gate@example.invalid")
            git("config", "commit.gpgsign", "false")
            hooks = root / "empty-hooks"
            hooks.mkdir()
            git("config", "core.hooksPath", str(hooks))
            engine_source = engine / "crates/franken-engine/src/execution_orchestrator.rs"
            engine_source.parent.mkdir(parents=True)
            revisions: list[str] = []
            for methods in (
                (),
                ("set_clock_epoch_ms",),
                ("set_clock_epoch_ms", "last_failed_execution_replay_context"),
            ):
                engine_source.write_text(
                    "\n".join(f"pub fn {name}() {{}}" for name in methods) + "\n",
                    encoding="utf-8",
                )
                git("add", ".")
                git("commit", "--quiet", "-m", f"APIs: {len(methods)}")
                revisions.append(git("rev-parse", "HEAD"))

            dispatcher = product / "crates/franken-node/src/ops/engine_dispatcher.rs"
            dispatcher.parent.mkdir(parents=True)
            dispatcher.write_text(
                "orchestrator.set_clock_epoch_ms(None);\n"
                "orchestrator.last_failed_execution_replay_context();\n",
                encoding="utf-8",
            )
            action = product / ".github/actions/franken-siblings/action.yml"
            action.parent.mkdir(parents=True)
            wf_dir = product / ".github/workflows"
            wf_dir.mkdir()
            # HEAD has both APIs throughout. A stale pin must still fail by
            # inspecting its committed tree, not the current working copy.
            for index, revision in enumerate(revisions):
                with self.subTest(revision=index):
                    action.write_text(
                        "runs:\n  using: composite\n  steps:\n"
                        "    - run: bash bootstrap --engine-ref " + revision + "\n",
                        encoding="utf-8",
                    )
                    for name in mod.ENGINE_PINNED_WORKFLOWS:
                        (wf_dir / name).write_text(
                            "jobs:\n  check:\n    steps:\n"
                            "      - run: bash bootstrap --engine-ref " + revision + "\n",
                            encoding="utf-8",
                        )
                    with mock.patch.object(mod, "ROOT", product):
                        checks, _ = mod.check_engine_pin_coherence(
                            wf_dir, action_yml=action, check_local_git=True
                        )
                    by_name = {check["check"]: check["pass"] for check in checks}
                    self.assertTrue(by_name["sibling_commit_resolvable:franken_engine"])
                    self.assertEqual(
                        by_name["engine_pin:provides_set_clock_epoch_ms"], index >= 1
                    )
                    self.assertEqual(
                        by_name["engine_pin:provides_last_failed_execution_replay_context"],
                        index == 2,
                    )
                    if index == 2:
                        self.assertTrue(all(check["pass"] for check in checks), checks)

    def test_cli_json_and_self_test(self) -> None:
        for args in ([], ["--self-test"]):
            with self.subTest(args=args):
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT), *args, "--json"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                try:
                    report = json.loads(proc.stdout)
                except json.JSONDecodeError as error:
                    self.fail(f"invalid CLI JSON ({error}): {proc.stdout[:500]!r}")
                if args:
                    self.assertIs(report["self_test_passed"], True)
                else:
                    self.assertEqual(report["verdict"], "PASS")

    def test_jsonl_keeps_stdout_and_reports_each_cardinality_decision(self) -> None:
        for flags, expected_code in (([], 0), (["--strict-single-gen"], 1)):
            with self.subTest(flags=flags):
                cmd = [sys.executable, str(SCRIPT), "--json", "--no-local-git", *flags]
                plain = subprocess.run(cmd, capture_output=True, timeout=15, check=False)
                logged = subprocess.run(
                    [*cmd, "--structured-logs-jsonl"], capture_output=True, timeout=15, check=False
                )
                self.assertEqual(plain.returncode, expected_code)
                self.assertEqual(logged.returncode, expected_code)
                self.assertEqual(plain.stderr, b"")
                self.assertEqual(plain.stdout, logged.stdout)
                try:
                    report = json.loads(logged.stdout)
                    events = [json.loads(line) for line in logged.stderr.splitlines()]
                except json.JSONDecodeError as error:
                    self.fail(f"invalid lock CLI output ({error})")
                summary = events.pop()
                self.assertEqual(summary["event_code"], "SIBLING_LOCK_RESULT")
                self.assertEqual(summary["verdict"], "FAIL" if expected_code else "PASS")
                self.assertEqual(len(summary["repo_pins"]), 4)
                self.assertEqual(summary["repo_pins"], report["repo_pins"])
                self.assertEqual(summary["duplicate_crates"], report["duplicate_crates"])
                self.assertEqual(summary["summary"], report["summary"])
                self.assertEqual(
                    events, [{"event_code": "SIBLING_LOCK_CHECK", **c} for c in report["checks"]]
                )

    def test_strict_single_gen_catches_multi_gen_debt_and_traces_importers(self) -> None:
        report = mod.run_checks(check_local_git=False, strict_single_gen=True)
        # sqlmodel_rust converged onto asupersync 0.7.0 (0.6.2 eliminated);
        # strict cardinality-1 mode still fails closed on the waived published
        # fsqlite 0.1.19 -> asupersync 0.3.10 transitive pin and traces importers.
        self.assertFalse(report["overall_pass"])
        failed = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("cargo_lock:generation_bound:asupersync", failed)
        self.assertIn("asupersync", report["duplicate_crate_importers"])
        self.assertNotIn("0.6.2", report["duplicate_crate_importers"]["asupersync"])
        self.assertIn("0.3.10", report["duplicate_crate_importers"]["asupersync"])
        self.assertTrue(
            all(
                pkg.startswith("fsqlite-")
                for pkg in report["duplicate_crate_importers"]["asupersync"]["0.3.10"]
            )
        )

    def test_default_mode_rejects_unwaived_second_asupersync_or_franken_kernel_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "Cargo.lock"
            lock_path.write_text(
                """
version = 4

[[package]]
name = "asupersync"
version = "0.6.2"

[[package]]
name = "asupersync"
version = "0.7.0"

[[package]]
name = "fastapi-core"
version = "0.6.0"

[[package]]
name = "fastapi-http"
version = "0.6.0"
dependencies = ["asupersync 0.7.0"]

[[package]]
name = "franken-kernel"
version = "0.6.0"

[[package]]
name = "franken-kernel"
version = "0.7.0"

[[package]]
name = "franken-decision"
version = "0.7.0"

[[package]]
name = "franken-evidence"
version = "0.7.0"

[[package]]
name = "fsqlite-error"
version = "0.1.19"

[[package]]
name = "sqlmodel-core"
version = "0.6.0"
dependencies = ["asupersync 0.6.2"]

[[package]]
name = "frankenengine-node"
version = "0.2.0"
dependencies = ["asupersync 0.7.0"]
""".lstrip(),
                encoding="utf-8",
            )
            report = mod.run_checks(cargo_lock=lock_path, check_local_git=False)
        self.assertFalse(report["overall_pass"])
        failed = {c["check"] for c in report["checks"] if not c["pass"]}
        self.assertIn("cargo_lock:generation_bound:asupersync", failed)
        self.assertIn("cargo_lock:generation_bound:franken-kernel", failed)
        self.assertIn("cargo_lock:node_and_sqlmodel_share_asupersync", failed)

    def test_substrate_edge_must_resolve_one_package_and_source(self) -> None:
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Cargo.lock"
            for dep, expected in (
                ("asupersync", "expected one version"),
                ("asupersync 0.6.2", "unresolved"),
                ("asupersync 0.7.0 (registry+https://example.org/index)", "source mismatch"),
                ("asupersync 0.7.0 stray", "source mismatch"),
                ("franken-absent", "expected one version"),
                ("asupersync 0.7.0", None),
                (f"asupersync 0.7.0 ({registry})", None),
                ("fsqlite-error", None),
            ):
                with self.subTest(dep=dep):
                    path.write_text(
                        lock + '\n[[package]]\nname = "consumer"\nversion = "1.0.0"\n'
                        f'dependencies = ["{dep}"]\n',
                        encoding="utf-8",
                    )
                    failures = [c["detail"] for c in mod.check_cargo_lock(path).checks if not c["pass"]]
                    if expected is None:
                        self.assertEqual(failures, [])
                    else:
                        self.assertIn(f"consumer 1.0.0 -> {dep}: {expected}", "; ".join(failures))

    def test_waiver_cannot_ignore_an_unidentified_consumer(self) -> None:
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Cargo.lock"
            for identity in ('name = "consumer"', 'version = "1.0.0"', 'name = "consumer"\nversion = 1'):
                with self.subTest(identity=identity):
                    path.write_text(
                        lock + f'\n[[package]]\n{identity}\n'
                        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                        'dependencies = ["asupersync 0.3.10"]\n',
                        encoding="utf-8",
                    )
                    failures = [c["detail"] for c in mod.check_cargo_lock(path).checks if not c["pass"]]
                    self.assertIn("invalid package identity", "; ".join(failures))

    def test_same_version_in_two_sources_is_not_one_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Cargo.lock"
            path.write_text(
                (ROOT / "Cargo.lock").read_text(encoding="utf-8")
                + '\n[[package]]\nname = "asupersync"\nversion = "0.7.0"\n',
                encoding="utf-8",
            )
            failures = [c["detail"] for c in mod.check_cargo_lock(path).checks if not c["pass"]]
            self.assertIn("duplicate package asupersync 0.7.0", "; ".join(failures))

    def test_waiver_requires_exact_published_importer_and_target(self) -> None:
        import datetime

        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        registry = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Cargo.lock"
            core = 'name = "fsqlite-core"\nversion = "0.1.19"'
            runtime = 'name = "asupersync"\nversion = "0.3.10"'
            for package, replacement, expected in (
                (core, core.replace("core", "foreign") + "\n" + registry, "unauthorized importers"),
                (core, core.replace("0.1.19", "0.1.190") + "\n" + registry, "unauthorized importers"),
                (core, core, "requires two crates.io packages"),
                (runtime, runtime, "requires two crates.io packages"),
            ):
                with self.subTest(replacement=replacement):
                    original = f"{package}\n{registry}"
                    self.assertEqual(lock.count(original), 1)
                    path.write_text(lock.replace(original, replacement), encoding="utf-8")
                    checks = mod.check_cargo_lock(path, today=datetime.date(2027, 6, 30)).checks
                    self.assertIn(expected, "; ".join(c["detail"] for c in checks if not c["pass"]))

    def test_waived_generation_requires_its_converged_peer(self) -> None:
        import datetime

        for versions in (["0.3.10"], ["0.3.10", "0.6.2"]):
            with self.subTest(versions=versions):
                ok, detail = mod._evaluate_crate_cardinality(
                    "franken-kernel",
                    versions,
                    {"0.3.10": ["asupersync 0.3.10"]},
                    strict_single_gen=False,
                    today=datetime.date(2027, 6, 30),
                )
                self.assertFalse(ok)
                self.assertIn("0.7.0", detail)

    def test_waiver_rejects_unauthorized_importer_and_expiry_and_prefix_duplicate(self) -> None:
        import datetime

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "Cargo.lock"
            lock_path.write_text(
                """
version = 4

[[package]]
name = "asupersync"
version = "0.3.10"

[[package]]
name = "asupersync"
version = "0.7.0"

[[package]]
name = "fastapi-core"
version = "0.6.0"

[[package]]
name = "fastapi-http"
version = "0.6.0"
dependencies = ["asupersync 0.7.0"]

[[package]]
name = "franken-kernel"
version = "0.7.0"

[[package]]
name = "franken-decision"
version = "0.7.0"

[[package]]
name = "franken-evidence"
version = "0.7.0"

[[package]]
name = "fsqlite-error"
version = "0.1.19"

[[package]]
name = "ftui-layout"
version = "0.10.0"

[[package]]
name = "ftui-layout"
version = "0.11.0"

[[package]]
name = "sqlmodel-core"
version = "0.6.0"
dependencies = ["asupersync 0.3.10"]

[[package]]
name = "frankenengine-node"
version = "0.2.0"
dependencies = ["asupersync 0.7.0"]
""".lstrip(),
                encoding="utf-8",
            )
            report_unauth = mod.run_checks(cargo_lock=lock_path, check_local_git=False)
            failed_unauth = {c["check"] for c in report_unauth["checks"] if not c["pass"]}
            self.assertIn("cargo_lock:generation_bound:asupersync", failed_unauth)
            self.assertIn("cargo_lock:cardinality_one_substrate_prefix_invariant", failed_unauth)

        # Live Cargo.lock must also fail closed once the waiver expires.
        report_expired = mod.run_checks(
            check_local_git=False,
            today=datetime.date(2028, 1, 1),
        )
        self.assertFalse(report_expired["overall_pass"])
        failed_expired = {c["check"] for c in report_expired["checks"] if not c["pass"]}
        self.assertIn("cargo_lock:generation_bound:asupersync", failed_expired)


if __name__ == "__main__":
    unittest.main()
