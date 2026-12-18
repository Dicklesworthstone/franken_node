#!/usr/bin/env python3
"""Unit tests for scripts/reproduce.py."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import reproduce
from scripts.lib import reproduction_runtime as runtime


def _write_claims(path: Path, procedure_ref: str, extra_fields: str = "") -> None:
    path.write_text(
        textwrap.dedent(
            f"""
            [[claim]]
            claim_id = "HC-001"
            claim_text = "sample claim"
            verification_method = "test_suite"
            acceptance_threshold = "verdict = PASS"
            test_reference = "{procedure_ref}"
            category = "compatibility"
            procedure_ref = "{procedure_ref}"
            harness_kind = "python"
            measurement_key = "verdict"
            {extra_fields}
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )


def _write_python_procedure(path: Path, payload: dict[str, object], exit_code: int = 0) -> None:
    path.write_text(
        textwrap.dedent(
            f"""
            #!/usr/bin/env python3
            import json
            import sys

            print(json.dumps({json.dumps(payload)}))
            sys.exit({exit_code})
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )


def _write_raw_claims(path: Path, content: str) -> None:
    path.write_text(textwrap.dedent(content).strip() + "\n", encoding="utf-8")


def _copy_reproduce_script(root: Path) -> Path:
    scripts_dir = root / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    target = scripts_dir / "reproduce.py"
    shutil.copy2(Path(reproduce.__file__), target)
    lib_src = Path(reproduce.__file__).parent / "lib"
    if lib_src.is_dir():
        shutil.copytree(lib_src, scripts_dir / "lib")
    return target


def _run_reproduce_cli(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, str(root / "scripts" / "reproduce.py"), *args],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=60,
    )


def _load_cli_json(result: subprocess.CompletedProcess[str]) -> dict[str, object]:
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:  # pragma: no cover - assertion helper
        raise AssertionError(f"CLI did not emit valid JSON: {exc}\nstdout={result.stdout}") from exc
    return payload


class TestReproductionHelpers(unittest.TestCase):
    def test_numeric_and_boolean_measurements_cannot_alias(self) -> None:
        for observed, threshold in ((1, "true"), (False, "0"), ("true", "true"),
                                    (None, "true"), ([], "PASS"), (float("inf"), "1")):
            with self.subTest(observed=observed), self.assertRaises(ValueError):
                reproduce._evaluate_threshold(observed, f"field = {threshold}", "field")
        self.assertTrue(reproduce._evaluate_threshold(49.9, "millis <= 50", "millis"))
        with self.assertRaises(ValueError):
            reproduce._evaluate_threshold("UNKNOWN", "verdict = PASS", "verdict")

    def test_invalid_producer_documents_fail_closed(self) -> None:
        for raw in ('[]', '{"verdict":"PASS","verdict":"FAIL"}', '{"value":NaN}', '{"value":1e9999}',
                    '{"run_mode":"plan","verdict":"PASS"}', '{"execution_state":"skipped"}',
                    '{"verdict":"PASS","result_kind":"not_run"}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reproduce.read_output(raw)

    def test_observed_pathway_checks_must_agree_with_summary(self) -> None:
        mapping = next(c for c in reproduce._parse_claims_toml(reproduce.CLAIMS_PATH)
                       if c["claim_id"] == "HC-004")
        raw = subprocess.check_output(
            [sys.executable, str(reproduce.ROOT / mapping["procedure_ref"]), "--json"], timeout=15,
        )
        observed = reproduce.read_output(raw)
        for field, value in (("bead_id", "wrong"), ("overall_passed", 1), ("overall_passed", None),
                             ("passed", 0), ("checks", [])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                reproduce.assess_output(mapping, {**observed, field: value}, 0, "", "", reproduce.ROOT)
        with self.assertRaises(ValueError):
            reproduce._claim_command({**mapping, "measurement_key": "verdict", "acceptance_threshold": "verdict = PASS"})

    def test_current_input_hashes_reject_modified_untracked_and_redirected_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir).resolve()
            path = root / "data"
            path.write_bytes(b"fixture")
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True, timeout=15)
            subprocess.run(["git", "add", "data"], cwd=root, check=True, timeout=15)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                            "commit", "-qm", "pin fixture"], cwd=root, check=True, timeout=15)
            self.assertEqual(list(reproduce.input_hashes({"inputs": ["data"]}, root)), ["data"])
            path.write_bytes(b"altered")
            subprocess.run(["git", "add", "data"], cwd=root, check=True, timeout=15)
            (root / "link").symlink_to(path)
            (root / "untracked").write_bytes(b"fixture")
            for name in ("data", "untracked", "link", "../data", str(path)):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    reproduce.input_hashes({"inputs": [name]}, root)

    def test_missing_claims_file_returns_empty_claim_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing-claims.toml"
            self.assertEqual(reproduce._parse_claims_toml(missing), [])

    def test_boolean_threshold_literals_are_coerced(self) -> None:
        self.assertIs(reproduce._coerce_threshold_value("true"), True)
        self.assertIs(reproduce._coerce_threshold_value("false"), False)


class TestInstalledMeasurements(unittest.TestCase):
    def test_registered_probe_cannot_be_removed_or_swapped(self) -> None:
        for claim in reproduce._parse_claims_toml(reproduce.CLAIMS_PATH):
            if claim["claim_id"] not in ("HC-001", "HC-002", "HC-004"):
                continue
            for change in ({"runtime_probe": None}, {"runtime_probe": "unknown"}, {"inputs": ["Cargo.lock"]}):
                with self.subTest(claim=claim["claim_id"], change=change), self.assertRaises(ValueError):
                    reproduce._claim_command({**claim, **change})

    def test_api_inventory_rejects_the_smaller_historical_corpus_and_missing_binary(self) -> None:
        claim = next(c for c in reproduce._parse_claims_toml(reproduce.CLAIMS_PATH) if c["claim_id"] == "HC-001")
        _, cases, digest = runtime._capture(claim, reproduce.ROOT)
        self.assertIn("tc::path::0076", cases)
        historical = reproduce.read_output(
            (reproduce.ROOT / "artifacts/13/compatibility_corpus_results.json").read_bytes()
        )
        with self.assertRaisesRegex(ValueError, "inventory"):
            runtime._api_results(historical, cases, claim["corpus_version"])
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"FRANKEN_NODE_BIN": root}):
            observed = runtime.measure_api(claim, "start", time.monotonic() + 30, reproduce.ROOT, digest)
            result = runtime.assess_api(observed, claim, claim["campaign"], "start", 30, reproduce.ROOT)
            self.assertEqual(result["executed"], 0)
            self.assertEqual(result["required"], len(cases))
            self.assertEqual(result["result_kind"], "missing_evidence")

    def test_api_reader_keeps_real_losses_and_rejects_case_and_leg_substitution(self) -> None:
        data = reproduce.read_output(
            (reproduce.ROOT / "artifacts/13/compatibility_corpus_results.json").read_bytes()
        )
        version = data["corpus"]["corpus_version"]
        rows = data["per_test_results"]
        historical = {r["test_id"]: (r["api_family"], r["band"], r["risk_band"]) for r in rows}
        failures, decision = runtime._api_results(data, historical, version)
        self.assertTrue(decision["release_blocked"])
        self.assertIn("core", decision["low_bands"])
        self.assertIn("gate: band core >= 99.0%", failures)
        original = next(row for row in rows if row["status"] == "fail")
        for key, value in (("test_id", "substituted"), ("status", "pass"), ("risk_band", "unknown"),
                           ("runtime_observations", {"node": original["runtime_observations"]["node"]})):
            changed = [{**r, key: value} if r is original else r for r in rows]
            with self.subTest(key=key), self.assertRaises(ValueError):
                runtime._api_results({**data, "per_test_results": changed}, historical, version)

    def test_missing_executable_preserves_the_denominator_and_rejects_fabricated_runs(self) -> None:
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"FRANKEN_NODE_BIN": root}):
            for name, count in ((runtime.TRUST, 7), (runtime.MIGRATION, 10)):
                observed = runtime.measure(name, "balanced", "start", time.monotonic() + 10)
                result = runtime.assess(observed, name, {"profile": "balanced"}, "start", 1)
                self.assertEqual(result["result_kind"], "missing_evidence")
                self.assertEqual((result["executed"], result["required"]), (0, count))
                self.assertEqual(len(result["unexecuted"]), count)
                for change in ({"started_at": "old"}, {"profile": "strict"}, {"inputs": {}},
                               {"binaries": {}}, {"stages": [{"stage": result["unexecuted"][0]}]}):
                    with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                        runtime.assess({**observed, **change}, name, {"profile": "balanced"}, "start", 1)

    def test_migration_tree_includes_lockfile_extra_files_and_redirects(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = Path(root)
            for name, content in runtime.SOURCE.items():
                (project / name).write_bytes(content)
            original = runtime._tree(project)
            (project / "package-lock.json").write_bytes(b"{}")
            self.assertNotEqual(original, runtime._tree(project))
            (project / "unexpected").write_bytes(b"")
            self.assertIn("unexpected", runtime._tree(project))
            (project / ".franken-node").symlink_to(project, target_is_directory=True)
            with self.assertRaises(ValueError):
                runtime._tree(project)

    @unittest.skipUnless(os.environ.get("FRANKEN_NODE_BIN"), "select an installed CLI with FRANKEN_NODE_BIN")
    def test_installed_signed_admission_and_corrupted_evidence(self) -> None:
        observed = runtime.measure(runtime.TRUST, "balanced", "run", time.monotonic() + 60)
        campaign = {"profile": "balanced", "revision": "old", "engine_revision": "old"}

        def replay(data: dict) -> dict:
            return runtime.assess(data, runtime.TRUST, campaign, "run", 60)

        result = replay(observed)
        self.assertEqual(result["executed"], 7)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["result_kind"], "missing_evidence")
        self.assertEqual(result["pin_mismatches"], ["revision", "engine_revision"])
        self.assertEqual([s["exit_code"] for s in observed["stages"]], [0, 0, 0, 1, 0, 0, 1])
        for private in ("guest-admitted", "registry_signing_key", "registry_signature", "authorized_api_keys"):
            self.assertNotIn(private, json.dumps(observed))
        for index, key, value in ((1, "valid_signature", False), (2, "exit_code", False),
                                  (3, "error_sha256", "0" * 64), (4, "previous_version_hash", None),
                                  (5, "trust_card_version", 1), (6, "dispatched", True), (6, "violations", [])):
            with self.subTest(index=index, key=key):
                edited = json.loads(json.dumps(observed))
                edited["stages"][index]["facts"][key] = value
                self.assertEqual(replay(edited)["result_kind"], "fail")
        for stages in (observed["stages"][:-1], observed["stages"][1:], observed["stages"][::-1]):
            with self.assertRaises(ValueError):
                replay({**observed, "stages": stages})

    @unittest.skipUnless(os.environ.get("FRANKEN_NODE_BIN"), "select an installed CLI with FRANKEN_NODE_BIN")
    def test_installed_migration_inventory_and_recovery(self) -> None:
        observed = runtime.measure(runtime.MIGRATION, "balanced", "run", time.monotonic() + 60)
        stages = observed["stages"]
        self.assertEqual(len(stages), 10)
        self.assertEqual([row["exit_code"] for row in stages], [0] * 10)
        self.assertEqual(stages[0]["tree"], stages[-1]["tree"])
        self.assertNotEqual(stages[0]["tree"]["package.json"], stages[3]["tree"]["package.json"])
        self.assertEqual(stages[8]["facts"]["stdout"], hashlib.sha256(b"launch-ok\n").hexdigest())
        suite = stages[3]["facts"]["suite"]
        self.assertEqual([c["test"] for c in suite["cases"]], ["a.test.js", "b.test.js"])
        self.assertEqual(suite["runtimes"], observed["binaries"])
        self.assertEqual(stages[5]["facts"]["history"][0]["state"], "APPLIED")
        self.assertEqual(stages[-1]["facts"]["history"][0]["state"], "ROLLED_BACK")
        campaign = dict(profile="balanced", revision="old", engine_revision="old",
                        node_version="v26.15.0", bun_version="1.4.5")
        result = runtime.assess(observed, runtime.MIGRATION, campaign, "run", 60)
        self.assertNotIn("restored.tree", result["failures"])
        self.assertNotIn("final.facts", result["failures"])
        stages[8]["tree"]["package-lock.json"] = "0" * 64
        stages[-1]["facts"]["history"][0]["journal_sha256"] = "1" * 64
        suite["skipped"] = 1
        suite["cases"].pop()
        altered = runtime.assess(observed, runtime.MIGRATION, campaign, "run", 60)
        self.assertEqual(altered["result_kind"], "fail")
        self.assertTrue({"restored.tree", "install.facts", "final.facts"} <= set(altered["failures"]))


class TestReproductionRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.root = Path(self.tmpdir.name)
        self.claims_path = self.root / "claims.toml"
        self.report_path = self.root / "report.json"
        self.procedure_path = self.root / "check_claim.py"

    def _patch_paths(self):
        return patch.multiple(
            reproduce,
            ROOT=self.root,
            CLAIMS_PATH=self.claims_path,
            REPORT_PATH=self.report_path,
        )

    def test_dry_run_uses_plan_schema(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, self.procedure_path.name)
        with self._patch_paths():
            report = reproduce.run_reproduction(dry_run=True)

        self.assertEqual(report["schema_version"], reproduce.SCHEMA_VERSION)
        self.assertEqual(report["run_mode"], "plan")
        self.assertEqual(report["verdict"], "PLANNED")
        self.assertEqual(report["claim_count"], 1)
        self.assertEqual(report["claims"][0]["execution_state"], "planned")
        self.assertEqual(report["claims"][0]["result_kind"], "not_run")
        self.assertIn("command", report["claims"][0])
        self.assertEqual(report["claims"][0]["resolved_procedure_ref"], "check_claim.py")
        self.assertTrue(report["execution_log"])
        self.assertTrue(
            any(event["event"] == "claim_planned" for event in report["execution_log"])
        )

    def test_executed_claim_passes_when_procedure_passes(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, self.procedure_path.name)
        with self._patch_paths(), patch.object(
            reproduce,
            "environment_fingerprint",
            return_value={"os": "test", "python_version": "3.11.0"},
        ):
            report = reproduce.run_reproduction()

        self.assertEqual(report["run_mode"], "executed")
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["passed_count"], 1)
        self.assertEqual(report["failed_count"], 0)
        self.assertEqual(report["error_count"], 0)
        claim = report["claims"][0]
        self.assertEqual(claim["execution_state"], "executed")
        self.assertEqual(claim["result_kind"], "pass")
        self.assertEqual(claim["measured_value"], "PASS")
        self.assertEqual(claim["resolved_procedure_ref"], "check_claim.py")
        self.assertTrue(self.report_path.is_file())
        self.assertTrue(
            any(
                event["event"] == "claim_execution_finished"
                and event.get("result_kind") == "pass"
                for event in report["execution_log"]
            )
        )

    def test_executed_run_writes_transcript_and_metrics_artifacts(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, self.procedure_path.name)
        with self._patch_paths(), patch.object(
            reproduce,
            "environment_fingerprint",
            return_value={"os": "test", "python_version": "3.11.0"},
        ):
            report = reproduce.run_reproduction()

        artifact_paths = report["artifact_paths"]
        transcript_path = self.root / artifact_paths["transcript_jsonl"]
        metrics_path = self.root / artifact_paths["metrics_json"]
        self.assertTrue(transcript_path.is_file())
        self.assertTrue(metrics_path.is_file())

        transcript_rows = [
            json.loads(line)
            for line in transcript_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(transcript_rows), len(report["execution_log"]))
        self.assertEqual(
            transcript_rows[0]["schema_version"],
            "tnr-reproduction-transcript-event.v1",
        )
        self.assertEqual(transcript_rows[0]["event"], report["execution_log"][0])

        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        self.assertEqual(metrics["schema_version"], "tnr-reproduction-metrics.v1")
        self.assertEqual(metrics["verdict"], "PASS")
        self.assertEqual(metrics["claim_count"], 1)
        self.assertEqual(metrics["report_digest_sha256"], reproduce._report_digest(report))

    def test_executed_claim_fails_when_procedure_reports_fail(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "FAIL"}, exit_code=1)
        _write_claims(self.claims_path, self.procedure_path.name)
        with self._patch_paths(), patch.object(
            reproduce,
            "environment_fingerprint",
            return_value={"os": "test", "python_version": "3.11.0"},
        ):
            report = reproduce.run_reproduction()

        self.assertEqual(report["verdict"], "FAIL")
        claim = report["claims"][0]
        self.assertEqual(claim["execution_state"], "executed")
        self.assertEqual(claim["result_kind"], "fail")
        self.assertEqual(claim["measured_value"], "FAIL")
        self.assertEqual(claim["exit_code"], 1)

    def test_non_zero_exit_with_passing_payload_is_error(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"}, exit_code=2)
        _write_claims(self.claims_path, self.procedure_path.name)
        with self._patch_paths(), patch.object(
            reproduce,
            "environment_fingerprint",
            return_value={"os": "test", "python_version": "3.11.0"},
        ):
            report = reproduce.run_reproduction()

        self.assertEqual(report["verdict"], "ERROR")
        claim = report["claims"][0]
        self.assertEqual(claim["execution_state"], "executed")
        self.assertEqual(claim["result_kind"], "error")
        self.assertIn("exited non-zero", claim["detail"])

    def test_missing_mapping_fields_becomes_error(self) -> None:
        _write_raw_claims(
            self.claims_path,
            """
            [[claim]]
            claim_id = "HC-001"
            claim_text = "sample claim"
            verification_method = "test_suite"
            acceptance_threshold = "verdict = PASS"
            test_reference = "scripts/check_claim.py"
            category = "compatibility"
            """,
        )
        with self._patch_paths(), patch.object(
            reproduce,
            "environment_fingerprint",
            return_value={"os": "test", "python_version": "3.11.0"},
        ):
            report = reproduce.run_reproduction()

        self.assertEqual(report["verdict"], "ERROR")
        claim = report["claims"][0]
        self.assertEqual(claim["execution_state"], "error")
        self.assertEqual(claim["result_kind"], "error")
        self.assertIn("missing mapping fields", claim["detail"])
        self.assertTrue(
            any(
                event["event"] == "claim_execution_finished"
                and event.get("result_kind") == "error"
                for event in report["execution_log"]
            )
        )

    def test_unknown_claim_filter_returns_error_report(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, self.procedure_path.name)
        with self._patch_paths():
            report = reproduce.run_reproduction(claim_filter="HC-999")

        self.assertEqual(report["verdict"], "ERROR")
        self.assertEqual(report["claim_count"], 0)
        self.assertEqual(report["error"], "unknown claim id: HC-999")

    def test_timeout_becomes_error(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, self.procedure_path.name)
        timeout = subprocess.TimeoutExpired(
            cmd=[sys.executable, str(self.procedure_path), "--json"],
            timeout=5,
        )
        with self._patch_paths(), patch.object(
            reproduce,
            "environment_fingerprint",
            return_value={"os": "test", "python_version": "3.11.0"},
        ), patch.object(reproduce.subprocess, "run", side_effect=timeout):
            report = reproduce.run_reproduction(timeout_seconds=5)

        self.assertEqual(report["verdict"], "ERROR")
        claim = report["claims"][0]
        self.assertEqual(claim["result_kind"], "error")
        self.assertIn("timed out", claim["detail"])


class TestReproductionCliE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.root = Path(self.tmpdir.name)
        (self.root / "docs").mkdir(parents=True, exist_ok=True)
        (self.root / "scripts").mkdir(parents=True, exist_ok=True)
        _copy_reproduce_script(self.root)
        self.claims_path = self.root / "docs" / "headline_claims.toml"
        self.procedure_path = self.root / "scripts" / "check_claim.py"

    def test_cli_dry_run_json_keeps_planned_semantics(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, "scripts/check_claim.py")

        result = _run_reproduce_cli(self.root, "--dry-run", "--json")

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = _load_cli_json(result)
        self.assertEqual(payload["run_mode"], "plan")
        self.assertEqual(payload["verdict"], "PLANNED")
        self.assertEqual(payload["claims"][0]["execution_state"], "planned")
        self.assertEqual(payload["claims"][0]["result_kind"], "not_run")
        self.assertEqual(payload["claims"][0]["resolved_procedure_ref"], "scripts/check_claim.py")
        self.assertTrue(
            any(event["event"] == "claim_planned" for event in payload["execution_log"])
        )

    def test_cli_harness_failure_returns_error_without_passing_verdict(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"}, exit_code=2)
        _write_claims(self.claims_path, "scripts/check_claim.py")

        result = _run_reproduce_cli(self.root, "--json")

        self.assertEqual(result.returncode, 1)
        payload = _load_cli_json(result)
        self.assertEqual(payload["verdict"], "ERROR")
        claim = payload["claims"][0]
        self.assertEqual(claim["execution_state"], "executed")
        self.assertEqual(claim["result_kind"], "error")
        self.assertIn("exited non-zero", claim["detail"])

    def test_cli_rejects_empty_registry_and_unknown_claim_in_human_mode(self) -> None:
        self.claims_path.write_text("", encoding="utf-8")
        empty = _run_reproduce_cli(self.root, "--json")
        self.assertEqual(empty.returncode, 1)
        self.assertEqual(_load_cli_json(empty)["verdict"], "ERROR")
        _write_claims(self.claims_path, "scripts/check_claim.py")
        human = _run_reproduce_cli(self.root, "--claim", "HC-999")
        self.assertEqual(human.returncode, 1)
        self.assertIn("unknown claim id", human.stderr)
        self.assertNotIn("Traceback", human.stderr)

    def test_real_timeout_never_emits_a_measurement(self) -> None:
        self.procedure_path.write_text('import time\ntime.sleep(10)\nprint(\'{"verdict":"PASS"}\')\n')
        _write_claims(self.claims_path, "scripts/check_claim.py")
        result = _run_reproduce_cli(self.root, "--json", "--timeout-seconds", "1")
        self.assertEqual(result.returncode, 1)
        report = _load_cli_json(result)
        self.assertEqual(report["verdict"], "ERROR")
        claim = report["claims"][0]
        self.assertIn("timed out", claim["detail"])
        self.assertNotIn("measured_value", claim)
        self.assertNotIn("exit_code", claim)
        self.assertEqual(report["execution_log"][-2]["result_kind"], "error")

    def test_cli_roots_are_isolated_and_write_once(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "PASS"})
        _write_claims(self.claims_path, "scripts/check_claim.py")
        first = self.root / "first"
        second = self.root / "second"
        for path in (first, second):
            result = _run_reproduce_cli(self.root, "--json", "--output-dir", str(path))
            self.assertEqual(result.returncode, 0, result.stderr)
            report = _load_cli_json(result)
            self.assertEqual(json.loads((path / "reproduction_report.json").read_text()), report)
            self.assertTrue((path / "artifacts/tnr/HC-001.json").is_file())
            self.assertTrue(all((path / ref).is_file() for ref in report["artifact_paths"].values()))
        before = (first / "reproduction_report.json").read_bytes()
        retry = _run_reproduce_cli(self.root, "--json", "--output-dir", str(first))
        self.assertEqual(retry.returncode, 1)
        self.assertEqual(_load_cli_json(retry)["verdict"], "ERROR")
        self.assertEqual((first / "reproduction_report.json").read_bytes(), before)
        self.assertFalse((self.root / "reproduction_report.json").exists())

    def test_cli_missing_mapping_surfaces_explicit_error(self) -> None:
        _write_raw_claims(
            self.claims_path,
            """
            [[claim]]
            claim_id = "HC-001"
            claim_text = "sample claim"
            verification_method = "test_suite"
            acceptance_threshold = "verdict = PASS"
            test_reference = "scripts/check_claim.py"
            category = "compatibility"
            """,
        )

        result = _run_reproduce_cli(self.root, "--json")

        self.assertEqual(result.returncode, 1)
        payload = _load_cli_json(result)
        self.assertEqual(payload["verdict"], "ERROR")
        claim = payload["claims"][0]
        self.assertEqual(claim["result_kind"], "error")
        self.assertIn("missing mapping fields", claim["detail"])

    def test_cli_verbose_human_output_prints_command_and_detail(self) -> None:
        _write_python_procedure(self.procedure_path, {"verdict": "FAIL"}, exit_code=1)
        _write_claims(self.claims_path, "scripts/check_claim.py")

        result = _run_reproduce_cli(self.root, "--verbose")

        self.assertEqual(result.returncode, 1)
        self.assertIn("Reproduction verdict: FAIL", result.stdout)
        self.assertIn("command:", result.stdout)
        self.assertIn("resolved_procedure_ref:", result.stdout)
        self.assertIn("execution_state: executed", result.stdout)
        self.assertIn("detail:", result.stdout)
