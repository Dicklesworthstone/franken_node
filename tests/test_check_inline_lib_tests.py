#!/usr/bin/env python3
"""Unit tests for scripts/check_inline_lib_tests.py."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from check_inline_lib_tests import (  # noqa: E402
    SCHEMA_SHARD_RECEIPT,
    build_shard_plan,
    classify_outcome,
    compute_receipt_sha256,
    evaluate,
    inline_module_command,
    inline_test_names,
    libtest_result,
    main,
    preflight,
    readme_documents_inline_lane_compiled_out,
    run_shards,
    select_bounded_shards,
    shard_evidence,
    summarize_shard_execution,
    verify_receipt_sha256,
)


LIST_OUTPUT = """
security::threshold_sig::tests::rejects_duplicate_signer: test
runtime::lane_scheduler::tests::control_lane_preempts_background: test

2 tests, 0 benchmarks
"""

NOISE_OUTPUT = """
  2026-06-03T10:00:00Z WARN rch::hook: remote command
frankenengine_node::config::tests::loads_balanced_profile: test
warning: `frankenengine-node` generated 12 warnings
    Finished `test` profile [unoptimized + debuginfo] target(s) in 4.17s
"""

ANSI_OUTPUT = (
    "\x1b[32mcontrol_plane::mmr_proofs::tests::inclusion_roundtrip: test\x1b[0m\n"
)

SHARD_LIST_OUTPUT = """
security::threshold_sig::tests::rejects_duplicate_signer: test
security::threshold_sig::tests::accepts_quorum: test
runtime::lane_scheduler::tests::control_lane_preempts_background: test
runtime::lane_scheduler::tests::background_yields_to_realtime: test

4 tests, 0 benchmarks
"""

ZERO_OUTPUT = """
Finished `test` profile [unoptimized + debuginfo] target(s) in 9m 37s
0 tests, 0 benchmarks
"""

INLINE_OUTPUT = """running 2 tests
test security::threshold_sig::tests::rejects_duplicate_signer - should panic ... ok
test runtime::lane_scheduler::tests::control_lane_preempts_background ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.02s
"""


class InlineLibTestParserTest(unittest.TestCase):
    def test_extracts_test_names(self) -> None:
        self.assertEqual(
            inline_test_names(LIST_OUTPUT),
            [
                "security::threshold_sig::tests::rejects_duplicate_signer",
                "runtime::lane_scheduler::tests::control_lane_preempts_background",
            ],
        )

    def test_ignores_rch_cargo_noise(self) -> None:
        self.assertEqual(
            inline_test_names(NOISE_OUTPUT),
            ["frankenengine_node::config::tests::loads_balanced_profile"],
        )

    def test_strips_ansi_sequences(self) -> None:
        self.assertEqual(
            inline_test_names(ANSI_OUTPUT),
            ["control_plane::mmr_proofs::tests::inclusion_roundtrip"],
        )

    def test_zero_test_harness_fails_evaluation(self) -> None:
        result = evaluate(ZERO_OUTPUT, min_tests=1)
        self.assertEqual(result["test_count"], 0)
        self.assertFalse(result["passed"])

    def test_threshold_is_enforced(self) -> None:
        self.assertTrue(evaluate(LIST_OUTPUT, min_tests=2)["passed"])
        self.assertFalse(evaluate(LIST_OUTPUT, min_tests=3)["passed"])
        duplicate = evaluate(LIST_OUTPUT + LIST_OUTPUT, min_tests=3)
        self.assertEqual(duplicate["duplicate_count"], 2)
        self.assertFalse(duplicate["passed"])


class InlineLibGateCliTest(unittest.TestCase):
    def test_main_passes_for_list_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "list.txt"
            path.write_text(LIST_OUTPUT, encoding="utf-8")
            self.assertEqual(main([str(path), "--min-tests", "2"]), 0)

    def test_main_fails_for_zero_test_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "zero.txt"
            path.write_text(ZERO_OUTPUT, encoding="utf-8")
            self.assertEqual(main([str(path)]), 1)

    def test_main_reads_stdin_and_emits_json(self) -> None:
        original_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(LIST_OUTPUT)
            output = io.StringIO()
            with redirect_stdout(output):
                rc = main(["--json", "--min-tests", "2"])
        finally:
            sys.stdin = original_stdin

        self.assertEqual(rc, 0)
        self.assertIn('"passed": true', output.getvalue())
        self.assertIn('"test_count": 2', output.getvalue())


class InlineLibPreflightTest(unittest.TestCase):
    def test_preflight_accepts_override_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cargo_toml = root / "Cargo.toml"
            lib_rs = root / "lib.rs"
            cargo_toml.write_text(
                """
[lib]
test = true

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(loom)', 'cfg(franken_node_inline_tests)'] }
""",
                encoding="utf-8",
            )
            lib_rs.write_text(
                "#![forbid(unsafe_code)]\n"
                "#![cfg(any(not(test), franken_node_inline_tests))]\n",
                encoding="utf-8",
            )

            result = preflight(cargo_toml, lib_rs)
            self.assertTrue(result["passed"])
            self.assertEqual(result["issues"], [])

    def test_preflight_rejects_hard_disabled_test_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cargo_toml = root / "Cargo.toml"
            lib_rs = root / "lib.rs"
            cargo_toml.write_text(
                """
[lib]
test = true

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(franken_node_inline_tests)'] }
""",
                encoding="utf-8",
            )
            lib_rs.write_text(
                "#![forbid(unsafe_code)]\n#![cfg(not(test))]\n",
                encoding="utf-8",
            )

            result = preflight(cargo_toml, lib_rs)
            self.assertFalse(result["passed"])
            self.assertIn("lib_rs_override_gate", result["issues"])

    def test_preflight_requires_readme_honesty_when_readme_supplied(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cargo_toml = root / "Cargo.toml"
            lib_rs = root / "lib.rs"
            readme = root / "README.md"
            cargo_toml.write_text(
                """
[lib]
test = true

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(loom)', 'cfg(franken_node_inline_tests)'] }
""",
                encoding="utf-8",
            )
            lib_rs.write_text(
                "#![forbid(unsafe_code)]\n"
                "#![cfg(any(not(test), franken_node_inline_tests))]\n",
                encoding="utf-8",
            )
            readme.write_text("21,000 inline tests run on every cargo test\n", encoding="utf-8")
            result = preflight(cargo_toml, lib_rs, readme=readme)
            self.assertFalse(result["passed"])
            self.assertIn("readme_documents_inline_lane_compiled_out", result["issues"])

    def test_repo_readme_documents_inline_lane_compiled_out(self) -> None:
        self.assertTrue(readme_documents_inline_lane_compiled_out(ROOT / "README.md"))

    def test_main_runs_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cargo_toml = root / "Cargo.toml"
            lib_rs = root / "lib.rs"
            cargo_toml.write_text(
                """
[lib]
test = true

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(franken_node_inline_tests)'] }
""",
                encoding="utf-8",
            )
            lib_rs.write_text(
                "#![cfg(any(not(test), franken_node_inline_tests))]\n",
                encoding="utf-8",
            )
            readme = root / "README.md"
            readme.write_text(
                "inline tests are compiled out of a default `cargo test` "
                "behind franken_node_inline_tests\n",
                encoding="utf-8",
            )

            self.assertEqual(
                main(
                    [
                        "--preflight",
                        "--cargo-toml",
                        str(cargo_toml),
                        "--lib-rs",
                        str(lib_rs),
                        "--readme",
                        str(readme),
                    ]
                ),
                0,
            )


class InlineLibShardPlanTest(unittest.TestCase):
    def test_inline_gate_rejects_an_unpinned_or_malformed_worker_channel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for value in ('"nightly"', '"stable"', '"nightly-2026"', '""', '42'):
                with self.subTest(channel=value):
                    (root / "rust-toolchain.toml").write_text(
                        f"[toolchain]\nchannel = {value}\n", encoding="utf-8"
                    )
                    with self.assertRaises(ValueError):
                        inline_module_command(root, "connector::")

    def test_module_gate_requires_named_passes_and_a_matching_summary(self) -> None:
        modules = ("connector::health_gate", "connector::rollout_state")
        health = "test connector::health_gate::tests::all_pass_gate_passes ... ok\n"
        rollout = "test connector::rollout_state::tests::new_state_has_version_1 ... ok\n"
        summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 200 filtered out\n"

        def evaluate_rows(output: str, code: int = 0) -> str:
            run = subprocess.CompletedProcess(["cargo", "test"], code, "", output)
            return libtest_result("HEALTH-TESTS", run, modules=modules)["status"]

        self.assertEqual(evaluate_rows(health + rollout + summary), "PASS")
        self.assertEqual(
            evaluate_rows(
                "\x1b[32m" + health.rstrip() + "\x1b[0m\n"
                + rollout.replace(" ...", " - should panic ...")
                + "test connector::health_gate::tests::manual ... ignored, requires hardware\n"
                + summary.strip().replace("0 ignored", "1 ignored") + "; finished in 0.02s\n"
            ),
            "PASS",
        )
        self.assertEqual(evaluate_rows(health + rollout + summary, 1), "FAIL")
        for output in (
            "",
            summary,
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 202 filtered out",
            health + rollout.replace("rollout_state", "rollout_state_other") + summary,
            health + rollout.replace("... ok", "... ignored") + summary.replace("2 passed", "1 passed"),
            health + rollout + summary.replace("2 passed", "3 passed"),
            health + rollout + summary + summary,
            health + rollout + "test connector::health_gate::tests::other ... FAILED\n" + summary,
            health.replace("... ok", "... FAILED") + health + rollout + summary,
            health + health + rollout + summary,
            health + "test connector::rollout_state:: ... ok\n" + summary,
            health + rollout + summary.replace("0 ignored", "1 ignored"),
            health + rollout + summary.split("0 ignored")[0],
            health + rollout + summary.strip() + " corrupt",
        ):
            with self.subTest(output=output):
                self.assertEqual(evaluate_rows(output), "FAIL")

    def test_shard_plan_groups_by_prefix_and_preserves_rch_command_shape(self) -> None:
        plan = build_shard_plan(
            SHARD_LIST_OUTPUT,
            max_tests_per_shard=2,
            timeout_seconds=900,
        )

        self.assertEqual(plan["schema_version"], "franken-node/inline-lib-test-shard-plan/v1")
        self.assertEqual(plan["total_tests"], 4)
        self.assertEqual(plan["total_shards"], 2)
        self.assertEqual(plan["timeout_seconds"], 900)
        shard = plan["shards"][0]
        self.assertEqual(shard["test_count"], 2)
        self.assertFalse(shard["exact"])
        self.assertEqual(shard["timeout_seconds"], 900)
        self.assertEqual(
            shard["command"][:14],
            [
                "rch",
                "exec",
                "--require-remote",
                "--",
                "env",
                "CARGO_INCREMENTAL=0",
                "RUSTFLAGS=--cfg franken_node_inline_tests",
                "cargo",
                "test",
                "--locked",
                "-p",
                "frankenengine-node",
                "--lib",
                "--features",
            ],
        )
        self.assertIn("extended-surfaces,test-support", shard["command"])

    def test_singleton_shard_uses_exact_filter(self) -> None:
        plan = build_shard_plan(LIST_OUTPUT, max_tests_per_shard=1, rch_bin="/bin/rch")
        shard = plan["shards"][0]

        self.assertTrue(shard["exact"])
        self.assertEqual(shard["command"][0], "/bin/rch")
        self.assertEqual(shard["command"][-2:], ["--", "--exact"])

    def test_direct_cargo_mode_omits_rch_wrapper_for_hosted_ci(self) -> None:
        plan = build_shard_plan(SHARD_LIST_OUTPUT, max_tests_per_shard=2, use_rch=False)
        shard = plan["shards"][0]

        self.assertEqual(
            shard["command"][:5],
            [
                "env",
                "CARGO_INCREMENTAL=0",
                "RUSTFLAGS=--cfg franken_node_inline_tests",
                "cargo",
                "test",
            ],
        )

    def test_ambiguous_root_prefix_uses_multi_target_exact_filter(self) -> None:
        colliding_list = """
tests::push_bounded_evicts_oldest: test
tests::push_bounded_zero_cap_clears: test
security::threshold_sig::tests::accepts_quorum: test
security::threshold_sig::tests::rejects_duplicate: test

4 tests, 0 benchmarks
"""
        plan = build_shard_plan(colliding_list, max_tests_per_shard=2)
        self.assertEqual(plan["total_shards"], 2)
        by_filter = {s["test_filter"]: s for s in plan["shards"]}
        root_shard = by_filter["tests"]
        self.assertTrue(root_shard["exact"])
        self.assertEqual(
            root_shard["command"][-4:],
            [
                "--",
                "--exact",
                "tests::push_bounded_evicts_oldest",
                "tests::push_bounded_zero_cap_clears",
            ],
        )
        sec_shard = by_filter["security::threshold_sig::tests"]
        self.assertFalse(sec_shard["exact"])

    def test_oversized_leaf_module_chunks_into_multi_target_exact_shards(self) -> None:
        oversized_leaf = "\n".join(
            f"ops::engine_dispatcher::tests::case_{idx}: test" for idx in range(5)
        )
        plan = build_shard_plan(oversized_leaf, max_tests_per_shard=2)
        self.assertEqual(plan["total_shards"], 3)
        self.assertEqual([s["test_count"] for s in plan["shards"]], [2, 2, 1])
        self.assertTrue(all(s["exact"] for s in plan["shards"]))
        self.assertEqual(
            plan["shards"][0]["command"][-4:],
            [
                "--",
                "--exact",
                "ops::engine_dispatcher::tests::case_0",
                "ops::engine_dispatcher::tests::case_1",
            ],
        )


class InlineLibShardReceiptTest(unittest.TestCase):
    def test_recorded_rch_report_cannot_cover_new_tests_or_inconsistent_results(self) -> None:
        log = (ROOT / "artifacts/section_10_14/bd-12n3/rch_cargo_test_idempotency_key_derivation.log")
        captured = log.read_text(encoding="utf-8")
        names = [
            "separator_collision_inputs_do_not_alias_after_derivation_fix",
            "payload_hash_and_fingerprint_use_length_prefixed_hash_inputs",
            "derivation_enforces_domain_and_epoch_separation",
            "registry_rejection_happens_before_derivation",
            "published_idempotency_vectors_match_derivation",
            "collision_check_10k_is_clean",
        ]

        def replay(output, targets=names):
            return shard_evidence(targets, subprocess.CompletedProcess(["cargo", "test"], 0, output, ""))

        self.assertTrue(replay(captured)["passed"])
        later = "malformed_computation_name_audit_output_sanitizes_control_chars"
        self.assertIn(f"fn {later}(", (ROOT / "tests/conformance/idempotency_key_derivation.rs").read_text())
        old = replay(captured, [*names, later])
        self.assertFalse(old["passed"])
        self.assertEqual(old["libtest"]["missing_tests"], [later])
        row = f"test {names[-1]} ... ok"
        for label, output in {
            "zero": "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out",
            "partial": captured.replace(row, "").replace("6 passed", "5 passed"),
            "substitution": captured.replace(row, f"test {later} ... ok"),
            "duplicate": captured + "\n" + row,
            "conflict": captured.replace(row, f"test {names[-1]} ... FAILED"),
            "counts": captured.replace("6 passed", "7 passed"),
            "truncated": captured.partition("test result:")[0],
            "multiple": captured + "\n" + captured,
            "all ignored": captured.replace("... ok", "... ignored").replace(
                "6 passed; 0 failed; 0 ignored", "0 passed; 0 failed; 6 ignored"
            ),
        }.items():
            with self.subTest(label=label):
                result = replay(output)
                self.assertFalse(result["passed"])
                self.assertEqual(result["outcome_class"], "incomplete_evidence")

    def test_empty_selection_and_short_discovery_never_launch_a_shard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for listing in (ZERO_OUTPUT, LIST_OUTPUT, LIST_OUTPUT + LIST_OUTPUT):
                path = root / "tests.list"
                path.write_text(listing, encoding="utf-8")
                rc = main([str(path), "--run-shards", "--min-tests", "3", "--shard-budget", "1",
                           "--rch-bin", str(root / "absent-rch"),
                           "--output-dir", str(root), "--receipt-jsonl", str(root / "out.jsonl")])
                self.assertEqual(rc, 1)
                self.assertFalse((root / "out.jsonl").exists())
            for listing in (ZERO_OUTPUT, LIST_OUTPUT + LIST_OUTPUT):
                plan = build_shard_plan(listing, max_tests_per_shard=1)
                rc, reports = run_shards(plan, root / "out.jsonl", root, False, False,
                                          lambda *_: self.fail("no valid selection"))
                self.assertEqual((rc, reports), (1, []))

    def test_fail_fast_and_partial_resume_cannot_count_historical_shards(self) -> None:
        plan = build_shard_plan(LIST_OUTPUT, max_tests_per_shard=1)
        plan["workspace_revision"] = hashlib.sha256(LIST_OUTPUT.encode()).hexdigest()
        names = [shard["target_set"][0] for shard in plan["shards"]]
        # Feed one captured-style report per exact filter, then interrupt
        # the same plan after the first command returns without any rows.
        completed = {
            "runtime::lane_scheduler::tests::control_lane_preempts_background":
                "test runtime::lane_scheduler::tests::control_lane_preempts_background ... ok\n",
            "security::threshold_sig::tests::rejects_duplicate_signer":
                "test security::threshold_sig::tests::rejects_duplicate_signer ... ok\n",
        }
        calls = []

        def runner(cmd, timeout):
            calls.append(cmd[-3])
            output = completed[cmd[-3]]
            if output:
                output += "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n"
            return subprocess.CompletedProcess(cmd, 0, "", output)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            path = root / "results.jsonl"
            self.assertEqual(run_shards(plan, path, root, False, True, runner)[0], 0)
            first = completed[names[0]]
            completed[names[0]] = ""
            rc, reports = run_shards(plan, path, root, False, True, runner)
            self.assertEqual(rc, 1)
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["exit_code"], 0)
            self.assertFalse(reports[0]["passed"])
            self.assertEqual(summarize_shard_execution(plan, reports, rc)["executed_tests"], 0)
            completed[names[0]] = first
            calls.clear()
            rc, reports = run_shards(plan, path, root, True, True, runner)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, names[:1])
            self.assertEqual(summarize_shard_execution(plan, reports, rc)["executed_tests"], 2)
            subset = select_bounded_shards(plan, 1)
            rc, reports = run_shards(subset, path, root, True, True, runner)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, names[:1])
            self.assertEqual(summarize_shard_execution(subset, reports, rc)["executed_tests"], 1)

    def test_run_shards_writes_receipts_and_output_files(self) -> None:
        plan = build_shard_plan(LIST_OUTPUT, max_tests_per_shard=1)
        calls: list[list[str]] = []

        def runner(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
            calls.append(command)
            self.assertEqual(timeout_seconds, 1800)
            test_name = command[-3]
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=(
                    f"running 1 test\ntest {test_name} ... ok\n"
                    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n"
                ),
                stderr="",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rc, reports = run_shards(
                plan,
                receipt_jsonl=root / "receipts.jsonl",
                output_dir=root / "shards",
                resume=False,
                fail_fast=False,
                runner=runner,
            )
            receipts = [
                json.loads(line)
                for line in (root / "receipts.jsonl").read_text(encoding="utf-8").splitlines()
            ]

            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 2)
            self.assertEqual(len(receipts), 2)
            self.assertEqual(reports, receipts)
            self.assertEqual(receipts[0]["schema_version"], SCHEMA_SHARD_RECEIPT)
            self.assertTrue(receipts[0]["passed"])
            self.assertEqual(receipts[0]["outcome_class"], "passed")
            self.assertTrue(Path(receipts[0]["stdout_path"]).exists())

    def test_run_shards_classifies_rch_storage_pressure_and_stops(self) -> None:
        plan = build_shard_plan(LIST_OUTPUT, max_tests_per_shard=2)

        def runner(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                command,
                101,
                stdout="",
                stderr="failed to unpack crate: No space left on device (os error 28)",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rc, _ = run_shards(
                plan,
                receipt_jsonl=root / "receipts.jsonl",
                output_dir=root / "shards",
                resume=False,
                fail_fast=False,
                runner=runner,
            )
            receipt = json.loads((root / "receipts.jsonl").read_text(encoding="utf-8"))

            self.assertEqual(rc, 1)
            self.assertEqual(receipt["outcome_class"], "rch_infra_failure")
            self.assertIn("No space left on device", receipt["stderr_summary"])

    def test_run_shards_records_timeout_receipt(self) -> None:
        plan = build_shard_plan(LIST_OUTPUT, max_tests_per_shard=2, timeout_seconds=3)

        def runner(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
            self.assertEqual(timeout_seconds, 3)
            raise subprocess.TimeoutExpired(command, timeout_seconds, output="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rc, _ = run_shards(
                plan,
                receipt_jsonl=root / "receipts.jsonl",
                output_dir=root / "shards",
                resume=False,
                fail_fast=False,
                runner=runner,
            )
            receipt = json.loads((root / "receipts.jsonl").read_text(encoding="utf-8"))

            self.assertEqual(rc, 1)
            self.assertEqual(receipt["exit_code"], 124)
            self.assertEqual(receipt["outcome_class"], "timeout")
            self.assertEqual(receipt["timeout_seconds"], 3)
            self.assertIn("timed out", receipt["stderr_summary"])

    def test_resume_requires_the_latest_verified_shard_and_actual_transcripts(self) -> None:
        plan = build_shard_plan(LIST_OUTPUT, max_tests_per_shard=2)
        plan["workspace_revision"] = hashlib.sha256(LIST_OUTPUT.encode()).hexdigest()
        calls = 0

        def runner(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
            nonlocal calls
            calls += 1
            return subprocess.CompletedProcess(command, 0, stdout=INLINE_OUTPUT, stderr="")

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shard = plan["shards"][0]
            (root / "receipts.jsonl").write_text(
                json.dumps(
                    {
                        "shard_id": shard["shard_id"],
                        "target_hash": shard["target_hash"],
                        "passed": True,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            def resume():
                rc, receipts = run_shards(
                    plan, root / "receipts.jsonl", root / "shards", True, False, runner
                )
                self.assertEqual(rc, 0)
                self.assertEqual(len(receipts), 1)
                summary = summarize_shard_execution(plan, receipts, rc)
                self.assertEqual(summary["executed_tests"], 2)
                return receipts[0]

            genuine = resume()
            self.assertEqual(calls, 1, "a naked pass flag must rerun")
            self.assertEqual(resume(), genuine)
            self.assertEqual(calls, 1, "the validated result must be reused")
            with Path(genuine["stdout_path"]).open("a", encoding="utf-8") as log:
                log.write("late output\n")
            next_attempt = resume()
            self.assertEqual(calls, 2)
            self.assertNotEqual(next_attempt["stdout_path"], genuine["stdout_path"])
            self.assertTrue(Path(genuine["stdout_path"]).read_text().endswith("late output\n"))
            for expected, field, replacement in [
                (3, "receipt_sha256", "sha256:" + "0" * 64),
                (4, "exit_code", 1),
                (5, "command", ["cargo", "test", "--lib"]),
                (6, "observed_results", {"unrelated": "ok"}),
                (7, "target_set", ["unrelated"]),
                (8, "plan_id", "other-plan"),
                (9, "exit_code", False),
            ]:
                with self.subTest(field=field):
                    tampered = {**next_attempt, field: replacement}
                    if field != "receipt_sha256":
                        tampered["receipt_sha256"] = compute_receipt_sha256(tampered)
                    with (root / "receipts.jsonl").open("a", encoding="utf-8") as log:
                        log.write(json.dumps(tampered) + "\n")
                    next_attempt = resume()
                    self.assertEqual(calls, expected)

            plan["workspace_revision"] = hashlib.sha256(NOISE_OUTPUT.encode()).hexdigest()
            resume()
            self.assertEqual(calls, 10)
            plan["workspace_revision"] = None
            resume()
            resume()
            self.assertEqual(calls, 12)

    def test_classify_outcome_distinguishes_compile_and_infra_failures(self) -> None:
        self.assertEqual(classify_outcome(0, "", ""), "passed")
        self.assertEqual(classify_outcome(124, "", "command timed out"), "timeout")
        self.assertEqual(
            classify_outcome(101, "", "error: could not compile `frankenengine-node`"),
            "compile_failure",
        )
        self.assertEqual(
            classify_outcome(101, "", "No space left on device (os error 28)"),
            "rch_infra_failure",
        )

    def test_bin_target_plan_and_live_repo_preflight_enforce_main_rs(self) -> None:
        live = preflight(
            ROOT / "crates/franken-node/Cargo.toml",
            ROOT / "crates/franken-node/src/lib.rs",
            readme=ROOT / "README.md",
            main_rs=ROOT / "crates/franken-node/src/main.rs",
        )
        self.assertTrue(live["passed"], live["issues"])
        self.assertTrue(live["checks"]["cargo_bin_test_true"])
        self.assertTrue(live["checks"]["main_rs_override_gate"])

        bin_plan = build_shard_plan(
            LIST_OUTPUT,
            max_tests_per_shard=2,
            target_kind="bin",
            bin_name="franken-node",
            features="extended-surfaces,asupersync-transport,test-support",
        )
        self.assertEqual(bin_plan["target_kind"], "bin")
        self.assertEqual(bin_plan["target_name"], "franken-node")
        self.assertIn("--bin", bin_plan["shards"][0]["command"])
        self.assertIn("franken-node", bin_plan["shards"][0]["command"])
        self.assertTrue(live["checks"]["no_nested_inner_tests"])

    def test_preflight_detects_nested_inner_tests_and_ignores_literals_and_macros(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cargo_toml = root / "Cargo.toml"
            src_dir = root / "src"
            src_dir.mkdir()
            lib_rs = src_dir / "lib.rs"
            cargo_toml.write_text(
                """
[lib]
test = true

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(franken_node_inline_tests)'] }
""",
                encoding="utf-8",
            )
            lib_rs.write_text(
                "#![cfg(any(not(test), franken_node_inline_tests))]\n"
                'const DOC: &str = "#[test] fn ignored_in_string() {}";\n'
                "macro_rules! gen_test { () => { #[test] fn ok_in_macro() {} }; }\n",
                encoding="utf-8",
            )
            clean = preflight(cargo_toml, lib_rs)
            self.assertTrue(clean["passed"], clean["issues"])
            self.assertEqual(clean["nested_inner_tests"], [])

            nested = src_dir / "nested.rs"
            nested.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn outer() {\n"
                "        #[test]\n        fn trapped_inner() {}\n"
                "    }\n}\n",
                encoding="utf-8",
            )
            bad = preflight(cargo_toml, lib_rs)
            self.assertFalse(bad["passed"])
            self.assertIn("no_nested_inner_tests", bad["issues"])
            self.assertEqual(len(bad["nested_inner_tests"]), 1)
            self.assertIn("nested.rs:5", bad["nested_inner_tests"][0])

            other = src_dir / "spans.rs"
            other.write_text(
                "pub fn /* split */ r#outer<'a>(label: &'a str) {\n"
                '    let raw = br##" // }\n#[test]\n"##;\n'
                '    let msg = cr#"#[test] }"#;\n'
                "    let _ = ('\\u{7d}', b'}', '\\'', '\"');\n"
                '    let s = "\\" }\\\n#[test]";\n'
                '    /* } /* fn foo() { */ \n#[test] */\n'
                '    macro_rules! wrap { () => {{ #[test] fn hidden() {} }}; }\n'
                '    // } #[test]\n'
                '    #[tokio::test]\n'
                '    async fn one() {}\n'
                '    if true { # [ test ] fn two() {} }\n'
                '}\n'
                '#[test] fn outside() {}\n',
                encoding="utf-8",
            )
            findings = preflight(cargo_toml, lib_rs)["nested_inner_tests"]
            self.assertEqual(findings, [f"{nested}:5", f"{other}:13", f"{other}:15"])

    def test_run_shards_collects_observed_results_from_stderr_stream(self) -> None:
        plan = build_shard_plan(
            LIST_OUTPUT + "\nperf::timing::tests::manual_timing_probe: test\n",
            max_tests_per_shard=3,
        )

        def runner(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="",
                stderr=(
                    "running 3 tests\n"
                    "test security::threshold_sig::tests::rejects_duplicate_signer - should panic ... ok\n"
                    "test runtime::lane_scheduler::tests::control_lane_preempts_background ... ok\n"
                    "test perf::timing::tests::manual_timing_probe ... ignored, manual benchmark\n"
                    "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 50 filtered out\n"
                ),
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rc, reports = run_shards(
                plan,
                receipt_jsonl=root / "receipts.jsonl",
                output_dir=root / "shards",
                resume=False,
                fail_fast=False,
                runner=runner,
            )
            receipt = json.loads((root / "receipts.jsonl").read_text(encoding="utf-8"))
            self.assertEqual(rc, 0)
            self.assertEqual(len(receipt["observed_results"]), 3)
            self.assertEqual(
                receipt["observed_results"]["perf::timing::tests::manual_timing_probe"],
                "ignored",
            )
            self.assertEqual(receipt["passed_count"], 2)
            self.assertEqual(receipt["failed_count"], 0)
            self.assertEqual(receipt["ignored_count"], 1)
            summary = summarize_shard_execution(plan, reports, rc)
            self.assertEqual(summary["executed_tests"], 2)
            self.assertEqual(summary["ignored_tests"], 1)
            self.assertTrue(verify_receipt_sha256(receipt))

    def test_select_bounded_shards_prioritizes_changed_modules_and_rotates(self) -> None:
        multi_list = "\n".join(
            [
                "api::routes::tests::a1: test",
                "connector::saga::tests::c1: test",
                "runtime::lane_scheduler::tests::r1: test",
                "security::remote_cap::tests::s1: test",
                "storage::models::tests::st1: test",
                "vef::proof::tests::v1: test",
            ]
        )
        full_plan = build_shard_plan(multi_list, max_tests_per_shard=1, use_rch=False)
        self.assertEqual(full_plan["total_shards"], 6)

        selected_a = select_bounded_shards(
            full_plan,
            shard_budget=2,
            rotation_key="commit-aaa",
            changed_files=["crates/franken-node/src/security/remote_cap.rs"],
        )
        self.assertEqual(selected_a["total_shards"], 2)
        self.assertEqual(selected_a["full_total_shards"], 6)
        self.assertEqual(selected_a["matched_changed_shards"], 1)
        flat_targets = [t for s in selected_a["shards"] for t in s["target_set"]]
        self.assertIn("security::remote_cap::tests::s1", flat_targets)

        # Sweeping distinct rotation keys covers every shard.
        covered: set[str] = set()
        for idx in range(24):
            sub = select_bounded_shards(
                full_plan,
                shard_budget=2,
                rotation_key=f"sha-{idx}",
                changed_files=[],
            )
            for s in sub["shards"]:
                covered.update(s["target_set"])
        self.assertEqual(len(covered), 6)

    def test_seeded_broken_shard_fails_closed_with_tamper_evident_receipt(self) -> None:
        plan = build_shard_plan(SHARD_LIST_OUTPUT, max_tests_per_shard=2, use_rch=False)

        def broken_runner(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                command,
                101,
                stdout=(
                    "running 2 tests\n"
                    "test runtime::lane_scheduler::tests::background_yields_to_realtime ... ok\n"
                    "test runtime::lane_scheduler::tests::control_lane_preempts_background ... FAILED\n"
                    "test result: FAILED. 1 passed; 1 failed; 0 ignored\n"
                ),
                stderr="",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            receipt_jsonl = root / "receipts.jsonl"
            rc, reports = run_shards(
                plan,
                receipt_jsonl=receipt_jsonl,
                output_dir=root / "shards",
                resume=False,
                fail_fast=True,
                runner=broken_runner,
            )
            self.assertEqual(rc, 1)
            lines = receipt_jsonl.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertFalse(rec["passed"])
            self.assertEqual(rec["outcome_class"], "test_failure")
            self.assertEqual(rec["passed_count"], 1)
            self.assertEqual(rec["failed_count"], 1)
            self.assertTrue(verify_receipt_sha256(rec))
            rec["passed"] = True
            self.assertFalse(verify_receipt_sha256(rec))

            summary = summarize_shard_execution(plan, reports, rc)
            self.assertEqual(summary["exit_code"], 1)
            self.assertEqual(summary["failed_tests"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
