"""Unit tests for scripts/emit_migration_throughput_delta.py (live emitter)."""

from __future__ import annotations

import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "emit_migration_throughput_delta.py"
GATE_SCRIPT = ROOT / "scripts" / "check_migration_velocity_gate.py"


class ScriptNamespace:
    def __init__(self, script_globals: dict[str, object]) -> None:
        object.__setattr__(self, "_script_globals", script_globals)

    def __getattr__(self, name: str) -> object:
        return self._script_globals[name]


mod = ScriptNamespace(runpy.run_path(str(SCRIPT)))
gate = ScriptNamespace(runpy.run_path(str(GATE_SCRIPT)))


class CohortRegistryTests(unittest.TestCase):
    def test_exactly_one_holdout(self) -> None:
        holdouts = [f for f in mod.FIXTURES if f["role"] == "holdout"]
        assert len(holdouts) == 1

    def test_no_constructed_ids_in_registry(self) -> None:
        for fixture in mod.FIXTURES:
            assert fixture["fixture_id"] not in mod.CONSTRUCTED_COHORT_IDS

    def test_all_fixture_dirs_exist_with_manifests(self) -> None:
        for fixture in mod.FIXTURES:
            path = ROOT / fixture["rel"]
            assert (path / "package.json").is_file(), fixture["rel"]

    def test_baseline_scripts_exist(self) -> None:
        for name in ("baseline_audit.cjs", "baseline_rewrite.cjs", "baseline_validate.cjs"):
            assert (ROOT / "scripts" / "migration_baseline" / name).is_file()


class RewriteEquivalenceTests(unittest.TestCase):
    def test_reference_preserves_commonjs_and_qualifies_builtin_specifiers(self) -> None:
        runtime = shutil.which("node") or shutil.which("bun")
        self.assertIsNotNone(runtime, "reference codemods require Node or Bun")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "main.js"
            source.write_text(
                'const Handler = require("events").EventEmitter;\n'
                'const local = require("./events");\nmodule.exports = { Handler };\n'
            )
            module = root / "read.mjs"
            module.write_text('import { join } from "path";\n')
            manifest = root / "package.json"
            manifest.write_text(json.dumps({"scripts": {
                "start": "NODE_ENV=dev node main.js && bun read.mjs",
                "keep": "NODE_OPTIONS=--trace-warnings node main.js",
                "missing": "node absent.js",
            }}))
            command = [runtime, str(mod.BASELINE_DIR / "baseline_rewrite.cjs"), tmp]
            subprocess.run(command, check=True, capture_output=True)
            assert source.read_text() == (
                'const Handler = require("node:events").EventEmitter;\n'
                'const local = require("./events");\nmodule.exports = { Handler };\n'
            )
            assert module.read_text() == 'import { join } from "node:path";\n'
            scripts = json.loads(manifest.read_text())["scripts"]
            assert scripts["keep"] == "NODE_OPTIONS=--trace-warnings node main.js"
            assert scripts["missing"] == "node absent.js"
            assert scripts["start"] == (
                "NODE_ENV=dev franken-node run --console-only main.js && "
                "franken-node run --console-only read.mjs"
            )
            assert json.loads(subprocess.check_output(command))["rewritten"] == 0

    def test_unknown_files_and_exit_mismatches_refuse_a_pair(self) -> None:
        fixture = {"fixture_id": "project", "expected_validate": "fail_risky_script"}
        expected = [0, 0, 1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text("console.log(1)")
            original = mod.rewrite_tree_digest(root, tool=False)
            (root / ".migrate-backup").mkdir()
            assert mod.rewrite_tree_digest(root, tool=True) == original
            (root / ".rewrite-stage-leftover").write_text("scratch")
            changed = mod.rewrite_tree_digest(root, tool=True)
            with self.assertRaisesRegex(ValueError, "trees differ"):
                mod.verify_rewrite_pair(fixture, expected, expected, original, changed)
            for exits in ([0, 1, 1], [0, 0, 0], [False, False, True]):
                with self.assertRaisesRegex(ValueError, "expected"):
                    mod.verify_rewrite_pair(fixture, exits, expected, original, original)


class MathTests(unittest.TestCase):
    def test_median_rules(self) -> None:
        assert mod.median_int([5, 1, 3]) == 3
        assert mod.median_int([4, 1, 3, 2]) == 2
        with self.assertRaises(ValueError):
            mod.median_int([])

    def test_ratio_bp_rounding_and_guards(self) -> None:
        assert mod.ratio_bp(30_000, 10_000) == 30_000
        assert mod.ratio_bp(1, 3) == 3_333
        with self.assertRaises(ValueError):
            mod.ratio_bp(0, 0)

    def test_splitmix64_reference_vector(self) -> None:
        state, out = mod.splitmix64(0)
        assert state == 0x9E3779B97F4A7C15
        assert out == 0xE220A8397B1DCDAF

    def test_bootstrap_degenerate_and_deterministic(self) -> None:
        ci = mod.bootstrap_ci_bp([(100, 350)] * 5, 2000, 42)
        assert ci["ci95_low_bp"] == 35_000 == ci["ci95_high_bp"]
        pairs = [(100, 350), (110, 330), (90, 400), (105, 360), (95, 340)]
        assert mod.bootstrap_ci_bp(pairs, 4000, 7) == mod.bootstrap_ci_bp(pairs, 4000, 7)


class CrossImplementationAgreementTests(unittest.TestCase):
    """Verify the gate and emitter against the same inputs and known results."""

    def test_central_95_percent_uses_two_and_a_half_percent_tails(self) -> None:
        # With seed 7 the sorted median order statistics at indices 100
        # and 3899 are 2 and 8. Trimming 5% per tail instead gives 3 and 7.
        triples = [(10, 10 * i, 100 * i) for i in range(1, 10)]
        for bootstrap in (mod.bootstrap_ci_bp, gate._bootstrap_ci_bp):
            ci = bootstrap([row[:2] for row in triples], 4000, 7)
            assert (ci["ci95_low_bp"], ci["ci95_high_bp"]) == (20_000, 80_000)
            # Only one of the 4,000 draws has a nonzero median denominator.
            sparse = bootstrap([(0, 10)] * 8 + [(1, 20)], 4000, 7)
            assert (sparse["ci95_low_bp"], sparse["ci95_high_bp"]) == (200_000, 200_000)
            with self.assertRaises(ValueError):
                bootstrap([(0, 10)], 40, 7)
        for bootstrap in (mod.paired_project_bootstrap_ci_bp, gate._paired_project_bootstrap_ci_bp):
            ci = bootstrap(triples, 4000, 7)
            assert (ci["ratio_ci95_low_bp"], ci["ratio_ci95_high_bp"]) == (20_000, 80_000)
            assert (ci["confidence_delta_ci95_low_bp"], ci["confidence_delta_ci95_high_bp"]) == (200, 800)

    def test_medians_agree(self) -> None:
        samples = [43, 28, 32, 41, 37, 29, 55]
        assert mod.median_int(samples) == gate._median_int(samples)

    def test_ratio_agrees(self) -> None:
        for numerator, denominator in ((76, 43), (74, 28), (75_000, 21_333), (5, 15_000)):
            assert mod.ratio_bp(numerator, denominator) == gate._ratio_bp(numerator, denominator)

    def test_splitmix_stream_agrees(self) -> None:
        state_a, state_b = 1, 1
        for _ in range(1000):
            state_a, out_a = mod.splitmix64(state_a)
            state_b, out_b = gate._splitmix64(state_b)
            assert out_a == out_b

    def test_bootstrap_and_corpus_digest_agree(self) -> None:
        pairs = [(i * 7 % 53 + 20, i * 11 % 97 + 60) for i in range(12)]
        assert mod.bootstrap_ci_bp(pairs, 3000, 99) == gate._bootstrap_ci_bp(pairs, 3000, 99)
        corpus_pairs = [("fixture-a", "sha256:aa"), ("fixture-b", "sha256:bb")]
        assert mod.corpus_digest(corpus_pairs) == gate._corpus_digest(corpus_pairs)

    def test_signature_domains_match_gate_constants(self) -> None:
        assert mod.MIGTP_SIGNATURE_DOMAIN == gate.MIGTP_SIGNATURE_DOMAIN
        assert mod.MIGTP_EVIDENCE_DOMAIN == gate.MIGTP_EVIDENCE_DOMAIN
        assert mod.MIGTP_CORPUS_DOMAIN == gate.MIGTP_CORPUS_DOMAIN
        assert mod.MIGTP_SEED_PREIMAGE == gate.MIGTP_SEED_PREIMAGE

    def test_harness_public_key_matches_gate_derivation(self) -> None:
        assert mod.harness_public_hex() == gate._harness_keys()[1]

    def test_canned_row_metamorphic_guard(self) -> None:
        # Doubling every timing must double medians while preserving the bp
        # ratio; a canned row would violate the doubling half.
        varied_tool = [100, 110, 90]
        varied_base = [350, 330, 400]
        doubled_ratio = mod.ratio_bp(
            mod.median_int([value * 2 for value in varied_base]),
            mod.median_int([value * 2 for value in varied_tool]),
        )
        original_ratio = mod.ratio_bp(mod.median_int(varied_base), mod.median_int(varied_tool))
        assert doubled_ratio == original_ratio
        assert mod.median_int([value * 2 for value in varied_tool]) == 2 * mod.median_int(varied_tool)


class CliTests(unittest.TestCase):
    def test_self_test_exit_zero(self) -> None:
        import subprocess
        import sys

        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert completed.returncode == 0, completed.stderr


class PairedSafeProductionStudyTests(unittest.TestCase):
    """Unit tests for bd-reality-20260923-26n9r.66 aggregation, paired
    project resampling, censoring, confidence, end-states, and privacy."""

    def _make_arm(
        self,
        arm: str,
        *,
        total_ms: int,
        deployment_activated: bool = True,
        rollout_forced: bool = False,
        fail_stage: str | None = None,
        fail_status: str = "refused",
        drop_confidence: bool = False,
    ) -> dict:
        stages = {}
        for s in mod.MIGSP_STAGES:
            if arm == "baseline" and s in ("lockstep_admission", "rollout"):
                stages[s] = {"status": "not_applicable", "duration_ms": 0, "exit_codes": []}
            else:
                stages[s] = {"status": "passed", "duration_ms": 10, "exit_codes": [0]}
        used = sum(v["duration_ms"] for v in stages.values())
        stages["audit_rewrite"]["duration_ms"] += max(0, total_ms - used)
        refusal_count = 0
        timeout_count = 0
        failed_transitions = []
        if fail_stage is not None:
            stages[fail_stage]["status"] = fail_status
            if fail_status == "refused":
                refusal_count = 1
            elif fail_status == "timed_out":
                timeout_count = 1
            failed_transitions.append({"stage": fail_stage, "reason": fail_status})
        obs = sum(v["duration_ms"] for v in stages.values())
        conf = (
            None
            if drop_confidence
            else mod.compute_arm_confidence_bp(stages, rollout_forced=rollout_forced)
        )
        end_state = mod.determine_end_state_reached(
            stages,
            arm=arm,
            rollout_forced=rollout_forced,
            deployment_activated=deployment_activated,
        )
        return {
            "arm": arm,
            "stages": stages,
            "observed_total_ms": obs,
            "end_state_reached": end_state,
            "rollout_forced": rollout_forced,
            "deployment_activated": deployment_activated,
            "confidence": conf,
            "failed_transitions": failed_transitions,
            "operator_effort": {
                "operator_steps": 7 if arm == "tooled" else 10,
                "manual_interventions": 0 if arm == "tooled" else 4,
                "refusal_count": refusal_count,
                "timeout_count": timeout_count,
                "failed_transition_count": len(failed_transitions),
            },
        }

    def _build_pairs(self, specs: list[dict], order_seed: int = 2026121301) -> tuple[list[dict], dict]:
        meta = [{"fixture_id": s["id"], "role": s["role"]} for s in specs]
        predecl = mod.build_study_predeclaration(
            projects=meta,
            target_end_state=specs[0].get("target_end_state", "actual_deployment"),
            order_seed=order_seed,
            bootstrap_resamples=1000,
            bootstrap_seed=20261213,
            stage_timeout_ms=60_000,
            pair_timeout_ms=300_000,
        )
        pairs = []
        for idx, s in enumerate(specs):
            t_arm = self._make_arm(
                "tooled",
                total_ms=s["tool_ms"],
                deployment_activated=s.get("deployment_activated", True),
                rollout_forced=s.get("rollout_forced", False),
                fail_stage=s.get("tool_fail_stage"),
                fail_status=s.get("tool_fail_status", "refused"),
                drop_confidence=s.get("drop_confidence", False),
            )
            b_arm = self._make_arm(
                "baseline",
                total_ms=s["base_ms"],
                deployment_activated=s.get("deployment_activated", True),
                fail_stage=s.get("base_fail_stage"),
                fail_status=s.get("base_fail_status", "timed_out"),
            )
            pairs.append(
                {
                    "project_id": s["id"],
                    "role": s["role"],
                    "source_path_rel": "unused",
                    "input_files": [],
                    "pair_index": idx,
                    "execution_order": mod.paired_order_for_project(order_seed, idx),
                    "tooled": t_arm,
                    "baseline": b_arm,
                }
            )
        return pairs, predecl

    def test_paired_project_bootstrap_cross_implementation_agreement(self) -> None:
        tuples = [
            (100, 350, 4000),
            (120, 420, 4000),
            (95, 310, 2000),
            (110, 390, 4000),
            (105, 360, 4000),
        ]
        e_ci = mod.paired_project_bootstrap_ci_bp(tuples, 2000, 20261213)
        g_ci = gate._paired_project_bootstrap_ci_bp(tuples, 2000, 20261213)
        assert e_ci == g_ci
        assert e_ci["projects_resampled"] == 5
        assert e_ci["ratio_ci95_low_bp"] <= e_ci["ratio_ci95_high_bp"]
        assert e_ci["confidence_delta_ci95_low_bp"] >= 2000

    def test_paired_project_bootstrap_supports_negative_confidence_delta(self) -> None:
        tuples = [(100, 350, -2000), (110, 360, -4000), (90, 320, -2000)]
        ci = mod.paired_project_bootstrap_ci_bp(tuples, 1000, 7)
        assert ci["confidence_delta_ci95_low_bp"] <= ci["confidence_delta_ci95_high_bp"] < 0
        assert ci == gate._paired_project_bootstrap_ci_bp(tuples, 1000, 7)

    def test_censoring_tooled_charges_timeout_and_blocks_qualification(self) -> None:
        specs = [
            {"id": "p1", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p2", "role": "cohort", "tool_ms": 100, "base_ms": 400, "tool_fail_stage": "rollout", "tool_fail_status": "refused"},
            {"id": "p3", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p4", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p-holdout", "role": "holdout", "tool_ms": 100, "base_ms": 400},
        ]
        pairs, predecl = self._build_pairs(specs)
        study = mod.aggregate_paired_study_projects(
            pairs,
            predecl,
            recorded_at_utc="2026-12-13T18:00:00Z",
            binary_prov={"sha256": "sha256:" + "a" * 64, "version": "franken-node 0.2.0", "measured_at_commit": "0" * 40},
            runtime_name="node",
            runtime_version="v26.3.0",
            profile="balanced",
            operator_id="alice",
        )
        assert study["counts"]["attempted_pairs"] == 5
        assert study["counts"]["tooled_censored_pairs"] == 1
        assert study["counts"]["incomplete_pairs"] == 1
        assert study["attempted_pairs"][1]["censoring"] == "tooled_censored"
        assert study["attempted_pairs"][1]["tooled_effective_ms"] == 300_000
        assert study["qualification_verdict"] == "BLOCKED"
        assert any("incomplete_or_censored_pairs" in b for b in study["qualification_blockers"])

    def test_censoring_baseline_never_inflates_baseline_ms_and_blocks_qualification(self) -> None:
        specs = [
            {"id": "p1", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p2", "role": "cohort", "tool_ms": 100, "base_ms": 250, "base_fail_stage": "runtime_tests", "base_fail_status": "timed_out"},
            {"id": "p3", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p4", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p-holdout", "role": "holdout", "tool_ms": 100, "base_ms": 400},
        ]
        pairs, predecl = self._build_pairs(specs)
        study = mod.aggregate_paired_study_projects(
            pairs,
            predecl,
            recorded_at_utc="2026-12-13T18:00:00Z",
            binary_prov={"sha256": "sha256:" + "a" * 64, "version": "franken-node 0.2.0", "measured_at_commit": "0" * 40},
            runtime_name="node",
            runtime_version="v26.3.0",
            profile="balanced",
            operator_id="alice",
        )
        assert study["attempted_pairs"][1]["censoring"] == "baseline_censored"
        # Baseline effective ms stays at observed 250 (NOT inflated to pair_timeout_ms=300000!)
        assert study["attempted_pairs"][1]["baseline_effective_ms"] == 250
        assert study["counts"]["baseline_censored_pairs"] == 1
        assert study["qualification_verdict"] == "BLOCKED"

    def test_missing_confidence_blocks_qualification(self) -> None:
        specs = [
            {"id": "p1", "role": "cohort", "tool_ms": 100, "base_ms": 400, "drop_confidence": True},
            {"id": "p2", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p3", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p4", "role": "cohort", "tool_ms": 100, "base_ms": 400},
            {"id": "p-holdout", "role": "holdout", "tool_ms": 100, "base_ms": 400},
        ]
        pairs, predecl = self._build_pairs(specs)
        study = mod.aggregate_paired_study_projects(
            pairs,
            predecl,
            recorded_at_utc="2026-12-13T18:00:00Z",
            binary_prov={"sha256": "sha256:" + "a" * 64, "version": "franken-node 0.2.0", "measured_at_commit": "0" * 40},
            runtime_name="node",
            runtime_version="v26.3.0",
            profile="balanced",
            operator_id="alice",
        )
        assert study["counts"]["missing_confidence_pairs"] == 1
        assert study["aggregates"]["median_confidence_delta_bp"] is None
        assert study["qualification_verdict"] == "BLOCKED"
        assert any("missing_confidence_pairs" in b for b in study["qualification_blockers"])

    def test_distinguishes_preview_state_promotion_and_actual_deployment(self) -> None:
        all_pass_stages = {s: {"status": "passed", "duration_ms": 10, "exit_codes": [0]} for s in mod.MIGSP_STAGES}
        assert mod.determine_end_state_reached(all_pass_stages, arm="tooled", rollout_forced=False, deployment_activated=False) == "state_promotion"
        assert mod.determine_end_state_reached(all_pass_stages, arm="tooled", rollout_forced=False, deployment_activated=True) == "actual_deployment"
        assert mod.determine_end_state_reached(all_pass_stages, arm="tooled", rollout_forced=True, deployment_activated=True) == "preview"
        assert mod.determine_end_state_reached(all_pass_stages, arm="tooled", rollout_forced=True, deployment_activated=True) == gate._determine_end_state_reached(all_pass_stages, arm="tooled", rollout_forced=True, deployment_activated=True)

    def test_privacy_redaction_strips_host_paths_and_tokens(self) -> None:
        op = mod.pseudonymize_operator("alice@corp.example")
        assert op.startswith("anon:") and len(op) == 21
        assert op == mod.pseudonymize_operator(op)
        redacted = mod.redact_private_text("failed at /home/alice/proj/app.js Bearer secret_abc123 token=xyz987")
        assert "/home/alice" not in redacted
        assert "secret_abc123" not in redacted
        assert "xyz987" not in redacted
        assert "<REDACTED_PATH>" in redacted
        assert "<REDACTED_SECRET>" in redacted


if __name__ == "__main__":
    unittest.main()
