"""Unit tests for scripts/check_migration_velocity_gate.py (live velocity gate)."""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_migration_velocity_gate.py"


class ScriptNamespace:
    def __init__(self, script_globals: dict[str, object]) -> None:
        object.__setattr__(self, "_script_globals", script_globals)

    def __getattr__(self, name: str) -> object:
        return self._script_globals[name]


mod = ScriptNamespace(runpy.run_path(str(SCRIPT)))


class MedianTests(unittest.TestCase):
    def test_odd_length_returns_middle(self) -> None:
        assert mod._median_int([5, 1, 3]) == 3

    def test_even_length_floors_mean_of_middles(self) -> None:
        assert mod._median_int([4, 1, 3, 2]) == 2
        assert mod._median_int([5, 1, 3, 2]) == 2  # (2+3)//2 floor

    def test_empty_raises(self) -> None:
        with self.assertRaises(ValueError):
            mod._median_int([])


class RatioTests(unittest.TestCase):
    def test_exact_three_x(self) -> None:
        assert mod._ratio_bp(30_000, 10_000) == 30_000

    def test_basis_point_rounding_is_half_up(self) -> None:
        assert mod._ratio_bp(1, 3) == 3_333
        assert mod._ratio_bp(2, 3) == 6_667

    def test_zero_denominator_raises(self) -> None:
        with self.assertRaises(ValueError):
            mod._ratio_bp(10, 0)


class Splitmix64Tests(unittest.TestCase):
    def test_reference_vector_seed_zero(self) -> None:
        state, out = mod._splitmix64(0)
        assert state == 0x9E3779B97F4A7C15
        assert out == 0xE220A8397B1DCDAF


class BootstrapTests(unittest.TestCase):
    def test_degenerate_population_gives_point_interval(self) -> None:
        ci = mod._bootstrap_ci_bp([(100, 350)] * 5, 2000, 42)
        assert ci == {
            "resamples": 2000,
            "seed": 42,
            "ci95_low_bp": 35_000,
            "ci95_high_bp": 35_000,
        }

    def test_deterministic_for_fixed_seed(self) -> None:
        pairs = [(100, 350), (110, 330), (90, 400), (105, 360), (95, 340)]
        assert mod._bootstrap_ci_bp(pairs, 4000, 7) == mod._bootstrap_ci_bp(pairs, 4000, 7)

    def test_empty_pairs_raise(self) -> None:
        with self.assertRaises(ValueError):
            mod._bootstrap_ci_bp([], 100, 42)


class CanonicalizationTests(unittest.TestCase):
    def test_reject_floats_paths(self) -> None:
        assert mod._reject_floats({"a": {"b": [1, 2]}}) is None
        assert mod._reject_floats({"a": 3.14}) == "$.a"

    def test_canonical_bytes_sorted_compact(self) -> None:
        assert mod._canonical_bytes({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'

    def test_corpus_digest_order_invariant(self) -> None:
        pairs_a = [("f1", "sha256:aa"), ("f2", "sha256:bb")]
        pairs_b = [("f2", "sha256:bb"), ("f1", "sha256:aa")]
        assert mod._corpus_digest(pairs_a) == mod._corpus_digest(pairs_b)


class SignatureTests(unittest.TestCase):
    def test_roundtrip_verifies(self) -> None:
        private, public_hex = mod._harness_keys()
        unsigned = {"schema": mod.MIGTP_SCHEMA, "value_bp": 35_000}
        message = mod._signature_message(mod._canonical_bytes(unsigned))
        signature = {
            "algorithm": mod.MIGTP_SIGNATURE_ALGORITHM,
            "signer_key_id": mod.MIGTP_HARNESS_KEY_ID,
            "signer_public_key_hex": public_hex,
            "signature_hex": private.sign(message).hex(),
        }
        ok, detail = mod._verify_signature(
            unsigned, signature, private, public_hex
        )
        assert ok, detail

    def test_flipped_payload_fails(self) -> None:
        private, public_hex = mod._harness_keys()
        unsigned = {"schema": mod.MIGTP_SCHEMA, "value_bp": 35_000}
        message = mod._signature_message(mod._canonical_bytes(unsigned))
        signature = {
            "algorithm": mod.MIGTP_SIGNATURE_ALGORITHM,
            "signer_key_id": mod.MIGTP_HARNESS_KEY_ID,
            "signer_public_key_hex": public_hex,
            "signature_hex": private.sign(message).hex(),
        }
        tampered = dict(unsigned)
        tampered["value_bp"] = 34_999
        ok, _detail = mod._verify_signature(tampered, signature, private, public_hex)
        assert not ok


class GateCliTests(unittest.TestCase):
    def test_every_pair_requires_deterministic_images_and_exact_stage_exits(self) -> None:
        digest = "sha256:" + "3" * 64
        run = dict(tool_tree_sha256=digest, baseline_tree_sha256=digest,
                   tool_exit_codes=[0, 0, 1], baseline_exit_codes=[0, 0, 1])
        entry = dict(runs=[run, run.copy()], expected_validate="fail_risky_script")
        assert mod._rewrite_outputs_match(entry)
        assert not mod._rewrite_outputs_match(dict(entry, expected_validate="unknown"))
        for delta in (
            {"tool_tree_sha256": None},
            {"baseline_tree_sha256": "sha256:" + "b" * 64},
            {"tool_tree_sha256": "different", "baseline_tree_sha256": "different"},
            {"tool_exit_codes": [0, 1, 1]},
            {"baseline_exit_codes": [False, False, True]},
        ):
            assert not mod._rewrite_outputs_match(dict(entry, runs=[run, dict(run, **delta)]))

    def test_external_measurement_requires_both_files_and_checks_the_supplied_pair(self) -> None:
        command = [sys.executable, str(SCRIPT), "--json", "--throughput-summary", str(mod.SUMMARY)]
        partial = subprocess.run(command, capture_output=True, text=True, timeout=120)
        assert partial.returncode == 2 and "supplied together" in partial.stderr
        # A supplied summary used as a census must fail. Falling back to
        # the checked-in measurement would incorrectly produce a pass.
        bad = subprocess.run(
            [*command, "--throughput-evidence", str(mod.SUMMARY)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert bad.returncode == 1, bad.stderr
        assert json.loads(bad.stdout)["verdict"] == "FAIL"

    def test_self_test_exit_zero(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test", "--json"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert completed.returncode == 0, completed.stderr
        payload = json.loads(completed.stdout)
        assert payload["ok"] is True

    def test_run_emits_computed_block_with_canonical_keys(self) -> None:
        # bd-3agp / section-13 gate reads `computed.overall_velocity_ratio` and
        # `computed.required_velocity_ratio` from the live output; if those keys
        # are missing the section-13 quantitative slot goes `null` even when
        # the underlying check is wired. The live gate MUST publish the
        # canonical block at the top level of its verdict.
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        # Non-zero is fine (current cohort is below threshold); we only
        # care that the JSON contract is honored.
        assert completed.returncode in (0, 1), completed.stderr
        payload = json.loads(completed.stdout)
        computed = payload.get("computed")
        assert isinstance(computed, dict), f"missing computed block: {payload.keys()}"
        for key in ("overall_velocity_ratio", "required_velocity_ratio",
                    "ratio_bp", "required_ratio_bp"):
            assert key in computed, f"missing {key} in computed: {computed}"
        # The bp<->float mapping must be consistent.
        assert abs(computed["overall_velocity_ratio"] * 10_000.0
                   - computed["ratio_bp"]) < 0.5
        assert abs(computed["required_velocity_ratio"] * 10_000.0
                   - computed["required_ratio_bp"]) < 0.5
        # Required must be the 3x floor.
        assert computed["required_ratio_bp"] == 30_000


class PairedStudyIndependentGateTests(unittest.TestCase):
    """Independent verifier tests for bd-reality-20260923-26n9r.66."""

    def test_complete_qualified_study_passes_and_emits_jsonl(self) -> None:
        import tempfile

        priv, pub = mod._harness_keys()
        with tempfile.TemporaryDirectory(prefix="migsp-unit-") as tmp:
            p = Path(tmp) / "study.json"
            jl = Path(tmp) / "audit.jsonl"
            study = mod._make_synthetic_paired_study(priv, pub)
            p.write_text(json.dumps(study), encoding="utf-8")
            res = mod.run_paired_study_checks(p, check_frozen=False, jsonl_out=jl)
            assert res["verdict"] == "PASS", [c for c in res["checks"] if not c["pass"]]
            assert res["computed"]["overall_ratio_bp"] >= 30_000
            assert res["computed"]["holdout_ratio_bp"] >= 30_000
            assert res["computed"]["median_confidence_delta_bp"] >= 2_000
            assert res["computed"]["incomplete_pairs"] == 0
            lines = [json.loads(line) for line in jl.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert len(lines) == 6  # 5 projects + 1 summary

    def test_rejects_missing_confidence_tampered_confidence_and_censoring(self) -> None:
        import tempfile

        priv, pub = mod._harness_keys()
        with tempfile.TemporaryDirectory(prefix="migsp-neg-") as tmp:
            p = Path(tmp) / "study.json"
            # Missing confidence
            s_missing = mod._make_synthetic_paired_study(priv, pub, drop_confidence_idx=2)
            p.write_text(json.dumps(s_missing), encoding="utf-8")
            r_missing = mod.run_paired_study_checks(p, check_frozen=False)
            assert r_missing["verdict"] == "FAIL"
            assert any("confidence" in b for b in r_missing["blockers"])

            # Censored tooled pair
            s_censor = mod._make_synthetic_paired_study(priv, pub, censor_tooled_idx=0)
            p.write_text(json.dumps(s_censor), encoding="utf-8")
            r_censor = mod.run_paired_study_checks(p, check_frozen=False)
            assert r_censor["verdict"] == "FAIL"
            assert any("incomplete or censored" in b for b in r_censor["blockers"])

            # State promotion cannot certify actual_deployment
            s_promo = mod._make_synthetic_paired_study(
                priv, pub, target_end_state="state_promotion", deployment_activated=False
            )
            p.write_text(json.dumps(s_promo), encoding="utf-8")
            r_promo = mod.run_paired_study_checks(
                p, require_end_state="actual_deployment", check_frozen=False
            )
            assert r_promo["verdict"] == "FAIL"
            assert any("end-state tier" in b for b in r_promo["blockers"])

    def test_rejects_epoch_timestamp_dirty_commit_unredacted_path_and_float(self) -> None:
        import tempfile

        priv, pub = mod._harness_keys()
        with tempfile.TemporaryDirectory(prefix="migsp-tamper-") as tmp:
            p = Path(tmp) / "study.json"

            # Epoch timestamp
            s_epoch = mod._make_synthetic_paired_study(priv, pub)
            s_epoch["recorded_at_utc"] = "1970-01-01T00:00:00Z"
            p.write_text(json.dumps(s_epoch), encoding="utf-8")
            r_epoch = mod.run_paired_study_checks(p, check_frozen=False)
            assert r_epoch["verdict"] == "FAIL"
            assert any("non-epoch" in b for b in r_epoch["blockers"])

            # Dirty binary commit
            s_dirty = mod._make_synthetic_paired_study(priv, pub)
            s_dirty["binary_provenance"]["measured_at_commit"] = "c81e8bf07-dirty"
            p.write_text(json.dumps(s_dirty), encoding="utf-8")
            r_dirty = mod.run_paired_study_checks(p, check_frozen=False)
            assert r_dirty["verdict"] == "FAIL"
            assert any("clean commit" in b for b in r_dirty["blockers"])

            # Unredacted private path leak
            s_leak = mod._make_synthetic_paired_study(priv, pub)
            s_leak["attempted_pairs"][0]["tooled"]["failed_transitions"] = [
                {"stage": "health", "reason": "error at /home/alice/secret/project"}
            ]
            p.write_text(json.dumps(s_leak), encoding="utf-8")
            r_leak = mod.run_paired_study_checks(p, check_frozen=False)
            assert r_leak["verdict"] == "FAIL"
            assert any("privacy-safe redaction" in b for b in r_leak["blockers"])

            # Float rejection
            s_float = mod._make_synthetic_paired_study(priv, pub)
            s_float["aggregates"]["overall_ratio_bp"] = 3.5
            p.write_text(json.dumps(s_float), encoding="utf-8")
            r_float = mod.run_paired_study_checks(p, check_frozen=False)
            assert r_float["verdict"] == "FAIL"

    def test_decision_split_classification(self) -> None:
        assert mod.classify_v1_vs_paired_decision(True, False) == "old_only"
        assert mod.classify_v1_vs_paired_decision(False, True) == "new_only"
        assert mod.classify_v1_vs_paired_decision(True, True) == "both"
        assert mod.classify_v1_vs_paired_decision(False, False) == "neither"


if __name__ == "__main__":
    unittest.main()
