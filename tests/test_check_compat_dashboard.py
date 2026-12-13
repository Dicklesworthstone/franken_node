"""Tests for scripts/check_compat_dashboard.py."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from check_compat_dashboard import (
    check_spec_exists, check_schema_exists, check_views,
    check_data_sources, check_ci_integration, REQUIRED_VIEWS,
)


def test_spec_exists():
    assert check_spec_exists()["status"] == "PASS"

def test_schema_exists():
    assert check_schema_exists()["status"] == "PASS"

def test_views():
    result = check_views()
    assert result["status"] == "PASS"
    for v in REQUIRED_VIEWS:
        assert result["details"]["views"][v] is True

def test_data_sources():
    result = check_data_sources()
    assert result["status"] == "PASS"

def test_ci_integration():
    assert check_ci_integration()["status"] == "PASS"

def test_schema_valid_json():
    data = json.loads((ROOT / "schemas" / "compat_dashboard.schema.json").read_text())
    assert "overall" in data.get("required", [])

def test_required_views_count():
    assert len(REQUIRED_VIEWS) == 4


def test_self_test_passes():
    import subprocess

    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_compat_dashboard.py"), "--self-test", "--json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


def test_1046_ceiling_thresholds_and_overlapping_floors_38_42_and_balanced_strict_denominators():
    import check_compat_dashboard as cd

    assert cd.ceil_pct_threshold(1046, 95) == 994
    assert cd.ceil_pct_threshold(571, 99) == 566
    assert cd.ceil_pct_threshold(571, 100) == 571
    assert cd.ceil_pct_threshold(377, 95) == 359
    assert cd.ceil_pct_threshold(98, 90) == 89
    assert cd.ceil_pct_threshold(50, 80) == 40

    def make_1046(cp_core_f, cp_hv_f, cp_edge_f, crypto_core_f, fs_core_f, http_hv_f):
        rows = []
        for fam, band, tot, fn in [
            ("child_process", "core", 29, cp_core_f),
            ("child_process", "high-value", 16, cp_hv_f),
            ("child_process", "edge", 5, cp_edge_f),
            ("crypto", "core", 45, crypto_core_f),
            ("crypto", "high-value", 23, 0),
            ("crypto", "edge", 7, 0),
            ("fs", "core", 497, fs_core_f),
            ("http", "high-value", 338, http_hv_f),
            ("url", "edge", 86, 0),
        ]:
            for i in range(tot):
                rows.append(
                    {
                        "fixture_id": f"tc::{fam}::{band}::{i:04d}",
                        "api_family": fam,
                        "band": band,
                        "status": "fail" if i < fn else "pass",
                    }
                )
        assert len(rows) == 1046
        return rows

    refs = {"node": "v26.3.0", "bun": "1.4.4"}
    legacy = cd.build_policy_view(
        policy_mode="legacy-risky",
        corpus_version="compat-corpus-1046",
        reference_runtime_versions=refs,
        observations=make_1046(29, 16, 3, 4, 0, 9),
        apis_below_fixture_floor=["compat:http:createServer"],
        timestamp="2026-12-13T18:00:00Z",
    )
    assert legacy["l1_floors"]["core"]["passing"] == 538
    assert legacy["l1_floors"]["core"]["required_min_passing"] == 566
    assert legacy["dashboard_core_100"]["core_losses"] == 33
    assert legacy["overlapping_gains"]["min_targeted_l1_gains_no_regression"] == 38
    assert legacy["overlapping_gains"]["min_joint_gains_l1_plus_core100_no_regression"] == 42
    assert legacy["overlapping_gains"]["non_core_family_additional_gains_for_joint"] == 9
    assert legacy["overlapping_gains"]["high_value_additional_gains_required"] == 7
    assert legacy["overlapping_gains"]["gains_inferred"] is False

    # Balanced (85 core losses) and strict (130 core losses) preserved in own denominators
    balanced = cd.build_policy_view(
        policy_mode="balanced",
        corpus_version="compat-corpus-1046",
        reference_runtime_versions=refs,
        observations=make_1046(29, 16, 3, 4, 52, 0),
        timestamp="2026-12-13T18:00:00Z",
    )
    strict = cd.build_policy_view(
        policy_mode="strict",
        corpus_version="compat-corpus-1046",
        reference_runtime_versions=refs,
        observations=make_1046(29, 16, 3, 4, 97, 0),
        timestamp="2026-12-13T18:00:00Z",
    )
    assert balanced["dashboard_core_100"]["core_losses"] == 85
    assert balanced["l1_floors"]["core"]["passing"] == 486
    assert strict["dashboard_core_100"]["core_losses"] == 130
    assert strict["l1_floors"]["core"]["passing"] == 441


def test_trends_raw_skips_first_failure_and_duplicate_unknown_controls():
    import pytest
    import check_compat_dashboard as cd

    refs = {"node": "v26.3.0", "bun": "1.4.4"}
    obs = [
        {"fixture_id": "tc::fs::0001", "api_family": "fs", "band": "core", "status": "pass"},
        {
            "fixture_id": "tc::fs::0002",
            "api_family": "fs",
            "band": "core",
            "status": "fail",
            "prior_first_failed": "2026-12-01T00:00:00Z",
        },
        {"fixture_id": "tc::fs::0003", "api_family": "fs", "band": "core", "status": "error"},
        {
            "fixture_id": "tc::fs::0004",
            "api_family": "fs",
            "band": "core",
            "status": "skip",
            "skip_or_missing_reason": "policy_capability_denied",
        },
    ]
    history = [
        {"timestamp": "2026-12-10T00:00:00Z", "policy_mode": "balanced", "corpus_version": "c1", "reference_runtime_versions": refs, "passing": 2, "total": 4},
        {"timestamp": "2026-11-20T00:00:00Z", "policy_mode": "balanced", "corpus_version": "c1", "reference_runtime_versions": refs, "passing": 1, "total": 4},
        # Incomparable policy mode -> skipped
        {"timestamp": "2026-12-12T00:00:00Z", "policy_mode": "legacy-risky", "corpus_version": "c1", "reference_runtime_versions": refs, "passing": 4, "total": 4},
    ]
    view = cd.build_policy_view(
        policy_mode="balanced",
        corpus_version="c1",
        reference_runtime_versions=refs,
        observations=obs,
        history=history,
        timestamp="2026-12-13T18:00:00Z",
    )
    assert view["raw_counts"]["passed"] == 1
    assert view["raw_counts"]["failed"] == 1
    assert view["raw_counts"]["errored"] == 1
    assert view["raw_counts"]["skipped"] == 1
    assert view["raw_counts"]["missing_or_skipped_reasons"] == {"policy_capability_denied": 1}
    assert view["trend_7d"]["comparable_points"] == 2
    assert view["trend_7d"]["skipped_incomparable_points"] == 1
    assert view["trend_30d"]["comparable_points"] == 3
    assert any(f["fixture_id"] == "tc::fs::0002" and f["first_failed"] == "2026-12-01T00:00:00Z" for f in view["first_failures"])

    with pytest.raises(ValueError, match="duplicate"):
        cd.build_policy_view(
            policy_mode="balanced",
            corpus_version="c1",
            reference_runtime_versions=refs,
            observations=[obs[0], obs[0]],
            timestamp="2026-12-13T18:00:00Z",
        )
    with pytest.raises(ValueError, match="unsupported status"):
        cd.build_policy_view(
            policy_mode="balanced",
            corpus_version="c1",
            reference_runtime_versions=refs,
            observations=[{"fixture_id": "x", "api_family": "fs", "band": "core", "status": "flaky"}],
            timestamp="2026-12-13T18:00:00Z",
        )
    with pytest.raises(ValueError, match="unsupported policy_mode"):
        cd.build_policy_view(
            policy_mode="yolo",
            corpus_version="c1",
            reference_runtime_versions=refs,
            observations=[obs[0]],
            timestamp="2026-12-13T18:00:00Z",
        )


def test_dsr_reader_verifies_shared_dashboard_and_scoreboard_digest(tmp_path: Path):
    import check_compat_dashboard as cd
    import check_oracle_close_condition as occ

    dash, board = cd.build_dashboard_and_scoreboard()
    dp = tmp_path / "dash.json"
    sp = tmp_path / "board.json"
    dp.write_text(json.dumps(dash), encoding="utf-8")
    sp.write_text(json.dumps(board), encoding="utf-8")

    ok_res = occ.verify_compat_dashboard_digest_for_dsr(dp, sp, require_green=False)
    assert ok_res["digest_match"] is True
    assert ok_res["qualified"] is True
    assert ok_res["dashboard_digest"] == ok_res["scoreboard_digest"]

    # Requiring GREEN on current RED dashboard must fail closed
    red_res = occ.verify_compat_dashboard_digest_for_dsr(dp, sp, require_green=True)
    assert red_res["qualified"] is False

    # Tampering scoreboard digest fails closed
    board["dashboard_digest"] = "sha256:" + "f" * 64
    sp.write_text(json.dumps(board), encoding="utf-8")
    bad_res = occ.verify_compat_dashboard_digest_for_dsr(dp, sp, require_green=False)
    assert bad_res["digest_match"] is False
    assert bad_res["qualified"] is False

