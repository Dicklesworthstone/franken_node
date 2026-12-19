"""Tests for scripts/check_compat_dashboard.py."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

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


def test_scoreboard_must_match_every_published_field_and_type(tmp_path):
    import check_compat_dashboard as cd
    import check_oracle_close_condition as occ

    dp, sp = cd.DEFAULT_DASHBOARD_PATH, tmp_path / "scoreboard.json"
    original = cd.DEFAULT_SCOREBOARD_PATH.read_text()
    sp.write_text(original)
    assert occ.verify_compat_dashboard_digest_for_dsr(dp, sp)["qualified"]
    for key, value in (("passed", 0), ("core_losses", 0), ("errored", False),
                       ("view_digest", "sha256:" + "a" * 64)):
        board = json.loads(original)
        board["policy_summaries"]["legacy-risky"][key] = value
        sp.write_text(json.dumps(board))
        routed = occ.verify_compat_dashboard_digest_for_dsr(dp, sp)
        assert not routed["qualified"] and "projection" in routed["errors"][0]
    sp.write_text('{"release_blocked":false,' + original.lstrip()[1:])
    routed = occ.verify_compat_dashboard_digest_for_dsr(dp, sp)
    assert not routed["qualified"] and "duplicate" in routed["errors"][0]


def test_rehashed_red_measurement_cannot_claim_green(tmp_path):
    import check_compat_dashboard as cd
    import check_oracle_close_condition as occ

    dp, sp = tmp_path / "d.json", tmp_path / "s.json"
    dash = json.loads(cd.DEFAULT_DASHBOARD_PATH.read_bytes())
    board = json.loads(cd.DEFAULT_SCOREBOARD_PATH.read_bytes())
    for doc in (dash, board):
        doc.update(release_qualification_verdict="GREEN", release_blockers=[], release_blocked=False)
    del dash["dashboard_digest"]
    dash["dashboard_digest"] = board["dashboard_digest"] = cd.canonical_digest(dash)
    dp.write_text(json.dumps(dash))
    sp.write_text(json.dumps(board))
    result = occ.verify_compat_dashboard_digest_for_dsr(dp, sp, require_green=True)
    assert not result["qualified"] and "GREEN" in result["errors"][0]


def test_green_binding_rejects_stale_version_even_with_matching_counts():
    import check_compat_dashboard as cd

    dash, _ = cd.build_dashboard_and_scoreboard()
    dash["corpus_version"] = "stale"
    with pytest.raises(ValueError, match="checkout corpus_version"):
        cd._validate_green_bindings(dash)


def test_green_policy_checks_integer_floors_even_if_the_summary_claims_success():
    import check_compat_dashboard as cd

    refs = {"node": "v26.15.0", "bun": "1.4.5"}
    rows = [{"fixture_id": str(i), "api_family": "fs", "band": "core", "status": "pass"}
            for i in range(100)]
    measurement = {"total": len(rows), "product_version": "0.2.0", "binary_sha256": "sha256:" + "a"*64,
                   "result_digest": "sha256:" + "b"*64, "runtime_observations_digest": "sha256:" + "c"*64}
    view = cd.build_policy_view(policy_mode="balanced", corpus_version="sample",
                                reference_runtime_versions=refs, observations=rows,
                                measurement=measurement, timestamp="2026-07-31T12:00:00Z")
    dash = {"policies": {"legacy-risky": {"reference_runtime_versions": refs, "measurement": measurement}},
            "corpus_version": "sample", "live_corpus_1046_contract": {
                "total_cases": 100, "bands": {"core": 100}, "families": {"fs": {"total": 100}}}}
    cd._validate_green_policy("balanced", view, dash)
    mixed = dict(view, measurement=dict(measurement, binary_sha256="sha256:" + "d"*64))
    with pytest.raises(ValueError, match="GREEN contradicts"):
        cd._validate_green_policy("balanced", mixed, dash)
    view["dashboard_v1"]["by_band"][0]["passing"] = 99
    with pytest.raises(ValueError, match="band floor"):
        cd._validate_green_policy("balanced", view, dash)


def test_same_observations_cannot_be_relabelled_as_another_policy(tmp_path):
    import check_compat_dashboard as cd

    source = cd.DEFAULT_LEGACY_CORPUS_RESULTS
    report = json.loads(source.read_bytes())
    report["corpus"]["policy_mode"] = "strict"
    other = tmp_path / "strict.json"
    other.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="provenance"):
        cd.build_dashboard_and_scoreboard(policy_inputs={"strict": other})
    report["run_provenance"]["policy_mode"] = "strict"
    other.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="reused across policies"):
        cd.build_dashboard_and_scoreboard(policy_inputs={"legacy-risky": source, "strict": other})


def test_current_policies_require_one_build_and_report_invalid_clocks(tmp_path):
    import check_compat_dashboard as cd
    from scripts.check_compatibility_corpus_pass_gate import compute_runtime_observations_digest

    source = cd.DEFAULT_LEGACY_CORPUS_RESULTS
    report = json.loads(source.read_bytes())
    report["corpus"]["policy_mode"] = report["run_provenance"]["policy_mode"] = "strict"
    report["run_provenance"]["binary_sha256"] = "sha256:" + "a" * 64
    report["per_test_results"][0]["runtime_observations"]["node"]["elapsed_ms"] += 1
    report["corpus"]["runtime_observations_digest"] = compute_runtime_observations_digest(report)
    path = tmp_path / "strict.json"
    path.write_text(json.dumps(report))
    dash, _ = cd.build_dashboard_and_scoreboard(policy_inputs={"legacy-risky": source, "strict": path})
    assert "incomparable_product:strict" in dash["release_blockers"]

    for stamp in ("20261219?012233Z", "0001-01-01T00:00:00+03:00", "0001-01-01T00:00:00Z"):
        report["corpus"]["generated_at_utc"] = stamp
        path.write_text(json.dumps(report))
        proc = subprocess.run([sys.executable, cd.__file__, "--strict-input", path, "--json"],
                              capture_output=True, timeout=30)
        assert proc.returncode == 1
        assert json.loads(proc.stdout)["checks"][-1]["details"]["errors"]


def test_dashboard_blocks_withdrawn_or_changed_divergence_reviews(tmp_path):
    import check_compat_dashboard as cd

    for update in ({"status": "expired"}, {"behavior_id": "compat:unknown:operation"},
                   {"policy_profiles": ["strict"]}):
        data = json.loads(cd.LEDGER_PATH.read_bytes())
        data["entries"][0].update(update)
        path = tmp_path / "ledger.json"
        path.write_text(json.dumps(data))
        dash, _ = cd.build_dashboard_and_scoreboard(ledger_path=path)
        assert "divergence_ledger_binding_or_signature_failed" in dash["release_blockers"]


def test_cli_missing_and_malformed_publications_fail_with_structured_errors(tmp_path):
    import check_compat_dashboard as cd

    dp, sp = tmp_path / "d.json", tmp_path / "s.json"
    dp.write_text('{"release_qualification_verdict":"GREEN"}')
    for raw in (None, "[]", "{", '{"release_blocked":true,"release_blocked":false}'):
        if raw is not None:
            sp.write_text(raw)
        proc = subprocess.run(
            [sys.executable, cd.__file__, "--dashboard-out", dp, "--scoreboard-out", sp,
             "--require-release-green", "--json"], capture_output=True, timeout=30,
        )
        assert proc.returncode == 1
        report = json.loads(proc.stdout)
        assert (report["verdict"], report["release_qualification_verdict"]) == ("FAIL", "RED")
        assert report["checks"][-1]["details"]["errors"]


def test_duplicate_fixture_in_second_manifest_is_ambiguous(tmp_path):
    import check_compat_dashboard as cd

    case = {"id": "tc::example::1", "band": "core", "risk_band": "high"}
    for family in ("example", "other"):
        directory = tmp_path / family
        directory.mkdir()
        (directory / "manifest.json").write_text(json.dumps({
            "schema_version": "compat-corpus-fixture-v1", "api_family": family, "cases": [case]
        }))
    with pytest.raises(ValueError, match="duplicate fixture_id"):
        cd.scan_live_corpus_manifest(tmp_path)


def test_dashboard_validates_the_measured_run_before_counting_passes(tmp_path):
    import check_compat_dashboard as cd
    from scripts.check_compatibility_corpus_pass_gate import compute_result_digest

    path = tmp_path / "measured.json"
    original = cd.DEFAULT_LEGACY_CORPUS_RESULTS.read_bytes()
    for kind, reason in (("timeout", "timed.out|termination"), ("metadata", "policy"),
                         ("count", "count"), ("changed", "runtime_observations_digest"),
                         ("invented_pass", "cannot pass")):
        report = json.loads(original)
        rows = report["per_test_results"]
        native = next(r for r in rows if r["status"] == "pass")["runtime_observations"]["franken-engine-native"]
        if kind == "timeout":
            native["timed_out"] = True
        elif kind == "metadata":
            del report["corpus"]["policy_mode"]
        elif kind == "count":
            report["totals"]["failed_test_cases"] = False
        elif kind == "changed":
            native["elapsed_ms"] += 1
        else:
            next(r for r in rows if r["status"] == "fail")["status"] = "pass"
            report["corpus"]["result_digest"] = compute_result_digest(rows)
        path.write_text(json.dumps(report))
        with pytest.raises(ValueError, match=reason):
            cd.build_dashboard_and_scoreboard(policy_inputs={"legacy-risky": path})


def test_cli_history_uses_previous_comparable_measurements_and_retains_disappearance(tmp_path):
    import check_compat_dashboard as cd
    from scripts.check_compatibility_corpus_pass_gate import compute_result_digest, compute_runtime_observations_digest

    original = cd.DEFAULT_LEGACY_CORPUS_RESULTS.read_bytes()
    def report(day, *, omit=False, fail=False, version=None):
        data = json.loads(original)
        meta = data["corpus"]
        meta["generated_at_utc"] = f"2026-07-{day:02d}T12:00:00Z"
        if version:
            meta["reference_runtimes"][0]["version"] = version
        rows = data["per_test_results"]
        first = next(r for r in rows if r["status"] == "pass")
        if omit:
            rows.remove(first)
            data["totals"]["total_test_cases"] -= 1
            data["totals"]["passed_test_cases"] -= 1
        elif fail:
            first["status"] = "fail"
            first["runtime_observations"]["franken-engine-native"]["exit_code"] = 1
            data["totals"]["passed_test_cases"] -= 1
            data["totals"]["failed_test_cases"] += 1
        meta["result_digest"] = compute_result_digest(rows)
        meta["runtime_observations_digest"] = compute_runtime_observations_digest(data)
        path = tmp_path / f"day{day}.json"
        path.write_text(json.dumps(data))
        return path

    oldest, week, previous = report(1), report(24), report(27, fail=True)
    unrelated = report(30, version="different")
    current = report(31, omit=True)
    dashboard, board, log = (tmp_path / name for name in ("dash.json", "board.json", "obs.jsonl"))
    cmd = [sys.executable, cd.__file__, "--legacy-input", current, "--build", "--json",
           "--dashboard-out", dashboard, "--scoreboard-out", board, "--jsonl-out", log]
    for path in (previous, oldest, unrelated, week):
        cmd.extend(["--history-input", path])
    subprocess.run(cmd, check=True, capture_output=True, timeout=30)
    view = json.loads(dashboard.read_bytes())["policies"]["legacy-risky"]
    assert view["trend_7d"]["comparable_points"] == 3
    assert view["trend_30d"]["comparable_points"] == 4
    assert view["trend_7d"]["skipped_incomparable_points"] == 1
    assert view["raw_counts"]["total"] == view["measurement"]["total"] + 1
    missing, = (r for r in map(json.loads, log.read_text().splitlines()) if r["scope"] == "missing_corpus_case")
    assert (missing["decision"], missing["prior_status"]) == ("skip", "fail")
    assert missing["first_failed"] == "2026-07-27T12:00:00Z"
    assert view["trend_7d"]["delta_from_previous"] == 0
    assert "incomplete_corpus:legacy-risky" in json.loads(board.read_bytes())["release_blockers"]

    for changed, expected in ((previous, "fail"), (current, "skip")):
        dash, _ = cd.build_dashboard_and_scoreboard(
            policy_inputs={"legacy-risky": changed}, history_inputs=[week],
        )
        regressions = dash["policies"]["legacy-risky"]["dashboard_v1"]["regressions"]
        assert [(r["fixture_id"], r["now"]) for r in regressions] == [(missing["fixture_id"], expected)]
    with pytest.raises(ValueError, match="duplicate"):
        cd.build_dashboard_and_scoreboard(policy_inputs={"legacy-risky": current}, history_inputs=[week, week])

