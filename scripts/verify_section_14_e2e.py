#!/usr/bin/env python3
"""Real-tree + live interleaved benchmark Section 14 E2E verifier (bd-reality-20260923-26n9r.80).

Exercises:
1. Full `scripts/check_section_14_gate.py` execution against real current repo artifacts
   (verifying CLI, Markdown, and `/dsr` reader agreement + valid-loss publication mode).
2. Live interleaved benchmark execution via `scripts/bench_runtime_vs_node.py --bin <binary>`
   against live Node/Bun on this host, then independent recomputation through BOTH
   `scripts/check_performance_hardening_metrics.py --measured-input` and
   `scripts/check_section_14_gate.py --perf-input`.
3. Retained per-observation JSONL audit with command, raw result, structural/publication/
   measured/release decisions, digests, and exact before/after decision sets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import bench_runtime_vs_node as bench
from scripts import check_oracle_close_condition as oracle_cc
from scripts import check_section_14_gate as s14


def _run(cmd: list[str], cwd: Path = ROOT, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def run_e2e(
    binary: Path,
    *,
    bench_runs: int = 3,
    bench_warmup: int = 0,
    jsonl_out: Path | None = None,
) -> dict[str, Any]:
    binary = binary.resolve()
    if not binary.is_file():
        raise FileNotFoundError(f"franken-node binary not found: {binary}")

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    jsonl_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="franken-s14-e2e-") as tmp:
        tmp_dir = Path(tmp)

        # Stage 1: Full executed Section 14 gate against real current repo artifacts
        repo_rep_path = tmp_dir / "repo_section_14_report.json"
        repo_md_path = tmp_dir / "repo_section_14_summary.md"
        repo_dsr_path = tmp_dir / "repo_section_14_dsr.json"
        repo_jsonl_path = tmp_dir / "repo_section_14_audit.jsonl"

        gate_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "check_section_14_gate.py"),
            "--json",
            "--report-out",
            str(repo_rep_path),
            "--markdown-out",
            str(repo_md_path),
            "--dsr-out",
            str(repo_dsr_path),
            "--jsonl-out",
            str(repo_jsonl_path),
        ]
        gate_proc = _run(gate_cmd, timeout=300)
        repo_report = json.loads(gate_proc.stdout)
        repo_dsr = json.loads(repo_dsr_path.read_text(encoding="utf-8"))
        repo_md = repo_md_path.read_text(encoding="utf-8")
        oracle_repo = oracle_cc.verify_section_14_benchmark_report(repo_rep_path)

        pub_loss_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "check_section_14_gate.py"),
            "--no-exec",
            "--allow-published-loss",
            "--json",
        ]
        pub_loss_proc = _run(pub_loss_cmd, timeout=60)

        for line in repo_jsonl_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                jsonl_rows.append(json.loads(line))

        stage1_pass = (
            gate_proc.returncode == 1
            and repo_report["schema_version"] == s14.SCHEMA_VERSION
            and repo_report["structural_verdict"] == "PASS"
            and repo_report["beads_passing"] == 10
            and repo_report["publication_verdict"] == "PASS"
            and repo_report["measured_verdict"] == "FAIL"
            and repo_report["release_qualification_verdict"] == "BLOCKED"
            and pub_loss_proc.returncode == 0
            and repo_dsr["section_14_report_digest"] == repo_report["content_hash"]
            and repo_dsr["release_qualification_verdict"] == "BLOCKED"
            and repo_report["content_hash"] in repo_md
            and oracle_repo["release_qualified"] is False
            and oracle_repo["classification"] == "VALID_PUBLICATION_WITH_MEASURED_LOSS_OR_UNQUALIFIED"
        )

        # Stage 2: Live interleaved benchmark via scripts/bench_runtime_vs_node.py
        live_bench_raw_path = tmp_dir / "live_runtime_vs_node.json"
        bench_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "bench_runtime_vs_node.py"),
            "--bin",
            str(binary),
            "--require-bun",
            "--runs",
            str(bench_runs),
            "--warmup",
            str(bench_warmup),
            "--json",
            "--out",
            str(live_bench_raw_path),
        ]
        bench_proc = _run(bench_cmd, timeout=300)
        # bench_runtime_vs_node.py exits 1 when HC-003 workloads exceed 1.10x (a real loss!),
        # and exits 0 if all pass; exit 2 indicates execution error.
        # Both readers must see the exact file emitted by the benchmark.
        # Adding a timestamp here would invalidate its Ed25519 signature.
        live_bytes = live_bench_raw_path.read_bytes()
        live_bench_json = json.loads(live_bytes)
        live_digest = "sha256:" + hashlib.sha256(live_bytes).hexdigest()
        signature_verified = bench.verify_report_ed25519(live_bench_json)

        # Independently recompute live interleaved benchmark via family CLI reader & Section 14 gate
        fam_cli_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "check_performance_hardening_metrics.py"),
            "--json",
            "--measured-input",
            str(live_bench_raw_path),
            "--allow-published-loss",
        ]
        fam_cli_proc = _run(fam_cli_cmd, timeout=60)
        fam_cli_out = json.loads(fam_cli_proc.stdout)
        live_measured = fam_cli_out["measured"]

        s14_live_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "check_section_14_gate.py"),
            "--no-exec",
            "--perf-input",
            str(live_bench_raw_path),
            "--allow-published-loss",
            "--json",
        ]
        s14_live_proc = _run(s14_live_cmd, timeout=60)
        s14_live_report = json.loads(s14_live_proc.stdout)
        s14_live_perf = s14_live_report["measured_families"]["bd-ka0n"]

        stage2_pass = (
            bench_proc.returncode in (0, 1)
            and live_bench_json.get("schema_version") == "franken-node/runtime-vs-node-bench/v2"
            and signature_verified
            and live_measured["raw_input_digest"] == s14_live_perf["raw_input_digest"] == live_digest
            and live_measured["run_window"]["fresh"]
            and set(live_bench_json.get("workloads", {})) == set(bench.WORKLOADS)
            and all(
                row.get("interleave_mode") == "randomized_triad"
                and row.get("bun_exit_code") == row.get("node_exit_code") == row.get("franken_exit_code") == 0
                and row.get("bun_stdout") == row.get("node_stdout")
                and all(len(row.get(key, [])) == bench_runs for key in (
                    "franken_samples_ms", "node_samples_ms", "bun_samples_ms",
                ))
                for row in live_bench_json["workloads"].values()
            )
            and fam_cli_proc.returncode == 0
            and fam_cli_out["structural_verdict"] == "PASS"
            and fam_cli_out["publication_verdict"] == "PASS"
            and live_measured["summary_contradictions"] == []
            and live_measured["malformed_reasons"] == []
            and live_measured["denominator"] == 6
            and s14_live_proc.returncode == 0
            and s14_live_perf["raw_recomputed"] == live_measured["raw_recomputed"]
            and s14_live_perf["publication_status"] in ("VALID_PASS", "VALID_LOSS")
        )

        jsonl_rows.append({
            "record_type": "live_interleaved_benchmark_observation",
            "command": " ".join(bench_cmd),
            "bench_exit_code": bench_proc.returncode,
            "signature_verified": signature_verified,
            "benchmark_report": live_bench_json,
            "raw_input_digest": live_measured["raw_input_digest"],
            "report_digest": s14_live_report["content_hash"],
            "candidate": live_measured["candidate"],
            "references": live_measured["references"],
            "mode": live_measured["mode"],
            "denominator": live_measured["denominator"],
            "units": live_measured["units"],
            "budget": live_measured["budget"],
            "run_window": live_measured["run_window"],
            "raw_result": live_measured["raw_recomputed"],
            "raw_losses": live_measured["raw_losses"],
            "structural_decision": fam_cli_out["structural_verdict"],
            "publication_decision": live_measured["publication_status"],
            "measured_decision": live_measured["measured_status"],
            "release_decision": s14_live_report["release_qualification_verdict"],
            "before_vs_after": {
                "before_decision": "PASS (source tokens only; live benchmark ignored)",
                "after_structural": fam_cli_out["structural_verdict"],
                "after_publication": live_measured["publication_status"],
                "after_measured": live_measured["measured_status"],
                "after_release": s14_live_report["release_qualification_verdict"],
            },
        })

    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        with jsonl_out.open("w", encoding="utf-8") as handle:
            for row in jsonl_rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")

    overall_pass = stage1_pass and stage2_pass
    return {
        "bead_id": "bd-reality-20260923-26n9r.80",
        "started_at": started_at,
        "binary": str(binary),
        "overall_pass": overall_pass,
        "stage_1_real_repo_artifacts": {
            "pass": stage1_pass,
            "gate_exit_code": gate_proc.returncode,
            "allow_published_loss_exit_code": pub_loss_proc.returncode,
            "structural_verdict": repo_report["structural_verdict"],
            "publication_verdict": repo_report["publication_verdict"],
            "measured_verdict": repo_report["measured_verdict"],
            "release_qualification_verdict": repo_report["release_qualification_verdict"],
            "report_digest": repo_report["content_hash"],
            "dsr_classification": oracle_repo["classification"],
            "before_vs_after": repo_report["before_vs_after"],
        },
        "stage_2_live_interleaved_benchmark": {
            "pass": stage2_pass,
            "bench_exit_code": bench_proc.returncode,
            "bench_runs": bench_runs,
            "bench_warmup": bench_warmup,
            "live_bench_verdict": live_bench_json.get("verdict"),
            "signature_verified": signature_verified,
            "raw_input_digest": live_digest,
            "candidate": live_measured["candidate"],
            "references": live_measured["references"],
            "workloads_evaluated": live_measured["raw_recomputed"].get("workloads_evaluated"),
            "workloads_within_budget": live_measured["raw_recomputed"].get("workloads_within_budget"),
            "publication_status": live_measured["publication_status"],
            "measured_status": live_measured["measured_status"],
            "raw_losses_count": len(live_measured["raw_losses"]),
            "summary_contradictions": live_measured["summary_contradictions"],
            "workloads": live_measured["raw_recomputed"].get("workloads"),
        },
        "jsonl_audit_path": str(jsonl_out) if jsonl_out is not None else None,
        "jsonl_records": len(jsonl_rows),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bin",
        default=str(ROOT / "target" / "debug" / "franken-node"),
        help="Path to compiled franken-node binary.",
    )
    parser.add_argument("--bench-runs", type=int, default=3)
    parser.add_argument("--bench-warmup", type=int, default=0)
    parser.add_argument("--jsonl-out", type=Path, help="Path to write retained per-observation JSONL audit.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args()

    result = run_e2e(
        Path(args.bin),
        bench_runs=args.bench_runs,
        bench_warmup=args.bench_warmup,
        jsonl_out=args.jsonl_out,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"{'PASS' if result['overall_pass'] else 'FAIL'}: "
            f"repo={result['stage_1_real_repo_artifacts']['release_qualification_verdict']} "
            f"live_bench={result['stage_2_live_interleaved_benchmark']['publication_status']}/"
            f"{result['stage_2_live_interleaved_benchmark']['measured_status']}"
        )
    return 0 if result["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
