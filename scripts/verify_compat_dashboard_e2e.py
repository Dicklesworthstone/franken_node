#!/usr/bin/env python3
"""Live triad E2E verifier for typed compatibility registry, signed divergence
ledger, per-policy dashboards, public scoreboard, and /dsr digest routing
(bd-reality-20260923-26n9r.76).

Executes the REAL compiled `franken-node ops compat-corpus-run --require-node-reference`
triad (live Node + live Bun + native franken-node) across ALL THREE policies
(`legacy-risky`, `balanced`, `strict`) on a real isolated subset of
`crates/franken-node/tests/fixtures/compat_corpus/`, builds a 3-policy dashboard
and public scoreboard, verifies `/dsr` close-condition reader digest agreement,
emits per-observation JSONL, and tests negative controls.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "crates" / "franken-node" / "tests" / "fixtures" / "compat_corpus"


def _resolve_binary(override: Path | None) -> Path:
    if override is not None:
        resolved = override.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"franken-node binary not found: {resolved}")
        return resolved
    for rel in ("target/release/franken-node", "target/debug/franken-node"):
        cand = ROOT / rel
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError("no franken-node binary found under target/{release,debug}")


def _run(cmd: list[str], *, cwd: Path = ROOT, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def _create_mini_corpus(dest: Path) -> int:
    """Copy a real representative multi-family slice (path, querystring, fs)
    including its real JS fixture files from the committed 1046-case corpus so
    the live Node/Bun/native triad executes quickly across all 3 policies."""
    total = 0
    for fam, limit in (("path", 3), ("querystring", 3), ("fs", 3)):
        src_dir = CORPUS_DIR / fam
        fam_dir = dest / fam
        shutil.copytree(src_dir, fam_dir)
        manifest_path = fam_dir / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        cases = (data.get("cases") or data.get("tests") or [])[:limit]
        trimmed = dict(data)
        if "cases" in trimmed:
            trimmed["cases"] = cases
        else:
            trimmed["tests"] = cases
        manifest_path.write_text(json.dumps(trimmed, indent=2) + "\n", encoding="utf-8")
        total += len(cases)
    return total


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=None, dest="binary")
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--jsonl-out", type=Path, default=None)
    args = parser.parse_args()

    binary = _resolve_binary(args.binary)
    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "pass": bool(passed), "detail": detail})

    # 1. Registry, divergence ledger, spec pack, and committed dashboard/scoreboard checks
    r_reg = _run([sys.executable, "scripts/check_compat_registry.py", "--json"])
    r_div = _run([sys.executable, "scripts/check_divergence_ledger.py", "--json"])
    r_pack = _run([sys.executable, "scripts/check_spec_pack.py", "--json"])
    r_dash = _run([sys.executable, "scripts/check_compat_dashboard.py", "--json"])
    record(
        "registry_ledger_spec_pack_and_committed_dashboard_pass",
        r_reg.returncode == 0 and r_div.returncode == 0 and r_pack.returncode == 0 and r_dash.returncode == 0,
        f"rcs=[reg:{r_reg.returncode},div:{r_div.returncode},pack:{r_pack.returncode},dash:{r_dash.returncode}]",
    )

    # 2. Live 3-policy Node+Bun+native triad execution using real franken-node binary
    with tempfile.TemporaryDirectory(prefix="compat-dash-e2e-") as tmp:
        tmp_dir = Path(tmp)
        mini_corpus = tmp_dir / "mini_corpus"
        case_count = _create_mini_corpus(mini_corpus)

        policy_out: dict[str, Path] = {}
        policy_pass_counts: dict[str, tuple[int, int]] = {}
        triad_ok = True
        for pol in ("legacy-risky", "balanced", "strict"):
            out_name = f"corpus_{pol}.json"
            out_json = tmp_dir / out_name
            proc = _run(
                [
                    str(binary),
                    "ops",
                    "compat-corpus-run",
                    "--corpus-root",
                    "mini_corpus",
                    "--out",
                    out_name,
                    "--policy",
                    pol,
                    "--require-node-reference",
                    "--json",
                ],
                cwd=tmp_dir,
                timeout=180,
            )
            if not out_json.is_file():
                triad_ok = False
                continue
            data = json.loads(out_json.read_text(encoding="utf-8"))
            rows = data.get("per_test_results") or []
            tot = len(rows)
            pas = sum(1 for r in rows if r.get("status") == "pass")
            policy_out[pol] = out_json
            policy_pass_counts[pol] = (pas, tot)
            if tot != case_count or (data.get("corpus") or {}).get("policy_mode") != pol:
                triad_ok = False

        record(
            "live_triad_executes_all_three_policies_separately",
            triad_ok and len(policy_out) == 3,
            f"cases={case_count} pass_counts={policy_pass_counts}",
        )

        # 3. Build 3-policy dashboard + public scoreboard + per-observation JSONL
        dash_out = tmp_dir / "live_dashboard.json"
        board_out = tmp_dir / "live_scoreboard.json"
        jl_out = tmp_dir / "live_observations.jsonl"
        build_proc = _run(
            [
                sys.executable,
                "scripts/check_compat_dashboard.py",
                "--build",
                "--legacy-input",
                str(policy_out["legacy-risky"]),
                "--balanced-input",
                str(policy_out["balanced"]),
                "--strict-input",
                str(policy_out["strict"]),
                "--dashboard-out",
                str(dash_out),
                "--scoreboard-out",
                str(board_out),
                "--jsonl-out",
                str(jl_out),
                "--json",
            ]
        )
        dash_data = json.loads(dash_out.read_text(encoding="utf-8")) if dash_out.is_file() else {}
        board_data = json.loads(board_out.read_text(encoding="utf-8")) if board_out.is_file() else {}
        jl_lines = [line for line in jl_out.read_text(encoding="utf-8").splitlines() if line.strip()] if jl_out.is_file() else []
        record(
            "three_policy_dashboard_scoreboard_and_jsonl_generated",
            build_proc.returncode == 0
            and dash_data.get("dashboard_digest") == board_data.get("dashboard_digest")
            and str(dash_data.get("dashboard_digest", "")).startswith("sha256:")
            and all((dash_data.get("policies") or {}).get(p, {}).get("status") == "observed" for p in ("legacy-risky", "balanced", "strict"))
            and len(jl_lines) == case_count * 3 + 1,
            f"digest={str(dash_data.get('dashboard_digest', ''))[:24]} jsonl_lines={len(jl_lines)} release={dash_data.get('release_qualification_verdict')}",
        )

        # 4. /dsr close-condition reader routes to exact same dashboard & scoreboard digest
        dsr_ok_proc = _run(
            [
                sys.executable,
                "scripts/check_oracle_close_condition.py",
                "--consistency-mode",
                "--compat-dashboard",
                str(dash_out),
                "--compat-scoreboard",
                str(board_out),
                "--json",
            ]
        )
        dsr_payload = json.loads(dsr_ok_proc.stdout) if dsr_ok_proc.stdout.strip() else {}
        routing = dsr_payload.get("compat_dashboard_routing") or {}

        # Negative tamper check: flip scoreboard digest -> /dsr reader MUST fail closed
        tampered_board = dict(board_data)
        tampered_board["dashboard_digest"] = "sha256:" + "0" * 64
        bad_board_out = tmp_dir / "tampered_scoreboard.json"
        bad_board_out.write_text(json.dumps(tampered_board), encoding="utf-8")
        dsr_bad_proc = _run(
            [
                sys.executable,
                "scripts/check_oracle_close_condition.py",
                "--consistency-mode",
                "--compat-dashboard",
                str(dash_out),
                "--compat-scoreboard",
                str(bad_board_out),
                "--json",
            ]
        )
        record(
            "dsr_reader_verifies_shared_digest_and_rejects_tamper",
            routing.get("digest_match") is True
            and routing.get("dashboard_digest") == dash_data.get("dashboard_digest")
            and dsr_bad_proc.returncode == 1,
            f"match={routing.get('digest_match')} tamper_rc={dsr_bad_proc.returncode}",
        )

        # 5. --require-release-green fails closed when stubs/core losses exist
        req_green = _run(
            [
                sys.executable,
                "scripts/check_compat_dashboard.py",
                "--dashboard-out",
                str(dash_out),
                "--scoreboard-out",
                str(board_out),
                "--require-release-green",
                "--json",
            ]
        )
        record(
            "require_release_green_fails_closed_honestly",
            req_green.returncode == 1,
            f"rc={req_green.returncode}",
        )

        if args.jsonl_out is not None:
            args.jsonl_out.parent.mkdir(parents=True, exist_ok=True)
            args.jsonl_out.write_text("\n".join(jl_lines) + "\n", encoding="utf-8")

    overall_pass = all(c["pass"] for c in checks)
    report = {
        "bead_id": "bd-reality-20260923-26n9r.76",
        "overall_pass": overall_pass,
        "passed": sum(1 for c in checks if c["pass"]),
        "total": len(checks),
        "checks": checks,
    }
    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        print(f"[{'PASS' if overall_pass else 'FAIL'}] Compat Dashboard Live Triad E2E ({report['passed']}/{report['total']})")
        for c in checks:
            print(f"- {'PASS' if c['pass'] else 'FAIL'}: {c['check']} ({c['detail']})")
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
