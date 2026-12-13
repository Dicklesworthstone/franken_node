#!/usr/bin/env python3
"""End-to-end live CLI verifier for complementary paired time-to-safe-production
and confidence study (bd-reality-20260923-26n9r.66).

Exercises the REAL compiled `franken-node` binary alongside live `node` and `bun`
on isolated copies of the frozen cohort + holdout fixtures and a clean pure-JS
project, verifies independent recomputation via `check_migration_velocity_gate.py`,
tests negative controls (missing confidence, censoring, end-state separation),
and audits privacy-safe redaction across all emitted per-project JSONL records.
"""

from __future__ import annotations

import argparse
import json
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EMITTER = ROOT / "scripts" / "emit_migration_throughput_delta.py"
GATE = ROOT / "scripts" / "check_migration_velocity_gate.py"

_LEAK_RE = re.compile(
    r"(?:/(?:home|Users|data/tmp|tmp|var/folders)/[^\s'\",}\]]+|(?i:\b(?:bearer\s+[A-Za-z0-9._\-+/=]+|token=[A-Za-z0-9._\-+/=]+|secret=[A-Za-z0-9._\-+/=]+)))"
)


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


def _redact_check(text: str) -> list[str]:
    return _LEAK_RE.findall(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=None, dest="binary")
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--jsonl-out", type=Path, default=None)
    args = parser.parse_args()

    binary = _resolve_binary(args.binary)
    checks: list[dict[str, Any]] = []
    combined_jsonl: list[str] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "pass": bool(passed), "detail": detail})

    # 1. Existing v1 static throughput gate remains 22/22 PASS
    v1_proc = _run([sys.executable, str(GATE), "--json"])
    v1_payload = json.loads(v1_proc.stdout) if v1_proc.stdout.strip() else {}
    record(
        "v1_static_gate_preserved",
        v1_proc.returncode == 0
        and v1_payload.get("verdict") == "PASS"
        and int(v1_payload.get("passed", 0)) >= 22,
        f"rc={v1_proc.returncode} verdict={v1_payload.get('verdict')} passed={v1_payload.get('passed')}/{v1_payload.get('total')}",
    )

    with tempfile.TemporaryDirectory(prefix="migsp-e2e-") as tmp:
        tmp_dir = Path(tmp)
        study_path = tmp_dir / "live_paired_study.json"
        emitter_jsonl = tmp_dir / "emitter_projects.jsonl"
        gate_jsonl = tmp_dir / "gate_verified.jsonl"

        # 2. Live paired study run against REAL franken-node binary + live node/bun
        emit_proc = _run(
            [
                sys.executable,
                str(EMITTER),
                "--paired-study",
                "--bin",
                str(binary),
                "--study-out",
                str(study_path),
                "--jsonl-out",
                str(emitter_jsonl),
                "--operator-id",
                "e2e-operator@internal.example",
                "--json",
            ],
            timeout=300,
        )
        study_text = study_path.read_text(encoding="utf-8") if study_path.is_file() else ""
        study_data = json.loads(study_text) if study_text else {}
        pairs = study_data.get("attempted_pairs") or []
        orders = {p.get("execution_order") for p in pairs}
        all_7_stages = all(
            all(
                s in ((p.get("tooled") or {}).get("stages") or {})
                and s in ((p.get("baseline") or {}).get("stages") or {})
                for s in (
                    "audit_rewrite",
                    "trust",
                    "runtime_tests",
                    "lockstep_admission",
                    "rollout",
                    "health",
                    "recovery",
                )
            )
            for p in pairs
        )
        record(
            "live_paired_study_all_pairs_and_7_stages_recorded",
            study_path.is_file()
            and emit_proc.returncode in (0, 1)
            and len(pairs) == 5
            and orders == {"tooled_first", "baseline_first"}
            and all_7_stages
            and not str(study_data.get("recorded_at_utc", "")).startswith("1970-01-01")
            and str((study_data.get("binary_provenance") or {}).get("sha256", "")).startswith("sha256:")
            and study_data.get("qualification_verdict") == "BLOCKED",
            f"rc={emit_proc.returncode} pairs={len(pairs)} orders={sorted(orders)} verdict={study_data.get('qualification_verdict')} incomplete={(study_data.get('counts') or {}).get('incomplete_pairs')}",
        )

        # 3. Independent gate verification on live study
        gate_proc = _run(
            [
                sys.executable,
                str(GATE),
                "--paired-study",
                str(study_path),
                "--jsonl-out",
                str(gate_jsonl),
                "--json",
            ]
        )
        gate_payload = json.loads(gate_proc.stdout) if gate_proc.stdout.strip() else {}
        check_map = {c["check"]: c["pass"] for c in gate_payload.get("checks") or []}
        integrity_checks_ok = all(
            check_map.get(k) is True
            for k in (
                "paired study schema",
                "ed25519 signature over paired study",
                "non-epoch RFC-3339 timestamp",
                "privacy-safe redaction (pseudonymous operator + no host paths/secrets)",
                "predeclaration protocol digest matches",
                "all predeclared pairs retained (no dropped pairs or duplicates)",
                "randomized execution order verified (non-fixed)",
                "frozen project input digests match committed tree",
                "all 7 lifecycle stages valid and sum to observed_total_ms",
                "end_state_reached matches stage/rollout/deployment evidence",
                "independent confidence scores & deltas present and recompute",
                "right-censoring and effective timings recompute conservatively",
                "paired corpus digest commits to all attempted_pairs",
                "overall and holdout ratios recompute from attempted_pairs",
                "paired project cluster bootstrap CI95 recomputes",
            )
        )
        split_class = (gate_payload.get("decision_comparison") or {}).get("classification")
        record(
            "independent_gate_recomputes_live_study_and_classifies_old_only",
            gate_proc.returncode == 1
            and gate_payload.get("verdict") == "FAIL"
            and integrity_checks_ok
            and split_class == "old_only",
            f"rc={gate_proc.returncode} integrity_ok={integrity_checks_ok} split={split_class} blockers={gate_payload.get('blockers')}",
        )

        if emitter_jsonl.is_file():
            combined_jsonl.extend(
                line for line in emitter_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()
            )
        if gate_jsonl.is_file():
            combined_jsonl.extend(
                line for line in gate_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()
            )

        # 4. Live clean-project full CLI lifecycle drill (including real native run, 3-runtime lockstep, fail-closed rollout, doctor, rollback)
        clean_proj = tmp_dir / "clean_service_e2e"
        clean_proj.mkdir()
        (clean_proj / "package.json").write_text(
            json.dumps(
                {
                    "name": "clean-service-e2e",
                    "version": "1.0.0",
                    "scripts": {"start": "node index.js", "test": "node test.js"},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (clean_proj / "package-lock.json").write_text(
            json.dumps({"name": "clean-service-e2e", "lockfileVersion": 3, "packages": {}}, indent=2) + "\n",
            encoding="utf-8",
        )
        (clean_proj / "index.js").write_text('console.log("service boot ok");\n', encoding="utf-8")
        (clean_proj / "test.js").write_text(
            'const sum = [1, 2, 3, 4].reduce((a, b) => a + b, 0);\nif (sum !== 10) { throw new Error("bad"); }\nconsole.log("clean test pass:", sum);\n',
            encoding="utf-8",
        )

        p_init = _run([str(binary), "init", "--profile", "balanced", "--json"], cwd=clean_proj)
        p_audit = _run([str(binary), "migrate", "audit", str(clean_proj), "--format", "json"], cwd=clean_proj)
        p_rewrite = _run([str(binary), "migrate", "rewrite", str(clean_proj), "--apply", "--json"], cwd=clean_proj)
        p_trust = _run([str(binary), "trust", "scan", str(clean_proj), "--json"], cwd=clean_proj)
        p_run = _run([str(binary), "run", "test.js", "--policy", "balanced", "--console-only"], cwd=clean_proj)
        p_lock = _run(
            [str(binary), "verify", "lockstep", "test.js", "--runtimes", "node,bun,franken-node", "--json"],
            cwd=clean_proj,
        )
        p_ro_status = _run(
            [str(binary), "migrate", "rollout", str(clean_proj), "--action", "status", "--json"],
            cwd=clean_proj,
        )
        p_ro_refuse = _run(
            [str(binary), "migrate", "rollout", str(clean_proj), "--action", "promote", "--json"],
            cwd=clean_proj,
        )
        p_doctor = _run([str(binary), "doctor", "--json"], cwd=clean_proj)
        p_ro_rb = _run(
            [str(binary), "migrate", "rollout", str(clean_proj), "--action", "rollback", "--json"],
            cwd=clean_proj,
        )
        clean_ok = (
            p_init.returncode == 0
            and p_audit.returncode == 0
            and p_rewrite.returncode == 0
            and p_trust.returncode == 0
            and p_run.returncode == 0
            and "clean test pass: 10" in p_run.stdout
            and p_lock.returncode == 0
            and p_ro_status.returncode == 0
            and p_ro_refuse.returncode != 0
            and p_doctor.returncode == 0
            and p_ro_rb.returncode == 0
        )
        record(
            "live_clean_project_full_lifecycle_and_fail_closed_rollout",
            clean_ok,
            f"rcs=[init:{p_init.returncode},audit:{p_audit.returncode},rewrite:{p_rewrite.returncode},trust:{p_trust.returncode},run:{p_run.returncode},lockstep:{p_lock.returncode},ro_status:{p_ro_status.returncode},ro_refuse:{p_ro_refuse.returncode},doctor:{p_doctor.returncode},ro_rollback:{p_ro_rb.returncode}]",
        )
        combined_jsonl.append(
            json.dumps(
                {
                    "event_type": "live_clean_project_cli_drill",
                    "project_id": "clean-service-e2e",
                    "init_rc": p_init.returncode,
                    "audit_rc": p_audit.returncode,
                    "rewrite_rc": p_rewrite.returncode,
                    "trust_rc": p_trust.returncode,
                    "run_rc": p_run.returncode,
                    "lockstep_rc": p_lock.returncode,
                    "rollout_status_rc": p_ro_status.returncode,
                    "rollout_promote_without_attest_rc": p_ro_refuse.returncode,
                    "doctor_rc": p_doctor.returncode,
                    "rollout_rollback_rc": p_ro_rb.returncode,
                    "binary_sha256": (study_data.get("binary_provenance") or {}).get("sha256"),
                },
                sort_keys=True,
            )
        )

        # 5. Control matrix (complete qualified actual_deployment -> PASS/both; missing confidence / censored / promo-only -> FAIL)
        gate_mod = runpy.run_path(str(GATE))
        priv, pub = gate_mod["_harness_keys"]()
        ctrl_pass_path = tmp_dir / "ctrl_pass.json"
        ctrl_pass_path.write_text(json.dumps(gate_mod["_make_synthetic_paired_study"](priv, pub)), encoding="utf-8")
        r_pass = _run([sys.executable, str(GATE), "--paired-study", str(ctrl_pass_path), "--no-frozen-check", "--json"])
        p_pass = json.loads(r_pass.stdout) if r_pass.stdout.strip() else {}

        ctrl_miss_path = tmp_dir / "ctrl_miss.json"
        ctrl_miss_path.write_text(
            json.dumps(gate_mod["_make_synthetic_paired_study"](priv, pub, drop_confidence_idx=0)),
            encoding="utf-8",
        )
        r_miss = _run([sys.executable, str(GATE), "--paired-study", str(ctrl_miss_path), "--no-frozen-check", "--json"])

        ctrl_cens_path = tmp_dir / "ctrl_cens.json"
        ctrl_cens_path.write_text(
            json.dumps(gate_mod["_make_synthetic_paired_study"](priv, pub, censor_tooled_idx=0)),
            encoding="utf-8",
        )
        r_cens = _run([sys.executable, str(GATE), "--paired-study", str(ctrl_cens_path), "--no-frozen-check", "--json"])

        ctrl_promo_path = tmp_dir / "ctrl_promo.json"
        ctrl_promo_path.write_text(
            json.dumps(
                gate_mod["_make_synthetic_paired_study"](
                    priv, pub, target_end_state="state_promotion", deployment_activated=False
                )
            ),
            encoding="utf-8",
        )
        r_promo = _run([sys.executable, str(GATE), "--paired-study", str(ctrl_promo_path), "--no-frozen-check", "--json"])

        record(
            "control_matrix_qualified_vs_missing_conf_censored_and_promo_only",
            r_pass.returncode == 0
            and (p_pass.get("decision_comparison") or {}).get("classification") == "both"
            and r_miss.returncode == 1
            and r_cens.returncode == 1
            and r_promo.returncode == 1,
            f"pass_rc={r_pass.returncode} split={(p_pass.get('decision_comparison') or {}).get('classification')} miss_rc={r_miss.returncode} cens_rc={r_cens.returncode} promo_rc={r_promo.returncode}",
        )

        # 6. Privacy-safe redaction across ALL study JSON + emitted JSONL
        all_text = study_text + "\n" + "\n".join(combined_jsonl)
        leaks = _redact_check(all_text)
        email_leaked = "e2e-operator@internal.example" in all_text
        record(
            "privacy_safe_redaction_zero_leaks",
            len(leaks) == 0 and not email_leaked and len(combined_jsonl) >= 13,
            f"jsonl_lines={len(combined_jsonl)} leaks={len(leaks)} raw_email_leaked={email_leaked}",
        )

    if args.jsonl_out is not None:
        args.jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        args.jsonl_out.write_text("\n".join(combined_jsonl) + "\n", encoding="utf-8")

    overall_pass = all(c["pass"] for c in checks)
    report = {
        "bead_id": "bd-reality-20260923-26n9r.66",
        "overall_pass": overall_pass,
        "passed": sum(1 for c in checks if c["pass"]),
        "total": len(checks),
        "jsonl_records": len(combined_jsonl),
        "checks": checks,
    }
    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        print(f"[{'PASS' if overall_pass else 'FAIL'}] paired safe-production E2E ({report['passed']}/{report['total']})")
        for c in checks:
            print(f"- {'PASS' if c['pass'] else 'FAIL'}: {c['check']} ({c['detail']})")
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
