#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FRANKEN_NODE_GATE_OUT_DIR:-${ROOT_DIR}/artifacts/section_bootstrap/bd-n9r}"
CHECKS_JSON="${OUT_DIR}/contract_checks.json"
SNAPSHOT_JSON="${OUT_DIR}/resolved_config_snapshot.json"
SUMMARY_MD="${OUT_DIR}/contract_checks.md"
LOG_JSONL="${OUT_DIR}/config_resolution_log.jsonl"

mkdir -p "${OUT_DIR}"
: > "${LOG_JSONL}"

if ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: jq is required" >&2
  exit 2
fi

log_event() {
  local event_code="$1"
  local status="$2"
  local detail="$3"
  jq -cn \
    --arg ts "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
    --arg event_code "${event_code}" \
    --arg status "${status}" \
    --arg detail "${detail}" \
    '{ts: $ts, event_code: $event_code, status: $status, detail: $detail}' \
    >> "${LOG_JSONL}"
}

log_event "CFG-E2E-001" "info" "Starting bd-n9r config precedence verification"

if python3 - <<'PY' "${ROOT_DIR}" "${CHECKS_JSON}" "${SNAPSHOT_JSON}"
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11+ required for tomllib")

import tomllib

root = Path(sys.argv[1])
sys.path.insert(0, str(root))
from scripts.lib.rust_checks import production_code, root_body

checks_json = Path(sys.argv[2])
snapshot_json = Path(sys.argv[3])

config_rs = root / "crates" / "franken-node" / "src" / "config.rs"
cli_rs = root / "crates" / "franken-node" / "src" / "cli.rs"
main_rs = root / "crates" / "franken-node" / "src" / "main.rs"
init_rs = main_rs.parent / "cli_handlers" / "init.rs"
doctor_rs = main_rs.parent / "cli_handlers" / "doctor.rs"
example_toml = root / "config" / "franken_node.profile_examples.toml"
contract_md = root / "docs" / "specs" / "bootstrap_config_contract.md"

checks = []

def add(check: str, passed: bool, detail: str = "") -> None:
    checks.append({"check": check, "passed": passed, "detail": detail})


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")

for required in (config_rs, cli_rs, main_rs, init_rs, doctor_rs, example_toml, contract_md):
    add(f"exists_{required.name}", required.is_file(), required.relative_to(root).as_posix())

config_src = read_text(config_rs) if config_rs.exists() else ""
cli_src = read_text(cli_rs) if cli_rs.exists() else ""
main_src = read_text(main_rs) if main_rs.exists() else ""
contract_src = read_text(contract_md) if contract_md.exists() else ""

add("resolver_entrypoint", "pub fn resolve(" in config_src, "Config::resolve")
add("env_override_layer", "fn apply_env_overrides(" in config_src, "env layer")
add("merge_decision_struct", "pub struct MergeDecision" in config_src, "MergeDecision")
add("merge_stage_enum", "pub enum MergeStage" in config_src, "MergeStage")
add("precedence_doc_string", "CLI > env > profile-block > file-base > defaults" in config_src, "resolver precedence")
add("contract_precedence_doc", "CLI > env > profile-block > file-base > defaults" in contract_src, "contract precedence")

entry = root_body(main_src, r"\bfn\s+main\s*\([^{};]*")
init_src = read_text(init_rs) if init_rs.exists() else ""
doctor_src = read_text(doctor_rs) if doctor_rs.exists() else ""
init = root_body(init_src, r"\bfn\s+dispatch_init_command\s*\([^{};]*")
doctor = root_body(doctor_src, r"\bfn\s+dispatch_doctor_command\s*\([^{};]*")
add("main_init_uses_resolver",
    "Command::Init(args) => dispatch_init_command(args)?" in entry
    and "Config::resolve_with_bootstrap(" in init,
    "init resolves configuration before bootstrap")
add("main_doctor_uses_resolver",
    "Command::Doctor(args) => dispatch_doctor_command(args)?" in entry
    and "Config::resolve_without_validation_with_env(" in doctor,
    "doctor resolves the environment for diagnostics")
doctor_code = production_code(doctor_src, '"  stage={} field={} value={}"')
add("main_doctor_outputs_decisions",
    "merge_decisions: resolved.decisions.clone()" in doctor_code
    and "for decision in &model.merge_decisions" in doctor_code
    and "stage={} field={} value={}" in doctor_code
    and "render_doctor_report_human(&report, args.verbose)" in doctor,
    "doctor merge tracing")

add("cli_init_config_option", "pub config: Option<PathBuf>" in cli_src, "InitArgs --config")
add("cli_doctor_config_option", cli_src.count("pub config: Option<PathBuf>") >= 2, f"count={cli_src.count('pub config: Option<PathBuf>')}")
add("cli_profile_options", cli_src.count("pub profile: Option<String>") >= 2, f"count={cli_src.count('pub profile: Option<String>')}")

if example_toml.exists():
    data = tomllib.loads(read_text(example_toml))
else:
    data = {}

add("example_profile_present", "profile" in data, str(data.get("profile")))
add("example_profiles_table", isinstance(data.get("profiles"), dict), "profiles table")
add("example_profiles_strict", "strict" in data.get("profiles", {}), "profiles.strict")
add("example_profiles_balanced", "balanced" in data.get("profiles", {}), "profiles.balanced")
add("example_profiles_legacy", "legacy-risky" in data.get("profiles", {}), "profiles.legacy-risky")

binary = Path(os.environ.get("FRANKEN_NODE_BIN") or root / "target/debug/franken-node").absolute()
base_profile = data["profile"]
env_profile = "strict"
cli_profile = "legacy-risky"
env = {k: v for k, v in os.environ.items() if not k.startswith("FRANKEN_NODE_")}
env.update({
    "FRANKEN_NODE_PROFILE": env_profile,
    "FRANKEN_NODE_MIGRATION_AUTOFIX": "false",
    "FRANKEN_NODE_REGISTRY_MINIMUM_ASSURANCE_LEVEL": "4",
})
result = subprocess.run(
    [str(binary), "init", "--no-state", "--config", str(example_toml.relative_to(root)),
     "--profile", cli_profile, "--json"],
    cwd=root, env=env, capture_output=True, timeout=30, check=True,
)
report = json.loads(result.stdout)
add("live_init_report", report["schema_version"] == "franken-node/init-cli/v1"
    and report["command"] == "init" and report["wrote_to_stdout"] is True
    and report["file_actions"] == [], "init --no-state --json")
selected_profile = report["selected_profile"]
config = tomllib.loads(report["stdout_config_toml"])
decisions = report["merge_decisions"]
provenance = [row for row in decisions if row["field"] == "profile"]
add("live_profile_precedence", config["profile"] == selected_profile == cli_profile
    and provenance == [
        {"stage": "default", "field": "profile", "value": "balanced"},
        {"stage": "file", "field": "profile", "value": base_profile},
        {"stage": "env", "field": "profile", "value": env_profile},
        {"stage": "cli", "field": "profile", "value": cli_profile},
    ], "default, file, environment, CLI")

# Persist only the public fields exercised by this fixture. The rest of the
# init response includes generated bootstrap material and a wall-clock time.
fields = {
    "compatibility": ("mode", "emit_divergence_receipts", "default_receipt_ttl_secs"),
    "migration": ("autofix", "require_lockstep_validation"),
    "trust": ("risky_requires_fresh_revocation", "dangerous_requires_fresh_revocation", "quarantine_on_high_risk"),
    "replay": ("persist_high_severity", "bundle_version", "max_replay_capsule_freshness_secs"),
    "registry": ("require_signatures", "require_provenance", "minimum_assurance_level", "builder_identity"),
    "fleet": ("state_dir", "convergence_timeout_seconds"),
    "observability": ("namespace", "emit_structured_audit_events"),
    "remote": ("idempotency_ttl_secs",),
    "security": ("max_degraded_duration_secs",),
}
resolved = {"profile": config["profile"]}
for section, names in fields.items():
    resolved[section] = {name: config[section][name] for name in names}

env_overrides = {
    "migration": {"autofix": False},
    "registry": {"minimum_assurance_level": 4},
}
for section, names in fields.items():
    for name in names:
        expected = env_overrides.get(section, {}).get(name,
            data["profiles"][cli_profile].get(section, {}).get(name, data[section][name]))
        value = resolved[section][name]
        add(f"live_value_{section}_{name}", type(value) is type(expected) and value == expected,
            f"{section}.{name}")
assurance = [row for row in decisions if row["field"] == "registry.minimum_assurance_level"]
add("live_override_order", [(row["stage"], row["value"]) for row in assurance]
    == [("file", "3"), ("profile", "1"), ("env", "4")], "registry.minimum_assurance_level")

snapshot = {
    "bead_id": "bd-n9r",
    "schema_version": "config-resolution-snapshot-v1",
    "selected_profile": selected_profile,
    "source_precedence": "CLI > env > profile-block > file-base > defaults",
    "inputs": {
        "file_profile": base_profile,
        "env_profile": env_profile,
        "cli_profile": cli_profile,
        "env_overrides": env_overrides,
    },
    "provenance": provenance,
    "assurance_decisions": assurance,
    "resolved_config": resolved,
}

snapshot_bytes = (json.dumps(snapshot, indent=2, sort_keys=True) + "\n").encode("utf-8")
snapshot_json.write_bytes(snapshot_bytes)
checksum = hashlib.sha256(snapshot_bytes).hexdigest()
add("snapshot_written", snapshot_json.is_file(), snapshot_json.name)
add("snapshot_sha256", hashlib.sha256(snapshot_json.read_bytes()).hexdigest() == checksum, checksum)

passed = sum(1 for c in checks if c["passed"])
total = len(checks)
verdict = "PASS" if passed == total else "FAIL"

payload = {
    "bead_id": "bd-n9r",
    "gate_script": "config_profile_resolution.sh",
    "checks_passed": passed,
    "checks_total": total,
    "verdict": verdict,
    "checks": checks,
}
checks_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

if verdict != "PASS":
    raise SystemExit(1)
PY
then
  log_event "CFG-E2E-099" "pass" "Config precedence verification passed"
else
  log_event "CFG-E2E-099" "fail" "Config precedence verification failed"
  exit 1
fi

{
  echo "# bd-n9r Config Resolution Contract Checks"
  echo
  echo '[Log](config_resolution_log.jsonl) · [Checks](contract_checks.json) · [Snapshot](resolved_config_snapshot.json)'
  echo
  echo "| Check | Pass | Detail |"
  echo "|---|---|---|"
  jq -r '.checks[] | "| \(.check) | \(.passed) | \(.detail|tostring|gsub("\\n";" ")) |"' "${CHECKS_JSON}"
  echo
  echo "Verdict: **$(jq -r '.verdict' "${CHECKS_JSON}")** ($(jq -r '.checks_passed' "${CHECKS_JSON}")/$(jq -r '.checks_total' "${CHECKS_JSON}"))"
} > "${SUMMARY_MD}"

echo "bd-n9r config profile resolution checks: PASS"
