#!/usr/bin/env python3
"""Verification script for bd-2pu: External-Reproduction Playbook and Automation Scripts.

Checks that the playbook, headline claims registry, automation script,
spec contract, and policy document exist and contain all required content.

Usage:
    python scripts/check_external_reproduction.py           # human-readable
    python scripts/check_external_reproduction.py --json    # machine-readable
    python scripts/check_external_reproduction.py --self-test
"""

import json
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts import reproduce
from scripts.lib.test_logger import configure_test_logging


SPEC_PATH = ROOT / "docs" / "specs" / "section_10_7" / "bd-2pu_contract.md"
POLICY_PATH = ROOT / "docs" / "policy" / "external_reproduction.md"
PLAYBOOK_PATH = ROOT / "docs" / "reproduction_playbook.md"
CLAIMS_PATH = ROOT / "docs" / "headline_claims.toml"
SCRIPT_PATH = ROOT / "scripts" / "reproduce.py"

RESULTS: list[dict] = []


def _check(name: str, passed: bool, detail: str = "") -> bool:
    RESULTS.append({"name": name, "pass": passed, "detail": detail})
    return passed


def _safe_rel(path: Path) -> str:
    if str(path).startswith(str(ROOT)):
        return str(path.relative_to(ROOT))
    return str(path)


# ---------------------------------------------------------------------------
# File existence checks
# ---------------------------------------------------------------------------

def check_files_exist() -> int:
    ok = 0
    files = [
        ("spec", SPEC_PATH),
        ("policy", POLICY_PATH),
        ("playbook", PLAYBOOK_PATH),
        ("claims_registry", CLAIMS_PATH),
        ("automation_script", SCRIPT_PATH),
    ]
    for label, path in files:
        if _check(f"file_exists:{label}", path.is_file(), f"{label} at {_safe_rel(path)}"):
            ok += 1
    return ok


# ---------------------------------------------------------------------------
# Spec contract checks
# ---------------------------------------------------------------------------

def check_spec_event_codes() -> int:
    if not SPEC_PATH.is_file():
        _check("spec_event_codes:present", False, "spec missing")
        return 0
    text = SPEC_PATH.read_text()
    codes = ["ERP-001", "ERP-002", "ERP-003", "ERP-004"]
    ok = 0
    for code in codes:
        if _check(f"spec_event_code:{code}", code in text, code):
            ok += 1
    return ok


def check_spec_invariants() -> int:
    if not SPEC_PATH.is_file():
        _check("spec_invariants:present", False, "spec missing")
        return 0
    text = SPEC_PATH.read_text()
    invs = ["INV-ERP-COMPLETE", "INV-ERP-REPLAY", "INV-ERP-ENVIRONMENT", "INV-ERP-DETERMINISM"]
    ok = 0
    for inv in invs:
        if _check(f"spec_invariant:{inv}", inv in text, inv):
            ok += 1
    return ok


def check_spec_sections() -> int:
    if not SPEC_PATH.is_file():
        _check("spec_sections:present", False, "spec missing")
        return 0
    text = SPEC_PATH.read_text().lower()
    keywords = [
        "reproduction playbook",
        "automation scripts",
        "headline claims registry",
        "reproduction report",
        "acceptance criteria",
    ]
    ok = 0
    for kw in keywords:
        if _check(f"spec_section:{kw}", kw in text, f"spec section: {kw}"):
            ok += 1
    return ok


def check_spec_error_codes() -> int:
    if not SPEC_PATH.is_file():
        _check("spec_error_codes:present", False, "spec missing")
        return 0
    text = SPEC_PATH.read_text()
    codes = ["ERR_ERP_PLAYBOOK_MISSING", "ERR_ERP_CLAIMS_MISSING",
             "ERR_ERP_SCRIPT_MISSING", "ERR_ERP_FIXTURE_CHECKSUM"]
    ok = 0
    for code in codes:
        if _check(f"spec_error_code:{code}", code in text, code):
            ok += 1
    return ok


# ---------------------------------------------------------------------------
# Policy document checks
# ---------------------------------------------------------------------------

def check_policy_sections() -> int:
    if not POLICY_PATH.is_file():
        _check("policy_sections:present", False, "policy missing")
        return 0
    text = POLICY_PATH.read_text().lower()
    keywords = [
        "playbook format",
        "automation requirements",
        "environment specification",
        "seed data management",
        "headline claims registry",
        "ci integration",
        "determinism",
        "event codes",
    ]
    ok = 0
    for kw in keywords:
        if _check(f"policy_section:{kw}", kw in text, f"policy section: {kw}"):
            ok += 1
    return ok


def check_policy_event_codes() -> int:
    if not POLICY_PATH.is_file():
        _check("policy_event_codes:present", False, "policy missing")
        return 0
    text = POLICY_PATH.read_text()
    codes = ["ERP-001", "ERP-002", "ERP-003", "ERP-004"]
    ok = 0
    for code in codes:
        if _check(f"policy_event_code:{code}", code in text, code):
            ok += 1
    return ok


def check_policy_governance() -> int:
    if not POLICY_PATH.is_file():
        _check("policy_governance:present", False, "policy missing")
        return 0
    text = POLICY_PATH.read_text().lower()
    keywords = [
        "sha-256",
        "idempotent",
        "skip-install",
        "dry-run",
        "nightly",
        "release gate",
    ]
    ok = 0
    for kw in keywords:
        if _check(f"policy_governance:{kw}", kw in text, f"policy governance: {kw}"):
            ok += 1
    return ok


def check_policy_mapping_contract() -> int:
    if not POLICY_PATH.is_file():
        _check("policy_mapping_contract:present", False, "policy missing")
        return 0
    text = POLICY_PATH.read_text().lower()
    keywords = [
        "procedure_ref",
        "harness_kind",
        "measurement_key",
        "execution_state",
        "result_kind",
        "planned",
    ]
    ok = 0
    for kw in keywords:
        if _check(f"policy_mapping:{kw}", kw in text, f"policy mapping: {kw}"):
            ok += 1
    return ok


# ---------------------------------------------------------------------------
# Playbook completeness checks (INV-ERP-COMPLETE)
# ---------------------------------------------------------------------------

def check_playbook_sections() -> int:
    if not PLAYBOOK_PATH.is_file():
        _check("playbook_sections:present", False, "playbook missing")
        return 0
    text = PLAYBOOK_PATH.read_text().lower()
    sections = [
        "environment setup",
        "fixture download",
        "benchmark execution",
        "result comparison",
        "troubleshooting",
    ]
    ok = 0
    for section in sections:
        if _check(f"playbook_section:{section}", section in text, f"playbook section: {section}"):
            ok += 1
    return ok


def check_playbook_environment() -> int:
    if not PLAYBOOK_PATH.is_file():
        _check("playbook_env:present", False, "playbook missing")
        return 0
    text = PLAYBOOK_PATH.read_text().lower()
    keywords = ["rust", "node", "python", "cpu", "ram", "disk"]
    ok = 0
    for kw in keywords:
        if _check(f"playbook_env:{kw}", kw in text, f"playbook env: {kw}"):
            ok += 1
    return ok


def check_playbook_commands() -> int:
    if not PLAYBOOK_PATH.is_file():
        _check("playbook_commands:present", False, "playbook missing")
        return 0
    text = PLAYBOOK_PATH.read_text()
    commands = ["scripts/reproduce.py", "git clone", "rustup"]
    ok = 0
    for cmd in commands:
        if _check(f"playbook_command:{cmd}", cmd in text, f"playbook command: {cmd}"):
            ok += 1
    return ok


def check_playbook_variance() -> int:
    if not PLAYBOOK_PATH.is_file():
        _check("playbook_variance:present", False, "playbook missing")
        return 0
    text = PLAYBOOK_PATH.read_text().lower()
    keywords = ["variance", "pass/fail", "threshold"]
    ok = 0
    for kw in keywords:
        if _check(f"playbook_variance:{kw}", kw in text, f"playbook variance: {kw}"):
            ok += 1
    return ok


def check_playbook_mode_contract() -> int:
    if not PLAYBOOK_PATH.is_file():
        _check("playbook_mode_contract:present", False, "playbook missing")
        return 0
    text = PLAYBOOK_PATH.read_text().lower()
    keywords = ["run_mode", "execution_state", "result_kind", "planned", "executed"]
    ok = 0
    for kw in keywords:
        if _check(f"playbook_mode:{kw}", kw in text, f"playbook mode: {kw}"):
            ok += 1
    return ok


# ---------------------------------------------------------------------------
# Headline claims registry checks
# ---------------------------------------------------------------------------

def check_claims_format() -> int:
    if not CLAIMS_PATH.is_file():
        _check("claims_format:present", False, "claims registry missing")
        return 0
    text = CLAIMS_PATH.read_text()
    required_fields = ["claim_id", "claim_text", "verification_method",
                       "acceptance_threshold", "test_reference"]
    ok = 0
    for field in required_fields:
        if _check(f"claims_field:{field}", field in text, f"claims field: {field}"):
            ok += 1
    return ok


def check_claims_mapping_fields() -> int:
    if not CLAIMS_PATH.is_file():
        _check("claims_mapping_fields:present", False, "claims registry missing")
        return 0
    text = CLAIMS_PATH.read_text()
    required_fields = ["procedure_ref", "harness_kind", "measurement_key"]
    ok = 0
    for field in required_fields:
        if _check(f"claims_mapping_field:{field}", field in text, f"claims mapping field: {field}"):
            ok += 1
    return ok


def check_claims_entries() -> int:
    if not CLAIMS_PATH.is_file():
        _check("claims_entries:present", False, "claims registry missing")
        return 0
    text = CLAIMS_PATH.read_text()
    entry_count = text.count("[[claim]]")
    ok = entry_count == len(reproduce.PUBLIC_IDS)
    _check("claims_entries:count", ok, f"{entry_count} claims (expected all eight)")
    return 1 if ok else 0


def check_claims_categories() -> int:
    if not CLAIMS_PATH.is_file():
        _check("claims_categories:present", False, "claims registry missing")
        return 0
    text = CLAIMS_PATH.read_text().lower()
    categories = ["compatibility", "security", "performance", "migration", "trust"]
    ok = 0
    for cat in categories:
        if _check(f"claims_category:{cat}", cat in text, f"claims category: {cat}"):
            ok += 1
    return ok


def check_claims_ids() -> int:
    if not CLAIMS_PATH.is_file():
        _check("claims_ids:present", False, "claims registry missing")
        return 0
    text = CLAIMS_PATH.read_text()
    ok = 0
    for cid in sorted(reproduce.PUBLIC_IDS):
        if _check(f"claims_id:{cid}", cid in text, cid):
            ok += 1
    return ok


def _playbook_invocations(text: str) -> None:
    """Parse documented commands without executing shell text from Markdown."""
    plan = None
    runs = {}
    checked = set()
    for block in re.findall(r"^```bash\n(.*?)^```$", text, re.M | re.S):
        for line in block.splitlines():
            argv = shlex.split(line, comments=True)
            if argv[:2] == ["python3", "scripts/reproduce.py"]:
                if ">" in argv:
                    pos = argv.index(">")
                    if len(argv) != pos + 2:
                        raise ValueError(f"invalid plan redirection: {line}")
                    plan = argv[pos + 1]
                    argv = argv[:pos]
                args = reproduce.argument_parser().parse_args(argv[2:])
                if not args.json or args.timeout_seconds <= 0:
                    raise ValueError(f"expected a JSON invocation with a positive timeout: {line}")
                if args.dry_run:
                    if args.claim or not plan or args.output_dir:
                        raise ValueError("expected an eight-row plan with separate stdout")
                    checked.add((plan, True))
                else:
                    if not args.output_dir or args.claim in runs:
                        raise ValueError(f"missing destination or repeated selection: {line}")
                    runs[args.claim] = args.output_dir
                    checked.add((str(args.output_dir / "reproduction_report.json"), False))
            elif argv[:2] == ["python3", "scripts/check_tnr_ci_verification_gate.py"]:
                options = argv[2:]
                if len(options) < 3 or options[:1] != ["--report"] or options[2:] not in (
                    ["--json"], ["--allow-planned", "--json"],
                ):
                    raise ValueError(f"invalid report check: {line}")
                key = (options[1], "--allow-planned" in options)
                if key not in checked:
                    raise ValueError(f"report check has no matching invocation: {line}")
                checked.remove(key)
    if not plan or set(runs) != {"HC-004", None} or len(set(runs.values())) != 2 or checked:
        raise ValueError("expected checked plan, HC-004 and aggregate runs in distinct destinations")


def check_public_campaign() -> None:
    """Resolve the actual public campaign, including every local input."""
    try:
        claims = reproduce._parse_claims_toml(CLAIMS_PATH)
        pins = reproduce.campaign_pins(claims, ROOT)
        text = PLAYBOOK_PATH.read_text(encoding="utf-8")
        with (ROOT / "rust-toolchain.toml").open("rb") as handle:
            channel = tomllib.load(handle)["toolchain"]["channel"]
        _check("campaign:registry", True, pins["registry_sha256"])
        sources = re.findall(r"https://github\.com/[\w.-]+/franken_node(?:\.git)?", text)
        _check("campaign:source", set(sources) == {"https://github.com/Dicklesworthstone/franken_node.git"},
               str(sources))
        _check("campaign:toolchain", set(re.findall(r"nightly-\d{4}-\d{2}-\d{2}", text)) == {channel}, channel)
        for key in ("profile", "node_version", "bun_version"):
            _check(f"campaign:{key}", pins[key] in text, pins[key])
        refs = set(re.findall(r"(?:scripts|tests/fixtures|docs|packaging|perf)/[\w./-]+\.[a-z0-9]+", text))
        for ref in sorted(refs):
            reproduce._local_file(ref, ROOT)
        required = {"packaging/source-siblings.tsv", "scripts/bootstrap_source.sh", "docs/headline_claims.toml"}
        _check("campaign:references", required <= refs and "--engine-ref" in text and "--verify-only" in text,
               str(sorted(refs)))
        _playbook_invocations(text)
        _check("campaign:commands", True, "plan, single claim, aggregate and matching integrity checks")
        for claim in claims:
            cid = claim["claim_id"]
            command, _ = reproduce._claim_command(claim)
            hashes = reproduce.input_hashes(claim, ROOT)
            documented = f"| {cid} | `{claim['acceptance_threshold']}` |" in text
            _check(f"campaign:{cid}", documented,
                   f"{claim['evidence_kind']}, {len(hashes)} tracked inputs, {shlex.join(command)}")
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError, SystemExit) as exc:
        _check("campaign:resolution", False, str(exc))


# ---------------------------------------------------------------------------
# Automation script checks
# ---------------------------------------------------------------------------

def check_script_features() -> int:
    if not SCRIPT_PATH.is_file():
        _check("script_features:present", False, "automation script missing")
        return 0
    text = SCRIPT_PATH.read_text()
    features = [
        "skip-install",
        "dry-run",
        "--json",
        "--yes",
        "--claim",
        "environment_fingerprint",
        "reproduction_report",
        "idempotent",
    ]
    ok = 0
    for feat in features:
        if _check(f"script_feature:{feat}", feat in text, f"script feature: {feat}"):
            ok += 1
    return ok


def check_script_report_fields() -> int:
    if not SCRIPT_PATH.is_file():
        _check("script_report:present", False, "automation script missing")
        return 0
    text = SCRIPT_PATH.read_text()
    fields = ["environment", "claims", "verdict", "timestamp", "duration_seconds"]
    ok = 0
    for field in fields:
        if _check(f"script_report_field:{field}", field in text, f"report field: {field}"):
            ok += 1
    return ok


def check_script_env_fingerprint() -> int:
    if not SCRIPT_PATH.is_file():
        _check("script_fingerprint:present", False, "automation script missing")
        return 0
    text = SCRIPT_PATH.read_text().lower()
    fields = ["os", "cpu", "python_version", "rust_version", "node_version"]
    ok = 0
    for field in fields:
        if _check(f"script_fingerprint:{field}", field in text, f"fingerprint: {field}"):
            ok += 1
    return ok


# ---------------------------------------------------------------------------
# run_all / self_test / main
# ---------------------------------------------------------------------------

def run_all() -> dict:
    RESULTS.clear()
    check_files_exist()
    check_spec_event_codes()
    check_spec_invariants()
    check_spec_sections()
    check_spec_error_codes()
    check_policy_sections()
    check_policy_event_codes()
    check_policy_governance()
    check_policy_mapping_contract()
    check_playbook_sections()
    check_playbook_environment()
    check_playbook_commands()
    check_playbook_variance()
    check_playbook_mode_contract()
    check_claims_format()
    check_claims_mapping_fields()
    check_claims_entries()
    check_claims_categories()
    check_claims_ids()
    check_public_campaign()
    check_script_features()
    check_script_report_fields()
    check_script_env_fingerprint()

    total = len(RESULTS)
    passed = sum(1 for r in RESULTS if r["pass"])
    failed = total - passed
    verdict = "PASS" if failed == 0 else "FAIL"
    return {
        "bead_id": "bd-2pu",
        "title": "External-Reproduction Playbook and Automation Scripts",
        "section": "10.7",
        "verdict": verdict,
        "total": total,
        "passed": passed,
        "failed": failed,
        "checks": list(RESULTS),
    }


def self_test():
    assert callable(check_files_exist)
    assert callable(check_spec_event_codes)
    assert callable(check_spec_invariants)
    assert callable(check_playbook_sections)
    assert callable(check_claims_format)
    assert callable(check_script_features)
    result = run_all()
    assert "verdict" in result
    assert result["total"] > 0
    assert result["bead_id"] == "bd-2pu"
    assert isinstance(result["checks"], list)
    print("self_test: OK")


def main():
    logger = configure_test_logging("check_external_reproduction")
    if "--self-test" in sys.argv:
        self_test()
        return

    result = run_all()

    if "--json" in sys.argv:
        print(json.dumps(result, indent=2))
    else:
        print(f"bd-2pu External Reproduction Playbook: {result['verdict']}")
        print(f"  Checks: {result['passed']}/{result['total']}")
        if result["failed"] > 0:
            print(f"  FAILED ({result['failed']}):")
            for r in result["checks"]:
                if not r["pass"]:
                    print(f"    - {r['name']}: {r['detail']}")

    sys.exit(0 if result["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()
