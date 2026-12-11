#!/usr/bin/env python3
"""Enforce packaging/profiles.toml binary size budgets and ELF section attribution.

Checks a built `franken-node` binary against the size budgets declared in
`packaging/profiles.toml` (`local <= 25 MB`, `dev <= 60 MB`, `enterprise <= 80 MB`)
and reports ELF section breakdown (`.text`, `.rodata`, `.symtab`, `.strtab`,
`.eh_frame`, `.gcc_except_table`, `.debug_*`) so symbol bloat vs code bloat is
attributed accurately.

Exit codes:
  0  PASS (all requested profile checks satisfy size and strip contracts)
  1  FAIL (size budget exceeded, unstripped symbols when strip required, or error)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROFILES_TOML = ROOT / "packaging" / "profiles.toml"
DEFAULT_BIN = ROOT / "target" / "release" / "franken-node"
BYTES_PER_MIB = 1024 * 1024


def load_profiles(profiles_path: Path = PROFILES_TOML) -> dict[str, dict[str, Any]]:
    raw = tomllib.loads(profiles_path.read_text(encoding="utf-8"))
    profiles = raw.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError(f"{profiles_path}: missing [profiles.*] definitions")
    parsed: dict[str, dict[str, Any]] = {}
    for name, cfg in profiles.items():
        if not isinstance(cfg, dict):
            continue
        budget = cfg.get("size_budget")
        if not isinstance(budget, dict):
            raise ValueError(f"{profiles_path}: profile `{name}` missing [profiles.{name}.size_budget]")
        max_mb = budget.get("max_binary_mb")
        strip_req = budget.get("strip_debug_symbols")
        if not isinstance(max_mb, (int, float)) or max_mb <= 0:
            raise ValueError(f"{profiles_path}: profile `{name}` invalid max_binary_mb={max_mb!r}")
        if not isinstance(strip_req, bool):
            raise ValueError(f"{profiles_path}: profile `{name}` invalid strip_debug_symbols={strip_req!r}")
        parsed[name] = {
            "description": str(cfg.get("description", "")),
            "max_binary_mb": float(max_mb),
            "max_binary_bytes": int(round(float(max_mb) * BYTES_PER_MIB)),
            "strip_debug_symbols": strip_req,
            "exclude_compliance_bundles": bool(budget.get("exclude_compliance_bundles", False)),
        }
    return parsed


def inspect_elf_sections(binary_path: Path) -> dict[str, Any]:
    """Parse ELF section sizes using `readelf -SW` when available."""
    magic = b""
    try:
        with binary_path.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return {"format": "unreadable", "sections": {}, "has_symtab": False, "has_debug_sections": False}

    if magic != b"\x7fELF":
        return {"format": "non-elf", "sections": {}, "has_symtab": False, "has_debug_sections": False}

    readelf = shutil.which("readelf")
    if not readelf:
        return {"format": "elf-no-readelf", "sections": {}, "has_symtab": False, "has_debug_sections": False}

    proc = subprocess.run(
        [readelf, "-SW", str(binary_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {"format": "elf-readelf-error", "sections": {}, "has_symtab": False, "has_debug_sections": False}

    sections: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("[") or "]" not in line:
            continue
        after_bracket = line.split("]", 1)[1].strip()
        parts = after_bracket.split()
        # Format: Name Type Address Off Size ES Flg Lk Inf Al
        if len(parts) < 6:
            continue
        name = parts[0]
        if not name.startswith("."):
            continue
        try:
            size_bytes = int(parts[4], 16)
        except ValueError:
            continue
        sections[name] = sections.get(name, 0) + size_bytes

    symtab_bytes = sections.get(".symtab", 0) + sections.get(".strtab", 0)
    debug_bytes = sum(sz for name, sz in sections.items() if name.startswith(".debug_") or name.startswith(".zdebug_"))
    top_sections = [
        {"name": name, "bytes": sz, "mib": round(sz / BYTES_PER_MIB, 2)}
        for name, sz in sorted(sections.items(), key=lambda item: item[1], reverse=True)[:10]
        if sz > 0
    ]
    return {
        "format": "elf",
        "sections": sections,
        "top_sections": top_sections,
        "text_bytes": sections.get(".text", 0),
        "rodata_bytes": sections.get(".rodata", 0),
        "eh_frame_bytes": sections.get(".eh_frame", 0) + sections.get(".gcc_except_table", 0),
        "symtab_and_strtab_bytes": symtab_bytes,
        "debug_bytes": debug_bytes,
        "strippable_bytes": symtab_bytes + debug_bytes,
        "has_symtab": sections.get(".symtab", 0) > 0,
        "has_debug_sections": debug_bytes > 0,
    }


def evaluate_binary(
    binary_path: Path,
    profile_name: str,
    profiles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    if profile_name not in profiles:
        valid = ", ".join(sorted(profiles))
        return {
            "profile": profile_name,
            "pass": False,
            "error_code": "ERR_UNKNOWN_PROFILE",
            "reason": f"unknown packaging profile `{profile_name}`; valid profiles: {valid}",
        }

    spec = profiles[profile_name]
    if not binary_path.is_file():
        return {
            "profile": profile_name,
            "binary_path": str(binary_path),
            "pass": False,
            "error_code": "ERR_BINARY_MISSING",
            "reason": f"binary not found at {binary_path}",
            "budget_mib": spec["max_binary_mb"],
            "budget_bytes": spec["max_binary_bytes"],
        }

    size_bytes = binary_path.stat().st_size
    size_mib = round(size_bytes / BYTES_PER_MIB, 2)
    elf = inspect_elf_sections(binary_path)
    strippable_bytes = int(elf.get("strippable_bytes", 0))
    estimated_stripped_bytes = max(0, size_bytes - strippable_bytes)
    estimated_stripped_mib = round(estimated_stripped_bytes / BYTES_PER_MIB, 2)

    violations: list[dict[str, Any]] = []
    if size_bytes > spec["max_binary_bytes"]:
        over_mib = round((size_bytes - spec["max_binary_bytes"]) / BYTES_PER_MIB, 2)
        violations.append(
            {
                "code": "BSB-001",
                "message": (
                    f"binary size {size_mib:.2f} MiB exceeds profile `{profile_name}` "
                    f"budget of {spec['max_binary_mb']:.2f} MiB (+{over_mib:.2f} MiB)"
                ),
            }
        )
    if spec["strip_debug_symbols"] and (elf.get("has_symtab") or elf.get("has_debug_sections")):
        violations.append(
            {
                "code": "BSB-002",
                "message": (
                    f"profile `{profile_name}` requires strip_debug_symbols=true, "
                    f"but ELF retains {round(strippable_bytes / BYTES_PER_MIB, 2):.2f} MiB "
                    "of strippable symbol/debug sections (.symtab/.strtab/.debug_*)"
                ),
            }
        )

    return {
        "profile": profile_name,
        "binary_path": str(binary_path),
        "pass": len(violations) == 0,
        "size_bytes": size_bytes,
        "size_mib": size_mib,
        "budget_bytes": spec["max_binary_bytes"],
        "budget_mib": spec["max_binary_mb"],
        "strip_debug_symbols_required": spec["strip_debug_symbols"],
        "estimated_stripped_bytes": estimated_stripped_bytes,
        "estimated_stripped_mib": estimated_stripped_mib,
        "elf_format": elf.get("format"),
        "has_symtab": bool(elf.get("has_symtab", False)),
        "has_debug_sections": bool(elf.get("has_debug_sections", False)),
        "strippable_bytes": strippable_bytes,
        "top_sections": elf.get("top_sections", []),
        "violations": violations,
    }


def run_self_test() -> int:
    profiles = load_profiles(PROFILES_TOML)
    assert set(profiles.keys()) >= {"local", "dev", "enterprise"}, profiles.keys()
    assert profiles["local"]["max_binary_mb"] == 25.0
    assert profiles["dev"]["max_binary_mb"] == 60.0
    assert profiles["enterprise"]["max_binary_mb"] == 80.0

    with tempfile.TemporaryDirectory() as td:
        small = Path(td) / "small-bin"
        small.write_bytes(b"NOTELF" + b"\x00" * 1024)
        res_ok = evaluate_binary(small, "local", profiles)
        assert res_ok["pass"] is True, res_ok

        oversize = Path(td) / "big-bin"
        with oversize.open("wb") as fh:
            fh.truncate(26 * BYTES_PER_MIB)
        res_big = evaluate_binary(oversize, "local", profiles)
        assert res_big["pass"] is False, res_big
        assert any(v["code"] == "BSB-001" for v in res_big["violations"]), res_big

        res_missing = evaluate_binary(Path(td) / "does-not-exist", "enterprise", profiles)
        assert res_missing["pass"] is False and res_missing["error_code"] == "ERR_BINARY_MISSING"

        res_unknown = evaluate_binary(small, "nonexistent", profiles)
        assert res_unknown["pass"] is False and res_unknown["error_code"] == "ERR_UNKNOWN_PROFILE"

    print("check_binary_size_budget self-test PASSED")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify binary size against packaging/profiles.toml budgets")
    ap.add_argument("--bin", dest="binary", type=Path, default=DEFAULT_BIN, help="Path to built franken-node binary")
    ap.add_argument("--profiles-toml", type=Path, default=PROFILES_TOML, help="Path to packaging/profiles.toml")
    ap.add_argument("--profile", default="enterprise", help="Packaging profile to check (local|dev|enterprise)")
    ap.add_argument("--all-profiles", action="store_true", help="Evaluate binary against all declared profiles")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON report")
    ap.add_argument("--jsonl", type=Path, default=None, help="Optional path to append structured JSONL log event")
    ap.add_argument("--self-test", action="store_true", help="Run internal unit checks")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    try:
        profiles = load_profiles(args.profiles_toml)
    except Exception as exc:  # noqa: BLE001
        payload = {"verdict": "FAIL", "error": str(exc)}
        print(json.dumps(payload, indent=2) if args.json else f"FAIL: {exc}", file=sys.stderr)
        return 1

    target_profiles = sorted(profiles.keys()) if args.all_profiles else [args.profile]
    results = [evaluate_binary(args.binary, name, profiles) for name in target_profiles]
    overall_pass = all(r["pass"] for r in results)

    report = {
        "schema_version": "franken-node/binary-size-budget-gate/v1",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profiles_toml": str(args.profiles_toml),
        "binary_path": str(args.binary),
        "verdict": "PASS" if overall_pass else "FAIL",
        "results": results,
    }

    if args.jsonl is not None:
        args.jsonl.parent.mkdir(parents=True, exist_ok=True)
        with args.jsonl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(report, separators=(",", ":")) + "\n")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in results:
            status = "PASS" if r["pass"] else "FAIL"
            if "size_mib" in r:
                print(
                    f"[{status}] profile={r['profile']} size={r['size_mib']:.2f} MiB "
                    f"(budget <= {r['budget_mib']:.2f} MiB, est_stripped={r['estimated_stripped_mib']:.2f} MiB)"
                )
                for v in r.get("violations", []):
                    print(f"  - {v['code']}: {v['message']}")
            else:
                print(f"[{status}] profile={r['profile']}: {r.get('reason', 'error')}")

    return 0 if overall_pass else 1


if __name__ == "__main__":
    sys.exit(main())
