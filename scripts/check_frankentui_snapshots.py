#!/usr/bin/env python3
"""Validate deterministic frankentui snapshot + interaction replay coverage (bd-1719)."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.rust_checks import code_with_tests, has_root_item
from scripts.lib.test_logger import configure_test_logging

DEFAULT_INVENTORY = ROOT / "artifacts" / "10.16" / "frankentui_surface_inventory.csv"
DEFAULT_TEST_SOURCE = ROOT / "tests" / "tui" / "frankentui_snapshots.rs"
DEFAULT_SNAPSHOT_DIR = ROOT / "fixtures" / "tui" / "snapshots"
DEFAULT_REPORT = ROOT / "artifacts" / "10.16" / "frankentui_snapshot_report.json"

MANDATORY_PATTERNS = {"navigation", "confirmation", "cancellation", "scrolling"}
SNAPSHOT_STATUSES = {"pass", "fail", "new"}
TERMINAL = {"width": 80, "height": 24, "seed": "bd-1719"}
SNAPSHOT_TARGET = "operator_screens_cli_e2e"


def load_inventory(path: Path) -> list[str]:
    if not path.exists():
        raise FileNotFoundError(f"inventory not found: {path}")
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        surfaces = []
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"malformed inventory row at line {reader.line_num}")
            surfaces.append((row.get("surface_name") or "").strip())
    if not surfaces or len(set(surfaces)) != len(surfaces):
        raise ValueError("inventory must contain unique surfaces and cannot be empty")
    if not all(re.fullmatch(r"[a-z][a-z0-9_]*", name) for name in surfaces):
        raise ValueError("invalid inventory surface name")
    return sorted(surfaces)


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"json file not found: {path}")
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid snapshot JSON at {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"snapshot report must be an object: {path}")
    return data


def _trace_id(inventory: list[str], report: dict[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(json.dumps(inventory, sort_keys=True).encode("utf-8"))
    digest.update(json.dumps(report, sort_keys=True).encode("utf-8"))
    return digest.hexdigest()


def registered_test_source(root: Path = ROOT) -> Path:
    crate = root / "crates/franken-node"
    manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
    targets = [row for row in manifest.get("test", []) if row.get("name") == SNAPSHOT_TARGET]
    if (len(targets) != 1 or targets[0].get("path") != f"tests/{SNAPSHOT_TARGET}.rs"
            or targets[0].get("test", True) is not True
            or targets[0].get("harness", True) is not True or targets[0].get("required-features")):
        raise ValueError(f"{SNAPSHOT_TARGET} must be a registered test in the default build")
    target = crate / targets[0]["path"]
    source = target.read_text(encoding="utf-8")
    relative = "../../../tests/tui/frankentui_snapshots.rs"
    literal = f'"{relative}"'
    if not has_root_item(
        source, rf'#\s*\[\s*path\s*=\s*{re.escape(literal)}\s*\]\s*mod\s+frankentui_snapshots\s*;',
        literal,
    ):
        raise ValueError(f"snapshot module is missing from {SNAPSHOT_TARGET}")
    return (target.parent / relative).resolve(strict=True)


def _checked_in_screen(source: str) -> bool:
    code = code_with_tests(source, '"final_screen"')
    screen_test = re.search(
        r"#\[test\]\s+fn\s+operator_console_fleet_screen_matches_in_json_and_plain_text\s*"
        r"\(\s*\)\s*\{(.*?)^\}", code, re.MULTILINE | re.DOTALL,
    )
    if screen_test is None:
        return False
    body = "".join(screen_test[1].split())
    return (
        body.count("super::cli(") == 2
        and "assert_eq!(String::from_utf8(human.stdout).unwrap(),format!(" in body
        and 'assert_eq!(sim["final_screen"],SCREEN);' in body
        and re.search(r"#\[test\]\s+fn\s+\$test_name\s*\(\s*\)\s*\{\s*"
                      r"assert_surface_snapshot\(\$surface_name,\s*stringify!\(\$test_name\)\);", code)
        is not None
    )


def _matches_surface(source: str, surface: str, entry: dict[str, Any]) -> bool:
    name = f"snapshot_{surface}"
    literal = json.dumps(surface)
    if (entry.get("test_name") != name
            or entry.get("baseline_path") != f"fixtures/tui/snapshots/{surface}.snap"
            or "diff_path" not in entry or entry["diff_path"] is not None):
        return False
    pattern = rf'(?m)^\s*snapshot_test!\(\s*{name}\s*,\s*{re.escape(literal)}\s*\);'
    return len(re.findall(pattern, code_with_tests(source, literal))) == 1


def evaluate(
    inventory_surfaces: list[str],
    report: dict[str, Any],
    test_source_text: str,
    snapshot_dir: Path,
) -> tuple[bool, dict[str, Any]]:
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []
    checks: list[dict[str, Any]] = []

    if not isinstance(report, dict):
        raise ValueError("snapshot report must be an object")
    trace = _trace_id(inventory_surfaces, report)
    snapshots = report.get("snapshots", [])
    replays = report.get("interaction_replays", [])

    if not isinstance(snapshots, list):
        raise ValueError("report.snapshots must be a list")
    if not isinstance(replays, list):
        raise ValueError("report.interaction_replays must be a list")

    if not inventory_surfaces or len(inventory_surfaces) != len(set(inventory_surfaces)):
        errors.append("empty or duplicate inventory")
    terminal = report.get("terminal")
    if (report.get("schema_version") != "1.0.0" or terminal != TERMINAL
            or any(type(terminal[axis]) is not int for axis in ("width", "height"))):
        errors.append("snapshot report requires schema 1.0.0 and the pinned 80x24 bd-1719 terminal")
    if not _checked_in_screen(test_source_text):
        errors.append("missing Rust snapshot assertions or live JSON and human screen comparisons")
    fixtures: dict[str, bytes] = {}
    by_surface: dict[str, dict[str, Any]] = {}
    for entry in snapshots:
        if not isinstance(entry, dict):
            errors.append("snapshot report contains a non-object entry")
            continue
        surface = entry.get("surface_name")
        if not isinstance(surface, str) or surface not in inventory_surfaces or surface in by_surface:
            errors.append(f"unknown or duplicate snapshot surface: {surface}")
            continue
        by_surface[surface] = entry

    for surface in inventory_surfaces:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", surface):
            raise ValueError("invalid surface name")
        present_in_tests = _matches_surface(test_source_text, surface, by_surface.get(surface, {}))
        checks.append(
            {
                "check": f"surface in test source: {surface}",
                "pass": present_in_tests,
            }
        )
        if not present_in_tests:
            errors.append(f"incorrect surface test, baseline path or pending diff: {surface}")

        baseline = snapshot_dir / f"{surface}.snap"
        baseline_exists = baseline.is_file()
        checks.append(
            {
                "check": f"baseline snapshot exists: {surface}",
                "pass": baseline_exists,
            }
        )
        if not baseline_exists:
            errors.append(f"baseline snapshot missing: {baseline}")
        else:
            fixtures[surface] = baseline.read_bytes()

        entry = by_surface.get(surface)
        if entry is None:
            errors.append(f"snapshot report missing surface entry: {surface}")
            checks.append(
                {
                    "check": f"snapshot report entry: {surface}",
                    "pass": False,
                }
            )
            continue

        status = entry.get("status")
        status_valid = isinstance(status, str) and status in SNAPSHOT_STATUSES
        checks.append(
            {
                "check": f"snapshot status valid: {surface}",
                "pass": status_valid,
                "status": status,
            }
        )
        if not status_valid:
            errors.append(f"invalid snapshot status `{status}` for {surface}")
            continue

        if status == "pass" and present_in_tests and baseline_exists:
            events.append(
                {
                    "event_code": "TUI_SNAPSHOT_PASS",
                    "severity": "info",
                    "surface_name": surface,
                    "trace_correlation": trace,
                }
            )
        elif status == "fail":
            events.append(
                {
                    "event_code": "TUI_SNAPSHOT_FAIL",
                    "severity": "error",
                    "surface_name": surface,
                    "trace_correlation": trace,
                }
            )
            errors.append(f"snapshot failed for surface: {surface}")
        elif status == "new":
            events.append(
                {
                    "event_code": "TUI_SNAPSHOT_NEW",
                    "severity": "warning",
                    "surface_name": surface,
                    "trace_correlation": trace,
                }
            )
            warnings.append(f"new (unapproved) snapshot for surface: {surface}")
            errors.append(f"gate rejects unapproved new snapshot: {surface}")

    patterns_seen: set[str] = set()
    replays_seen: set[str] = set()
    test_code = code_with_tests(test_source_text)
    for replay in replays:
        if not isinstance(replay, dict):
            errors.append("interaction_replays contains a non-object entry")
            continue
        replay_name = replay.get("replay_name", "<unknown>")
        status = replay.get("status")
        final_match = replay.get("final_snapshot_match") is True
        pattern = replay.get("pattern")
        if (not isinstance(pattern, str) or pattern not in MANDATORY_PATTERNS
                or pattern in patterns_seen or not isinstance(replay_name, str)
                or not re.fullmatch(r"[a-z][a-z0-9_]*", replay_name) or replay_name in replays_seen):
            errors.append(f"unknown or duplicate replay: {replay_name}, pattern: {pattern}")
            continue
        patterns_seen.add(pattern)
        replays_seen.add(replay_name)

        key = f"replay_{replay_name}"
        path = snapshot_dir / f"{key}.snap"
        fixture_ok = False
        if path.is_file():
            fixtures[key] = path.read_bytes()
            lines = fixtures[key].decode("utf-8").splitlines()
            fixture_ok = (
                len(lines) == 9 and lines[0] == f"REPLAY: {replay_name}"
                and lines[1].removeprefix("SURFACE: ") in inventory_surfaces
                and lines[2] == "DIMENSIONS: 80x24" and lines[-1].startswith("EVENTS: ")
                and type(replay.get("steps_count")) is int
                and replay["steps_count"] == len(lines[-1].split(","))
                and replay_name.startswith(f"{pattern}_")
                and re.search(rf"#\[test\]\s+fn\s+{key}_matches_snapshot\s*\(\s*\)\s*\{{\s*"
                              r"assert_replay_snapshot\(", test_code) is not None
            )

        replay_ok = status == "pass" and final_match and fixture_ok
        checks.append(
            {
                "check": f"interaction replay pass: {replay_name}",
                "pass": replay_ok,
                "status": status,
                "final_snapshot_match": final_match,
            }
        )
        if replay_ok:
            events.append(
                {
                    "event_code": "TUI_INTERACTION_REPLAY_PASS",
                    "severity": "info",
                    "replay_name": replay_name,
                    "trace_correlation": trace,
                }
            )
        else:
            events.append(
                {
                    "event_code": "TUI_INTERACTION_REPLAY_FAIL",
                    "severity": "error",
                    "replay_name": replay_name,
                    "trace_correlation": trace,
                }
            )
            errors.append(f"interaction replay failed: {replay_name}")

    missing_patterns = sorted(MANDATORY_PATTERNS - patterns_seen)
    checks.append(
        {
            "check": "mandatory interaction pattern coverage",
            "pass": len(missing_patterns) == 0,
            "missing_patterns": missing_patterns,
        }
    )
    if missing_patterns:
        errors.append(
            f"missing mandatory interaction patterns: {', '.join(missing_patterns)}"
        )

    digest = hashlib.sha256()
    for key, data in sorted(fixtures.items()):
        digest.update(key.encode("utf-8") + b"\0")
        digest.update(data)
    literal = f'"{digest.hexdigest()}"'
    if not re.search(
        rf'assert_eq!\(\s*hex::encode\(digest\.finalize\(\)\),\s*{literal}\s*\)',
        code_with_tests(test_source_text, literal),
    ):
        errors.append("snapshot bytes or file set differ from the Rust fixture digest")

    summary = report.get("summary")
    computed = {}
    for prefix, rows, states in [
        ("snapshot", snapshots, ("pass", "fail", "new")), ("replay", replays, ("pass", "fail")),
    ]:
        computed[f"{prefix}_total"] = len(rows)
        for state in states:
            computed[f"{prefix}_{state}"] = sum(
                isinstance(row, dict) and row.get("status") == state for row in rows
            )
    summary_ok = summary == computed and all(type(value) is int for value in summary.values())
    checks.append({"check": "summary matches actual rows", "pass": summary_ok,
                   "declared": summary, "computed": computed})
    if not summary_ok:
        errors.append("report.summary does not match snapshot and interaction results")

    ok = len(errors) == 0
    payload = {
        "ok": ok,
        "trace_correlation": trace,
        "inventory_count": len(inventory_surfaces),
        "snapshot_count": len(snapshots),
        "interaction_replay_count": len(replays),
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
        "events": events,
        "patterns_seen": sorted(patterns_seen),
    }
    return ok, payload


def self_test() -> None:
    inv = load_inventory(DEFAULT_INVENTORY)
    src = registered_test_source().read_text(encoding="utf-8")
    report = load_json(DEFAULT_REPORT)
    ok, payload = evaluate(inv, report, src, DEFAULT_SNAPSHOT_DIR)
    if not ok:
        raise ValueError(f"self_test failed on published fixtures: {payload['errors']}")
    report["snapshots"][0]["status"] = "new"
    report["interaction_replays"].pop()
    ok, payload = evaluate(inv, report, src, DEFAULT_SNAPSHOT_DIR)
    for reason in ("unapproved new snapshot", "missing mandatory interaction patterns"):
        if ok or not any(reason in error for error in payload["errors"]):
            raise ValueError(f"self_test missed {reason}")


def main() -> int:
    logger = configure_test_logging("check_frankentui_snapshots")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--test-source", type=Path, default=DEFAULT_TEST_SOURCE)
    parser.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--json", action="store_true", help="Emit JSON result payload.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test.")
    args = parser.parse_args()

    try:
        if args.self_test:
            self_test()
            print(json.dumps({"ok": True, "self_test": "passed"}) if args.json else "self_test: passed")
            return 0

        inventory_surfaces = load_inventory(args.inventory)
        report = load_json(args.report)
        test_source_text = args.test_source.read_text(encoding="utf-8")
        if test_source_text != registered_test_source().read_text(encoding="utf-8"):
            raise ValueError("test source differs from the module registered in Cargo")
        ok, payload = evaluate(inventory_surfaces, report, test_source_text, args.snapshot_dir)
    except (OSError, ValueError, csv.Error) as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}) if args.json else str(exc))
        return 1

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        status = "PASS" if ok else "FAIL"
        print(
            f"{status}: {len(payload['errors'])} errors, "
            f"{len(payload['warnings'])} warnings, "
            f"{len(payload['events'])} events"
        )
        for error in payload["errors"]:
            print(f"error: {error}")
        for warning in payload["warnings"]:
            print(f"warning: {warning}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
