#!/usr/bin/env python3
"""
Compatibility Behavior Registry Verifier.

Validates that COMPATIBILITY_REGISTRY.json exists, conforms to schema rules,
and all entries have valid field values.

Usage:
    python3 scripts/check_compat_registry.py [--json]

Exit codes:
    0 = PASS
    1 = FAIL
"""

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import NamedTuple
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging
from datetime import datetime, timezone

REGISTRY_PATH = ROOT / "docs" / "COMPATIBILITY_REGISTRY.json"
CORPUS_DIR = ROOT / "crates/franken-node/tests/fixtures/compat_corpus"
SCHEMA_PATH = ROOT / "schemas" / "compatibility_registry.schema.json"

EVIDENCE_PATHS = {
    "primary_registry": "docs/COMPATIBILITY_REGISTRY.json",
    "registry_schema": "schemas/compatibility_registry.schema.json",
    "contract": "docs/specs/section_10_2/bd-2qf_contract.md",
    "verifier": "scripts/check_compat_registry.py",
    "regression_tests": "tests/test_check_compat_registry.py",
    "machine_evidence": "artifacts/section_10_2/bd-2qf/verification_evidence.json",
    "human_summary": "artifacts/section_10_2/bd-2qf/verification_summary.md",
}

VERIFICATION_COMMANDS = [
    {
        "command": "python3 scripts/check_compat_registry.py --json",
        "covers": [
            "primary compatibility registry path",
            "registry schema path",
            "registry structure",
            "typed shim metadata fields",
            "first-tranche operation schemas",
            "Node/Bun error-code parity table",
            "resource budgets and policy hooks",
            "unique behavior IDs",
            "band coverage",
        ],
    },
    {
        "command": "python3 -m pytest tests/test_check_compat_registry.py",
        "covers": [
            "registry verifier checks",
            "typed metadata constants",
            "first-tranche contract requirements",
            "primary implementation evidence path citations",
        ],
    },
]

VALID_BANDS = {"core", "high-value", "edge", "unsafe"}
VALID_SHIM_TYPES = {"native", "polyfill", "bridge", "stub"}
VALID_ORACLE_STATUSES = {"validated", "pending", "not-applicable"}
VALID_SIDE_EFFECT_CATEGORIES = {
    "pure",
    "filesystem_read",
    "filesystem_write",
    "network_egress",
    "network_listener",
    "environment_read",
    "module_graph_read",
}
VALID_POLICY_HOOKS = {"capability", "ssrf", "profile"}
FIRST_TRANCHE_REQUIRED_IDS = {
    "compat:fs:readFile",
    "compat:fs:writeFile",
    "compat:http:request",
    "compat:process:env",
    "compat:module:resolve",
}
FIRST_TRANCHE_REQUIRED_POLICY_HOOKS = {
    "compat:fs:readFile": {"capability", "profile"},
    "compat:fs:writeFile": {"capability", "profile"},
    "compat:http:request": {"capability", "ssrf", "profile"},
    "compat:process:env": {"capability", "profile"},
    "compat:module:resolve": {"capability", "profile"},
}
FIRST_TRANCHE_SIDE_EFFECTS = {
    "compat:fs:readFile": "filesystem_read",
    "compat:fs:writeFile": "filesystem_write",
    "compat:http:request": "network_egress",
    "compat:process:env": "environment_read",
    "compat:module:resolve": "module_graph_read",
}
ID_PATTERN = re.compile(r'^compat:[a-z_]+:[a-zA-Z_]+$')
SCHEMA_ID_PATTERN = re.compile(r'^[a-z0-9]+(-[a-z0-9]+)*-v[0-9]+(\.[0-9]+)?$')
ERROR_CODE_PATTERN = re.compile(r'^(ERR_[A-Z0-9_]+|[A-Z][A-Z0-9_]+)$')


def check_registry_exists() -> dict:
    """REG-EXISTS: Check that COMPATIBILITY_REGISTRY.json exists."""
    check = {"id": "REG-EXISTS", "status": "PASS", "details": {}}
    if not REGISTRY_PATH.exists():
        check["status"] = "FAIL"
        check["details"]["error"] = "docs/COMPATIBILITY_REGISTRY.json not found"
    else:
        check["details"]["path"] = str(REGISTRY_PATH.relative_to(ROOT))
    return check


def check_schema_exists() -> dict:
    """REG-SCHEMA: Check that the JSON schema exists."""
    check = {"id": "REG-SCHEMA", "status": "PASS", "details": {}}
    if not SCHEMA_PATH.exists():
        check["status"] = "FAIL"
        check["details"]["error"] = "schemas/compatibility_registry.schema.json not found"
    else:
        check["details"]["path"] = str(SCHEMA_PATH.relative_to(ROOT))
    return check


def read_json_object(path: Path) -> dict:
    return _json_object(path, path.read_bytes())


def _json_object(path: Path, raw: bytes) -> dict:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"duplicate JSON key in {path.name}")
        return obj

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return obj


def load_registry() -> tuple[dict | None, str | None]:
    """Load and parse the registry JSON."""
    if not REGISTRY_PATH.exists():
        return None, "File not found"
    try:
        data = read_json_object(REGISTRY_PATH)
        return data, None
    except (OSError, ValueError, RecursionError) as e:
        return None, f"Invalid JSON: {e}"


def check_registry_structure() -> dict:
    """REG-STRUCTURE: Check registry has required top-level fields."""
    check = {"id": "REG-STRUCTURE", "status": "PASS", "details": {}}
    data, err = load_registry()
    if err:
        check["status"] = "FAIL"
        check["details"]["error"] = err
        return check

    if data.get("schema_version") != "1.0":
        check["status"] = "FAIL"
        check["details"]["error"] = f"schema_version must be '1.0', got '{data.get('schema_version')}'"
        return check

    if "behaviors" not in data or not isinstance(data["behaviors"], list):
        check["status"] = "FAIL"
        check["details"]["error"] = "Missing or invalid 'behaviors' array"
        return check

    check["details"]["behavior_count"] = len(data["behaviors"])
    return check


def check_entry_fields() -> dict:
    """REG-FIELDS: Check each entry has all required fields with valid values."""
    check = {"id": "REG-FIELDS", "status": "PASS", "details": {"entries": [], "errors": []}}
    data, err = load_registry()
    if err:
        check["status"] = "FAIL"
        check["details"]["error"] = err
        return check

    required_fields = [
        "id",
        "api_family",
        "api_name",
        "band",
        "shim_type",
        "spec_ref",
        "oracle_status",
        "args_schema",
        "result_schema",
        "error_schema",
        "node_error_codes",
        "bun_error_codes",
        "side_effect_category",
        "resource_budget",
        "policy_hooks",
    ]

    for i, entry in enumerate(data.get("behaviors", [])):
        entry_errors = []

        # Check required fields
        for field in required_fields:
            if field not in entry or not entry[field]:
                entry_errors.append(f"missing or empty '{field}'")

        # Validate ID format
        entry_id = entry.get("id", "")
        if entry_id and not ID_PATTERN.match(entry_id):
            entry_errors.append(f"invalid id format: '{entry_id}'")

        # Validate enum fields
        band = entry.get("band", "")
        if band and band not in VALID_BANDS:
            entry_errors.append(f"invalid band: '{band}'")

        shim_type = entry.get("shim_type", "")
        if shim_type and shim_type not in VALID_SHIM_TYPES:
            entry_errors.append(f"invalid shim_type: '{shim_type}'")

        oracle_status = entry.get("oracle_status", "")
        if oracle_status and oracle_status not in VALID_ORACLE_STATUSES:
            entry_errors.append(f"invalid oracle_status: '{oracle_status}'")

        for schema_field in ("args_schema", "result_schema", "error_schema"):
            schema_id = entry.get(schema_field, "")
            if schema_id and not SCHEMA_ID_PATTERN.match(schema_id):
                entry_errors.append(f"invalid {schema_field}: '{schema_id}'")

        for code_field in ("node_error_codes", "bun_error_codes"):
            codes = entry.get(code_field)
            if not isinstance(codes, list) or not codes:
                entry_errors.append(f"'{code_field}' must be a non-empty array")
            else:
                invalid_codes = [
                    code for code in codes
                    if not isinstance(code, str) or not ERROR_CODE_PATTERN.match(code)
                ]
                if invalid_codes:
                    entry_errors.append(f"invalid {code_field}: {invalid_codes}")

        side_effect_category = entry.get("side_effect_category", "")
        if side_effect_category and side_effect_category not in VALID_SIDE_EFFECT_CATEGORIES:
            entry_errors.append(f"invalid side_effect_category: '{side_effect_category}'")

        budget = entry.get("resource_budget")
        budget_fields = ("max_input_bytes", "max_output_bytes", "max_duration_ms", "max_side_effects")
        if not isinstance(budget, dict):
            entry_errors.append("'resource_budget' must be an object")
        else:
            for field in budget_fields:
                value = budget.get(field)
                if not isinstance(value, int):
                    entry_errors.append(f"resource_budget.{field} must be an integer")
                elif field == "max_duration_ms" and value < 1:
                    entry_errors.append("resource_budget.max_duration_ms must be >= 1")
                elif field != "max_duration_ms" and value < 0:
                    entry_errors.append(f"resource_budget.{field} must be >= 0")
            unknown_budget_fields = sorted(set(budget) - set(budget_fields))
            if unknown_budget_fields:
                entry_errors.append(f"unknown resource_budget fields: {unknown_budget_fields}")

        policy_hooks = entry.get("policy_hooks")
        if not isinstance(policy_hooks, list) or not policy_hooks:
            entry_errors.append("'policy_hooks' must be a non-empty array")
        else:
            invalid_hooks = [hook for hook in policy_hooks if hook not in VALID_POLICY_HOOKS]
            if invalid_hooks:
                entry_errors.append(f"invalid policy_hooks: {invalid_hooks}")
            if len(policy_hooks) != len(set(policy_hooks)):
                entry_errors.append("policy_hooks must not contain duplicates")

        if entry_errors:
            check["status"] = "FAIL"
            for e in entry_errors:
                check["details"]["errors"].append(f"behaviors[{i}] ({entry_id}): {e}")

        check["details"]["entries"].append({
            "id": entry_id,
            "band": band,
            "shim_type": shim_type,
            "side_effect_category": side_effect_category,
            "valid": len(entry_errors) == 0,
        })

    return check


def check_unique_ids() -> dict:
    """REG-UNIQUE: Check that all behavior IDs are unique."""
    check = {"id": "REG-UNIQUE", "status": "PASS", "details": {}}
    data, err = load_registry()
    if err:
        check["status"] = "FAIL"
        check["details"]["error"] = err
        return check

    ids = [b.get("id", "") for b in data.get("behaviors", [])]
    seen = set()
    duplicates = []
    for bid in ids:
        if bid in seen:
            duplicates.append(bid)
        seen.add(bid)

    check["details"]["total_ids"] = len(ids)
    check["details"]["unique_ids"] = len(seen)
    if duplicates:
        check["status"] = "FAIL"
        check["details"]["duplicates"] = duplicates
    return check


def check_band_coverage() -> dict:
    """REG-COVERAGE: Check that at least one entry exists per band with entries."""
    check = {"id": "REG-COVERAGE", "status": "PASS", "details": {"bands_represented": {}}}
    data, err = load_registry()
    if err:
        check["status"] = "FAIL"
        check["details"]["error"] = err
        return check

    bands_found = set()
    for entry in data.get("behaviors", []):
        band = entry.get("band", "")
        if band in VALID_BANDS:
            bands_found.add(band)

    for band in VALID_BANDS:
        check["details"]["bands_represented"][band] = band in bands_found

    # At minimum, core and high-value should have entries
    if "core" not in bands_found:
        check["status"] = "FAIL"
        check["details"]["error"] = "No 'core' band entries in registry"
    return check


def check_first_tranche_contracts() -> dict:
    """REG-FIRST-TRANCHE: Check required first-tranche operation contracts."""
    check = {"id": "REG-FIRST-TRANCHE", "status": "PASS", "details": {"errors": []}}
    data, err = load_registry()
    if err:
        check["status"] = "FAIL"
        check["details"]["error"] = err
        return check

    by_id = {entry.get("id"): entry for entry in data.get("behaviors", [])}
    missing = sorted(FIRST_TRANCHE_REQUIRED_IDS - set(by_id))
    check["details"]["required_ids"] = sorted(FIRST_TRANCHE_REQUIRED_IDS)
    check["details"]["present_ids"] = sorted(set(by_id) & FIRST_TRANCHE_REQUIRED_IDS)

    if missing:
        check["status"] = "FAIL"
        check["details"]["errors"].append(f"missing first-tranche ids: {missing}")

    for entry_id in sorted(FIRST_TRANCHE_REQUIRED_IDS & set(by_id)):
        entry = by_id[entry_id]
        expected_hooks = FIRST_TRANCHE_REQUIRED_POLICY_HOOKS[entry_id]
        actual_hooks = set(entry.get("policy_hooks", []))
        missing_hooks = sorted(expected_hooks - actual_hooks)
        if missing_hooks:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{entry_id} missing policy hooks: {missing_hooks}")

        expected_side_effect = FIRST_TRANCHE_SIDE_EFFECTS[entry_id]
        actual_side_effect = entry.get("side_effect_category")
        if actual_side_effect != expected_side_effect:
            check["status"] = "FAIL"
            check["details"]["errors"].append(
                f"{entry_id} side_effect_category must be {expected_side_effect}, got {actual_side_effect}"
            )

        for schema_field in ("args_schema", "result_schema", "error_schema"):
            if not entry.get(schema_field):
                check["status"] = "FAIL"
                check["details"]["errors"].append(f"{entry_id} missing {schema_field}")

    return check


def check_error_parity_table() -> dict:
    """REG-ERROR-PARITY: Check first-tranche Node/Bun error tables are documented."""
    check = {"id": "REG-ERROR-PARITY", "status": "PASS", "details": {"errors": []}}
    data, err = load_registry()
    if err:
        check["status"] = "FAIL"
        check["details"]["error"] = err
        return check

    by_id = {entry.get("id"): entry for entry in data.get("behaviors", [])}
    for entry_id in sorted(FIRST_TRANCHE_REQUIRED_IDS):
        entry = by_id.get(entry_id)
        if entry is None:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{entry_id} missing from registry")
            continue

        node_codes = entry.get("node_error_codes", [])
        bun_codes = entry.get("bun_error_codes", [])
        if not node_codes:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{entry_id} missing node_error_codes")
        if not bun_codes:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{entry_id} missing bun_error_codes")
        if node_codes and bun_codes and not (set(node_codes) & set(bun_codes)):
            check["status"] = "FAIL"
            check["details"]["errors"].append(
                f"{entry_id} has no shared Node/Bun error-code parity entries"
            )

    return check


class Fixture(NamedTuple):
    family: str
    band: str
    risk_band: str
    manifest: str


def _manifest_cases(path: Path, manifest: dict, corpus_dir: Path, fixtures: dict[str, Fixture]) -> None:
    if manifest.get("schema_version") not in ("compat-corpus-fixture-v1", "compat-corpus-fixture-v2"):
        raise ValueError(f"unsupported corpus manifest {path}")
    if not isinstance(manifest.get("cases"), list) or not manifest["cases"]:
        raise ValueError(f"empty corpus manifest {path}")
    ref = (CORPUS_DIR.relative_to(ROOT) / path.relative_to(corpus_dir)).as_posix()
    for case in manifest["cases"]:
        tid = case["id"]
        if not isinstance(tid, str) or not tid.strip() or tid in fixtures:
            raise ValueError(f"invalid or duplicate fixture_id: {tid}")
        fixtures[tid] = Fixture(manifest["api_family"], case["band"], case["risk_band"], ref)


def read_fixture_index(corpus_dir: Path = CORPUS_DIR) -> dict[str, Fixture]:
    """Only direct family manifests own IDs. Guest package JSON never contributes cases."""
    fixtures = {}
    for path in sorted(corpus_dir.glob("*/manifest.json")):
        _manifest_cases(path, read_json_object(path), corpus_dir, fixtures)
    if not fixtures:
        raise ValueError("no corpus fixtures found")
    return fixtures


def release_corpus_snapshot(corpus_dir: Path = CORPUS_DIR) -> tuple[str, dict[str, Fixture]]:
    """Reproduce compat_corpus_run::content_addressed_corpus_version from checkout bytes.

    The release verifier chooses the root. A report's corpus_root is never opened.
    """
    fixtures: dict[str, Fixture] = {}
    manifests = {}
    cases = {}
    support_dirs = set()
    staged = set()
    project_roots = set()
    project_file_count = 0
    remaining = 128 << 20

    def read(path: Path, limit: int = 256 << 10) -> bytes:
        nonlocal remaining
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or unsafe corpus file {path}")
        with path.open("rb") as stream:
            raw = stream.read(min(limit, remaining) + 1)
        remaining -= len(raw)
        if len(raw) > limit or remaining < 0:
            raise ValueError(f"corpus input exceeds byte limit at {path}")
        return raw

    def member(family: Path, name: str, *, project: bool = False) -> Path:
        if not isinstance(name, str) or "\\" in name or any(p in ("", ".", "..") for p in name.split("/")):
            raise ValueError(f"invalid corpus member {name!r}")
        if project and (
            len(name.encode()) > 4096 or name.strip() != name or name.startswith("-")
            or ":" in name or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name)
            or len(name.split("/")) > 64
            or {".git", ".beads", ".franken-node", "franken_node.toml"}.intersection(name.lower().split("/"))
        ):
            raise ValueError(f"invalid project member {name!r}")
        path = family
        for component in name.split("/"):
            path = path / component
            if path.is_symlink():
                raise ValueError(f"symlink in corpus member {name!r}")
        if not path.is_relative_to(family):
            raise ValueError(f"nonlocal corpus member {name!r}")
        return path

    if corpus_dir.is_symlink():
        raise ValueError("unsafe corpus root")
    for family in sorted(corpus_dir.iterdir()):
        if family.is_symlink() or not (family.is_dir() or family.is_file()):
            raise ValueError(f"unsafe corpus entry {family}")
        if family.is_file():
            continue
        path = family / "manifest.json"
        raw = read(path, 1 << 20)
        manifests[path] = raw
        manifest = _json_object(path, raw)
        _manifest_cases(path, manifest, corpus_dir, fixtures)
        if not isinstance(manifest["api_family"], str) or not manifest["api_family"].strip():
            raise ValueError(f"invalid family in {path}")
        if len(fixtures) > 4096:
            raise ValueError("too many corpus cases")
        for case in manifest["cases"]:
            if (case["band"] not in ("core", "high-value", "edge")
                    or case["risk_band"] not in ("critical", "high", "medium", "low")):
                raise ValueError(f"invalid case classification in {path}")
            entry = member(family, case["file"], project="project_files" in case)
            if entry in staged:
                raise ValueError(f"duplicate corpus entry {entry}")
            staged.add(entry)
            project = None
            if "project_files" in case:
                files = case["project_files"]
                if (manifest["schema_version"] != "compat-corpus-fixture-v2"
                        or not isinstance(files, list) or len(files) > 64 or len(set(files)) != len(files)):
                    raise ValueError(f"invalid project files for {case['id']}")
                project_file_count += len(files)
                if project_file_count > 4096 or entry.parent == family or entry.parent in project_roots:
                    raise ValueError(f"invalid project layout for {case['id']}")
                project_roots.add(entry.parent)
                project = [member(family, name, project=True) for name in files]
                if any(entry.parent not in p.parents or p == entry for p in project):
                    raise ValueError(f"invalid project path for {case['id']}")
            else:
                for parent in entry.parents:
                    support_dirs.add(parent)
                    if parent == family:
                        break
            cases[case["id"]] = (entry, manifest.get("investigation_bead_id"), project)

    if not cases:
        raise ValueError("invalid corpus case count")
    for entry, _, project in cases.values():
        own = entry.parent if project is not None else None
        if any(parent != own and parent in project_roots for parent in entry.parents):
            raise ValueError(f"overlapping corpus projects at {entry}")
    projects = any(project is not None for _, _, project in cases.values())
    version = "v3" if projects else "v2"
    digest = hashlib.sha256(f"ccg_corpus_content_version_{version}\0".encode())

    def count(n: int) -> None:
        digest.update(n.to_bytes(8, "big"))

    def field(raw: bytes) -> None:
        count(len(raw))
        digest.update(raw)

    def relative(path: Path) -> str:
        return path.relative_to(corpus_dir).as_posix()

    digest.update(b"manifests\0")
    count(len(manifests))
    for path in sorted(manifests, key=relative):
        field(relative(path).encode())
        field(manifests[path])
    digest.update(b"cases\0")
    count(len(cases))
    for tid, (entry, bead, project) in sorted(cases.items()):
        digest.update(b"case\0")
        for value in (tid, relative(entry), *fixtures[tid][:3]):
            field(value.encode())
        digest.update(bytes([bead is not None]))
        if bead is not None:
            field(bead.encode())
        field(read(entry))
        if projects:
            digest.update(bytes([project is not None]))
            if project is not None:
                count(len(project))
                for path in sorted(project, key=relative):
                    field(relative(path).encode())
                    field(read(path))
    supports = []
    family_counts = {}
    for parent in support_dirs:
        for path in parent.iterdir():
            if path.name.startswith("_") and (path.is_symlink() or not path.is_dir()):
                if path in staged:
                    raise ValueError(f"support file collides with case {path}")
                supports.append(path)
                name = path.relative_to(corpus_dir).parts[0]
                family_counts[name] = family_counts.get(name, 0) + 1
                if family_counts[name] > 64 or len(supports) > 128:
                    raise ValueError("too many corpus support files")
    digest.update(b"supports\0")
    count(len(supports))
    support_budget = 4 << 20
    for path in sorted(supports, key=lambda p: (p.relative_to(corpus_dir).parts[0], relative(p))):
        field(relative(path).encode())
        raw = read(path)
        support_budget -= len(raw)
        if support_budget < 0:
            raise ValueError("corpus support files exceed byte limit")
        field(raw)
    return f"compat-corpus-{version}-{digest.hexdigest()[:32]}", fixtures


def check_corpus_and_divergence_bindings(
    registry_data: dict | None = None,
    ledger_data: dict | None = None,
    corpus_ids: set[str] | None = None,
    *,
    fixtures: dict[str, Fixture] | None = None,
) -> dict:
    """REG-BINDINGS: Bind operations to specs, policies, real corpus fixture IDs,
    runtime versions, and signed divergences; flag unresolved stubs and <3-fixture APIs."""
    check = {
        "id": "REG-BINDINGS",
        "status": "PASS",
        "details": {
            "errors": [],
            "unresolved_stubs": [],
            "below_three_fixture_floor": [],
            "scope_counts": {"measured_subset": 0, "actual_stub": 0, "policy_diverged_unsafe": 0},
        },
    }
    if registry_data is None:
        registry_data, err = load_registry()
        if err:
            check["status"] = "FAIL"
            check["details"]["error"] = err
            return check
    try:
        if ledger_data is None:
            ledger_data = read_json_object(ROOT / "docs" / "DIVERGENCE_LEDGER.json")
        if fixtures is None:
            fixtures = read_fixture_index()
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        check["status"] = "FAIL"
        check["details"]["errors"].append(f"invalid binding inputs: {error}")
        return check

    ledger_by_id = {}
    for row in ledger_data.get("entries", []):
        did = row.get("id") if isinstance(row, dict) else None
        if not isinstance(did, str) or not did or did in ledger_by_id:
            check["status"] = "FAIL"
            check["details"]["errors"].append("invalid or duplicate divergence ID")
            return check
        ledger_by_id[did] = row
    valid_scopes = {"measured_subset", "actual_stub", "policy_diverged_unsafe"}
    required_policies = {"legacy-risky", "balanced", "strict"}

    seen = set()
    behaviors = registry_data.get("behaviors")
    if not isinstance(behaviors, list) or not behaviors:
        check["status"] = "FAIL"
        check["details"]["errors"].append("no registry behaviors")
        return check
    for entry in behaviors:
        bid = entry.get("id") if isinstance(entry, dict) else None
        if (not isinstance(bid, str) or bid in seen
                or bid != f"compat:{entry.get('api_family')}:{entry.get('api_name')}"):
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: duplicate or mismatched behavior ID")
            continue
        seen.add(bid)
        scope = entry.get("implementation_scope")
        if scope not in valid_scopes:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: invalid or missing implementation_scope={scope!r}")
            continue
        check["details"]["scope_counts"][scope] += 1

        # A passing fixture subset must NEVER certify an entire API
        if entry.get("whole_api_certified") is not False:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: whole_api_certified must be explicitly false")

        if not str(entry.get("spec_version", "")).strip():
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: missing spec_version")

        pol_sup = entry.get("policy_support")
        if not isinstance(pol_sup, dict) or set(pol_sup.keys()) != required_policies:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: policy_support must cover {sorted(required_policies)}")

        obs_ver = entry.get("observed_runtime_versions")
        if not isinstance(obs_ver, dict) or any(
            not isinstance(obs_ver.get(key), str) or not obs_ver[key].strip()
            for key in ("node", "bun", "franken_node")
        ):
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: observed_runtime_versions must pin node/bun/franken_node")

        fids = entry.get("fixture_ids")
        if (not isinstance(fids, list) or not all(isinstance(fid, str) for fid in fids)
                or len(fids) != len(set(fids))):
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: fixture_ids must be a list of unique IDs")
            fids = []

        unknown_fids = [fid for fid in fids if fid not in fixtures or (corpus_ids is not None and fid not in corpus_ids)]
        if unknown_fids:
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: unknown corpus fixture_ids={unknown_fids}")

        fref = entry.get("fixture_ref")
        wrong_owner = any(
            fid in fixtures and (fixtures[fid].manifest != fref or fixtures[fid].family != entry.get("api_family"))
            for fid in fids
        )
        if wrong_owner or bool(fids) != (fref is not None):
            check["status"] = "FAIL"
            check["details"]["errors"].append(f"{bid}: fixture IDs do not belong to declared family and manifest {fref}")

        if scope == "measured_subset":
            if not fids or fref is None:
                check["status"] = "FAIL"
                check["details"]["errors"].append(f"{bid}: measured_subset requires non-empty fixture_ids and fixture_ref")
            if entry.get("band") in ("core", "high-value") and len(fids) < 3:
                if entry.get("oracle_status") != "pending":
                    check["status"] = "FAIL"
                    check["details"]["errors"].append(f"{bid}: fewer than three fixtures must remain pending")
                check["details"]["below_three_fixture_floor"].append(
                    {"id": bid, "band": entry.get("band"), "fixture_count": len(fids)}
                )
        elif scope == "actual_stub":
            check["details"]["unresolved_stubs"].append(
                {"id": bid, "band": entry.get("band"), "oracle_status": entry.get("oracle_status")}
            )
            if entry.get("oracle_status") == "validated":
                check["status"] = "FAIL"
                check["details"]["errors"].append(f"{bid}: actual_stub cannot claim oracle_status=validated")
        elif scope == "policy_diverged_unsafe":
            div_ids = entry.get("divergence_ids") or []
            if not div_ids:
                check["status"] = "FAIL"
                check["details"]["errors"].append(f"{bid}: policy_diverged_unsafe must cite reviewed divergence_ids")
            for did in div_ids:
                if did not in ledger_by_id:
                    check["status"] = "FAIL"
                    check["details"]["errors"].append(f"{bid}: unknown divergence_id={did}")
                elif ledger_by_id[did].get("status") != "accepted":
                    check["status"] = "FAIL"
                    check["details"]["errors"].append(f"{bid}: divergence {did} is not accepted")
                elif ledger_by_id[did].get("behavior_id") != bid:
                    check["status"] = "FAIL"
                    check["details"]["errors"].append(
                        f"{bid}: divergence {did} links to {ledger_by_id[did].get('behavior_id')!r}"
                    )

    return check


def build_report(timestamp: str) -> dict:
    checks = [
        check_registry_exists(),
        check_schema_exists(),
        check_registry_structure(),
        check_entry_fields(),
        check_unique_ids(),
        check_band_coverage(),
        check_first_tranche_contracts(),
        check_error_parity_table(),
        check_corpus_and_divergence_bindings(),
    ]

    failing = [c for c in checks if c["status"] == "FAIL"]
    verdict = "PASS" if not failing else "FAIL"

    return {
        "gate": "compatibility_registry_verification",
        "section": "10.2",
        "verdict": verdict,
        "timestamp": timestamp,
        "evidence_paths": EVIDENCE_PATHS,
        "verification_commands": VERIFICATION_COMMANDS,
        "checks": checks,
        "summary": {
            "total_checks": len(checks),
            "passing_checks": sum(1 for c in checks if c["status"] == "PASS"),
            "failing_checks": len(failing),
        },
    }


def main():
    logger = configure_test_logging("check_compat_registry")
    json_output = "--json" in sys.argv
    timestamp = datetime.now(timezone.utc).isoformat()
    report = build_report(timestamp)

    if json_output:
        print(json.dumps(report, indent=2))
    else:
        print("=== Compatibility Behavior Registry Verifier ===")
        print(f"Timestamp: {timestamp}")
        print()
        for c in report["checks"]:
            icon = "OK" if c["status"] == "PASS" else "FAIL"
            print(f"  [{icon}] {c['id']}")
            if c["status"] == "FAIL":
                details = c.get("details", {})
                if "error" in details:
                    print(f"       Error: {details['error']}")
                if "errors" in details:
                    for e in details["errors"][:5]:
                        print(f"       Error: {e}")
        print()
        print(f"Checks: {report['summary']['passing_checks']}/{report['summary']['total_checks']} pass")
        print(f"Verdict: {report['verdict']}")

    sys.exit(0 if report["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()
