#!/usr/bin/env python3
"""Verify sibling pin lock coherence, Cargo.lock generation bounds, and main-branch CI gates."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, NamedTuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SIBLINGS_TSV = ROOT / "packaging" / "source-siblings.tsv"
DEFAULT_CARGO_LOCK = ROOT / "Cargo.lock"
DEFAULT_WORKFLOWS_DIR = ROOT / ".github" / "workflows"
DEFAULT_ACTION_YML = ROOT / ".github" / "actions" / "franken-siblings" / "action.yml"

REQUIRED_SIBLINGS = ("frankentui", "fastapi_rust", "sqlmodel_rust")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
ENGINE_REF_FLAG_RE = re.compile(
    r"""--engine-ref(?:\s+|=)("[^"]*"|'[^']*'|\$\{\{[^}]*\}\}|[^\s\\]+)(?=\s|$)"""
)

CARDINALITY_ONE_PREFIXES = (
    "asupersync",
    "franken-",
    "fsqlite",
    "fastapi",
    "ftui",
    "sqlmodel",
)

CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"

# Narrow, expiring waiver ONLY for published crates.io `fsqlite 0.1.19`
# transitive pins (local frankensqlite diverged to async under 0.1.19; tracked
# by bd-6n2xv). Every local and sibling crate converges strictly on 0.7.0.
ACTIVE_MULTI_GEN_WAIVERS: dict[str, dict[str, Any]] = {
    "asupersync": {
        "waived_versions": ("0.3.10",),
        "allowed_importers": (
            "fsqlite-core 0.1.19",
            "fsqlite-mvcc 0.1.19",
            "fsqlite-types 0.1.19",
            "fsqlite-vdbe 0.1.19",
            "fsqlite-vfs 0.1.19",
            "fsqlite-wal 0.1.19",
        ),
        "bead_id": "bd-6n2xv",
        "expires_on": "2027-06-30",
        "reason": "published crates.io fsqlite 0.1.19 sync API pin (local frankensqlite diverged to async)",
    },
    "franken-decision": {
        "waived_versions": ("0.3.10",),
        "allowed_importers": ("asupersync 0.3.10",),
        "bead_id": "bd-6n2xv",
        "expires_on": "2027-06-30",
        "reason": "transitive dependency of waived asupersync 0.3.10 via published fsqlite 0.1.19",
    },
    "franken-evidence": {
        "waived_versions": ("0.3.10",),
        "allowed_importers": ("asupersync 0.3.10", "franken-decision 0.3.10"),
        "bead_id": "bd-6n2xv",
        "expires_on": "2027-06-30",
        "reason": "transitive dependency of waived asupersync 0.3.10 via published fsqlite 0.1.19",
    },
    "franken-kernel": {
        "waived_versions": ("0.3.10",),
        "allowed_importers": ("asupersync 0.3.10", "franken-decision 0.3.10"),
        "bead_id": "bd-6n2xv",
        "expires_on": "2027-06-30",
        "reason": "transitive dependency of waived asupersync 0.3.10 via published fsqlite 0.1.19",
    },
}

MAX_CRATE_GENERATIONS = {
    # All sibling crates converge strictly to cardinality-1. Only the explicit,
    # narrow, expiring ACTIVE_MULTI_GEN_WAIVERS entries above may admit a
    # second version (published fsqlite 0.1.19 -> 0.3.10) unless
    # --strict-single-gen is enabled.
    "asupersync": 1,
    "fastapi-core": 1,
    "fastapi-http": 1,
    "franken-kernel": 1,
    "franken-decision": 1,
    "franken-evidence": 1,
    "fsqlite-error": 1,
    "sqlmodel-core": 1,
    "ftui-core": 1,
}

REQUIRED_MAIN_PUSH_WORKFLOWS = (
    "coverage-report.yml",
    "mutants-gate.yml",
    "perf-bead-tests.yml",
    "verification-target-compile-gate.yml",
)

ENGINE_PINNED_WORKFLOWS = (
    "dist.yml",
    "mutants-gate.yml",
    "inline-lib-tests-gate.yml",
    "module-graph.yml",
    "native-egress.yml",
    "native-migration-validation.yml",
)


def check_siblings_tsv(siblings_tsv: Path, check_local_git: bool = True) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not siblings_tsv.is_file():
        return [{"check": "siblings_tsv_exists", "pass": False, "detail": f"missing {siblings_tsv}"}]

    rows: dict[str, str] = {}
    malformed: list[str] = []
    for lineno, raw_line in enumerate(siblings_tsv.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 2 or not SHA40_RE.match(parts[1]):
            malformed.append(f"L{lineno}:{raw_line}")
            continue
        rows[parts[0]] = parts[1]

    checks.append(
        {
            "check": "siblings_tsv_well_formed",
            "pass": len(malformed) == 0,
            "detail": "all rows valid 40-hex SHAs" if not malformed else f"malformed={malformed}",
        }
    )

    for repo in REQUIRED_SIBLINGS:
        sha = rows.get(repo)
        checks.append(
            {
                "check": f"sibling_pinned:{repo}",
                "pass": sha is not None,
                "detail": sha or "MISSING",
            }
        )
        if sha and check_local_git:
            sibling_dir = siblings_tsv.parent.parent.parent / repo
            if (sibling_dir / ".git").exists():
                proc = subprocess.run(
                    ["git", "-C", str(sibling_dir), "cat-file", "-t", sha],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                is_commit = proc.returncode == 0 and proc.stdout.strip() == "commit"
                checks.append(
                    {
                        "check": f"sibling_commit_resolvable:{repo}",
                        "pass": is_commit,
                        "detail": f"{sha} ({proc.stdout.strip() or proc.stderr.strip()})",
                    }
                )
    return checks


def _trace_importers_from_packages(
    packages: list[dict[str, Any]], target_versions: dict[str, list[str]]
) -> dict[str, dict[str, list[str]]]:
    """Return {crate_name: {version: sorted_importers}} for the requested crates."""
    if not target_versions:
        return {}
    importers: dict[str, dict[str, set[str]]] = {
        crate: {ver: set() for ver in vers} for crate, vers in target_versions.items()
    }
    for pkg in packages:
        pkg_name = pkg.get("name")
        pkg_ver = pkg.get("version")
        if not isinstance(pkg_name, str) or not isinstance(pkg_ver, str):
            continue
        pkg_label = f"{pkg_name} {pkg_ver}"
        for dep in pkg.get("dependencies", []):
            if not isinstance(dep, str):
                continue
            parts = dep.split()
            if len(parts) >= 2 and parts[0] in importers and parts[1] in importers[parts[0]]:
                importers[parts[0]][parts[1]].add(pkg_label)
            elif len(parts) == 1 and parts[0] in importers and len(importers[parts[0]]) == 1:
                only_ver = next(iter(importers[parts[0]]))
                importers[parts[0]][only_ver].add(pkg_label)
    return {
        crate: {ver: sorted(srcs) for ver, srcs in ver_map.items()}
        for crate, ver_map in importers.items()
    }


def _check_substrate_edges(
    packages: list[dict[str, Any]], versions: dict[str, set[str]]
) -> dict[str, Any]:
    """Resolve Cargo's name [version [(source)]] edges before counting importers."""
    problems: list[str] = []
    sources: dict[tuple[str, str], str | None] = {}
    for pkg in packages:
        name, ver = pkg.get("name"), pkg.get("version")
        # A package omitted by the importer trace cannot establish that every
        # consumer of a waived version is authorized, even outside the suite.
        if not all(isinstance(part, str) and part.strip() for part in (name, ver)):
            problems.append(f"invalid package identity: name={name!r} version={ver!r}")
            continue
        if not name.startswith(CARDINALITY_ONE_PREFIXES):
            continue
        source = pkg.get("source")
        if (name, ver) in sources:
            problems.append(
                f"duplicate package {name} {ver}: {sources[name, ver]!r} and {source!r}"
            )
        sources[name, ver] = source

    for pkg in packages:
        importer = f"{pkg.get('name')} {pkg.get('version')}"
        dependencies = pkg.get("dependencies", [])
        if not isinstance(dependencies, list):
            problems.append(f"{importer}: dependencies must be an array")
            continue
        for dep in dependencies:
            if not isinstance(dep, str):
                problems.append(f"{importer}: malformed dependency {dep!r}")
                continue
            parts = dep.split()
            if not parts or not parts[0].startswith(CARDINALITY_ONE_PREFIXES):
                continue
            name = parts[0]
            candidates = versions.get(name, set())
            if len(parts) == 1 and len(candidates) != 1:
                problems.append(f"{importer} -> {dep}: expected one version, found {sorted(candidates)}")
                continue
            ver = parts[1] if len(parts) > 1 else next(iter(candidates))
            if (name, ver) not in sources:
                problems.append(f"{importer} -> {dep}: unresolved, found {sorted(candidates)}")
                continue
            source = sources[name, ver]
            if len(parts) > 2 and (not source or parts[2:] != [f"({source})"]):
                problems.append(f"{importer} -> {dep}: source mismatch, found {source!r}")
            waiver = ACTIVE_MULTI_GEN_WAIVERS.get(name)
            if waiver and ver in waiver["waived_versions"]:
                if source != CRATES_IO_SOURCE or pkg.get("source") != CRATES_IO_SOURCE:
                    problems.append(f"{importer} -> {dep}: waiver requires two crates.io packages")
    return {
        "check": "cargo_lock:substrate_package_identity",
        "pass": not problems,
        "detail": "; ".join(problems) or f"resolved {len(sources)} substrate packages",
    }


def _evaluate_crate_cardinality(
    crate_name: str,
    versions: list[str],
    importers_by_ver: dict[str, list[str]],
    *,
    strict_single_gen: bool,
    today: datetime.date,
) -> tuple[bool, str]:
    """Enforce cardinality-1 unless a narrow, unexpired, importer-checked waiver applies."""
    if not versions:
        return False, "count=0 versions=[]"
    waiver = ACTIVE_MULTI_GEN_WAIVERS.get(crate_name)
    if len(versions) == 1:
        if waiver and versions[0] in waiver["waived_versions"]:
            return False, f"only waived version present: versions={versions}, missing 0.7.0"
        return True, f"count=1 max=1 strict_single_gen={strict_single_gen} versions={versions}"
    if strict_single_gen:
        return (
            False,
            f"count={len(versions)} max=1 strict_single_gen=True versions={versions} importers={importers_by_ver}",
        )

    if waiver is None:
        return (
            False,
            f"unwaived multi-generation crate count={len(versions)} versions={versions} importers={importers_by_ver}",
        )

    expires_on = datetime.date.fromisoformat(waiver["expires_on"])
    if today > expires_on:
        return (
            False,
            f"expired waiver ({waiver['bead_id']} expired {waiver['expires_on']} < {today.isoformat()}) versions={versions}",
        )

    waived_set = set(waiver["waived_versions"])
    remaining = [v for v in versions if v not in waived_set]
    if remaining != ["0.7.0"]:
        return (
            False,
            f"waiver requires one converged 0.7.0: remaining={remaining} waived={sorted(waived_set)} all={versions}",
        )

    allowed_importers = waiver["allowed_importers"]
    unauthorized: dict[str, list[str]] = {}
    for wver in sorted(waived_set & set(versions)):
        srcs = importers_by_ver.get(wver, [])
        bad = [s for s in srcs if s not in allowed_importers]
        if bad or not srcs:
            unauthorized[wver] = bad or ["<no authorized importer found>"]
    if unauthorized:
        return (
            False,
            f"waiver {waiver['bead_id']} violated by unauthorized importers: {unauthorized}",
        )

    return (
        True,
        f"count={len(versions)} converged={remaining} waived={sorted(waived_set & set(versions))} "
        f"waiver={waiver['bead_id']} expires={waiver['expires_on']}",
    )


class LockAnalysis(NamedTuple):
    checks: list[dict[str, Any]]
    digest: str | None
    duplicates: dict[str, list[str]]
    importers: dict[str, dict[str, list[str]]]


def check_cargo_lock(
    cargo_lock: Path,
    *,
    strict_single_gen: bool = False,
    today: datetime.date | None = None,
) -> LockAnalysis:
    # All checks, importer details and the digest must refer to one read.
    if not cargo_lock.is_file():
        missing = {"check": "cargo_lock_exists", "pass": False, "detail": f"missing {cargo_lock}"}
        return LockAnalysis([missing], None, {}, {})
    try:
        raw = cargo_lock.read_bytes()
        packages = tomllib.loads(raw.decode("utf-8")).get("package")
        if not isinstance(packages, list) or not all(isinstance(pkg, dict) for pkg in packages):
            raise ValueError("expected an array of package tables")
        for pkg in packages:
            if not isinstance(pkg.get("dependencies", []), list):
                raise ValueError(f"{pkg.get('name')}: dependencies must be an array")
    except (OSError, ValueError) as error:
        invalid = {"check": "cargo_lock:parse", "pass": False, "detail": str(error)}
        return LockAnalysis([invalid], None, {}, {})

    checks: list[dict[str, Any]] = []
    effective_today = today or datetime.date.today()
    versions_by_name: dict[str, set[str]] = {}
    node_deps: list[str] = []
    fastapi_http_entries: list[list[str]] = []
    sqlmodel_core_entries: list[list[str]] = []
    for pkg in packages:
        name = pkg.get("name")
        ver = pkg.get("version")
        if isinstance(name, str) and isinstance(ver, str):
            versions_by_name.setdefault(name, set()).add(ver)
        if name == "frankenengine-node":
            node_deps = [d for d in pkg.get("dependencies", []) if isinstance(d, str)]
        elif name == "fastapi-http":
            fastapi_http_entries.append(
                [d for d in pkg.get("dependencies", []) if isinstance(d, str)]
            )
        elif name == "sqlmodel-core":
            sqlmodel_core_entries.append(
                [d for d in pkg.get("dependencies", []) if isinstance(d, str)]
            )

    asupersync_versions = sorted(versions_by_name.get("asupersync", set()))
    node_asupersync = [d for d in node_deps if d == "asupersync" or d.startswith("asupersync ")]
    fastapi_asupersync = sorted(
        {
            d
            for deps in fastapi_http_entries
            for d in deps
            if d == "asupersync" or d.startswith("asupersync ")
        }
    )
    node_uses_07 = (
        len(node_asupersync) == 1 and node_asupersync[0].startswith("asupersync 0.7.")
    ) or (
        node_asupersync == ["asupersync"]
        and len(asupersync_versions) == 1
        and asupersync_versions[0].startswith("0.7.")
    )
    checks.append(
        {
            "check": "cargo_lock:frankenengine_node_asupersync_0_7",
            "pass": node_uses_07,
            "detail": f"node_dep={node_asupersync} all_versions={asupersync_versions}",
        }
    )

    same_asupersync_as_fastapi = (
        bool(node_asupersync)
        and len(fastapi_http_entries) == 1
        and bool(fastapi_asupersync)
        and node_asupersync == fastapi_asupersync
    )
    checks.append(
        {
            "check": "cargo_lock:node_and_fastapi_share_asupersync",
            "pass": same_asupersync_as_fastapi,
            "detail": f"node={node_asupersync} fastapi_http={fastapi_asupersync}",
        }
    )

    if sqlmodel_core_entries:
        sqlmodel_asupersync = sorted(
            {
                d
                for deps in sqlmodel_core_entries
                for d in deps
                if d == "asupersync" or d.startswith("asupersync ")
            }
        )
        same_asupersync_as_sqlmodel = (
            bool(node_asupersync)
            and len(sqlmodel_core_entries) == 1
            and bool(sqlmodel_asupersync)
            and node_asupersync == sqlmodel_asupersync
        )
        checks.append(
            {
                "check": "cargo_lock:node_and_sqlmodel_share_asupersync",
                "pass": same_asupersync_as_sqlmodel,
                "detail": f"node={node_asupersync} sqlmodel_core={sqlmodel_asupersync}",
            }
        )

    prefix_crates = {
        name
        for name in versions_by_name
        if name.startswith(CARDINALITY_ONE_PREFIXES)
    }
    multi_gen_targets = {
        name: sorted(versions_by_name[name])
        for name in sorted(prefix_crates | set(MAX_CRATE_GENERATIONS))
        if len(versions_by_name.get(name, set())) > 1
    }
    importers_map = _trace_importers_from_packages(packages, multi_gen_targets)

    for crate_name in MAX_CRATE_GENERATIONS:
        vers = sorted(versions_by_name.get(crate_name, set()))
        if not vers and crate_name in ("sqlmodel-core", "ftui-core"):
            # Synthetic unit-test lockfiles may omit optional sibling crates.
            continue
        ok, detail = _evaluate_crate_cardinality(
            crate_name,
            vers,
            importers_map.get(crate_name, {}),
            strict_single_gen=strict_single_gen,
            today=effective_today,
        )
        checks.append(
            {
                "check": f"cargo_lock:generation_bound:{crate_name}",
                "pass": ok,
                "detail": detail,
            }
        )

    # Also enforce cardinality-1 across EVERY other package matching our
    # FrankenSuite substrate prefixes so no newly added sub-crate slips past
    # MAX_CRATE_GENERATIONS.
    prefix_violations: list[str] = []
    for crate_name in sorted(prefix_crates - set(MAX_CRATE_GENERATIONS)):
        vers = sorted(versions_by_name[crate_name])
        ok, detail = _evaluate_crate_cardinality(
            crate_name,
            vers,
            importers_map.get(crate_name, {}),
            strict_single_gen=strict_single_gen,
            today=effective_today,
        )
        if not ok:
            prefix_violations.append(f"{crate_name}: {detail}")
    checks.append(
        {
            "check": "cargo_lock:cardinality_one_substrate_prefix_invariant",
            "pass": len(prefix_violations) == 0,
            "detail": (
                f"checked {len(prefix_crates)} substrate crate(s) across {CARDINALITY_ONE_PREFIXES}"
                if not prefix_violations
                else "; ".join(prefix_violations)
            ),
        }
    )
    checks.append(_check_substrate_edges(packages, versions_by_name))
    return LockAnalysis(checks, hashlib.sha256(raw).hexdigest(), multi_gen_targets, importers_map)


def _inspect_local_sibling_drift(
    siblings_root: Path, repo_pins: dict[str, str]
) -> dict[str, dict[str, Any]]:
    """Compare local sibling checkout HEADs against pinned revisions (diagnostic)."""
    drift: dict[str, dict[str, Any]] = {}
    for repo, pinned in sorted(repo_pins.items()):
        repo_dir = siblings_root / repo
        if not (repo_dir / ".git").exists():
            continue
        head_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if head_proc.returncode != 0:
            continue
        head = head_proc.stdout.strip()
        if head != pinned:
            ahead_proc = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-list", "--count", f"{pinned}..HEAD"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            ahead = int(ahead_proc.stdout.strip()) if ahead_proc.returncode == 0 and ahead_proc.stdout.strip().isdigit() else None
            drift[repo] = {
                "pinned": pinned,
                "local_head": head,
                "commits_ahead_of_pin": ahead,
            }
    return drift


def check_workflows(workflows_dir: Path) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for wf_name in REQUIRED_MAIN_PUSH_WORKFLOWS:
        wf_path = workflows_dir / wf_name
        if not wf_path.is_file():
            checks.append({"check": f"workflow_exists:{wf_name}", "pass": False, "detail": "MISSING"})
            continue

        raw = wf_path.read_text(encoding="utf-8")
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            checks.append(
                {
                    "check": f"workflow_yaml_valid:{wf_name}",
                    "pass": False,
                    "detail": str(exc),
                }
            )
            continue
        # PyYAML 1.1 parses bare `on:` as boolean True.
        triggers = data.get("on") if isinstance(data, dict) and "on" in data else data.get(True, {})
        push_cfg = triggers.get("push") if isinstance(triggers, dict) else None
        branches = push_cfg.get("branches", []) if isinstance(push_cfg, dict) else []
        has_main_push = "main" in branches
        checks.append(
            {
                "check": f"workflow_main_push_trigger:{wf_name}",
                "pass": has_main_push,
                "detail": f"push.branches={branches}",
            }
        )

        if wf_name == "coverage-report.yml":
            steps = (
                data.get("jobs", {})
                .get("coverage-report", {})
                .get("steps", [])
            )
            uses_siblings = any(
                isinstance(s, dict)
                and s.get("uses") == "./.github/actions/franken-siblings"
                for s in steps
            )
            gen_steps = [
                s.get("run", "")
                for s in steps
                if isinstance(s, dict) and "llvm-cov" in str(s.get("run", ""))
            ]
            gen_script = "\n".join(gen_steps).strip()
            unconditional_exit_zero = bool(
                re.search(r"(?:^|\n)\s*exit\s+0\s*$", gen_script)
            )
            checks.append(
                {
                    "check": "coverage_report:uses_franken_siblings",
                    "pass": uses_siblings,
                    "detail": "uses ./.github/actions/franken-siblings"
                    if uses_siblings
                    else "missing franken-siblings step",
                }
            )
            checks.append(
                {
                    "check": "coverage_report:no_exit_zero_masking",
                    "pass": bool(gen_script) and not unconditional_exit_zero,
                    "detail": "fails closed on nonzero status or empty lcov"
                    if (gen_script and not unconditional_exit_zero)
                    else "masked by trailing exit 0",
                }
            )

        if wf_name == "verification-target-compile-gate.yml":
            env_map = data.get("env", {}) if isinstance(data, dict) else {}
            blocking_val = str(env_map.get("BLOCKING", ""))
            steps = (
                data.get("jobs", {})
                .get("compile-census", {})
                .get("steps", [])
            )
            uses_siblings = any(
                isinstance(s, dict)
                and s.get("uses") == "./.github/actions/franken-siblings"
                for s in steps
            )
            checks.append(
                {
                    "check": "verification_target_compile_gate:blocking_enabled",
                    "pass": blocking_val == "1",
                    "detail": f"BLOCKING={blocking_val!r}",
                }
            )
            checks.append(
                {
                    "check": "verification_target_compile_gate:uses_franken_siblings",
                    "pass": uses_siblings,
                    "detail": "uses ./.github/actions/franken-siblings"
                    if uses_siblings
                    else "missing franken-siblings step",
                }
            )

    # bd-tenx3.2 / bd-reality-20260923-26n9r.9: scan all workflow files for
    # malformed `--test ''`, masked `cargo fuzz run ... || true`, missing
    # franken-siblings on workspace builds, and missing PR inline-lib shard job.
    bad_empty_test: list[str] = []
    masked_fuzz_run: list[str] = []
    for wf_path in sorted(workflows_dir.glob("*.yml")):
        txt = wf_path.read_text(encoding="utf-8")
        if "--test ''" in txt or '--test ""' in txt:
            bad_empty_test.append(wf_path.name)
        if re.search(r"cargo\s+fuzz\s+run[^\n]*\|\|\s*true", txt):
            masked_fuzz_run.append(wf_path.name)

    checks.append(
        {
            "check": "workflows:no_empty_cargo_test_target",
            "pass": len(bad_empty_test) == 0,
            "detail": "clean" if not bad_empty_test else f"found={bad_empty_test}",
        }
    )
    checks.append(
        {
            "check": "workflows:no_masked_cargo_fuzz_run",
            "pass": len(masked_fuzz_run) == 0,
            "detail": "clean" if not masked_fuzz_run else f"found={masked_fuzz_run}",
        }
    )

    for req_wf, req_job in (
        ("migration-velocity-gate.yml", "migration-velocity-live"),
        ("security-golden-artifacts.yml", "golden-artifacts"),
        ("security-golden-artifacts.yml", "security-fuzzing"),
        ("security-golden-artifacts.yml", "security-integration"),
    ):
        p = workflows_dir / req_wf
        uses_sib = False
        if p.is_file():
            try:
                parsed_wf = yaml.safe_load(p.read_text(encoding="utf-8"))
                steps = (
                    parsed_wf.get("jobs", {}).get(req_job, {}).get("steps", [])
                    if isinstance(parsed_wf, dict)
                    else []
                )
                uses_sib = any(
                    isinstance(s, dict)
                    and s.get("uses") == "./.github/actions/franken-siblings"
                    for s in steps
                )
            except yaml.YAMLError:
                uses_sib = False
        checks.append(
            {
                "check": f"workflow_uses_franken_siblings:{req_wf}:{req_job}",
                "pass": uses_sib,
                "detail": "ok" if uses_sib else "missing ./.github/actions/franken-siblings",
            }
        )

    inline_wf = workflows_dir / "inline-lib-tests-gate.yml"
    has_pr_inline_shards = False
    if inline_wf.is_file():
        try:
            parsed_inline = yaml.safe_load(inline_wf.read_text(encoding="utf-8"))
            jobs_map = parsed_inline.get("jobs", {}) if isinstance(parsed_inline, dict) else {}
            pr_job = jobs_map.get("pr-sharded-inline-lib-tests", {})
            if isinstance(pr_job, dict):
                run_blobs = "\n".join(
                    str(s.get("run", "")) for s in pr_job.get("steps", []) if isinstance(s, dict)
                )
                has_pr_inline_shards = "--run-shards" in run_blobs and "--shard-budget" in run_blobs
        except yaml.YAMLError:
            has_pr_inline_shards = False
    checks.append(
        {
            "check": "inline_lib_tests_gate:pr_sharded_lane_wired",
            "pass": has_pr_inline_shards,
            "detail": "pr-sharded-inline-lib-tests runs --run-shards --shard-budget"
            if has_pr_inline_shards
            else "missing pr-sharded-inline-lib-tests job",
        }
    )

    pr_only_workflows: list[str] = []
    for wf_path in sorted(workflows_dir.glob("*.yml")):
        try:
            parsed_wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(parsed_wf, dict):
            continue
        # PyYAML parses bare `on:` as boolean True key in YAML 1.1.
        triggers = parsed_wf.get("on") if "on" in parsed_wf else parsed_wf.get(True)
        if isinstance(triggers, dict):
            if (
                "pull_request" in triggers
                and "push" not in triggers
                and "schedule" not in triggers
            ):
                pr_only_workflows.append(wf_path.name)
    checks.append(
        {
            "check": "workflows_not_pr_only_on_main_repo",
            "pass": not pr_only_workflows,
            "detail": "all pull_request gates also trigger on push or schedule"
            if not pr_only_workflows
            else f"pr-only workflows: {', '.join(pr_only_workflows)}",
        }
    )

    return checks


def _resolve_engine_ref(value: Any, env: dict[str, Any], *, run_step: bool) -> str:
    """Resolve only the literal env forms used by our checked-in workflows.

    Unknown variables and expressions are returned unchanged so that SHA
    validation rejects them. In particular, a checkout ref is not a shell
    command and must not expand a bare shell variable.
    """
    if not isinstance(value, str):
        return ""
    ref = value.strip() if run_step else value
    quote = ""
    if run_step and len(ref) >= 2 and ref[0] == ref[-1] and ref[0] in ("'", '"'):
        quote = ref[0]
        ref = ref[1:-1]

    expression = re.fullmatch(r"\$\{\{\s*env\.([A-Za-z_]\w*)\s*\}\}", ref)
    variable = (
        re.fullmatch(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})", ref)
        if run_step and quote != "'"
        else None
    )
    name = (
        expression.group(1)
        if expression
        else (variable.group(1) or variable.group(2)) if variable else None
    )
    if name is not None:
        resolved = env.get(name)
        return resolved if isinstance(resolved, str) else ref
    return ref


def _extract_engine_refs(path: Path) -> list[str]:
    if not path.is_file():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return ["<invalid workflow YAML>"]
    if not isinstance(data, dict):
        return ["<invalid workflow mapping>"]

    refs: list[str] = []

    def inherited_env(parent: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
        local = scope.get("env", {})
        return {**parent, **local} if isinstance(local, dict) else parent

    def visit_steps(steps: Any, env: dict[str, Any]) -> None:
        if not isinstance(steps, list):
            return
        for step in steps:
            if not isinstance(step, dict):
                continue
            step_env = inherited_env(env, step)
            run = step.get("run", "")
            if isinstance(run, str):
                matches = list(ENGINE_REF_FLAG_RE.finditer(run))
                refs.extend(
                    _resolve_engine_ref(match.group(1), step_env, run_step=True)
                    for match in matches
                )
                if len(matches) != len(re.findall(r"--engine-ref(?:\s|=|$)", run)):
                    refs.append("<missing or unsupported engine-ref argument>")

            with_cfg = step.get("with", {})
            if (
                isinstance(with_cfg, dict)
                and str(with_cfg.get("repository", "")).lower()
                == "dicklesworthstone/franken_engine"
            ):
                refs.append(
                    _resolve_engine_ref(with_cfg.get("ref", ""), step_env, run_step=False)
                )

    workflow_env = inherited_env({}, data)
    runs = data.get("runs", {})
    if isinstance(runs, dict):
        visit_steps(runs.get("steps", []), workflow_env)
    jobs = data.get("jobs", {})
    if isinstance(jobs, dict):
        for job in jobs.values():
            if isinstance(job, dict):
                visit_steps(job.get("steps", []), inherited_env(workflow_env, job))
    return refs


def check_engine_pin_coherence(
    workflows_dir: Path,
    action_yml: Path = DEFAULT_ACTION_YML,
    check_local_git: bool = True,
) -> tuple[list[dict[str, Any]], str | None]:
    checks: list[dict[str, Any]] = []
    action_refs = _extract_engine_refs(action_yml)
    canonical_ref = action_refs[0] if len(action_refs) == 1 and SHA40_RE.fullmatch(action_refs[0]) else None
    checks.append(
        {
            "check": "engine_pin:franken_siblings_action_sha40",
            "pass": canonical_ref is not None,
            "detail": f"refs={action_refs}",
        }
    )

    # Scan new workflows too, including env-selected release pins. A missing
    # known pin owner must fail instead of silently dropping out of the census.
    workflow_paths = {
        path.name: path
        for pattern in ("*.yml", "*.yaml")
        for path in workflows_dir.glob(pattern)
    }
    for wf_name in sorted(set(ENGINE_PINNED_WORKFLOWS) | set(workflow_paths)):
        wf_path = workflow_paths.get(wf_name, workflows_dir / wf_name)
        wf_refs = _extract_engine_refs(wf_path)
        if wf_name not in ENGINE_PINNED_WORKFLOWS and not wf_refs:
            continue
        coherent = (
            bool(wf_refs)
            and canonical_ref is not None
            and all(r == canonical_ref and SHA40_RE.fullmatch(r) for r in wf_refs)
        )
        checks.append(
            {
                "check": f"engine_pin:workflow_matches_action:{wf_name}",
                "pass": coherent,
                "detail": f"refs={wf_refs} expected={canonical_ref}",
            }
        )

    if canonical_ref and check_local_git:
        candidate_dir = action_yml.parent.parent.parent.parent.parent / "franken_engine"
        engine_dir = (
            candidate_dir
            if (candidate_dir / ".git").exists()
            else ROOT.parent / "franken_engine"
        )
        if (engine_dir / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(engine_dir), "cat-file", "-t", canonical_ref],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            is_commit = proc.returncode == 0 and proc.stdout.strip() == "commit"
            checks.append(
                {
                    "check": "sibling_commit_resolvable:franken_engine",
                    "pass": is_commit,
                    "detail": f"{canonical_ref} ({proc.stdout.strip() or proc.stderr.strip()})",
                }
            )
            dispatcher_rs = ROOT / "crates" / "franken-node" / "src" / "ops" / "engine_dispatcher.rs"
            if is_commit and dispatcher_rs.is_file():
                dispatcher = dispatcher_rs.read_text(encoding="utf-8")
                for method in ("set_clock_epoch_ms", "last_failed_execution_replay_context"):
                    if f".{method}(" not in dispatcher:
                        continue
                    api_proc = subprocess.run(
                        [
                            "git",
                            "-C",
                            str(engine_dir),
                            "grep",
                            "-q",
                            "-F",
                            f"pub fn {method}(",
                            canonical_ref,
                            "--",
                            "crates/franken-engine/src/execution_orchestrator.rs",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    provides_api = api_proc.returncode == 0
                    checks.append(
                        {
                            "check": f"engine_pin:provides_{method}",
                            "pass": provides_api,
                            "detail": (
                                f"{canonical_ref} provides ExecutionOrchestrator::{method}"
                                if provides_api
                                else f"{canonical_ref} missing ExecutionOrchestrator::{method} required by engine_dispatcher.rs"
                            ),
                        }
                    )

    return checks, canonical_ref


def check_locked_offline(cargo_lock: Path, expected_digest: str | None) -> dict[str, Any]:
    """Ask Cargo to resolve the workspace owning the exact lock we inspected."""
    check = {"check": "cargo_metadata:locked_offline", "pass": False}
    if cargo_lock.name != "Cargo.lock" or cargo_lock.is_symlink() or expected_digest is None:
        return {**check, "detail": "expected a regular workspace Cargo.lock"}
    root = cargo_lock.resolve().parent
    manifest = root / "Cargo.toml"
    if not manifest.is_file():
        return {**check, "detail": "missing Cargo.toml beside the selected Cargo.lock"}
    # --cargo-lock can point outside this checkout. Entering that directory
    # would otherwise select its rustup default (or an ambient override).
    try:
        with (ROOT / "rust-toolchain.toml").open("rb") as source:
            channel = tomllib.load(source)["toolchain"]["channel"]
        if not isinstance(channel, str) or not re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", channel):
            raise ValueError("expected a dated nightly channel")
        datetime.date.fromisoformat(channel.removeprefix("nightly-"))
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {**check, "detail": f"invalid repository rust-toolchain.toml: {error}"}
    check["toolchain"] = channel
    env = {**os.environ, "RUSTUP_TOOLCHAIN": channel, "RUSTUP_AUTO_INSTALL": "0",
           "CARGO_NET_OFFLINE": "true", "RUSTC": "rustc"}
    try:
        for tool in ("cargo", "rustc"):
            version = subprocess.run(
                [tool, f"+{channel}", "--version"], env=env, cwd=root,
                capture_output=True, timeout=15, check=False,
            )
            text = version.stdout.decode("utf-8", errors="replace").strip()
            if version.returncode or not text.startswith(f"{tool} ") or "-nightly" not in text:
                reason = version.stderr.decode("utf-8", errors="replace").strip() or text
                return {**check, "detail": f"cannot verify {tool} +{channel}: {reason[-2048:]}"}
            check[f"{tool}_version"] = text
        proc = subprocess.run(
            ["cargo", f"+{channel}", "metadata", "--format-version", "1", "--locked", "--offline",
             "--manifest-path", str(manifest)],
            env=env, cwd=root, capture_output=True, timeout=120, check=False,
        )
        if proc.returncode:
            diagnostic = proc.stderr.decode("utf-8", errors="replace").strip()[-2048:]
            return {**check, "detail": f"cargo metadata exited {proc.returncode}: {diagnostic}"}
        data = json.loads(proc.stdout)
        if Path(data["workspace_root"]).resolve() != root:
            return {**check, "detail": "Cargo resolved a different workspace root"}
        nodes = {node["id"] for node in data["resolve"]["nodes"]}
        members = set(data["workspace_members"])
        if not members or not members <= nodes:
            return {**check, "detail": "workspace members missing from the resolved graph"}
        if hashlib.sha256(cargo_lock.read_bytes()).hexdigest() != expected_digest:
            return {**check, "detail": "Cargo.lock changed during verification"}
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as error:
        return {**check, "detail": f"cannot verify cargo metadata: {error}"}
    return {
        **check, "pass": True, "detail": f"resolved {len(nodes)} packages offline",
        "workspace_root": str(root), "lock_sha256": expected_digest,
        "workspace_members": len(members), "resolved_packages": len(nodes),
    }


def run_checks(
    siblings_tsv: Path = DEFAULT_SIBLINGS_TSV,
    cargo_lock: Path = DEFAULT_CARGO_LOCK,
    workflows_dir: Path = DEFAULT_WORKFLOWS_DIR,
    action_yml: Path = DEFAULT_ACTION_YML,
    check_local_git: bool = True,
    strict_single_gen: bool = False,
    today: datetime.date | None = None,
    locked_offline: bool = False,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    checks.extend(check_siblings_tsv(siblings_tsv, check_local_git=check_local_git))
    lock = check_cargo_lock(cargo_lock, strict_single_gen=strict_single_gen, today=today)
    checks.extend(lock.checks)
    checks.extend(check_workflows(workflows_dir))
    engine_checks, canonical_engine_ref = check_engine_pin_coherence(
        workflows_dir=workflows_dir,
        action_yml=action_yml,
        check_local_git=check_local_git,
    )
    checks.extend(engine_checks)

    repo_pins: dict[str, str] = {}
    if siblings_tsv.is_file():
        for raw_line in siblings_tsv.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) == 2 and SHA40_RE.match(parts[1]):
                repo_pins[parts[0]] = parts[1]
    if canonical_engine_ref:
        repo_pins["franken_engine"] = canonical_engine_ref

    local_sibling_head_drift = (
        _inspect_local_sibling_drift(ROOT.parent, repo_pins) if check_local_git else {}
    )
    metadata_status = "not_run"
    if locked_offline:
        metadata = check_locked_offline(cargo_lock, lock.digest)
        checks.append(metadata)
        metadata_status = "coherent" if metadata["pass"] else "failed"
    elif any(not check["pass"] for check in checks):
        metadata_status = "drift_detected"

    passing = sum(1 for c in checks if c["pass"])
    failing = len(checks) - passing
    overall = failing == 0 and len(checks) > 0
    first_failed = next((c["check"] for c in checks if not c["pass"]), None)
    return {
        "schema_version": "franken-node/sibling-lock-coherence/v1",
        "bead_id": "bd-reality-20260923-26n9r.52",
        "gate": "sibling_lock_coherence",
        "strict_single_gen": strict_single_gen,
        "overall_pass": overall,
        "verdict": "PASS" if overall else "FAIL",
        "locked_metadata_status": metadata_status,
        "failure_code": None if overall else f"ERR_SIBLING_LOCK_COHERENCE:{first_failed}",
        "repo_pins": repo_pins,
        "local_sibling_head_drift": local_sibling_head_drift,
        "active_waivers": ACTIVE_MULTI_GEN_WAIVERS,
        "duplicate_crates": lock.duplicates,
        "duplicate_crate_importers": lock.importers,
        "summary": {
            "passing": passing,
            "failing": failing,
            "total": len(checks),
        },
        "checks": checks,
    }


def emit_check_events(checks: list[dict[str, Any]]) -> None:
    for check in checks:
        print(json.dumps({"event_code": "SIBLING_LOCK_CHECK", **check}), file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--siblings-tsv", type=Path, default=DEFAULT_SIBLINGS_TSV)
    parser.add_argument("--cargo-lock", type=Path, default=DEFAULT_CARGO_LOCK)
    parser.add_argument("--workflows-dir", type=Path, default=DEFAULT_WORKFLOWS_DIR)
    parser.add_argument("--no-local-git", action="store_true")
    parser.add_argument(
        "--locked-offline", action="store_true",
        help="Run cargo metadata --locked --offline with the repository's pinned nightly in the selected workspace",
    )
    parser.add_argument(
        "--strict-single-gen",
        action="store_true",
        help="Enforce cardinality-1 across all tracked crates (fails closed on multi-gen Cargo.lock debt)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument(
        "--structured-logs-jsonl", action="store_true", help="Emit check events on stderr"
    )
    parser.add_argument("--self-test", action="store_true", help="Run self-test")
    args = parser.parse_args()

    report = run_checks(
        siblings_tsv=args.siblings_tsv,
        cargo_lock=args.cargo_lock,
        workflows_dir=args.workflows_dir,
        check_local_git=not args.no_local_git,
        strict_single_gen=args.strict_single_gen,
        locked_offline=args.locked_offline,
    )
    if args.self_test:
        ok, checks = report["overall_pass"], report["checks"]
        if args.structured_logs_jsonl:
            emit_check_events(checks)
        payload = {
            "self_test_passed": ok,
            "locked_metadata_status": report["locked_metadata_status"],
            "failure_code": report["failure_code"],
            "checks_total": len(checks),
            "checks_passing": sum(1 for c in checks if c["pass"]),
            "checks_failing": sum(1 for c in checks if not c["pass"]),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("PASS" if ok else "FAIL")
        return 0 if ok else 1

    if args.structured_logs_jsonl:
        emit_check_events(report["checks"])
        event = {
            "event_code": "SIBLING_LOCK_RESULT",
            "verdict": report["verdict"],
            "repo_pins": report["repo_pins"],
            "strict_single_gen": report["strict_single_gen"],
            "locked_metadata_status": report["locked_metadata_status"],
            "failure_code": report["failure_code"],
            "duplicate_crates": report["duplicate_crates"],
            "summary": report["summary"],
        }
        print(json.dumps(event), file=sys.stderr)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"sibling_lock_coherence: {report['verdict']} "
            f"({report['summary']['passing']}/{report['summary']['total']}), "
            f"locked metadata {report['locked_metadata_status']}"
        )
        for check in report["checks"]:
            if "toolchain" in check:
                tools = ("toolchain", "cargo_version", "rustc_version")
                print("  " + "  ".join(check[key] for key in tools if key in check))
            if not check["pass"]:
                print(f"  [FAIL] {check['check']}: {check['detail']}")
    return 0 if report["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
