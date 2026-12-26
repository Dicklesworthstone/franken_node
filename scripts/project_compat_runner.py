#!/usr/bin/env python3
"""Execute frozen multi-file projects against Node, optional Bun, and native.

This is an executable project corpus, not the singleton fixture schema checker.
No packages are installed and no reference runtime substitutes for the native
candidate. Fixtures are trusted programs, not sandboxed by this runner.

    python3 scripts/project_compat_runner.py --bin target/release/franken-node \
        --bun bun --artifacts-dir /tmp/project-compat-001

Use --corpus-dir fixtures/compatibility/projects to execute the full project
collection. Every case keeps its original id and expected outputs; duplicate
ids or an invalid manifest reject the collection before any runtime starts.
Use --project-dir with one or more --project-contract options to capture
the same sources once and compare each case in the supplied order. Give
each contract a distinct id. Replay corpus.json without the original project.
Use --share-project-files during capture to store a single project snapshot
for every contract in corpus.json. Each execution still gets a fresh copy.
Use --prepare-only to freeze a project. Repeat --case ID to review several
entries with identical files. Export and reconstruct each native source
capsule offline without starting any guest or reference.
This produces preparation.json and corpus.json, with no comparison verdict.
Use --prepared-project DIR SHA256 to run that corpus after checking the
independently retained preparation digest and reconstructing every selected graph.
For a locked npm installation, add --verify-installed-cache DIR to include the
root manifest, lock and entire node_modules tree. To assemble the staged
tree directly from locked archives, use --from-locked-cache DIR or
--from-npm-cache DIR. Neither option reads the checkout's root node_modules.
Match the installer's
--omit-dev, --omit-optional and --no-bin-links choices when verifying the cache. The selected
application and its packages must be trusted even after byte verification.
Pass --expect-install-sha256 on a fresh cache check to require the reviewed
manifest, lockfile, selection options and tree before launching any runtime.
Use --scan-installed to run init --scan offline in each fresh native project
with a captured npm installation. Every selected entry and policy must
finish scanning before any guest starts. This does not refresh revocation data.
--refresh-npm-trust LOCK_SHA256 additionally authorizes trust sync --force
for one reviewed npm lock. This sends package names and exact versions to
the default OSV endpoint, including development and optional placements.
All selected entries must share identical project files. Each entry and
policy has a private scan and refresh. All scans must succeed before the
first lookup, and all refreshes before any reference or native guest starts.
Native execution still checks policy.
Use --require-native-receipt on capture and replay to check the native run
against a fresh execution receipt in the initialized project's state store.
Use --verify-native-ledger to authenticate the signed decision for that
receipt or report a signed preflight refusal without retrying the guest.
Use --audit-native-worker to compare the fleet inventory, retained incident
records and both runtime audits for the worker and its local provider calls.
Use --frozen-modules to run the native resolver on a captured source graph.
Use --verify-module-graph to review each case before any guest executes,
then require that exact graph for every selected native policy.
Alternatively, --verify-native-graph exports and replays a private source
capsule before guest execution. It accepts engine-validated builtin and
sealed error routes and checks the capsule against each worker admission.
On captured npm projects, --verify-node-resolution also asks each Node
reference to resolve the reported requests for every selected entry before
any application code runs.
It checks the reported edges only, not completeness or dynamic execution.
Use --verify-native-replay to retain sensitive replay inputs as well and
require an authenticated replay of the completed guest and original policy.
For a single selected project, --frozen-module-graph-hash also pins that graph
before execution. All graph modes require a matching native receipt.
For npm workspaces and pnpm installs, select each package link and the
physical package it names, including transitive virtual-store packages. Pass
--frozen-module-symlinks to exercise native contained-link resolution for
cases declaring package_links. All other cases use their usual native flags.
Pass --node-current alongside --node to compare two Node release lines in
the same run. A disagreement between any references makes a case inconclusive.
Select --policy all to compare balanced, strict and legacy-risky against the
same reference observations. Each policy receives a fresh native project and
state directory. The matrix reports the balanced result separately and exits
successfully only when every selected project passes under every policy.
For independent trusted projects, --jobs N overlaps up to eight cases during
graph review, offline scans and execution. The default is serial. Each batch
check must finish before the next phase. Network refreshes stay serial.
Each case keeps its reference and policy order. Parallel timings include
contention and are unsuitable for comparing runtime speed.
For a separate scoped run, use --grant-output CASE_ID PATH for a file or
--grant-output-root CASE_ID DIR for an existing directory. To start every
leg with a new empty directory, use --stage-output-dir CASE_ID DIR. Each
option enables filesystem comparison. Neither staging nor expected file
assertions authorize a write. To repeat a reviewed set of these requests,
use --output-scope FILE SHA256 with its exact byte digest and the same
corpus and case selection. The runner never discovers permissions in a project.

The artifact directory must be new. Exit 0 means every selected case passed
or the requested preparation completed without guest execution;
1 means a case/setup/reference failure or inconclusive reference disagreement;
2 means invalid input or missing prerequisites. Individual case failures retain
all completed runtime observations and do not stop later cases.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import platform
import posixpath
import re
import shutil
import stat
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack, closing
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple
from urllib.parse import quote

try:
    from scripts import install_locked_packages as locked
    from scripts import project_run_ledger as run_ledger
    from scripts import project_workspace_effects as workspace_effects
    from scripts.install_locked_packages import StoreOnce
    from scripts.runtime_invoke_watchdog import (
        Cancellation,
        cancellation_signals,
        positive_bytes,
        positive_ms,
        supervise,
    )
except ModuleNotFoundError:
    import install_locked_packages as locked
    import project_run_ledger as run_ledger
    import project_workspace_effects as workspace_effects
    from install_locked_packages import StoreOnce
    from runtime_invoke_watchdog import (
        Cancellation,
        cancellation_signals,
        positive_bytes,
        positive_ms,
        supervise,
    )

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = ROOT / "fixtures" / "compatibility" / "projects" / "corpus.json"
SCHEMA = "franken-node/project-compat-corpus/v1"
SHARED_SCHEMA = "franken-node/project-compat-shared-corpus/v1"
CAPTURE_SCHEMA = "franken-node/project-compat-capture/v1"
OUTPUT_SCOPE_SCHEMA = "franken-node/project-output-scope/v1"
REPORT_SCHEMA = "franken-node/project-compat-report/v1"
MATRIX_REPORT_SCHEMA = "franken-node/project-compat-matrix-report/v1"
PREPARATION_SCHEMA = "franken-node/project-preparation/v1"
TRANSCRIPT_SCHEMA = "franken-node/project-compat-observation/v1"
POLICIES = ("balanced", "strict", "legacy-risky")
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_PROJECT_BYTES = 1024 * 1024
MAX_FILES = 256
MAX_CASES = 256
MAX_CASE_JOBS = 8
ID = re.compile(r"[a-z][a-z0-9_-]{0,79}\Z")
SHA256_PIN = re.compile(r"sha256:[0-9a-f]{64}")
PACKAGE_PART = r"[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*"
INSTALLED_PACKAGE = rf"node_modules/(?:@{PACKAGE_PART}/)?{PACKAGE_PART}"
PACKAGE_LINK = re.compile(rf"(?:.*/)?{INSTALLED_PACKAGE}\Z")
VIRTUAL_STORE_PACKAGE = re.compile(
    rf"(?:.*/)?node_modules/\.pnpm/[^./][^/]*/{INSTALLED_PACKAGE}\Z"
)


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def matches_sha256(observed: str, expected: object) -> bool:
    return (isinstance(expected, str) and SHA256_PIN.fullmatch(expected) is not None
            and hmac.compare_digest(observed, expected))


def encoded(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("utf-8")


def _keys(value: Any, required: set[str], optional: set[str], label: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    missing, unknown = required - value.keys(), value.keys() - required - optional
    if missing or unknown:
        raise ValueError(f"{label}: missing {sorted(missing)}; unknown {sorted(unknown)}")


def _text(value: Any, label: str, limit: int) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError(f"{label} must be a NUL-free string")
    if len(value.encode("utf-8")) > limit:
        raise ValueError(f"{label} exceeds {limit} bytes")
    return value


def relative_path(value: Any) -> str:
    name = _text(value, "project path", 1024)
    path = PurePosixPath(name)
    if (not name or "\\" in name or ":" in name or path.is_absolute()
            or any(part in ("", ".", "..") for part in name.split("/"))
            or any(ord(char) < 32 for char in name)):
        raise ValueError(f"unsafe project path: {name!r}")
    if any(part in (".git", ".franken-node") for part in path.parts):
        raise ValueError(f"reserved project path: {name!r}")
    return name


def content_bytes(value: Any, label: str) -> bytes:
    """Decode an ordinary text value or an explicit, bounded binary payload."""
    if isinstance(value, str):
        return _text(value, label, MAX_PROJECT_BYTES).encode("utf-8")
    _keys(value, {"base64"}, set(), label)
    data = value["base64"]
    if not isinstance(data, str) or len(data) > 4 * ((MAX_PROJECT_BYTES + 2) // 3):
        raise ValueError(f"{label}: invalid or oversized base64 payload")
    try:
        decoded = base64.b64decode(data, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError(f"{label}: invalid base64 payload") from error
    if len(decoded) > MAX_PROJECT_BYTES or base64.b64encode(decoded).decode("ascii") != data:
        raise ValueError(f"{label}: oversized or noncanonical base64 payload")
    return decoded


def package_link_text(name: str, target: str) -> str:
    """Compute canonical link text for a captured workspace or pnpm package."""
    relative_path(name)
    relative_path(target)
    if (not PACKAGE_LINK.fullmatch(name) or
            ("node_modules" in PurePosixPath(target).parts
             and not VIRTUAL_STORE_PACKAGE.fullmatch(target))):
        raise ValueError(f"invalid local package link: {name!r} -> {target!r}")
    return posixpath.relpath(target, posixpath.dirname(name))


def captured_entry_path(entry: str, links: dict[str, str]) -> str:
    """Resolve only the component mappings declared by validated captured links."""
    physical = PurePosixPath()
    for part in PurePosixPath(entry).parts:
        physical /= part
        if str(physical) in links:
            physical = PurePosixPath(links[str(physical)])
    return str(physical)


def directory_entry_namespace_paths(case: dict[str, Any]) -> list[str]:
    """Name the exact state namespace of a captured directory operand.

    This does not infer a project root for file entries or follow the live
    filesystem. File-entry package-root selection remains outside this bounded
    projection. Root state is already excluded by the disclosed observer scope.
    """
    entry = captured_entry_path(case["entry"], case.get("package_links", {}))
    if entry == "." or entry in case["files"]:
        return []
    if not any(path.startswith(entry + "/") for path in case["files"]):
        return []
    return [entry + "/.franken-node"]


def captured_modules(files: dict) -> dict[str, bytes]:
    """Return only the captured root installation, with installer-relative keys."""
    tree = {}
    for path, content in files.items():
        if path.startswith("node_modules/"):
            tree[path.removeprefix("node_modules/")] = content_bytes(content, path)
        elif any(part.casefold() == "node_modules" for part in path.split("/")):
            raise ValueError(f"unverified dependency tree outside root node_modules: {path}")
    return tree


def check_application_search_paths(directory: Path, files: dict) -> None:
    """A selected src/main.js can import from an unselected src/node_modules."""
    seen = set()
    for name in files:
        if name.startswith("node_modules/"):
            continue
        for parent in PurePosixPath(name).parents:
            if parent == PurePosixPath(".") or parent in seen:
                break
            seen.add(parent)
            path = directory / parent
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise ValueError(f"captured application directory changed: {parent}")
            try:
                (path / "node_modules").lstat()
            except FileNotFoundError:
                continue
            raise ValueError(f"unverified dependency tree under {parent}")


def check_staging_ancestors(directory: Path) -> None:
    """Missing optional dependencies must stay missing in the staged project."""
    for parent in directory.parents:
        try:
            (parent / "node_modules").lstat()
        except FileNotFoundError:
            continue
        raise ValueError(f"choose --artifacts-dir outside ancestor node_modules search paths: {parent}")


def validate_project(project: dict, name: str) -> tuple[set[str], dict, set[str]]:
    files = project["files"]
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError(f"{name}: project needs 1..{MAX_FILES} files")
    paths = set()
    total = 0
    for path, content in files.items():
        paths.add(relative_path(path))
        total += len(content_bytes(content, path))
    if total > MAX_PROJECT_BYTES:
        raise ValueError(f"{name}: project exceeds {MAX_PROJECT_BYTES} bytes")
    links = project.get("package_links", {})
    if not isinstance(links, dict) or len(paths) + len(links) > MAX_FILES:
        raise ValueError(f"{name}: invalid package links or project exceeds entry limit")
    for link, target in links.items():
        package_link_text(link, target)
        if target + "/package.json" not in paths or link in paths:
            raise ValueError(f"{name}: link must have a captured package target and own its path")
    leaves = paths.union(links)
    if "node_modules_sha256" in project:
        tree = captured_modules(files)
        locks = paths.intersection(locked.LOCK_NAMES)
        if (links or "package.json" not in paths or len(locks) != 1
                or not locks.issubset(locked.LOCK_NAMES[:2]) or (not tree and len(paths) >= MAX_FILES)
                or project["node_modules_sha256"] != locked.tree_digest(tree)):
            raise ValueError(f"{name}: inconsistent captured node_modules tree")
    for path in leaves:
        if any(str(parent) in leaves for parent in PurePosixPath(path).parents):
            raise ValueError(f"{name}: file/directory collision at {path}")
    return paths, links, leaves


def validate_corpus(corpus: Any) -> dict[str, Any]:
    shared = isinstance(corpus, dict) and corpus.get("schema_version") == SHARED_SCHEMA
    required = {"schema_version", "cases"}
    if shared:
        required.add("project")
    _keys(corpus, required, {"description"}, "corpus")
    if not shared and corpus["schema_version"] != SCHEMA:
        raise ValueError(f"schema_version must be {SCHEMA} or {SHARED_SCHEMA}")
    if "description" in corpus:
        _text(corpus["description"], "description", 4096)
    cases = corpus["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise ValueError(f"corpus needs 1..{MAX_CASES} cases")
    required_case = {"id", "category", "entry", "expected"}
    optional_case = {"description", "args", "stdin", "conditions"}
    project_options = {"package_links", "node_modules_sha256"}
    if shared:
        _keys(corpus["project"], {"files"}, project_options, "shared project")
        paths, links, leaves = validate_project(corpus["project"], "shared project")
    else:
        required_case.add("files")
        optional_case.update(project_options)
    ids: set[str] = set()
    for case in cases:
        _keys(case, required_case, optional_case, "case")
        name = _text(case["id"], "case id", 80)
        if not ID.fullmatch(name) or name in ids:
            raise ValueError(f"invalid or duplicate case id: {name!r}")
        ids.add(name)
        _text(case["category"], "category", 128)
        if "description" in case:
            _text(case["description"], "description", 4096)
        if not shared:
            paths, links, leaves = validate_project(case, name)
        # Stage creates precisely the directories implied by the captured files.
        # Let each runtime resolve the original directory operand independently.
        if case["entry"] != ".":
            entry = relative_path(case["entry"])
            # Targets own a real captured package.json and the leaf checks
            # above forbid any link ancestor of a physical file. Resolve each
            # input component once so linked workspaces may have local deps.
            entry = captured_entry_path(entry, links)
            if entry in paths:
                if PurePosixPath(entry).suffix not in (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts"):
                    raise ValueError(f"{name}: file entry must name captured JavaScript or TypeScript")
            elif not any(path.startswith(entry + "/") for path in leaves):
                raise ValueError(f"{name}: entry must name a captured file or directory")
        conditions = case.get("conditions", [])
        if not isinstance(conditions, list) or len(conditions) > 62:
            raise ValueError(f"{name}: conditions must be an array of at most 62 names")
        for condition in conditions:
            _text(condition, "condition", 128)
            if not condition or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in condition):
                raise ValueError(f"{name}: condition names must be nonempty and free of control characters")
        args = case.get("args", [])
        if not isinstance(args, list) or len(args) > 128:
            raise ValueError(f"{name}: args must be an array of at most 128 strings")
        for arg in args:
            _text(arg, "argument", 4096)
        if sum(len(arg.encode("utf-8")) for arg in args) > 32768:
            raise ValueError(f"{name}: total argument bytes exceed 32768")
        if "stdin" in case:
            content_bytes(case["stdin"], "stdin")
        expected = case["expected"]
        _keys(expected, {"stdout", "stderr", "exit_code"}, {"files"}, "expected")
        content_bytes(expected["stdout"], "expected.stdout")
        content_bytes(expected["stderr"], "expected.stderr")
        code = expected["exit_code"]
        if type(code) is not int or not 0 <= code <= 255:
            raise ValueError("expected.exit_code must be an integer in 0..255")
        output_files = expected.get("files", {})
        if not isinstance(output_files, dict) or len(output_files) > 32:
            raise ValueError("expected.files must map at most 32 paths to content or null")
        for path, value in output_files.items():
            relative_path(path)
            if value is not None:
                content_bytes(value, "expected file")
    if len(encoded(corpus)) > MAX_MANIFEST_BYTES:
        raise ValueError("canonical corpus manifest exceeds size limit")
    return corpus


def project_cases(corpus: dict) -> list[dict]:
    """Provide full cases for selection, hashing and staging without copying file contents."""
    if corpus["schema_version"] == SHARED_SCHEMA:
        return [{**case, **corpus["project"]} for case in corpus["cases"]]
    return corpus["cases"]


def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_manifest(path: Path) -> Any:
    with path.open("rb") as source:
        data = source.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("corpus manifest exceeds size limit")
    return json.loads(data, object_pairs_hook=unique_pairs)


def load_corpus(path: Path) -> dict[str, Any]:
    return validate_corpus(read_manifest(path))


def captured_content(data: bytes) -> str | dict[str, str]:
    """Use the same canonical representation for on-disk files and archive members."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or "\x00" in text:
        return {"base64": base64.b64encode(data).decode("ascii")}
    return text


def capture_contract(path: Path) -> tuple[dict, list[PurePosixPath]]:
    contract = read_manifest(path)
    _keys(contract, {"schema_version", "id", "category", "entry", "sources", "expected"},
          {"args", "stdin", "description", "conditions"}, "capture contract")
    if contract.pop("schema_version") != CAPTURE_SCHEMA:
        raise ValueError(f"capture schema_version must be {CAPTURE_SCHEMA}")
    sources = contract.pop("sources")
    if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_FILES:
        raise ValueError(f"sources needs 1..{MAX_FILES} project-relative file or directory names")
    paths = [PurePosixPath(relative_path(value)) for value in sources]
    selected = set(paths)
    if len(paths) != len(selected) or any(selected.intersection(path.parents) for path in paths):
        raise ValueError("capture sources overlap")
    return contract, paths


def freeze_cases(corpus: dict, files: dict, links: dict, tree_digest: str | None) -> dict:
    """Charge all file bytes and case metadata in the chosen on-disk representation."""
    snapshot = {"files": files}
    if links:
        snapshot["package_links"] = links
    if tree_digest is not None:
        snapshot["node_modules_sha256"] = tree_digest
    if corpus["schema_version"] == SHARED_SCHEMA:
        return validate_corpus({**corpus, "project": snapshot})
    cases = corpus["cases"]
    # Bound expansion before serializing up to MAX_CASES copies of the tree.
    # The final canonical size check also counts indentation and case metadata.
    if len(cases) > 1 and len(encoded(snapshot)) * len(cases) > MAX_MANIFEST_BYTES:
        raise ValueError("canonical corpus manifest exceeds size limit")
    return validate_corpus({**corpus, "cases": [{**case, **snapshot} for case in cases]})


def capture_project(directory: Path, contract_path: Path | Sequence[Path], *,
                    include_installed: bool = False, include_lock: bool = False,
                    share_project_files: bool = False) -> dict[str, Any]:
    """Freeze exactly one set of on-disk inputs for all requested cases."""
    if include_installed and include_lock:
        raise ValueError("choose either an installed tree or an archive source")
    requests = [contract_path] if isinstance(contract_path, Path) else contract_path
    if not 1 <= len(requests) <= MAX_CASES:
        raise ValueError(f"capture needs 1..{MAX_CASES} project contracts")
    first, paths = capture_contract(requests[0])
    selected = set(paths)
    contracts = [first]
    budget = MAX_MANIFEST_BYTES - len(encoded(first))
    for request in requests[1:]:
        contract, sources = capture_contract(request)
        if set(sources) != selected:
            raise ValueError("project contracts must select the same sources")
        budget -= len(encoded(contract))
        if budget < 0:
            raise ValueError("canonical corpus manifest exceeds size limit")
        contracts.append(contract)
    if include_lock and any(path.parts[0].casefold() == "node_modules" for path in paths):
        raise ValueError("archive capture requires application sources without node_modules")
    if include_installed or include_lock:
        if any(path.parts[0] == "node_modules" and len(path.parts) > 1 for path in paths):
            raise ValueError("select the entire node_modules directory or omit it with --verify-installed-cache")
        required_inputs = ["package.json", locked.lock_name(directory)]
        if include_installed:
            required_inputs.append("node_modules")
        for required in required_inputs:
            if PurePosixPath(required) not in selected:
                paths.append(PurePosixPath(required))
    files: dict[str, str | dict[str, str]] = {}
    links: dict[str, str] = {}
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def capture(parent: int, path: PurePosixPath, remaining: int) -> int:
        """Return the shared byte budget left after capturing this subtree."""
        name = relative_path(str(path))
        if (include_lock or (include_installed and path.parts[0] != "node_modules")) and any(
                part.casefold() == "node_modules" for part in path.parts):
            raise ValueError(f"unverified dependency tree outside root node_modules: {name}")
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISDIR(before.st_mode):
            fd = os.open(path.name, dir_flags, dir_fd=parent)
            try:
                if identity(os.fstat(fd)) != identity(before):
                    raise ValueError(f"project directory changed during capture: {name}")
                with os.scandir(fd) as entries:
                    file_count = len(files) + len(links)
                    for entry in entries:
                        remaining = capture(fd, path / entry.name, remaining)
                    if len(files) + len(links) == file_count and not (include_installed and name == "node_modules"):
                        raise ValueError(f"empty directory cannot be staged: {name}")
            finally:
                os.close(fd)
        elif stat.S_ISREG(before.st_mode):
            if len(files) + len(links) >= MAX_FILES or before.st_size > remaining:
                raise ValueError("captured project exceeds the file count or byte limit")
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as source:
                if identity(os.fstat(fd)) != identity(before):
                    raise ValueError(f"project file changed during capture: {name}")
                data = source.read(before.st_size + 1)
                if len(data) != before.st_size or identity(os.fstat(fd)) != identity(before):
                    raise ValueError(f"project file changed during capture: {name}")
            files[name] = captured_content(data)
            remaining -= len(data)
        elif stat.S_ISLNK(before.st_mode):
            if include_installed or include_lock:
                raise ValueError(f"verified npm capture cannot include a package link: {name}")
            raw = os.readlink(path.name, dir_fd=parent)
            target = posixpath.normpath(posixpath.join(str(path.parent), raw))
            if len(files) + len(links) >= MAX_FILES or raw != package_link_text(name, target):
                raise ValueError(f"capture requires a canonical relative local package link: {name}")
            links[name] = target
        else:
            raise ValueError(f"capture requires regular files and directories: {name}")
        if identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != identity(before):
            raise ValueError(f"project input changed during capture: {name}")
        return remaining

    remaining = MAX_PROJECT_BYTES
    with ExitStack() as root_stack:
        root = os.open(directory, dir_flags)
        root_stack.callback(os.close, root)
        for path in paths:
            with ExitStack() as parents:
                parent = root
                for part in path.parts[:-1]:
                    parent = os.open(part, dir_flags, dir_fd=parent)
                    parents.callback(os.close, parent)
                remaining = capture(parent, path, remaining)
    # A digest describes frozen files. Only a separate cache verification
    # in this invocation can establish installation evidence.
    tree = locked.tree_digest(captured_modules(files)) if include_installed else None
    schema = SHARED_SCHEMA if share_project_files else SCHEMA
    return freeze_cases({"schema_version": schema, "cases": contracts}, files, links, tree)


def shared_project(cases: list[dict]) -> dict:
    """One cache check may cover multiple entries only with identical inputs."""
    if not cases:
        raise ValueError("expected one captured project")
    first = cases[0]
    for case in cases[1:]:
        if any(case.get(key) != first.get(key) for key in ("files", "package_links", "node_modules_sha256")):
            raise ValueError("project cases must share the same captured files and dependencies")
    return first


def check_locked_inputs(files: dict, checked: dict) -> None:
    if set(files).intersection(locked.LOCK_NAMES) != {checked["lock"]}:
        raise ValueError("captured lock differs from the verified installation")
    for name, key in (("package.json", "manifest_sha256"), (checked["lock"], "lock_sha256")):
        if name not in files or hashlib.sha256(content_bytes(files[name], name)).hexdigest() != checked[key]:
            raise ValueError(f"captured {name} differs from the verified installation")


def verify_installed_capture(case: dict, directory: Path, cache: Path,
                             cancellation: Cancellation, *, omit_dev: bool = False,
                             omit_optional: bool = False, no_bin_links: bool = False) -> dict:
    """Bind the frozen bytes to a fresh read-only check, before any runtime probe."""
    deadline = time.monotonic() + 120

    def checkpoint() -> None:
        if cancellation.signum is not None or time.monotonic() >= deadline:
            raise ValueError("installed dependency verification cancelled or timed out")

    files = case["files"]
    check_application_search_paths(directory, files)
    checked = locked.install(directory, cache, [], checkpoint, verify_only=True, omit_dev=omit_dev,
                             omit_optional=omit_optional, no_bin_links=no_bin_links)
    check_locked_inputs(files, checked)
    if (case.get("package_links") or case.get("node_modules_sha256") != checked["tree_sha256"]
            or locked.tree_digest(captured_modules(files), checkpoint) != checked["tree_sha256"]):
        raise ValueError("captured node_modules differs from the verified installation")
    checkpoint()
    return locked.verification_summary(checked, scope="captured_npm_manifest_lock_and_installed_files")


def assemble_cached_project(corpus: dict, directory: Path, cache: Path, source: str,
                            cancellation: Cancellation, *, omit_dev: bool = False,
                            omit_optional: bool = False, no_bin_links: bool = False) -> tuple[dict, dict]:
    """Freeze a single application and its lock-selected packages without an installation."""
    deadline = time.monotonic() + 120

    def checkpoint() -> None:
        if cancellation.signum is not None or time.monotonic() >= deadline:
            raise ValueError("archive assembly cancelled or timed out")

    checkpoint()
    case = shared_project(project_cases(corpus))
    files = case["files"]
    if "node_modules_sha256" in case or case.get("package_links") or captured_modules(files):
        raise ValueError("archive assembly cannot overlay captured dependencies")
    check_application_search_paths(directory, files)
    remaining = MAX_PROJECT_BYTES - sum(len(content_bytes(data, name)) for name, data in files.items())
    tree, checked = locked.read_cached_tree(directory, cache, checkpoint, source=source, omit_dev=omit_dev,
                                            omit_optional=omit_optional, no_bin_links=no_bin_links,
                                            tree_budget=(MAX_FILES - len(files), remaining))
    check_locked_inputs(files, checked)
    staged = dict(files)
    for path, data in tree.items():
        checkpoint()
        staged["node_modules/" + path] = captured_content(data)
    assembled = freeze_cases(corpus, staged, {}, checked["tree_sha256"])
    checkpoint()
    summary = locked.verification_summary(checked, scope="captured_npm_manifest_lock_and_cached_archives")
    return assembled, {**summary, "archive_source": source}


def executable(name: str) -> Path:
    resolved = shutil.which(name)
    if resolved is None:
        raise ValueError(f"executable not found: {name!r}")
    return Path(resolved).resolve(strict=True)


def load_corpus_directory(directory: Path) -> dict[str, Any]:
    if not directory.is_dir():
        raise ValueError(f"project corpus directory not found: {directory}")
    paths = sorted(directory.glob("*.json"))
    if not paths or len(paths) > MAX_CASES:
        raise ValueError(f"project collection needs 1..{MAX_CASES} JSON manifests")
    combined: dict[str, Any] = {
        "schema_version": SCHEMA,
        "description": "Project collection: " + ", ".join(path.name for path in paths),
        "cases": [],
    }
    remaining = MAX_MANIFEST_BYTES
    for path in paths:
        group = load_corpus(path)
        if len(combined["cases"]) + len(group["cases"]) > MAX_CASES:
            raise ValueError(f"project collection exceeds {MAX_CASES} cases")
        # A collection can retain one common snapshot. For mixed projects,
        # charge each inline copy before building the combined JSON document.
        if not combined["cases"] and "project" in group:
            combined.update(schema_version=SHARED_SCHEMA, project=group["project"])
        if "project" in combined and combined["project"] == group.get("project"):
            incoming = group["cases"]
        else:
            incoming = project_cases(group)
            if "project" in combined:
                incoming = project_cases(combined) + incoming
                combined.pop("project")
                combined.update(schema_version=SCHEMA, cases=[])
                remaining = MAX_MANIFEST_BYTES
        for case in incoming:
            remaining -= len(encoded(case))
            if remaining < 0:
                raise ValueError("canonical corpus manifest exceeds size limit")
            combined["cases"].append(case)
    return validate_corpus(combined)


def fingerprint(path: Path) -> dict[str, str]:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(block)
    return {"path": str(path), "sha256": "sha256:" + hasher.hexdigest()}


def oracle_name(bun: bool, node_current: bool) -> str:
    return "node" + ("-node-current" if node_current else "") + ("-bun" if bun else "") + "-native"


def load_reference_baseline(path: Path, bun: bool, node_current: bool = False) -> dict[str, Any]:
    """Read only reference identity; a baseline is never a native pass oracle."""
    with path.open("rb") as source:
        data = source.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("baseline report exceeds size limit")
    report = json.loads(data, object_pairs_hook=unique_pairs)
    if not isinstance(report, dict) or report.get("schema_version") not in (REPORT_SCHEMA, MATRIX_REPORT_SCHEMA):
        raise ValueError("baseline must be a project compatibility report")
    if report.get("oracle") != oracle_name(bun, node_current):
        raise ValueError("baseline must use the same reference roles")
    versions = report.get("runtime_versions", {})
    if not isinstance(versions, dict):
        raise ValueError("baseline is missing runtime version evidence")
    references = {}
    fields = {"reference": "reference"}
    if node_current:
        fields["node_current"] = "node_current_reference"
    if bun:
        fields["bun"] = "bun_reference"
    for role, field in fields.items():
        identity, version = report.get(field), versions.get(role)
        if (not isinstance(identity, dict)
                or not isinstance(identity.get("sha256"), str)
                or re.fullmatch(r"sha256:[0-9a-f]{64}", identity["sha256"]) is None
                or not isinstance(version, dict) or version.get("valid") is not True
                or not isinstance(version.get("stdout"), str)
                or not isinstance(version.get("stderr"), str)
                or not (version["stdout"].strip() or version["stderr"].strip())):
            raise ValueError(f"baseline is missing valid {role} identity/version evidence")
        references[role] = {"sha256": identity["sha256"],
                            "stdout": version["stdout"], "stderr": version["stderr"]}
    return {"path": str(path.resolve()), "sha256": digest(data), "references": references}


def runtime_version(binary: Path, directory: Path, limits: dict[str, Any]) -> dict[str, Any]:
    """Observe --version under the same process owner, separately from fixtures."""
    directory.mkdir(parents=True)
    receipt = supervise([str(binary), "--version"], directory / "execution", cwd=directory,
                        wall_time_ms=min(limits["wall_time_ms"], 5000),
                        max_output_bytes=min(limits["max_output_bytes"], 8192),
                        cancellation=limits["cancellation"])
    result = observation(receipt)
    try:
        result["stdout"] = Path(receipt["stdout_path"]).read_bytes().decode("utf-8")
        result["stderr"] = Path(receipt["stderr_path"]).read_bytes().decode("utf-8")
    except UnicodeError:
        result["valid"] = False
        result["detail"] = "version output is not UTF-8"
        return result
    result["valid"] = (receipt["outcome"] == "completed" and receipt["output_complete"]
                       and receipt["stdin_delivery_complete"]
                       and bool(result["stdout"].strip() or result["stderr"].strip()))
    return result


def probe_source_revision(binary: Path, directory: Path, expected: dict[str, str],
                          limits: dict[str, Any]) -> dict[str, Any]:
    """Compare the candidate's compiled revisions in an empty working directory."""
    directory.mkdir()
    receipt = supervise([str(binary), "ops", "health-check", "--json"], directory / "execution",
                        cwd=directory, wall_time_ms=min(limits["wall_time_ms"], 5000),
                        max_output_bytes=min(limits["max_output_bytes"], 16384),
                        cancellation=limits["cancellation"])
    probe = observation(receipt)
    probe["expected"] = expected
    probe["matched"] = False
    if (probe["outcome"] != "completed" or probe["exit_code"] != 0
            or not probe["output_complete"] or not probe["stdin_delivery_complete"]):
        return probe
    try:
        health = json.loads(Path(receipt["stdout_path"]).read_text(encoding="utf-8"),
                            object_pairs_hook=unique_pairs)
    except (ValueError, RecursionError):
        return probe
    if (isinstance(health, dict) and health.get("command") == "ops.health-check"
            and health.get("schema_version") == "franken-node/ops-health-check-cli/v1"):
        probe["observed"] = health.get("source_revision")
        probe["git_sha"] = health.get("git_sha")
        probe["matched"] = (probe["observed"] == expected
                            and probe["git_sha"] == expected["franken_node_commit"])
    return probe


def stage(case: dict[str, Any], workspace: Path, output_dirs: Sequence[str] = ()) -> None:
    workspace.mkdir(parents=True, exist_ok=False)
    if "node_modules_sha256" in case:
        check_staging_ancestors(workspace)
        (workspace / "node_modules").mkdir()
    for name, content in sorted(case["files"].items()):
        target = workspace / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(content_bytes(content, name))
    # Create reviewed empty directories on every leg before installing any
    # package links. Their existence alone never gives the candidate a grant.
    for name in output_dirs:
        (workspace / relative_path(name)).mkdir(parents=True, exist_ok=False)
    for name, target in sorted(case.get("package_links", {}).items()):
        link = workspace / name
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(package_link_text(name, target), target_is_directory=True)


def observation(receipt: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "outcome": receipt["outcome"],
        "exit_code": receipt["runtime_exit_code"],
        "elapsed_ms": receipt["elapsed_ms"],
        "output_complete": receipt["output_complete"],
        "stdin_delivery_complete": receipt["stdin_delivery_complete"],
        "receipt_path": str(Path(receipt["stdout_path"]).parent / "watchdog.json"),
    }
    for stream in ("stdout", "stderr"):
        data = Path(receipt[f"{stream}_path"]).read_bytes()
        result[stream + "_sha256"] = digest(data)
        result[stream + "_bytes"] = len(data)
    return result


def differences(receipt: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    failures = []
    # An expected nonzero application exit is not a supervisor failure. Signals,
    # deadlines, missing runtimes and incomplete streams are never comparable.
    if (receipt["outcome"] not in ("completed", "runtime_failed")
            or not receipt["output_complete"] or not receipt["stdin_delivery_complete"]):
        failures.append("execution_incomplete")
    if receipt["runtime_exit_code"] != expected["exit_code"]:
        failures.append("exit_code")
    for stream in ("stdout", "stderr"):
        if Path(receipt[f"{stream}_path"]).read_bytes() != content_bytes(expected[stream], stream):
            failures.append(stream)
    return failures


def reference_disagreements(node: dict[str, Any], bun: dict[str, Any]) -> list[str]:
    """Compare measured reference behavior, excluding artifact-local receipt paths."""
    channels = []
    if (node["outcome"], node["exit_code"]) != (bun["outcome"], bun["exit_code"]):
        channels.append("termination")
    if (node["output_complete"], node["stdin_delivery_complete"]) != (
            bun["output_complete"], bun["stdin_delivery_complete"]):
        channels.append("completeness")
    if (node["stdout_sha256"], node["stdout_bytes"]) != (
            bun["stdout_sha256"], bun["stdout_bytes"]):
        channels.append("stdout")
    if (node["stderr_sha256"], node["stderr_bytes"]) != (
            bun["stderr_sha256"], bun["stderr_bytes"]):
        channels.append("stderr")
    if node.get("files", {}) != bun.get("files", {}):
        channels.append("files")
    if filesystem_mismatch(node, bun):
        channels.append("filesystem_delta")
    return channels


def publish_report(path: Path, report: dict[str, Any]) -> None:
    """Atomically replace a report, including after each completed case."""
    # A full three-policy report can exceed the baseline input budget just
    # from indentation. Keep every field and the same hard read limit. Corpus
    # and preparation digests still cover their original canonical encoding.
    if report.get("schema_version") == MATRIX_REPORT_SCHEMA:
        payload = (json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                              allow_nan=False) + "\n").encode("utf-8")
    else:
        payload = encoded(report)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".report-", delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def inspect_output_file(workspace: Path, name: str, expected: str | dict[str, str] | None) -> dict[str, Any]:
    """Read bounded regular output via no-follow directory-relative descriptors.

    Symlinks (including intermediate parents), devices and FIFOs cannot satisfy
    an expectation, even a null/absent expectation. A changing file fails closed.
    """
    relative_path(name)
    parent = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = PurePosixPath(name).parts
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        with os.fdopen(os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                               dir_fd=parent), "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                return {"status": "unsafe", "matches": False}
            if before.st_size > MAX_PROJECT_BYTES:
                return {"status": "oversized", "matches": False, "bytes": before.st_size}
            data = source.read(MAX_PROJECT_BYTES + 1)
            after = os.fstat(source.fileno())
            named = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)

            def identity(info: os.stat_result) -> tuple[int, ...]:
                return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns)

            if (identity(before) != identity(after) or identity(after) != identity(named)
                    or len(data) != before.st_size):
                return {"status": "changed", "matches": False}
            return {"status": "regular", "bytes": len(data), "sha256": digest(data),
                    "matches": expected is not None and data == content_bytes(expected, name)}
    except FileNotFoundError:
        return {"status": "absent", "matches": expected is None}
    except OSError as error:
        return {"status": "unsafe", "matches": False, "error": str(error)}
    finally:
        os.close(parent)


def reject_runtime_overrides() -> None:
    """Do not let ambient loader hooks silently modify captured programs."""
    names = {"NODE_OPTIONS", "NODE_PATH", "BUN_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"}
    names.update(key for key in os.environ if key.startswith("FRANKEN_NODE_") and key != "FRANKEN_NODE_BIN")
    present = sorted(key for key in names if os.environ.get(key))
    if present:
        raise ValueError("unset ambient runtime overrides before comparison: " + ", ".join(present))


def valid_comparison_scope(scope: Any) -> bool:
    if not isinstance(scope, dict) or set(scope) != {
        "basis", "observer_exclusions", "excluded_paths", "excluded_boundary_types",
        "excluded_change_authorship",
    }:
        return False
    paths = scope["excluded_paths"]
    if (scope["basis"] != "captured_directory_operand"
            or scope["observer_exclusions"] != list(workspace_effects.EXCLUSIONS)
            or scope["excluded_boundary_types"] != ["absent", "directory"]
            or scope["excluded_change_authorship"] != "not_established"
            or not isinstance(paths, list) or len(paths) > 1):
        return False
    for path in paths:
        if not isinstance(path, str) or not path.endswith("/.franken-node"):
            return False
        try:
            relative_path(path[:-len("/.franken-node")])
        except ValueError:
            return False
    return True


def filesystem_mismatch(first: dict, second: dict) -> bool:
    left, right = first.get("filesystem_delta"), second.get("filesystem_delta")
    if left is None or right is None or left["status"] != "complete" or right["status"] != "complete":
        return False
    # Retain the historical raw fields. New observations additionally publish
    # the exact comparison projection; unlike scopes cannot establish parity.
    projected = any(key in side for side in (left, right)
                    for key in ("comparison_delta", "comparison_scope"))
    if not projected:
        return left["sha256"] != right["sha256"]
    for side in (left, right):
        compared = side.get("comparison_delta")
        if (not valid_comparison_scope(side.get("comparison_scope"))
                or not isinstance(compared, dict) or not isinstance(compared.get("sha256"), str)):
            return True
    return (left["comparison_delta"]["sha256"] != right["comparison_delta"]["sha256"]
            or left["comparison_scope"] != right["comparison_scope"])


def observe_project(case: dict[str, Any], command: list[str], directory: Path,
                    limits: dict[str, Any], env: dict[str, str] | None = None,
                    *, compare_filesystem: bool = False, record_pid: bool = False) -> dict[str, Any]:
    workspace = directory / "project"
    before = None
    filesystem_error = None

    def snapshot() -> dict:
        return workspace_effects.snapshot(workspace, limits["wall_time_ms"],
                                          lambda: limits["cancellation"].signum is not None)

    def retain_delta(name: str, delta: dict) -> dict:
        data = encoded(delta)
        artifact = directory / name
        with artifact.open("xb") as output:
            output.write(data)
        return {"sha256": digest(data), "changed_paths": len(delta), "artifact": str(artifact)}

    if compare_filesystem:
        try:
            before = snapshot()
        except (OSError, ValueError) as error:
            filesystem_error = f"before execution: {error}"
    stdin = case.get("stdin")
    receipt = supervise(command, directory / "execution", cwd=workspace, env=env,
                        stdin_data=content_bytes(stdin, "stdin") if stdin is not None else None, **limits)
    observed = observation(receipt)
    if record_pid:
        observed["runtime_pid"] = receipt.get("runtime_pid")
    observed["differences"] = differences(receipt, case["expected"])
    if compare_filesystem:
        if before is not None:
            try:
                if "execution_incomplete" in observed["differences"]:
                    raise ValueError("execution or stream collection was incomplete")
                after = snapshot()
                delta = workspace_effects.changes(before, after)
                raw_delta = retain_delta("filesystem-delta.json", delta)
                namespace_paths = directory_entry_namespace_paths(case)
                scope = {
                    "basis": "captured_directory_operand",
                    "observer_exclusions": list(workspace_effects.EXCLUSIONS),
                    "excluded_paths": namespace_paths,
                    "excluded_boundary_types": ["absent", "directory"],
                    "excluded_change_authorship": "not_established",
                }
                observed["filesystem_delta"] = {
                    "status": "complete", **raw_delta, "comparison_scope": scope,
                    "comparison_delta": raw_delta,
                }
                if namespace_paths:
                    # A file or symlink replacing the namespace boundary stays
                    # in the comparison. Never follow it or call it bookkeeping.
                    directory_namespaces = [path for path in namespace_paths if all(
                        state.get(path) is None or state[path]["kind"] == "directory"
                        for state in (before, after))]
                    excluded = {path: change for path, change in delta.items() if any(
                        path == namespace or path.startswith(namespace + "/")
                        for namespace in directory_namespaces)}
                    compared = {path: change for path, change in delta.items() if path not in excluded}
                    observed["filesystem_delta"]["comparison_delta"] = retain_delta(
                        "filesystem-comparison-delta.json", compared)
                    observed["filesystem_delta"]["excluded_namespace_delta"] = retain_delta(
                        "filesystem-excluded-namespace-delta.json", excluded)
            except (OSError, ValueError) as error:
                filesystem_error = f"after execution: {error}"
        if filesystem_error is not None:
            observed["filesystem_delta"] = {"status": "incomplete", "detail": filesystem_error}
            observed["differences"].append("filesystem_observation_incomplete")
    observed["files"] = {}
    for name, expected in case["expected"].get("files", {}).items():
        file = inspect_output_file(workspace, name, expected)
        observed["files"][name] = file
        if not file["matches"]:
            observed["differences"].append("file:" + name)
    return observed


def requested_outputs(cases: list[dict], grants: Sequence[Sequence[str]]) -> dict[str, list[str]]:
    """Keep operator authority separate from the captured project and its expectations."""
    selected = {case["id"]: case for case in cases}
    outputs: dict[str, list[str]] = {}
    for case_id, path in grants:
        if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
            raise ValueError("--grant-output requires Unix file admission")
        case = selected.get(case_id)
        if case is None:
            raise ValueError(f"--grant-output requires a selected case: {case_id!r}")
        if relative_path(path) in case["files"] and path not in case["expected"].get("files", {}):
            raise ValueError("--grant-output requires an expected file assertion to overwrite an input")
        if "franken_node.toml" in case["files"]:
            raise ValueError("--grant-output requires init, not a captured project configuration")
        files = outputs.setdefault(case_id, [])
        if len(files) >= 64:
            raise ValueError(f"--grant-output permits at most 64 file names for {case_id}")
        if path in files:
            raise ValueError(f"duplicate --grant-output for {case_id}: {path!r}")
        files.append(path)
    return {key: sorted(files) for key, files in sorted(outputs.items())}


def requested_output_directories(
    cases: list[dict], files: dict[str, list[str]], staged: Sequence[Sequence[str]],
    granted: Sequence[Sequence[str]],
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Keep initial directory layout independent of native mutation authority."""
    selected = {case["id"]: case for case in cases}
    directories: dict[str, list[str]] = {}
    roots: dict[str, list[str]] = {}
    for preparing, requests in ((True, staged), (False, granted)):
        option = "--stage-output-dir" if preparing else "--grant-output-root"
        result = directories if preparing else roots
        for case_id, name in requests:
            case = selected.get(case_id)
            if case is None:
                raise ValueError(f"{option} requires a selected case: {case_id!r}")
            path = PurePosixPath(relative_path(name))
            if (len(path.parts) > 64 or any(
                    part.startswith(".") or part.endswith((".", " "))
                    or part.lower() in {"node_modules", "franken_node.toml", "package.json",
                                        "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                                        "bun.lock", "bun.lockb", "pnpm-lock.yaml", "pnpm-workspace.yaml"}
                    for part in path.parts)):
                raise ValueError(f"{option} requires a project output directory: {name!r}")
            names = result.setdefault(case_id, [])
            file_grants = files.get(case_id, ())
            if len(names) + (0 if preparing else len(file_grants)) >= 64:
                raise ValueError(f"{option} exceeds the 64-entry limit for {case_id}")
            if any(path.is_relative_to(n) or PurePosixPath(n).is_relative_to(path) for n in names):
                raise ValueError(f"duplicate or overlapping {option} for {case_id}")
            if (any(path.is_relative_to(n) for n in case["files"])
                    or any(path.is_relative_to(n) or PurePosixPath(n).is_relative_to(path)
                           for n in case.get("package_links", {}))):
                raise ValueError(f"{option} conflicts with a file or package link")
            children = {n for n in case["files"] if PurePosixPath(n).is_relative_to(path)}
            if preparing:
                if children:
                    raise ValueError("--stage-output-dir must name a new empty directory")
                if any(path.is_relative_to(n) for n in file_grants):
                    raise ValueError("--stage-output-dir conflicts with a file grant")
            else:
                if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
                    raise ValueError("--grant-output-root requires Unix directory admission")
                if "franken_node.toml" in case["files"]:
                    raise ValueError("--grant-output-root requires init, not a captured project configuration")
                if not children and name not in directories.get(case_id, ()):
                    raise ValueError("--grant-output-root needs a captured directory or --stage-output-dir")
                if children.difference(case["expected"].get("files", {})):
                    raise ValueError("--grant-output-root requires an expected file assertion for every input inside")
                if any(path.is_relative_to(n) or PurePosixPath(n).is_relative_to(path)
                       for n in file_grants):
                    raise ValueError("--grant-output-root overlaps a file grant")
            names.append(name)
    return ({k: sorted(v) for k, v in sorted(directories.items())},
            {k: sorted(v) for k, v in sorted(roots.items())})


def read_output_scope(path: Path, pin: str, corpus_sha256: str, selection_sha256: str
                      ) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]]]:
    """Read the exact bytes approved by the operator, then use the ordinary CLI validators."""
    if not isinstance(pin, str) or not SHA256_PIN.fullmatch(pin):
        raise ValueError("--output-scope requires sha256: and 64 lowercase hex digits")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("--output-scope requires a regular file")
        raw = source.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("--output-scope exceeds size limit")
    if not hmac.compare_digest(digest(raw), pin):
        raise ValueError("--output-scope file digest mismatch")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
    except RecursionError as exc:
        raise ValueError("--output-scope nesting is too deep") from exc
    fields = {"output_grants", "staged_output_dirs", "output_roots"}
    _keys(doc, {"schema_version", "corpus_sha256", "selection_sha256"} | fields, set(), "--output-scope")
    if doc["schema_version"] != OUTPUT_SCOPE_SCHEMA:
        raise ValueError("unsupported --output-scope schema")
    if doc["corpus_sha256"] != corpus_sha256 or doc["selection_sha256"] != selection_sha256:
        raise ValueError("--output-scope does not match the corpus and selection")

    def requests(field: str) -> list[tuple[str, str]]:
        mapping = doc[field]
        if not isinstance(mapping, dict) or len(mapping) > MAX_CASES:
            raise ValueError(f"--output-scope requires a case map for {field}")
        pairs = []
        for case_id, names in mapping.items():
            if not isinstance(names, list) or not 1 <= len(names) <= 64:
                raise ValueError(f"--output-scope requires 1..64 paths per case in {field}")
            pairs.extend((case_id, name) for name in names)
        return pairs

    return requests("output_grants"), requests("staged_output_dirs"), requests("output_roots")


def output_scope(cases: list[dict], grant_outputs: Sequence[Sequence[str]],
                 stage_output_dirs: Sequence[Sequence[str]], grant_output_roots: Sequence[Sequence[str]],
                 expected_grants: str | None, expected_dirs: str | None) -> dict[str, Any]:
    """Validate the same permission and workspace maps we use for execution and reporting."""
    files = requested_outputs(cases, grant_outputs)
    directories, roots = requested_output_directories(cases, files, stage_output_dirs, grant_output_roots)
    scope: dict[str, Any] = {}
    if directories:
        scope["staged_output_dirs"] = directories
        scope["staged_output_dirs_sha256"] = digest(encoded(directories))
    if files or roots:
        scope["output_grants"] = files
        if roots:
            scope["output_roots"] = roots
        # A file-only run retains the digest of the original file map.
        request = {"files": files, "roots": roots} if roots else files
        scope["output_grants_sha256"] = digest(encoded(request))
    for key, expected in (("output_grants_sha256", expected_grants),
                          ("staged_output_dirs_sha256", expected_dirs)):
        if expected is not None and expected != scope.get(key, "none"):
            raise ValueError(f"output scope does not match --expect-{key.replace('_', '-')}")
    return scope


def output_arguments(workspace: Path, files: Sequence[str], roots: Sequence[str]) -> list[str]:
    """Check the private config from init without modifying its bytes."""
    if not files and not roots:
        return []
    path = workspace / "franken_node.toml"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as config:
        metadata = os.fstat(config.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError("expected a private regular configuration from init")
    return [*(f"--grant-output={name}" for name in files),
            *(f"--grant-output-root={name}" for name in roots)]


def read_receipt_store(parent: int, *, initialized: bool, ledger: bool = False) -> tuple[str, str, bytes] | None:
    """Read one day/UUID record. Only the initialized root must already have a store."""
    def only_child(parent: int) -> str | None:
        with os.scandir(parent) as entries:
            first = next(entries, None)
            if next(entries, None) is not None:
                raise ValueError("ambiguous native execution receipts")
            return first.name if first else None

    with ExitStack() as stack:
        try:
            for component in (".franken-node", "state", "run-ledgers" if ledger else "execution-receipts"):
                parent = stack.enter_context(locked.open_directory(component, parent))
        except FileNotFoundError:
            if initialized:
                raise
            return None
        day = only_child(parent)
        if day is None:
            return None
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day):
            raise ValueError("invalid native receipt directory")
        dated = stack.enter_context(locked.open_directory(day, parent))
        name = only_child(dated)
        if not name or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-"
                                        r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json", name):
            raise ValueError("invalid native receipt name")
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                               dir_fd=dated), "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > MAX_MANIFEST_BYTES:
                raise ValueError("expected one private bounded execution receipt")
            raw = source.read(MAX_MANIFEST_BYTES + 1)
            after = os.stat(name, dir_fd=dated, follow_symlinks=False)
            if (not os.path.samestat(before, after) or before.st_size != len(raw)
                    or before.st_ctime_ns != after.st_ctime_ns):
                raise ValueError("native execution receipt changed during observation")
            return day, name, raw


def candidate_entry_dir(case: dict) -> PurePosixPath:
    physical = captured_entry_path(case["entry"], case.get("package_links", {}))
    return PurePosixPath(physical).parent if physical in case["files"] else PurePosixPath(physical)


def scoped_run_receipt(workspace: Path, entry_dir: PurePosixPath, *,
                       root_only: bool = False, ledger: bool = False) -> tuple[str, str, bytes] | None:
    """A nested package can own state. Only walk captured ancestors of the operand."""
    if entry_dir.is_absolute() or ".." in entry_dir.parts:
        raise ValueError("invalid native receipt scope")
    with ExitStack() as stack:
        parent = stack.enter_context(locked.open_directory(workspace))
        record = read_receipt_store(parent, initialized=not ledger, ledger=ledger)
        for component in entry_dir.parts:
            parent = stack.enter_context(locked.open_directory(component, parent))
            nested = read_receipt_store(parent, initialized=False, ledger=ledger)
            if nested is not None:
                # Grant names and expected changes are relative to the initialized project.
                if root_only:
                    raise ValueError("output grants require a project-root receipt")
                if record is not None:
                    raise ValueError("ambiguous native execution receipts")
                record = nested
        return record


def receipt_time_ns(value: Any) -> int:
    """Parse the CLI's RFC3339 UTC time without dropping chrono's sub-microsecond digits."""
    match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
                         r"(?:\.([0-9]{1,9}))?(?:Z|\+00:00)", value) if isinstance(value, str) else None
    if not match:
        raise ValueError("invalid native receipt timestamp")
    seconds = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc)
    return int(seconds.timestamp()) * 1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def receipt_scope_matches(doc: dict, files: Sequence[str], roots: Sequence[str]) -> bool:
    if not files and not roots:
        return "filesystem_write_policy" not in doc
    expected = {"granted": True, "roots": sorted(roots)}
    if files:
        expected["files"] = sorted(files)
    scope = doc.get("filesystem_write_policy")
    return scope == expected and scope["granted"] is True


def receipt_write_refusal(doc: dict) -> dict:
    """Project only the typed terminal refusal, never arbitrary guest error text."""
    refusal = doc["write_refusal"]
    host = doc.get("host_policy")
    capabilities = host.get("capabilities") if isinstance(host, dict) else None
    if (not isinstance(refusal, dict) or doc["exit_code"] == 0
            or not isinstance(doc.get("execution_failure"), str) or not doc["execution_failure"].strip()
            or not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities)):
        raise ValueError("inconsistent native write refusal")
    if "fs_write" not in capabilities and refusal == {"stage": "capability_gate"}:
        return {"stage": "capability_gate"}
    sequence = refusal.get("sequence")
    if ("fs_write" in capabilities and refusal.keys() == {"stage", "sequence"}
            and refusal["stage"] == "recorded_denial" and type(sequence) is int and 0 <= sequence < 2**64):
        return {"stage": "recorded_denial", "sequence": sequence}
    raise ValueError("native write refusal does not match the host policy")


def recorded_denial_evidence(record: tuple[str, str, bytes] | None, day: str, name: str,
                             snapshot: dict, sequence: int) -> dict:
    """Bind the zero-based sequence to the terminal effect of this receipt's ledger."""
    if record is None or record[:2] != (day, name):
        raise ValueError("missing matching run ledger")
    envelope = json.loads(record[2].decode("utf-8"), object_pairs_hook=unique_pairs)
    if (envelope["schema_version"] != "franken-node/run-host-effect-ledger-record/v1"
            or envelope["receipt_id"] != snapshot["receipt_id"]
            or envelope["receipt_hash"] != snapshot["receipt_hash"]
            or encoded(envelope["receipt_snapshot"]) != encoded(snapshot)):
        raise ValueError("run ledger does not belong to this receipt")
    ledger = envelope["host_effect_ledger"]
    entries = ledger["entries"]
    if (ledger["schema_version"] != "host-effect-ledger-v3.0"
            or not isinstance(entries, list) or len(entries) != sequence + 1
            or not valid_ledger_counts(ledger) or ledger["effect_count"] != len(entries)
            or ledger["denied_count"] == 0):
        raise ValueError("write refusal is not the final ledger entry")
    terminal = entries[-1]
    effect = terminal["receipt"]
    outcome = effect["policy_outcome"]
    if (effect["schema_version"] != "effect-receipt-v1.1" or effect["trace_id"] != ledger["trace_id"]
            or type(terminal["index"]) is not int or terminal["index"] != sequence
            or type(effect["seq"]) is not int or effect["seq"] != sequence
            or not SHA256_PIN.fullmatch(ledger["chain_head_hash"]) or terminal["chain_hash"] != ledger["chain_head_hash"]
            or effect["effect_kind"] != "fs_write" or outcome["outcome"] != "denied"
            or not isinstance(outcome["reason"], str)):
        raise ValueError("terminal effect is not the reported write denial")
    # NativeSessionEffectObservation hashes the compact ledger in struct field order.
    raw = json.dumps(ledger, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    evidence = {"write_refusal_ledger_sha256": digest(raw)}
    # Only emit known operator-state categories. A provider's free-form
    # reason may contain private paths or untrusted guest data.
    prefix = "host I/O denied: operator_state: "
    reasons = {
        prefix + "guest cannot mutate an ancestor of selected operator state": "operator_state_ancestor",
        prefix + "filesystem mutation is outside the declared write scope": "outside_write_scope",
        prefix + "individual output grants allow content writes only. This operation requires a declared write directory":
            "write_directory_required",
    }
    if category := reasons.get(outcome["reason"]):
        evidence["write_refusal_reason"] = category
    return evidence


def graph_operands(case: dict) -> tuple[PurePosixPath, str]:
    """Mirror RunProjectPaths for relative entries after init creates the root config."""
    files = case["files"]
    entry = PurePosixPath(captured_entry_path(case["entry"], case.get("package_links", {})))
    if str(entry) not in files:
        return entry, "."
    for parent in entry.parents:
        if parent == PurePosixPath(".") or any(
                str(parent / marker) in files for marker in ("package.json", "franken_node.toml")):
            return parent, str(entry.relative_to(parent))
    raise ValueError("entry has no project root")


def graph_inputs_match(graph: dict, case: dict, root: PurePosixPath, output_dirs: Sequence[str]) -> bool:
    """Bind loaded sources and consulted files (including manifests) to the capture."""
    files = case["files"]
    links = case.get("package_links", {})
    directories = set(output_dirs)
    if "node_modules_sha256" in case:
        directories.add("node_modules")
    directories.update(str(parent) for name in (*files, *links, *output_dirs)
                       for parent in PurePosixPath(name).parents)
    observed = {}
    for probe in graph["probes"]:
        path, kind = probe["path"], probe["kind"]
        if not isinstance(path, str) or path in observed:
            return False
        name = str(root / path)
        if kind == "file":
            data = content_bytes(files[name], name)
        elif kind == "symlink":
            target = package_link_text(name, links[name])
            if probe["link_target"] != target:
                return False
            data = target.encode()
        elif kind in ("missing", "directory", "file_metadata"):
            if ((name in files) != (kind == "file_metadata") or name in links
                    or (name in directories) != (kind == "directory")):
                return False
            observed[path] = None
            continue
        else:
            return False
        if (type(probe["bytes"]) is not int or probe["bytes"] != len(data)
                or probe["sha256"] != hashlib.sha256(data).hexdigest()):
            return False
        observed[path] = (probe["bytes"], probe["sha256"])
    for module in graph["modules"] + graph.get("resolution_targets", []):
        path = module["id"]["path"]
        if (str(root / path) not in files or type(module["content_bytes"]) is not int
                or observed.get(path) != (module["content_bytes"], module["content_sha256"])):
            return False
    return any(module["id"] == graph["resolved_entrypoint"] for module in graph["modules"])


def native_terminal_request(edge: dict) -> bool:
    """Only the native exporter can decide which builtins the engine provides."""
    if edge["target"] is not None or not isinstance(edge["specifier"], str):
        return False
    code = edge["error"]["code"]
    if edge["state"] == "runtime_required":
        return code == "ERR_RUNTIME_MODULE_REQUIRED"
    if edge["state"] != "unresolved":
        return False
    if edge["kind"] in ("require", "require_resolve"):
        missing = "MODULE_NOT_FOUND"
    elif edge["kind"] in ("dynamic_import", "import_meta_resolve"):
        missing = "ERR_MODULE_NOT_FOUND"
    else:
        return False
    return code in (missing, "ERR_PACKAGE_PATH_NOT_EXPORTED", "ERR_PACKAGE_IMPORT_NOT_DEFINED")


def check_source_graph(graph: dict, case: dict, contained: bool, pin: str | None,
                       output_dirs: Sequence[str] = (), *, native_closure: bool = False) -> dict:
    """Check the v3 commitment independently of the subsequent run receipt."""
    root, entry = graph_operands(case)
    options = {"symlink_policy": "contained" if contained else "reject", "conditions": None}
    if case.get("conditions"):
        options["additional_conditions"] = sorted(set(case["conditions"]))
    invalid = {"status": "invalid"}
    if (not isinstance(graph, dict)
            or graph.get("schema_version") != "franken-node/module-source-graph/v3"
            or graph.get("scope") != "static-and-literal-module-requests"
            or graph.get("entrypoint") != entry or graph.get("options") != options
            or any(graph.get(k) is not False for k in ("execution_performed", "runtime_completeness",
                                                       "type_resolution_performed", "release_certification"))
            or any(not isinstance(graph.get(k), list) for k in ("modules", "edges", "diagnostics", "probes"))
            or type(graph.get("fully_resolved")) is not bool):
        return invalid
    # module_source_graph::compute_input_hash hashes the ordered JSON with
    # input_hash still empty. Sorting keys as for a corpus would change it.
    core = json.dumps({**graph, "input_hash": ""}, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode()
    actual = digest(b"franken-node/module-source-graph/v3\0" + core)
    advertised = graph.get("input_hash")
    if not isinstance(advertised, str) or not hmac.compare_digest(advertised.encode(), actual.encode()):
        return invalid
    summary = {"input_hash": actual, "modules": len(graph["modules"]), "edges": len(graph["edges"]),
               "diagnostics": len(graph["diagnostics"]), "contained_symlinks": contained}
    states = {}
    for edge in graph["edges"]:
        state = edge["state"]
        if state in ("resolved", "type_only"):
            continue
        if state not in ("non_literal", "unresolved", "runtime_required"):
            return invalid
        states[state] = states.get(state, 0) + 1
    if native_closure:
        summary.update(fully_resolved=graph["fully_resolved"], incomplete_requests=states)
        if (graph["diagnostics"] or graph["fully_resolved"] != (not states)
                or any(not native_terminal_request(edge) for edge in graph["edges"]
                       if edge["state"] in states)):
            return {**summary, "status": "unresolved"}
    elif not graph["fully_resolved"] or graph["diagnostics"] or states:
        return {**summary, "status": "unresolved", "incomplete_requests": states}
    if not graph_inputs_match(graph, case, root, output_dirs):
        return {**summary, "status": "input_mismatch"}
    if pin is not None and not hmac.compare_digest(pin, actual):
        return {**summary, "status": "pin_mismatch"}
    return {**summary, "status": "matched"}


def capsule_commitment(path: Path) -> tuple[str, int]:
    """Recompute module_graph_capsule::digest over the private v1 file."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        info = os.fstat(source.fileno())
        size = info.st_size
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077
                or not 12 < size <= 12 + (8 + 32) * 1024 * 1024):
            raise ValueError("expected one private, bounded source capsule")
        raw = source.read(size + 1)
    if (len(raw) != size or raw[:8] != b"FNSGCAP1"
            or not 0 < int.from_bytes(raw[8:12], "little") <= min(size - 12, 8 * 1024 * 1024)):
        raise ValueError("invalid source capsule framing")
    return digest(b"franken-node/module-source-capsule/v1\0" + size.to_bytes(8, "little") + raw), size


def replay_native_graph(graph: dict, binary: Path, capsule: Path, limits: dict) -> dict:
    """Remove export metadata and require exact offline reconstruction before any guest."""
    if (graph.pop("capsule_closure_verified") is not True or graph.pop("capsule_path") != str(capsule)
            or not isinstance(graph.get("input_hash"), str) or not SHA256_PIN.fullmatch(graph["input_hash"])
            or type(graph.get("fully_resolved")) is not bool):
        return {"status": "invalid_export"}
    commitment, size = capsule_commitment(capsule)
    if not hmac.compare_digest(graph.pop("capsule_digest"), commitment):
        return {"status": "capsule_mismatch"}
    directory = capsule.parent / "replay"
    workspace = directory / "empty"
    workspace.mkdir(parents=True)
    command = [str(binary), "verify", "source-graph", "--json",
               "--replay-source-capsule", str(capsule), "--expected-capsule-hash", commitment]
    receipt = supervise(command, directory / "execution", cwd=workspace, **limits)
    result = {"replay": observation(receipt), "status": "replay_failed"}
    # Replay is a source-only inspection. Exit 1 is expected precisely when
    # native export succeeded with routes the static inspector cannot resolve.
    expected = ("completed", 0) if graph["fully_resolved"] else ("runtime_failed", 1)
    if ((receipt["outcome"], receipt["runtime_exit_code"]) != expected
            or not receipt["output_complete"] or not receipt["stdin_delivery_complete"]):
        return result
    try:
        replayed = json.loads(Path(receipt["stdout_path"]).read_text(encoding="utf-8"),
                              object_pairs_hook=unique_pairs)
        if (json.dumps(graph, allow_nan=False) != json.dumps(replayed, allow_nan=False)
                or capsule_commitment(capsule) != (commitment, size)):
            return {**result, "status": "replay_mismatch"}
    except (OSError, ValueError, RecursionError):
        return result
    return {"replay": result["replay"], "capsule_closure_verified": True,
            "capsule": {"capsule_digest": commitment, "capsule_bytes": size,
                        "graph_input_hash": graph["input_hash"]}}


# Keep package names and paths in stdin. Node receives no native answers and
# never imports the requested modules. The second parent argument to
# import.meta.resolve needs --experimental-import-meta-resolve on Node 25/26.
NODE_RESOLUTION = """
import {readFileSync, statSync} from 'node:fs';
import {createRequire, isBuiltin} from 'node:module';
import {isAbsolute, relative, resolve, sep} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
const parent = pathToFileURL(resolve('probe/parent.mjs')).href;
const workspace = pathToFileURL(process.cwd() + sep).href;
if (import.meta.resolve('./child.mjs', parent) !== new URL('./child.mjs', parent).href)
    throw new Error('Node ignored the importer URL');
const requests = JSON.parse(readFileSync(0, 'utf8'));
function options(roots) {
    return roots === undefined ? undefined : {paths: roots.map(root => resolve(root))};
}
function commonjsName(mode, name) {
    // Keep a trailing slash. path.resolve would turn a directory-only
    // lookup into a possible match for a sibling .js file.
    return mode === 'dirname_require' ? process.cwd() + name.slice(1) : name;
}
const answers = requests.map(([mode, importer, name, roots]) => {
    try {
        const from = resolve(importer);
        let target;
        if (mode === 'resolved_require') {
            // Only request indices cross this boundary. Reconstruct the inner
            // call, including lazy relative path probes, before resolving the
            // filename Node chose. Neither step evaluates the selected file.
            const calls = name.map(index => requests[index]);
            const dirs = calls.length === 1 ? calls[0][3] : calls.flatMap(call => call[3]);
            const lookup = createRequire(from).resolve;
            const filename = lookup(commonjsName(calls[0][0], calls[0][2]), options(dirs));
            if (!isAbsolute(filename)) return ['unsupported'];
            target = lookup(filename);
        } else if (mode === 'require' || mode === 'dirname_require') {
            target = createRequire(from).resolve(commonjsName(mode, name), options(roots));
        } else {
            target = import.meta.resolve(name, pathToFileURL(from).href);
        }
        if (mode === 'import_meta_resolve') {
            // A URL answer need not name a loadable file. Preserve trailing
            // slashes and even empty query or fragment delimiters.
            if (target.startsWith('node:')) return ['absolute_url', target];
            if (!target.startsWith('file:')) return ['unsupported'];
            // Decoding would equate observably different answers such as
            // missing-%61.js and missing-a.js. Strip only the staging root.
            if (!target.startsWith(workspace)) return ['outside'];
            const href = target.slice(workspace.length);
            const suffix = href.search(/[?#]/);
            return ['file_url', suffix < 0 ? href : href.slice(0, suffix),
                    suffix < 0 ? '' : href.slice(suffix)];
        }
        if (isBuiltin(target)) return ['builtin', target.replace(/^node:/, '')];
        let file = target;
        if (mode === 'import') {
            const url = new URL(target);
            if (url.protocol !== 'file:' || url.search || url.hash) return ['unsupported'];
            file = fileURLToPath(url);
        }
        const path = relative(process.cwd(), file);
        if (isAbsolute(path) || path === '..' || path.startsWith('..' + sep)) return ['outside'];
        // import.meta.resolve can return a URL for a nonexistent file.
        if (!statSync(file).isFile()) return ['not_file'];
        return ['file', path.split(sep).join('/')];
    } catch (error) {
        return ['error', error.code];
    }
});
console.log(JSON.stringify(answers));
"""


def native_resolution_url(edge: dict, root: PurePosixPath) -> list[str] | None:
    """Translate a URL answer without interpreting it as an imported module."""
    if edge["target"] is not None:
        return None
    result = edge.get("resolved_url")
    if edge["state"] == "unresolved" and result is None and native_terminal_request(edge):
        return ["error", edge["error"]["code"]]
    if edge["state"] != "resolved" or edge["error"] is not None or not isinstance(result, dict):
        return None
    if result.get("kind") == "absolute" and set(result) == {"kind", "url"}:
        url = result["url"]
        return ["absolute_url", url] if isinstance(url, str) and url.startswith("node:") else None
    if result.get("kind") != "file" or set(result) != {"kind", "id"}:
        return None
    target = result["id"]
    if not isinstance(target, dict) or set(target) != {"path", "url_suffix"}:
        return None
    path, suffix = target["path"], target["url_suffix"]
    if (not isinstance(path, str) or not isinstance(suffix, str)
            or (suffix and not suffix.startswith(("?", "#")))):
        return None
    if path.startswith("/") or len(path.encode()) > 1024:
        return None
    if path:
        # Check the components but retain empty URL segments verbatim.
        relative_path("/".join(part for part in path.split("/") if part))
    prefix = "" if root == PurePosixPath(".") else str(root) + "/"
    # module_engine_resolver builds a file URL from decoded segments with
    # url 2.5.8, then appends the already serialized query and fragment.
    return ["file_url", quote(prefix + path, safe="/!$&'()*+,;=@[]^|"), suffix]


def node_directory(path: Any) -> bool:
    """Canonical search directory inside the graph root, including the root itself."""
    if path == "":
        return True
    try:
        relative_path(path)
    except ValueError:
        return False
    parts = path.split("/")
    return (len(parts) <= 64 and not any(127 <= ord(char) <= 159 for char in path)
            and not any(part == ".beads" or part.lower() in (".franken-node", "franken_node.toml")
                        for part in parts))


def node_search_paths(search: Any, root: PurePosixPath, name: str) -> list[str] | None:
    """Rebase sealed CommonJS search directories without changing their order or owner."""
    if (not isinstance(search, dict) or set(search) != {"kind", "paths"} or search["kind"] != "paths"
            or not isinstance(search["paths"], list) or len(search["paths"]) > 32):
        return None
    relative = name in (".", "..") or name.startswith(("./", "../"))
    # Native capture emits one edge per lazy relative probe. Bare package
    # requests carry the whole vector. An explicit [] is distinct from [""].
    if relative and len(search["paths"]) > 1:
        return None
    roots = []
    for path in search["paths"]:
        if not node_directory(path):
            return None
        if relative:
            target = posixpath.normpath(posixpath.join(path, name))
            if target == ".." or target.startswith("../"):
                return None
        roots.append(str(root / path))
    return roots


def node_dirname_operand(name: str, root: PurePosixPath, importer: str, normalized: bool) -> str | None:
    """Rebase an absolute CommonJS operand without telling Node which file won."""
    if normalized:
        # Native POSIX path functions have already collapsed dot segments
        # relative to the graph root. Only a terminal slash may remain.
        if name != "." and (not name.startswith("./") or "//" in name
                            or not node_directory(name[2:].removesuffix("/"))):
            return None
        base = root
    else:
        # Raw __dirname concatenation is relative to the source file. Check
        # containment without changing the operand passed to Node.
        if not name.startswith("./"):
            return None
        base = PurePosixPath(importer).parent
        depth = len(base.relative_to(root).parts)
        for part in name[2:].split("/"):
            if part == "..":
                if not depth:
                    return None
                depth -= 1
            elif part not in ("", "."):
                if not node_directory(part):
                    return None
                depth += 1
    return name if base == PurePosixPath(".") else "./" + str(base) + name[1:]


NODE_LOOKUP_FIELDS = {"importer", "site", "kind", "deferred_or_conditional", "specifier", "conditions",
                      "state", "target", "error", "mappings"}


def node_lookup(edge: dict, root: PurePosixPath, files: dict) -> tuple[list, list[str]] | None:
    """Translate a literal file lookup without guessing at alternate resolution bases."""
    # Additional fields may describe a transformed request, a different
    # search base, or URL metadata. None can be treated as a plain lookup.
    extra = edge.keys() - NODE_LOOKUP_FIELDS
    explicit_paths = edge["kind"] == "require_resolve" and extra == {"commonjs_search"}
    if edge["kind"] in ("require", "require_resolve"):
        mode = "require"
    elif edge["kind"] in ("static_import", "reexport", "dynamic_import"):
        mode = "import"
    elif edge["kind"] == "import_meta_resolve":
        mode = "import_meta_resolve"
    else:
        return None
    name = edge["specifier"]
    importer = str(root / relative_path(edge["importer"]["path"]))
    if (importer not in files or edge["importer"]["url_suffix"] or not isinstance(name, str)
            or not name or "\\" in name or name.startswith("/") or (":" in name and not name.startswith("node:"))):
        return None
    if mode == "require" and extra in ({"dirname_request"}, {"normalized_dirname_request"}):
        flag, = extra
        if edge[flag] is not True:
            return None
        name = node_dirname_operand(name, root, importer, flag == "normalized_dirname_request")
        if name is None:
            return None
        mode = "dirname_require"
    elif extra and not explicit_paths and (mode != "import_meta_resolve" or extra != {"resolved_url"}):
        return None
    request = [mode, importer, name]
    if explicit_paths:
        paths = node_search_paths(edge["commonjs_search"], root, name)
        if paths is None:
            return None
        request.append(paths)
    elif mode != "dirname_require" and name.startswith("."):
        relative = posixpath.normpath(posixpath.join(posixpath.dirname(importer), name))
        if relative == ".." or relative.startswith("../"):
            return None
    if mode == "import_meta_resolve":
        answer = native_resolution_url(edge, root)
        return (request, answer) if answer else None
    if edge["state"] == "runtime_required":
        return request, ["builtin", name.removeprefix("node:")]
    if edge["state"] == "unresolved":
        return request, ["error", edge["error"]["code"]]
    if edge["state"] != "resolved" or not edge["target"] or edge["target"]["url_suffix"]:
        return None
    target = str(root / relative_path(edge["target"]["path"]))
    return (request, ["file", target]) if target in files else None


def filename_bindings(source: bytes) -> dict[bytes, tuple[int, int] | None]:
    """Index simple const names once. A repeated spelling cannot identify its owner here."""
    declarations = {}
    for match in re.finditer(rb"(?<![\w$])const\s+([A-Za-z_$][\w$]*)\s*=\s*", source):
        name = match[1]
        declarations[name] = None if name in declarations else (match.start(1), match.end())
    return declarations


def node_filename_lookup(edge: dict, root: PurePosixPath, sources: dict[str, bytes],
                         origins: list[tuple[int, dict]], bindings: dict) -> tuple[list, list[str]] | None:
    """Bind a require of a resolved filename to the original metadata call, never its answer."""
    extra = edge.keys() - NODE_LOOKUP_FIELDS
    if (edge["kind"] != "require" or edge["state"] != "resolved" or edge["error"] is not None
            or not edge["target"] or edge["target"]["url_suffix"] or edge["importer"]["url_suffix"]
            or edge["specifier"] != "./" + edge["target"]["path"] or edge["mappings"]
            or not edge["deferred_or_conditional"] or not 1 <= len(origins) <= 32
            or extra - {"resolved_filename_request", "resolved_filename_binding"}):
        return None
    importer = str(root / relative_path(edge["importer"]["path"]))
    target = str(root / relative_path(edge["target"]["path"]))
    if importer not in sources or target not in sources:
        return None
    source = sources[importer]
    outer, lookup = edge["site"], edge["resolved_filename_request"]
    binding = edge.get("resolved_filename_binding")
    sites = (outer, lookup, binding) if "resolved_filename_binding" in edge else (outer, lookup)
    for site in sites:
        if (not isinstance(site, dict) or set(site) != {"start_byte", "end_byte", "line", "column"}
                or any(type(value) is not int for value in site.values())
                or not 0 <= site["start_byte"] < site["end_byte"] <= len(source)
                or site["line"] < 1 or site["column"] < 1):
            return None
    if binding is None:
        if not (outer["start_byte"] < lookup["start_byte"] and lookup["end_byte"] < outer["end_byte"]):
            return None
    else:
        # The native scanner proves lexical scope. Independently check the
        # consumer really names this declaration, even if a different lookup
        # and its target were substituted together. Offsets are UTF-8 bytes.
        if importer not in bindings:
            bindings[importer] = filename_bindings(source)
        use = re.fullmatch(rb"[A-Za-z_$][\w$]*\s*\(\s*([A-Za-z_$][\w$]*)\s*\)",
                           source[outer["start_byte"]:outer["end_byte"]])
        if (not use or bindings[importer].get(use[1]) != (binding["start_byte"], lookup["start_byte"])
                or not lookup["end_byte"] == binding["end_byte"] <= outer["start_byte"]):
            return None
    # A finite choice can have multiple specifiers at the same site. Never
    # select one based on the native answer. Only single-root probes for one
    # relative request can be combined in graph order.
    name = origins[0][1]["specifier"]
    if not isinstance(name, str) or not any(origin["target"] == edge["target"] for _, origin in origins):
        return None
    for _, origin in origins:
        if (origin["specifier"] != name or origin["conditions"] != edge["conditions"]
                or not origin["deferred_or_conditional"]):
            return None
        if len(origins) > 1:
            paths = node_search_paths(origin.get("commonjs_search"), root, name)
            if not (name in (".", "..") or name.startswith(("./", "../"))) or not paths or len(paths) != 1:
                return None
    return ["resolved_require", importer, [index for index, _ in origins]], ["file", target]


def compare_node_resolution(graph: dict, case: dict, references: dict[str, Path], directory: Path,
                            limits: dict, output_dirs: Sequence[str]) -> dict:
    """Resolve the same ordered requests in fresh copies, without evaluating the guest."""
    root, _ = graph_operands(case)
    requests, expected = [], []
    # Nested calls follow their outer require in source order. A bound
    # filename precedes its consumer. Index both by the exact source span.
    sources = {}
    bindings = {}
    origins = {}
    for index, edge in enumerate(graph["edges"]):
        if edge["kind"] == "require_resolve":
            key = encoded([edge["importer"], edge["site"]])
            origins.setdefault(key, []).append((index, edge))
    if any("resolved_filename_request" in edge for edge in graph["edges"]):
        for module in graph["modules"]:
            if not module["id"]["url_suffix"]:
                path = str(root / relative_path(module["id"]["path"]))
                sources[path] = content_bytes(case["files"][path], path)
    for index, edge in enumerate(graph["edges"]):
        if "resolved_filename_request" in edge:
            key = encoded([edge["importer"], edge["resolved_filename_request"]])
            lookup = node_filename_lookup(edge, root, sources, origins.get(key, []), bindings)
        else:
            lookup = node_lookup(edge, root, case["files"])
        if lookup is None:
            return {"status": "unsupported_edge", "edge_index": index}
        request, answer = lookup
        requests.append(request)
        expected.append(answer)
    if not requests:
        return {"status": "no_edges"}
    data = encoded(requests)
    if len(data) > MAX_MANIFEST_BYTES:
        return {"status": "request_limit"}
    checks = {}
    summary = {"status": "incomplete", "requests_sha256": digest(data), "edges": len(requests),
               "url_requests": sum(request[0] == "import_meta_resolve" for request in requests),
               "search_path_requests": sum(len(request) == 4 for request in requests),
               "resolved_filename_requests": sum(request[0] == "resolved_require" for request in requests),
               "dirname_requests": sum(request[0] == "dirname_require" for request in requests),
               "expected_sha256": digest(encoded(expected)), "references": checks}
    roles = ["reference", "node_current"] if "node_current" in references else ["reference"]
    for role in roles:
        if role not in references or limits["cancellation"].signum is not None:
            return summary
        folder = directory / (role + "-resolution")
        workspace = folder / "project"
        stage(case, workspace, output_dirs)
        command = [str(references[role]), "--no-global-search-paths", "--experimental-import-meta-resolve",
                   *(f"--conditions={name}" for name in case.get("conditions", [])),
                   "--input-type=module", "--eval", NODE_RESOLUTION]
        receipt = supervise(command, folder / "execution", cwd=workspace, stdin_data=data, **limits)
        check = checks[role] = {"status": "incomplete", "observation": transcript_leg(observation(receipt))}
        if (receipt["outcome"] != "completed" or receipt["runtime_exit_code"] != 0
                or not receipt["output_complete"] or not receipt["stdin_delivery_complete"]):
            continue
        try:
            observed = read_manifest(Path(receipt["stdout_path"]))
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(observed, list) or len(observed) != len(expected):
            continue
        different = [i for i, answer in enumerate(observed) if answer != expected[i]]
        check.update(status="mismatch" if different else "matched", matched=len(expected) - len(different),
                     observed_sha256=digest(encoded(observed)))
        if different:
            check["first_mismatch"] = different[0]
    if all(check["status"] != "incomplete" for check in checks.values()):
        summary["status"] = "matched" if all(c["status"] == "matched" for c in checks.values()) else "mismatch"
    return summary


def review_module_graph(case: dict, binary: Path, directory: Path, limits: dict,
                        output_dirs: Sequence[str], contained: bool, pin: str | None,
                        *, native: bool = False, node_references: dict[str, Path] | None = None) -> dict:
    workspace = directory / "project"
    stage(case, workspace, output_dirs)
    root, entry = graph_operands(case)
    command = [str(binary), "verify", "source-graph", "--json"]
    capsule = directory.absolute() / "source.capsule"
    if native:
        command.extend(["--write-source-capsule", str(capsule)])
    if contained:
        command.append("--allow-contained-symlinks")
    command.extend(f"--conditions={name}" for name in case.get("conditions", []))
    command.extend(["--", str(root), entry])
    receipt = supervise(command, directory / "execution", cwd=workspace, **limits)
    result = {"observation": observation(receipt), "project_root": str(root), "entry": entry}
    if (receipt["outcome"] not in ("completed", "runtime_failed")
            or not receipt["output_complete"] or not receipt["stdin_delivery_complete"]):
        return {**result, "status": "execution_incomplete"}
    if native and (receipt["outcome"] != "completed" or receipt["runtime_exit_code"] != 0):
        return {**result, "status": "export_failed"}
    try:
        # A graph with many resolver probes can exceed the corpus size limit.
        # The watchdog has already enforced the per-stream byte limit.
        graph = json.loads(Path(receipt["stdout_path"]).read_text(encoding="utf-8"),
                           object_pairs_hook=unique_pairs)
        if native:
            if not isinstance(graph, dict):
                return {**result, "status": "invalid_export"}
            result.update(replay_native_graph(graph, binary, capsule, limits))
            if "status" in result:
                return result
        result.update(check_source_graph(graph, case, contained, pin, output_dirs, native_closure=native))
        if result["status"] == "matched" and node_references is not None:
            resolution = compare_node_resolution(graph, case, node_references, directory, limits, output_dirs)
            result["node_resolution"] = resolution
            if resolution["status"] != "matched":
                result["status"] = "node_resolution_" + resolution["status"]
    except (KeyError, OSError, TypeError, ValueError, RecursionError):
        result["status"] = "invalid"
    if (result["status"] != "unresolved"
            and (receipt["outcome"] != "completed" or receipt["runtime_exit_code"] != 0)):
        result["status"] = "command_failed"
    return result


def receipt_module_graph(graph: Any, expected_hash: str | None, contained_symlinks: bool) -> dict:
    """Keep only the identity and counts from a matching execution receipt."""
    if graph is None:
        return {"status": "missing"}
    if (not isinstance(graph, dict)
            or not isinstance(graph.get("graph_input_hash"), str)
            or not SHA256_PIN.fullmatch(graph["graph_input_hash"])
            or not isinstance(graph.get("entrypoint"), str) or not graph["entrypoint"].strip()
            or type(graph.get("modules")) is not int or graph["modules"] < 1
            or type(graph.get("routes")) is not int or graph["routes"] < 0
            or type(graph.get("contained_symlinks")) is not bool):
        return {"status": "invalid"}
    matches = ((expected_hash is None or graph["graph_input_hash"] == expected_hash)
               and graph["contained_symlinks"] is contained_symlinks
               and graph.get("script_entry", False) is False)
    return {"status": "matched" if matches else "mismatch",
            **{key: graph[key] for key in ("graph_input_hash", "modules", "routes", "contained_symlinks")}}


def observe_native_receipt(workspace: Path, entry: str, policy: str, exit_code: int | None,
                           files: Sequence[str], roots: Sequence[str], window_ns: tuple[int, int],
                           entry_dir: PurePosixPath = PurePosixPath("."), *,
                           frozen_modules: bool = False, frozen_module_graph_hash: str | None = None,
                           contained_symlinks: bool = False,
                           expected_process_shape: bool | None = None) -> dict[str, Any]:
    """Check receipt consistency and scope. This is not a signature or publisher check."""
    try:
        record = scoped_run_receipt(workspace, entry_dir, root_only=bool(files or roots))
        if record is None:
            return {"status": "missing"}
        day, name, raw = record
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
        if not isinstance(doc, dict):
            return {"status": "invalid"}
        # Match compute_run_execution_receipt_hash in cli_handlers/run.rs. The v1 core
        # retains field order, unlike the sorted campaign manifest.
        advertised = doc.pop("receipt_hash", None)
        core = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        actual = digest(b"run_execution_receipt_v1:" + core)
        if not isinstance(advertised, str) or not hmac.compare_digest(advertised.encode(), actual.encode()):
            return {"status": "invalid", "sha256": digest(raw)}
        started = receipt_time_ns(doc.get("start_time_utc"))
        ended = receipt_time_ns(doc.get("end_time_utc"))
        matches = (doc.get("schema_version") == "franken-node/run-execution-receipt/v1"
                   and doc.get("receipt_id") == name[:-5] and doc.get("app_path") == entry
                   and window_ns[0] <= started <= ended <= window_ns[1]
                   and doc["end_time_utc"][:10] == day
                   and doc.get("runtime_used") == "franken_engine"
                   and doc.get("policy_mode") == doc.get("profile") == policy
                   and type(doc.get("exit_code")) is int and doc["exit_code"] == exit_code
                   and (expected_process_shape is None
                        or doc.get("process_shape_read_allowed") is expected_process_shape)
                   and receipt_scope_matches(doc, files, roots))
        result: dict[str, Any] = {"status": "matched" if matches else "mismatch", "sha256": digest(raw)}
        if matches and expected_process_shape is not None:
            result["process_shape_read_allowed"] = doc["process_shape_read_allowed"]
        if matches and (frozen_modules or frozen_module_graph_hash is not None):
            result["native_module_graph"] = receipt_module_graph(
                doc.get("native_module_graph"), frozen_module_graph_hash, contained_symlinks)
        # A failed guest can still have received exactly the requested authority.
        # Never attribute an unrelated or stale record's failure to this guest.
        if matches and ("execution_failure" in doc or "interruption_evidence" in doc):
            result["execution_failed"] = True
        if matches and "write_refusal" in doc:
            try:
                refusal = receipt_write_refusal(doc)
                if refusal["stage"] == "recorded_denial":
                    ledger = scoped_run_receipt(workspace, entry_dir, root_only=bool(files or roots), ledger=True)
                    result.update(recorded_denial_evidence(
                        ledger, day, name, {**doc, "receipt_hash": advertised}, refusal["sequence"]))
                result["write_refusal"] = refusal
            except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError):
                result["status"] = "invalid"
        return result
    except (OSError, ValueError, RecursionError, OverflowError):
        return {"status": "invalid"}


def npm_refresh_inventory(case: dict, cancellation: Cancellation, pin: str | None = None) -> dict:
    """Derive proposed disclosures from all lock placements, including omitted packages."""
    files = case["files"]
    name = next(key for key in locked.LOCK_NAMES if key in files)
    raw = content_bytes(files[name], name)
    lock_sha256 = hashlib.sha256(raw).hexdigest()
    if pin is not None and (not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{64}", pin)
                            or not hmac.compare_digest(lock_sha256, pin)):
        raise ValueError("--refresh-npm-trust requires the reviewed lock_sha256")

    def checkpoint():
        if cancellation.signum is not None:
            raise ValueError("cancelled during npm refresh planning")

    checkpoint()
    inputs = (name, content_bytes(files["package.json"], "package.json"), raw)
    placements, _, routes, _ = locked.plan(inputs, checkpoint, no_bin_links=True)
    versions = {}
    for package in placements.values():
        versions.setdefault(package["name"], set()).add(package["version"])
    missing = [route for route in routes if route["to"] is None]
    return {"lock": name, "lock_sha256": lock_sha256,
            "versions": {key: sorted(versions[key]) for key in sorted(versions)},
            "missing_optional_requests": len(missing),
            "missing_optional_names": sorted({route["name"] for route in missing}),
            "multiple_versions": any(len(values) > 1 for values in versions.values())}


def npm_refresh_scope(cases: list[dict], pin: str, cancellation: Cancellation) -> dict[str, str]:
    if (not cases or "node_modules_sha256" not in cases[0]
            or len({case["id"] for case in cases}) != len(cases)):
        raise ValueError("--refresh-npm-trust requires one captured npm project with distinct case IDs")
    project = shared_project(cases)
    if pin is None:
        raise ValueError("--refresh-npm-trust requires the reviewed lock_sha256")
    inventory = npm_refresh_inventory(project, cancellation, pin)
    if not inventory["versions"]:
        raise ValueError("--refresh-npm-trust needs a nonempty lock")
    if inventory["multiple_versions"]:
        raise ValueError("--refresh-npm-trust cannot cover multiple versions of one npm package")
    return {key: versions[0] for key, versions in inventory["versions"].items()}


def offline_scan_summary(setup: dict, workspace: Path, policy: str,
                         refresh_scope: dict[str, str] | None = None) -> dict:
    """Check the init report from a fresh project without exporting registry paths."""
    invalid = {"status": "invalid"}
    if not setup["output_complete"] or not setup["stdin_delivery_complete"] or setup["runtime_exit_code"] != 0:
        return invalid
    try:
        doc = read_manifest(Path(setup["stdout_path"]))
    except (OSError, ValueError, RecursionError):
        return invalid
    if (not isinstance(doc, dict) or doc.get("schema_version") != "franken-node/init-cli/v1"
            or doc.get("command") != "init" or doc.get("selected_profile") != policy):
        return invalid
    scan = doc.get("trust_scan")
    counts = ("scanned_dependencies", "created_cards", "refreshed_cards", "skipped_existing", "lockfile_entries")
    if (not isinstance(scan, dict) or scan.get("schema_version") != "franken-node/trust-scan-cli/v1"
            or scan.get("command") != "trust_scan" or scan.get("project_root") != str(workspace.resolve())
            or any(scan.get(key) is not False for key in ("deep", "audit", "refresh"))
            or any(type(scan.get(key)) is not int or scan[key] < 0 for key in counts)
            or scan["skipped_existing"] or scan["refreshed_cards"]
            or scan["lockfile_entries"] > scan["scanned_dependencies"]
            or not isinstance(scan.get("warnings"), list) or not isinstance(scan.get("items"), list)
            or not (scan["scanned_dependencies"] == scan["created_cards"] == len(scan["items"]))
            or any(not isinstance(item, dict) or item.get("status") != "created" for item in scan["items"])):
        return invalid
    summary = {"status": "completed", **{key: scan[key] for key in counts}, "warning_count": len(scan["warnings"])}
    if refresh_scope is not None:
        # A successful scan can still include unresolved, extra or aliased
        # cards. Never authorize a network query for an unreviewed identity.
        remaining = refresh_scope.copy()
        for item in scan["items"]:
            name = item.get("dependency_name")
            if (not isinstance(name, str) or name not in remaining or item.get("extension_id") != "npm:" + name
                    or item.get("extension_version") != remaining[name]
                    or type(item.get("integrity_hash_count")) is not int or item["integrity_hash_count"] < 1):
                return {**summary, "status": "scope_mismatch"}
            remaining.pop(name)
        if remaining or scan["warnings"] or not refresh_scope or scan["lockfile_entries"] != len(refresh_scope):
            return {**summary, "status": "scope_mismatch"}
    return summary


def trust_sync_summary(receipt: dict, expected_cards: int) -> dict:
    """Process success alone does not establish a complete native refresh."""
    if (receipt["outcome"] != "completed" or receipt["runtime_exit_code"] != 0
            or not receipt["output_complete"] or not receipt["stdin_delivery_complete"]):
        return {"status": "incomplete"}
    invalid = {"status": "invalid"}
    try:
        doc = read_manifest(Path(receipt["stdout_path"]))
    except (OSError, ValueError, RecursionError):
        return invalid
    counts = ("cards", "refreshed", "forced_refreshes", "cache_hits", "cache_misses", "stale_refreshes",
              "network_errors", "risk_lowering_rejections", "incomplete_version_scopes", "vulnerabilities",
              "revoked", "quarantined", "critical_risk")
    if (not isinstance(doc, dict) or doc.get("schema_version") != "franken-node/trust-sync-cli/v1"
            or doc.get("command") != "trust.sync" or doc.get("force") is not True
            or any(type(doc.get(key)) is not int or doc[key] < 0 for key in counts)
            or not isinstance(doc.get("warnings"), list)):
        return invalid
    blocked = ("revocation_frontier_block_reason" in doc or doc["warnings"] or expected_cards <= 0
               or any(doc[key] != expected_cards for key in ("cards", "refreshed", "forced_refreshes"))
               or any(doc[key] for key in ("cache_hits", "cache_misses", "stale_refreshes", "network_errors",
                                           "risk_lowering_rejections", "incomplete_version_scopes",
                                           "revoked", "quarantined", "critical_risk")))
    return {"status": "blocked" if blocked else "completed", **{key: doc[key] for key in counts},
            "warning_count": len(doc["warnings"]), "frontier_blocked": "revocation_frontier_block_reason" in doc}


def valid_ledger_counts(effects: dict) -> bool:
    # A denied effect can terminate before a provider is called. Reconcile
    # these counts within the ledger, independently of the provider journal.
    counts = ("effect_count", "allowed_count", "denied_count", "failed_count")
    return (all(type(effects[k]) is int and 0 <= effects[k] < 2**64 for k in counts)
            and effects["effect_count"] == sum(effects[k] for k in counts[1:]))


def valid_terminal_ledger(effects: dict) -> bool:
    return (effects["kind"] == "final_ledger_observed" and valid_ledger_counts(effects)
            and SHA256_PIN.fullmatch(effects["chain_head_hash"]) is not None
            and re.fullmatch(r"[a-f0-9]{64}", effects["ledger_sha256"]) is not None)


def retained_worker_status(inventory: dict, retained: dict | None) -> str:
    """Reconcile the fresh database projection with signed incident discovery."""
    if retained is None:
        return "incomplete"
    if (retained["schema_version"] != "franken-node/native-session-forensic-inventory/v1"
            or retained["command"] != "incident.sessions" or retained["session_filter"] is not None
            or retained["scope"] != "authenticated_local_supervisor_observation"
            or retained["coverage"] != "retained_observations_only_not_historical_completeness"
            or retained["replay_certified"] is not False or retained["quiescence_certified"] is not False
            or inventory["quiescence_certified"] is not False
            or inventory["scope"] != "local_supervisor_observation"
            or inventory["coverage"] != "sessions_admitted_by_inventory_aware_supervisors_only"
            or retained["project_root"] != inventory["project_root"]
            or retained["database_path"] != inventory["database_path"]):
        return "mismatch"
    if (retained["source_errors"] != [] or retained["untracked_identity_captures"] != []
            or inventory["untracked_identity_captures"] != []):
        return "incomplete"
    # Each candidate gets a new isolated state directory. A selector must
    # never hide a second session, even if it belongs to another project.
    records = retained["records"]
    if not isinstance(records, list) or len(records) != len(inventory["records"]) or len(records) > 1:
        return "mismatch"
    if records and records[0]["outcome_recovered_from_receipt"] is not False:
        return "recovered" if records[0]["outcome_recovered_from_receipt"] is True else "invalid"
    if (not isinstance(inventory["store_present"], bool)
            or retained["store_present"] is not inventory["store_present"]
            or (records and not inventory["store_present"])):
        return "mismatch"
    counts = ("total_stored_sessions", "terminal_sessions", "pending_sessions",
              "unknown_effect_sessions", "unproven_process_sessions")
    if any(type(inventory[k]) is not int or inventory[k] < 0 for k in counts):
        return "invalid"
    if not records:
        return "missing" if all(inventory[k] == 0 for k in counts) else "mismatch"
    record, = records
    # Compare JSON types too. Python equality alone considers true equal to 1.
    if encoded({k: record[k] for k in ("admission", "outcome")}) != encoded(inventory["records"][0]):
        return "mismatch"
    if (record["status"] != "terminal_observation" or record["outcome"] is None
            or not record.get("durable_journal") or inventory["pending_sessions"]
            or inventory["unproven_process_sessions"] or inventory["unknown_effect_sessions"]):
        return "incomplete"
    effects = record["outcome"]["effects"]
    if (inventory["total_stored_sessions"] != 1 or inventory["terminal_sessions"] != 1
            or record["outcome"]["process"] != "worker_reaped"
            or not valid_terminal_ledger(effects) or effects["failed_count"] != 0):
        return "mismatch"
    return "matched"


def worker_timing(view: dict, pid: int) -> dict | None:
    """Keep ordered supervisor timings without disclosing either process ID."""
    worker = view["worker_lifecycle"]
    if (type(pid) is not int or pid <= 0 or worker["supervisor_pid"] != pid
            or any(type(worker[k]) is not int or worker[k] <= 0 for k in ("supervisor_pid", "worker_pid"))
            or worker["worker_pid"] == pid or view["process_observation"] != "worker_reaped"):
        return None
    fields = ("control_observed_ms", "deadline_observed_ms", "cancel_sent_ms", "forced_cleanup_requested_ms",
              "reaped_ms", "outcome_observed_ms")
    times = {key: worker[key] for key in fields}
    ordered = [t for t in times.values() if t is not None]
    control, deadline = times["control_observed_ms"], times["deadline_observed_ms"]
    sent, forced = times["cancel_sent_ms"], times["forced_cleanup_requested_ms"]
    reap = times["reaped_ms"]
    if (reap is None or times["outcome_observed_ms"] is None
            or any(type(t) is not int or not 0 <= t < 2**32 - 1 for t in ordered)
            or ordered != sorted(ordered) or not isinstance(worker["reaped_before_control"], bool)
            or (deadline is not None and (control is not None or forced is None))
            or (sent is not None and control is None)
            or (worker["reaped_before_control"] and (control != reap or sent is not None or forced is not None))
            or encoded(view["cancel_to_reap_ms"]) != encoded(None if sent is None else reap - sent)):
        return None
    # A final response can race with a control stop. It cannot certify an
    # interrupted worker after a deadline or a forced cleanup request.
    if view["outcome_kind"] != "interrupted" and (
            forced is not None or (control is not None) != (view["outcome_kind"] == "control_stopped")):
        return None
    return {**times, "cancel_to_reap_ms": view["cancel_to_reap_ms"]}


def worker_views_match(views: dict, admission: dict, outcome: dict, pid: int) -> bool:
    """Only direct worker observations can match. The two views share one producer."""
    first = views["supervision-audit"]
    if (outcome["kind"] not in ("completed", "execution_failed", "control_stopped")
            or outcome["process"] != "worker_reaped" or not valid_terminal_ledger(outcome["effects"])
            or outcome["effects"]["failed_count"] != 0
            or not re.fullmatch(r"[a-f0-9]{64}", first["admission_sha256"])):
        return False
    for name in ("supervision-audit", "region-quiescence-audit"):
        view = views[name]
        if (view["schema_version"] != "franken-node/runtime-worker-audit-cli/v1"
                or view["command"] != "runtime." + name or view["ok"] is not True
                or view["source"] != "authenticated_native_session" or view["input_source"] != view["source"]
                or view["live_state_backed"] is not True
                or view["evidence_class"] != "retained_supervisor_observations"
                or view["scope"] != "direct_native_worker_and_local_provider_calls"
                or view["inventory_projection"] != "matched" or view["incomplete_reasons"] != []
                or view["external_outcomes"] != "not_established" or view["restart_window"] is not None
                or any(view[k] is not False for k in ("restart_policy_verified", "quiescence_certified",
                                                       "historical_completeness"))
                or any(view[k] != admission[k] for k in ("session_nonce", "product_root_key_id", "admitted_at"))
                or view["observed_at"] != outcome["observed_at"] or view["outcome_kind"] != outcome["kind"]
                or view["process_observation"] != outcome["process"]
                or view["process_spawn_authority_granted"] is not admission["process_spawn_authority_granted"]
                or view["containment_empty_observed"] is not outcome["containment_empty_observed"]
                or (view["process_spawn_authority_granted"] is not False
                    and view["containment_empty_observed"] is not True)
                or view["effect_observation"] != outcome["effects"]["kind"]
                or type(view["failed_effect_count"]) is not int or view["failed_effect_count"] != 0
                or any(encoded(view[k]) != encoded(first[k]) for k in
                       ("admission_sha256", "worker_lifecycle", "cancel_to_reap_ms", "provider_journal"))):
            return False
    worker = first["worker_lifecycle"]
    journal = first["provider_journal"]
    return (worker_timing(first, pid) is not None
            and type(worker["reconciled_provider_calls"]) is int and worker["reconciled_provider_calls"] >= 0
            and journal["schema_version"] == "franken-node/native-effect-journal-record/v1"
            and journal["scope"] == "host_io_provider_calls"
            and all(journal[k] == first[k] for k in ("session_nonce", "product_root_key_id", "admission_sha256"))
            and journal["trailing_partial_record"] is False
            and all(journal[k] is False for k in ("replay_certified", "quiescence_certified", "historical_completeness"))
            and re.fullmatch(r"[a-f0-9]{64}", journal["head_record_sha256"]) is not None
            and all(type(journal[k]) is int for k in
                    ("record_count", "event_count", "admitted_provider_calls", "returned_provider_calls",
                     "indeterminate_provider_calls"))
            and journal["record_count"] == 1 + journal["event_count"]
            and journal["event_count"] == journal["admitted_provider_calls"] + journal["returned_provider_calls"]
            and journal["indeterminate_provider_calls"] == 0
            and journal["admitted_provider_calls"] == journal["returned_provider_calls"]
            == worker["reconciled_provider_calls"])


def incomplete_worker_observation(path: Path, name: str, session: str, pid: int) -> dict:
    """Retain bounded diagnostics from a refused audit. It still cannot match."""
    try:
        view = read_manifest(path)
        if (view["ok"] is not False or view["schema_version"] != "franken-node/runtime-worker-audit-cli/v1"
                or view["command"] != "runtime." + name or view["source"] != "authenticated_native_session"
                or not hmac.compare_digest(view["session_nonce"], session)
                or view["external_outcomes"] != "not_established"
                or not isinstance(view["incomplete_reasons"], list)
                or "terminal_effects_unproven" not in view["incomplete_reasons"]):
            return {}
        timing = worker_timing(view, pid)
        if timing is None:
            return {}
        result = {**timing, "external_outcomes": view["external_outcomes"]}
        failed = view.get("failed_effect_count")
        if type(failed) is int and 0 < failed < 2**64:
            result["failed_effect_count"] = failed
        journal = view.get("provider_journal")
        if (isinstance(journal, dict) and isinstance(journal.get("session_nonce"), str)
                and hmac.compare_digest(journal["session_nonce"], session)):
            pending = journal.get("indeterminate_provider_calls")
            admitted, returned = journal.get("admitted_provider_calls"), journal.get("returned_provider_calls")
            if (all(type(v) is int and 0 <= v < 2**64 for v in (pending, admitted, returned))
                    and pending > 0 and admitted - returned == pending
                    and "outstanding_provider_calls" in view["incomplete_reasons"]):
                result["indeterminate_provider_calls"] = pending
        return result
    except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError):
        return {}


def audit_worker(case: dict, binary: Path, candidate: Path, env: dict, limits: dict,
                 window_ns: tuple[int, int], leg: dict, reviewed_capsule: dict | None = None) -> dict:
    """Correlate the fresh local inventory with the PID captured by the launch watchdog."""
    workspace = candidate / "project"
    root, entry = graph_operands(case)
    project = workspace / root
    observations = {}
    result = {"status": "invalid", "observations": observations}

    def probe(name: str, *args: str, session: str | None = None) -> dict | None:
        if session is not None:
            args = (*args, "--session", session)
        receipt = supervise([str(binary), *args, "--json"], candidate / "worker-audit" / name,
                            cwd=workspace, env=env, **limits)
        observations[name] = transcript_leg(observation(receipt))
        if not receipt["output_complete"] or not receipt["stdin_delivery_complete"]:
            return None
        if receipt["outcome"] != "completed" or receipt["runtime_exit_code"] != 0:
            if session and receipt["outcome"] == "runtime_failed" and receipt["runtime_exit_code"] == 1:
                observations[name].update(incomplete_worker_observation(
                    Path(receipt["stdout_path"]), name, session, leg["runtime_pid"]))
            return None
        return read_manifest(Path(receipt["stdout_path"]))

    try:
        inventory = probe("inventory", "fleet", "sessions", "--project", str(project))
        # Query by project, without a nonce filter, so missing projections,
        # untracked captures and competing admissions cannot disappear.
        try:
            retained = probe("incident-sessions", "incident", "sessions", "--project", str(project))
            if inventory is None:
                return {**result, "status": "incomplete"}
            retained_status = retained_worker_status(inventory, retained)
        except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError):
            # A malformed discovery report must not suppress the two runtime
            # views when the launch can still be identified.
            retained_status = "invalid"
        result["retained_session_status"] = retained_status
        if (inventory["schema_version"] != "franken-node/native-session-inventory/v1"
                or inventory["project_root"] != str(project) or not isinstance(inventory["records"], list)):
            return result
        if not inventory["records"]:
            return {**result, "status": retained_status}
        record, = inventory["records"]
        admission, outcome = record["admission"], record["outcome"]
        nonce = admission["session_nonce"]
        if (not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", nonce)
                or admission["project_root"] != str(project)
                or (entry != "." and admission["entrypoint"] != str(project / entry))
                or not window_ns[0] <= receipt_time_ns(admission["admitted_at"]) <= window_ns[1]):
            return {**result, "status": "mismatch"}
        graph = leg.get("native_module_graph")
        if reviewed_capsule is not None:
            admitted = admission.get("source_capsule")
            if (not isinstance(admitted, dict)
                    or type(admitted.get("capsule_bytes")) is not int
                    or any(admitted.get(k) != v for k, v in reviewed_capsule.items())):
                return {**result, "status": "capsule_mismatch"}
            result["capsule_matched"] = True
        # A failed run can omit the receipt graph. Keep both observations even
        # when this prevents the admission from matching the receipt.
        views = {name: probe(name, "runtime", name, session=nonce)
                 for name in ("supervision-audit", "region-quiescence-audit")}
        receipt = leg.get("native_receipt", {})
        if ledger_hash := receipt.get("write_refusal_ledger_sha256"):
            # Failed runs can omit the graph. Still compare the retained
            # supervisor's commitment with the actual run ledger.
            result["write_refusal_ledger_matched"] = False
            effects = outcome["effects"]
            if (retained_status not in ("matched", "incomplete") or retained is None
                    or retained["source_errors"] or len(retained["records"]) != 1
                    or encoded(retained["records"][0]["outcome"]) != encoded(outcome)
                    or encoded(retained["records"][0]["admission"]) != encoded(admission)
                    or outcome["kind"] != "execution_failed" or not valid_terminal_ledger(effects)
                    or ledger_hash != "sha256:" + effects["ledger_sha256"]
                    or effects["denied_count"] == 0
                    or receipt["write_refusal"]["sequence"] + 1 != effects["effect_count"]):
                return {**result, "status": "mismatch"}
            result["write_refusal_ledger_matched"] = True
        if graph is not None or reviewed_capsule is not None:
            if (not graph or graph["status"] != "matched"
                    or admission["source_capsule"]["graph_input_hash"] != graph["graph_input_hash"]):
                return {**result, "status": "mismatch"}
        if retained_status != "matched":
            return {**result, "status": "incomplete" if retained_status == "recovered" else retained_status}
        if outcome is None or None in views.values():
            return {**result, "status": "incomplete"}
        if (not receipt_time_ns(admission["admitted_at"]) <= receipt_time_ns(outcome["observed_at"]) <= window_ns[1]
                or not worker_views_match(views, admission, outcome, leg["runtime_pid"])):
            return {**result, "status": "mismatch"}
        view = views["supervision-audit"]
        # Incident discovery exposes the journal without the three identity
        # fields that the session-specific runtime views bind above.
        journal = view["provider_journal"]
        projection = {k: v for k, v in journal.items()
                      if k not in ("session_nonce", "product_root_key_id", "admission_sha256")}
        if encoded(projection) != encoded(retained["records"][0]["durable_journal"]):
            return {**result, "status": "mismatch", "retained_session_status": "journal_mismatch"}
        worker = view["worker_lifecycle"]
        return {**result, "status": "matched", "session_sha256": digest(nonce.encode()),
                "scope": view["scope"], "outcome_kind": view["outcome_kind"],
                "reaped_ms": worker["reaped_ms"], "outcome_observed_ms": worker["outcome_observed_ms"],
                "cancel_to_reap_ms": view["cancel_to_reap_ms"], "external_outcomes": view["external_outcomes"],
                "returned_provider_calls": journal["returned_provider_calls"]}
    except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError):
        return result


def project_public_key(project: Path) -> str:
    """Pin the public key from a fresh init, outside any incident or guest report."""
    with (locked.open_directory(project) as workspace,
          locked.open_directory(".franken-node", workspace) as state,
          locked.open_directory("keys", state) as keys):
        key = locked.read_file(Path("receipt-signing.pub"), 66, dir_fd=keys).decode("ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", key):
        raise ValueError("invalid project public key")
    return key


def verified_ledger_head(report: dict, expected: str | None) -> str:
    head = report["head_hash"]
    if not (report["schema_version"] == "franken-node/verify-transparency-log-cli/v1"
            and report["command"] == "verify.transparency-log" and report["status"] == "valid"
            and type(report["total_entries"]) is int and report["total_entries"] == 1
            and type(report["total_errors"]) is int and report["total_errors"] == 0
            and report["signatures_verified"] is True and report["chain_links_authenticated"] is True
            and report["checkpoint_verified"] is (expected is not None)
            and all(report[key] == [] for key in ("hash_chain_errors", "signature_errors",
                                                  "unbound_signature_entries", "checkpoint_errors"))
            and re.fullmatch(r"[a-f0-9]{64}", head) and (expected is None or hmac.compare_digest(expected, head))):
        raise ValueError("ledger verification failed")
    return head


def signed_run_decision(doc: dict, project: Path, entry: str, policy: str, leg: dict,
                        window_ns: tuple[int, int]) -> dict:
    """Bind the authenticated decision to this invocation. Export only known categories."""
    payload = doc["payload"]
    when = receipt_time_ns(doc["decision_time"])
    if not (window_ns[0] <= when <= window_ns[1] and type(doc["timestamp_ms"]) is int
            and doc["timestamp_ms"] == when // 1_000_000 and doc["decision_id"] == doc["entry_id"]
            and doc["prev_entry_hash"] == "" and payload["app_path"] == entry):
        raise ValueError("decision does not match invocation")
    receipt = leg["native_receipt"]
    if doc["schema_version"] == "franken-node/run-preflight-denial-evidence/v1":
        verdict = payload["verdict"]
        kinds = {}
        if not (doc["decision_kind"] == "deny" and payload["policy_mode"] == policy
                and receipt["status"] == "missing" and leg["exit_code"] == 1
                and verdict["status"] == "blocked" and isinstance(verdict["violations"], list)
                and verdict["violations"]):
            raise ValueError("inconsistent preflight denial")
        for violation in verdict["violations"]:
            kind = violation["kind"]
            if kind not in {"registry_corrupt", "artifact_mismatch", "untracked", "revoked", "quarantined",
                            "sentinel_quarantined", "revocation_stale", "registry_missing", "high_risk"}:
                raise ValueError("unknown trust violation")
            kinds[kind] = kinds.get(kind, 0) + 1
        return {"status": "preflight_denied", "violation_kinds": kinds}

    if receipt["status"] != "matched":
        raise ValueError("missing matching execution receipt")
    with locked.open_directory(project) as root:
        day, name, raw = read_receipt_store(root, initialized=True)
    record = json.loads(raw, object_pairs_hook=unique_pairs)
    path = project.resolve() / ".franken-node/state/execution-receipts" / day / name
    if not (doc["schema_version"] == "franken-node/run-decision-evidence/v1"
            and doc["decision_id"] == name[:-5] and matches_sha256(digest(raw), receipt["sha256"])
            and matches_sha256(record["receipt_hash"], payload["receipt_hash"]) and payload["receipt_path"] == str(path)
            and payload["profile"] == policy and payload["runtime"] == "franken_engine"
            and type(payload["exit_code"]) is int and payload["exit_code"] == leg["exit_code"]
            and doc["decision_kind"] in ("admit", "deny", "quarantine", "escalate")):
        raise ValueError("decision does not match execution receipt")
    status = "matched" if doc["decision_kind"] == "admit" else "execution_denied"
    return {"status": status, "decision_kind": doc["decision_kind"]}


def verify_project_ledger(binary: Path, candidate: Path, limits: dict, leg: dict, entry_dir: PurePosixPath,
                          entry: str, policy: str, window_ns: tuple[int, int], run_key: str) -> dict:
    workspace = candidate / "project"
    directory = candidate / "native-ledger"
    cancellation = limits["cancellation"]
    result = {"status": "invalid", "public_key_sha256": digest(bytes.fromhex(run_key))}
    try:
        if cancellation.signum is not None:
            return {**result, "status": "cancelled"}
        if (leg["outcome"] not in ("completed", "runtime_failed") or not leg["output_complete"]
                or not leg["stdin_delivery_complete"]):
            return {**result, "status": "incomplete"}
        snapshot = run_ledger.snapshot(workspace, entry_dir)
        if snapshot is None:
            return {**result, "status": "missing"}
        project, files = snapshot
        directory.mkdir(mode=0o700)
        for name, data in files.items():
            with (directory / name).open("xb") as target:
                target.write(data)
        raw = run_ledger.single_entry(directory / run_ledger.DATABASE, cancellation)
        with (directory / "decision.jsonl").open("xb") as target:
            target.write(raw + b"\n")
        with (directory / "run.pub").open("x", encoding="ascii") as target:
            target.write(run_key + "\n")
        # Cross-check the extracted row against the native reader's head. This
        # is a local consistency check, not an independently retained checkpoint.
        head = None
        for label, source in (("database", run_ledger.DATABASE), ("decision", "decision.jsonl")):
            command = [str(binary), "verify", "transparency-log", source, "--public-key", "run.pub", "--json"]
            if head is not None:
                command.extend(["--expected-head-hash", head])
            check = supervise(command, directory / label, cwd=directory, env=candidate_environment(candidate), **limits)
            result[label] = transcript_leg(observation(check))
            if cancellation.signum is not None:
                return {**result, "status": "cancelled"}
            if (not check["output_complete"] or not check["stdin_delivery_complete"]
                    or check["outcome"] not in ("completed", "runtime_failed")):
                return {**result, "status": "incomplete"}
            if check["runtime_exit_code"] != 0:
                return result
            head = verified_ledger_head(read_manifest(Path(check["stdout_path"])), head)
        if (run_ledger.snapshot(workspace, entry_dir) != snapshot
                or not hmac.compare_digest(project_public_key(workspace), run_key)
                or not hmac.compare_digest(locked.read_file(directory / "run.pub", 65), (run_key + "\n").encode())
                or locked.read_file(directory / "decision.jsonl", run_ledger.MAX_BYTES + 1) != raw + b"\n"):
            return result
        decision = signed_run_decision(json.loads(raw, object_pairs_hook=unique_pairs), project,
                                       entry, policy, leg, window_ns)
        return {**result, "head_hash": head, **decision}
    except (OSError, locked.Refusal, KeyError, TypeError, ValueError, RecursionError, OverflowError):
        return {**result, "status": "cancelled" if cancellation.signum is not None else "invalid"}


def replay_timeline(record: dict) -> list[dict]:
    """Reconstruct the expected CLI timeline from the signed run, including zero-effect guests."""
    entries = record["host_effect_ledger"]["entries"]
    if not isinstance(entries, list) or len(entries) != record["host_effect_ledger"]["effect_count"]:
        raise ValueError("invalid effect ledger")
    if not entries:
        receipt = record["receipt_snapshot"]
        seconds, nanos = divmod(receipt_time_ns(receipt["end_time_utc"]), 1_000_000_000)
        end = datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=nanos // 1000)
        completed = {"run_receipt_id": receipt["receipt_id"], "run_receipt_hash": receipt["receipt_hash"],
                     "payload_sha256": receipt["native_replay_payload_sha256"]}
        return [{"sequence_number": 1, "causal_parent": None, "event_type": "state_change",
                 "timestamp": end.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "payload": {"native_execution_completed": completed}}]
    timeline = []
    for index, entry in enumerate(entries):
        seconds, millis = divmod(entry["receipt"]["recorded_at_millis"], 1000)
        stamp = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        timeline.append({"sequence_number": index + 1, "causal_parent": index or None, "event_type": "policy_eval",
                         "timestamp": f"{stamp}.{millis:03d}000Z", "payload": {"effect_receipt_chain_entry": entry}})
    return timeline


class ReplayInputs(NamedTuple):
    origin: dict
    session: dict
    timeline: list[dict]
    trace_id: str
    sizes: dict


def replay_matches(report: dict, incident: str, inputs: ReplayInputs) -> bool:
    """Trace verification and certified exception prefixes cannot satisfy a completed replay."""
    runtime = report["runtime_origin"]
    trace = report["replay_result"]
    result = report["execution_result"]
    return (report["command"] == "incident.replay" and report["schema_version"] == "incident-replay-cli-v1"
            and report["incident_id"] == incident and report["authentication_scope"] == "authenticated_runtime_incident"
            and report["run_origin_verified"] is True and report["runtime_origin_verified"] is True
            and report["run_origin"] == inputs.origin
            and all(runtime[key] == inputs.session["admission"][key] for key in ("session_nonce", "product_root_key_id"))
            and trace["matched"] is True and type(trace["event_count"]) is int
            and trace["event_count"] == len(inputs.timeline) and encoded(report.get("timeline")) == encoded(inputs.timeline)
            and re.fullmatch("[a-f0-9]{64}", trace["expected_sequence_hash"]) is not None
            and trace["expected_sequence_hash"] == trace["replayed_sequence_hash"]
            and report["replay_kind"] == result["replay_kind"] == "native_reexecution"
            and result["schema_version"] == "franken-node/native-replay-outcome/v2"
            and result["verification_scope"] == "guest_execution_and_policy"
            and result["module_load_disabled"] is False and result["divergences"] == []
            and result["captured_trace_id"] == result["replay_trace_id"] == inputs.trace_id
            and result["exception_value_match"] is None
            and result["captured_terminal_state"] == result["replay_terminal_state"] == "completed"
            and all(result[key] is True for key in (
                "matched", "terminal_state_match", "ir3_hash_match", "ir4_witness_match",
                "execution_value_match", "instruction_count_match", "console_match", "host_effects_match",
                "nondeterminism_trace_match", "lane_match", "exit_code_match", "decisions_match")))


def replay_inputs(candidate: Path, project: Path, leg: dict, run_key: str,
                  guest_args: Sequence[str] | None = None) -> ReplayInputs:
    """Use only the original receipt, signed record and session matched to this launch."""
    with locked.open_directory(project) as parent:
        day, name, raw = read_receipt_store(parent, initialized=True)
        ledger_day, ledger_name, ledger = read_receipt_store(parent, initialized=True, ledger=True)
    if (not hmac.compare_digest(digest(raw), leg["native_receipt"]["sha256"])
            or (day, name) != (ledger_day, ledger_name)
            or project_public_key(candidate / "project") != run_key):
        raise ValueError("changed run identity")
    receipt = json.loads(raw, object_pairs_hook=unique_pairs)
    record = json.loads(ledger, object_pairs_hook=unique_pairs)
    capture = record["native_replay"]
    if not isinstance(capture["payload_json"], str):
        raise ValueError("invalid native replay payload")
    payload = capture["payload_json"].encode("utf-8")
    payload_hash = hashlib.sha256(payload).hexdigest()
    if (capture["schema_version"] != "franken-node/native-replay-capture/v3"
            or not hmac.compare_digest(capture["payload_sha256"], payload_hash)
            or not hmac.compare_digest(receipt["native_replay_payload_sha256"], payload_hash)
            or encoded(record["receipt_snapshot"]) != encoded(receipt)):
        raise ValueError("inconsistent native replay capture")
    audit = leg["worker_audit"]
    data = locked.read_file(candidate / "worker-audit/incident-sessions/stdout.log", MAX_MANIFEST_BYTES)
    if not hmac.compare_digest(digest(data), audit["observations"]["incident-sessions"]["stdout_sha256"]):
        raise ValueError("changed authenticated session report")
    session, = json.loads(data, object_pairs_hook=unique_pairs)["records"]
    admission = session["admission"]
    effects = session["outcome"]["effects"]
    if (not valid_terminal_ledger(effects)
            or any(record["host_effect_ledger"][key] != effects[key] for key in
                   ("chain_head_hash", "effect_count", "allowed_count", "denied_count", "failed_count"))):
        raise ValueError("capture differs from terminal ledger")
    inputs = json.loads(payload, object_pairs_hook=unique_pairs)
    if guest_args is not None:
        allowed = leg["native_receipt"]["process_shape_read_allowed"]
        argv = inputs["process_argv"]
        if (inputs["ambient_authority"] != ("trusted_process_shape" if allowed else "deny_all")
                or not isinstance(argv, list) or len(argv) < 2 or argv[2:] != list(guest_args)):
            raise ValueError("capture differs from reviewed process authority or arguments")
    frozen = inputs["module_sources"]
    trace_id = inputs["expected"]["trace_id"]
    if (inputs["expected"]["terminal_state"] != "completed" or not isinstance(trace_id, str)
            or not trace_id.strip() or trace_id != record["host_effect_ledger"]["trace_id"]):
        raise ValueError("capture differs from completed guest")
    if (not isinstance(admission["session_nonce"], str)
            or not hmac.compare_digest(digest(admission["session_nonce"].encode()), audit["session_sha256"])
            or not re.fullmatch(r"ed25519:[0-9a-f]{64}", admission["product_root_key_id"])
            or any(frozen[k] != admission["source_capsule"][k] for k in ("graph_input_hash", "capsule_digest"))):
        raise ValueError("capture differs from admitted source")
    origin = {"receipt_id": receipt["receipt_id"], "receipt_hash": receipt["receipt_hash"],
              "signer_public_key_hex": run_key, "record_sha256": hashlib.sha256(ledger).hexdigest()}
    sizes = {"record_bytes": len(ledger), "record_sha256": digest(ledger),
             "payload_bytes": len(payload), "payload_sha256": "sha256:" + payload_hash}
    return ReplayInputs(origin, session, replay_timeline(record), trace_id, sizes)


def verify_project_replay(binary: Path, candidate: Path, env: dict, limits: dict, leg: dict,
                          project: Path, run_key: str, guest_args: Sequence[str] | None = None) -> dict:
    """Re-execute one authenticated run with fresh verifier state and public anchors."""
    checks = {}
    result = {"status": "ineligible", "phase": "original", "observations": checks}
    audit = leg["worker_audit"]
    if (leg["exit_code"] != 0 or leg["native_receipt"]["status"] != "matched"
            or leg["native_receipt"].get("execution_failed") or audit["status"] != "matched"
            or audit["outcome_kind"] != "completed" or not audit.get("capsule_matched")):
        return result
    directory = candidate / "replay"

    def command(name: str, cwd: Path, environment: dict, *argv: str) -> dict:
        if limits["cancellation"].signum is not None:
            result["status"] = "cancelled"
            raise ValueError("cancelled")
        result["phase"] = name
        observed = supervise([str(binary), *argv, "--json"], directory / name,
                             cwd=cwd, env=environment, **limits)
        checks[name] = transcript_leg(observation(observed))
        if (observed["outcome"] != "completed" or observed["runtime_exit_code"] != 0
                or not observed["output_complete"] or not observed["stdin_delivery_complete"]):
            result["status"] = "cancelled" if limits["cancellation"].signum is not None else "incomplete"
            raise ValueError("replay command failed")
        return read_manifest(Path(observed["stdout_path"]))

    result["status"] = "invalid"
    try:
        directory.mkdir(mode=0o700)
        inputs = replay_inputs(candidate, project, leg, run_key, guest_args)
        result.update(inputs.sizes)
        origin = inputs.origin
        effects = inputs.session["outcome"]["effects"]
        product = inputs.session["admission"]["product_root_key_id"]
        # Match run_execution_incident_id. The genesis chain is shared by
        # every effect-free guest, so only its receipt can identify this run.
        head = effects["chain_head_hash"].removeprefix("sha256:")
        suffix = head[:16] if head != "0" * 64 else hashlib.sha256(
            b"franken-node/native-execution-incident/v1\0" + origin["receipt_id"].encode("ascii")).hexdigest()[:32]
        # A directory operand can have its own ledger below the initialized
        # workspace. Use the same CLI-managed run authority for both roots.
        producer = {**env, "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH":
                    str(candidate / "project/.franken-node/keys/receipt-signing.key")}
        captured = command("capture", project, producer, "incident", "capture", "--from-run", origin["receipt_id"])
        incident = captured["incident_id"]
        proof = captured["verification"]
        evidence = f".franken-node/state/incidents/INC-RUN-{suffix}/evidence.v1.json"
        if (captured["schema_version"] != "franken-node/incident-capture-cli/v1"
                or captured["command"] != "incident.capture" or captured["status"] not in ("captured", "already_captured")
                or incident != "INC-RUN-" + suffix or captured["receipt_id"] != origin["receipt_id"]
                or captured["evidence_path"] != evidence
                or captured["native_replay_available"] is not True
                or any(type(captured[k]) is not int or captured[k] != effects[k] for k in ("effect_count", "denied_count"))
                or proof["receipt_binding"] != "authenticated" or proof["product_root_key_id"] != product
                or any(proof[k] != "valid" for k in ("chain", "signature", "source_signature"))):
            return result

        # The exporter's signing key is generated by init and handled only by the CLI.
        exporter = directory / "exporter"
        exporter.mkdir(mode=0o700)
        provision = command("provision", exporter, env, "init", "--out-dir", ".")
        if (provision["schema_version"] != "franken-node/init-cli/v1" or provision["command"] != "init"
                or provision["wrote_to_stdout"] is not False):
            return result
        keys = {"run": run_key, "export": project_public_key(exporter), "runtime": product.removeprefix("ed25519:")}
        if len(set(keys.values())) != len(keys):
            return result
        for label, key in keys.items():
            with (directory / (label + ".pub")).open("x", encoding="ascii") as output:
                output.write(key + "\n")
        filename = incident + ".fnbundle"
        # Keep the new export outside the measured guest tree.
        bundle = command("bundle", directory, producer, "incident", "bundle", "--id", incident, "--verify",
                         "--evidence-path", str(project / evidence),
                         "--receipt-signing-key", str(exporter / ".franken-node/keys/receipt-signing.key"))
        events = bundle["timeline_event_count"]
        if (bundle["schema_version"] != "incident-bundle-cli-v1" or bundle["command"] != "incident.bundle"
                or bundle["incident_id"] != incident or bundle["bundle_path"] != filename
                or bundle["run_origin"] != origin or type(events) is not int or events != len(inputs.timeline)
                or any(bundle[k] is not True for k in ("verify", "source_authenticated", "run_origin_authenticated"))):
            return result
        package = directory / filename
        data = locked.read_file(package, 64 << 20)
        result.update(bundle_sha256=digest(data), bundle_bytes=len(data))
        empty, home = directory / "workspace", directory / "home"
        empty.mkdir(mode=0o700)
        home.mkdir(mode=0o700)
        clean = {"HOME": str(home), "PATH": os.defpath, "TMPDIR": str(home),
                 "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "config")}
        replay = command("execute", empty, clean, "incident", "replay", "--bundle", str(package),
                         "--trusted-public-key", str(directory / "export.pub"),
                         "--trusted-run-public-key", str(directory / "run.pub"),
                         "--trusted-runtime-public-key", str(directory / "runtime.pub"),
                         "--execute", "--require-policy-equivalence",
                         "--timeout-ms", str(min(300000, limits["wall_time_ms"])))
        if (not replay_matches(replay, incident, inputs) or any(empty.iterdir())
                or any(locked.read_file(directory / (label + ".pub"), 66) != (key + "\n").encode("ascii")
                       for label, key in keys.items())
                or locked.read_file(package, 64 << 20) != data
                or replay_inputs(candidate, project, leg, run_key, guest_args) != inputs):
            return result
        return {**result, "status": "matched", "verification_scope": "guest_execution_and_policy",
                "event_count": events, "workspace_empty": True}
    except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError, locked.Refusal):
        return result


def candidate_environment(candidate: Path) -> dict[str, str]:
    return {**os.environ, "XDG_STATE_HOME": str((candidate / "state").resolve())}


def initialize_candidate(case: dict, binary: Path, directory: Path, policy: str, limits: dict,
                         output_dirs: Sequence[str], result: dict, *, scan_installed: bool,
                         refresh_scope: dict[str, str] | None = None) -> None:
    candidate = directory / "candidate"
    workspace = candidate / "project"
    stage(case, workspace, output_dirs)
    (candidate / "state").mkdir(mode=0o700)
    init = [str(binary), "init", "--profile", policy, "--out-dir", "."]
    if scan_installed:
        init.extend(["--scan", "--json"])
    setup = supervise(init, directory / "setup", cwd=workspace, env=candidate_environment(candidate), **limits)
    result["setup"] = observation(setup)
    if setup["outcome"] != "completed":
        raise ValueError("candidate initialization failed")
    if scan_installed:
        scan = result["setup"]["trust_scan"] = offline_scan_summary(setup, workspace, policy, refresh_scope)
        if scan["status"] != "completed":
            if scan["status"] == "scope_mismatch":
                raise ValueError("offline cards do not match the reviewed npm refresh scope")
            raise ValueError("missing or inconsistent offline init scan")


def check_candidate_inputs(case: dict, workspace: Path, cancellation: Cancellation) -> None:
    if "node_modules_sha256" in case:
        # Checking just the listed files would miss a new private dependency
        # that changes resolution without changing any captured file.
        tree = captured_modules(case["files"])
        directories = {str(parent) for path in tree for parent in PurePosixPath(path).parents
                       if parent != PurePosixPath(".")}

        def checkpoint() -> None:
            if cancellation.signum is not None:
                raise ValueError("cancelled during installed dependency check")

        try:
            check_staging_ancestors(workspace)
            check_application_search_paths(workspace, case["files"])
            # stage() recreates only data files. Initialization may not turn
            # any of them into an executable, including on a corpus replay.
            locked.verify_tree(workspace / "node_modules", tree, directories, checkpoint,
                               require_nonexecutable=True)
        except (locked.Refusal, OSError, ValueError) as error:
            raise ValueError(f"candidate has changed installed dependencies: {error}") from error
    for name, content in case["files"].items():
        expected = content_bytes(content, name)
        try:
            actual = locked.read_file(workspace / name, len(expected))
        except (OSError, locked.Refusal) as error:
            raise ValueError(f"candidate has changed fixture input: {name}") from error
        if actual != expected:
            raise ValueError(f"candidate has changed fixture input: {name}")
    for name, target in case.get("package_links", {}).items():
        link = workspace / name
        if not link.is_symlink() or os.readlink(link) != package_link_text(name, target):
            raise ValueError(f"candidate has changed fixture package link: {name}")


def case_completions(count: int, jobs: int, cancellation: Cancellation, work: Callable[[int], dict],
                     *, admission: bool = False) -> Iterator[tuple[int, dict]]:
    """Keep at most jobs cases in flight. Drain started work after an admission failure."""
    jobs = min(jobs, count)
    if jobs <= 1:
        for index in range(count):
            if cancellation.signum is not None:
                break
            row = work(index)
            yield index, row
            if admission and row["verdict"] != "NOT_RUN":
                break
        return

    with ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="project") as pool:
        active = {}
        next_index = 0
        blocked = False
        while True:
            while (not blocked and next_index < count and len(active) < jobs
                   and cancellation.signum is None):
                active[pool.submit(work, next_index)] = next_index
                next_index += 1
            if not active:
                return
            completed, _ = wait(active, return_when=FIRST_COMPLETED)
            for future in completed:
                index = active.pop(future)
                row = future.result()
                if admission and row["verdict"] != "NOT_RUN":
                    blocked = True
                yield index, row


def admit_cases(count: int, report: dict, cancellation: Cancellation, work: Callable[[int], dict]) -> bool:
    """Join a whole local phase before granting access to the next one."""
    if report["provenance_errors"] or cancellation.signum is not None:
        return False
    results = report["results"]
    # Keep earlier graph evidence even for entries whose scan never started.
    completed = dict(case_completions(count, report.get("case_jobs", 1), cancellation, work, admission=True))
    if not results:
        results.extend(completed[i] for i in sorted(completed))
    else:
        for index, row in completed.items():
            results[index] = row
    for row in results:
        if row["verdict"] != "NOT_RUN":
            # Failure attribution follows selection order, regardless of which
            # worker finished first. Retain all other observed failures too.
            report["blocked_case"] = row["id"]
            return False
    return len(completed) == count and cancellation.signum is None


def enroll_npm_candidates(cases: list[dict], binary: Path, artifacts: Path, report: dict,
                          limits: dict, scope: dict[str, str] | None) -> bool:
    """Complete each phase for every entry and policy before advancing any of them."""
    cancellation = limits["cancellation"]

    def profiles(index: int):
        case, row = cases[index], report["results"][index]
        folder = artifacts / case["id"]
        if report["policy"] == "all":
            for profile in POLICIES:
                yield case, row, profile, folder / profile, row["profiles"][profile]
        else:
            yield case, row, report["policy"], folder, row

    def candidates():
        for index in range(len(cases)):
            yield from profiles(index)

    if report["policy"] == "all":
        for row in report["results"]:
            row["profiles"] = {name: {"verdict": "NOT_RUN"} for name in POLICIES}

    def verify_inputs(case: dict, folder: Path, record: dict) -> None:
        if cancellation.signum is not None:
            raise ValueError("cancelled during npm enrollment")
        workspace = folder / "candidate/project"
        if report.get("verify_native_ledger"):
            fingerprint = digest(bytes.fromhex(project_public_key(workspace)))
            if not matches_sha256(fingerprint, record["setup"].setdefault("public_key_sha256", fingerprint)):
                raise ValueError("project public key changed during npm enrollment")
            if run_ledger.snapshot(workspace, candidate_entry_dir(case)) is not None:
                raise ValueError("expected an empty ledger during npm enrollment")
        if scope is not None:
            lock, manifest_bytes, lock_bytes = locked.capture(workspace)
            if (manifest_bytes != content_bytes(case["files"]["package.json"], "package.json")
                    or lock not in case["files"] or lock_bytes != content_bytes(case["files"][lock], lock)):
                raise ValueError("npm metadata changed during trust refresh")
        check_candidate_inputs(case, workspace, cancellation)

    def reject(row: dict, profile: str, record: dict, error: Exception) -> None:
        verdict = "CANCELLED" if cancellation.signum is not None else "ERROR"
        record.update(verdict=verdict, detail=str(error))
        row.update(verdict=verdict, blocked_policy=profile)

    def scan(index: int) -> dict:
        # A worker owns one case row and its private directories. Never
        # interleave the policies for that entry or start network work here.
        for case, row, profile, folder, record in profiles(index):
            try:
                if cancellation.signum is not None:
                    raise ValueError("cancelled before npm enrollment")
                output_dirs = report.get("staged_output_dirs", {}).get(case["id"], ())
                initialize_candidate(case, binary, folder, profile, limits, output_dirs, record,
                                     scan_installed=True, refresh_scope=scope)
                verify_inputs(case, folder, record)
            except (OSError, ValueError, locked.Refusal) as error:
                reject(row, profile, record, error)
                break
        return report["results"][index]

    if not admit_cases(len(cases), report, cancellation, scan):
        return False
    try:
        if scope is not None:
            # A slower scan can outlive a previously verified workspace.
            # Recheck the entire set before disclosing the first package.
            for case, row, profile, folder, record in candidates():
                verify_inputs(case, folder, record)
            for case, row, profile, folder, record in candidates():
                verify_inputs(case, folder, record)
                candidate = folder / "candidate"
                workspace = candidate / "project"
                refresh = supervise([str(binary), "trust", "sync", "--force", "--json"],
                                    folder / "trust-refresh", cwd=workspace, env=candidate_environment(candidate), **limits)
                observed = record["trust_refresh"] = observation(refresh)
                sync = observed["trust_sync"] = trust_sync_summary(refresh, len(scope))
                if sync["status"] != "completed":
                    raise ValueError("native npm trust refresh " + sync["status"])
                verify_inputs(case, folder, record)

        # A later scan or sync must not invalidate an earlier candidate before the
        # first guest starts. Each candidate is checked again after references.
        for case, row, profile, folder, record in candidates():
            verify_inputs(case, folder, record)
    except (OSError, ValueError, locked.Refusal) as error:
        reject(row, profile, record, error)
        report["blocked_case"] = case["id"]
        return False
    return True


def observe_candidate(case: dict[str, Any], binary: Path, entry: str, directory: Path,
                      policy: str, limits: dict[str, Any], reference_verdict: str,
                      frozen_module_symlinks: bool, reference: dict,
                      output_files: Sequence[str] = (), output_dirs: Sequence[str] = (),
                      output_roots: Sequence[str] = (), require_native_receipt: bool = False,
                      frozen_modules: bool = False, frozen_module_graph_hash: str | None = None,
                      scan_installed: bool = False, audit_native_worker: bool = False,
                      enrollment: dict | None = None,
                      reviewed_capsule: dict | None = None, verify_native_replay: bool = False,
                      verify_native_ledger: bool = False,
                      process_shape_grant: bool | None = None) -> dict[str, Any]:
    frozen_modules = frozen_modules or frozen_module_graph_hash is not None
    require_native_receipt = (require_native_receipt or frozen_modules or scan_installed
                              or audit_native_worker or verify_native_ledger or process_shape_grant is not None)
    candidate = directory / "candidate"
    workspace = candidate / "project"
    result = {**(enrollment or {}), "verdict": "ERROR"}
    try:
        if enrollment is None:
            initialize_candidate(case, binary, directory, policy, limits, output_dirs, result,
                                 scan_installed=scan_installed)
        # Reference programs may have run since enrollment. Recheck the
        # staged bytes even when we already checked them before sync.
        check_candidate_inputs(case, workspace, limits["cancellation"])
    except (OSError, ValueError, locked.Refusal) as error:
        result["detail"] = str(error)
        return result
    env = candidate_environment(candidate)
    entry_dir = PurePosixPath(".")
    try:
        for name in output_dirs:
            path = workspace / name
            if path.resolve(strict=True) != workspace.resolve() / name or any(path.iterdir()):
                raise ValueError("candidate initialization changed a staged output directory")
        grants = output_arguments(workspace, output_files, output_roots)
        if grants or require_native_receipt:
            entry_dir = candidate_entry_dir(case)
            if scoped_run_receipt(workspace, entry_dir) is not None:
                raise ValueError("expected an empty receipt store after init")
    except (OSError, ValueError) as error:
        result["detail"] = f"candidate output configuration failed: {error}"
        return result
    command = [str(binary), "run", entry, "--policy", policy, "--runtime", "franken-engine", "--console-only"]
    if verify_native_replay or verify_native_ledger:
        try:
            run_key = project_public_key(workspace)
            if verify_native_ledger:
                if enrollment is not None and not matches_sha256(
                        digest(bytes.fromhex(run_key)), result["setup"].get("public_key_sha256")):
                    raise ValueError("project public key changed after enrollment")
                if run_ledger.snapshot(workspace, entry_dir) is not None:
                    raise ValueError("expected an empty ledger after initialization")
        except (OSError, ValueError, locked.Refusal):
            result["detail"] = ("invalid initial ledger or project public key" if verify_native_ledger
                                else "missing or invalid replay receipt authority")
            return result
    if verify_native_replay:
        command.append("--capture-replay")
    command.extend(grants)
    apply_link_override = frozen_module_symlinks and bool(case.get("package_links"))
    if frozen_modules or apply_link_override:
        command.append("--frozen-modules")
    if apply_link_override:
        command.append("--frozen-module-symlinks")
    if frozen_module_graph_hash is not None:
        command.extend(["--frozen-module-graph-hash", frozen_module_graph_hash])
    command.extend(f"--conditions={name}" for name in case.get("conditions", []))
    if case.get("args"):
        command.extend(["--", *case["args"]])
    # Keep enrollment, comparisons and verifier commands on the original environment.
    guest_env = {**env, "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"} if process_shape_grant else env
    started_ns = time.time_ns()
    leg = result["candidate"] = observe_project(case, command, candidate, limits, guest_env,
                                                 compare_filesystem="filesystem_delta" in reference,
                                                 record_pid=audit_native_worker)
    ended_ns = time.time_ns()
    if filesystem_mismatch(reference, leg):
        leg["differences"].append("filesystem_delta")
    if grants or require_native_receipt:
        # In a scoped campaign check the other cases' profile defaults as well.
        expected_shape = None if process_shape_grant is None else process_shape_grant or policy == "legacy-risky"
        receipt = observe_native_receipt(workspace, entry, policy, leg["exit_code"],
                                         output_files, output_roots, (started_ns, ended_ns), entry_dir,
                                         frozen_modules=frozen_modules, frozen_module_graph_hash=frozen_module_graph_hash,
                                         contained_symlinks=apply_link_override, expected_process_shape=expected_shape)
        if graph := receipt.pop("native_module_graph", None):
            leg["native_module_graph"] = graph
            if graph["status"] != "matched":
                leg["differences"].append("native_module_graph")
        for field, requested in (("output_grant_receipt", bool(grants)), ("native_receipt", require_native_receipt)):
            if requested:
                leg[field] = receipt
                if receipt["status"] != "matched":
                    leg["differences"].append(field)
        if receipt.get("execution_failed"):
            leg["differences"].append("native_execution_failure")
    if verify_native_ledger:
        ledger = leg["native_ledger"] = verify_project_ledger(
            binary, candidate, limits, leg, entry_dir, entry, policy, (started_ns, ended_ns), run_key)
        if ledger["status"] != "matched":
            leg["differences"].append("native_ledger")
        if ledger["status"] in ("preflight_denied", "execution_denied") and not receipt.get("execution_failed"):
            leg["differences"].append("native_execution_failure")
    if audit_native_worker:
        audit = leg["worker_audit"] = audit_worker(
            case, binary, candidate, env, limits, (started_ns, ended_ns), leg, reviewed_capsule)
        if audit["status"] != "matched":
            leg["differences"].append("worker_audit")
        elif audit["outcome_kind"] != "completed" and "native_execution_failure" not in leg["differences"]:
            # A fully accounted-for worker can still have failed or been stopped.
            leg["differences"].append("native_execution_failure")
    if verify_native_replay:
        replay = leg["native_replay"] = verify_project_replay(
            binary, candidate, env, limits, leg, workspace / graph_operands(case)[0], run_key,
            case.get("args", []) if process_shape_grant is not None else None)
        if replay["status"] != "matched":
            leg["differences"].append("native_replay")
    leg["frozen_module_symlinks_override"] = apply_link_override
    result["verdict"] = reference_verdict
    if "filesystem_observation_incomplete" in leg["differences"]:
        result["verdict"] = "ERROR"
    elif reference_verdict == "PASS" and leg["differences"]:
        # A missing receipt is an evidence error only if the behavior matched.
        # Keep real runtime or output grant failures visible.
        result["verdict"] = "ERROR" if native_evidence_only(leg) else "FAIL"
    return result


def reference_command(executable: Path, case: dict[str, Any], *, bun: bool = False) -> list[str]:
    entry = "." if case["entry"] == "." else "./" + case["entry"]
    # Unset NODE_PATH alone still allows ~/.node_modules. Bun can fetch
    # missing packages when configured for fallback installation.
    flags = []
    if "node_modules_sha256" in case:
        flags.append("--no-install" if bun else "--no-global-search-paths")
    conditions = [f"--conditions={name}" for name in case.get("conditions", [])]
    args = case.get("args", [])
    # Bun consumes one separator immediately after the entry. Preserve a
    # literal leading "--" just as the migration validation suite does.
    separator = ["--"] if bun and args[:1] == ["--"] else []
    return [str(executable), *flags, *conditions, entry, *separator, *args]


def transcript_leg(leg: dict[str, Any]) -> dict[str, Any]:
    """Keep process and effect evidence without exporting host paths, arguments or output."""
    result = {key: leg[key] for key in (
        "outcome", "exit_code", "elapsed_ms", "output_complete", "stdin_delivery_complete",
        "stdout_sha256", "stdout_bytes", "stderr_sha256", "stderr_bytes",
    )}
    result["differences"] = sorted({item.split(":", 1)[0] for item in leg.get("differences", [])})
    for field in ("output_grant_receipt", "native_receipt", "native_module_graph", "trust_scan", "trust_sync", "worker_audit",
                  "native_replay", "native_ledger", "public_key_sha256"):
        if field in leg:
            result[field] = leg[field]
    if "files" in leg:
        # A file error can contain an absolute workspace path. Bind the
        # measured statuses and content digests without that local detail.
        files = {path: {k: v for k, v in state.items() if k != "error"}
                 for path, state in leg["files"].items()}
        result["declared_files_sha256"] = digest(encoded(files))
    if "filesystem_delta" in leg:
        effects = leg["filesystem_delta"]
        result["filesystem_status"] = effects["status"]
        if effects["status"] == "complete":
            result["filesystem_sha256"] = effects["sha256"]
            result["comparison_sha256"] = effects["comparison_delta"]["sha256"]
            result["scope_sha256"] = digest(encoded(effects["comparison_scope"]))
    return result


def native_evidence_only(leg: dict) -> bool:
    return bool(leg["differences"]) and set(leg["differences"]) <= {
        "native_receipt", "native_module_graph", "worker_audit", "native_replay", "native_ledger",
    }


def comparison_phase(row: dict, native: dict, references: dict) -> str:
    """Explain a runner verdict. Never infer engine internals from a stderr substring."""
    if not native or native.get("verdict") == "NOT_RUN":
        return "not_run"
    if "module_graph_review" in row and row["module_graph_review"]["status"] != "matched":
        return "module_graph_review"
    if "candidate" not in native:
        if "trust_refresh" in native and native["trust_refresh"]["trust_sync"]["status"] != "completed":
            return "trust_refresh"
        return "setup" if "setup" in native else "staging"
    if not references:
        return "staging"
    candidate = native["candidate"]
    for role, legs in (("reference", references.values()), ("candidate", [candidate])):
        if any("execution_incomplete" in leg["differences"] for leg in legs):
            return role + "_execution"
        if any("filesystem_observation_incomplete" in leg["differences"] for leg in legs):
            return role + "_observation"
    if row.get("reference_disagreements"):
        return "reference_disagreement"
    if native["verdict"] == "REFERENCE_FAILED":
        return "reference_expectation"
    if candidate.get("native_ledger", {}).get("status") == "preflight_denied":
        return "trust_preflight"
    if native_evidence_only(candidate):
        return "candidate_observation"
    return "match" if native["verdict"] == "PASS" else "candidate_comparison"


def prepared_input_for_case(report: dict, case_id: str) -> dict:
    """Keep the per-observation evidence bounded to the relevant entry."""
    prepared = report.get("prepared_input", {})
    if "capsules" not in prepared:
        return prepared
    return {"preparation_sha256": prepared["preparation_sha256"], "capsule": prepared["capsules"][case_id]}


def write_transcript(artifacts: Path, report: dict, identities: dict) -> dict:
    """One bounded record per selected case and policy, including unstarted work."""
    path = artifacts / "observations.jsonl"
    hasher = hashlib.sha256()
    rows = {row["id"]: row for row in report["results"]}
    policies = report.get("policies", [report["policy"]])
    counts = {policy: {} for policy in policies}
    binding = {
        "schema_version": TRANSCRIPT_SCHEMA,
        "corpus_sha256": report["corpus_sha256"],
        "selection_sha256": report["selection_sha256"],
        "runtime_sha256": {role: identity["sha256"] for role, identity in identities.items()},
        "campaign_verdict": report["verdict"],
        "provenance_error_count": len(report["provenance_errors"]),
        "source_binding": report["candidate_source_binding"],
        "source": report.get("source_probe", {}).get("expected")
        if report["candidate_source_binding"] == "matched_embedded_revisions" else None,
        "frozen_module_symlinks_requested": report["frozen_module_symlinks_requested"],
        "filesystem_comparison": "filesystem_comparison" in report,
        "output_grants_sha256": report.get("output_grants_sha256"),
        "staged_output_dirs_sha256": report.get("staged_output_dirs_sha256"),
    }
    for field in ("case_jobs", "installed_dependencies", "archive_dependencies", "expected_npm_tree_sha256",
                  "expected_install_sha256",
                  "native_receipt_required", "frozen_modules_requested",
                  "frozen_module_graph_hash", "verify_module_graph", "verify_native_graph", "verify_node_resolution",
                  "scan_installed", "npm_trust_refresh", "audit_native_worker", "verify_native_replay",
                  "verify_native_ledger", "output_scope_sha256", "process_shape_grants_sha256"):
        if field in report:
            binding[field] = report[field]
    with path.open("xb") as output:
        for case in report["selection"]:
            row = rows.get(case["id"], {})
            references = {role: transcript_leg(row[role]) for role in identities
                          if role != "candidate" and role in row}
            for policy in policies:
                native = row["profiles"].get(policy, {}) if "profiles" in row else row
                phase = comparison_phase(row, native, references)
                counts[policy][phase] = counts[policy].get(phase, 0) + 1
                record = {
                    **binding, **case, "policy": policy, "phase": phase,
                    "verdict": native.get("verdict", "NOT_RUN"),
                    "requested_output_count": len(report.get("output_grants", {}).get(case["id"], ())),
                    "requested_root_count": len(report.get("output_roots", {}).get(case["id"], ())),
                    "staged_output_dir_count": len(report.get("staged_output_dirs", {}).get(case["id"], ())),
                    "references": references,
                    "reference_disagreements": row.get("reference_disagreements", []),
                    "frozen_module_symlinks_override":
                        native.get("candidate", {}).get("frozen_module_symlinks_override"),
                }
                if "process_shape_grants" in report:
                    record["process_shape_grant_requested"] = case["id"] in report["process_shape_grants"]
                if "prepared_input" in report:
                    record["prepared_input"] = prepared_input_for_case(report, case["id"])
                if "module_graph_review" in row:
                    review = row["module_graph_review"]
                    record["module_graph_review"] = {
                        **{k: v for k, v in review.items()
                           if k not in ("project_root", "entry", "observation", "replay")},
                        "observation": transcript_leg(review["observation"]),
                    }
                    if "replay" in review:
                        record["module_graph_review"]["replay"] = transcript_leg(review["replay"])
                for role in ("setup", "trust_refresh", "candidate"):
                    if role in native:
                        record[role] = transcript_leg(native[role])
                data = (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
                        + "\n").encode("utf-8")
                output.write(data)
                hasher.update(data)
        output.flush()
        os.fsync(output.fileno())
    return {"file": path.name, "sha256": "sha256:" + hasher.hexdigest(),
            "rows": len(report["selection"]) * len(policies), "phase_counts": counts}


def validate_graph_review_options(verify_module_graph: bool, verify_native_graph: bool) -> None:
    if verify_module_graph and verify_native_graph:
        raise ValueError("--verify-module-graph and native graph review (including --verify-native-replay "
                         "and --verify-node-resolution) are mutually exclusive")


def review_case(case: dict, binary: Path, references: dict[str, Path], directory: Path, limits: dict,
                output_dirs: Sequence[str], frozen_module_symlinks: bool, frozen_module_graph_hash: str | None,
                verify_module_graph: bool, verify_native_graph: bool, verify_native_replay: bool,
                verify_node_resolution: bool, prepared_capsule: dict | None) -> dict:
    """Create the case and review its own graph without executing the application."""
    result: dict[str, Any] = {"id": case["id"], "category": case["category"],
                              "case_sha256": digest(encoded(case)), "verdict": "NOT_RUN"}
    directory.mkdir(mode=0o700 if verify_native_replay else 0o777)
    (directory / "case.json").write_bytes(encoded(case))
    if verify_module_graph or verify_native_graph:
        review = result["module_graph_review"] = review_module_graph(
            case, binary, directory / "graph-review", limits, output_dirs,
            frozen_module_symlinks and bool(case.get("package_links")), frozen_module_graph_hash,
            native=verify_native_graph, node_references=references if verify_node_resolution else None)
        if (prepared_capsule is not None and review["status"] == "matched"
                and review.get("capsule") != prepared_capsule):
            review["status"] = "prepared_capsule_mismatch"
        if review["status"] != "matched" or limits["cancellation"].signum is not None:
            # Like staging failures, this shared failure applies to every policy.
            result["verdict"] = "CANCELLED" if limits["cancellation"].signum is not None else "ERROR"
    return result


def run_case(case: dict[str, Any], binary: Path, references: dict[str, Path],
             directory: Path, policy: str, limits: dict[str, Any],
             frozen_module_symlinks: bool = False, compare_filesystem: bool = False,
             output_files: Sequence[str] = (), output_dirs: Sequence[str] = (),
             output_roots: Sequence[str] = (), require_native_receipt: bool = False,
             frozen_modules: bool = False, frozen_module_graph_hash: str | None = None,
             verify_module_graph: bool = False,
             reviewed: dict | None = None,
             audit_native_worker: bool = False, verify_native_graph: bool = False,
             verify_native_replay: bool = False, verify_node_resolution: bool = False,
             prepared_capsule: dict | None = None, verify_native_ledger: bool = False,
             process_shape_grant: bool | None = None) -> dict[str, Any]:
    verify_native_graph = (verify_native_graph or prepared_capsule is not None
                           or verify_native_replay or verify_node_resolution)
    compare_filesystem = compare_filesystem or verify_native_replay
    validate_graph_review_options(verify_module_graph, verify_native_graph)
    if reviewed is None:
        result = review_case(case, binary, references, directory, limits, output_dirs, frozen_module_symlinks,
                             frozen_module_graph_hash, verify_module_graph, verify_native_graph,
                             verify_native_replay, verify_node_resolution, prepared_capsule)
    else:
        result = reviewed
    if result["verdict"] != "NOT_RUN":
        return result
    reviewed_capsule = None
    if verify_module_graph or verify_native_graph:
        review = result["module_graph_review"]
        frozen_module_graph_hash = review["input_hash"]
        if verify_native_graph:
            reviewed_capsule = review["capsule"]
            audit_native_worker = True
    enrollments = result.get("profiles", {})
    if "setup" in result:
        enrollments = {policy: {key: result[key] for key in ("setup", "trust_refresh") if key in result}}
    entry = "." if case["entry"] == "." else "./" + case["entry"]
    reference_verdict = "PASS"
    for role, executable in references.items():
        if limits["cancellation"].signum is not None:
            result["verdict"] = "CANCELLED"
            return result
        stage(case, directory / role / "project", output_dirs)
        command = reference_command(executable, case, bun=role == "bun")
        result[role] = observe_project(case, command, directory / role, limits,
                                       compare_filesystem=compare_filesystem)
        if result[role]["differences"]:
            reference_verdict = "REFERENCE_FAILED"
    if limits["cancellation"].signum is not None:
        result["verdict"] = "CANCELLED"
        return result
    if len(references) > 1:
        by_role = {role: reference_disagreements(result["reference"], result[role])
                   for role in references if role != "reference"}
        # Preserve the first observation order when several references disagree.
        result["reference_disagreements"] = list({
            channel: None for channels in by_role.values() for channel in channels})
        if "node_current" in references:
            result["disagreements_with_primary_node"] = by_role
        if result["reference_disagreements"]:
            reference_verdict = "INCONCLUSIVE"

    if any("filesystem_observation_incomplete" in result[role]["differences"] for role in references):
        reference_verdict = "ERROR"

    # Retain the original single-policy report and artifact layout. A matrix
    # stores common observations once and isolates every native setup and run.
    def run_profile(profile: str, folder: Path) -> dict:
        return observe_candidate(
            case, binary, entry, folder, profile, limits, reference_verdict, frozen_module_symlinks,
            result["reference"], output_files, output_dirs, output_roots,
            require_native_receipt=require_native_receipt, frozen_modules=frozen_modules,
            frozen_module_graph_hash=frozen_module_graph_hash, scan_installed=profile in enrollments,
            enrollment=enrollments.get(profile),
            audit_native_worker=audit_native_worker, reviewed_capsule=reviewed_capsule,
            verify_native_replay=verify_native_replay, verify_native_ledger=verify_native_ledger,
            process_shape_grant=process_shape_grant)

    if policy != "all":
        result.update(run_profile(policy, directory))
    else:
        profiles = result["profiles"] = dict(enrollments)
        for profile in POLICIES:
            if limits["cancellation"].signum is not None:
                break
            try:
                profiles[profile] = run_profile(profile, directory / profile)
            except (OSError, ValueError) as error:
                profiles[profile] = {**enrollments.get(profile, {}), "verdict": "ERROR",
                                     "detail": f"{type(error).__name__}: {error}"}
        if limits["cancellation"].signum is not None:
            result["verdict"] = "CANCELLED"
        else:
            verdicts = {row["verdict"] for row in profiles.values()}
            result["verdict"] = next(value for value in ("ERROR", "REFERENCE_FAILED", "FAIL", "INCONCLUSIVE", "PASS")
                                     if value in verdicts)
    return result


def select_cases(corpus: dict, selected: Sequence[str], expected_digest: str | None
                 ) -> tuple[list[dict], list[dict], str]:
    """Bind the execution order, independent of the order of --case options."""
    ids = set(selected)
    unknown = ids - {case["id"] for case in corpus["cases"]}
    if unknown:
        raise ValueError(f"unknown case ids: {sorted(unknown)}")
    if len(ids) != len(selected):
        raise ValueError("duplicate --case selection")
    cases = [case for case in project_cases(corpus) if not ids or case["id"] in ids]
    selection = [{"id": case["id"], "case_sha256": digest(encoded(case))} for case in cases]
    selection_sha256 = digest(encoded(selection))
    if expected_digest is not None and not hmac.compare_digest(
            expected_digest.encode("utf-8"), selection_sha256.encode("ascii")):
        raise ValueError("selection digest does not match --expect-selection-sha256")
    return cases, selection, selection_sha256


def summarize(report: dict, cancellation: Cancellation, profile: str | None = None) -> dict[str, Any]:
    categories: dict[str, dict[str, int]] = {}
    passed = failed = inconclusive = 0
    for row in report["results"]:
        # A shared reference/staging error applies to every profile. A
        # missing profile within an interrupted case has no observation.
        verdict = row["verdict"]
        if profile is not None and "profiles" in row:
            if profile not in row["profiles"]:
                continue
            verdict = row["profiles"][profile]["verdict"]
        counts = categories.setdefault(row["category"], {"total": 0, "passed": 0, "inconclusive": 0})
        counts["total"] += 1
        counts["passed"] += verdict == "PASS"
        counts["inconclusive"] += verdict == "INCONCLUSIVE"
        passed += verdict == "PASS"
        failed += verdict in ("FAIL", "REFERENCE_FAILED", "ERROR")
        inconclusive += verdict == "INCONCLUSIVE"
    verdict = ("CANCELLED" if cancellation.signum is not None else
               "FAIL" if failed or report["provenance_errors"] else
               "INCONCLUSIVE" if inconclusive else
               "PASS" if passed == report["selected_case_count"] else "FAIL")
    return {"verdict": verdict, "passing_cases": passed, "failing_cases": failed,
            "inconclusive_cases": inconclusive, "categories": categories}


def runtime_identities(binary: Path, references: dict[str, Path]) -> dict[str, dict[str, str]]:
    """Reject duplicate runtime bytes even when executables have different names."""
    identities = {role: fingerprint(path) for role, path in references.items()}
    identities["candidate"] = fingerprint(binary)
    labels = {"reference": "Node", "node_current": "Node Current", "bun": "Bun", "candidate": "candidate"}
    seen = {}
    for role, identity in identities.items():
        previous = seen.get(identity["sha256"])
        if previous is not None:
            pair = (f"candidate and {labels[previous]} reference" if role == "candidate" else
                    f"{labels[previous]} and {labels[role]} references")
            raise ValueError(f"{pair} must be different runtime binaries")
        seen[identity["sha256"]] = role
    return identities


def run_selected_cases(cases: list[dict], binary: Path, references: dict[str, Path],
                       artifacts: Path, report: dict, limits: dict,
                       refresh_scope: dict[str, str] | None = None) -> None:
    """Persist each attempt under the same policy and grants as the published report."""
    def review_options(case_id: str) -> dict:
        capsule = prepared_input_for_case(report, case_id).get("capsule")
        return {
            "frozen_module_symlinks": report["frozen_module_symlinks_requested"],
            "frozen_module_graph_hash": (capsule["graph_input_hash"] if capsule is not None
                                         else report.get("frozen_module_graph_hash")),
            "verify_module_graph": report.get("verify_module_graph", False),
            "verify_native_graph": report.get("verify_native_graph", False),
            "verify_native_replay": report.get("verify_native_replay", False),
            "verify_node_resolution": report.get("verify_node_resolution", False),
            "prepared_capsule": capsule,
        }

    results = report["results"]
    enroll = refresh_scope is not None or report.get("scan_installed", False)
    preflight = enroll or "prepared_input" in report or report.get("verify_node_resolution", False)
    if preflight:
        # A failed last entry must stop the first guest, even without network refresh.
        def review(index: int) -> dict:
            case = cases[index]
            case_id = case["id"]
            try:
                return review_case(case, binary, references, artifacts / case_id, limits,
                                   report.get("staged_output_dirs", {}).get(case_id, ()), **review_options(case_id))
            except (OSError, ValueError) as error:
                return {"id": case_id, "category": case["category"],
                        "verdict": "ERROR", "detail": f"{type(error).__name__}: {error}"}

        if not admit_cases(len(cases), report, limits["cancellation"], review):
            return
        if enroll and not enroll_npm_candidates(cases, binary, artifacts, report, limits, refresh_scope):
            return
        publish_report(artifacts / "report.json", report)

    if report["provenance_errors"] or limits["cancellation"].signum is not None:
        return

    # Each worker owns a private copy of its admission row. In particular,
    # run_case mutates the row as each reference and profile finishes. A
    # concurrent checkpoint must never serialize those partial mutations.
    reviews = tuple(results)

    def execute_case(index: int) -> dict:
        case = cases[index]
        case_id = case["id"]
        reviewed = deepcopy(reviews[index]) if preflight else None
        try:
            return run_case(
                case, binary, references, artifacts / case_id, report["policy"], limits,
                compare_filesystem="filesystem_comparison" in report,
                output_files=report.get("output_grants", {}).get(case_id, ()),
                output_dirs=report.get("staged_output_dirs", {}).get(case_id, ()),
                output_roots=report.get("output_roots", {}).get(case_id, ()),
                require_native_receipt=report.get("native_receipt_required", False),
                verify_native_ledger=report.get("verify_native_ledger", False),
                process_shape_grant=(case_id in report["process_shape_grants"]
                                     if "process_shape_grants" in report else None),
                frozen_modules=report.get("frozen_modules_requested", False),
                reviewed=reviewed,
                audit_native_worker=report.get("audit_native_worker", False),
                **review_options(case_id),
            )
        except (OSError, ValueError) as error:
            return {**(reviewed or {}), "id": case_id, "category": case["category"],
                    "verdict": "ERROR", "detail": f"{type(error).__name__}: {error}"}

    # Only the coordinator writes campaign state. Publish a fast later case
    # immediately, even if an earlier guest is still running or times out.
    rows = dict(enumerate(reviews))

    completions = case_completions(len(cases), report.get("case_jobs", 1), limits["cancellation"], execute_case)
    with closing(completions):
        for index, result in completions:
            rows[index] = result
            results[:] = [rows[i] for i in sorted(rows)]
            publish_report(artifacts / "report.json", report)


def preparation_graph_dir(directory: Path, case_id: str, count: int) -> Path:
    root = directory / "graph-review"
    return root if count == 1 else root / case_id


def prepare_project(cases: list[dict], artifacts: Path, report: dict, limits: dict,
                    revision: dict | None, graph_pin: str | None) -> dict:
    """Freeze and reconstruct all selected capsules without running a guest."""
    path = artifacts / "preparation.json"
    candidate = report["candidate"]
    binary = Path(candidate["path"])
    cancellation = limits["cancellation"]
    report.update(schema_version=PREPARATION_SCHEMA, verdict="PREPARING", execution_performed=False,
                  claim_scope="captured inputs and offline native source graph only")
    publish_report(path, report)
    verified = 0
    try:
        project = cases[0]
        if "node_modules_sha256" in project:
            report["npm_tree_sha256"] = project["node_modules_sha256"]
            report["npm_refresh_inventory"] = npm_refresh_inventory(project, cancellation)
        probe_runtimes(report, path, {"candidate": candidate}, limits, revision, None, None)
        if cancellation.signum is None and not report["provenance_errors"]:
            contained = report["frozen_module_symlinks_requested"] and bool(project.get("package_links"))
            for case in cases:
                if cancellation.signum is not None:
                    break
                case_id = case["id"]
                dirs = report.get("staged_output_dirs", {}).get(case_id, ())
                folder = preparation_graph_dir(artifacts, case_id, len(cases))
                review = review_module_graph(case, binary, folder, limits, dirs, contained, graph_pin, native=True)
                if len(cases) == 1:
                    report["module_graph_review"] = review
                else:
                    report.setdefault("module_graph_reviews", {})[case_id] = review
                if review["status"] != "matched":
                    report["blocked_case"] = case_id
                    report["detail"] = "native graph review " + review["status"]
                    break
                verified += 1
            if fingerprint(binary) != candidate:
                report["provenance_errors"].append("candidate binary changed during preparation")
            saved = locked.read_file(artifacts / "corpus.json", MAX_MANIFEST_BYTES)
            if not matches_sha256(digest(saved), report["corpus_sha256"]):
                report["detail"] = "frozen corpus changed during preparation"
            if verified == len(cases) and cancellation.signum is None:
                # Later exports must not invalidate an earlier entry's artifact.
                verified_preparation_capsules(artifacts, [case["id"] for case in cases], report)
    except (OSError, ValueError, locked.Refusal) as error:
        report["detail"] = str(error)
    if cancellation.signum is not None:
        report["verdict"] = "CANCELLED"
    elif report["provenance_errors"] or "detail" in report or verified != len(cases):
        report["verdict"] = "ERROR"
    else:
        report["verdict"] = "PREPARED"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    if report["verdict"] == "PREPARED" and len(encoded(report)) > MAX_MANIFEST_BYTES:
        report.update(verdict="ERROR", detail="preparation exceeds the replay manifest size limit")
    publish_report(path, report)
    return report


def load_prepared_project(directory: Path, pin: str) -> tuple[dict, dict]:
    """Consume only fixed local files. The preparation never selects executables or grants."""
    if not SHA256_PIN.fullmatch(pin):
        raise ValueError("--prepared-project requires sha256: and 64 lowercase hex digits")
    if directory.is_symlink():
        raise ValueError("prepared project directories cannot be symlinks")
    raw = locked.read_file(directory / "preparation.json", MAX_MANIFEST_BYTES)
    if not hmac.compare_digest(digest(raw), pin):
        raise ValueError("preparation.json differs from the reviewed digest")
    report = json.loads(raw, object_pairs_hook=unique_pairs)
    if (not isinstance(report, dict) or report.get("schema_version") != PREPARATION_SCHEMA
            or report.get("verdict") != "PREPARED" or report.get("execution_performed") is not False
            or report.get("provenance_errors") != [] or type(report.get("frozen_module_symlinks_requested")) is not bool):
        raise ValueError("expected a completed, source-only preparation")
    data = locked.read_file(directory / "corpus.json", MAX_MANIFEST_BYTES)
    if not matches_sha256(digest(data), report.get("corpus_sha256")):
        raise ValueError("corpus.json differs from the prepared input")
    corpus = validate_corpus(json.loads(data, object_pairs_hook=unique_pairs))
    reviewed = report.get("selection")
    if (not isinstance(reviewed, list) or not 1 <= len(reviewed) <= len(corpus["cases"])
            or any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in reviewed)):
        raise ValueError("prepared project selection mismatch")
    ids = [item["id"] for item in reviewed]
    cases, selection, selection_hash = select_cases(corpus, ids, None)
    project = shared_project(cases)
    if (encoded(corpus) != data or selection != reviewed
            or type(report.get("selected_case_count")) is not int or report["selected_case_count"] != len(cases)
            or type(report.get("corpus_case_count")) is not int
            or report.get("corpus_case_count") != len(corpus["cases"])
            or not matches_sha256(selection_hash, report.get("selection_sha256"))
            or project.get("node_modules_sha256") != report.get("npm_tree_sha256")):
        raise ValueError("prepared project selection mismatch")
    inventory = npm_refresh_inventory(project, Cancellation()) if "node_modules_sha256" in project else None
    if encoded(report.get("npm_refresh_inventory")) != encoded(inventory):
        raise ValueError("npm refresh inventory differs from the prepared lock")
    capsules = verified_preparation_capsules(directory, ids, report)
    return corpus, {"preparation_sha256": pin, "capsules": capsules, "report": report}


def verified_preparation_capsules(directory: Path, ids: list[str], report: dict) -> dict:
    """Recheck the complete set of private files using only validated case IDs."""
    if (directory / "graph-review").is_symlink():
        raise ValueError("prepared project directories cannot be symlinks")
    if len(ids) == 1 and "module_graph_reviews" not in report:
        reviews = {ids[0]: report.get("module_graph_review")}
    elif len(ids) > 1 and "module_graph_review" not in report:
        reviews = report.get("module_graph_reviews")
    else:
        raise ValueError("ambiguous prepared graph reviews")
    if not isinstance(reviews, dict) or set(reviews) != set(ids):
        raise ValueError("prepared graph reviews do not match selection")
    capsules = {}
    for case_id in ids:
        review = reviews[case_id]
        if (not isinstance(review, dict) or review.get("status") != "matched"
                or review.get("capsule_closure_verified") is not True
                or not isinstance(review.get("input_hash"), str) or not SHA256_PIN.fullmatch(review["input_hash"])):
            raise ValueError(f"{case_id}: missing verified native graph in preparation")
        folder = preparation_graph_dir(directory, case_id, len(ids))
        if folder.is_symlink():
            raise ValueError("prepared project directories cannot be symlinks")
        commitment, size = capsule_commitment(folder / "source.capsule")
        capsule = {"capsule_digest": commitment, "capsule_bytes": size, "graph_input_hash": review["input_hash"]}
        if review.get("capsule") != capsule:
            raise ValueError(f"{case_id}: source capsule differs from preparation")
        capsules[case_id] = capsule
    return capsules


def run_corpus(corpus: dict[str, Any], binary: Path, node: Path | None, artifacts: Path, *,
               prepare_only: bool = False, prepared: dict | None = None,
               bun: Path | None = None, node_current: Path | None = None,
               policy: str = "balanced", selected: Sequence[str] = (), jobs: int = 1,
               frozen_module_symlinks: bool = False, compare_filesystem: bool = False,
               require_native_receipt: bool = False,
               frozen_modules: bool = False, frozen_module_graph_hash: str | None = None,
               verify_module_graph: bool = False, scan_installed: bool = False,
               refresh_npm_trust: str | None = None,
               audit_native_worker: bool = False, verify_native_graph: bool = False,
               verify_native_replay: bool = False, verify_node_resolution: bool = False,
               verify_native_ledger: bool = False,
               output_scope_file: tuple[Path, str] | None = None,
               grant_process_shape: Sequence[str] = (),
               grant_outputs: Sequence[Sequence[str]] = (),
               stage_output_dirs: Sequence[Sequence[str]] = (),
               grant_output_roots: Sequence[Sequence[str]] = (),
               wall_time_ms: int = 10000, max_output_bytes: int = 1024 * 1024,
               cancellation: Cancellation | None = None,
               installed_project: tuple[Path, Path] | None = None,
               archive_project: tuple[Path, Path, str] | None = None,
               expected_npm_tree_sha256: str | None = None,
               expected_install_sha256: str | None = None,
               omit_dev: bool = False, omit_optional: bool = False, no_bin_links: bool = False,
               expected_corpus_sha256: str | None = None,
               expected_selection_sha256: str | None = None,
               expected_output_grants_sha256: str | None = None,
               expected_staged_output_dirs_sha256: str | None = None,
               expected_source: Sequence[str] | None = None,
               baseline_report: Path | None = None,
               reference_change: str | None = None) -> dict[str, Any]:
    validate_corpus(corpus)
    reject_runtime_overrides()
    if type(jobs) is not int or not 1 <= jobs <= MAX_CASE_JOBS:
        raise ValueError(f"--jobs must be an integer from 1 to {MAX_CASE_JOBS}")
    if prepare_only and jobs != 1:
        raise ValueError("--jobs requires project execution, not --prepare-only")
    if prepared is not None:
        if prepare_only or archive_project is not None or installed_project is not None:
            raise ValueError("--prepared-project cannot be combined with preparation or capture")
        previous = prepared["report"]
        if not selected:
            selected = [item["id"] for item in previous["selection"]]
        if len(previous["selection"]) == 1:
            graph_pin = prepared["capsules"][previous["selection"][0]["id"]]["graph_input_hash"]
            if frozen_module_graph_hash is not None and frozen_module_graph_hash != graph_pin:
                raise ValueError("requested graph differs from preparation")
            frozen_module_graph_hash = graph_pin
        if frozen_module_symlinks != previous["frozen_module_symlinks_requested"]:
            raise ValueError("repeat the reviewed --frozen-module-symlinks setting")
        if previous.get("candidate_source_binding") == "matched_embedded_revisions":
            probe = previous.get("source_probe")
            source = probe.get("expected") if isinstance(probe, dict) else None
            if not isinstance(source, dict) or probe.get("matched") is not True:
                raise ValueError("missing prepared source revisions")
            pins = [source.get("franken_node_commit"), source.get("franken_engine_commit")]
            if expected_source is not None and list(expected_source) != pins:
                raise ValueError("requested source revisions differ from preparation")
            expected_source = pins
        elif previous.get("candidate_source_binding") != "not_established_by_this_runner" or "source_probe" in previous:
            raise ValueError("invalid prepared source binding")
        verify_native_graph = True
    if prepare_only:
        if (scan_installed or refresh_npm_trust is not None or compare_filesystem or require_native_receipt
                or audit_native_worker or verify_native_replay or verify_native_ledger
                or verify_node_resolution or policy != "balanced"
                or baseline_report is not None or reference_change is not None):
            raise ValueError("--prepare-only cannot perform trust setup, policy runs or comparison checks")
        verify_native_graph = True
    elif node is None:
        raise ValueError("project comparison requires a Node reference")
    scan_installed = scan_installed or refresh_npm_trust is not None
    verify_native_graph = verify_native_graph or verify_native_replay or verify_node_resolution
    compare_filesystem = compare_filesystem or verify_native_replay
    validate_graph_review_options(verify_module_graph, verify_native_graph)
    audit_native_worker = audit_native_worker or verify_native_graph
    frozen_modules = frozen_modules or verify_module_graph or verify_native_graph
    if frozen_module_graph_hash is not None:
        if not isinstance(frozen_module_graph_hash, str) or not SHA256_PIN.fullmatch(frozen_module_graph_hash):
            raise ValueError("--frozen-module-graph-hash requires sha256: and 64 lowercase hex digits")
        frozen_modules = True
    require_native_receipt = (require_native_receipt or frozen_modules or scan_installed
                              or audit_native_worker or verify_native_ledger or bool(grant_process_shape))
    if require_native_receipt and (os.name != "posix" or not hasattr(os, "O_NOFOLLOW")):
        raise ValueError("--require-native-receipt requires Unix file admission")
    if verify_native_ledger:
        run_ledger.require_sqlite()
    revision = None
    if expected_source is not None:
        if (len(expected_source) != 2
                or any(not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha) for sha in expected_source)):
            raise ValueError("--expect-source requires full lowercase product and engine Git SHAs")
        revision = {"schema_version": "franken-node/source-revision/v1",
                    "franken_node_commit": expected_source[0],
                    "franken_engine_commit": expected_source[1]}
    cancellation = cancellation or Cancellation()
    archives = None
    if archive_project is not None:
        if installed_project is not None:
            raise ValueError("choose either an installed tree or an archive source")
        corpus, archives = assemble_cached_project(corpus, *archive_project, cancellation, omit_dev=omit_dev,
                                                    omit_optional=omit_optional, no_bin_links=no_bin_links)
    corpus_sha256 = digest(encoded(corpus))
    if expected_corpus_sha256 is not None and not hmac.compare_digest(
            expected_corpus_sha256.encode("utf-8"), corpus_sha256.encode("ascii")):
        raise ValueError("corpus digest does not match --expect-corpus-sha256")
    cases, selection, selection_sha256 = select_cases(corpus, selected, expected_selection_sha256)
    if jobs > 1 and any(case["id"] == "node_modules" for case in cases):
        raise ValueError("the node_modules case directory could change concurrent module resolution")
    if prepare_only and len(cases) > 1:
        if not selected:
            raise ValueError("--prepare-only requires one selected case or explicit --case ID for each entry")
        shared_project(cases)
    if prepared is not None and (not matches_sha256(corpus_sha256, previous["corpus_sha256"])
                                 or not matches_sha256(selection_sha256, previous["selection_sha256"])):
        raise ValueError("prepared project input changed")
    if (not isinstance(grant_process_shape, (list, tuple))
            or any(not isinstance(item, str) or not item for item in grant_process_shape)):
        raise ValueError("--grant-process-shape requires selected case IDs")
    requested = set(grant_process_shape)
    if len(requested) != len(grant_process_shape):
        raise ValueError("duplicate --grant-process-shape case ID")
    granted = [item["id"] for item in selection if item["id"] in requested]
    if len(granted) != len(requested):
        raise ValueError("--grant-process-shape requires selected case IDs")
    process_scope = {}
    if granted:
        process_scope = {"process_shape_grants": granted, "process_shape_grants_sha256": digest(encoded(granted))}
    if prepared is not None and any(
            (field in previous) != (field in process_scope) or previous.get(field) != process_scope.get(field)
            for field in ("process_shape_grants", "process_shape_grants_sha256")):
        raise ValueError("repeat the exact reviewed --grant-process-shape case IDs")
    refresh_scope = (npm_refresh_scope(cases, refresh_npm_trust, cancellation)
                     if refresh_npm_trust is not None else None)
    if expected_npm_tree_sha256 is not None:
        tree = shared_project(cases).get("node_modules_sha256")
        if (tree is None
                or not isinstance(expected_npm_tree_sha256, str)
                or not re.fullmatch(r"[a-f0-9]{64}", expected_npm_tree_sha256)
                or not hmac.compare_digest(expected_npm_tree_sha256, tree)):
            raise ValueError("--expect-npm-tree-sha256 requires one npm project matching the reviewed tree digest")
    if output_scope_file is not None:
        if grant_outputs or stage_output_dirs or grant_output_roots:
            raise ValueError("--output-scope cannot be combined with individual grants or staged directories")
        path, pin = output_scope_file
        grant_outputs, stage_output_dirs, grant_output_roots = read_output_scope(
            path, pin, corpus_sha256, selection_sha256)
    if scan_installed and any("node_modules_sha256" not in case for case in cases):
        raise ValueError("--scan-installed requires a captured npm installation for every selected case")
    if verify_node_resolution and any("node_modules_sha256" not in case for case in cases):
        raise ValueError("--verify-node-resolution requires a captured npm installation for every selected case")
    if frozen_module_graph_hash is not None and len(cases) != 1:
        raise ValueError("--frozen-module-graph-hash requires one selected case")
    installation = None
    if installed_project is None and archive_project is None:
        locked.check_uncached_options(omit_dev, omit_optional, no_bin_links)
    if installed_project is not None:
        project, cache = installed_project
        installation = verify_installed_capture(shared_project(project_cases(corpus)), project, cache, cancellation,
                                                omit_dev=omit_dev,
                                                omit_optional=omit_optional, no_bin_links=no_bin_links)
    locked.check_install_pin(installation or archives, expected_install_sha256)
    scope = output_scope(cases, grant_outputs, stage_output_dirs, grant_output_roots,
                         expected_output_grants_sha256, expected_staged_output_dirs_sha256)
    if prepared is not None:
        for field in ("output_grants_sha256", "staged_output_dirs_sha256"):
            if scope.get(field) != previous.get(field):
                raise ValueError("repeat the exact reviewed output grants and staged directories")
    if output_scope_file is not None:
        if not scope:
            raise ValueError("--output-scope contains no requests")
        scope["output_scope_sha256"] = output_scope_file[1]
    compare_filesystem = compare_filesystem or bool(scope)
    if policy not in (*POLICIES, "all"):
        raise ValueError("invalid policy")
    positive_ms(str(wall_time_ms))
    positive_bytes(str(max_output_bytes))
    if reference_change is not None:
        _text(reference_change, "reference change reason", 4096)
        if not reference_change.strip() or baseline_report is None:
            raise ValueError("--reference-change needs a baseline and a nonempty reason")
    baseline = (load_reference_baseline(baseline_report, bun is not None, node_current is not None)
                if baseline_report else None)
    references = {}
    if not prepare_only:
        references["reference"] = node
        if node_current is not None:
            references["node_current"] = node_current
        if bun is not None:
            references["bun"] = bun
    identities = runtime_identities(binary, references)
    if prepared is not None:
        candidate = previous.get("candidate")
        if (not isinstance(candidate, dict)
                or not matches_sha256(identities["candidate"]["sha256"], candidate.get("sha256"))):
            raise ValueError("candidate binary differs from preparation")
    artifacts = artifacts.resolve()
    if any("node_modules_sha256" in case for case in cases):
        check_staging_ancestors(artifacts)
        inputs = installed_project or (archive_project[:2] if archive_project else ())
        if any(artifacts.is_relative_to(path.resolve()) for path in inputs):
            raise ValueError("choose --artifacts-dir outside the project and offline cache")
    private = (prepare_only or prepared or verify_native_replay or verify_native_ledger
               or archives or refresh_scope or process_scope)
    artifacts.mkdir(mode=0o700 if private else 0o777,
                    parents=True, exist_ok=False)
    if prepare_only or prepared is not None:
        publish_report(artifacts / "corpus.json", corpus)
    else:
        (artifacts / "corpus.json").write_bytes(encoded(corpus))
    limits = {"wall_time_ms": wall_time_ms, "max_output_bytes": max_output_bytes,
              "cancellation": cancellation}
    report: dict[str, Any] = {
        "frozen_module_symlinks_requested": frozen_module_symlinks,
        "corpus_sha256": corpus_sha256, "corpus_case_count": len(corpus["cases"]),
        "selection_sha256": selection_sha256, "selection": selection,
        "selected_case_count": len(cases), "candidate": identities["candidate"],
        "runner": fingerprint(Path(__file__)),
        "watchdog": fingerprint(Path(supervise.__code__.co_filename)),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "host": {"system": platform.system(), "release": platform.release(),
                 "machine": platform.machine(), "python": platform.python_version(),
                 "cpu_count": os.cpu_count(), "load_average": list(os.getloadavg())},
        "candidate_source_binding": "not_established_by_this_runner",
        "runtime_versions": {}, "provenance_errors": [],
        "limits": {"wall_time_ms": wall_time_ms, "max_output_bytes_per_stream": max_output_bytes},
        "environment_scope": "inherited; loader overrides rejected; not a hermetic environment replay",
    }
    report.update(scope)
    report.update(process_scope)
    if jobs > 1:
        report["case_jobs"] = jobs
    if installation is not None:
        report["installed_dependencies"] = installation
    if expected_npm_tree_sha256 is not None:
        report["expected_npm_tree_sha256"] = expected_npm_tree_sha256
    if expected_install_sha256 is not None:
        report["expected_install_sha256"] = expected_install_sha256
    if archives is not None:
        report["archive_dependencies"] = archives
    if prepare_only:
        return prepare_project(cases, artifacts, report, limits, revision, frozen_module_graph_hash)
    if prepared is not None:
        binding = report["prepared_input"] = {"preparation_sha256": prepared["preparation_sha256"]}
        if len(cases) == 1:
            binding["capsule"] = prepared["capsules"][cases[0]["id"]]
        else:
            binding["capsules"] = prepared["capsules"]
    report.update(schema_version=MATRIX_REPORT_SCHEMA if policy == "all" else REPORT_SCHEMA,
                  verdict="RUNNING", policy=policy, oracle=oracle_name(bun is not None, node_current is not None),
                  reference=identities["reference"], results=[],
                  claim_scope="selected project cases only; not the micro-corpus compatibility score")
    if archives is not None:
        report["claim_scope"] += "; staged from verified offline archives, local installation not inspected"
    if scan_installed:
        report["scan_installed"] = True
        if refresh_scope is None:
            report["claim_scope"] += "; offline init scan of package metadata without revocation refresh"
        else:
            report["npm_trust_refresh"] = {"lock_sha256": refresh_npm_trust,
                                           "package_count": len(refresh_scope), "source": "default_osv"}
            report["claim_scope"] += "; all requested npm scans and refreshes required before any guest"
    if require_native_receipt:
        report["native_receipt_required"] = True
        if not verify_native_replay and not verify_native_ledger:
            report["claim_scope"] += "; checked native receipt consistency without signature verification"
    if process_scope:
        report["claim_scope"] += "; checked process metadata grants and remaining profile defaults on native receipts"
    if verify_native_ledger:
        report["verify_native_ledger"] = True
        report["claim_scope"] += "; local run decision verification with the initialized project key"
    if frozen_modules:
        report["frozen_modules_requested"] = True
    if verify_module_graph:
        report["verify_module_graph"] = True
    if verify_native_graph:
        report["verify_native_graph"] = True
        report["claim_scope"] += "; source capsule replay and native admission comparison"
    if verify_node_resolution:
        report["verify_node_resolution"] = True
        report["claim_scope"] += "; Node resolution of reported npm project edges only"
    if verify_native_replay:
        report["verify_native_replay"] = True
        report["claim_scope"] += "; private incident re-execution and policy comparison for each matched run only"
    if audit_native_worker:
        report["audit_native_worker"] = True
        report["claim_scope"] += "; direct worker and local provider calls only"
    if frozen_module_graph_hash is not None:
        report["frozen_module_graph_hash"] = frozen_module_graph_hash
    if "staged_output_dirs" in scope:
        report["claim_scope"] += "; extra empty directories staged on every leg"
    if "output_grants" in scope:
        report["claim_scope"] += "; explicit output grants, not default profile behavior"
    if compare_filesystem:
        report["filesystem_comparison"] = {
            "scope": "final project delta from immediately before each guest invocation",
            "excluded": workspace_effects.EXCLUSIONS,
            "comparison_projection": "exact captured directory-operand .franken-node namespaces; file and symlink boundaries stay compared",
            "projection_evidence": "raw delta fields remain unchanged; comparison and excluded namespace artifacts are separately hashed; excluded change authorship is not established",
            "file_entry_project_root_inference": False,
            "observer": fingerprint(Path(workspace_effects.__file__)),
            "max_entries_per_snapshot": workspace_effects.MAX_ENTRIES,
            "max_bytes_per_snapshot": workspace_effects.MAX_BYTES,
            "max_depth": workspace_effects.MAX_DEPTH,
            "max_path_bytes": workspace_effects.MAX_PATH_BYTES,
            "wall_time_ms_per_snapshot": wall_time_ms,
        }
        report["claim_scope"] += "; filesystem parity uses the explicitly reported comparison projection"
    if bun is not None:
        report["bun_reference"] = identities["bun"]
    if node_current is not None:
        report["node_current_reference"] = identities["node_current"]
    if policy == "all":
        report["policies"] = list(POLICIES)
        report["headline_policy"] = "balanced"
    report_path = artifacts / "report.json"
    publish_report(report_path, report)
    probe_runtimes(report, report_path, identities, limits, revision, baseline, reference_change)
    publish_report(report_path, report)
    run_selected_cases(cases, binary, references, artifacts, report, limits, refresh_scope)
    return finish_campaign(artifacts, report, identities, cancellation)


def finish_campaign(artifacts: Path, report: dict, identities: dict, cancellation: Cancellation) -> dict:
    """Recheck runtime identities and account for all selected cases after the workers have stopped."""
    policy = report["policy"]
    for role, identity in identities.items():
        try:
            if fingerprint(Path(identity["path"])) != identity:
                report["provenance_errors"].append(f"{role} binary changed during campaign")
        except OSError as error:
            report["provenance_errors"].append(f"{role} binary unavailable after campaign: {error}")
    report["finished_at"] = datetime.now(timezone.utc).isoformat()

    report.update(summarize(report, cancellation))
    for field, statuses in (
        ("native_replay", ("matched", "ineligible")),
        ("native_ledger", ("matched", "preflight_denied", "execution_denied", "missing")),
    ):
        if not report.get("verify_" + field):
            continue
        # Count every requested policy/case pair, including cases stopped
        # during admission or interrupted before evidence collection.
        summary = report[field + "_counts"] = {}
        for profile in report.get("policies", [policy]):
            counts = {status: 0 for status in (*statuses, "invalid", "incomplete", "cancelled")}
            for row in report["results"]:
                leg = row.get("profiles", {}).get(profile, {}) if policy == "all" else row
                if evidence := leg.get("candidate", {}).get(field):
                    counts[evidence["status"]] += 1
            counts["unobserved"] = report["selected_case_count"] - sum(counts.values())
            summary[profile] = counts
    if policy == "all":
        report["policy_summaries"] = {profile: summarize(report, cancellation, profile)
                                      for profile in POLICIES}
    report["transcript"] = write_transcript(artifacts, report, identities)
    publish_report(artifacts / "report.json", report)
    return report


def probe_runtimes(report: dict, report_path: Path, identities: dict, limits: dict,
                   revision: dict | None, baseline: dict | None, reference_change: str | None) -> None:
    """Record all admission failures before staging the first project."""
    artifacts = report_path.parent
    cancellation = limits["cancellation"]
    for role, identity in identities.items():
        if cancellation.signum is not None:
            break
        try:
            version = runtime_version(Path(identity["path"]), artifacts / ".runtime-versions" / role, limits)
        except (OSError, ValueError) as error:
            version = {"valid": False, "detail": f"{type(error).__name__}: {error}"}
        report["runtime_versions"][role] = version
        if not version["valid"]:
            report["provenance_errors"].append(f"{role} version probe failed")
        publish_report(report_path, report)
    if "node_current" in identities and cancellation.signum is None and not report["provenance_errors"]:
        # Distinct binaries alone can be two builds of the same Node release.
        versions = report["runtime_versions"]
        pattern = r"v(0|[1-9][0-9]{0,5})\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?"
        primary = re.fullmatch(pattern, versions["reference"]["stdout"].strip())
        current = re.fullmatch(pattern, versions["node_current"]["stdout"].strip())
        if primary is None or current is None or int(primary[1]) >= int(current[1]):
            report["provenance_errors"].append("--node-current must report a newer Node major than --node")
    if revision is not None and cancellation.signum is None:
        report["candidate_source_binding"] = "unverified"
        try:
            probe = probe_source_revision(Path(identities["candidate"]["path"]),
                                          artifacts / ".candidate-source", revision, limits)
            report["source_probe"] = probe
            if probe["matched"]:
                report["candidate_source_binding"] = "matched_embedded_revisions"
            else:
                report["provenance_errors"].append("candidate did not report the expected source pair")
        except (OSError, ValueError) as error:
            report["provenance_errors"].append(f"candidate source probe failed: {error}")
    if baseline is not None:
        drift = []
        for role, previous in baseline["references"].items():
            version = report["runtime_versions"].get(role, {})
            current = {"sha256": identities[role]["sha256"],
                       "stdout": version.get("stdout"), "stderr": version.get("stderr")}
            if current != previous:
                drift.append({"role": role, "previous": previous, "current": current})
        report["reference_baseline"] = {**baseline, "drift": drift,
                                        "reference_change": reference_change}
        if drift and reference_change is None:
            report["provenance_errors"].append("reference drift requires --reference-change")
    # A failed or changed identity cannot be promoted into compatibility proof.
    for role, identity in identities.items():
        try:
            if fingerprint(Path(identity["path"])) != identity:
                report["provenance_errors"].append(f"{role} binary changed during version probe")
        except OSError as error:
            report["provenance_errors"].append(f"{role} binary unavailable: {error}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--corpus", type=Path, action=StoreOnce, help="one project manifest (the default corpus when omitted)")
    inputs.add_argument("--corpus-dir", type=Path, action=StoreOnce, help="all JSON project manifests in this directory")
    inputs.add_argument("--prepared-project", nargs=2, action=StoreOnce, metavar=("DIR", "SHA256"),
                        help="run a prepared corpus using the independently retained sha256: digest of "
                             "preparation.json. Recheck the binary, source capsule and output scope.")
    inputs.add_argument("--project-dir", type=Path, action=StoreOnce, help="capture selected inputs from this project on disk")
    parser.add_argument("--project-contract", type=Path, action="append",
                        help="repeat for distinct case IDs with the same project sources")
    parser.add_argument("--share-project-files", action="store_true",
                        help="store the captured project once in corpus.json for all --project-contract entries")
    parser.add_argument("--prepare-only", action="store_true",
                        help="freeze one project offline. For multiple entries repeat --case ID explicitly. "
                             "No reference binaries are resolved and no guest is run.")
    locked.add_cache_options(parser)
    parser.add_argument("--scan-installed", action="store_true",
                        help="complete offline init --scan for every selected npm entry and policy before running guests")
    parser.add_argument("--refresh-npm-trust", action=StoreOnce, metavar="LOCK_SHA256",
                        help="for entries sharing one project, authorize trust sync --force after --scan-installed (implied), sending the pinned "
                             "lock's npm names and versions, including omitted packages, to the default OSV service. "
                             "Every selected entry and policy must finish refreshing before any guest starts.")
    parser.add_argument("--bin", action=StoreOnce, default=os.environ.get(
        "FRANKEN_NODE_BIN", str(ROOT / "target/release/franken-node")))
    parser.add_argument("--node", action=StoreOnce, default="node")
    parser.add_argument("--node-current", action=StoreOnce, help="additional Node reference from a newer major release")
    parser.add_argument("--bun", action=StoreOnce, help="optional Bun reference; disagreements make the case inconclusive")
    parser.add_argument("--expect-corpus-sha256", action=StoreOnce, help="require this digest when rerunning a retained corpus")
    parser.add_argument("--expect-npm-tree-sha256", action=StoreOnce, metavar="HEX",
                        help="require one project with the reviewed tree_sha256 from the scanner or installer")
    parser.add_argument("--expect-selection-sha256", action=StoreOnce, help="require exactly these ordered case IDs and contents")
    parser.add_argument("--expect-output-grants-sha256", action=StoreOnce,
                        help="require this digest of requested native permissions, or 'none' for no requests")
    parser.add_argument("--expect-staged-output-dirs-sha256", action=StoreOnce,
                        help="require this digest of prepared directories, or 'none' for no extra directories")
    parser.add_argument("--expect-source", action=StoreOnce, nargs=2, metavar=("PRODUCT_SHA", "ENGINE_SHA"),
                        help="require these full embedded commits before executing any project")
    parser.add_argument("--require-native-receipt", action="store_true",
                        help="require a fresh matching execution receipt for each native run")
    parser.add_argument("--verify-native-ledger", action="store_true",
                        help="require the signed decision for each native receipt and explain signed preflight refusals")
    parser.add_argument("--baseline-report", type=Path, action=StoreOnce, help="require unchanged reference hashes and versions")
    parser.add_argument("--reference-change", action=StoreOnce, help="explicit reason for accepting reference drift from the baseline")
    parser.add_argument("--artifacts-dir", required=True, type=Path, action=StoreOnce)
    parser.add_argument("--policy", action=StoreOnce, default="balanced", choices=[*POLICIES, "all"],
                        help="one native policy, or all three with shared Node/Bun references")
    parser.add_argument("--compare-filesystem", action="store_true",
                        help="compare final project file, directory and symlink changes across runtimes")
    parser.add_argument("--output-scope", action=StoreOnce, nargs=2, metavar=("FILE", "SHA256"),
                        help="apply reviewed output grants and staging for this exact corpus and selection. "
                             "Pin the file bytes with sha256:<hex>. Replaces individual output options.")
    parser.add_argument("--grant-process-shape", action="append", metavar="CASE_ID", default=[],
                        help="allow static process metadata reads including argv in this native case and its "
                             "dependencies under each selected policy. Repeat per case and after preparation. "
                             "Requires native receipts for all selected cases.")
    parser.add_argument("--grant-output", action="append", nargs=2, metavar=("CASE_ID", "PATH"), default=[],
                        help="request a named output for this case only (repeatable, Unix). "
                             "Implies --compare-filesystem. Applies to every selected native policy.")
    parser.add_argument("--stage-output-dir", action="append", nargs=2, metavar=("CASE_ID", "DIR"), default=[],
                        help="create a fresh empty directory on every leg before comparison. Grants no access.")
    parser.add_argument("--grant-output-root", action="append", nargs=2, metavar=("CASE_ID", "DIR"), default=[],
                        help="allow native writes inside a captured or explicitly staged output directory. "
                             "Every captured file inside must have an expected file assertion.")
    parser.add_argument("--frozen-modules", action="store_true",
                        help="run native cases from captured modules and require a receipted module graph")
    review = parser.add_mutually_exclusive_group()
    review.add_argument("--verify-module-graph", action="store_true",
                        help="require a fully resolved static graph and pin its hash for every native policy")
    review.add_argument("--verify-native-graph", action="store_true",
                        help="export and replay a private source capsule before guest execution, pin its graph "
                             "and check every worker admission. Implies --audit-native-worker.")
    parser.add_argument("--verify-node-resolution", action="store_true",
                        help="compare all reported npm project edges with Node resolution before guest execution. "
                             "Implies --verify-native-graph.")
    parser.add_argument("--verify-native-replay", action="store_true",
                        help="retain private guest inputs, export an incident and require authenticated guest "
                             "and policy replay. Implies --verify-native-graph and --compare-filesystem.")
    parser.add_argument("--audit-native-worker", action="store_true",
                        help="require a fresh receipt, matching fleet and incident records and both runtime audits")
    parser.add_argument("--frozen-module-graph-hash", action=StoreOnce, metavar="SHA256",
                        help="pin the native graph before execution for one selected case. Implies --frozen-modules.")
    parser.add_argument("--frozen-module-symlinks", action="store_true",
                        help="pass native frozen-module and contained-symlink flags for cases with package links")
    parser.add_argument("--case", action="append", default=[], dest="selected", metavar="ID",
                        help="select cases in corpus order (repeatable). Prepared replay requires the reviewed set.")
    parser.add_argument("--jobs", action=StoreOnce, type=int, default=1, metavar="N",
                        help=f"review, scan and run up to N independent cases at once (1..{MAX_CASE_JOBS}, default 1). "
                             "Network refreshes stay serial.")
    parser.add_argument("--wall-time-ms", action=StoreOnce, type=positive_ms, default=10000)
    parser.add_argument("--max-output-bytes", action=StoreOnce, type=positive_bytes, default=1024 * 1024)
    args = parser.parse_args(argv)
    try:
        locked.reject_duplicate_options(args)
        scope_file = None
        if args.output_scope:
            path, pin = args.output_scope
            scope_file = (Path(path), pin)
        if (args.project_dir is None) != (args.project_contract is None):
            raise ValueError("--project-dir and --project-contract must be supplied together")
        if args.share_project_files and args.project_dir is None:
            raise ValueError("--share-project-files requires --project-dir and --project-contract")
        if (args.prepare_only and args.project_dir is not None
                and args.artifacts_dir.resolve().is_relative_to(args.project_dir.resolve())):
            raise ValueError("choose --artifacts-dir outside the project for --prepare-only")
        installed_project = None
        archive_project = None
        if args.verify_installed_cache is not None:
            if args.project_dir is None:
                raise ValueError("--verify-installed-cache requires --project-dir and --project-contract")
            installed_project = (args.project_dir, args.verify_installed_cache)
        elif cache := locked.archive_option(args):
            if args.project_dir is None:
                raise ValueError("archive capture requires --project-dir and --project-contract")
            archive_project = (args.project_dir, *cache)
        else:
            locked.check_uncached_options(args.omit_dev, args.omit_optional, args.no_bin_links)
        prepared = None
        if args.prepared_project:
            if args.prepare_only:
                raise ValueError("use --prepared-project once, separately from --prepare-only")
            directory, pin = args.prepared_project
            if args.artifacts_dir.resolve().is_relative_to(Path(directory).resolve()):
                raise ValueError("choose --artifacts-dir outside the prepared project")
            corpus_value, prepared = load_prepared_project(Path(directory), pin)
        elif args.project_dir is not None:
            corpus_value = capture_project(args.project_dir, args.project_contract,
                                           include_installed=installed_project is not None,
                                           include_lock=archive_project is not None,
                                           share_project_files=args.share_project_files)
        elif args.corpus_dir is not None:
            corpus_value = load_corpus_directory(args.corpus_dir)
        else:
            corpus_value = load_corpus(args.corpus or DEFAULT_CORPUS)
        with cancellation_signals() as cancellation:
            report = run_corpus(
                corpus_value, executable(args.bin), None if args.prepare_only else executable(args.node),
                args.artifacts_dir, prepare_only=args.prepare_only, prepared=prepared,
                bun=executable(args.bun) if args.bun and not args.prepare_only else None,
                node_current=executable(args.node_current) if args.node_current and not args.prepare_only else None,
                policy=args.policy, selected=args.selected, jobs=args.jobs, wall_time_ms=args.wall_time_ms,
                frozen_module_symlinks=args.frozen_module_symlinks, compare_filesystem=args.compare_filesystem,
                require_native_receipt=args.require_native_receipt,
                frozen_modules=args.frozen_modules, frozen_module_graph_hash=args.frozen_module_graph_hash,
                verify_module_graph=args.verify_module_graph, verify_native_graph=args.verify_native_graph,
                verify_native_replay=args.verify_native_replay, verify_node_resolution=args.verify_node_resolution,
                verify_native_ledger=args.verify_native_ledger,
                scan_installed=args.scan_installed,
                refresh_npm_trust=args.refresh_npm_trust,
                audit_native_worker=args.audit_native_worker,
                output_scope_file=scope_file,
                grant_process_shape=args.grant_process_shape,
                grant_outputs=args.grant_output, stage_output_dirs=args.stage_output_dir,
                grant_output_roots=args.grant_output_root,
                max_output_bytes=args.max_output_bytes, cancellation=cancellation,
                installed_project=installed_project, archive_project=archive_project, omit_dev=args.omit_dev,
                expected_npm_tree_sha256=args.expect_npm_tree_sha256,
                expected_install_sha256=args.expect_install_sha256,
                omit_optional=args.omit_optional, no_bin_links=args.no_bin_links,
                expected_corpus_sha256=args.expect_corpus_sha256, expected_source=args.expect_source,
                expected_selection_sha256=args.expect_selection_sha256,
                expected_output_grants_sha256=args.expect_output_grants_sha256,
                expected_staged_output_dirs_sha256=args.expect_staged_output_dirs_sha256,
                baseline_report=args.baseline_report, reference_change=args.reference_change)
    except (OSError, ValueError, RecursionError, locked.Refusal) as error:
        schema = MATRIX_REPORT_SCHEMA if args.policy == "all" else REPORT_SCHEMA
        if args.prepare_only:
            schema = PREPARATION_SCHEMA
        detail = f"{error.code}: {error}" if isinstance(error, locked.Refusal) else str(error)
        print(json.dumps({"schema_version": schema, "verdict": "ERROR", "detail": detail}))
        return 2
    if args.prepare_only and report["verdict"] == "PREPARED":
        report["preparation_sha256"] = digest(encoded(report))
    print(json.dumps(report, sort_keys=True))
    expected = "PREPARED" if args.prepare_only else "PASS"
    return 0 if report["verdict"] == expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
