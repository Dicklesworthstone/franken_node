#!/usr/bin/env python3
"""Materialize a supported npm v2 or v3 lock offline for migration on a POSIX host.

The lock is supplied by the operator. SRI verifies compressed bytes against
that lock. No package manager, registry, build tool or guest script is invoked.
Use --cache-only to populate an external cache without installing. Retain
install_sha256 separately and pass --expect-install-sha256 at deployment.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import errno
import hashlib
import hmac
import json
import math
import os
import re
import signal
import stat
import sys
import tarfile
import tempfile
import time
import zlib
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path

if __package__:
    from . import dependency_inventory as inventory
else:
    import dependency_inventory as inventory


MAX_ARCHIVE = 16 << 20
MAX_EXPANDED = 64 << 20
MAX_INPUT = 128 << 20
MAX_TREE = 256 << 20
MAX_PATH_BYTES = 8 << 20
MAX_FILES = 50_000
MAX_PACKAGES = 2_000
MAX_DEPTH = 64
LOCK_NAMES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
              "yarn.lock", "bun.lock", "bun.lockb")
LIFECYCLE = frozenset(("preinstall", "install", "postinstall", "prepublish", "preprepare",
                       "prepare", "postprepare", "predependencies", "dependencies", "postdependencies"))
POLICY = {"network": "denied", "lifecycle_scripts": "denied", "native_addons": "denied"}
SCHEMA = "franken-node/install-locked-packages/v1"
VERSION_COMPONENT = re.compile(r"0|[1-9][0-9]{0,8}")
COMPARATOR = re.compile(r"(<=|>=|[<>=~^])?([0-9xX*.]*)")


class Refusal(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def require(condition, code, message):
    if not condition:
        raise Refusal(code, message)


def read_file(path, limit, *, dir_fd=None):
    before = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit,
            "invalid_file", f"{path.name} must be a bounded regular file")
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), "rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())

    def identity(s):
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

    current = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    require(len(raw) == before.st_size and identity(before) == identity(opened)
            == identity(after) == identity(current), "input_changed", f"{path.name} changed")
    return raw


def package_name(name):
    inventory._name(name)
    require(len(name) <= 214 and re.fullmatch(r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*", name)
            and name.split("/")[-1] != "node_modules", "unsupported_name", f"unsupported name {name!r}")
    return name


def placement(location):
    parts = inventory._path(location).split("/")
    require(len(parts) <= MAX_DEPTH and len(location) <= 2048,
            "limit", "installation path exceeds depth or length limit")
    i = 0
    while i < len(parts):
        require(parts[i] == "node_modules" and i + 1 < len(parts),
                "invalid_layout", f"invalid installation path {location}")
        parent = "/".join(parts[:i])
        end = i + (3 if parts[i + 1].startswith("@") else 2)
        name = package_name("/".join(parts[i + 1:end]))
        i = end
    return parent, name


def numeric(value, *, partial=False):
    """Lock entries require a triple. Only request operands can omit trailing components."""
    require(isinstance(value, str) and 1 <= len(value) <= 3 * 9 + 2,
            "unsupported_version", "expected one to three numeric components of at most nine digits")
    parts = value.split(".", 3)
    require(len(parts) == 3 or (partial and 1 <= len(parts) <= 3),
            "unsupported_version", f"expected a stable numeric version, got {value!r}")
    if partial:
        while parts and parts[-1] in ("x", "X", "*"):
            parts.pop()
    require(all(VERSION_COMPONENT.fullmatch(part) for part in parts),
            "unsupported_version", f"expected a stable numeric version, got {value!r}")
    return tuple(map(int, parts))


def matches_comparator(operator, operand, version):
    bound = numeric(operand, partial=True)
    # Compare only the specified components. For example, >1.2 excludes
    # every 1.2 patch and <=1.2 includes them all.
    actual = version[:len(bound)]
    if operator == "<":
        return actual < bound
    if operator == "<=":
        return actual <= bound
    if operator == ">":
        return actual > bound
    if operator == ">=":
        return actual >= bound
    if operator in ("~", "^"):
        # A caret fixes through the first nonzero component, or through
        # the last specified zero for ^0, ^0.0 and ^0.0.0.
        fixed = 2 if operator == "~" else next((i + 1 for i, n in enumerate(bound) if n), len(bound))
        return actual >= bound and actual[:fixed] == bound[:fixed]
    return actual == bound


def accepts(spec, version):
    """Match stable npm ranges without selecting a different package from the lock."""
    matched = False
    for branch in spec.split("||"):
        tokens = branch.split()
        require(tokens, "unsupported_version", f"empty alternative in {spec!r}")
        if len(tokens) == 3 and tokens[1] == "-":
            lower = matches_comparator(">=", tokens[0], version)
            upper = matches_comparator("<=", tokens[2], version)
            matched |= lower and upper
            continue
        terms = iter(tokens)
        satisfies = True
        for token in terms:
            match = COMPARATOR.fullmatch(token)
            require(match, "unsupported_version", f"unsupported version request {spec!r}")
            operator, operand = match.groups()
            # Validate every operand even after a failed test or a matching
            # alternative. Unsupported tags and protocols must still refuse.
            satisfies &= matches_comparator(operator, operand or next(terms, ""), version)
        matched |= satisfies
    return matched


def check_policy(doc, where):
    scripts = doc.get("scripts", {})
    require(isinstance(scripts, dict), "invalid_metadata", f"{where} has invalid scripts")
    hooks = sorted(LIFECYCLE.intersection(scripts))
    require(not hooks and not doc.get("hasInstallScript"), "lifecycle_denied",
            f"{where} declares lifecycle work {hooks}")
    require(not doc.get("gypfile") and not doc.get("binary"), "native_denied",
            f"{where} declares native build inputs")
    for key in ("link", "inBundle", "bundledDependencies", "bundleDependencies", "workspaces",
                "overrides", "os", "cpu", "libc", "hasShrinkwrap"):
        require(not doc.get(key), "unsupported_metadata", f"{where} uses {key}")


def declarations(doc, where):
    check_policy(doc, where)
    sections = ["dependencies", "optionalDependencies", "peerDependencies"]
    if where == "root":
        sections.append("devDependencies")
    result = {}
    for section in sections:
        values = doc.get(section, {})
        require(isinstance(values, dict), "invalid_metadata", f"invalid {where} {section}")
        for name, request in values.items():
            package_name(name)
            inventory._string(request, "dependency request")
        result[section] = values
    meta = doc.get("peerDependenciesMeta", {})
    require(isinstance(meta, dict), "invalid_metadata", f"invalid peer metadata in {where}")
    for name, flags in meta.items():
        package_name(name)
        # A package may annotate an optional peer without requesting a
        # version. Keep the metadata for lock comparison, never add an edge.
        require(isinstance(flags, dict) and set(flags) <= {"optional"}
                and isinstance(flags.get("optional", False), bool)
                and (name in result["peerDependencies"] or flags.get("optional") is True),
                "invalid_metadata", f"invalid peer metadata in {where}")
    result["peerDependenciesMeta"] = meta
    return result


def integrity(value, where):
    require(isinstance(value, str) and value.startswith("sha512-"),
            "unsupported_integrity", f"{where} requires one SHA-512 SRI value")
    try:
        digest = base64.b64decode(value[7:], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise Refusal("unsupported_integrity", f"malformed SRI for {where}") from exc
    require(len(digest) == 64 and base64.b64encode(digest).decode() == value[7:],
            "unsupported_integrity", f"noncanonical SRI for {where}")
    return digest.hex()


def lock_name(project):
    names = [name for name in LOCK_NAMES if os.path.lexists(project / name)]
    require(len(names) == 1 and names[0] in LOCK_NAMES[:2], "unsupported_lock",
            "expected one package-lock.json or npm-shrinkwrap.json and no competing lock")
    return names[0]


def capture(project):
    require(not os.path.lexists(project / "binding.gyp"), "native_denied", "root contains binding.gyp")
    filename = lock_name(project)
    return (filename, read_file(project / "package.json", inventory.MAX_MANIFEST_BYTES),
            read_file(project / filename, inventory.MAX_LOCK_BYTES))


def optional_request(spec, section, name):
    return section == "optionalDependencies" or (
        section == "peerDependencies" and spec["peerDependenciesMeta"].get(name, {}).get("optional", False))


def reachable(outgoing, checkpoint):
    pending = [""]
    reached = {""}
    while pending:
        checkpoint()
        for target in outgoing.get(pending.pop(), ()):
            if target not in reached:
                reached.add(target)
                pending.append(target)
    return reached


def placement_sets(packages, requests, routes, checkpoint):
    """Derive all three reduced trees from the validated routes, never from flags alone."""
    runtime_edges = {}
    required_edges = {}
    required_runtime_edges = {}
    for route in routes:
        source, target = route["from"], route["to"]
        if target is None:
            continue
        development = route["section"] == "devDependencies"
        if not development:
            runtime_edges.setdefault(source, []).append(target)
        if not optional_request(requests[source], route["section"], route["name"]):
            required_edges.setdefault(source, []).append(target)
            if not development:
                required_runtime_edges.setdefault(source, []).append(target)
    runtime = reachable(runtime_edges, checkpoint)
    required = reachable(required_edges, checkpoint)
    required_runtime = reachable(required_runtime_edges, checkpoint)
    # A dev tool's optional child can have both dev and optional set. In
    # contrast, devOptional means required by a tool and reachable at
    # runtime, but every runtime path crosses at least one optional edge.
    for path, record in packages.items():
        if not path:
            continue
        dev_optional = path in runtime and path in required and path not in required_runtime
        for flag, expected in (("dev", path not in runtime), ("optional", path not in required),
                               ("devOptional", dev_optional)):
            require(record.get(flag, False) == expected,
                    "dev_conflict", f"{path} {flag} flag disagrees with the locked routes")
    return runtime, required, required_runtime


def check_v2_projection(lock, locations, requests, checkpoint):
    """Cross-check npm's nested v1 view without using it to resolve any edge."""
    roots = lock.get("dependencies", {})
    require(isinstance(roots, dict) and (not locations or roots) and lock.get("requires") is True,
            "unsupported_lock", "npm v2 needs requires=true and a complete legacy dependencies tree")
    flags = ("dev", "optional", "devOptional", "peer")
    fields = {"version", "resolved", "integrity", "requires", "dependencies", *flags}
    remaining = set(locations)
    pending = [("", roots)]
    while pending:
        parent, children = pending.pop()
        for alias, legacy in children.items():
            checkpoint()
            path = parent + "node_modules/" + package_name(alias)
            require(path in remaining and isinstance(legacy, dict),
                    "lock_conflict", f"unexpected npm v2 dependency at {path}")
            remaining.remove(path)
            require(legacy.keys() <= fields, "unsupported_metadata",
                    f"unsupported npm v2 legacy metadata at {path}")
            record = lock["packages"][path]
            name, version = locations[path]["name"], record["version"]
            if name != alias:
                version = f"npm:{name}@{version}"
            for entry in (record, legacy):
                if "resolved" in entry:
                    inventory._string(entry["resolved"], "resolved archive location")
            require(legacy.get("version") == version and legacy.get("integrity") == record["integrity"]
                    and legacy.get("resolved") == record.get("resolved")
                    and all(inventory._bool(legacy, key) == inventory._bool(record, key) for key in flags),
                    "lock_conflict", f"npm v2 package identity or flags disagree at {path}")
            # The legacy format omits peers. Optional requests take precedence
            # over ordinary requests, including when a target is absent.
            spec = requests[path]
            expected = spec["dependencies"] | spec["optionalDependencies"]
            require(legacy.get("requires", {}) == expected,
                    "lock_conflict", f"npm v2 requests disagree at {path}")
            nested = legacy.get("dependencies", {})
            require(isinstance(nested, dict), "lock_conflict", f"invalid npm v2 children at {path}")
            if nested:
                pending.append((path + "/", nested))
    require(not remaining, "lock_conflict", f"missing npm v2 dependencies at {sorted(remaining)[:3]}")


def bin_commands(record, name, where):
    """Compare explicit package-relative targets without creating any command links."""
    directories = record.get("directories", {})
    require(not (isinstance(directories, dict) and "bin" in directories),
            "unsupported_metadata", f"{where} uses directories.bin")
    commands = record.get("bin", {})
    if isinstance(commands, str):
        # npm uses the unscoped package name, even for an aliased placement.
        commands = {name.rsplit("/", 1)[-1]: commands}
    require(isinstance(commands, dict), "invalid_metadata", f"invalid bin declaration at {where}")
    result = {}
    for command, path in commands.items():
        require(re.fullmatch(r"[a-zA-Z0-9_~][a-zA-Z0-9._~-]{0,254}", command)
                and isinstance(path, str), "invalid_metadata", f"invalid bin entry at {where}")
        result[command] = inventory._path(path.removeprefix("./"))
    return result


def plan(inputs, checkpoint, *, omit_dev=False, omit_optional=False, no_bin_links=False):
    filename, manifest_raw, lock_raw = inputs
    manifest = inventory.parse_metadata_object(manifest_raw, "package.json")
    lock = inventory.parse_metadata_object(lock_raw, filename)
    manager = manifest.get("packageManager", "npm")
    require(isinstance(manager, str) and manager.split("@", 1)[0] == "npm",
            "unsupported_lock", "application declares a different package manager")
    packages = lock.get("packages")
    require(type(lock.get("lockfileVersion")) is int and lock["lockfileVersion"] in (2, 3)
            and isinstance(packages, dict) and isinstance(packages.get(""), dict),
            "unsupported_lock", "expected npm lockfileVersion 2 or 3 with a root package")
    require(len(packages) <= MAX_PACKAGES + 1, "limit", "package budget exceeded")
    root = packages[""]
    requests = {"": declarations(root, "root")}
    require(all(record.get(key, manifest.get(key)) == manifest.get(key)
                for record in (lock, root) for key in ("name", "version"))
            and declarations(manifest, "root") == requests[""],
            "manifest_drift", "application identity or dependency requests differ from lock")
    locations = {}
    for path, record in sorted(packages.items()):
        checkpoint()
        if not path:
            continue
        parent, name = placement(path)
        require(parent in packages and isinstance(record, dict), "invalid_layout", path)
        for flag in ("hasInstallScript", "link", "dev", "optional", "devOptional", "inBundle"):
            inventory._bool(record, flag)
        actual = package_name(record.get("name", name))
        try:
            numeric(record.get("version"))
        except Refusal as exc:
            raise Refusal(exc.code, f"{path} has an invalid locked version: {exc}") from exc
        requests[path] = declarations(record, path)
        locations[path] = {
            "path": path, "name": actual, "version": record["version"],
            "sha512": integrity(record.get("integrity"), path),
        }

    routes = resolve_routes(locations, requests, checkpoint)
    if lock["lockfileVersion"] == 2:
        check_v2_projection(lock, locations, requests, checkpoint)
    omitted = {}
    if omit_dev or omit_optional:
        runtime, required, required_runtime = placement_sets(packages, requests, routes, checkpoint)
        if omit_dev:
            omitted["omitted_dev"] = sorted(locations.keys() - runtime)
            locations = {path: package for path, package in locations.items() if path in runtime}
        if omit_optional:
            # A devOptional package survives either selection by itself. Only
            # paths with neither kind of edge survive the combined selection.
            keep = required_runtime if omit_dev else required
            omitted["omitted_optional"] = sorted(locations.keys() - keep)
            locations = {path: package for path, package in locations.items() if path in keep}
        # Removing a nested optional placement can expose a hoisted version.
        # Recheck the version and identity of the actual nearest package.
        routes = resolve_routes(locations, requests, checkpoint, omit_dev=omit_dev)
    # Commands on omitted packages have no effect on the tree.
    # Reconcile the remaining declarations with the archives in assemble().
    command_count = 0
    for path, target in locations.items():
        if no_bin_links:
            commands = bin_commands(packages[path], target["name"], path)
            command_count += len(commands)
            require(command_count <= MAX_FILES, "limit", "bin declaration budget exceeded")
            if commands:
                target["bin"] = commands
        else:
            require(not packages[path].get("bin"), "unsupported_metadata",
                    f"{path} requires bin links (use --no-bin-links for a library-only installation)")
    return locations, lock, routes, omitted


def resolve_routes(locations, requests, checkpoint, *, omit_dev=False):
    # Follow the same nearest placement search used by the migration scanner.
    # Peers must come from the parent environment, never a private shadow.
    pending = [""]
    reached = {""}
    routes = []
    while pending:
        checkpoint()
        path = pending.pop()
        spec = requests[path]
        for section in inventory.SECTIONS:
            if omit_dev and section == "devDependencies":
                continue
            for name, request in sorted(spec.get(section, {}).items()):
                if section == "dependencies" and name in spec["optionalDependencies"]:
                    continue
                require(len(routes) < inventory.MAX_DEPENDENCY_EDGES, "limit", "edge budget exceeded")
                peer = section == "peerDependencies"
                optional = optional_request(spec, section, name)
                target = inventory._locked_from_workspace(path, name, locations)
                actual, constraint = inventory._alias(name, request)
                package_name(actual)
                try:
                    matches = accepts(constraint, numeric(target["version"]) if target else (0, 0, 0))
                except Refusal as exc:
                    raise Refusal(exc.code, f"{path or 'root'} requests {name}@{request}: {exc}") from exc
                if target is None:
                    require(optional, "missing_dependency", f"{path or 'root'} requires {name}")
                else:
                    dest = target["path"]
                    require(not (peer and path and (dest == path or dest.startswith(path + "/"))),
                            "peer_conflict", f"{path} has a private copy of peer {name}")
                    require(target["name"] == actual and matches, "version_conflict",
                            f"{path or 'root'} requests {name}@{request}, found {dest}@{target['version']}")
                    if dest not in reached:
                        reached.add(dest)
                        pending.append(dest)
                routes.append({"from": path, "section": section, "name": name,
                               "to": target["path"] if target else None})
    extra = sorted(locations.keys() - reached)
    require(not extra, "unreachable_package", f"unreachable lock entries {extra[:3]}")
    return routes


def archive_files(raw, label, checkpoint):
    """Decode one bounded gzip stream. Only read ordinary tar headers and file bytes."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        contents = decoder.decompress(raw, MAX_EXPANDED + 1)
    except zlib.error as exc:
        raise Refusal("invalid_archive", f"{label} is not valid gzip") from exc
    require(len(contents) <= MAX_EXPANDED and decoder.eof and not decoder.unused_data
            and len(contents) % 512 == 0, "invalid_archive",
            f"{label} exceeds limits or contains trailing or incomplete data")
    offset = 0
    paths = set()
    files = {}
    while offset + 512 <= len(contents):
        checkpoint()
        block = contents[offset:offset + 512]
        if not any(block):
            require(len(contents) - offset >= 1024 and not any(memoryview(contents)[offset:]),
                    "invalid_archive", f"{label} has an invalid tar terminator")
            return files, len(contents)
        try:
            member = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
        except (tarfile.TarError, UnicodeError, ValueError) as exc:
            raise Refusal("invalid_archive", f"{label} has an invalid tar header") from exc
        offset += 512
        require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                and 0 <= member.size <= len(contents) - offset
                and not (member.isdir() and member.size),
                "unsupported_member", f"{label} requires ordinary files and directories")
        parts = inventory._path(member.name).split("/")
        require(parts[0] == "package" and (len(parts) > 1 or member.isdir())
                and len(parts) <= MAX_DEPTH and all(len(p.encode()) <= 255 for p in parts)
                and not {"node_modules", ".git", ".beads", ".franken-node"}.intersection(
                    p.casefold() for p in parts), "invalid_layout", f"unsupported path in {label}")
        require(member.name not in paths and len(paths) < MAX_FILES,
                "invalid_layout", f"duplicate or excessive members in {label}")
        paths.add(member.name)
        if not member.isdir():
            path = "/".join(parts[1:])
            require(not path.lower().endswith(".node") and parts[-1].lower() != "binding.gyp",
                    "native_denied", f"native addon input in {label}")
            require(path != "npm-shrinkwrap.json", "unsupported_lock", f"nested lock in {label}")
            files[path] = contents[offset:offset + member.size]
        offset += ((member.size + 511) // 512) * 512
    raise Refusal("invalid_archive", f"{label} has no tar terminator")


@contextmanager
def open_directory(path, parent_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def read_npm_archive(root, digest, limit, location):
    """Read one cacache content-v2 object by the lock digest, never by URL or index."""
    try:
        with ExitStack() as stack:
            fd = None
            for part in (root, "_cacache", "content-v2", "sha512", digest[:2], digest[2:4]):
                fd = stack.enter_context(open_directory(part, fd))
            return read_file(Path(digest[4:]), limit, dir_fd=fd)
    except FileNotFoundError as exc:
        raise Refusal("cache_miss", f"missing npm cache object {digest} for {location}") from exc
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR, errno.ELOOP):
            raise Refusal("invalid_layout", f"expected real npm cache directories for {location}") from exc
        raise


def assemble(locations, packages, cache, archives, checkpoint, *, npm_cache=None, no_bin_links=False,
             tree_budget=None):
    expected = {value["sha512"] for value in locations.values()}
    supplied = {}
    remaining = MAX_INPUT
    require(len(archives) <= len(expected), "unexpected_archive", "too many supplied archives")
    for path in archives:
        checkpoint()
        raw = read_file(path, min(MAX_ARCHIVE, remaining))
        digest = hashlib.sha512(raw).hexdigest()
        require(digest in expected and digest not in supplied, "integrity_mismatch",
                f"{path.name} is duplicated or does not match any locked SHA-512")
        supplied[digest] = (raw, "archive")
        remaining -= len(raw)

    tree = {}
    decoded = {}
    seen = set()
    expanded = installed = MAX_TREE
    file_limit = MAX_FILES
    if tree_budget is not None:
        # A consumer such as the project runner may have less room than
        # the installer. Stop at the first package that exceeds its budget.
        file_limit = min(file_limit, tree_budget[0])
        installed = min(installed, tree_budget[1])
    path_budget = MAX_PATH_BYTES
    for path, target in locations.items():
        checkpoint()
        digest = target["sha512"]
        if digest not in decoded:
            if digest in supplied:
                raw, _ = supplied[digest]
            else:
                cached = cache / f"{digest}.tgz" if cache is not None else None
                limit = min(MAX_ARCHIVE, remaining)
                if cached is not None and os.path.lexists(cached):
                    raw = read_file(cached, limit)
                elif npm_cache is not None:
                    raw = read_npm_archive(npm_cache, digest, limit, path)
                    if cache is not None:
                        supplied[digest] = (raw, "npm_cache")
                else:
                    raise Refusal("cache_miss", f"missing {digest}.tgz for {path}")
                remaining -= len(raw)
                require(hashlib.sha512(raw).hexdigest() == digest, "integrity_mismatch",
                        f"cached archive for {path} does not match lock")
            files, size = archive_files(raw, path, checkpoint)
            expanded -= size
            require(expanded >= 0, "limit", "aggregate decompression budget exceeded")
            decoded[digest] = files
        files = decoded[digest]
        metadata = files.get("package.json")
        require(metadata is not None and len(metadata) <= inventory.MAX_MANIFEST_BYTES,
                "invalid_archive", f"{path} lacks bounded package.json")
        manifest = inventory.parse_metadata_object(metadata, path)
        if not no_bin_links:
            require(not manifest.get("bin"), "unsupported_metadata", f"{path} requires bin links")
        require(manifest.get("name") == target["name"] and manifest.get("version") == target["version"]
                and declarations(manifest, path) == declarations(packages[path], path),
                "archive_drift", f"identity or dependency declarations differ from lock at {path}")
        if no_bin_links:
            commands = bin_commands(manifest, target["name"], path)
            require(commands == target.get("bin", {}), "archive_drift",
                    f"bin declarations differ from lock at {path}")
            require(all(command_path in files for command_path in commands.values()),
                    "invalid_archive", f"missing bin target at {path}")
        for name, data in files.items():
            checkpoint()
            full = path.removeprefix("node_modules/") + "/" + name
            installed -= len(data)
            path_budget -= len(full.encode())
            require(installed >= 0 and path_budget >= 0 and len(tree) < file_limit and full.count("/") < MAX_DEPTH
                    and len(full.encode()) <= 3072, "limit", "expanded tree budget exceeded")
            require(full.casefold() not in seen, "invalid_layout", f"duplicate path {full}")
            seen.add(full.casefold())
            tree[full] = data
    directories = set()
    for path in tree:
        checkpoint()
        for parent in Path(path).parents:
            if parent == Path(".") or str(parent) in directories:
                break
            folded = str(parent).casefold()
            require(folded not in seen, "invalid_layout", f"file and directory collision at {parent}")
            path_budget -= len(str(parent).encode())
            require(len(directories) < MAX_FILES and path_budget >= 0, "limit", "directory budget exceeded")
            seen.add(folded)
            directories.add(str(parent))
    return tree, directories, supplied


def tree_digest(tree, checkpoint=None):
    digest = hashlib.sha256(b"franken-node/npm-install-tree/v1\0")
    for path, data in sorted(tree.items()):
        if checkpoint is not None:
            checkpoint()
        raw = path.encode()
        digest.update(len(raw).to_bytes(4, "big"))
        digest.update(raw)
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def verify_tree(root, tree, directories, checkpoint, *, require_nonexecutable=False):
    """Require the exact tree on repeat, including absence of extra files and links."""
    remaining = set(tree) | directories

    def visit(path, parent_fd, prefix):
        info = os.stat(path, dir_fd=parent_fd, follow_symlinks=False)
        require(stat.S_ISDIR(info.st_mode), "tree_conflict", f"{path.name} must be a real directory")
        with open_directory(path, parent_fd) as fd:
            with os.scandir(fd) as entries:
                for entry in entries:
                    checkpoint()
                    name = prefix + entry.name
                    require(name in remaining, "tree_conflict", f"unexpected installed path {name}")
                    remaining.remove(name)
                    if name in directories:
                        visit(Path(entry.name), fd, name + "/")
                    else:
                        item = entry.stat(follow_symlinks=False)
                        require(stat.S_ISREG(item.st_mode) and item.st_nlink == 1
                                and not (require_nonexecutable and item.st_mode & 0o111)
                                and item.st_size == len(tree[name])
                                and read_file(Path(entry.name), item.st_size, dir_fd=fd) == tree[name],
                                "tree_conflict", f"installed file differs at {name}")
            after = os.stat(path, dir_fd=parent_fd, follow_symlinks=False)
            require(os.path.samestat(info, os.fstat(fd)) and os.path.samestat(info, after)
                    and info.st_ctime_ns == after.st_ctime_ns,
                    "input_changed", f"directory changed under {prefix}")

    visit(root, None, "")
    if remaining:
        raise Refusal("tree_conflict", f"missing installed files {sorted(remaining)[:3]}")


@contextmanager
def locked_directory(path, *, read_only=False):
    import fcntl
    with open_directory(path) as fd:
        try:
            mode = fcntl.LOCK_SH if read_only else fcntl.LOCK_EX
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refusal("busy", f"conflicting package operation on {path.name}") from exc
        yield fd


def store_archives(cache, supplied, checkpoint):
    imported = npm_imported = 0
    for digest, (raw, source) in supplied.items():
        checkpoint()
        final = cache / f"{digest}.tgz"
        if os.path.lexists(final):
            require(read_file(final, MAX_ARCHIVE) == raw, "integrity_mismatch",
                    f"existing cache entry differs at {final.name}")
            continue
        fd, temp = tempfile.mkstemp(dir=cache, prefix=".incoming-")
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(temp, final)
        imported += 1
        if source == "npm_cache":
            npm_imported += 1
    return imported, npm_imported


def project_and_cache(project, cache):
    require(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "unsupported_host",
            "requires a POSIX host with no-follow file opens")
    require(not project.is_symlink() and not cache.is_symlink(), "invalid_layout",
            "project and cache roots cannot be symlinks")
    project = project.resolve(strict=True)
    cache = cache.resolve()
    require(not cache.is_relative_to(project) and not project.is_relative_to(cache),
            "invalid_layout", "choose a cache outside the project")
    return project, cache


def tree_report(inputs, locations, lock, routes, omitted, tree, no_bin_links, checkpoint):
    report = {
        "lock": inputs[0], "lockfile_version": lock["lockfileVersion"],
        "manifest_sha256": hashlib.sha256(inputs[1]).hexdigest(),
        "lock_sha256": hashlib.sha256(inputs[2]).hexdigest(), "tree_sha256": tree_digest(tree, checkpoint),
        "packages": list(locations.values()), "routes": routes,
        "file_count": len(tree), **omitted,
    }
    if no_bin_links:
        report["no_bin_links"] = True
        report["omitted_bin_link_count"] = sum(len(pkg.get("bin", {})) for pkg in locations.values())
    # A byte-identical tree can have a different lock, application manifest
    # or omission policy. Leave paths to the project and cache out of the pin.
    selection = {key: report[key] for key in ("manifest_sha256", "lock", "lock_sha256", "tree_sha256")}
    selection.update(omit_dev="omitted_dev" in omitted, omit_optional="omitted_optional" in omitted,
                     no_bin_links=no_bin_links)
    canonical = json.dumps(selection, sort_keys=True, separators=(",", ":")).encode("ascii")
    report["install_sha256"] = hashlib.sha256(b"franken-node/npm-install/v1\0" + canonical).hexdigest()
    return report


def check_install_pin(report, expected):
    if expected is None:
        return
    require(isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{64}", expected), "invalid_option",
            "--expect-install-sha256 requires 64 lowercase hex digits")
    require(report is not None, "invalid_option", "--expect-install-sha256 requires a verified npm cache selection")
    require(hmac.compare_digest(report["install_sha256"], expected), "install_mismatch",
            "manifest, lock, selection flags or installed bytes differ from the reviewed install_sha256")


def read_cached_tree(project, cache, checkpoint, *, source, omit_dev=False, omit_optional=False,
                     no_bin_links=False, tree_budget=None, verify_installed=False):
    """Resolve one archive source and optionally compare its bytes to the installation."""
    project, cache = project_and_cache(project, cache)
    require(source in ("installer", "npm"), "invalid_option", "unknown archive source")
    require(not verify_installed or source == "installer", "invalid_option",
            "--verify-only only reads the installer cache")
    checkpoint()
    with locked_directory(project, read_only=True):
        inputs = capture(project)
        locations, lock, routes, omitted = plan(inputs, checkpoint, omit_dev=omit_dev, omit_optional=omit_optional,
                                               no_bin_links=no_bin_links)
        require(not locations or cache.is_dir(), "cache_miss", "offline cache directory missing")
        # npm content objects are read through no-follow descriptors. Do not
        # lock npm's directory or consult a neighboring installer cache.
        with locked_directory(cache, read_only=True) if locations and source == "installer" else nullcontext():
            tree, directories, _ = assemble(
                locations, lock["packages"], cache if source == "installer" else None,
                (), checkpoint, npm_cache=cache if source == "npm" else None,
                no_bin_links=no_bin_links, tree_budget=tree_budget)
            # Hash under the same locks, before the final live input checks.
            # Even a read-only request may be interrupted during this work.
            report = tree_report(inputs, locations, lock, routes, omitted, tree, no_bin_links, checkpoint)
            checkpoint()
            if verify_installed:
                destination = project / "node_modules"
                require(os.path.lexists(destination), "missing_tree", "node_modules is absent")
                verify_tree(destination, tree, directories, checkpoint, require_nonexecutable=no_bin_links)
            checkpoint()
            require(capture(project) == inputs, "input_changed", "project changed during cache assembly")
            checkpoint()
        return tree, report


def install(project, cache, archives, checkpoint, *, verify_only=False, cache_only=False, npm_cache=None,
            omit_dev=False, omit_optional=False, no_bin_links=False, expected_install_sha256=None):
    if verify_only:
        require(not cache_only, "invalid_option", "--verify-only and --cache-only are mutually exclusive")
        require(not archives and npm_cache is None, "invalid_option", "--verify-only only reads the installer cache")
        _, report = read_cached_tree(project, cache, checkpoint, source="installer", verify_installed=True,
                                     omit_dev=omit_dev, omit_optional=omit_optional, no_bin_links=no_bin_links)
        check_install_pin(report, expected_install_sha256)
        checkpoint()
        return {**report, "cache_imports": 0, "npm_cache_imports": 0, "outcome": "verified_existing"}
    project, cache = project_and_cache(project, cache)
    checkpoint()
    if npm_cache is not None:
        require(not npm_cache.is_symlink(), "invalid_layout", "npm cache root cannot be a symlink")
        npm_cache = npm_cache.resolve()
        for root in (project, cache):
            require(not root.is_relative_to(npm_cache) and not npm_cache.is_relative_to(root),
                    "invalid_layout", "keep the npm cache separate from the project and installer cache")
    with locked_directory(project, read_only=cache_only):
        inputs = capture(project)
        locations, lock, routes, omitted = plan(inputs, checkpoint, omit_dev=omit_dev, omit_optional=omit_optional,
                                               no_bin_links=no_bin_links)
        if (archives or npm_cache is not None) and locations:
            cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not locations or cache.is_dir(), "cache_miss", "offline cache directory missing")
        with locked_directory(cache) if locations else nullcontext():
            tree, directories, supplied = assemble(locations, lock["packages"], cache, archives, checkpoint,
                                                   npm_cache=npm_cache, no_bin_links=no_bin_links)
            report = tree_report(inputs, locations, lock, routes, omitted, tree, no_bin_links, checkpoint)
            checkpoint()
            check_install_pin(report, expected_install_sha256)
            destination = project / "node_modules"
            present = not cache_only and os.path.lexists(destination)
            if present:
                verify_tree(destination, tree, directories, checkpoint, require_nonexecutable=no_bin_links)
            require(capture(project) == inputs, "input_changed", "project changed before cache import")
            imported, npm_imported = store_archives(cache, supplied, checkpoint)
            report.update(cache_imports=imported, npm_cache_imports=npm_imported)
            if cache_only:
                checkpoint()
                require(capture(project) == inputs, "input_changed", "project changed during cache import")
                checkpoint()
                return {**report, "outcome": "cache_ready"}
            if not present:
                checkpoint()
                # Stage beside node_modules. A complete cache can be read-only,
                # and equal device IDs do not imply rename across bind mounts.
                stage = Path(tempfile.mkdtemp(prefix=".franken-install-", dir=project))
                for directory in sorted(directories):
                    checkpoint()
                    (stage / directory).mkdir(mode=0o700)
                for name, data in sorted(tree.items()):
                    checkpoint()
                    with (stage / name).open("xb") as stream:
                        stream.write(data)
                verify_tree(stage, tree, directories, checkpoint, require_nonexecutable=no_bin_links)
            require(capture(project) == inputs, "input_changed", "project changed before publication")
            checkpoint()
            if not present:
                require(not os.path.lexists(destination), "tree_conflict", "node_modules appeared")
                os.rename(stage, destination)
            return {**report, "outcome": "verified_existing" if present else "installed"}


def verification_summary(report, *, scope):
    """Keep verified selection and byte identities without exporting dependency paths."""
    summary = {"status": "verified", "scope": scope, "package_count": len(report["packages"]),
               **{key: report[key] for key in ("lock", "lockfile_version", "manifest_sha256",
                                              "lock_sha256", "tree_sha256", "install_sha256", "file_count")}}
    if "omitted_dev" in report:
        summary.update(omit_dev=True, omitted_dev_count=len(report["omitted_dev"]))
    if "omitted_optional" in report:
        summary.update(omit_optional=True, omitted_optional_count=len(report["omitted_optional"]))
    if report.get("no_bin_links"):
        summary.update(no_bin_links=True, omitted_bin_link_count=report["omitted_bin_link_count"])
    return summary


class StoreOnce(argparse.Action):
    """Keep the first value so each CLI can reject ambiguity in its own output format."""

    def __call__(self, parser, namespace, values, option_string=None):
        seen = vars(namespace).setdefault("_seen_options", set())
        if self.dest in seen:
            namespace.duplicate_option = option_string
            return
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


def reject_duplicate_options(args):
    if hasattr(args, "duplicate_option"):
        raise Refusal("invalid_option", f"supply {args.duplicate_option} only once")


def add_install_pin(parser):
    parser.add_argument("--expect-install-sha256", action=StoreOnce, metavar="HEX",
                        help="require the reviewed npm manifest, lock, selection flags and tree digest")


def add_cache_options(parser):
    """Keep offline source selection identical in the scanner and project runner."""
    add_install_pin(parser)
    cache = parser.add_mutually_exclusive_group()
    cache.add_argument("--verify-installed-cache", action=StoreOnce, type=Path, metavar="DIR",
                       help="verify the complete installed npm tree against the installer archive cache")
    cache.add_argument("--from-locked-cache", action=StoreOnce, type=Path, metavar="DIR",
                       help="read locked packages from the installer archive cache, ignoring local node_modules")
    cache.add_argument("--from-npm-cache", action=StoreOnce, type=Path, metavar="DIR",
                       help="read locked packages from npm's content-v2 cache, ignoring local node_modules")
    parser.add_argument("--omit-dev", action="store_true",
                        help="use the installer's production dependency selection")
    parser.add_argument("--omit-optional", action="store_true",
                        help="omit optional-only dependencies with the installer's selection rules")
    parser.add_argument("--no-bin-links", action="store_true",
                        help="use the installer's library-only mode without command links")


def archive_option(args):
    if args.from_locked_cache is not None:
        return args.from_locked_cache, "installer"
    if args.from_npm_cache is not None:
        return args.from_npm_cache, "npm"
    return None


def check_uncached_options(omit_dev, omit_optional, no_bin_links):
    for enabled, flag in ((omit_dev, "--omit-dev"), (omit_optional, "--omit-optional"),
                          (no_bin_links, "--no-bin-links")):
        if enabled:
            raise inventory.InventoryError(
                f"{flag} requires --verify-installed-cache, --from-locked-cache or --from-npm-cache")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("project", type=Path)
    parser.add_argument("--cache", action=StoreOnce, required=True, type=Path, help="external offline SHA-512 archive cache")
    parser.add_argument("--archive", type=Path, action="append", default=[],
                        help="local .tgz matching one lock integrity value, repeatable")
    parser.add_argument("--npm-cache", action=StoreOnce, type=Path, metavar="DIR",
                        help="read missing SHA-512 archives from DIR/_cacache (content-v2), offline")
    parser.add_argument("--timeout", action=StoreOnce, type=float, default=120, help="time budget in seconds")
    parser.add_argument("--verify-only", action="store_true", help="require an exact existing tree and cache")
    parser.add_argument("--cache-only", action="store_true",
                        help="validate and populate the installer cache without inspecting or publishing node_modules")
    add_install_pin(parser)
    parser.add_argument("--omit-dev", action="store_true",
                        help="install or verify only placements reachable without root devDependencies")
    parser.add_argument("--omit-optional", action="store_true",
                        help="install or verify only placements reachable without optional dependencies or optional peers")
    parser.add_argument("--no-bin-links", action="store_true",
                        help="verify declared command files as ordinary library data without creating .bin links")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    stopped = False

    def cancel(*_):
        nonlocal stopped
        stopped = True

    def checkpoint():
        require(not stopped, "cancelled", "installation cancelled before publication")
        require(time.monotonic() < deadline, "deadline", "installation deadline exceeded")

    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    deadline = time.monotonic() + args.timeout
    report = {"schema_version": SCHEMA, "policy": POLICY, "ok": False}
    try:
        reject_duplicate_options(args)
        require(math.isfinite(args.timeout) and args.timeout >= 0, "invalid_deadline",
                "timeout must be finite and nonnegative")
        report.update(install(args.project, args.cache, args.archive, checkpoint,
                              verify_only=args.verify_only, cache_only=args.cache_only, npm_cache=args.npm_cache,
                              expected_install_sha256=args.expect_install_sha256, omit_dev=args.omit_dev,
                              omit_optional=args.omit_optional, no_bin_links=args.no_bin_links))
        report["ok"] = True
    except Refusal as exc:
        report.update(code=exc.code, error=str(exc))
    except (ValueError, RecursionError, OverflowError) as exc:
        report.update(code="invalid_metadata", error=str(exc))
    except OSError as exc:
        report.update(code="io_error", error=str(exc))
    if args.json:
        print(json.dumps(report, sort_keys=True))
    elif report["ok"]:
        print(f"{report['outcome']} {len(report['packages'])} packages, "
              f"{report['file_count']} files, tree SHA-256 {report['tree_sha256']}")
        print(f"Verified {report['lock']} (npm lockfile v{report['lockfile_version']})")
        print(f"Install SHA-256 {report['install_sha256']}")
        if args.cache_only:
            print("Cache ready. No node_modules installation was inspected or published.")
        if args.npm_cache is not None:
            print(f"Imported {report['npm_cache_imports']} archives from the npm cache")
        if args.omit_dev:
            count = len(report["omitted_dev"])
            print(f"Omitted {count} development-only placement{'s' if count != 1 else ''}")
        if args.omit_optional:
            count = len(report["omitted_optional"])
            print(f"Omitted {count} optional placement{'s' if count != 1 else ''}")
        if args.no_bin_links:
            count = report["omitted_bin_link_count"]
            print(f"Library-only installation without bin links ({count} command{'s' if count != 1 else ''})")
    else:
        print(f"{report['code']} — {report['error']}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
