"""Bounded, no-follow observations of final project filesystem changes on POSIX."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import time
from typing import Any, Callable


MAX_ENTRIES = 4096
MAX_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 64
MAX_PATH_BYTES = 4096
EXCLUSIONS = ["**/.git", ".franken-node"]


def _version(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def snapshot(workspace: Path, wall_time_ms: int, cancelled: Callable[[], bool]) -> dict[str, dict]:
    state: dict[str, dict] = {}
    remaining = MAX_BYTES
    deadline = time.monotonic() + wall_time_ms / 1000
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def check_time() -> None:
        if cancelled() or time.monotonic() >= deadline:
            raise ValueError("filesystem observation cancelled or timed out")

    def observe(parent: int, name: str, path: str, depth: int) -> None:
        nonlocal remaining
        check_time()
        if len(state) >= MAX_ENTRIES or depth > MAX_DEPTH or len(os.fsencode(path)) > MAX_PATH_BYTES:
            raise ValueError("filesystem observation exceeds entry, depth or path limit")
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        version = _version(info)
        entry = state[path] = {"mode": stat.S_IMODE(info.st_mode)}
        if stat.S_ISDIR(info.st_mode):
            entry["kind"] = "directory"
            fd = os.open(name, directory_flags, dir_fd=parent)
            try:
                if _version(os.fstat(fd)) != version:
                    raise ValueError(f"directory changed before observation: {path}")
                with os.scandir(fd) as children:
                    for child in children:
                        check_time()
                        if child.name == ".git" or (path == "." and child.name == ".franken-node"):
                            continue
                        child_path = child.name if path == "." else f"{path}/{child.name}"
                        observe(fd, child.name, child_path, depth + 1)
                if _version(os.fstat(fd)) != version:
                    raise ValueError(f"directory changed during observation: {path}")
            finally:
                os.close(fd)
        elif stat.S_ISREG(info.st_mode):
            if info.st_size > remaining:
                raise ValueError("filesystem observation exceeds byte limit")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as source:
                if _version(os.fstat(fd)) != version:
                    raise ValueError(f"file changed before observation: {path}")
                digest = hashlib.sha256()
                length = 0
                while length <= info.st_size:
                    check_time()
                    block = source.read(min(65536, info.st_size + 1 - length))
                    if not block:
                        break
                    length += len(block)
                    digest.update(block)
                if length != info.st_size or _version(os.fstat(fd)) != version:
                    raise ValueError(f"file changed during observation: {path}")
            remaining -= length
            entry.update(kind="file", bytes=length, sha256=digest.hexdigest())
        elif stat.S_ISLNK(info.st_mode):
            target = os.fsencode(os.readlink(name, dir_fd=parent))
            remaining -= len(target)
            if remaining < 0:
                raise ValueError("filesystem observation exceeds byte limit")
            entry.update(kind="symlink", bytes=len(target), sha256=hashlib.sha256(target).hexdigest())
        else:
            raise ValueError(f"unsupported filesystem entry: {path}")
        if _version(os.stat(name, dir_fd=parent, follow_symlinks=False)) != version:
            raise ValueError(f"entry changed during observation: {path}")

    # Keep the parent open so a replaced project root cannot redirect the walk.
    parent = os.open(workspace.parent, directory_flags)
    try:
        initial = os.stat(workspace.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(initial.st_mode):
            raise ValueError("project root is not a directory")
        observe(parent, workspace.name, ".", 0)
        if _version(os.stat(workspace.name, dir_fd=parent, follow_symlinks=False)) != _version(initial):
            raise ValueError("project root changed during observation")
    finally:
        os.close(parent)
    check_time()
    return state


def changes(before: dict, after: dict) -> dict[str, Any]:
    return {path: {"before": before.get(path), "after": after.get(path)}
            for path in sorted(before.keys() | after.keys()) if before.get(path) != after.get(path)}
