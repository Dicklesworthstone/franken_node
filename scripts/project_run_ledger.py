"""Bounded observation of a fresh native run's SQLite ledger and write-ahead log.

Only the private copy is opened by SQLite. Its single raw row still needs
authentication by the native transparency-log verifier before use.
"""
from __future__ import annotations

import os
import stat
import time
from contextlib import ExitStack, closing
from pathlib import Path, PurePosixPath

if __package__:
    from . import install_locked_packages as locked
    from .runtime_invoke_watchdog import Cancellation
else:
    import install_locked_packages as locked
    from runtime_invoke_watchdog import Cancellation

DATABASE = "evidence-ledger.db"
MAX_BYTES = 4 * 1024 * 1024


def require_sqlite():
    """Check optional Python support before a requested comparison starts."""
    try:
        import sqlite3
    except ImportError as error:
        raise ValueError("--verify-native-ledger requires Python sqlite3 support") from error
    return sqlite3


def snapshot(workspace: Path, entry_dir: PurePosixPath) -> tuple[Path, dict[str, bytes]] | None:
    """Look along the same project ancestry as the execution receipt."""
    if entry_dir.is_absolute() or ".." in entry_dir.parts:
        raise ValueError("invalid native ledger scope")
    found = None
    with ExitStack() as stack:
        root = workspace
        parent = stack.enter_context(locked.open_directory(workspace))
        for component in (".", *entry_dir.parts):
            if component != ".":
                root /= component
                parent = stack.enter_context(locked.open_directory(component, parent))
            try:
                hidden = stack.enter_context(locked.open_directory(".franken-node", parent))
                state = stack.enter_context(locked.open_directory("state", hidden))
            except FileNotFoundError:
                continue
            files = {}
            for name in (DATABASE, DATABASE + "-wal", DATABASE + "-journal", DATABASE + "-shm"):
                try:
                    info = os.stat(name, dir_fd=state, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or name.endswith("-journal"):
                    raise ValueError("unexpected ledger file")
                # The shared memory index is transient. SQLite reconstructs it from the WAL.
                if not name.endswith("-shm"):
                    files[name] = locked.read_file(Path(name), MAX_BYTES, dir_fd=state)
                elif not files:
                    raise ValueError("orphaned ledger index")
            if files:
                if found is not None or not files.get(DATABASE):
                    raise ValueError("ambiguous or incomplete ledger")
                found = root, files
    return found


def single_entry(path: Path, cancellation: Cancellation) -> bytes:
    """Extract one unmodified JSON row from a private copy for native verification."""
    sqlite3 = require_sqlite()
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            if hasattr(db, "setlimit"):
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BYTES)
            deadline = time.monotonic() + 1
            db.set_progress_handler(lambda: cancellation.signum is not None or time.monotonic() >= deadline, 1000)
            schema = db.execute("SELECT type, rootpage FROM sqlite_schema WHERE name='evidence_entries'").fetchall()
            if len(schema) != 1 or schema[0][0] != "table" or schema[0][1] <= 0:
                raise ValueError("expected an evidence table")
            rows = db.execute("SELECT entry_json FROM evidence_entries NOT INDEXED LIMIT 2").fetchall()
    except sqlite3.Error as error:
        raise ValueError("unreadable evidence ledger") from error
    if len(rows) != 1 or not isinstance(rows[0][0], str):
        raise ValueError("expected one decision")
    raw = rows[0][0].encode("utf-8")
    if not raw or len(raw) > MAX_BYTES or b"\n" in raw or b"\r" in raw:
        raise ValueError("expected one bounded JSON line")
    return raw
