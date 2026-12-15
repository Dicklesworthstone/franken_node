"""Read authoritative Beads records for repository checks."""

import json
import subprocess
from pathlib import Path
from typing import Any


def read_issue(root: Path, issue_id: str) -> dict[str, Any] | None:
    """Keep br's dependency resolution without opening a writable database."""
    try:
        result = subprocess.run(
            ["br", "--no-db", "show", issue_id, "--json"],
            cwd=root, check=True, capture_output=True, text=True, timeout=30,
        )
        rows = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if not isinstance(rows, list) or len(rows) != 1:
        return None
    issue = rows[0]
    return issue if isinstance(issue, dict) and issue.get("id") == issue_id else None
