"""Snapshot for the Mac app (deploy/mac/diego-os-mac, docs/diego-os/16-mac-app.md).

The Mac pulls the `mac-app` branch of this repo over ssh, reviews the diff and builds the dashboard. Several sessions
work uncommitted in the same tree, so the snapshot does NOT use the current branch or the real index:

- temporary index: the HEAD tree + what is on disk NOW in web/ and deploy/mac (honoring .gitignore);
- one commit on top of the previous snapshot (or on top of HEAD the first time), only in refs/heads/mac-app;
- unsigned (op-ssh-sign does not work without a display on zephyr) and without touching HEAD, the index or the files.

Only web/ and deploy/mac differ from HEAD: that is what goes into the app, and the only thing the Mac agent reviews.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

from . import config

REF = "refs/heads/mac-app"
PATHS = ("web", "deploy/mac")
REPO = Path(__file__).resolve().parents[2]


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                         check=True, capture_output=True, text=True, env=env)
    return res.stdout.strip()


def snapshot(repo: Path = REPO, now: datetime | None = None) -> dict[str, str | bool]:
    now = now or datetime.now(config.TZ)
    with tempfile.TemporaryDirectory(prefix="mac-snapshot-") as tmp:
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(tmp) / "index")}
        _git(repo, "read-tree", "HEAD", env=env)
        present = [p for p in PATHS if (repo / p).exists()]
        if present:
            _git(repo, "add", "-A", "--", *present, env=env)
        tree = _git(repo, "write-tree", env=env)
    try:
        parent = _git(repo, "rev-parse", "--verify", "--quiet", f"{REF}^{{commit}}")
    except subprocess.CalledProcessError:
        parent = ""
    if parent and _git(repo, "rev-parse", f"{parent}^{{tree}}") == tree:
        return {"ref": REF, "commit": parent, "changed": False}
    base = parent or _git(repo, "rev-parse", "HEAD")
    msg = (f"mac-app snapshot {now:%Y-%m-%d %H:%M}: web/ and deploy/mac from the working tree\n\n"
           "Built by `diego-os mac-snapshot` for the Mac app (deploy/mac/diego-os-mac). Not a reviewed commit:\n"
           "the Mac agent reviews the diff before Diego approves the build.\n")
    commit = _git(repo, "commit-tree", tree, "-p", base, "-m", msg)
    _git(repo, "update-ref", REF, commit, *([parent] if parent else []))
    return {"ref": REF, "commit": commit, "changed": True}
