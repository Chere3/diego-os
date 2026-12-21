"""`diego-os agents ...` (the systemd units call these)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import collect, settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="diego-os agents")
    sub = parser.add_subparsers(dest="action", required=True)
    c = sub.add_parser("collect", help="scan logs, read provider limits, git, GitHub and T3; write the snapshots (silent)")
    c.add_argument("--credentials", type=Path, help="minimized credentials file (default: the runtime one, else the agents' own)")
    sub.add_parser("mint-credentials", help="write only the needed credential fields to the runtime tmpfs (silent)")
    sub.add_parser("show", help="print a one-screen summary of the current snapshots (no secrets)")
    args = parser.parse_args(argv)
    try:
        if args.action == "collect":
            collect.run(credentials=args.credentials)
        elif args.action == "mint-credentials":
            collect.mint_credentials()
        else:
            return _show()
    except Exception as exc:   # noqa: BLE001 - one sanitized line, never a value
        print(f"Diego OS agents {args.action} failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


def _show() -> int:
    for path in (settings.USAGE_SNAPSHOT, settings.PROJECTS_SNAPSHOT):
        try:
            doc = json.loads(path.read_text())
        except (OSError, ValueError):
            print(f"{path.name}: missing")
            continue
        print(f"{path.name}: generated {doc.get('generated_at')}, {len(doc.get('daily', doc.get('projects', [])))} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
