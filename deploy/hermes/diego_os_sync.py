#!/usr/bin/env python3
"""Hermes cron (no_agent): runs the Diego OS adapters.

On success it prints nothing (Hermes sends no message). If one adapter fails, the others still run,
and at the end it exits with code 1 and one sanitized line per source on stderr (Hermes sends it over WhatsApp).
Source: ~/proyectos/diego-os/deploy/hermes/diego_os_sync.py (copied to ~/.hermes/scripts/).
"""

import subprocess
import sys

BIN = "/home/user/proyectos/diego-os/.venv/bin/diego-os"
LANDLOCK_CMD = (
    "/usr/bin/python3", "-I", "-S",
    "/home/user/proyectos/diego-os/deploy/launchers/landlock_exec.py",
)
# All inside the same job (05:50 and 20:50); one that fails does not stop the others.
# cuadra is NOT in SOURCES yet: it waits for its ledger on zephyr. When Diego enables cuadra, it goes BEFORE diego_money.
# uag_canvas runs with two Landlock layers: landlock_exec.py restricts the network (TCP 443 and 15432 only, no bind,
# --scope, --no-dbus) from execve, and --confine-fs preloads the 1Password secrets, stops the op daemon and locks the
# FS read-only (no access to the 1Password token) before talking to Canvas.
# tivra reads the dashboard API on loopback (18794) with the API's own token (aggregates only, adapters/tivra.py): it
# runs under the same two layers as uag_canvas, loopback only (Postgres, the API and 1Password Connect). If the API is down the run fails.
SOURCES = ("fitbit", "diego_money", "diego_money_balances", "oralb", "kasa_energy", "smart_wake",
           "bedroom_ops", "hidro", "career_ops", "linkedin", "whatsapp_bot", "uag_canvas", "tivra", "agents")
PENDING_SOURCES = ("cuadra",)
LANDLOCK_WRAPPERS = {
    "uag_canvas": (
        *LANDLOCK_CMD,
        "--connect-tcp", "443,15432",
        "--bind-tcp", "none",
        "--scope",
        "--no-dbus",
        "--",
    ),
    "tivra": (
        *LANDLOCK_CMD,
        "--connect-tcp", "15432,18794,18890",   # db, the dashboard API, 1Password Connect (no 443: loopback only)
        "--bind-tcp", "none",
        "--scope",
        "--no-dbus",
        "--",
    ),
    # agents only reads the collector's sanitized snapshots (a local folder) and writes Postgres: the database and
    # 1Password Connect on loopback, nothing else. No --confine-fs: it must read ~/.local/state/diego-os/agents.
    "agents": (
        *LANDLOCK_CMD,
        "--connect-tcp", "15432,18890",
        "--bind-tcp", "none",
        "--scope",
        "--no-dbus",
        "--",
    ),
}
EXTRA_ARGS = {
    "uag_canvas": ("--confine-fs",),
    "tivra": ("--confine-fs",),
}
TIMEOUT_SECONDS = 900   # tivra alone is ~30 s per day read (3 days by default)


def command_for(source: str) -> list[str]:
    prefix = LANDLOCK_WRAPPERS.get(source, ())
    extra = EXTRA_ARGS.get(source, ())
    return [*prefix, BIN, "run", source, *extra]


def main() -> int:
    failures = []
    for source in SOURCES:
        try:
            result = subprocess.run(command_for(source), capture_output=True, text=True,
                                    timeout=TIMEOUT_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            failures.append(f"Diego OS run {source} failed: Timeout")
            continue
        except OSError as exc:
            failures.append(f"Diego OS run {source} failed: {type(exc).__name__}")
            continue
        if result.returncode != 0:
            lines = [line for line in result.stderr.splitlines() if line.startswith("Diego OS run ")]
            failures.append(lines[-1] if lines else f"Diego OS run {source} failed: exit {result.returncode}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
