#!/usr/bin/env python3
"""Hermes cron (no_agent): Diego OS watchdog: alerts only when something stops arriving (or recovers). stdout = message.

On failure, one sanitized line on stderr and exit code 1 (Hermes sends it as an alert).
Source: ~/proyectos/diego-os/deploy/hermes/diego_os_watchdog.py (copied to ~/.hermes/scripts/).
"""

import subprocess
import sys

BIN = "/home/user/proyectos/diego-os/.venv/bin/diego-os"
PASS_STDOUT = True


def main() -> int:
    try:
        result = subprocess.run([BIN, "watchdog"], capture_output=True, text=True, timeout=1800, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(f"Diego OS watchdog failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    if result.returncode != 0:
        lines = [line for line in result.stderr.splitlines() if line.startswith("Diego OS ")]
        print(lines[-1] if lines else f"Diego OS watchdog failed: exit {result.returncode}", file=sys.stderr)
        return 1
    if PASS_STDOUT:
        sys.stdout.write(result.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
