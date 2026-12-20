#!/usr/bin/env python3
"""Hermes cron (no_agent), day 1 of each month: health card for the previous month over WhatsApp.

stdout = the message (Hermes delivers it as is). It is printed ONLY once per month: if the job
runs again, stdout stays empty. On failure, one sanitized line on stderr and exit code 1 (alert).
Source: ~/proyectos/diego-os/deploy/hermes/diego_os_monthly_card.py (copied to ~/.hermes/scripts/).
"""

import subprocess
import sys

BIN = "/home/user/proyectos/diego-os/.venv/bin/diego-os"


def main() -> int:
    try:
        result = subprocess.run([BIN, "card", "--deliver"], capture_output=True, text=True, timeout=300, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(f"Diego OS card failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    if result.returncode != 0:
        lines = [line for line in result.stderr.splitlines() if line.startswith("Diego OS ")]
        print(lines[-1] if lines else f"Diego OS card failed: exit {result.returncode}", file=sys.stderr)
        return 1
    sys.stdout.write(result.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
