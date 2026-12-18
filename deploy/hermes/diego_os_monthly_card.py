#!/usr/bin/env python3
"""Hermes cron (no_agent), día 1 de cada mes: tarjeta de salud del mes anterior por WhatsApp.

stdout = el mensaje (Hermes lo entrega tal cual). Se imprime UNA sola vez por mes: si la tarea se
re-ejecuta, stdout queda vacío. Si falla, una línea sanitizada en stderr y código 1 (alerta).
Fuente: ~/proyectos/diego-os/deploy/hermes/diego_os_monthly_card.py (copiado a ~/.hermes/scripts/).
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
