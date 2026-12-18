#!/usr/bin/env python3
"""Hermes cron (no_agent): corre los adaptadores de Diego OS.

En éxito no imprime nada (Hermes no manda mensaje). Si un adaptador falla, los demás corren igual
y al final sale con código 1 y una línea sanitizada por fuente en stderr (Hermes la manda por WhatsApp).
Fuente: ~/proyectos/diego-os/deploy/hermes/diego_os_sync.py (copiado a ~/.hermes/scripts/).
"""

import subprocess
import sys

BIN = "/home/user/proyectos/diego-os/.venv/bin/diego-os"
LANDLOCK_CMD = (
    "/usr/bin/python3", "-I", "-S",
    "/home/user/proyectos/diego-os/deploy/launchers/landlock_exec.py",
)
# Todas dentro del mismo job (05:50 y 20:50); una que falla no detiene a las demás.
# cuadra todavía NO está en SOURCES: espera su libro en zephyr. Cuando Diego active cuadra, va ANTES que diego_money.
# uag_canvas corre con doble capa Landlock: landlock_exec.py restringe red (solo TCP 443 y 15432, sin bind, --scope,
# --no-dbus) desde execve, y --confine-fs precarga los secretos de 1Password, apaga op daemon y encierra el FS en
# solo lectura (sin acceso al token de 1Password) antes de hablar con Canvas.
SOURCES = ("fitbit", "diego_money", "diego_money_balances", "oralb", "kasa_energy", "smart_wake",
           "bedroom_ops", "hidro", "career_ops", "linkedin", "whatsapp_bot", "uag_canvas")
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
}
EXTRA_ARGS = {
    "uag_canvas": ("--confine-fs",),
}
TIMEOUT_SECONDS = 900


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
