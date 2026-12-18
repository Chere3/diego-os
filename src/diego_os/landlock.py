"""Landlock para procesos de Diego OS (hoy: serve() del MCP remoto y la atestación del gateway).

Una sola implementación: deploy/launchers/landlock_exec.py (solo biblioteca estándar, autocontenida). La usan tal
cual tailscaled del nodo de Funnel, el ExecStart de diego-os-remote y los lanzadores de los hijos stdio; aquí solo se
carga por ruta para que serve() aplique la MISMA política con la MISMA semántica. readonly_stdio.py se carga igual,
solo por su parser de opciones: el gateway (gateway/attest.py) deriva de él la política que espera ver en cada hijo.
imap_rules.py (check_command del canal IMAP de proton) también: el proxy del gateway (gateway/imap_proxy.py) y el hijo
(imap_channel.py) usan la MISMA función.
"""

from __future__ import annotations

import functools
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

LAUNCHERS_DIR = Path(__file__).resolve().parents[2] / "deploy" / "launchers"
LAUNCHER = LAUNCHERS_DIR / "landlock_exec.py"
READONLY_LAUNCHER = LAUNCHERS_DIR / "readonly_stdio.py"
IMAP_RULES = LAUNCHERS_DIR / "imap_rules.py"


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses lo busca ahí al crear Policy
    spec.loader.exec_module(module)
    return module


@functools.cache
def impl() -> ModuleType:
    return _load("diego_os._landlock_exec", LAUNCHER)


@functools.cache
def readonly_impl() -> ModuleType:
    """readonly_stdio.py (no ejecuta nada al importarse: solo define funciones)."""
    return _load("diego_os._readonly_stdio", READONLY_LAUNCHER)


@functools.cache
def imap_rules_impl() -> ModuleType:
    """imap_rules.py: check_command del proxy IMAP de solo lectura (la misma que revisa el hijo antes de mandar)."""
    return _load("diego_os._imap_rules", IMAP_RULES)
