"""Landlock for Diego OS processes (today: serve() of the remote MCP and the gateway attestation).

A single implementation: deploy/launchers/landlock_exec.py (standard library only, self-contained). It is used as is
by tailscaled of the Funnel node, the ExecStart of diego-os-remote and the launchers of the stdio children; here it is
only loaded by path so that serve() applies the SAME policy with the SAME semantics. readonly_stdio.py is loaded the
same way, only for its option parser: the gateway (gateway/attest.py) derives from it the policy it expects to see in
each child. imap_rules.py (check_command of proton's IMAP channel) too: the gateway proxy (gateway/imap_proxy.py) and
the child (imap_channel.py) use the SAME function.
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
    sys.modules[spec.name] = module  # dataclasses looks it up there when creating Policy
    spec.loader.exec_module(module)
    return module


@functools.cache
def impl() -> ModuleType:
    return _load("diego_os._landlock_exec", LAUNCHER)


@functools.cache
def readonly_impl() -> ModuleType:
    """readonly_stdio.py (runs nothing on import: it only defines functions)."""
    return _load("diego_os._readonly_stdio", READONLY_LAUNCHER)


@functools.cache
def imap_rules_impl() -> ModuleType:
    """imap_rules.py: check_command of the read-only IMAP proxy (the same one the child checks before sending)."""
    return _load("diego_os._imap_rules", IMAP_RULES)
