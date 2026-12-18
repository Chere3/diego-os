"""secrets.py: caché en memoria de lo precargado (serve() del remoto) y el `op daemon` que op deja corriendo.

Nunca se llama al `op` real: OP_BIN y el token apuntan a rutas que no existen.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from diego_os import config, secrets


@pytest.fixture(autouse=True)
def no_real_op(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "OP_BIN", str(tmp_path / "no-op-here"))
    monkeypatch.setattr(config, "OP_TOKEN_FILE", tmp_path / "no-token-here")
    secrets.forget()
    yield
    secrets.forget()


def test_prefetched_secrets_are_served_from_memory_and_nothing_else_is():
    calls: list[str] = []
    assert secrets.prefetch(["op://a/b/c", "op://d/e/f", "op://a/b/c"],
                            reader=lambda ref: calls.append(ref) or f"value-of-{ref[-1]}") == 2
    assert calls == ["op://a/b/c", "op://d/e/f"]                          # una vez cada una
    assert secrets.op_read("op://a/b/c") == "value-of-c" and secrets.cached("op://d/e/f")
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read("op://not/pre/loaded")                            # lo demás va a op (aquí: no hay token)
    assert "value-of" not in str(exc.value)
    secrets.forget()
    assert not secrets.cached("op://a/b/c")


def test_prefetch_is_all_or_nothing():
    def reader(ref: str) -> str:
        if ref.endswith("bad"):
            raise secrets.SecretUnavailable("1Password read failed")
        return "fine"

    with pytest.raises(secrets.SecretUnavailable):
        secrets.prefetch(["op://ok/ok/ok", "op://x/y/bad"], reader=reader)
    assert not secrets.cached("op://ok/ok/ok")
    with pytest.raises(secrets.SecretUnavailable):
        secrets.prefetch(["op://x/y/empty"], reader=lambda ref: "")
    assert secrets.prefetch([], reader=reader) == 0


FAKE_DAEMON = "import time\ntime.sleep(60)\n"


def _fake_daemon(folder: Path, argv: list[str]) -> subprocess.Popen:
    """Un proceso cuyo argv es exactamente `argv` (p. ej. ["op", "daemon"]): Python corre el archivo argv[1]."""
    (folder / argv[1]).write_text(FAKE_DAEMON)
    return subprocess.Popen(argv, executable=sys.executable, cwd=folder, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def _wait_argv(pid: int, argv: list[bytes]) -> None:
    deadline = time.monotonic() + 10
    while Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:-1] != argv:
        assert time.monotonic() < deadline
        time.sleep(0.02)


def test_stop_op_daemon_stops_only_our_own_op_daemon(tmp_path):
    runtime = tmp_path / "run"
    runtime.mkdir()
    assert secrets.stop_op_daemon(runtime) is False                        # sin pidfile
    other = _fake_daemon(tmp_path, ["other", "daemon"])
    ours = _fake_daemon(tmp_path, ["op", "daemon"])
    try:
        _wait_argv(other.pid, [b"other", b"daemon"])
        _wait_argv(ours.pid, [b"op", b"daemon"])
        (runtime / "op-daemon.pid").write_text(f"{other.pid}\n")
        assert secrets.stop_op_daemon(runtime) is False and other.poll() is None   # argv distinto: no se toca
        (runtime / "op-daemon.pid").write_text("not-a-pid")
        assert secrets.stop_op_daemon(runtime) is False
        (runtime / "op-daemon.pid").write_text(f"{ours.pid}\n")
        assert secrets.stop_op_daemon(runtime, wait=2.0) is True
        assert ours.wait(5) is not None
    finally:
        for proc in (other, ours):
            if proc.poll() is None:
                proc.kill()
                proc.wait(5)


def test_stop_op_daemon_without_a_runtime_dir_does_nothing(monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    assert secrets.stop_op_daemon() is False


def test_after_go_offline_only_the_cache_answers_and_op_is_never_launched(monkeypatch):
    """Después de la capa de confine() no hay 1Password (ni el token, escondido): lo no precargado falla al
    instante, sin lanzar `op` (que no llegaría y dejaría otro `op daemon`)."""
    secrets.prefetch(["op://a/b/c"], reader=lambda ref: "value")
    secrets.go_offline()
    monkeypatch.setattr(secrets.subprocess, "run", lambda *a, **k: pytest.fail("op launched after go_offline"))
    assert secrets.op_read("op://a/b/c") == "value"
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read("op://not/pre/loaded")
    assert "value" not in str(exc.value)
    secrets.forget()                                              # pruebas: vuelve a permitir op
    assert not secrets._OFFLINE.is_set()
