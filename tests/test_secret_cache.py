"""Shared in-RAM secret cache (secret_cache.py) and its use from secrets.op_read.

All in its own folder on tmpfs (a fake $XDG_RUNTIME_DIR) with the fake `op` from tests/fake_op.py.
"""

from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path

import pytest

from diego_os import config, secret_cache, secrets
from tests.test_secrets_backends import REF, SA_TOKEN, VALUE, FakeOp

HOUR = 3600.0


@pytest.fixture()
def runtime(tmp_path, monkeypatch):
    if secret_cache.filesystem_type(tmp_path) not in secret_cache.RAM_FILESYSTEMS:
        pytest.skip("tmp_path is not on tmpfs")
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run))
    monkeypatch.delenv("DIEGO_OS_SECRET_CACHE", raising=False)
    monkeypatch.delenv("DIEGO_OS_SECRET_CACHE_TTL_SECONDS", raising=False)
    return run


@pytest.fixture()
def fake_op(tmp_path, monkeypatch):
    secrets.forget()
    fake = FakeOp(tmp_path, monkeypatch)
    fake.connect_token.unlink()                  # service account only: simpler to count
    yield fake
    secrets.forget()


def cache_dir(run: Path) -> Path:
    return run / "diego-os" / "secret-cache"


def entry_file(run: Path, ref: str = REF) -> Path:
    return cache_dir(run) / secret_cache.entry_name(ref)


def age_entry(run: Path, hours: float, ref: str = REF) -> None:
    path = entry_file(run, ref)
    doc = json.loads(path.read_text())
    doc["at"] -= hours * HOUR
    path.write_text(json.dumps(doc))


def test_miss_then_hit_reads_1password_once(runtime, fake_op):
    assert secrets.use_shared_cache()
    assert secrets.op_read(REF) == VALUE
    assert secrets.status()["backend"] == "service_account"
    secrets._CACHE.clear()                       # another process: nothing in memory
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account"]
    assert secrets.status()["backend"] == "cache"


def test_a_second_process_reuses_the_entry(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    other = secret_cache.SharedCache.from_env()          # as another process would see it
    entry = other.get(REF)
    assert entry is not None and entry.value == VALUE and entry.fresh


def test_files_are_private_and_named_by_hash(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    for folder in (runtime / "diego-os", cache_dir(runtime)):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    (path,) = list(cache_dir(runtime).iterdir())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.name == secret_cache.entry_name(REF) and len(path.name) == 64
    raw = path.read_text()
    assert "Hermes Automation" not in path.name and "Hermes Automation" not in raw    # nor the reference
    assert SA_TOKEN not in raw


def test_expired_entry_is_refreshed_from_1password(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 7)
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account", "service_account"]
    entry = secret_cache.SharedCache.from_env().get(REF)
    assert entry is not None and entry.fresh and entry.age < 60


def test_ttl_comes_from_the_environment(runtime, fake_op, monkeypatch):
    monkeypatch.setenv("DIEGO_OS_SECRET_CACHE_TTL_SECONDS", "3600")
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 2)
    secrets.op_read(REF)
    assert fake_op.backends() == ["service_account", "service_account"]


@pytest.mark.parametrize("raw,ttl", [("", 6 * 3600), ("junk", 6 * 3600), ("5", 60), ("99999999", 24 * 3600),
                                     ("7200", 7200)])
def test_ttl_parsing(raw, ttl):
    assert secret_cache.ttl_from_env({"DIEGO_OS_SECRET_CACHE_TTL_SECONDS": raw}) == ttl


def test_stale_entry_is_served_with_a_warning_when_1password_is_down(runtime, fake_op, caplog):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 9)
    fake_op.set(service_account="rate_limited")
    with caplog.at_level(logging.WARNING, logger="diego_os.secrets"):
        assert secrets.op_read(REF) == VALUE
    st = secrets.status()
    assert st["backend"] == "stale_cache"
    (warning,) = st["warnings"]
    assert "stale cached secret (9.0 h old)" in warning["warning"]
    assert "service_account: rate_limited" in warning["warning"]
    assert st["last_failure"]["failures"] == [["connect", "not_configured"], ["service_account", "rate_limited"]]
    assert "stale cached secret" in caplog.text                      # never silently
    assert VALUE not in caplog.text and VALUE not in json.dumps(st)  # nor the value


def test_too_old_entry_is_not_served_and_is_removed(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 25)
    fake_op.set(service_account="rate_limited")
    with pytest.raises(secrets.SecretUnavailable) as exc:
        secrets.op_read(REF)
    assert VALUE not in str(exc.value)
    assert not entry_file(runtime).exists()


def test_stale_entry_is_not_served_when_1password_says_it_is_gone(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 8)
    fake_op.set(service_account="not_found")
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)
    assert not entry_file(runtime).exists()


def test_the_backup_private_key_is_never_cached(runtime, fake_op):
    ref = config.OP_REF_BACKUP_PRIVATE_KEY
    fake_op.set(service_account="ok", values={ref: "AGE-SECRET-KEY-FAKE"})
    secrets.use_shared_cache()
    assert not secrets.shareable(ref)
    for _ in range(2):
        assert secrets.op_read(ref) == "AGE-SECRET-KEY-FAKE"
    assert fake_op.backends() == ["service_account", "service_account"]
    folder = cache_dir(runtime)
    assert not folder.exists() or list(folder.iterdir()) == []


@pytest.mark.parametrize("ref", ["op://V/Other key/private key", "op://V/x/key?ssh-format=openssh"])
def test_no_private_key_is_ever_shareable(ref):
    assert not secrets.shareable(ref)


def test_cache_off_by_environment(runtime, fake_op, monkeypatch):
    monkeypatch.setenv("DIEGO_OS_SECRET_CACHE", "off")
    assert not secrets.use_shared_cache()
    secrets.op_read(REF)
    assert not (runtime / "diego-os").exists()


def test_not_tmpfs_means_no_cache(runtime, fake_op, monkeypatch):
    monkeypatch.setattr(secret_cache, "filesystem_type", lambda path: "ext4")
    secrets.use_shared_cache()
    assert secrets.op_read(REF) == VALUE                              # still works, without the cache
    assert secrets.op_read(REF) == VALUE
    assert fake_op.backends() == ["service_account", "service_account"]
    assert not (runtime / "diego-os").exists()
    assert secrets.status()["cache"].startswith("unusable: runtime dir is not tmpfs/ramfs (ext4)")


def test_a_wide_open_cache_dir_is_refused(runtime, fake_op):
    folder = cache_dir(runtime)
    folder.mkdir(parents=True, mode=0o700)
    folder.chmod(0o755)
    secrets.use_shared_cache()
    assert secrets.op_read(REF) == VALUE
    assert list(folder.iterdir()) == []
    assert "must be mode 0700" in secrets.status()["cache"]


def test_a_symlinked_cache_dir_is_refused(runtime, fake_op, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (runtime / "diego-os").mkdir(mode=0o700)
    cache_dir(runtime).symlink_to(elsewhere)
    secrets.use_shared_cache()
    assert secrets.op_read(REF) == VALUE
    assert list(elsewhere.iterdir()) == []


def test_symlinked_wrong_mode_or_corrupt_entries_are_dropped(runtime, fake_op, tmp_path):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    path = entry_file(runtime)
    path.chmod(0o644)                                                  # open permissions
    secrets._CACHE.clear()
    secrets.op_read(REF)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600                # rewritten correctly
    path.write_text("{not json")
    secrets.op_read(REF)
    target = tmp_path / "planted"
    target.write_text(json.dumps({"v": 1, "ref": path.name, "at": 9e12, "value": "planted"}))
    path.unlink()
    path.symlink_to(target)
    assert secrets.op_read(REF) == VALUE                               # never follows the link
    assert fake_op.backends() == ["service_account"] * 4


def test_an_entry_for_another_reference_is_not_served(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    other = "op://Hermes Automation/Diego OS/db_writer_password"
    fake_op.set(service_account="ok", values={REF: VALUE, other: "writer-value"})
    os.rename(entry_file(runtime), entry_file(runtime, other))        # REF's file under another ref's name
    assert secrets.op_read(other) == "writer-value"


def test_go_offline_never_reads_the_shared_cache(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    secrets._CACHE.clear()
    secrets.go_offline()
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)                                           # only what was preloaded in memory


def test_runtime_dir_rules(monkeypatch):
    assert secret_cache.runtime_dir({"XDG_RUNTIME_DIR": "relative/dir"}) is None
    assert secret_cache.runtime_dir({"XDG_RUNTIME_DIR": "/run/user/77"}) == Path("/run/user/77")


def test_filesystem_type_uses_the_longest_mount(tmp_path):
    info = tmp_path / "mountinfo"
    info.write_text(
        "22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
        "30 22 0:26 / /run/user/1000 rw,nosuid,nodev - tmpfs tmpfs rw,mode=700\n"
        "31 22 0:27 / /run/user/1000\\040x rw - ext4 /dev/sdb rw\n")
    assert secret_cache.filesystem_type(Path("/run/user/1000/diego-os"), info) == "tmpfs"
    assert secret_cache.filesystem_type(Path("/run/user/1000 x/y"), info) == "ext4"
    assert secret_cache.filesystem_type(Path("/home/user"), info) == "ext4"


# --- hardening after the adversarial review (2026-12-18) ---

def test_stale_entry_is_not_served_after_access_was_revoked(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 7)
    fake_op.set(service_account="unauthorized")
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)
    assert not entry_file(runtime).exists()


def test_stale_entry_is_not_served_for_unknown_failures(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 7)
    fake_op.set(service_account="empty")                     # class "error"
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)


def test_stale_entry_needs_a_transient_failure(runtime, fake_op):
    secrets.use_shared_cache()
    secrets.op_read(REF)
    age_entry(runtime, 7)
    fake_op.sa_token.unlink()                                # no token at all: not_configured in both
    with pytest.raises(secrets.SecretUnavailable):
        secrets.op_read(REF)


def test_an_unwritable_runtime_dir_falls_back_instead_of_crashing(runtime, fake_op):
    runtime.chmod(0o500)
    try:
        secrets.use_shared_cache()
        assert secrets.op_read(REF) == VALUE
        assert secrets.status()["cache"].startswith("unusable: cannot create cache dir")
        assert secrets.op_read(REF) == VALUE
    finally:
        runtime.chmod(0o700)


def test_tmpfs_is_checked_on_the_opened_descriptor(runtime, monkeypatch, fake_op):
    monkeypatch.setattr(secret_cache, "filesystem_type_of_fd", lambda fd: "ext4")
    secrets.use_shared_cache()
    assert secrets.op_read(REF) == VALUE
    assert "not on tmpfs/ramfs" in secrets.status()["cache"]
    assert list(cache_dir(runtime).iterdir()) == []


def test_filesystem_type_of_fd_matches_the_real_mount(runtime):
    fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert secret_cache.filesystem_type_of_fd(fd) in secret_cache.RAM_FILESYSTEMS
    finally:
        os.close(fd)
