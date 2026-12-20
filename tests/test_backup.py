"""Encrypted backup and restore test against the tests' ephemeral Postgres."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import date, datetime
from pathlib import Path

import pytest

from diego_os import backup, config, db
from tests.seed import seed

pytestmark = pytest.mark.skipif(not Path(backup.AGE).exists(), reason="age not installed")


@pytest.fixture()
def keypair(tmp_path):
    key = tmp_path / "backup_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return key.with_suffix(".pub"), (lambda: key.read_text())


@pytest.fixture()
def target(dsns):
    name = os.environ.get("DIEGO_OS_TEST_PG_CONTAINER")
    if not name:
        pytest.skip("needs the podman test container")
    seed()
    return backup.Target(container=name, dbname="diego_os_test", image=_test_image(name))


def _test_image(container):
    return subprocess.run(["podman", "inspect", "-f", "{{.ImageName}}", container], capture_output=True,
                          text=True, check=True).stdout.strip()


def test_backup_is_encrypted_and_restores_identically(tmp_path, keypair, target, dsns):
    pub, priv = keypair
    out = tmp_path / "backups"
    path = backup.backup(out, recipient_file=pub, target=target, reader_conninfo=db.conninfo("dos_reader"))
    blob = path.read_bytes()
    assert blob.startswith(backup.AGE_HEADER)
    assert b"IGNORE PREVIOUS" not in blob and b"steps_day" not in blob     # nothing in plaintext
    assert oct(path.stat().st_mode & 0o777) == "0o600" and oct(out.stat().st_mode & 0o777) == "0o700"
    manifest = json.loads(path.with_name(path.name.replace(".dump.age", ".manifest.json")).read_text())
    assert manifest["fingerprint"]["events"][0] == 6 and "password" not in json.dumps(manifest).lower()
    result = backup.restore_test(path, private_key=priv)
    assert result["ok"] and result["events"] == 6


def test_restore_test_detects_tampering_and_wrong_key(tmp_path, keypair, target, dsns):
    pub, priv = keypair
    path = backup.backup(tmp_path, recipient_file=pub, target=target, reader_conninfo=db.conninfo("dos_reader"))
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    with pytest.raises(backup.BackupError, match="decryption failed"):
        backup.restore_test(path, private_key=lambda: other.read_text())
    data = bytearray(path.read_bytes())
    data[-10] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(backup.BackupError, match="checksum"):
        backup.restore_test(path, private_key=priv)


def test_restore_test_detects_data_mismatch(tmp_path, keypair, target, dsns):
    pub, priv = keypair
    path = backup.backup(tmp_path, recipient_file=pub, target=target, reader_conninfo=db.conninfo("dos_reader"))
    mpath = path.with_name(path.name.replace(".dump.age", ".manifest.json"))
    manifest = json.loads(mpath.read_text())
    manifest["fingerprint"]["events"][0] = 999
    mpath.write_text(json.dumps(manifest))
    with pytest.raises(backup.BackupError, match="differs"):
        backup.restore_test(path, private_key=priv)


def test_missing_recipient_refuses(tmp_path):
    with pytest.raises(backup.BackupError, match="recipient"):
        backup.backup(tmp_path, recipient_file=tmp_path / "nope.pub")


def test_prune_keeps_recent_days_and_monthly_firsts(tmp_path):
    days = [date(2025, m, d) for m in range(1, 13) for d in (1, 15)] + \
           [date(2026, 11, d) for d in range(1, 17)] + [date(2026, m, 1) for m in range(1, 11)]
    for d in days:
        p = tmp_path / f"diego-os-{d:%Y%m%d}-034000.dump.age"
        p.write_bytes(b"x")
        p.with_name(p.name.replace(".dump.age", ".manifest.json")).write_text("{}")
    (tmp_path / "unrelated.txt").write_text("keep me")
    removed = backup.prune(tmp_path, today=date(2026, 11, 16))
    kept = sorted(p.name[9:17] for p in tmp_path.glob("*.dump.age"))
    assert "20261116" in kept and "20261103" in kept and "20261102" not in kept
    assert "20251201" in kept and "20251101" not in kept and "20251215" not in kept
    assert len([k for k in kept if k.endswith("01")]) >= 12
    assert (tmp_path / "unrelated.txt").exists() and removed
    assert not (tmp_path / "diego-os-20251101-034000.manifest.json").exists()


def test_status_file_is_private(tmp_path):
    path = tmp_path / "state" / "status.json"
    backup.write_status({"ok": True, "at": datetime.now().isoformat()}, path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert config.BACKUP_STATUS.name == "backup-status.json"


def test_location_store_backup_is_encrypted_and_skips_links(tmp_path, keypair):
    """Places: the store (already ciphertext) goes into a tar encrypted again with age; without a store nothing is created."""
    import tarfile

    pub, private = keypair
    store = tmp_path / "location"
    (store / "owntracks").mkdir(parents=True)
    (store / "owntracks" / "2026-12-18.ndjson").write_text('{"r":1,"d":null,"c":"AAAA"}\n')
    (store / "blobs" / "import").mkdir(parents=True)
    (store / "blobs" / "import" / ".x.tmp").write_text("half")
    (store / "owntracks" / "link.ndjson").symlink_to(tmp_path / "elsewhere")
    out = tmp_path / "out"
    assert backup.backup_location(out, recipient_file=pub, store=tmp_path / "missing") is None
    path = backup.backup_location(out, recipient_file=pub, store=store, now=datetime(2026, 12, 18, 3, 40))
    assert path.name == "diego-os-location-20261218-034000.tar.age"
    assert path.read_bytes().startswith(backup.AGE_HEADER) and b"owntracks" not in path.read_bytes()
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    key = tmp_path / "id"
    key.write_text(private())
    key.chmod(0o600)
    plain = subprocess.run([backup.AGE, "-d", "-i", str(key), str(path)], capture_output=True, check=True).stdout
    tar_path = tmp_path / "x.tar"
    tar_path.write_bytes(plain)
    with tarfile.open(tar_path) as tar:
        names = set(tar.getnames())
    assert "owntracks/2026-12-18.ndjson" in names
    assert "owntracks/link.ndjson" not in names and "blobs/import/.x.tmp" not in names


def test_location_backups_are_pruned_separately(tmp_path):
    days = ["20261218", "20261217"] + [f"2026{m:02d}15" for m in range(1, 12)] + [f"2025{m:02d}15" for m in range(10, 13)]
    for d in days:
        (tmp_path / f"diego-os-location-{d}-034000.tar.age").write_bytes(b"x")
        (tmp_path / f"diego-os-{d}-034000.dump.age").write_bytes(b"x")
    removed = backup.prune_location(tmp_path, today=date(2026, 12, 18))
    assert sorted(removed) == [f"diego-os-location-2025{m}15-034000.tar.age" for m in ("10", "11", "12")]
    assert all((tmp_path / f"diego-os-{d}-034000.dump.age").exists() for d in days)   # the Postgres ones, untouched
