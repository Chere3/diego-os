"""Sealed log (sealed_log.py): round trip with a throwaway age identity, padding, nothing in plaintext on disk
or in age's argv/environment, unsafe recipients rejected, permissions, concurrency, seal_file and the CLI."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import threading
from pathlib import Path

import pytest

from diego_os import cli, config, sealed_log
from diego_os.sealed_log import SealedLog, read_sealed, seal_file

pytestmark = pytest.mark.skipif(not Path(config.AGE_BIN).exists(), reason="age not installed")

SENTINEL = "SENTINEL-plaintext-7f3a"


def lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines()


def private_recipients(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "recipients.txt"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_round_trip_with_a_throwaway_identity(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "state" / "audit.sealed", audit_keys.recipients)
    assert log.available and log.reason is None
    records = [{"tool": "proton.read_message", "outcome": "ok", "n": 1, "texto": "ñandú ✓"},
               {"tool": "kasa.day", "outcome": "source_unavailable", "n": 2}]
    assert all(log.append(r) for r in records)
    assert audit_keys.records(log.path) == records
    assert all(line.startswith(b"dos-sealed-v1 ") for line in lines(log.path))


def test_padding_hides_the_record_length(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    assert log.append({"tool": "x"})
    assert log.append({"tool": "money.search_transactions", "outcome": "remote_error", "client": "abcdef012345"})
    first, second = lines(log.path)
    assert len(first) == len(second)
    big = SealedLog(tmp_path / "b.sealed", audit_keys.recipients)
    assert big.append({"blob": "y" * 600})                 # > 512 bytes: next multiple
    assert len(lines(big.path)[0]) > len(first)
    assert audit_keys.records(big.path) == [{"blob": "y" * 600}]


def test_no_plaintext_reaches_the_file(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    record = {"tool": "proton.search_messages", "outcome": "ok", "secret": SENTINEL}
    assert log.append(record)
    raw = log.path.read_bytes()
    for needle in (SENTINEL, "proton", "search_messages", "outcome", '"tool"'):
        assert needle.encode() not in raw
        assert needle.encode() not in base64.b64decode(raw.split()[1])   # not inside the age file either


def test_plaintext_never_in_argv_or_environment(tmp_path, audit_keys):
    trace = tmp_path / "trace.txt"
    fake_age = tmp_path / "age-wrapper"
    fake_age.write_text(f'#!/bin/sh\n{{ printf "%s\\n" "$@"; env; }} > {trace}\nexec {config.AGE_BIN} "$@"\n')
    fake_age.chmod(0o700)
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients, age_bin=str(fake_age))
    assert log.append({"secret": SENTINEL})
    seen = trace.read_text()
    # The checked keys go in argv (public); the recipients file never does (age does not reread it).
    assert SENTINEL not in seen and "-r" in seen.split() and audit_keys.recipient in seen.split()
    assert "-R" not in seen.split() and str(audit_keys.recipients) not in seen
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in seen and "HOME=" not in seen         # minimal environment
    assert audit_keys.records(log.path) == [{"secret": SENTINEL}]


def test_ssh_ed25519_recipients_work(tmp_path):
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "diego@test", "-f", str(key)], check=True)
    recipients = private_recipients(tmp_path, "# ssh\n" + key.with_suffix(".pub").read_text())
    log = SealedLog(tmp_path / "a.sealed", recipients)
    assert log.available and log.append({"tool": "x"})
    assert list(read_sealed(log.path, key)) == [{"tool": "x"}]


@pytest.mark.parametrize("text, reason", [
    ("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n", "private_key_in_recipients"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
     "private_key_in_recipients"),
    ("# comment: age-secret-key-1zzz\n", "private_key_in_recipients"),
    ("# comments only\n\n", "recipients_empty"),
    ("not-a-key\n", "recipients_invalid"),
])
def test_bad_recipients_are_refused(tmp_path, audit_keys, text, reason):
    recipients = private_recipients(tmp_path, f"{audit_keys.recipient}\n{text}" if "PRIVATE" in text.upper()
                                    or "SECRET" in text.upper() else text)
    log = SealedLog(tmp_path / "state" / "a.sealed", recipients)
    assert not log.available and log.reason == reason
    assert log.append({"tool": "x"}) is False
    assert not (tmp_path / "state").exists()                          # not even the folder
    assert log.dropped == 1


def test_recipients_writable_by_others_are_refused(tmp_path, audit_keys):
    recipients = private_recipients(tmp_path, audit_keys.recipient + "\n")
    log = SealedLog(tmp_path / "a.sealed", recipients)
    assert log.available
    recipients.chmod(0o620)
    assert log.reason == sealed_log.RECIPIENTS_INSECURE and log.append({"tool": "x"}) is False
    recipients.chmod(0o600)
    assert log.available and log.append({"tool": "x"})               # revalidates on change
    folder = tmp_path / "shared"
    folder.mkdir()
    shared = private_recipients(folder, audit_keys.recipient + "\n")
    folder.chmod(0o777)
    try:
        assert SealedLog(tmp_path / "b.sealed", shared).reason == sealed_log.RECIPIENTS_INSECURE
    finally:
        folder.chmod(0o700)


def test_missing_recipients_drop_the_record_and_create_nothing(tmp_path):
    log = SealedLog(tmp_path / "state" / "a.sealed", tmp_path / "nope.txt")
    assert log.reason == "recipients_missing"
    assert log.append({"tool": "x"}) is False
    assert not (tmp_path / "state").exists()


def test_recipients_installed_later_start_sealing_without_restart(tmp_path, audit_keys):
    recipients = tmp_path / "later.txt"
    log = SealedLog(tmp_path / "a.sealed", recipients)
    assert log.append({"n": 1}) is False
    private_recipients(tmp_path, audit_keys.recipient + "\n").rename(recipients)
    assert log.append({"n": 2}) is True
    assert audit_keys.records(log.path) == [{"n": 2}]


def test_age_failure_never_falls_back_to_plaintext(tmp_path, audit_keys):
    failing = tmp_path / "age-fails"
    failing.write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n")
    failing.chmod(0o700)
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients, age_bin=str(failing))
    assert log.append({"secret": SENTINEL}) is False
    assert not log.path.exists()
    garbage = tmp_path / "age-garbage"                                  # exits 0 but is not age: rejected too
    garbage.write_text("#!/bin/sh\ncat\n")
    garbage.chmod(0o700)
    log = SealedLog(tmp_path / "b.sealed", audit_keys.recipients, age_bin=str(garbage))
    assert log.append({"secret": SENTINEL}) is False and not log.path.exists()
    assert SealedLog(tmp_path / "c.sealed", audit_keys.recipients).append({"bad": object()}) is False


def test_modes(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "new" / "deeper" / "a.sealed", audit_keys.recipients)
    assert log.append({"n": 1})
    assert stat.S_IMODE(log.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(log.path.parent.stat().st_mode) == 0o700
    loose = tmp_path / "loose.sealed"
    loose.write_bytes(b"")
    loose.chmod(0o644)
    assert SealedLog(loose, audit_keys.recipients).append({"n": 1})
    assert stat.S_IMODE(loose.stat().st_mode) == 0o600
    link = tmp_path / "link.sealed"
    link.symlink_to(tmp_path / "elsewhere")
    assert SealedLog(link, audit_keys.recipients).append({"n": 1}) is False   # never follows a symlink
    assert not (tmp_path / "elsewhere").exists()


def test_concurrent_appends_give_n_valid_lines(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    results: list[bool] = []

    def worker(t: int) -> None:
        for i in range(8):
            results.append(log.append({"t": t, "i": i}))

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert results == [True] * 48
    records = audit_keys.records(log.path)
    assert len(lines(log.path)) == 48
    assert sorted((r["t"], r["i"]) for r in records) == [(t, i) for t in range(6) for i in range(8)]


def test_corrupt_lines_are_reported_without_stopping(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    assert log.append({"n": 1})
    good = lines(log.path)[0]
    other = SealedLog(tmp_path / "other.sealed", audit_keys.recipients)
    with log.path.open("ab") as f:
        f.write(b"plain text line\n")
        f.write(b"dos-sealed-v1 !!!not-base64!!!\n")
        f.write(b"dos-sealed-v1 " + base64.b64encode(b"age-encryption.org/v1\nbroken") + b"\n")
        f.write(good[:-20] + b"\n")
    assert other.append({"n": 2})
    with log.path.open("ab") as f:
        f.write(lines(other.path)[0] + b"\n")
    out = list(read_sealed(log.path, audit_keys.require()))
    assert out[0] == {"n": 1} and out[-1] == {"n": 2}
    assert [(r["_line"], r["_reason"]) for r in out[1:-1]] == [
        (2, "bad_prefix"), (3, "bad_base64"), (4, "decrypt_failed"), (5, "decrypt_failed")]  # 5: truncated


def test_wrong_identity_cannot_read(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    assert log.append({"secret": SENTINEL})
    other = tmp_path / "other-identity.txt"
    subprocess.run(["age-keygen", "-o", str(other)], check=True, capture_output=True)
    assert [r.get("_reason") for r in read_sealed(log.path, other)] == ["decrypt_failed"]


# --- seal_file ----------------------------------------------------------------------------------

def test_seal_file_round_trip(tmp_path, audit_keys):
    src = tmp_path / "audit.jsonl"
    src.write_text("".join(json.dumps({"n": i, "filters": SENTINEL}) + "\n" for i in range(200)))
    dst = tmp_path / "audit.jsonl.age"
    size = seal_file(src, dst, recipients_path=audit_keys.recipients)
    assert size == dst.stat().st_size and size > src.stat().st_size
    assert stat.S_IMODE(dst.stat().st_mode) == 0o600
    assert src.exists()                                                     # does not delete the original
    assert SENTINEL.encode() not in dst.read_bytes()
    plain = subprocess.run([config.AGE_BIN, "-d", "-i", str(audit_keys.require()), str(dst)], check=True,
                           capture_output=True).stdout
    assert plain == src.read_bytes()
    with pytest.raises(sealed_log.SealError, match="already exists"):
        seal_file(src, dst, recipients_path=audit_keys.recipients)
    assert dst.stat().st_size == size


def test_seal_file_refuses_without_recipients(tmp_path, audit_keys):
    src = tmp_path / "audit.jsonl"
    src.write_text("{}\n")
    with pytest.raises(sealed_log.SealError, match="recipients_missing"):
        seal_file(src, tmp_path / "x.age", recipients_path=tmp_path / "none.txt")
    bad = private_recipients(tmp_path, f"{audit_keys.recipient}\nAGE-SECRET-KEY-1ABC\n")
    with pytest.raises(sealed_log.SealError, match="private_key"):
        seal_file(src, tmp_path / "x.age", recipients_path=bad)
    assert not (tmp_path / "x.age").exists() and src.exists()


# --- CLI ----------------------------------------------------------------------------------------

def test_cli_audit_read(tmp_path, audit_keys, capsys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    records = [{"tool": "hermes.listar_jobs", "outcome": "ok", "texto": "café"}, {"tool": "kasa.day", "outcome": "ok"}]
    for r in records:
        assert log.append(r)
    assert cli.main(["audit-read", str(log.path), "--identity", str(audit_keys.require())]) == 0
    out = capsys.readouterr()
    assert [json.loads(line) for line in out.out.splitlines()] == records and out.err == ""
    with log.path.open("ab") as f:
        f.write(b"garbage\n")
    assert cli.main(["audit-read", str(log.path), "--identity", str(audit_keys.require())]) == 1
    out = capsys.readouterr()
    assert len(out.out.splitlines()) == 2 and "line 3 corrupt (bad_prefix)" in out.err
    assert cli.main(["audit-read", str(tmp_path / "missing.sealed"), "--identity", str(audit_keys.require())]) == 1
    assert "SealError" in capsys.readouterr().err


def test_cli_audit_seal(tmp_path, audit_keys, capsys):
    src = tmp_path / "audit.jsonl"
    content = "".join(json.dumps({"tool": "search_messages", "filters": {"from": SENTINEL}}) + "\n" for _ in range(5))
    src.write_text(content)
    src.chmod(0o600)
    size = src.stat().st_size
    assert cli.main(["audit-seal", str(src)]) == 0
    out = capsys.readouterr().out
    assert not src.exists()                                                 # shred -u
    sealed = list(tmp_path.glob("audit.jsonl.*.age"))
    assert len(sealed) == 1 and sealed[0].name[len("audit.jsonl."):-len(".age")].replace("-", "").isdigit()
    assert SENTINEL not in out and "search_messages" not in out             # only paths and sizes
    assert str(src) in out and str(sealed[0]) in out and f"({size} bytes)" in out
    plain = subprocess.run([config.AGE_BIN, "-d", "-i", str(audit_keys.require()), str(sealed[0])], check=True,
                           capture_output=True, text=True).stdout
    assert plain == content


def test_cli_audit_seal_keeps_the_plaintext_when_it_cannot_seal(tmp_path, monkeypatch, capsys):
    src = tmp_path / "audit.jsonl"
    src.write_text('{"filters": "x"}\n')
    monkeypatch.setattr(config, "AUDIT_RECIPIENTS", tmp_path / "none.txt")
    assert cli.main(["audit-seal", str(src)]) == 1
    assert "recipients_missing" in capsys.readouterr().err
    assert src.read_text() == '{"filters": "x"}\n' and list(tmp_path.glob("*.age")) == []


def test_default_recipients_come_from_the_session_fixture(audit_keys):
    assert config.AUDIT_RECIPIENTS == audit_keys.recipients
    assert os.environ["DIEGO_OS_AUDIT_RECIPIENTS"] == str(audit_keys.recipients)
    assert SealedLog(Path("/nonexistent/x")).recipients_path == audit_keys.recipients


# --- real test seal, keys the server can decrypt and state after a failure ----------------------------------------


def _broken_bech32(recipient: str) -> str:
    return recipient[:-1] + ("q" if recipient[-1] != "q" else "p")


@pytest.mark.parametrize("make_text", [
    lambda keys: _broken_bech32(keys.recipient) + "\n",                      # typo: passes the format check, not age
    lambda keys: "age1" + "q" * 58 + "\n",
    lambda keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n",                    # truncated ssh key
])
def test_recipients_that_age_rejects_are_refused(tmp_path, audit_keys, make_text):
    recipients = private_recipients(tmp_path, make_text(audit_keys))
    assert sealed_log.check_recipients(recipients, probe=False) is None       # the format alone is not enough…
    assert sealed_log.check_recipients(recipients) == sealed_log.RECIPIENTS_REJECTED   # …the test seal is
    log = SealedLog(tmp_path / "state" / "a.sealed", recipients)
    assert not log.available and log.append({"tool": "x"}) is False and not (tmp_path / "state").exists()


def test_recipients_decryptable_on_this_server_are_refused(tmp_path, audit_keys, monkeypatch):
    """The backup public key (the service account reads its private key) or one in ~/.ssh with its private key next
    to it: with those anyone with a shell here would read the log."""
    backup = tmp_path / "backup-recipient.pub"
    backup.write_text(audit_keys.recipient + "\n")
    monkeypatch.setattr(config, "BACKUP_RECIPIENT", backup)
    recipients = private_recipients(tmp_path, "# the backup one, by mistake\n" + audit_keys.recipient + "\n")
    assert sealed_log.check_recipients(recipients) == sealed_log.RECIPIENTS_DECRYPTABLE
    assert SealedLog(tmp_path / "a.sealed", recipients).append({"tool": "x"}) is False

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    key = home / ".ssh" / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "diego@zephyr", "-f", str(key)], check=True)
    monkeypatch.setattr(config, "HOME", home)
    monkeypatch.setattr(config, "BACKUP_RECIPIENT", tmp_path / "missing.pub")
    pub = key.with_suffix(".pub").read_text().strip()
    other = tmp_path / "other"
    other.mkdir()
    same_key_new_comment = " ".join(pub.split()[:2]) + " another comment"
    assert sealed_log.check_recipients(private_recipients(other, same_key_new_comment + "\n")) == \
        sealed_log.RECIPIENTS_DECRYPTABLE
    key.unlink()                                       # without its private key on this server: no longer counted
    assert sealed_log.check_recipients(private_recipients(other, pub + "\n")) is None


def test_after_a_failed_append_the_log_is_unavailable_until_a_probe_succeeds(tmp_path, audit_keys):
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients, probe_interval=3600)
    assert log.append({"n": 1}) and log.available and not log.failing
    saved = log.path.read_bytes()
    log.path.unlink()
    log.path.symlink_to(tmp_path / "elsewhere")        # O_NOFOLLOW: cannot be written
    assert log.append({"n": 2}) is False and log.failing
    assert log.reason is None and not log.available    # the recipients are fine, but sealing failed
    log.path.unlink()
    log.path.write_bytes(saved)
    log.path.chmod(0o600)
    assert not log.available                           # the test seal waits for probe_interval
    log._next_probe = 0
    assert log.available and not log.failing           # good test: available again
    assert log.append({"n": 3})
    assert audit_keys.records(log.path) == [{"n": 1}, {"n": 3}]
    assert not (tmp_path / "elsewhere").exists()


def test_audit_status_reports_the_failure(tmp_path, audit_keys):
    from diego_os.gateway.store import AuditLog

    audit = AuditLog(tmp_path / "a.sealed", recipients_path=audit_keys.recipients)
    assert audit.record("x", "ok", 1) and audit.status() == {"sealed": True}
    (tmp_path / "a.sealed").unlink()
    (tmp_path / "a.sealed").symlink_to(tmp_path / "nowhere")
    assert audit.record("x", "ok", 1) is False
    assert audit.status() == {"sealed": False, "reason": sealed_log.SEAL_FAILED, "dropped": 1}


# --- second review: torn lines, pinned recipients, ~/.config/diego-os keys, no age on the loop --------------------


def test_a_failed_or_short_write_is_truncated_so_the_next_record_stays_readable(tmp_path, audit_keys, monkeypatch):
    """SEAL-TORN-8: if the write fails mid-line (disk full), the file goes back to its previous size; before, half a
    line was left without "\\n" and the next record got glued to it (unreadable)."""
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    assert log.append({"n": 1})
    size = log.path.stat().st_size
    real_write = os.write
    calls = {"n": 0}

    def half_then_enospc(fd, data):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_write(fd, bytes(data[: len(data) // 2]))      # short write…
        raise OSError(28, "No space left on device")                   # …and then disk full

    monkeypatch.setattr(sealed_log.os, "write", half_then_enospc)
    assert log.append({"n": 2}) is False and log.failing
    assert log.path.stat().st_size == size                             # truncated: not even half a line
    monkeypatch.setattr(sealed_log.os, "write", real_write)
    assert log.append({"n": 3})
    assert audit_keys.records(log.path) == [{"n": 1}, {"n": 3}]

    def zero(fd, data):                                                # a write that makes no progress: does not hang either
        return 0

    monkeypatch.setattr(sealed_log.os, "write", zero)
    assert log.append({"n": 4}) is False and log.path.stat().st_size == size * 2
    monkeypatch.setattr(sealed_log.os, "write", real_write)


def test_a_torn_last_line_never_swallows_the_next_record(tmp_path, audit_keys):
    """If a process died mid-line (SIGKILL between write and truncate), the next one starts on its own line:
    the broken one comes out as corrupt and the new one is read."""
    log = SealedLog(tmp_path / "a.sealed", audit_keys.recipients)
    assert log.append({"n": 1})
    with open(log.path, "ab") as f:
        f.write(b"dos-sealed-v1 YWdlLWVuY3J5cHRpb24")                   # half a line, no \n
    assert log.append({"n": 2})
    records = list(read_sealed(log.path, audit_keys.require()))
    assert records[0] == {"n": 1} and records[-1] == {"n": 2}
    assert [r["_reason"] for r in records if r.get("_corrupt")] == ["bad_base64"]


def test_recipient_fingerprint_definition(tmp_path, audit_keys):
    import hashlib

    ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    assert sealed_log.recipient_fingerprint(ssh) == hashlib.sha256(ssh.encode()).hexdigest()
    recipients = private_recipients(tmp_path, f"# comment\n{ssh} diego@mac\n{audit_keys.recipient}\n")
    assert sealed_log.recipient_fingerprints(recipients) == sorted(
        [hashlib.sha256(ssh.encode()).hexdigest(), hashlib.sha256(audit_keys.recipient.encode()).hexdigest()])
    assert sealed_log.recipient_fingerprints(tmp_path / "missing") == []


def test_only_pinned_recipients_seal(tmp_path, audit_keys):
    """SEAL-HELD-5 (positive pinning): with pinned fingerprints, any other key (valid for age) is rejected, at
    check time and live."""
    import subprocess as sp

    mine = sealed_log.recipient_fingerprint(audit_keys.recipient)
    recipients = private_recipients(tmp_path, audit_keys.recipient + "\n")
    assert sealed_log.check_recipients(recipients, pinned=[mine]) is None
    assert sealed_log.check_recipients(recipients, pinned=[mine.upper()]) is None
    assert sealed_log.check_recipients(recipients, pinned=["0" * 64]) == sealed_log.RECIPIENTS_NOT_PINNED
    assert sealed_log.check_recipients(recipients, pinned=[]) == sealed_log.RECIPIENTS_NOT_PINNED
    log = SealedLog(tmp_path / "a.sealed", recipients, pinned=[mine])
    assert log.append({"n": 1})
    other = sp.run(["/usr/bin/age-keygen"], capture_output=True, text=True, check=True).stdout
    other_pub = next(line.split(": ", 1)[1] for line in other.splitlines() if "public key" in line)
    recipients.write_text(f"{audit_keys.recipient}\n{other_pub}\n")      # an extra unpinned one: rejected too
    recipients.chmod(0o600)
    assert log.reason == sealed_log.RECIPIENTS_NOT_PINNED and log.append({"n": 2}) is False
    assert audit_keys.records(log.path) == [{"n": 1}]


def test_public_keys_with_a_private_sibling_under_config_are_held(tmp_path, audit_keys, monkeypatch):
    """A .pub in ~/.config/diego-os with its private key next to it (e.g. tenaz-sshd/ssh_host_ed25519_key.pub) counts
    as a key this server can decrypt."""
    home = tmp_path / "home"
    sshd = home / ".config" / "diego-os" / "tenaz-sshd"
    sshd.mkdir(parents=True)
    (sshd / "ssh_host_ed25519_key.pub").write_text(audit_keys.recipient + "\n")
    (sshd / "ssh_host_ed25519_key").write_text("(private)\n")
    (home / ".config" / "diego-os" / "location-recipient.pub").write_text("ssh-ed25519 AAAAC3Nz other\n")
    monkeypatch.setattr(config, "HOME", home)
    monkeypatch.setattr(config, "BACKUP_RECIPIENT", tmp_path / "missing.pub")
    held = sealed_log.held_key_files()
    assert sshd / "ssh_host_ed25519_key.pub" in held
    assert home / ".config" / "diego-os" / "location-recipient.pub" not in held      # no private key next to it
    recipients = private_recipients(tmp_path, audit_keys.recipient + "\n")
    assert sealed_log.check_recipients(recipients) == sealed_log.RECIPIENTS_DECRYPTABLE
    (sshd / "ssh_host_ed25519_key").unlink()
    assert sealed_log.check_recipients(recipients) is None


def test_on_an_event_loop_reason_and_available_never_run_age(tmp_path, audit_keys, monkeypatch):
    """SEAL-LOOP-7: on a loop thread, `reason` checks without a test seal (and does not store the result) and
    `available` does not launch the recovery seal; on a worker thread it does. age takes ms (up to 10 s when hung)."""
    import asyncio

    import anyio.to_thread

    recipients = private_recipients(tmp_path, audit_keys.recipient + "\n")
    log = SealedLog(tmp_path / "a.sealed", recipients, probe_interval=0)
    assert log.append({"n": 1})
    loop_threads: list[bool] = []
    real_run = sealed_log.subprocess.run

    def spy(*args, **kwargs):
        loop_threads.append(sealed_log._on_event_loop())
        return real_run(*args, **kwargs)

    monkeypatch.setattr(sealed_log.subprocess, "run", spy)

    async def main():
        recipients.write_text("# changed\n" + audit_keys.recipient + "\n")
        recipients.chmod(0o600)
        assert log.reason is None                                   # static check, no age
        log._failing = True
        assert log.available is False                               # no recovery seal on the loop
        assert await anyio.to_thread.run_sync(lambda: log.available)   # on a thread it does
        assert await anyio.to_thread.run_sync(log.append, {"n": 2})

    asyncio.run(main())
    assert loop_threads and not any(loop_threads)
    assert audit_keys.records(log.path) == [{"n": 1}, {"n": 2}]


# ---------------------------------------------------------------- X9: seal to what was checked, never to the file


def _age_identity(tmp_path: Path, name: str) -> tuple[Path, str]:
    identity = tmp_path / f"{name}.key"
    subprocess.run(["/usr/bin/age-keygen", "-o", str(identity)], check=True, capture_output=True)
    public = subprocess.run(["/usr/bin/age-keygen", "-y", str(identity)], check=True, capture_output=True,
                            text=True).stdout.strip()
    return identity, public


def test_an_in_place_swap_with_the_old_mtime_never_seals_to_the_new_key(tmp_path, audit_keys):
    """X9: rewrite audit-recipients.txt IN PLACE (same inode, same size: two age1… keys are the same length) with
    someone else's key and restore the mtime with utime. Before, the signature (without ctime) did not change, the
    cached check still said "pinned" and `age -R <file>` sealed to the new key. Now the ctime gives the change away,
    the new key is not pinned and nothing is sealed; and even if it went unnoticed, sealing only goes to the
    checked keys."""
    attacker_identity, attacker = _age_identity(tmp_path, "attacker")
    assert len(attacker) == len(audit_keys.recipient)
    recipients = private_recipients(tmp_path, audit_keys.recipient + "\n")
    log = SealedLog(tmp_path / "a.sealed", recipients, pinned=[sealed_log.recipient_fingerprint(audit_keys.recipient)])
    assert log.reason is None and log.append({"n": 1})
    before = os.stat(recipients)
    with open(recipients, "r+b") as f:                                   # same inode, same size
        f.write((attacker + "\n").encode())
    os.utime(recipients, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(recipients)
    assert (after.st_ino, after.st_size, after.st_mtime_ns) == (before.st_ino, before.st_size, before.st_mtime_ns)
    assert log.reason == sealed_log.RECIPIENTS_NOT_PINNED
    assert log.append({"n": 2}) is False
    assert audit_keys.records(log.path) == [{"n": 1}]
    assert all(r.get("_corrupt") for r in read_sealed(log.path, attacker_identity))   # the attacker reads nothing


def test_sealing_uses_the_checked_keys_even_if_the_file_changes_unnoticed(tmp_path, audit_keys, monkeypatch):
    """The other half of X9 (TOCTOU between the check and the seal): even if a change went unnoticed (here the
    signature is frozen on purpose), age receives the checked keys with -r and never rereads the file."""
    attacker_identity, attacker = _age_identity(tmp_path, "attacker")
    recipients = private_recipients(tmp_path, audit_keys.recipient + "\n")
    log = SealedLog(tmp_path / "a.sealed", recipients)
    monkeypatch.setattr(sealed_log, "_recipients_signature", lambda path: (1, 2, 3))
    assert log.append({"n": 1})
    recipients.write_text(attacker + "\n")
    assert log.append({"n": 2})
    assert audit_keys.records(log.path) == [{"n": 1}, {"n": 2}]
    assert all(r.get("_corrupt") for r in read_sealed(log.path, attacker_identity))


def test_seal_file_and_probe_use_the_parsed_keys(tmp_path, audit_keys, monkeypatch):
    """seal_file and the test seal also seal to the checked keys (-r), not to the path."""
    calls: list[list[str]] = []
    real_run = sealed_log.subprocess.run

    def spy(args, *a, **kw):
        calls.append(list(args))
        return real_run(args, *a, **kw)

    monkeypatch.setattr(sealed_log.subprocess, "run", spy)
    src = tmp_path / "old.jsonl"
    src.write_text('{"tool": "x"}\n')
    seal_file(src, tmp_path / "old.jsonl.age", recipients_path=audit_keys.recipients)
    age_calls = [c for c in calls if c[0] == config.AGE_BIN]
    assert age_calls and all(c[1:] == ["-r", audit_keys.recipient] for c in age_calls)
