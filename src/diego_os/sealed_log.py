"""Sealed log (`dos-sealed-v1`): every record is encrypted with age to PUBLIC keys whose private key does NOT live
on this server. Whoever takes the file (or the whole server, service account included) cannot read it: only Diego,
on his machine, with the private key from his personal 1Password vault (the same offline-key model as
docs/diego-os/02-location.md).

Format: one line per record, `dos-sealed-v1 <base64 of an age file>\\n`. Before encrypting, the compact JSON is
padded with spaces up to a multiple of `pad` bytes: the line length does not reveal the record's length (which
tool, which client, how long it took).

Rules:
- Plaintext only travels over stdin to `age -r <key> [-r <key>…]`: never in argv, the environment or on disk.
  The keys are EXACTLY the ones that passed the check (and the pinning): age never reads the recipients file
  again, so changing it between the check and the seal (or in place, with the same size and the old mtime)
  does not change who it is sealed to.
- Recipients (default config.AUDIT_RECIPIENTS): every non-comment line is `age1…`, `ssh-ed25519 …` or
  `ssh-rsa …`. The file is rejected if:
  - it carries anything that looks like a private key (AGE-SECRET-KEY, PRIVATE KEY);
  - others can write it (the file or its folder): whoever changes the public key could read what comes after;
  - some public key belongs to a key whose private half IS on this server (the backup one, which the service
    account reads; the ssh host keys; those in ~/.ssh and in ~/.config/diego-os with their private key next to
    them, e.g. tenaz-sshd/ssh_host_ed25519_key.pub): with it anyone with a shell here could read the log;
  - with `pinned` (the remote: server.audit_recipient_sha256), some key is not pinned. A key's fingerprint:
    hex SHA-256 of "<type> <base64>" (ssh, no comment) or of the string "age1…" (age). Whoever manages to swap the
    file for THEIR public key receives nothing: sealing stops;
  - age cannot seal to it (a real test seal: a typo in the bech32 or a truncated ssh key pass the format check,
    but age rejects them).
- Without valid recipients, or if age fails, the record is DROPPED. There is never a plaintext fallback.
- append() never raises: it returns False if the record was not sealed. After a failure, `available` is False
  until a test seal (at most one every probe_interval seconds) or the next append succeeds: whoever depends on
  the log (the remote) stops serving instead of serving without a record.
- Writing: under the file's flock (across processes and instances), a whole line or nothing. If the write fails
  or comes up short, the file is truncated back to its previous size; and if the last byte is not "\\n" (a process
  that died mid-line), the new line starts with one: a broken line never makes the next record unreadable.
- age never runs on an event loop thread: there `reason` only does the check without a test seal (and does not
  store it) and `available` does not launch the recovery seal. append() and the rest are called from worker threads.

Reading (only on Diego's machine): read_sealed(file, identity) or `diego-os audit-read`.
Old plaintext logs: seal_file() or `diego-os audit-seal` (seals and then `shred -u`).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from . import config

MAGIC = "dos-sealed-v1"
AGE_HEADER = b"age-encryption.org/v1\n"
# age needs nothing from the environment to encrypt to recipients or to decrypt with a file.
AGE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
AGE_TIMEOUT_SECONDS = 10.0
SEAL_FILE_TIMEOUT_SECONDS = 600.0
MAX_RECIPIENTS_BYTES = 64 * 1024
MAX_IDENTITY_BYTES = 32 * 1024  # fits easily in a pipe buffer (written before launching age)
MAX_LINE_BYTES = 1024 * 1024
PROBE_INTERVAL_SECONDS = 5.0

_AGE_RECIPIENT = re.compile(r"^age1[0-9a-z]{50,}$")
_SSH_RECIPIENT = re.compile(r"^(?:ssh-ed25519|ssh-rsa) AAAA[0-9A-Za-z+/]+={0,3}(?: [^\r\n]*)?$")
_PRIVATE_MARKERS = ("AGE-SECRET-KEY", "PRIVATE KEY")

# Reasons (short, no paths or content): gateway_status shows them as is.
RECIPIENTS_MISSING = "recipients_missing"
RECIPIENTS_UNREADABLE = "recipients_unreadable"
RECIPIENTS_INSECURE = "recipients_insecure_permissions"
RECIPIENTS_PRIVATE_KEY = "private_key_in_recipients"
RECIPIENTS_EMPTY = "recipients_empty"
RECIPIENTS_INVALID = "recipients_invalid"
RECIPIENTS_REJECTED = "recipients_rejected_by_age"
RECIPIENTS_DECRYPTABLE = "recipient_decryptable_on_server"
RECIPIENTS_NOT_PINNED = "recipient_not_pinned"
AGE_MISSING = "age_missing"
SEAL_FAILED = "last_seal_failed"


class SealError(RuntimeError):
    """seal_file/read_sealed error. The message only carries reasons and paths, never content."""


def private_dir(path: Path) -> None:
    """Creates the folder 0700 if it does not exist. An existing one is left alone: it may be shared (e.g.
    ~/.local/state/diego-os) and the files written in it are already 0600."""
    if path.is_dir():
        return
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _recipients_signature(path: Path) -> tuple[int, ...] | None:
    """What changes if someone touches the file or its folder. ctime included: rewriting it in place with the same
    size and restoring the mtime with utime changes the ctime (which an unprivileged process cannot set)."""
    try:
        st = os.stat(path)
        parent = os.stat(path.parent)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_uid,
            parent.st_dev, parent.st_ino, parent.st_mode, parent.st_uid)


def _key_material(line: str) -> str | None:
    """The key of a recipient line (no comment), or None if the line is not a recipient."""
    if _AGE_RECIPIENT.fullmatch(line):
        return line
    if _SSH_RECIPIENT.fullmatch(line):
        kind, blob = line.split()[:2]
        return f"{kind} {blob}"
    return None


def _public_keys(text: str) -> set[str]:
    return {key for raw in text.splitlines() if (key := _key_material(raw.strip())) is not None}


MAX_HELD_SCAN = 512  # cap on .pub files checked under ~/.config/diego-os


def _on_event_loop() -> bool:
    """True if this thread runs an asyncio loop (age is never launched there: it would block every connection)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def recipient_fingerprint(key: str) -> str:
    """Fingerprint to pin a recipient: hex SHA-256 of "<type> <base64>" (ssh, no comment) or of "age1…"."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def recipient_fingerprints(path: Path | str) -> list[str]:
    """Fingerprints of the keys in a recipients file (without validating it). For check-config and the docs:
    a public key is not secret."""
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_RECIPIENTS_BYTES).decode("utf-8", "replace")
    except OSError:
        return []
    return sorted({recipient_fingerprint(key) for key in _public_keys(text)})


def _pubs_with_private_sibling(root: Path) -> list[Path]:
    """The .pub files under `root` (not following folder symlinks) whose private key (same name without .pub) exists."""
    found: list[Path] = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".pub"):
                found.append(Path(folder) / name)
        if len(found) >= MAX_HELD_SCAN:
            break
    return [p for p in found[:MAX_HELD_SCAN] if p.with_suffix("").exists()]


def held_key_files() -> list[Path]:
    """Public keys whose PRIVATE key lives on this server: the backup one (the service account reads its private key
    for the restore test), the ssh host keys, and those in ~/.ssh and ~/.config/diego-os (e.g. the tenaz-sshd host
    key) that have their private key next to them."""
    files = [config.BACKUP_RECIPIENT, *sorted(Path("/etc/ssh").glob("ssh_host_*_key.pub"))]
    files += [p for p in sorted((config.HOME / ".ssh").glob("*.pub")) if p.with_suffix("").exists()]
    files += _pubs_with_private_sibling(config.HOME / ".config" / "diego-os")
    return files


def server_held_keys(files: Iterable[Path] | None = None) -> set[str]:
    """Keys (type + material) from held_key_files(). A file that cannot be read is ignored (e.g. ~/.ssh,
    hidden inside the service sandbox: check-config, which runs outside, checks it there)."""
    keys: set[str] = set()
    for path in held_key_files() if files is None else files:
        try:
            with open(path, "rb") as f:
                text = f.read(MAX_RECIPIENTS_BYTES).decode("utf-8", "replace")
        except OSError:
            continue
        keys |= _public_keys(text)
    return keys


def _age_recipient_args(keys: Iterable[str]) -> list[str]:
    """`-r <key>` for each already-checked key (a public key is not secret: it can go in argv)."""
    args: list[str] = []
    for key in sorted(keys):
        args += ["-r", key]
    return args


def _probe_seal(age: str, keys: Iterable[str]) -> bool:
    """A real test seal to those keys (`age -r …`) over an empty input, thrown away."""
    args = _age_recipient_args(keys)
    if not args:
        return False
    try:
        proc = subprocess.run([age, *args], input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=dict(AGE_ENV), timeout=AGE_TIMEOUT_SECONDS, check=False, close_fds=True)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.startswith(AGE_HEADER)


def recipient_keys(path: Path, age_bin: str | None = None, *, held_keys: Iterable[str] | None = None,
                   probe: bool = True, pinned: Iterable[str] | None = None) -> tuple[str | None, frozenset[str]]:
    """(reason, keys): reason None if the file can be used for sealing, and then the keys (type + material, no
    comment) it seals to; otherwise the (short) reason and no keys. See check_recipients."""
    age = age_bin or config.AGE_BIN
    none: frozenset[str] = frozenset()
    if not os.access(age, os.X_OK):
        return AGE_MISSING, none
    try:
        st = os.stat(path)
        parent = os.stat(path.parent)
    except FileNotFoundError:
        return RECIPIENTS_MISSING, none
    except OSError:
        return RECIPIENTS_UNREADABLE, none
    if not stat.S_ISREG(st.st_mode):
        return RECIPIENTS_UNREADABLE, none
    # Only the owner (or root) may change it: whoever changes the public key would read everything that comes after.
    if st.st_mode & 0o022 or st.st_uid not in (os.geteuid(), 0) or parent.st_uid not in (os.geteuid(), 0):
        return RECIPIENTS_INSECURE, none
    # A folder others can write lets them swap the file for another one (without the sticky bit, even that).
    if parent.st_mode & 0o002 or (parent.st_mode & 0o020 and not parent.st_mode & stat.S_ISVTX):
        return RECIPIENTS_INSECURE, none
    if st.st_size > MAX_RECIPIENTS_BYTES:
        return RECIPIENTS_INVALID, none
    try:
        # Read ONCE: what is checked is exactly what is used for sealing.
        with open(path, "rb") as f:
            text = f.read(MAX_RECIPIENTS_BYTES + 1).decode("utf-8")
    except UnicodeDecodeError:
        return RECIPIENTS_INVALID, none
    except OSError:
        return RECIPIENTS_UNREADABLE, none
    if len(text.encode("utf-8")) > MAX_RECIPIENTS_BYTES:
        return RECIPIENTS_INVALID, none
    if any(marker in text.upper() for marker in _PRIVATE_MARKERS):
        return RECIPIENTS_PRIVATE_KEY, none
    keys: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key = _key_material(line)
        if key is None:
            return RECIPIENTS_INVALID, none
        keys.add(key)
    if not keys:
        return RECIPIENTS_EMPTY, none
    if keys & set(server_held_keys() if held_keys is None else held_keys):
        return RECIPIENTS_DECRYPTABLE, none
    if pinned is not None and {recipient_fingerprint(k) for k in keys} - {p.strip().lower() for p in pinned}:
        return RECIPIENTS_NOT_PINNED, none
    if probe and not _probe_seal(age, keys):
        return RECIPIENTS_REJECTED, none
    return None, frozenset(keys)


def check_recipients(path: Path, age_bin: str | None = None, *, held_keys: Iterable[str] | None = None,
                     probe: bool = True, pinned: Iterable[str] | None = None) -> str | None:
    """None if the file can be used for sealing; otherwise the (short) reason. held_keys: forbidden public keys
    (default server_held_keys()); pinned: if given, every key must have its fingerprint (recipient_fingerprint) in
    this list (empty = none qualifies); probe: also, a test seal with age (to the keys read, with -r)."""
    return recipient_keys(path, age_bin, held_keys=held_keys, probe=probe, pinned=pinned)[0]


def _pad(data: bytes, pad: int) -> bytes:
    return data + b" " * (-len(data) % pad)


class SealedLog:
    """Append-only log sealed with age. Thread-safe; across processes (and instances) every line is written under
    the file's flock, with O_APPEND. pinned: allowed recipient fingerprints (None = not pinned, like the stdio
    gateway)."""

    def __init__(self, path: Path | str, recipients_path: Path | str | None = None, *,
                 age_bin: str | None = None, pad: int = 512, timeout: float = AGE_TIMEOUT_SECONDS,
                 probe_interval: float = PROBE_INTERVAL_SECONDS, pinned: Iterable[str] | None = None):
        self.path = Path(path)
        self.recipients_path = Path(recipients_path) if recipients_path is not None else config.AUDIT_RECIPIENTS
        self.pinned = frozenset(p.strip().lower() for p in pinned) if pinned is not None else None
        self.age_bin = age_bin or config.AGE_BIN
        self.pad = max(1, int(pad))
        self.timeout = timeout
        self.probe_interval = probe_interval
        self.dropped = 0
        self._lock = threading.Lock()
        # (file signature, reason, checked keys): sealing goes ONLY to those keys.
        self._checked: tuple[tuple[int, ...] | None, str | None, frozenset[str]] | None = None
        # After a failed append (age failed, could not write…): unavailable until something succeeds.
        self._failing = False
        self._next_probe = 0.0

    # --- recipients ---

    def _reason(self, *, blocking: bool = True) -> str | None:
        """Revalidates only if the file (or its folder) changed: if Diego installs it after startup, sealing starts
        without a restart; if someone makes it writable for others, sealing stops.
        blocking=False (on an event loop): no test seal and the result is not stored; the full check is done by
        the next append, which runs on a thread."""
        signature = _recipients_signature(self.recipients_path)
        checked = self._checked
        if checked is not None and signature is not None and checked[0] == signature:
            return checked[1]
        if not blocking:
            return check_recipients(self.recipients_path, self.age_bin, probe=False, pinned=self.pinned)
        reason, keys = recipient_keys(self.recipients_path, self.age_bin, pinned=self.pinned)
        self._checked = (signature, reason, keys)
        return reason

    def _keys(self) -> frozenset[str]:
        """The keys from the last good check (empty if there is none). Call after _reason()."""
        checked = self._checked
        return checked[2] if checked is not None and checked[1] is None else frozenset()

    @property
    def reason(self) -> str | None:
        """None if sealing is possible; otherwise why not (recipients_missing, private_key_in_recipients…). On an
        event loop thread it never launches age (see _reason)."""
        try:
            return self._reason(blocking=not _on_event_loop())
        except Exception:  # noqa: BLE001 - never breaks the caller
            return RECIPIENTS_UNREADABLE

    @property
    def failing(self) -> bool:
        """True if the last sealing attempt failed (and there has been no good one since)."""
        return self._failing

    @property
    def available(self) -> bool:
        """True if sealing is possible: valid recipients and, if the last append failed, a good test seal.
        On an event loop thread there is no test seal: after a failure it gives False (a thread recovers it)."""
        if self.reason is not None:
            return False
        if not self._failing:
            return True
        return False if _on_event_loop() else self._recover()

    def _mark_failed(self) -> None:
        self.dropped += 1
        self._failing = True
        self._next_probe = time.monotonic() + self.probe_interval

    def _recover(self) -> bool:
        """Test seal (without writing any record) and opening the file for append. At most one every
        probe_interval seconds: an abuser cannot multiply age's work."""
        with self._lock:
            if not self._failing:
                return True
            now = time.monotonic()
            if now < self._next_probe:
                return False
            self._next_probe = now + self.probe_interval
            try:
                if self._reason() is not None or self._seal(b" " * self.pad) is None:
                    return False
                private_dir(self.path.parent)
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                os.close(fd)
            except Exception:  # noqa: BLE001 - still unavailable
                return False
            self._failing = False
            return True

    # --- writing ---

    def _seal(self, plaintext: bytes) -> bytes | None:
        """Seals to the keys from the last check (never rereads the file: what was checked is what is used)."""
        args = _age_recipient_args(self._keys())
        if not args:
            return None
        try:
            proc = subprocess.run([self.age_bin, *args], input=plaintext,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(AGE_ENV),
                                  timeout=self.timeout, check=False, close_fds=True)
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0 or not proc.stdout.startswith(AGE_HEADER):
            return None
        return proc.stdout

    def _write(self, line: bytes) -> None:
        """A whole line or nothing, under the file's flock (the service, the CLI and another instance write to the
        same one): if the write fails or comes up short, it is truncated back to the previous size. If the last
        line was left broken (a process that died mid-write), the new one starts on its own line."""
        private_dir(self.path.parent)
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            if st.st_mode & 0o077:
                os.fchmod(fd, 0o600)
            size = st.st_size
            if size and os.pread(fd, 1, size - 1) != b"\n":
                line = b"\n" + line
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError(errno.EIO, "short write")
                    view = view[written:]
            except BaseException:
                with contextlib.suppress(OSError):
                    os.ftruncate(fd, size)
                raise
        finally:
            os.close(fd)  # releases the flock

    def append(self, record: dict[str, Any]) -> bool:
        """Seals and appends a record. True only if the encrypted line was written. Never raises."""
        try:
            data = json.dumps(record, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            with self._lock:
                self.dropped += 1
            return False
        plaintext = _pad(data, self.pad)
        del data
        with self._lock:
            try:
                if self._reason() is not None:
                    self.dropped += 1
                    return False
                sealed = self._seal(plaintext)
                if sealed is None:
                    self._mark_failed()
                    return False
                self._write(f"{MAGIC} {base64.b64encode(sealed).decode('ascii')}\n".encode("ascii"))
                self._failing = False
                return True
            except Exception:  # noqa: BLE001 - the log never breaks its caller (nor writes to stdout)
                self._mark_failed()
                return False


# --- reading (Diego's machine) ---

def _decrypt(age_bin: str, identity: bytes, blob: bytes) -> bytes | None:
    """The identity travels through a pipe (/dev/fd/N): it is read only once (works with `--identity <(op read …)`)
    and never touches disk."""
    read_fd, write_fd = os.pipe()
    try:
        try:
            os.write(write_fd, identity)
        finally:
            os.close(write_fd)
        proc = subprocess.run([age_bin, "-d", "-i", f"/dev/fd/{read_fd}"], input=blob, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=dict(AGE_ENV), timeout=AGE_TIMEOUT_SECONDS,
                              check=False, pass_fds=(read_fd,))
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        os.close(read_fd)
    return proc.stdout if proc.returncode == 0 else None


def read_sealed(path: Path | str, identity_path: Path | str, *, age_bin: str | None = None
                ) -> Iterator[dict[str, Any]]:
    """Decrypts each line with `age -d -i <identity>` and yields its records, in order. A damaged line does not
    stop the read: it comes out as {"_corrupt": True, "_line": n, "_reason": "bad_prefix" | "bad_base64" |
    "decrypt_failed" | "bad_json"}."""
    age = age_bin or config.AGE_BIN
    try:
        identity = Path(identity_path).read_bytes()
    except OSError as exc:
        raise SealError(f"cannot read identity {identity_path}: {type(exc).__name__}") from None
    if len(identity) > MAX_IDENTITY_BYTES or not identity.strip():
        raise SealError(f"identity {identity_path} is empty or too large")
    try:
        with open(path, "rb") as f:
            for number, raw in enumerate(f, start=1):
                line = raw.strip()
                if not line:
                    continue
                yield _read_line(age, identity, number, line)
    except OSError as exc:
        raise SealError(f"cannot read {path}: {type(exc).__name__}") from None


def _read_line(age: str, identity: bytes, number: int, line: bytes) -> dict[str, Any]:
    def corrupt(reason: str) -> dict[str, Any]:
        return {"_corrupt": True, "_line": number, "_reason": reason}

    prefix, _, payload = line.partition(b" ")
    if prefix != MAGIC.encode() or not payload or len(line) > MAX_LINE_BYTES:
        return corrupt("bad_prefix")
    try:
        blob = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return corrupt("bad_base64")
    if not blob.startswith(AGE_HEADER):
        return corrupt("bad_base64")
    plaintext = _decrypt(age, identity, blob)
    if plaintext is None:
        return corrupt("decrypt_failed")
    try:
        record = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return corrupt("bad_json")
    return record if isinstance(record, dict) else corrupt("bad_json")


# --- sealing old plaintext logs ---

def seal_file(src: Path | str, dst: Path | str, *, recipients_path: Path | str | None = None,
              age_bin: str | None = None) -> int:
    """Encrypts a whole file with age (to the checked keys, `-r`) into dst (0600; never overwrites). Checks that dst
    is not empty, starts with the age header and is larger than src. Does NOT delete src. Returns dst's bytes."""
    src, dst = Path(src), Path(dst)
    recipients = Path(recipients_path) if recipients_path is not None else config.AUDIT_RECIPIENTS
    age = age_bin or config.AGE_BIN
    reason, keys = recipient_keys(recipients, age)
    if reason is not None:
        raise SealError(f"cannot seal: {reason}")
    try:
        src_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise SealError(f"cannot open {src}: {type(exc).__name__}") from None
    try:
        src_stat = os.fstat(src_fd)
        if not stat.S_ISREG(src_stat.st_mode):
            raise SealError(f"{src} is not a regular file")
        try:
            dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except FileExistsError:
            raise SealError(f"{dst} already exists (refusing to overwrite)") from None
        except OSError as exc:
            raise SealError(f"cannot create {dst}: {type(exc).__name__}") from None
        ok = False
        try:
            os.fchmod(dst_fd, 0o600)
            try:
                proc = subprocess.run([age, *_age_recipient_args(keys)], stdin=src_fd, stdout=dst_fd,
                                      stderr=subprocess.DEVNULL, env=dict(AGE_ENV),
                                      timeout=SEAL_FILE_TIMEOUT_SECONDS, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                raise SealError(f"age failed: {type(exc).__name__}") from None
            if proc.returncode != 0:
                raise SealError(f"age failed (exit {proc.returncode})")
            os.fsync(dst_fd)
            size = os.fstat(dst_fd).st_size
            with open(dst, "rb") as check:
                header = check.read(len(AGE_HEADER))
            if size == 0 or header != AGE_HEADER or size <= src_stat.st_size:
                raise SealError(f"{dst} is not a complete age file")
            ok = True
            return size
        finally:
            os.close(dst_fd)
            if not ok:
                dst.unlink(missing_ok=True)
    finally:
        os.close(src_fd)
