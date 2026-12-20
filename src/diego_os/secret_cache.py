"""Shared secret cache, in RAM ONLY, for Diego OS's short-lived processes (part C, 2026-12-18).

Why: `diego-os-mcp` over stdio (Hermes launches it ~6 times a day from its scripts), the adapters, `brief-context`,
`attest money/teams` and the watchdog read the same 1Password secrets on EVERY start; together with the Hermes crons
they used up the account's daily limit. With this cache, one read serves everyone for its TTL.

Why files on tmpfs and not a `diego-os-secretd` with a socket: no other service to watch and no protocol of our own,
and the trust boundary is the one that already exists (any diego process can read the service account token and
`op read` the whole vault). If the cache cannot be used safely, it is simply not used.

Rules:
- Folder `$XDG_RUNTIME_DIR/diego-os/secret-cache/` (if the variable is missing, /run/user/<uid>): must be on tmpfs or
  ramfs (otherwise it is not used: never to disk), both folders 0700 and ours, files 0600 and ours, never following
  links (everything through a folder descriptor).
- One file per reference, named by sha256 (never the reference text); inside, the value and the time.
- TTL (default 6 h): fresh. Up to 24 h: only if both backends fail, and with a warning (secrets.py). Older: deleted.
- secrets.py decides which references NEVER go in (the backup private key and any private key).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

SCHEMA = 1
DEFAULT_TTL_SECONDS = 6 * 3600
STALE_MAX_SECONDS = 24 * 3600
MIN_TTL_SECONDS = 60
MAX_ENTRY_BYTES = 64 * 1024
FUTURE_SKEW_SECONDS = 300
RAM_FILESYSTEMS = frozenset({"tmpfs", "ramfs"})
SUBDIRS = ("diego-os", "secret-cache")


class CacheUnusable(Exception):
    """The cache cannot be used safely (short reason, no secrets or references)."""


@dataclass(frozen=True)
class Entry:
    value: str
    age: float          # seconds since it was read from 1Password
    fresh: bool         # age <= ttl


def runtime_dir(environ: Mapping[str, str] = os.environ) -> Path | None:
    raw = environ.get("XDG_RUNTIME_DIR")
    if raw:
        return Path(raw) if os.path.isabs(raw) else None
    fallback = Path(f"/run/user/{os.geteuid()}")
    return fallback if fallback.is_dir() else None


def ttl_from_env(environ: Mapping[str, str] = os.environ) -> int:
    raw = environ.get("DIEGO_OS_SECRET_CACHE_TTL_SECONDS", "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_TTL_SECONDS
    return max(MIN_TTL_SECONDS, min(value, STALE_MAX_SECONDS))


def entry_name(reference: str) -> str:
    return hashlib.sha256(b"diego-os/secret-cache/v1\0" + reference.encode("utf-8")).hexdigest()


def _unescape_mountinfo(field: str) -> str:
    return field.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def filesystem_type(path: Path, mountinfo: Path = Path("/proc/self/mountinfo")) -> str | None:
    """Filesystem type of the mount that contains `path` (the longest mount point that covers it)."""
    real = os.path.realpath(path)
    best: tuple[int, str] | None = None
    try:
        lines = mountinfo.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        left, sep, right = line.partition(" - ")
        fields = left.split()
        if not sep or len(fields) < 5 or not right.split():
            continue
        point = _unescape_mountinfo(fields[4])
        covers = real == point or point == "/" or real.startswith(point.rstrip("/") + "/")
        if covers and (best is None or len(point) >= best[0]):
            best = (len(point), right.split()[0])
    return best[1] if best else None


def filesystem_type_of_fd(fd: int, mountinfo: Path = Path("/proc/self/mountinfo")) -> str | None:
    """Filesystem type of the OPEN descriptor (by st_dev ↔ mountinfo major:minor), not of a path."""
    st = os.fstat(fd)
    dev = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
    try:
        lines = mountinfo.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        left, sep, right = line.partition(" - ")
        fields = left.split()
        if sep and len(fields) >= 3 and fields[2] == dev and right.split():
            return right.split()[0]
    return None


def _check_dir(fd: int, what: str) -> None:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise CacheUnusable(f"{what} is not a directory owned by this user")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise CacheUnusable(f"{what} must be mode 0700")


class SharedCache:
    def __init__(self, base: Path, *, ttl: float = DEFAULT_TTL_SECONDS, stale_max: float = STALE_MAX_SECONDS,
                 clock: Callable[[], float] | None = None, fs_type: Callable[[Path], str | None] | None = None):
        self.base = base
        self.ttl = ttl
        self.stale_max = max(stale_max, ttl)
        self._clock = clock or time.time
        self._fs_type = fs_type or (lambda path: filesystem_type(path))
        self._verified = False

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> SharedCache | None:
        root = runtime_dir(environ)
        if root is None:
            return None
        return cls(root.joinpath(*SUBDIRS), ttl=ttl_from_env(environ))

    @property
    def path(self) -> Path:
        return self.base

    def _open_dir(self) -> int:
        """Descriptor of the cache folder (creates it 0700 if missing). Never follows a link."""
        root = self.base.parent.parent
        if not self._verified:
            kind = self._fs_type(root)
            if kind not in RAM_FILESYSTEMS:
                raise CacheUnusable(f"runtime dir is not tmpfs/ramfs ({kind or 'unknown'})")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(root, flags)
        except OSError as exc:
            raise CacheUnusable(f"runtime dir unavailable ({type(exc).__name__})") from None
        try:
            _check_dir(fd, "runtime dir")
            for name in SUBDIRS:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise CacheUnusable(f"cannot create cache dir ({type(exc).__name__})") from None
                try:
                    child = os.open(name, flags, dir_fd=fd)
                except OSError as exc:
                    raise CacheUnusable(f"cache dir unavailable ({type(exc).__name__})") from None
                os.close(fd)
                fd = child
                _check_dir(fd, name)
            # What counts is the open descriptor (not the path, which could change between the check and the open).
            if self._fs_type(self.base) not in RAM_FILESYSTEMS or filesystem_type_of_fd(fd) not in RAM_FILESYSTEMS:
                raise CacheUnusable("cache dir is not on tmpfs/ramfs")
        except BaseException:
            os.close(fd)
            raise
        self._verified = True
        return fd

    def get(self, reference: str) -> Entry | None:
        """The entry if it exists and is usable (fresh or ≤ stale_max); None otherwise. Damaged, foreign or expired entries are deleted."""
        name = entry_name(reference)
        dfd = self._open_dir()
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
            except FileNotFoundError:
                return None
            except OSError:
                self._unlink(dfd, name)
                return None
            try:
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077
                        or st.st_size > MAX_ENTRY_BYTES):
                    self._unlink(dfd, name)
                    return None
                raw = os.read(fd, MAX_ENTRY_BYTES + 1)
            except OSError as exc:
                raise CacheUnusable(f"cannot read cache entry ({type(exc).__name__})") from None
            finally:
                os.close(fd)
            try:
                doc = json.loads(raw.decode("utf-8"))
                ok = (isinstance(doc, dict) and doc.get("v") == SCHEMA and doc.get("ref") == name
                      and isinstance(doc.get("value"), str) and doc["value"]
                      and isinstance(doc.get("at"), (int, float)) and not isinstance(doc.get("at"), bool))
            except (UnicodeDecodeError, ValueError):
                ok = False
            if not ok:
                self._unlink(dfd, name)
                return None
            age = self._clock() - float(doc["at"])
            if age < -FUTURE_SKEW_SECONDS or age > self.stale_max:
                self._unlink(dfd, name)
                return None
            age = max(age, 0.0)
            return Entry(doc["value"], age, age <= self.ttl)
        finally:
            os.close(dfd)

    def put(self, reference: str, value: str) -> None:
        name = entry_name(reference)
        data = json.dumps({"v": SCHEMA, "ref": name, "at": self._clock(), "value": value}).encode("utf-8")
        if len(data) > MAX_ENTRY_BYTES:
            return
        dfd = self._open_dir()
        tmp = f".{name}.{os.urandom(6).hex()}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
            finally:
                os.close(fd)
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except OSError as exc:
            self._unlink(dfd, tmp)
            raise CacheUnusable(f"cannot write cache entry ({type(exc).__name__})") from None
        finally:
            data = b""
            os.close(dfd)

    def read_meta(self, name: str) -> dict | None:
        """NON-secret metadata (e.g. the numbers from `op service-account ratelimit`), same file rules."""
        dfd = self._open_dir()
        fname = f"meta-{name}.json"
        try:
            try:
                fd = os.open(fname, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
            except OSError:
                return None
            try:
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077
                        or st.st_size > MAX_ENTRY_BYTES):
                    return None
                raw = os.read(fd, MAX_ENTRY_BYTES + 1)
            except OSError:
                return None
            finally:
                os.close(fd)
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return None
            return doc if isinstance(doc, dict) else None
        finally:
            os.close(dfd)

    def write_meta(self, name: str, doc: dict) -> None:
        data = json.dumps(doc, sort_keys=True).encode("utf-8")
        dfd = self._open_dir()
        tmp = f".meta-{name}.{os.urandom(6).hex()}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            os.replace(tmp, f"meta-{name}.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        except OSError as exc:
            self._unlink(dfd, tmp)
            raise CacheUnusable(f"cannot write cache metadata ({type(exc).__name__})") from None
        finally:
            os.close(dfd)

    def clear(self) -> int:
        """Deletes all entries (after rotating a secret in 1Password). Returns how many."""
        dfd = self._open_dir()
        removed = 0
        try:
            for name in os.listdir(dfd):
                if len(name) == 64 and all(c in "0123456789abcdef" for c in name):
                    self._unlink(dfd, name)
                    removed += 1
        finally:
            os.close(dfd)
        return removed

    def drop(self, reference: str) -> None:
        dfd = self._open_dir()
        try:
            self._unlink(dfd, entry_name(reference))
        finally:
            os.close(dfd)

    @staticmethod
    def _unlink(dfd: int, name: str) -> None:
        try:
            os.unlink(name, dir_fd=dfd)
        except OSError:
            pass
