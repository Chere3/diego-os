"""Presence: casa | fuera | desconocido (home | away | unknown), no coordinates (docs/diego-os/15-presence.md).

The Smart Life geofence on Diego's phone flips a "flag" (one outlet of a Tuya power strip: "Llegué a casa" /
"Salí de casa"). The Smart Life snapshot (gateway/smartlife.py, every 5 min) reads it here and:

- REMOVES it from the snapshot (states.json and history): the smartlife.* tools are also published on the claude.ai
  remote, and Diego decided claude.ai must not know whether the house is empty. The whole device is removed, not
  just the outlet;
- writes the current state to `presence.json` (0600, inside the LUKS volume): read by the local MCP (Hermes stdio:
  `get_presence`, which does NOT exist on the remote) and the dashboard (owner role; the family gets 404);
- every casa ↔ fuera change is SEALED with age to the offline key (sealed_log.py, the same as the audit logs): who
  comes and goes from home is a routine; zephyr can append to the history but not read it. Without a seal it is
  dropped: never kept in clear.

Absent ≠ away: with no config, no recent snapshot or the flag offline, the state is `desconocido`. Automations act
only on an edge (when it changes), never on a level, and only low-harm ones.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from . import config

LOG = logging.getLogger(__name__)

CONFIG = Path(os.environ.get("DIEGO_OS_PRESENCE_CONFIG", config.HOME / ".config" / "diego-os" / "presence.toml"))
STATE = "presence.json"
SEALED = "presence-sealed"
VERSION = 1
CASA, FUERA, DESCONOCIDO = "casa", "fuera", "desconocido"
STATES = (CASA, FUERA, DESCONOCIDO)
MAX_AGE_SECONDS = 900               # snapshot every 5 min: three missing = unknown
SINCE_GRAIN_MINUTES = 5             # "since" rounded: no more precision is needed to switch something off
RETENTION_DAYS = 90                 # days of sealed history kept
MAX_STATE_BYTES = 4096
CODE_RE = re.compile(r"^switch(_[1-9])?$|^switch_backlight$")
NAME_LIMIT = 64


class PresenceConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Flag:
    device: str          # exact name in Smart Life (third-party text: compared, never interpreted)
    code: str            # switch_N or switch_backlight
    home: bool           # which value of `code` means "casa" (home)


def load_flag(path: Path | None = None) -> Flag | None:
    """None if it does not exist (no presence). Raises if it exists but is malformed or not private."""
    path = path or CONFIG
    try:
        st = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022 or st.st_uid != os.getuid():
        raise PresenceConfigError("presence.toml must be a regular file owned by this user, not writable by others")
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PresenceConfigError("presence.toml unreadable") from exc
    device, code, home = raw.get("device"), raw.get("code"), raw.get("home")
    if not isinstance(device, str) or not device.strip() or len(device) > NAME_LIMIT:
        raise PresenceConfigError("device must be a Smart Life device name (1-64 characters)")
    if not isinstance(code, str) or not CODE_RE.fullmatch(code):
        raise PresenceConfigError("code must be switch, switch_N or switch_backlight")
    if not isinstance(home, bool):
        raise PresenceConfigError("home must be true or false (the value of code that means 'casa')")
    return Flag(device.strip(), code, home)


def _is_flag(device: dict[str, Any], flag: Flag) -> bool:
    name = device.get("name")
    return isinstance(name, str) and name.strip().casefold() == flag.device.casefold()


def strip_flag(devices: list[dict[str, Any]], flag: Flag | None) -> list[dict[str, Any]]:
    """The snapshot without the flag device (the whole device)."""
    return devices if flag is None else [d for d in devices if not _is_flag(d, flag)]


def derive(devices: list[dict[str, Any]], flag: Flag) -> str:
    matches = [d for d in devices if _is_flag(d, flag)]
    if len(matches) != 1 or matches[0].get("online") is not True:   # two with the same name: no guessing
        return DESCONOCIDO
    value = (matches[0].get("status") or {}).get(flag.code)
    if not isinstance(value, bool):
        return DESCONOCIDO
    return CASA if value == flag.home else FUERA


def _floor(now: datetime) -> datetime:
    return now.replace(minute=now.minute - now.minute % SINCE_GRAIN_MINUTES, second=0, microsecond=0)


def _read_own(directory: Path) -> dict[str, Any] | None:
    try:
        fd = os.open(directory / STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except (FileNotFoundError, OSError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = os.read(fd, MAX_STATE_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_STATE_BYTES:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(doc, dict) or doc.get("v") != VERSION or doc.get("state") not in STATES:
        return None
    if doc.get("known") not in (CASA, FUERA, None):
        return None
    return doc


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def default_sealer(directory: Path, now: datetime) -> Callable[[dict[str, Any]], bool]:
    """One sealed file per month, to the audit log keys (pinned by fingerprint, like the remote)."""
    from .sealed_log import SealedLog, private_dir

    folder = directory / SEALED
    private_dir(folder)
    log = SealedLog(folder / f"{now:%Y-%m}.sealed", pinned=config.PRESENCE_AUDIT_PINS or None)
    return log.append


def _prune_sealed(directory: Path, today: date) -> None:
    folder = directory / SEALED
    oldest = (today - timedelta(days=RETENTION_DAYS)).strftime("%Y-%m")
    try:
        names = os.listdir(folder)
    except FileNotFoundError:
        return
    for name in names:
        m = re.fullmatch(r"(\d{4}-\d{2})\.sealed", name)
        if m and m.group(1) < oldest:
            (folder / name).unlink(missing_ok=True)


def record(directory: Path, devices: list[dict[str, Any]], flag: Flag, now: datetime,
           seal: Callable[[dict[str, Any]], bool] | None = None) -> dict[str, Any]:
    """Writes the current state and, if it changed casa ↔ fuera, seals the change. Returns what was written."""
    now = now.astimezone(config.TZ)
    state = derive(devices, flag)
    prev = _read_own(directory)
    if prev is None:
        # First reading (or a damaged file): it is a baseline, not a change. Nothing is sealed or triggered; "since"
        # stays unknown until the first real change.
        known = state if state in (CASA, FUERA) else None
        doc = {"v": VERSION, "state": state, "known": known, "since": None,
               "sampled_at": now.isoformat(timespec="seconds"), "changed": False}
        _write_atomic(directory / STATE, json.dumps(doc, sort_keys=True).encode())
        return doc
    known, since = prev.get("known"), prev.get("since")
    changed = state in (CASA, FUERA) and known is not None and state != known
    if state in (CASA, FUERA) and known is None:   # first known reading after starting as "desconocido"
        known = state
    if changed:
        since = _floor(now).isoformat(timespec="minutes")
        sealer = seal or default_sealer(directory, now)
        if not sealer({"ts": now.isoformat(timespec="seconds"), "from": known, "to": state}):
            LOG.warning("presence transition not sealed (dropped; never stored in clear)")
        known = state
    doc = {"v": VERSION, "state": state, "known": known, "since": since,
           "sampled_at": now.isoformat(timespec="seconds"), "changed": changed}
    _write_atomic(directory / STATE, json.dumps(doc, sort_keys=True).encode())
    _prune_sealed(directory, now.date())
    return doc


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else None


def read_current(directory: Path, now: datetime | None = None, max_age: float = MAX_AGE_SECONDS) -> dict[str, Any]:
    """{state, since, sampled_at, reason?}. `since`: since when it is `casa` or `fuera` (rounded to 5 min)."""
    now = (now or datetime.now(config.TZ)).astimezone(config.TZ)
    doc = _read_own(directory)
    if doc is None:
        return {"state": DESCONOCIDO, "since": None, "sampled_at": None, "reason": "no_presence_yet"}
    sampled = _aware(doc.get("sampled_at"))
    if sampled is None or not -120 <= (now - sampled).total_seconds() <= max_age:
        return {"state": DESCONOCIDO, "since": None, "sampled_at": doc.get("sampled_at") if sampled else None,
                "reason": "stale"}
    state = doc["state"]
    since = _aware(doc.get("since"))
    out: dict[str, Any] = {"state": state, "since": since.isoformat(timespec="minutes") if since and state != DESCONOCIDO else None,
                           "sampled_at": sampled.isoformat(timespec="seconds")}
    if state == DESCONOCIDO:
        out["reason"] = "flag_unavailable"
    return out
