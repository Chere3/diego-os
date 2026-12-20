"""Smart Life (Tuya) via snapshot: one writer outside the gateway and read-only readers inside.

Why this way: `devices.py list` may rewrite its renewed token (~/.config/hermes/smartlife.json, tmp + replace),
and that requires writing to the folder where the 1Password service account token lives. The remote MCP (claude.ai)
can never write there. So:

- Writer (`diego-os smartlife-snapshot`, diego-os-smartlife-snapshot.timer every 5 min, with its own sandbox):
  runs `devices.py list`, cleans each device (only name, category, product, online and
  enum/numeric/boolean status codes, and ONLY for outlet, switch, light and AC categories: STATUS_CATEGORIES; for a
  camera or a gate only name, category and online; never ids, local keys or IPs) and writes to SNAPSHOT_DIR,
  inside the Diego OS LUKS volume (/srv/diego-os, 03-encryption.md):
    states.json              the latest state (atomic: tmp + replace, 0600)
    history/YYYY-MM-DD.jsonl one line per run: {"ts", "state"} if something changed, {"ts"} if not. "state" only keeps
                             online and the boolean switch / switch_N codes of STATUS_CATEGORIES (never door,
                             camera, sensors or timers). The first line of each day always has "state".
  If devices.py fails it writes nothing: the gap is "no data", never "off".
- Readers (gateway, the remote too): `smartlife.device_states` (states.json) and `smartlife.day` (online hours and
  on-hours per switch, and changes, for one day). They open the folder and each file without following symlinks (O_NOFOLLOW, with
  openat relative to the folder), without blocking on a FIFO (O_NONBLOCK), only regular files with a size cap, and
  clean everything they read again: the file was written by a process that runs third-party code with data from the
  cloud. Device names are set by anyone who shares the Tuya home: they are data, never instructions.

Absent ≠ zero: on_hours only counts time that was observed AND online; what was not observed (or offline) is unknown.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import date, datetime, timedelta
from datetime import time as dt_time
from pathlib import Path
from typing import Any

from .. import config
from ..sealed_log import private_dir
from .local import _ENUM, _STATUS_CODE, BadArguments, LocalSourceUnavailable, _name, _status_value

# Inside the LUKS volume (03-encryption.md): the history is a timeline of the house and never lives in the clear.
SNAPSHOT_DIR = Path("/srv/diego-os/smartlife")
DEFAULT_PYTHON = config.HOME / "proyectos" / "smartlife" / ".venv" / "bin" / "python"
DEFAULT_SCRIPT = config.HOME / "proyectos" / "smartlife" / "devices.py"
STATES = "states.json"
HISTORY = "history"
VERSION = 1

SAMPLE_SECONDS = 300          # the timer runs every 5 min
MAX_GAP_SECONDS = 900         # between two samples further apart than this, what is in between was not observed
RETENTION_DAYS = 40
MAX_STATES_BYTES = 1 << 20
MAX_HISTORY_BYTES = 8 << 20
MAX_HISTORY_LINES = 20_000
MAX_DEVICES = 500
MAX_STATUS_CODES = 60
MAX_TRANSITIONS = 300
FUTURE_SKEW_SECONDS = 120

SWITCH_CODE = re.compile(r"^switch(_\d{1,2})?$")
# Tuya categories whose status codes do go out: kg switch, cz outlet, pc power strip, dj light, kt AC.
# ALLOW list: a new or unknown category (camera sp, gate ckmkzq, IR remote wnykq…) only gives name,
# category, product and online. On a gate, switch_1 IS the door relay.
STATUS_CATEGORIES = frozenset({"kg", "cz", "pc", "dj", "kt"})
EARLIEST_DAY = date(2000, 1, 1)
LATEST_DAY = date(2100, 1, 1)
HISTORY_FILE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.jsonl$")
DEVICE_NAME_LIMIT = 64


class SnapshotError(RuntimeError):
    """Safe message (no device data or secret paths): the CLI prints it."""


# --- cleaning (the same when writing and reading) ---------------------------------------------------------------

def clean_device(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    device: dict[str, Any] = {}
    if (name := _name(raw.get("name"), DEVICE_NAME_LIMIT)) is None:
        return None
    device["name"] = name
    if isinstance(raw.get("category"), str) and _ENUM.fullmatch(raw["category"]):
        device["category"] = raw["category"]
    if (product := _name(raw.get("product"))) is not None:
        device["product"] = product
    if isinstance(raw.get("online"), bool):
        device["online"] = raw["online"]
    status = raw.get("status")
    if isinstance(status, dict) and device.get("category") in STATUS_CATEGORIES:
        clean = {}
        for code, value in list(status.items())[:MAX_STATUS_CODES]:
            if isinstance(code, str) and _STATUS_CODE.fullmatch(code) and (v := _status_value(value)) is not None:
                clean[code] = v
        if clean:
            device["status"] = dict(sorted(clean.items()))
    return device


def clean_devices(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    devices: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw[:MAX_DEVICES]:
        device = clean_device(item)
        if device is None or device["name"] in seen:   # a repeated name would be ambiguous in the history: the first one wins
            continue
        seen.add(device["name"])
        devices.append(device)
    devices.sort(key=lambda d: d["name"])
    return devices


def project(devices: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """What the history keeps: online, category and boolean switches. No doors, cameras or sensors."""
    out: dict[str, dict[str, Any]] = {}
    for device in devices:
        entry: dict[str, Any] = {}
        if "category" in device:
            entry["category"] = device["category"]
        if isinstance(device.get("online"), bool):
            entry["online"] = device["online"]
        switches = {code: value for code, value in (device.get("status") or {}).items()
                    if SWITCH_CODE.fullmatch(code) and isinstance(value, bool)}
        if switches:
            entry["on"] = switches
        out[device["name"]] = entry
    return out


def clean_state(raw: Any) -> dict[str, dict[str, Any]] | None:
    if not isinstance(raw, dict):
        return None
    out: dict[str, dict[str, Any]] = {}
    for name, entry in list(raw.items())[:MAX_DEVICES]:
        clean_name = _name(name, DEVICE_NAME_LIMIT)
        if clean_name is None or clean_name != name or not isinstance(entry, dict):
            continue
        item: dict[str, Any] = {}
        if isinstance(entry.get("category"), str) and _ENUM.fullmatch(entry["category"]):
            item["category"] = entry["category"]
        if isinstance(entry.get("online"), bool):
            item["online"] = entry["online"]
        on = entry.get("on")
        if isinstance(on, dict) and item.get("category") in STATUS_CATEGORIES:
            switches = {c: v for c, v in list(on.items())[:MAX_STATUS_CODES]
                        if isinstance(c, str) and SWITCH_CODE.fullmatch(c) and isinstance(v, bool)}
            if switches:
                item["on"] = dict(sorted(switches.items()))
        out[name] = item
    return out


# --- writer -----------------------------------------------------------------------------------------------------

def run_devices(python: str | Path, script: str | Path, timeout: float) -> list[dict[str, Any]]:
    """`devices.py list` (never export-local), cleaned. No devices = failure (never an empty snapshot)."""
    env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG") if k in os.environ}
    try:
        proc = subprocess.run([str(python), str(script), "list"], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, env=env, cwd=os.path.dirname(str(script)), check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise SnapshotError("devices.py failed to run") from None
    if proc.returncode != 0:
        raise SnapshotError(f"devices.py exited {proc.returncode}")
    raw = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines()[:MAX_DEVICES]:
        try:
            raw.append(json.loads(line))
        except (ValueError, RecursionError):
            continue
    devices = clean_devices(raw)
    if not devices:
        raise SnapshotError("devices.py returned no devices")
    return devices


def _write_atomic(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _append_line(path: Path, record: dict[str, Any]) -> None:
    line = (json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SnapshotError("history file is not a regular file")
        os.write(fd, line)          # a single write per line: O_APPEND keeps it whole
    finally:
        os.close(fd)


def write_snapshot(devices: list[dict[str, Any]], directory: Path = SNAPSHOT_DIR,
                   now: datetime | None = None) -> dict[str, Any]:
    now = (now or datetime.now(config.TZ)).astimezone(config.TZ)
    devices = clean_devices(devices)
    if not devices:
        raise SnapshotError("no devices")
    # Presence (presence.py): the geofence flag is taken out of the snapshot BEFORE writing it (smartlife.* also
    # reaches claude.ai) and its state goes separately. Bad config = no presence, but the snapshot goes on.
    from .. import presence

    try:
        flag = presence.load_flag()
    except presence.PresenceConfigError as exc:
        print(f"diego-os smartlife-snapshot: presence off: {exc}", file=sys.stderr)
        flag = None
    full = devices
    devices = presence.strip_flag(devices, flag)
    if not devices:
        raise SnapshotError("no devices")
    private_dir(directory)
    history = directory / HISTORY
    private_dir(history)
    ts = now.isoformat(timespec="seconds")
    _write_atomic(directory / STATES, json.dumps(
        {"v": VERSION, "sampled_at": ts, "devices": devices}, ensure_ascii=False, sort_keys=True).encode("utf-8"))
    state = project(devices)
    day_file = history / f"{now.date().isoformat()}.jsonl"
    try:
        previous = _last_state(_read_lines(directory, now.date()))
    except LocalSourceUnavailable:          # odd or huge file: start with a full state
        previous = None
    changed = previous is None or previous[1] != state
    _append_line(day_file, {"ts": ts, "state": state} if changed else {"ts": ts})
    _prune(history, now.date())
    result: dict[str, Any] = {"sampled_at": ts, "devices": len(devices), "history": "state" if changed else "heartbeat"}
    if flag is not None:
        try:
            result["presence"] = "changed" if presence.record(directory, full, flag, now)["changed"] else "same"
        except OSError as exc:
            print(f"diego-os smartlife-snapshot: presence not written ({type(exc).__name__})", file=sys.stderr)
            result["presence"] = "error"
    return result


def _prune(history: Path, today: date) -> None:
    oldest = today - timedelta(days=RETENTION_DAYS)
    for entry in os.scandir(history):
        match = HISTORY_FILE.fullmatch(entry.name)
        if not match or not entry.is_file(follow_symlinks=False):
            continue
        try:
            if date.fromisoformat(match.group(1)) < oldest:
                os.unlink(entry.path)
        except (ValueError, OSError):
            continue


# --- readers ----------------------------------------------------------------------------------------------------

def _open_dir(path: Path, dir_fd: int | None = None) -> int | None:
    """The folder without following symlinks in its last component. None if it does not exist."""
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise LocalSourceUnavailable("snapshot unreadable") from None


def _read_at(dir_fd: int, name: str, limit: int) -> bytes | None:
    """None if it does not exist. Relative to dir_fd, without following symlinks, without blocking (a FIFO opens at once and is
    rejected) and only regular files of up to `limit` bytes."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise LocalSourceUnavailable("snapshot unreadable") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise LocalSourceUnavailable("snapshot unreadable")
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > limit:
                raise LocalSourceUnavailable("snapshot unreadable")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_file(directory: Path, name: str, limit: int, *, history: bool = False) -> bytes | None:
    base = _open_dir(directory)
    if base is None:
        return None
    try:
        if not history:
            return _read_at(base, name, limit)
        sub = _open_dir(Path(HISTORY), dir_fd=base)
        if sub is None:
            return None
        try:
            return _read_at(sub, name, limit)
        finally:
            os.close(sub)
    finally:
        os.close(base)


def _loads(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):            # RecursionError: [[[[…]]]] nested on purpose
        raise LocalSourceUnavailable("snapshot unreadable") from None


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    return ts.astimezone(config.TZ) if ts.tzinfo else None


def _device_filter(device: Any) -> str | None:
    if device is None:
        return None
    if not isinstance(device, str) or not device.strip() or len(device) > DEVICE_NAME_LIMIT:
        raise BadArguments("device must be a device name (1-64 characters)")
    return device.strip().casefold()


def read_states(directory: Path, max_age_seconds: float, device: Any = None,
                now: datetime | None = None) -> dict[str, Any]:
    wanted = _device_filter(device)
    now = (now or datetime.now(config.TZ)).astimezone(config.TZ)
    raw = _read_file(directory, STATES, MAX_STATES_BYTES)
    if raw is None:
        raise LocalSourceUnavailable("no snapshot yet")
    doc = _loads(raw)
    if not isinstance(doc, dict) or doc.get("v") != VERSION:
        raise LocalSourceUnavailable("snapshot unreadable")
    sampled = _aware(doc.get("sampled_at"))
    if sampled is None:
        raise LocalSourceUnavailable("snapshot unreadable")
    age = (now - sampled).total_seconds()
    if age < -FUTURE_SKEW_SECONDS or age > max_age_seconds:
        raise LocalSourceUnavailable("snapshot stale")         # stale = no data, never "the last known"
    devices = clean_devices(doc.get("devices"))
    if not devices:
        raise LocalSourceUnavailable("snapshot empty")
    if wanted is not None:
        devices = [d for d in devices if d["name"].casefold() == wanted]
        if not devices:
            raise BadArguments("unknown device: call smartlife.device_states without device to list names")
    return {"sampled_at": sampled.isoformat(timespec="seconds"), "age_seconds": max(0, round(age)),
            "devices": devices, "count": len(devices)}


def _read_lines(directory: Path, day: date) -> list[tuple[datetime, dict[str, dict[str, Any]] | None]]:
    raw = _read_file(directory, f"{day.isoformat()}.jsonl", MAX_HISTORY_BYTES, history=True)
    if raw is None:
        return []
    out: list[tuple[datetime, dict[str, dict[str, Any]] | None]] = []
    last: datetime | None = None
    for line in raw.decode("utf-8", "replace").splitlines()[:MAX_HISTORY_LINES]:
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(record, dict):
            continue
        ts = _aware(record.get("ts"))
        if ts is None or (last is not None and ts <= last):
            continue
        state = clean_state(record["state"]) if "state" in record else None
        if "state" in record and state is None:
            continue
        out.append((ts, state))
        last = ts
    return out


def _last_state(lines: list[tuple[datetime, dict[str, dict[str, Any]] | None]]
                ) -> tuple[datetime, dict[str, dict[str, Any]]] | None:
    """The latest sample with its state (a heartbeat repeats the last full state)."""
    state = None
    result = None
    for ts, maybe in lines:
        if maybe is not None:
            state = maybe
        if state is not None:
            result = (ts, state)
    return result


def _replay(lines: list[tuple[datetime, dict[str, dict[str, Any]] | None]]
            ) -> list[tuple[datetime, dict[str, dict[str, Any]]]]:
    samples, state = [], None
    for ts, maybe in lines:
        if maybe is not None:
            state = maybe
        if state is not None:                 # a heartbeat before the file's first state says nothing
            samples.append((ts, state))
    return samples


def _hours(seconds: float) -> float:
    return round(seconds / 3600, 2)


def day_summary(directory: Path, day: date, device: Any = None, now: datetime | None = None) -> dict[str, Any]:
    wanted = _device_filter(device)
    if not EARLIEST_DAY <= day < LATEST_DAY:
        raise BadArguments(f"day must be between {EARLIEST_DAY} and {LATEST_DAY}")
    now = (now or datetime.now(config.TZ)).astimezone(config.TZ)
    start = datetime.combine(day, dt_time(0), config.TZ)
    end = datetime.combine(day + timedelta(days=1), dt_time(0), config.TZ)
    samples = _replay(_read_lines(directory, day))
    carry = _last_state(_read_lines(directory, day - timedelta(days=1)))
    if carry is not None and (not samples or carry[0] < samples[0][0]):
        samples.insert(0, carry)
    base: dict[str, Any] = {"day": day.isoformat(), "timezone": str(config.TZ), "sample_seconds": SAMPLE_SECONDS}

    observed_total = 0.0
    per: dict[str, dict[str, Any]] = {}
    transitions: list[dict[str, Any]] = []
    truncated = False
    in_day = 0
    for i, (ts, state) in enumerate(samples):
        nxt = samples[i + 1][0] if i + 1 < len(samples) else None
        stop = nxt if nxt is not None and (nxt - ts).total_seconds() <= MAX_GAP_SECONDS \
            else ts + timedelta(seconds=SAMPLE_SECONDS)
        lo, hi = max(ts, start), min(stop, end, now)
        seconds = max(0.0, (hi - lo).total_seconds())
        if start <= ts < end:
            in_day += 1
        observed_total += seconds
        for name, entry in state.items():
            if wanted is not None and name.casefold() != wanted:
                continue
            row = per.setdefault(name, {"observed": 0.0, "online": 0.0, "on": {}, "category": None})
            row["category"] = entry.get("category", row["category"])
            row["observed"] += seconds
            if entry.get("online") is True:
                row["online"] += seconds
                for code, value in (entry.get("on") or {}).items():
                    row["on"][code] = row["on"].get(code, 0.0) + (seconds if value else 0.0)
        # Changes: only between two consecutive observed samples, and that fall on this day.
        if i > 0 and start <= ts < end and (ts - samples[i - 1][0]).total_seconds() <= MAX_GAP_SECONDS:
            before = samples[i - 1][1]
            for name in sorted(state):
                if wanted is not None and name.casefold() != wanted:
                    continue
                old, new = before.get(name), state[name]
                if old is None:
                    continue
                changes: list[dict[str, Any]] = []
                if isinstance(old.get("online"), bool) and isinstance(new.get("online"), bool) \
                        and old["online"] != new["online"]:
                    changes.append({"online": new["online"]})
                old_on, new_on = old.get("on") or {}, new.get("on") or {}
                for code in sorted(set(old_on) & set(new_on)):
                    if old_on[code] != new_on[code]:
                        changes.append({"code": code, "on": new_on[code]})
                for change in changes:
                    if len(transitions) >= MAX_TRANSITIONS:
                        truncated = True
                        break
                    transitions.append({"time": ts.strftime("%H:%M"), "device": name, **change})

    if wanted is not None and not per:              # not present that day (or the name is wrong): no data, never an error
        return {**base, "device": device.strip(), "status": "no_data"}
    if observed_total <= 0 and not in_day:
        return {**base, "status": "no_data"}
    devices = []
    for name in sorted(per):
        row = per[name]
        item: dict[str, Any] = {"name": name}
        if row["category"]:
            item["category"] = row["category"]
        item["observed_hours"] = _hours(row["observed"])
        item["online_hours"] = _hours(row["online"])
        if row["on"]:
            item["on_hours"] = {code: _hours(s) for code, s in sorted(row["on"].items())}
        devices.append(item)
    out = {**base, "observed_hours": _hours(observed_total), "samples": in_day, "devices": devices,
           "transitions": transitions,
           "note": "on_hours counts only observed time while online; unobserved or offline time is unknown, not off."}
    if truncated:
        out["transitions_truncated"] = True
    return out


# --- CLI --------------------------------------------------------------------------------------------------------

def run_cli(python: str | None, script: str | None, directory: str | None, timeout: float,
            verbose: bool = False) -> int:
    devices = run_devices(python or DEFAULT_PYTHON, script or DEFAULT_SCRIPT, timeout)
    result = write_snapshot(devices, Path(directory) if directory else SNAPSHOT_DIR)
    if verbose:
        print(json.dumps(result))
    return 0
