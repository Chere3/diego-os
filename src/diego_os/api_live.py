"""LIVE data from the gateway for the dashboard (/os): a closed list of reads, never a generic proxy.

- Only the keys in LIVE: each is ONE read-only gateway tool with arguments built by the server (dates
  included). The client only picks the key and, for those that ask for it, a bounded YYYY-MM-DD day.
- Only the namespaces in LIVE_NAMESPACES (kasa, smartlife, alexa, oralb, money, hermes). Never Proton or Teams:
  they carry third-party text, not data to chart. The gateway rules (allowlist, attestation, scrub) stay the same.
- Every real call goes to the gateway's sealed audit log (via "api", client "dashboard"). Fail closed: if the
  log cannot seal, there is no call (503 audit_unavailable).
- In-memory cache per key (30 s to 5 min) with a single call in flight per key, and a cap on real calls per
  minute for the whole process: the dashboard refreshes often and Diego Money shares 60 requests/min.
- Absent ≠ zero: a remote that is down is 503 source_unavailable, never empty data.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

import anyio.to_thread

from . import config
from .gateway.store import AuditNotSealed

LIVE_NAMESPACES = ("kasa", "smartlife", "alexa", "oralb", "money", "hermes")
AUDIT_CLIENT_LABEL = "dashboard"
# Real calls per minute, PER NAMESPACE: paging through kasa/smartlife days (local) takes no quota from money (which
# shares 60/min with Hermes and the adapters) or from alexa.
CALLS_PER_MINUTE = 20
ERROR_TTL_SECONDS = 15.0
# A read waits for the one already in flight for its key, at most this long (alexa takes up to 45 s).
LOCK_WAIT_SECONDS = 60.0
# Above this, each insert prunes expired entries and free locks.
PRUNE_ABOVE = 64
# Shape of the gateway's own errors ({"error": "source_unavailable", "namespace": …}).
GATEWAY_ERROR_KEYS = frozenset({"error", "namespace", "reason", "argument", "message", "code", "see", "hint"})
TRUNCATED_MARK = "[TRUNCATED:"
# smartlife keeps 40 days of history; kasa.day reads the collector's database (months). Further back there is nothing.
MAX_DAY_BACK = 40


def _month_start(day: date, back: int = 0) -> date:
    index = day.year * 12 + day.month - 1 - back
    return date(index // 12, index % 12 + 1, 1)


def _this_month(today: date, _day: date | None) -> dict[str, Any]:
    return {"from": _month_start(today).isoformat(), "to": today.isoformat()}


def _day(_today: date, day: date | None) -> dict[str, Any]:
    assert day is not None
    return {"day": day.isoformat()}


def _none(_today: date, _day: date | None) -> dict[str, Any]:
    return {}


@dataclass(frozen=True)
class LiveSpec:
    tool: str
    ttl: float
    args: Callable[[date, date | None], dict[str, Any]] = _none
    needs_day: bool = False
    # Only hermes.listar_jobs returns text (a table). In the others, text that is not JSON is a remote error or a
    # truncated result: a gap, never its text.
    text_ok: bool = False

    @property
    def namespace(self) -> str:
        return self.tool.partition(".")[0] if "." in self.tool else "gateway"


LIVE: dict[str, LiveSpec] = {
    "kasa_realtime": LiveSpec("kasa.realtime", 30),
    "kasa_day": LiveSpec("kasa.day", 120, _day, needs_day=True),
    "smartlife_states": LiveSpec("smartlife.device_states", 60),
    "smartlife_day": LiveSpec("smartlife.day", 300, _day, needs_day=True),
    "alexa_bedroom": LiveSpec("alexa.get_bedroom_state", 120),
    "alexa_sensors": LiveSpec("alexa.get_all_sensor_data", 300),
    "oralb_status": LiveSpec("oralb.oralb_status", 300),
    # ~900 characters per session: more than ~25 exceeds the gateway's 25,000 cap and arrives truncated.
    "oralb_sessions": LiveSpec("oralb.oralb_sessions", 300, lambda _t, _d: {"limit": 25}),
    "money_net_worth": LiveSpec("money.get_net_worth", 300, lambda t, _d: {
        "from": _month_start(t, 11).isoformat(), "to": t.isoformat(), "granularity": "monthly"}),
    "money_cashflow": LiveSpec("money.get_cashflow", 300, _this_month),
    "money_spending": LiveSpec("money.spending_by_category", 300, _this_month),
    "money_card_usage": LiveSpec("money.get_credit_card_usage", 300),
    "money_savings": LiveSpec("money.get_monthly_savings", 300),
    "hermes_status": LiveSpec("hermes.estado_hermes", 120),
    "hermes_jobs": LiveSpec("hermes.listar_jobs", 120, text_ok=True),
    "gateway_status": LiveSpec("gateway_status", 120),
}
if not all(s.namespace == "gateway" or s.namespace in LIVE_NAMESPACES for s in LIVE.values()):
    raise RuntimeError("LIVE names a namespace outside LIVE_NAMESPACES")


class LiveError(Exception):
    """Error response safe for the client: HTTP status and a fixed word (never remote text)."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


_NOT_JSON = object()


def _payload(result: Any) -> Any:
    """The result's JSON, or _NOT_JSON with the text kept apart (see _text). The MCP SDK wraps text output as
    {"result": "<text>"} and publishes a list as one text block per item: each block is read separately."""
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict) and structured:
        if set(structured) == {"result"} and isinstance(structured["result"], str):
            return _parse_block(structured["result"])
        return structured
    blocks = [t for t in (getattr(c, "text", None) for c in getattr(result, "content", None) or [])
              if isinstance(t, str)]
    if len(blocks) == 1:
        return _parse_block(blocks[0])
    items = [_parse_block(b) for b in blocks]
    return _NOT_JSON if not items or any(i is _NOT_JSON for i in items) else items


def _parse_block(text: str) -> Any:
    """One block: JSON, or several JSON values in a row (→ list). Otherwise, _NOT_JSON."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    decoder, items, i = json.JSONDecoder(), [], 0
    try:
        while (i := len(text) - len(text[i:].lstrip())) < len(text):
            value, i = decoder.raw_decode(text, i)
            items.append(value)
    except ValueError:
        return _NOT_JSON
    return items if len(items) > 1 else _NOT_JSON


def _text(result: Any) -> str:
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict) and isinstance(structured.get("result"), str):
        return structured["result"]
    return "".join(t for t in (getattr(c, "text", None) for c in getattr(result, "content", None) or [])
                   if isinstance(t, str))


def _is_gateway_error(payload: Any) -> bool:
    """Only the gateway's error shape: a payload with an "error" field among other data is still data."""
    return (isinstance(payload, dict) and isinstance(payload.get("error"), str)
            and set(payload) <= GATEWAY_ERROR_KEYS)


class LiveHub:
    """Live reads for the API. gateway None = off (503 gateway_off on all of them)."""

    def __init__(self, gateway: Any | None, *, clock: Callable[[], float] = time.monotonic,
                 today: Callable[[], date] | None = None, per_minute: int = CALLS_PER_MINUTE,
                 lock_wait: float = LOCK_WAIT_SECONDS):
        self.gateway = gateway
        self._clock = clock
        self._today = today or (lambda: datetime.now(config.TZ).date())
        self._per_minute = per_minute
        self._lock_wait = lock_wait
        self._calls: dict[tuple[str, str], deque[float]] = {}
        self._cache: dict[tuple[str, str | None], tuple[float, dict[str, Any] | LiveError]] = {}
        self._locks: dict[tuple[str, str | None], asyncio.Lock] = {}
        # One call in flight per namespace: the gateway accepts 1 running + 3 queued per remote and answers the fifth
        # with "busy" at once; a page asking for 5 money reads at the same time would lose one.
        self._lanes: dict[str, asyncio.Lock] = {}

    def _check_day(self, spec: LiveSpec, day: date | None) -> None:
        if not spec.needs_day:
            if day is not None:
                raise LiveError(400, "day_not_allowed")
            return
        if day is None:
            raise LiveError(400, "day_required")
        today = self._today()
        if day > today or day < today - timedelta(days=MAX_DAY_BACK):
            raise LiveError(400, "day_out_of_range")

    def _cached(self, key: tuple[str, str | None]) -> dict[str, Any] | None:
        hit = self._cache.get(key)
        if hit is None or hit[0] <= self._clock():
            return None
        if isinstance(hit[1], LiveError):
            raise hit[1]
        return {**hit[1], "cached": True}

    def _store(self, key: tuple[str, str | None], ttl: float, value: dict[str, Any] | LiveError) -> None:
        now = self._clock()
        if len(self._cache) >= PRUNE_ABOVE:
            for k in [k for k, (expires, _) in self._cache.items() if expires <= now]:
                del self._cache[k]
        if len(self._locks) >= PRUNE_ABOVE:
            for k in [k for k, lock in self._locks.items() if not lock.locked() and k != key]:
                del self._locks[k]
        self._cache[key] = (now + ttl, value)

    def _take_slot(self, namespace: str, client: str) -> None:
        """Quota per namespace AND per role: the family cannot use up Diego's quota (nor the other way around)."""
        now = self._clock()
        calls = self._calls.setdefault((namespace, client), deque())
        while calls and now - calls[0] >= 60:
            calls.popleft()
        if len(calls) >= self._per_minute:
            raise LiveError(429, "rate_limited")
        calls.append(now)

    def _fail(self, key: tuple[str, str | None], code: str) -> LiveError:
        error = LiveError(503, code)
        self._store(key, ERROR_TTL_SECONDS, error)
        return error

    async def get(self, name: str, day: date | None = None, *, client: str = AUDIT_CLIENT_LABEL) -> dict[str, Any]:
        """client: the role label in the sealed audit log ("dashboard" = Diego, "family"). Never the token."""
        spec = LIVE.get(name)
        if spec is None:
            raise LiveError(404, "unknown_key")
        self._check_day(spec, day)
        gateway = self.gateway
        if gateway is None or not gateway.owns(spec.tool):
            raise LiveError(503, "gateway_off")
        key = (name, day.isoformat() if day else None)
        if (hit := self._cached(key)) is not None:
            return hit
        lock = self._locks.setdefault(key, asyncio.Lock())
        try:
            await asyncio.wait_for(lock.acquire(), timeout=self._lock_wait)
        except TimeoutError:
            raise LiveError(503, "busy") from None
        try:
            if (hit := self._cached(key)) is not None:
                return hit
            self._take_slot(spec.namespace, client)
            # Fail closed: no sealed audit log, no call (the check may seal a probe: in a thread).
            if not await anyio.to_thread.run_sync(lambda: gateway.audit.sealed):
                raise LiveError(503, "audit_unavailable")
            lane = self._lanes.setdefault(spec.namespace, asyncio.Lock())
            try:
                await asyncio.wait_for(lane.acquire(), timeout=self._lock_wait)
            except TimeoutError:
                raise LiveError(503, "busy") from None
            try:
                result = await gateway.call_tool(spec.tool, spec.args(self._today(), day), client=client)
            except AuditNotSealed:
                raise LiveError(503, "audit_unavailable") from None
            except Exception:  # noqa: BLE001 - a failing remote is a gap, never a 500 with its text
                raise self._fail(key, "source_unavailable") from None
            finally:
                lane.release()
            if getattr(result, "is_error", False):
                raise self._fail(key, "source_unavailable")
            payload = _payload(result)
            if payload is _NOT_JSON:
                text = _text(result)
                if TRUNCATED_MARK in text:
                    raise self._fail(key, "too_large")
                if not spec.text_ok:
                    raise self._fail(key, "source_unavailable")
                payload = {"result": text}
            if _is_gateway_error(payload):
                raise self._fail(key, "source_unavailable")
            out = {"key": name, "tool": spec.tool, "fetched_at": datetime.now(config.TZ).isoformat(timespec="seconds"),
                   "cached": False, "data": payload}
            self._store(key, spec.ttl, out)
            return out
        finally:
            lock.release()

    async def prewarm(self) -> None:
        if self.gateway is not None:
            await self.gateway.ensure_discovered()

    def close(self) -> None:
        if self.gateway is not None:
            self.gateway.close()
