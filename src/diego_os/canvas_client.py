"""READ-ONLY REST client for Canvas LMS (UAG).

A personal Canvas token has no read-only scopes: the boundary is this client.
- It can only do GET (there is no `method` parameter and no other HTTP verb).
- Host pinned at construction against a closed allowlist (`uag.instructure.com`, `uagonline.instructure.com`),
  always HTTPS with standard TLS verification (never `verify=False`).
- Path allowlist by full match: `/api/v1/courses` and `/api/v1/courses/<id>/assignments`.
- Strict allowlist of query keys and values.
- Never follows redirects (`CanvasUnexpectedRedirect`), so `Authorization` never travels to another host.
- RFC 5988 pagination (`Link: <...>; rel="next"`): each next page goes through the same host, path and query
  checks before touching the network.
- Limits: 5 MiB per response, 50 pages, 1 s between calls, bounded backoff on 403/429 rate limiting.
- Credential hygiene: the token never appears in exceptions, logs or `repr()`.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import config

ALLOWED_HOSTS = config.UAG_CANVAS_ALLOWED_HOSTS
ALLOWED_PATHS = (
    re.compile(r"^/api/v1/courses$"),
    re.compile(r"^/api/v1/courses/[1-9][0-9]{0,11}/assignments$"),
)
_NUMERIC_PAGE = re.compile(r"^[1-9][0-9]{0,4}$")
_BOOKMARK_PAGE = re.compile(r"^bookmark:[A-Za-z0-9._~+/=-]{1,512}$")
_LINK_PART = re.compile(r'<([^>]+)>\s*;\s*([^,]+)')
_REL_PARAM = re.compile(r'(?:^|;\s*)rel\s*=\s*"?([^";\s]+)"?', re.IGNORECASE)

ALLOWED_QUERY_VALUES: dict[str, frozenset[str]] = {
    "enrollment_type": frozenset({"student"}),
    "enrollment_state": frozenset({"active"}),
    "include[]": frozenset({"submission"}),
    "order_by": frozenset({"due_at", "position", "name"}),
}
ALLOWED_QUERY_KEYS = frozenset(ALLOWED_QUERY_VALUES) | frozenset({"per_page", "page"})

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_PAGES = 50
DEFAULT_TIMEOUT = 25.0
DEFAULT_MIN_INTERVAL = 1.0
MAX_RATE_LIMIT_RETRIES = 3
MAX_BACKOFF_SECONDS = 15.0


class CanvasError(RuntimeError):
    """Base error of the Canvas client. The message never includes the token or server data."""


class CanvasPolicyError(CanvasError):
    """URL, host, path or query parameter outside the allowlist (rejected before the network)."""


class CanvasUnexpectedRedirect(CanvasError):
    """Canvas answered 3xx; redirects are never followed, to protect the Authorization header."""


class CanvasTokenRejected(CanvasError):
    """HTTP 401: the Canvas token was rejected or expired."""


class CanvasUnavailable(CanvasError):
    """Network error, timeout, unexpected HTTP, size/page limit or invalid JSON."""


# Injectable transport signature for tests: (url, headers, timeout) -> (status, headers_lower, body_bytes)
Transport = Callable[[str, Mapping[str, str], float], tuple[int, Mapping[str, str], bytes]]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise CanvasUnexpectedRedirect(f"HTTP {code} redirect refused")


def normalize_base_url(base_url: str) -> str:
    """Checks that `base_url` is `https://<allowed host>` with no path, credentials, port or query."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise CanvasPolicyError("base_url is required")
    parts = urlsplit(base_url.strip())
    if parts.scheme != "https":
        raise CanvasPolicyError("base_url must use https")
    if parts.username or parts.password:
        raise CanvasPolicyError("base_url must not contain credentials")
    if parts.port is not None:
        raise CanvasPolicyError("base_url must not specify an explicit port")
    host = (parts.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise CanvasPolicyError("base_url host is not allowed")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise CanvasPolicyError("base_url must not contain path, query or fragment")
    return f"https://{host}"


def validate_query_params(pairs: Sequence[tuple[str, str]]) -> None:
    """Checks query (key, value) pairs against the closed allowlist."""
    for key, value in pairs:
        if key not in ALLOWED_QUERY_KEYS:
            raise CanvasPolicyError(f"query parameter {key!r} is not allowed")
        if key in ALLOWED_QUERY_VALUES:
            if value not in ALLOWED_QUERY_VALUES[key]:
                raise CanvasPolicyError(f"query value for {key!r} is not allowed")
        elif key == "per_page":
            if not value.isdigit() or value != str(int(value)) or not 1 <= int(value) <= 100:
                raise CanvasPolicyError("per_page must be an integer in 1..100")
        elif key == "page" and not (_NUMERIC_PAGE.fullmatch(value) or _BOOKMARK_PAGE.fullmatch(value)):
            raise CanvasPolicyError("page parameter is not valid")


def validate_url(url: str, *, expected_host: str) -> str:
    """Checks that `url` is HTTPS, on `expected_host`, on an allowed path and with an allowed query."""
    if not isinstance(url, str) or not url or any(c in url for c in ("\r", "\n")):
        raise CanvasPolicyError("invalid url")
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise CanvasPolicyError("only https URLs are allowed")
    if parts.username or parts.password or parts.port is not None or parts.fragment:
        raise CanvasPolicyError("url contains disallowed components")
    host = (parts.hostname or "").lower()
    if host != expected_host or host not in ALLOWED_HOSTS:
        raise CanvasPolicyError("url host does not match allowed tenant")
    if not any(pattern.fullmatch(parts.path) for pattern in ALLOWED_PATHS):
        raise CanvasPolicyError("url path is not in the read-only allowlist")
    pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=False)
    validate_query_params(pairs)
    return url


def parse_next_link(link_header: str | None) -> str | None:
    """Extracts the `rel="next"` URL from an RFC 5988 `Link` header."""
    if not link_header:
        return None
    for match in _LINK_PART.finditer(link_header):
        target, params = match.group(1).strip(), match.group(2)
        rel = _REL_PARAM.search(params)
        if rel and rel.group(1).lower() == "next":
            return target
    return None


def _default_transport(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, Mapping[str, str], bytes]:
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", response.getcode())
            if 300 <= status < 400:
                raise CanvasUnexpectedRedirect(f"HTTP {status} redirect refused")
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise CanvasUnavailable("response exceeded size limit")
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
            return int(status), resp_headers, body
    except CanvasError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        if 300 <= code < 400:
            raise CanvasUnexpectedRedirect(f"HTTP {code} redirect refused") from None
        return code, resp_headers, b""
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise CanvasUnavailable(f"network error: {type(exc).__name__}") from None


class CanvasReadClient:
    """GET-only Canvas client with a strict allowlist of host, paths and parameters."""

    def __init__(
        self,
        *,
        token: str,
        base_url: str = config.UAG_CANVAS_DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(token, str) or not token.strip() or any(c in token for c in ("\r", "\n")):
            raise CanvasPolicyError("token must be a non-empty single-line string")
        self._token = token.strip()
        self.base_url = normalize_base_url(base_url)
        self.host = urlsplit(self.base_url).hostname or ""
        self._timeout = float(timeout)
        self._min_interval = max(0.0, float(min_interval))
        self._transport = transport or _default_transport
        self._sleep = sleep
        self._monotonic = monotonic
        self._last_request_at: float | None = None

    def __repr__(self) -> str:
        return f"CanvasReadClient(base_url={self.base_url!r})"

    def _pace(self) -> None:
        if self._last_request_at is not None and self._min_interval > 0:
            wait = self._min_interval - (self._monotonic() - self._last_request_at)
            if wait > 0:
                self._sleep(wait)

    def _build_url(self, path: str, params: Sequence[tuple[str, str]] = ()) -> str:
        if not isinstance(path, str) or not path.startswith("/"):
            raise CanvasPolicyError("path must start with /")
        validate_query_params(params)
        query = urlencode(params)
        url = f"{self.base_url}{path}" + (f"?{query}" if query else "")
        return validate_url(url, expected_host=self.host)

    def _fetch_page(self, url: str) -> tuple[Any, str | None]:
        validate_url(url, expected_host=self.host)
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": "diego-os-uag-canvas/1.0",
        }
        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            self._pace()
            self._last_request_at = self._monotonic()
            status, resp_headers, body = self._transport(url, headers, self._timeout)
            if 300 <= status < 400:
                raise CanvasUnexpectedRedirect(f"HTTP {status} redirect refused")
            if status == 401:
                raise CanvasTokenRejected("Canvas token rejected")
            if status in (403, 429) and self._is_rate_limited(status, resp_headers):
                if attempt >= MAX_RATE_LIMIT_RETRIES:
                    raise CanvasUnavailable(f"HTTP {status} rate limit exhausted")
                delay = self._retry_delay(resp_headers, attempt)
                self._sleep(delay)
                continue
            if status != 200:
                raise CanvasUnavailable(f"HTTP {status}")
            if len(body) > MAX_RESPONSE_BYTES:
                raise CanvasUnavailable("response exceeded size limit")
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise CanvasUnavailable("invalid JSON response") from None
            next_url = parse_next_link(resp_headers.get("link"))
            if next_url is not None:
                validate_url(next_url, expected_host=self.host)
            return payload, next_url
        raise CanvasUnavailable("request failed")  # pragma: no cover

    @staticmethod
    def _is_rate_limited(status: int, headers: Mapping[str, str]) -> bool:
        if status == 429:
            return True
        if "retry-after" in headers:
            return True
        remaining = headers.get("x-rate-limit-remaining")
        if remaining is not None:
            try:
                return float(remaining) <= 0
            except ValueError:
                return False
        return False

    @staticmethod
    def _retry_delay(headers: Mapping[str, str], attempt: int) -> float:
        raw = headers.get("retry-after", "")
        try:
            parsed = float(raw)
            if 0 < parsed <= MAX_BACKOFF_SECONDS:
                return parsed
        except ValueError:
            pass
        return min(MAX_BACKOFF_SECONDS, float(2 ** (attempt + 1)))

    def get(self, path: str, params: Sequence[tuple[str, str]] = ()) -> list[dict[str, Any]]:
        """Paginated GET of a Canvas JSON collection inside the allowlist."""
        url: str | None = self._build_url(path, params)
        items: list[dict[str, Any]] = []
        pages = 0
        while url is not None:
            pages += 1
            if pages > MAX_PAGES:
                raise CanvasUnavailable("pagination exceeded maximum pages")
            payload, next_url = self._fetch_page(url)
            if not isinstance(payload, list):
                raise CanvasUnavailable("expected JSON list from Canvas")
            for entry in payload:
                if isinstance(entry, dict):
                    items.append(entry)
            url = next_url
        return items

    def list_courses(self) -> list[dict[str, Any]]:
        """Active courses where Diego is enrolled as a student."""
        return self.get(
            "/api/v1/courses",
            (
                ("enrollment_type", "student"),
                ("enrollment_state", "active"),
                ("per_page", "100"),
            ),
        )

    def list_assignments(self, course_id: int) -> list[dict[str, Any]]:
        """Assignments and quizzes of a course with his own submission status."""
        if isinstance(course_id, bool) or not isinstance(course_id, int) or course_id <= 0:
            raise CanvasPolicyError("course_id must be a positive integer")
        return self.get(
            f"/api/v1/courses/{course_id}/assignments",
            (
                ("include[]", "submission"),
                ("per_page", "100"),
            ),
        )
