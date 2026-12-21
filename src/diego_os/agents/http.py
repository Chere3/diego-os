"""The collector's only HTTP client: GET only, https only, a closed host allowlist, no redirect (the bearer never follows
one), capped body, and errors reduced to one word (never the response text, never the token)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from . import settings


class HttpError(Exception):
    def __init__(self, word: str, status: int | None = None):
        super().__init__(word)
        self.word = word
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def get_json(url: str, headers: dict[str, str], *, hosts: tuple[str, ...], timeout: float | None = None,
             max_bytes: int | None = None) -> Any:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in hosts or parts.username or parts.fragment:
        raise HttpError("host_not_allowed")
    request = urllib.request.Request(url, headers={"Accept": "application/json", **headers}, method="GET")
    cap = max_bytes or settings.HTTP_MAX_BYTES
    try:
        with _OPENER.open(request, timeout=timeout or settings.HTTP_TIMEOUT_SECONDS) as response:
            body = response.read(cap + 1)
    except urllib.error.HTTPError as exc:
        words = {401: "unauthorized", 403: "forbidden", 404: "not_found", 429: "rate_limited"}
        raise HttpError(words.get(exc.code, "http_error" if exc.code < 500 else "server_error"), exc.code) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise HttpError("network") from None
    if len(body) > cap:
        raise HttpError("too_large")
    try:
        return json.loads(body)
    except ValueError:
        raise HttpError("not_json") from None
