"""Diego OS remote MCP config (deploy/remote.toml, tomllib). Strict and failing closed:

- Any unknown key, wrong type or out-of-range value invalidates the file (it does not start).
- host and consent.host can only be 127.0.0.1: exposure is done by Tailscale Funnel (public port) and
  `tailscale serve` (approvals, tailnet only), never by this process.
- public_url, approval_url and the allowed redirect_uris: https, no user info, query or fragment. The approval page
  cannot live on the public host.
- consent.tailnet_login, consent.approval_url and consent.allowed_peers are required. allowed_peers: the tailnet IPs
  of Diego's devices (laptop and phone, IPv4 and fd7a:… IPv6) from which approval is allowed.
  `tailscale serve` puts the same Tailscale-User-Login on EVERY untagged node of Diego's (including this server's
  Funnel nodes, whose keys live in ~/.local/state): the login alone cannot tell his phone from a cloned node.
  Never loopback or IPs outside the tailnet.
- server.audit_recipient_sha256 (required): SHA-256 fingerprints of the ONLY public keys the audit log is sealed to
  (hex of "<type> <base64>" for ssh, without comment; of "age1…" for age). If audit_recipients carries any other
  key, the service does not start and, if it changes while running, it stops sealing (and serving).
- namespaces: allowlist of what the gateway publishes here. smartlife only reads the snapshot that
  diego-os-smartlife-snapshot.timer writes outside this service (devices.py rewrites its token next to the
  1Password service account's: it never runs here; the gateway no longer knows how to run it).

Paths: `~` is expanded; a relative path resolves against this file's folder. Default config path: env
DIEGO_OS_REMOTE_CONFIG or the repo's deploy/remote.toml. Error messages name the key and never copy values (the
config has no secrets, but there is no need to repeat it in the journal either).
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import config as dos_config
from ..gateway.config import DEFAULT_PATH as GATEWAY_DEFAULT_PATH
from ..mcp_server import REMOTE_NAMESPACE
from .consent import tailnet_ip
from .oauth import CLAUDE_REDIRECT_URIS

ENV_VAR = "DIEGO_OS_REMOTE_CONFIG"
DEFAULT_PATH = Path(__file__).resolve().parents[3] / "deploy" / "remote.toml"
LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 18799
DEFAULT_CONSENT_PORT = 18798
DEFAULT_STATE_DIR = dos_config.HOME / ".local" / "state" / "diego-os-remote"
DEFAULT_CACHE = dos_config.HOME / ".cache" / "diego-os-remote" / "gateway-tools.json"
DEFAULT_NAMESPACES = ("money", "oralb", "proton", "alexa", "kasa", "hermes")
# Namespaces never published here (reason in the value). Empty today: smartlife moved to reading a snapshot.
FORBIDDEN_NAMESPACES: dict[str, str] = {}
DEFAULT_MAX_BODY = 256 * 1024
MAX_ALLOWED_PEERS = 16
MAX_RECIPIENT_PINS = 8
_LOGIN = re.compile(r"^[^\s@]{1,64}@[^\s@]{1,64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

_SECTIONS = {
    "server": {"public_url", "host", "port", "max_body_bytes", "state_dir", "cache_path", "audit_recipients",
               "audit_recipient_sha256"},
    "consent": {"host", "port", "tailnet_login", "approval_url", "allowed_peers"},
    "oauth": {"allowed_redirect_uris", "access_token_ttl_seconds", "refresh_token_ttl_seconds",
              "pending_ttl_seconds", "max_clients", "max_pending", "client_idle_ttl_seconds"},
    "gateway": {"config", "namespaces"},
    "rate_limits": {"oauth_per_minute", "pending_per_minute", "tool_calls_per_minute"},
}


class RemoteConfigError(ValueError):
    """Invalid config. The message names the key, never the value."""


@dataclass(frozen=True)
class RateLimits:
    oauth_per_minute: int = 30        # /register (global); /authorize, /token, /revoke: per client + one anonymous
    pending_per_minute: int = 30      # /pending per waiting browser (~20/min) + one anonymous
    tool_calls_per_minute: int = 60   # per OAuth client_id


@dataclass(frozen=True)
class RemoteConfig:
    path: Path
    public_url: str
    tailnet_login: str
    approval_url: str
    # Tailnet IPs (normalized) from which approval is allowed. Empty = nobody (startup_problems refuses to start).
    allowed_peers: tuple[str, ...] = ()
    host: str = LOOPBACK
    port: int = DEFAULT_PORT
    max_body_bytes: int = DEFAULT_MAX_BODY
    consent_host: str = LOOPBACK
    consent_port: int = DEFAULT_CONSENT_PORT
    allowed_redirect_uris: tuple[str, ...] = CLAUDE_REDIRECT_URIS
    access_ttl: int = 3600
    refresh_ttl: int = 30 * 86400
    pending_ttl: int = 600
    max_clients: int = 10
    max_pending: int = 20
    client_idle_ttl: int = 86400
    state_dir: Path = DEFAULT_STATE_DIR
    cache_path: Path = DEFAULT_CACHE
    # Read when the config is created (not at import): DIEGO_OS_AUDIT_RECIPIENTS and the tests change it.
    audit_recipients: Path = field(default_factory=lambda: dos_config.AUDIT_RECIPIENTS)
    # Fingerprints (sealed_log.recipient_fingerprint) of the only keys allowed in audit_recipients. Empty = none.
    audit_recipient_sha256: tuple[str, ...] = ()
    gateway_config: Path = GATEWAY_DEFAULT_PATH
    namespaces: tuple[str, ...] = DEFAULT_NAMESPACES
    limits: RateLimits = RateLimits()

    @property
    def resource_url(self) -> str:
        """The OAuth resource (RFC 8707) and the connector URL: exactly public_url + "/mcp"."""
        return self.public_url + "/mcp"

    @property
    def public_host(self) -> str:
        return (urlsplit(self.public_url).hostname or "").lower()

    @property
    def approval_hosts(self) -> tuple[str, ...]:
        """Hosts accepted on the approval port (`tailscale serve` keeps the browser's Host)."""
        parts = urlsplit(self.approval_url)
        host = (parts.hostname or "").lower()
        return (host, f"{host}:{parts.port or 443}")

    @property
    def oauth_store(self) -> Path:
        return self.state_dir / "oauth.json"

    @property
    def audit_path(self) -> Path:
        """One sealed audit log for the whole remote: OAuth events and every tool call."""
        return self.state_dir / "remote-audit.sealed"


def resolve_path(environ: Mapping[str, str] = os.environ) -> Path:
    value = (environ.get(ENV_VAR) or "").strip()
    return Path(value).expanduser() if value else DEFAULT_PATH


def _table(raw: dict[str, Any], name: str) -> dict[str, Any]:
    table = raw.get(name, {})
    if not isinstance(table, dict):
        raise RemoteConfigError(f"[{name}] must be a table")
    unknown = sorted(set(table) - _SECTIONS[name])
    if unknown:
        raise RemoteConfigError(f"[{name}]: unknown keys {unknown}")
    return table


def _int(where: str, value: Any, default: int, low: int, high: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RemoteConfigError(f"{where} must be an integer in [{low}, {high}]")
    return value


def _str(where: str, value: Any, *, required: bool = False, max_len: int = 500) -> str | None:
    if value is None:
        if required:
            raise RemoteConfigError(f"{where} is required")
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > max_len or value != value.strip():
        raise RemoteConfigError(f"{where} must be a non-empty string without surrounding spaces")
    return value


def https_url(where: str, value: str, *, allow_path: bool = True) -> str:
    """https://host[:port][/path], no user info, query or fragment. Returns the URL without a trailing "/"."""
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise RemoteConfigError(f"{where} must be an https:// URL with a host (no user info)")
    if parts.query or parts.fragment or "?" in value or "#" in value:
        raise RemoteConfigError(f"{where} must not have a query or fragment")
    try:
        parts.port  # noqa: B018 - validates the port
    except ValueError:
        raise RemoteConfigError(f"{where} has an invalid port") from None
    if not allow_path and parts.path not in ("", "/"):
        raise RemoteConfigError(f"{where} must not have a path")
    return value.rstrip("/")


def _path(where: str, value: Any, base: Path, default: Path) -> Path:
    text = _str(where, value)
    if text is None:
        return default
    path = Path(text).expanduser()
    return path if path.is_absolute() else (base / path)


def _loopback(where: str, value: Any) -> str:
    if value is None:
        return LOOPBACK
    if value != LOOPBACK:
        raise RemoteConfigError(f"{where} must be {LOOPBACK} (exposure is Tailscale's job, never this process)")
    return LOOPBACK


def _allowed_peers(value: Any) -> tuple[str, ...]:
    if value is None:
        raise RemoteConfigError("consent.allowed_peers is required (tailnet IPs of the devices that may approve)")
    if (not isinstance(value, list) or not value or len(value) > MAX_ALLOWED_PEERS
            or not all(isinstance(v, str) for v in value)):
        raise RemoteConfigError(f"consent.allowed_peers must be a list of 1-{MAX_ALLOWED_PEERS} IP strings")
    peers = []
    for raw in value:
        ip = tailnet_ip(raw)
        if ip is None or raw != raw.strip():
            raise RemoteConfigError("consent.allowed_peers: only tailnet IPs (100.64.0.0/10, fd7a:115c:a1e0::/48)")
        peers.append(ip)
    if len(set(peers)) != len(peers):
        raise RemoteConfigError("consent.allowed_peers has duplicates")
    return tuple(peers)


def _recipient_pins(value: Any) -> tuple[str, ...]:
    if value is None:
        raise RemoteConfigError("server.audit_recipient_sha256 is required (SHA-256 of each allowed recipient key)")
    if (not isinstance(value, list) or not value or len(value) > MAX_RECIPIENT_PINS
            or not all(isinstance(v, str) and _SHA256.fullmatch(v) for v in value)):
        raise RemoteConfigError(f"server.audit_recipient_sha256 must be a list of 1-{MAX_RECIPIENT_PINS} lowercase "
                                "hex SHA-256 strings")
    if len(set(value)) != len(value):
        raise RemoteConfigError("server.audit_recipient_sha256 has duplicates")
    return tuple(value)


def _namespaces(value: Any) -> tuple[str, ...]:
    if value is None:
        return DEFAULT_NAMESPACES
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise RemoteConfigError("gateway.namespaces must be a list of strings")
    if len(set(value)) != len(value):
        raise RemoteConfigError("gateway.namespaces has duplicates")
    for namespace in value:
        if namespace in FORBIDDEN_NAMESPACES:
            raise RemoteConfigError(f"gateway.namespaces: {namespace} is not allowed remotely "
                                    f"({FORBIDDEN_NAMESPACES[namespace]})")
        if not REMOTE_NAMESPACE.fullmatch(namespace):
            raise RemoteConfigError("gateway.namespaces: names must match ^[a-z][a-z0-9]*(_[a-z0-9]+)*$")
    return tuple(value)


def load(path: Path | str | None = None) -> RemoteConfig:
    """Reads and validates the config. RemoteConfigError if anything is off (the service does not start)."""
    path = (Path(path).expanduser() if path is not None else resolve_path()).absolute()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise RemoteConfigError(f"cannot read {path.name}: {type(exc).__name__}") from None
    except tomllib.TOMLDecodeError as exc:
        raise RemoteConfigError(f"{path.name} is not valid TOML: {exc}") from None
    unknown = sorted(set(raw) - set(_SECTIONS))
    if unknown:
        raise RemoteConfigError(f"top level: unknown keys {unknown}")
    base = path.resolve().parent
    server, consent, oauth = _table(raw, "server"), _table(raw, "consent"), _table(raw, "oauth")
    gateway, limits = _table(raw, "gateway"), _table(raw, "rate_limits")

    public_url = https_url("server.public_url", _str("server.public_url", server.get("public_url"), required=True))
    if public_url.endswith("/mcp"):
        raise RemoteConfigError("server.public_url is the base URL (the connector URL adds /mcp)")
    approval_url = _str("consent.approval_url", consent.get("approval_url"), required=True) or ""
    https_url("consent.approval_url", approval_url)  # shown as is on /pending
    if (urlsplit(approval_url).hostname or "").lower() == (urlsplit(public_url).hostname or "").lower():
        raise RemoteConfigError("consent.approval_url must not be on the public host (approvals are tailnet only)")
    login = _str("consent.tailnet_login", consent.get("tailnet_login"), required=True, max_len=130)
    if not _LOGIN.fullmatch(login or ""):
        raise RemoteConfigError("consent.tailnet_login must look like user@provider (e.g. Chere3@github)")

    redirects_raw = oauth.get("allowed_redirect_uris")
    if redirects_raw is None:
        redirects: tuple[str, ...] = CLAUDE_REDIRECT_URIS
    else:
        if (not isinstance(redirects_raw, list) or not redirects_raw
                or not all(isinstance(u, str) for u in redirects_raw)):
            raise RemoteConfigError("oauth.allowed_redirect_uris must be a non-empty list of strings")
        for uri in redirects_raw:
            if https_url("oauth.allowed_redirect_uris", uri) != uri:
                raise RemoteConfigError("oauth.allowed_redirect_uris must be exact URLs (no trailing slash)")
        if len(set(redirects_raw)) != len(redirects_raw):
            raise RemoteConfigError("oauth.allowed_redirect_uris has duplicates")
        redirects = tuple(redirects_raw)

    port = _int("server.port", server.get("port"), DEFAULT_PORT, 1024, 65535)
    consent_port = _int("consent.port", consent.get("port"), DEFAULT_CONSENT_PORT, 1024, 65535)
    if port == consent_port:
        raise RemoteConfigError("server.port and consent.port must differ")

    return RemoteConfig(
        path=path, public_url=public_url, tailnet_login=login or "", approval_url=approval_url,
        allowed_peers=_allowed_peers(consent.get("allowed_peers")),
        host=_loopback("server.host", server.get("host")), port=port,
        max_body_bytes=_int("server.max_body_bytes", server.get("max_body_bytes"), DEFAULT_MAX_BODY,
                            4096, 1024 * 1024),
        consent_host=_loopback("consent.host", consent.get("host")), consent_port=consent_port,
        allowed_redirect_uris=redirects,
        access_ttl=_int("oauth.access_token_ttl_seconds", oauth.get("access_token_ttl_seconds"), 3600, 60, 86400),
        refresh_ttl=_int("oauth.refresh_token_ttl_seconds", oauth.get("refresh_token_ttl_seconds"), 30 * 86400,
                         3600, 90 * 86400),
        pending_ttl=_int("oauth.pending_ttl_seconds", oauth.get("pending_ttl_seconds"), 600, 60, 3600),
        max_clients=_int("oauth.max_clients", oauth.get("max_clients"), 10, 1, 100),
        max_pending=_int("oauth.max_pending", oauth.get("max_pending"), 20, 1, 100),
        client_idle_ttl=_int("oauth.client_idle_ttl_seconds", oauth.get("client_idle_ttl_seconds"), 86400, 0,
                             30 * 86400),
        state_dir=_path("server.state_dir", server.get("state_dir"), base, DEFAULT_STATE_DIR),
        cache_path=_path("server.cache_path", server.get("cache_path"), base, DEFAULT_CACHE),
        audit_recipients=_path("server.audit_recipients", server.get("audit_recipients"), base,
                               dos_config.AUDIT_RECIPIENTS),
        audit_recipient_sha256=_recipient_pins(server.get("audit_recipient_sha256")),
        gateway_config=_path("gateway.config", gateway.get("config"), base, GATEWAY_DEFAULT_PATH),
        namespaces=_namespaces(gateway.get("namespaces")),
        limits=RateLimits(
            oauth_per_minute=_int("rate_limits.oauth_per_minute", limits.get("oauth_per_minute"), 30, 1, 1000),
            pending_per_minute=_int("rate_limits.pending_per_minute", limits.get("pending_per_minute"), 30, 1,
                                    1000),
            tool_calls_per_minute=_int("rate_limits.tool_calls_per_minute", limits.get("tool_calls_per_minute"),
                                       60, 1, 1000)),
    )
