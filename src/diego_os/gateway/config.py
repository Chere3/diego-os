"""Gateway configuration (deploy/gateway.toml, tomllib). Deny by default: what is not written is not
published, and any unknown key invalidates the file (better off than misconfigured).

Path: env DIEGO_OS_GATEWAY_CONFIG; empty or missing file = gateway off (native tools only).
"""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import config as dos_config
from . import argrules, attest
from .scrub import normalize_key

ENV_VAR = "DIEGO_OS_GATEWAY_CONFIG"
DEFAULT_PATH = Path(__file__).resolve().parents[3] / "deploy" / "gateway.toml"
DEFAULT_CACHE = dos_config.HOME / ".cache" / "diego-os" / "gateway-tools.json"
# Sealed with age (sealed_log.py): never plain text.
DEFAULT_AUDIT = dos_config.HOME / ".local" / "state" / "diego-os" / "gateway-audit.sealed"

# The only variables a stdio child may inherit (never OP_*, tokens or keys).
PASSABLE_ENV = frozenset({"HOME", "PATH", "LANG", "LC_ALL", "TZ", "USER", "LOGNAME",
                          "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"})
NAMESPACE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
LOCAL_NAMESPACES = ("kasa", "smartlife")
# Written by diego-os-smartlife-snapshot.service, inside the LUKS volume; see gateway/smartlife.py.
DEFAULT_SMARTLIFE_SNAPSHOT = Path("/srv/diego-os/smartlife")
KASA_TOOLS = ("realtime", "day")
SMARTLIFE_TOOLS = ("device_states", "day")
CROSS_TOOLS = ("gateway_status", "get_day_full")
TAILNET = ipaddress.ip_network("100.64.0.0/10")
# drop_keys: simple key names (see gateway/scrub.py); 3+ characters so the "text that
# mentions a key" rule does not withhold anything at all.
DROP_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,63}$")
MAX_DROP_KEYS = 64
# argument_rules (gateway/argrules.py): simple argument names; the type comes from the closed registry argrules.RULES.
ARGUMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MAX_ARGUMENT_RULES = 32
ArgumentRules = tuple[tuple[str, tuple[tuple[str, str], ...]], ...]   # ((tool, ((argument, type), …)), …)
# remote_keys (gateway/scrub.py KeyAllowlist): per tool, the ONLY JSON keys a result may carry on the claude.ai remote.
REMOTE_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MAX_REMOTE_KEYS = 128
RemoteKeys = tuple[tuple[str, tuple[str, ...]], ...]                  # ((tool, (key, …)), …)

SERVER_KEYS = {"namespace", "label", "enabled", "transport", "url", "bearer_op_ref", "command", "args", "cwd",
               "env", "timeout_seconds", "min_interval_seconds", "tools", "attest_read_only", "attestation",
               "require_attestation", "attestation_max_age_seconds", "drop_keys", "imap_proxy", "attestation_file",
               "attestation_layers", "argument_rules", "value_rules", "bearer_op_ref_remote", "remote_keys", "only_via"}
VALUE_RULE_KEYS = {"host_keys", "forbid", "max_length"}
IMAP_PROXY_KEYS = {"upstream", "ca_file"}


class ConfigError(ValueError):
    """Invalid config. The message names the key, never secret values (the config has none)."""


@dataclass(frozen=True)
class ImapProxyConfig:
    """imap_proxy = { upstream = "<loopback IP>:<port>", ca_file = "<absolute path>" } ("imap-proxy" mechanism)."""
    host: str
    port: int
    ca_file: str

    @property
    def upstream(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


@dataclass(frozen=True)
class ServerConfig:
    namespace: str
    enabled: bool
    transport: str
    tools: tuple[str, ...]
    label: str = ""
    url: str | None = None
    bearer_op_ref: str | None = None
    # A SECOND credential for the claude.ai remote only (remote/server.py swaps it in for bearer_op_ref): revoking
    # what claude.ai holds never touches Hermes, the dashboard or the briefs. Always different from bearer_op_ref.
    bearer_op_ref_remote: str | None = None
    command: tuple[str, ...] = ()
    cwd: str | None = None
    env: tuple[str, ...] = ()
    timeout_seconds: float = 20.0
    min_interval_seconds: float = 0.0
    # policy.py exception for tools WITHOUT annotations (gateway_status: annotation_override). It attests
    # nothing about the backend.
    attest_read_only: str | None = None
    # Backend attestation (gateway/attest.py; gateway_status: attested_read_only). Closed registry.
    attestation: tuple[str, ...] = ()
    require_attestation: bool = False
    attestation_max_age_seconds: int = attest.DEFAULT_MAX_AGE_SECONDS
    drop_keys: tuple[str, ...] = ()
    # value_rules (gateway/scrub.py): rules on the values; any violation withholds the whole result.
    value_host_keys: tuple[str, ...] = ()
    value_forbid: tuple[str, ...] = ()
    value_max_length: int | None = None
    # Per-tool argument limits, checked BEFORE forwarding (gateway/argrules.py). Empty = forwarded
    # as always.
    argument_rules: ArgumentRules = ()
    # Per-tool key allowlist, enforced ONLY for the claude.ai remote (via == "remote"): a key outside the list, or a
    # tool with no entry while this table exists, withholds the whole result. Empty = no allowlist.
    remote_keys: RemoteKeys = ()
    # Which front door publishes this namespace: "remote" (claude.ai only) or "stdio" (Hermes and the dashboard only).
    # None = both. Lets a text-redacted variant of a namespace exist for claude.ai without cluttering Hermes.
    only_via: str | None = None
    # "imap-proxy" mechanism (stdio only): the Bridge the gateway's PROXY connects to (the child has no TCP).
    imap_proxy: ImapProxyConfig | None = None
    # "external-file" mechanism (HTTP only): the out-of-band verifier's JSON and the layers required.
    attestation_file: str | None = None
    attestation_layers: tuple[str, ...] = ()


@dataclass(frozen=True)
class KasaConfig:
    enabled: bool
    database: Path
    tools: tuple[str, ...]


@dataclass(frozen=True)
class SmartLifeConfig:
    """Only reads the snapshot left by `diego-os smartlife-snapshot` (gateway/smartlife.py): the gateway never runs
    devices.py, which rewrites its token next to the service account's."""
    enabled: bool
    snapshot_dir: Path
    max_age_seconds: float
    tools: tuple[str, ...]


@dataclass(frozen=True)
class GatewayConfig:
    path: Path
    servers: tuple[ServerConfig, ...]
    kasa: KasaConfig | None
    smartlife: SmartLifeConfig | None
    cross_tools: tuple[str, ...]
    discovery_timeout_seconds: float
    cache_path: Path
    audit_path: Path


def resolve_path(environ: Mapping[str, str] = os.environ) -> Path | None:
    value = environ.get(ENV_VAR)
    if value is not None and not value.strip():
        return None
    path = Path(value).expanduser() if value is not None else DEFAULT_PATH
    return path if path.is_file() else None


def _keys(where: str, table: Any, allowed: set[str]) -> None:
    if not isinstance(table, dict):
        raise ConfigError(f"{where} must be a table")
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown keys {unknown}")


def _bool(where: str, value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true/false")
    return value


def _number(where: str, value: Any, default: float, low: float, high: float) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ConfigError(f"{where} must be a number in [{low}, {high}]")
    return float(value)


def _str(where: str, value: Any, *, required: bool = False, max_len: int = 500) -> str | None:
    if value is None:
        if required:
            raise ConfigError(f"{where} is required")
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise ConfigError(f"{where} must be a non-empty string")
    return value


def _str_list(where: str, value: Any, *, unique: bool = True) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    if unique and len(set(value)) != len(value):
        raise ConfigError(f"{where} has duplicates")
    return tuple(value)


def _abs_path(where: str, value: Any, *, required: bool = True) -> str | None:
    text = _str(where, value, required=required)
    if text is not None and not os.path.isabs(os.path.expanduser(text)):
        raise ConfigError(f"{where} must be an absolute path")
    return os.path.expanduser(text) if text is not None else None


def _attestation(where: str, table: Mapping[str, Any]) -> dict[str, Any]:
    """attestation (list from the closed registry in gateway/attest.py), require_attestation (only with mechanisms) and
    attestation_max_age_seconds (integer in MAX_AGE_RANGE; only with mechanisms)."""
    names = _str_list(f"{where}.attestation", table.get("attestation"))
    for name in names:
        if name in attest.PLANNED_MECHANISMS:
            raise ConfigError(f"{where}.attestation: {name!r} is not implemented yet")
        if name not in attest.MECHANISMS:
            raise ConfigError(f"{where}.attestation may only list {sorted(attest.MECHANISMS)}")
    required = _bool(f"{where}.require_attestation", table.get("require_attestation"))
    if required and not names:
        raise ConfigError(f"{where}.require_attestation needs a non-empty attestation list")
    low, high = attest.MAX_AGE_RANGE
    max_age = table.get("attestation_max_age_seconds")
    if max_age is not None:
        if not names:
            raise ConfigError(f"{where}.attestation_max_age_seconds needs a non-empty attestation list")
        if type(max_age) is not int or not low <= max_age <= high:
            raise ConfigError(f"{where}.attestation_max_age_seconds must be an integer in [{low}, {high}]")
    return {"attestation": names, "require_attestation": required,
            "attestation_max_age_seconds": max_age if max_age is not None else attest.DEFAULT_MAX_AGE_SECONDS}


def _imap_proxy(where: str, value: Any, names: tuple[str, ...]) -> ImapProxyConfig | None:
    """imap_proxy ("imap-proxy" mechanism): upstream = LITERAL loopback IP with port (IPv6 in brackets; never
    a name: the proxy does not resolve DNS) and an absolute ca_file. Goes together with "imap-proxy" in attestation, and vice versa."""
    if value is None:
        if "imap-proxy" in names:
            raise ConfigError(f'{where}.attestation: "imap-proxy" needs imap_proxy = {{upstream, ca_file}}')
        return None
    _keys(where + ".imap_proxy", value, IMAP_PROXY_KEYS)
    if "imap-proxy" not in names:
        raise ConfigError(f'{where}.imap_proxy needs "imap-proxy" in attestation')
    bad = f"{where}.imap_proxy.upstream must be a loopback IP literal with a port (127.0.0.1:1143)"
    upstream = _str(f"{where}.imap_proxy.upstream", value.get("upstream"), required=True, max_len=64)
    assert upstream is not None
    host, sep, port = upstream.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        raise ConfigError(bad)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ConfigError(bad) from None
    if not sep or not address.is_loopback or not port.isdigit() or port != str(int(port)) \
            or not 0 < int(port) < 65536:
        raise ConfigError(bad)
    ca_file = _abs_path(f"{where}.imap_proxy.ca_file", value.get("ca_file"))
    assert ca_file is not None
    return ImapProxyConfig(str(address), int(port), ca_file)


def _external_file(where: str, table: Mapping[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    """attestation_file (absolute) and attestation_layers (non-empty subset, no duplicates, of the layers that can
    be required; binding always applies): together and only with "external-file" in attestation, and vice versa."""
    present = [key for key in ("attestation_file", "attestation_layers") if key in table]
    if "external-file" not in names:
        if present:
            raise ConfigError(f'{where}.{present[0]} needs "external-file" in attestation')
        return {}
    if len(present) != 2:
        raise ConfigError(f'{where}.attestation: "external-file" needs attestation_file and attestation_layers')
    path = _abs_path(f"{where}.attestation_file", table.get("attestation_file"))
    layers = _str_list(f"{where}.attestation_layers", table.get("attestation_layers"))
    allowed = attest.EXTERNAL_FILE_LAYERS
    if not layers or set(layers) - set(allowed):
        raise ConfigError(f"{where}.attestation_layers must be a non-empty list among {list(allowed)}")
    return {"attestation_file": path, "attestation_layers": layers}


def _validate_attestation(where: str, server: ServerConfig) -> ServerConfig:
    try:
        attest.validate(server)
    except attest.SpecError as exc:
        raise ConfigError(f"{where}.attestation: {exc}") from None
    return server


def _check_url(where: str, url: str) -> None:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme == "https" and host:
        return
    if parts.scheme != "http" or not host:
        raise ConfigError(f"{where} must be http(s)://host/…")
    if host == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ConfigError(f"{where}: plain http only to loopback or tailnet addresses") from None
    if not (address.is_loopback or address in TAILNET):
        raise ConfigError(f"{where}: plain http only to loopback or tailnet addresses")


def _drop_keys(where: str, value: Any) -> tuple[str, ...]:
    keys = _str_list(where, value)
    if len(keys) > MAX_DROP_KEYS or not all(DROP_KEY.fullmatch(k) for k in keys):
        raise ConfigError(f"{where} must be at most {MAX_DROP_KEYS} simple key names ([A-Za-z][A-Za-z0-9_]{{2,63}})")
    if len({normalize_key(k) for k in keys}) != len(keys):
        raise ConfigError(f"{where} has duplicates (compared without case or separators)")
    return keys


def _value_rules(where: str, value: Any) -> dict[str, Any]:
    """value_rules = { host_keys = [...], forbid = [...], max_length = n }. All optional; nothing else is accepted."""
    if value is None:
        return {}
    if not isinstance(value, dict) or not value or set(value) - VALUE_RULE_KEYS:
        raise ConfigError(f"{where} must be a table with only {sorted(VALUE_RULE_KEYS)}")
    host_keys = _drop_keys(f"{where}.host_keys", value.get("host_keys"))
    forbid = _str_list(f"{where}.forbid", value.get("forbid"))
    if len(forbid) > 16 or not all(0 < len(f) <= 32 for f in forbid):
        raise ConfigError(f"{where}.forbid must be at most 16 non-empty strings of up to 32 characters")
    max_length = value.get("max_length")
    if max_length is not None and (isinstance(max_length, bool) or not isinstance(max_length, int)
                                   or not 16 <= max_length <= 100_000):
        raise ConfigError(f"{where}.max_length must be an integer between 16 and 100000")
    return {"value_host_keys": host_keys, "value_forbid": forbid, "value_max_length": max_length}


def _remote_keys(where: str, value: Any, tools: tuple[str, ...]) -> RemoteKeys:
    """remote_keys = { <tool> = [ "key", … ] }: every published tool needs an entry (fails closed otherwise)."""
    if value is None:
        return ()
    if not isinstance(value, dict) or not value:
        raise ConfigError(f"{where} must be a non-empty table of tool = [\"key\", …]")
    out: list[tuple[str, tuple[str, ...]]] = []
    for tool, keys in value.items():
        if tool not in tools:
            raise ConfigError(f"{where}: {tool!r} is not in tools")
        names = _str_list(f"{where}.{tool}", keys)
        if not names or len(names) > MAX_REMOTE_KEYS or not all(REMOTE_KEY.fullmatch(k) for k in names):
            raise ConfigError(f"{where}.{tool} must be 1-{MAX_REMOTE_KEYS} simple key names")
        if len({normalize_key(k) for k in names}) != len(names):
            raise ConfigError(f"{where}.{tool} has duplicates (compared without case or separators)")
        out.append((tool, names))
    missing = sorted(set(tools) - {t for t, _ in out})
    if missing:
        raise ConfigError(f"{where} has no entry for {missing}: every published tool needs its allowlist")
    return tuple(out)


def _only_via(where: str, value: Any) -> str | None:
    if value is None:
        return None
    if value not in ("stdio", "remote"):
        raise ConfigError(f"{where} must be \"stdio\" or \"remote\"")
    return str(value)


def _argument_rules(where: str, value: Any, tools: tuple[str, ...]) -> ArgumentRules:
    """argument_rules = { <tool> = { <argument> = "<type>[?]" } }: tool from `tools`, argument with a simple
    name, type from the closed registry (gateway/argrules.py). Anything else invalidates the file."""
    if value is None:
        return ()
    if not isinstance(value, dict) or not value:
        raise ConfigError(f"{where} must be a non-empty table of tool = {{ argument = \"rule\" }}")
    out: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for tool, table in value.items():
        if tool not in tools:
            raise ConfigError(f"{where}: {tool!r} is not in tools")
        if not isinstance(table, dict) or not table or len(table) > MAX_ARGUMENT_RULES:
            raise ConfigError(f"{where}.{tool} must be a table of 1-{MAX_ARGUMENT_RULES} argument = \"rule\"")
        rules: list[tuple[str, str]] = []
        for name, rule in table.items():
            if not ARGUMENT_NAME.fullmatch(name):
                raise ConfigError(f"{where}.{tool}: invalid argument name")
            if not argrules.valid_rule(rule):
                raise ConfigError(f"{where}.{tool}.{name} must be one of {sorted(argrules.RULES)} "
                                  f"(optionally ending in {argrules.OPTIONAL!r})")
            rules.append((name, rule))
        out.append((tool, tuple(rules)))
    return tuple(out)


def _server(index: int, table: Any) -> ServerConfig:
    where = f"servers[{index}]"
    _keys(where, table, SERVER_KEYS)
    namespace = _str(f"{where}.namespace", table.get("namespace"), required=True)
    assert namespace is not None
    if not NAMESPACE.fullmatch(namespace) or namespace in LOCAL_NAMESPACES:
        raise ConfigError(f"{where}.namespace is invalid or reserved")
    where = f"servers.{namespace}"
    transport = table.get("transport")
    if transport not in ("http", "stdio"):
        raise ConfigError(f"{where}.transport must be http or stdio")
    tools = _str_list(f"{where}.tools", table.get("tools"))
    env = _str_list(f"{where}.env", table.get("env"))
    if set(env) - PASSABLE_ENV:
        raise ConfigError(f"{where}.env may only name {sorted(PASSABLE_ENV)}")
    attest = _str(f"{where}.attest_read_only", table.get("attest_read_only"), max_len=400)
    common: dict[str, Any] = {
        "namespace": namespace, "enabled": _bool(f"{where}.enabled", table.get("enabled")),
        "transport": transport, "tools": tools, "env": env, "attest_read_only": attest,
        "drop_keys": _drop_keys(f"{where}.drop_keys", table.get("drop_keys")),
        **_value_rules(f"{where}.value_rules", table.get("value_rules")),
        "argument_rules": _argument_rules(f"{where}.argument_rules", table.get("argument_rules"), tools),
        "remote_keys": _remote_keys(f"{where}.remote_keys", table.get("remote_keys"), tools),
        "only_via": _only_via(f"{where}.only_via", table.get("only_via")),
        "label": _str(f"{where}.label", table.get("label"), max_len=300) or "",
        "timeout_seconds": _number(f"{where}.timeout_seconds", table.get("timeout_seconds"), 20.0, 1, 120),
        "min_interval_seconds": _number(f"{where}.min_interval_seconds", table.get("min_interval_seconds"),
                                        0.0, 0, 60),
        **_attestation(where, table),
    }
    names = common["attestation"]
    if transport == "http":
        for key in ("command", "args", "cwd", "imap_proxy"):
            if key in table:
                raise ConfigError(f"{where}.{key} is only for stdio")
        url = _str(f"{where}.url", table.get("url"), required=True)
        assert url is not None
        _check_url(f"{where}.url", url)
        ref = _str(f"{where}.bearer_op_ref", table.get("bearer_op_ref"))
        if ref is not None and not ref.startswith("op://"):
            raise ConfigError(f"{where}.bearer_op_ref must be an op:// reference (never a literal token)")
        remote_ref = _str(f"{where}.bearer_op_ref_remote", table.get("bearer_op_ref_remote"))
        if remote_ref is not None and not remote_ref.startswith("op://"):
            raise ConfigError(f"{where}.bearer_op_ref_remote must be an op:// reference (never a literal token)")
        if remote_ref is not None and remote_ref.casefold() == (ref or "").casefold():
            raise ConfigError(f"{where}.bearer_op_ref_remote must be a different credential from bearer_op_ref")
        if remote_ref is not None and ref is None:
            raise ConfigError(f"{where}.bearer_op_ref_remote needs bearer_op_ref (the credential everyone else uses)")
        return _validate_attestation(where, ServerConfig(**common, url=url, bearer_op_ref=ref,
                                                         bearer_op_ref_remote=remote_ref,
                                                         **_external_file(where, table, names)))
    for key in ("url", "bearer_op_ref", "bearer_op_ref_remote", "attestation_file", "attestation_layers"):
        if key in table:
            raise ConfigError(f"{where}.{key} is only for http")
    command = _abs_path(f"{where}.command", table.get("command"))
    assert command is not None
    # The arguments are an ordered list: a repeated option is legitimate (e.g. setpriv's --landlock-rule).
    args = _str_list(f"{where}.args", table.get("args"), unique=False)
    return _validate_attestation(where, ServerConfig(
        **common, command=(command, *args), cwd=_abs_path(f"{where}.cwd", table.get("cwd"), required=False),
        imap_proxy=_imap_proxy(where, table.get("imap_proxy"), names)))


def _subset(where: str, values: tuple[str, ...], allowed: tuple[str, ...]) -> tuple[str, ...]:
    if set(values) - set(allowed):
        raise ConfigError(f"{where} may only list {list(allowed)}")
    return values


def load(path: Path) -> GatewayConfig:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {path.name}: {type(exc).__name__}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path.name} is not valid TOML: {exc}") from None
    _keys("top level", raw, {"gateway", "servers", "local"})
    gateway = raw.get("gateway") or {}
    _keys("gateway", gateway, {"discovery_timeout_seconds", "cache_path", "audit_path", "cross_tools"})
    servers_raw = raw.get("servers") or []
    if not isinstance(servers_raw, list):
        raise ConfigError("servers must be an array of tables ([[servers]])")
    servers = tuple(_server(i, s) for i, s in enumerate(servers_raw))
    names = [s.namespace for s in servers]
    if len(set(names)) != len(names):
        raise ConfigError("servers: duplicated namespace")

    local = raw.get("local") or {}
    _keys("local", local, {"kasa", "smartlife"})
    kasa = None
    if "kasa" in local:
        t = local["kasa"]
        _keys("local.kasa", t, {"enabled", "database", "tools"})
        database = _abs_path("local.kasa.database", t.get("database"))
        assert database is not None
        kasa = KasaConfig(enabled=_bool("local.kasa.enabled", t.get("enabled")), database=Path(database),
                          tools=_subset("local.kasa.tools", _str_list("local.kasa.tools", t.get("tools")), KASA_TOOLS))
    smartlife = None
    if "smartlife" in local:
        t = local["smartlife"]
        _keys("local.smartlife", t, {"enabled", "snapshot_dir", "max_age_seconds", "tools"})
        snapshot_dir = _abs_path("local.smartlife.snapshot_dir", t.get("snapshot_dir"), required=False)
        smartlife = SmartLifeConfig(
            enabled=_bool("local.smartlife.enabled", t.get("enabled")),
            snapshot_dir=Path(snapshot_dir) if snapshot_dir else DEFAULT_SMARTLIFE_SNAPSHOT,
            max_age_seconds=_number("local.smartlife.max_age_seconds", t.get("max_age_seconds"), 900.0, 60, 86400),
            tools=_subset("local.smartlife.tools", _str_list("local.smartlife.tools", t.get("tools")),
                          SMARTLIFE_TOOLS))

    cache = _abs_path("gateway.cache_path", gateway.get("cache_path"), required=False)
    audit = _abs_path("gateway.audit_path", gateway.get("audit_path"), required=False)
    cross = gateway.get("cross_tools")
    return GatewayConfig(
        path=path, servers=servers, kasa=kasa, smartlife=smartlife,
        cross_tools=_subset("gateway.cross_tools", _str_list("gateway.cross_tools", cross), CROSS_TOOLS)
        if cross is not None else CROSS_TOOLS,
        # Hermes waits 30 s for the connection (connect_timeout): the listing must finish well before that.
        discovery_timeout_seconds=_number("gateway.discovery_timeout_seconds",
                                          gateway.get("discovery_timeout_seconds"), 12.0, 0.5, 25),
        cache_path=Path(cache) if cache else DEFAULT_CACHE,
        audit_path=Path(audit) if audit else DEFAULT_AUDIT,
    )


# Namespaces that claude.ai may read ONLY with their own credential (bearer_op_ref_remote) and a per-tool key allowlist
# (remote_keys). Review of 2026-12-19: a minute-by-minute app/domain timeline must be revocable on its own.
REMOTE_OWN_CREDENTIAL = frozenset({"tivra"})


def for_remote(cfg: GatewayConfig, reference: GatewayConfig | None = None) -> GatewayConfig:
    """The config as the claude.ai remote uses it (call AFTER restrict): servers that have a bearer_op_ref_remote read
    with THAT credential, never the one Hermes and the dashboard share. A namespace in REMOTE_OWN_CREDENTIAL that is
    published without its own credential or without remote_keys is an invalid config (the remote does not start).
    reference: the config BEFORE restrict(). A stanza under another name that points at a protected backend (same URL
    or the same shared credential, compared without case) is refused too: the lock is about the backend, not the name."""
    protected = [s for s in (reference or cfg).servers if s.namespace in REMOTE_OWN_CREDENTIAL]
    urls = {s.url for s in protected if s.url}
    shared = {s.bearer_op_ref.casefold() for s in protected if s.bearer_op_ref}
    servers = []
    for server in cfg.servers:
        if server.namespace not in REMOTE_OWN_CREDENTIAL and server.enabled and (
                (server.url and server.url in urls)
                or (server.bearer_op_ref and server.bearer_op_ref.casefold() in shared)):
            raise ConfigError(f"servers.{server.namespace}: points at a backend that only has its own remote "
                              f"credential (same url or bearer_op_ref as {sorted(REMOTE_OWN_CREDENTIAL)})")
        if server.namespace in REMOTE_OWN_CREDENTIAL and server.enabled:
            if server.transport != "http" or not server.bearer_op_ref_remote:
                raise ConfigError(f"servers.{server.namespace}: the remote needs its own credential "
                                  f"(bearer_op_ref_remote) before it can be published to claude.ai")
            if not server.remote_keys:
                raise ConfigError(f"servers.{server.namespace}: the remote needs remote_keys (per-tool key allowlist)")
        if server.bearer_op_ref_remote:
            server = replace(server, bearer_op_ref=server.bearer_op_ref_remote)
        servers.append(server)
    return replace(cfg, servers=tuple(servers))


def restrict(cfg: GatewayConfig, *, namespaces: Iterable[str] | None = None, audit_path: Path | str | None = None,
             cache_path: Path | str | None = None) -> GatewayConfig:
    """Copy of the config with only the requested namespaces (remote and local: kasa, smartlife; the cross
    tools have no namespace and follow cross_tools) and, if given, other log/cache paths (absolute).
    A requested namespace that is not in the config is ignored: deny by default."""
    changes: dict[str, object] = {}
    if namespaces is not None:
        if isinstance(namespaces, str) or not all(isinstance(n, str) for n in namespaces):
            raise ConfigError("namespaces must be a set of names")
        keep = frozenset(namespaces)
        changes["servers"] = tuple(s for s in cfg.servers if s.namespace in keep)
        changes["kasa"] = cfg.kasa if "kasa" in keep else None
        changes["smartlife"] = cfg.smartlife if "smartlife" in keep else None
    for key, value in (("audit_path", audit_path), ("cache_path", cache_path)):
        if value is not None:
            path = Path(value).expanduser()
            if not path.is_absolute():
                raise ConfigError(f"{key} must be an absolute path")
            changes[key] = path
    return replace(cfg, **changes) if changes else cfg
