"""Configuración del gateway (deploy/gateway.toml, tomllib). Niega por defecto: lo que no está escrito no
se publica, y cualquier clave desconocida invalida el archivo (mejor apagado que mal configurado).

Ruta: env DIEGO_OS_GATEWAY_CONFIG; vacía o archivo inexistente = gateway apagado (solo herramientas nativas).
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
# Sellada con age (sealed_log.py): nunca texto plano. Junto a ella vive el candado de smartlife.
DEFAULT_AUDIT = dos_config.HOME / ".local" / "state" / "diego-os" / "gateway-audit.sealed"

# Únicas variables que un hijo stdio puede heredar (nunca OP_*, tokens ni llaves).
PASSABLE_ENV = frozenset({"HOME", "PATH", "LANG", "LC_ALL", "TZ", "USER", "LOGNAME",
                          "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"})
NAMESPACE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
LOCAL_NAMESPACES = ("kasa", "smartlife")
KASA_TOOLS = ("realtime", "day")
SMARTLIFE_TOOLS = ("device_states",)
CROSS_TOOLS = ("gateway_status", "get_day_full")
TAILNET = ipaddress.ip_network("100.64.0.0/10")
# drop_keys: nombres simples de clave (ver gateway/scrub.py); 3+ caracteres para que la regla de "texto que
# menciona una clave" no retenga cualquier cosa.
DROP_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,63}$")
MAX_DROP_KEYS = 64
# argument_rules (gateway/argrules.py): nombres de argumento simples; el tipo, del registro cerrado de argrules.RULES.
ARGUMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MAX_ARGUMENT_RULES = 32
ArgumentRules = tuple[tuple[str, tuple[tuple[str, str], ...]], ...]   # ((herramienta, ((argumento, tipo), …)), …)

SERVER_KEYS = {"namespace", "label", "enabled", "transport", "url", "bearer_op_ref", "command", "args", "cwd",
               "env", "timeout_seconds", "min_interval_seconds", "tools", "attest_read_only", "attestation",
               "require_attestation", "attestation_max_age_seconds", "drop_keys", "imap_proxy", "attestation_file",
               "attestation_layers", "argument_rules"}
IMAP_PROXY_KEYS = {"upstream", "ca_file"}


class ConfigError(ValueError):
    """Config inválida. El mensaje nombra la clave, nunca valores de secretos (la config no los tiene)."""


@dataclass(frozen=True)
class ImapProxyConfig:
    """imap_proxy = { upstream = "<IP de loopback>:<puerto>", ca_file = "<ruta absoluta>" } (mecanismo "imap-proxy")."""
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
    command: tuple[str, ...] = ()
    cwd: str | None = None
    env: tuple[str, ...] = ()
    timeout_seconds: float = 20.0
    min_interval_seconds: float = 0.0
    # Excepción de policy.py para herramientas SIN anotaciones (gateway_status: annotation_override). No atestigua
    # nada del backend.
    attest_read_only: str | None = None
    # Atestación del backend (gateway/attest.py; gateway_status: attested_read_only). Registro cerrado.
    attestation: tuple[str, ...] = ()
    require_attestation: bool = False
    attestation_max_age_seconds: int = attest.DEFAULT_MAX_AGE_SECONDS
    drop_keys: tuple[str, ...] = ()
    # Límites de argumentos por herramienta, revisados ANTES de reenviar (gateway/argrules.py). Vacío = se reenvía
    # como siempre.
    argument_rules: ArgumentRules = ()
    # Mecanismo "imap-proxy" (solo stdio): el Bridge al que se conecta el PROXY del gateway (el hijo no tiene TCP).
    imap_proxy: ImapProxyConfig | None = None
    # Mecanismo "external-file" (solo HTTP): el JSON del verificador fuera de banda y las capas que se exigen.
    attestation_file: str | None = None
    attestation_layers: tuple[str, ...] = ()


@dataclass(frozen=True)
class KasaConfig:
    enabled: bool
    database: Path
    tools: tuple[str, ...]


@dataclass(frozen=True)
class SmartLifeConfig:
    enabled: bool
    python: str
    script: str
    timeout_seconds: float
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
    """attestation (lista del registro cerrado de gateway/attest.py), require_attestation (solo con mecanismos) y
    attestation_max_age_seconds (entero en MAX_AGE_RANGE; solo con mecanismos)."""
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
    """imap_proxy (mecanismo "imap-proxy"): upstream = IP de loopback LITERAL con puerto (IPv6 entre corchetes; nunca
    un nombre: el proxy no resuelve DNS) y ca_file absoluto. Va junto con "imap-proxy" en attestation, y al revés."""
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
    """attestation_file (absoluto) y attestation_layers (subconjunto no vacío, sin repetidos, de las capas que se
    pueden exigir; binding va siempre): juntos y solo con "external-file" en attestation, y al revés."""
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


def _argument_rules(where: str, value: Any, tools: tuple[str, ...]) -> ArgumentRules:
    """argument_rules = { <herramienta> = { <argumento> = "<tipo>[?]" } }: herramienta de `tools`, argumento con nombre
    simple, tipo del registro cerrado (gateway/argrules.py). Cualquier otra cosa invalida el archivo."""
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
        "argument_rules": _argument_rules(f"{where}.argument_rules", table.get("argument_rules"), tools),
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
        return _validate_attestation(where, ServerConfig(**common, url=url, bearer_op_ref=ref,
                                                         **_external_file(where, table, names)))
    for key in ("url", "bearer_op_ref", "attestation_file", "attestation_layers"):
        if key in table:
            raise ConfigError(f"{where}.{key} is only for http")
    command = _abs_path(f"{where}.command", table.get("command"))
    assert command is not None
    # Los argumentos son una lista ordenada: una opción repetida es legítima (p. ej. --landlock-rule de setpriv).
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
        _keys("local.smartlife", t, {"enabled", "python", "script", "timeout_seconds", "tools"})
        python = _abs_path("local.smartlife.python", t.get("python"))
        script = _abs_path("local.smartlife.script", t.get("script"))
        assert python is not None and script is not None
        smartlife = SmartLifeConfig(
            enabled=_bool("local.smartlife.enabled", t.get("enabled")), python=python, script=script,
            timeout_seconds=_number("local.smartlife.timeout_seconds", t.get("timeout_seconds"), 40.0, 1, 120),
            tools=_subset("local.smartlife.tools", _str_list("local.smartlife.tools", t.get("tools")),
                          SMARTLIFE_TOOLS))

    cache = _abs_path("gateway.cache_path", gateway.get("cache_path"), required=False)
    audit = _abs_path("gateway.audit_path", gateway.get("audit_path"), required=False)
    cross = gateway.get("cross_tools")
    return GatewayConfig(
        path=path, servers=servers, kasa=kasa, smartlife=smartlife,
        cross_tools=_subset("gateway.cross_tools", _str_list("gateway.cross_tools", cross), CROSS_TOOLS)
        if cross is not None else CROSS_TOOLS,
        # Hermes espera la conexión 30 s (connect_timeout): el listado debe terminar mucho antes.
        discovery_timeout_seconds=_number("gateway.discovery_timeout_seconds",
                                          gateway.get("discovery_timeout_seconds"), 12.0, 0.5, 25),
        cache_path=Path(cache) if cache else DEFAULT_CACHE,
        audit_path=Path(audit) if audit else DEFAULT_AUDIT,
    )


def restrict(cfg: GatewayConfig, *, namespaces: Iterable[str] | None = None, audit_path: Path | str | None = None,
             cache_path: Path | str | None = None) -> GatewayConfig:
    """Copia de la config con solo los namespaces pedidos (remotos y locales: kasa, smartlife; las herramientas
    cruzadas no tienen namespace y siguen a cross_tools) y, si se dan, otras rutas de bitácora/caché (absolutas).
    Un namespace pedido que no está en la config se ignora: niega por defecto."""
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
