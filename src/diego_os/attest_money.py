"""Verificador FUERA DE BANDA de la frontera de solo lectura de Diego Money (Whisper Money) detrás del namespace
"money" del gateway. Escribe ~/.local/state/diego-os/attest/money.json (carpeta 0700, archivo 0600, escritura
atómica; env DIEGO_OS_ATTEST_MONEY_PATH o --output la cambian). Lo lee, sin efectos,
gateway/attest_file.py:load_external_attestation.

Nunca llama una herramienta MCP (ni de lectura) y nunca escribe en la base: solo `podman container/image inspect`
(campos elegidos con --format: jamás el env del contenedor), `podman exec … tar` de las fuentes del contenedor que
CORRE, SELECT/SHOW dentro de `START TRANSACTION READ ONLY` y un `op read` del bearer del gateway (en memoria; solo se
guarda su id, el prefijo numérico antes de "|"). Las credenciales de MySQL nunca pasan por este proceso: el shell o
PHP DENTRO del contenedor las toma de su propio entorno.

Capas (todas fallan cerrado; una capa está bien solo si todos sus checks pasaron):
- binding: el contenedor de la app corre la imagen fijada por digest en compose.private.yml, publica EXACTAMENTE
  127.0.0.1:<puerto> → 80/tcp (red bridge, nada más publicado) y ese puerto es el de la URL de money en el gateway.
- token_scope: las habilidades del token del gateway (id del bearer) son exactamente ["mcp:read"] (consulta en el
  contenedor de MySQL con su propio usuario), Y el código que corre mantiene la compuerta: /mcp → WhisperMoneyServer
  con auth:sanctum; WriteTool::respond rechaza sin tokenCan('mcp:write') antes de write(); toda clase registrada es
  WriteTool o #[IsReadOnly]; ninguna escritura sobrescribe respond/handle (ni por trait); ninguna herramienta cambia
  su nombre; cada herramienta de la allowlist del gateway es #[IsReadOnly] y NO es WriteTool. Es un tripwire para
  cambios del upstream (se actualiza solo cada semana), no una prueba contra un upstream malicioso: la frontera real
  es la capa database.
- database: CURRENT_USER() y SHOW GRANTS por la conexión del PROPIO app (PHP/PDO dentro del contenedor, con su
  entorno). Se espera EXACTAMENTE SELECT en `whisper\\_money`.* + UPDATE(last_used_at, updated_at) en
  personal_access_tokens (+ INSERT en mcp_tool_calls, que create-user.sql da por omisión). Si Laravel pudiera
  conectarse de otra forma (DB_URL, DB_SOCKET, otra DB_CONNECTION, config cacheada, .env), falla cerrado
  ("cannot verify the app's database connection"). Hoy el usuario tiene ALL PRIVILEGES: "not_enforced". Nunca se
  prueban escrituras (ni no-op) contra el usuario de producción.

Toda la corrida tiene un tope (DEADLINE_SECONDS, menor que el TimeoutStartSec del unit): un podman colgado deja un
documento fallido en vez de ninguno.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import config
from .attest_php import CheckFailed, code_gate, read_sources, sources_sha256
from .gateway import attest_file

VERIFIER_VERSION = attest_file.WHISPER_MONEY_V1
LAYERS = attest_file.LAYERS
PODMAN = "/usr/bin/podman"
NAMESPACE = "money"
IMAGE_REPO = "ghcr.io/whisper-money/whisper-money"
APP_CONTAINER = "whisper-money-diego_app_1"
MYSQL_CONTAINER = "whisper-money-diego_mysql_1"
COMPOSE_FILE = config.HOME / "proyectos" / "whisper-money-diego" / "compose.private.yml"
OUTPUT_ENV = "DIEGO_OS_ATTEST_MONEY_PATH"
DEFAULT_OUTPUT = config.HOME / ".local" / "state" / "diego-os" / "attest" / "money.json"
CONTAINER_PORT = "80/tcp"
COMMAND_TIMEOUT = 90.0
# Tope de TODA la corrida. diego-os-attest.service tiene TimeoutStartSec=300: con 240 s quedan 60 para arrancar Python
# y escribir el archivo. Así un podman colgado deja un documento FALLIDO (que reemplaza al anterior) en vez de que
# systemd mate la corrida antes de escribir y siga valiendo el último "ok" hasta que venza (8 h).
DEADLINE_SECONDS = 240.0
SECRET_READ_TIMEOUT = 30.0  # el tope fijo de secrets.op_read: sin ese margen, no se llama a `op`
MIN_CALL_SECONDS = 1.0
DEADLINE_REASON = "verification deadline reached"
REQUIRED_ABILITIES = ["mcp:read"]

# Privilegios esperados de una instancia de solo lectura (deploy/money-ro/create-user.sql). `whisper\_money`.* va
# escapado: sin la barra, "_" es comodín y el permiso cubriría otras bases. Las tablas y columnas no son patrones.
REQUIRED_GRANTS = frozenset({
    ("SELECT", "`whisper\\_money`.*"),
    ("UPDATE", "`whisper_money`.`personal_access_tokens`.`last_used_at`"),
    ("UPDATE", "`whisper_money`.`personal_access_tokens`.`updated_at`"),
})
OPTIONAL_GRANTS = frozenset({("INSERT", "`whisper_money`.`mcp_tool_calls`")})

# Fuentes que se revisan dentro del contenedor (relativas a /app; attest_php.py las carga por PSR-4, app/ → App\).
SOURCE_ROOT = "/app"
SOURCE_PATHS = ("app", "routes/ai.php")

_CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_IMAGE_ID = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TOKEN_ID = re.compile(r"[1-9][0-9]{0,18}")
_IMAGE_LINE = re.compile(r"(?m)^[ \t]*image:[ \t]*[\"']?" + re.escape(IMAGE_REPO) + r"(?P<ref>[@:][^\s\"']*)[\"']?[ \t]*$")

# Dentro del contenedor de MySQL: su propio usuario de la app (MYSQL_USER), la contraseña nunca sale de ahí.
MYSQL_SHELL = ('MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --no-defaults --connect-timeout=10 -u"$MYSQL_USER" '
               '-D"$MYSQL_DATABASE" --batch --raw --skip-column-names')
# Dentro del contenedor de la app: la MISMA conexión que usa Laravel (su conexión por omisión). Solo lectura.
# - Con config cacheada (/app/bootstrap/cache/config.php; la app principal la crea al arrancar) Laravel no lee el
#   entorno: se usa la conexión `default` de ese arreglo (con el autoload de Composer: puede traer enums).
# - Sin ella, la conexión `mysql` de config/database.php desde DB_HOST/DB_PORT/DB_DATABASE/DB_USERNAME/DB_PASSWORD.
# Si Laravel pudiera conectarse de otra forma que esta prueba no reproduce (una url que pisa usuario y contraseña, un
# socket, otra conexión por DB_CONNECTION, réplicas read/write, una ruta de caché propia o un .env / .env.<APP_ENV>
# que agregue variables; los .env*.example de la imagen no se cargan), lo medido no sería lo que corre: falla cerrado con una clase fija "Unverifiable_<motivo>" (el nombre de
# la variable o del caso; nunca un valor). mcp-ro-entrypoint.sh hace las comprobaciones del entorno al arrancar (y
# además se niega si hay config cacheada).
PHP_GRANTS = rb"""<?php
error_reporting(0);
$env = static function (string $k): string { $v = getenv($k); return $v === false ? '' : (string) $v; };
$str = static function ($v): ?string { return is_string($v) || is_int($v) ? (string) $v : ($v === null ? '' : null); };
try {
    $why = null;
    $db = null;
    $cache = '/app/bootstrap/cache/config.php';
    if ($env('APP_CONFIG_CACHE') !== '') {
        $why = 'APP_CONFIG_CACHE';
    } elseif (file_exists($cache)) {
        require_once '/app/vendor/autoload.php';
        $c = include $cache;
        $name = is_array($c) ? ($c['database']['default'] ?? null) : null;
        $conn = is_string($name) ? ($c['database']['connections'][$name] ?? null) : null;
        if (!is_array($conn) || ($conn['driver'] ?? null) !== 'mysql' || isset($conn['read']) || isset($conn['write'])
            || $str($conn['url'] ?? null) !== '' || $str($conn['unix_socket'] ?? null) !== '') {
            $why = 'cached_connection';
        } else {
            $db = [$str($conn['host'] ?? null), $str($conn['port'] ?? null), $str($conn['database'] ?? null),
                   $str($conn['username'] ?? null), $str($conn['password'] ?? null)];
        }
        unset($c, $conn);
    } else {
        foreach (['DB_URL', 'DATABASE_URL', 'PROD_DB_URL', 'DB_SOCKET'] as $k) {
            if ($why === null && $env($k) !== '') { $why = $k; }
        }
        if ($why === null && $env('DB_CONNECTION') !== 'mysql') { $why = 'DB_CONNECTION'; }
        if ($why === null && (file_exists('/app/.env')
            || ($env('APP_ENV') !== '' && file_exists('/app/.env.' . $env('APP_ENV'))))) { $why = 'dotenv'; }
        $db = [$env('DB_HOST'), $env('DB_PORT') === '' ? '3306' : $env('DB_PORT'), $env('DB_DATABASE'),
               $env('DB_USERNAME'), $env('DB_PASSWORD')];
    }
    if ($why === null && (in_array(null, $db, true) || $db[0] === '' || $db[2] === '' || $db[3] === '')) {
        $why = 'connection_fields';
    }
    if ($why !== null) {
        $out = ['ok' => false, 'error' => 'Unverifiable_' . $why];
    } else {
        $pdo = new PDO('mysql:host=' . $db[0] . ';port=' . $db[1] . ';dbname=' . $db[2], $db[3], $db[4],
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 10]);
        $db = null;
        $pdo->exec('SET SESSION TRANSACTION READ ONLY');
        $pdo->exec('START TRANSACTION READ ONLY');
        $user = $pdo->query('SELECT CURRENT_USER()')->fetchColumn();
        $grants = $pdo->query('SHOW GRANTS')->fetchAll(PDO::FETCH_COLUMN, 0);
        $pdo->exec('COMMIT');
        $out = ['ok' => true, 'current_user' => $user, 'grants' => $grants];
    }
} catch (Throwable $e) {
    $out = ['ok' => false, 'error' => get_class($e)];
}
echo json_encode($out, JSON_UNESCAPED_SLASHES), "\n";
"""
UNVERIFIABLE = "Unverifiable_"


class AttestError(RuntimeError):
    """El verificador no pudo dejar su archivo. El mensaje nunca incluye secretos ni datos."""


@dataclass(frozen=True)
class Proc:
    returncode: int
    stdout: bytes


Runner = Callable[[Sequence[str], bytes, float], Proc]  # (argv, stdin, timeout en segundos)
_Call = Callable[[Sequence[str], bytes], Proc]  # el runner con el timeout ya puesto por el presupuesto
SecretReader = Callable[[str], str]


@dataclass(frozen=True)
class Target:
    app_container: str = APP_CONTAINER
    mysql_container: str = MYSQL_CONTAINER
    compose_file: Path = COMPOSE_FILE
    gateway_config: Path | None = None  # None: DIEGO_OS_GATEWAY_CONFIG o deploy/gateway.toml


def run_command(argv: Sequence[str], stdin: bytes = b"", timeout: float = COMMAND_TIMEOUT) -> Proc:
    """Ejecuta sin shell; stdin siempre es un pipe (nunca el de la terminal). El stderr se descarta: puede traer
    rutas o mensajes del contenedor y nunca se reporta. Al vencer el timeout, subprocess mata el proceso."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("OP_")}
    try:
        proc = subprocess.run(list(argv), input=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheckFailed(f"{os.path.basename(argv[0])} {argv[1] if len(argv) > 1 else ''} failed "
                          f"({type(exc).__name__})") from None
    return Proc(proc.returncode, proc.stdout)


def default_output(environ: Mapping[str, str] = os.environ) -> Path:
    value = environ.get(OUTPUT_ENV)
    return Path(value).expanduser() if value else DEFAULT_OUTPUT


def _clip(text: str, limit: int = 300) -> str:
    clean = "".join(ch if ch.isprintable() else "?" for ch in text)
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


class _Budget:
    """El tiempo que le queda a la corrida (reloj monotónico)."""

    def __init__(self, seconds: float, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self) -> float:
        return self._end - self._clock()

    def timeout(self, cap: float = COMMAND_TIMEOUT) -> float:
        """Timeout de la siguiente llamada: min(cap, lo que queda). Sin margen, CheckFailed: el check falla y el
        documento se escribe igual."""
        left = self.remaining()
        if left < MIN_CALL_SECONDS:
            raise CheckFailed(DEADLINE_REASON)
        return min(cap, left)


class _Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def add(self, layer: str, name: str, ok: bool, detail: str) -> bool:
        self.items.append({"layer": layer, "name": name, "ok": bool(ok), "detail": _clip(detail or "-", 500)})
        return bool(ok)

    def run(self, layer: str, name: str, fn: Callable[[], str]) -> bool:
        """fn devuelve el detalle si pasó o lanza CheckFailed con el motivo. Cualquier otra excepción también
        cuenta como fallo (solo su clase: nunca su mensaje, que podría traer contenido)."""
        try:
            return self.add(layer, name, True, fn())
        except CheckFailed as exc:
            return self.add(layer, name, False, str(exc))
        except Exception as exc:  # noqa: BLE001 - falla cerrado
            return self.add(layer, name, False, f"error ({type(exc).__name__})")

    def summary(self, layer: str) -> dict[str, Any]:
        mine = [c for c in self.items if c["layer"] == layer]
        failed = [c for c in mine if not c["ok"]]
        if not mine:
            return {"ok": False, "reason": "no checks ran"}
        if failed:
            return {"ok": False, "reason": _clip(failed[0]["detail"])}
        return {"ok": True, "reason": "ok"}


# --- podman ---

def _container(name: str) -> str:
    if not _CONTAINER_NAME.fullmatch(name):
        raise CheckFailed("invalid container name")
    return name


def _ok_stdout(proc: Proc, what: str) -> bytes:
    if proc.returncode != 0:
        raise CheckFailed(f"{what} failed (exit {proc.returncode})")
    return proc.stdout


def _inspect_container(runner: _Call, name: str) -> dict[str, Any]:
    fields = ("State.Running", "ImageName", "Image", "HostConfig.PortBindings", "HostConfig.NetworkMode",
              "NetworkSettings.Ports")
    fmt = "\t".join("{{json ." + f + "}}" for f in fields)
    out = _ok_stdout(runner([PODMAN, "container", "inspect", "--format", fmt, "--", _container(name)], b""),
                     f"podman container inspect {name}")
    parts = out.decode("utf-8", "strict").strip("\n").split("\t")
    if len(parts) != len(fields):
        raise CheckFailed("unexpected podman inspect output")
    try:
        return {f: json.loads(p) for f, p in zip(fields, parts, strict=True)}
    except ValueError:
        raise CheckFailed("unexpected podman inspect output") from None


# --- binding ---

def compose_pin(text: str) -> str:
    """El digest (sha256:…) fijado para IMAGE_REPO: exactamente una línea `image:` y por digest."""
    refs = [m.group("ref") for m in _IMAGE_LINE.finditer(text)]
    if len(refs) != 1:
        raise CheckFailed(f"compose file has {len(refs)} image lines for {IMAGE_REPO} (expected 1)")
    ref = refs[0]
    if not ref.startswith("@") or not _DIGEST.fullmatch(ref[1:]):
        raise CheckFailed("compose image is not pinned by sha256 digest")
    return ref[1:]


def endpoint_port(url: str | None) -> int:
    if not url:
        raise CheckFailed("gateway has no money endpoint")
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname != "127.0.0.1" or port is None or parts.path != "/mcp" \
            or parts.query or parts.fragment or parts.username or parts.password:
        raise CheckFailed("gateway money url must be http://127.0.0.1:<port>/mcp")
    return port


def check_ports(bindings: Any, live_ports: Any, port: int) -> str:
    expected = {CONTAINER_PORT: [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}
    if bindings != expected:
        raise CheckFailed(f"published ports are not exactly 127.0.0.1:{port}->{CONTAINER_PORT}")
    live = {k: v for k, v in live_ports.items() if v} if isinstance(live_ports, dict) else None
    if live != expected:
        raise CheckFailed(f"live port map is not exactly 127.0.0.1:{port}->{CONTAINER_PORT}")
    return f"only 127.0.0.1:{port}->{CONTAINER_PORT}"


def _binding(checks: _Checks, target: Target, runner: _Call, endpoint: str | None) -> str | None:
    layer = "binding"
    state: dict[str, Any] = {}

    def pin() -> str:
        try:
            with open(target.compose_file, "rb") as fh:
                raw = fh.read(1024 * 1024 + 1)
        except OSError:
            raise CheckFailed(f"cannot read {target.compose_file.name}") from None
        if len(raw) > 1024 * 1024:
            raise CheckFailed("compose file too large")
        state["pin"] = compose_pin(raw.decode("utf-8", "replace"))
        return f"{target.compose_file.name} pins {state['pin']}"

    def port() -> str:
        state["port"] = endpoint_port(endpoint)
        return f"gateway money url uses 127.0.0.1:{state['port']}"

    def inspect() -> str:
        state["info"] = _inspect_container(runner, target.app_container)
        return f"container {target.app_container} inspected"

    checks.run(layer, "compose_pin", pin)
    checks.run(layer, "gateway_endpoint", port)
    if not checks.run(layer, "container_inspect", inspect):
        return None
    info = state["info"]
    image_name = info["ImageName"] if isinstance(info["ImageName"], str) else ""
    running_digest = image_name.partition("@")[2] if image_name.startswith(IMAGE_REPO + "@") else None
    running_digest = running_digest if running_digest and _DIGEST.fullmatch(running_digest) else None

    def running() -> str:
        if info["State.Running"] is not True:
            raise CheckFailed(f"container {target.app_container} is not running")
        return "running"

    def image() -> str:
        if "pin" not in state:
            raise CheckFailed("no pinned digest to compare")
        expected = f"{IMAGE_REPO}@{state['pin']}"
        if image_name != expected:
            raise CheckFailed(f"container image is not the pinned digest {state['pin']}")
        image_id = info["Image"]
        if not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
            raise CheckFailed("unexpected image id")
        out = _ok_stdout(runner([PODMAN, "image", "inspect", "--format", "{{json .RepoDigests}}", "--", image_id], b""),
                         "podman image inspect")
        try:
            digests = json.loads(out.decode("utf-8", "strict"))
        except ValueError:
            raise CheckFailed("unexpected podman image inspect output") from None
        if not isinstance(digests, list) or expected not in digests:
            raise CheckFailed("local image content does not carry the pinned digest")
        return f"runs {state['pin']} (image {image_id[:12]})"

    def network() -> str:
        if info["HostConfig.NetworkMode"] != "bridge":
            raise CheckFailed("container network mode is not bridge")
        return "bridge"

    def ports() -> str:
        if "port" not in state:
            raise CheckFailed("no gateway port to compare")
        return check_ports(info["HostConfig.PortBindings"], info["NetworkSettings.Ports"], state["port"])

    checks.run(layer, "container_running", running)
    checks.run(layer, "image_digest", image)
    checks.run(layer, "network_mode", network)
    checks.run(layer, "published_ports", ports)
    return running_digest


# --- token_scope: id del bearer y habilidades (la compuerta en el código está en attest_php.py) ---

def token_id_from_bearer(token: str) -> int:
    """Prefijo numérico de un token Sanctum "<id>|<secreto>". El mensaje de error nunca incluye el token."""
    if not isinstance(token, str):
        raise CheckFailed("bearer is not text")
    prefix, sep, rest = token.strip().partition("|")
    if not sep or not rest or not _TOKEN_ID.fullmatch(prefix):
        raise CheckFailed("bearer is not a Sanctum plain-text token (no numeric id prefix)")
    return int(prefix)


def abilities_sql(token_id: int) -> bytes:
    if isinstance(token_id, bool) or not isinstance(token_id, int) or not 0 < token_id < 2**63:
        raise CheckFailed("invalid token id")
    return ("SET SESSION TRANSACTION READ ONLY;\nSTART TRANSACTION READ ONLY;\n"
            "SELECT COALESCE(JSON_ARRAYAGG(abilities), JSON_ARRAY()) FROM personal_access_tokens "
            f"WHERE id = {int(token_id)};\nCOMMIT;\n").encode()


def check_abilities(stdout: bytes) -> str:
    """Salida de abilities_sql: un arreglo JSON con la columna `abilities` (texto JSON) de cada fila."""
    lines = stdout.decode("utf-8", "strict").strip().splitlines()
    if len(lines) != 1:
        raise CheckFailed("unexpected abilities query output")
    try:
        rows = json.loads(lines[0])
    except ValueError:
        raise CheckFailed("unexpected abilities query output") from None
    if not isinstance(rows, list):
        raise CheckFailed("unexpected abilities query output")
    if len(rows) != 1:
        raise CheckFailed("token not found" if not rows else "token id is not unique")
    try:
        abilities = json.loads(rows[0]) if isinstance(rows[0], str) else None
    except ValueError:
        abilities = None
    if not isinstance(abilities, list) or not all(isinstance(a, str) for a in abilities):
        raise CheckFailed("token abilities are not a JSON list of strings")
    if "*" in abilities:
        raise CheckFailed("token has the wildcard ability '*'")
    if abilities != REQUIRED_ABILITIES:
        shown = ", ".join(sorted({_clip(a, 40) for a in abilities}))[:200]
        raise CheckFailed(f"token abilities are [{shown}], expected exactly [mcp:read]")
    return 'abilities exactly ["mcp:read"]'


# --- database ---

_GRANT_LINE = re.compile(r"GRANT (?P<privs>.+?) ON (?P<target>\*\.\*|`(?:[^`]|``)+`\.(?:\*|`(?:[^`]|``)+`)) "
                         r"TO (?P<grantee>`(?:[^`]|``)*`@`(?:[^`]|``)*`)(?P<tail>.*)")
_PRIV = re.compile(r"(?P<name>[A-Z][A-Z0-9_]*(?: [A-Z][A-Z0-9_]*)*)(?:\s*\((?P<cols>[^()]*)\))?")
_QUOTED = re.compile(r"`(?:[^`]|``)+`")


def _split_privileges(text: str) -> list[str]:
    """"SELECT, UPDATE (`a`, `b`)" → ["SELECT", "UPDATE (`a`, `b`)"]: comas fuera de paréntesis."""
    items, depth, last = [], 0, 0
    for k, ch in enumerate(text):
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            items.append(text[last:k])
            last = k + 1
    items.append(text[last:])
    return [i.strip() for i in items]


def parse_grants(lines: Sequence[str], current_user: str) -> tuple[set[tuple[str, str]], bool]:
    """(privilegios normalizados {(PRIV, alcance)}, tiene ALL). USAGE no otorga nada y se ignora. Cualquier línea
    que no se entienda (roles, PROXY, otra cuenta, IDENTIFIED…) es CheckFailed: falla cerrado."""
    user, sep, host = current_user.rpartition("@")
    if not sep or not user:
        raise CheckFailed("unexpected CURRENT_USER()")
    grantee = "`" + user.replace("`", "``") + "`@`" + host.replace("`", "``") + "`"
    privileges: set[tuple[str, str]] = set()
    has_all = False
    if not lines:
        raise CheckFailed("SHOW GRANTS returned nothing")
    for index, line in enumerate(lines, 1):
        m = _GRANT_LINE.fullmatch(line) if isinstance(line, str) else None
        if m is None:
            raise CheckFailed(f"unparseable grant line #{index}")
        if m.group("grantee") != grantee:
            raise CheckFailed(f"grant line #{index} is for another account")
        target = m.group("target")
        tail = m.group("tail")
        if tail == " WITH GRANT OPTION":
            privileges.add(("GRANT OPTION", target))
        elif tail:
            raise CheckFailed(f"unparseable grant line #{index}")
        for item in _split_privileges(m.group("privs")):
            pm = _PRIV.fullmatch(item)
            if pm is None:
                raise CheckFailed(f"unparseable grant line #{index}")
            name = pm.group("name")
            if pm.group("cols") is not None:
                if target.count("`") < 4 or target.endswith(".*"):
                    raise CheckFailed(f"unparseable grant line #{index}")
                cols = [c.strip() for c in pm.group("cols").split(",")]
                if not cols or not all(_QUOTED.fullmatch(c) for c in cols):
                    raise CheckFailed(f"unparseable grant line #{index}")
                privileges.update((name, f"{target}.{c}") for c in cols)
            elif name == "USAGE":
                continue
            elif name in ("ALL", "ALL PRIVILEGES"):
                has_all = True
            else:
                privileges.add((name, target))
    return privileges, has_all


def _fmt(privs: Iterable[tuple[str, str]]) -> str:
    shown = sorted(f"{p} ON {t}" for p, t in privs)
    return "; ".join(shown[:6]) + ("; …" if len(shown) > 6 else "")


def grants_verdict(lines: Sequence[str], current_user: str) -> str:
    """Detalle si la cuenta tiene EXACTAMENTE lo esperado; si no, CheckFailed con el motivo."""
    privileges, has_all = parse_grants(lines, current_user)
    if has_all:
        raise CheckFailed("not_enforced: app user has ALL PRIVILEGES")
    extra = privileges - REQUIRED_GRANTS - OPTIONAL_GRANTS
    if extra:
        raise CheckFailed(f"not_enforced: extra privileges {_fmt(extra)}")
    missing = REQUIRED_GRANTS - privileges
    if missing:
        raise CheckFailed(f"missing grants {_fmt(missing)}")
    note = " + INSERT on mcp_tool_calls" if OPTIONAL_GRANTS <= privileges else ""
    return f"exactly SELECT on whisper_money.* + UPDATE(last_used_at, updated_at) on personal_access_tokens{note}"


def grants_digest(lines: Sequence[str]) -> str:
    return hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()


def parse_identity(stdout: bytes) -> tuple[str, list[str]]:
    lines = [ln for ln in stdout.decode("utf-8", "strict").splitlines() if ln.strip()]
    if len(lines) != 1:
        raise CheckFailed("unexpected output from the app's database probe")
    try:
        data = json.loads(lines[0])
    except ValueError:
        raise CheckFailed("unexpected output from the app's database probe") from None
    if not isinstance(data, dict) or data.get("ok") is not True:
        error = data.get("error") if isinstance(data, dict) else None
        name = error if isinstance(error, str) and re.fullmatch(r"[\w\\]{1,80}", error) else "unknown"
        if name.startswith(UNVERIFIABLE):
            raise CheckFailed(f"cannot verify the app's database connection ({name.removeprefix(UNVERIFIABLE)})")
        raise CheckFailed(f"the app cannot query its database ({name})")
    user, grants = data.get("current_user"), data.get("grants")
    if not isinstance(user, str) or not re.fullmatch(r"[^@\s]{1,80}@[^@\s]{1,255}", user):
        raise CheckFailed("unexpected CURRENT_USER()")
    if not isinstance(grants, list) or not 0 < len(grants) <= 64 \
            or not all(isinstance(g, str) and len(g) <= 4000 for g in grants):
        raise CheckFailed("unexpected SHOW GRANTS output")
    return user, grants


# --- orquestación ---

def _gateway_money(target: Target) -> tuple[str | None, str | None, tuple[str, ...]]:
    from .gateway.config import ConfigError, load, resolve_path

    path = target.gateway_config if target.gateway_config is not None else resolve_path()
    if path is None:
        raise CheckFailed("gateway is off (no config)")
    try:
        cfg = load(Path(path))
    except ConfigError:
        raise CheckFailed("gateway config is invalid") from None
    servers = [s for s in cfg.servers if s.namespace == NAMESPACE]
    if len(servers) != 1 or servers[0].transport != "http":
        raise CheckFailed("gateway has no http money server")
    return servers[0].url, servers[0].bearer_op_ref, servers[0].tools


def verify(target: Target | None = None, *, runner: Runner | None = None,
           secret_reader: SecretReader | None = None, now: Callable[[], datetime] | None = None,
           clock: Callable[[], float] | None = None, deadline: float = DEADLINE_SECONDS) -> dict[str, Any]:
    """Corre las tres capas y devuelve el documento (sin escribirlo). Nunca lanza por un check fallido.
    Toda la corrida cabe en `deadline` segundos: cada comando recibe min(COMMAND_TIMEOUT, lo que queda) y lo que ya no
    cabe falla con DEADLINE_REASON (sin lanzar el comando).
    runner / secret_reader / now / clock: solo pruebas (por omisión, run_command, secrets.op_read, la hora UTC y
    time.monotonic)."""
    target = target or Target()
    budget = _Budget(deadline, clock or time.monotonic)
    run = runner or run_command

    def call(argv: Sequence[str], stdin: bytes) -> Proc:
        return run(argv, stdin, budget.timeout())

    if secret_reader is None:
        from .secrets import op_read
        secret_reader = op_read
    checks = _Checks()
    gw: dict[str, Any] = {"url": None, "ref": None, "tools": ()}

    def gateway() -> str:
        gw["url"], gw["ref"], gw["tools"] = _gateway_money(target)
        return f"money -> {gw['url']}"

    checks.run("binding", "gateway_config", gateway)
    endpoint: str | None = gw["url"]
    image_digest = _binding(checks, target, call, endpoint)

    # token_scope
    token: dict[str, int] = {}

    def token_id() -> str:
        if not gw["ref"]:
            raise CheckFailed("gateway money server has no bearer_op_ref")
        if budget.remaining() < SECRET_READ_TIMEOUT:
            raise CheckFailed(DEADLINE_REASON)
        try:
            bearer = secret_reader(gw["ref"])
        except Exception as exc:  # noqa: BLE001 - nunca el mensaje: podría traer contexto de op
            raise CheckFailed(f"bearer unavailable ({type(exc).__name__})") from None
        try:
            token["id"] = token_id_from_bearer(bearer)
        finally:
            bearer = ""
        return f"gateway bearer is Sanctum token id {token['id']}"

    def abilities() -> str:
        if "id" not in token:
            raise CheckFailed("no token id")
        proc = call([PODMAN, "exec", "-i", "--", _container(target.mysql_container), "sh", "-c", MYSQL_SHELL],
                    abilities_sql(token["id"]))
        return check_abilities(_ok_stdout(proc, "abilities query"))

    checks.run("token_scope", "token_id", token_id)
    checks.run("token_scope", "token_abilities", abilities)
    source: dict[str, Any] = {}

    def fetch_sources() -> str:
        proc = call([PODMAN, "exec", "--", _container(target.app_container), "tar", "-C", SOURCE_ROOT, "-cf", "-",
                     *SOURCE_PATHS], b"")
        source["files"] = read_sources(_ok_stdout(proc, "source archive"))
        return f"{len(source['files'])} PHP files from {target.app_container}"

    if checks.run("token_scope", "code_sources", fetch_sources):
        results, consulted = code_gate(source["files"], gw["tools"])
        for name, ok, detail in results:
            checks.add("token_scope", name, ok, detail)
        if consulted:
            source["sha256"] = sources_sha256(consulted)
            checks.add("token_scope", "code_checked_files", True,
                       f"{len(consulted)} files checked (sha256 {source['sha256'][:16]}…)")

    # database
    identity: dict[str, Any] = {}

    def db_identity() -> str:
        proc = call([PODMAN, "exec", "-i", "--", _container(target.app_container), "php", "-d",
                     "display_errors=stderr", "-d", "log_errors=0"], PHP_GRANTS)
        identity["user"], identity["grants"] = parse_identity(_ok_stdout(proc, "database probe"))
        return f"app connects as {identity['user']}"

    def db_grants() -> str:
        if "user" not in identity:
            raise CheckFailed("no database identity")
        return grants_verdict(identity["grants"], identity["user"])

    checks.run("database", "db_identity", db_identity)
    checks.run("database", "db_grants", db_grants)

    when = (now or (lambda: datetime.now(UTC)))()
    return {
        "verifier_version": VERIFIER_VERSION,
        "checked_at": when.astimezone(UTC).isoformat(timespec="seconds"),
        "endpoint": endpoint,
        "token_id": token.get("id"),
        "image_digest": image_digest,
        "db_user": identity.get("user"),
        "grants_sha256": grants_digest(identity["grants"]) if "grants" in identity else None,
        "source_sha256": source.get("sha256"),
        "layers": {layer: checks.summary(layer) for layer in LAYERS},
        "checks": checks.items,
    }


def write_attestation(doc: Mapping[str, Any], path: Path | str) -> Path:
    """Escritura atómica: valida el esquema (el mismo del loader), carpeta 0700 propia, archivo 0600, fsync,
    rename. Nunca sigue un enlace en la carpeta final ni relaja permisos ajenos: si la carpeta ya existe y no es
    nuestra o es más abierta que 0700, se niega."""
    reason = attest_file.validate_document(dict(doc))
    if reason is not None:
        raise AttestError(f"refusing to write an invalid attestation ({reason})")
    path = Path(path).expanduser().absolute()
    parent = path.parent
    created = False
    if not os.path.lexists(parent):
        parent.mkdir(mode=0o700, parents=True)
        created = True
    st = os.lstat(parent)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise AttestError(f"{parent} is not a directory owned by this user")
    if created:
        os.chmod(parent, 0o700)  # mkdir respeta el umask
    elif stat.S_IMODE(st.st_mode) & 0o077:
        raise AttestError(f"{parent} must be mode 0700")
    data = (json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode()
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return path


def run_cli(args: argparse.Namespace) -> int:
    """`diego-os attest money`: escribe el archivo (0 aunque una capa falle: el archivo ES el resultado). --print
    lo muestra. 1 solo si no se pudo escribir (mensaje saneado en cli.py)."""
    target = Target(
        app_container=args.app_container or APP_CONTAINER,
        mysql_container=args.mysql_container or MYSQL_CONTAINER,
        compose_file=Path(args.compose).expanduser() if args.compose else COMPOSE_FILE,
        gateway_config=Path(args.gateway_config).expanduser() if args.gateway_config else None,
    )
    doc = verify(target)
    write_attestation(doc, Path(args.output).expanduser() if args.output else default_output())
    if args.print:
        print(json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True))
    return 0
