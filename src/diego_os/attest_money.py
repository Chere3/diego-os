"""OUT-OF-BAND verifier of the Diego Money (Whisper Money) read-only boundary behind the gateway's "money"
namespace. Writes ~/.local/state/diego-os/attest/money.json (folder 0700, file 0600, atomic write; env
DIEGO_OS_ATTEST_MONEY_PATH or --output change it). It is read, with no side effects, by
gateway/attest_file.py:load_external_attestation.

It never calls an MCP tool (not even a read) and never writes to the database: only `podman container/image inspect`
(fields chosen with --format: never the container's env), `podman exec … tar` of the sources of the container that
is RUNNING, SELECT/SHOW inside `START TRANSACTION READ ONLY` and one `op read` of the gateway bearer (in memory; only
its id, the numeric prefix before "|", is kept). The MySQL credentials never pass through this process: the shell or
PHP INSIDE the container takes them from its own environment.

Layers (all fail closed; a layer is fine only if all of its checks passed):
- binding: the app container runs the image pinned by digest in compose.private.yml, publishes EXACTLY
  127.0.0.1:<port> → 80/tcp (bridge network, nothing else published) and that port is the one in the gateway's
  money URL.
- token_scope: the abilities of the gateway token (bearer id) are exactly ["mcp:read"] (queried in the MySQL
  container with its own user), AND the running code keeps the gate: /mcp → WhisperMoneyServer with auth:sanctum;
  WriteTool::respond refuses without tokenCan('mcp:write') before write(); every registered class is WriteTool or
  #[IsReadOnly]; no write overrides respond/handle (not even through a trait); no tool changes its name; every tool
  on the gateway allowlist is #[IsReadOnly] and NOT WriteTool. It is a tripwire for upstream changes (it updates
  itself every week), not a proof against a malicious upstream: the real boundary is the database layer.
- database: CURRENT_USER() and SHOW GRANTS over the app's OWN connection (PHP/PDO inside the container, with its
  environment). EXACTLY SELECT on `whisper\\_money`.* + UPDATE(last_used_at, updated_at) on personal_access_tokens
  is expected (+ INSERT on mcp_tool_calls, which create-user.sql grants by default). If Laravel could connect some
  other way (DB_URL, DB_SOCKET, another DB_CONNECTION, cached config, .env), it fails closed
  ("cannot verify the app's database connection"). Today the user has ALL PRIVILEGES: "not_enforced". Writes
  (not even no-ops) are never tried against the production user.

The whole run has a cap (DEADLINE_SECONDS, lower than the unit's TimeoutStartSec): a hung podman leaves a failed
document instead of none.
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
# Cap for the WHOLE run. diego-os-attest.service has TimeoutStartSec=300: with 240 s that leaves 60 to start Python
# and write the file. That way a hung podman leaves a FAILED document (replacing the previous one) instead of
# systemd killing the run before it writes and the last "ok" staying valid until it expires (8 h).
DEADLINE_SECONDS = 240.0
SECRET_READ_TIMEOUT = 30.0  # the fixed cap of secrets.op_read: without that margin, `op` is not called
MIN_CALL_SECONDS = 1.0
DEADLINE_REASON = "verification deadline reached"
REQUIRED_ABILITIES = ["mcp:read"]

# Expected privileges of a read-only instance (deploy/money-ro/create-user.sql). `whisper\_money`.* is escaped:
# without the backslash, "_" is a wildcard and the grant would cover other databases. Tables and columns are not
# patterns.
REQUIRED_GRANTS = frozenset({
    ("SELECT", "`whisper\\_money`.*"),
    ("UPDATE", "`whisper_money`.`personal_access_tokens`.`last_used_at`"),
    ("UPDATE", "`whisper_money`.`personal_access_tokens`.`updated_at`"),
})
OPTIONAL_GRANTS = frozenset({("INSERT", "`whisper_money`.`mcp_tool_calls`")})

# Sources checked inside the container (relative to /app; attest_php.py loads them by PSR-4, app/ → App\).
SOURCE_ROOT = "/app"
SOURCE_PATHS = ("app", "routes/ai.php")

_CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_IMAGE_ID = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TOKEN_ID = re.compile(r"[1-9][0-9]{0,18}")
_IMAGE_LINE = re.compile(r"(?m)^[ \t]*image:[ \t]*[\"']?" + re.escape(IMAGE_REPO) + r"(?P<ref>[@:][^\s\"']*)[\"']?[ \t]*$")

# Inside the MySQL container: its own app user (MYSQL_USER); the password never leaves it.
MYSQL_SHELL = ('MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --no-defaults --connect-timeout=10 -u"$MYSQL_USER" '
               '-D"$MYSQL_DATABASE" --batch --raw --skip-column-names')
# Inside the app container: the SAME connection Laravel uses (its default connection). Read only.
# - With cached config (/app/bootstrap/cache/config.php; the main app creates it at startup) Laravel does not read the
#   environment: the `default` connection of that array is used (with Composer's autoload: it may carry enums).
# - Without it, the `mysql` connection of config/database.php from DB_HOST/DB_PORT/DB_DATABASE/DB_USERNAME/DB_PASSWORD.
# If Laravel could connect some other way this probe does not reproduce (a url that overrides user and password, a
# socket, another connection via DB_CONNECTION, read/write replicas, its own cache path or a .env / .env.<APP_ENV>
# that adds variables; the image's .env*.example files are not loaded), what is measured would not be what runs: it
# fails closed with a fixed class "Unverifiable_<reason>" (the name of the variable or the case; never a value).
# mcp-ro-entrypoint.sh does the environment checks at startup (and also refuses if there is cached config).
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
    """The verifier could not write its file. The message never includes secrets or data."""


@dataclass(frozen=True)
class Proc:
    returncode: int
    stdout: bytes


Runner = Callable[[Sequence[str], bytes, float], Proc]  # (argv, stdin, timeout in seconds)
_Call = Callable[[Sequence[str], bytes], Proc]  # the runner with the timeout already set by the budget
SecretReader = Callable[[str], str]


@dataclass(frozen=True)
class Target:
    app_container: str = APP_CONTAINER
    mysql_container: str = MYSQL_CONTAINER
    compose_file: Path = COMPOSE_FILE
    gateway_config: Path | None = None  # None: DIEGO_OS_GATEWAY_CONFIG or deploy/gateway.toml


def run_command(argv: Sequence[str], stdin: bytes = b"", timeout: float = COMMAND_TIMEOUT) -> Proc:
    """Runs without a shell; stdin is always a pipe (never the terminal's). stderr is discarded: it may carry
    container paths or messages and is never reported. When the timeout expires, subprocess kills the process."""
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
    """The time the run has left (monotonic clock)."""

    def __init__(self, seconds: float, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self) -> float:
        return self._end - self._clock()

    def timeout(self, cap: float = COMMAND_TIMEOUT) -> float:
        """Timeout of the next call: min(cap, what is left). With no margin, CheckFailed: the check fails and the
        document is written anyway."""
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
        """fn returns the detail if it passed or raises CheckFailed with the reason. Any other exception also
        counts as a failure (only its class: never its message, which could carry content)."""
        try:
            return self.add(layer, name, True, fn())
        except CheckFailed as exc:
            return self.add(layer, name, False, str(exc))
        except Exception as exc:  # noqa: BLE001 - fails closed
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
    """The digest (sha256:…) pinned for IMAGE_REPO: exactly one `image:` line, and by digest."""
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


# --- token_scope: bearer id and abilities (the gate in the code is in attest_php.py) ---

def token_id_from_bearer(token: str) -> int:
    """Numeric prefix of a Sanctum token "<id>|<secret>". The error message never includes the token."""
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
    """Output of abilities_sql: a JSON array with the `abilities` column (JSON text) of each row."""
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
    """"SELECT, UPDATE (`a`, `b`)" → ["SELECT", "UPDATE (`a`, `b`)"]: commas outside parentheses."""
    items, depth, last = [], 0, 0
    for k, ch in enumerate(text):
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            items.append(text[last:k])
            last = k + 1
    items.append(text[last:])
    return [i.strip() for i in items]


def parse_grants(lines: Sequence[str], current_user: str) -> tuple[set[tuple[str, str]], bool]:
    """(normalized privileges {(PRIV, scope)}, has ALL). USAGE grants nothing and is ignored. Any line that is not
    understood (roles, PROXY, another account, IDENTIFIED…) is CheckFailed: fails closed."""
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
    """Detail if the account has EXACTLY what is expected; otherwise CheckFailed with the reason."""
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


# --- orchestration ---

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
    """Runs the three layers and returns the document (without writing it). Never raises for a failed check.
    The whole run fits in `deadline` seconds: each command gets min(COMMAND_TIMEOUT, what is left) and whatever no
    longer fits fails with DEADLINE_REASON (without launching the command).
    runner / secret_reader / now / clock: tests only (defaults: run_command, secrets.op_read, UTC time and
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
        except Exception as exc:  # noqa: BLE001 - never the message: it could carry op context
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
    """Atomic write: validates the schema (the loader's own), our own 0700 folder, 0600 file, fsync, rename.
    Never follows a link in the final folder nor loosens someone else's permissions: if the folder already exists
    and is not ours or is more open than 0700, it refuses."""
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
        os.chmod(parent, 0o700)  # mkdir honors the umask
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


SECRET_INCONCLUSIVE = "bearer unavailable (SecretUnavailable)"


BEARER_DEPENDENT = frozenset({SECRET_INCONCLUSIVE, "no token id"})   # token_abilities without an id: depends on the bearer


def secret_inconclusive(doc: Mapping[str, Any]) -> bool:
    """Could the run not read the bearer from 1Password (daily limit, Connect down…) and is that the ONLY thing
    that failed? That says nothing about the token or the backend: "inconclusive", not "failed". If any other check
    also failed (binding, code, database grants, sandbox…), it is a real failure and is written."""
    failed = [c for c in doc.get("checks") or () if not (isinstance(c, Mapping) and c.get("ok") is True)]
    return (any(isinstance(c, Mapping) and c.get("detail") == SECRET_INCONCLUSIVE for c in failed)
            and all(isinstance(c, Mapping) and c.get("detail") in BEARER_DEPENDENT for c in failed))


def write_unless_inconclusive(doc: Mapping[str, Any], path: Path) -> Path:
    """Writes the verdict, unless it is inconclusive because of 1Password and there is already one: then the previous
    one is kept (it still expires on its own, attestation_max_age_seconds) and AttestError (cli.py: one line on
    stderr, exit code 1; the unit ends up failed). With no previous verdict the failed one is written (fails closed,
    as always). On 2026-12-18, with 1Password out of reads, the 08:02 timer replaced a good verdict with a failed one
    and money stayed in attestation_failed even though the gateway already had its bearer in memory."""
    if secret_inconclusive(doc) and os.path.lexists(path):
        raise AttestError("inconclusive: the bearer could not be read from 1Password; kept the previous verdict")
    return write_attestation(doc, path)


def run_cli(args: argparse.Namespace) -> int:
    """`diego-os attest money`: writes the file (0 even if a layer fails: the file IS the result). --print
    shows it. 1 if it could not be written or if the run was inconclusive because of 1Password
    (write_unless_inconclusive; message sanitized in cli.py)."""
    target = Target(
        app_container=args.app_container or APP_CONTAINER,
        mysql_container=args.mysql_container or MYSQL_CONTAINER,
        compose_file=Path(args.compose).expanduser() if args.compose else COMPOSE_FILE,
        gateway_config=Path(args.gateway_config).expanduser() if args.gateway_config else None,
    )
    doc = verify(target)
    write_unless_inconclusive(doc, Path(args.output).expanduser() if args.output else default_output())
    if args.print:
        print(json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True))
    return 0
