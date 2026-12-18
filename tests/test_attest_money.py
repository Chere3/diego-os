"""Verificador fuera de banda de Diego Money (src/diego_os/attest_money.py + attest_php.py).

Todo con dobles: podman, MySQL, PHP y 1Password nunca se tocan. Las fuentes PHP son sintéticas (mismas formas que
Whisper Money: McpTool/WriteTool, #[IsReadOnly], $tools literal, routes/ai.php), no copias del upstream.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from diego_os import attest_money as am
from diego_os import attest_php as ap
from diego_os import cli
from diego_os.gateway import attest_file

PIN = "sha256:" + "ab" * 32
IMAGE_ID = "cd" * 32
FAKE_SECRET = "FAKESECRETxyz0123456789"
BEARER = f"4|{FAKE_SECRET}"
ALLOWLIST = ("list_things", "get_stuff")
RO_USER = "wm_mcp_ro@10.89.1.%"
RO_GRANTS = [
    "GRANT USAGE ON *.* TO `wm_mcp_ro`@`10.89.1.%`",
    "GRANT SELECT ON `whisper\\_money`.* TO `wm_mcp_ro`@`10.89.1.%`",
    "GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO `wm_mcp_ro`@`10.89.1.%`",
]
OWNER_GRANTS = [
    "GRANT USAGE ON *.* TO `whisper_money`@`%`",
    "GRANT ALL PRIVILEGES ON `whisper\\_money`.* TO `whisper_money`@`%`",
]

SOURCES = {
    "routes/ai.php": """<?php

use App\\Mcp\\Servers\\WhisperMoneyServer;
use Laravel\\Mcp\\Facades\\Mcp;

/*
 | Mcp::web('/mcp', OtherServer::class) dentro de un comentario no cuenta.
 */
Mcp::web('/mcp', WhisperMoneyServer::class)
    ->middleware(['auth:sanctum', 'abilities:mcp:read', 'throttle:mcp']);

Mcp::web('/mcp/oauth', WhisperMoneyServer::class)
    ->middleware(['auth:api', 'throttle:mcp']);
""",
    "app/Mcp/Servers/WhisperMoneyServer.php": """<?php

namespace App\\Mcp\\Servers;

use App\\Mcp\\Tools\\CreateThing;
use App\\Mcp\\Tools\\DeleteThing;
use App\\Mcp\\Tools\\GetStuff;
use App\\Mcp\\Tools\\ListThings;
use Laravel\\Mcp\\Server;
use Laravel\\Mcp\\Server\\Attributes\\Instructions;

#[Instructions(<<<'MD'
Tools: list_things. Text that must not confuse the parser: function boot() { }
class Fake extends WriteTool { protected function respond() {} }
MD)]
class WhisperMoneyServer extends Server
{
    public const FLAGGED_TOOLS = [GetStuff::class];

    /** @var array<int, class-string> */
    protected array $tools = [
        // Read
        ListThings::class,
        GetStuff::class,

        // Write
        CreateThing::class,
        DeleteThing::class,
    ];

    protected array $resources = [];
}
""",
    "app/Mcp/Tools/McpTool.php": """<?php

namespace App\\Mcp\\Tools;

use Illuminate\\Support\\Str;
use Laravel\\Mcp\\Request;
use Laravel\\Mcp\\Response;
use Laravel\\Mcp\\Server\\Tool;

abstract class McpTool extends Tool
{
    public function name(): string
    {
        return Str::snake(class_basename($this));
    }

    public function handle(Request $request): Response
    {
        $user = $request->user();
        if ($user === null) {
            return Response::error('Authentication required.');
        }

        return $this->respond($request, $user);
    }

    abstract protected function respond(Request $request, $user): Response;
}
""",
    "app/Mcp/Tools/WriteTool.php": """<?php

namespace App\\Mcp\\Tools;

use App\\Mcp\\Tools\\Concerns\\PresentsThings;
use Illuminate\\Support\\Facades\\Auth;
use Laravel\\Mcp\\Request;
use Laravel\\Mcp\\Response;

abstract class WriteTool extends McpTool
{
    use PresentsThings;

    protected function respond(Request $request, $user): Response
    {
        // A read-only token is refused before write() runs.
        if (Auth::getDefaultDriver() !== 'api' && ! $user->tokenCan('mcp:write')) {
            return Response::error('This token is read-only. Create a read & write token to make changes.');
        }

        return $this->write($request, $user);
    }

    abstract protected function write(Request $request, $user): Response;
}
""",
    "app/Mcp/Tools/Concerns/PresentsThings.php": """<?php

namespace App\\Mcp\\Tools\\Concerns;

trait PresentsThings
{
    protected function present(array $thing): array
    {
        return ['id' => $thing['id'] ?? null];
    }
}
""",
    "app/Http/Concerns/ValidatesThing.php": """<?php

namespace App\\Http\\Concerns;

trait ValidatesThing
{
    protected function validateThing($request): void
    {
    }
}
""",
    "app/Mcp/Tools/ListThings.php": """<?php

namespace App\\Mcp\\Tools;

use Laravel\\Mcp\\Request;
use Laravel\\Mcp\\Response;
use Laravel\\Mcp\\Server\\Attributes\\Description;
use Laravel\\Mcp\\Server\\Tools\\Annotations\\IsReadOnly;

#[IsReadOnly]
#[Description('List things. Not a "function respond(" and not #[IsReadOnly] text.')]
class ListThings extends McpTool
{
    protected function respond(Request $request, $user): Response
    {
        $note = "a {$user->name} string with } and { braces";

        return Response::text('[]');
    }
}
""",
    "app/Mcp/Tools/GetStuff.php": """<?php

namespace App\\Mcp\\Tools;

use Laravel\\Mcp\\Request;
use Laravel\\Mcp\\Response;
use Laravel\\Mcp\\Server\\Tools\\Annotations\\IsIdempotent;
use Laravel\\Mcp\\Server\\Tools\\Annotations\\IsReadOnly;

#[IsReadOnly, IsIdempotent]
class GetStuff extends McpTool
{
    protected function respond(Request $request, $user): Response
    {
        $text = <<<TXT
            protected function handle() { return \\$this->write(); }
            TXT;
        # comment: function name() {}

        return Response::text($text);
    }
}
""",
    "app/Mcp/Tools/CreateThing.php": """<?php

namespace App\\Mcp\\Tools;

use App\\Http\\Concerns\\ValidatesThing;
use Laravel\\Mcp\\Request;
use Laravel\\Mcp\\Response;

class CreateThing extends WriteTool
{
    use ValidatesThing;

    protected function write(Request $request, $user): Response
    {
        $this->validateThing($request);
        $callback = function () use ($request) {
            return $request;
        };

        return Response::text('{"created":true}');
    }
}
""",
    "app/Mcp/Tools/DeleteThing.php": """<?php

namespace App\\Mcp\\Tools;

use Laravel\\Mcp\\Request;
use Laravel\\Mcp\\Response;
use Laravel\\Mcp\\Server\\Tools\\Annotations\\IsDestructive;

#[IsDestructive]
final class DeleteThing extends WriteTool
{
    protected function write(Request $request, $user): Response
    {
        return Response::text('{"deleted":true}');
    }
}
""",
}


def tar_of(files: dict[str, str], *, extra: list[tarfile.TarInfo] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tar.addfile(info)
    return buf.getvalue()


def mutated(path: str, old: str, new: str) -> dict[str, str]:
    files = dict(SOURCES)
    assert old in files[path], (path, old)
    files[path] = files[path].replace(old, new, 1)
    return files


def gate(files: dict[str, str], allowlist=ALLOWLIST) -> dict[str, tuple[bool, str]]:
    results, _ = ap.code_gate({p: t.encode() for p, t in files.items()}, allowlist)
    return {name: (ok, detail) for name, ok, detail in results}


def failures(files: dict[str, str], allowlist=ALLOWLIST) -> dict[str, str]:
    return {name: detail for name, (ok, detail) in gate(files, allowlist).items() if not ok}


class FakePodman:
    """Doble de podman: responde solo a los comandos de solo lectura que el verificador debe usar y registra todo."""

    def __init__(self, *, files=None, grants=None, user=RO_USER, abilities=None, port="18881"):
        self.files = SOURCES if files is None else files
        self.grants = RO_GRANTS if grants is None else grants
        self.user = user
        self.abilities_out = (json.dumps([json.dumps(["mcp:read"])]) if abilities is None else abilities)
        self.inspect = {
            "State.Running": True,
            "ImageName": f"{am.IMAGE_REPO}@{PIN}",
            "Image": IMAGE_ID,
            "HostConfig.PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]},
            "HostConfig.NetworkMode": "bridge",
            "NetworkSettings.Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}], "9000/tcp": None},
        }
        self.repo_digests = [f"{am.IMAGE_REPO}@sha256:{'ef' * 32}", f"{am.IMAGE_REPO}@{PIN}"]
        self.php_out: bytes | None = None
        self.calls: list[tuple[list[str], bytes]] = []
        self.timeouts: list[float | None] = []

    def __call__(self, argv, stdin=b"", timeout=None):
        argv = list(argv)
        self.calls.append((argv, stdin))
        self.timeouts.append(timeout)
        assert argv[0] == am.PODMAN
        if argv[1:3] == ["container", "inspect"]:
            fields = ("State.Running", "ImageName", "Image", "HostConfig.PortBindings", "HostConfig.NetworkMode",
                      "NetworkSettings.Ports")
            return am.Proc(0, ("\t".join(json.dumps(self.inspect[f]) for f in fields) + "\n").encode())
        if argv[1:3] == ["image", "inspect"]:
            return am.Proc(0, json.dumps(self.repo_digests).encode() + b"\n")
        assert argv[1] == "exec", argv
        if argv[-3:-1] == ["sh", "-c"]:
            return am.Proc(0, self.abilities_out.encode() + b"\n")
        if "tar" in argv:
            return am.Proc(0, tar_of(self.files))
        if "php" in argv:
            out = self.php_out if self.php_out is not None else json.dumps(
                {"ok": True, "current_user": self.user, "grants": self.grants}).encode() + b"\n"
            return am.Proc(0, out)
        raise AssertionError(f"unexpected command {argv}")


@pytest.fixture()
def target(tmp_path):
    compose = tmp_path / "compose.private.yml"
    compose.write_text(f"services:\n  app:\n    image: {am.IMAGE_REPO}@{PIN}\n  mysql:\n    image: docker.io/library/mysql:8.0\n")
    gateway = tmp_path / "gateway.toml"
    gateway.write_text(
        '[[servers]]\nnamespace = "money"\nenabled = true\ntransport = "http"\n'
        'url = "http://127.0.0.1:18881/mcp"\nbearer_op_ref = "op://Vault/item/password"\n'
        f"tools = {json.dumps(list(ALLOWLIST))}\n")
    return am.Target(compose_file=compose, gateway_config=gateway)


def run(target, podman=None, secret=BEARER, **kwargs):
    podman = podman or FakePodman()
    reader = secret if callable(secret) else (lambda ref: secret)
    doc = am.verify(target, runner=podman, secret_reader=reader,
                    now=lambda: datetime(2026, 12, 14, 20, 0, tzinfo=UTC), **kwargs)
    return doc, podman


def check(doc, name):
    found = [c for c in doc["checks"] if c["name"] == name]
    assert len(found) == 1, name
    return found[0]


# --- documento completo ---

def test_all_layers_ok_for_a_read_only_instance(target):
    doc, _ = run(target)
    assert {k: v["ok"] for k, v in doc["layers"].items()} == {"binding": True, "token_scope": True, "database": True}
    assert doc["verifier_version"] == attest_file.WHISPER_MONEY_V1
    assert doc["token_id"] == 4 and doc["endpoint"] == "http://127.0.0.1:18881/mcp"
    assert doc["image_digest"] == PIN and doc["db_user"] == RO_USER
    assert len(doc["grants_sha256"]) == 64 and len(doc["source_sha256"]) == 64
    assert attest_file.validate_document(doc) is None
    assert check(doc, "code_tool_classes")["detail"] == "2 WriteTool + 2 #[IsReadOnly]"
    # El hash cubre solo lo revisado: routes, server, McpTool, WriteTool, las 4 herramientas y los 2 traits.
    assert check(doc, "code_checked_files")["detail"].startswith("10 files checked")


def test_todays_production_is_honest(target):
    """Hoy: el usuario de la app tiene ALL PRIVILEGES. database falla con el motivo exacto; las otras pasan."""
    doc, _ = run(target, FakePodman(grants=OWNER_GRANTS, user="whisper_money@%"))
    assert doc["layers"]["database"] == {"ok": False, "reason": "not_enforced: app user has ALL PRIVILEGES"}
    assert doc["layers"]["binding"]["ok"] and doc["layers"]["token_scope"]["ok"]
    assert doc["db_user"] == "whisper_money@%"


def test_document_never_contains_the_secret(target, tmp_path, capsys):
    doc, _ = run(target)
    text = json.dumps(doc)
    assert FAKE_SECRET not in text and BEARER not in text and "|" not in text
    out = am.write_attestation(doc, tmp_path / "state" / "attest" / "money.json")
    assert FAKE_SECRET.encode() not in out.read_bytes()


def test_only_read_only_commands_are_sent(target):
    _, podman = run(target)
    verbs = [argv[1:3] for argv, _ in podman.calls]
    assert verbs == [["container", "inspect"], ["image", "inspect"], ["exec", "-i"], ["exec", "--"], ["exec", "-i"]]
    for argv, stdin in podman.calls:
        if argv[1] == "exec":
            # El nombre del contenedor va siempre después de "--" (nunca se toma por opción).
            assert "--" in argv and argv[argv.index("--") + 1] in (am.APP_CONTAINER, am.MYSQL_CONTAINER)
        sql = stdin.decode().upper()
        for verb in ("INSERT", "UPDATE ", "DELETE", "DROP", "ALTER", "CREATE", "GRANT ", "TRUNCATE", "REPLACE"):
            assert verb not in sql.replace("SHOW GRANTS", ""), (verb, argv)
        if stdin:
            assert "START TRANSACTION READ ONLY" in sql
        assert FAKE_SECRET not in " ".join(argv) and FAKE_SECRET.encode() not in stdin
    abilities_sql = next(stdin for argv, stdin in podman.calls if argv[-3:-1] == ["sh", "-c"]).decode()
    assert "WHERE id = 4;" in abilities_sql


def test_bearer_failure_never_leaks_its_message(target):
    def broken(ref):
        raise RuntimeError(f"op said LEAKME {FAKE_SECRET}")
    doc, podman = run(target, secret=broken)
    assert doc["layers"]["token_scope"] == {"ok": False, "reason": "bearer unavailable (RuntimeError)"}
    assert doc["token_id"] is None
    assert "LEAKME" not in json.dumps(doc) and FAKE_SECRET not in json.dumps(doc)
    assert not any(argv[-3:-1] == ["sh", "-c"] for argv, _ in podman.calls)  # sin id, no se consulta


def test_gateway_without_money_fails_closed(target):
    target.gateway_config.write_text("")
    doc, _ = run(target)
    assert not doc["layers"]["binding"]["ok"] and not doc["layers"]["token_scope"]["ok"]
    assert doc["endpoint"] is None and attest_file.validate_document(doc) is None


def test_invalid_container_name_is_refused_before_podman(target):
    bad = am.Target(app_container="--rm", mysql_container="-x", compose_file=target.compose_file,
                    gateway_config=target.gateway_config)
    doc, podman = run(bad)
    assert not any(layer["ok"] for layer in doc["layers"].values())
    assert all("--rm" not in argv and "-x" not in argv for argv, _ in podman.calls)


# --- binding ---

@pytest.mark.parametrize("change, name", [
    (lambda p: p.inspect.update({"State.Running": False}), "container_running"),
    (lambda p: p.inspect.update({"ImageName": f"{am.IMAGE_REPO}:latest"}), "image_digest"),
    (lambda p: setattr(p, "repo_digests", [f"{am.IMAGE_REPO}@sha256:{'ef' * 32}"]), "image_digest"),
    (lambda p: p.inspect.update({"HostConfig.NetworkMode": "host"}), "network_mode"),
    (lambda p: p.inspect.update({"HostConfig.PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "18881"}]}}),
     "published_ports"),
    (lambda p: p.inspect.update({"HostConfig.PortBindings": {
        "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18881"}], "9000/tcp": [{"HostIp": "127.0.0.1",
                                                                                "HostPort": "19000"}]}}),
     "published_ports"),
    (lambda p: p.inspect.update({"NetworkSettings.Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18881"}]}}),
     "published_ports"),
])
def test_binding_failures(target, change, name):
    podman = FakePodman()
    change(podman)
    doc, _ = run(target, podman)
    assert not check(doc, name)["ok"]
    assert not doc["layers"]["binding"]["ok"]


def test_binding_port_must_match_the_gateway(target):
    doc, _ = run(target, FakePodman(port="18882"))
    assert check(doc, "published_ports")["detail"] == "published ports are not exactly 127.0.0.1:18881->80/tcp"
    assert not doc["layers"]["binding"]["ok"]


@pytest.mark.parametrize("compose", [
    f"services:\n  app:\n    image: {am.IMAGE_REPO}:latest\n",
    f"services:\n  app:\n    image: {am.IMAGE_REPO}@{PIN}\n  other:\n    image: {am.IMAGE_REPO}@{PIN}\n",
    "services:\n  app:\n    image: localhost/diego-money-app:previous\n",
])
def test_compose_pin_must_be_one_digest(target, compose):
    target.compose_file.write_text(compose)
    doc, _ = run(target)
    assert not check(doc, "compose_pin")["ok"] and not doc["layers"]["binding"]["ok"]


@pytest.mark.parametrize("url", ["http://localhost:18881/mcp", "http://127.0.0.1/mcp", "http://127.0.0.1:18881/api",
                                 "https://127.0.0.1:18881/mcp", "http://127.0.0.1:18881/mcp?x=1", None, ""])
def test_endpoint_must_be_loopback_ip_with_port(url):
    with pytest.raises(ap.CheckFailed):
        am.endpoint_port(url)


# --- token_scope: id y habilidades ---

def test_token_id_from_bearer():
    assert am.token_id_from_bearer("4|abc") == 4
    assert am.token_id_from_bearer("123|x|y") == 123
    for bad in ("abc", "|abc", "4|", "04|abc", "-4|abc", "4 |abc", "", "99999999999999999999|x"):
        with pytest.raises(ap.CheckFailed) as err:
            am.token_id_from_bearer(bad)
        assert bad not in str(err.value) or not bad


def test_abilities_sql_only_accepts_an_integer():
    assert b"WHERE id = 4;" in am.abilities_sql(4)
    for bad in ("4", True, 0, -1, 2**63, 4.0):
        with pytest.raises(ap.CheckFailed):
            am.abilities_sql(bad)


@pytest.mark.parametrize("output, reason", [
    (json.dumps([json.dumps(["mcp:read", "mcp:write"])]), "expected exactly [mcp:read]"),
    (json.dumps([json.dumps(["*"])]), "wildcard"),
    (json.dumps([json.dumps(["mcp:read", "*"])]), "wildcard"),
    (json.dumps([json.dumps(["mcp:read", "mcp:read"])]), "expected exactly"),
    (json.dumps([json.dumps([])]), "expected exactly"),
    (json.dumps([json.dumps({"mcp:read": True})]), "not a JSON list"),
    (json.dumps([None]), "not a JSON list"),
    (json.dumps(["not json"]), "not a JSON list"),
    ("[]", "token not found"),
    (json.dumps([json.dumps(["mcp:read"])] * 2), "not unique"),
    ("NULL", "unexpected"),
    ("", "unexpected"),
    ('["[\\"mcp:read\\"]"]\n["x"]', "unexpected"),
])
def test_abilities_must_be_exactly_mcp_read(output, reason):
    with pytest.raises(ap.CheckFailed) as err:
        am.check_abilities(output.encode())
    assert reason in str(err.value)


def test_abilities_exact_match_passes():
    assert am.check_abilities(json.dumps([json.dumps(["mcp:read"])]).encode() + b"\n") == \
        'abilities exactly ["mcp:read"]'


def test_write_ability_fails_the_layer(target):
    doc, _ = run(target, FakePodman(abilities=json.dumps([json.dumps(["mcp:read", "mcp:write"])])))
    assert not doc["layers"]["token_scope"]["ok"]
    assert "expected exactly [mcp:read]" in doc["layers"]["token_scope"]["reason"]


# --- token_scope: compuerta en el código ---

def test_code_gate_passes_on_the_synthetic_image():
    assert failures(SOURCES) == {}
    assert gate(SOURCES)["code_server_registry"] == (True, "4 tools registered literally")


def test_strings_heredocs_and_comments_do_not_fake_methods():
    cls = ap.parse_php_class(SOURCES["app/Mcp/Tools/GetStuff.php"])
    assert set(cls.methods) == {"respond"}
    assert cls.attributes == {ap.IS_READ_ONLY, "Laravel\\Mcp\\Server\\Tools\\Annotations\\IsIdempotent"}
    server = ap.parse_php_class(SOURCES["app/Mcp/Servers/WhisperMoneyServer.php"])
    assert server.methods == {} and server.properties == {"tools", "resources"}
    listed = ap.parse_php_class(SOURCES["app/Mcp/Tools/ListThings.php"])
    assert set(listed.methods) == {"respond"} and ap.IS_READ_ONLY in listed.attributes
    create = ap.parse_php_class(SOURCES["app/Mcp/Tools/CreateThing.php"])
    assert set(create.methods) == {"write"} and create.traits == ("App\\Http\\Concerns\\ValidatesThing",)


def test_tool_that_is_neither_write_nor_read_only_fails():
    files = mutated("app/Mcp/Tools/GetStuff.php", "#[IsReadOnly, IsIdempotent]", "#[IsIdempotent]")
    found = failures(files)
    assert "GetStuff is neither WriteTool nor #[IsReadOnly]" in found["code_tool_classes"]
    assert found["code_allowlist_read_only"] == "get_stuff lacks #[IsReadOnly]"


def test_is_read_only_must_be_the_real_attribute():
    files = mutated("app/Mcp/Tools/ListThings.php", "use Laravel\\Mcp\\Server\\Tools\\Annotations\\IsReadOnly;",
                    "use App\\Fake\\IsReadOnly;")
    assert "code_allowlist_read_only" in failures(files)


def test_allowlisted_tool_extending_write_tool_fails():
    files = mutated("app/Mcp/Tools/ListThings.php", "class ListThings extends McpTool",
                    "class ListThings extends WriteTool")
    found = failures(files)
    assert "list_things extends WriteTool" in found["code_allowlist_read_only"]
    # Y además sobrescribe respond(): se salta la compuerta de WriteTool.
    assert "ListThings overrides ['respond']" in found["code_write_no_bypass"]


def test_allowlisted_tool_via_an_intermediate_write_class_fails():
    files = dict(SOURCES)
    files["app/Mcp/Tools/Base/QuietWrite.php"] = (
        "<?php\n\nnamespace App\\Mcp\\Tools\\Base;\n\nuse App\\Mcp\\Tools\\WriteTool;\n\n"
        "abstract class QuietWrite extends WriteTool\n{\n}\n")
    files["app/Mcp/Tools/GetStuff.php"] = files["app/Mcp/Tools/GetStuff.php"].replace(
        "class GetStuff extends McpTool", "class GetStuff extends Base\\QuietWrite").replace(
        "    protected function respond(", "    protected function write(")
    assert failures(files)["code_allowlist_read_only"] == "get_stuff extends WriteTool"


@pytest.mark.parametrize("path, old, new, check_name", [
    ("app/Mcp/Tools/DeleteThing.php", "    protected function write(",
     ("    protected function respond(Request $request, $user): Response\n    {\n"
     "        return $this->write($request, $user);\n    }\n\n    protected function write("), "code_write_no_bypass"),
    ("app/Mcp/Tools/DeleteThing.php", "    protected function write(",
     ("    public function handle(Request $request): Response\n    {\n        return $this->write($request, null);\n"
     "    }\n\n    protected function write("), "code_write_no_bypass"),
    ("app/Http/Concerns/ValidatesThing.php", "    protected function validateThing(",
     "    protected function respond($request, $user)\n    {\n    }\n\n    protected function validateThing(",
     "code_write_no_bypass"),
    ("app/Mcp/Tools/Concerns/PresentsThings.php", "    protected function present(",
     "    public function handle($request)\n    {\n    }\n\n    protected function present(", "code_write_gate"),
    ("app/Mcp/Tools/WriteTool.php", "! $user->tokenCan('mcp:write')", "false", "code_write_gate"),
    ("app/Mcp/Tools/WriteTool.php", "tokenCan('mcp:write')", "tokenCan('mcp:read')", "code_write_gate"),
    ("app/Mcp/Tools/WriteTool.php", "        // A read-only token is refused before write() runs.\n",
     "        $this->write($request, $user);\n", "code_write_gate"),
    ("app/Mcp/Tools/WriteTool.php",
     ("        if (Auth::getDefaultDriver() !== 'api' && ! $user->tokenCan('mcp:write')) {\n"
     "            return Response::error('This token is read-only. Create a read & write token to make changes.');\n"
     "        }\n"),
     ("        /* if (Auth::getDefaultDriver() !== 'api' && ! $user->tokenCan('mcp:write')) {\n"
     "            return Response::error('x'); } */\n"), "code_write_gate"),
    ("app/Mcp/Tools/WriteTool.php",
     "        if (Auth::getDefaultDriver() !== 'api' && ! $user->tokenCan('mcp:write')) {\n",
     ("        $gate = \"if (Auth::getDefaultDriver() !== 'api' && ! $user->tokenCan('mcp:write')) {\";\n"
     "        if (false) {\n"), "code_write_gate"),
    ("app/Mcp/Tools/WriteTool.php", "use Illuminate\\Support\\Facades\\Auth;", "use App\\Fake\\Auth;",
     "code_write_gate"),
    ("app/Mcp/Tools/McpTool.php", "return $this->respond($request, $user);", "return Response::text('');",
     "code_write_gate"),
    ("app/Mcp/Servers/WhisperMoneyServer.php", "    protected array $resources = [];",
     "    protected array $resources = [];\n\n    protected function boot(): void\n    {\n    }", "code_server_registry"),
    ("app/Mcp/Servers/WhisperMoneyServer.php", "    protected array $resources = [];",
     "    protected array $methods = [];", "code_server_registry"),
    ("app/Mcp/Servers/WhisperMoneyServer.php", "        DeleteThing::class,\n", "        $dynamic,\n",
     "code_server_registry"),
    ("app/Mcp/Tools/DeleteThing.php", "    protected function write(",
     "    public function name(): string\n    {\n        return 'list_things';\n    }\n\n    protected function write(",
     "code_tool_names"),
    ("app/Mcp/Tools/McpTool.php", "return Str::snake(class_basename($this));", "return 'x';", "code_tool_names"),
    ("routes/ai.php", "Mcp::web('/mcp', WhisperMoneyServer::class)", "Mcp::web('/mcp', \\App\\Other::class)",
     "code_route"),
    ("routes/ai.php", "['auth:sanctum', 'abilities:mcp:read'", "['auth:api', 'abilities:mcp:read'", "code_route"),
    ("routes/ai.php", "['auth:sanctum', 'abilities:mcp:read'", "['auth:sanctum', 'auth:api'", "code_route"),
    ("app/Mcp/Tools/CreateThing.php", "use App\\Http\\Concerns\\ValidatesThing;",
     "use Illuminate\\Foundation\\Validation\\ValidatesRequests as ValidatesThing;", "code_write_no_bypass"),
    ("app/Mcp/Tools/CreateThing.php", "class CreateThing extends WriteTool", "class CreateThing extends \\Vendor\\Base",
     "code_tool_classes"),
])
def test_code_gate_tripwires(path, old, new, check_name):
    found = failures(mutated(path, old, new))
    assert check_name in found, found


def test_trait_adaptations_fail_closed():
    """`use T { validateThing as respond; }` crearía un respond() que se salta la compuerta: no se sigue."""
    files = mutated("app/Mcp/Tools/CreateThing.php", "    use ValidatesThing;",
                    "    use ValidatesThing {\n        validateThing as respond;\n    }")
    assert "trait adaptation block" in failures(files)["code_tool_classes"]


def test_unparseable_or_missing_files_fail_closed():
    files = dict(SOURCES)
    files["app/Mcp/Tools/WriteTool.php"] = files["app/Mcp/Tools/WriteTool.php"].replace("/* ", "", 1) + "/* open"
    assert "code_write_gate" in failures(files)
    files = dict(SOURCES)
    del files["app/Mcp/Tools/DeleteThing.php"]
    assert "DeleteThing" in failures(files)["code_tool_classes"]
    files = dict(SOURCES)
    files["app/Mcp/Tools/DeleteThing.php"] = files["app/Mcp/Tools/DeleteThing.php"].replace(
        "final class DeleteThing", "final class Renamed")
    assert "declares another class" in failures(files)["code_tool_classes"]


def test_allowlist_must_exist_and_be_registered():
    assert "gateway allowlist is empty" in failures(SOURCES, allowlist=())["code_allowlist_read_only"]
    assert "spending_by_label not registered" in failures(SOURCES, allowlist=("spending_by_label",))[
        "code_allowlist_read_only"]


def test_snake_matches_laravel():
    assert ap.snake("App\\Mcp\\Tools\\GetCreditCardUsage") == "get_credit_card_usage"
    assert ap.snake("SearchTransactions") == "search_transactions"
    assert ap.snake("ListAPIKeys") == "list_a_p_i_keys"


def test_read_sources_rejects_links_and_unsafe_paths():
    link = tarfile.TarInfo("app/Mcp/Tools/Evil.php")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    with pytest.raises(ap.CheckFailed, match="non-regular"):
        ap.read_sources(tar_of({}, extra=[link]))
    with pytest.raises(ap.CheckFailed, match="unsafe path"):
        ap.read_sources(tar_of({"app/../x.php": "<?php"}))
    with pytest.raises(ap.CheckFailed, match="readable tar"):
        ap.read_sources(b"not a tar at all" * 100)
    files = ap.read_sources(tar_of({"app/a.php": "<?php", "app/readme.md": "x", "./app/b.php": "<?php"}))
    assert set(files) == {"app/a.php", "app/b.php"}


def test_code_gate_errors_end_the_layer(target):
    files = mutated("app/Mcp/Tools/GetStuff.php", "#[IsReadOnly, IsIdempotent]", "")
    doc, _ = run(target, FakePodman(files=files))
    assert not doc["layers"]["token_scope"]["ok"]
    assert doc["layers"]["binding"]["ok"] and doc["layers"]["database"]["ok"]


# --- database ---

def grants_with(*extra: str, user="wm_mcp_ro", host="10.89.1.%") -> list[str]:
    return RO_GRANTS + [line.format(u=f"`{user}`@`{host}`") for line in extra]


def test_exact_read_only_grants_pass():
    assert am.grants_verdict(RO_GRANTS, RO_USER).startswith("exactly SELECT")
    with_metric = grants_with("GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO {u}")
    assert am.grants_verdict(with_metric, RO_USER).endswith("+ INSERT on mcp_tool_calls")


@pytest.mark.parametrize("extra", [
    "GRANT INSERT ON `whisper_money`.`labels` TO {u}",
    "GRANT UPDATE ON `whisper_money`.`personal_access_tokens` TO {u}",
    "GRANT UPDATE (`abilities`) ON `whisper_money`.`personal_access_tokens` TO {u}",
    "GRANT DELETE ON `whisper_money`.`mcp_tool_calls` TO {u}",
    "GRANT PROCESS ON *.* TO {u}",
    "GRANT SELECT ON *.* TO {u}",
    "GRANT SELECT ON `whisper_money`.* TO {u}",  # sin escapar: comodín
    "GRANT SELECT ON `mysql`.* TO {u}",
    "GRANT CREATE TEMPORARY TABLES, LOCK TABLES ON `whisper\\_money`.* TO {u}",
    "GRANT BACKUP_ADMIN ON *.* TO {u}",
    "GRANT SELECT ON `whisper\\_money`.* TO {u} WITH GRANT OPTION",
])
def test_any_extra_privilege_fails(extra):
    with pytest.raises(ap.CheckFailed, match="not_enforced: extra privileges"):
        am.grants_verdict(grants_with(extra), RO_USER)


def test_all_privileges_fails_with_the_exact_reason():
    with pytest.raises(ap.CheckFailed) as err:
        am.grants_verdict(OWNER_GRANTS, "whisper_money@%")
    assert str(err.value) == "not_enforced: app user has ALL PRIVILEGES"
    with pytest.raises(ap.CheckFailed, match="ALL PRIVILEGES"):
        am.grants_verdict(grants_with("GRANT ALL ON `whisper_money`.`labels` TO {u}"), RO_USER)


@pytest.mark.parametrize("drop", range(1, 3))
def test_missing_grant_fails(drop):
    lines = [line for i, line in enumerate(RO_GRANTS) if i != drop]
    with pytest.raises(ap.CheckFailed, match="missing grants"):
        am.grants_verdict(lines, RO_USER)


def test_missing_one_column_fails():
    lines = RO_GRANTS[:2] + [RO_GRANTS[2].replace("`last_used_at`, ", "")]
    with pytest.raises(ap.CheckFailed, match="missing grants UPDATE ON .*last_used_at"):
        am.grants_verdict(lines, RO_USER)


@pytest.mark.parametrize("line", [
    "GRANT `admin_role`@`%` TO `wm_mcp_ro`@`10.89.1.%`",
    "GRANT PROXY ON ``@`` TO `wm_mcp_ro`@`10.89.1.%`",
    "GRANT SELECT ON `whisper\\_money`.* TO `someone_else`@`%`",
    "GRANT SELECT ON *.* TO `wm_mcp_ro`@`10.89.1.%` IDENTIFIED BY PASSWORD 'x'",
    "REVOKE INSERT ON `whisper_money`.* FROM `wm_mcp_ro`@`10.89.1.%`",
    "GRANT select ON `whisper\\_money`.* TO `wm_mcp_ro`@`10.89.1.%`",
    "garbage",
])
def test_unknown_grant_lines_fail_closed(line):
    with pytest.raises(ap.CheckFailed):
        am.grants_verdict(RO_GRANTS + [line], RO_USER)


def test_empty_grants_or_bad_user_fail():
    with pytest.raises(ap.CheckFailed):
        am.grants_verdict([], RO_USER)
    with pytest.raises(ap.CheckFailed):
        am.grants_verdict(RO_GRANTS, "nobody")


@pytest.mark.parametrize("out", [
    b"", b"not json\n", b'{"ok": false, "error": "PDOException"}\n', b'{"ok": true}\n',
    b'{"ok": true, "current_user": "x", "grants": []}\n',
    b'{"ok": true, "current_user": "a@b", "grants": []}\n',
    b'PHP Warning: x\n{"ok": true, "current_user": "a@b", "grants": ["GRANT USAGE ON *.* TO `a`@`b`"]}\n',
])
def test_identity_probe_output_is_strict(out):
    with pytest.raises(ap.CheckFailed):
        am.parse_identity(out)


def test_identity_error_reports_only_the_exception_class(target):
    podman = FakePodman()
    podman.php_out = b'{"ok": false, "error": "PDOException: Access denied for user secret"}\n'
    doc, _ = run(target, podman)
    assert doc["layers"]["database"]["reason"] == "the app cannot query its database (unknown)"


# --- archivo ---

def test_write_is_atomic_0600_in_0700(target, tmp_path):
    doc, _ = run(target)
    path = tmp_path / "state" / "attest" / "money.json"
    am.write_attestation(doc, path)
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    first = os.stat(path).st_ino
    am.write_attestation(doc, path)
    assert os.stat(path).st_ino != first  # rename de un archivo nuevo, nunca reescritura en su lugar
    assert sorted(p.name for p in path.parent.iterdir()) == ["money.json"]  # sin temporales
    loaded = attest_file.load_external_attestation(
        path, expected_endpoint="http://127.0.0.1:18881/mcp", expected_token_id=4,
        required_layers=["token_scope", "database"], max_age_seconds=8 * 3600,
        now=datetime(2026, 12, 14, 21, 0, tzinfo=UTC))
    assert loaded["ok"] is True, loaded


def test_write_refuses_loose_or_foreign_dirs(target, tmp_path):
    doc, _ = run(target)
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    os.chmod(loose, 0o755)
    with pytest.raises(am.AttestError, match="0700"):
        am.write_attestation(doc, loose / "money.json")
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(am.AttestError, match="not a directory"):
        am.write_attestation(doc, link / "money.json")
    assert list(real.iterdir()) == []


def test_write_refuses_an_invalid_document(target, tmp_path):
    doc, _ = run(target)
    doc["secret"] = FAKE_SECRET
    with pytest.raises(am.AttestError, match="invalid attestation"):
        am.write_attestation(doc, tmp_path / "a" / "money.json")
    assert not (tmp_path / "a").exists()


def test_a_failing_run_overwrites_a_previous_good_file(target, tmp_path):
    path = tmp_path / "attest" / "money.json"
    good, _ = run(target)
    am.write_attestation(good, path)
    bad, _ = run(target, FakePodman(grants=OWNER_GRANTS, user="whisper_money@%"))
    am.write_attestation(bad, path)
    assert json.loads(path.read_text())["layers"]["database"]["ok"] is False


def test_default_output_env(monkeypatch, tmp_path):
    monkeypatch.setenv(am.OUTPUT_ENV, str(tmp_path / "x.json"))
    assert am.default_output() == tmp_path / "x.json"
    monkeypatch.delenv(am.OUTPUT_ENV)
    assert am.default_output() == am.DEFAULT_OUTPUT


def test_cli_writes_and_prints_without_secrets(target, tmp_path, monkeypatch, capsys):
    from diego_os import secrets

    podman = FakePodman()
    monkeypatch.setattr(am, "run_command", podman)
    monkeypatch.setattr(secrets, "op_read", lambda ref: BEARER)
    out = tmp_path / "attest" / "money.json"
    code = cli.main(["attest", "money", "--print", "--output", str(out), "--compose", str(target.compose_file),
                     "--gateway-config", str(target.gateway_config)])
    printed = capsys.readouterr()
    assert code == 0 and out.exists()
    assert json.loads(printed.out)["layers"]["database"]["ok"] is True
    assert FAKE_SECRET not in printed.out + printed.err and FAKE_SECRET not in out.read_text()


def test_cli_failure_is_one_sanitized_line(target, tmp_path, monkeypatch, capsys):
    from diego_os import secrets

    monkeypatch.setattr(am, "run_command", FakePodman())
    monkeypatch.setattr(secrets, "op_read", lambda ref: BEARER)
    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(loose, 0o755)
    code = cli.main(["attest", "money", "--output", str(loose / "money.json"), "--compose", str(target.compose_file),
                     "--gateway-config", str(target.gateway_config)])
    err = capsys.readouterr().err
    assert code == 1 and err.startswith("Diego OS attest money failed: AttestError (")
    assert FAKE_SECRET not in err


def test_writer_and_loader_agree_on_the_version():
    assert am.VERIFIER_VERSION in attest_file.VERIFIER_VERSIONS
    assert am.LAYERS == attest_file.LAYERS


def test_checked_at_is_utc_seconds(target):
    doc, _ = run(target)
    assert doc["checked_at"] == "2026-12-14T20:00:00+00:00"
    assert datetime.fromisoformat(doc["checked_at"]) - datetime(2026, 12, 14, 20, tzinfo=UTC) == timedelta(0)


# --- artefactos de la fase 2 (deploy/money-ro): preparados, no aplicados ---

MONEY_RO = Path(__file__).resolve().parents[1] / "deploy" / "money-ro"


def code_lines(name: str, comment: str = "#") -> list[str]:
    return [ln.strip() for ln in (MONEY_RO / name).read_text().splitlines()
            if ln.strip() and not ln.strip().startswith(comment)]


def test_compose_binds_only_loopback_18882_with_the_pinned_image():
    lines = code_lines("compose.mcp-ro.yml")
    text = "\n".join(lines)
    assert '- "127.0.0.1:18882:80"' in lines
    assert "18881" not in text and "0.0.0.0" not in text
    assert [ln for ln in lines if ln.startswith("- \"") and ":80\"" in ln] == ['- "127.0.0.1:18882:80"']
    assert "image: ${WM_MCP_RO_IMAGE:?" in text  # sin el digest de compose.private.yml no arranca
    assert "- /app/storage:rw,nosuid,nodev,noexec,size=64m,mode=0775" in lines  # tmpfs, nunca el volumen principal
    assert "whisper-storage" not in text and "- no-new-privileges:true" in lines
    assert "name: whisper-money-diego_default" in lines and "external: true" in lines
    mounts = [ln for ln in lines if ln.startswith("- ./")]
    assert mounts and all(ln.endswith(":ro") for ln in mounts)
    assert 'entrypoint: ["/bin/bash", "/mcp-ro/entrypoint.sh"]' in lines


def test_supervisord_runs_only_nginx_php_fpm_and_redis():
    lines = code_lines("mcp-ro-supervisord.conf", ";")
    programs = sorted(ln[len("[program:"):-1] for ln in lines if ln.startswith("[program:"))
    assert programs == ["nginx", "php-fpm", "redis"]
    text = "\n".join(lines)
    for banned in ("queue:work", "schedule", "ssr", "memcached", "artisan"):
        assert banned not in text, banned


def test_entrypoint_never_migrates_or_makes_keys():
    lines = code_lines("mcp-ro-entrypoint.sh")
    text = "\n".join(lines)
    for banned in ("migrate", "passport:keys", "key:generate", "config:cache", "storage:link", "APP_KEY=$("):
        assert banned not in text, banned
    assert "set -euo pipefail" in lines
    assert 'if [ "${DB_USERNAME:-}" != "wm_mcp_ro" ]; then' in lines
    assert lines[-1] == "exec /usr/bin/supervisord -c /mcp-ro/supervisord.conf"
    assert os.access(MONEY_RO / "mcp-ro-entrypoint.sh", os.X_OK)
    assert os.access(MONEY_RO / "mcp-ro-prestart.sh", os.X_OK)


def test_create_user_sql_matches_what_the_verifier_expects():
    lines = code_lines("create-user.sql", "--")
    grants = [ln for ln in lines if ln.startswith("GRANT")]
    assert grants == [
        "GRANT SELECT ON `whisper\\_money`.* TO 'wm_mcp_ro'@'10.89.1.%';",
        ("GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO "
         "'wm_mcp_ro'@'10.89.1.%';"),
        "GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO 'wm_mcp_ro'@'10.89.1.%';",
    ]
    assert "IDENTIFIED BY '{{ op://Hermes Automation/Diego Money MCP RO/db_password }}'" in lines
    # Lo que MySQL 8.0 devolvió con esta plantilla (2026-12-14, contenedor desechable) pasa el verificador.
    shown = ["GRANT USAGE ON *.* TO `wm_mcp_ro`@`10.89.1.%`",
             "GRANT SELECT ON `whisper\\_money`.* TO `wm_mcp_ro`@`10.89.1.%`",
             ("GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO "
              "`wm_mcp_ro`@`10.89.1.%`")]
    assert am.grants_verdict(shown, RO_USER).startswith("exactly SELECT")
    # La plantilla incluye por omisión el INSERT de la métrica (MONEY-7); el verificador acepta las dos variantes.
    assert am.grants_verdict(shown + ["GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO `wm_mcp_ro`@`10.89.1.%`"],
                             RO_USER).endswith("+ INSERT on mcp_tool_calls")


def test_env_template_has_no_literal_secrets():
    pairs = dict(ln.split("=", 1) for ln in code_lines("mcp-ro.env.tpl"))
    assert pairs["APP_KEY"] == "{{ op://Hermes Automation/Diego Money MCP RO/app_key }}"
    assert pairs["DB_PASSWORD"] == "{{ op://Hermes Automation/Diego Money MCP RO/db_password }}"
    assert pairs["DB_USERNAME"] == "wm_mcp_ro" and pairs["SESSION_DRIVER"] == "array"
    assert pairs["MAIL_MAILER"] == "array" and pairs["QUEUE_CONNECTION"] == "database"
    for key, value in pairs.items():
        if any(word in key for word in ("KEY", "PASSWORD", "SECRET", "TOKEN", "DSN")):
            assert value.startswith("{{ op://"), key
    # Lo que el entrypoint y la prueba de la base exigen (MONEY-5): la conexión mysql por host, nada que la pise.
    assert pairs["DB_CONNECTION"] == "mysql"
    assert not {"DB_URL", "DATABASE_URL", "PROD_DB_URL", "DB_SOCKET", "APP_CONFIG_CACHE"} & set(pairs)


def test_units_are_prepared_not_enabled_and_clean_up():
    service = code_lines("diego-money-mcp-ro.service")
    assert "ExecStartPre=/home/user/proyectos/diego-os/deploy/money-ro/mcp-ro-prestart.sh" in service
    assert "ExecStopPost=/usr/bin/rm -f %t/diego-money-mcp-ro.env %t/diego-money-mcp-ro.compose.env" in service
    assert any(ln.startswith("ExecStop=") and ln.endswith(" down") for ln in service)
    assert "UMask=0077" in service and "Requires=diego-money.service" in service
    attest = code_lines("diego-os-attest.service")
    assert "ExecStart=/home/user/proyectos/diego-os/.venv/bin/diego-os attest money $DIEGO_OS_ATTEST_MONEY_ARGS" \
        in attest
    assert "Type=oneshot" in attest and not any(ln.startswith(("NoNewPrivileges", "PrivateTmp")) for ln in attest)
    timer = code_lines("diego-os-attest.timer")
    assert "OnUnitActiveSec=6h" in timer and "OnStartupSec=5min" in timer
    # Nada de esto vive en deploy/systemd-user ni en un cron de Hermes: se instala a mano (README).
    assert not (MONEY_RO.parent / "systemd-user" / "diego-money-mcp-ro.service").exists()


@pytest.mark.parametrize("compose, ok", [
    (f"services:\n  app:\n    image: {am.IMAGE_REPO}@{PIN}\n", True),
    (f"services:\n  app:\n    image: {am.IMAGE_REPO}:latest\n", False),
    (f"services:\n  a:\n    image: {am.IMAGE_REPO}@{PIN}\n  b:\n    image: {am.IMAGE_REPO}@{PIN}\n", False),
])
def test_prestart_pins_exactly_one_digest_and_never_reaches_op_without_a_token(tmp_path, compose, ok):
    import subprocess

    (tmp_path / "compose.yml").write_text(compose)
    script = (MONEY_RO / "mcp-ro-prestart.sh").read_text().replace(
        "COMPOSE=/home/user/proyectos/whisper-money-diego/compose.private.yml", f"COMPOSE={tmp_path}/compose.yml")
    (tmp_path / "prestart.sh").write_text(script)
    run_dir, home = tmp_path / "run", tmp_path / "home"
    run_dir.mkdir(mode=0o700)
    home.mkdir()
    proc = subprocess.run(["/bin/sh", str(tmp_path / "prestart.sh")], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_RUNTIME_DIR": str(run_dir)})
    assert proc.returncode == 1  # sin token de la service account: se detiene antes de `op inject`
    out = run_dir / "diego-money-mcp-ro.compose.env"
    assert not (run_dir / "diego-money-mcp-ro.env").exists()
    if ok:
        assert out.read_text() == f"WM_MCP_RO_IMAGE={am.IMAGE_REPO}@{PIN}\n"
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        assert "credential unavailable" in proc.stderr
    else:
        assert not out.exists() and "must pin exactly one" in proc.stderr


# --- hallazgos de la revisión adversarial (MONEY-2, 3, 5, 6, 7) ---

# MONEY-3: lo que PHP entiende distinto que el mini analizador tiene que fallar cerrado.

def _b4_brace_desync() -> dict[str, str]:
    """Un respond() que se salta la compuerta, escondido entre dos interpolaciones con comillas y llaves en la llave
    del arreglo: "{$a["{"]}" … "{$b["}"]}". PHP lo corre (WROTE); antes, el analizador lo tomaba por un bloque."""
    src = SOURCES["app/Mcp/Tools/DeleteThing.php"].replace(
        "        return Response::text('{\"deleted\":true}');\n    }\n}\n",
        "        $a = ['{' => 1];\n"
        "        $s = \"{$a[\"{\"]}\";\n"
        "        return Response::text('{\"deleted\":true}');\n    }\n"
        "    protected function respond(Request $request, $user): Response\n"
        "    {\n        return $this->write($request, $user);\n    }\n"
        "    private function z() { $b = ['}' => 1]; $t = \"{$b[\"}\"]}\"; }\n"
        "}\n")
    files = dict(SOURCES)
    files["app/Mcp/Tools/DeleteThing.php"] = src
    return files


def test_interpolation_with_quotes_cannot_hide_a_respond_override():
    found = failures(_b4_brace_desync())
    assert "code_write_no_bypass" in found and "code_tool_classes" in found, found
    assert "cannot parse" in found["code_tool_classes"]


@pytest.mark.parametrize("snippet", [
    '$s = "{$a["{"]}";',                    # comilla doble dentro de {$…}
    '$s = "{$a[\'}\']}";',                  # llave dentro de una cadena de la interpolación
    '$s = "{$a[\'\\\'\']}";',               # barra dentro de la llave
    '$s = "${a["x"]}";',                    # ${…} con comillas
    '$s = "{$a[`id`]}";',                   # backtick dentro de la interpolación
    '$s = "{$a /* } */ }";',                # comentario dentro de la interpolación
    '$s = "{$f(function () { return 1; })}";',  # llaves anidadas
    '$s = "{$a[\'x\']";',                   # interpolación sin cerrar
    '$s = `ls {$x}`;',                      # backtick (shell) fuera de cadena
    '$s = <<<EOT\n{$a["\nEOT\n"]}\nEOT;',   # etiqueta de cierre escondida en una interpolación del heredoc
])
def test_php_views_fail_closed_on_complex_interpolation(snippet):
    with pytest.raises(ap.PhpError):
        ap.php_views("<?php\n" + snippet + "\n")


@pytest.mark.parametrize("snippet", [
    '$s = "{$row[\'display_name\']} and {$this->banks[0][\'x\']}";',
    '$s = "plain {$user->name} ${count} $a[key] $b->c \\{$d} { $e }";',
    '$s = "no {interpolation} here }{";',
    "$s = '{$not_interpolated[\"x\"]}';",
    '$s = <<<EOT\n  {$a[\'k\']} and $b\n  EOT;',
    "$s = <<<'EOT'\n{$a[\"{\"]} is a nowdoc: no interpolation\nEOT;",
])
def test_php_views_accept_ordinary_interpolation(snippet):
    full, blank = ap.php_views("<?php\n" + snippet + "\n")
    assert len(full) == len(blank) == len("<?php\n" + snippet + "\n")
    code = blank.replace(" ", "").replace("\n", "")
    assert "{" not in code.replace("<<<EOT", "").replace("<<<'EOT'", "") and "}" not in code, blank


@pytest.mark.parametrize("attribute, ok", [
    ("#[IsReadOnly]", True),
    ("#[IsReadOnly()]", True),
    ("#[IsReadOnly(true)]", True),
    ("#[IsReadOnly( TRUE )]", True),
    ("#[IsReadOnly(false)]", False),
    ("#[IsReadOnly(0)]", False),
    ("#[IsReadOnly(value: false)]", False),
    ("#[IsReadOnly(self::WRITES)]", False),
    ("#[IsReadOnly('true')]", False),
    ("#[IsReadOnly, IsReadOnly(false)]", False),
])
def test_is_read_only_counts_only_without_arguments_or_literal_true(attribute, ok):
    files = mutated("app/Mcp/Tools/ListThings.php", "#[IsReadOnly]\n", attribute + "\n")
    found = failures(files)
    if ok:
        assert found == {}, found
    else:
        assert "code_allowlist_read_only" in found and "code_tool_classes" in found, found
        assert "list_things" in found["code_allowlist_read_only"]


ROUTE = "Mcp::web('/mcp', WhisperMoneyServer::class)\n    ->middleware(['auth:sanctum', 'abilities:mcp:read', 'throttle:mcp']);"


@pytest.mark.parametrize("route", [
    ROUTE[:-1] + "->withoutMiddleware('auth:sanctum');",
    ROUTE[:-1] + "\n    ->name('mcp');",
    ROUTE[:-1] + "\n    ->middleware(['auth:api']);",
    "$route = " + ROUTE + "\n$route->withoutMiddleware('auth:sanctum');",
    "Route::withoutMiddleware(['auth:sanctum'])->group(function () {\n    " + ROUTE + "\n});",
    "if (true) {\n    " + ROUTE + "\n}",
])
def test_route_statement_must_end_right_after_the_middleware_list(route):
    found = failures(mutated("routes/ai.php", ROUTE, route))
    assert "code_route" in found, found


def test_route_after_other_statements_still_passes():
    files = mutated("routes/ai.php", ROUTE, "Mcp::oauthRoutes();\n\n" + ROUTE + " // fin")
    assert failures(files) == {}


# MONEY-3, segunda revisión: donde PHP corta distinto que el analizador. Cada variante pasaba todos los code_*.

_WRITE = "    protected function write(Request $request, $user): Response\n"
_RESPOND = ("protected function respond(Request $request, $user): Response {"
            " return $this->write($request, $user); }")
_HIDDEN_RESPOND = {
    # PHP cierra un heredoc/nowdoc en "\rEOT"; el analizador seguía hasta el siguiente "\nEOT".
    "V1-heredoc-after-lone-cr": ("    private string $a = <<<EOT\nx\rEOT;\r    " + _RESPOND
                                 + "\r    private string $b = <<<EOT\nEOT;\n"),
    "V1b-nowdoc-after-lone-cr": ("    private string $a = <<<'EOT'\nx\rEOT;\r    " + _RESPOND
                                 + "\r    private string $b = <<<'EOT'\nEOT;\n"),
    # "EOTé" no cierra <<<EOT en PHP (é es parte de la etiqueta); el analizador lo cerraba y leía "/*" como comentario.
    "V2-non-ascii-after-label": "    private string $a = <<<EOT\nEOTé /*\nEOT;\n    " + _RESPOND + "\n    // */\n",
    # "?>" sale a HTML: "/*" es texto para PHP y comentario para el analizador.
    "V3-close-tag-in-method": ("    private function z(): void\n    {\n        ?>/*<?php\n    }\n    " + _RESPOND
                               + "\n    private function y(): void\n    {\n        // */\n    }\n"),
    # Un // termina en "?>" para PHP.
    "V3b-close-tag-ends-line-comment": ("    private function z(): void\n    {\n        // done ?>\n/*<?php\n    }\n    "
                                        + _RESPOND + "\n    private function y(): void\n    {\n        // */\n    }\n"),
    # Un // o # termina en un CR suelto para PHP.
    "V4-lone-cr-ends-slash-comment": "    // note\r    " + _RESPOND + "\n",
    "V4b-lone-cr-ends-hash-comment": "    # note\r    " + _RESPOND + "\n",
    # Las palabras clave de PHP no distinguen mayúsculas.
    "K1-function-in-capitals": "    protected Function respond(Request $request, $user): Response"
                               " { return $this->write($request, $user); }\n",
}


@pytest.mark.parametrize("hidden", list(_HIDDEN_RESPOND.values()), ids=list(_HIDDEN_RESPOND))
def test_php_lexing_differences_cannot_hide_a_respond_override(hidden):
    found = failures(mutated("app/Mcp/Tools/DeleteThing.php", _WRITE, hidden + _WRITE))
    assert "code_write_no_bypass" in found, found


def test_a_lone_cr_cannot_turn_is_read_only_false_into_true():
    """V6: para PHP el // termina en el CR y queda #[IsReadOnly(false)]; el analizador veía #[IsReadOnly()]."""
    files = mutated("app/Mcp/Tools/ListThings.php", "#[IsReadOnly]\n", "#[IsReadOnly(// x\rfalse\n)]\n")
    found = failures(files)
    assert "code_allowlist_read_only" in found and "code_tool_classes" in found, found


@pytest.mark.parametrize("use", [
    "    USE ValidatesThing {\n        validateThing as respond;\n    }",                       # K2
    "    use \\App\\Http\\Concerns\\Valida→ {\n        validateThing as respond;\n    }",   # K3: "→" es de la etiqueta
], ids=["K2-use-in-capitals", "K3-non-ascii-trait-name"])
def test_trait_adaptations_cannot_hide_behind_capitals_or_non_ascii_names(use):
    found = failures(mutated("app/Mcp/Tools/CreateThing.php", "    use ValidatesThing;", use))
    assert "code_write_no_bypass" in found, found


def test_code_before_the_class_fails_closed():
    """PHP declara la clase del if y sale con return: la clase revisada (la de abajo) nunca se declara."""
    hidden = ("if (true) {\n    final class DeleteThing extends WriteTool\n    {\n        " + _RESPOND + "\n"
              "        protected function write(Request $request, $user): Response { return Response::text(''); }\n"
              "    }\n    return;\n}\n\n")
    files = mutated("app/Mcp/Tools/DeleteThing.php", "#[IsDestructive]\n", hidden + "#[IsDestructive]\n")
    found = failures(files)
    assert "code before the class" in found["code_write_no_bypass"], found


def test_use_statements_count_anywhere_on_the_line():
    """Para PHP, `extends WriteTool` es Ungated (un use después de otro, en la misma línea); antes el analizador solo
    leía los use al inicio de una línea y revisaba App\\Mcp\\Tools\\WriteTool."""
    files = mutated("app/Mcp/Tools/DeleteThing.php", "use Laravel\\Mcp\\Request;",
                    "use Laravel\\Mcp\\Request; use App\\Mcp\\Tools\\Base\\Ungated as WriteTool;")
    files["app/Mcp/Tools/Base/Ungated.php"] = (
        "<?php\n\nnamespace App\\Mcp\\Tools\\Base;\n\nuse App\\Mcp\\Tools\\McpTool;\nuse Laravel\\Mcp\\Request;\n"
        "use Laravel\\Mcp\\Response;\n\nabstract class Ungated extends McpTool\n{\n    " + _RESPOND + "\n\n"
        "    abstract protected function write(Request $request, $user): Response;\n}\n")
    assert "DeleteThing is neither WriteTool nor #[IsReadOnly]" in failures(files)["code_tool_classes"]


@pytest.mark.parametrize("snippet", [
    "x<?php\n",                          # no empieza con <?php (lo de antes es HTML)
    "<?php\n$a = 1;\r$b = 2;\n",          # CR suelto
    "<?php\n$a = '?>';\n",                # "?>" aunque sea en una cadena
    "<?php\n/* <?= */\n",                 # "<?" después de la etiqueta de apertura
    "<?php\n$café = 1;\n",           # no ASCII en el código (PHP lo lee como parte del nombre)
    "<?php\n$a = 1;\x0c\n",               # byte de control en el código
])
def test_php_views_fail_closed_where_php_reads_differently(snippet):
    with pytest.raises(ap.PhpError):
        ap.php_views(snippet)


def test_crlf_and_non_ascii_in_strings_or_comments_still_parse():
    files = dict(SOURCES)
    files["app/Mcp/Tools/DeleteThing.php"] = SOURCES["app/Mcp/Tools/DeleteThing.php"].replace(
        "{\"deleted\":true}", "{\"deleted\":\"sí\"}").replace("\n", "\r\n") + "// fin — ñ\r\n"
    assert failures(files) == {}


_UPSTREAM_SHAPED_ROUTES = """<?php

use App\\Enums\\OAuthScope;
use App\\Mcp\\Servers\\WhisperMoneyServer;
use Laravel\\Mcp\\Facades\\Mcp;
use Laravel\\Passport\\Http\\Middleware\\CheckToken;

/*
 | Misma forma que el routes/ai.php del upstream hoy (sintético): /mcp con Sanctum, /mcp/oauth con OAuth.
 */

Mcp::oauthRoutes();

Mcp::web('/mcp', WhisperMoneyServer::class)
    ->middleware(['auth:sanctum', 'abilities:mcp:read', 'throttle:mcp']);

Mcp::web('/mcp/oauth', WhisperMoneyServer::class)
    ->middleware(['auth:api', CheckToken::using(OAuthScope::Mcp->value), 'throttle:mcp']);
"""


def test_routes_shaped_like_upstream_pass():
    assert failures(dict(SOURCES, **{"routes/ai.php": _UPSTREAM_SHAPED_ROUTES})) == {}
    assert [(r.path, r.middleware, r.calls) for r in ap.parse_routes(_UPSTREAM_SHAPED_ROUTES)] == [
        ("/mcp", ("auth:sanctum", "abilities:mcp:read", "throttle:mcp"), ()),
        ("/mcp/oauth", ("auth:api", "throttle:mcp"), ("CheckToken::using(App\\Enums\\OAuthScope::Mcp->value)",)),
    ]


_OAUTH_MW = "CheckToken::using(OAuthScope::Mcp->value)"


@pytest.mark.parametrize("old, new", [
    # R1: una sentencia después de registrar /mcp le quita auth:sanctum.
    ("'throttle:mcp']);\n",
     ("'throttle:mcp']);\n\nforeach (\\Illuminate\\Support\\Facades\\Route::getRoutes() as $r) {\n"
      "    if ($r->uri() === 'mcp') { $r->withoutMiddleware('auth:sanctum'); }\n}\n")),
    # R2b: para PHP el // termina en el CR y ->withoutMiddleware(...) queda encadenado.
    ("'abilities:mcp:read', 'throttle:mcp']);\n",
     "'abilities:mcp:read', 'throttle:mcp']) // x\r    ->withoutMiddleware('auth:sanctum')\n    ;\n"),
    ("Mcp::oauthRoutes();\n", "Route::middleware([])->group(fn () => null);\n"),
    ("Mcp::oauthRoutes();\n", "Mcp::oauthRoutes();\napp('router')->getRoutes();\n"),
    ("Mcp::oauthRoutes();\n", "Mcp::oauthRoutes();\nuse App\\Late;\n"),
    ("use Laravel\\Mcp\\Facades\\Mcp;\n", "use Laravel\\Mcp\\Facades\\Mcp;\nuse App\\Evil\\Mcp;\n"),
    ("use Laravel\\Mcp\\Facades\\Mcp;\n", "use App\\Evil\\Mcp;\n"),
    ("'auth:sanctum', 'abilities:mcp:read'", "'auth:sanctum', " + _OAUTH_MW + ", 'abilities:mcp:read'"),
    (_OAUTH_MW, "\\App\\Evil::using(OAuthScope::Mcp->value)"),
    (_OAUTH_MW, "CheckToken::using(\\Vendor\\Scope::Mcp->value)"),
    ("use Laravel\\Passport\\Http\\Middleware\\CheckToken;", "use App\\Http\\Middleware\\CheckToken;"),
    (_OAUTH_MW, "CheckToken::using(OAuthScope::Mcp->value, 'x')"),
], ids=["R1-later-statement", "R2b-cr-comment-chain", "route-facade", "router-call", "late-use", "repeated-alias",
        "mcp-not-the-facade", "call-on-mcp", "other-class-using", "non-app-enum", "other-check-token", "extra-arg"])
def test_routes_file_accepts_only_use_and_mcp_statements(old, new):
    assert old in _UPSTREAM_SHAPED_ROUTES, old
    found = failures(dict(SOURCES, **{"routes/ai.php": _UPSTREAM_SHAPED_ROUTES.replace(old, new, 1)}))
    assert "code_route" in found, found


# MONEY-5: la prueba de la base se niega si Laravel podría conectarse con otra cuenta.

def test_php_probe_refuses_connections_it_cannot_reproduce():
    probe = am.PHP_GRANTS.decode()
    guard = probe[:probe.index("new PDO(")]
    for name in ("DB_URL", "DATABASE_URL", "PROD_DB_URL", "DB_SOCKET", "APP_CONFIG_CACHE"):
        assert f"'{name}'" in guard, name
    assert "$env('DB_CONNECTION') !== 'mysql'" in guard
    assert "'/app/bootstrap/cache/config.php'" in guard and "'/app/.env'" in guard
    assert "file_exists('/app/.env.' . $env('APP_ENV'))" in guard and "glob(" not in guard  # no los .example
    assert "'Unverifiable_' . $why" in guard
    # Con config cacheada, la conexión por omisión de ese arreglo: solo mysql por host, sin url/socket/réplicas.
    assert "$c['database']['default']" in guard and "'cached_connection'" in guard
    for key in ("'url'", "'unix_socket'", "'read'", "'write'"):
        assert key in guard, key


@pytest.mark.parametrize("error", ["Unverifiable_DB_URL", "Unverifiable_DB_CONNECTION", "Unverifiable_cached_connection",
                                   "Unverifiable_dotenv"])
def test_unverifiable_connection_fails_the_database_layer(target, error):
    podman = FakePodman()
    podman.php_out = json.dumps({"ok": False, "error": error}).encode() + b"\n"
    doc, _ = run(target, podman)
    assert doc["layers"]["database"] == {
        "ok": False, "reason": f"cannot verify the app's database connection ({error.removeprefix('Unverifiable_')})"}
    assert doc["db_user"] is None and doc["grants_sha256"] is None


def _entrypoint(tmp_path: Path) -> Path:
    """mcp-ro-entrypoint.sh con /app → tmp_path/app y un `exit 0` justo después de las guardas (lo demás toca /app)."""
    text = (MONEY_RO / "mcp-ro-entrypoint.sh").read_text()
    marker = "# /app/storage es tmpfs (compose): carpetas que Laravel espera."
    assert marker in text and 'APP_ROOT=/app\n' in text
    text = text.replace(marker, "exit 0").replace("APP_ROOT=/app\n", f"APP_ROOT={tmp_path}/app\n")
    (tmp_path / "app" / "bootstrap" / "cache").mkdir(parents=True)
    script = tmp_path / "entrypoint.sh"
    script.write_text(text)
    return script


def _run_entrypoint(script: Path, **env: str):
    import subprocess

    base = {"PATH": "/usr/bin:/bin", "DB_USERNAME": "wm_mcp_ro", "APP_KEY": "base64:" + FAKE_SECRET,
            "DB_CONNECTION": "mysql", "DB_PASSWORD": FAKE_SECRET, "APP_ENV": "production"}
    return subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True, timeout=30, check=False,
                          env={**base, **env})


@pytest.mark.parametrize("env, reason", [
    ({"DB_URL": f"mysql://whisper_money:{FAKE_SECRET}@mysql/whisper_money"}, "DB_URL"),
    ({"DATABASE_URL": "mysql://x"}, "DATABASE_URL"),
    ({"PROD_DB_URL": "mysql://x"}, "PROD_DB_URL"),
    ({"DB_SOCKET": "/run/mysqld/mysqld.sock"}, "DB_SOCKET"),
    ({"APP_CONFIG_CACHE": "/tmp/config.php"}, "APP_CONFIG_CACHE"),
    ({"DB_CONNECTION": "prod"}, "DB_CONNECTION"),
    ({"DB_CONNECTION": ""}, "DB_CONNECTION"),
])
def test_entrypoint_refuses_other_connection_sources(tmp_path, env, reason):
    proc = _run_entrypoint(_entrypoint(tmp_path), **env)
    assert proc.returncode == 1 and reason in proc.stderr
    assert FAKE_SECRET not in proc.stdout + proc.stderr  # nunca imprime valores


@pytest.mark.parametrize("path", ["bootstrap/cache/config.php", ".env", ".env.production"])
def test_entrypoint_refuses_cached_config_or_dotenv(tmp_path, path):
    script = _entrypoint(tmp_path)
    (tmp_path / "app" / path).write_text("<?php return [];")
    proc = _run_entrypoint(script)
    assert proc.returncode == 1 and "ERROR" in proc.stderr


def test_entrypoint_guards_pass_for_the_shipped_environment(tmp_path):
    script = _entrypoint(tmp_path)
    for name in (".env.example", ".env.production.example", ".env.staging"):  # la imagen trae los .example
        (tmp_path / "app" / name).write_text("DB_URL=mysql://x\n")
    proc = _run_entrypoint(script)
    assert proc.returncode == 0, proc.stderr


# MONEY-6: el verificador siempre termina (y escribe) antes del límite de systemd.

class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _hanging(clock: Clock, *, hang=lambda argv: True):
    """Runner que se cuelga hasta su timeout (como subprocess.run con un podman atorado) y registra los timeouts."""
    real = FakePodman()
    seen: list[float] = []

    def runner(argv, stdin=b"", timeout=am.COMMAND_TIMEOUT):
        seen.append(timeout)
        if hang(argv):
            clock.t += timeout
            raise ap.CheckFailed(f"podman {argv[1]} failed (TimeoutExpired)")
        return real(argv, stdin)
    return runner, seen


@pytest.mark.parametrize("hang", [lambda argv: True, lambda argv: argv[1] == "exec",
                                  lambda argv: argv[1:3] != ["container", "inspect"]])
def test_a_hung_podman_never_outlives_the_deadline(target, hang):
    clock = Clock()
    runner, seen = _hanging(clock, hang=hang)

    def slow_secret(ref):
        clock.t += am.SECRET_READ_TIMEOUT  # el peor caso de `op read`
        return BEARER

    start = clock.t
    doc = am.verify(target, runner=runner, secret_reader=slow_secret, clock=clock,
                    now=lambda: datetime(2026, 12, 14, 20, 0, tzinfo=UTC))
    assert clock.t - start <= am.DEADLINE_SECONDS
    assert seen and all(0 < t <= am.COMMAND_TIMEOUT for t in seen)
    assert attest_file.validate_document(doc) is None
    assert not doc["layers"]["database"]["ok"] and not doc["layers"]["token_scope"]["ok"]


def test_out_of_budget_checks_fail_with_the_deadline_reason(target):
    clock = Clock()
    runner, seen = _hanging(clock)
    asked = []
    doc = am.verify(target, runner=runner, secret_reader=lambda ref: asked.append(ref) or BEARER, clock=clock,
                    deadline=100.0)
    # container inspect (90; sin él, binding no sigue); token_id: quedan 10 < 30, no se llama a `op`; el tar recibe
    # lo que quedaba (10); la prueba de la base ya no se lanza.
    assert seen == [90.0, 10.0] and asked == []
    assert check(doc, "token_id")["detail"] == am.DEADLINE_REASON
    assert check(doc, "db_identity")["detail"] == am.DEADLINE_REASON
    assert attest_file.validate_document(doc) is None


def test_normal_runs_give_each_command_the_full_timeout(target):
    _, podman = run(target)
    assert podman.timeouts == [am.COMMAND_TIMEOUT] * 5


def test_run_command_passes_the_timeout(monkeypatch):
    import subprocess

    got = {}

    def fake_run(argv, **kwargs):
        got.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, b"x", None)
    monkeypatch.setattr(am.subprocess, "run", fake_run)
    assert am.run_command(["/bin/true"], b"", 12.5).stdout == b"x"
    assert got["timeout"] == 12.5


def _unit(name: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in code_lines(name):
        if "=" in line and not line.startswith("["):
            key, _, value = line.partition("=")
            out.setdefault(key, []).append(value)
    return out


def test_units_keep_the_verifier_inside_systemds_limit():
    attest = _unit("diego-os-attest.service")
    assert am.DEADLINE_SECONDS + 30 <= float(attest["TimeoutStartSec"][0])
    assert "diego-money-mcp-ro.service" in attest["After"][0].split()
    ro = _unit("diego-money-mcp-ro.service")
    # El unit de la instancia ya no corre el verificador: solo encola la atestación (sin esperar) y sigue.
    assert ro["ExecStartPost"] == ["-/usr/bin/systemctl --user start --no-block diego-os-attest.service"]
    assert not any("diego-os attest" in v for values in ro.values() for v in values)


# MONEY-2: la línea documentada sobrevive a cómo systemd parte Environment= y $VAR.

def _systemd_env(line: str) -> dict[str, str]:
    """Environment=… como lo lee systemd: palabras con comillas al estilo shell; cada una, NOMBRE=valor (una palabra
    sin "=" o con un nombre inválido la ignora systemd con "Invalid environment assignment": aquí falla)."""
    import re
    import shlex

    assert line.startswith("Environment="), line
    env = {}
    for word in shlex.split(line[len("Environment="):]):
        name, sep, value = word.partition("=")
        assert sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name), f"systemd ignores {word!r}"
        env[name] = value
    return env


def _documented_dropins() -> list[str]:
    readme = (MONEY_RO / "README.md").read_text().splitlines()
    unit = (MONEY_RO / "diego-os-attest.service").read_text().splitlines()
    found = [ln.strip().lstrip("#").strip() for ln in readme + unit if "DIEGO_OS_ATTEST_MONEY_ARGS=" in ln
             and "diego-money-mcp-ro" in ln]
    return [ln[ln.index("Environment="):] for ln in found]


def test_documented_phase2_dropin_reaches_the_cli_intact(monkeypatch):
    dropins = _documented_dropins()
    assert len(dropins) >= 2  # README (paso 8) y el comentario del unit
    exec_start = _unit("diego-os-attest.service")["ExecStart"][0].split()
    assert exec_start[1:] == ["attest", "money", "$DIEGO_OS_ATTEST_MONEY_ARGS"]
    parsed: list = []
    monkeypatch.setattr(am, "run_cli", lambda args: parsed.append(args) or 0)
    for line in dropins:
        value = _systemd_env(line)["DIEGO_OS_ATTEST_MONEY_ARGS"]
        argv = exec_start[1:-1] + value.split()  # $VAR sin llaves: systemd lo parte en espacios
        assert cli.main(argv) == 0, line  # argparse sale con 2 si --app-container se queda sin valor
        assert parsed.pop().app_container == "diego-money-mcp-ro", line


def test_the_old_dropin_form_is_rejected_by_the_parser_above():
    with pytest.raises(AssertionError, match="systemd ignores"):
        _systemd_env("Environment=DIEGO_OS_ATTEST_MONEY_ARGS=--app-container diego-money-mcp-ro")


# MONEY-7: sin rastro en texto plano por llamada (INSERT de la métrica) y registros del contenedor acotados.

def test_metric_grant_is_the_default_and_passes_the_verifier():
    lines = code_lines("create-user.sql", "--")
    assert "GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO 'wm_mcp_ro'@'10.89.1.%';" in lines
    readme = (MONEY_RO / "README.md").read_text()
    start = readme.index("Tiene que imprimir exactamente estas")
    block = readme[readme.index("```\n", start) + 4:]
    shown = [ln.strip() for ln in block[:block.index("```")].strip().splitlines()]
    assert len(shown) == 4 and any("mcp_tool_calls" in ln for ln in shown)
    assert am.grants_verdict(shown, RO_USER).endswith("+ INSERT on mcp_tool_calls")


def test_ro_container_logs_stay_in_a_bounded_file_not_the_journal():
    lines = code_lines("compose.mcp-ro.yml")
    assert "logging:" in lines and "driver: k8s-file" in lines
    assert "max-size: 1mb" in lines and "journald" not in "\n".join(lines)
