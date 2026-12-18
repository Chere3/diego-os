"""Atestación EXTERNA de solo lectura: carga y valida, sin efectos, el archivo que deja un verificador fuera de
banda (hoy `diego-os attest money` → ~/.local/state/diego-os/attest/money.json, ver src/diego_os/attest_money.py).

    load_external_attestation(path, *, expected_endpoint, expected_token_id, required_layers,
                              max_age_seconds, now) -> {"ok", "reason", "checked_at", "age_seconds", "checks"}

- ok: True SOLO si el archivo es de este usuario y nadie más puede escribirlo, el esquema es EXACTO (ni una clave de
  más o de menos, sin claves repetidas, sin NaN), la versión del verificador es conocida, `endpoint` y `token_id`
  son exactamente los que el gateway usa, no está vencido (ni viene del futuro) y TODAS las capas pedidas pasaron.
  `binding` se exige siempre: sin ella las otras capas no dicen nada del endpoint al que el gateway habla.
- reason: código corto ("ok", "missing", "stale", "token_id_mismatch", "database: not_enforced: …"). Nunca
  secretos: el archivo no los tiene y el loader nunca lee el bearer (solo recibe su id).
- checked_at / age_seconds: del archivo (None si no se pudo leer).
- checks: una entrada por capa exigida {"layer", "ok", "reason"} (vacía si el archivo no pasó el esquema).

Falla cerrado: cualquier error (también argumentos inválidos) da ok=False; nunca lanza. No escribe nada y no
cambia la política del gateway (policy.py): solo dice si hay evidencia fresca y ligada al endpoint.
"""

from __future__ import annotations

import hmac
import json
import math
import os
import re
import stat
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

# Versiones de verificador que este loader entiende (el escritor importa la suya de aquí).
WHISPER_MONEY_V1 = "whisper_money/1"
TEAMS_RO_V1 = "teams_ro/1"
VERIFIER_VERSIONS = frozenset({WHISPER_MONEY_V1, TEAMS_RO_V1})
LAYERS = ("binding", "token_scope", "database")
TEAMS_LAYERS = ("binding", "proxy_policy", "child_sandbox")
ALL_LAYERS = ("binding", "token_scope", "database", "proxy_policy", "child_sandbox")
LAYERS_BY_VERSION: dict[str, tuple[str, ...]] = {
    WHISPER_MONEY_V1: LAYERS,
    TEAMS_RO_V1: TEAMS_LAYERS,
}
ALWAYS_REQUIRED = ("binding",)
MAX_FILE_BYTES = 256 * 1024
MAX_CHECKS = 200
MAX_FUTURE_SKEW_SECONDS = 120
MAX_AGE_LIMIT_SECONDS = 30 * 24 * 3600

TOP_KEYS = frozenset({"verifier_version", "checked_at", "endpoint", "token_id", "image_digest", "db_user",
                      "grants_sha256", "source_sha256", "layers", "checks"})
TEAMS_TOP_KEYS = frozenset({"verifier_version", "checked_at", "endpoint", "token_sha256", "service_name",
                            "proxy_pid", "child_pid", "source_sha256", "dist_sha256", "layers", "checks"})
LAYER_KEYS = frozenset({"ok", "reason"})
CHECK_KEYS = frozenset({"layer", "name", "ok", "detail"})

_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_CHECK_NAME = re.compile(r"[a-z0-9_.:-]{1,80}")


class _Invalid(ValueError):
    """Motivo corto y seguro (nunca contenido del archivo)."""


def _text(where: str, value: Any, *, max_len: int, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value or len(value) > max_len or not value.isprintable():
        raise _Invalid(f"bad_schema:{where}")
    return value


def _hexsum(where: str, value: Any, *, nullable: bool = True) -> str | None:
    if value is None and nullable:
        return None
    if not (isinstance(value, str) and _SHA256.fullmatch(value)):
        raise _Invalid(f"bad_schema:{where}")
    return value


def _token_id(where: str, value: Any, *, nullable: bool) -> int | None:
    if value is None and nullable:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 2**63:
        raise _Invalid(f"bad_schema:{where}")
    return value


def _pid(where: str, value: Any, *, nullable: bool = True) -> int | None:
    if value is None and nullable:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < (1 << 22):
        raise _Invalid(f"bad_schema:{where}")
    return value


def _aware(where: str, value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise _Invalid(f"bad_schema:{where}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise _Invalid(f"bad_schema:{where}") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise _Invalid(f"bad_schema:{where}")
    return parsed


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _Invalid("malformed_json")
    return dict(pairs)


def _no_constants(_: str) -> Any:
    raise _Invalid("malformed_json")


def validate_document(doc: Any) -> str | None:
    """None si `doc` cumple el esquema EXACTO; si no, el motivo. Puro: también lo usa el escritor antes de guardar."""
    try:
        _validate(doc)
    except _Invalid as exc:
        return str(exc)
    return None


def _validate_layers_and_checks(doc: Mapping[str, Any], expected_layers: tuple[str, ...]) -> None:
    layers = doc["layers"]
    if not isinstance(layers, dict) or set(layers) != set(expected_layers):
        raise _Invalid("bad_schema:layers")
    for name in expected_layers:
        layer = layers[name]
        if not isinstance(layer, dict) or set(layer) != LAYER_KEYS or not isinstance(layer["ok"], bool):
            raise _Invalid(f"bad_schema:layers.{name}")
        _text(f"layers.{name}.reason", layer["reason"], max_len=300)
    checks = doc["checks"]
    if not isinstance(checks, list) or len(checks) > MAX_CHECKS:
        raise _Invalid("bad_schema:checks")
    per_layer: dict[str, list[bool]] = {name: [] for name in expected_layers}
    for i, check in enumerate(checks):
        if not isinstance(check, dict) or set(check) != CHECK_KEYS or check["layer"] not in per_layer:
            raise _Invalid(f"bad_schema:checks[{i}]")
        if not isinstance(check["name"], str) or not _CHECK_NAME.fullmatch(check["name"]):
            raise _Invalid(f"bad_schema:checks[{i}].name")
        if not isinstance(check["ok"], bool):
            raise _Invalid(f"bad_schema:checks[{i}].ok")
        _text(f"checks[{i}].detail", check["detail"], max_len=500)
        per_layer[check["layer"]].append(check["ok"])
    # Coherencia: una capa está en verdadero solo si tiene checks y todos pasaron.
    for name in expected_layers:
        if layers[name]["ok"] != (bool(per_layer[name]) and all(per_layer[name])):
            raise _Invalid("inconsistent_layers")


def _validate(doc: Any) -> None:
    if not isinstance(doc, dict):
        raise _Invalid("bad_schema:top_level")
    version = doc.get("verifier_version")
    if version not in VERIFIER_VERSIONS:
        if set(doc) != TOP_KEYS and set(doc) != TEAMS_TOP_KEYS:
            raise _Invalid("bad_schema:top_level")
        raise _Invalid("unsupported_verifier_version")
    if version == WHISPER_MONEY_V1:
        if set(doc) != TOP_KEYS:
            raise _Invalid("bad_schema:top_level")
        _aware("checked_at", doc["checked_at"])
        _text("endpoint", doc["endpoint"], max_len=500, nullable=True)
        _token_id("token_id", doc["token_id"], nullable=True)
        digest = doc["image_digest"]
        if digest is not None and not (isinstance(digest, str) and _DIGEST.fullmatch(digest)):
            raise _Invalid("bad_schema:image_digest")
        _text("db_user", doc["db_user"], max_len=300, nullable=True)
        _hexsum("grants_sha256", doc["grants_sha256"])
        _hexsum("source_sha256", doc["source_sha256"])
        _validate_layers_and_checks(doc, LAYERS)
        return
    # teams_ro/1
    if set(doc) != TEAMS_TOP_KEYS:
        raise _Invalid("bad_schema:top_level")
    _aware("checked_at", doc["checked_at"])
    _text("endpoint", doc["endpoint"], max_len=500, nullable=True)
    _hexsum("token_sha256", doc["token_sha256"], nullable=True)
    _text("service_name", doc["service_name"], max_len=120, nullable=True)
    _pid("proxy_pid", doc["proxy_pid"], nullable=True)
    _pid("child_pid", doc["child_pid"], nullable=True)
    _hexsum("source_sha256", doc["source_sha256"])
    _hexsum("dist_sha256", doc["dist_sha256"])
    _validate_layers_and_checks(doc, TEAMS_LAYERS)


def _read(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        raise _Invalid("missing") from None
    except OSError:
        # ELOOP (symlink), EACCES…: nunca se sigue un enlace ni se adivina.
        raise _Invalid("unreadable") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _Invalid("not_regular_file")
        if st.st_uid != os.geteuid():
            raise _Invalid("bad_owner")
        if st.st_mode & 0o022:
            raise _Invalid("bad_permissions")
        if st.st_size > MAX_FILE_BYTES:
            raise _Invalid("too_large")
        chunks: list[bytes] = []
        size = 0
        while size <= MAX_FILE_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > MAX_FILE_BYTES:
            raise _Invalid("too_large")
        return b"".join(chunks)
    except OSError:
        raise _Invalid("unreadable") from None
    finally:
        os.close(fd)


def _arguments(expected_endpoint: Any, expected_token_id: Any, expected_token_sha256: Any,
               required_layers: Any, max_age_seconds: Any,
               now: Any) -> tuple[str, int | None, str | None, tuple[str, ...], float, datetime]:
    if not isinstance(expected_endpoint, str) or not expected_endpoint:
        raise _Invalid("bad_arguments:expected_endpoint")
    has_id = expected_token_id is not None
    has_sha = expected_token_sha256 is not None
    if has_id == has_sha:
        raise _Invalid("bad_arguments:expected_token_id" if not has_id else "bad_arguments:token_binding")
    if has_id and (isinstance(expected_token_id, bool) or not isinstance(expected_token_id, int)
                   or expected_token_id <= 0):
        raise _Invalid("bad_arguments:expected_token_id")
    if has_sha and (not isinstance(expected_token_sha256, str) or not _SHA256.fullmatch(expected_token_sha256)):
        raise _Invalid("bad_arguments:expected_token_sha256")
    valid_layers = LAYERS if has_id else TEAMS_LAYERS
    if isinstance(required_layers, (str, bytes)) or not isinstance(required_layers, Sequence) \
            or not required_layers or any(layer not in valid_layers for layer in required_layers):
        raise _Invalid("bad_arguments:required_layers")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, (int, float)) \
            or not math.isfinite(max_age_seconds) or not 0 < max_age_seconds <= MAX_AGE_LIMIT_SECONDS:
        raise _Invalid("bad_arguments:max_age_seconds")
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise _Invalid("bad_arguments:now")
    wanted = set(required_layers) | set(ALWAYS_REQUIRED)
    ordered = tuple(n for n in valid_layers if n in wanted)
    return expected_endpoint, expected_token_id, expected_token_sha256, ordered, float(max_age_seconds), now


def load_external_attestation(path: Path | str, *, expected_endpoint: str,
                              expected_token_id: int | None = None,
                              expected_token_sha256: str | None = None,
                              required_layers: Sequence[str], max_age_seconds: float,
                              now: datetime) -> dict[str, Any]:
    """Ver el docstring del módulo. Nunca lanza: cualquier error es ok=False con su motivo."""
    result: dict[str, Any] = {"ok": False, "reason": "", "checked_at": None, "age_seconds": None, "checks": []}
    try:
        endpoint, token_id, token_sha256, required, max_age, now = _arguments(
            expected_endpoint, expected_token_id, expected_token_sha256, required_layers, max_age_seconds, now)
        raw = _read(Path(path))
        try:
            doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise _Invalid("malformed_json") from None
        _validate(doc)
        version = doc["verifier_version"]
        if token_id is not None and version != WHISPER_MONEY_V1:
            raise _Invalid("unsupported_verifier_version")
        if token_sha256 is not None and version != TEAMS_RO_V1:
            raise _Invalid("unsupported_verifier_version")
        checked = _aware("checked_at", doc["checked_at"])
        age = (now - checked).total_seconds()
        result["checked_at"] = doc["checked_at"]
        result["age_seconds"] = max(int(age), 0)
        layers: Mapping[str, Mapping[str, Any]] = doc["layers"]
        result["checks"] = [{"layer": n, "ok": layers[n]["ok"], "reason": layers[n]["reason"]} for n in required]
        if doc["endpoint"] != endpoint:
            raise _Invalid("endpoint_mismatch")
        if token_id is not None:
            if doc["token_id"] != token_id:
                raise _Invalid("token_id_mismatch")
        else:
            doc_sha = doc.get("token_sha256")
            if not isinstance(doc_sha, str) or not hmac.compare_digest(doc_sha, token_sha256 or ""):
                raise _Invalid("token_sha256_mismatch")
        if age < -MAX_FUTURE_SKEW_SECONDS:
            raise _Invalid("from_future")
        if age > max_age:
            raise _Invalid("stale")
        for name in required:
            if layers[name]["ok"] is not True:
                raise _Invalid(f"{name}: {layers[name]['reason']}")
    except _Invalid as exc:
        result["reason"] = str(exc)
        return result
    except Exception as exc:  # noqa: BLE001 - frontera: falla cerrado, nunca lanza
        result["reason"] = f"error:{type(exc).__name__}"
        return result
    result["ok"], result["reason"] = True, "ok"
    return result
