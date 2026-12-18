"""drop_keys: claves que el resultado de un remoto nunca entrega a un cliente (p. ej. `captured_title` de Tivra).

Es defensa en profundidad: la garantía de fondo es el filtro del propio servicio. Si ese filtro tiene un bug, el
gateway quita las claves antes de que el resultado llegue a Hermes o a claude.ai. Reglas (con drop_keys
configurado; sin él, el resultado pasa como siempre):

- Comparación normalizada: NFKC, casefold y solo [a-z0-9]. `captured_title`, `Captured_Title`, `capturedTitle`,
  `captured-title` y `ＣＡＰＴＵＲＥＤ_TITLE` son la misma clave.
- Una clave cae si su forma normalizada CONTIENE una clave prohibida: también `captured_titles`,
  `raw_captured_url` o `captured_title_hash` (falla cerrado). `captured_app` y `captured_domain` siguen.
- Se quita la clave con todo su valor, a cualquier profundidad, en `structuredContent` y en cada bloque de texto
  que sea JSON. Un texto que cambió sale como el objeto ya revisado, vuelto a serializar; uno que no cambió sale
  byte por byte (solo si se leyó sin claves repetidas: ver abajo, así lo que sale es exactamente lo que se revisó).
- Un string dentro del JSON que también es JSON (objeto o arreglo) se revisa igual (JSON doblemente codificado).
- Falla cerrado (`Withheld`: el resultado entero se retiene) cuando no se puede quitar con certeza:
  · un objeto JSON con una clave REPETIDA (en el texto o en un string con JSON dentro): json.loads se queda con la
    última y el cliente podría quedarse con otra (la que traía la clave prohibida);
  · un string dentro del JSON (que no sea JSON) que MENCIONA una clave prohibida, normalizado y como subcadena, la
    misma regla que las claves y el texto: un encabezado de columna (`columns` + `rows`, también `captured_titles`),
    una lista clave/valor, un "clave=valor" o un JSON con prefijo dentro de un mensaje de error;
  · un texto que no es JSON (o un string con forma de JSON que no se puede leer) que menciona una clave
    prohibida, normalizado y como subcadena (JSON truncado, NDJSON, clave=valor…);
  · un bloque que no es de texto (imagen, audio, recurso, enlace): no se puede revisar;
  · más de MAX_DEPTH niveles de anidación.
- De cada bloque solo sale el texto (sin `_meta` ni `annotations`, que podrían traer cualquier cosa).
- Un texto que no es JSON y no menciona ninguna clave sale tal cual. Los demás strings (los que no mencionan una
  clave prohibida) son datos: no se tocan. Ojo al elegir drop_keys: un valor de texto libre que, sin espacios ni
  signos, contenga una de ellas (p. ej. "Device type" con `deviceType`) retiene el resultado entero.
- Límite conocido: no cubre homoglifos (una "с" cirílica en lugar de "c"). Esto atrapa un bug de alcance del servicio,
  no a un servidor hostil; contra eso está la allowlist de herramientas y su propio filtro.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

MAX_DEPTH = 64
_NOT_ALNUM = re.compile(r"[^a-z0-9]")
_NOT_JSON = object()


class _DuplicateKey(Exception):
    """Un objeto JSON con una clave repetida (no es ValueError: no se confunde con "no es JSON")."""


class Withheld(Exception):
    """El resultado no se puede entregar sin riesgo de que salga una clave prohibida. Sin datos en el mensaje."""


def normalize_key(name: str) -> str:
    return _NOT_ALNUM.sub("", unicodedata.normalize("NFKC", name).casefold())


def _dumps(value: Any) -> str:
    """JSON legible (acentos tal cual); con escapes ASCII si trae surrogates sueltos que UTF-8 no puede llevar."""
    text = json.dumps(value, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(value)
    return text


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey
        out[key] = value
    return out


def _loads(text: str) -> Any:
    """El valor JSON, o _NOT_JSON si no es JSON. Un JSON con una clave repetida en cualquier objeto → Withheld (lo
    que se revisa y lo que leería el cliente podrían ser objetos distintos)."""
    try:
        return json.loads(text, object_pairs_hook=_unique_pairs)
    except _DuplicateKey:
        raise Withheld("duplicate key in a JSON object") from None
    except (ValueError, RecursionError):
        return _NOT_JSON


class KeyDropper:
    def __init__(self, keys: Iterable[str]):
        self.keys = frozenset(normalize_key(k) for k in keys)

    def __bool__(self) -> bool:
        return bool(self.keys)

    def _mentions(self, text: str) -> bool:
        flat = normalize_key(text)
        return any(key in flat for key in self.keys)

    def drops(self, key: str) -> bool:
        """Si una clave de objeto JSON cae (contiene, normalizada, una clave prohibida)."""
        return self._mentions(key)

    def _strip(self, value: Any, depth: int) -> tuple[Any, bool]:
        """(valor sin las claves, si cambió). Lo que no cambió se devuelve idéntico (mismo objeto)."""
        if depth > MAX_DEPTH:
            raise Withheld("too deep")
        if isinstance(value, dict):
            out: dict[Any, Any] = {}
            changed = False
            for key, item in value.items():
                if self.drops(str(key)):
                    changed = True
                    continue
                out[key], item_changed = self._strip(item, depth + 1)
                changed = changed or item_changed
            return (out, True) if changed else (value, False)
        if isinstance(value, list):
            items = [self._strip(item, depth + 1) for item in value]
            if any(changed for _, changed in items):
                return [item for item, _ in items], True
            return value, False
        if isinstance(value, str):
            return self._string(value, depth)
        return value, False

    def _string(self, text: str, depth: int) -> tuple[str, bool]:
        """Un string dentro del JSON: si es JSON (objeto o arreglo), se revisa igual; si no, la misma regla que el
        texto y las claves: si menciona una clave prohibida (normalizado, como subcadena), nada sale."""
        if text.lstrip().startswith(("{", "[")):
            parsed = _loads(text)
            if parsed is not _NOT_JSON and isinstance(parsed, (dict, list)):
                stripped, changed = self._strip(parsed, depth + 1)
                return (_dumps(stripped), True) if changed else (text, False)
        if self._mentions(text):
            raise Withheld("a value mentions a dropped key")
        return text, False

    def text(self, text: str) -> str:
        """Un bloque de texto: JSON → sin las claves; otro texto → tal cual, salvo que mencione una."""
        parsed = _loads(text)
        if parsed is not _NOT_JSON:
            stripped, changed = self._strip(parsed, 0)
            if changed:
                return _dumps(stripped)
            if isinstance(parsed, (dict, list)):
                return text
        if self._mentions(text):
            raise Withheld("text mentions a dropped key")
        return text

    def result(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        """El resultado MCP crudo de un remoto, listo para entregar (content, isError, structuredContent)."""
        content = raw.get("content")
        blocks: list[dict[str, Any]] = []
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, Mapping) or block.get("type") != "text" or not isinstance(block.get("text"), str):
                raise Withheld("non-text content")
            blocks.append({"type": "text", "text": self.text(block["text"])})
        out: dict[str, Any] = {"content": blocks, "isError": raw.get("isError") is True}
        structured = raw.get("structuredContent")
        if isinstance(structured, dict):
            out["structuredContent"] = self._strip(structured, 0)[0]
        return out
