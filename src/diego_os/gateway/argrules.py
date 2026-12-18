"""argument_rules: límites de los argumentos de una herramienta remota, revisados en el gateway ANTES de reenviar.

Para qué: los argumentos los elige un lector no confiable (claude.ai, Hermes, o un modelo al que un correo le dio
instrucciones). Un backend puede convertir un argumento fuera de rango en algo que otra capa trata como ataque: con
proton, read_message(uid=4294967296) o search_messages(since="0999-01-01") hacían que el código LEGÍTIMO de
proton-mcp mandara "UID FETCH 4294967296" o "SINCE 01-Jan-999", que el proxy IMAP niega y cuenta como hijo
comprometido (el gateway lo mata). Con estas reglas la llamada termina antes, en el gateway, con
{"error":"bad_arguments"} y sin tocar al remoto.

Config (por servidor; registro CERRADO de tipos; cualquier otro nombre invalida el archivo):
    argument_rules.read_message = { folder = "imap_text", uid = "uint32_pos" }
    argument_rules.search_messages = { since = "iso_date_4y?", from = "imap_text?" }

- La herramienta tiene que estar en `tools` del mismo servidor. Solo se revisan los argumentos nombrados; los demás
  los valida el esquema del propio servicio (como siempre).
- Un argumento AUSENTE no se revisa (el servicio decide si es obligatorio). Un `null` explícito solo pasa si la
  regla termina en "?" (argumento opcional).
- Nada de esto cambia policy.py (qué se publica): solo acota lo que se reenvía de lo ya publicado.

Tipos:
  uint32_pos   entero JSON (no booleano) 1..4294967295, o su texto decimal canónico ("12"; sin ceros a la izquierda).
  iso_date_4y  texto "AAAA-MM-DD" con fecha real y año 1000..9999 (lo que IMAP escribe como d-Mon-yyyy).
  imap_text    texto de hasta 200 caracteres ASCII imprimibles, sin comillas ni barra invertida (cabe en un string
               IMAP entre comillas sin escapes).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import date
from typing import Any

UINT32 = 4294967295
MAX_IMAP_TEXT = 200
OPTIONAL = "?"
_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
_DIGITS = re.compile(r"[1-9][0-9]{0,9}")
_IMAP_TEXT = re.compile(r'[\x20-\x21\x23-\x5b\x5d-\x7e]*')


def _uint32_pos(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return 1 <= value <= UINT32
    return isinstance(value, str) and _DIGITS.fullmatch(value) is not None and int(value) <= UINT32


def _iso_date_4y(value: Any) -> bool:
    if not isinstance(value, str) or (match := _DATE.fullmatch(value)) is None:
        return False
    year, month, day = (int(part) for part in match.groups())
    if year < 1000:
        return False
    try:
        date(year, month, day)
    except ValueError:
        return False
    return True


def _imap_text(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_IMAP_TEXT and _IMAP_TEXT.fullmatch(value) is not None


# Registro cerrado: nombre → (revisión, descripción fija para el mensaje de error; nunca el valor recibido).
RULES: dict[str, tuple[Callable[[Any], bool], str]] = {
    "uint32_pos": (_uint32_pos, "an integer from 1 to 4294967295"),
    "iso_date_4y": (_iso_date_4y, "a date YYYY-MM-DD with a year from 1000 to 9999"),
    "imap_text": (_imap_text, f"up to {MAX_IMAP_TEXT} printable ASCII characters, without quotes or backslashes"),
}


def valid_rule(name: object) -> bool:
    return isinstance(name, str) and name.removesuffix(OPTIONAL) in RULES


def check(rules: Mapping[str, str], arguments: Mapping[str, Any]) -> tuple[str, str] | None:
    """(argumento, descripción) del primer argumento que no cumple su regla, o None si todos cumplen. Nunca
    devuelve ni registra el valor recibido."""
    for name, rule in rules.items():
        if name not in arguments:
            continue
        value = arguments[name]
        optional = rule.endswith(OPTIONAL)
        test, description = RULES[rule.removesuffix(OPTIONAL)]
        if value is None and optional:
            continue
        if not test(value):
            return name, description + (" (or null)" if optional else "")
    return None
