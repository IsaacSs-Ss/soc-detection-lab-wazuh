"""Acceso uniforme a los campos de una alerta Wazuh y normalización de texto.

Los decodificadores de Wazuh entregan las rutas de Windows con las barras
invertidas duplicadas (``C:\\\\Windows\\\\...``) y las comillas escapadas. Este
módulo las devuelve a su forma legible y elimina los caracteres de control antes
de que el texto llegue a un informe o a una terminal.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Cadena donde toda barra invertida forma parte de ``\\`` o de ``\"``: es la
# codificación de Wazuh. Una ruta limpia (``C:\Windows``) no cumple esta forma.
_WAZUH_ESCAPED_RE = re.compile(r'(?:[^\\]|\\\\|\\")*')
_WAZUH_UNESCAPE_RE = re.compile(r'\\(["\\])')

EVENTDATA_PATH = ("data", "win", "eventdata")


def get_nested(mapping: Any, *keys: str) -> Any:
    """Recorre diccionarios anidados y devuelve ``None`` si falta algún nivel."""
    current = mapping
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def sanitize_text(text: str) -> str:
    """Elimina caracteres de control (incluido ESC) conservando tabulación y saltos."""
    return _CONTROL_CHARS_RE.sub("", text)


def unescape_wazuh_text(text: str) -> str:
    """Revierte el escape de Wazuh (``\\\\`` -> ``\\`` y ``\\"`` -> ``"``) si procede."""
    if ("\\\\" in text or '\\"' in text) and _WAZUH_ESCAPED_RE.fullmatch(text):
        return _WAZUH_UNESCAPE_RE.sub(r"\1", text)
    return text


def normalize_text(value: object) -> str:
    """Convierte un valor de alerta en texto legible, sin escapes ni controles."""
    if isinstance(value, bool) or value is None:
        return ""
    text = sanitize_text(str(value)).strip()
    return unescape_wazuh_text(text)


def inline_value(value: object, limit: int = 160) -> str:
    """Texto de una sola línea y sin acentos graves, apto para citarlo entre ``code``.

    Los valores de una alerta son datos no confiables: sin acentos graves ni saltos
    de línea no pueden cerrar un fragmento de código Markdown ni abrir enlaces.
    """
    text = " ".join(normalize_text(value).replace("`", "'").split())
    return truncate(text, limit)[0]


def get_field(alert: Mapping[str, Any], name: str) -> str | None:
    """Lee un campo de ``data.win.eventdata`` o, si no existe, de ``data``.

    Devuelve el texto normalizado o ``None`` cuando el campo falta o está vacío.
    """
    for path in ((*EVENTDATA_PATH, name), ("data", name)):
        value = get_nested(alert, *path)
        if isinstance(value, bool) or not isinstance(value, str | int | float):
            continue
        text = normalize_text(value)
        if text:
            return text
    return None


def windows_basename(path: str) -> str:
    """Devuelve el nombre de archivo de una ruta de Windows o POSIX, sin comillas."""
    cleaned = path.strip().strip("\"'")
    return re.split(r"[\\/]", cleaned)[-1]


def truncate(text: str, limit: int) -> tuple[str, bool]:
    """Recorta ``text`` a ``limit`` caracteres e indica si hubo recorte."""
    if len(text) <= limit:
        return text, False
    return text[:limit], True
