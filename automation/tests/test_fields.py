"""Pruebas de ``fields.py``: acceso a campos de Wazuh y normalización de texto no confiable."""

from __future__ import annotations

import pytest

from automation.tests.alert_factory import make_alert, wazuh_escape
from automation.triage_engine.fields import (
    get_field,
    get_nested,
    inline_value,
    normalize_text,
    sanitize_text,
    truncate,
    unescape_wazuh_text,
    windows_basename,
)


def test_get_nested_walks_dictionaries_and_tolerates_gaps() -> None:
    data = {"a": {"b": {"c": 1}}, "lista": [1, 2]}

    assert get_nested(data, "a", "b", "c") == 1
    assert get_nested(data, "a", "x", "c") is None
    assert get_nested(data, "lista", "0") is None  # una lista no es un diccionario
    assert get_nested(None, "a") is None
    assert get_nested(data) is data


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (r"C:\\Windows\\System32\\cmd.exe", r"C:\Windows\System32\cmd.exe"),
        (r"\"C:\\Program Files\\App\\a.exe\" -x", r'"C:\Program Files\App\a.exe" -x'),
        (r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\cmd.exe"),  # ya está limpia
        (r"\\servidor\recurso", r"\\servidor\recurso"),  # UNC limpia: no se toca
        (r"C:\\dir\sub", r"C:\\dir\sub"),  # mezcla: no es la codificación de Wazuh
        ("sin barras", "sin barras"),
        ("", ""),
    ],
)
def test_wazuh_double_escaping_is_reverted_only_when_it_is_wazuh_encoding(
    raw: str, expected: str
) -> None:
    assert unescape_wazuh_text(raw) == expected


def test_escape_and_unescape_round_trip() -> None:
    original = r'"C:\Users\corp_user\AppData\Local\Temp\a b.cmd" /c "dir"'
    assert unescape_wazuh_text(wazuh_escape(original)) == original


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, ""),
        (True, ""),
        (12, "12"),
        (1.5, "1.5"),
        ("  con espacios  ", "con espacios"),
        ("hola\x1b[31m\x07mundo", "hola[31mmundo"),
        ("tab\ty\nsalto", "tab\ty\nsalto"),
        (r"C:\\Windows", r"C:\Windows"),
    ],
)
def test_normalize_text(value: object, expected: str) -> None:
    assert normalize_text(value) == expected


def test_sanitize_text_removes_control_and_c1_characters_but_keeps_whitespace() -> None:
    assert sanitize_text("a\x00b\x1bc\x7fd\x85e\tf\ng\rh") == "abcde\tf\ng\rh"


def test_get_field_prefers_eventdata_then_data_and_normalizes() -> None:
    alert = make_alert(
        eventdata={"image": r"C:\Windows\System32\cmd.exe", "vacio": "  "},
        data={"image": "ignorado", "srcip": "10.0.0.1", "vacio": "x"},
    )

    assert get_field(alert, "image") == r"C:\Windows\System32\cmd.exe"
    assert get_field(alert, "srcip") == "10.0.0.1"
    assert get_field(alert, "vacio") == "x"  # el de eventdata está vacío: se usa el de data
    assert get_field(alert, "no_existe") is None
    assert get_field({}, "image") is None


def test_get_field_ignores_booleans_and_structures() -> None:
    alert = make_alert(data={"flag": True, "objeto": {"a": 1}, "lista": [1]})
    for name in ("flag", "objeto", "lista"):
        assert get_field(alert, name) is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (r"C:\Windows\System32\cmd.exe", "cmd.exe"),
        ("/usr/bin/whoami", "whoami"),
        (r'"C:\Program Files\App\App.exe"', "App.exe"),
        ("solo.exe", "solo.exe"),
        ("", ""),
    ],
)
def test_windows_basename(path: str, expected: str) -> None:
    assert windows_basename(path) == expected


def test_truncate() -> None:
    assert truncate("abc", 3) == ("abc", False)
    assert truncate("abcd", 3) == ("abc", True)
    assert truncate("", 0) == ("", False)


def test_inline_value_is_a_single_safe_line() -> None:
    value = inline_value("línea 1\n  línea 2 con `acentos` y \x1b[0m", limit=40)

    assert "\n" not in value
    assert "`" not in value
    assert "\x1b" not in value
    assert value == "línea 1 línea 2 con 'acentos' y [0m"
    assert len(inline_value("x" * 500, limit=60)) == 60
