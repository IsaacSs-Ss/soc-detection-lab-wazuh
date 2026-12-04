"""Configuración común de pytest: aislamiento del entorno y bloqueo de red y de esperas reales.

Estas protecciones se aplican a **todas** las pruebas, también en el equipo del
desarrollador (donde puede existir un ``.env`` con claves reales): ninguna prueba
puede abrir un socket, resolver un nombre ni dormir de verdad.
"""

from __future__ import annotations

import socket
import time
from pathlib import Path
from typing import NoReturn

import pytest

ENV_VARS = (
    "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "CTI_HTTP_TIMEOUT_SECONDS",
    "CTI_CACHE_TTL_HOURS",
    "CTI_CACHE_DB_PATH",
    "TRIAGE_MIN_ALERT_LEVEL",
    "WAZUH_API_URL",
    "WAZUH_VERIFY_SSL",
)


class NetworkBlockedError(RuntimeError):
    """Se intentó usar la red dentro de una prueba."""


class RealSleepError(AssertionError):
    """Se intentó dormir de verdad dentro de una prueba."""


def _blocked_network(*_args: object, **_kwargs: object) -> NoReturn:
    raise NetworkBlockedError("Las pruebas no pueden usar la red real.")


def _blocked_sleep(seconds: float) -> None:
    if seconds > 0:
        raise RealSleepError(f"Las pruebas no pueden dormir de verdad ({seconds} s).")


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Sin claves ni configuración heredadas; trabajo siempre dentro de un directorio temporal."""
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(time, "sleep", _blocked_sleep)


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cualquier conexión o resolución DNS real falla de inmediato."""
    monkeypatch.setattr(socket.socket, "connect", _blocked_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked_network)
    monkeypatch.setattr(socket, "create_connection", _blocked_network)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked_network)
    monkeypatch.setattr(socket, "gethostbyname", _blocked_network)
    monkeypatch.setattr(socket, "gethostbyname_ex", _blocked_network)


@pytest.fixture(autouse=True)
def _never_load_real_dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """``main`` no puede leer el ``.env`` real del equipo; una prueba puede sustituir la guardia."""

    def _forbidden(*_args: object, **_kwargs: object) -> NoReturn:
        raise AssertionError("La prueba intentó cargar un .env real.")

    monkeypatch.setattr("automation.triage_engine.main.load_dotenv", _forbidden)
    # La búsqueda de ``.env`` en la raíz del repositorio también queda dentro del directorio
    # temporal: nunca puede encontrar el archivo real del equipo.
    monkeypatch.setattr("automation.triage_engine.main.default_repo_root", lambda: tmp_path)
