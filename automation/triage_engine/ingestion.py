"""Ingesta resiliente de alertas Wazuh desde ``alerts.json``, JSONL o arreglos JSON.

Wazuh 4.9.2 no publica las alertas en la API REST del servidor (el spec OpenAPI
del Manager no define ningún endpoint de alertas): quedan en
``/var/ossec/logs/alerts/alerts.json`` (un objeto JSON por línea) y se indexan en
el Wazuh Indexer. Por eso este módulo lee archivos locales, archivos ``.gz``
rotados y la entrada estándar (``-``), de modo que el Manager se pueda consultar
sin tocarlo::

    docker exec soc-wazuh-manager cat /var/ossec/logs/alerts/alerts.json \\
        | python -m automation.triage_engine --input -

Un registro defectuoso nunca interrumpe el proceso: se cuenta, se registra una
advertencia y se continúa con el siguiente.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import gzip
import io
import json
import logging
import os
import sys
import zlib
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

logger = logging.getLogger(__name__)

DEFAULT_MIN_LEVEL = 10
MIN_LEVEL_ENV_VAR = "TRIAGE_MIN_ALERT_LEVEL"
STDIN_SOURCE = "-"
MAX_RECORD_WARNINGS = 5

_READ_ERRORS = (OSError, EOFError, zlib.error)


class IngestionError(RuntimeError):
    """Fallo controlado al abrir o leer el origen de alertas."""


@dataclass(slots=True)
class IngestionStats:
    """Contadores auditables de la lectura; ``total`` = suma de las demás categorías."""

    total_records: int = 0
    malformed_records: int = 0
    incomplete_records: int = 0
    below_threshold_records: int = 0
    accepted_alerts: int = 0

    def to_dict(self) -> dict[str, int]:
        """Serializa los contadores a un diccionario compatible con JSON."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Alert:
    """Alerta Wazuh validada, con los campos de cabecera ya normalizados."""

    raw: dict[str, Any]
    source_index: int
    rule_id: str
    level: int
    description: str
    mitre_ids: tuple[str, ...]
    timestamp: datetime | None
    timestamp_text: str
    alert_id: str
    agent_id: str
    agent_name: str


def get_min_level_from_env(default: int = DEFAULT_MIN_LEVEL) -> int:
    """Lee ``TRIAGE_MIN_ALERT_LEVEL``; un valor ausente o inválido devuelve ``default``."""
    raw = os.getenv(MIN_LEVEL_ENV_VAR)
    if raw is None or not raw.strip():
        return default
    try:
        return max(0, int(raw.strip()))
    except ValueError:
        logger.warning("Valor inválido en %s; se usa %d.", MIN_LEVEL_ENV_VAR, default)
        return default


def parse_timestamp(value: object) -> datetime | None:
    """Interpreta la marca de tiempo de Wazuh (``2026-12-01T18:19:27.905+0000``)."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _as_level(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _as_text(value: object) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, str | int):
        return str(value).strip()
    return ""


def _mitre_ids(rule: dict[str, Any]) -> tuple[str, ...]:
    mitre = rule.get("mitre")
    raw_ids = mitre.get("id") if isinstance(mitre, dict) else None
    if isinstance(raw_ids, str):
        raw_ids = [raw_ids]
    if not isinstance(raw_ids, list):
        return ()
    return tuple(text for item in raw_ids if (text := _as_text(item)))


def _build_alert(record: Any, index: int) -> tuple[str, Alert | None]:
    """Clasifica un registro como ``malformed``, ``incomplete`` u ``ok``."""
    if not isinstance(record, dict):
        return "malformed", None
    if "rule" not in record and isinstance(record.get("_source"), dict):
        record = record["_source"]  # exportación del Dashboard (Inspect -> JSON)
    rule = record.get("rule")
    if not isinstance(rule, dict):
        return "incomplete", None
    rule_id = _as_text(rule.get("id"))
    level = _as_level(rule.get("level"))
    if not rule_id or level is None:
        return "incomplete", None

    agent = record.get("agent") if isinstance(record.get("agent"), dict) else {}
    timestamp_text = _as_text(record.get("timestamp"))
    alert = Alert(
        raw=record,
        source_index=index,
        rule_id=rule_id,
        level=level,
        description=_as_text(rule.get("description")),
        mitre_ids=_mitre_ids(rule),
        timestamp=parse_timestamp(timestamp_text),
        timestamp_text=timestamp_text,
        alert_id=_as_text(record.get("id")),
        agent_id=_as_text(agent.get("id")),
        agent_name=_as_text(agent.get("name")),
    )
    return "ok", alert


@contextmanager
def _open_text(source: str | Path) -> Iterator[TextIO]:
    """Abre ``source`` como texto UTF-8 (archivo, ``.gz`` o entrada estándar)."""
    if str(source) == STDIN_SOURCE:
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is None:
            yield sys.stdin
            return
        wrapper = io.TextIOWrapper(buffer, encoding="utf-8-sig", errors="replace")
        try:
            yield wrapper
        finally:
            wrapper.detach()  # no se cierra la entrada estándar del proceso
        return

    path = Path(source)
    if not path.is_file():
        raise IngestionError(f"El origen de alertas no existe o no es un archivo: {path}")
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with ExitStack() as stack:
        try:
            handle: TextIO = stack.enter_context(
                opener(path, "rt", encoding="utf-8-sig", errors="replace")
            )
        except OSError as exc:
            raise IngestionError(f"No se pudo abrir {path}: {exc.strerror or exc}") from exc
        yield handle


class _WarningBudget:
    """Limita los avisos por registro para no inundar el registro con archivos grandes."""

    def __init__(self, limit: int = MAX_RECORD_WARNINGS) -> None:
        self._remaining = limit
        self.suppressed = 0

    def warn(self, message: str, *args: object) -> None:
        if self._remaining > 0:
            self._remaining -= 1
            logger.warning(message, *args)
        else:
            self.suppressed += 1


def _note_read_error(stats: IngestionStats, exc: BaseException, budget: _WarningBudget) -> None:
    stats.total_records += 1
    stats.malformed_records += 1
    budget.warn("Lectura interrumpida (%s); se conserva lo leído hasta ahora.", type(exc).__name__)


def _iter_document(
    first_line: str, handle: TextIO, stats: IngestionStats, budget: _WarningBudget
) -> Iterator[Any]:
    """Interpreta el origen completo como un único documento JSON (arreglo u objeto)."""
    try:
        text = first_line + handle.read()
    except _READ_ERRORS as exc:
        _note_read_error(stats, exc, budget)
        return
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        stats.total_records += 1
        stats.malformed_records += 1
        budget.warn("Documento JSON no interpretable (%s); se omite.", exc.msg)
        return
    for item in document if isinstance(document, list) else [document]:
        stats.total_records += 1
        yield item


def _iter_records(
    handle: TextIO, stats: IngestionStats, budget: _WarningBudget
) -> Iterator[tuple[int, Any]]:
    """Genera ``(posición, valor JSON)`` por cada registro del origen.

    Acepta JSON Lines (``alerts.json``), un arreglo JSON o un objeto JSON formateado
    en varias líneas. Las líneas que no son JSON válido se cuentan y se omiten.
    """
    lines = iter(handle)
    line_no = 0
    while True:
        try:
            line = next(lines)
        except StopIteration:
            return
        except _READ_ERRORS as exc:
            _note_read_error(stats, exc, budget)
            return
        line_no += 1
        stripped = line.strip()
        if not stripped:
            continue

        # La primera línea con contenido decide el formato del origen.
        if not stats.total_records and (stripped.startswith("[") or stripped == "{"):
            yield from enumerate(_iter_document(line, handle, stats, budget), start=1)
            return

        stats.total_records += 1
        try:
            value = json.loads(stripped)
        except json.JSONDecodeError as exc:
            stats.malformed_records += 1
            budget.warn("JSON malformado en la línea %d (%s); se omite.", line_no, exc.msg)
            continue
        yield line_no, value


def load_alerts(
    source: str | Path,
    min_level: int | None = None,
) -> tuple[list[Alert], IngestionStats]:
    """Lee las alertas de ``source`` con ``rule.level`` >= ``min_level``.

    ``source`` puede ser una ruta (``alerts.json``, JSONL, arreglo JSON o ``.gz``)
    o ``-`` para la entrada estándar. Con ``min_level=None`` se usa
    ``TRIAGE_MIN_ALERT_LEVEL`` (10 por defecto).
    """
    threshold = get_min_level_from_env() if min_level is None else max(0, int(min_level))
    stats = IngestionStats()
    budget = _WarningBudget()
    alerts: list[Alert] = []

    with _open_text(source) as handle:
        for index, record in _iter_records(handle, stats, budget):
            kind, alert = _build_alert(record, index)
            if alert is None:
                if kind == "malformed":
                    stats.malformed_records += 1
                else:
                    stats.incomplete_records += 1
                budget.warn("Registro %d descartado (%s).", index, kind)
                continue
            if alert.level < threshold:
                stats.below_threshold_records += 1
                continue
            stats.accepted_alerts += 1
            alerts.append(alert)
    if budget.suppressed:
        logger.warning(
            "Se suprimieron %d avisos más de registros descartados; el total figura en las "
            "estadísticas.",
            budget.suppressed,
        )
    return alerts, stats
