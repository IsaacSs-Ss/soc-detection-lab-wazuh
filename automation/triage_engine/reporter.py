"""Prioridad enriquecida y generación de informes de triaje en Markdown y JSON.

La prioridad se calcula con reglas explícitas y cada paso queda escrito en el
ticket (véase :func:`compute_priority`); no hay puntuaciones opacas. Todo texto que
procede de la alerta (descripciones, rutas, líneas de comando, contenido decodificado)
es un dato no confiable: se escribe siempre dentro de fragmentos de código o bloques
cercados con un delimitador más largo que cualquier acento grave que contenga, de
modo que no puede inyectar Markdown, enlaces ni imágenes en el informe.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import json
import re
import statistics
import time
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from html import escape as html_escape
from pathlib import Path
from typing import Any

from . import __version__
from .cti_client import (
    STATUS_CACHED,
    STATUS_OK,
    VERDICT_MALICIOUS,
    CTIResult,
    CTISummary,
)
from .fields import normalize_text, sanitize_text, truncate
from .ingestion import Alert, IngestionStats
from .ioc_extractor import INDICATOR_LABELS, ExtractedIoCs
from .playbook import (
    COMMON_POST_INCIDENT,
    COMMON_PREPARATION,
    GENERIC_ANALYSIS,
    GENERIC_RESPONSE,
    TABLE_PRIORITY,
    Finding,
    PlaybookRef,
    ScenarioMatch,
    is_exception_rule,
    rule_origin,
)

SCHEMA_VERSION = "1.0"

PRIORITY_ORDER = ("P1", "P2", "P3", "P4")
PRIORITY_LABELS = {
    "P1": "P1 — crítica",
    "P2": "P2 — alta",
    "P3": "P3 — media",
    "P4": "P4 — baja",
}
RECURRENCE_WINDOW = timedelta(hours=24)
SSH_SUCCESS_RULES = frozenset({"5715", "40112"})
MAX_DESCRIPTION_CHARS = 400
MAX_IDENTIFIER_CHARS = 120

STATUS_LABELS = {
    "ok": "consulta correcta",
    "cached": "resultado de caché",
    "skipped_non_public": "omitida: IP no pública",
    "skipped_invalid": "omitida: indicador inválido",
    "skipped_no_key": "omitida: sin clave de API",
    "skipped_offline": "omitida: modo offline",
    "skipped_provider_down": "omitida: proveedor deshabilitado",
    "rate_limited": "límite de tasa (HTTP 429)",
    "auth_error": "clave rechazada (HTTP 401/403)",
    "http_error": "error HTTP",
    "network_error": "error de red o tiempo agotado",
    "invalid_response": "respuesta inválida",
}
VERDICT_LABELS = {
    "malicious": "malicioso",
    "suspicious": "sospechoso",
    "clean": "sin detecciones relevantes",
    "unknown_hash": "hash desconocido para el proveedor",
    "unverified": "no verificado",
    "non_routable": "no enrutable",
}
MODE_TEXT = {
    "offline": (
        "Sin conexión (`--offline`): no se envía ninguna consulta; solo se usa la caché local."
    ),
    "degraded": (
        "Degradado: falta la clave de al menos un proveedor o un proveedor quedó "
        "deshabilitado durante la ejecución; sus indicadores se informan como no verificados."
    ),
    "online": (
        "En línea: ambos proveedores tienen clave; caché SQLite con TTL, intervalo mínimo "
        "entre peticiones y reintentos acotados."
    ),
}
SEVERITY_LABELS = {"escalar": "ESCALAR", "revisar": "REVISAR", "info": "INFO"}


@dataclass(slots=True)
class TriageItem:
    """Resultado de analizar una alerta, antes de calcular su prioridad."""

    alert: Alert
    iocs: ExtractedIoCs
    cti_results: list[CTIResult]
    match: ScenarioMatch | None
    findings: list[Finding]
    key_fields: list[tuple[str, str]]
    seconds: float


@dataclass(slots=True)
class PriorityDecision:
    """Prioridad final y los pasos que la produjeron."""

    code: str
    steps: list[str]


@dataclass(slots=True)
class Ticket:
    """Expediente de una alerta listo para abrir un ticket de SOC L1."""

    index: int
    alert_id: str
    timestamp: str
    rule_id: str
    rule_level: int
    rule_description: str
    rule_origin: str
    mitre_ids: list[str]
    agent_id: str
    agent_name: str
    scenario: dict[str, Any] | None
    priority: str
    priority_label: str
    priority_steps: list[str]
    key_fields: list[dict[str, str]]
    findings: list[dict[str, str]]
    iocs: dict[str, Any]
    cti_results: list[dict[str, Any]]
    processing_seconds: float


@dataclass(slots=True)
class TimingSummary:
    """Tiempos reales medidos con ``time.perf_counter`` (segundos)."""

    ingestion_seconds: float
    per_alert_mean_seconds: float
    per_alert_median_seconds: float
    per_alert_max_seconds: float
    triage_total_seconds: float
    batch_total_seconds: float


@dataclass(slots=True)
class TriageReport:
    """Informe completo de un lote de alertas."""

    schema_version: str
    tool_version: str
    generated_at_utc: str
    input_name: str
    min_level: int
    stats: dict[str, int]
    timing: TimingSummary
    cti: dict[str, Any]
    notes: list[str]
    tickets: list[Ticket]

    def to_dict(self) -> dict[str, Any]:
        """Serializa el informe a un diccionario compatible con JSON."""
        return asdict(self)


# --------------------------------------------------------------------------- prioridad


def level_priority(level: int) -> str:
    """Escala por ``rule.level`` (14 -> P1, 12-13 -> P2, 10-11 -> P3, menos -> P4)."""
    if level >= 14:
        return "P1"
    if level >= 12:
        return "P2"
    if level >= 10:
        return "P3"
    return "P4"


def _raise_priority(code: str, steps: int = 1) -> str:
    return PRIORITY_ORDER[max(0, PRIORITY_ORDER.index(code) - steps)]


def _endpoint_key(alert: Alert) -> str | None:
    """Identifica el endpoint por ``agent.id`` o, si falta, por ``agent.name``."""
    if alert.agent_id:
        return f"id:{alert.agent_id}"
    return f"name:{alert.agent_name}" if alert.agent_name else None


def _source_ip(alert: Alert) -> str:
    value = alert.raw.get("data")
    srcip = value.get("srcip") if isinstance(value, dict) else None
    return srcip.strip() if isinstance(srcip, str) else ""


class BatchContext:
    """Índices del lote para la recurrencia y la correlación SSH en O(n log n).

    Recorrer todo el lote por cada alerta costaría O(n²); con los índices ordenados por
    fecha, cada consulta es una búsqueda binaria.
    """

    def __init__(self, items: Sequence[TriageItem]) -> None:
        table: dict[str, list[tuple[datetime, TriageItem]]] = defaultdict(list)
        success: dict[tuple[str, str], list[tuple[datetime, TriageItem]]] = defaultdict(list)
        for item in items:
            alert = item.alert
            endpoint = _endpoint_key(alert)
            if alert.timestamp is None or endpoint is None:
                continue
            if alert.rule_id in TABLE_PRIORITY:
                table[endpoint].append((alert.timestamp, item))
            source_ip = _source_ip(alert)
            if alert.rule_id in SSH_SUCCESS_RULES and source_ip:
                success[(endpoint, source_ip)].append((alert.timestamp, item))
        self._table = {key: sorted(entries, key=_by_time) for key, entries in table.items()}
        self._table_times = {k: [t for t, _ in v] for k, v in self._table.items()}
        self._success = {key: sorted(entries, key=_by_time) for key, entries in success.items()}
        self._success_times = {k: [t for t, _ in v] for k, v in self._success.items()}

    def previous_table_alert(self, item: TriageItem) -> TriageItem | None:
        """Alerta de la tabla del playbook más reciente del mismo endpoint en las 24 h previas."""
        endpoint = _endpoint_key(item.alert)
        moment = item.alert.timestamp
        if endpoint is None or moment is None or endpoint not in self._table:
            return None
        times = self._table_times[endpoint]
        upper = bisect_left(times, moment)  # estrictamente anteriores
        lower = bisect_left(times, moment - RECURRENCE_WINDOW)
        return self._table[endpoint][upper - 1][1] if upper > lower else None

    def later_ssh_success(self, item: TriageItem) -> TriageItem | None:
        """Primer acceso correcto (``5715``/``40112``) desde la misma IP, posterior a la alerta."""
        endpoint = _endpoint_key(item.alert)
        moment = item.alert.timestamp
        source_ip = _source_ip(item.alert)
        key = (endpoint or "", source_ip)
        if endpoint is None or moment is None or not source_ip or key not in self._success:
            return None
        position = bisect_left(self._success_times[key], moment)
        entries = self._success[key]
        return entries[position][1] if position < len(entries) else None


def _by_time(entry: tuple[datetime, TriageItem]) -> datetime:
    return entry[0]


def compute_priority(
    item: TriageItem, batch: BatchContext | Sequence[TriageItem]
) -> PriorityDecision:
    """Calcula la prioridad con pasos explícitos y reproducibles.

    1. **Base:** la tabla de la sección 0 del playbook si la regla figura en ella; si
       no, la escala por ``rule.level``.
    2. **Recurrencia (+1):** otra alerta de la tabla del playbook en el mismo endpoint
       durante las 24 h previas (regla literal del playbook; incluye la misma regla).
    3. **CTI (+1):** reputación maliciosa en AbuseIPDB o VirusTotal.
    4. **SSH (P1):** en un escenario de fuerza bruta SSH, un acceso correcto posterior
       (``5715`` o ``40112``) desde la misma IP presente en el mismo lote.

    ``batch`` es el lote (o su :class:`BatchContext` ya construido). No se automatiza el
    criterio "usuario afectado es administrador" del playbook.
    """
    context = batch if isinstance(batch, BatchContext) else BatchContext(batch)
    alert = item.alert
    steps: list[str] = []
    if alert.rule_id in TABLE_PRIORITY:
        code = TABLE_PRIORITY[alert.rule_id]
        steps.append(
            f"Base {code}: tabla de prioridad inicial del playbook (sección 0) para la "
            f"regla {alert.rule_id}."
        )
    else:
        code = level_priority(alert.level)
        steps.append(
            f"Base {code}: escala por rule.level {alert.level} (14 P1, 12-13 P2, 10-11 P3, "
            "menos P4); la regla no figura en la tabla del playbook."
        )

    previous = context.previous_table_alert(item) if item.match is not None else None
    if previous is not None:
        code = _raise_priority(code)
        steps.append(
            f"+1 → {code}: otra alerta de la tabla del playbook (regla {previous.alert.rule_id}, "
            f"{previous.alert.timestamp_text}) en el mismo endpoint durante las 24 h previas."
        )

    malicious = [
        r
        for r in item.cti_results
        if r.verdict == VERDICT_MALICIOUS and r.status in {STATUS_OK, STATUS_CACHED}
    ]
    if malicious:
        first = malicious[0]
        code = _raise_priority(code)
        steps.append(
            f"+1 → {code}: reputación maliciosa en {first.provider} para {first.indicator} "
            f"(puntuación {first.score})."
        )

    if item.match is not None and item.match.scenario.key == "ssh_bruteforce":
        success = context.later_ssh_success(item)
        if success is not None:
            code = "P1"
            steps.append(
                f"→ P1: acceso correcto posterior (regla {success.alert.rule_id}) desde la misma "
                "IP en este lote (playbook 3.5, paso 1)."
            )
    return PriorityDecision(code, steps)


# ------------------------------------------------------------------------ construcción


def build_ticket(index: int, item: TriageItem, decision: PriorityDecision) -> Ticket:
    """Convierte un :class:`TriageItem` en un :class:`Ticket` serializable."""
    alert = item.alert
    scenario: dict[str, Any] | None = None
    if item.match is not None:
        exception = item.match.exception
        scenario = {
            "section": item.match.scenario.section,
            "title": item.match.scenario.title,
            "technique": item.match.scenario.technique,
            "matched_by": item.match.matched_by,
            "analysis": item.match.scenario.analysis,
            "response": item.match.scenario.response,
            "exception": (
                {
                    "rule_id": exception.rule_id,
                    "parent_rule": exception.parent_rule,
                    "profile": exception.profile,
                }
                if exception is not None
                else None
            ),
        }
    description = truncate(normalize_text(alert.description), MAX_DESCRIPTION_CHARS)[0]
    return Ticket(
        index=index,
        alert_id=truncate(alert.alert_id, MAX_IDENTIFIER_CHARS)[0],
        timestamp=truncate(alert.timestamp_text, MAX_IDENTIFIER_CHARS)[0],
        rule_id=truncate(alert.rule_id, MAX_IDENTIFIER_CHARS)[0],
        rule_level=alert.level,
        rule_description=description,
        rule_origin=rule_origin(alert.rule_id),
        mitre_ids=[truncate(mitre_id, MAX_IDENTIFIER_CHARS)[0] for mitre_id in alert.mitre_ids],
        agent_id=truncate(alert.agent_id, MAX_IDENTIFIER_CHARS)[0],
        agent_name=truncate(normalize_text(alert.agent_name), MAX_IDENTIFIER_CHARS)[0],
        scenario=scenario,
        priority=decision.code,
        priority_label=PRIORITY_LABELS[decision.code],
        priority_steps=decision.steps,
        key_fields=[{"field": name, "value": value} for name, value in item.key_fields],
        findings=[finding.to_dict() for finding in item.findings],
        iocs=item.iocs.to_dict(),
        cti_results=[result.to_dict() for result in item.cti_results],
        processing_seconds=0.0,
    )


def build_report(
    items: Sequence[TriageItem],
    stats: IngestionStats,
    *,
    input_name: str,
    min_level: int,
    cti_summary: CTISummary,
    ingestion_seconds: float,
    batch_started: float,
    notes: Sequence[str] = (),
    processing_errors: int = 0,
) -> TriageReport:
    """Calcula prioridades, arma los tickets y resume los tiempos reales medidos.

    ``processing_errors`` cuenta las alertas aceptadas que no se pudieron procesar y, por
    tanto, no tienen ticket.
    """
    tickets: list[Ticket] = []
    context = BatchContext(items)
    for index, item in enumerate(items, start=1):
        started = time.perf_counter()
        ticket = build_ticket(index, item, compute_priority(item, context))
        ticket.processing_seconds = round(item.seconds + (time.perf_counter() - started), 6)
        tickets.append(ticket)

    times = [ticket.processing_seconds for ticket in tickets]
    timing = TimingSummary(
        ingestion_seconds=round(ingestion_seconds, 6),
        per_alert_mean_seconds=round(statistics.fmean(times), 6) if times else 0.0,
        per_alert_median_seconds=round(statistics.median(times), 6) if times else 0.0,
        per_alert_max_seconds=round(max(times), 6) if times else 0.0,
        triage_total_seconds=round(sum(times), 6),
        batch_total_seconds=round(time.perf_counter() - batch_started, 6),
    )
    cti = cti_summary.to_dict()
    discarded = [ip["address"] for t in tickets for ip in t.iocs["non_public_ips"]]
    cti["non_public_ips_discarded"] = len(set(discarded))
    cti["non_public_ip_occurrences"] = len(discarded)
    return TriageReport(
        schema_version=SCHEMA_VERSION,
        tool_version=__version__,
        generated_at_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        input_name=input_name,
        min_level=min_level,
        stats={**stats.to_dict(), "processing_errors": processing_errors},
        timing=timing,
        cti=cti,
        notes=[sanitize_text(note).strip() for note in notes if note.strip()],
        tickets=tickets,
    )


# --------------------------------------------------------------------------- Markdown


def md_code(value: object) -> str:
    """Fragmento de código en línea a prueba de acentos graves y saltos de línea."""
    text = " ".join(sanitize_text(str(value)).split())
    if not text:
        return "—"
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def escape_outside_code(text: str) -> str:
    """Escapa HTML (``<``, ``>``, ``&``) salvo dentro de fragmentos de código en línea.

    Dentro de un fragmento de código Markdown las entidades no se interpretan, así que
    escaparlas allí mostraría ``&gt;`` literal en lugar de ``>``.
    """
    parts: list[str] = []
    position = 0
    for span in re.finditer(r"(`+)(.+?)\1", text):
        parts.append(html_escape(text[position : span.start()], quote=False))
        parts.append(span.group(0))
        position = span.end()
    parts.append(html_escape(text[position:], quote=False))
    return "".join(parts)


def md_cell(value: object) -> str:
    """Celda de tabla: código en línea con ``|`` escapado."""
    return md_code(value).replace("|", "\\|")


def md_fence(text: str, language: str = "text") -> list[str]:
    """Bloque cercado con un delimitador más largo que cualquier racha de acentos graves."""
    clean = sanitize_text(text).replace("\r\n", "\n").replace("\r", "\n")
    longest = max((len(run) for run in re.findall(r"`+", clean)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}{language}", *clean.split("\n"), fence]


def _seconds(value: float) -> str:
    return f"{value:.6f}"


def _join_codes(values: Sequence[str]) -> str:
    return ", ".join(md_code(value) for value in values) if values else "ninguno"


def _cti_detail(result: dict[str, Any]) -> str:
    if result.get("detail"):
        return md_cell(result["detail"])
    summary = result.get("summary") or {}
    provider = result.get("provider")
    if provider == "AbuseIPDB":
        parts = [
            f"puntuación {summary.get('abuse_confidence_score')}/100",
            f"{summary.get('total_reports')} reportes",
            f"país {summary.get('country_code') or 'n/d'}",
            f"ISP {summary.get('isp') or 'n/d'}",
        ]
    else:
        parts = [
            f"{summary.get('malicious')} motores maliciosos",
            f"{summary.get('suspicious')} sospechosos",
            f"{summary.get('undetected')} sin detección",
        ]
        if summary.get("found_in_virustotal") is False:
            parts = ["sin registro en VirusTotal"]
    return md_cell("; ".join(parts))


def _render_cti_section(report: TriageReport) -> list[str]:
    cti = report.cti
    providers = cti["providers"]
    distinct = {p["provider"]: p["stats"]["distinct_indicators"] for p in providers}
    totals = {
        key: sum(p["stats"][key] for p in providers)
        for key in (
            "cache_hits",
            "network_lookups",
            "http_requests",
            "skipped_no_key",
            "skipped_offline",
            "skipped_provider_down",
        )
    }
    lines = [
        "## 2. Enriquecimiento CTI (AbuseIPDB y VirusTotal)",
        "",
        f"**Modo de consulta:** {MODE_TEXT[cti['mode']]}",
        "",
        "| Proveedor | Clave configurada | Indicadores elegibles (distintos / apariciones) "
        "| Desde caché | Consultas externas | Peticiones HTTP | Correctas / fallidas "
        "| Omitidas (sin clave · offline · proveedor caído) | Estado |",
        "| :--- | :---: | :---: | ---: | ---: | ---: | :---: | :---: | :--- |",
    ]
    for provider in providers:
        stats = provider["stats"]
        state = provider["disabled_reason"] or (
            "operativo" if provider["key_configured"] else "sin clave de API"
        )
        lines.append(
            f"| {md_cell(provider['provider'])} | {'sí' if provider['key_configured'] else 'no'} "
            f"| {stats['distinct_indicators']} / {stats['indicators_seen']} "
            f"| {stats['cache_hits']} | {stats['network_lookups']} "
            f"| {stats['http_requests']} | {stats['successes']} / {stats['failures']} "
            f"| {stats['skipped_no_key']} · {stats['skipped_offline']} "
            f"· {stats['skipped_provider_down']} | {md_cell(state)} |"
        )
    lines.append("")

    discarded = (
        f"IPs no públicas descartadas antes de cualquier consulta: "
        f"{cti['non_public_ips_discarded']} distinta(s), {cti['non_public_ip_occurrences']} "
        "aparición(es) en los tickets (RFC 1918, loopback, link-local, multicast, CGNAT o "
        "reservadas)."
    )
    if cti["external_lookups"] == 0:
        lines.append(
            "**No se realizó ninguna consulta CTI externa en esta ejecución.** "
            f"{discarded} Indicadores elegibles: {distinct['AbuseIPDB']} IP(s) pública(s) y "
            f"{distinct['VirusTotal']} SHA-256 distintos; resueltos desde caché: "
            f"{totals['cache_hits']}; omitidos por falta de clave: {totals['skipped_no_key']}; "
            f"por modo offline: {totals['skipped_offline']}; por proveedor deshabilitado: "
            f"{totals['skipped_provider_down']}. No se muestra ninguna reputación que no "
            "haya devuelto un proveedor."
        )
    else:
        lines.append(
            f"Se realizaron **{cti['external_lookups']}** consulta(s) externa(s) "
            f"({totals['http_requests']} petición(es) HTTP, reintentos incluidos); "
            f"{totals['cache_hits']} indicador(es) se resolvieron desde la caché local. "
            f"{discarded}"
        )
    lines.extend(
        [
            "",
            "Veredictos: AbuseIPDB ≥ 75 malicioso y ≥ 25 sospechoso; VirusTotal ≥ 3 motores "
            "maliciosos = malicioso y ≥ 1 malicioso o ≥ 2 sospechosos = sospechoso. «Sin "
            "detecciones relevantes» no equivale a «seguro».",
            "",
        ]
    )
    return lines


def _render_iocs(ticket: Ticket) -> list[str]:
    iocs = ticket.iocs
    non_public = (
        ", ".join(f"{md_code(ip['address'])} ({ip['reason']})" for ip in iocs["non_public_ips"])
        or "ninguno"
    )
    lines = [
        "**Indicadores (IoC)**",
        "",
        f"- IPs públicas (aptas para CTI): {_join_codes(iocs['public_ips'])}",
        f"- IPs no públicas (descartadas; no salen del equipo): {non_public}",
        f"- Dominios (solo listados, no se consultan): {_join_codes(iocs['domains'])}",
        f"- SHA-256: {_join_codes(iocs['sha256_hashes'])}",
        "",
    ]
    for command in iocs["commands"]:
        lines.append(f"**Comando o acción (`{command['field']}`)**")
        lines.append("")
        lines.extend(md_fence(command["text"]))
        if command["truncated"]:
            lines.append("")
            lines.append("_Texto recortado en el informe._")
        if command["indicators"]:
            labels = "; ".join(INDICATOR_LABELS.get(code, code) for code in command["indicators"])
            lines.extend(["", f"Indicadores: {labels}."])
        lines.append("")
    for decoded in iocs["decoded_powershell"]:
        lines.append(
            f"**Decodificación defensiva de `{decoded['flag']}` "
            f"({decoded['encoded_chars']} caracteres Base64, UTF-16LE, solo en memoria)**"
        )
        lines.append("")
        lines.extend(md_fence(decoded["text"], "powershell"))
        if decoded["truncated"]:
            lines.extend(["", "_Texto recortado en el informe._"])
        if decoded["indicators"]:
            labels = "; ".join(INDICATOR_LABELS.get(code, code) for code in decoded["indicators"])
            lines.extend(["", f"Indicadores en el contenido: {labels}."])
        lines.append("")
    return lines


def _render_cti_results(ticket: Ticket) -> list[str]:
    if not ticket.cti_results:
        return [
            "**Enriquecimiento CTI**",
            "",
            "Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo "
            "consultas externas para este ticket.",
            "",
        ]
    lines = [
        "**Enriquecimiento CTI**",
        "",
        "| Proveedor | Indicador | Resultado | Veredicto | Detalle |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for result in ticket.cti_results:
        lines.append(
            f"| {md_cell(result['provider'])} | {md_cell(result['indicator'])} "
            f"| {STATUS_LABELS.get(result['status'], result['status'])} "
            f"| {VERDICT_LABELS.get(result['verdict'], result['verdict'])} "
            f"| {_cti_detail(result)} |"
        )
    lines.append("")
    return lines


def _render_ticket(ticket: Ticket, ref: PlaybookRef) -> list[str]:
    scenario = ticket.scenario
    mitre = md_code(", ".join(ticket.mitre_ids)) if ticket.mitre_ids else "sin técnica"
    lines = [
        f"### Ticket {ticket.index} · {ticket.priority_label} · Regla {md_code(ticket.rule_id)} "
        f"({mitre})",
        "",
        f"- **Alerta:** ID {md_code(ticket.alert_id or 'n/d')} "
        f"· {md_code(ticket.timestamp or 'n/d')}",
        f"- **Endpoint:** {md_code(ticket.agent_name or 'n/d')} "
        f"(agente {md_code(ticket.agent_id or 'n/d')})",
        f"- **Regla:** {md_code(ticket.rule_id)}, nivel {ticket.rule_level}, {ticket.rule_origin}",
        f"- **Descripción de la regla:** {md_code(ticket.rule_description or 'sin descripción')}",
        f"- **MITRE ATT&CK:** {_join_codes(ticket.mitre_ids)}",
    ]
    if scenario is not None:
        how = {
            "regla": "asociado por ID de regla",
            "excepción": "asociado por excepción de calibración",
            "técnica": "asociado por la técnica ATT&CK de una regla nativa de Wazuh",
        }[scenario["matched_by"]]
        lines.append(
            "- **Escenario del playbook:** "
            + ref.link(scenario["section"], f"§{scenario['section']} {scenario['title']}")
            + f"; {how}"
        )
    else:
        lines.append(
            "- **Escenario del playbook:** sin escenario específico; se aplica "
            + ref.link("2", "§2 Detección y análisis (común)")
        )
    lines.extend(
        [
            f"- **Tiempo de triaje medido:** {md_code(_seconds(ticket.processing_seconds) + ' s')}",
            "",
        ]
    )
    if is_exception_rule(ticket.rule_id):
        lines.extend(
            [
                '> Esta regla es una excepción de calibración de la Fase 5 (`level="0"`): '
                "normalmente no genera alertas. Si aparece en el lote, revisa "
                "`tuning/TUNING_LOG.md` y comprueba que el motor de reglas esté cargando "
                "la versión esperada.",
                "",
            ]
        )
        if scenario is not None and scenario["exception"] is not None:
            lines.extend([f"> Perfil cubierto: {scenario['exception']['profile']}.", ""])

    lines.extend(["**Prioridad (cálculo transparente)**", ""])
    lines.extend(f"{n}. {step}" for n, step in enumerate(ticket.priority_steps, start=1))
    lines.extend(["", f"Resultado: **{ticket.priority_label}**.", ""])

    if ticket.key_fields:
        lines.extend(
            [
                "**Campos clave que el playbook manda revisar**",
                "",
                "| Campo | Valor |",
                "| :--- | :--- |",
            ]
        )
        lines.extend(
            f"| {md_cell(item['field'])} | {md_cell(item['value'])} |" for item in ticket.key_fields
        )
        lines.append("")

    if ticket.findings:
        lines.extend(["**Señales automáticas (verifícalas; no cierran la alerta)**", ""])
        for finding in ticket.findings:
            label = SEVERITY_LABELS.get(finding["severity"], finding["severity"].upper())
            lines.append(f"- **[{label}]** {finding['text']} _(playbook {finding['reference']})_")
        lines.append("")

    lines.extend(_render_iocs(ticket))
    lines.extend(_render_cti_results(ticket))

    section = scenario["section"] if scenario else "2"
    analysis = scenario["analysis"] if scenario else GENERIC_ANALYSIS
    response = scenario["response"] if scenario else GENERIC_RESPONSE
    lines.extend(
        [
            "**Procedimiento de respuesta (NIST SP 800-61)**",
            "",
            f"- **Preparación** ({ref.link('1')}): {COMMON_PREPARATION}",
            f"- **Detección y análisis, L1** ({ref.link(section)}): {analysis}",
            "- **Contención, erradicación y recuperación, L2/IR** "
            f"({ref.link(section)}): {response}",
            f"- **Actividad post-incidente** ({ref.link('4')}): {COMMON_POST_INCIDENT}",
            "",
            "---",
            "",
        ]
    )
    return lines


def render_markdown(report: TriageReport, ref: PlaybookRef) -> str:
    """Genera el informe en Markdown (UTF-8, saltos de línea LF) listo para un ticket SOC."""
    stats = report.stats
    timing = report.timing
    lines = [
        "# Informe de triaje automatizado de alertas Wazuh",
        "",
        "**Autor:** Isaac Sánchez Samaniego  ",
        "**Proyecto:** `soc-detection-lab-wazuh`  ",
        f"**Generado (UTC):** {md_code(report.generated_at_utc)}  ",
        f"**Motor:** `automation/triage_engine` v{report.tool_version}  ",
        f"**Entrada:** {md_code(report.input_name)}  ",
        f"**Umbral de severidad:** {md_code(f'rule.level >= {report.min_level}')}  ",
        f"**Marco de respuesta:** {ref.file_link} (NIST SP 800-61)",
        "",
    ]
    if report.notes:
        lines.append("> **Notas del operador**")
        for note in report.notes:
            lines.append(f"> - {escape_outside_code(' '.join(note.split()))}")
        lines.append("")
    lines.extend(
        [
            "---",
            "",
            "## 1. Resumen del lote",
            "",
            "| Métrica | Valor |",
            "| :--- | ---: |",
            f"| Registros leídos del origen | {stats['total_records']} |",
            "| JSON malformado (omitidos sin interrumpir el proceso) "
            f"| {stats['malformed_records']} |",
            "| Alertas incompletas, sin `rule.id` o `rule.level` válidos (omitidas) "
            f"| {stats['incomplete_records']} |",
            f"| Alertas por debajo del umbral (`rule.level < {report.min_level}`) "
            f"| {stats['below_threshold_records']} |",
            "| Alertas que no se pudieron procesar (omitidas; véase el registro) "
            f"| {stats['processing_errors']} |",
            f"| **Alertas triadas (tickets)** | **{len(report.tickets)}** |",
            "",
            "**Tiempos reales medidos** (`time.perf_counter`, segundos):",
            "",
            "| Medida | Segundos |",
            "| :--- | ---: |",
            f"| Lectura y filtrado del origen | {_seconds(timing.ingestion_seconds)} |",
            f"| **Triaje por alerta, media** | **{_seconds(timing.per_alert_mean_seconds)}** |",
            f"| Triaje por alerta, mediana | {_seconds(timing.per_alert_median_seconds)} |",
            f"| Triaje por alerta, máximo | {_seconds(timing.per_alert_max_seconds)} |",
            f"| Triaje de todas las alertas (suma) | {_seconds(timing.triage_total_seconds)} |",
            "| Lote completo (lectura, triaje y tickets; sin escribir archivos) "
            f"| {_seconds(timing.batch_total_seconds)} |",
            "",
            "El tiempo por alerta cubre la extracción de IoCs, el enriquecimiento CTI (incluida "
            "la espera de red si hay consultas), las señales del playbook, la prioridad y la "
            "construcción del ticket. No incluye la lectura del origen ni la escritura del "
            "informe.",
            "",
        ]
    )
    lines.extend(_render_cti_section(report))

    if not report.tickets:
        lines.extend(
            [
                "> No hay alertas con severidad igual o superior al umbral en el origen.",
                "",
            ]
        )
        lines.extend(_render_methodology(3))
        return "\n".join(lines).rstrip() + "\n"

    lines.extend(
        [
            "## 3. Tickets generados",
            "",
            "| # | Prioridad | Regla (nivel) | MITRE ATT&CK | Endpoint | Playbook "
            "| IoC externos (IP · SHA-256 · dominios) | Tiempo (s) |",
            "| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: |",
        ]
    )
    for ticket in report.tickets:
        section = f"§{ticket.scenario['section']}" if ticket.scenario else "§2"
        iocs = ticket.iocs
        lines.append(
            f"| {ticket.index} | **{ticket.priority_label}** "
            f"| {md_cell(ticket.rule_id)} (L{ticket.rule_level}) "
            f"| {md_cell(', '.join(ticket.mitre_ids) or '—')} "
            f"| {md_cell(ticket.agent_name or '—')} | {section} "
            f"| {len(iocs['public_ips'])} · {len(iocs['sha256_hashes'])} · {len(iocs['domains'])} "
            f"| {_seconds(ticket.processing_seconds)} |"
        )
    lines.extend(["", "---", "", "## 4. Detalle por ticket", ""])
    for ticket in report.tickets:
        lines.extend(_render_ticket(ticket, ref))
    lines.extend(_render_methodology(5))
    return "\n".join(lines).rstrip() + "\n"


def _render_methodology(number: int) -> list[str]:
    return [
        f"## {number}. Metodología y límites",
        "",
        "- **Prioridad.** Base: tabla del playbook (sección 0) o escala por `rule.level` "
        "(14 P1, 12-13 P2, 10-11 P3, menos P4). Después: +1 si hay otra alerta de la tabla del "
        "playbook en el mismo endpoint en las 24 h previas (incluida la misma regla), +1 por "
        "reputación maliciosa en CTI y P1 si el lote contiene un acceso correcto posterior "
        "(`5715` o `40112`) desde la misma IP de un ataque SSH. No se evalúa si el usuario "
        "afectado es administrador.",
        "- **Privacidad.** Solo las IPs públicas y los SHA-256 pueden salir hacia un proveedor; "
        "las IPs privadas RFC 1918, loopback, link-local, multicast, CGNAT y reservadas se "
        "descartan antes de cualquier petición. Los dominios y las líneas de comando no se "
        "envían a nadie.",
        "- **Decodificación.** El contenido de `-EncodedCommand` se convierte en memoria "
        "(Base64, UTF-16LE) y nunca se ejecuta.",
        "- **Señales.** Son coincidencias de patrón derivadas de los pasos del playbook: el "
        "analista L1 las verifica y decide; ninguna cierra una alerta.",
        "- **Límites.** Las IPs de texto libre se buscan solo en IPv4; la correlación de acceso "
        "correcto SSH solo ve las alertas del lote (el umbral puede haber descartado `5715`); "
        "los tiempos corresponden a una ejecución y varían con el equipo.",
        "- **Lectura de Wazuh.** Las barras invertidas duplicadas que producen los "
        "decodificadores de Wazuh se normalizan para facilitar la lectura.",
        "",
    ]


# ------------------------------------------------------------------------- escritura


def render_json(report: TriageReport) -> str:
    """Serializa el informe a JSON (UTF-8, sangría de 2 espacios)."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def save_reports(
    report: TriageReport,
    ref: PlaybookRef,
    output_dir: Path,
    name: str = "triage_report",
) -> tuple[Path, Path]:
    """Escribe ``<name>.md`` y ``<name>.json`` en UTF-8 sin BOM y con saltos LF."""
    output_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = output_dir / f"{name}.md"
    json_path = output_dir / f"{name}.json"
    markdown_path.write_text(render_markdown(report, ref), encoding="utf-8", newline="\n")
    json_path.write_text(render_json(report), encoding="utf-8", newline="\n")
    return markdown_path, json_path
