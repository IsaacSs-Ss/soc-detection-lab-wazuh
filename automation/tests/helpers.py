"""Utilidades compartidas por las pruebas: de un diccionario a un ``Alert`` y un ``TriageItem``."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from automation.triage_engine.cti_client import CTIResult
from automation.triage_engine.ingestion import Alert, load_alerts
from automation.triage_engine.ioc_extractor import extract_iocs
from automation.triage_engine.playbook import analyze_alert, collect_key_fields, resolve_scenario
from automation.triage_engine.reporter import TriageItem


def as_alert(raw: dict[str, Any], tmp_path: Path | None = None) -> Alert:
    """Pasa una alerta por la ingesta real para obtener un ``Alert`` validado."""
    with tempfile.TemporaryDirectory() as scratch:
        directory = tmp_path if tmp_path is not None else Path(scratch)
        path = directory / "one_alert.jsonl"
        path.write_text(json.dumps(raw) + "\n", encoding="utf-8")
        alerts, _ = load_alerts(path, min_level=0)
    return alerts[0]


def make_item(
    raw: dict[str, Any],
    cti_results: Sequence[CTIResult] = (),
    seconds: float = 0.001,
) -> TriageItem:
    """Análisis completo de una alerta sin tocar CTI (los resultados se inyectan)."""
    alert = as_alert(raw)
    match = resolve_scenario(alert.rule_id, alert.mitre_ids)
    iocs = extract_iocs(alert.raw)
    return TriageItem(
        alert=alert,
        iocs=iocs,
        cti_results=list(cti_results),
        match=match,
        findings=analyze_alert(alert, match, iocs),
        key_fields=collect_key_fields(alert.raw, match),
        seconds=seconds,
    )


def cti_result(
    verdict: str,
    *,
    provider: str = "AbuseIPDB",
    indicator: str = "185.220.101.42",
    status: str = "ok",
    score: int | None = 90,
) -> CTIResult:
    """Resultado CTI sintético (no procede de ningún proveedor real)."""
    return CTIResult(
        provider=provider,
        indicator=indicator,
        indicator_type="ip",
        status=status,
        verdict=verdict,
        score=score,
        summary={"abuse_confidence_score": score, "total_reports": 3, "country_code": "NL"},
        queried_at="2026-12-01T00:00:00Z",
    )
