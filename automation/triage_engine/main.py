"""Interfaz de línea de comandos del motor de triaje SOC.

Uso, desde la raíz del repositorio::

    python -m automation.triage_engine --input alerts.json --min-level 10 \\
        --output-dir automation/output

``main`` no lee ningún ``.env``: lo hace solo :func:`cli` (punto de entrada de
``python -m``). Así las pruebas que llaman a ``main`` jamás cargan las claves reales
del equipo del desarrollador.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from dotenv import load_dotenv

from . import __version__
from .cti_client import CTICache, CTIEnricher
from .ingestion import STDIN_SOURCE, Alert, IngestionError, get_min_level_from_env, load_alerts
from .ioc_extractor import extract_iocs
from .playbook import (
    analyze_alert,
    build_playbook_ref,
    collect_key_fields,
    default_repo_root,
    resolve_scenario,
)
from .reporter import TriageItem, TriageReport, build_report, save_reports

logger = logging.getLogger(__name__)

DEFAULT_OUTPUT_DIR = "automation/output"
DEFAULT_REPORT_NAME = "triage_report"
EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_PARTIAL = 3  # informe generado, pero alguna alerta no se pudo procesar
_REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_EARLIEST = datetime.min.replace(tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class RunResult:
    """Informe generado y rutas de los archivos escritos."""

    report: TriageReport
    markdown_path: Path
    json_path: Path


def triage_alert(alert: Alert, enricher: CTIEnricher) -> TriageItem:
    """Analiza una alerta (IoCs, CTI, escenario del playbook y señales) y mide su tiempo."""
    started = time.perf_counter()
    iocs = extract_iocs(alert.raw)
    cti_results = [enricher.enrich_ip(ip) for ip in iocs.public_ips]
    cti_results.extend(enricher.enrich_sha256(digest) for digest in iocs.sha256_hashes)
    match = resolve_scenario(alert.rule_id, alert.mitre_ids)
    return TriageItem(
        alert=alert,
        iocs=iocs,
        cti_results=cti_results,
        match=match,
        findings=analyze_alert(alert, match, iocs),
        key_fields=collect_key_fields(alert.raw, match),
        seconds=time.perf_counter() - started,
    )


def sort_chronologically(alerts: Sequence[Alert]) -> list[Alert]:
    """Ordena por marca de tiempo; las alertas sin fecha van al final, en su orden original."""
    return sorted(alerts, key=lambda alert: (alert.timestamp is None, alert.timestamp or _EARLIEST))


def _input_label(input_path: str | Path) -> str:
    """Nombre mostrado en el informe: solo el nombre del archivo, nunca la ruta completa."""
    if str(input_path) == STDIN_SOURCE:
        return "entrada estándar"
    return Path(input_path).name


def run_triage(
    input_path: str | Path,
    *,
    min_level: int | None = None,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
    report_name: str = DEFAULT_REPORT_NAME,
    offline: bool = False,
    cache_db: str | Path | None = None,
    notes: Sequence[str] = (),
    enricher: CTIEnricher | None = None,
    repo_root: Path | None = None,
) -> RunResult:
    """Ejecuta el triaje de extremo a extremo y escribe los informes Markdown y JSON.

    Si se pasa ``enricher``, sus propios ``offline`` y caché prevalecen sobre
    ``offline`` y ``cache_db``.
    """
    batch_started = time.perf_counter()
    threshold = get_min_level_from_env() if min_level is None else max(0, int(min_level))

    read_started = time.perf_counter()
    alerts, stats = load_alerts(input_path, threshold)
    ingestion_seconds = time.perf_counter() - read_started

    active = (
        enricher
        if enricher is not None
        else CTIEnricher(cache=CTICache(db_path=cache_db), offline=offline)
    )
    items: list[TriageItem] = []
    processing_errors = 0
    for alert in sort_chronologically(alerts):
        try:
            items.append(triage_alert(alert, active))
        except Exception:
            # Una alerta con una forma inesperada no debe detener el triaje del resto del lote.
            processing_errors += 1
            logger.exception(
                "No se pudo procesar la alerta %s (regla %s); se omite.",
                alert.alert_id or alert.source_index,
                alert.rule_id,
            )

    out_dir = Path(output_dir)
    report = build_report(
        items,
        stats,
        input_name=_input_label(input_path),
        min_level=threshold,
        cti_summary=active.summary(),
        ingestion_seconds=ingestion_seconds,
        batch_started=batch_started,
        notes=notes,
        processing_errors=processing_errors,
    )
    markdown_path, json_path = save_reports(
        report, build_playbook_ref(out_dir, repo_root), out_dir, report_name
    )
    return RunResult(report, markdown_path, json_path)


def _non_negative_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"se esperaba un entero, no {raw!r}") from exc
    if value < 0:
        raise argparse.ArgumentTypeError("debe ser mayor o igual que 0")
    return value


def _report_name(raw: str) -> str:
    if not _REPORT_NAME_RE.match(raw):
        raise argparse.ArgumentTypeError(
            "usa solo letras, números, '.', '_' y '-' (sin rutas ni extensión)"
        )
    return raw


def build_parser() -> argparse.ArgumentParser:
    """Define los argumentos de la línea de comandos."""
    parser = argparse.ArgumentParser(
        prog="python -m automation.triage_engine",
        description=(
            "Triaje inicial de alertas Wazuh: extracción de IoCs (descartando IPs no "
            "públicas), enriquecimiento CTI con AbuseIPDB y VirusTotal con caché SQLite, "
            "y un informe Markdown y JSON enlazado al playbook NIST SP 800-61."
        ),
        epilog=(
            "Las claves de API se leen solo del entorno (ABUSEIPDB_API_KEY, "
            "VIRUSTOTAL_API_KEY) o del .env local; sin ellas el motor funciona en modo "
            "degradado y lo declara en el informe."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        metavar="RUTA",
        help="alerts.json, archivo JSONL, arreglo JSON o .gz; '-' lee la entrada estándar",
    )
    parser.add_argument(
        "--min-level",
        type=_non_negative_int,
        default=None,
        metavar="N",
        help="severidad mínima (rule.level); por defecto TRIAGE_MIN_ALERT_LEVEL o 10",
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        metavar="DIR",
        help=f"directorio de salida de los informes (por defecto {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="no realiza ninguna consulta externa; usa solo la caché local",
    )
    parser.add_argument(
        "--report-name",
        type=_report_name,
        default=DEFAULT_REPORT_NAME,
        metavar="NOMBRE",
        help=f"nombre base de los informes (por defecto {DEFAULT_REPORT_NAME})",
    )
    parser.add_argument(
        "--cache-db",
        default=None,
        metavar="RUTA",
        help="base SQLite de la caché CTI (por defecto CTI_CACHE_DB_PATH)",
    )
    parser.add_argument(
        "--note",
        action="append",
        default=[],
        metavar="TEXTO",
        help="nota del operador que se añade al informe (se puede repetir)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="registro detallado")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _say(message: str) -> None:
    sys.stdout.write(message + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada testeable: interpreta ``argv``, ejecuta el triaje y devuelve el código."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    try:
        result = run_triage(
            args.input,
            min_level=args.min_level,
            output_dir=args.output_dir,
            report_name=args.report_name,
            offline=args.offline,
            cache_db=args.cache_db,
            notes=args.note,
        )
    except IngestionError as exc:
        logger.error("%s", exc)
        return EXIT_RUNTIME_ERROR
    except OSError as exc:
        logger.error("No se pudo escribir el informe: %s", exc.strerror or exc)
        return EXIT_RUNTIME_ERROR

    report = result.report
    stats = report.stats
    timing = report.timing
    cti = report.cti
    _say(
        f"[OK] Triaje completado: {len(report.tickets)} ticket(s) a partir de "
        f"{stats['accepted_alerts']} alerta(s) con rule.level >= {report.min_level} "
        f"({stats['total_records']} registro(s) leído(s))."
    )
    if stats["processing_errors"]:
        _say(
            f"[AVISO] {stats['processing_errors']} alerta(s) no se pudieron procesar y se "
            "omitieron del informe; véase el registro."
        )
    _say(
        f"[OK] Tiempo real por alerta: media {timing.per_alert_mean_seconds:.6f} s, mediana "
        f"{timing.per_alert_median_seconds:.6f} s, máximo {timing.per_alert_max_seconds:.6f} s."
    )
    _say(
        f"[OK] CTI: modo {cti['mode']}, {cti['external_lookups']} consulta(s) externa(s), "
        f"{cti['non_public_ips_discarded']} IP(s) no pública(s) descartada(s)."
    )
    _say(f"[OK] Informe Markdown: {result.markdown_path}")
    _say(f"[OK] Informe JSON:     {result.json_path}")
    return EXIT_PARTIAL if stats["processing_errors"] else EXIT_OK


def load_environment(repo_root: Path | None = None) -> bool:
    """Carga el primer ``.env`` que exista (directorio actual o raíz del repositorio).

    No sobrescribe variables ya definidas en el entorno. Devuelve ``True`` si cargó uno.
    """
    for candidate in (Path.cwd() / ".env", (repo_root or default_repo_root()) / ".env"):
        if candidate.is_file():
            load_dotenv(candidate, override=False)
            return True
    return False


def cli() -> int:
    """Entrada de ``python -m automation.triage_engine``: carga ``.env`` y ejecuta ``main``."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    load_environment()
    return main()


if __name__ == "__main__":
    sys.exit(cli())
