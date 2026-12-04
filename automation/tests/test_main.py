"""Pruebas de ``main.py``: CLI, orquestación de extremo a extremo y manejo de errores."""

from __future__ import annotations

import io
import json
import logging
import os
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests

from automation.tests.alert_factory import (
    PUBLIC_IP,
    SHA256_A,
    lsass_alert,
    make_alert,
    powershell_alert,
    registry_alert,
    ssh_alert,
)
from automation.triage_engine import main as cli_module
from automation.triage_engine.cti_client import (
    AbuseIPDBClient,
    CTICache,
    CTIEnricher,
    RateLimiter,
    VirusTotalClient,
)
from automation.triage_engine.ingestion import load_alerts
from automation.triage_engine.main import (
    build_parser,
    load_environment,
    main,
    run_triage,
    sort_chronologically,
    triage_alert,
)


def write_alerts(path: Path, alerts: list[Any]) -> Path:
    path.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def lab_alerts(tmp_path: Path) -> Path:
    """Lote parecido al del laboratorio: dos ataques, un ruido bajo el umbral y una línea rota."""
    path = tmp_path / "lote.jsonl"
    lines: list[Any] = [
        make_alert("5710", 5, timestamp="2026-12-03T05:19:57.000+0000"),
        "{esto no es json",
        ssh_alert(timestamp="2026-12-03T05:20:07.471+0000"),
        lsass_alert(timestamp="2026-12-01T10:00:00.000+0000"),
        registry_alert(timestamp="2026-12-01T18:19:27.905+0000"),
    ]
    path.write_text(
        "\n".join(line if isinstance(line, str) else json.dumps(line) for line in lines) + "\n",
        encoding="utf-8",
    )
    return path


def mocked_enricher(tmp_path: Path, *outcomes: Any, offline: bool = False) -> CTIEnricher:
    session = MagicMock(spec=requests.Session)
    session.get.side_effect = list(outcomes)
    return CTIEnricher(
        cache=CTICache(tmp_path / "cache.sqlite3"),
        abuseipdb=AbuseIPDBClient(
            api_key="test-abuse-key", rate_limiter=RateLimiter(0.0), session=session
        ),
        virustotal=VirusTotalClient(
            api_key="test-vt-key", rate_limiter=RateLimiter(0.0), session=session
        ),
        offline=offline,
    )


def http_ok(body: dict[str, Any]) -> MagicMock:
    mocked = MagicMock(spec=requests.Response)
    mocked.status_code = 200
    mocked.headers = {}
    mocked.json.return_value = body
    return mocked


# ------------------------------------------------------------------------ argumentos


def test_parser_exposes_the_documented_options() -> None:
    args = build_parser().parse_args(
        ["--input", "a.json", "--min-level", "12", "--output-dir", "salida", "--offline"]
    )
    assert (args.input, args.min_level, args.output_dir, args.offline) == (
        "a.json",
        12,
        "salida",
        True,
    )
    defaults = build_parser().parse_args(["--input", "-"])
    assert (defaults.min_level, defaults.output_dir, defaults.offline) == (
        None,
        "automation/output",
        False,
    )
    assert defaults.report_name == "triage_report"
    assert defaults.note == []


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--input", "a.json", "--min-level", "-1"],
        ["--input", "a.json", "--min-level", "alto"],
        ["--input", "a.json", "--report-name", "../fuera"],
        ["--input", "a.json", "--report-name", "con espacios"],
        ["--input", "a.json", "--report-name", "informe.md/"],
        ["--input", "a.json", "--no-existe"],
    ],
)
def test_invalid_arguments_exit_with_usage_error(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(argv)
    assert excinfo.value.code == 2


def test_version_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as version:
        build_parser().parse_args(["--version"])
    assert version.value.code == 0
    assert "1.0.0" in capsys.readouterr().out

    with pytest.raises(SystemExit):
        build_parser().parse_args(["--help"])
    help_text = capsys.readouterr().out
    for option in ("--input", "--min-level", "--output-dir", "--offline"):
        assert option in help_text


# --------------------------------------------------------------------- extremo a extremo


def test_cli_end_to_end_offline_writes_markdown_and_json(
    lab_alerts: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "salida"

    code = main(
        ["--input", str(lab_alerts), "--min-level", "10", "--output-dir", str(out), "--offline"]
    )

    assert code == 0
    markdown = (out / "triage_report.md").read_bytes()
    data = json.loads((out / "triage_report.json").read_text(encoding="utf-8"))
    assert not markdown.startswith(b"\xef\xbb\xbf")
    assert b"\r" not in markdown
    assert data["stats"] == {
        "total_records": 5,
        "malformed_records": 1,
        "incomplete_records": 0,
        "below_threshold_records": 1,
        "accepted_alerts": 3,
        "processing_errors": 0,
    }
    assert [t["rule_id"] for t in data["tickets"]] == ["100002", "100003", "100005"]  # cronológico
    assert data["cti"]["mode"] == "offline"
    assert data["cti"]["external_lookups"] == 0
    assert data["input_name"] == "lote.jsonl"
    stdout = capsys.readouterr().out
    assert "[OK] Triaje completado: 3 ticket(s) a partir de 3 alerta(s)" in stdout
    assert "Tiempo real por alerta: media" in stdout
    assert "modo offline" in stdout


def test_minimum_level_option_and_environment_default(
    lab_alerts: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "niveles"

    main(["--input", str(lab_alerts), "--output-dir", str(out), "--offline", "--min-level", "14"])
    only_critical = json.loads((out / "triage_report.json").read_text(encoding="utf-8"))
    assert [t["rule_id"] for t in only_critical["tickets"]] == ["100002"]

    monkeypatch.setenv("TRIAGE_MIN_ALERT_LEVEL", "5")
    main(["--input", str(lab_alerts), "--output-dir", str(out), "--offline"])
    from_env = json.loads((out / "triage_report.json").read_text(encoding="utf-8"))
    assert from_env["min_level"] == 5
    assert from_env["stats"]["accepted_alerts"] == 4


def test_report_name_and_notes(lab_alerts: Path, tmp_path: Path) -> None:
    out = tmp_path / "nombrado"
    main(
        [
            *("--input", str(lab_alerts), "--output-dir", str(out), "--offline"),
            *("--report-name", "sample_triage_report"),
            *("--note", "Entrada de prueba", "--note", "Otra"),
        ]
    )

    markdown = (out / "sample_triage_report.md").read_text(encoding="utf-8")
    assert (out / "sample_triage_report.json").is_file()
    assert "> - Entrada de prueba" in markdown
    assert "> - Otra" in markdown


def test_main_never_loads_a_dotenv_file(
    lab_alerts: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text("ABUSEIPDB_API_KEY=no-debe-cargarse\n", encoding="utf-8")
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)

    assert main(["--input", str(lab_alerts), "--output-dir", str(tmp_path / "o"), "--offline"]) == 0
    assert "ABUSEIPDB_API_KEY" not in os.environ


def test_runs_without_keys_in_degraded_mode_and_says_so(lab_alerts: Path, tmp_path: Path) -> None:
    out = tmp_path / "degradado"
    alerts = write_alerts(
        tmp_path / "con_hash.jsonl", [powershell_alert("powershell -c 1", sha256=SHA256_A)]
    )

    assert main(["--input", str(alerts), "--output-dir", str(out)]) == 0

    data = json.loads((out / "triage_report.json").read_text(encoding="utf-8"))
    assert data["cti"]["mode"] == "degraded"
    assert data["cti"]["external_lookups"] == 0
    assert data["tickets"][0]["cti_results"][0]["status"] == "skipped_no_key"
    markdown = (out / "triage_report.md").read_text(encoding="utf-8")
    assert "No se realizó ninguna consulta CTI externa" in markdown
    assert not list(tmp_path.rglob("*.sqlite3"))  # sin indicadores consultables no se crea caché


def test_online_run_with_mocked_apis_then_cache_hits_on_the_second_run(tmp_path: Path) -> None:
    alerts = write_alerts(
        tmp_path / "publica.jsonl",
        [
            ssh_alert(srcip=PUBLIC_IP, timestamp="2026-12-03T05:20:07.000+0000"),
            powershell_alert(
                "powershell -c 1", sha256=SHA256_A, timestamp="2026-12-03T06:00:00.000+0000"
            ),
        ],
    )
    abuse = http_ok({"data": {"abuseConfidenceScore": 96, "totalReports": 12, "countryCode": "NL"}})
    vt = http_ok(
        {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}}}
    )

    first = run_triage(
        alerts,
        output_dir=tmp_path / "uno",
        enricher=mocked_enricher(tmp_path, abuse, vt),
    )
    second = run_triage(
        alerts,
        output_dir=tmp_path / "dos",
        enricher=mocked_enricher(tmp_path),  # sin respuestas: cualquier petición fallaría
    )

    assert first.report.cti["external_lookups"] == 2
    assert [t.priority for t in first.report.tickets] == ["P2", "P2"]  # SSH P3 + CTI maliciosa
    ssh_results = first.report.tickets[0].cti_results
    assert (ssh_results[0]["verdict"], ssh_results[0]["score"]) == ("malicious", 96)
    assert "reputación maliciosa en AbuseIPDB" in " ".join(first.report.tickets[0].priority_steps)
    assert second.report.cti["external_lookups"] == 0
    assert {r["status"] for t in second.report.tickets for r in t.cti_results} == {"cached"}
    assert "resultado de caché" in second.markdown_path.read_text(encoding="utf-8")


def test_cli_wires_the_enricher_from_options(
    lab_alerts: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    class Recorder(CTIEnricher):
        def __init__(self, cache: CTICache, offline: bool) -> None:
            captured.update(cache_path=cache.db_path, offline=offline)
            super().__init__(cache=cache, offline=offline)

    monkeypatch.setattr(cli_module, "CTIEnricher", Recorder)
    db = tmp_path / "mi_cache.sqlite3"

    main(
        [
            "--input",
            str(lab_alerts),
            "--output-dir",
            str(tmp_path / "o"),
            "--offline",
            "--cache-db",
            str(db),
        ]
    )

    assert captured == {"cache_path": db, "offline": True}


# --------------------------------------------------------------------------- errores


def test_missing_input_returns_error_code_without_writing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    out = tmp_path / "nada"

    with caplog.at_level(logging.ERROR):
        code = main(["--input", str(tmp_path / "no_existe.json"), "--output-dir", str(out)])

    assert code == 1
    assert "no existe" in caplog.text
    assert not out.exists()


def test_output_location_that_cannot_be_written_returns_error_code(
    lab_alerts: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    blocker = tmp_path / "es_un_archivo"
    blocker.write_text("x", encoding="utf-8")

    with caplog.at_level(logging.ERROR):
        code = main(["--input", str(lab_alerts), "--output-dir", str(blocker / "sub"), "--offline"])

    assert code == 1
    assert "No se pudo escribir el informe" in caplog.text


def test_one_unprocessable_alert_does_not_stop_the_batch(
    lab_alerts: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    original = cli_module.extract_iocs

    def flaky(raw: dict[str, Any]) -> Any:
        if raw.get("data", {}).get("srcip"):  # solo la alerta SSH falla
            raise RuntimeError("forma inesperada")
        return original(raw)

    monkeypatch.setattr(cli_module, "extract_iocs", flaky)
    out = tmp_path / "parcial"

    with caplog.at_level(logging.ERROR):
        code = main(["--input", str(lab_alerts), "--output-dir", str(out), "--offline"])

    data = json.loads((out / "triage_report.json").read_text(encoding="utf-8"))
    markdown = (out / "triage_report.md").read_text(encoding="utf-8")
    assert code == 3
    assert [t["rule_id"] for t in data["tickets"]] == ["100002", "100003"]
    assert data["stats"]["accepted_alerts"] == 3
    assert data["stats"]["processing_errors"] == 1
    assert "No se pudo procesar la alerta" in caplog.text
    assert "[AVISO] 1 alerta(s) no se pudieron procesar" in capsys.readouterr().out
    assert "| Alertas que no se pudieron procesar (omitidas; véase el registro) | 1 |" in markdown
    assert "| **Alertas triadas (tickets)** | **2** |" in markdown


def test_empty_input_still_produces_a_report(tmp_path: Path) -> None:
    empty = tmp_path / "vacio.jsonl"
    empty.write_text("", encoding="utf-8")

    result = run_triage(empty, output_dir=tmp_path / "o", offline=True)

    assert result.report.tickets == []
    assert (
        "No hay alertas con severidad igual o superior al umbral"
        in result.markdown_path.read_text(encoding="utf-8")
    )


def test_standard_input_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps(registry_alert()) + "\n"
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(payload.encode("utf-8"))))

    result = run_triage("-", output_dir=tmp_path / "stdin", offline=True)

    assert result.report.input_name == "entrada estándar"
    assert [t.rule_id for t in result.report.tickets] == ["100003"]


# ------------------------------------------------------------------ piezas del pipeline


def test_alerts_are_sorted_chronologically_with_undated_ones_last(tmp_path: Path) -> None:
    undated = lsass_alert()
    undated.pop("timestamp")
    path = write_alerts(
        tmp_path / "orden.jsonl",
        [
            registry_alert(timestamp="2026-12-02T00:00:00.000+0000"),
            undated,
            lsass_alert(timestamp="2026-12-01T00:00:00.000+0000"),
            ssh_alert(timestamp="2026-12-01T00:00:00.000+0000"),
        ],
    )
    alerts, _ = load_alerts(path, min_level=0)

    ordered = sort_chronologically(alerts)

    assert [a.rule_id for a in ordered] == ["100002", "100005", "100003", "100002"]  # estable
    assert ordered[-1].timestamp is None


def test_triage_alert_measures_real_time_and_enriches_public_indicators(tmp_path: Path) -> None:
    path = write_alerts(
        tmp_path / "una.jsonl",
        [powershell_alert(f"powershell -c 1 http://{PUBLIC_IP}/a", sha256=SHA256_A)],
    )
    (alert,) = load_alerts(path, min_level=0)[0]
    abuse = http_ok({"data": {"abuseConfidenceScore": 10}})
    vt = http_ok({"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}})

    item = triage_alert(alert, mocked_enricher(tmp_path, abuse, vt))

    assert item.seconds > 0
    assert [r.provider for r in item.cti_results] == ["AbuseIPDB", "VirusTotal"]
    assert item.match is not None
    assert item.match.scenario.key == "powershell"
    assert item.key_fields
    assert item.iocs.public_ips == [PUBLIC_IP]


def test_every_ticket_reports_a_positive_measured_time(lab_alerts: Path, tmp_path: Path) -> None:
    result = run_triage(lab_alerts, output_dir=tmp_path / "t", offline=True)

    times = [t.processing_seconds for t in result.report.tickets]
    assert times
    assert all(t > 0 for t in times)
    assert result.report.timing.batch_total_seconds >= max(times)


def test_report_links_to_the_playbook_when_written_inside_the_repository(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "playbooks").mkdir(parents=True)
    (root / "playbooks" / "incident_response_playbook.md").write_text(
        "## 2. Propio\n", encoding="utf-8"
    )
    alerts = write_alerts(tmp_path / "a.jsonl", [registry_alert()])

    result = run_triage(alerts, output_dir=root / "docs" / "evidence", offline=True, repo_root=root)

    markdown = result.markdown_path.read_text(encoding="utf-8")
    assert "](../../playbooks/incident_response_playbook.md#33-" in markdown
    assert str(tmp_path) not in markdown


# ------------------------------------------------------------------------- .env y entradas


def test_load_environment_prefers_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Path, bool]] = []
    monkeypatch.setattr(
        cli_module, "load_dotenv", lambda path, override: calls.append((Path(path), override))
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text("A=1\n", encoding="utf-8")
    (tmp_path / ".env").write_text("B=2\n", encoding="utf-8")

    assert load_environment(repo) is True
    assert calls == [(tmp_path / ".env", False)]  # el entorno ya definido no se sobrescribe


def test_load_environment_falls_back_to_the_repository_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Path] = []
    monkeypatch.setattr(cli_module, "load_dotenv", lambda path, override: calls.append(Path(path)))
    repo = tmp_path / "repo"
    repo.mkdir()

    assert load_environment(repo) is False
    (repo / ".env").write_text("A=1\n", encoding="utf-8")
    assert load_environment(repo) is True
    assert calls == [repo / ".env"]


def test_cli_loads_the_environment_before_running_main(monkeypatch: pytest.MonkeyPatch) -> None:
    order: list[str] = []
    monkeypatch.setattr(cli_module, "load_environment", lambda: order.append("env") or True)
    monkeypatch.setattr(cli_module, "main", lambda: order.append("main") or 7)

    assert cli_module.cli() == 7
    assert order == ["env", "main"]


def test_cli_makes_the_console_tolerant_to_unencodable_characters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reconfigure = MagicMock()
    fake_stream = SimpleNamespace(reconfigure=reconfigure)
    monkeypatch.setattr(sys, "stdout", fake_stream)
    monkeypatch.setattr(sys, "stderr", fake_stream)
    monkeypatch.setattr(cli_module, "load_environment", lambda: False)
    monkeypatch.setattr(cli_module, "main", lambda: 0)

    assert cli_module.cli() == 0
    assert reconfigure.call_count == 2
    reconfigure.assert_called_with(errors="replace")


def test_python_dash_m_entry_point(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["triage_engine", "--help"])

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("automation.triage_engine", run_name="__main__")

    assert excinfo.value.code == 0
    assert "--offline" in capsys.readouterr().out
