"""Pruebas de ``ingestion.py``: lectura resiliente, filtro por severidad y orígenes de datos."""

from __future__ import annotations

import gzip
import io
import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from automation.tests.alert_factory import make_alert
from automation.triage_engine.ingestion import (
    MAX_RECORD_WARNINGS,
    IngestionError,
    IngestionStats,
    get_min_level_from_env,
    load_alerts,
    parse_timestamp,
)


def write_lines(path: Path, lines: list[Any]) -> Path:
    """Escribe una línea por elemento (los ``str`` tal cual, el resto como JSON)."""
    text = "\n".join(line if isinstance(line, str) else json.dumps(line) for line in lines)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def assert_stats_reconcile(stats: IngestionStats) -> None:
    """El total leído siempre es la suma de todas las categorías."""
    assert stats.total_records == (
        stats.malformed_records
        + stats.incomplete_records
        + stats.below_threshold_records
        + stats.accepted_alerts
    )


def test_jsonl_filters_by_minimum_level(tmp_path: Path) -> None:
    path = write_lines(
        tmp_path / "lines.jsonl",
        [
            make_alert("5710", 5),
            make_alert("100001", 12),
            make_alert("100003", 10),
            make_alert("100002", 14),
            make_alert("100099", 3),
        ],
    )

    alerts, stats = load_alerts(path, min_level=10)

    assert [a.rule_id for a in alerts] == ["100001", "100003", "100002"]
    assert stats.total_records == 5
    assert stats.below_threshold_records == 2
    assert stats.accepted_alerts == 3
    assert_stats_reconcile(stats)


def test_min_level_zero_accepts_every_valid_alert(tmp_path: Path) -> None:
    path = write_lines(tmp_path / "all.jsonl", [make_alert("1", 0), make_alert("2", 15)])
    alerts, stats = load_alerts(path, min_level=0)
    assert len(alerts) == 2
    assert stats.below_threshold_records == 0


def test_malformed_json_lines_never_abort_the_run(tmp_path: Path) -> None:
    path = write_lines(
        tmp_path / "broken.jsonl",
        [
            make_alert("100001", 12),
            '{"rule": {"id": "100002", "level": 14',  # línea truncada
            "",
            "esto no es JSON",
            "{json_corrupto}",
            make_alert("100003", 10),
        ],
    )

    alerts, stats = load_alerts(path, min_level=10)

    assert [a.rule_id for a in alerts] == ["100001", "100003"]
    assert stats.malformed_records == 3
    assert stats.total_records == 5  # la línea en blanco no cuenta como registro
    assert_stats_reconcile(stats)


@pytest.mark.parametrize(
    "record",
    [
        {"timestamp": "2026-12-01T00:00:00.000+0000"},
        {"rule": "no es un objeto"},
        {"rule": {"level": 12}},
        {"rule": {"id": "", "level": 12}},
        {"rule": {"id": "   ", "level": 12}},
        {"rule": {"id": "100001"}},
        {"rule": {"id": "100001", "level": None}},
        {"rule": {"id": "100001", "level": True}},
        {"rule": {"id": "100001", "level": "alto"}},
        {"rule": {"id": "100001", "level": -4}},
        {"rule": {"id": "100001", "level": 12.5}},
        {"rule": {"id": True, "level": 12}},
    ],
    ids=lambda record: json.dumps(record)[:60],
)
def test_incomplete_alerts_are_counted_and_skipped(tmp_path: Path, record: dict[str, Any]) -> None:
    path = write_lines(tmp_path / "incomplete.jsonl", [record, make_alert("100001", 12)])

    alerts, stats = load_alerts(path, min_level=0)

    assert [a.rule_id for a in alerts] == ["100001"]
    assert stats.incomplete_records == 1
    assert stats.malformed_records == 0
    assert_stats_reconcile(stats)


@pytest.mark.parametrize("value", ["[1, 2, 3]", '"texto"', "42", "null", "true"])
def test_valid_json_that_is_not_an_object_is_malformed(tmp_path: Path, value: str) -> None:
    path = write_lines(tmp_path / "scalars.jsonl", [make_alert("100001", 12), value])

    alerts, stats = load_alerts(path, min_level=0)

    assert len(alerts) == 1
    assert stats.malformed_records == 1
    assert_stats_reconcile(stats)


def test_numeric_string_level_and_integer_rule_id_are_accepted(tmp_path: Path) -> None:
    path = write_lines(
        tmp_path / "coerce.jsonl",
        [{"rule": {"id": 100004, "level": "12"}, "timestamp": "2026-12-01T00:00:00+0000"}],
    )
    alerts, _ = load_alerts(path, min_level=10)
    assert alerts[0].rule_id == "100004"
    assert alerts[0].level == 12


def test_json_array_document(tmp_path: Path) -> None:
    path = tmp_path / "array.json"
    path.write_text(
        json.dumps([make_alert("100002", 14), make_alert("100099", 3), "basura", {"x": 1}]),
        encoding="utf-8",
    )

    alerts, stats = load_alerts(path, min_level=12)

    assert [a.rule_id for a in alerts] == ["100002"]
    assert stats.below_threshold_records == 1
    assert stats.malformed_records == 1
    assert stats.incomplete_records == 1
    assert_stats_reconcile(stats)


def test_truncated_json_array_is_one_malformed_record(tmp_path: Path) -> None:
    path = tmp_path / "truncated.json"
    path.write_text(json.dumps([make_alert("100002", 14)])[:-5], encoding="utf-8")

    alerts, stats = load_alerts(path, min_level=0)

    assert alerts == []
    assert stats.malformed_records == 1
    assert_stats_reconcile(stats)


def test_pretty_printed_single_alert(tmp_path: Path) -> None:
    path = tmp_path / "single.json"
    path.write_text(json.dumps(make_alert("100003", 10), indent=2), encoding="utf-8")

    alerts, stats = load_alerts(path, min_level=10)

    assert [a.rule_id for a in alerts] == ["100003"]
    assert stats.total_records == 1


def test_dashboard_export_with_source_wrapper(tmp_path: Path) -> None:
    exported = {"_index": "wazuh-alerts-4.x-2026.12.01", "_id": "x", "_source": make_alert()}
    path = write_lines(tmp_path / "export.jsonl", [exported])

    alerts, _ = load_alerts(path, min_level=0)

    assert alerts[0].rule_id == "100001"


def test_empty_and_blank_files_yield_nothing(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    blank = tmp_path / "blank.json"
    blank.write_text("  \n\n \n", encoding="utf-8")

    for path in (empty, blank):
        alerts, stats = load_alerts(path, min_level=0)
        assert alerts == []
        assert stats.total_records == 0


def test_utf8_bom_and_crlf_line_endings(tmp_path: Path) -> None:
    body = "\r\n".join(json.dumps(make_alert(rule, 12)) for rule in ("100001", "100002"))
    path = tmp_path / "windows.jsonl"
    path.write_bytes(b"\xef\xbb\xbf" + body.encode("utf-8") + b"\r\n")

    alerts, stats = load_alerts(path, min_level=0)

    assert [a.rule_id for a in alerts] == ["100001", "100002"]
    assert stats.malformed_records == 0


def test_invalid_utf8_bytes_do_not_abort(tmp_path: Path) -> None:
    good = json.dumps(make_alert("100001", 12)).encode("utf-8")
    path = tmp_path / "latin1.jsonl"
    path.write_bytes(good + b"\n" + b'{"rule": {"id": "1", "level": 12}, "x": "\xff\xfe"}\n')

    alerts, stats = load_alerts(path, min_level=0)

    assert len(alerts) == 2
    assert stats.malformed_records == 0


def test_missing_file_and_directory_raise_ingestion_error(tmp_path: Path) -> None:
    with pytest.raises(IngestionError, match="no existe"):
        load_alerts(tmp_path / "no_existe.json")
    with pytest.raises(IngestionError, match="no es un archivo"):
        load_alerts(tmp_path)


def test_gzip_rotated_file(tmp_path: Path) -> None:
    path = tmp_path / "ossec-alerts-01.json.gz"
    payload = "\n".join(json.dumps(make_alert("100005", 10)) for _ in range(3)) + "\n"
    path.write_bytes(gzip.compress(payload.encode("utf-8")))

    alerts, stats = load_alerts(path, min_level=10)

    assert len(alerts) == 3
    assert stats.malformed_records == 0


def test_truncated_gzip_keeps_what_was_read(tmp_path: Path) -> None:
    lines = [json.dumps(make_alert("100001", 12, description="x" * 200)) for _ in range(400)]
    compressed = gzip.compress(("\n".join(lines) + "\n").encode("utf-8"))
    path = tmp_path / "cut.json.gz"
    path.write_bytes(compressed[: len(compressed) // 2])

    alerts, stats = load_alerts(path, min_level=0)

    assert 0 < len(alerts) < 400
    assert stats.malformed_records >= 1
    assert_stats_reconcile(stats)


def test_standard_input_source(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = "\n".join(json.dumps(make_alert(rule, 12)) for rule in ("100001", "100002"))
    fake_stdin = SimpleNamespace(buffer=io.BytesIO(payload.encode("utf-8")))
    monkeypatch.setattr(sys, "stdin", fake_stdin)

    alerts, stats = load_alerts("-", min_level=10)

    assert [a.rule_id for a in alerts] == ["100001", "100002"]
    assert stats.accepted_alerts == 2
    assert not fake_stdin.buffer.closed  # la entrada estándar del proceso no se cierra


def test_standard_input_without_binary_buffer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(make_alert("100001", 12)) + "\n"))
    alerts, _ = load_alerts("-", min_level=0)
    assert len(alerts) == 1


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, 10),
        ("", 10),
        ("   ", 10),
        ("12", 12),
        (" 7 ", 7),
        ("abc", 10),
        ("1.5", 10),
        ("-3", 0),
    ],
)
def test_min_level_from_environment(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: int
) -> None:
    if raw is not None:
        monkeypatch.setenv("TRIAGE_MIN_ALERT_LEVEL", raw)
    assert get_min_level_from_env() == expected


def test_threshold_defaults_to_environment_and_argument_overrides_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_lines(tmp_path / "levels.jsonl", [make_alert("1", 8), make_alert("2", 12)])
    monkeypatch.setenv("TRIAGE_MIN_ALERT_LEVEL", "12")

    from_env, _ = load_alerts(path)
    explicit, _ = load_alerts(path, min_level=5)

    assert [a.rule_id for a in from_env] == ["2"]
    assert [a.rule_id for a in explicit] == ["1", "2"]


def test_default_threshold_is_ten(tmp_path: Path) -> None:
    path = write_lines(tmp_path / "levels.jsonl", [make_alert("1", 9), make_alert("2", 10)])
    alerts, _ = load_alerts(path)
    assert [a.rule_id for a in alerts] == ["2"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-01T18:19:27.905+0000", datetime(2026, 12, 1, 18, 19, 27, 905000, tzinfo=UTC)),
        ("2026-12-03T05:20:07Z", datetime(2026, 12, 3, 5, 20, 7, tzinfo=UTC)),
        ("2026-12-03T05:20:07.471+00:00", datetime(2026, 12, 3, 5, 20, 7, 471000, tzinfo=UTC)),
        ("2026-12-03T05:20:07", datetime(2026, 12, 3, 5, 20, 7, tzinfo=UTC)),
        ("garbage", None),
        ("", None),
        (None, None),
        (12345, None),
    ],
)
def test_parse_timestamp(value: object, expected: datetime | None) -> None:
    assert parse_timestamp(value) == expected


def test_alert_header_is_normalized(tmp_path: Path) -> None:
    record = make_alert("100003", 10, mitre=("T1547.001", "T1112"), agent_name="win-soc-endpoint")
    record["rule"]["mitre"]["id"].append("")
    path = write_lines(tmp_path / "one.jsonl", ["", record])

    (alert,) = load_alerts(path, min_level=0)[0]

    assert alert.rule_id == "100003"
    assert alert.level == 10
    assert alert.mitre_ids == ("T1547.001", "T1112")
    assert alert.agent_id == "003"
    assert alert.agent_name == "win-soc-endpoint"
    assert alert.alert_id.startswith("1796000000.")
    assert alert.timestamp == parse_timestamp(record["timestamp"])
    assert alert.timestamp_text == record["timestamp"]
    assert alert.source_index == 2  # número de línea del registro (la primera está en blanco)
    assert alert.raw is not None


def test_header_defaults_when_optional_fields_are_missing(tmp_path: Path) -> None:
    record = {"rule": {"id": "5710", "level": 10, "mitre": {"id": "T1110"}}}
    path = write_lines(tmp_path / "minimal.jsonl", [record])

    (alert,) = load_alerts(path, min_level=0)[0]

    assert alert.mitre_ids == ("T1110",)
    assert alert.timestamp is None
    assert alert.timestamp_text == ""
    assert alert.agent_id == ""
    assert alert.agent_name == ""
    assert alert.description == ""


def test_file_that_cannot_be_opened_raises_ingestion_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Acceso denegado")

    path = tmp_path / "protegido.json.gz"
    path.write_bytes(gzip.compress(b"{}"))
    monkeypatch.setattr(gzip, "open", deny)

    with pytest.raises(IngestionError, match="No se pudo abrir"):
        load_alerts(path)


def test_file_named_gz_that_is_not_gzip_is_one_malformed_record(tmp_path: Path) -> None:
    path = tmp_path / "roto.json.gz"
    path.write_bytes(b"esto no es un archivo gzip" * 10)

    alerts, stats = load_alerts(path, min_level=0)

    assert alerts == []
    assert stats.malformed_records == 1
    assert_stats_reconcile(stats)


def test_truncated_gzip_array_document_is_one_malformed_record(tmp_path: Path) -> None:
    document = json.dumps([make_alert("100001", 12, description="x" * 300) for _ in range(300)])
    compressed = gzip.compress(document.encode("utf-8"))
    path = tmp_path / "array.json.gz"
    path.write_bytes(compressed[: len(compressed) // 2])

    alerts, stats = load_alerts(path, min_level=0)

    assert alerts == []
    assert stats.malformed_records == 1


def test_per_record_warnings_are_capped_but_the_stats_stay_exact(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = write_lines(tmp_path / "ruido.jsonl", ["{roto"] * 100 + [make_alert("100001", 12)])

    with caplog.at_level(logging.WARNING, logger="automation.triage_engine.ingestion"):
        alerts, stats = load_alerts(path, min_level=0)

    assert len(alerts) == 1
    assert stats.malformed_records == 100
    assert len(caplog.records) == MAX_RECORD_WARNINGS + 1
    assert f"Se suprimieron {100 - MAX_RECORD_WARNINGS} avisos más" in caplog.records[-1].message


def test_stats_to_dict_has_every_counter() -> None:
    assert set(IngestionStats().to_dict()) == {
        "total_records",
        "malformed_records",
        "incomplete_records",
        "below_threshold_records",
        "accepted_alerts",
    }
