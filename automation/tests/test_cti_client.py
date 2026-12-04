"""Pruebas de ``cti_client.py`` con respuestas simuladas: cero llamadas reales a Internet.

Cubre claves por entorno, ``HTTP 200`` malicioso y benigno, ``401/403``, ``429``,
``5xx``, tiempos de espera, caída de red, reintentos acotados, interruptor por
proveedor, límite de tasa y caché SQLite (aciertos, expiración por TTL y fallos).
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import asdict
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests

from automation.tests.alert_factory import OTHER_PUBLIC_IP, PUBLIC_IP, SHA256_A, SHA256_B
from automation.triage_engine.cti_client import (
    ABUSEIPDB_CHECK_URL,
    FAILURE_THRESHOLD,
    VIRUSTOTAL_FILE_URL,
    AbuseIPDBClient,
    CTICache,
    CTIEnricher,
    CTIResult,
    RateLimiter,
    VirusTotalClient,
    get_cache_ttl_hours,
    get_timeout_seconds,
    resolve_api_key,
)

ABUSE_KEY = "test-abuseipdb-key-0001"
VT_KEY = "test-virustotal-key-0002"


class FakeClock:
    """Reloj controlable: ``advance`` mueve el tiempo sin esperar."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Sleeper:
    """Sustituye a ``time.sleep``: registra la espera y adelanta el reloj."""

    def __init__(self, clock: FakeClock | None = None) -> None:
        self.calls: list[float] = []
        self._clock = clock

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
        if self._clock is not None:
            self._clock.advance(seconds)


def response(
    status: int = 200,
    body: Any = None,
    headers: dict[str, str] | None = None,
    *,
    invalid_json: bool = False,
) -> MagicMock:
    mocked = MagicMock(spec=requests.Response)
    mocked.status_code = status
    mocked.headers = headers or {}
    if invalid_json:
        mocked.json.side_effect = ValueError("sin JSON")
    else:
        mocked.json.return_value = body
    return mocked


def session_returning(*outcomes: Any) -> MagicMock:
    """Sesión simulada: cada llamada a ``get`` devuelve o lanza el siguiente elemento."""
    session = MagicMock(spec=requests.Session)
    session.get.side_effect = list(outcomes)
    return session


def abuse_body(score: Any = 95, **extra: Any) -> dict[str, Any]:
    data = {
        "abuseConfidenceScore": score,
        "totalReports": 47,
        "countryCode": "NL",
        "isp": "Hosting de Prueba",
        "usageType": "Data Center",
        "isTor": False,
        "lastReportedAt": "2026-12-01T10:00:00+00:00",
    }
    data.update(extra)
    return {"data": data}


def vt_body(malicious: int = 0, suspicious: int = 0, **extra: Any) -> dict[str, Any]:
    attributes = {
        "last_analysis_stats": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": 3,
            "undetected": 60,
        },
        "meaningful_name": "herramienta.exe",
        "type_description": "Win32 EXE",
    }
    attributes.update(extra)
    return {"data": {"attributes": attributes}}


def abuse_client(
    session: MagicMock,
    *,
    key: str | None = ABUSE_KEY,
    sleeper: Sleeper | None = None,
    **kwargs: Any,
) -> AbuseIPDBClient:
    return AbuseIPDBClient(
        api_key=key,
        rate_limiter=RateLimiter(0.0),
        session=session,
        sleep_fn=sleeper or Sleeper(),
        **kwargs,
    )


def vt_client(
    session: MagicMock,
    *,
    key: str | None = VT_KEY,
    sleeper: Sleeper | None = None,
    **kwargs: Any,
) -> VirusTotalClient:
    return VirusTotalClient(
        api_key=key,
        rate_limiter=RateLimiter(0.0),
        session=session,
        sleep_fn=sleeper or Sleeper(),
        **kwargs,
    )


def cache_rows(db_path: Path) -> int:
    with sqlite3.connect(db_path) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM cti_cache").fetchone()[0])


# ------------------------------------------------------------------------ límite de tasa


def test_rate_limiter_waits_only_the_remaining_interval() -> None:
    clock = FakeClock(100.0)
    sleeper = Sleeper(clock)
    limiter = RateLimiter(2.0, clock=clock, sleep_fn=sleeper)

    assert limiter.wait_if_needed() == 0.0  # primera llamada: sin espera
    clock.advance(0.5)
    assert limiter.wait_if_needed() == pytest.approx(1.5)
    assert sleeper.calls == [pytest.approx(1.5)]
    clock.advance(10.0)
    assert limiter.wait_if_needed() == 0.0  # ya pasó el intervalo


@pytest.mark.parametrize("interval", [0.0, -5.0])
def test_rate_limiter_with_non_positive_interval_never_sleeps(interval: float) -> None:
    sleeper = Sleeper()
    limiter = RateLimiter(interval, clock=FakeClock(), sleep_fn=sleeper)
    for _ in range(3):
        assert limiter.wait_if_needed() == 0.0
    assert sleeper.calls == []


def test_provider_default_intervals_follow_free_plans() -> None:
    assert AbuseIPDBClient(api_key=ABUSE_KEY).rate_limiter.min_interval_seconds == 1.0
    assert VirusTotalClient(api_key=VT_KEY).rate_limiter.min_interval_seconds == 15.0


def test_client_waits_for_the_rate_limiter_between_lookups() -> None:
    clock = FakeClock(0.0)
    sleeper = Sleeper(clock)
    session = session_returning(response(200, vt_body()), response(200, vt_body()))
    client = VirusTotalClient(
        api_key=VT_KEY,
        rate_limiter=RateLimiter(15.0, clock=clock, sleep_fn=sleeper),
        session=session,
        sleep_fn=sleeper,
    )

    client.check_sha256(SHA256_A)
    client.check_sha256(SHA256_B)

    assert sleeper.calls == [pytest.approx(15.0)]


# ------------------------------------------------------------------- claves por entorno


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "   ",
        "your_abuseipdb_api_key_here",
        "your_virustotal_api_key_here",
        "changeme",
        "CHANGE_ME",
        "xxx",
        "none",
        "NULL",
        "''",
        '""',
    ],
)
def test_missing_or_placeholder_keys_are_not_usable(
    value: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if value is not None:
        monkeypatch.setenv("ABUSEIPDB_API_KEY", value)
    assert resolve_api_key(None, "ABUSEIPDB_API_KEY") is None


def test_key_is_read_from_the_environment_and_cleaned(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ABUSEIPDB_API_KEY", f'  "{ABUSE_KEY}"  ')
    assert resolve_api_key(None, "ABUSEIPDB_API_KEY") == ABUSE_KEY
    assert resolve_api_key("explícita", "ABUSEIPDB_API_KEY") == "explícita"
    assert AbuseIPDBClient().has_key is True


def test_clients_have_no_key_by_default() -> None:
    assert AbuseIPDBClient().has_key is False
    assert VirusTotalClient().has_key is False


def test_keys_never_leak_into_results_logs_or_repr(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    session = session_returning(response(200, abuse_body(90)), response(401))
    client = abuse_client(session)

    ok = client.check_ip(PUBLIC_IP)
    failed = client.check_ip(OTHER_PUBLIC_IP)

    summary = asdict(client.summary())
    exposed = json.dumps([ok.to_dict(), failed.to_dict(), summary]) + caplog.text + repr(client)
    assert ABUSE_KEY not in exposed


# ------------------------------------------------------------------ tiempo de espera


def test_timeout_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CTI_HTTP_TIMEOUT_SECONDS", "3")
    session = session_returning(response(200, abuse_body()))
    client = abuse_client(session)

    client.check_ip(PUBLIC_IP)

    assert client.timeout == 3.0
    assert session.get.call_args.kwargs["timeout"] == 3.0


@pytest.mark.parametrize(
    ("raw", "expected"), [("abc", 10.0), ("", 10.0), ("0.1", 0.5), ("-4", 0.5), ("25", 25.0)]
)
def test_invalid_or_tiny_timeouts_are_corrected(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: float
) -> None:
    monkeypatch.setenv("CTI_HTTP_TIMEOUT_SECONDS", raw)
    assert get_timeout_seconds() == expected


def test_explicit_timeout_wins_over_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CTI_HTTP_TIMEOUT_SECONDS", "3")
    assert get_timeout_seconds(7) == 7.0


# --------------------------------------------------------------------------- AbuseIPDB


def test_abuseipdb_malicious_response_and_request_shape() -> None:
    session = session_returning(response(200, abuse_body(95)))
    client = abuse_client(session)

    result = client.check_ip(PUBLIC_IP)

    assert (result.status, result.verdict, result.score) == ("ok", "malicious", 95)
    assert result.indicator == PUBLIC_IP
    assert result.summary["total_reports"] == 47
    assert result.summary["country_code"] == "NL"
    assert result.queried_at is not None
    assert result.from_cache is False
    (url,) = session.get.call_args.args
    assert url == ABUSEIPDB_CHECK_URL
    assert session.get.call_args.kwargs["headers"]["Key"] == ABUSE_KEY
    assert session.get.call_args.kwargs["params"] == {"ipAddress": PUBLIC_IP, "maxAgeInDays": "90"}


@pytest.mark.parametrize(
    ("score", "verdict"),
    [
        (0, "clean"),
        (24, "clean"),
        (25, "suspicious"),
        (74, "suspicious"),
        (75, "malicious"),
        (100, "malicious"),
    ],
)
def test_abuseipdb_verdict_thresholds(score: int, verdict: str) -> None:
    client = abuse_client(session_returning(response(200, abuse_body(score))))
    result = client.check_ip(PUBLIC_IP)
    assert (result.status, result.verdict, result.score) == ("ok", verdict, score)


def test_abuseipdb_benign_response() -> None:
    result = abuse_client(session_returning(response(200, abuse_body(0, totalReports=0)))).check_ip(
        "8.8.8.8"
    )
    assert result.verdict == "clean"
    assert result.summary["total_reports"] == 0


@pytest.mark.parametrize(
    ("raw_score", "expected"), [("88", 88), (None, 0), (True, 0), (-5, 0), (250, 100), ("x", 0)]
)
def test_abuseipdb_odd_scores_are_clamped(raw_score: object, expected: int) -> None:
    client = abuse_client(session_returning(response(200, abuse_body(raw_score))))
    assert client.check_ip(PUBLIC_IP).score == expected


@pytest.mark.parametrize(
    "bad",
    [
        response(200, {"sin": "data"}),
        response(200, {"data": "texto"}),
        response(200, ["lista"]),
        response(200, None),
        response(200, invalid_json=True),
    ],
)
def test_abuseipdb_malformed_bodies_degrade_to_invalid_response(bad: MagicMock) -> None:
    result = abuse_client(session_returning(bad)).check_ip(PUBLIC_IP)
    assert result.status == "invalid_response"
    assert result.verdict == "unverified"


@pytest.mark.parametrize("status", [400, 404, 422])
def test_abuseipdb_other_client_errors_are_not_retried(status: int) -> None:
    session = session_returning(response(status))
    result = abuse_client(session).check_ip(PUBLIC_IP)
    assert result.status == "http_error"
    assert f"{status}" in (result.detail or "")
    assert session.get.call_count == 1


@pytest.mark.parametrize("status", [401, 403])
def test_authentication_errors_open_the_circuit(status: int) -> None:
    session = session_returning(response(status))
    client = abuse_client(session)

    first = client.check_ip(PUBLIC_IP)
    second = client.check_ip(OTHER_PUBLIC_IP)

    assert first.status == "auth_error"
    assert second.status == "skipped_provider_down"
    assert "deshabilitado" in (second.detail or "")
    assert session.get.call_count == 1  # no se insiste con una clave rechazada
    assert client.stats.skipped_provider_down == 1
    assert client.disabled_reason is not None


def test_http_429_without_retry_after_is_rate_limited_and_stops_the_provider() -> None:
    session = session_returning(response(429))
    sleeper = Sleeper()
    client = abuse_client(session, sleeper=sleeper)

    first = client.check_ip(PUBLIC_IP)
    second = client.check_ip(OTHER_PUBLIC_IP)

    assert first.status == "rate_limited"
    assert "429" in (first.detail or "")
    assert second.status == "skipped_provider_down"
    assert session.get.call_count == 1
    assert sleeper.calls == []  # sin Retry-After no se espera ni se reintenta


def test_http_429_with_short_retry_after_is_retried_once_the_wait_is_over() -> None:
    session = session_returning(
        response(429, headers={"Retry-After": "2"}), response(200, abuse_body(80))
    )
    sleeper = Sleeper()
    client = abuse_client(session, sleeper=sleeper)

    result = client.check_ip(PUBLIC_IP)

    assert result.status == "ok"
    assert result.verdict == "malicious"
    assert sleeper.calls == [2.0]
    assert session.get.call_count == 2
    assert client.stats.http_requests == 2
    assert client.stats.network_lookups == 1


def test_http_429_with_excessive_retry_after_is_not_waited_for() -> None:
    session = session_returning(response(429, headers={"Retry-After": "3600"}))
    sleeper = Sleeper()

    result = abuse_client(session, sleeper=sleeper).check_ip(PUBLIC_IP)

    assert result.status == "rate_limited"
    assert sleeper.calls == []
    assert session.get.call_count == 1


def test_persistent_429_stops_after_the_bounded_number_of_attempts() -> None:
    session = session_returning(*[response(429, headers={"Retry-After": "1"})] * 5)
    sleeper = Sleeper()

    result = abuse_client(session, sleeper=sleeper).check_ip(PUBLIC_IP)

    assert result.status == "rate_limited"
    assert session.get.call_count == 3  # 1 intento + 2 reintentos
    assert sleeper.calls == [1.0, 1.0]
    assert "3 intentos" in (result.detail or "")


def test_server_error_is_retried_with_exponential_backoff() -> None:
    session = session_returning(response(503), response(502), response(200, abuse_body(10)))
    sleeper = Sleeper()
    client = abuse_client(session, sleeper=sleeper)

    result = client.check_ip(PUBLIC_IP)

    assert result.status == "ok"
    assert sleeper.calls == [1.0, 2.0]
    assert session.get.call_count == 3


def test_persistent_server_error_degrades_to_http_error() -> None:
    session = session_returning(*[response(500)] * 3)
    sleeper = Sleeper()

    result = abuse_client(session, sleeper=sleeper).check_ip(PUBLIC_IP)

    assert result.status == "http_error"
    assert "500" in (result.detail or "")
    assert "3 intentos" in (result.detail or "")
    assert sleeper.calls == [1.0, 2.0]


def test_network_timeout_is_reported_after_bounded_retries() -> None:
    session = session_returning(*[requests.Timeout("lento")] * 3)
    sleeper = Sleeper()

    result = abuse_client(session, sleeper=sleeper).check_ip(PUBLIC_IP)

    assert result.status == "network_error"
    assert "Tiempo de espera" in (result.detail or "")
    assert session.get.call_count == 3
    assert sleeper.calls == [1.0, 2.0]


def test_a_timeout_followed_by_success_recovers() -> None:
    session = session_returning(requests.ConnectTimeout("lento"), response(200, abuse_body(30)))
    result = abuse_client(session).check_ip(PUBLIC_IP)
    assert (result.status, result.verdict) == ("ok", "suspicious")


@pytest.mark.parametrize(
    "error", [requests.ConnectionError("sin red"), requests.exceptions.SSLError("certificado")]
)
def test_connection_failures_degrade_without_raising(error: Exception) -> None:
    session = session_returning(*[error] * 3)
    result = abuse_client(session).check_ip(PUBLIC_IP)
    assert result.status == "network_error"
    assert type(error).__name__ in (result.detail or "")


def test_ssl_errors_are_not_bypassed() -> None:
    session = session_returning(response(200, abuse_body()))
    abuse_client(session).check_ip(PUBLIC_IP)
    assert "verify" not in session.get.call_args.kwargs  # nunca se desactiva la verificación TLS


def test_repeated_network_failures_open_the_circuit() -> None:
    session = session_returning(*[requests.ConnectionError("sin red")] * 9)
    client = abuse_client(session, max_retries=0)

    results = [client.check_ip(f"8.8.8.{n}") for n in range(1, FAILURE_THRESHOLD + 2)]

    assert [r.status for r in results[:FAILURE_THRESHOLD]] == ["network_error"] * FAILURE_THRESHOLD
    assert results[-1].status == "skipped_provider_down"
    assert session.get.call_count == FAILURE_THRESHOLD


def test_success_resets_the_consecutive_failure_counter() -> None:
    outcomes = [requests.ConnectionError("x")] * 2 + [response(200, abuse_body(1))]
    outcomes += [requests.ConnectionError("x")] * 2 + [response(200, abuse_body(1))]
    client = abuse_client(session_returning(*outcomes), max_retries=0)

    statuses = [client.check_ip(f"8.8.8.{n}").status for n in range(1, 6)]

    assert statuses == ["network_error"] * 2 + ["ok"] + ["network_error"] * 2
    assert client.disabled_reason is None


def test_zero_retries_means_a_single_attempt() -> None:
    session = session_returning(response(500), response(200, abuse_body()))
    result = abuse_client(session, max_retries=0).check_ip(PUBLIC_IP)
    assert result.status == "http_error"
    assert session.get.call_count == 1


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "172.16.8.1",
        "192.168.1.25",
        "127.0.0.1",
        "169.254.3.3",
        "224.0.0.9",
        "100.64.0.8",
        "::1",
        "fe80::1",
        "not-an-ip",
    ],
)
def test_non_public_ips_never_reach_the_network(address: str) -> None:
    session = session_returning()
    result = abuse_client(session).check_ip(address)
    assert result.status == "skipped_non_public"
    assert result.verdict == "non_routable"
    session.get.assert_not_called()


def test_missing_key_skips_the_lookup_without_network() -> None:
    session = session_returning()
    client = abuse_client(session, key=None)

    result = client.check_ip(PUBLIC_IP)

    assert result.status == "skipped_no_key"
    assert "ABUSEIPDB_API_KEY" in (result.detail or "")
    assert client.stats.skipped_no_key == 1
    session.get.assert_not_called()


def test_placeholder_key_from_the_environment_counts_as_no_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "your_abuseipdb_api_key_here")
    session = session_returning()
    result = AbuseIPDBClient(session=session).check_ip(PUBLIC_IP)
    assert result.status == "skipped_no_key"
    session.get.assert_not_called()


def test_ipv4_mapped_public_address_is_queried_as_ipv4() -> None:
    session = session_returning(response(200, abuse_body(5)))
    result = abuse_client(session).check_ip("::ffff:8.8.8.8")
    assert result.indicator == "8.8.8.8"
    assert session.get.call_args.kwargs["params"]["ipAddress"] == "8.8.8.8"


# -------------------------------------------------------------------------- VirusTotal


def test_virustotal_malicious_response_and_request_shape() -> None:
    session = session_returning(response(200, vt_body(malicious=19, suspicious=2)))
    client = vt_client(session)

    result = client.check_sha256(SHA256_A.upper())

    assert (result.status, result.verdict, result.score) == ("ok", "malicious", 19)
    assert result.indicator == SHA256_A
    assert result.summary["malicious"] == 19
    assert result.summary["meaningful_name"] == "herramienta.exe"
    (url,) = session.get.call_args.args
    assert url == VIRUSTOTAL_FILE_URL.format(sha256=SHA256_A)
    assert session.get.call_args.kwargs["headers"]["x-apikey"] == VT_KEY


@pytest.mark.parametrize(
    ("malicious", "suspicious", "verdict"),
    [
        (0, 0, "clean"),
        (0, 1, "clean"),
        (0, 2, "suspicious"),
        (1, 0, "suspicious"),
        (2, 0, "suspicious"),
        (3, 0, "malicious"),
        (40, 5, "malicious"),
    ],
)
def test_virustotal_verdict_thresholds(malicious: int, suspicious: int, verdict: str) -> None:
    session = session_returning(response(200, vt_body(malicious, suspicious)))
    assert vt_client(session).check_sha256(SHA256_A).verdict == verdict


def test_virustotal_benign_response() -> None:
    result = vt_client(session_returning(response(200, vt_body()))).check_sha256(SHA256_A)
    assert (result.status, result.verdict, result.score) == ("ok", "clean", 0)


def test_virustotal_unknown_hash_is_a_valid_answer() -> None:
    result = vt_client(session_returning(response(404))).check_sha256(SHA256_B)
    assert (result.status, result.verdict, result.score) == ("ok", "unknown_hash", 0)
    assert result.summary == {"found_in_virustotal": False}


@pytest.mark.parametrize(
    "bad",
    [
        response(200, {"data": {"attributes": {}}}),
        response(200, {"data": {}}),
        response(200, {"data": {"attributes": {"last_analysis_stats": "x"}}}),
        response(200, {}),
        response(200, invalid_json=True),
    ],
)
def test_virustotal_malformed_bodies_degrade(bad: MagicMock) -> None:
    result = vt_client(session_returning(bad)).check_sha256(SHA256_A)
    assert result.status == "invalid_response"


@pytest.mark.parametrize("digest", ["", "abc", "g" * 64, "a" * 63, "a" * 65, "../../etc/passwd"])
def test_invalid_hashes_are_not_sent(digest: str) -> None:
    session = session_returning()
    result = vt_client(session).check_sha256(digest)
    assert result.status == "skipped_invalid"
    session.get.assert_not_called()


def test_virustotal_error_paths() -> None:
    quota = vt_client(session_returning(response(429)))
    assert quota.check_sha256(SHA256_A).status == "rate_limited"
    assert quota.check_sha256(SHA256_B).status == "skipped_provider_down"

    assert vt_client(session_returning(response(401))).check_sha256(SHA256_A).status == "auth_error"

    flaky = vt_client(session_returning(response(500), response(200, vt_body(5))))
    assert flaky.check_sha256(SHA256_A).verdict == "malicious"

    dead = vt_client(session_returning(*[requests.Timeout("lento")] * 3))
    assert dead.check_sha256(SHA256_A).status == "network_error"


def test_virustotal_without_key_is_skipped() -> None:
    session = session_returning()
    result = vt_client(session, key=None).check_sha256(SHA256_A)
    assert result.status == "skipped_no_key"
    assert "VIRUSTOTAL_API_KEY" in (result.detail or "")
    session.get.assert_not_called()


# --------------------------------------------------------------------------- caché SQLite


def make_ok_result(indicator: str = PUBLIC_IP, provider: str = "AbuseIPDB") -> CTIResult:
    return CTIResult(
        provider=provider,
        indicator=indicator,
        indicator_type="ip",
        status="ok",
        verdict="malicious",
        score=88,
        summary={"abuse_confidence_score": 88},
        queried_at="2026-12-01T00:00:00Z",
    )


def test_cache_hit_returns_the_stored_result(tmp_path: Path) -> None:
    cache = CTICache(tmp_path / "c.sqlite3", ttl_hours=1.0, clock=FakeClock())

    cache.set(make_ok_result())
    hit = cache.get("AbuseIPDB", PUBLIC_IP)

    assert hit is not None
    assert (hit.status, hit.from_cache, hit.verdict, hit.score) == ("cached", True, "malicious", 88)
    assert hit.summary == {"abuse_confidence_score": 88}
    assert hit.queried_at == "2026-12-01T00:00:00Z"


def test_cache_entries_expire_after_the_ttl(tmp_path: Path) -> None:
    clock = FakeClock()
    db = tmp_path / "c.sqlite3"
    cache = CTICache(db, ttl_hours=1.0, clock=clock)
    cache.set(make_ok_result())

    clock.advance(3600)  # justo en el límite: sigue vigente
    assert cache.get("AbuseIPDB", PUBLIC_IP) is not None
    clock.advance(1)  # un segundo más: vencida
    assert cache.get("AbuseIPDB", PUBLIC_IP) is None
    assert cache_rows(db) == 0  # y se elimina de la base


def test_cache_ttl_comes_from_the_environment_and_zero_disables_the_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CTI_CACHE_TTL_HOURS", "0")
    cache = CTICache(tmp_path / "off.sqlite3")

    cache.set(make_ok_result())

    assert cache.enabled is False
    assert cache.get("AbuseIPDB", PUBLIC_IP) is None
    assert not (tmp_path / "off.sqlite3").exists()


@pytest.mark.parametrize(
    ("raw", "expected"), [("12", 12.0), ("abc", 24.0), ("", 24.0), ("-3", 0.0)]
)
def test_ttl_parsing(monkeypatch: pytest.MonkeyPatch, raw: str, expected: float) -> None:
    monkeypatch.setenv("CTI_CACHE_TTL_HOURS", raw)
    assert get_cache_ttl_hours() == expected


def test_cache_path_comes_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "sub" / "env_cache.sqlite3"
    monkeypatch.setenv("CTI_CACHE_DB_PATH", str(target))

    cache = CTICache()
    cache.set(make_ok_result())

    assert cache.db_path == target
    assert target.is_file()


def test_cache_is_created_lazily_and_only_on_write(tmp_path: Path) -> None:
    db = tmp_path / "lazy.sqlite3"
    cache = CTICache(db)

    assert cache.get("AbuseIPDB", PUBLIC_IP) is None
    assert cache.purge_expired() == 0
    assert not db.exists()  # leer no crea archivos

    cache.set(make_ok_result())
    assert db.is_file()


def test_only_successful_results_are_cached(tmp_path: Path) -> None:
    db = tmp_path / "c.sqlite3"
    cache = CTICache(db)
    for status in (
        "rate_limited",
        "network_error",
        "auth_error",
        "http_error",
        "skipped_no_key",
        "skipped_offline",
        "invalid_response",
        "cached",
    ):
        failed = make_ok_result()
        failed.status = status
        cache.set(failed)
    assert not db.exists()


def test_cache_keys_are_case_insensitive_and_per_provider(tmp_path: Path) -> None:
    cache = CTICache(tmp_path / "c.sqlite3")
    cache.set(make_ok_result(SHA256_A.upper(), "VirusTotal"))

    assert cache.get("VirusTotal", f"  {SHA256_A}  ") is not None
    assert cache.get("AbuseIPDB", SHA256_A) is None


def test_cache_survives_across_instances_and_updates_in_place(tmp_path: Path) -> None:
    clock = FakeClock()
    db = tmp_path / "c.sqlite3"
    CTICache(db, ttl_hours=1, clock=clock).set(make_ok_result())

    clock.advance(3000)
    second = CTICache(db, ttl_hours=1, clock=clock)
    refreshed = make_ok_result()
    refreshed.score = 10
    second.set(refreshed)  # renueva la antigüedad

    clock.advance(3000)  # habría vencido sin la renovación
    hit = second.get("AbuseIPDB", PUBLIC_IP)
    assert hit is not None
    assert hit.score == 10
    assert cache_rows(db) == 1


def test_purge_expired_removes_only_old_rows(tmp_path: Path) -> None:
    clock = FakeClock()
    db = tmp_path / "c.sqlite3"
    cache = CTICache(db, ttl_hours=1, clock=clock)
    cache.set(make_ok_result(PUBLIC_IP))
    clock.advance(4000)
    cache.set(make_ok_result(OTHER_PUBLIC_IP))

    assert cache.purge_expired() == 1
    assert cache_rows(db) == 1
    assert cache.get("AbuseIPDB", OTHER_PUBLIC_IP) is not None


def test_corrupt_database_file_disables_the_cache_without_failing(tmp_path: Path) -> None:
    db = tmp_path / "broken.sqlite3"
    db.write_bytes(b"esto no es una base de datos SQLite" * 50)
    cache = CTICache(db)

    assert cache.get("AbuseIPDB", PUBLIC_IP) is None
    cache.set(make_ok_result())  # no lanza

    assert cache.enabled is False


def test_unwritable_cache_location_disables_the_cache(tmp_path: Path) -> None:
    blocker = tmp_path / "es_un_archivo"
    blocker.write_text("x", encoding="utf-8")
    cache = CTICache(blocker / "no_se_puede" / "c.sqlite3")

    cache.set(make_ok_result())

    assert cache.enabled is False
    assert cache.get("AbuseIPDB", PUBLIC_IP) is None


def test_unreadable_cached_payload_is_a_miss(tmp_path: Path) -> None:
    db = tmp_path / "c.sqlite3"
    cache = CTICache(db)
    cache.set(make_ok_result())
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE cti_cache SET payload_json = ?", ("{no es json",))

    assert cache.get("AbuseIPDB", PUBLIC_IP) is None


# ----------------------------------------------------------------------------- fachada


def make_enricher(
    tmp_path: Path,
    session: MagicMock,
    *,
    offline: bool = False,
    abuse_key: str | None = ABUSE_KEY,
    vt_key: str | None = VT_KEY,
    clock: FakeClock | None = None,
    ttl_hours: float = 24.0,
) -> CTIEnricher:
    return CTIEnricher(
        cache=CTICache(tmp_path / "enricher.sqlite3", ttl_hours=ttl_hours, clock=clock),
        abuseipdb=abuse_client(session, key=abuse_key),
        virustotal=vt_client(session, key=vt_key),
        offline=offline,
    )


def test_enricher_queries_once_then_serves_from_the_sqlite_cache(tmp_path: Path) -> None:
    session = session_returning(response(200, abuse_body(95)), response(200, vt_body(12)))
    enricher = make_enricher(tmp_path, session)

    first_ip, first_hash = enricher.enrich_ip(PUBLIC_IP), enricher.enrich_sha256(SHA256_A)
    second_ip, second_hash = enricher.enrich_ip(PUBLIC_IP), enricher.enrich_sha256(SHA256_A)

    assert (first_ip.status, first_hash.status) == ("ok", "ok")
    assert (second_ip.status, second_hash.status) == ("cached", "cached")
    assert second_ip.from_cache
    assert second_hash.from_cache
    assert (second_ip.score, second_hash.score) == (95, 12)
    assert session.get.call_count == 2
    summary = enricher.summary()
    assert summary.external_lookups == 2
    assert [p.stats.cache_hits for p in summary.providers] == [1, 1]


def test_enricher_requeries_after_the_cache_expires(tmp_path: Path) -> None:
    clock = FakeClock()
    session = session_returning(response(200, abuse_body(95)), response(200, abuse_body(5)))
    enricher = make_enricher(tmp_path, session, clock=clock, ttl_hours=1.0)

    assert enricher.enrich_ip(PUBLIC_IP).verdict == "malicious"
    clock.advance(3601)
    refreshed = enricher.enrich_ip(PUBLIC_IP)

    assert (refreshed.status, refreshed.verdict) == ("ok", "clean")
    assert session.get.call_count == 2


def test_failures_are_not_cached_so_the_next_run_retries(tmp_path: Path) -> None:
    session = session_returning(requests.ConnectionError("x"), response(200, abuse_body(80)))
    enricher = CTIEnricher(
        cache=CTICache(tmp_path / "c.sqlite3"),
        abuseipdb=abuse_client(session, max_retries=0),
        virustotal=vt_client(session_returning()),
    )

    assert enricher.enrich_ip(PUBLIC_IP).status == "network_error"
    assert enricher.enrich_ip(PUBLIC_IP).status == "ok"


def test_offline_mode_makes_no_requests_and_still_serves_cached_answers(tmp_path: Path) -> None:
    session = session_returning(response(200, abuse_body(90)))
    online = make_enricher(tmp_path, session)
    online.enrich_ip(PUBLIC_IP)  # llena la caché

    offline_session = session_returning()
    offline = make_enricher(tmp_path, offline_session, offline=True)
    hit = offline.enrich_ip(PUBLIC_IP)
    miss = offline.enrich_ip(OTHER_PUBLIC_IP)
    hash_miss = offline.enrich_sha256(SHA256_A)

    assert hit.status == "cached"
    assert (miss.status, hash_miss.status) == ("skipped_offline", "skipped_offline")
    assert "offline" in (miss.detail or "")
    offline_session.get.assert_not_called()
    assert offline.mode == "offline"
    assert offline.summary().external_lookups == 0


def test_non_public_ips_never_reach_the_cache_or_the_network(tmp_path: Path) -> None:
    session = session_returning()
    enricher = make_enricher(tmp_path, session)

    results = [enricher.enrich_ip(ip) for ip in ("10.1.1.1", "192.168.56.101", "127.0.0.1", "::1")]

    assert {r.status for r in results} == {"skipped_non_public"}
    session.get.assert_not_called()
    assert enricher.summary().non_public_skipped == 4
    assert not (tmp_path / "enricher.sqlite3").exists()


def test_without_keys_the_run_degrades_cleanly(tmp_path: Path) -> None:
    session = session_returning()
    enricher = make_enricher(tmp_path, session, abuse_key=None, vt_key=None)

    ip_result = enricher.enrich_ip(PUBLIC_IP)
    hash_result = enricher.enrich_sha256(SHA256_A)

    assert (ip_result.status, hash_result.status) == ("skipped_no_key", "skipped_no_key")
    assert enricher.mode == "degraded"
    session.get.assert_not_called()
    summary = enricher.summary()
    assert summary.external_lookups == 0
    assert [p.key_configured for p in summary.providers] == [False, False]


def test_mode_reflects_keys_and_open_circuits(tmp_path: Path) -> None:
    session = session_returning(response(401))
    enricher = make_enricher(tmp_path, session)
    assert enricher.mode == "online"

    enricher.enrich_ip(PUBLIC_IP)  # 401: se abre el circuito de AbuseIPDB

    assert enricher.mode == "degraded"
    assert make_enricher(tmp_path, session_returning(), vt_key=None).mode == "degraded"


def test_distinct_and_total_indicator_counters(tmp_path: Path) -> None:
    session = session_returning(response(200, vt_body()), response(200, vt_body()))
    enricher = make_enricher(tmp_path, session)

    for digest in (SHA256_A, SHA256_A, SHA256_B, SHA256_A):
        enricher.enrich_sha256(digest)

    stats = enricher.summary().providers[1].stats
    assert (stats.indicators_seen, stats.distinct_indicators) == (4, 2)
    assert (stats.network_lookups, stats.cache_hits) == (2, 2)


def test_summary_serializes_without_secrets(tmp_path: Path) -> None:
    session = session_returning(response(200, abuse_body(50)))
    enricher = make_enricher(tmp_path, session)
    enricher.enrich_ip(PUBLIC_IP)

    text = json.dumps(enricher.summary().to_dict())

    assert ABUSE_KEY not in text
    assert VT_KEY not in text
    assert '"mode": "online"' in text


def test_a_broken_cache_does_not_break_enrichment(tmp_path: Path) -> None:
    broken = tmp_path / "broken.sqlite3"
    broken.write_bytes(b"corrupta" * 100)
    session = session_returning(response(200, abuse_body(90)))
    enricher = CTIEnricher(
        cache=CTICache(broken),
        abuseipdb=abuse_client(session),
        virustotal=vt_client(session_returning()),
    )

    result = enricher.enrich_ip(PUBLIC_IP)

    assert (result.status, result.verdict) == ("ok", "malicious")


def test_default_enricher_without_keys_is_safe_to_build_and_use() -> None:
    enricher = CTIEnricher()  # sin claves, sin red, sin archivos
    assert enricher.enrich_ip(PUBLIC_IP).status == "skipped_no_key"
    assert enricher.enrich_sha256(SHA256_A).status == "skipped_no_key"
    assert enricher.summary().external_lookups == 0


def test_the_test_suite_cannot_reach_the_network() -> None:
    """Guardia: un cliente con clave y sesión real falla antes de salir del equipo."""
    from automation.tests.conftest import NetworkBlockedError

    client = AbuseIPDBClient(api_key=ABUSE_KEY, rate_limiter=RateLimiter(0.0))
    with pytest.raises(NetworkBlockedError):
        client.check_ip(PUBLIC_IP)


def test_retry_after_as_an_http_date_is_not_waited_for() -> None:
    date_header = {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}
    session = session_returning(response(429, headers=date_header))
    sleeper = Sleeper()

    result = abuse_client(session, sleeper=sleeper).check_ip(PUBLIC_IP)

    assert result.status == "rate_limited"
    assert sleeper.calls == []


def test_virustotal_unexpected_client_error_is_an_http_error() -> None:
    session = session_returning(response(400))

    result = vt_client(session).check_sha256(SHA256_A)

    assert result.status == "http_error"
    assert "400" in (result.detail or "")
    assert session.get.call_count == 1


class ExplodingConnection:
    """Conexión SQLite que falla en cada operación (disco lleno, bloqueo, error de E/S)."""

    def execute(self, *_args: object, **_kwargs: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    def close(self) -> None:
        return None

    def __enter__(self) -> ExplodingConnection:
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False


@pytest.mark.parametrize("operation", ["get", "set", "purge"])
def test_sqlite_errors_after_opening_disable_the_cache_without_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    cache = CTICache(tmp_path / "c.sqlite3")
    cache.set(make_ok_result())  # deja creado el archivo y listo el esquema
    monkeypatch.setattr(sqlite3, "connect", lambda *_a, **_k: ExplodingConnection())

    if operation == "get":
        assert cache.get("AbuseIPDB", PUBLIC_IP) is None
    elif operation == "set":
        cache.set(make_ok_result(OTHER_PUBLIC_IP))
    else:
        assert cache.purge_expired() == 0

    assert cache.enabled is False
    assert cache.get("AbuseIPDB", PUBLIC_IP) is None  # ya no se intenta usar la base
