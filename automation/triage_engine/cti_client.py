"""Clientes de Cyber Threat Intelligence: AbuseIPDB (IPs) y VirusTotal API v3 (SHA-256).

Principios de diseño:

* **Claves solo por entorno.** ``ABUSEIPDB_API_KEY`` y ``VIRUSTOTAL_API_KEY`` se leen
  con ``os.getenv`` (el CLI carga antes el ``.env`` local); nunca se escriben en
  código, informes ni registros. Los valores de ejemplo de ``.env.example`` se tratan
  como "sin clave".
* **Nada no público sale del equipo.** Cada consulta valida de nuevo con
  :mod:`ipaddress` que la IP sea pública; las privadas RFC 1918, loopback,
  link-local, multicast y reservadas se descartan antes de cualquier petición.
* **Degradación limpia.** Sin clave, en modo ``--offline``, ante ``HTTP 401/403``,
  ``429``, ``5xx``, tiempos de espera o caída de red, el motor devuelve un
  :class:`CTIResult` con el estado y el motivo; nunca lanza una excepción al triaje.
* **Cuota protegida.** Intervalo mínimo entre peticiones por proveedor, reintentos
  acotados con espera exponencial, interruptor por proveedor tras un error de
  autenticación, de cuota o fallos de red seguidos, y caché SQLite con TTL.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

from .fields import sanitize_text, truncate
from .ioc_extractor import classify_ip

logger = logging.getLogger(__name__)

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
VIRUSTOTAL_FILE_URL = "https://www.virustotal.com/api/v3/files/{sha256}"

DEFAULT_TIMEOUT_SECONDS = 10.0
MIN_TIMEOUT_SECONDS = 0.5
DEFAULT_CACHE_TTL_HOURS = 24.0
DEFAULT_CACHE_PATH = "automation/.cti_cache.sqlite3"
DEFAULT_MAX_RETRIES = 2
MAX_RETRY_AFTER_SECONDS = 30.0
MAX_BACKOFF_SECONDS = 8.0
FAILURE_THRESHOLD = 3
ABUSEIPDB_MIN_INTERVAL_SECONDS = 1.0
VIRUSTOTAL_MIN_INTERVAL_SECONDS = 15.0  # plan público: 4 peticiones por minuto
ABUSEIPDB_MAX_AGE_DAYS = 90

# Umbrales de veredicto (documentados también en el informe).
ABUSEIPDB_MALICIOUS_SCORE = 75
ABUSEIPDB_SUSPICIOUS_SCORE = 25
VT_MALICIOUS_ENGINES = 3

STATUS_OK = "ok"
STATUS_CACHED = "cached"
STATUS_SKIPPED_NON_PUBLIC = "skipped_non_public"
STATUS_SKIPPED_INVALID = "skipped_invalid"
STATUS_SKIPPED_NO_KEY = "skipped_no_key"
STATUS_SKIPPED_OFFLINE = "skipped_offline"
STATUS_SKIPPED_PROVIDER_DOWN = "skipped_provider_down"
STATUS_RATE_LIMITED = "rate_limited"
STATUS_AUTH_ERROR = "auth_error"
STATUS_HTTP_ERROR = "http_error"
STATUS_NETWORK_ERROR = "network_error"
STATUS_INVALID_RESPONSE = "invalid_response"

VERDICT_MALICIOUS = "malicious"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_CLEAN = "clean"
VERDICT_UNKNOWN_HASH = "unknown_hash"
VERDICT_UNVERIFIED = "unverified"
VERDICT_NON_ROUTABLE = "non_routable"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER_KEY_RE = re.compile(r"(?i)^(?:your_.*|.*_here|changeme|change_me|none|null|xxx+)$")


@dataclass(slots=True)
class CTIResult:
    """Resultado normalizado de una consulta de reputación (externa, en caché u omitida)."""

    provider: str
    indicator: str
    indicator_type: str
    status: str
    verdict: str
    score: int | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    detail: str | None = None
    from_cache: bool = False
    queried_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa el resultado a un diccionario compatible con JSON."""
        return asdict(self)


@dataclass(slots=True)
class ProviderStats:
    """Contadores por proveedor para declarar con exactitud qué se consultó."""

    indicators_seen: int = 0
    distinct_indicators: int = 0
    cache_hits: int = 0
    network_lookups: int = 0
    http_requests: int = 0
    successes: int = 0
    failures: int = 0
    skipped_no_key: int = 0
    skipped_offline: int = 0
    skipped_provider_down: int = 0


@dataclass(slots=True)
class ProviderSummary:
    """Estado de un proveedor al terminar el lote (nunca incluye la clave)."""

    provider: str
    key_configured: bool
    disabled_reason: str | None
    stats: ProviderStats


@dataclass(slots=True)
class CTISummary:
    """Resumen del enriquecimiento CTI de todo el lote."""

    mode: str
    offline: bool
    non_public_skipped: int
    external_lookups: int
    providers: list[ProviderSummary]

    def to_dict(self) -> dict[str, Any]:
        """Serializa el resumen a un diccionario compatible con JSON."""
        return asdict(self)


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        logger.warning("Valor inválido en %s; se usa %g.", name, default)
        return default


def get_timeout_seconds(explicit: float | None = None) -> float:
    """Tiempo de espera HTTP: parámetro, ``CTI_HTTP_TIMEOUT_SECONDS`` o 10 s (mínimo 0,5 s)."""
    value = (
        explicit
        if explicit is not None
        else _env_float("CTI_HTTP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)
    )
    return max(MIN_TIMEOUT_SECONDS, float(value))


def get_cache_ttl_hours(explicit: float | None = None) -> float:
    """TTL de la caché en horas: parámetro, ``CTI_CACHE_TTL_HOURS`` o 24."""
    value = (
        explicit
        if explicit is not None
        else _env_float("CTI_CACHE_TTL_HOURS", DEFAULT_CACHE_TTL_HOURS)
    )
    return max(0.0, float(value))


def resolve_api_key(explicit: str | None, env_var: str) -> str | None:
    """Devuelve la clave de API utilizable o ``None`` si falta o es un valor de ejemplo."""
    candidate = explicit if explicit is not None else os.getenv(env_var)
    if candidate is None:
        return None
    cleaned = candidate.strip().strip("'\"")
    if not cleaned or _PLACEHOLDER_KEY_RE.match(cleaned):
        return None
    return cleaned


def _utc_now_text() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_text(value: object, limit: int = 120) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return truncate(sanitize_text(value).strip(), limit)[0]


class RateLimiter:
    """Impone un intervalo mínimo entre peticiones consecutivas de un proveedor."""

    def __init__(
        self,
        min_interval_seconds: float = 1.0,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._clock = clock if clock is not None else time.monotonic
        self._sleep = sleep_fn if sleep_fn is not None else time.sleep
        self._last_call: float | None = None

    def wait_if_needed(self) -> float:
        """Espera lo necesario para respetar el intervalo y devuelve los segundos esperados."""
        waited = 0.0
        now = self._clock()
        if self.min_interval_seconds > 0.0 and self._last_call is not None:
            remaining = self.min_interval_seconds - (now - self._last_call)
            if remaining > 0.0:
                self._sleep(remaining)
                waited = remaining
                now = self._clock()
        self._last_call = now
        return waited


class CTICache:
    """Caché persistente en SQLite con expiración por TTL.

    La base se crea de forma perezosa en la primera consulta real, de modo que una
    ejecución sin indicadores públicos no deja ningún archivo. Si SQLite falla (ruta
    sin permisos, archivo corrupto) la caché se desactiva y el triaje continúa.
    Solo se guardan respuestas correctas del proveedor, nunca errores.
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        ttl_hours: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        raw_path = db_path if db_path is not None else os.getenv("CTI_CACHE_DB_PATH")
        self.db_path = Path(raw_path) if raw_path else Path(DEFAULT_CACHE_PATH)
        self.ttl_seconds = get_cache_ttl_hours(ttl_hours) * 3600.0
        self.enabled = self.ttl_seconds > 0.0
        self._clock = clock if clock is not None else time.time
        self._schema_ready = False

    def _disable(self, exc: BaseException) -> None:
        if self.enabled:
            logger.warning("Caché CTI desactivada (%s).", type(exc).__name__)
        self.enabled = False

    def _open(self, *, create: bool) -> sqlite3.Connection | None:
        """Abre la base; sin ``create`` no la crea si todavía no existe (nada que leer)."""
        if not self.enabled or (not create and not self.db_path.exists()):
            return None
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        except (sqlite3.Error, OSError) as exc:
            self._disable(exc)
            return None
        if not self._schema_ready:
            try:
                with conn:
                    conn.execute(
                        "CREATE TABLE IF NOT EXISTS cti_cache ("
                        "provider TEXT NOT NULL, indicator TEXT NOT NULL, "
                        "indicator_type TEXT NOT NULL, payload_json TEXT NOT NULL, "
                        "fetched_at REAL NOT NULL, PRIMARY KEY (provider, indicator))"
                    )
            except sqlite3.Error as exc:
                conn.close()
                self._disable(exc)
                return None
            self._schema_ready = True
        return conn

    def get(self, provider: str, indicator: str) -> CTIResult | None:
        """Devuelve el resultado vigente o ``None`` si no existe o expiró."""
        conn = self._open(create=False)
        if conn is None:
            return None
        key = indicator.strip().lower()
        try:
            with closing(conn):
                row = conn.execute(
                    "SELECT payload_json, fetched_at FROM cti_cache "
                    "WHERE provider = ? AND indicator = ?",
                    (provider, key),
                ).fetchone()
                if row is None:
                    return None
                payload_json, fetched_at = row
                if self._clock() - float(fetched_at) > self.ttl_seconds:
                    with conn:
                        conn.execute(
                            "DELETE FROM cti_cache WHERE provider = ? AND indicator = ?",
                            (provider, key),
                        )
                    return None
        except sqlite3.Error as exc:
            self._disable(exc)
            return None
        return _result_from_payload(payload_json)

    def set(self, result: CTIResult) -> None:
        """Guarda un resultado correcto (``status == "ok"``); ignora cualquier otro."""
        if result.status != STATUS_OK:
            return
        conn = self._open(create=True)
        if conn is None:
            return
        payload = json.dumps(result.to_dict(), ensure_ascii=False)
        try:
            with closing(conn), conn:
                conn.execute(
                    "INSERT INTO cti_cache "
                    "(provider, indicator, indicator_type, payload_json, fetched_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(provider, indicator) DO UPDATE SET "
                    "indicator_type = excluded.indicator_type, "
                    "payload_json = excluded.payload_json, fetched_at = excluded.fetched_at",
                    (
                        result.provider,
                        result.indicator.strip().lower(),
                        result.indicator_type,
                        payload,
                        self._clock(),
                    ),
                )
        except sqlite3.Error as exc:
            self._disable(exc)

    def purge_expired(self) -> int:
        """Elimina los registros vencidos y devuelve cuántos se borraron."""
        conn = self._open(create=False)
        if conn is None:
            return 0
        cutoff = self._clock() - self.ttl_seconds
        try:
            with closing(conn), conn:
                cursor = conn.execute("DELETE FROM cti_cache WHERE fetched_at < ?", (cutoff,))
                return int(cursor.rowcount or 0)
        except sqlite3.Error as exc:
            self._disable(exc)
            return 0


def _result_from_payload(payload_json: str) -> CTIResult | None:
    try:
        data = json.loads(payload_json)
        return CTIResult(
            provider=str(data["provider"]),
            indicator=str(data["indicator"]),
            indicator_type=str(data["indicator_type"]),
            status=STATUS_CACHED,
            verdict=str(data["verdict"]),
            score=data.get("score"),
            summary=dict(data.get("summary") or {}),
            detail=data.get("detail"),
            from_cache=True,
            queried_at=data.get("queried_at"),
        )
    except (ValueError, KeyError, TypeError):
        return None


class _CTIError(Exception):
    """Fallo controlado de una consulta; se convierte en un :class:`CTIResult`."""

    def __init__(
        self,
        status: str,
        detail: str,
        *,
        retry_after: float | None = None,
        transient: bool = False,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.retry_after = retry_after
        self.transient = transient


def _retry_after_seconds(response: requests.Response) -> float | None:
    raw = (response.headers or {}).get("Retry-After")
    if raw is None:
        return None
    try:
        seconds = float(str(raw).strip())
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


class _CTIHttpClient:
    """Base común: clave por entorno, reintentos acotados, límite de tasa e interruptor."""

    PROVIDER = ""
    ENV_VAR = ""
    INDICATOR_TYPE = ""
    DEFAULT_MIN_INTERVAL_SECONDS = 1.0

    def __init__(
        self,
        api_key: str | None = None,
        timeout_seconds: float | None = None,
        rate_limiter: RateLimiter | None = None,
        session: requests.Session | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._explicit_key = api_key
        self.timeout = get_timeout_seconds(timeout_seconds)
        self.rate_limiter = rate_limiter or RateLimiter(self.DEFAULT_MIN_INTERVAL_SECONDS)
        self.session = session or requests.Session()
        self.max_retries = max(0, int(max_retries))
        self._sleep = sleep_fn if sleep_fn is not None else time.sleep
        self.stats = ProviderStats()
        self.disabled_reason: str | None = None
        self._consecutive_failures = 0
        self._seen: set[str] = set()

    @property
    def api_key(self) -> str | None:
        """Clave vigente (parámetro o entorno) o ``None``."""
        return resolve_api_key(self._explicit_key, self.ENV_VAR)

    @property
    def has_key(self) -> bool:
        """Indica si hay una clave utilizable, sin exponer su valor."""
        return self.api_key is not None

    def summary(self) -> ProviderSummary:
        """Estado actual del proveedor para el informe."""
        return ProviderSummary(self.PROVIDER, self.has_key, self.disabled_reason, self.stats)

    def note_indicator(self, indicator: str) -> None:
        """Cuenta un indicador elegible para este proveedor (apariciones y distintos)."""
        self.stats.indicators_seen += 1
        if indicator not in self._seen:
            self._seen.add(indicator)
            self.stats.distinct_indicators += 1

    def _result(
        self,
        indicator: str,
        status: str,
        verdict: str = VERDICT_UNVERIFIED,
        *,
        detail: str | None = None,
        score: int | None = None,
        summary: dict[str, Any] | None = None,
    ) -> CTIResult:
        return CTIResult(
            provider=self.PROVIDER,
            indicator=indicator,
            indicator_type=self.INDICATOR_TYPE,
            status=status,
            verdict=verdict,
            score=score,
            summary=summary or {},
            detail=detail,
            queried_at=_utc_now_text() if status == STATUS_OK else None,
        )

    def _precheck(self, indicator: str) -> CTIResult | None:
        """Resultado de omisión si no hay clave o el proveedor está deshabilitado."""
        if not self.has_key:
            self.stats.skipped_no_key += 1
            return self._result(
                indicator,
                STATUS_SKIPPED_NO_KEY,
                detail=f"Variable de entorno {self.ENV_VAR} no configurada: consulta omitida.",
            )
        if self.disabled_reason is not None:
            self.stats.skipped_provider_down += 1
            return self._result(
                indicator, STATUS_SKIPPED_PROVIDER_DOWN, detail=self.disabled_reason
            )
        return None

    def _open_circuit(self, reason: str) -> None:
        if self.disabled_reason is None:
            self.disabled_reason = f"{self.PROVIDER} deshabilitado durante esta ejecución: {reason}"
            logger.warning(self.disabled_reason)

    def _record_failure(self, failure: _CTIError) -> None:
        self.stats.failures += 1
        if failure.status in {STATUS_AUTH_ERROR, STATUS_RATE_LIMITED}:
            self._open_circuit(failure.detail)
        elif failure.transient:
            self._consecutive_failures += 1
            if self._consecutive_failures >= FAILURE_THRESHOLD:
                self._open_circuit(f"{FAILURE_THRESHOLD} fallos de red o de servidor seguidos")

    def _record_success(self) -> None:
        self.stats.successes += 1
        self._consecutive_failures = 0

    def _request(
        self,
        url: str,
        headers: dict[str, str],
        params: dict[str, str] | None = None,
    ) -> requests.Response:
        """GET con intervalo mínimo, tiempo de espera y reintentos acotados.

        Reintenta (espera exponencial de 1 s y 2 s) ante tiempos de espera, errores
        de conexión y ``5xx``; ante ``429`` solo si el proveedor indica un
        ``Retry-After`` razonable. ``401/403`` y el resto de ``4xx`` no se reintentan.
        """
        self.stats.network_lookups += 1
        attempts = self.max_retries + 1
        failure = _CTIError(STATUS_NETWORK_ERROR, "Sin intentos realizados", transient=True)
        for attempt in range(1, attempts + 1):
            self.rate_limiter.wait_if_needed()
            self.stats.http_requests += 1
            try:
                response = self.session.get(
                    url, headers=headers, params=params, timeout=self.timeout
                )
            except requests.Timeout:
                failure = _CTIError(
                    STATUS_NETWORK_ERROR,
                    f"Tiempo de espera agotado ({self.timeout:g} s)",
                    transient=True,
                )
            except requests.RequestException as exc:
                failure = _CTIError(
                    STATUS_NETWORK_ERROR,
                    f"Fallo de red ({type(exc).__name__})",
                    transient=True,
                )
            else:
                code = response.status_code
                if code in {401, 403}:
                    raise _CTIError(
                        STATUS_AUTH_ERROR, f"HTTP {code}: {self.PROVIDER} rechazó la clave de API"
                    )
                if code == 429:
                    wait = _retry_after_seconds(response)
                    failure = _CTIError(
                        STATUS_RATE_LIMITED,
                        f"HTTP 429: límite de tasa o cuota agotada en {self.PROVIDER}",
                        retry_after=wait,
                    )
                    if wait is None or wait > MAX_RETRY_AFTER_SECONDS:
                        raise failure
                elif code >= 500:
                    failure = _CTIError(
                        STATUS_HTTP_ERROR,
                        f"HTTP {code} devuelto por {self.PROVIDER}",
                        transient=True,
                    )
                else:
                    return response
            if attempt < attempts:
                delay = failure.retry_after
                if delay is None:
                    delay = min(MAX_BACKOFF_SECONDS, float(2 ** (attempt - 1)))
                self._sleep(delay)
        if attempts > 1:
            failure = _CTIError(
                failure.status,
                f"{failure.detail} tras {attempts} intentos",
                retry_after=failure.retry_after,
                transient=failure.transient,
            )
        raise failure

    def _failed(self, indicator: str, failure: _CTIError) -> CTIResult:
        self._record_failure(failure)
        return self._result(indicator, failure.status, detail=failure.detail)

    def _json_body(self, response: requests.Response) -> Any:
        try:
            return response.json()
        except ValueError as exc:
            raise _CTIError(
                STATUS_INVALID_RESPONSE, f"Respuesta JSON inválida de {self.PROVIDER}"
            ) from exc


class AbuseIPDBClient(_CTIHttpClient):
    """Reputación de direcciones IP públicas con la API v2 de AbuseIPDB."""

    PROVIDER = "AbuseIPDB"
    ENV_VAR = "ABUSEIPDB_API_KEY"
    INDICATOR_TYPE = "ip"
    DEFAULT_MIN_INTERVAL_SECONDS = ABUSEIPDB_MIN_INTERVAL_SECONDS

    def check_ip(self, ip_address: str, max_age_days: int = ABUSEIPDB_MAX_AGE_DAYS) -> CTIResult:
        """Consulta una IP; las no públicas se descartan sin llegar a la red."""
        classified = classify_ip(ip_address)
        if classified is None or not classified.is_public:
            return self._result(
                str(ip_address),
                STATUS_SKIPPED_NON_PUBLIC,
                VERDICT_NON_ROUTABLE,
                detail="IP no pública: no se envía a ningún proveedor externo.",
            )
        address = classified.address
        skipped = self._precheck(address)
        if skipped is not None:
            return skipped

        try:
            response = self._request(
                ABUSEIPDB_CHECK_URL,
                headers={"Key": self.api_key or "", "Accept": "application/json"},
                params={"ipAddress": address, "maxAgeInDays": str(max_age_days)},
            )
            if response.status_code != 200:
                raise _CTIError(STATUS_HTTP_ERROR, f"HTTP {response.status_code} de AbuseIPDB")
            body = self._json_body(response)
            data = body.get("data") if isinstance(body, dict) else None
            if not isinstance(data, dict):
                raise _CTIError(STATUS_INVALID_RESPONSE, "Respuesta de AbuseIPDB sin objeto data")
        except _CTIError as failure:
            return self._failed(address, failure)

        score = min(100, max(0, _as_int(data.get("abuseConfidenceScore"))))
        if score >= ABUSEIPDB_MALICIOUS_SCORE:
            verdict = VERDICT_MALICIOUS
        elif score >= ABUSEIPDB_SUSPICIOUS_SCORE:
            verdict = VERDICT_SUSPICIOUS
        else:
            verdict = VERDICT_CLEAN
        self._record_success()
        return self._result(
            address,
            STATUS_OK,
            verdict,
            score=score,
            summary={
                "abuse_confidence_score": score,
                "total_reports": _as_int(data.get("totalReports")),
                "country_code": _as_text(data.get("countryCode"), 8),
                "isp": _as_text(data.get("isp")),
                "usage_type": _as_text(data.get("usageType")),
                "is_tor": data.get("isTor") is True,
                "last_reported_at": _as_text(data.get("lastReportedAt"), 40),
            },
        )


class VirusTotalClient(_CTIHttpClient):
    """Reputación de hashes SHA-256 con la API v3 de VirusTotal."""

    PROVIDER = "VirusTotal"
    ENV_VAR = "VIRUSTOTAL_API_KEY"
    INDICATOR_TYPE = "sha256"
    DEFAULT_MIN_INTERVAL_SECONDS = VIRUSTOTAL_MIN_INTERVAL_SECONDS

    def check_sha256(self, sha256_hash: str) -> CTIResult:
        """Consulta un hash SHA-256; un hash desconocido para VirusTotal es un resultado válido."""
        digest = str(sha256_hash).strip().lower()
        if not _SHA256_RE.match(digest):
            return self._result(
                digest[:80],
                STATUS_SKIPPED_INVALID,
                detail="El indicador no es un SHA-256 válido (64 caracteres hexadecimales).",
            )
        skipped = self._precheck(digest)
        if skipped is not None:
            return skipped

        try:
            response = self._request(
                VIRUSTOTAL_FILE_URL.format(sha256=digest),
                headers={"x-apikey": self.api_key or "", "Accept": "application/json"},
            )
            if response.status_code == 404:
                self._record_success()
                return self._result(
                    digest,
                    STATUS_OK,
                    VERDICT_UNKNOWN_HASH,
                    score=0,
                    summary={"found_in_virustotal": False},
                )
            if response.status_code != 200:
                raise _CTIError(STATUS_HTTP_ERROR, f"HTTP {response.status_code} de VirusTotal")
            body = self._json_body(response)
            data = body.get("data") if isinstance(body, dict) else None
            attributes = data.get("attributes") if isinstance(data, dict) else None
            stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
            if not isinstance(stats, dict):
                raise _CTIError(
                    STATUS_INVALID_RESPONSE, "Respuesta de VirusTotal sin last_analysis_stats"
                )
        except _CTIError as failure:
            return self._failed(digest, failure)

        malicious = _as_int(stats.get("malicious"))
        suspicious = _as_int(stats.get("suspicious"))
        if malicious >= VT_MALICIOUS_ENGINES:
            verdict = VERDICT_MALICIOUS
        elif malicious >= 1 or suspicious >= 2:
            verdict = VERDICT_SUSPICIOUS
        else:
            verdict = VERDICT_CLEAN
        self._record_success()
        return self._result(
            digest,
            STATUS_OK,
            verdict,
            score=malicious,
            summary={
                "found_in_virustotal": True,
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": _as_int(stats.get("harmless")),
                "undetected": _as_int(stats.get("undetected")),
                "meaningful_name": _as_text(attributes.get("meaningful_name")),
                "type_description": _as_text(attributes.get("type_description")),
            },
        )


class CTIEnricher:
    """Fachada: caché SQLite primero, proveedor después y modo ``offline`` sin red."""

    def __init__(
        self,
        cache: CTICache | None = None,
        abuseipdb: AbuseIPDBClient | None = None,
        virustotal: VirusTotalClient | None = None,
        offline: bool = False,
    ) -> None:
        self.cache = cache if cache is not None else CTICache()
        self.abuseipdb = abuseipdb if abuseipdb is not None else AbuseIPDBClient()
        self.virustotal = virustotal if virustotal is not None else VirusTotalClient()
        self.offline = offline
        self.non_public_skipped = 0

    @property
    def mode(self) -> str:
        """``offline``, ``online`` (ambos proveedores operativos) o ``degraded``."""
        if self.offline:
            return "offline"
        clients = (self.abuseipdb, self.virustotal)
        if all(c.has_key and c.disabled_reason is None for c in clients):
            return "online"
        return "degraded"

    def enrich_ip(self, ip_address: str) -> CTIResult:
        """Enriquece una IP pública; las no públicas nunca llegan a caché ni a red."""
        classified = classify_ip(ip_address)
        if classified is None or not classified.is_public:
            self.non_public_skipped += 1
            return CTIResult(
                provider=AbuseIPDBClient.PROVIDER,
                indicator=str(ip_address),
                indicator_type="ip",
                status=STATUS_SKIPPED_NON_PUBLIC,
                verdict=VERDICT_NON_ROUTABLE,
                detail="IP no pública: no se envía a ningún proveedor externo.",
            )
        address = classified.address
        return self._enrich(self.abuseipdb, address, lambda: self.abuseipdb.check_ip(address))

    def enrich_sha256(self, sha256_hash: str) -> CTIResult:
        """Enriquece un hash SHA-256."""
        digest = str(sha256_hash).strip().lower()
        return self._enrich(self.virustotal, digest, lambda: self.virustotal.check_sha256(digest))

    def _enrich(
        self,
        client: _CTIHttpClient,
        indicator: str,
        fetch: Callable[[], CTIResult],
    ) -> CTIResult:
        client.note_indicator(indicator)
        cached = self.cache.get(client.PROVIDER, indicator)
        if cached is not None:
            client.stats.cache_hits += 1
            return cached
        if self.offline:
            client.stats.skipped_offline += 1
            return CTIResult(
                provider=client.PROVIDER,
                indicator=indicator,
                indicator_type=client.INDICATOR_TYPE,
                status=STATUS_SKIPPED_OFFLINE,
                verdict=VERDICT_UNVERIFIED,
                detail="Modo --offline: sin consultas salientes; solo caché local.",
            )
        result = fetch()
        self.cache.set(result)
        return result

    def summary(self) -> CTISummary:
        """Resumen del lote: modo, descartes y estado de cada proveedor."""
        providers = [self.abuseipdb.summary(), self.virustotal.summary()]
        return CTISummary(
            mode=self.mode,
            offline=self.offline,
            non_public_skipped=self.non_public_skipped,
            external_lookups=sum(p.stats.network_lookups for p in providers),
            providers=providers,
        )
