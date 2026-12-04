"""Extracción, validación y deduplicación de IoCs de una alerta Wazuh.

* **IPs:** se validan con :mod:`ipaddress` y solo las públicas se consideran aptas
  para consultas externas. Las privadas RFC 1918, loopback, link-local, multicast,
  CGNAT, no especificadas y reservadas se separan en ``non_public_ips`` y nunca
  salen del equipo, de modo que la topología interna no se filtra a ninguna API.
* **Dominios:** se extraen de URLs y de campos DNS/Sysmon; se listan para revisión
  manual y no se envían a ningún proveedor.
* **Hashes:** SHA-256 de ``data.win.eventdata.hashes`` y campos equivalentes.
* **Comandos:** líneas de comando con sus indicadores y decodificación defensiva
  (solo en memoria, sin ejecutar nada) de ``-EncodedCommand`` de PowerShell.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from .fields import get_field, get_nested, sanitize_text, truncate

MAX_COMMAND_CHARS = 2000
MAX_DECODED_CHARS = 2000
MAX_BASE64_CHARS = 32_768
MAX_ITEMS_PER_TYPE = 50

_RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_TEXT_RE = re.compile(rf"(?<![\w.]){_OCTET}(?:\.{_OCTET}){{3}}(?!\w|\.\d)")
_VERSION_CONTEXT_RE = re.compile(r"(?i)(?:\bv|version|ver\.?)\s*[:=]?\s*$")
_URL_HOST_RE = re.compile(
    r"(?i)\b(?:https?|ftp|wss?)://(?:[^\s/?#@'\"<>\\]+@)?"
    r"(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::\d{1,5})?"
)
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)
# Sufijos que no se resuelven en Internet público: nunca son un IoC externo.
_NON_PUBLIC_SUFFIXES = frozenset(
    {
        "local",
        "localhost",
        "localdomain",
        "lan",
        "internal",
        "intranet",
        "corp",
        "home",
        "private",
        "test",
        "invalid",
        "arpa",
    }
)
_SHA256_IN_HASHES_RE = re.compile(r"(?i)(?<![0-9a-f])SHA256=([0-9a-f]{64})(?![0-9a-f])")
_SHA256_RE = re.compile(r"(?i)(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])")

_PS_FLAGS = (
    "e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
    "encodedcomm|encodedcomma|encodedcomman|encodedcommand"
)
# PowerShell acepta como prefijo de parámetro "-", "/" y los guiones tipográficos
# U+2013, U+2014 y U+2015 (misma lista que la regla 100001 de Wazuh).
_DASHES = "".join(chr(code) for code in (0x2013, 0x2014, 0x2015))
_PS_PARAM_PREFIX = rf"[-/{_DASHES}]"
_PS_ENCODED_RE = re.compile(
    rf"(?i)(?:^|\s)({_PS_PARAM_PREFIX}(?:{_PS_FLAGS}))\s+"
    rf"(?:\\?[\"'])?([A-Za-z0-9+/=]{{16,{MAX_BASE64_CHARS}}})"
)
_PS_CONTEXT_RE = re.compile(r"(?i)powershell|pwsh")
_PS_ORIGINAL_NAME_RE = re.compile(r"(?i)^(?:powershell\.exe|pwsh\.dll)$")

_RUN_KEY_RE = re.compile(r"(?i)\\(?:run|runonce|runonceex|runservices|runservicesonce)\\")
_TASK_ELEMENT_RE = re.compile(r"(?is)<(Command|Arguments|UserId|RunLevel)>(.*?)</\1>")
_TASK_ELEMENT_NAMES = {
    "command": "Command",
    "arguments": "Arguments",
    "userid": "UserId",
    "runlevel": "RunLevel",
}

#: Rutas escribibles por el usuario (``Temp``, ``AppData``, ``Users\Public``...).
USER_WRITABLE_RE = re.compile(
    r"(?i)(?:\\users\\public\\|\\users\\[^\\]+\\(?:appdata|downloads|desktop)\\|"
    r"\\appdata\\|\\temp\\|\\tmp\\|\\programdata\\|\\perflogs\\|"
    r"%(?:temp|tmp|appdata|localappdata|public|programdata)%)"
)
#: Extensiones de scripts que no deberían aparecer como programa de autoarranque.
SCRIPT_EXTENSION_RE = re.compile(r"(?i)\.(?:cmd|bat|vbs|vbe|ps1|js|jse|wsf|hta)\b")

# Indicadores de línea de comandos tomados de los pasos de triaje del playbook
# (secciones 3.1 a 3.4). Son coincidencias de patrón que el analista debe verificar.
_INDICATORS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "encoded_command",
        "Parámetro -EncodedCommand (o abreviatura)",
        re.compile(
            rf"(?i)(?:^|\s){_PS_PARAM_PREFIX}(?:{_PS_FLAGS})\s+(?:\\?[\"'])?[A-Za-z0-9+/=]{{16,}}"
        ),
    ),
    (
        "execution_policy_bypass",
        "ExecutionPolicy Bypass",
        re.compile(r"(?i)(?:^|\s)[-/](?:ep|ex\w*)\s+(?:bypass|unrestricted)\b"),
    ),
    (
        "hidden_window",
        "Ventana oculta (WindowStyle Hidden)",
        re.compile(r"(?i)(?:^|\s)[-/]w\w*\s+hidden\b"),
    ),
    (
        "invoke_expression",
        "Ejecución dinámica (IEX / Invoke-Expression)",
        re.compile(r"(?i)\b(?:iex|invoke-expression)\b"),
    ),
    (
        "download_cradle",
        "Descarga remota (DownloadString, WebClient, Invoke-WebRequest...)",
        re.compile(
            r"(?i)\b(?:downloadstring|downloadfile|downloaddata|net\.webclient|"
            r"invoke-webrequest|invoke-restmethod|start-bitstransfer)\b|\b(?:iwr|curl|wget)\s"
        ),
    ),
    (
        "nested_base64",
        "FromBase64String anidado",
        re.compile(r"(?i)\bfrombase64string\b"),
    ),
    (
        "amsi_reference",
        "Referencia a AMSI",
        re.compile(r"(?i)\bamsi\w*"),
    ),
    (
        "credential_tool",
        "Herramienta de credenciales (Invoke-Mimikatz, sekurlsa)",
        re.compile(r"(?i)\b(?:invoke-mimikatz|mimikatz|sekurlsa)\b"),
    ),
    (
        "defender_tampering",
        "Cambio de exclusiones o protección de Microsoft Defender",
        re.compile(r"(?i)\b(?:add|set)-mppreference\b[^;|]*?-(?:exclusion\w*|disable\w*)"),
    ),
    (
        "lsass_dump",
        "Volcado de LSASS (comsvcs/MiniDump/procdump)",
        re.compile(
            r"(?i)comsvcs(?:\.dll)?[^;|]*minidump|\bprocdump\w*\b[^;|]*\blsass\b|"
            r"\bminidumpwritedump\b"
        ),
    ),
    ("user_writable_path", "Ruta escribible por el usuario", USER_WRITABLE_RE),
)

INDICATOR_LABELS: dict[str, str] = {code: label for code, label, _ in _INDICATORS}


@dataclass(frozen=True, slots=True)
class IPClassification:
    """Resultado de clasificar una dirección IP."""

    address: str
    is_public: bool
    reason: str


@dataclass(frozen=True, slots=True)
class NonPublicIP:
    """IP descartada para consultas externas y la razón del descarte."""

    address: str
    reason: str


@dataclass(frozen=True, slots=True)
class CommandEvidence:
    """Línea de comando (o acción) extraída de la alerta, con sus indicadores."""

    field: str
    text: str
    truncated: bool
    indicators: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DecodedPowerShell:
    """Contenido de un ``-EncodedCommand`` decodificado en memoria (no se ejecuta)."""

    flag: str
    encoded_chars: int
    text: str
    truncated: bool
    indicators: tuple[str, ...]


@dataclass(slots=True)
class ExtractedIoCs:
    """Conjunto deduplicado de indicadores extraídos de una alerta."""

    public_ips: list[str] = field(default_factory=list)
    non_public_ips: list[NonPublicIP] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    sha256_hashes: list[str] = field(default_factory=list)
    commands: list[CommandEvidence] = field(default_factory=list)
    decoded_powershell: list[DecodedPowerShell] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serializa los indicadores a estructuras compatibles con JSON."""
        return asdict(self)


def _non_public_reason(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Devuelve el motivo por el que ``ip`` no es pública o ``None`` si lo es."""
    if ip.is_unspecified:
        return "no especificada"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.version == 4:
        if any(ip in network for network in _RFC1918_NETWORKS):
            return "RFC 1918, red privada"
        if ip in _CGNAT_NETWORK:
            return "CGNAT 100.64.0.0/10, espacio compartido"
    if ip.is_reserved:
        return "reservada por la IANA"
    if ip.is_private:
        return "privada o de uso especial"
    if not ip.is_global:
        return "no global"
    return None


def classify_ip(value: object) -> IPClassification | None:
    """Valida ``value`` como IPv4/IPv6 y la clasifica como pública o no pública.

    Devuelve ``None`` si no es una dirección IP válida. Las direcciones IPv4
    mapeadas en IPv6 (``::ffff:a.b.c.d``) se evalúan como la IPv4 que contienen.
    """
    if not isinstance(value, str):
        return None
    candidate = value.strip().strip("[]\"'(),;")
    if not candidate:
        return None
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    reason = _non_public_reason(ip)
    return IPClassification(str(ip), reason is None, reason or "pública")


def is_public_ip(value: object) -> bool:
    """Indica si ``value`` es una IP pública enrutable (apta para consulta externa)."""
    classified = classify_ip(value)
    return classified is not None and classified.is_public


def normalize_domain(value: object) -> str | None:
    """Devuelve el dominio en minúsculas si es un FQDN público plausible."""
    if not isinstance(value, str):
        return None
    candidate = value.strip().strip(".").lower()
    if not _DOMAIN_RE.match(candidate):
        return None
    if candidate.rsplit(".", 1)[-1] in _NON_PUBLIC_SUFFIXES:
        return None
    return candidate


def find_command_indicators(text: str) -> tuple[str, ...]:
    """Códigos de los indicadores (``INDICATOR_LABELS``) presentes en ``text``."""
    return tuple(code for code, _label, pattern in _INDICATORS if pattern.search(text))


def decode_powershell_encoded_command(
    command_line: str,
    *,
    assume_powershell: bool = False,
) -> DecodedPowerShell | None:
    """Decodifica en memoria el Base64 UTF-16LE de ``-EncodedCommand`` (y abreviaturas).

    Solo convierte bytes en texto: no ejecuta, interpreta ni importa nada del
    contenido. Se limita a líneas que mencionan PowerShell (o a ``assume_powershell``
    cuando el evento lo identifica por ``originalFileName``) y descarta resultados que
    no parecen texto UTF-16LE legible, para no mostrar basura como si fuese un script.
    """
    if not isinstance(command_line, str) or not command_line:
        return None
    if not assume_powershell and not _PS_CONTEXT_RE.search(command_line):
        return None
    match = _PS_ENCODED_RE.search(command_line)
    if match is None:
        return None

    flag, token = match.group(1), match.group(2)
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw or len(raw) % 2:
        return None

    text = sanitize_text(raw.decode("utf-16-le", errors="replace")).strip()
    if not text:
        return None
    latin_chars = sum(1 for char in text if ord(char) < 0x250)
    if latin_chars / len(text) < 0.85:
        return None

    shown, truncated = truncate(text, MAX_DECODED_CHARS)
    indicators = tuple(code for code in find_command_indicators(text) if code != "encoded_command")
    return DecodedPowerShell(
        flag=flag.strip(),
        encoded_chars=len(token),
        text=shown,
        truncated=truncated,
        indicators=indicators,
    )


def parse_task_content(task_content: str) -> dict[str, list[str]]:
    """Extrae ``Command``, ``Arguments``, ``UserId`` y ``RunLevel`` del XML de una tarea.

    Windows entrega la definición de la tarea (evento 4698) con las entidades HTML
    escapadas (``&lt;Command&gt;``); se desescapan antes de analizarla.
    """
    unescaped = html.unescape(task_content)
    found: dict[str, list[str]] = {name: [] for name in _TASK_ELEMENT_NAMES.values()}
    for element, value in _TASK_ELEMENT_RE.findall(unescaped):
        text = sanitize_text(value).strip()
        if text:
            found[_TASK_ELEMENT_NAMES[element.lower()]].append(text)
    return found


class _Collector:
    """Acumula IoCs sin duplicados y con un tope por tipo."""

    def __init__(self) -> None:
        self.iocs = ExtractedIoCs()
        self._seen_non_public: set[str] = set()

    def add_ip(self, value: object) -> None:
        classified = classify_ip(value)
        if classified is None:
            return
        if classified.is_public:
            self._append(self.iocs.public_ips, classified.address)
        elif (
            classified.address not in self._seen_non_public
            and len(self._seen_non_public) < MAX_ITEMS_PER_TYPE
        ):
            self._seen_non_public.add(classified.address)
            self.iocs.non_public_ips.append(NonPublicIP(classified.address, classified.reason))

    def add_domain(self, value: object) -> None:
        domain = normalize_domain(value)
        if domain is not None:
            self._append(self.iocs.domains, domain)

    def add_host(self, value: str) -> None:
        """Registra un host de URL como IP (si lo es) o como dominio."""
        if classify_ip(value) is not None:
            self.add_ip(value)
        else:
            self.add_domain(value)

    def add_sha256(self, value: str) -> None:
        self._append(self.iocs.sha256_hashes, value.lower())

    def scan_text(self, text: str) -> None:
        """Busca IPv4 literales y hosts de URL en texto libre."""
        for match in _IPV4_TEXT_RE.finditer(text):
            before = text[max(0, match.start() - 16) : match.start()]
            if not _VERSION_CONTEXT_RE.search(before):
                self.add_ip(match.group(0))
        for match in _URL_HOST_RE.finditer(text):
            self.add_host(match.group(1).strip("[]"))

    @staticmethod
    def _append(target: list[str], value: str) -> None:
        if value not in target and len(target) < MAX_ITEMS_PER_TYPE:
            target.append(value)


def _add_command(
    collector: _Collector,
    field_name: str,
    text: str,
    *,
    assume_powershell: bool,
) -> None:
    """Registra una línea de comando, sus indicadores y su contenido decodificado."""
    if len(collector.iocs.commands) >= MAX_ITEMS_PER_TYPE:
        return
    collector.scan_text(text)
    shown, truncated = truncate(text, MAX_COMMAND_CHARS)
    collector.iocs.commands.append(
        CommandEvidence(field_name, shown, truncated, find_command_indicators(text))
    )
    decoded = decode_powershell_encoded_command(text, assume_powershell=assume_powershell)
    if decoded is not None and decoded not in collector.iocs.decoded_powershell:
        collector.iocs.decoded_powershell.append(decoded)
        collector.scan_text(decoded.text)


def _collect_dns(collector: _Collector, alert: Mapping[str, Any]) -> None:
    """Extrae dominios e IPs de los campos DNS y de conexión de Sysmon (EID 3 y 22)."""
    collector.add_domain(get_field(alert, "queryName"))
    hostname = get_field(alert, "destinationHostname")
    if hostname:
        collector.add_host(hostname)
    results = get_field(alert, "queryResults")
    if not results:
        return
    for token in results.split(";"):
        entry = re.sub(r"(?i)^type:\s*\d+\s+", "", token.strip())
        if entry:
            collector.add_host(entry)


def extract_iocs(alert: Mapping[str, Any]) -> ExtractedIoCs:
    """Extrae los IoCs de una alerta Wazuh (diccionario tal como llega de ``alerts.json``).

    La IP del propio agente (``agent.ip``) no es un indicador y no se incluye.
    """
    collector = _Collector()
    if not isinstance(alert, Mapping):
        return collector.iocs

    for name in ("srcip", "dstip", "src_ip", "dst_ip"):
        collector.add_ip(get_nested(alert, "data", name))
    for name in ("sourceIp", "destinationIp", "ipAddress"):
        collector.add_ip(get_field(alert, name))
    _collect_dns(collector, alert)

    original_name = get_field(alert, "originalFileName") or ""
    is_powershell = bool(_PS_ORIGINAL_NAME_RE.match(original_name))
    for name in ("commandLine", "parentCommandLine"):
        text = get_field(alert, name)
        if text:
            _add_command(collector, name, text, assume_powershell=is_powershell)

    target_object = get_field(alert, "targetObject") or ""
    details = get_field(alert, "details")
    if details and _RUN_KEY_RE.search(target_object + "\\"):
        _add_command(collector, "details", details, assume_powershell=False)

    task_content = get_field(alert, "taskContent")
    if task_content:
        parsed_task = parse_task_content(task_content)
        for element in ("Command", "Arguments"):
            for value in parsed_task[element]:
                _add_command(collector, f"taskContent.{element}", value, assume_powershell=False)

    # En eventos de Windows, full_log repite todo el evento (FileVersion, GUID...) y
    # produciría falsos positivos; en syslog/auth.log es la única fuente de texto.
    decoder = str(get_nested(alert, "decoder", "name") or "").lower()
    full_log = alert.get("full_log")
    if decoder != "windows_eventchannel" and isinstance(full_log, str):
        collector.scan_text(sanitize_text(full_log))

    hashes = get_field(alert, "hashes")
    if hashes:
        for match in _SHA256_IN_HASHES_RE.finditer(hashes):
            collector.add_sha256(match.group(1))
    for name in ("sha256", "sha256Hash"):
        direct = get_field(alert, name)
        direct_match = _SHA256_RE.fullmatch(direct) if direct else None
        if direct_match:
            collector.add_sha256(direct_match.group(1))
    syscheck_hash = get_nested(alert, "syscheck", "sha256_after")
    if isinstance(syscheck_hash, str) and _SHA256_RE.fullmatch(syscheck_hash.strip()):
        collector.add_sha256(syscheck_hash.strip())

    return collector.iocs
