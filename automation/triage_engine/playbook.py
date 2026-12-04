"""Vínculo entre las alertas y ``playbooks/incident_response_playbook.md`` (NIST SP 800-61).

El playbook es la fuente de verdad y pertenece a Detection Engineering: este módulo
**no lo copia ni lo modifica**; resume en una línea por fase lo que ya dice cada
escenario y enlaza a la sección exacta. Cuando el archivo existe en el repositorio,
los títulos de sección (y por tanto las anclas de los enlaces) se leen de él; si no,
se usan los títulos de la versión revisada de la Fase 5.

Las "señales" que calcula :func:`analyze_alert` son coincidencias de patrón sobre
los campos que el propio playbook manda revisar. Ayudan al analista L1 a priorizar,
pero no sustituyen su criterio ni cierran alertas por sí solas.

Autor: Isaac Sánchez Samaniego
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .fields import get_field, inline_value, truncate, windows_basename
from .ingestion import Alert
from .ioc_extractor import (
    INDICATOR_LABELS,
    SCRIPT_EXTENSION_RE,
    USER_WRITABLE_RE,
    ExtractedIoCs,
    parse_task_content,
)

PLAYBOOK_RELATIVE_PATH = "playbooks/incident_response_playbook.md"
MAX_FIELD_CHARS = 500

#: Títulos de sección de la versión revisada del playbook (respaldo si no se puede leer).
DEFAULT_HEADINGS: dict[str, str] = {
    "0": "0. Cómo usar este playbook",
    "1": "1. Preparación (común a todos los escenarios)",
    "2": "2. Detección y análisis (común)",
    "3.1": "3.1 Acceso a la memoria de LSASS — `100002` (`T1003.001`, nivel 14)",
    "3.2": "3.2 PowerShell con comando codificado — `100001` (`T1059.001`, nivel 12)",
    "3.3": "3.3 Persistencia en claves de autoarranque — `100003` (`T1547.001`, nivel 10)",
    "3.4": (
        "3.4 Tarea programada con acción sospechosa — `100004` y `100014` (`T1053.005`, nivel 10)"
    ),
    "3.5": "3.5 Fuerza bruta SSH — `100005` y `100015` (`T1110.001`, nivel 10)",
    "4": "4. Actividad post-incidente (común)",
}

_HEADING_RE = re.compile(r"^#{2,3}\s+(\d+(?:\.\d+)?)\.?\s")

#: Prioridad inicial de la tabla de la sección 0 del playbook.
TABLE_PRIORITY: dict[str, str] = {
    "100002": "P1",
    "100001": "P2",
    "100003": "P3",
    "100004": "P3",
    "100014": "P3",
    "100005": "P3",
    "100015": "P3",
}

COMMON_PREPARATION = (
    "Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y "
    "reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la "
    "evidencia antes de contener."
)
COMMON_POST_INCIDENT = (
    "Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, "
    "excepciones y playbook, y registro en el ticket de los tiempos reales medidos "
    "(detección, triaje, escalado, contención y cierre)."
)


@dataclass(frozen=True, slots=True)
class Scenario:
    """Escenario de la sección 3 del playbook con su resumen por fase NIST."""

    key: str
    section: str
    title: str
    technique: str
    analysis: str
    response: str


SCENARIOS: dict[str, Scenario] = {
    "lsass": Scenario(
        "lsass",
        "3.1",
        "Acceso a la memoria de LSASS",
        "T1003.001",
        analysis=(
            "Verifica la ruta completa (`sourceImage`), el destino, la máscara "
            "(`grantedAccess`) y la pila (`callTrace`) frente a `tuning/TUNING_LOG.md`. "
            "Escala ya si el origen está en una ruta escribible por el usuario, si "
            "`callTrace` contiene `UNKNOWN(...)`, si hay un `.dmp` reciente del mismo "
            "proceso (Sysmon EID 11) o si su línea de comandos contiene `sekurlsa`, "
            "`MiniDump`, `comsvcs.dll`, `procdump` con `-ma` o `lsass`."
        ),
        response=(
            "L2/IR, con autorización: aislar el endpoint, terminar el proceso origen "
            "tras preservar la evidencia, no iniciar sesión con cuentas privilegiadas, "
            "eliminar la herramienta y los volcados, restablecer las credenciales con "
            "sesión en el equipo y restaurar desde un snapshot limpio; reforzar "
            "`RunAsPPL` y Credential Guard."
        ),
    ),
    "powershell": Scenario(
        "powershell",
        "3.2",
        "PowerShell con comando codificado",
        "T1059.001",
        analysis=(
            "Decodifica el Base64 (UTF-16LE) sin ejecutarlo y busca `IEX`, "
            "`DownloadString`, `Net.WebClient`, `Invoke-WebRequest`, otro "
            "`FromBase64String`, AMSI, `Invoke-Mimikatz` y `Add-MpPreference "
            "-ExclusionPath`. Revisa padre, usuario, procesos hijos y red (Sysmon EID 1, "
            "3 y 22). Escala ante descarga o ejecución remota, ofuscación adicional, "
            "binario renombrado, padre de riesgo o contenido ininteligible."
        ),
        response=(
            "L2/IR: aislar el endpoint, terminar el proceso y sus hijos, bloquear los "
            "dominios e IP del contenido, eliminar los archivos descargados (EID 11) y la "
            "persistencia creada (escenarios 3.3 y 3.4); restaurar el equipo si hubo "
            "herramientas de terceros."
        ),
    ),
    "registry_run": Scenario(
        "registry_run",
        "3.3",
        "Persistencia en claves de autoarranque",
        "T1547.001",
        analysis=(
            "Revisa `targetObject`, `details` (programa que se ejecutará), `image` "
            "(proceso escritor) y `user`. Escala si `details` apunta a una ruta "
            "escribible por el usuario o a un script, o si escribió `reg.exe`, "
            "`powershell.exe` o un binario desconocido sin instalación asociada; si es "
            "un instalador o actualizador conocido en `Program Files`, probable falso "
            "positivo (verifica el inventario)."
        ),
        response=(
            "L2/IR: exportar el valor como evidencia y eliminarlo, calcular el SHA-256 "
            "del programa referenciado y eliminarlo, revisar otras ubicaciones de "
            "autoarranque y comprobar tras un reinicio controlado que no reaparece."
        ),
    ),
    "scheduled_task": Scenario(
        "scheduled_task",
        "3.4",
        "Tarea programada con acción sospechosa",
        "T1053.005",
        analysis=(
            "Revisa la acción (`/tr` de `schtasks` o `Command` y `Arguments` del evento "
            "4698), el nombre, `RunLevel` y la cuenta. Escala si la acción ejecuta un "
            "intérprete o un archivo en `Temp`, `AppData`, `Users\\Public` o "
            "`ProgramData`, si imita una tarea de Microsoft fuera de `\\Microsoft\\Windows\\` "
            "o si usa `HighestAvailable` o `SYSTEM` sin justificación."
        ),
        response=(
            "L2/IR: exportar la definición (`schtasks /query /tn <nombre> /xml`), "
            "deshabilitar y eliminar la tarea, calcular el SHA-256 de la acción y "
            "eliminarla, y revisar las tareas creadas en el mismo intervalo."
        ),
    ),
    "ssh_bruteforce": Scenario(
        "ssh_bruteforce",
        "3.5",
        "Fuerza bruta SSH",
        "T1110.001",
        analysis=(
            "Primero comprueba si hubo un acceso correcto desde la misma IP tras los "
            "fallos (`rule.id:5715` o `rule.id:40112` con el mismo `data.srcip`): si lo "
            "hubo, P1 y escalar ya. Distingue usuarios inexistentes (`100005`) de "
            "usuarios reales (`100015`), valida si la IP es un escáner autorizado y "
            "busca la misma IP en otros endpoints."
        ),
        response=(
            "L2/IR: bloquear la IP de origen en el firewall del endpoint o del "
            "perímetro y deshabilitar la cuenta si hubo acceso correcto; revisar "
            "`authorized_keys`, `crontab` y los procesos de la cuenta; preferir "
            "autenticación por clave, limitar `MaxAuthTries` y restringir el origen."
        ),
    ),
}

GENERIC_ANALYSIS = (
    "Sigue la sección 2 del playbook: contexto de la alerta, ventana de ±15 minutos del "
    "mismo endpoint, árbol de procesos, actividad asociada y clasificación (verdadero "
    "positivo, falso positivo conocido o nuevo, indeterminado)."
)
GENERIC_RESPONSE = (
    "Sin escenario específico en el playbook: escala a L2/IR si no puedes descartarla "
    "en el tiempo objetivo (lo indeterminado se trata como verdadero positivo)."
)

RULE_SCENARIOS: dict[str, str] = {
    "100001": "powershell",
    "100002": "lsass",
    "100003": "registry_run",
    "100004": "scheduled_task",
    "100014": "scheduled_task",
    "100005": "ssh_bruteforce",
    "100015": "ssh_bruteforce",
}

#: Equivalencia por técnica ATT&CK para reglas nativas de Wazuh (p. ej. 92057, 92900, 5712).
TECHNIQUE_SCENARIOS: dict[str, str] = {
    "T1059.001": "powershell",
    "T1003.001": "lsass",
    "T1547.001": "registry_run",
    "T1053.005": "scheduled_task",
    "T1110.001": "ssh_bruteforce",
    "T1110": "ssh_bruteforce",
}


@dataclass(frozen=True, slots=True)
class ExceptionRule:
    """Excepción quirúrgica de la Fase 5 (regla hija con ``level="0"``)."""

    rule_id: str
    parent_rule: str
    scenario_key: str
    profile: str


EXCEPTION_RULES: dict[str, ExceptionRule] = {
    "100017": ExceptionRule(
        "100017",
        "100003",
        "registry_run",
        "`msedge.exe` de `Program Files (x86)\\Microsoft\\Edge\\Application` escribiendo "
        "`Run\\MicrosoftEdgeAutoLaunch_<32 hex>` con `--no-startup-window --win-session-start`",
    ),
    "100018": ExceptionRule(
        "100018",
        "100002",
        "lsass",
        "`wazuh-agent.exe` de `Program Files (x86)\\ossec-agent` (`SYSTEM`) hacia `lsass.exe` "
        "con `0x1410` o `0x1fffff` y `callTrace` íntegro con marco del propio agente "
        "(`wazuh-agent.exe`, `syscollector.dll` o `sysinfo.dll`)",
    ),
    "100019": ExceptionRule(
        "100019",
        "100002",
        "lsass",
        "`MsMpEng.exe` de Windows Defender (`SYSTEM`) hacia `lsass.exe` con `0x1010` y "
        "`callTrace` con `mpengine.dll` en `Definition Updates`",
    ),
    "100020": ExceptionRule(
        "100020",
        "100002",
        "lsass",
        "`taskhostw.exe` (`SYSTEM`) hacia `lsass.exe` con `0x1410` y `callTrace` íntegro en "
        "`C:\\Windows` con `System32\\DeviceDirectoryClient.dll` y `System32\\dxdiagn.dll`",
    ),
    "100021": ExceptionRule(
        "100021",
        "92900",
        "lsass",
        "`svchost.exe` (`SYSTEM`) hacia `lsass.exe` con `0x101000` y `callTrace` íntegro bajo "
        "`C:\\Windows` (hija de la nativa `92900`)",
    ),
}
EXCEPTION_ID_RANGE = range(100017, 100030)

#: Binarios cubiertos por excepciones sobre LSASS.
LSASS_EXCEPTION_BINARIES: dict[str, str] = {
    "wazuh-agent.exe": "100018",
    "msmpeng.exe": "100019",
    "taskhostw.exe": "100020",
    "svchost.exe": "100021",
}

_RISKY_PARENTS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "iexplore.exe",
        "brave.exe",
        "wmiprvse.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
    }
)
_RUN_KEY_WRITERS = frozenset(
    {"reg.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
)
_DECODED_RISK_CODES = frozenset(
    {
        "invoke_expression",
        "download_cradle",
        "nested_base64",
        "amsi_reference",
        "credential_tool",
        "defender_tampering",
    }
)
_INTERPRETER_RE = re.compile(
    r"(?i)(?:^|[\s\"'\\/])(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|"
    r"certutil|bitsadmin)(?:\.exe)?\b"
)
_SCHTASKS_OPTION_RE = {
    "tn": re.compile(r"(?i)(?:^|\s)[-/]tn\s+(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)"),
    "tr": re.compile(r"(?i)(?:^|\s)[-/]tr\s+(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)"),
    "sc": re.compile(r"(?i)(?:^|\s)[-/]sc\s+(\S+)"),
    "ru": re.compile(r"(?i)(?:^|\s)[-/]ru\s+(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)"),
}
_SYSTEM_ACCOUNT_RE = re.compile(r"(?i)^(?:nt authority\\)?system$|^s-1-5-18$")
_MICROSOFT_NAME_RE = re.compile(r"(?i)microsoft|windows|msedge|onedrive|google|adobe")

_ACCESS_RIGHTS: tuple[tuple[int, str], ...] = (
    (0x0010, "PROCESS_VM_READ"),
    (0x0020, "PROCESS_VM_WRITE"),
    (0x0040, "PROCESS_DUP_HANDLE"),
    (0x0400, "PROCESS_QUERY_INFORMATION"),
    (0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"),
    (0x100000, "SYNCHRONIZE"),
)
_PROCESS_ALL_ACCESS = 0x1FFFFF


@dataclass(frozen=True, slots=True)
class ScenarioMatch:
    """Escenario del playbook asociado a una alerta y la forma de la asociación."""

    scenario: Scenario
    matched_by: str
    exception: ExceptionRule | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """Señal automática que el analista L1 debe verificar."""

    code: str
    severity: str
    text: str
    reference: str

    def to_dict(self) -> dict[str, str]:
        """Serializa la señal a un diccionario compatible con JSON."""
        return asdict(self)


def is_exception_rule(rule_id: str) -> bool:
    """Indica si el ID pertenece al rango de excepciones de la Fase 5 (100017 a 100029)."""
    return rule_id.isdigit() and int(rule_id) in EXCEPTION_ID_RANGE


def rule_origin(rule_id: str) -> str:
    """Clasifica la regla: excepción de calibración, local del laboratorio o nativa."""
    if is_exception_rule(rule_id):
        return "excepción de calibración (Fase 5)"
    if rule_id.isdigit() and int(rule_id) >= 100000:
        return "regla local del laboratorio"
    return "regla nativa de Wazuh"


def resolve_scenario(rule_id: str, mitre_ids: tuple[str, ...] = ()) -> ScenarioMatch | None:
    """Asocia una alerta a un escenario por ID de regla, excepción o técnica ATT&CK."""
    rule_key = str(rule_id).strip()
    if rule_key in RULE_SCENARIOS:
        return ScenarioMatch(SCENARIOS[RULE_SCENARIOS[rule_key]], "regla")
    exception = EXCEPTION_RULES.get(rule_key)
    if exception is not None:
        return ScenarioMatch(SCENARIOS[exception.scenario_key], "excepción", exception)
    for technique in mitre_ids:
        key = TECHNIQUE_SCENARIOS.get(technique)
        if key is not None:
            return ScenarioMatch(SCENARIOS[key], "técnica")
    return None


def github_slug(heading: str) -> str:
    """Ancla que GitHub genera para un encabezado Markdown."""
    text = heading.replace("`", "").replace("*", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def load_playbook_headings(playbook_path: Path | None) -> dict[str, str]:
    """Títulos de sección (``"3.1"`` -> encabezado) leídos del playbook si existe."""
    headings = dict(DEFAULT_HEADINGS)
    if playbook_path is None or not playbook_path.is_file():
        return headings
    try:
        text = playbook_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return headings
    for line in text.splitlines():
        match = _HEADING_RE.match(line)
        if match:
            headings[match.group(1)] = line.lstrip("#").strip()
    return headings


@dataclass(frozen=True, slots=True)
class PlaybookRef:
    """Genera enlaces Markdown a las secciones del playbook desde el informe."""

    href: str | None
    headings: Mapping[str, str]

    def link(self, section: str, label: str | None = None) -> str:
        """Enlace a la sección; sin ruta relativa válida, solo el texto de la referencia."""
        text = label or f"§{section}"
        heading = self.headings.get(section)
        if self.href is None or heading is None:
            return text
        return f"[{text}]({self.href}#{github_slug(heading)})"

    @property
    def file_link(self) -> str:
        """Enlace al archivo completo del playbook."""
        if self.href is None:
            return f"`{PLAYBOOK_RELATIVE_PATH}`"
        return f"[`{PLAYBOOK_RELATIVE_PATH}`]({self.href})"


def default_repo_root() -> Path:
    """Raíz del repositorio según la ubicación del paquete (``<raíz>/automation/...``)."""
    return Path(__file__).resolve().parents[2]


def build_playbook_ref(output_dir: Path, repo_root: Path | None = None) -> PlaybookRef:
    """Crea la referencia al playbook para informes escritos en ``output_dir``.

    El enlace es relativo a ``output_dir`` y solo se genera si ese directorio está
    dentro del repositorio; así el informe nunca contiene rutas absolutas locales.
    """
    root = (repo_root or default_repo_root()).resolve()
    headings = load_playbook_headings(root / PLAYBOOK_RELATIVE_PATH)
    target_dir = output_dir.resolve()
    if root != target_dir and root not in target_dir.parents:
        return PlaybookRef(None, headings)
    try:
        relative = os.path.relpath(root / PLAYBOOK_RELATIVE_PATH, start=target_dir)
    except ValueError:
        return PlaybookRef(None, headings)
    return PlaybookRef(Path(relative).as_posix(), headings)


def decode_granted_access(mask: str) -> tuple[str, bool] | None:
    """Describe una máscara ``GrantedAccess`` y si concede leer o duplicar memoria de LSASS."""
    try:
        value = int(mask, 16)
    except ValueError:
        return None
    if value == _PROCESS_ALL_ACCESS:
        return "PROCESS_ALL_ACCESS", True
    names = [name for bit, name in _ACCESS_RIGHTS if value & bit]
    known = sum(bit for bit, _ in _ACCESS_RIGHTS if value & bit)
    if value & ~known:
        names.append(f"otros bits 0x{value & ~known:x}")
    return " + ".join(names) or "sin derechos conocidos", bool(value & 0x50)


def summarize_call_trace(trace: str) -> str:
    """Resume un ``callTrace`` de Sysmon: módulos distintos, entradas y ``UNKNOWN``."""
    entries = [part for part in trace.split("|") if part]
    unknown = sum(1 for entry in entries if "UNKNOWN(" in entry.upper())
    modules: list[str] = []
    for entry in entries:
        if "UNKNOWN(" in entry.upper():
            continue  # memoria no respaldada por un módulo: no hay nombre de módulo
        name = windows_basename(entry.rsplit("+", 1)[0])
        if name and name.lower() not in {m.lower() for m in modules}:
            modules.append(name)
    shown = ", ".join(modules[:8]) + (" …" if len(modules) > 8 else "")
    return f"{len(entries)} entradas, {unknown} UNKNOWN; módulos: {shown or 'ninguno'}"


def _schtasks_options(command_line: str) -> dict[str, str]:
    options: dict[str, str] = {}
    for name, pattern in _SCHTASKS_OPTION_RE.items():
        match = pattern.search(command_line)
        if match:
            options[name] = match.group(1).strip("\"'")
    return options


_KEY_FIELD_NAMES: dict[str | None, tuple[str, ...]] = {
    "lsass": ("sourceImage", "targetImage", "grantedAccess", "sourceUser", "sourceProcessGUID"),
    "powershell": ("image", "originalFileName", "parentImage", "user", "integrityLevel"),
    "registry_run": ("image", "targetObject", "eventType", "user"),
    "scheduled_task": ("image", "taskName", "subjectUserName", "user"),
    "ssh_bruteforce": ("srcip", "srcuser", "dstuser"),
    None: ("image", "user", "targetObject", "srcip", "srcuser", "dstuser"),
}


def collect_key_fields(
    raw: Mapping[str, Any],
    match: ScenarioMatch | None,
) -> list[tuple[str, str]]:
    """Campos que el playbook manda revisar en el escenario (sin los comandos largos)."""
    key = match.scenario.key if match else None
    fields: list[tuple[str, str]] = []
    for name in _KEY_FIELD_NAMES[key]:
        value = get_field(raw, name)
        if value is None:
            continue
        if name == "grantedAccess":
            rights = decode_granted_access(value)
            value = f"{value} = {rights[0]}" if rights else value
        shown, truncated = truncate(value, MAX_FIELD_CHARS)
        fields.append((name, shown + "…" if truncated else shown))

    if key == "lsass":
        trace = get_field(raw, "callTrace")
        if trace:
            fields.append(("callTrace", summarize_call_trace(trace)))
    elif key == "scheduled_task":
        command_line = get_field(raw, "commandLine")
        if command_line:
            for option, value in _schtasks_options(command_line).items():
                fields.append((f"schtasks /{option}", value))
        task_content = get_field(raw, "taskContent")
        if task_content:
            parsed = parse_task_content(task_content)
            for element in ("UserId", "RunLevel"):
                if parsed[element]:
                    fields.append((element, parsed[element][0]))
    return fields


def _finding(code: str, severity: str, text: str, reference: str) -> Finding:
    return Finding(code, severity, text, reference)


def _lsass_findings(raw: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    source = get_field(raw, "sourceImage") or ""
    trace = get_field(raw, "callTrace") or ""
    mask = get_field(raw, "grantedAccess") or ""

    if source and USER_WRITABLE_RE.search(source):
        findings.append(
            _finding(
                "lsass_writable_source",
                "escalar",
                f"El proceso origen `{inline_value(windows_basename(source))}` se ejecuta desde "
                "una ruta escribible por el usuario.",
                "3.1 · paso 2",
            )
        )
    if "UNKNOWN(" in trace.upper():
        findings.append(
            _finding(
                "lsass_unknown_calltrace",
                "escalar",
                "`callTrace` contiene entradas `UNKNOWN(...)`: código en memoria no "
                "respaldado por un módulo en disco (inyección o carga reflectiva).",
                "3.1 · paso 3",
            )
        )
    dump_modules = sorted(
        {m.lower() for m in re.findall(r"(?i)\b(?:dbghelp|dbgcore|comsvcs)\.dll", trace)}
    )
    if dump_modules:
        findings.append(
            _finding(
                "lsass_dump_module",
                "escalar",
                f"`callTrace` referencia {', '.join(f'`{m}`' for m in dump_modules)}, "
                "módulos asociados a `MiniDumpWriteDump`.",
                "3.1 · campos a revisar",
            )
        )
    rights = decode_granted_access(mask) if mask else None
    if rights is not None:
        description, grants_memory = rights
        verdict = (
            "concede lectura de memoria (`0x10`) o duplicación de manejadores (`0x40`)"
            if grants_memory
            else "no concede lectura de memoria (`0x10`) ni duplicación de manejadores (`0x40`)"
        )
        findings.append(
            _finding(
                "lsass_access_mask",
                "info",
                f"`GrantedAccess` {mask} = {description}: {verdict} sobre LSASS.",
                "3.1 · anexo B",
            )
        )
    exception_id = LSASS_EXCEPTION_BINARIES.get(windows_basename(source).lower())
    if exception_id is not None:
        exception = EXCEPTION_RULES[exception_id]
        findings.append(
            _finding(
                "lsass_exception_binary",
                "revisar",
                f"`{inline_value(windows_basename(source))}` figura en la excepción "
                f"`{exception_id}`. Perfil cubierto: {exception.profile}. Si esta alerta se "
                "generó con las excepciones ya cargadas, alguna condición anclada falló "
                "(ruta, máscara o `callTrace`): no la descartes por el nombre del ejecutable. "
                "Si es anterior a la carga de la excepción, es el falso positivo que la originó.",
                "3.1 · advertencia crítica",
            )
        )
    return findings


def _powershell_findings(raw: Mapping[str, Any], iocs: ExtractedIoCs) -> list[Finding]:
    findings: list[Finding] = []
    image = get_field(raw, "image") or ""
    original = get_field(raw, "originalFileName") or ""
    parent = windows_basename(get_field(raw, "parentImage") or "").lower()

    if (
        re.match(r"(?i)^(?:powershell\.exe|pwsh\.dll)$", original)
        and image
        and windows_basename(image).lower() not in {"powershell.exe", "pwsh.exe"}
    ):
        findings.append(
            _finding(
                "ps_renamed_binary",
                "escalar",
                f"Binario renombrado: `OriginalFileName` es `{inline_value(original)}` pero el "
                f"proceso es `{inline_value(windows_basename(image))}`.",
                "3.2 · campos a revisar",
            )
        )
    if parent in _RISKY_PARENTS:
        findings.append(
            _finding(
                "ps_risky_parent",
                "escalar",
                f"Proceso padre de riesgo: `{inline_value(parent)}`.",
                "3.2 · campos a revisar",
            )
        )

    command_codes = {
        code
        for command in iocs.commands
        if command.field == "commandLine"
        for code in command.indicators
    }
    for code in ("execution_policy_bypass", "hidden_window"):
        if code in command_codes:
            findings.append(
                _finding(
                    f"ps_{code}",
                    "revisar",
                    f"Parámetro de PowerShell: {INDICATOR_LABELS[code]}.",
                    "3.2 · campos a revisar",
                )
            )

    if iocs.decoded_powershell:
        for decoded in iocs.decoded_powershell:
            risky = [code for code in decoded.indicators if code in _DECODED_RISK_CODES]
            if risky:
                labels = "; ".join(INDICATOR_LABELS[code] for code in risky)
                findings.append(
                    _finding(
                        "ps_decoded_risky_content",
                        "escalar",
                        f"El contenido decodificado coincide con patrones del playbook: {labels}.",
                        "3.2 · paso 2",
                    )
                )
            else:
                findings.append(
                    _finding(
                        "ps_decoded_clean",
                        "info",
                        "El contenido decodificado no coincide con ningún patrón del paso 2 "
                        "del playbook; revísalo igualmente de forma manual.",
                        "3.2 · paso 2",
                    )
                )
    elif "encoded_command" in command_codes:
        findings.append(
            _finding(
                "ps_encoded_not_decoded",
                "revisar",
                "Se detectó `-EncodedCommand`, pero el bloque no se pudo decodificar como "
                "UTF-16LE legible: analízalo en la estación de análisis, sin ejecutarlo.",
                "3.2 · paso 1",
            )
        )
    return findings


def _registry_findings(raw: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    details = get_field(raw, "details") or ""
    image = get_field(raw, "image") or ""
    target = get_field(raw, "targetObject") or ""
    writer = windows_basename(image).lower()

    if details and (USER_WRITABLE_RE.search(details) or SCRIPT_EXTENSION_RE.search(details)):
        findings.append(
            _finding(
                "run_value_risky_target",
                "escalar",
                "El valor de autoarranque apunta a una ruta escribible por el usuario o a "
                "un script.",
                "3.3 · paso 1",
            )
        )
    if writer in _RUN_KEY_WRITERS:
        findings.append(
            _finding(
                "run_writer_cli",
                "escalar",
                f"El valor lo escribió `{inline_value(writer)}`, una herramienta habitual de "
                "persistencia.",
                "3.3 · paso 3",
            )
        )
    if re.match(r'(?i)^"?c:\\program files', details) and not USER_WRITABLE_RE.search(details):
        findings.append(
            _finding(
                "run_program_files_target",
                "info",
                "El programa de autoarranque está en `Program Files`: probable falso positivo "
                "si el escritor es un instalador o actualizador conocido; verifica el inventario.",
                "3.3 · paso 2",
            )
        )
    if writer == "msedge.exe" or "MicrosoftEdgeAutoLaunch" in target:
        exception = EXCEPTION_RULES["100017"]
        findings.append(
            _finding(
                "run_exception_profile",
                "revisar",
                "El escritor o el valor corresponden a la excepción `100017`. Perfil cubierto: "
                f"{exception.profile}. Si `100003` dispara con `msedge.exe` o "
                "`MicrosoftEdgeAutoLaunch` y la excepción estaba cargada, al menos un campo "
                "anclado no coincide: investiga como posible abuso. Si es anterior a su carga, "
                "es el falso positivo que la originó.",
                "3.3 · excepción aplicada",
            )
        )
    return findings


def _task_findings(raw: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    command_line = get_field(raw, "commandLine") or ""
    task_content = get_field(raw, "taskContent") or ""
    name = get_field(raw, "taskName") or _schtasks_options(command_line).get("tn", "")

    actions: list[str] = []
    run_level = account = ""
    if task_content:
        parsed = parse_task_content(task_content)
        actions = parsed["Command"] + parsed["Arguments"]
        run_level = parsed["RunLevel"][0] if parsed["RunLevel"] else ""
        account = parsed["UserId"][0] if parsed["UserId"] else ""
    elif command_line:
        options = _schtasks_options(command_line)
        actions = [options["tr"]] if "tr" in options else []
        account = options.get("ru", "")

    action_text = " ".join(actions)
    if action_text and _INTERPRETER_RE.search(action_text):
        findings.append(
            _finding(
                "task_interpreter_action",
                "escalar",
                "La acción de la tarea ejecuta un intérprete o LOLBin.",
                "3.4 · paso 2",
            )
        )
    if action_text and USER_WRITABLE_RE.search(action_text):
        findings.append(
            _finding(
                "task_writable_action",
                "escalar",
                "La acción de la tarea apunta a una ruta escribible por el usuario.",
                "3.4 · paso 2",
            )
        )
    if run_level.lower() == "highestavailable" or _SYSTEM_ACCOUNT_RE.match(account):
        findings.append(
            _finding(
                "task_high_privilege",
                "escalar",
                "La tarea usa `HighestAvailable` o la cuenta `SYSTEM`: exige justificación.",
                "3.4 · paso 3",
            )
        )
    if (
        name
        and _MICROSOFT_NAME_RE.search(name)
        and not name.lower().startswith("\\microsoft\\windows\\")
    ):
        findings.append(
            _finding(
                "task_name_imitation",
                "revisar",
                f"El nombre `{inline_value(name)}` recuerda a una tarea de Microsoft pero está "
                "fuera de `\\Microsoft\\Windows\\`.",
                "3.4 · paso 1",
            )
        )
    return findings


def _ssh_findings(raw: Mapping[str, Any], rule_id: str) -> list[Finding]:
    findings: list[Finding] = []
    if rule_id == "100005":
        text = "Usuarios inexistentes (enumeración de cuentas)."
    elif rule_id == "100015":
        text = "Usuarios válidos: adivinación de contraseñas sobre cuentas reales, mayor riesgo."
    else:
        return findings
    user = get_field(raw, "srcuser") or get_field(raw, "dstuser")
    suffix = f" Usuario probado: `{inline_value(user)}`." if user else ""
    findings.append(_finding("ssh_user_kind", "info", text + suffix, "3.5 · paso 3"))
    return findings


def analyze_alert(alert: Alert, match: ScenarioMatch | None, iocs: ExtractedIoCs) -> list[Finding]:
    """Calcula las señales del playbook para la alerta (vacío si no hay escenario)."""
    if match is None:
        return []
    key = match.scenario.key
    raw = alert.raw
    if key == "lsass":
        return _lsass_findings(raw)
    if key == "powershell":
        return _powershell_findings(raw, iocs)
    if key == "registry_run":
        return _registry_findings(raw)
    if key == "scheduled_task":
        return _task_findings(raw)
    if key == "ssh_bruteforce":
        return _ssh_findings(raw, alert.rule_id)
    return []
