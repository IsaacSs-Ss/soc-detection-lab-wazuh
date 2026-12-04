"""Constructores de alertas Wazuh sintéticas para las pruebas.

La estructura (campos, escapes de barras invertidas, XML de tareas escapado) replica
la de las alertas reales del laboratorio; los valores son ficticios. Las IPs públicas
que aparecen (``185.220.101.42``, ``45.33.32.156``, ``8.8.8.8``) son solo cadenas de
prueba: ninguna prueba abre una conexión hacia ellas.
"""

from __future__ import annotations

import base64
import html
import itertools
from typing import Any

_counter = itertools.count(1)

PUBLIC_IP = "185.220.101.42"
OTHER_PUBLIC_IP = "45.33.32.156"
SHA256_A = "a" * 64
SHA256_B = "b" * 64


def wazuh_escape(text: str) -> str:
    """Aplica el escape de Wazuh a un valor de Windows (``\\`` -> ``\\\\`` y ``"`` -> ``\\"``)."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


def encode_powershell(script: str) -> str:
    """Base64 de UTF-16LE, como lo espera ``powershell -EncodedCommand``."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def make_alert(
    rule_id: str = "100001",
    level: int = 12,
    *,
    timestamp: str = "2026-12-01T18:19:27.905+0000",
    description: str = "Regla de prueba",
    mitre: tuple[str, ...] = ("T1059.001",),
    agent_id: str = "003",
    agent_name: str = "win-soc-endpoint",
    decoder: str = "windows_eventchannel",
    eventdata: dict[str, str] | None = None,
    data: dict[str, Any] | None = None,
    full_log: str | None = None,
    location: str = "EventChannel",
) -> dict[str, Any]:
    """Alerta con la forma de ``alerts.json``; ``eventdata`` se escapa como lo hace Wazuh."""
    alert: dict[str, Any] = {
        "timestamp": timestamp,
        "rule": {
            "level": level,
            "description": description,
            "id": rule_id,
            "mitre": {"id": list(mitre)},
            "groups": ["local", "soc_lab"],
        },
        "agent": {"id": agent_id, "name": agent_name, "ip": "192.168.56.101"},
        "manager": {"name": "wazuh.manager"},
        "id": f"1796000000.{next(_counter):07d}",
        "decoder": {"name": decoder},
        "data": dict(data or {}),
        "location": location,
    }
    if eventdata is not None:
        alert["data"]["win"] = {
            "eventdata": {key: wazuh_escape(value) for key, value in eventdata.items()}
        }
    if full_log is not None:
        alert["full_log"] = full_log
    return alert


def powershell_alert(
    command_line: str,
    *,
    rule_id: str = "100001",
    level: int = 12,
    image: str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    parent_image: str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    original_file_name: str = "PowerShell.EXE",
    sha256: str | None = SHA256_A,
    **kwargs: Any,
) -> dict[str, Any]:
    """Sysmon EID 1 de PowerShell (regla ``100001`` por defecto)."""
    eventdata = {
        "image": image,
        "originalFileName": original_file_name,
        "commandLine": command_line,
        "parentImage": parent_image,
        "parentCommandLine": parent_image,
        "user": r"WIN11-SOC-01\corp_user",
        "integrityLevel": "High",
    }
    if sha256:
        eventdata["hashes"] = f"SHA256={sha256.upper()}"
    return make_alert(rule_id, level, eventdata=eventdata, **kwargs)


def lsass_alert(
    source_image: str = r"C:\Windows\System32\svchost.exe",
    granted_access: str = "0x101000",
    call_trace: str = r"C:\Windows\SYSTEM32\ntdll.dll+1674f4|C:\Windows\System32\RPCRT4.dll+8cdae",
    *,
    rule_id: str = "100002",
    level: int = 14,
    mitre: tuple[str, ...] = ("T1003.001",),
    **kwargs: Any,
) -> dict[str, Any]:
    """Sysmon EID 10 con destino ``lsass.exe`` (regla ``100002`` por defecto)."""
    eventdata = {
        "sourceImage": source_image,
        "targetImage": r"C:\Windows\System32\lsass.exe",
        "grantedAccess": granted_access,
        "callTrace": call_trace,
        "sourceUser": r"NT AUTHORITY\SYSTEM",
        "sourceProcessGUID": "{00000000-0000-0000-0000-000000000001}",
    }
    return make_alert(rule_id, level, mitre=mitre, eventdata=eventdata, **kwargs)


def registry_alert(
    image: str = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    target_object: str = (
        r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run"
        r"\MicrosoftEdgeAutoLaunch_00112233445566778899AABBCCDDEEFF"
    ),
    details: str = (
        '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" '
        "--no-startup-window --win-session-start"
    ),
    *,
    rule_id: str = "100003",
    level: int = 10,
    **kwargs: Any,
) -> dict[str, Any]:
    """Sysmon EID 13 sobre una clave Run (regla ``100003`` por defecto)."""
    eventdata = {
        "eventType": "SetValue",
        "image": image,
        "targetObject": target_object,
        "details": details,
        "user": r"WIN11-SOC-01\corp_user",
    }
    return make_alert(rule_id, level, mitre=("T1547.001",), eventdata=eventdata, **kwargs)


def schtasks_alert(command_line: str, **kwargs: Any) -> dict[str, Any]:
    """Sysmon EID 1 de ``schtasks.exe /create`` (regla ``100004``)."""
    eventdata = {
        "image": r"C:\Windows\System32\schtasks.exe",
        "originalFileName": "schtasks.exe",
        "commandLine": command_line,
        "user": r"WIN11-SOC-01\corp_user",
    }
    return make_alert("100004", 10, mitre=("T1053.005",), eventdata=eventdata, **kwargs)


def task_4698_alert(
    task_name: str = r"\SOCLab_Atomic_T1053_005",
    command: str = r"C:\Users\corp_user\AppData\Local\Temp\soc_atomic_t1053.cmd",
    arguments: str = "",
    run_level: str = "LeastPrivilege",
    user_id: str = r"WIN11-SOC-01\corp_user",
    **kwargs: Any,
) -> dict[str, Any]:
    """Security 4698 con la definición XML escapada como la entrega Windows (regla ``100014``)."""
    xml = (
        '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
        f"<Principals><Principal><UserId>{user_id}</UserId>"
        f"<RunLevel>{run_level}</RunLevel></Principal></Principals>"
        f"<Actions><Exec><Command>{command}</Command>"
        f"<Arguments>{arguments}</Arguments></Exec></Actions></Task>"
    )
    eventdata = {
        "subjectUserName": "corp_user",
        "taskName": task_name,
        "taskContent": html.escape(xml, quote=False),
    }
    return make_alert("100014", 10, mitre=("T1053.005",), eventdata=eventdata, **kwargs)


def ssh_alert(
    rule_id: str = "100005",
    srcip: str = "172.19.0.6",
    srcuser: str = "audit_probe_f5",
    **kwargs: Any,
) -> dict[str, Any]:
    """Alerta de fuerza bruta SSH (``100005`` o ``100015``) sobre ``auth.log``."""
    kwargs.setdefault("agent_id", "002")
    kwargs.setdefault("agent_name", "soc-linux-endpoint")
    return make_alert(
        rule_id,
        10,
        mitre=("T1110.001",),
        decoder="sshd",
        location="/var/log/auth.log",
        data={"srcip": srcip, "srcuser": srcuser},
        full_log=(
            f"2026-12-03T05:20:06.140138+00:00 soc-linux-endpoint sshd[7842]: Failed password "
            f"for invalid user {srcuser} from {srcip} port 35682 ssh2"
        ),
        **kwargs,
    )
