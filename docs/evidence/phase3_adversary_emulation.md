# Evidencia Verificable — Fase 3: Emulación Controlada de Adversarios (MITRE ATT&CK) y Casos de Prueba

**Autor:** Isaac Sánchez Samaniego  
**Proyecto:** `soc-detection-lab-wazuh` (`Wazuh v4.9.2`)

---

## 1. Inventario de Casos de Prueba Reales Sanitizados (`detections/test-cases/`)

Todos los casos de prueba de la Fase 3 fueron extraídos directamente de `/var/ossec/logs/archives/archives.json` en `soc-wazuh-manager` durante ejecuciones controladas en segmentos aislados (`VMnet1` *Host-Only* y `soc_internal_net`), sanitizados al 100% bajo normas OPSEC (`WIN11-SOC-01`, `corp_user`, `192.168.56.101`, `S-1-5-21-3623811015-3361044348-30300820-1001`) y verificados sintácticamente tanto en la envolvente de Wazuh como en el JSON/syslog interno de `full_log`:

| Archivo en `detections/test-cases/` | Técnica MITRE | Eventos | Canales / Event IDs Capturados | Reglas Base en `archives.json` (`analysisd`) | Verificación `wazuh-logtest` (`v4.9.2`) |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `t1059_001_powershell_encoded.json` | `T1059.001` | 3 | `Sysmon EID 1` (padre e hijo), `Security 4688` | `92057` (`L12`), `67027` (`L3`) | Decodificación `json` íntegra (`win.system.*`, `win.eventdata.*`) |
| `t1003_001_lsass_access.json` | `T1003.001` | 2 | `Sysmon EID 10` (`0x1410` y `0x1010`) | `null` en `0x1410` *(brecha base)*; `92900` (`L12`) en `0x1010` | Decodificación `json` íntegra (`win.eventdata.grantedAccess`, `callTrace`) |
| `t1547_001_registry_run_key.json` | `T1547.001` | 3 | `Security 4688`, `Sysmon EID 1`, `Sysmon EID 13` (`SetValue`) | `67027` (`L3`), `92041` (`L10`), `92302` (`L6`) | Decodificación `json` íntegra (`win.eventdata.targetObject`, `details`) |
| `t1053_005_scheduled_task.json` | `T1053.005` | 5 | `Sysmon EID 11` (`Temp` y `Tasks`), `Sysmon EID 1`, `Security 4688`, `Security 4698` | `92213` (`L15`), `67027` (`L3`), `60228` (`L4`) | Decodificación `json` íntegra (`win.eventdata.taskName`, `taskContent`) |
| `t1110_001_ssh_bruteforce.json` | `T1110.001` | 16 | `/var/log/auth.log` (`sshd`) | `5710` (`L5`, 15x) y `5712` (`L10`, `frequency: 8`) | Disparo directo de `5710` (`L5`) y `5712` (`L10`, eventos 8 y 16) |

> **Nota técnica sobre `wazuh-logtest` y `EventChannel`:** En Wazuh `v4.9.2`, el flujo en vivo desde agentes Windows ingresa por `wazuh-remoted` con ubicación `EventChannel` y activa el decodificador interno `windows_eventchannel` (regla padre `60000`). Al inyectar la cadena `full_log` (`{"win":{...}}`) por entrada estándar en `/var/ossec/bin/wazuh-logtest`, el binario CLI utiliza el decodificador `json`, extrayendo exactamente la misma jerarquía de campos `win.system.*` y `win.eventdata.*`.

---

## 2. Contraste Técnico en `T1003.001`: `RunAsPPL` frente a `Sysmon Event ID 10` (`0x1410` y `UNKNOWN` en `CallTrace`)

### 2.1 Comportamiento con `RunAsPPL` Activo (Intento 1 — `19:15:17Z`)

Con la protección LSA (`RunAsPPL`) habilitada por defecto en Windows 11 24H2, las solicitudes `OpenProcess` con máscaras `0x1410`, `0x1010` y `0x143A` sobre `lsass.exe` fueron denegadas por el kernel con `Win32Error=5` (`STATUS_ACCESS_DENIED`). Dado que `SysmonDrv` instrumenta `Event ID 10` mediante `ObRegisterCallbacks` en la creación/duplicación efectiva del manejador, el rechazo temprano en modo kernel impidió la emisión de `Sysmon ID 10`, registrándose únicamente la actividad colateral de compilación dinámica en `%TEMP%` (`csc.exe` / `cvtres.exe`, `Sysmon ID 1` e `ID 11`).

### 2.2 Captura Positiva de `Sysmon Event ID 10` (Intento 2 — `23:55:45Z`, `eventRecordID: 4997`)

Al deshabilitar temporalmente `RunAsPPL` antes de restaurar el snapshot `Base_Limpia_Pre_Fase3`, la sonda controlada `SocLsassProbe2` generó dos eventos `Sysmon Event ID 10` consecutivos (`0x1410` en `eventRecordID: 4997` y `0x1010` en `eventRecordID: 4998`). Se observa que el ruleset predeterminado de Wazuh alertó `0x1010` (`rule.id = 92900`), pero **omitió `0x1410` (`rule = null`)**, además de quedar expuesto el marcador forense `UNKNOWN(00007FFBA97A72D8)` en `callTrace` (memoria JIT de P/Invoke no respaldada por módulo en disco, en contraste con llamadas legítimas respaldadas por `lsm.dll`):

```json
{
  "timestamp": "2026-11-30T23:55:46.081+0000",
  "agent": {
    "id": "003",
    "name": "win-soc-endpoint",
    "ip": "192.168.56.101"
  },
  "decoder": {
    "name": "windows_eventchannel"
  },
  "data": {
    "win": {
      "system": {
        "providerName": "Microsoft-Windows-Sysmon",
        "eventID": "10",
        "systemTime": "2026-11-30T23:55:45.6443247Z",
        "eventRecordID": "4997",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "computer": "WIN11-SOC-01"
      },
      "eventdata": {
        "ruleName": "Sysmon_EID10_ProcessAccess_LSASS",
        "utcTime": "2026-11-30 23:55:45.642",
        "sourceProcessGUID": "{527729bb-0be5-6b0e-1a01-000000000800}",
        "sourceProcessId": "1204",
        "sourceThreadId": "9052",
        "sourceImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
        "targetProcessGUID": "{527729bb-0b29-6b0e-0c00-000000000800}",
        "targetProcessId": "820",
        "targetImage": "C:\\\\WINDOWS\\\\system32\\\\lsass.exe",
        "grantedAccess": "0x1410",
        "callTrace": "C:\\\\WINDOWS\\\\SYSTEM32\\\\ntdll.dll+1668a4|C:\\\\WINDOWS\\\\System32\\\\KERNELBASE.dll+1bf36|UNKNOWN(00007FFBA97A72D8)",
        "sourceUser": "WIN11-SOC-01\\\\corp_user",
        "targetUser": "NT AUTHORITY\\\\SYSTEM"
      }
    }
  },
  "location": "EventChannel"
}
```

---

## 3. Extractos Verificados de Ejecución y Persistencia en Windows

### 3.1 `T1059.001` — `Sysmon Event ID 1` con `-EncodedCommand` (`eventRecordID: 2739`)

```json
{
  "timestamp": "2026-11-30T19:15:13.800+0000",
  "rule": {
    "level": 12,
    "description": "Powershell.exe spawned a powershell process which executed a base64 encoded command",
    "id": "92057",
    "mitre": {
      "id": ["T1059.001"],
      "tactic": ["Execution"],
      "technique": ["PowerShell"]
    }
  },
  "data": {
    "win": {
      "system": {
        "eventID": "1",
        "systemTime": "2026-11-30T19:15:12.8117405Z",
        "eventRecordID": "2739",
        "computer": "WIN11-SOC-01"
      },
      "eventdata": {
        "processGuid": "{527729bb-cb40-6b0d-2905-000000000600}",
        "processId": "10960",
        "image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
        "originalFileName": "PowerShell.EXE",
        "commandLine": "\\\"C:\\\\WINDOWS\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABBAEIALQBBAFQATwBNAEkAQwAtAFQAMQAwADUAOQAuADAAMAAxACIAOwAgAHcAaABvAGEAbQBpAC4AZQB4AGUA",
        "user": "WIN11-SOC-01\\\\corp_user",
        "integrityLevel": "High",
        "hashes": "SHA256=8BB6FA8C283B4D92120B1EF249A9B311B0F804D4CABBE9981159976C8BE76A5E"
      }
    }
  }
}
```

### 3.2 `T1547.001` — `Sysmon Event ID 13` (`SetValue` en `CurrentVersion\Run`, `eventRecordID: 2748`)

```json
{
  "timestamp": "2026-11-30T19:15:21.765+0000",
  "rule": {
    "level": 6,
    "description": "Registry entry to be executed on next logon was modified using command line application reg.exe",
    "id": "92302",
    "mitre": {
      "id": ["T1547.001"],
      "tactic": ["Persistence", "Privilege Escalation"],
      "technique": ["Registry Run Keys / Startup Folder"]
    }
  },
  "data": {
    "win": {
      "system": {
        "eventID": "13",
        "systemTime": "2026-11-30T19:15:19.9784949Z",
        "eventRecordID": "2748",
        "computer": "WIN11-SOC-01"
      },
      "eventdata": {
        "ruleName": "Sysmon_EID13_RegistryPersistence",
        "eventType": "SetValue",
        "processId": "5732",
        "image": "C:\\\\WINDOWS\\\\system32\\\\reg.exe",
        "targetObject": "HKU\\\\S-1-5-21-3623811015-3361044348-30300820-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\SOCLabAtomicUpdater",
        "details": "C:\\\\Users\\\\Public\\\\soc_atomic_startup.cmd",
        "user": "WIN11-SOC-01\\\\corp_user"
      }
    }
  }
}
```

### 3.3 `T1053.005` — `Windows Security Event ID 4698` (`eventRecordID: 16532`)

```json
{
  "timestamp": "2026-11-30T19:15:24.584+0000",
  "rule": {
    "level": 4,
    "description": "A scheduled task was created",
    "id": "60228",
    "mitre": {
      "id": ["T1053"],
      "tactic": ["Execution", "Persistence", "Privilege Escalation"],
      "technique": ["Scheduled Task/Job"]
    }
  },
  "data": {
    "win": {
      "system": {
        "providerName": "Microsoft-Windows-Security-Auditing",
        "eventID": "4698",
        "systemTime": "2026-11-30T19:15:23.1590381Z",
        "eventRecordID": "16532",
        "channel": "Security",
        "computer": "WIN11-SOC-01"
      },
      "eventdata": {
        "subjectUserSid": "S-1-5-21-3623811015-3361044348-30300820-1001",
        "subjectUserName": "corp_user",
        "subjectDomainName": "WIN11-SOC-01",
        "taskName": "\\\\SOCLab_Atomic_T1053_005",
        "clientProcessId": "9552",
        "parentProcessId": "9012"
      }
    }
  }
}
```

*(El campo `data.win.eventdata.taskContent` contiene la definición XML completa con `<Command>C:\Users\corp_user\AppData\Local\Temp\soc_atomic_t1053.cmd</Command>`, correlacionada con `Sysmon ID 11` en `%TEMP%` y `C:\Windows\System32\Tasks\SOCLab_Atomic_T1053_005`.)*

---

## 4. Evidencia de Fuerza Bruta SSH en Red Interna (`T1110.001` — `soc-linux-endpoint`)

Extracto del octavo evento `sshd` recibido desde `soc-linux-endpoint` (`172.19.0.2`) durante la secuencia controlada desde `172.19.0.6` en `soc_internal_net`, validado igualmente en `/var/ossec/bin/wazuh-logtest`:

```json
{
  "timestamp": "2026-11-30T19:16:49.500+0000",
  "rule": {
    "level": 10,
    "description": "sshd: brute force trying to get access to the system. Non existent user.",
    "id": "5712",
    "mitre": {
      "id": ["T1110"],
      "tactic": ["Credential Access"],
      "technique": ["Brute Force"]
    },
    "frequency": 8
  },
  "agent": {
    "id": "002",
    "name": "soc-linux-endpoint",
    "ip": "172.19.0.2"
  },
  "full_log": "2026-11-30T19:16:47.809115+00:00 soc-linux-endpoint sshd[1761]: Failed password for invalid user corp_admin from 172.19.0.6 port 46186 ssh2",
  "decoder": {
    "parent": "sshd",
    "name": "sshd"
  },
  "data": {
    "srcip": "172.19.0.6",
    "srcuser": "corp_admin"
  },
  "location": "/var/log/auth.log"
}
```

---

## 5. Verificación de Higiene del Entorno y Sanitización

* **Restauración de estado base:** Tras la captura del Intento 2 de `T1003.001`, el endpoint Windows fue revertido al snapshot limpio **`Base_Limpia_Pre_Fase3`** (con `RunAsPPL` activo y sin artefactos residuales en registro, tareas programadas ni `%TEMP%`), permaneciendo aislado exclusivamente en `VMnet1`.
* **Integridad de formato y OPSEC:** Los cinco lotes JSON en `detections/test-cases/`, `emulation/atomic_test_matrix.md` y el presente informe están codificados en `UTF-8 sin BOM + LF` (`setup-windows-endpoint.ps1` en `UTF-8 con BOM + CRLF`, 0 errores AST), superando la validación `json.loads` externa e interna (`full_log`) con **cero apariciones** de nombres de equipo reales, cuentas personales o direcciones IP del anfitrión.
