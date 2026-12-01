# Matriz de Pruebas de Validación de Telemetría (MITRE ATT&CK) — Fase 3

**Proyecto:** `soc-detection-lab-wazuh`  
**Autor:** Isaac Sánchez Samaniego  
**Versión de Wazuh / Sysmon:** Wazuh Manager & Agents `v4.9.2` / Sysmon64 `v15.x` (Schema `4.90`)

---

## 1. Alcance Metodológico y Controles de Aislamiento

El presente documento registra la validación empírica de cobertura de telemetría defensiva sobre cinco técnicas representativas de la matriz **MITRE ATT&CK Enterprise** en endpoints Windows y Linux, previa al diseño de reglas agnósticas **Sigma** y su traducción a **Wazuh XML** en la Fase 4.

Para garantizar la contención estricta de las pruebas diagnósticas, se aplicaron los siguientes controles de entorno antes de cualquier ejecución:

1. **Aislamiento de Red en Endpoint Windows (`win-soc-endpoint`, `agent.id = "003"`):**
   - Máquina virtual Windows 11 24H2 (`Build 26100`) conectada únicamente al conmutador virtual *Host-Only* de VMware Workstation (`VMnet1`, marcador de laboratorio `192.168.56.101` hacia `<WAZUH_MANAGER_HOST_ONLY_IP>:1514/TCP`), con cualquier adaptador NAT deshabilitado y sin enrutamiento hacia Internet ni hacia la red doméstica/corporativa del anfitrión.
   - Instrumentación verificada mediante `infrastructure/scripts/setup-windows-endpoint.ps1`: canal `Microsoft-Windows-Sysmon/Operational` (`infrastructure/sysmon/sysmon-config.xml`), auditoría avanzada `Security Event ID 4688` con inclusión de `CommandLine` (`{0CCE922B-69AE-11D9-BED3-505054503030}`) y auditoría de acceso a otros objetos `Security Event ID 4698` (`{0CCE9227-69AE-11D9-BED3-505054503030}`).
   - Toma previa del *Snapshot* íntegro **`Base_Limpia_Pre_Fase3`** con el agente en estado `Active`, permitiendo revertir cualquier cambio de configuración tras concluir las capturas.
2. **Aislamiento de Red en Endpoint Linux (`soc-linux-endpoint`, `agent.id = "002"`):**
   - Contenedor Ubuntu 24.04 (`172.19.0.2`) desplegado exclusivamente dentro de la red puente interna `soc_internal_net` (`172.19.0.0/16`), con **cero puertos publicados en el sistema anfitrión** y cuentas de prueba bloqueadas sin contraseñas débiles válidas.
3. **Integridad Forense y Sanitización OPSEC:**
   - Todos los registros fueron recolectados en tiempo real desde `/var/ossec/logs/archives/archives.json` en `soc-wazuh-manager` (`<logall_json>yes</logall_json>`) y exportados hacia `detections/test-cases/` reemplazando identificadores locales por marcadores de documentación (`WIN11-SOC-01`, `corp_user`, `192.168.56.101`, `S-1-5-21-3623811015-3361044348-30300820-1001`) sin alterar la estructura JSON requerida por el motor de análisis.

---

## 2. Resumen Ejecutivo de Escenarios Evaluados

| ID MITRE | Táctica Principal | Técnica Evaluada | Endpoint (`Agent ID`) | Ventana Temporal UTC Medida | Estado de Captura | Caso de Prueba Sanitizado |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`T1059.001`** | Execution (`TA0002`) | Command and Scripting Interpreter: PowerShell | `win-soc-endpoint` (`003`) | `2026-11-30T19:15:12.782Z` – `19:15:15.367Z` | Completado (3 eventos) | `detections/test-cases/t1059_001_powershell_encoded.json` |
| **`T1003.001`** | Credential Access (`TA0006`) | OS Credential Dumping: LSASS Memory | `win-soc-endpoint` (`003`) | Intento 1: `2026-11-30T19:15:17.565Z` – `19:15:17.769Z`<br>Intento 2: `2026-11-30T23:55:44Z` – `23:55:45.663Z` | Completado (2 eventos `Sysmon ID 10`) | `detections/test-cases/t1003_001_lsass_access.json` |
| **`T1547.001`** | Persistence (`TA0003`) | Boot or Logon Autostart Execution: Registry Run Keys | `win-soc-endpoint` (`003`) | `2026-11-30T19:15:19.957Z` – `19:15:19.978Z` *(limpieza: `19:15:23.013Z`)* | Completado (3 eventos) | `detections/test-cases/t1547_001_registry_run_key.json` |
| **`T1053.005`** | Persistence / Execution (`TA0003` / `TA0002`) | Scheduled Task/Job: Scheduled Task | `win-soc-endpoint` (`003`) | `2026-11-30T19:15:23.046Z` – `19:15:23.159Z` *(limpieza: `19:15:26.205Z`)* | Completado (5 eventos) | `detections/test-cases/t1053_005_scheduled_task.json` |
| **`T1110.001`** | Credential Access (`TA0006`) | Brute Force: Password Guessing (SSH) | `soc-linux-endpoint` (`002`) | `2026-11-30T19:16:36.649Z` – `19:16:58.323Z` | Completado (16 eventos) | `detections/test-cases/t1110_001_ssh_bruteforce.json` |

---

## 3. Desglose Técnico por Escenario

### 3.1 Escenario 1 — `T1059.001`: PowerShell con Directiva Bypass y Comando Codificado

* **Táctica / Técnica MITRE ATT&CK:** `TA0002` (Execution) — `T1059.001` (Command and Scripting Interpreter: PowerShell).
* **Hipótesis defensiva:** La invocación de `powershell.exe` combinando parámetros de omisión de política de ejecución (`-ExecutionPolicy Bypass`) y entrada codificada en Base64 UTF-16LE (`-EncodedCommand` o sus prefijos abreviados `-e`, `-en`, `-enc`) queda registrada simultáneamente en `Sysmon Event ID 1` y `Windows Security Event ID 4688` con la línea de comandos íntegra, vinculando además cualquier proceso secundario mediante `ParentProcessGuid` y `ParentCommandLine`.
* **Comando diagnóstico ejecutado (carga benigna de verificación):**
  ```text
  "C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABBAEIALQBBAFQATwBNAEkAQwAtAFQAMQAwADUAOQAuADAAMAAxACIAOwAgAHcAaABvAGEAbQBpAC4AZQB4AGUA
  ```
  *(Cadena UTF-16LE decodificada: `Write-Output "SOC-LAB-ATOMIC-T1059.001"; whoami.exe`)*
* **Timestamps UTC medidos:**
  * Inicio de proceso codificado (`PID 10960` / `0x2ad0`, padre `PID 9012` / `0x2334`): `2026-11-30T19:15:12.7824294Z` (`Security 4688`, `eventRecordID: 16501`) y `2026-11-30T19:15:12.8117405Z` (`Sysmon ID 1`, `eventRecordID: 2739`; recepción en Manager: `2026-11-30T19:15:13.800+0000`).
  * Proceso hijo `whoami.exe` (`PID 2032` / `0x7f0`): `2026-11-30T19:15:15.3679828Z` (`Sysmon ID 1`, `eventRecordID: 2740`; recepción en Manager: `2026-11-30T19:15:17.164+0000`).
* **Telemetría esperada vs. obtenida:**
  * **Esperada:** `Sysmon Event ID 1` y `Windows Security 4688` con `CommandLine` completo.
  * **Obtenida:** Coincidencia total. `Sysmon ID 1` (`eventRecordID: 2739`) capturó `data.win.eventdata.image = C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `originalFileName = PowerShell.EXE`, `hashes = SHA256=8BB6FA8C283B4D92120B1EF249A9B311B0F804D4CABBE9981159976C8BE76A5E`, `integrityLevel = High` y `commandLine` completo (disparando también la regla base `92057` del ruleset estándar). `Security 4688` (`eventRecordID: 16501`) corroboró la elevación de token (`%%1937` / `TokenElevationTypeFull`), y el evento `Sysmon ID 1` del hijo `whoami.exe` (`eventRecordID: 2740`) conservó la cadena codificada en `parentCommandLine` junto con `parentProcessGuid = {527729bb-cb40-6b0d-2905-000000000600}`.
* **Archivo de prueba exportado:** `detections/test-cases/t1059_001_powershell_encoded.json`.

---

### 3.2 Escenario 2 — `T1003.001`: Solicitud No Autorizada de Manejador de Lectura hacia `lsass.exe`

* **Táctica / Técnica MITRE ATT&CK:** `TA0006` (Credential Access) — `T1003.001` (OS Credential Dumping: LSASS Memory).
* **Hipótesis defensiva:** Cuando un proceso ajeno a los servicios legítimos del sistema solicita un manejador con permisos de lectura de memoria virtual (`PROCESS_VM_READ`) sobre `C:\Windows\System32\lsass.exe` y el kernel instancia el handle, `Sysmon Event ID 10` (`ProcessAccess`) registra `sourceImage`, `targetImage`, `grantedAccess` y la pila de llamadas `callTrace`.

#### Intento 1 — Evaluación contra configuración predeterminada de Windows 11 24H2 (`RunAsPPL` habilitado)

* **Procedimiento diagnóstico ejecutado:** Invocación controlada desde sesión elevada de PowerShell (`PID 9012`) hacia la API Win32 `OpenProcess` (vía `Add-Type` sin realizar lectura ni escritura de memoria a disco, cerrando inmediatamente cualquier handle válido) probando las máscaras de acceso `0x1410`, `0x1010` y `0x143A` sobre el PID activo de `lsass.exe`.
* **Timestamps UTC medidos:** `2026-11-30T19:15:17.565Z` – `2026-11-30T19:15:17.769Z` (recepción en `soc-wazuh-manager`: `2026-11-30T19:15:19.362+0000` – `19:15:19.405+0000`, líneas `1554`–`1559` de `archives.json`).
* **Telemetría esperada vs. obtenida (hallazgo técnico de kernel):**
  * **Resultado en endpoint:** Las tres aperturas devolvieron `Win32Error=5` (`STATUS_ACCESS_DENIED`) debido a que `lsass.exe` opera bajo protección *Protected Process Light* (`RunAsPPL` / LSA Protection) activa de fábrica en Windows 11 24H2.
  * **Resultado en `Sysmon Event ID 10`:** Se registraron **0 eventos `Sysmon ID 10`** atribuibles a `powershell.exe`. Este resultado demuestra empíricamente el límite arquitectónico de `ObRegisterCallbacks` en el controlador de Sysmon: la notificación de acceso a procesos se ejecuta al crearse o duplicarse el handle concedido; cuando el monitor de seguridad del kernel rechaza preventivamente la llamada por disparidad de nivel de protección PPL (`STATUS_ACCESS_DENIED`) antes de instanciar el objeto handle, no se genera `Event ID 10`.
  * **Telemetría secundaria registrada:** El intento dejó rastro en disco y creación de procesos derivado de la compilación dinámica de `Add-Type`, capturado por `Sysmon ID 11` (`eventRecordID: 2742` y `2745`, regla base `92213` sobre `C:\Users\corp_user\AppData\Local\Temp\ggr4p3uk\ggr4p3uk.dll`), así como `Sysmon ID 1` y `Security 4688` de `csc.exe` (`PID 924`, `eventRecordID: 2743` / `16526`) y `cvtres.exe` (`PID 5812`, `eventRecordID: 2744` / `16527`).

#### Intento 2 — Validación positiva del sensor `Sysmon Event ID 10` (`RunAsPPL` deshabilitado temporalmente y reversión a `Base_Limpia_Pre_Fase3`)

* **Procedimiento diagnóstico ejecutado:** Tras desactivar de forma temporal `RunAsPPL` en la VM aislada (`VMnet1`), se ejecutó en PowerShell elevado (`SourceProcessId: 1204`, `SourceThreadId: 9052`) la sonda diagnóstica `SocLsassProbe2` solicitando `OpenProcess` con cierre inmediato `CloseHandle` (cero lecturas ni volcados de memoria a disco) sobre `lsass.exe` (`TargetProcessId: 820` / `0x334`) para las máscaras `0x1410` y `0x1010`:
  ```text
  # Sonda diagnóstica controlada SocLsassProbe2 en sesión elevada (cierre inmediato del handle sin lectura de memoria):
  foreach ($mask in @(0x1410, 0x1010)) { [SocLsassProbe2]::CheckAccess((Get-Process lsass).Id, $mask) }
  ```
* **Timestamps UTC medidos:**
  * Inicio en consola de endpoint: `2026-11-30T23:55:44Z` (compilación auxiliar `csc.exe`/`cvtres.exe` entre `23:55:45.046Z` y `23:55:45.428Z`, líneas `10902`–`10905` de `archives.json`).
  * `Sysmon Event ID 10` con `GrantedAccess = 0x1410` (`eventRecordID: 4997`): `systemTime = 2026-11-30T23:55:45.6443247Z` (`utcTime = 2026-11-30 23:55:45.642`; recepción en `soc-wazuh-manager`: `2026-11-30T23:55:46.081+0000`, línea `10906`).
  * `Sysmon Event ID 10` con `GrantedAccess = 0x1010` (`eventRecordID: 4998`): `systemTime = 2026-11-30T23:55:45.6630698Z` (`utcTime = 2026-11-30 23:55:45.662`; recepción en `soc-wazuh-manager`: `2026-11-30T23:55:46.137+0000`, línea `10907`).
* **Telemetría esperada vs. obtenida:**
  * **Esperada:** Eventos `Sysmon Event ID 10` (`Sysmon_EID10_ProcessAccess_LSASS`) reflejando apertura de manejador con permisos de lectura sobre `lsass.exe`.
  * **Obtenida:** Coincidencia total en ambos registros (`eventRecordID: 4997` y `4998`), documentando `sourceImage = C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `sourceUser = WIN11-SOC-01\corp_user`, `targetImage = C:\WINDOWS\system32\lsass.exe`, `targetProcessId = 820`, `targetUser = NT AUTHORITY\SYSTEM` y `grantedAccess = 0x1410` y `0x1010`.
  * **Indicador forense de alta fidelidad en `CallTrace`:** Ambos eventos registraron `callTrace = C:\WINDOWS\SYSTEM32\ntdll.dll+1668a4|C:\WINDOWS\System32\KERNELBASE.dll+1bf36|UNKNOWN(00007FFBA97A72D8)`. El marco terminal `UNKNOWN(00007FFBA97A72D8)` indica que la transición a la API nativa provino de páginas de memoria dinámica JIT (P/Invoke en tiempo de ejecución) no respaldadas por una DLL firmada en disco, diferenciándose de los accesos legítimos de servicios del sistema (`svchost.exe`, `GrantedAccess = 0x1000`) respaldados por módulos como `lsm.dll`.
  * **Brecha verificada en el ruleset estándar (insumo para Fase 4):** Mientras `GrantedAccess = 0x1010` (`eventRecordID: 4998`) disparó la regla base `92900` (`level 12`, `T1003.001`), el evento con `GrantedAccess = 0x1410` (`eventRecordID: 4997`) no generó alerta en el ruleset por defecto (`rule: null`), confirmando la necesidad de cubrir explícitamente máscaras compuestas de `PROCESS_VM_READ` (`0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`) en las reglas personalizadas de la Fase 4.
* **Restauración de estado base:** Finalizada la captura, se revirtió inmediatamente la máquina virtual al *Snapshot* limpio **`Base_Limpia_Pre_Fase3`**, restableciendo `RunAsPPL` y la configuración íntegra del endpoint.
* **Archivo de prueba exportado:** `detections/test-cases/t1003_001_lsass_access.json`.

---

### 3.3 Escenario 3 — `T1547.001`: Persistencia en Clave de Registro `CurrentVersion\Run`

* **Táctica / Técnica MITRE ATT&CK:** `TA0003` (Persistence), `TA0004` (Privilege Escalation) — `T1547.001` (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder).
* **Hipótesis defensiva:** El alta de un valor de inicio automático bajo `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` produce evidencia cruzada en creación de procesos (`Sysmon ID 1` y `Security 4688` cuando interviene `reg.exe`) y en el subsistema de registro (`Sysmon Event ID 13`, `EventType: SetValue`), exponiendo la ruta exacta del ejecutable o script configurado en `data.win.eventdata.details` independientemente de la herramienta empleada para escribir la clave.
* **Comandos diagnósticos ejecutados (alta y autolimpieza inmediata):**
  ```text
  "C:\WINDOWS\system32\reg.exe" add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SOCLabAtomicUpdater /t REG_SZ /d C:\Users\Public\soc_atomic_startup.cmd /f
  "C:\WINDOWS\system32\reg.exe" delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SOCLabAtomicUpdater /f
  ```
* **Timestamps UTC medidos:**
  * Escritura de valor de persistencia: `2026-11-30T19:15:19.9572384Z` (`Security 4688`, `eventRecordID: 16528`), `2026-11-30T19:15:19.9682745Z` (`Sysmon ID 1`, `eventRecordID: 2746`, `PID 5732`) y `2026-11-30T19:15:19.9784949Z` (`Sysmon ID 13`, `eventRecordID: 2748`; recepción en Manager: `2026-11-30T19:15:21.747+0000` – `19:15:21.765+0000`).
  * Eliminación de limpieza (`DeleteValue`): `2026-11-30T19:15:22.9926227Z` – `2026-11-30T19:15:23.0133710Z` (`PID 8452`, `eventRecordID: 2751`, `2752` y `16530`).
* **Telemetría esperada vs. obtenida:**
  * **Esperada:** `Sysmon Event ID 13` (`SetValue`), `Sysmon Event ID 1` y `Security 4688`.
  * **Obtenida:** Coincidencia total. `Sysmon ID 13` (`eventRecordID: 2748`, `ruleName = Sysmon_EID13_RegistryPersistence`, regla base Wazuh `92302`) documentó `eventType = SetValue`, `targetObject = HKU\S-1-5-21-3623811015-3361044348-30300820-1001\Software\Microsoft\Windows\CurrentVersion\Run\SOCLabAtomicUpdater` y `details = C:\Users\Public\soc_atomic_startup.cmd`. `Sysmon ID 1` (`eventRecordID: 2746`, `SHA256=EF37663B44AC66920C6F33694DEEA01ACB78AE3F3012884819373FA04C3EB5F0`) y `Security 4688` (`eventRecordID: 16528`) registraron los argumentos íntegros de `reg.exe add`.
* **Archivo de prueba exportado:** `detections/test-cases/t1547_001_registry_run_key.json`.

---

### 3.4 Escenario 4 — `T1053.005`: Creación de Tarea Programada Apuntando a Directorio Temporal

* **Táctica / Técnica MITRE ATT&CK:** `TA0002` (Execution), `TA0003` (Persistence), `TA0004` (Privilege Escalation) — `T1053.005` (Scheduled Task/Job: Scheduled Task).
* **Hipótesis defensiva:** El registro de una tarea programada que referencia un script alojado en `%TEMP%` genera visibilidad en profundidad tanto a nivel de proceso (`Sysmon ID 1` y `Security 4688` sobre `schtasks.exe /create`) y sistema de archivos (`Sysmon ID 11` en `AppData\Local\Temp` y en `C:\Windows\System32\Tasks\`) como en el subsistema RPC del Programador de Tareas mediante `Windows Security Event ID 4698`, cuyo campo `taskContent` preserva el manifiesto XML completo (`<Command>`).
* **Comandos diagnósticos ejecutados (creación de script inocuo, alta de tarea y limpieza):**
  ```text
  # Creación de archivo testigo benigno en %TEMP% desde PowerShell (PID 9012) seguida de alta y baja de tarea:
  "C:\WINDOWS\system32\schtasks.exe" /create /tn SOCLab_Atomic_T1053_005 /tr "C:\Users\corp_user\AppData\Local\Temp\soc_atomic_t1053.cmd" /sc DAILY /st 23:59 /f
  "C:\WINDOWS\system32\schtasks.exe" /delete /tn SOCLab_Atomic_T1053_005 /f
  ```
* **Timestamps UTC medidos:**
  * Creación de `soc_atomic_t1053.cmd` en `%TEMP%`: `2026-11-30T19:15:23.0472414Z` (`Sysmon ID 11`, `eventRecordID: 2753`).
  * Registro de la tarea programada: `2026-11-30T19:15:23.0960568Z` (`Security 4688`, `eventRecordID: 16531`), `2026-11-30T19:15:23.1067326Z` (`Sysmon ID 1`, `eventRecordID: 2754`, `PID 9552`), `2026-11-30T19:15:23.1337124Z` (`Sysmon ID 11` sobre `C:\Windows\System32\Tasks\SOCLab_Atomic_T1053_005`, `eventRecordID: 2755`, `svchost.exe PID 1336`) y `2026-11-30T19:15:23.1590381Z` (`Security 4698`, `eventRecordID: 16532`; recepción en Manager: `2026-11-30T19:15:24.487+0000` – `19:15:24.584+0000`).
  * Eliminación de limpieza (`Security 4699` y `schtasks.exe /delete`): `2026-11-30T19:15:26.1791570Z` – `2026-11-30T19:15:26.2055298Z` (`PID 11284`, `eventRecordID: 2757`, `16563` y `16564`).
* **Telemetría esperada vs. obtenida:**
  * **Esperada:** `Sysmon Event ID 1`, `Sysmon Event ID 11` y `Windows Security Event ID 4698`.
  * **Obtenida:** Coincidencia completa en los cinco eventos complementarios. `Sysmon ID 11` (`ruleName = FileCreate_Temp_Cmd`, `eventRecordID: 2753`) detectó el script en `Temp`; `Sysmon ID 1` (`eventRecordID: 2754`, `SHA256=B96AF3066F0B9DE8A460F77BAAE006C5372A266BE18C561DAA7C7AE8635D399D`) y `Security 4688` (`eventRecordID: 16531`) registraron `schtasks.exe /create`; `Sysmon ID 11` (`ruleName = Sysmon_EID11_FileCreate_Include`, `eventRecordID: 2755`) reflejó la escritura en `System32\Tasks`; y `Security 4698` (`eventRecordID: 16532`, regla base Wazuh `60228`) extrajo `data.win.eventdata.taskName = \\SOCLab_Atomic_T1053_005` junto con `<Command>C:\Users\corp_user\AppData\Local\Temp\soc_atomic_t1053.cmd</Command>` dentro de `data.win.eventdata.taskContent`.
* **Archivo de prueba exportado:** `detections/test-cases/t1053_005_scheduled_task.json`.

---

### 3.5 Escenario 5 — `T1110.001`: Secuencia Controlada de Fallos de Autenticación SSH

* **Táctica / Técnica MITRE ATT&CK:** `TA0006` (Credential Access) — `T1110.001` (Brute Force: Password Guessing).
* **Hipótesis defensiva:** Una secuencia repetida de intentos fallidos de inicio de sesión SSH por contraseña desde una misma dirección IP en menos de 60 segundos queda registrada en `/var/log/auth.log` por `openssh-server`, permitiendo que el decoder `sshd` de Wazuh extraiga `data.srcip`, `data.srcport` y `data.srcuser` para activar reglas de correlación temporal por frecuencia e IP origen.
* **Procedimiento diagnóstico ejecutado (dentro de `soc_internal_net`):**
  * Origen: contenedor cliente efímero en `soc_internal_net` (`172.19.0.6`, cero puertos expuestos en el host).
  * Destino: `soc-linux-endpoint` (`172.19.0.2:22/TCP`, `agent.id = "002"`).
  * Secuencia: **8 intentos consecutivos de autenticación SSH2 con credenciales inválidas en ~22 segundos**, rotando sobre tres nombres de cuenta ficticios e inexistentes de laboratorio (`corp_admin`, `svc_backup` y `deploy_operator`) desde puertos efímeros `38388` a `53176`.
* **Timestamps UTC medidos:**
  * En `/var/log/auth.log` del endpoint (`soc-linux-endpoint`): inicio `2026-11-30T19:16:36.649306+00:00` (`sshd[1740]`, puerto `38388`) y cierre `2026-11-30T19:16:58.978014+00:00` (`sshd[1774]`, último `Failed password` a las `2026-11-30T19:16:58.323406+00:00`, puerto `53176`).
  * En `/var/ossec/logs/archives/archives.json` (`soc-wazuh-manager`): recepción desde `2026-11-30T19:16:37.489+0000` hasta `2026-11-30T19:16:59.510+0000`.
* **Telemetría esperada vs. obtenida:**
  * **Esperada:** Registros `Invalid user` y `Failed password` en `/var/log/auth.log` decodificados con `srcip` y `srcuser` en Wazuh dentro de una ventana menor a 60 segundos.
  * **Obtenida:** Coincidencia total. Se recolectaron **16 eventos `sshd`** (8 pares `Invalid user` + `Failed password for invalid user`) decodificados con `decoder.name = sshd`, `data.srcip = 172.19.0.6` y `data.srcuser` (`corp_admin`, `svc_backup`, `deploy_operator`). Los eventos individuales activaron la regla base `5710` (`level 5`, `T1110.001`), y al octavo evento acumulado (`2026-11-30T19:16:49.500+0000`) se disparó automáticamente la regla correlacionada `5712` (`level 10`, `frequency: 8`, `sshd: brute force trying to get access to the system`).
* **Archivo de prueba exportado:** `detections/test-cases/t1110_001_ssh_bruteforce.json`.
