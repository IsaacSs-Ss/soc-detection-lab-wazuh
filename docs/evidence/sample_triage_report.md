# Informe de triaje automatizado de alertas Wazuh

**Autor:** Isaac Sánchez Samaniego  
**Proyecto:** `soc-detection-lab-wazuh`  
**Generado (UTC):** `2026-12-03T18:44:45Z`  
**Motor:** `automation/triage_engine` v1.0.0  
**Entrada:** `sample_triage_input.jsonl`  
**Umbral de severidad:** `rule.level >= 10`  
**Marco de respuesta:** [`playbooks/incident_response_playbook.md`](../../playbooks/incident_response_playbook.md) (NIST SP 800-61)

> **Notas del operador**
> - **Procedencia:** alertas reales leídas en solo lectura de `/var/ossec/logs/alerts/` (archivo vigente y rotados) del contenedor `soc-wazuh-manager`; no se modificó ninguna regla, agente ni la VM. Ventana UTC: `2026-11-30T19:15:13Z` a `2026-12-03T05:20:25Z`.
> - **Selección:** todas las alertas con `rule.level >= 10` de las reglas locales `100001`-`100005`, `100014` y `100015` (en el almacén solo existen `100003` ×1 y `100005` ×2) más las alertas nativas de Wazuh cuya técnica ATT&amp;CK corresponde a los escenarios del playbook (`92057`, `92900`, `5712`, `5551`). De la serie repetida de `92900` con `svchost.exe` y `0x101000` (6 alertas) se conservan la primera y la última. No existen alertas reales de nivel 10 o superior para `100001`, `100002`, `100004`, `100014`, `100015` ni `T1053.005`.
> - **Sanitización:** el usuario, el nombre del equipo, la IP del adaptador Host-Only y el SID del laboratorio se sustituyeron por los valores ya publicados en `docs/evidence/` (`corp_user`, `WIN11-SOC-01`, `192.168.56.101` y el SID de ejemplo); el resto de campos son los originales de Wazuh.
> - **Reproducción:** `python -m automation.triage_engine --input docs/evidence/sample_triage_input.jsonl --output-dir docs/evidence --report-name sample_triage_report` desde la raíz del repositorio y sin claves CTI en el entorno. Los tiempos corresponden a una ejecución y varían con el equipo.

---

## 1. Resumen del lote

| Métrica | Valor |
| :--- | ---: |
| Registros leídos del origen | 9 |
| JSON malformado (omitidos sin interrumpir el proceso) | 0 |
| Alertas incompletas, sin `rule.id` o `rule.level` válidos (omitidas) | 0 |
| Alertas por debajo del umbral (`rule.level < 10`) | 0 |
| Alertas que no se pudieron procesar (omitidas; véase el registro) | 0 |
| **Alertas triadas (tickets)** | **9** |

**Tiempos reales medidos** (`time.perf_counter`, segundos):

| Medida | Segundos |
| :--- | ---: |
| Lectura y filtrado del origen | 0.000580 |
| **Triaje por alerta, media** | **0.000326** |
| Triaje por alerta, mediana | 0.000141 |
| Triaje por alerta, máximo | 0.001585 |
| Triaje de todas las alertas (suma) | 0.002935 |
| Lote completo (lectura, triaje y tickets; sin escribir archivos) | 0.003730 |

El tiempo por alerta cubre la extracción de IoCs, el enriquecimiento CTI (incluida la espera de red si hay consultas), las señales del playbook, la prioridad y la construcción del ticket. No incluye la lectura del origen ni la escritura del informe.

## 2. Enriquecimiento CTI (AbuseIPDB y VirusTotal)

**Modo de consulta:** Degradado: falta la clave de al menos un proveedor o un proveedor quedó deshabilitado durante la ejecución; sus indicadores se informan como no verificados.

| Proveedor | Clave configurada | Indicadores elegibles (distintos / apariciones) | Desde caché | Consultas externas | Peticiones HTTP | Correctas / fallidas | Omitidas (sin clave · offline · proveedor caído) | Estado |
| :--- | :---: | :---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `AbuseIPDB` | no | 0 / 0 | 0 | 0 | 0 | 0 / 0 | 0 · 0 · 0 | `sin clave de API` |
| `VirusTotal` | no | 1 / 1 | 0 | 0 | 0 | 0 / 0 | 1 · 0 · 0 | `sin clave de API` |

**No se realizó ninguna consulta CTI externa en esta ejecución.** IPs no públicas descartadas antes de cualquier consulta: 1 distinta(s), 4 aparición(es) en los tickets (RFC 1918, loopback, link-local, multicast, CGNAT o reservadas). Indicadores elegibles: 0 IP(s) pública(s) y 1 SHA-256 distintos; resueltos desde caché: 0; omitidos por falta de clave: 1; por modo offline: 0; por proveedor deshabilitado: 0. No se muestra ninguna reputación que no haya devuelto un proveedor.

Veredictos: AbuseIPDB ≥ 75 malicioso y ≥ 25 sospechoso; VirusTotal ≥ 3 motores maliciosos = malicioso y ≥ 1 malicioso o ≥ 2 sospechosos = sospechoso. «Sin detecciones relevantes» no equivale a «seguro».

## 3. Tickets generados

| # | Prioridad | Regla (nivel) | MITRE ATT&CK | Endpoint | Playbook | IoC externos (IP · SHA-256 · dominios) | Tiempo (s) |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: |
| 1 | **P2 — alta** | `92057` (L12) | `T1059.001` | `win-soc-endpoint` | §3.2 | 0 · 1 · 0 | 0.001585 |
| 2 | **P3 — media** | `5712` (L10) | `T1110` | `soc-linux-endpoint` | §3.5 | 0 · 0 · 0 | 0.000139 |
| 3 | **P3 — media** | `5551` (L10) | `T1110` | `soc-linux-endpoint` | §3.5 | 0 · 0 · 0 | 0.000091 |
| 4 | **P2 — alta** | `92900` (L12) | `T1003.001` | `win-soc-endpoint` | §3.1 | 0 · 0 · 0 | 0.000353 |
| 5 | **P2 — alta** | `92900` (L12) | `T1003.001` | `win-soc-endpoint` | §3.1 | 0 · 0 · 0 | 0.000141 |
| 6 | **P3 — media** | `100003` (L10) | `T1547.001` | `win-soc-endpoint` | §3.3 | 0 · 0 · 0 | 0.000220 |
| 7 | **P2 — alta** | `92900` (L12) | `T1003.001` | `win-soc-endpoint` | §3.1 | 0 · 0 · 0 | 0.000216 |
| 8 | **P3 — media** | `100005` (L10) | `T1110.001` | `soc-linux-endpoint` | §3.5 | 0 · 0 · 0 | 0.000100 |
| 9 | **P2 — alta** | `100005` (L10) | `T1110.001` | `soc-linux-endpoint` | §3.5 | 0 · 0 · 0 | 0.000090 |

---

## 4. Detalle por ticket

### Ticket 1 · P2 — alta · Regla `92057` (`T1059.001`)

- **Alerta:** ID `1796066113.2477638` · `2026-11-30T19:15:13.800+0000`
- **Endpoint:** `win-soc-endpoint` (agente `003`)
- **Regla:** `92057`, nivel 12, regla nativa de Wazuh
- **Descripción de la regla:** `Powershell.exe spawned a powershell process which executed a base64 encoded command`
- **MITRE ATT&CK:** `T1059.001`
- **Escenario del playbook:** [§3.2 PowerShell con comando codificado](../../playbooks/incident_response_playbook.md#32-powershell-con-comando-codificado--100001-t1059001-nivel-12); asociado por la técnica ATT&CK de una regla nativa de Wazuh
- **Tiempo de triaje medido:** `0.001585 s`

**Prioridad (cálculo transparente)**

1. Base P2: escala por rule.level 12 (14 P1, 12-13 P2, 10-11 P3, menos P4); la regla no figura en la tabla del playbook.

Resultado: **P2 — alta**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `originalFileName` | `PowerShell.EXE` |
| `parentImage` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `user` | `WIN11-SOC-01\corp_user` |
| `integrityLevel` | `High` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[REVISAR]** Parámetro de PowerShell: ExecutionPolicy Bypass. _(playbook 3.2 · campos a revisar)_
- **[INFO]** El contenido decodificado no coincide con ningún patrón del paso 2 del playbook; revísalo igualmente de forma manual. _(playbook 3.2 · paso 2)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): ninguno
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: `8bb6fa8c283b4d92120b1ef249a9b311b0f804d4cabbe9981159976c8be76a5e`

**Comando o acción (`commandLine`)**

```text
"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABBAEIALQBBAFQATwBNAEkAQwAtAFQAMQAwADUAOQAuADAAMAAxACIAOwAgAHcAaABvAGEAbQBpAC4AZQB4AGUA
```

Indicadores: Parámetro -EncodedCommand (o abreviatura); ExecutionPolicy Bypass.

**Comando o acción (`parentCommandLine`)**

```text
"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
```

**Decodificación defensiva de `-EncodedCommand` (136 caracteres Base64, UTF-16LE, solo en memoria)**

```powershell
Write-Output "SOC-LAB-ATOMIC-T1059.001"; whoami.exe
```

**Enriquecimiento CTI**

| Proveedor | Indicador | Resultado | Veredicto | Detalle |
| :--- | :--- | :--- | :--- | :--- |
| `VirusTotal` | `8bb6fa8c283b4d92120b1ef249a9b311b0f804d4cabbe9981159976c8be76a5e` | omitida: sin clave de API | no verificado | `Variable de entorno VIRUSTOTAL_API_KEY no configurada: consulta omitida.` |

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.2](../../playbooks/incident_response_playbook.md#32-powershell-con-comando-codificado--100001-t1059001-nivel-12)): Decodifica el Base64 (UTF-16LE) sin ejecutarlo y busca `IEX`, `DownloadString`, `Net.WebClient`, `Invoke-WebRequest`, otro `FromBase64String`, AMSI, `Invoke-Mimikatz` y `Add-MpPreference -ExclusionPath`. Revisa padre, usuario, procesos hijos y red (Sysmon EID 1, 3 y 22). Escala ante descarga o ejecución remota, ofuscación adicional, binario renombrado, padre de riesgo o contenido ininteligible.
- **Contención, erradicación y recuperación, L2/IR** ([§3.2](../../playbooks/incident_response_playbook.md#32-powershell-con-comando-codificado--100001-t1059001-nivel-12)): L2/IR: aislar el endpoint, terminar el proceso y sus hijos, bloquear los dominios e IP del contenido, eliminar los archivos descargados (EID 11) y la persistencia creada (escenarios 3.3 y 3.4); restaurar el equipo si hubo herramientas de terceros.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 2 · P3 — media · Regla `5712` (`T1110`)

- **Alerta:** ID `1796066209.2647472` · `2026-11-30T19:16:49.500+0000`
- **Endpoint:** `soc-linux-endpoint` (agente `002`)
- **Regla:** `5712`, nivel 10, regla nativa de Wazuh
- **Descripción de la regla:** `sshd: brute force trying to get access to the system. Non existent user.`
- **MITRE ATT&CK:** `T1110`
- **Escenario del playbook:** [§3.5 Fuerza bruta SSH](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10); asociado por la técnica ATT&CK de una regla nativa de Wazuh
- **Tiempo de triaje medido:** `0.000139 s`

**Prioridad (cálculo transparente)**

1. Base P3: escala por rule.level 10 (14 P1, 12-13 P2, 10-11 P3, menos P4); la regla no figura en la tabla del playbook.

Resultado: **P3 — media**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `srcip` | `172.19.0.6` |
| `srcuser` | `corp_admin` |

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): `172.19.0.6` (RFC 1918, red privada)
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): Primero comprueba si hubo un acceso correcto desde la misma IP tras los fallos (`rule.id:5715` o `rule.id:40112` con el mismo `data.srcip`): si lo hubo, P1 y escalar ya. Distingue usuarios inexistentes (`100005`) de usuarios reales (`100015`), valida si la IP es un escáner autorizado y busca la misma IP en otros endpoints.
- **Contención, erradicación y recuperación, L2/IR** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): L2/IR: bloquear la IP de origen en el firewall del endpoint o del perímetro y deshabilitar la cuenta si hubo acceso correcto; revisar `authorized_keys`, `crontab` y los procesos de la cuenta; preferir autenticación por clave, limitar `MaxAuthTries` y restringir el origen.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 3 · P3 — media · Regla `5551` (`T1110`)

- **Alerta:** ID `1796066217.2654546` · `2026-11-30T19:16:57.516+0000`
- **Endpoint:** `soc-linux-endpoint` (agente `002`)
- **Regla:** `5551`, nivel 10, regla nativa de Wazuh
- **Descripción de la regla:** `PAM: Multiple failed logins in a small period of time.`
- **MITRE ATT&CK:** `T1110`
- **Escenario del playbook:** [§3.5 Fuerza bruta SSH](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10); asociado por la técnica ATT&CK de una regla nativa de Wazuh
- **Tiempo de triaje medido:** `0.000091 s`

**Prioridad (cálculo transparente)**

1. Base P3: escala por rule.level 10 (14 P1, 12-13 P2, 10-11 P3, menos P4); la regla no figura en la tabla del playbook.

Resultado: **P3 — media**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `srcip` | `172.19.0.6` |

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): `172.19.0.6` (RFC 1918, red privada)
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): Primero comprueba si hubo un acceso correcto desde la misma IP tras los fallos (`rule.id:5715` o `rule.id:40112` con el mismo `data.srcip`): si lo hubo, P1 y escalar ya. Distingue usuarios inexistentes (`100005`) de usuarios reales (`100015`), valida si la IP es un escáner autorizado y busca la misma IP en otros endpoints.
- **Contención, erradicación y recuperación, L2/IR** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): L2/IR: bloquear la IP de origen en el firewall del endpoint o del perímetro y deshabilitar la cuenta si hubo acceso correcto; revisar `authorized_keys`, `crontab` y los procesos de la cuenta; preferir autenticación por clave, limitar `MaxAuthTries` y restringir el origen.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 4 · P2 — alta · Regla `92900` (`T1003.001`)

- **Alerta:** ID `1796082549.8038758` · `2026-11-30T23:49:09.070+0000`
- **Endpoint:** `win-soc-endpoint` (agente `003`)
- **Regla:** `92900`, nivel 12, regla nativa de Wazuh
- **Descripción de la regla:** `Lsass process was accessed by C:\WINDOWS\system32\svchost.exe with read permissions, possible credential dump`
- **MITRE ATT&CK:** `T1003.001`
- **Escenario del playbook:** [§3.1 Acceso a la memoria de LSASS](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14); asociado por la técnica ATT&CK de una regla nativa de Wazuh
- **Tiempo de triaje medido:** `0.000353 s`

**Prioridad (cálculo transparente)**

1. Base P2: escala por rule.level 12 (14 P1, 12-13 P2, 10-11 P3, menos P4); la regla no figura en la tabla del playbook.

Resultado: **P2 — alta**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `sourceImage` | `C:\WINDOWS\system32\svchost.exe` |
| `targetImage` | `C:\WINDOWS\system32\lsass.exe` |
| `grantedAccess` | `0x101000 = PROCESS_QUERY_LIMITED_INFORMATION + SYNCHRONIZE` |
| `sourceUser` | `NT AUTHORITY\SYSTEM` |
| `sourceProcessGUID` | `{527729bb-0b54-6b0e-8000-000000000800}` |
| `callTrace` | `24 entradas, 0 UNKNOWN; módulos: ntdll.dll, RPCRT4.dll, combase.dll, tokenbroker.dll` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[INFO]** `GrantedAccess` 0x101000 = PROCESS_QUERY_LIMITED_INFORMATION + SYNCHRONIZE: no concede lectura de memoria (`0x10`) ni duplicación de manejadores (`0x40`) sobre LSASS. _(playbook 3.1 · anexo B)_
- **[REVISAR]** `svchost.exe` figura en la excepción `100021`. Perfil cubierto: `svchost.exe` (`SYSTEM`) hacia `lsass.exe` con `0x101000` y `callTrace` íntegro bajo `C:\Windows` (hija de la nativa `92900`). Si esta alerta se generó con las excepciones ya cargadas, alguna condición anclada falló (ruta, máscara o `callTrace`): no la descartes por el nombre del ejecutable. Si es anterior a la carga de la excepción, es el falso positivo que la originó. _(playbook 3.1 · advertencia crítica)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): ninguno
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.1](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14)): Verifica la ruta completa (`sourceImage`), el destino, la máscara (`grantedAccess`) y la pila (`callTrace`) frente a `tuning/TUNING_LOG.md`. Escala ya si el origen está en una ruta escribible por el usuario, si `callTrace` contiene `UNKNOWN(...)`, si hay un `.dmp` reciente del mismo proceso (Sysmon EID 11) o si su línea de comandos contiene `sekurlsa`, `MiniDump`, `comsvcs.dll`, `procdump` con `-ma` o `lsass`.
- **Contención, erradicación y recuperación, L2/IR** ([§3.1](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14)): L2/IR, con autorización: aislar el endpoint, terminar el proceso origen tras preservar la evidencia, no iniciar sesión con cuentas privilegiadas, eliminar la herramienta y los volcados, restablecer las credenciales con sesión en el equipo y restaurar desde un snapshot limpio; reforzar `RunAsPPL` y Credential Guard.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 5 · P2 — alta · Regla `92900` (`T1003.001`)

- **Alerta:** ID `1796082946.10612216` · `2026-11-30T23:55:46.137+0000`
- **Endpoint:** `win-soc-endpoint` (agente `003`)
- **Regla:** `92900`, nivel 12, regla nativa de Wazuh
- **Descripción de la regla:** `Lsass process was accessed by C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe with read permissions, possible credential dump`
- **MITRE ATT&CK:** `T1003.001`
- **Escenario del playbook:** [§3.1 Acceso a la memoria de LSASS](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14); asociado por la técnica ATT&CK de una regla nativa de Wazuh
- **Tiempo de triaje medido:** `0.000141 s`

**Prioridad (cálculo transparente)**

1. Base P2: escala por rule.level 12 (14 P1, 12-13 P2, 10-11 P3, menos P4); la regla no figura en la tabla del playbook.

Resultado: **P2 — alta**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `sourceImage` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `targetImage` | `C:\WINDOWS\system32\lsass.exe` |
| `grantedAccess` | `0x1010 = PROCESS_VM_READ + PROCESS_QUERY_LIMITED_INFORMATION` |
| `sourceUser` | `WIN11-SOC-01\corp_user` |
| `sourceProcessGUID` | `{527729bb-0be5-6b0e-1a01-000000000800}` |
| `callTrace` | `3 entradas, 1 UNKNOWN; módulos: ntdll.dll, KERNELBASE.dll` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[ESCALAR]** `callTrace` contiene entradas `UNKNOWN(...)`: código en memoria no respaldado por un módulo en disco (inyección o carga reflectiva). _(playbook 3.1 · paso 3)_
- **[INFO]** `GrantedAccess` 0x1010 = PROCESS_VM_READ + PROCESS_QUERY_LIMITED_INFORMATION: concede lectura de memoria (`0x10`) o duplicación de manejadores (`0x40`) sobre LSASS. _(playbook 3.1 · anexo B)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): ninguno
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.1](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14)): Verifica la ruta completa (`sourceImage`), el destino, la máscara (`grantedAccess`) y la pila (`callTrace`) frente a `tuning/TUNING_LOG.md`. Escala ya si el origen está en una ruta escribible por el usuario, si `callTrace` contiene `UNKNOWN(...)`, si hay un `.dmp` reciente del mismo proceso (Sysmon EID 11) o si su línea de comandos contiene `sekurlsa`, `MiniDump`, `comsvcs.dll`, `procdump` con `-ma` o `lsass`.
- **Contención, erradicación y recuperación, L2/IR** ([§3.1](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14)): L2/IR, con autorización: aislar el endpoint, terminar el proceso origen tras preservar la evidencia, no iniciar sesión con cuentas privilegiadas, eliminar la herramienta y los volcados, restablecer las credenciales con sesión en el equipo y restaurar desde un snapshot limpio; reforzar `RunAsPPL` y Credential Guard.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 6 · P3 — media · Regla `100003` (`T1547.001`)

- **Alerta:** ID `1796149167.920312` · `2026-12-01T18:19:27.905+0000`
- **Endpoint:** `win-soc-endpoint` (agente `003`)
- **Regla:** `100003`, nivel 10, regla local del laboratorio
- **Descripción de la regla:** `SOC Lab T1547.001: persistencia en clave de autoarranque HKU\S-1-5-21-3623811015-3361044348-30300820-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_580F580DE4D66B83AC88B75D1C523359 con valor "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start, escrita por C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe.`
- **MITRE ATT&CK:** `T1547.001`
- **Escenario del playbook:** [§3.3 Persistencia en claves de autoarranque](../../playbooks/incident_response_playbook.md#33-persistencia-en-claves-de-autoarranque--100003-t1547001-nivel-10); asociado por ID de regla
- **Tiempo de triaje medido:** `0.000220 s`

**Prioridad (cálculo transparente)**

1. Base P3: tabla de prioridad inicial del playbook (sección 0) para la regla 100003.

Resultado: **P3 — media**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `image` | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` |
| `targetObject` | `HKU\S-1-5-21-3623811015-3361044348-30300820-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_580F580DE4D66B83AC88B75D1C523359` |
| `eventType` | `SetValue` |
| `user` | `WIN11-SOC-01\corp_user` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[INFO]** El programa de autoarranque está en `Program Files`: probable falso positivo si el escritor es un instalador o actualizador conocido; verifica el inventario. _(playbook 3.3 · paso 2)_
- **[REVISAR]** El escritor o el valor corresponden a la excepción `100017`. Perfil cubierto: `msedge.exe` de `Program Files (x86)\Microsoft\Edge\Application` escribiendo `Run\MicrosoftEdgeAutoLaunch_<32 hex>` con `--no-startup-window --win-session-start`. Si `100003` dispara con `msedge.exe` o `MicrosoftEdgeAutoLaunch` y la excepción estaba cargada, al menos un campo anclado no coincide: investiga como posible abuso. Si es anterior a su carga, es el falso positivo que la originó. _(playbook 3.3 · excepción aplicada)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): ninguno
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Comando o acción (`details`)**

```text
"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start
```

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.3](../../playbooks/incident_response_playbook.md#33-persistencia-en-claves-de-autoarranque--100003-t1547001-nivel-10)): Revisa `targetObject`, `details` (programa que se ejecutará), `image` (proceso escritor) y `user`. Escala si `details` apunta a una ruta escribible por el usuario o a un script, o si escribió `reg.exe`, `powershell.exe` o un binario desconocido sin instalación asociada; si es un instalador o actualizador conocido en `Program Files`, probable falso positivo (verifica el inventario).
- **Contención, erradicación y recuperación, L2/IR** ([§3.3](../../playbooks/incident_response_playbook.md#33-persistencia-en-claves-de-autoarranque--100003-t1547001-nivel-10)): L2/IR: exportar el valor como evidencia y eliminarlo, calcular el SHA-256 del programa referenciado y eliminarlo, revisar otras ubicaciones de autoarranque y comprobar tras un reinicio controlado que no reaparece.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 7 · P2 — alta · Regla `92900` (`T1003.001`)

- **Alerta:** ID `1796272984.5837349` · `2026-12-03T04:43:04.609+0000`
- **Endpoint:** `win-soc-endpoint` (agente `003`)
- **Regla:** `92900`, nivel 12, regla nativa de Wazuh
- **Descripción de la regla:** `Lsass process was accessed by C:\WINDOWS\system32\svchost.exe with read permissions, possible credential dump`
- **MITRE ATT&CK:** `T1003.001`
- **Escenario del playbook:** [§3.1 Acceso a la memoria de LSASS](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14); asociado por la técnica ATT&CK de una regla nativa de Wazuh
- **Tiempo de triaje medido:** `0.000216 s`

**Prioridad (cálculo transparente)**

1. Base P2: escala por rule.level 12 (14 P1, 12-13 P2, 10-11 P3, menos P4); la regla no figura en la tabla del playbook.

Resultado: **P2 — alta**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `sourceImage` | `C:\WINDOWS\system32\svchost.exe` |
| `targetImage` | `C:\WINDOWS\system32\lsass.exe` |
| `grantedAccess` | `0x101000 = PROCESS_QUERY_LIMITED_INFORMATION + SYNCHRONIZE` |
| `sourceUser` | `NT AUTHORITY\SYSTEM` |
| `sourceProcessGUID` | `{527729bb-f32d-6b10-6300-000000000800}` |
| `callTrace` | `24 entradas, 0 UNKNOWN; módulos: ntdll.dll, RPCRT4.dll, combase.dll, tokenbroker.dll` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[INFO]** `GrantedAccess` 0x101000 = PROCESS_QUERY_LIMITED_INFORMATION + SYNCHRONIZE: no concede lectura de memoria (`0x10`) ni duplicación de manejadores (`0x40`) sobre LSASS. _(playbook 3.1 · anexo B)_
- **[REVISAR]** `svchost.exe` figura en la excepción `100021`. Perfil cubierto: `svchost.exe` (`SYSTEM`) hacia `lsass.exe` con `0x101000` y `callTrace` íntegro bajo `C:\Windows` (hija de la nativa `92900`). Si esta alerta se generó con las excepciones ya cargadas, alguna condición anclada falló (ruta, máscara o `callTrace`): no la descartes por el nombre del ejecutable. Si es anterior a la carga de la excepción, es el falso positivo que la originó. _(playbook 3.1 · advertencia crítica)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): ninguno
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.1](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14)): Verifica la ruta completa (`sourceImage`), el destino, la máscara (`grantedAccess`) y la pila (`callTrace`) frente a `tuning/TUNING_LOG.md`. Escala ya si el origen está en una ruta escribible por el usuario, si `callTrace` contiene `UNKNOWN(...)`, si hay un `.dmp` reciente del mismo proceso (Sysmon EID 11) o si su línea de comandos contiene `sekurlsa`, `MiniDump`, `comsvcs.dll`, `procdump` con `-ma` o `lsass`.
- **Contención, erradicación y recuperación, L2/IR** ([§3.1](../../playbooks/incident_response_playbook.md#31-acceso-a-la-memoria-de-lsass--100002-t1003001-nivel-14)): L2/IR, con autorización: aislar el endpoint, terminar el proceso origen tras preservar la evidencia, no iniciar sesión con cuentas privilegiadas, eliminar la herramienta y los volcados, restablecer las credenciales con sesión en el equipo y restaurar desde un snapshot limpio; reforzar `RunAsPPL` y Credential Guard.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 8 · P3 — media · Regla `100005` (`T1110.001`)

- **Alerta:** ID `1796275207.7220681` · `2026-12-03T05:20:07.471+0000`
- **Endpoint:** `soc-linux-endpoint` (agente `002`)
- **Regla:** `100005`, nivel 10, regla local del laboratorio
- **Descripción de la regla:** `SOC Lab T1110.001: fuerza bruta SSH desde 172.19.0.6 con usuarios inexistentes, 6 fallos de autenticación en 60 segundos.`
- **MITRE ATT&CK:** `T1110.001`
- **Escenario del playbook:** [§3.5 Fuerza bruta SSH](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10); asociado por ID de regla
- **Tiempo de triaje medido:** `0.000100 s`

**Prioridad (cálculo transparente)**

1. Base P3: tabla de prioridad inicial del playbook (sección 0) para la regla 100005.

Resultado: **P3 — media**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `srcip` | `172.19.0.6` |
| `srcuser` | `audit_probe_f5` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[INFO]** Usuarios inexistentes (enumeración de cuentas). Usuario probado: `audit_probe_f5`. _(playbook 3.5 · paso 3)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): `172.19.0.6` (RFC 1918, red privada)
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): Primero comprueba si hubo un acceso correcto desde la misma IP tras los fallos (`rule.id:5715` o `rule.id:40112` con el mismo `data.srcip`): si lo hubo, P1 y escalar ya. Distingue usuarios inexistentes (`100005`) de usuarios reales (`100015`), valida si la IP es un escáner autorizado y busca la misma IP en otros endpoints.
- **Contención, erradicación y recuperación, L2/IR** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): L2/IR: bloquear la IP de origen en el firewall del endpoint o del perímetro y deshabilitar la cuenta si hubo acceso correcto; revisar `authorized_keys`, `crontab` y los procesos de la cuenta; preferir autenticación por clave, limitar `MaxAuthTries` y restringir el origen.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

### Ticket 9 · P2 — alta · Regla `100005` (`T1110.001`)

- **Alerta:** ID `1796275225.7226284` · `2026-12-03T05:20:25.490+0000`
- **Endpoint:** `soc-linux-endpoint` (agente `002`)
- **Regla:** `100005`, nivel 10, regla local del laboratorio
- **Descripción de la regla:** `SOC Lab T1110.001: fuerza bruta SSH desde 172.19.0.6 con usuarios inexistentes, 6 fallos de autenticación en 60 segundos.`
- **MITRE ATT&CK:** `T1110.001`
- **Escenario del playbook:** [§3.5 Fuerza bruta SSH](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10); asociado por ID de regla
- **Tiempo de triaje medido:** `0.000090 s`

**Prioridad (cálculo transparente)**

1. Base P3: tabla de prioridad inicial del playbook (sección 0) para la regla 100005.
2. +1 → P2: otra alerta de la tabla del playbook (regla 100005, 2026-12-03T05:20:07.471+0000) en el mismo endpoint durante las 24 h previas.

Resultado: **P2 — alta**.

**Campos clave que el playbook manda revisar**

| Campo | Valor |
| :--- | :--- |
| `srcip` | `172.19.0.6` |
| `srcuser` | `audit_probe_f5` |

**Señales automáticas (verifícalas; no cierran la alerta)**

- **[INFO]** Usuarios inexistentes (enumeración de cuentas). Usuario probado: `audit_probe_f5`. _(playbook 3.5 · paso 3)_

**Indicadores (IoC)**

- IPs públicas (aptas para CTI): ninguno
- IPs no públicas (descartadas; no salen del equipo): `172.19.0.6` (RFC 1918, red privada)
- Dominios (solo listados, no se consultan): ninguno
- SHA-256: ninguno

**Enriquecimiento CTI**

Sin indicadores elegibles (ninguna IP pública ni SHA-256 en la alerta): no hubo consultas externas para este ticket.

**Procedimiento de respuesta (NIST SP 800-61)**

- **Preparación** ([§1](../../playbooks/incident_response_playbook.md#1-preparación-común-a-todos-los-escenarios)): Telemetría activa (Sysmon, Security 4688/4698, `auth.log`), accesos de lectura y reglas de conducta: no ejecutar nunca el contenido sospechoso y preservar la evidencia antes de contener.
- **Detección y análisis, L1** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): Primero comprueba si hubo un acceso correcto desde la misma IP tras los fallos (`rule.id:5715` o `rule.id:40112` con el mismo `data.srcip`): si lo hubo, P1 y escalar ya. Distingue usuarios inexistentes (`100005`) de usuarios reales (`100015`), valida si la IP es un escáner autorizado y busca la misma IP en otros endpoints.
- **Contención, erradicación y recuperación, L2/IR** ([§3.5](../../playbooks/incident_response_playbook.md#35-fuerza-bruta-ssh--100005-y-100015-t1110001-nivel-10)): L2/IR: bloquear la IP de origen en el firewall del endpoint o del perímetro y deshabilitar la cuenta si hubo acceso correcto; revisar `authorized_keys`, `crontab` y los procesos de la cuenta; preferir autenticación por clave, limitar `MaxAuthTries` y restringir el origen.
- **Actividad post-incidente** ([§4](../../playbooks/incident_response_playbook.md#4-actividad-post-incidente-común)): Lecciones aprendidas tras cada incidente confirmado, actualización de reglas, excepciones y playbook, y registro en el ticket de los tiempos reales medidos (detección, triaje, escalado, contención y cierre).

---

## 5. Metodología y límites

- **Prioridad.** Base: tabla del playbook (sección 0) o escala por `rule.level` (14 P1, 12-13 P2, 10-11 P3, menos P4). Después: +1 si hay otra alerta de la tabla del playbook en el mismo endpoint en las 24 h previas (incluida la misma regla), +1 por reputación maliciosa en CTI y P1 si el lote contiene un acceso correcto posterior (`5715` o `40112`) desde la misma IP de un ataque SSH. No se evalúa si el usuario afectado es administrador.
- **Privacidad.** Solo las IPs públicas y los SHA-256 pueden salir hacia un proveedor; las IPs privadas RFC 1918, loopback, link-local, multicast, CGNAT y reservadas se descartan antes de cualquier petición. Los dominios y las líneas de comando no se envían a nadie.
- **Decodificación.** El contenido de `-EncodedCommand` se convierte en memoria (Base64, UTF-16LE) y nunca se ejecuta.
- **Señales.** Son coincidencias de patrón derivadas de los pasos del playbook: el analista L1 las verifica y decide; ninguna cierra una alerta.
- **Límites.** Las IPs de texto libre se buscan solo en IPv4; la correlación de acceso correcto SSH solo ve las alertas del lote (el umbral puede haber descartado `5715`); los tiempos corresponden a una ejecución y varían con el equipo.
- **Lectura de Wazuh.** Las barras invertidas duplicadas que producen los decodificadores de Wazuh se normalizan para facilitar la lectura.
