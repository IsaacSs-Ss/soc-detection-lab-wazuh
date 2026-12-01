# Evidencia Verificable — Fase 4: Ingeniería de Detección (Sigma → Wazuh XML) y Validación con `wazuh-logtest`

**Autor:** Isaac Sánchez Samaniego  
**Proyecto:** `soc-detection-lab-wazuh` (`Wazuh v4.9.2`)  
**Fecha de validación:** 2026-12-01 (UTC)

---

## 1. Resumen ejecutivo

| Entregable | Resultado verificado |
| :--- | :--- |
| Reglas Sigma (`detections/sigma/`) | 5 archivos (uno por técnica) con 7 reglas: 5 principales, el complemento de `T1053.005` sobre Security 4698 y la regla base de la correlación SSH. `sigma check` (sigma-cli 4.1.0, pySigma 2.2.0): **0 errores, 0 errores de condición, 0 avisos**. |
| Reglas Wazuh (`detections/wazuh-rules/local_rules.xml`) | 7 reglas de detección (`100001`–`100005`, `100014`, `100015`), 4 puentes de validación (`100010`–`100013`), 1 agrupador (`100016`) y la centinela `100099` conservada. `wazuh-analysisd -t`: código 0, sin avisos. |
| Casos maliciosos de la Fase 3 con `/var/ossec/bin/wazuh-logtest` | Cada evento de ataque dispara exactamente la regla esperada: `100001`; `100002` (`0x1410` y `0x1010`); `100003`; `100004`; `100014`; y `100005` en el 6.º fallo SSH (y de nuevo en el 12.º). |
| Casos benignos de contraste | 6 casos, 10 eventos (4 casos reales sanitizados y 2 construidos): ninguno dispara `100001`–`100005`, `100014` ni `100015`. |
| Ruta en vivo (EventChannel) | Emulada con el mismo motor 4.9.2; el emulador reproduce 13 de 13 resultados nativos registrados en vivo y confirma los mismos IDs que `wazuh-logtest`. |
| Recarga persistente | `docker restart soc-wazuh-manager` → `healthy` en ~30 s; SHA-256 idéntico entre repositorio, montaje y copia activa; alerta centinela `100099` a las 16:45:38 UTC. |

---

## 2. Tabla maestra Sigma ↔ Wazuh ↔ MITRE ATT&CK

| Técnica | Regla Sigma (`detections/sigma/`) | `id` Sigma | Fuente de logs | Regla Wazuh | Nivel Wazuh / Sigma | Padres en vivo | Puente `wazuh-logtest` |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :---: |
| `T1059.001` | `t1059_001_powershell_encoded.yml` | `1de630ba-7f97-405e-a2e6-ca651fb04b58` | `process_creation` (Sysmon EID 1) | `100001` | 12 / high | `61603`, `92057`, `92071` | `100010` |
| `T1003.001` | `t1003_001_lsass_memory_access.yml` | `4ab757dc-f5c5-4dc2-b894-2fab288d7ee0` | `process_access` (Sysmon EID 10) | `100002` | 14 / critical | `61612`, `92900` | `100011` |
| `T1547.001` | `t1547_001_registry_run_keys_persistence.yml` | `247377e4-5a23-406d-82d5-80e3990e6ff6` | `registry_set` (Sysmon EID 13) | `100003` | 10 / medium | `92300`, `100016` | `100012` |
| `T1053.005` | `t1053_005_scheduled_task_suspicious.yml` (documento 1) | `38c90e39-4b8b-4db1-b5e0-fe251790993f` | `process_creation` (Sysmon EID 1) | `100004` | 10 / medium | `61603` | `100010` |
| `T1053.005` | `t1053_005_scheduled_task_suspicious.yml` (documento 2) | `809e6e41-d8a2-49c7-b1ff-b1a4e1dae572` | Security 4698 | `100014` | 10 / medium | `60228` | `100013` |
| `T1110.001` | `t1110_001_ssh_brute_force.yml` (correlación `event_count`) | `12f2a475-11f0-4e0e-b3a2-e8bc250a10dc` | `linux` / `sshd` | `100005` (usuarios inexistentes) y `100015` (usuarios válidos) | 10 / medium | `if_matched_sid` `5710` / `5760` | No aplica (syslog) |
| `T1110.001` | `t1110_001_ssh_brute_force.yml` (regla base) | `ffbb5f24-1337-45db-9f0b-70e104349c30` | `linux` / `sshd` | Equivale a las nativas `5710` y `5760` | — / low | — | — |

Todas las reglas Wazuh llevan `<mitre><id>` con la subtécnica exacta, de modo que el tablero MITRE ATT&CK del Dashboard muestra `T1059.001`, `T1003.001`, `T1547.001`, `T1053.005` y `T1110.001`. Correspondencia de severidad usada: Sigma `medium` → Wazuh 10, `high` → 12, `critical` → 14.

---

## 3. Diseño: la misma lógica en vivo y en `wazuh-logtest`

### 3.1 Dos rutas de decodificación para el mismo evento

* **En vivo:** los agentes Windows envían por `EventChannel`; `wazuh-analysisd` usa el decodificador `windows_eventchannel` y el evento recorre `60000` → `60004` (Sysmon) → `61600` → `61603` / `61612` / `61615`, o `60001` → `60103` → `60228` (Security 4698).
* **`wazuh-logtest` (CLI):** el campo `full_log` (`{"win":{...}}`) entra por la entrada estándar y lo procesa el decodificador `json`. Extrae los mismos campos `win.system.*` y `win.eventdata.*`, pero la regla `60000` exige `windows_eventchannel`, así que el árbol nativo de Windows no se activa.

Se comprobó que ambos decodificadores entregan valores idénticos: en los 13 eventos Windows de la Fase 3, los campos `win.system.*` y `win.eventdata.*` que obtiene el decodificador `json` a partir de `full_log` coinciden campo a campo con el bloque `data.win` que decodificó `windows_eventchannel` en vivo (exportado de `archives.json` en los mismos casos de prueba), incluidas las barras invertidas duplicadas (`C:\\Windows\\...`). Por eso los puentes `100010`–`100013` (`decoded_as json`, nivel 0) permiten probar con `wazuh-logtest` exactamente la misma lógica de campos; en vivo nunca coinciden.

### 3.2 Orden de evaluación de reglas hijas: por qué cada `if_sid`

Cuando un evento coincide con una regla padre, Wazuh prueba sus hijas **de mayor a menor nivel** (a igual nivel, en orden de carga; `local_rules.xml` se carga después del ruleset oficial) y desciende por la primera que coincide. La prueba está en la propia telemetría: el evento PowerShell de la Fase 3 cumple tanto `92027` (nivel 4, definida antes en el archivo) como `92057` (nivel 12), y en vivo terminó en `92057`.

Consecuencia práctica: `92057` (nivel 12, cargada antes) captura el evento antes que `100001` (también nivel 12). Se comprobó en el emulador de la sección 3.3:

| `if_sid` de `100001` | Regla final del evento `t1059_001` [0] |
| :--- | :---: |
| `61603, 92071, 100010` (sin `92057`) | `92057` |
| `61603, 92057, 92071, 100010` (versión entregada) | `100001` |

El mismo orden explica por qué `100001` (nivel 12) gana a reglas nativas de nivel 3–4 que antes se quedaban con el evento (`92027`, `92032`; sección 4). Las reglas nativas de igual o mayor nivel que describen otra conducta (por ejemplo `92046`, UAC bypass con `fodhelper.exe`, nivel 12, o `92062`, PowerShell lanzado por `control.exe`, nivel 14) no se añadieron como padres: conservan su contexto y el evento sigue alertando con igual o mayor severidad.

### 3.3 Emulación de la ruta EventChannel

`wazuh-logtest` no puede reproducir la decodificación `windows_eventchannel`, así que la ruta en vivo se verificó en un contenedor desechable de la misma imagen (`wazuh/wazuh-manager:4.9.2`, `--network none`, solo `wazuh-db` y `wazuh-analysisd`), ajeno al clúster del laboratorio. El único cambio sobre el ruleset oficial fue la entrada de la regla `60000`: se sustituyeron `<category>ossec</category>` y `<decoded_as>windows_eventchannel</decoded_as>` por `<decoded_as>json</decoded_as>`, para que el JSON de `full_log` recorra el mismo árbol nativo (`60000` → `61603` → `92xxx` → reglas locales). Las pruebas se ejecutaron con el mismo `/var/ossec/bin/wazuh-logtest` dentro de ese contenedor, que se eliminó al terminar.

Antes de usarlo se validó el emulador: con el `local_rules.xml` anterior (solo la centinela `100099`) reproduce el resultado nativo registrado en vivo para los 13 eventos Windows de la Fase 3.

| Evento de la Fase 3 | Regla registrada en vivo (`archives.json`) | Emulador, ruleset nativo |
| :--- | :---: | :---: |
| `t1059_001` [0] Sysmon EID 1, `-EncodedCommand` | `92057` | `92057` |
| `t1059_001` [1] Security 4688 | `67027` | `67027` |
| `t1059_001` [2] Sysmon EID 1, `whoami.exe` | sin alerta | `61603` (nivel 0) |
| `t1003_001` [0] Sysmon EID 10, `0x1410` | sin alerta | `61612` (nivel 0) |
| `t1003_001` [1] Sysmon EID 10, `0x1010` | `92900` | `92900` |
| `t1547_001` [0] Security 4688 | `67027` | `67027` |
| `t1547_001` [1] Sysmon EID 1, `reg.exe add` | `92041` | `92041` |
| `t1547_001` [2] Sysmon EID 13, `SetValue` en `Run` | `92302` | `92302` |
| `t1053_005` [0] Sysmon EID 11, `.cmd` en `Temp` | `92213` | `92213` |
| `t1053_005` [1] Sysmon EID 1, `schtasks /create` | sin alerta | `61603` (nivel 0) |
| `t1053_005` [2] Sysmon EID 11, `System32\Tasks` | sin alerta | `61613` (nivel 0) |
| `t1053_005` [3] Security 4688 | `67027` | `67027` |
| `t1053_005` [4] Security 4698 | `60228` | `60228` |

"Sin alerta" en `archives.json` corresponde a una regla final de nivel 0.

### 3.4 Decisiones de diseño por regla

* **`100001` — `T1059.001`:** identidad del proceso por `OriginalFileName` (`PowerShell.EXE` / `pwsh.dll`), el nombre interno del binario que se conserva aunque el atacante renombre `powershell.exe`. Wazuh no admite un OR entre dos campos distintos en una misma regla, así que se ancla al campo que resiste la evasión; la regla Sigma mantiene el OR estándar `Image` / `OriginalFileName`. La expresión cubre todas las abreviaturas de `-EncodedCommand`, los prefijos `-`, `/` y los guiones tipográficos U+2013, U+2014 y U+2015, y exige un argumento Base64 de 16 o más caracteres, de modo que `-ExecutionPolicy` y `-Command` no disparan.
* **`100002` — `T1003.001`:** se basa en el destino (`lsass.exe`) y en los permisos pedidos, no en el nombre del proceso origen. `PROCESS_VM_READ` (`0x10`) y `PROCESS_DUP_HANDLE` (`0x40`) están en el penúltimo dígito hexadecimal de `GrantedAccess`; la expresión anclada `^0x[0-9a-f]*[13-79b-f][0-9a-f]$` exige que ese dígito tenga activo el bit `0x1` o el `0x4`. En Fase 4 no se excluye ninguna ruta: el ajuste fino por ruta, proceso y máscara corresponde a la Fase 5.
* **`100003` — `T1547.001`:** cuelga del agrupador nativo `92300` y no directamente de `61615`. Con nivel 10 y colgando de `61615` se evaluaría antes que `92300` (nivel 0) y se quedaría con los eventos que hoy terminan en `92301` y `92303` (nivel 12: extensiones `.lnk`/`.vbs` y herramientas de acceso remoto), bajando su severidad. Colgando de `92300` convive con ellas y gana a `92302` (nivel 6, solo `reg.exe`). Como `92300` no cubre `CurrentVersion\Policies\Explorer\Run`, el agrupador local `100016` (nivel 0) extiende esa cobertura.
* **`100004` y `100014` — `T1053.005`:** crear tareas es administración normal; lo anómalo es la acción. `100004` mira el argumento `/tr` de `schtasks.exe /create`; `100014` inspecciona `Command` y `Arguments` del XML de la tarea en el evento 4698 y cubre tareas registradas sin `schtasks.exe` (PowerShell, COM o importación de XML).
* **`100005` y `100015` — `T1110.001`:** antes de elegir el diseño se compararon tres alternativas con los 16 eventos reales de la Fase 3 en una misma sesión de `wazuh-logtest` (y, para usuarios válidos, con 9 líneas construidas solo para este experimento, no versionadas):

| Diseño | Resultado con los 16 eventos de la Fase 3 | Efecto sobre las reglas nativas |
| :--- | :--- | :--- |
| `if_matched_group authentication_failed` | `100005` no dispara nunca; `5712` dispara en el 8.º evento | Ninguno, pero no detecta: Wazuh no añade a las listas de grupo los eventos cuya regla final está referenciada por un `if_matched_sid` (`5710` por `5712`, `5760` por `5763`) |
| Regla agrupadora intermedia hija de `5710`, `5716` y `5760` + `if_matched_sid` | `100005` en los eventos 6.º y 12.º | `5712` y `5763` no disparan nunca; cada fallo pasa a alertar como la agrupadora |
| **`if_matched_sid` sobre `5710` (`100005`) y `5760` (`100015`) — elegido** | `100005` en los eventos 6.º y 12.º; con usuario válido, `100015` en el 6.º fallo | `5710` y `5760` siguen siendo la alerta por fallo; `5712` y `5763` siguen cubriendo ataques más lentos (8 fallos en 120 s) |

`frequency="6"` dispara en el 6.º evento, contando el actual. Los eventos usados quedan consumidos y la siguiente alerta necesita 6 nuevos (eventos 6.º y 12.º). Wazuh cuenta eventos, no intentos: con usuario inexistente `sshd` escribe dos líneas por intento (`Invalid user` y `Failed password for invalid user`), por lo que el umbral equivale a 3 intentos. Ambas reglas están en el grupo `authentication_failures`, igual que `5712`, para que la correlación nativa `40112` (fallos seguidos de un acceso correcto desde la misma IP) siga funcionando.

---

## 4. Brechas del ruleset por defecto que cubren las nuevas reglas

Resultados en la ruta EventChannel emulada (sección 3.3). Las variantes se construyeron a partir del evento real de la Fase 3 cambiando solo los campos indicados; sirven para demostrar la brecha y no se versionan como casos de prueba.

| Caso | Origen | Ruleset nativo | Con las reglas de la Fase 4 |
| :--- | :--- | :---: | :---: |
| `-EncodedCommand`, padre `powershell.exe` | real (Fase 3) | `92057` (12) | `100001` (12) |
| `-enc`, padre `powershell.exe` | variante: `commandLine` | `92027` (4, sin detección de Base64) | `100001` (12) |
| `-EncodedCommand` lanzado por `cmd.exe /c` | variante: `commandLine`, `parentImage`, `parentCommandLine` | `92032` (3) | `100001` (12) |
| Binario renombrado `C:\Users\Public\svc.exe -e`, padre `explorer.exe` | variante: `image`, `commandLine`, `parentImage`, `parentCommandLine` | `61603` (0, sin alerta) | `100001` (12) |
| PowerShell 7 `pwsh.exe /ec` | variante: `image`, `originalFileName`, `commandLine` | `61603` (0, sin alerta) | `100001` (12) |
| Guion tipográfico `–enc` (U+2013) | variante: `commandLine` | `92027` (4) | `100001` (12) |
| LSASS `0x1410` (máscara clásica de Mimikatz) | real (Fase 3) | `61612` (0, sin alerta) | `100002` (14) |
| LSASS `0x1010` | real (Fase 3) | `92900` (12) | `100002` (14) |
| `svchost.exe` → LSASS `0x101000` (sin lectura de memoria) | real (archivo, sanitizado) | `92900` (12, falso positivo) | Sin alerta de `100002`; `92900` sigue disparando (se calibra en la Fase 5) |
| Valor en `Run` escrito por `reg.exe` | real (Fase 3) | `92302` (6) | `100003` (10) |
| El mismo valor escrito por `powershell.exe` | variante: `image` | `92300` (0, sin alerta) | `100003` (10) |
| `schtasks /create` con acción en `AppData\Local\Temp` | real (Fase 3) | `61603` (0, sin alerta) | `100004` (10) |
| Security 4698 de esa tarea | real (Fase 3) | `60228` (4, `T1053` genérico) | `100014` (10, `T1053.005`) |
| 16 fallos SSH con usuarios inexistentes en 22 s | real (Fase 3) | `5712` (10, `T1110`) en el 8.º evento | `100005` (10, `T1110.001`) en el 6.º evento |

Causa de las brechas de `T1059.001`: la regla nativa `92057` exige un proceso padre `powershell.exe`, que la línea de comandos contenga `powershell.exe` y una de estas abreviaturas: `encodedcommand|e|ea|ec|encodeda|encode|en|enco`. La lista no incluye `-enc`, la más común. En `T1003.001`, `92900` usa `(0x1010|0x40)` sin anclas: no reconoce `0x1410` y coincide por prefijo con `0x101000`; además excluye cualquier origen bajo `C:\Program Files`.

---

## 5. Validación formal con `/var/ossec/bin/wazuh-logtest`

### 5.1 Procedimiento

Cada línea de entrada es el campo `full_log` de un evento; los eventos de un mismo archivo o caso se procesan en una sola sesión (necesario para la correlación SSH). Ejemplo reproducible desde la raíz del repositorio:

```bash
# Caso malicioso T1003.001 (2 eventos)
docker cp detections/test-cases/t1003_001_lsass_access.json soc-wazuh-manager:/tmp/t1003_001_lsass_access.json
docker exec soc-wazuh-manager bash -c "/var/ossec/framework/python/bin/python3 -c \"import json; [print(e['full_log']) for e in json.load(open('/tmp/t1003_001_lsass_access.json'))]\" | /var/ossec/bin/wazuh-logtest"

# Caso benigno de contraste (por id de caso)
docker cp detections/test-cases/phase4_benign_contrast_cases.json soc-wazuh-manager:/tmp/phase4_benign_contrast_cases.json
docker exec soc-wazuh-manager bash -c "/var/ossec/framework/python/bin/python3 -c \"import json; c = {x['id']: x for x in json.load(open('/tmp/phase4_benign_contrast_cases.json'))['casos']}; [print(e['full_log']) for e in c['BENIGN-T1003.001']['eventos']]\" | /var/ossec/bin/wazuh-logtest"
```

La validación completa se ejecutó tras el reinicio del Manager (sección 6), con el archivo de reglas cargado desde el montaje persistente.

### 5.2 Resultados: casos maliciosos de la Fase 3 (29 eventos)

| Archivo | Evento (índice desde 0) | Regla esperada | `wazuh-logtest` (puentes JSON) | Ruta EventChannel emulada |
| :--- | :---: | :---: | :---: | :---: |
| `t1059_001_powershell_encoded.json` | 0 — Sysmon EID 1, `-EncodedCommand` | `100001` | **`100001`** (12, alerta) | **`100001`** (12) |
| | 1 — Security 4688 | — | sin regla | `67027` (3) |
| | 2 — Sysmon EID 1, `whoami.exe` | — | `100010` (0) | `61603` (0) |
| `t1003_001_lsass_access.json` | 0 — `0x1410` | `100002` | **`100002`** (14, alerta) | **`100002`** (14) |
| | 1 — `0x1010` | `100002` | **`100002`** (14, alerta) | **`100002`** (14) |
| `t1547_001_registry_run_key.json` | 0 — Security 4688 | — | sin regla | `67027` (3) |
| | 1 — Sysmon EID 1, `reg.exe add` | — | `100010` (0) | `92041` (10) |
| | 2 — Sysmon EID 13, `SetValue` en `Run` | `100003` | **`100003`** (10, alerta) | **`100003`** (10) |
| `t1053_005_scheduled_task.json` | 0 — Sysmon EID 11 | — | sin regla | `92213` (15) |
| | 1 — Sysmon EID 1, `schtasks /create` | `100004` | **`100004`** (10, alerta) | **`100004`** (10) |
| | 2 — Sysmon EID 11 | — | sin regla | `61613` (0) |
| | 3 — Security 4688 | — | sin regla | `67027` (3) |
| | 4 — Security 4698 | `100014` | **`100014`** (10, alerta) | **`100014`** (10) |
| `t1110_001_ssh_bruteforce.json` | 0–4, 6–10, 12–15 | — | `5710` (5) | `5710` (5) |
| | 5 y 11 | `100005` | **`100005`** (10, alerta, `frequency: 6`) | **`100005`** (10) |

"Sin regla": no existe puente para ese canal o evento (Security 4688, Sysmon EID 11) y la regla `60000` no se activa con el decodificador `json`; el comportamiento en vivo de esos eventos no cambia (columna emulada).

### 5.3 Resultados: casos benignos de contraste (`phase4_benign_contrast_cases.json`)

| Caso | Origen | Regla bajo prueba | `wazuh-logtest` (puentes JSON) | Ruta EventChannel emulada |
| :--- | :--- | :---: | :---: | :---: |
| `BENIGN-T1059.001` — `CompatTelRunner.exe` lanza `powershell.exe -ExecutionPolicy Restricted -Command` | real | `100001` | `100010` (0, sin alerta) | `61603` (0) |
| `BENIGN-T1003.001` — `svchost.exe` → `lsass.exe` con `0x101000` | real | `100002` | `100011` (0, sin alerta) | `92900` (12, falso positivo nativo previo) |
| `BENIGN-T1547.001` — `Taskmgr.exe` escribe en `Explorer\StartupApproved\Run` | construido | `100003` | `100012` (0, sin alerta) | `61615` (0) |
| `BENIGN-T1053.005` — `schtasks /create` con acción en `Program Files (x86)\Microsoft\EdgeUpdate` | construido | `100004` | `100010` (0, sin alerta) | `61603` (0) |
| `BENIGN-T1053.005-4698` — tarea del sistema `PushToInstall\LoginCheck` (`sc.exe`) | real | `100014` | `100013` (0, sin alerta) | `60228` (4) |
| `BENIGN-T1110.001` — 2 fallos aislados de `soc_audit_target` + cierres de conexión (5 líneas) | real | `100005`, `100015` | `5760`, `5722`, `5503`, `5760`, `5722` | Igual |

Ninguno de los 10 eventos benignos dispara una regla de detección local. El único nivel alto en la columna emulada es `92900`, la regla nativa que ya alertaba en vivo sobre ese evento; la Fase 4 no lo añade ni lo corrige.

### 5.4 Salidas reales de `wazuh-logtest`: positivo frente a benigno

Fragmentos literales de la salida del CLI (`Starting wazuh-logtest v4.9.2`); `[...]` marca líneas omitidas de la fase de decodificación o de etiquetas de cumplimiento.

#### `100001` — `T1059.001`

Positivo (`t1059_001_powershell_encoded.json`, evento 0):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	win.eventdata.commandLine: '\"C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABBAEIALQBBAFQATwBNAEkAQwAtAFQAMQAwADUAOQAuADAAMAAxACIAOwAgAHcAaABvAGEAbQBpAC4AZQB4AGUA'
	[...]
	win.eventdata.originalFileName: 'PowerShell.EXE'
	[...]
	win.eventdata.parentImage: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100001'
	level: '12'
	description: 'SOC Lab T1059.001: PowerShell ejecutado con comando codificado en Base64 (EncodedCommand o abreviatura), proceso padre C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'True'
	mitre.id: '['T1059.001']'
	mitre.tactic: '['Execution']'
	mitre.technique: '['PowerShell']'
**Alert to be generated.
```

Benigno (`BENIGN-T1059.001`):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	win.eventdata.commandLine: 'powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';'
	[...]
	win.eventdata.originalFileName: 'PowerShell.EXE'
	[...]
	win.eventdata.parentImage: 'C:\\Windows\\System32\\CompatTelRunner.exe'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100010'
	level: '0'
	description: 'SOC Lab puente wazuh-logtest: Sysmon EID 1 (creación de proceso) decodificado como JSON.'
	groups: '['local', 'soc_lab', 'soc_lab_bridge']'
	firedtimes: '1'
	mail: 'False'
```

#### `100002` — `T1003.001`

Positivos (`t1003_001_lsass_access.json`, eventos 0 y 1):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	[...]
	win.eventdata.grantedAccess: '0x1410'
	[...]
	win.eventdata.sourceImage: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
	[...]
	win.eventdata.targetImage: 'C:\\WINDOWS\\system32\\lsass.exe'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100002'
	level: '14'
	description: 'SOC Lab T1003.001: acceso a la memoria de LSASS con GrantedAccess 0x1410 desde C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'True'
	mitre.id: '['T1003.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['LSASS Memory']'
**Alert to be generated.

**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	[...]
	win.eventdata.grantedAccess: '0x1010'
	[...]
	win.eventdata.sourceImage: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
	[...]
	win.eventdata.targetImage: 'C:\\WINDOWS\\system32\\lsass.exe'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100002'
	level: '14'
	description: 'SOC Lab T1003.001: acceso a la memoria de LSASS con GrantedAccess 0x1010 desde C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '2'
	mail: 'True'
	mitre.id: '['T1003.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['LSASS Memory']'
**Alert to be generated.
```

Benigno (`BENIGN-T1003.001`):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	[...]
	win.eventdata.grantedAccess: '0x101000'
	[...]
	win.eventdata.sourceImage: 'C:\\WINDOWS\\system32\\svchost.exe'
	[...]
	win.eventdata.targetImage: 'C:\\WINDOWS\\system32\\lsass.exe'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100011'
	level: '0'
	description: 'SOC Lab puente wazuh-logtest: Sysmon EID 10 (acceso a proceso) decodificado como JSON.'
	groups: '['local', 'soc_lab', 'soc_lab_bridge']'
	firedtimes: '1'
	mail: 'False'
```

#### `100003` — `T1547.001`

Positivo (`t1547_001_registry_run_key.json`, evento 2):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	win.eventdata.details: 'C:\\Users\\Public\\soc_atomic_startup.cmd'
	win.eventdata.eventType: 'SetValue'
	win.eventdata.image: 'C:\\WINDOWS\\system32\\reg.exe'
	[...]
	win.eventdata.targetObject: 'HKU\\S-1-5-21-3623811015-3361044348-30300820-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SOCLabAtomicUpdater'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100003'
	level: '10'
	description: 'SOC Lab T1547.001: persistencia en clave de autoarranque HKU\\S-1-5-21-3623811015-3361044348-30300820-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SOCLabAtomicUpdater con valor C:\\Users\\Public\\soc_atomic_startup.cmd, escrita por C:\\WINDOWS\\system32\\reg.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'False'
	mitre.id: '['T1547.001']'
	mitre.tactic: '['Persistence', 'Privilege Escalation']'
	mitre.technique: '['Registry Run Keys / Startup Folder']'
**Alert to be generated.
```

Benigno (`BENIGN-T1547.001`):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	win.eventdata.details: 'Binary Data'
	win.eventdata.eventType: 'SetValue'
	win.eventdata.image: 'C:\\Windows\\system32\\Taskmgr.exe'
	[...]
	win.eventdata.targetObject: 'HKU\\S-1-5-21-3623811015-3361044348-30300820-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run\\OneDrive'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100012'
	level: '0'
	description: 'SOC Lab puente wazuh-logtest: Sysmon EID 13 (valor de registro) decodificado como JSON.'
	groups: '['local', 'soc_lab', 'soc_lab_bridge']'
	firedtimes: '1'
	mail: 'False'
```

#### `100004` y `100014` — `T1053.005`

Positivos (`t1053_005_scheduled_task.json`, eventos 1 y 4):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	win.eventdata.commandLine: '\"C:\\WINDOWS\\system32\\schtasks.exe\" /create /tn SOCLab_Atomic_T1053_005 /tr \"C:\\Users\\corp_user\\AppData\\Local\\Temp\\soc_atomic_t1053.cmd\" /sc DAILY /st 23:59 /f'
	[...]
	win.eventdata.originalFileName: 'schtasks.exe'
	[...]
	win.system.eventID: '1'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100004'
	level: '10'
	description: 'SOC Lab T1053.005: schtasks crea una tarea que ejecuta un intérprete o un archivo en ruta escribible por el usuario: \"C:\\WINDOWS\\system32\\schtasks.exe\" /create /tn SOCLab_Atomic_T1053_005 /tr \"C:\\Users\\corp_user\\AppData\\Local\\Temp\\soc_atomic_t1053.cmd\" /sc DAILY /st 23:59 /f'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'False'
	mitre.id: '['T1053.005']'
	mitre.tactic: '['Execution', 'Persistence', 'Privilege Escalation']'
	mitre.technique: '['Scheduled Task']'
**Alert to be generated.

**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	[...]
	win.eventdata.taskName: '\\SOCLab_Atomic_T1053_005'
	[...]
	win.system.eventID: '4698'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100014'
	level: '10'
	description: 'SOC Lab T1053.005: tarea programada \\SOCLab_Atomic_T1053_005 registrada con acción en intérprete o ruta escribible por el usuario (Security 4698).'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'False'
	mitre.id: '['T1053.005']'
	mitre.tactic: '['Execution', 'Persistence', 'Privilege Escalation']'
	mitre.technique: '['Scheduled Task']'
**Alert to be generated.
```

Benignos (`BENIGN-T1053.005` y `BENIGN-T1053.005-4698`):

```text
**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	win.eventdata.commandLine: '\"C:\\WINDOWS\\system32\\schtasks.exe\" /create /tn \"CorpEdgeUpdateCheck\" /tr \"\\\"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\\\" /ua /installsource scheduler\" /sc DAILY /st 09:00 /ru SYSTEM /f'
	[...]
	win.eventdata.originalFileName: 'schtasks.exe'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100010'
	level: '0'
	description: 'SOC Lab puente wazuh-logtest: Sysmon EID 1 (creación de proceso) decodificado como JSON.'
	groups: '['local', 'soc_lab', 'soc_lab_bridge']'
	firedtimes: '1'
	mail: 'False'

**Phase 1: Completed pre-decoding.
**Phase 2: Completed decoding.
	name: 'json'
	[...]
	win.eventdata.subjectUserSid: 'S-1-5-18'
	[...]
	win.eventdata.taskName: '\\Microsoft\\Windows\\PushToInstall\\LoginCheck'
	[...]
	win.system.eventID: '4698'
	[...]
**Phase 3: Completed filtering (rules).
	id: '100013'
	level: '0'
	description: 'SOC Lab puente wazuh-logtest: Security 4698 (tarea programada creada) decodificado como JSON.'
	groups: '['local', 'soc_lab', 'soc_lab_bridge']'
	firedtimes: '1'
	mail: 'False'
```

#### `100005` — `T1110.001`

Positivo (`t1110_001_ssh_bruteforce.json`, eventos [4] y [5] de la misma sesión: el 5.º fallo aún es `5710`; el 6.º alcanza el umbral):

```text
**Phase 1: Completed pre-decoding.
	full event: '2026-11-30T19:16:43.629683+00:00 soc-linux-endpoint sshd[1759]: Invalid user deploy_operator from 172.19.0.6 port 46180'
	[...]
**Phase 2: Completed decoding.
	name: 'sshd'
	[...]
	srcip: '172.19.0.6'
	[...]
	srcuser: 'deploy_operator'
**Phase 3: Completed filtering (rules).
	id: '5710'
	level: '5'
	description: 'sshd: Attempt to login using a non-existent user'
	groups: '['syslog', 'sshd', 'authentication_failed', 'invalid_login']'
	firedtimes: '5'
	[...]
	mail: 'False'
	mitre.id: '['T1110.001', 'T1021.004']'
	mitre.tactic: '['Credential Access', 'Lateral Movement']'
	mitre.technique: '['Password Guessing', 'SSH']'
	[...]
**Alert to be generated.

**Phase 1: Completed pre-decoding.
	full event: '2026-11-30T19:16:45.476656+00:00 soc-linux-endpoint sshd[1759]: Failed password for invalid user deploy_operator from 172.19.0.6 port 46180 ssh2'
	[...]
**Phase 2: Completed decoding.
	name: 'sshd'
	[...]
	srcip: '172.19.0.6'
	srcuser: 'deploy_operator'
**Phase 3: Completed filtering (rules).
	id: '100005'
	level: '10'
	description: 'SOC Lab T1110.001: fuerza bruta SSH desde 172.19.0.6 con usuarios inexistentes, 6 fallos de autenticación en 60 segundos.'
	groups: '['local', 'soc_lab', 'soc_lab_detection', 'authentication_failures']'
	firedtimes: '1'
	frequency: '6'
	mail: 'False'
	mitre.id: '['T1110.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['Password Guessing']'
**Alert to be generated.
```

Benigno (`BENIGN-T1110.001`, eventos [2] y [3] de la misma sesión: fallo PAM y segundo fallo de contraseña; la sesión termina sin correlación):

```text
**Phase 1: Completed pre-decoding.
	full event: '2026-11-27T02:22:34.393119+00:00 soc-linux-endpoint sshd[1315]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=soc_audit_target'
	[...]
**Phase 2: Completed decoding.
	name: 'pam'
	dstuser: 'soc_audit_target'
	[...]
	srcip: '127.0.0.1'
	[...]
**Phase 3: Completed filtering (rules).
	id: '5503'
	level: '5'
	description: 'PAM: User login failed.'
	groups: '['pam', 'syslog', 'authentication_failed']'
	firedtimes: '1'
	[...]
	mail: 'False'
	mitre.id: '['T1110.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['Password Guessing']'
	[...]
**Alert to be generated.

**Phase 1: Completed pre-decoding.
	full event: '2026-11-27T02:22:36.417008+00:00 soc-linux-endpoint sshd[1315]: Failed password for soc_audit_target from 127.0.0.1 port 42154 ssh2'
	[...]
**Phase 2: Completed decoding.
	name: 'sshd'
	[...]
	dstuser: 'soc_audit_target'
	srcip: '127.0.0.1'
	[...]
**Phase 3: Completed filtering (rules).
	id: '5760'
	level: '5'
	description: 'sshd: authentication failed.'
	groups: '['syslog', 'sshd', 'authentication_failed']'
	firedtimes: '2'
	[...]
	mail: 'False'
	mitre.id: '['T1110.001', 'T1021.004']'
	mitre.tactic: '['Credential Access', 'Lateral Movement']'
	mitre.technique: '['Password Guessing', 'SSH']'
	[...]
**Alert to be generated.
```

---

## 6. Recarga persistente en `soc-wazuh-manager`

`detections/wazuh-rules/` se monta en `/wazuh-config-mount/etc/rules` (solo lectura) y el script de arranque `0-wazuh-init` copia su contenido a `/var/ossec/etc/rules/` al iniciar el contenedor.

```text
# docker restart soc-wazuh-manager (2026-12-01T16:45:13Z) y espera del estado de salud
healthy tras ~30 s
soc-wazuh-manager	Up 26 seconds (healthy)

# sha256sum del archivo en el repositorio, en el montaje y en la copia activa
5227e9af5b5e5a991d843463fb517a1182a2e66925aaf99860c04e53e4e9d808 *detections/wazuh-rules/local_rules.xml
5227e9af5b5e5a991d843463fb517a1182a2e66925aaf99860c04e53e4e9d808  /wazuh-config-mount/etc/rules/local_rules.xml
5227e9af5b5e5a991d843463fb517a1182a2e66925aaf99860c04e53e4e9d808  /var/ossec/etc/rules/local_rules.xml

# /var/ossec/bin/wazuh-analysisd -t; echo "rc=$?"
rc=0

# Líneas de wazuh-analysisd en /var/ossec/logs/ossec.log tras el reinicio
2026/12/01 16:45:26 wazuh-analysisd: INFO: Total rules enabled: '7032'
2026/12/01 16:45:26 wazuh-analysisd: INFO: Started (pid: 542).
2026/12/01 16:45:26 wazuh-analysisd: INFO: (7200): Logtest started
2026/12/01 16:45:26 wazuh-analysisd: INFO: EPS limit disabled

# Alerta de la regla centinela en /var/ossec/logs/alerts/alerts.json
{"timestamp":"2026-12-01T16:45:38.747+0000","rule":{"level":3,"description":"SOC Lab: Wazuh Manager iniciado con ruleset personalizado Detection-as-Code activo.","id":"100099","firedtimes":1,"mail":false,"groups":["local","soc_lab"]}, [...]
```

* La imagen no incluye `diff`; la comparación byte a byte se hizo con `sha256sum` y con `filecmp` de Python (idénticos, 0 líneas de diferencia).
* No hay líneas `WARNING`, `ERROR` ni `CRITICAL` de `wazuh-analysisd` tras el reinicio.
* `Total rules enabled` pasó de `7006` (arranque del 2026-11-30 23:27:01) a `7032`. Wazuh cuenta nodos del árbol, no reglas: las 12 reglas nuevas suman 26 nodos porque una regla se inserta una vez por cada aparición de cada padre. Las hijas nativas por `if_group` (`92057`, `92071`, `92900`, `92300`) existen también bajo las reglas Sysmon heredadas `184665`, `185008` y `185011` de `0330-sysmon_rules.xml`, y `5760` cuelga de `5700` y de `5716`.

---

## 7. Validación de sintaxis equivalente al CI y de las reglas Sigma

Comprobaciones del workflow `ci-validation.yml` (mismo bucle `yaml.safe_load_all` y misma envoltura `<wazuh_root>`; el XML se validó con `expat` y `ElementTree` porque `xmllint` no está instalado en la estación), más las comprobaciones propias de la fase:

```text
[OK] Codificación revisada en 8 archivos (UTF-8 sin BOM, LF)
[OK] YAML valid: detections\sigma\t1003_001_lsass_memory_access.yml (1 documento/s)
[OK] YAML valid: detections\sigma\t1053_005_scheduled_task_suspicious.yml (2 documento/s)
[OK] YAML valid: detections\sigma\t1059_001_powershell_encoded.yml (1 documento/s)
[OK] YAML valid: detections\sigma\t1110_001_ssh_brute_force.yml (2 documento/s)
[OK] YAML valid: detections\sigma\t1547_001_registry_run_keys_persistence.yml (1 documento/s)
[OK] 5 archivos Sigma, 7 reglas, ids UUID v4 únicos: True
[OK] XML valid (expat + ElementTree): detections\wazuh-rules\local_rules.xml; reglas: ['100001', '100002', '100003', '100004', '100005', '100010', '100011', '100012', '100013', '100014', '100015', '100016', '100099']
[OK] Mapeo MITRE de las reglas principales y centinela 100099 presentes
[OK] JSON valid: detections\test-cases\phase2_sysmon_eid1_sample.json
[OK] JSON valid: detections\test-cases\phase4_benign_contrast_cases.json
[OK] JSON valid: detections\test-cases\t1003_001_lsass_access.json
[OK] JSON valid: detections\test-cases\t1053_005_scheduled_task.json
[OK] JSON valid: detections\test-cases\t1059_001_powershell_encoded.json
[OK] JSON valid: detections\test-cases\t1110_001_ssh_bruteforce.json
[OK] JSON valid: detections\test-cases\t1547_001_registry_run_key.json
RESULTADO: OK
```

Validación de especificación Sigma con `sigma check` (sigma-cli 4.1.0, pySigma 2.2.0):

```text
Parsing Sigma rules
Checking Sigma rules
=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
```

La primera ejecución avisó de `InvalidATTACKTagIssue` por la etiqueta secundaria `attack.defense-evasion` en la regla de PowerShell, que el catálogo ATT&CK de pySigma 2.2.0 ya no reconoce; se dejaron solo `attack.execution` y `attack.t1059.001`.

---

## 8. Retro-búsqueda preliminar sobre la telemetría archivada

Se reprodujeron los 12 344 eventos Windows de `/var/ossec/logs/archives/` (del 2026-11-27T01:58:23Z al 2026-12-01T00:00:02Z) a través del motor de `wazuh-logtest` de `soc-wazuh-manager` (el mismo socket que usa el CLI, con el archivo de reglas final cargado) para medir cuántos habrían terminado en las reglas sin estado de la Fase 4. **No es la línea base de la Fase 5**: es una ventana corta que incluye la instalación y la emulación, sin clasificación formal TP/FP/TN/FN.

| Regla | Coincidencias | Detalle |
| :---: | :---: | :--- |
| `100001` | 1 | El ataque de la Fase 3 (`-EncodedCommand`). |
| `100002` | 8 | 2 del ataque de la Fase 3 (`0x1410` y `0x1010`) y 6 accesos legítimos: `C:\Program Files (x86)\ossec-agent\wazuh-agent.exe` (2 × `0x1410`, 2 × `0x1fffff`), `C:\Program Files\Windows Defender\MsMpEng.exe` (1 × `0x1010`) y `C:\WINDOWS\system32\taskhostw.exe` (1 × `0x1410`). |
| `100003` | 1 | El ataque de la Fase 3 (es el único `SetValue` archivado). |
| `100004` | 1 | El ataque de la Fase 3 (`schtasks /create` → `AppData\Local\Temp`). |
| `100014` | 1 | El ataque de la Fase 3 (4698 de `SOCLab_Atomic_T1053_005`). |

En la misma ventana, la regla nativa `92900` alertó 3 veces: 1 ataque (`0x1010`) y 2 accesos legítimos de `svchost.exe` con `0x101000`; no vio el ataque con `0x1410`. `100002` detecta los 2 ataques y no alerta sobre `0x101000`, pero marca 6 accesos legítimos porque en la Fase 4 no excluye rutas. Esos 6 eventos son los primeros candidatos a excepción quirúrgica (ruta completa + proceso + máscara) en la Fase 5.

---

## 9. Riesgos residuales y alcance de validación

* **Alcance de verificación en vivo y no regresión (Fase 5):** la ruta EventChannel quedó verificada por emulación directa sobre el motor `wazuh-analysisd` 4.9.2 (`13/13` resultados nativos reproducidos), manteniendo el endpoint Windows apagado en su snapshot limpio `Base_Limpia_Pre_Fase3`. La re-ejecución interactiva sobre la VM y la captura en el Dashboard se integran en la prueba de no regresión de la Fase 5.
* **Falsos positivos conocidos de `100002`:** `wazuh-agent.exe`, `MsMpEng.exe` y `taskhostw.exe` (sección 8). Se calibrarán en la Fase 5 sin desactivar la regla.
* **Falso positivo nativo de `92900`** sobre `svchost.exe` con `0x101000`: sigue activo; la Fase 5 puede corregirlo con una regla hija de nivel 0 acotada a esa máscara y a esa ruta.
* **`100005` / `100015`:** cuentan líneas de log, no intentos; un ataque que alterne usuarios válidos e inexistentes reparte el conteo entre ambas reglas. El umbral de 6 en 60 s se revisará con la línea base.
* **`100001`** depende de `OriginalFileName` (Sysmon 10 o superior); la telemetría sin ese campo o solo con Security 4688 no está cubierta.
* **`100003`** depende en vivo del agrupador nativo `92300` y del local `100016`; si una actualización de Wazuh cambia `92300`, hay que repetir la emulación de la sección 3.3.
* **Casos construidos:** `BENIGN-T1547.001` y `BENIGN-T1053.005` no son capturas (no había equivalentes reales en la telemetría del laboratorio) y así figuran en el campo `origen`; con la configuración Sysmon actual, la ruta `StartupApproved\Run` ni siquiera se registra.
