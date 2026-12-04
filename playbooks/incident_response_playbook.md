# Playbook de Respuesta a Incidentes — Analista SOC L1

**Autor:** Isaac Sánchez Samaniego  
**Proyecto:** `soc-detection-lab-wazuh` (`Wazuh v4.9.2`)  
**Marco:** NIST SP 800-61 — ciclo de vida de respuesta a incidentes: Preparación; Detección y Análisis; Contención, Erradicación y Recuperación; Actividad Post-Incidente.  
**Estado:** versión calibrada en la Fase 5, alineada con las excepciones quirúrgicas `100017`–`100021` de `detections/wazuh-rules/local_rules.xml` y `tuning/TUNING_LOG.md`.

---

## 0. Cómo usar este playbook

1. Abre la alerta en el Dashboard de Wazuh (*Threat Hunting* o *Discover*) y localiza su `rule.id`.
2. Ve a la sección del escenario según la tabla siguiente y sigue el triaje en orden.
3. Registra en el ticket cada comprobación con su resultado (campo, valor y conclusión) y la hora UTC.

| `rule.id` | Técnica MITRE ATT&CK | Escenario | Prioridad inicial | Sección |
| :---: | :--- | :--- | :---: | :---: |
| `100002` | `T1003.001` LSASS Memory | Acceso a la memoria de LSASS | P1 — crítica | 3.1 |
| `100001` | `T1059.001` PowerShell | PowerShell con comando codificado en Base64 | P2 — alta | 3.2 |
| `100003` | `T1547.001` Registry Run Keys | Persistencia en claves de autoarranque | P3 — media | 3.3 |
| `100004`, `100014` | `T1053.005` Scheduled Task | Tarea programada con acción sospechosa | P3 — media | 3.4 |
| `100005`, `100015` | `T1110.001` Password Guessing | Fuerza bruta SSH | P3 — media (P1 si hubo acceso correcto) | 3.5 |

La prioridad sube un nivel si el usuario afectado es administrador o si en el mismo endpoint hay otra alerta de esta tabla en las 24 horas anteriores.

**Objetivos de tiempo del laboratorio** (son objetivos de servicio, no métricas medidas): triaje inicial en 15 minutos para P1, 30 minutos para P2 y 4 horas para P3. Los tiempos reales de cada incidente se anotan en el ticket.

---

## 1. Preparación (común a todos los escenarios)

**Telemetría que debe estar activa** (si falta, el análisis queda incompleto y debe anotarse en el ticket):

| Fuente | Eventos | Uso en el análisis |
| :--- | :--- | :--- |
| Sysmon (`Microsoft-Windows-Sysmon/Operational`) | 1 creación de proceso, 3 conexión de red, 10 acceso a proceso, 11 creación de archivo, 13 valor de registro, 22 consulta DNS | Árbol de procesos, acceso a LSASS, persistencia, artefactos y comunicaciones |
| Windows Security | 4688 creación de proceso, 4698 tarea programada creada | Contraste independiente de Sysmon |
| `Microsoft-Windows-PowerShell/Operational` | 4104 bloque de script | Script de PowerShell ya decodificado (canal declarado en el agente; hasta el 3 de diciembre no se ha archivado ningún evento suyo, recogida pendiente de revisión, ver 3.2) |
| Linux `/var/log/auth.log` | Fallos y aciertos de `sshd` y PAM | Fuerza bruta y accesos correctos posteriores |

**Accesos y herramientas:**

* Dashboard de Wazuh con permiso de lectura para L1; las acciones de contención las autoriza y ejecuta L2/IR.
* Búsquedas guardadas en *Discover* para cada `rule.id` de la tabla (anexo A).
* Estación de análisis separada del endpoint afectado para decodificar contenido (Base64, XML de tareas) sin ejecutarlo.
* Lista de excepciones vigentes y falsos positivos conocidos: `tuning/TUNING_LOG.md`.
* En el laboratorio: snapshot limpio de la VM Windows y acceso a la consola de VMware para aislarla.

**Reglas de conducta:**

* No ejecutes nunca el contenido sospechoso (scripts, Base64 decodificado, binarios).
* No inicies sesión en un endpoint sospechoso con cuentas privilegiadas: sus credenciales quedarían en la memoria de LSASS de ese equipo.
* Preserva la evidencia antes de contener: exporta el JSON de la alerta (*Inspect* → JSON) y anota el `id` de la alerta.
* Escala ante la duda. Un falso positivo bien documentado cuesta poco; un incidente sin escalar, mucho.

---

## 2. Detección y análisis (común)

1. **Contexto de la alerta:** `agent.name`, `rule.id`, `rule.level`, `rule.mitre.id`, `timestamp` y la descripción completa.
2. **Ventana de investigación:** del mismo `agent.name`, desde 15 minutos antes hasta 15 minutos después de la alerta.
3. **Árbol de procesos (Windows):** con `data.win.eventdata.processGuid` o `sourceProcessGUID`, busca el Sysmon EID 1 del proceso (línea de comandos, padre, usuario, hashes) y sus hijos (`parentProcessGuid` igual al GUID del proceso).
4. **Actividad asociada:** conexiones (EID 3), consultas DNS (EID 22) y archivos creados (EID 11) por el mismo proceso.
5. **Clasificación**, que se anota en el ticket:

| Resultado | Criterio | Acción |
| :--- | :--- | :--- |
| Verdadero positivo | Comportamiento malicioso confirmado o probable | Escalar a L2/IR con la evidencia reunida |
| Falso positivo conocido | Coincide exactamente (ruta completa + proceso + máscara o argumento) con una excepción documentada en `tuning/TUNING_LOG.md` | Cerrar y citar la excepción |
| Falso positivo nuevo | Actividad legítima verificada que no tiene excepción | Cerrar y proponer la excepción a Detection Engineering con la evidencia |
| Indeterminado | No se puede descartar en el tiempo objetivo | Escalar como verdadero positivo hasta que se demuestre lo contrario |

---

## 3. Escenarios

### 3.1 Acceso a la memoria de LSASS — `100002` (`T1003.001`, nivel 14)

**Qué significa:** un proceso abrió `lsass.exe` con permisos de lectura de memoria (`PROCESS_VM_READ`, `0x10`) o de duplicación de manejadores (`PROCESS_DUP_HANDLE`, `0x40`). Es el paso previo a volcar credenciales (hashes NTLM, tickets Kerberos, contraseñas en claro si WDigest está activo).

**Campos que revisar:**

| Campo | Qué buscar |
| :--- | :--- |
| `data.win.eventdata.sourceImage` | Ruta completa del proceso origen. Sospechosa si está en carpetas escribibles por el usuario (`Users\Public`, `AppData`, `Temp`, `Downloads`) o si el nombre imita un binario del sistema fuera de `System32` |
| `data.win.eventdata.grantedAccess` | Máscara pedida (anexo B). `0x1010`, `0x1410`, `0x143a` y `0x1fffff` desde un proceso no esperado son típicas de herramientas de volcado |
| `data.win.eventdata.callTrace` | Entradas `UNKNOWN(...)`: código en memoria no respaldado por un módulo en disco (inyección o carga reflectiva). Referencias a `dbghelp.dll` o `dbgcore.dll` indican `MiniDumpWriteDump` |
| `data.win.eventdata.sourceUser` | Usuario que ejecuta el proceso origen |
| `data.win.eventdata.sourceProcessGUID` | Pivote al Sysmon EID 1 del origen: línea de comandos, padre y hashes |

**Excepciones quirúrgicas ya aplicadas en el motor (`level="0"`, no generan alerta; el evento queda en `archives.json`).** Cada una exige a la vez: ruta completa anclada del proceso origen, cuenta `NT AUTHORITY\SYSTEM`, destino `C:\Windows\System32\lsass.exe`, máscara `GrantedAccess` exacta y una pila `callTrace` formada solo por módulos de Windows o del propio producto (sin `UNKNOWN(...)` ni módulos en disco ajenos):

* **`100018` (hija de `100002`):** `C:\Program Files (x86)\ossec-agent\wazuh-agent.exe` con `0x1410` o `0x1fffff` y al menos un marco del propio agente (`wazuh-agent.exe`, `syscollector.dll` o `sysinfo.dll`).
* **`100019` (hija de `100002`):** `C:\Program Files\Windows Defender\MsMpEng.exe` con `0x1010` y `mpengine.dll` del almacén de definiciones de Defender en la pila.
* **`100020` (hija de `100002`):** `C:\Windows\System32\taskhostw.exe` con `0x1410` y `DeviceDirectoryClient.dll` y `dxdiagn.dll` de `System32` en la pila.
* **`100021` (hija de la nativa `92900`):** `C:\Windows\System32\svchost.exe` con `0x101000` (`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`, sin permisos de lectura de memoria) y pila íntegra de Windows.

> **Advertencia crítica para L1:** como `100018`–`100021` ya silencian en origen las combinaciones legítimas anteriores, **si `100002` o `92900` llega a disparar mostrando `wazuh-agent.exe`, `MsMpEng.exe`, `taskhostw.exe` o `svchost.exe`, significa que al menos una condición anclada falló** (ruta suplantada, cuenta distinta de SYSTEM, máscara de lectura como `svchost.exe` con `0x1010`, módulo de volcado como `comsvcs.dll` en lugar de `dxdiagn.dll`, un módulo ajeno en disco o código inyectado `UNKNOWN(...)` en `callTrace`). Nunca descartes la alerta solo por el nombre del ejecutable.

**Triaje L1 (en orden):**

1. Verifica ruta completa (`sourceImage`), destino (`targetImage`), máscara (`grantedAccess`) y pila (`callTrace`) frente a `tuning/TUNING_LOG.md`. Si alguno de los procesos cubiertos por `100018`–`100021` generó alerta, identifica qué condición rompió la excepción antes de continuar.
2. ¿El proceso origen está en una ruta escribible por el usuario o su nombre no corresponde a su ruta? → **escalar ya**.
3. ¿`callTrace` contiene `UNKNOWN(...)`? → **escalar ya**.
4. ¿Hay un Sysmon EID 11 con extensión `.dmp` (o un archivo de gran tamaño recién creado) del mismo proceso? → **escalar ya**: posible volcado escrito en disco.
5. ¿La línea de comandos del origen (EID 1) contiene `sekurlsa`, `MiniDump`, `comsvcs.dll`, `procdump` con `-ma` o `lsass`? → **escalar ya**.
6. Si nada de lo anterior aplica y el origen es un binario del sistema o de seguridad conocido, documenta firma y ruta y clasifícalo como falso positivo nuevo.

**Escalado a L2/IR:** cualquier respuesta afirmativa en los pasos 2 a 5, o no poder descartar en 15 minutos.

**Contención (L2/IR, con autorización):**

* Aislar el endpoint: en el laboratorio, desconectar el adaptador de red de la VM en VMware; en producción, aislamiento desde el EDR o VLAN de cuarentena.
* Suspender o terminar el proceso origen tras preservar la evidencia (volcado de memoria del equipo si el procedimiento forense lo requiere).
* No iniciar sesión interactiva en el equipo con cuentas privilegiadas.
* Bloquear el hash del binario en las herramientas de prevención disponibles.

**Erradicación:**

* Eliminar la herramienta y cualquier volcado (`.dmp`) tras calcular su SHA-256.
* Buscar persistencia en el mismo equipo (escenarios 3.3 y 3.4) y el mismo hash en otros endpoints.

**Recuperación:**

* Tratar como comprometidas todas las credenciales con sesión en el equipo desde el acceso: restablecer contraseñas. En un dominio de Active Directory se añadiría el doble restablecimiento de `krbtgt` si se comprometió una cuenta de dominio privilegiada (no aplica al laboratorio, sin AD).
* Restaurar el equipo desde una imagen o snapshot limpio. En el laboratorio, el snapshot base tiene activa la protección LSA (`RunAsPPL`).
* Reforzar: protección LSA (`RunAsPPL`) y Credential Guard donde el hardware lo permita.

### 3.2 PowerShell con comando codificado — `100001` (`T1059.001`, nivel 12)

**Qué significa:** PowerShell recibió el código a ejecutar en Base64 (`-EncodedCommand` o una abreviatura como `-e`, `-ec`, `-enc`). Algunas herramientas legítimas lo usan, pero ocultar el código es habitual en cargadores maliciosos.

**Campos que revisar:**

| Campo | Qué buscar |
| :--- | :--- |
| `data.win.eventdata.commandLine` | Bloque Base64 y otros parámetros (`-w hidden`, `-nop`, `-ep bypass`) |
| `data.win.eventdata.originalFileName` frente a `image` | Si `OriginalFileName` es `PowerShell.EXE` o `pwsh.dll` pero `image` no es `powershell.exe` ni `pwsh.exe`: binario renombrado, muy sospechoso |
| `data.win.eventdata.parentImage` y `parentCommandLine` | Padres de riesgo: Office (`winword.exe`, `excel.exe`), navegadores, `wmiprvse.exe`, `mshta.exe`, `wscript.exe`, servicios inesperados |
| `data.win.eventdata.user` e `integrityLevel` | Quién lo ejecuta y con qué privilegios |

**Triaje L1:**

1. Copia el bloque Base64 a la estación de análisis y decodifícalo **sin ejecutarlo**. PowerShell codifica en UTF-16LE:
   * Python: `base64.b64decode(bloque).decode("utf-16-le")`
   * PowerShell (solo decodificar): `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($bloque))`
2. Busca en el contenido decodificado: `IEX` o `Invoke-Expression`, `DownloadString`, `Net.WebClient`, `Invoke-WebRequest`, otro `FromBase64String` anidado, referencias a AMSI, `Invoke-Mimikatz`, `Add-MpPreference -ExclusionPath`.
3. Revisa los hijos del proceso (EID 1 con `parentProcessGuid` igual a su `processGuid`) y su red (EID 3 y 22).
4. Comprueba si el padre y la ruta coinciden con una herramienta de administración documentada.

**Escalado:** descarga o ejecución remota, ofuscación adicional, binario renombrado, padre de riesgo, usuario sin justificación de negocio, o contenido que no se pueda interpretar.

**Contención:** aislar el endpoint, terminar el proceso y sus hijos, bloquear en proxy o firewall los dominios e IP que aparezcan en el contenido.

**Erradicación:** eliminar los archivos descargados (EID 11) y la persistencia creada (escenarios 3.3 y 3.4).

**Recuperación y mejora:** restaurar el equipo si hubo ejecución de herramientas de terceros y valorar políticas de control de aplicaciones. El registro de bloques de script de PowerShell (evento 4104 del canal `Microsoft-Windows-PowerShell/Operational`) mostraría el script ya decodificado: el snippet del agente declara ese canal, pero no se ha archivado ningún evento suyo entre el 26 de noviembre y el 3 de diciembre, así que su recogida está pendiente de revisión por infraestructura (brecha de telemetría registrada en `tuning/TUNING_LOG.md`; la regla `100001` depende de Sysmon 1, no de ese canal).

### 3.3 Persistencia en claves de autoarranque — `100003` (`T1547.001`, nivel 10)

**Qué significa:** se escribió un valor en `CurrentVersion\Run`, `RunOnce`, `RunOnceEx`, `RunServices` o `Policies\Explorer\Run`: ese programa se ejecutará en cada inicio de sesión.

**Campos que revisar:** `data.win.eventdata.targetObject` (clave y nombre del valor), `details` (programa que se ejecutará), `image` (proceso que escribió) y `user`.

**Excepción quirúrgica ya aplicada en el motor (`level="0"`, no genera alerta):**

* **`100017` (hija de `100003`):** `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` escribiendo `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_<32 hex>` con `details` exactamente `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start`. Si `100003` dispara mencionando `msedge.exe` o `MicrosoftEdgeAutoLaunch`, al menos uno de los tres campos no coincide (otro hive o clave, argumentos modificados u otro proceso escritor) y debe investigarse como posible abuso.

**Triaje L1:**

1. ¿`details` apunta a una ruta escribible por el usuario (`Users\Public`, `AppData`, `Temp`) o a un script (`.cmd`, `.bat`, `.vbs`, `.ps1`, `.js`)? → escalar.
2. ¿El proceso escritor es un instalador o actualizador firmado de un producto conocido y la ruta de `details` está en `Program Files`? → probable falso positivo; verifica la instalación en el inventario o con el usuario.
3. ¿Lo escribió `reg.exe`, `powershell.exe` o un binario desconocido sin instalación asociada? → escalar.

**Contención y erradicación (L2/IR):** exportar el valor como evidencia, eliminarlo, calcular el SHA-256 del programa referenciado y eliminarlo; revisar otras ubicaciones de autoarranque (carpeta Inicio, servicios, tareas programadas).

**Recuperación:** reinicio controlado y comprobación de que el valor no reaparece (si reaparece, hay otro mecanismo de persistencia activo).

### 3.4 Tarea programada con acción sospechosa — `100004` y `100014` (`T1053.005`, nivel 10)

**Qué significa:** `100004` indica que `schtasks.exe /create` programó un intérprete o un archivo en ruta escribible por el usuario; `100014` indica lo mismo a partir del evento 4698, que cubre también tareas creadas sin `schtasks.exe`.

**Campos que revisar:** en `100004`, `data.win.eventdata.commandLine` (`/tn` nombre, `/tr` acción, `/sc` frecuencia, `/ru` cuenta); en `100014`, `data.win.eventdata.taskName` y `taskContent` (`Command`, `Arguments`, `UserId`, `RunLevel`, desencadenadores).

**Triaje L1:**

1. ¿El nombre imita una tarea de Microsoft pero está fuera de `\Microsoft\Windows\`? → sospechoso.
2. ¿La acción ejecuta un intérprete (PowerShell, `cmd`, `mshta`, `wscript`, `rundll32`, `regsvr32`) o un archivo en `Temp`, `AppData`, `Users\Public` o `ProgramData`? → escalar.
3. ¿`RunLevel` es `HighestAvailable` o la cuenta es `SYSTEM` sin justificación? → escalar.
4. ¿Hay un cambio o despliegue documentado que explique la tarea? → probable falso positivo.

**Contención y erradicación (L2/IR):** exportar la definición (`schtasks /query /tn <nombre> /xml`), deshabilitar y eliminar la tarea (`schtasks /delete /tn <nombre> /f`), calcular el SHA-256 de la acción y eliminarla, y revisar las tareas creadas en el mismo intervalo.

### 3.5 Fuerza bruta SSH — `100005` y `100015` (`T1110.001`, nivel 10)

**Qué significa:** 6 o más fallos de autenticación SSH desde la misma IP en 60 segundos; `100005` con usuarios inexistentes (enumeración) y `100015` con usuarios válidos (adivinación de contraseñas).

**Campos que revisar:** `data.srcip`, `data.srcuser` / `data.dstuser`, `agent.name`, `full_log` y la descripción (incluye la IP).

**Triaje L1:**

1. **Primero:** ¿hay un acceso correcto desde la misma IP después de los fallos? Busca `rule.id:5715` o `rule.id:40112` con el mismo `data.srcip`. Si lo hay → **P1, escalar ya** como posible cuenta comprometida.
2. ¿La IP es un escáner autorizado o una herramienta de automatización documentada? → falso positivo conocido o nuevo.
3. ¿Los usuarios probados son inexistentes (`100005`) o reales (`100015`)? La adivinación sobre cuentas reales tiene más riesgo.
4. ¿La misma IP aparece en otros endpoints? → posible movimiento lateral o barrido.

**Contención (L2/IR):** bloquear la IP de origen en el firewall del endpoint o del perímetro (la respuesta activa `firewall-drop` de Wazuh no está habilitada en el laboratorio; su uso es la extensión opcional de la Fase 6); deshabilitar la cuenta si hubo acceso correcto.

**Erradicación (si hubo acceso):** revisar `~/.ssh/authorized_keys`, `crontab`, usuarios o claves nuevos y los procesos lanzados por la cuenta.

**Recuperación y mejora:** restablecer la contraseña, preferir autenticación por clave (`PasswordAuthentication no`), limitar `MaxAuthTries` y restringir el origen permitido del servicio SSH.

---

## 4. Actividad post-incidente (común)

* Reunión de lecciones aprendidas tras cada incidente confirmado (en los días siguientes al cierre): qué funcionó, qué faltó y qué cambiar.
* Actualizar las reglas, las excepciones de `tuning/TUNING_LOG.md`, este playbook y, si hizo falta telemetría, la configuración de Sysmon.
* Registrar en el ticket los tiempos reales medidos (detección, inicio del triaje, escalado, contención y cierre) y la clasificación final; no se estiman a posteriori.
* Conservar el JSON de las alertas y los hashes de la evidencia según la política de retención; nunca adjuntar datos personales ni credenciales.

---

## Anexo A. Búsquedas en *Discover* (DQL)

| Escenario | Consulta | Columnas útiles |
| :--- | :--- | :--- |
| LSASS | `rule.id:100002` | `agent.name`, `data.win.eventdata.sourceImage`, `data.win.eventdata.grantedAccess`, `data.win.eventdata.callTrace` |
| PowerShell codificado | `rule.id:100001` | `data.win.eventdata.parentImage`, `data.win.eventdata.commandLine`, `data.win.eventdata.user` |
| Claves Run | `rule.id:100003` | `data.win.eventdata.image`, `data.win.eventdata.targetObject`, `data.win.eventdata.details` |
| Tareas programadas | `rule.id:100004 or rule.id:100014` | `data.win.eventdata.commandLine`, `data.win.eventdata.taskName` |
| Fuerza bruta SSH | `rule.id:100005 or rule.id:100015` | `data.srcip`, `data.srcuser`, `data.dstuser` |
| Acceso correcto tras fallos | `(rule.id:5715 or rule.id:40112) and data.srcip:"<IP>"` | `data.dstuser`, `full_log` |
| Árbol de un proceso | `data.win.eventdata.processGuid:"<GUID>" or data.win.eventdata.parentProcessGuid:"<GUID>"` | `data.win.eventdata.image`, `data.win.eventdata.commandLine` |

## Anexo B. Bits de `GrantedAccess` más relevantes

| Valor | Derecho de acceso | Relevancia en LSASS |
| :---: | :--- | :--- |
| `0x0010` | `PROCESS_VM_READ` | Leer memoria: necesario para volcar credenciales |
| `0x0040` | `PROCESS_DUP_HANDLE` | Duplicar manejadores: técnica para obtener acceso completo indirecto |
| `0x0020` | `PROCESS_VM_WRITE` | Escribir memoria (inyección) |
| `0x0400` | `PROCESS_QUERY_INFORMATION` | Consulta de información del proceso |
| `0x1000` | `PROCESS_QUERY_LIMITED_INFORMATION` | Consulta limitada; habitual en procesos legítimos |
| `0x100000` | `SYNCHRONIZE` | Esperar al proceso; sin acceso a memoria |
| `0x1fffff` | `PROCESS_ALL_ACCESS` | Acceso total |

Ejemplos: `0x1010` = consulta limitada + lectura de memoria; `0x1410` = consulta + consulta limitada + lectura de memoria; `0x101000` = sincronización + consulta limitada (sin lectura de memoria).
