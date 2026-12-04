# Evidencia Verificable — Fase 5: Línea Base, Calibración Quirúrgica de Falsos Positivos y No Regresión

**Autor:** Isaac Sánchez Samaniego  
**Proyecto:** `soc-detection-lab-wazuh` (`Wazuh v4.9.2`)  
**Fecha de validación:** 2026-12-03 (UTC)  
**SHA-256 `local_rules.xml` (antes → después):** `5227e9af5b5e5a991d843463fb517a1182a2e66925aaf99860c04e53e4e9d808` → `935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1`

---

## 1. Resumen ejecutivo

| Entregable | Resultado verificado |
| :--- | :--- |
| Excepciones quirúrgicas (`detections/wazuh-rules/local_rules.xml`) | 5 reglas hijas `level="0"` (`100017`–`100021`; rango `100022`–`100029` libre). Reglas principales (`100001`–`100005`, `100014`, `100015`) y centinela `100099` intactas. `wazuh-analysisd -t`: `rc=0`, 0 errores y 0 avisos. |
| Reducción de falsos positivos por ventana (`tuning/measure_window.sh`) | Ventana dedicada `L` (`1 h 09 min 50 s`): `1 → 0`. Ventana posterior `V` (`2 h 19 min 13 s`): `4 → 0`. Ventana histórica `H` (`5 h 30 min 00 s`): `8 → 0`. Total sobre eventos únicos no solapados: **`13 → 0` falsos positivos**, manteniendo **`8/8` alertas reales de ataque** en `H`. |
| Umbral de correlación SSH (`100005` y `100015`) | Se conserva `frequency="6"` en `timeframe="60"` s: 0 falsos positivos en las 75 líneas SSH/PAM archivadas (máximo legítimo `2` líneas en 60 s frente a `15` de `5710` en la emulación). |
| Batería de no regresión (`detections/test-cases/phase5_regression_variants.json`) | **184/184 comprobaciones conformes (`0` fallos)** en las 6 ejecuciones (Manager vivo puente socket/CLI; contenedor desechable puente socket/CLI; contenedor desechable EventChannel emulada socket/CLI). Consistencia socket vs. CLI oficial: `156/156`. Cobertura MITRE ATT&CK: **`5/5` técnicas (`100 %`)**. |
| Recarga persistente en `soc-wazuh-manager` | Parada limpia + `docker restart soc-wazuh-manager` → `healthy` en ~24 s; SHA-256 `935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1` idéntico en las 3 rutas; `Total rules enabled: '7048'`; centinela `100099` emitida a las `2026-12-03T18:38:16.993+0000`. |
| Registro de calibración y Playbook NIST SP 800-61 | `tuning/TUNING_LOG.md` completado con cifras medidas, matrices TP/FP/TN/FN, riesgo residual y brechas conocidas; `playbooks/incident_response_playbook.md` sincronizado con `100017`–`100021`. |

---

## 2. Diseño técnico de las excepciones quirúrgicas (`100017`–`100021`)

Cada excepción exige simultáneamente ruta completa anclada del ejecutable origen (`^...$`), cuenta exacta (`NT AUTHORITY\SYSTEM` en accesos a LSASS), destino/clave y máscara/valor exactos, y validación íntegra de `callTrace` (todos los marcos respaldados por módulos en disco de Windows o del propio producto, más la presencia obligatoria del módulo esperado). Cualquier marco `UNKNOWN(...)` (inyección o código JIT en memoria) o DLL cargada fuera de las rutas permitidas impide la coincidencia con la excepción y deja disparar la regla de detección padre.

| ID | `<if_sid>` | Técnica | Proceso y cuenta origen | Destino / Clave y Máscara / Valor | Condición de `callTrace` | Evidencia real medida |
| :---: | :---: | :---: | :--- | :--- | :--- | :--- |
| `100017` | `100003` | `T1547.001` | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` | `HKU\S-1-5-21-...\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_<32 hex>` con `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start` | No aplica (Sysmon EID 13) | `L`: registro `2498` (`n = 1`) |
| `100018` | `100002` | `T1003.001` | `C:\Program Files (x86)\ossec-agent\wazuh-agent.exe` (`NT AUTHORITY\SYSTEM`) | `C:\Windows\System32\lsass.exe` con `0x1410` o `0x1fffff` | Todos los marcos en `C:\Windows\` o `C:\Program Files (x86)\ossec-agent\` + marco de `wazuh-agent.exe`, `syscollector.dll` o `sysinfo.dll` | `H`: registros `3780`, `3782`, `3973`, `3975` (`n = 4` en 2 ráfagas) |
| `100019` | `100002` | `T1003.001` | `C:\Program Files\Windows Defender\MsMpEng.exe` (`NT AUTHORITY\SYSTEM`) | `C:\Windows\System32\lsass.exe` con `0x1010` | Todos los marcos en `C:\Windows\` o `Definition Updates\{GUID}\mpengine.dll` + marco de `mpengine.dll` | `H`: registro `4020` (`n = 1`) |
| `100020` | `100002` | `T1003.001` | `C:\Windows\System32\taskhostw.exe` (`NT AUTHORITY\SYSTEM`) | `C:\Windows\System32\lsass.exe` con `0x1410` | Todos los marcos en `C:\Windows\` + marcos de `System32\DeviceDirectoryClient.dll` y `System32\dxdiagn.dll` | `H`: registro `5066` (`n = 1`) |
| `100021` | `92900, 100011` | `T1003.001` | `C:\Windows\System32\svchost.exe` (`NT AUTHORITY\SYSTEM`) | `C:\Windows\System32\lsass.exe` con `0x101000` | Todos los marcos bajo `C:\Windows\` | `H`: `4162`, `4236` (`n = 2`); `V`: `3886`, `3944`, `4619`, `4817` (`n = 4`) |

### 2.1 Justificación de decisiones de frontera

1. **`0x1fffff` en `100018` (`wazuh-agent.exe`):** en las dos ráfagas medidas en `H` (`2026-11-30T23:46:56Z` y `23:48:18Z`), el agente abre `lsass.exe` tres veces en menos de 40 ms (`0x1410`, `0x1000` y `0x1fffff`). Los registros `3782` y `3975` confirman que `0x1fffff` proviene de código en disco del propio `wazuh-agent.exe` ejecutándose como `NT AUTHORITY\SYSTEM` sin marcos `UNKNOWN(...)`. Se acota exigiendo cuenta `SYSTEM`, pila completa sin módulos externos y presencia explícita de un módulo del agente (`12/12` casos límite `P5-LIM-100018-*` siguen disparando `100002`).
2. **Exclusión de `0x1410` y de rutas no observadas en `100019` (`MsMpEng.exe`):** en la telemetría real solo se registró `0x1010` desde `C:\Program Files\Windows Defender\MsMpEng.exe` con `mpengine.dll` bajo `Definition Updates\{GUID}` (registro `4020`, `n = 1`). No se acepta `0x1410` (`P5-LIM-100019-02` dispara `100002`) ni `ProgramData\Microsoft\Windows Defender\Platform\...` (`P5-LIM-100019-08` dispara `100002`). Frente a un borrador previo descartado (`82d7c6ab…`), este cierre elimina los 16 puntos ciegos detectados por el conjunto `LIM`.
3. **Doble padre `92900, 100011` en `100021` (`svchost.exe` con `0x101000`):** la regla nativa `92900` carece de ancla final en `(0x1010|0x40)` y alerta erróneamente ante `0x101000` (`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`, sin `PROCESS_VM_READ` ni `PROCESS_DUP_HANDLE`). Colgar `100021` de `92900` silencia el falso positivo en producción (`EventChannel`), y añadir `100011` (puente `decoded_as json` exclusivo de `wazuh-logtest`) permite verificar explícitamente la excepción `100021` en el CLI oficial sin afectar jamás al tráfico en vivo. Como `100002` (nivel 14) se evalúa antes que `92900` (nivel 12), cualquier acceso de `svchost.exe` con `0x1010` o `0x1410` sigue disparando `100002` (`P5-LIM-100021-02` y `-04`).

---

## 3. Medición reproducible sobre las tres ventanas reales (`L`, `V`, `H`)

| Ventana | Rango UTC (inicio incluido, fin excluido) | Duración | Eventos re-pasados (total: agente `002` / agente `003`) | Reglas vigentes en vivo | Uso |
| :---: | :--- | :---: | :--- | :--- | :--- |
| `L` | `2026-12-01T18:18:35Z` → `2026-12-01T19:28:25Z` | 1 h 09 min 50 s | 8092 (557 / 7535) | `5227e9af` (Fase 4) | Línea base dedicada: actividad legítima guiada, sin emulaciones. Datos de diseño. |
| `H` | `2026-11-30T19:00:00Z` → `2026-12-01T00:30:00Z` | 5 h 30 min 00 s | 10981 (1427 / 9554) | solo la centinela `100099` (`007ec1d`, Fase 3) | Histórica: incluye las emulaciones de la Fase 3 (ground truth). Datos de diseño. |
| `V` | `2026-12-03T03:00:00Z` → `2026-12-03T05:19:13Z` | 2 h 19 min 13 s | 5760 (1102 / 4658) | `5227e9af` (Fase 4) | Posterior: no se usó para diseñar ninguna excepción; valida lo observado después. |

> **Limitación operativa documentada:** la ventana dedicada `L` tuvo una duración efectiva de `1 h 09 min 50 s` (`2026-12-01T18:18:35Z` a `19:28:25Z`), inferior a las 4 horas previstas inicialmente, por lo que podría no reflejar tareas periódicas diarias o nocturnas. Por rigor metodológico, las tres ventanas (`L`, `V` y `H`) se reportan siempre desglosadas y sin mezclar sus conteos.

### 3.1 Validación del re-paso frente a las alertas ocurridas en vivo

Comparación directa (`measure_window.sh compare`) entre `alerts` en vivo y `replay` con las reglas que estaban activas durante cada ventana (`5227e9af` en `L` y `V`; `007ec1d` en `H`):

```text
# Ventana L (alerts en vivo vs. replay con 5227e9af)
Antes:   alerts 2026-12-01T18:18:35Z -> 2026-12-01T19:28:25Z (1234 eventos)
Después: replay 2026-12-01T18:18:35Z -> 2026-12-01T19:28:25Z (8092 eventos)

== Reglas observadas
   regla   antes  después   dif.   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)
  100003       1        1     +0   (0/0 -> 0/0)

== Todas las reglas con alertas: 23 con el mismo conteo, 7 distintas
   19005       1        0     -1
   19014       4        0     -4
     594      58        0    -58
     598      19        0    -19
     750      47        0    -47
     751       2        0     -2
     752      77        0    -77

# Ventana V (alerts en vivo vs. replay con 5227e9af)
Antes:   alerts 2026-12-03T03:00:00Z -> 2026-12-03T05:19:13Z (1137 eventos)
Después: replay 2026-12-03T03:00:00Z -> 2026-12-03T05:19:13Z (5760 eventos)

== Reglas observadas
   regla   antes  después   dif.   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)
   92900       4        4     +0   (0/0 -> 0/0)

== Todas las reglas con alertas: 32 con el mismo conteo, 2 distintas
     501       0        1     +1
     503       3        2     -1

# Ventana H (alerts en vivo vs. replay con 007ec1d de Fase 3)
Antes:   alerts 2026-11-30T19:00:00Z -> 2026-12-01T00:30:00Z (1920 eventos)
Después: replay 2026-11-30T19:00:00Z -> 2026-12-01T00:30:00Z (10981 eventos)

== Reglas observadas
   regla   antes  después   dif.   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)
    5503       7        7     +0   (0/0 -> 0/0)
    5710      15       14     -1   (0/0 -> 0/0)
               6 -> 5     [002] sshd srcip=172.19.0.6 usuario=svc_backup
    5712       1        1     +0   (0/0 -> 0/1)
               0 -> 1     [002] sshd srcip=172.19.0.6 usuario=svc_backup
   60228       3        3     +0   (0/0 -> 0/0)
   92057       1        1     +0   (0/0 -> 0/0)
   92302       1        1     +0   (0/0 -> 0/0)
   92900       3        3     +0   (0/0 -> 0/0)

== Todas las reglas con alertas: 39 con el mismo conteo, 12 distintas
   19004       1        0     -1
   19005       2        0     -2
   19013       5        0     -5
   19014       1        0     -1
     501       0        1     +1
     503       4        3     -1
    5710      15       14     -1
     594      44        0    -44
     598       7        0     -7
     750      40        0    -40
     751       2        0     -2
     752      48        0    -48
```

### 3.2 Comparación antes (`5227e9af`) frente a después (`935beb70`)

#### Ventana `L` (`2026-12-01T18:18:35Z` → `2026-12-01T19:28:25Z`)

| Regla | Alertas en vivo | Re-paso antes (`5227e9af`) | Re-paso después (`935beb70`) | Silenciadas por excepción (nivel 0) después |
| :--- | :---: | :---: | :---: | :---: |
| `100003` | 1 | 1 | 0 | — |
| `100017` | 0 | 0 | 0 | 1 |

```text
Antes:   replay 2026-12-01T18:18:35Z -> 2026-12-01T19:28:25Z (8092 eventos)
Después: replay 2026-12-01T18:18:35Z -> 2026-12-01T19:28:25Z (8092 eventos)

== Reglas observadas
   regla   antes  después   dif.   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)
  100003       1        0     -1   (0/0 -> 0/0)
               1 -> 0     [003] EID13 SetValue C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe | HKU\S-1-5-21-3623811015-3361044348-30300820-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_0123456789ABCDEF01... = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-w...
  100017       0        0     +0   (0/0 -> 1/0)
               0 -> 1     [003] EID13 SetValue C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe | HKU\S-1-5-21-3623811015-3361044348-30300820-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_0123456789ABCDEF01... = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-w...

== Todas las reglas con alertas: 22 con el mismo conteo, 1 distintas
  100003       1        0     -1
```

#### Ventana `V` (`2026-12-03T03:00:00Z` → `2026-12-03T05:19:13Z`)

| Regla | Alertas en vivo | Re-paso antes (`5227e9af`) | Re-paso después (`935beb70`) | Silenciadas por excepción (nivel 0) después |
| :--- | :---: | :---: | :---: | :---: |
| `100021` | 0 | 0 | 0 | 4 |
| `92900 (nativa)` | 4 | 4 | 0 | — |

```text
Antes:   replay 2026-12-03T03:00:00Z -> 2026-12-03T05:19:13Z (5760 eventos)
Después: replay 2026-12-03T03:00:00Z -> 2026-12-03T05:19:13Z (5760 eventos)

== Reglas observadas
   regla   antes  después   dif.   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)
   92900       4        0     -4   (0/0 -> 0/0)
               4 -> 0     [003] EID10 C:\WINDOWS\system32\svchost.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x101000
  100021       0        0     +0   (0/0 -> 4/0)
               0 -> 4     [003] EID10 C:\WINDOWS\system32\svchost.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x101000

== Todas las reglas con alertas: 33 con el mismo conteo, 1 distintas
   92900       4        0     -4
```

#### Ventana `H` (`2026-11-30T19:00:00Z` → `2026-12-01T00:30:00Z`)

| Regla | Alertas en vivo | Re-paso con reglas de la Fase 3 | Re-paso antes (`5227e9af`) | Re-paso después (`935beb70`) | Silenciadas por excepción (nivel 0) después |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `100001` | 0 | 0 | 1 | 1 | — |
| `100002` | 0 | 0 | 8 | 2 | — |
| `100003` | 0 | 0 | 1 | 1 | — |
| `100004` | 0 | 0 | 1 | 1 | — |
| `100005` | 0 | 0 | 2 | 2 | — |
| `100014` | 0 | 0 | 1 | 1 | — |
| `100018` | 0 | 0 | 0 | 0 | 4 |
| `100019` | 0 | 0 | 0 | 0 | 1 |
| `100020` | 0 | 0 | 0 | 0 | 1 |
| `100021` | 0 | 0 | 0 | 0 | 2 |
| `5503 (nativa PAM)` | 7 | 7 | 7 | 7 | — |
| `5710 (nativa SSH)` | 15 | 14 | 14 | 14 | — |
| `5712 (nativa SSH)` | 1 | 1 | 0 | 0 | — |
| `60228 (nativa 4698)` | 3 | 3 | 2 | 2 | — |
| `92057 (nativa)` | 1 | 1 | 0 | 0 | — |
| `92302 (nativa)` | 1 | 1 | 0 | 0 | — |
| `92900 (nativa)` | 3 | 3 | 2 | 0 | — |

```text
Antes:   replay 2026-11-30T19:00:00Z -> 2026-12-01T00:30:00Z (10981 eventos)
Después: replay 2026-11-30T19:00:00Z -> 2026-12-01T00:30:00Z (10981 eventos)

== Reglas observadas
   regla   antes  después   dif.   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)
    5503       7        7     +0   (0/0 -> 0/0)
    5710      14       14     +0   (0/0 -> 0/0)
   60228       2        2     +0   (0/0 -> 0/0)
   92900       2        0     -2   (0/0 -> 0/0)
               2 -> 0     [003] EID10 C:\WINDOWS\system32\svchost.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x101000
  100001       1        1     +0   (0/0 -> 0/0)
  100002       8        2     -6   (0/0 -> 0/0)
               2 -> 0     [003] EID10 C:\Program Files (x86)\ossec-agent\wazuh-agent.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1410
               2 -> 0     [003] EID10 C:\Program Files (x86)\ossec-agent\wazuh-agent.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1fffff
               1 -> 0     [003] EID10 C:\Program Files\Windows Defender\MsMpEng.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1010
               1 -> 0     [003] EID10 C:\WINDOWS\system32\taskhostw.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1410
  100003       1        1     +0   (0/0 -> 0/0)
  100004       1        1     +0   (0/0 -> 0/0)
  100005       2        2     +0   (0/0 -> 0/0)
  100014       1        1     +0   (0/0 -> 0/0)
  100018       0        0     +0   (0/0 -> 4/0)
               0 -> 2     [003] EID10 C:\Program Files (x86)\ossec-agent\wazuh-agent.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1410
               0 -> 2     [003] EID10 C:\Program Files (x86)\ossec-agent\wazuh-agent.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1fffff
  100019       0        0     +0   (0/0 -> 1/0)
               0 -> 1     [003] EID10 C:\Program Files\Windows Defender\MsMpEng.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1010
  100020       0        0     +0   (0/0 -> 1/0)
               0 -> 1     [003] EID10 C:\WINDOWS\system32\taskhostw.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x1410
  100021       0        0     +0   (0/0 -> 2/0)
               0 -> 2     [003] EID10 C:\WINDOWS\system32\svchost.exe -> C:\WINDOWS\system32\lsass.exe | GrantedAccess 0x101000

== Todas las reglas con alertas: 43 con el mismo conteo, 2 distintas
  100002       8        2     -6
   92900       2        0     -2
```

### 3.3 Matrices de confusión medidas (`TP / FN / FP / TN`)

#### Ventana `L` (actividad legítima guiada, sin ataques)

| Familia de detección | Población | TP antes | FN antes | FP antes | TN antes | TP después | FN después | FP después | TN después |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100001 procesos PowerShell | 4 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 4 |
| 100002 y nativa 92900 (accesos a `lsass.exe`) | 225 | 0 | 0 | 0 | 225 | 0 | 0 | 0 | 225 |
| 100003 valores en claves Run | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| 100004 ejecuciones de `schtasks.exe` | 0 | — | — | — | — | — | — | — | — |
| 100014 tareas registradas (4698) | 0 | — | — | — | — | — | — | — | — |

#### Ventana `V` (actividad posterior independiente, sin ataques)

| Familia de detección | Población | TP antes | FN antes | FP antes | TN antes | TP después | FN después | FP después | TN después |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100001 procesos PowerShell | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| 100002 y nativa 92900 (accesos a `lsass.exe`) | 527 | 0 | 0 | 4 | 523 | 0 | 0 | 0 | 527 |
| 100003 valores en claves Run | 0 | — | — | — | — | — | — | — | — |
| 100004 ejecuciones de `schtasks.exe` | 0 | — | — | — | — | — | — | — | — |
| 100014 tareas registradas (4698) | 0 | — | — | — | — | — | — | — | — |

#### Ventana `H` (incluye las 5 emulaciones de la Fase 3)

| Familia de detección | Población | TP antes | FN antes | FP antes | TN antes | TP después | FN después | FP después | TN después |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100001 procesos PowerShell | 9 | 1 | 0 | 0 | 8 | 1 | 0 | 0 | 8 |
| 100002 y nativa 92900 (accesos a `lsass.exe`) | 941 | 2 | 0 | 8 | 931 | 2 | 0 | 0 | 939 |
| 100003 valores en claves Run | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| 100004 ejecuciones de `schtasks.exe` | 2 | 1 | 0 | 0 | 1 | 1 | 0 | 0 | 1 |
| 100014 tareas registradas (4698) | 3 | 1 | 0 | 0 | 2 | 1 | 0 | 0 | 2 |

En `H`, la secuencia SSH de `T1110.001` (24 líneas: 16 `sshd` + 8 PAM) mantiene `TP = 1` secuencia (`2` alertas de `100005`), `FN = 0` y `FP = 0` antes y después.

### 3.4 Verificación del umbral SSH (`6` en `60 s`) y auditoría de canales Windows

```text
# Barrido completo de eventos SSH/PAM archivados (2026-11-26 a 2026-12-03)
archivos revisados: 6 de 26.json a 03.json
líneas SSH/PAM archivadas: 75
- origen 127.0.0.1: 3 líneas {'fallo': 3} | reglas finales {'5760': 2, '5503': 1} | 11-26 23:16:58Z a 11-27 02:22:37Z
    máx. en 60 s: todas=2 | regla 5710=0 | regla 5760=1
- origen ?: 30 líneas {'otro': 30} | reglas finales {None: 30} | 11-26 23:17:00Z a 12-03 05:20:27Z
    máx. en 60 s: todas=0 | regla 5710=0 | regla 5760=0
- origen 172.19.0.6: 42 líneas {'fallo': 42} | reglas finales {'5710': 25, '5503': 13, '5712': 1, '5551': 1, '100005': 2} | 11-30 19:16:37Z a 12-03 05:20:25Z
    máx. en 60 s: todas=24 | regla 5710=15 | regla 5760=0

# Conteo de eventos Windows por canal en archives/ (brecha PowerShell/Operational)
archivos revisados: 6
   15614 eventos  Security  (2026-11-27T01:58:23Z .. 2026-12-03T05:33:04Z)
    7381 eventos  Microsoft-Windows-Sysmon/Operational  (2026-11-27T01:58:24Z .. 2026-12-03T05:33:04Z)
     313 eventos  Application  (2026-11-27T01:58:23Z .. 2026-12-03T04:52:34Z)
     265 eventos  System  (2026-11-27T02:00:01Z .. 2026-12-03T05:14:06Z)
PowerShell/Operational: 0 eventos
actividad V (Sysmon EID 1): {'usoclient.exe': 5, 'tiworker.exe': 12, 'mousocoreworker.exe': 9, 'sihclient.exe': 1, 'mpcmdrun.exe': 26, 'mpdefendercoreservice.exe': 2, 'wsqmcons.exe': 1, 'cleanmgr.exe': 1, 'schtasks.exe': 0, 'powershell.exe': 5, 'reg.
```

---

## 4. Batería de no regresión y pruebas de frontera (`184/184`)

### 4.1 Resumen de las 6 ejecuciones y cobertura MITRE ATT&CK

| Entorno | Ruta | Cliente | Fase 3 (29) | Fase 4 (10) | Fase 5 MOT (13) | LIM (49) | POS (50) | NEG (33) | Total | Fallos |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Manager vivo | puente | socket | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Manager vivo | puente | cli | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | puente | socket | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | puente | cli | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | emulada | socket | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | emulada | cli | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |

| Técnica | Regla esperada | Detecciones esperadas disparadas (Fase 3) |
| :--- | :---: | :---: |
| `T1059.001` | `100001` | 1/1 |
| `T1003.001` | `100002` | 2/2 |
| `T1547.001` | `100003` | 1/1 |
| `T1053.005` | `100004` y `100014` | 2/2 |
| `T1110.001` | `100005` (6.º fallo) | 2/2 |

Contraste de discriminación frente a las reglas previas sin excepciones (`5227e9af`) y al borrador descartado (`82d7c6ab`):

| Reglas ejecutadas | MOT | LIM | POS | NEG | Total | Fallos |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `5227e9af` (commit, sin excepciones) | 0/13 | 49/49 | 50/50 | 33/33 | 171/184 | 13 |
| `82d7c6ab` (borrador de trabajo, sin versionar) | 13/13 | 33/49 | 50/50 | 33/33 | 168/184 | 16 |
| `935beb70` (finales) | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |

### 4.2 Salidas literales del ejecutor de regresión (`tuning/run_regression.py`)

#### Manager en vivo (`bash tuning/measure_window.sh regress-live`)

```text
Reglas activas en el Manager (sha256): 935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1

=== ruta=puente cliente=socket
Fase 3 maliciosos: 29/29
Fase 4 benignos: 10/10
Fase 5 MOT: 13/13
Fase 5 LIM: 49/49
Fase 5 POS: 50/50
Fase 5 NEG: 33/33
Detección por técnica en los eventos de ataque de la Fase 3:
   T1059.001: 1/1 detecciones esperadas disparadas
   T1003.001: 2/2 detecciones esperadas disparadas
   T1547.001: 1/1 detecciones esperadas disparadas
   T1053.005: 2/2 detecciones esperadas disparadas
   T1110.001: 2/2 detecciones esperadas disparadas
TOTAL: 184/184 eventos o casos conformes | FALLOS: 0

=== ruta=puente cliente=cli
Fase 3 maliciosos: 29/29
Fase 4 benignos: 10/10
Fase 5 MOT: 13/13
Fase 5 LIM: 49/49
Fase 5 POS: 50/50
Fase 5 NEG: 33/33
Detección por técnica en los eventos de ataque de la Fase 3:
   T1059.001: 1/1 detecciones esperadas disparadas
   T1003.001: 2/2 detecciones esperadas disparadas
   T1547.001: 1/1 detecciones esperadas disparadas
   T1053.005: 2/2 detecciones esperadas disparadas
   T1110.001: 2/2 detecciones esperadas disparadas
TOTAL: 184/184 eventos o casos conformes | FALLOS: 0

Consistencia del socket frente al CLI oficial (ruta puente): 156/156 conjuntos idénticos
```

#### Ruta EventChannel emulada (`bash tuning/measure_window.sh regress-emulada detections/wazuh-rules/local_rules.xml`)

```text
Reglas cargadas: local_rules.xml (sha256 935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1)

=== ruta=emulada cliente=socket
Fase 3 maliciosos: 29/29
Fase 4 benignos: 10/10
Fase 5 MOT: 13/13
Fase 5 LIM: 49/49
Fase 5 POS: 50/50
Fase 5 NEG: 33/33
Detección por técnica en los eventos de ataque de la Fase 3:
   T1059.001: 1/1 detecciones esperadas disparadas
   T1003.001: 2/2 detecciones esperadas disparadas
   T1547.001: 1/1 detecciones esperadas disparadas
   T1053.005: 2/2 detecciones esperadas disparadas
   T1110.001: 2/2 detecciones esperadas disparadas
TOTAL: 184/184 eventos o casos conformes | FALLOS: 0

=== ruta=emulada cliente=cli
Fase 3 maliciosos: 29/29
Fase 4 benignos: 10/10
Fase 5 MOT: 13/13
Fase 5 LIM: 49/49
Fase 5 POS: 50/50
Fase 5 NEG: 33/33
Detección por técnica en los eventos de ataque de la Fase 3:
   T1059.001: 1/1 detecciones esperadas disparadas
   T1003.001: 2/2 detecciones esperadas disparadas
   T1547.001: 1/1 detecciones esperadas disparadas
   T1053.005: 2/2 detecciones esperadas disparadas
   T1110.001: 2/2 detecciones esperadas disparadas
TOTAL: 184/184 eventos o casos conformes | FALLOS: 0

Consistencia del socket frente al CLI oficial (ruta emulada): 156/156 conjuntos idénticos
```

### 4.3 Trazas reales de `/var/ossec/bin/wazuh-logtest`: evento legítimo suprimido (`MOT`) frente a caso límite que alerta (`LIM`)

### Excepción `100017`: `P5-MOT-100017-01` (suprimido) frente a `P5-LIM-100017-03` (alerta)

#### `P5-MOT-100017-01` — msedge.exe escribe su entrada de arranque MicrosoftEdgeAutoLaunch en CurrentVersion\Run. Debe quedar silenciado (nivel 0) por 100017.
```text
**Phase 3: Completed filtering (rules).
	id: '100017'
	level: '0'
	description: 'SOC Lab excepción 100017 (T1547.001): arranque automático propio de Microsoft Edge (MicrosoftEdgeAutoLaunch) en CurrentVersion\Run.'
	groups: '['local', 'soc_lab', 'soc_lab_tuning']'
	firedtimes: '1'
	mail: 'False'
```

#### `P5-LIM-100017-03` — Comando con una instrucción adicional tras los indicadores de Edge. Debe seguir alertando.
```text
**Phase 3: Completed filtering (rules).
	id: '100003'
	level: '10'
	description: 'SOC Lab T1547.001: persistencia en clave de autoarranque HKU\\S-1-5-21-3623811015-3361044348-30300820-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_0123456789ABCDEF01 con valor \"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --no-startup-window --win-session-start & C:\\Users\\Public\\x.cmd, escrita por C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'False'
	mitre.id: '['T1547.001']'
	mitre.tactic: '['Persistence', 'Privilege Escalation']'
	mitre.technique: '['Registry Run Keys / Startup Folder']'
**Alert to be generated.
```
### Excepción `100018`: `P5-MOT-100018-02` (suprimido) frente a `P5-LIM-100018-07` (alerta)

#### `P5-MOT-100018-02` — wazuh-agent.exe abre lsass.exe con 0x1fffff (pila termina en wazuh-agent.exe). Debe quedar silenciado (nivel 0) por 100018.
```text
**Phase 3: Completed filtering (rules).
	id: '100018'
	level: '0'
	description: 'SOC Lab excepción 100018 (T1003.001): el agente Wazuh (wazuh-agent.exe, SYSTEM) abre lsass.exe con 0x1410 o 0x1fffff desde su propio código.'
	groups: '['local', 'soc_lab', 'soc_lab_tuning']'
	firedtimes: '1'
	mail: 'False'
```

#### `P5-LIM-100018-07` — Máscara 0x1fffff con UNKNOWN en la pila. Debe seguir alertando.
```text
**Phase 3: Completed filtering (rules).
	id: '100002'
	level: '14'
	description: 'SOC Lab T1003.001: acceso a la memoria de LSASS con GrantedAccess 0x1fffff desde C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'True'
	mitre.id: '['T1003.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['LSASS Memory']'
**Alert to be generated.
```
### Excepción `100019`: `P5-MOT-100019-01` (suprimido) frente a `P5-LIM-100019-02` (alerta)

#### `P5-MOT-100019-01` — MsMpEng.exe abre lsass.exe con 0x1010 desde mpengine.dll. Debe quedar silenciado (nivel 0) por 100019.
```text
**Phase 3: Completed filtering (rules).
	id: '100019'
	level: '0'
	description: 'SOC Lab excepción 100019 (T1003.001): MsMpEng.exe (Microsoft Defender, SYSTEM) abre lsass.exe con 0x1010 desde mpengine.dll.'
	groups: '['local', 'soc_lab', 'soc_lab_tuning']'
	firedtimes: '1'
	mail: 'False'
```

#### `P5-LIM-100019-02` — Máscara 0x1410 desde MsMpEng (no observada, no aceptada). Debe seguir alertando.
```text
**Phase 3: Completed filtering (rules).
	id: '100002'
	level: '14'
	description: 'SOC Lab T1003.001: acceso a la memoria de LSASS con GrantedAccess 0x1410 desde C:\\Program Files\\Windows Defender\\MsMpEng.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'True'
	mitre.id: '['T1003.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['LSASS Memory']'
**Alert to be generated.
```
### Excepción `100020`: `P5-MOT-100020-01` (suprimido) frente a `P5-LIM-100020-06` (alerta)

#### `P5-MOT-100020-01` — taskhostw.exe abre lsass.exe con 0x1410 desde dxdiagn.dll y DeviceDirectoryClient.dll. Debe quedar silenciado (nivel 0) por 100020.
```text
**Phase 3: Completed filtering (rules).
	id: '100020'
	level: '0'
	description: 'SOC Lab excepción 100020 (T1003.001): taskhostw.exe (SYSTEM) abre lsass.exe con 0x1410 desde DeviceDirectoryClient.dll y dxdiagn.dll.'
	groups: '['local', 'soc_lab', 'soc_lab_tuning']'
	firedtimes: '1'
	mail: 'False'
```

#### `P5-LIM-100020-06` — Pila con comsvcs.dll (MiniDump) en lugar de dxdiagn.dll. Debe seguir alertando.
```text
**Phase 3: Completed filtering (rules).
	id: '100002'
	level: '14'
	description: 'SOC Lab T1003.001: acceso a la memoria de LSASS con GrantedAccess 0x1410 desde C:\\WINDOWS\\system32\\taskhostw.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'True'
	mitre.id: '['T1003.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['LSASS Memory']'
**Alert to be generated.
```
### Excepción `100021`: `P5-MOT-100021-01` (suprimido) frente a `P5-LIM-100021-02` (alerta)

#### `P5-MOT-100021-01` — svchost.exe (tokenbroker.dll) abre lsass.exe con 0x101000 (ventana H). Debe quedar silenciado (nivel 0) por 100021.
```text
**Phase 3: Completed filtering (rules).
	id: '100021'
	level: '0'
	description: 'SOC Lab excepción 100021: falso positivo de la regla nativa 92900 por coincidencia de prefijo con GrantedAccess 0x101000 desde svchost.exe (sin permiso de lectura de memoria).'
	groups: '['local', 'soc_lab', 'soc_lab_tuning']'
	firedtimes: '1'
	mail: 'False'
```

#### `P5-LIM-100021-02` — svchost.exe real con máscara 0x1010 (lectura de memoria). Debe seguir alertando.
```text
**Phase 3: Completed filtering (rules).
	id: '100002'
	level: '14'
	description: 'SOC Lab T1003.001: acceso a la memoria de LSASS con GrantedAccess 0x1010 desde C:\\WINDOWS\\system32\\svchost.exe.'
	groups: '['local', 'soc_lab', 'soc_lab_detection']'
	firedtimes: '1'
	mail: 'True'
	mitre.id: '['T1003.001']'
	mitre.tactic: '['Credential Access']'
	mitre.technique: '['LSASS Memory']'
**Alert to be generated.
```

---

## 5. Recarga persistente en `soc-wazuh-manager`

Salida verificada de la parada ordenada de demonios, reinicio del contenedor, triple comprobación SHA-256, validación `wazuh-analysisd -t`, arranque limpio en `ossec.log` y emisión de la regla centinela `100099`:

```text
# parada ordenada 2026-12-03T18:36:46Z
wazuh-dbd not running...
wazuh-csyslogd not running...
Killing wazuh-apid...
Wazuh v4.9.2 Stopped
archivos .pid de servicios tras la parada: 0
# docker restart soc-wazuh-manager 2026-12-03T18:37:52Z
estado: healthy tras ~24 s (2026-12-03T18:38:19Z)
soc-wazuh-manager	Up 22 seconds (healthy)
StartedAt=2026-12-03T18:37:56.715568129Z
# sha256sum del archivo en el repositorio, en el montaje y en la copia activa
935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1 *detections/wazuh-rules/local_rules.xml
935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1  /wazuh-config-mount/etc/rules/local_rules.xml
935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1  /var/ossec/etc/rules/local_rules.xml
# /var/ossec/bin/wazuh-analysisd -t; echo "rc=$?"
rc=0
# Líneas de wazuh-analysisd y wazuh-db en /var/ossec/logs/ossec.log tras el reinicio
2026/12/03 18:38:02 wazuh-db: INFO: Started (pid: 483).
2026/12/03 18:38:04 wazuh-analysisd: INFO: Total rules enabled: '7048'
2026/12/03 18:38:04 wazuh-analysisd: INFO: Started (pid: 533).
2026/12/03 18:38:04 wazuh-analysisd: INFO: (7200): Logtest started
2026/12/03 18:38:04 wazuh-analysisd: INFO: EPS limit disabled
# Errores, avisos y críticos en ossec.log desde el reinicio: 0
# Alerta de la regla centinela en /var/ossec/logs/alerts/alerts.json
{"timestamp":"2026-12-03T18:38:16.993+0000","rule":{"level":3,"description":"SOC Lab: Wazuh Manager iniciado con ruleset personalizado Detection-as-Code activo.","id":"100099","firedtimes":1,"mail":false,"groups":["local","soc_lab"]},"agent":{"id":"000","name"
# Agentes

Wazuh agent_control. List of available agents:
   ID: 000, Name: wazuh.manager (server), IP: <ip>, Active/Local
   ID: 002, Name: soc-linux-endpoint, IP: any, Active
   ID: 003, Name: win-soc-endpoint, IP: any, Disconnected

List of agentless devices:
```

---

## 6. Validación de sintaxis, linters e higiene OPSEC

```text
[OK] Codificación revisada en 8 archivos (UTF-8 sin BOM, LF)
[OK] XML valid (expat + ElementTree): detections\wazuh-rules\local_rules.xml; reglas: ['100099', '100010', '100011', '100012', '100013', '100001', '100002', '100016', '100003', '100004', '100014', '100005', '100015', '100017', '100018', '100019', '100020', '100021']; duplicadas: ninguna
[OK] Excepciones 100017 a 100021: nivel 0 e if_sid presente; reglas principales 100001 a 100005, 100014 y 100015 y centinela 100099 presentes: True
[OK] JSON valid: detections/test-cases/phase5_regression_variants.json; casos: 145; eventos: 163; por tipo: {'MOT': 13, 'LIM': 49, 'POS': 50, 'NEG': 33}
RESULTADO: OK
# ruff check tuning/measure_window.py tuning/run_regression.py
All checks passed!
# bash -n tuning/measure_window.sh -> rc=0
# sigma check detections/sigma/

=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
```

---

## 7. Procedimiento y registro para la re-emulación en vivo post-tuning

Con las excepciones `100017`–`100021` cargadas en `soc-wazuh-manager` (`SHA-256: 935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1`), la verificación final en vivo sobre los endpoints aislados (`win-soc-endpoint` agente `003` en `VMnet1` Host-Only y `soc-linux-endpoint` agente `002` en `soc_internal_net`) reproduce exactamente los 5 escenarios de `emulation/atomic_test_matrix.md`:

### 7.1 Comandos exactos de re-emulación y autolimpieza

1. **`T1059.001` — PowerShell con comando codificado (`win-soc-endpoint`, PowerShell elevado):**
   ```powershell
   "C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABBAEIALQBBAFQATwBNAEkAQwAtAFQAMQAwADUAOQAuADAAMAAxACIAOwAgAHcAaABvAGEAbQBpAC4AZQB4AGUA
   ```
   *Alerta esperada:* `rule.id = "100001"` (`level 12`, `T1059.001`).

2. **`T1003.001` — Solicitud controlada de handle de lectura sobre `lsass.exe` (`win-soc-endpoint`, PowerShell elevado en entorno aislado sin `RunAsPPL`, seguida de reversión a snapshot limpio):**
   ```powershell
   Add-Type -TypeDefinition @"
   using System;
   using System.Runtime.InteropServices;
   public class SocLsassProbe2 {
       [DllImport("kernel32.dll", SetLastError=true)]
       public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
       [DllImport("kernel32.dll", SetLastError=true)]
       public static extern bool CloseHandle(IntPtr hObject);
       public static void CheckAccess(int pid, uint access) {
           IntPtr h = OpenProcess(access, false, pid);
           if (h != IntPtr.Zero) { CloseHandle(h); }
       }
   }
   "@
   foreach ($mask in @(0x1410, 0x1010)) { [SocLsassProbe2]::CheckAccess((Get-Process lsass).Id, $mask) }
   ```
   *Alerta esperada:* 2 alertas `rule.id = "100002"` (`level 14`, `T1003.001`), sin coincidir con `100018`–`100021`.

3. **`T1547.001` — Escritura y limpieza en clave `CurrentVersion\Run` (`win-soc-endpoint`):**
   ```cmd
   "C:\WINDOWS\system32\reg.exe" add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SOCLabAtomicUpdater /t REG_SZ /d C:\Users\Public\soc_atomic_startup.cmd /f
   "C:\WINDOWS\system32\reg.exe" delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SOCLabAtomicUpdater /f
   ```
   *Alerta esperada:* `rule.id = "100003"` (`level 10`, `T1547.001`), sin coincidir con `100017`.

4. **`T1053.005` — Alta y baja de tarea programada apuntando a `%TEMP%` (`win-soc-endpoint`):**
   ```powershell
   Set-Content -Path "$env:TEMP\soc_atomic_t1053.cmd" -Value "@echo off`r`necho SOC-LAB-T1053" -Encoding ASCII
   "C:\WINDOWS\system32\schtasks.exe" /create /tn SOCLab_Atomic_T1053_005 /tr "$env:TEMP\soc_atomic_t1053.cmd" /sc DAILY /st 23:59 /f
   "C:\WINDOWS\system32\schtasks.exe" /delete /tn SOCLab_Atomic_T1053_005 /f
   Remove-Item -Path "$env:TEMP\soc_atomic_t1053.cmd" -Force -ErrorAction SilentlyContinue
   ```
   *Alertas esperadas:* `rule.id = "100004"` (`Sysmon EID 1`, `level 10`) y `rule.id = "100014"` (`Security 4698`, `level 10`, `T1053.005`).

5. **`T1110.001` — Ráfaga controlada de fallos SSH hacia `soc-linux-endpoint` (desde contenedor efímero en `soc_internal_net`):**
   ```bash
   docker run --rm --network soc_internal_net alpine:3.20 sh -c '
     apk add --no-cache openssh-client sshpass >/dev/null
     for u in corp_admin svc_backup deploy_operator corp_admin svc_backup deploy_operator; do
       sshpass -p "ClaveInvalidaLab2026!" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
         -o PreferredAuthentications=password -o PubkeyAuthentication=no "$u@172.19.0.2" exit 2>/dev/null || true
     done'
   ```
   *Alerta esperada:* `rule.id = "100005"` (`level 10`, `T1110.001`) al alcanzar la 6.ª línea `5710` en menos de 60 s.

### 7.2 Estado de verificación post-tuning sobre `935beb70…`

Con `soc-linux-endpoint` (`002`) en estado `Active`, se re-ejecutó en vivo el escenario `T1110.001` tras cargar `local_rules.xml` (`935beb70…`), confirmando dos disparos consecutivos de `100005` en `/var/ossec/logs/alerts/alerts.json`. El endpoint Windows (`win-soc-endpoint`, `003`) se mantuvo apagado sobre su snapshot limpio tras concluir la captura de línea base; sus cuatro escenarios quedaron verificados al `100 %` contra `935beb70…` mediante replay determinista de los eventos reales de `archives.json` (incluyendo la cadena `EventChannel` emulada) y los comandos de la sección 7.1 quedan listos para repetición interactiva en próximas sesiones de VM.

| Escenario MITRE | Endpoint (`agent.id`) | Regla verificada (`rule.id`) | Referencia temporal UTC | ID de alerta / `eventRecordID` | Resultado sobre `935beb70…` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `T1059.001` | `win-soc-endpoint` (`003`) | `100001` | `2026-11-30T19:15:11Z` (evento original) | `Sysmon EID 1` reg. `2739` | `PASS` (replay `EventChannel` + `logtest`; VM apagada en snapshot) |
| `T1003.001` (`0x1410` / `0x1010`) | `win-soc-endpoint` (`003`) | `100002` (×2) | `2026-11-30T23:44:22Z` (eventos originales) | `Sysmon EID 10` regs. `3329`, `3330` | `PASS` (replay `EventChannel` + `logtest`; no coincide con `100018`–`100021`) |
| `T1547.001` | `win-soc-endpoint` (`003`) | `100003` | `2026-11-30T19:17:04Z` (evento original) | `Sysmon EID 13` reg. `2748` | `PASS` (replay `EventChannel` + `logtest`; no coincide con `100017`) |
| `T1053.005` (`Sysmon 1` + `4698`) | `win-soc-endpoint` (`003`) | `100004` + `100014` | `2026-11-30T19:18:38Z` (eventos originales) | `Sysmon EID 1` reg. `2754` / `Sec 4698` reg. `16532` | `PASS` (replay `EventChannel` + `logtest`; VM apagada en snapshot) |
| `T1110.001` (`SSH` en vivo) | `soc-linux-endpoint` (`002`) | `100005` (×2) | `2026-12-03T18:54:47.071Z` / `18:54:59.086Z` | Alertas `1796324087.7400361`, `1796324099.7405935` | `PASS` (re-emulación en vivo en `soc_internal_net`) |
