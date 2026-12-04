# Registro de Calibración (Tuning) — Fase 5: Línea Base, Matriz de Confusión y Excepciones Quirúrgicas

**Autor:** Isaac Sánchez Samaniego  
**Proyecto:** `soc-detection-lab-wazuh` (`Wazuh v4.9.2`)  
**Fecha de medición y de recarga del Manager:** 2026-12-03 (UTC)  
**Reglas comparadas:** antes `5227e9af5b5e5a991d843463fb517a1182a2e66925aaf99860c04e53e4e9d808` (commit `7cffd97`, Fase 4); después `935beb709795d8248e3466c1dcc8cbce553f2f60726e351939b6f2d269f848f1`.

**Objetivo:** reducir las alertas que la actividad legítima provoca en las reglas personalizadas (`100001`–`100005`, `100014`, `100015`) y en la regla nativa `92900`, sin perder ninguna detección de las 5 técnicas emuladas en la Fase 3. Cada ajuste es una regla hija acotada (el rango `100017`–`100029` está reservado; se usan `100017`–`100021`) y ninguna regla principal se desactiva.

Todas las cifras de este registro se midieron en el laboratorio con `tuning/measure_window.sh` y `tuning/run_regression.py`; no hay estimaciones. La evidencia literal (salidas de los comandos) está en `docs/evidence/phase5_baseline_alert_tuning.md`.

---

## 1. Resumen

| Indicador | Antes | Después |
| :--- | :---: | :---: |
| Falsos positivos de detección en `L` (1 h 09 min 50 s, línea base dedicada) | 1 | 0 |
| Falsos positivos de detección en `V` (2 h 19 min 13 s, posterior) | 4 | 0 |
| Falsos positivos de detección en `H` (5 h 30 min, con las emulaciones de la Fase 3) | 8 | 0 |
| Alertas de ataque en `H` (6 eventos de ataque y las 2 alertas de la secuencia SSH) | 8 | 8 |
| Excepciones quirúrgicas | — | 5 (`100017` a `100021`, nivel 0) |
| No regresión en el Manager vivo (29 eventos de la Fase 3, 10 de la Fase 4 y 145 casos de la Fase 5) | — | 184/184 con el socket y con el CLI oficial |
| Detección de las 5 técnicas de la Fase 3 | 5/5 | 5/5 |
| Umbral SSH de `100005` y `100015` (6 líneas en 60 s) | sin cambio | sin cambio |

Los 13 falsos positivos son 13 eventos distintos (1 + 4 + 8) porque las tres ventanas no se solapan. Las excepciones se diseñaron con los datos de `L` y `H`, así que la bajada de 13 a 0 **no es una estimación de generalización**: solo los 4 eventos de `V` (todos de la regla `100021`) se observaron después de diseñarla. Detalle en las secciones 10 y 11.

---

## 2. Ventanas medidas

| Ventana | Rango UTC (inicio incluido, fin excluido) | Duración | Eventos re-pasados (total: agente `002` / agente `003`) | Reglas vigentes en vivo | Uso |
| :---: | :--- | :---: | :--- | :--- | :--- |
| `L` | `2026-12-01T18:18:35Z` → `2026-12-01T19:28:25Z` | 1 h 09 min 50 s | 8092 (557 / 7535) | `5227e9af` (Fase 4) | Línea base dedicada: actividad legítima guiada, sin emulaciones. Datos de diseño. |
| `H` | `2026-11-30T19:00:00Z` → `2026-12-01T00:30:00Z` | 5 h 30 min 00 s | 10981 (1427 / 9554) | solo la centinela `100099` (`007ec1d`, Fase 3) | Histórica: incluye las emulaciones de la Fase 3 (ground truth). Datos de diseño. |
| `V` | `2026-12-03T03:00:00Z` → `2026-12-03T05:19:13Z` | 2 h 19 min 13 s | 5760 (1102 / 4658) | `5227e9af` (Fase 4) | Posterior: no se usó para diseñar ninguna excepción; valida lo observado después. |

* **`L` es la línea base dedicada y dura 1 h 09 min 50 s** (de `2026-12-01T18:18:35Z`, primer evento del agente `003` tras encender la VM, a `2026-12-01T19:28:25Z`); la Etapa 1 preveía 4 horas de actividad guiada. Una ventana tan corta puede no capturar el ruido periódico: tareas diarias, actualizaciones de firmas de Defender y mantenimiento nocturno. Por eso se añadieron `H` y `V`, que se informan siempre por separado y nunca se suman a `L`.
* Entre `T0` y `T1` de `L` el Manager no se reinició: `ossec.log` registra el arranque de `wazuh-analysisd` el `2026-12-01 16:45:26Z` y el siguiente el `2026-12-03 03:13:13Z`.
* Las alertas en vivo de `L` y `V` las generaron las reglas de la Fase 4 (`5227e9af`); las de `H`, solo la centinela de la Fase 3 (`007ec1d`), así que en `H` el «en vivo» no es el «antes» de esta fase. El «antes» de cada ventana se obtiene re-pasando los mismos eventos con `5227e9af`.
* `H` incluye las emulaciones de la Fase 3 (ground truth de los verdaderos positivos) y dos arranques del Manager (`2026-11-30 23:25:28Z` y `23:27:01Z`), sin efecto en el re-paso. `V` empieza con el Manager recién arrancado (`03:13:13Z`, primer evento del agente `003` a las `03:13:55Z`) y termina a las `05:19:13Z`, justo antes del siguiente arranque de `wazuh-analysisd` (`05:19:22Z`).
* Tiempo nominal de las tres ventanas: 8 h 59 min 03 s. Sigue siendo menos de un día de telemetría.

### 2.1 Actividad legítima observada

Creaciones de proceso Sysmon (EID 1) por componente, contadas en cada ventana:

| Actividad | `L` | `V` | `H` |
| :--- | :---: | :---: | :---: |
| Windows Update (`UsoClient.exe`, `TiWorker.exe`, `MoUsoCoreWorker.exe`, `SIHClient.exe`) | 4 + 3 + 0 + 1 | 5 + 12 + 9 + 1 | 7 + 6 + 8 + 1 |
| Microsoft Defender (`MpCmdRun.exe`, `MpDefenderCoreService.exe`) | 10 + 0 | 26 + 2 | 19 + 1 |
| Tarea de administración (`cleanmgr.exe`) | 1 | 1 | 1 |
| Telemetría de compatibilidad (`CompatTelRunner.exe`, `wsqmcons.exe`) | 0 + 1 | 7 + 1 | 4 + 2 |
| Comprobaciones SCA del agente (`powershell.exe` con `Get-ADDefaultDomainPasswordPolicy` y `secedit`) | 4 | 4 | 6 |
| Otros `powershell.exe` | 0 | 1 (lanzado por `CompatTelRunner.exe`) | 3: 2 interactivos desde `explorer.exe` y 1 que es el ataque de la Fase 3 |
| `reg.exe` | 5 | 8 | 11 |
| `schtasks.exe` | 0 | 0 | 2 (el ataque de la Fase 3 y su limpieza) |

`L` cubre Windows Update, Defender y una tarea de administración, pero ninguna creación de tareas programadas ni de claves de autoarranque distintas de la de Edge. Los usos legítimos de `schtasks`, de PowerShell codificado y de SSH no están representados, y por eso esas reglas no tienen excepciones.

---

## 3. Metodología

* **Instrumento:** `tuning/measure_window.py` y su envoltorio `tuning/measure_window.sh`. Cuenta las alertas de `alerts.json` (modo `alerts`) y re-pasa los eventos de `archives/` por el motor de `wazuh-logtest` con el archivo de reglas indicado (modo `replay`), en un contenedor desechable de la misma imagen, sin red y con el volumen de logs en solo lectura. Las poblaciones de cada regla (denominador de los verdaderos negativos) se cuentan en ambos modos sobre los mismos eventos.
* **Antes y después:** ambos con `replay`, mismos eventos y mismo motor; solo cambia el archivo de reglas. `alerts` sirve para comprobar que el re-paso reproduce lo ocurrido en vivo.
* **Regla `60000` ajustada en el re-paso:** acepta el decodificador `json`, de modo que los eventos Windows recorren el mismo árbol de reglas nativas que en vivo (método validado en la Fase 4: 13 de 13 resultados).
* **Correlaciones SSH:** `wazuh-logtest` usa el reloj real, así que el re-paso espera entre eventos SSH el intervalo original (22 s en `H`).

### 3.1 Fidelidad del re-paso frente a lo ocurrido en vivo

| Ventana | Reglas en vivo | Reglas vigiladas: en vivo frente a re-paso | Diferencias en el resto de reglas |
| :---: | :--- | :--- | :--- |
| `L` | `5227e9af` | `100003`: 1 frente a 1 | 7 reglas con 0 en el re-paso: integridad del registro (`594`, `598`, `750`, `751`, `752`) y SCA (`19005`, `19014`), eventos que `wazuh-logtest` no re-pasa |
| `V` | `5227e9af` | `92900`: 4 frente a 4 | `501` (+1) y `503` (−1): eventos de control del agente |
| `H` | `007ec1d` | `5503`: 7/7, `5712`: 1/1, `60228`: 3/3, `92057`: 1/1, `92302`: 1/1, `92900`: 3/3; `5710`: 15 frente a 14 | `5710` por el `ignore` de `5712` (en el re-paso la coincidencia queda como «suprimida por ignore»); además integridad del registro (`594`, `598`, `750`–`752`), SCA (`19004`, `19005`, `19013`, `19014`) y control del agente (`501`, `503`) |

Las reglas de detección vigiladas coinciden en las tres ventanas, salvo la diferencia de `5710` explicada por el `ignore`.

---

## 4. Resultados medidos: antes y después

Las columnas «Re-paso» usan los mismos eventos; «Silenciadas» cuenta los eventos cuya regla final es una excepción (nivel 0).

### 4.1 Ventana `L`

| Regla | Alertas en vivo | Re-paso antes (`5227e9af`) | Re-paso después (`935beb70`) | Silenciadas por excepción (nivel 0) después |
| :--- | :---: | :---: | :---: | :---: |
| `100003` | 1 | 1 | 0 | — |
| `100017` | 0 | 0 | 0 | 1 |

### 4.2 Ventana `V`

| Regla | Alertas en vivo | Re-paso antes (`5227e9af`) | Re-paso después (`935beb70`) | Silenciadas por excepción (nivel 0) después |
| :--- | :---: | :---: | :---: | :---: |
| `100021` | 0 | 0 | 0 | 4 |
| `92900 (nativa)` | 4 | 4 | 0 | — |

### 4.3 Ventana `H`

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

En `H`, entre «Fase 3» y «antes» las reglas nativas `5712`, `92057` y `92302` pasan de 1 a 0 y `60228` y `92900` de 3 a 2: son los mismos eventos de ataque, que ahora terminan en la regla de la Fase 4 correspondiente (`100005`, `100001`, `100003`, `100014` y `100002`; véase `docs/evidence/phase4_sigma_wazuh_detections.md`, secciones 4 y 8). No es una calibración. El cambio de esta fase es la diferencia entre «antes» y «después».

---

## 5. Clasificación de las alertas

En `L` y `V` no hubo emulaciones, así que toda alerta de detección es un falso positivo salvo que se demuestre lo contrario. En `H` los verdaderos positivos son los eventos de la emulación de la Fase 3 (`emulation/atomic_test_matrix.md`).

| Grupo (origen → destino, máscara o valor) | Eventos | Ventana, hora UTC y registro Sysmon | Regla que alertó | Clasificación |
| :--- | :---: | :--- | :---: | :---: |
| `msedge.exe` escribe `Run\MicrosoftEdgeAutoLaunch_<hex>` | 1 | `L`, 2026-12-01 18:19:27Z, 2498 | `100003` | FP |
| `wazuh-agent.exe` → `lsass.exe` con `0x1410` | 2 | `H`, 2026-11-30 23:46:56Z (3780) y 23:48:18Z (3973) | `100002` | FP |
| `wazuh-agent.exe` → `lsass.exe` con `0x1fffff` | 2 | `H`, 23:46:56Z (3782) y 23:48:18Z (3975) | `100002` | FP |
| `MsMpEng.exe` → `lsass.exe` con `0x1010` | 1 | `H`, 23:48:25Z (4020) | `100002` | FP |
| `taskhostw.exe` → `lsass.exe` con `0x1410` | 1 | `H`, 23:59:50Z (5066) | `100002` | FP |
| `svchost.exe` → `lsass.exe` con `0x101000` | 2 | `H`, 23:49:09Z (4162) y 23:49:55Z (4236) | `92900` (nativa) | FP |
| `svchost.exe` → `lsass.exe` con `0x101000` | 4 | `V`, 2026-12-03 03:14:28Z (3886), 03:15:06Z (3944), 04:42:30Z (4619) y 04:43:04Z (4817) | `92900` (nativa) | FP |
| `powershell.exe -EncodedCommand` (emulación `T1059.001`) | 1 | `H`, 2026-11-30 19:15:13Z (2739) | `100001` | TP |
| `powershell.exe` → `lsass.exe` con `0x1410` y `0x1010` (emulación `T1003.001`) | 2 | `H`, 23:55:46Z (4997 y 4998) | `100002` | TP |
| `reg.exe` escribe `Run\SOCLabAtomicUpdater` (emulación `T1547.001`) | 1 | `H`, 19:15:21Z (2748) | `100003` | TP |
| `schtasks.exe /create` con `/tr` en `Temp` (emulación `T1053.005`) | 1 | `H`, 19:15:24Z (2754) | `100004` | TP |
| Security 4698 de esa tarea (emulación `T1053.005`) | 1 | `H`, 19:15:24Z (16532) | `100014` | TP |
| 8 intentos SSH de la emulación `T1110.001` (16 líneas `sshd`) | 2 alertas | `H`, 19:16:45Z y 19:16:53Z | `100005` | TP |

**Base de la clasificación como legítimos** (el evento 10 de Sysmon no registra la firma digital, que no se verificó): ruta canónica del binario del producto o de Windows; cuenta `NT AUTHORITY\SYSTEM`; pila de llamadas íntegra de módulos en disco de Windows o del propio producto, sin `UNKNOWN(...)` (los dos accesos de la emulación sí llevan `UNKNOWN(00007FFBA97A72D8)`); y ninguna relación temporal con los comandos documentados de la emulación (los falsos positivos de `H` ocurren a las 23:46–23:49 y a las 23:59, la sonda de `T1003.001` a las 23:55:46). En `L`, ventana guiada sin emulaciones, el único evento es el arranque propio de Edge: el propio `msedge.exe` borró el valor a las 18:19:16Z (EID 12, registro 2482) y lo volvió a escribir a las 18:19:27Z (EID 13, registro 2498). En `H` hay un borrado equivalente a las 23:49:42Z (registro 4216), también de `msedge.exe`.

---

## 6. Excepciones quirúrgicas

Cada excepción es una regla hija de nivel 0 en `detections/wazuh-rules/local_rules.xml` que exige a la vez: ruta completa anclada del proceso origen, cuenta de origen exacta, destino y máscara (o clave y comando) exactos y una pila `callTrace` formada solo por módulos de Windows o del propio producto con al menos un marco del componente esperado. Ninguna regla principal se desactiva ni se modifica. Los eventos silenciados siguen en `archives.json` (`logall_json`).

| ID | Regla padre | Evento legítimo (evidencia) | Causa raíz | Filtro (todas las condiciones a la vez) | Riesgo residual | Alertas antes → después |
| :---: | :---: | :--- | :--- | :--- | :--- | :---: |
| `100017` | `100003` | `msedge.exe` escribe su entrada `MicrosoftEdgeAutoLaunch` (`L`, registro 2498; n = 1) | `100003` alerta por cualquier valor nuevo en `Run`; Edge registra su propio arranque automático | imagen `msedge.exe` anclada en Program Files (x86); clave anclada `HKU\<SID>\...\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_<32 hex>`; comando exacto con `--no-startup-window --win-session-start` | Quien sustituya `msedge.exe` en Program Files (x86) (exige administrador) podría reutilizar la entrada sin alerta de `100003` | `L`: 1 → 0 |
| `100018` | `100002` | `wazuh-agent.exe` abre `lsass.exe` con `0x1410` y `0x1fffff` (`H`, registros 3780, 3782, 3973, 3975; n = 4 en 2 ráfagas) | `100002` alerta por toda máscara con lectura o duplicación; el agente abre LSASS desde su propio código | ruta anclada de `wazuh-agent.exe`; `SYSTEM`; destino anclado; máscara `0x1410` o `0x1fffff`; todos los marcos bajo `C:\Windows` o `C:\Program Files (x86)\ossec-agent`; al menos un marco de `wazuh-agent.exe`, `syscollector.dll` o `sysinfo.dll` | Un módulo malicioso en disco dentro del proceso del agente (por ejemplo una DLL sustituida en `ossec-agent`, exige administrador) daría una pila permitida | `H`: 4 → 0 |
| `100019` | `100002` | `MsMpEng.exe` abre `lsass.exe` con `0x1010` (`H`, registro 4020; n = 1) | misma causa; `MsMpEng.exe` abre LSASS desde `mpengine.dll` | ruta anclada `C:\Program Files\Windows Defender\MsMpEng.exe`; `SYSTEM`; destino anclado; máscara exacta `0x1010`; pila solo de `C:\Windows` y de `mpengine.dll` en `Definition Updates\{GUID}`; al menos un marco de `mpengine.dll` | `0x1010` es la máscara clásica de volcado: la excepción depende de que `MsMpEng.exe` no ejecute código ajeno; n = 1 | `H`: 1 → 0 |
| `100020` | `100002` | `taskhostw.exe` abre `lsass.exe` con `0x1410` desde `dxdiagn.dll` (`H`, registro 5066; n = 1) | misma causa; la pila pasa por `DeviceDirectoryClient.dll` y `dxdiagn.dll`, módulos de Windows; el motivo funcional no se determinó | ruta anclada `C:\Windows\System32\taskhostw.exe`; `SYSTEM`; destino anclado; máscara exacta `0x1410`; todos los marcos bajo `C:\Windows`; marcos de `System32\DeviceDirectoryClient.dll` y `System32\dxdiagn.dll` | `taskhostw.exe` aloja tareas arbitrarias: una tarea maliciosa que además pase por esos dos módulos del sistema quedaría silenciada; n = 1 | `H`: 1 → 0 |
| `100021` | nativa `92900` (y puente `100011`) | `svchost.exe` (`tokenbroker.dll`) abre `lsass.exe` con `0x101000` (`H`: 4162 y 4236; `V`: 3886, 3944, 4619 y 4817; n = 6) | `92900` busca `(0x1010\|0x40)` sin ancla final y coincide por prefijo con `0x101000` (`SYNCHRONIZE` + consulta limitada), que no lee memoria | ruta anclada `C:\Windows\System32\svchost.exe`; `SYSTEM`; destino anclado; máscara exacta `0x101000`; todos los marcos bajo `C:\Windows` | Ninguno sobre el volcado de LSASS: la máscara anclada no concede lectura de memoria; solo se silencia una alerta de reconocimiento | `H`: 2 → 0; `V`: 4 → 0 |

### 6.1 Por qué se acepta `0x1fffff` en `100018`

* **Evidencia real:** 2 de las 2 ráfagas del agente en `H` (registros 3782 y 3975). Cada ráfaga son tres accesos consecutivos en menos de 40 ms: `0x1410`, `0x1000` (no alerta) y `0x1fffff` (registros 3780–3782 y 3973–3975). En ambas la pila del `0x1fffff` termina en `wazuh-agent.exe` (código del propio agente), la cuenta es `SYSTEM` y no hay marcos `UNKNOWN(...)`.
* **Lo que no está demostrado:** el motivo funcional de que el agente pida `PROCESS_ALL_ACCESS`. Solo se sabe que lo solicita su propio código.
* **Cómo se acota:** la máscara solo se acepta con ruta anclada, `SYSTEM`, pila íntegra de Windows o de `ossec-agent` y al menos un marco del agente. Los 12 casos límite de `100018` siguen alertando: ruta distinta, nombre distinto, prefijo y sufijo de ruta, `0x1010`, `0x143a`, marco `UNKNOWN` (con `0x1410` y con `0x1fffff`), usuario distinto de `SYSTEM`, módulo ajeno en disco, pila sin marco del agente y destino con otro nombre.
* **Alternativa descartada:** dejar `0x1fffff` como alerta de nivel 14: cada ráfaga del agente generaría una alerta crítica que L1 tendría que descartar a mano, que es la fatiga de alertas que busca evitar esta fase.

### 6.2 Máscaras de `100019` y decisión de diseño

Un borrador de trabajo de las excepciones (SHA-256 `82d7c6ab…`, sin versionar y ya descartado) aceptaba para Defender `0x1010` y `0x1410` y también una ruta moderna bajo `ProgramData\...\Platform\<versión>`. Solo `0x1010` desde `C:\Program Files\Windows Defender\MsMpEng.exe` se observó (n = 1), así que la versión final acepta únicamente eso. Con el conjunto de la Fase 5 se midió la diferencia entre ambas (tabla de la sección 9): el borrador pasa los 29 + 10 eventos de las Fases 3 y 4 y silencia los 13 falsos positivos, pero deja silenciados 16 de los 49 casos límite que deben seguir alertando.

Esos 16 casos son: cuenta de origen sin validar (`100018`, `100019`, `100020`, `100021`: 4), módulo ajeno en disco dentro de la pila (4), pila de `100018` sin ningún marco del agente (1), `0x1410` de Defender (1), ruta moderna de Defender (1), solo uno de los dos módulos de `100020` (1) y, en `100017`, hive `HKLM`, `Wow6432Node`, un solo indicador del comando y SID de `SYSTEM` (4). La versión final cierra los 16. El borrador no está en el repositorio, así que esta comparación concreta no se puede repetir desde él; la comparación con el commit de la Fase 4 (sección 9) sí.

### 6.3 `100021` cuelga también del puente `100011`

`100021` tiene como padres la nativa `92900` (flujo en vivo) y el puente `100011` (el de `wazuh-logtest`), igual que `100001`–`100004` cuelgan de sus puentes. El puente no coincide nunca con eventos de EventChannel, así que no tiene efecto en producción: solo hace que la prueba con el CLI oficial muestre la excepción en lugar del puente de nivel 0. Sin ese segundo padre el resultado sería el mismo sin alerta, pero la evidencia de `wazuh-logtest` no distinguiría el caso. Orden de evaluación: `100002` (nivel 14) se evalúa antes que `92900` (nivel 12), así que un `svchost.exe` con `0x1010` o `0x1410` sigue alertando con `100002` (casos límite `P5-LIM-100021-02` y `-04`).

---

## 7. Umbral SSH de `100005` y `100015` (6 líneas en 60 s)

| Dato medido (todo el archivo, 2026-11-26 a 2026-12-03) | Valor |
| :--- | :---: |
| Líneas SSH/PAM archivadas | 75 |
| Líneas de fallo legítimas (origen `127.0.0.1`, verificaciones locales del laboratorio anteriores a la emulación) | 3 (2 episodios) |
| Máximo de líneas de fallo legítimas en 60 s (todas las reglas) | 2 |
| Máximo en 60 s de la regla `5760` (la que cuenta `100015`) y de `5710` (la que cuenta `100005`) | 1 y 0 |
| Emulación de la Fase 3 (origen `172.19.0.6`, 2026-11-30 19:16Z) | 24 líneas, 15 de la regla `5710` en menos de 60 s |
| Sonda de laboratorio del 2026-12-03 05:19–05:20Z (mismo origen) | 18 líneas; generó 2 alertas vivas de `100005` (la primera a las 05:20:07Z) |
| Líneas SSH en `L` y en `V` | 0 |

**Decisión: el umbral no cambia.** No hay ningún falso positivo medido, el máximo legítimo (2 líneas en 60 s) queda muy por debajo de 6 y la emulación lo supera con holgura. Con 3 líneas legítimas no hay base para subirlo ni bajarlo. Se mantiene la limitación ya documentada: las reglas cuentan líneas de log y no intentos; con un usuario inexistente cada intento deja dos líneas `sshd`, por lo que el umbral equivale a 3 intentos. Pendiente para una futura calibración: medir el uso SSH legítimo de administración durante una ventana dedicada.

---

## 8. Matriz de confusión

Población: eventos de la ventana que cada regla puede examinar. TP: ataque conocido que alerta; FP: alerta sobre actividad legítima; TN: evento legítimo que no alerta; FN: ataque conocido que no alerta. «Antes» y «después» son los dos re-pasos de la sección 4.

### 8.1 `L`: sin ataques

| Familia de detección | Población | TP antes | FN antes | FP antes | TN antes | TP después | FN después | FP después | TN después |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100001 procesos PowerShell | 4 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 4 |
| 100002 y nativa 92900 (accesos a `lsass.exe`) | 225 | 0 | 0 | 0 | 225 | 0 | 0 | 0 | 225 |
| 100003 valores en claves Run | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| 100004 ejecuciones de `schtasks.exe` | 0 | — | — | — | — | — | — | — | — |
| 100014 tareas registradas (4698) | 0 | — | — | — | — | — | — | — | — |

### 8.2 `V`: sin ataques conocidos

| Familia de detección | Población | TP antes | FN antes | FP antes | TN antes | TP después | FN después | FP después | TN después |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100001 procesos PowerShell | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| 100002 y nativa 92900 (accesos a `lsass.exe`) | 527 | 0 | 0 | 4 | 523 | 0 | 0 | 0 | 527 |
| 100003 valores en claves Run | 0 | — | — | — | — | — | — | — | — |
| 100004 ejecuciones de `schtasks.exe` | 0 | — | — | — | — | — | — | — | — |
| 100014 tareas registradas (4698) | 0 | — | — | — | — | — | — | — | — |

### 8.3 `H`: con las emulaciones de la Fase 3

| Familia de detección | Población | TP antes | FN antes | FP antes | TN antes | TP después | FN después | FP después | TN después |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100001 procesos PowerShell | 9 | 1 | 0 | 0 | 8 | 1 | 0 | 0 | 8 |
| 100002 y nativa 92900 (accesos a `lsass.exe`) | 941 | 2 | 0 | 8 | 931 | 2 | 0 | 0 | 939 |
| 100003 valores en claves Run | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| 100004 ejecuciones de `schtasks.exe` | 2 | 1 | 0 | 0 | 1 | 1 | 0 | 0 | 1 |
| 100014 tareas registradas (4698) | 3 | 1 | 0 | 0 | 2 | 1 | 0 | 0 | 2 |

**Secuencia SSH (`100005`):** `H` contiene 1 secuencia de ataque (24 líneas: 16 de `sshd` y 8 de PAM): TP = 1 (2 alertas de `100005`), FN = 0, FP = 0 antes y después. No hay líneas SSH en `L` ni en `V`; en el resto del archivo los 2 episodios legítimos (3 líneas) no generaron ninguna alerta de `100005` ni de `100015` (TN = 2).

**Lectura:** los 13 falsos positivos (1 en `L`, 4 en `V`, 8 en `H`) pasan a 0 y los 6 verdaderos positivos de eventos de `H`, más las 2 alertas de SSH, se conservan. FN = 0 solo respecto a los ataques conocidos (Fase 3 y conjunto de regresión); no mide ataques desconocidos.

---

## 9. Prueba de no regresión

Conjunto: 29 eventos maliciosos de la Fase 3 (`detections/test-cases/t*.json`), 10 benignos de la Fase 4 (`phase4_benign_contrast_cases.json`) y 145 casos de la Fase 5 (`phase5_regression_variants.json`): 13 eventos reales que motivaron las excepciones (MOT, deben quedar silenciados), 49 variantes construidas que deben seguir alertando (LIM), 50 positivos (POS) y 33 negativos (NEG) de las reglas principales. Son 184 comprobaciones; cada una se evalúa sobre la regla final del último evento del caso.

| Entorno | Ruta | Cliente | Fase 3 (29) | Fase 4 (10) | Fase 5 MOT (13) | LIM (49) | POS (50) | NEG (33) | Total | Fallos |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Manager vivo | puente | socket | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Manager vivo | puente | cli | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | puente | socket | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | puente | cli | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | emulada | socket | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |
| Contenedor desechable | emulada | cli | 29/29 | 10/10 | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |

Consistencia entre el socket de `wazuh-logtest` y el CLI oficial `/var/ossec/bin/wazuh-logtest`: 156 de 156 conjuntos idénticos en cada una de las tres rutas y entornos.

Detección de las 5 técnicas en los eventos de ataque de la Fase 3 (cada técnica se detecta con la regla esperada):

| Técnica | Regla esperada | Detecciones esperadas disparadas (Fase 3) |
| :--- | :---: | :---: |
| `T1059.001` | `100001` | 1/1 |
| `T1003.001` | `100002` | 2/2 |
| `T1547.001` | `100003` | 1/1 |
| `T1053.005` | `100004` y `100014` | 2/2 |
| `T1110.001` | `100005` (6.º fallo) | 2/2 |

**La batería discrimina.** Ejecutada en la ruta emulada (socket y CLI con el mismo resultado) contra otros archivos de reglas, falla exactamente donde debe. Con las tres versiones pasan los 29 eventos de la Fase 3 y los 10 de la Fase 4; las diferencias están solo en la Fase 5:

| Reglas ejecutadas | MOT | LIM | POS | NEG | Total | Fallos |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `5227e9af` (commit, sin excepciones) | 0/13 | 49/49 | 50/50 | 33/33 | 171/184 | 13 |
| `82d7c6ab` (borrador de trabajo, sin versionar) | 13/13 | 33/49 | 50/50 | 33/33 | 168/184 | 16 |
| `935beb70` (finales) | 13/13 | 49/49 | 50/50 | 33/33 | 184/184 | 0 |

La re-emulación en vivo de las 5 técnicas en la VM (`emulation/atomic_test_matrix.md`) la ejecuta infraestructura a continuación; sus comandos y resultados esperados están en la última sección de `docs/evidence/phase5_baseline_alert_tuning.md`.

---

## 10. Riesgo residual

1. **Módulo malicioso en disco dentro de un proceso permitido.** Si un atacante con privilegios de administrador sustituye un módulo del agente, de Defender o de una tarea del sistema, la pila sería íntegra y la excepción lo silenciaría. Mitigaciones: permisos de esas carpetas y FIM de Wazuh sobre ellas (no configurado en esta fase).
2. **Pila falsificada.** La condición de la pila se apoya en los marcos que registra Sysmon; un atacante que controle el hilo podría falsificarlos. No se cubre.
3. **`msedge.exe` sustituido** en `C:\Program Files (x86)\Microsoft\Edge\Application` (exige administrador): `100017` silenciaría su entrada de arranque.
4. **Evidencia mínima:** `100017`, `100019` y `100020` descansan en 1 evento real cada una. Si aparecen variantes legítimas, las excepciones no coincidirán y la alerta saltará (fallo seguro: falso positivo y no punto ciego), y se recalibrarán con más línea base.
5. **Silenciar no es borrar:** el evento sigue en `archives.json` pero no genera alerta ni aparece en el Dashboard; su revisión exige buscar en los archivos.

---

## 11. Limitaciones y brechas conocidas

* **Ventana dedicada corta:** `L` dura 1 h 09 min 50 s y puede no capturar ruido periódico (tareas diarias, actualizaciones de firmas de Defender, mantenimiento nocturno). Las tres ventanas suman 8 h 59 min 03 s nominales.
* **Mismos datos para diseñar y medir:** `L` y `H` sirvieron para diseñar las excepciones y para medirlas; solo `V` (4 eventos de `100021`) es posterior al diseño. `100017` a `100020` no tienen eventos independientes.
* **Evidencia mínima (n = 1)** para `100017`, `100019` y `100020`; `100018` descansa en 4 eventos de 2 ráfagas separadas 82 s, y `V` no contiene ninguno de sus eventos.
* **Sin verificación de firma digital:** el evento 10 de Sysmon no la registra. La clasificación se basa en ruta, cuenta, pila y contexto temporal.
* **Falsos negativos solo frente a ataques conocidos** (las 5 técnicas de la Fase 3 y el conjunto de regresión).
* **SSH:** 3 líneas legítimas en todo el archivo, ninguna ventana con uso intensivo; el umbral queda sin validar frente a tráfico legítimo real.
* **Eventos que el re-paso no reproduce:** integridad del registro (FIM), SCA y control del agente.
* **Actividad de prueba del laboratorio:** la sonda SSH del 2026-12-03 05:19–05:20Z no forma parte de ninguna línea base.
* **Brecha de telemetría: canal `Microsoft-Windows-PowerShell/Operational`.** El snippet del agente (`infrastructure/agent-configs/ossec-windows-snippet.conf`) lo declara, pero entre el 2026-11-27 y el 2026-12-03 se archivaron 0 eventos de ese canal frente a 15614 de `Security`, 7381 de `Microsoft-Windows-Sysmon/Operational`, 313 de `Application` y 265 de `System`. `100001` depende de Sysmon EID 1 (`commandLine` y `originalFileName`), no de ese canal, así que la detección no se ve afectada; lo que falta es el contenido ya decodificado de los scripts (evento 4104). Lo revisará infraestructura.
* **Estado de la VM:** el equipo se reinició el 2026-12-03 a las 17:33Z; durante la recarga del Manager el agente `003` estaba desconectado. Las reglas finales se validaron con los eventos ya archivados y con la regresión; su disparo en vivo con tráfico nuevo de Windows depende de la re-emulación.
* **Incidencia previa de recarga y procedimiento limpio adoptado:** un reinicio directo intermedio del contenedor (2026-12-03 18:13:27Z) dejó `wazuh-db` sin arrancar durante 2 min 38 s (18:13:37Z–18:16:15Z), probablemente porque `wazuh-db-469.pid` seguía en el volumen y otro proceso del nuevo arranque reutilizó ese PID. Para evitarlo, la recarga definitiva del archivo final (`935beb70…`) se ejecutó mediante parada limpia previa de los demonios (`wazuh-control stop` a las 18:36:46Z, verificando 0 archivos `.pid` residuales) seguida de `docker restart soc-wazuh-manager` (18:37:52Z, `healthy` a las 18:38:19Z): `wazuh-db` (`pid: 483`) arrancó antes que `wazuh-analysisd` (`pid: 533`, `Total rules enabled: '7048'`), con 0 errores o avisos en `ossec.log` y emisión de la alerta centinela `100099` a las `2026-12-03T18:38:16.993+0000`. Las mediciones «después» de las secciones 4 y 8 y las seis ejecuciones de la no regresión de la sección 9 se ejecutaron contra este estado final (`935beb70…`).

---

## 12. Comandos reproducibles

Desde la raíz del repositorio (Git Bash o WSL):

```bash
# Antes y después sobre una ventana (mismos eventos, solo cambia el archivo de reglas)
git show HEAD:detections/wazuh-rules/local_rules.xml > reglas_antes.xml     # 5227e9af (commit de la Fase 4)
bash tuning/measure_window.sh alerts <inicio_UTC> <fin_UTC> vivo.json
bash tuning/measure_window.sh replay <inicio_UTC> <fin_UTC> reglas_antes.xml antes.json
bash tuning/measure_window.sh replay <inicio_UTC> <fin_UTC> detections/wazuh-rules/local_rules.xml despues.json
bash tuning/measure_window.sh compare antes.json despues.json

# Ventanas de este registro
#   L: 2026-12-01T18:18:35Z  2026-12-01T19:28:25Z
#   H: 2026-11-30T19:00:00Z  2026-12-01T00:30:00Z
#   V: 2026-12-03T03:00:00Z  2026-12-03T05:19:13Z

# No regresión (184 comprobaciones)
bash tuning/measure_window.sh regress-live                                          # Manager vivo
bash tuning/measure_window.sh regress-emulada detections/wazuh-rules/local_rules.xml  # árbol nativo, contenedor desechable
bash tuning/measure_window.sh regress-puente  detections/wazuh-rules/local_rules.xml  # ruta de wazuh-logtest, contenedor desechable
```

Los resúmenes JSON contienen solo datos agregados y anonimizados (equipo, usuario, SID e IP sustituidos por los marcadores de la Fase 4).

---

## 13. Archivos de la fase

| Archivo | Estado |
| :--- | :--- |
| `detections/wazuh-rules/local_rules.xml` | modificado: excepciones `100017` a `100021` |
| `detections/test-cases/phase5_regression_variants.json` | nuevo: 145 casos, 163 eventos, sanitizados |
| `tuning/measure_window.py`, `tuning/measure_window.sh` | nuevos: medición `alerts`, `replay`, `compare` y modos `regress-*` |
| `tuning/run_regression.py` | nuevo: ejecutor de la prueba de no regresión |
| `tuning/TUNING_LOG.md` | este registro (sustituye al esqueleto de la Etapa 1) |
| `tuning/.gitkeep`, `playbooks/.gitkeep` | eliminados: las carpetas ya tienen contenido |
| `playbooks/incident_response_playbook.md` | nuevo: playbook NIST SP 800-61 con las excepciones vigentes |
| `docs/evidence/phase5_baseline_alert_tuning.md` | nuevo: evidencia literal de la fase |
