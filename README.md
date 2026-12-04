# Laboratorio SOC Empresarial, Detection Engineering y Triaje Automatizado (Wazuh + Sigma + Python SOAR)

**Autor:** Isaac Sánchez Samaniego  
**Estado del Proyecto:** **Completado (Fases 1 a 6 verificadas de extremo a extremo)**  
**Gobernanza y CI:** [Alcance Ético y Aislamiento (`DISCLAIMER.md`)](DISCLAIMER.md) · [Política de Seguridad y OPSEC (`SECURITY.md`)](SECURITY.md) · [Pipeline CI Detection-as-Code (`ci-validation.yml`)](.github/workflows/ci-validation.yml) · [Arquitectura y ADRs (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)

---

## 1. Resumen Ejecutivo (Lectura en 60 Segundos)

Desplegar un SIEM con reglas predeterminadas deja dos brechas habituales en operaciones de seguridad: **puntos ciegos ante técnicas reales de post-explotación** (por carecer de telemetría granular de procesos, memoria y registro) y **fatiga de alertas en Nivel 1** (por falta de calibración verificable sobre actividad legítima).

Este repositorio implementa y verifica de extremo a extremo un flujo empresarial de **Detection-as-Code** y **triaje automatizado SOAR** sobre **Wazuh v4.9.2**:

* **Infraestructura SIEM endurecida y segmentada:** Clúster Wazuh (*Manager*, *Indexer*, *Dashboard*) en Docker con puertos de gestión confinados a `127.0.0.1`, ingesta TLS (`1514/TCP`) aislada en red privada *Host-Only* sin salida a Internet para el endpoint Windows (**Sysmon + Security EventChannel**) y contenedor Linux instrumentado (**Auditd / precarga `execve` + OpenSSH**).
* **Detection Engineering trazable (MITRE ATT&CK → Sigma → Wazuh XML):** Emulación controlada de **5 técnicas ATT&CK**, codificadas en **5 archivos / 7 reglas Sigma YAML** (`sigma check` con `0` errores) y traducidas a reglas personalizadas en [`detections/wazuh-rules/local_rules.xml`](detections/wazuh-rules/local_rules.xml) (`100001–100005`, `100014`, `100015`).
* **Calibración quirúrgica sin pérdida de detección:** Auditoría reproducible de **`24,833` eventos** en **`3` ventanas reales no solapadas (`8 h 59 min 03 s`)**, reduciendo los **falsos positivos observados de `13` a `0` (`100 %` eliminados)** mediante **5 excepciones hijas nivel `0` (`100017–100021`)** ancladas por ruta, cuenta, máscara de acceso y pila completa `callTrace`, conservando el **`100 %` de verdaderos positivos (`FN = 0`)** y superando **`184/184` casos** de no regresión.
* **Motor Python SOAR L1 con filtro OPSEC y Playbook NIST SP 800-61:** Paquete modular [`automation/triage_engine/`](automation/triage_engine/) respaldado por **`577/577` pruebas unitarias aprobadas (`pytest`, `99 %` de cobertura, `0` errores en `ruff`)** que ingiere alertas desde `alerts.json`, `.gz` o `stdin`, descarta IPs no globales vía `ipaddress` antes de consultar **AbuseIPDB** y **VirusTotal** (con caché SQLite + TTL y degradación limpia), calcula prioridad explicable y genera tickets enlazados a [`playbooks/incident_response_playbook.md`](playbooks/incident_response_playbook.md) en **`0.000326 s` de media por alerta** (CPU local sin red).

---

## 2. Métricas Reales Verificadas

> Todas las cifras siguientes proceden de mediciones reproducibles documentadas en las evidencias del repositorio; no se incluyen estimaciones teóricas.

| Dominio Operativo | Métrica Medida en Laboratorio | Resultado Verificado | Evidencia Primaria |
| :--- | :--- | :--- | :--- |
| **Cobertura ATT&CK y Reglas** | Técnicas emuladas y portabilidad *Detection-as-Code* | **`5` técnicas ATT&CK** · **`5` archivos / `7` reglas Sigma** (`sigma check`: `0` errores) · **`7` reglas de alerta Wazuh** (`100001–100005`, `100014`, `100015`) + **`5` excepciones nivel `0`** (`100017–100021`) | [`phase3_adversary_emulation.md`](docs/evidence/phase3_adversary_emulation.md) · [`phase4_sigma_wazuh_detections.md`](docs/evidence/phase4_sigma_wazuh_detections.md) |
| **Corpus de Validación** | Casos de ataque, contraste benigno y frontera | **`184` casos totales**: `29` eventos maliciosos (Fase 3) + `10` benignos de contraste (Fase 4) + `145` variantes de regresión y casos límite (Fase 5) | [`detections/test-cases/`](detections/test-cases/) |
| **Volumen Auditado (Fase 5)** | Telemetría real re-evaluada en ventanas no solapadas | **`24,833` eventos** en **`3` ventanas (`8 h 59 min 03 s`)**: `L = 8,092` (`1 h 09 min 50 s`), `H = 10,981` (`5 h 30 min 00 s`), `V = 5,760` (`2 h 19 min 13 s`) | [`phase5_baseline_alert_tuning.md`](docs/evidence/phase5_baseline_alert_tuning.md) |
| **Reducción de Falsos Positivos** | Impacto antes vs. después de `100017–100021` | **`13 → 0` falsos positivos (`100 %` de reducción sobre FP observados)**: `1 → 0` en `L`, `8 → 0` en `H`, `4 → 0` en `V` | [`tuning/TUNING_LOG.md`](tuning/TUNING_LOG.md) |
| **Retención de Detección y No Regresión** | Verdaderos positivos y suite multi-entorno | **`100 %` TP conservados (`8/8` alertas reales de ataque en `H`, `FN = 0`)** · **`184/184` casos aprobados** en `6` modos (socket y CLI oficial) | [`tuning/run_regression.py`](tuning/run_regression.py) · [`phase5_baseline_alert_tuning.md`](docs/evidence/phase5_baseline_alert_tuning.md) |
| **Calidad del Motor SOAR (Fase 6)** | Pruebas unitarias herméticas y análisis estático | **`577/577` pruebas aprobadas en `pytest`** (`0` omitidas, solo *mocks*, **`99 %` de cobertura** en `automation/triage_engine/`) · **`0` errores en `ruff check`** | [`automation/tests/`](automation/tests/) · [`automation/README.md`](automation/README.md) |
| **Protección OPSEC y Tiempo de Triaje** | Filtrado pre-CTI y latencia de procesamiento en CPU local | **`1` IP privada (`172.19.0.6` ×4 apariciones) descartada** antes de red · **`0.000326 s` media/alerta** (mediana `0.000141 s`, máx. `0.001585 s`, lote de `9` alertas en `0.003730 s` sin red) | [`docs/evidence/sample_triage_report.md`](docs/evidence/sample_triage_report.md) |

---

## 3. Flujo de Datos de Extremo a Extremo

```text
[1. EMULACIÓN CONTROLADA]  Atomic Red Team + Fuerza Bruta SSH (T1059.001, T1003.001, T1547.001, T1053.005, T1110.001)
            |
            v
[2. TELEMETRÍA ENDPOINT]   Windows 11 (Sysmon EID 1/10/13 + Security 4698)  |  Linux (Auditd/execve + OpenSSH auth.log)
            |              -- Transporte cifrado 1514/TCP confinado a interfaz Host-Only y red interna Docker --
            v
[3. MOTOR SIEM / XDR]      Wazuh Manager v4.9.2 (local_rules.xml traducidas desde Sigma YAML: 100001–100005, 100014, 100015)
            |              -- Indexación OpenSearch TLS (9200/TCP) y Dashboard HTTPS (443/TCP exclusivo en 127.0.0.1) --
            v
[4. CALIBRACIÓN (TUNING)]  Excepciones hijas nivel 0 (100017–100021) validadas por ruta + cuenta + máscara + callTrace
            |              -- 13 -> 0 falsos positivos en 24,833 eventos reales sin degradar verdaderos positivos --
            v
[5. MOTOR PYTHON SOAR]     Ingesta directa (alerts.json / .gz / stdin) -> Filtro OPSEC (ipaddress) -> AbuseIPDB & VirusTotal
            |              -- Caché SQLite con TTL, reintentos/circuit-breaker y degradación controlada sin clave o offline --
            v
[6. RESPUESTA SOC L1]      Expedientes Markdown + JSON priorizados (P1–P4) enlazados al Playbook NIST SP 800-61
```

---

## 4. Matriz de Cobertura MITRE ATT&CK

| Técnica MITRE ATT&CK | Táctica | Fuente de Telemetría | Regla(s) Sigma (`detections/sigma/`) | Reglas Wazuh (`local_rules.xml`) | Excepciones Quirúrgicas (`level="0"`) | Playbook NIST SP 800-61 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`T1059.001`**<br/>PowerShell (`EncodedCommand`) | Execution | Windows Sysmon `EID 1` | [`t1059_001_powershell_encoded.yml`](detections/sigma/t1059_001_powershell_encoded.yml) *(1 regla)* | `100001` (nivel `12`) | — *(0 FP observados)* | [§3.2](playbooks/incident_response_playbook.md) |
| **`T1003.001`**<br/>LSASS Memory Access | Credential Access | Windows Sysmon `EID 10` | [`t1003_001_lsass_memory_access.yml`](detections/sigma/t1003_001_lsass_memory_access.yml) *(1 regla)* | `100002` (nivel `14`) + nativa `92900` (nivel `12`) | `100018` (`wazuh-agent.exe`), `100019` (`MsMpEng.exe`), `100020` (`taskhostw.exe`), `100021` (`svchost.exe` `0x101000` sobre `92900`) | [§3.1](playbooks/incident_response_playbook.md) |
| **`T1547.001`**<br/>Registry Run Keys / Startup | Persistence, Privilege Escalation | Windows Sysmon `EID 13` | [`t1547_001_registry_run_keys_persistence.yml`](detections/sigma/t1547_001_registry_run_keys_persistence.yml) *(1 regla)* | `100003` (nivel `10`) + agrupador `100016` (nivel `0`) | `100017` (`msedge.exe` `MicrosoftEdgeAutoLaunch_*`) | [§3.3](playbooks/incident_response_playbook.md) |
| **`T1053.005`**<br/>Scheduled Task | Execution, Persistence, Privilege Escalation | Windows Sysmon `EID 1` + Security `4698` | [`t1053_005_scheduled_task_suspicious.yml`](detections/sigma/t1053_005_scheduled_task_suspicious.yml) *(2 reglas)* | `100004` (nivel `10`, `schtasks.exe`) y `100014` (nivel `10`, `EID 4698`) | — *(0 FP observados)* | [§3.4](playbooks/incident_response_playbook.md) |
| **`T1110.001`**<br/>SSH Password Guessing | Credential Access | Linux OpenSSH (`auth.log`) + `auditd` (`execve`) | [`t1110_001_ssh_brute_force.yml`](detections/sigma/t1110_001_ssh_brute_force.yml) *(2 reglas: base + correlación)* | `100005` (nivel `10`, usuarios inválidos, `6` en `60 s`) y `100015` (nivel `10`, usuarios válidos, `6` en `60 s`) | — *(0 FP en 75 eventos SSH/PAM)* | [§3.5](playbooks/incident_response_playbook.md) |

*Reglas auxiliares en `local_rules.xml`:* `100010–100013` (puentes `decoded_as json` nivel `0` exclusivos para replay determinista en `wazuh-logtest`) y `100099` (centinela nivel `3` de verificación de carga del ruleset).

---

## 5. Hoja de Progreso Verificada por Fase

| Fase | Entregables Técnicos y Documentales | Evidencia Verificable | Estado |
| :--- | :--- | :--- | :---: |
| **Fase 1** | Clúster Wazuh v4.9.2 endurecido en Docker, rotación cero-secretos (`setup-lab-env.ps1`), segmentación *Host-Only* / `127.0.0.1` y [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | [`docs/evidence/phase1_cluster_health.md`](docs/evidence/phase1_cluster_health.md) | **Completada** |
| **Fase 2** | Instrumentación avanzada en Windows (`Sysmon` + `Security 4698` + Wazuh Agent) y contenedor Linux (`auditd` / relé `execve` + `OpenSSH`) | [`docs/evidence/phase2_endpoint_telemetry.md`](docs/evidence/phase2_endpoint_telemetry.md) | **Completada** |
| **Fase 3** | Emulación controlada de las 5 técnicas MITRE ATT&CK ([`emulation/atomic_test_matrix.md`](emulation/atomic_test_matrix.md)) y extracción de 29 eventos sanitizados | [`docs/evidence/phase3_adversary_emulation.md`](docs/evidence/phase3_adversary_emulation.md) | **Completada** |
| **Fase 4** | 5 archivos / 7 reglas Sigma YAML, traducción a `local_rules.xml`, 10 casos benignos de contraste y validación en `wazuh-logtest` | [`docs/evidence/phase4_sigma_wazuh_detections.md`](docs/evidence/phase4_sigma_wazuh_detections.md) | **Completada** |
| **Fase 5** | Auditoría de 24,833 eventos en 3 ventanas, excepciones `100017–100021` (`13 → 0` FP), [`tuning/TUNING_LOG.md`](tuning/TUNING_LOG.md), [`playbooks/incident_response_playbook.md`](playbooks/incident_response_playbook.md) y arnés `184/184` | [`docs/evidence/phase5_baseline_alert_tuning.md`](docs/evidence/phase5_baseline_alert_tuning.md) | **Completada** |
| **Fase 6** | Motor Python SOAR ([`automation/triage_engine/`](automation/triage_engine/)), filtro OPSEC, caché SQLite CTI, `577/577` tests en `pytest` y validación CI ([`ci-validation.yml`](.github/workflows/ci-validation.yml)) | [`docs/evidence/sample_triage_report.md`](docs/evidence/sample_triage_report.md) | **Completada** |

---

## 6. Estructura Real del Repositorio

```text
soc-detection-lab-wazuh/
├── README.md                                   # Portada ejecutiva, métricas verificadas y guía rápida
├── DISCLAIMER.md                               # Alcance ético, autorización y contención de red
├── SECURITY.md                                 # Política OPSEC, gestión de secretos y reporte responsable
├── LICENSE                                     # Licencia del repositorio
├── .env.example                                # Plantilla sin secretos para Docker y motor Python SOAR
├── .github/
│   ├── pull_request_template.md                # Lista de control OPSEC y QA previa a integración
│   └── workflows/ci-validation.yml             # Pipeline CI: YAML, XML/Wazuh, higiene de secretos, Ruff y Pytest
├── infrastructure/
│   ├── docker-compose.yml                      # Stack Wazuh v4.9.2 single-node con binding por interfaz
│   ├── generate-indexer-certs.yml              # Generación local de certificados mTLS/TLS (ignorados en Git)
│   ├── config/                                 # wazuh_manager.conf, opensearch_dashboards.yml e internal_users.yml.template
│   ├── sysmon/sysmon-config.xml                # Configuración Sysmon orientada a T1059.001, T1003.001, T1547.001 y T1053.005
│   ├── agent-configs/ossec-windows-snippet.conf# Colección EventChannel Sysmon y Security 4698 en Windows
│   ├── linux-endpoint/                         # Contenedor Ubuntu con Wazuh Agent, OpenSSH y colector execve
│   └── scripts/                                # Automatización PowerShell de entorno (.env/bcrypt) y agente Windows
├── emulation/
│   └── atomic_test_matrix.md                   # Matriz reproducible de emulación MITRE ATT&CK y limpieza post-prueba
├── detections/
│   ├── sigma/                                  # 5 archivos YAML (7 reglas Sigma validadas con sigma check)
│   ├── wazuh-rules/local_rules.xml             # Reglas 100001–100005, 100014–100015, puentes 100010–100013 y tuning 100017–100021
│   └── test-cases/                             # 29 eventos de ataque, 10 benignos de contraste y 145 variantes de Fase 5
├── tuning/
│   ├── TUNING_LOG.md                           # Justificación técnica, matrices TP/FP/TN/FN y riesgo residual
│   ├── measure_window.py                       # Re-evaluación determinista de ventanas de archives.json
│   ├── measure_window.sh                       # Envoltorio reproducible de comparación antes/después
│   └── run_regression.py                       # Arnés automatizado de no regresión (184/184 casos)
├── playbooks/
│   └── incident_response_playbook.md           # Procedimientos SOC L1 alineados a NIST SP 800-61 Rev. 2
├── automation/
│   ├── README.md                               # Documentación técnica y CLI del motor SOAR
│   ├── requirements.txt                        # Dependencias fijadas del motor de triaje
│   ├── ruff.toml                               # Reglas de estilo y calidad estática Python
│   ├── triage_engine/                          # Ingesta, extractor OPSEC de IoCs, cliente CTI SQLite, playbook y reporter
│   └── tests/                                  # 577 pruebas unitarias herméticas (sin red ni esperas reales)
└── docs/
    ├── ARCHITECTURE.md                         # Topología de red, matriz de puertos y registros ADR-01 a ADR-06
    └── evidence/                               # Evidencias verificables y sanitizadas de las Fases 1 a 6
```

---

## 7. Guía Rápida Reproducible

### 7.1 Despliegue del Clúster SIEM Endurecido (Fases 1–2)

```powershell
# 1. Generar .env aleatorio (UTF-8 sin BOM), certificados TLS y hashes bcrypt locales
pwsh -ExecutionPolicy Bypass -File .\infrastructure\scripts\setup-lab-env.ps1

# 2. Levantar el stack Wazuh v4.9.2 y el endpoint Linux instrumentado
docker compose --env-file .\.env -f .\infrastructure\docker-compose.yml up -d
```

### 7.2 Validación de Reglas y Batería de No Regresión (Fases 4–5)

```bash
# Validar sintaxis del motor de análisis dentro del contenedor Wazuh Manager
docker exec -i soc-wazuh-manager /var/ossec/bin/wazuh-analysisd -t

# Ejecutar la batería completa de no regresión (184 casos: Fase 3 + Fase 4 + Fase 5)
python tuning/run_regression.py
```

### 7.3 Ejecución del Motor Python de Triaje SOAR y Pruebas (Fase 6)

```bash
# Instalar dependencias de ejecución y desarrollo en un entorno virtual Python 3.12+
python -m venv .venv
# Linux/macOS: source .venv/bin/activate  |  Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r automation/requirements.txt ruff pytest

# Reproducir el informe de triaje sobre el lote real sanitizado (modo sin claves o --offline)
python -m automation.triage_engine \
  --input docs/evidence/sample_triage_input.jsonl \
  --output-dir docs/evidence \
  --report-name sample_triage_report

# Canalizar alertas directamente desde el contenedor en solo lectura sin escribir en el Manager
docker exec soc-wazuh-manager cat /var/ossec/logs/alerts/alerts.json | python -m automation.triage_engine --input - --offline

# Ejecutar linter estático y las 577 pruebas unitarias herméticas
ruff check automation/
pytest automation/tests/ -v
```
