# Motor de triaje SOC (Fase 6)

**Autor:** Isaac Sánchez Samaniego

Convierte alertas de Wazuh en expedientes de ticket SOC L1: extrae los indicadores, los enriquece con
AbuseIPDB y VirusTotal sin filtrar topología interna, calcula una prioridad explicable y enlaza cada caso con
las fases NIST SP 800-61 de [`playbooks/incident_response_playbook.md`](../playbooks/incident_response_playbook.md).
Informe real de ejemplo: [`docs/evidence/sample_triage_report.md`](../docs/evidence/sample_triage_report.md).

```text
alerts.json / JSONL / .gz / stdin ──► ingestion ──► ioc_extractor ──► cti_client ──► playbook ──► reporter ──► .md + .json
 (nivel mínimo, JSON roto tolerado)    (alertas)    (IPs públicas,     (caché SQLite,  (escenario,   (prioridad,
                                                     SHA-256, dominios, TTL, reintentos, señales,      tiempos reales)
                                                     PowerShell -enc)   límite de tasa)  anclas)
```

## Uso

Desde la raíz del repositorio y con Python 3.12:

```bash
python -m venv .venv && source .venv/bin/activate          # en Windows: .venv\Scripts\activate
pip install -r automation/requirements.txt
python -m automation.triage_engine --input alerts.json --min-level 10 --output-dir automation/output
```

También se puede leer del Manager sin tocarlo, o trabajar sin red:

```bash
docker exec soc-wazuh-manager cat /var/ossec/logs/alerts/alerts.json | python -m automation.triage_engine --input -
python -m automation.triage_engine --input alerts.json --offline
```

| Opción | Efecto |
| :--- | :--- |
| `--input RUTA` | `alerts.json`, JSONL, arreglo JSON o `.gz` rotado; `-` lee la entrada estándar |
| `--min-level N` | severidad mínima (`rule.level`); por defecto `TRIAGE_MIN_ALERT_LEVEL` o `10` |
| `--output-dir DIR` | destino de `triage_report.md` y `triage_report.json` (por defecto `automation/output/`, ignorado en Git) |
| `--offline` | ninguna consulta externa; solo la caché local |
| `--report-name`, `--cache-db`, `--note` | nombre base de los informes, ruta de la caché y notas del operador |

Códigos de salida: `0` correcto, `1` fallo de lectura o escritura, `2` argumentos inválidos y `3` informe
generado pero con alguna alerta que no se pudo procesar (queda contada en el informe y en el registro).

## Configuración (solo por entorno o `.env` local)

| Variable | Por defecto | Uso |
| :--- | :--- | :--- |
| `TRIAGE_MIN_ALERT_LEVEL` | `10` | severidad mínima |
| `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY` | vacías | claves de API; sin ellas el motor funciona en modo degradado y lo declara |
| `CTI_HTTP_TIMEOUT_SECONDS` | `10` | tiempo de espera de cada petición (mínimo 0,5) |
| `CTI_CACHE_TTL_HOURS` | `24` | vigencia de la caché (`0` la desactiva) |
| `CTI_CACHE_DB_PATH` | `automation/.cti_cache.sqlite3` | base SQLite de la caché (ignorada en Git) |

`python -m` carga el primer `.env` que encuentre (directorio actual o raíz del repositorio) sin sobrescribir el
entorno ya definido. Los valores de ejemplo de `.env.example` se tratan como "sin clave". Las claves nunca se
escriben en código, informes ni registros.

## Decisiones de diseño

* **Nada no público sale del equipo.** Las IPs RFC 1918, loopback, link-local, multicast, CGNAT y reservadas se
  descartan con `ipaddress` antes de cualquier petición; solo viajan IPs públicas y SHA-256. Los dominios y las
  líneas de comando no se envían a nadie.
* **Degradación limpia.** Sin clave, con `--offline`, ante `HTTP 401/403`, `429`, `5xx`, tiempos de espera o
  caída de red, el indicador queda como "no verificado" con el motivo y el triaje continúa. Hay reintentos
  acotados (2, con espera exponencial; `429` solo si el proveedor da un `Retry-After` razonable), intervalo mínimo
  por proveedor y un interruptor que deja de consultar a un proveedor tras un error de clave, de cuota o tres
  fallos de red seguidos.
* **Caché SQLite con TTL.** Solo se guardan respuestas correctas; un fallo no se cachea. Si SQLite falla, la
  caché se desactiva y el triaje sigue.
* **Prioridad transparente.** Base de la tabla del playbook (o escala por `rule.level`), más +1 por recurrencia
  en 24 h, +1 por reputación maliciosa y P1 si el lote muestra un acceso SSH correcto posterior. Cada paso queda
  escrito en el ticket. Las señales automáticas son coincidencias de patrón de los pasos del playbook: el
  analista decide.
* **Contenido no confiable.** Descripciones, rutas y comandos de la alerta se escriben solo en código o bloques
  cercados; el contenido de `-EncodedCommand` se decodifica en memoria y nunca se ejecuta.
* **Sin API REST de Wazuh para alertas.** El servidor de Wazuh 4.9.2 no define ningún endpoint de alertas en su
  especificación OpenAPI (viven en `alerts.json` y en el Indexer), por eso la entrada es un archivo, un `.gz` o la
  entrada estándar.

Límites: las IPs de texto libre se buscan solo en IPv4; no se evalúa si el usuario afectado es administrador; la
equivalencia por técnica ATT&CK de las reglas nativas es aproximada (por ejemplo, `T1110` se enlaza al escenario SSH
aunque la alerta no sea de SSH) y el informe indica siempre cómo se asoció; los tiempos del informe son los de una
ejecución local y, con consultas reales, los dominan la red y el límite de tasa del proveedor.

## Pruebas y estilo

```bash
ruff check automation/
pytest automation/tests/ -v
```

Las pruebas usan respuestas simuladas: una guardia en `conftest.py` bloquea sockets, resolución DNS y esperas
reales, y ninguna prueba lee el `.env` del equipo.
