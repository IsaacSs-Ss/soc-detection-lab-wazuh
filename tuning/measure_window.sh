#!/usr/bin/env bash
# Medición y regresión de las reglas locales de detección (Fase 5).
# Autor: Isaac Sánchez Samaniego
#
# Uso (desde la raíz del repositorio, en Git Bash o WSL):
#   bash tuning/measure_window.sh alerts          <inicio_UTC> <fin_UTC> [resumen.json]
#   bash tuning/measure_window.sh replay          <inicio_UTC> <fin_UTC> <reglas.xml> [resumen.json]
#   bash tuning/measure_window.sh compare         <antes.json> <despues.json>
#   bash tuning/measure_window.sh regress-emulada <reglas.xml>
#   bash tuning/measure_window.sh regress-puente  <reglas.xml>
#   bash tuning/measure_window.sh regress-live
# Opciones extra del script Python: ALERTS_OPTS="..." o REPLAY_OPTS="..." (p. ej. REPLAY_OPTS="--examples 4").
#
# alerts          Lee alerts/ y archives/ de soc-wazuh-manager en solo lectura: no toca las reglas ni reinicia el
#                 Manager; copia el script a /tmp del contenedor y lo borra al terminar.
# replay          Crea un contenedor desechable de la misma imagen (wazuh/wazuh-manager:4.9.2), sin red, con el volumen de
#                 logs del laboratorio montado en solo lectura y el archivo de reglas indicado. La regla 60000 se ajusta
#                 para aceptar el JSON de full_log, de modo que los eventos Windows recorren el mismo árbol de reglas nativas
#                 que en vivo (método validado en la Fase 4). El contenedor se elimina al terminar.
# compare         Compara dos resúmenes JSON con el Python del Manager (solo lectura).
# regress-emulada Prueba de no regresión (tuning/run_regression.py) en un contenedor desechable con el árbol nativo.
# regress-puente  Prueba de no regresión en un contenedor desechable con el ruleset oficial sin ajustar (lo que ve
#                 wazuh-logtest en el Manager).
# regress-live    Prueba de no regresión dentro del Manager vivo, con las reglas que tenga cargadas (ruta puente).
set -euo pipefail
export MSYS_NO_PATHCONV=1

MANAGER="${MANAGER:-soc-wazuh-manager}"
IMAGE="${IMAGE:-wazuh/wazuh-manager:4.9.2}"
LOGS_VOLUME="${LOGS_VOLUME:-infrastructure_wazuh_logs}"
REPLAY_CT="${REPLAY_CT:-soc-tuning-replay}"
PY=/var/ossec/framework/python/bin/python3
SCRIPT=tuning/measure_window.py
REGRESS=tuning/run_regression.py
CASES_DIR=detections/test-cases
CASES_FILES="t1059_001_powershell_encoded.json t1003_001_lsass_access.json t1547_001_registry_run_key.json t1053_005_scheduled_task.json t1110_001_ssh_bruteforce.json phase4_benign_contrast_cases.json phase5_regression_variants.json"

usage() { sed -n '5,12p' "$0" >&2; exit 1; }
[ -f "$SCRIPT" ] || { echo "Ejecuta el script desde la raíz del repositorio" >&2; exit 1; }

# start_container <reglas.xml> <ajustar_60000: yes|no> [montar_logs: yes|no]
start_container() {
  local rules="$1" patch="$2" logs="${3:-no}"
  [ -f "$rules" ] || { echo "No existe el archivo de reglas $rules" >&2; exit 1; }
  docker rm -f "$REPLAY_CT" >/dev/null 2>&1 || true
  trap 'docker rm -f "$REPLAY_CT" >/dev/null 2>&1 || true' EXIT
  if [ "$logs" = yes ]; then
    docker run -d --name "$REPLAY_CT" --network none --pull never -v "$LOGS_VOLUME:/lab-logs:ro" --entrypoint sleep "$IMAGE" infinity >/dev/null
  else
    docker run -d --name "$REPLAY_CT" --network none --pull never --entrypoint sleep "$IMAGE" infinity >/dev/null
  fi
  docker exec "$REPLAY_CT" bash -c '
    set -e
    cp -a /var/ossec/data_tmp/permanent/var/ossec/. /var/ossec/
    cp -a /var/ossec/data_tmp/exclusion/var/ossec/. /var/ossec/'
  if [ "$patch" = yes ]; then
    docker exec "$REPLAY_CT" bash -c '
      set -e
      f=/var/ossec/ruleset/rules/0575-win-base_rules.xml
      sed -i "/<rule id=\"60000\"/,/<\/rule>/{/<category>ossec<\/category>/d;s#<decoded_as>windows_eventchannel</decoded_as>#<decoded_as>json</decoded_as>#}" "$f"
      grep -A3 "<rule id=\"60000\"" "$f" | grep -q "<decoded_as>json</decoded_as>"'
  fi
  docker cp "$rules" "$REPLAY_CT:/var/ossec/etc/rules/local_rules.xml"
  docker exec "$REPLAY_CT" bash -c '
    set -e
    chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
    /var/ossec/bin/wazuh-analysisd -t
    /var/ossec/bin/wazuh-db
    /var/ossec/bin/wazuh-analysisd
    for i in $(seq 1 90); do [ -S /var/ossec/queue/sockets/logtest ] && exit 0; sleep 1; done
    echo "El motor de logtest no arrancó" >&2; exit 1'
  echo "Reglas cargadas: $rules (sha256 $(sha256sum "$rules" | cut -c1-64))"
}

# stage_regress <contenedor>: copia el ejecutor, el cliente de logtest y los casos a /tmp/regress del contenedor
stage_regress() {
  local ct="$1"
  docker exec "$ct" mkdir -p /tmp/regress/cases
  docker cp "$REGRESS" "$ct:/tmp/regress/run_regression.py"
  docker cp "$SCRIPT" "$ct:/tmp/regress/measure_window.py"
  for f in $CASES_FILES; do docker cp "$CASES_DIR/$f" "$ct:/tmp/regress/cases/$f"; done
}

mode="${1:-}"
[ $# -gt 0 ] && shift
case "$mode" in
  alerts)
    [ $# -ge 2 ] || usage
    start="$1"; end="$2"; out="${3:-}"
    docker cp "$SCRIPT" "$MANAGER:/tmp/measure_window.py"
    trap 'docker exec "$MANAGER" rm -f /tmp/measure_window.py /tmp/measure_summary.json' EXIT
    # shellcheck disable=SC2086
    docker exec "$MANAGER" "$PY" /tmp/measure_window.py alerts --start "$start" --end "$end" \
      --json /tmp/measure_summary.json ${ALERTS_OPTS:-}
    if [ -n "$out" ]; then docker cp "$MANAGER:/tmp/measure_summary.json" "$out"; fi
    ;;
  replay)
    [ $# -ge 3 ] || usage
    start="$1"; end="$2"; rules="$3"; out="${4:-}"
    start_container "$rules" yes yes
    docker cp "$SCRIPT" "$REPLAY_CT:/tmp/measure_window.py"
    # shellcheck disable=SC2086
    docker exec "$REPLAY_CT" "$PY" /tmp/measure_window.py replay --start "$start" --end "$end" \
      --logs-dir /lab-logs --json /tmp/measure_summary.json ${REPLAY_OPTS:-}
    if [ -n "$out" ]; then docker cp "$REPLAY_CT:/tmp/measure_summary.json" "$out"; fi
    ;;
  compare)
    [ $# -ge 2 ] || usage
    docker cp "$SCRIPT" "$MANAGER:/tmp/measure_window.py"
    docker cp "$1" "$MANAGER:/tmp/measure_before.json"
    docker cp "$2" "$MANAGER:/tmp/measure_after.json"
    trap 'docker exec "$MANAGER" rm -f /tmp/measure_window.py /tmp/measure_before.json /tmp/measure_after.json' EXIT
    docker exec "$MANAGER" "$PY" /tmp/measure_window.py compare /tmp/measure_before.json /tmp/measure_after.json
    ;;
  regress-emulada|regress-puente)
    [ $# -ge 1 ] || usage
    patch=no; [ "$mode" = regress-emulada ] && patch=yes
    start_container "$1" "$patch" no
    stage_regress "$REPLAY_CT"
    docker exec "$REPLAY_CT" "$PY" /tmp/regress/run_regression.py --cases-dir /tmp/regress/cases \
      --ruta "${mode#regress-}" --cliente ambos
    ;;
  regress-live)
    docker exec "$MANAGER" sh -c 'echo "Reglas activas en el Manager (sha256): $(sha256sum /var/ossec/etc/rules/local_rules.xml | cut -c1-64)"'
    trap 'docker exec "$MANAGER" rm -rf /tmp/regress' EXIT
    stage_regress "$MANAGER"
    docker exec "$MANAGER" "$PY" /tmp/regress/run_regression.py --cases-dir /tmp/regress/cases --ruta puente --cliente ambos
    ;;
  *)
    usage
    ;;
esac
