"""Prueba de no regresión de las reglas locales de detección (Fase 5).

Autor: Isaac Sánchez Samaniego

Se ejecuta DENTRO de un contenedor de Wazuh Manager 4.9.2 (el Manager o uno desechable) con el Python del
framework (/var/ossec/framework/python/bin/python3). Pasa por wazuh-logtest, en este orden:
  1. los eventos maliciosos de la Fase 3 (t*.json),
  2. los eventos benignos de contraste de la Fase 4 (phase4_benign_contrast_cases.json),
  3. el conjunto de la Fase 5 (phase5_regression_variants.json): eventos reales que motivaron las excepciones,
     variantes que deben seguir alertando y positivos y negativos de las reglas principales,
y comprueba la regla final de cada evento frente al resultado esperado.

Rutas de decodificación (la etiqueta --ruta solo selecciona las expectativas de los casos con "por_ruta"):
  puente   el JSON de full_log lo decodifica el decodificador json, como hace wazuh-logtest con el ruleset oficial;
           las reglas puente 100010 a 100013 sustituyen a la regla padre 60000.
  emulada  la regla 60000 del contenedor acepta el decodificador json, de modo que el evento recorre el mismo árbol
           de reglas nativas que en vivo (60000, 61603, 92xxx...). tuning/measure_window.sh la prepara.

Clientes: "socket" habla con el socket de wazuh-logtest (el mismo que usa el CLI); "cli" ejecuta el binario oficial
/var/ossec/bin/wazuh-logtest una vez por caso; "ambos" ejecuta los dos y comprueba que coinciden.

Uso: python3 run_regression.py --cases-dir /tmp/regress/cases --ruta puente|emulada [--cliente ambos] [--detalle]
Código de salida: 0 sin fallos, 1 con fallos.
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from measure_window import Logtest

DETECCION = {"100001", "100002", "100003", "100004", "100005", "100014", "100015"}

# Detecciones esperadas en los eventos maliciosos de la Fase 3 (índice del evento -> regla); el resto de eventos
# del archivo son contexto y no deben disparar ninguna regla local de detección.
FASE3 = {
    "t1059_001_powershell_encoded.json": ("T1059.001", {0: "100001"}),
    "t1003_001_lsass_access.json": ("T1003.001", {0: "100002", 1: "100002"}),
    "t1547_001_registry_run_key.json": ("T1547.001", {2: "100003"}),
    "t1053_005_scheduled_task.json": ("T1053.005", {1: "100004", 4: "100014"}),
    "t1110_001_ssh_bruteforce.json": ("T1110.001", {5: "100005", 11: "100005"}),
}


class ClienteSocket:
    nombre = "socket"

    def __init__(self):
        self.logtest = Logtest()

    def ejecutar(self, eventos):
        token, salida = None, []
        for texto in eventos:
            respuesta = self.logtest.process(texto, "stdin", token)
            token = respuesta.get("token")
            regla = (respuesta.get("output") or {}).get("rule") or {}
            salida.append((regla.get("id"), regla.get("level"), bool(respuesta.get("alert"))))
        self.logtest.close(token)
        return salida


class ClienteCli:
    nombre = "cli"

    def ejecutar(self, eventos):
        proc = subprocess.run(["/var/ossec/bin/wazuh-logtest"], input="\n".join(eventos) + "\n", capture_output=True,
                              text=True, timeout=180, check=False)
        texto = (proc.stdout or "") + (proc.stderr or "")
        bloques = [b for b in re.split(r"(?=\*\*Phase 1: Completed pre-decoding\.)", texto) if b.startswith("**Phase 1")]
        salida = []
        for bloque in bloques:
            m = re.search(r"\*\*Phase 3: Completed filtering \(rules\)\.\s*\n\s*id: '(\d+)'\s*\n\s*level: '(\d+)'", bloque)
            salida.append((m.group(1) if m else None, m.group(2) if m else None, "**Alert to be generated." in bloque))
        if len(salida) != len(eventos):
            raise RuntimeError(f"el CLI devolvió {len(salida)} bloques para {len(eventos)} eventos")
        return salida


def evaluar(esperado, ruta, obtenido):
    """True si el resultado (regla final, nivel, alerta) cumple lo esperado para la ruta indicada."""
    rid, _nivel, alerta = obtenido
    if "por_ruta" in esperado:
        esperado = esperado["por_ruta"].get(ruta, {})
    if "dispara" in esperado:
        return rid == esperado["dispara"] and alerta
    if "suprimido_por" in esperado:
        return rid == esperado["suprimido_por"] and not alerta
    if "final" in esperado:
        return rid == esperado["final"]
    if esperado.get("sin_regla_local"):
        return rid not in DETECCION
    return False


def cargar(ruta):
    with open(ruta, encoding="utf-8") as fh:
        return json.load(fh)


def ejecutar_cliente(cliente, directorio, ruta):
    """Devuelve (filas por conjunto, resultados crudos, detecciones esperadas disparadas por técnica)."""
    filas = collections.OrderedDict()
    crudos = {}
    tecnicas = collections.OrderedDict()

    def anotar(grupo, cid, ok, esperado, obtenido):
        filas.setdefault(grupo, []).append((cid, ok, esperado, obtenido))

    for nombre, (tecnica, esperadas) in FASE3.items():
        eventos = [e["full_log"] for e in cargar(os.path.join(directorio, nombre))]
        resultados = cliente.ejecutar(eventos)
        crudos[("fase3", nombre)] = resultados
        for i, obtenido in enumerate(resultados):
            esperado = {"dispara": esperadas[i]} if i in esperadas else {"sin_regla_local": True}
            ok = evaluar(esperado, ruta, obtenido)
            anotar("Fase 3 maliciosos", f"{nombre}[{i}]", ok, esperado, obtenido)
            if i in esperadas:
                hit = tecnicas.setdefault(tecnica, [0, 0, esperadas[i]])
                hit[1] += 1
                hit[0] += int(ok)
    for caso in cargar(os.path.join(directorio, "phase4_benign_contrast_cases.json"))["casos"]:
        resultados = cliente.ejecutar([e["full_log"] for e in caso["eventos"]])
        crudos[("fase4", caso["id"])] = resultados
        for i, obtenido in enumerate(resultados):
            anotar("Fase 4 benignos", f"{caso['id']}[{i}]", evaluar({"sin_regla_local": True}, ruta, obtenido), {"sin_regla_local": True}, obtenido)
    for caso in cargar(os.path.join(directorio, "phase5_regression_variants.json"))["casos"]:
        resultados = cliente.ejecutar([e["full_log"] for e in caso["eventos"]])
        crudos[("fase5", caso["id"])] = resultados
        anotar(f"Fase 5 {caso['tipo']}", caso["id"], evaluar(caso["esperado"], ruta, resultados[-1]), caso["esperado"], resultados[-1])
    return filas, crudos, tecnicas


def main():
    ap = argparse.ArgumentParser(description="Prueba de no regresión de las reglas locales (Fase 5)")
    ap.add_argument("--cases-dir", required=True, help="directorio con los JSON de detections/test-cases")
    ap.add_argument("--ruta", required=True, choices=["puente", "emulada"])
    ap.add_argument("--cliente", default="ambos", choices=["socket", "cli", "ambos"])
    ap.add_argument("--detalle", action="store_true", help="imprime una línea por caso")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    clientes = {"socket": [ClienteSocket], "cli": [ClienteCli], "ambos": [ClienteSocket, ClienteCli]}[args.cliente]
    todos = {}
    fallos_totales = 0
    for clase in clientes:
        cliente = clase()
        filas, crudos, tecnicas = ejecutar_cliente(cliente, args.cases_dir, args.ruta)
        todos[cliente.nombre] = crudos
        print(f"\n=== ruta={args.ruta} cliente={cliente.nombre}")
        fallos = []
        total_ok = total_n = 0
        for grupo, rows in filas.items():
            n_ok = sum(1 for r in rows if r[1])
            total_ok += n_ok
            total_n += len(rows)
            print(f"{grupo}: {n_ok}/{len(rows)}")
            for cid, ok, esperado, obtenido in rows:
                if args.detalle:
                    print(f"   {'OK ' if ok else 'FALLO'} {cid}: esperado {esperado} -> regla {obtenido[0]} (nivel {obtenido[1]}, alerta={obtenido[2]})")
                if not ok:
                    fallos.append((grupo, cid, esperado, obtenido))
        print("Detección por técnica en los eventos de ataque de la Fase 3:")
        for tecnica, (hits, total, _regla) in tecnicas.items():
            print(f"   {tecnica}: {hits}/{total} detecciones esperadas disparadas")
        print(f"TOTAL: {total_ok}/{total_n} eventos o casos conformes | FALLOS: {len(fallos)}")
        for grupo, cid, esperado, obtenido in fallos:
            print(f"   !! {grupo} {cid}: esperado {esperado} -> obtenido {obtenido}")
        fallos_totales += len(fallos)
    if len(clientes) == 2:
        difs = 0
        for clave, a in todos["socket"].items():
            b = todos["cli"][clave]
            if [(x[0], x[2]) for x in a] != [(x[0], x[2]) for x in b]:
                difs += 1
                print(f"   !! los clientes discrepan en {clave}: socket={a} cli={b}")
        print(f"\nConsistencia del socket frente al CLI oficial (ruta {args.ruta}): {len(todos['socket']) - difs}/{len(todos['socket'])} conjuntos idénticos")
        fallos_totales += difs
    sys.exit(1 if fallos_totales else 0)


if __name__ == "__main__":
    main()
