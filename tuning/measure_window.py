"""Medición de alertas por ventana UTC para la calibración de la Fase 5.

Autor: Isaac Sánchez Samaniego

Se ejecuta DENTRO de un contenedor de Wazuh Manager 4.9.2 con su Python
(/var/ossec/framework/python/bin/python3) y solo imprime resúmenes agregados y
anonimizados: nunca vuelca eventos crudos de alerts.json ni de archives.json.

Modos:
  alerts   Cuenta las alertas generadas en vivo (alerts/) dentro de la ventana.
  replay   Vuelve a pasar los eventos de la ventana (archives/) por el motor de
           wazuh-logtest del contenedor donde se ejecuta y cuenta el resultado.
           Sirve para medir el "antes" y el "después" sobre exactamente los
           mismos eventos.
  compare  Compara dos resúmenes JSON (por ejemplo, antes y después).

Ambos modos de medición calculan además las poblaciones de eventos de cada
familia de detección (base para los verdaderos negativos de la matriz).

Ejemplos (dentro del contenedor):
  python3 measure_window.py alerts --start 2026-11-30T19:00:00Z --end 2026-12-01T00:30:00Z
  python3 measure_window.py replay --start ... --end ... --logs-dir /lab-logs --json /tmp/antes.json
  python3 measure_window.py compare /tmp/antes.json /tmp/despues.json
"""
import argparse
import collections
import contextlib
import datetime as dt
import gzip
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

# Reglas observadas por defecto: rango local de la Fase 4/5 y reglas nativas relacionadas.
LOCAL_RANGE = (100001, 100029)
NATIVE_WATCH = {
    "92057", "92071",                 # PowerShell codificado (nativas)
    "92900",                          # acceso a LSASS (nativa)
    "92301", "92302", "92303",        # claves Run (nativas)
    "60228",                          # Security 4698 genérica
    "5503", "5710", "5712", "5716",   # SSH / PAM: fallos y correlaciones nativas
    "5720", "5760", "5763", "40112",
}

# Marcadores de anonimización (los mismos de la Fase 4).
HOST_MARK = "WIN11-SOC-01"
USER_MARK = "corp_user"
SID_MARK = "S-1-5-21-3623811015-3361044348-30300820"
WIN_IP_MARK = "192.168.56.101"
BUILTIN_USERS = {"system", "local service", "network service", "public", "default", "default user",
                 "all users", "anonymous logon", "-", USER_MARK}
VIRTUAL_ACCOUNT = re.compile(r"(?i)^(?:dwm|umfd)-\d+$")
BUILTIN_DOMAINS = {"nt authority", "nt service", "window manager", "font driver host", "builtin",
                   "workgroup", "iis apppool"}

LOGTEST_SOCKET = "/var/ossec/queue/sockets/logtest"


# --------------------------------------------------------------------------- utilidades
def parse_utc(value):
    value = value.strip().replace("Z", "+00:00")
    stamp = dt.datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise SystemExit(f"La marca {value!r} debe indicar UTC (sufijo Z)")
    # El Python del Manager es 3.10: dt.UTC no existe todavía.
    return stamp.astimezone(dt.timezone.utc)  # noqa: UP017


def event_time(event):
    try:
        return dt.datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
    except (KeyError, ValueError):
        return None


def day_files(logs_dir, kind, start, end):
    """Archivos diarios que cubren la ventana. kind: 'alerts' o 'archives'."""
    prefix = "ossec-alerts" if kind == "alerts" else "ossec-archive"
    files, missing = [], []
    day = start.date()
    while day <= end.date():
        base = os.path.join(logs_dir, kind, str(day.year), MONTHS[day.month - 1], f"{prefix}-{day.day:02d}.json")
        if os.path.exists(base):
            files.append(base)
        elif os.path.exists(base + ".gz"):
            files.append(base + ".gz")
        else:
            missing.append(os.path.basename(base))
        day += dt.timedelta(days=1)
    return files, missing


def read_events(paths, start, end, agents):
    for path in paths:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                stamp = event_time(event)
                if stamp is None or not (start <= stamp < end):
                    continue
                if agents and (event.get("agent") or {}).get("id") not in agents:
                    continue
                yield event


def watched(rule_id, extra):
    if rule_id is None:
        return False
    if rule_id in NATIVE_WATCH or rule_id in extra:
        return True
    return rule_id.isdigit() and LOCAL_RANGE[0] <= int(rule_id) <= LOCAL_RANGE[1]


# --------------------------------------------------------------------- anonimización
class Anonymizer:
    """Sustituye equipos, usuarios, SID e IP reales por los marcadores de la Fase 4.
    Los valores reales se aprenden de los propios eventos; no se escriben en el código."""

    def __init__(self):
        self.hosts = set()
        self.users = set()

    def learn(self, event):
        win = (event.get("data") or {}).get("win")
        if not win:
            return
        computer = (win.get("system") or {}).get("computer")
        if computer:
            self.hosts.add(computer.split(".")[0])
        for key, value in (win.get("eventdata") or {}).items():
            if not isinstance(value, str):
                continue
            if key.lower().endswith("user") or key in ("subjectUserName", "targetUserName"):
                name = re.split(r"\\+", value)[-1].strip()
                domain = re.split(r"\\+", value)[0].strip().lower() if "\\" in value else ""
                if name and not name.endswith("$") and name.lower() not in BUILTIN_USERS \
                        and domain not in BUILTIN_DOMAINS and name.lower() not in BUILTIN_DOMAINS \
                        and not VIRTUAL_ACCOUNT.match(name):
                    self.users.add(name)
            for match in re.finditer(r"(?i)[a-z]:\\+users\\+([^\\\"']+)", value):
                name = match.group(1)
                if name.lower() not in BUILTIN_USERS:
                    self.users.add(name)

    def clean(self, text):
        if not text:
            return text
        for host in sorted(self.hosts, key=len, reverse=True):
            text = re.sub(re.escape(host), HOST_MARK, text, flags=re.IGNORECASE)
        for user in sorted(self.users, key=len, reverse=True):
            text = re.sub(r"(?<![\w-])" + re.escape(user) + r"(?![\w-])", USER_MARK, text,
                          flags=re.IGNORECASE)
        text = re.sub(r"S-1-5-21-\d+-\d+-\d+", SID_MARK, text)

        def fix_ip(match):
            try:
                addr = ipaddress.ip_address(match.group(0))
            except ValueError:
                return match.group(0)
            if addr.is_loopback or addr in ipaddress.ip_network("172.16.0.0/12"):
                return match.group(0)
            if addr in ipaddress.ip_network("192.168.0.0/16"):
                return WIN_IP_MARK
            return "<IP>"

        return re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", fix_ip, text)


# ---------------------------------------------------------- clave de agrupación
def short(value, size):
    value = re.sub(r"\\{2,}", r"\\", value or "").replace('\\"', '"')
    return value if len(value) <= size else value[: size - 3] + "..."


def event_ref(event):
    """Referencia corta de un evento: fecha y hora UTC y, si existe, eventRecordID de Windows."""
    stamp = (event.get("timestamp") or "")[5:19]
    record = (((event.get("data") or {}).get("win") or {}).get("system") or {}).get("eventRecordID")
    return f"{stamp}Z#{record}" if record else f"{stamp}Z"


def group_key(event):
    """Clave de agrupación: agente + descripción del evento (imagen, destino, máscara o argumento)."""
    return f"[{(event.get('agent') or {}).get('id', '?')}] {describe_event(event)}"


def describe_event(event):
    data = event.get("data") or {}
    win = data.get("win")
    if win:
        system = win.get("system") or {}
        ed = win.get("eventdata") or {}
        channel, eid = system.get("channel", ""), system.get("eventID", "")
        if channel.endswith("Sysmon/Operational"):
            if eid == "1":
                return (f"EID1 {short(ed.get('image'), 90)} | padre {short(ed.get('parentImage'), 70)}"
                        f" | {short(ed.get('commandLine'), 150)}")
            if eid == "10":
                return (f"EID10 {short(ed.get('sourceImage'), 90)} -> {short(ed.get('targetImage'), 60)}"
                        f" | GrantedAccess {ed.get('grantedAccess')}")
            if eid in ("12", "13", "14"):
                return (f"EID{eid} {ed.get('eventType', '')} {short(ed.get('image'), 80)} | "
                        f"{short(ed.get('targetObject'), 140)} = {short(ed.get('details'), 80)}")
            if eid == "11":
                return f"EID11 {short(ed.get('image'), 80)} | {short(ed.get('targetFilename'), 120)}"
            return f"Sysmon EID{eid} {short(ed.get('image'), 90)}"
        if channel == "Security" and eid == "4698":
            match = re.search(r"Command&gt;(.*?)&lt;/Command", ed.get("taskContent", ""))
            command = match.group(1) if match else "?"
            return f"4698 {short(ed.get('taskName'), 90)} | Command {short(command, 110)}"
        if channel == "Security" and eid == "4688":
            return f"4688 {short(ed.get('newProcessName'), 90)} | {short(ed.get('commandLine'), 120)}"
        return f"{channel} {eid}"
    decoder = (event.get("decoder") or {}).get("name", "?")
    if decoder in ("sshd", "pam"):
        user = data.get("srcuser") or data.get("dstuser") or "-"
        return f"{decoder} srcip={data.get('srcip', '-')} usuario={user}"
    return f"{decoder} | {event.get('location', '?')}"


# ------------------------------------------------------------------- poblaciones
RUN_KEYS = re.compile(r"(?i)\\+CurrentVersion\\+(?:Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce|Policies\\+Explorer\\+Run)\\+")


def families(event):
    """Familias de detección a las que pertenece un evento (población de cada regla)."""
    win = (event.get("data") or {}).get("win")
    out = []
    if win:
        system = win.get("system") or {}
        ed = win.get("eventdata") or {}
        channel, eid = system.get("channel", ""), system.get("eventID", "")
        ofn = (ed.get("originalFileName") or "").lower()
        if channel.endswith("Sysmon/Operational"):
            if eid == "1" and ofn in ("powershell.exe", "pwsh.dll"):
                out.append("100001 procesos PowerShell (Sysmon EID 1)")
            if eid == "1" and ofn == "schtasks.exe":
                out.append("100004 ejecuciones de schtasks (Sysmon EID 1)")
            if eid == "10" and re.search(r"(?i)\\lsass\.exe$", ed.get("targetImage", "")):
                out.append("100002 accesos a lsass.exe (Sysmon EID 10)")
            if eid == "13" and ed.get("eventType") == "SetValue" and RUN_KEYS.search(ed.get("targetObject", "")):
                out.append("100003 valores escritos en claves Run (Sysmon EID 13)")
        if channel == "Security" and eid == "4698":
            out.append("100014 tareas registradas (Security 4698)")
    return out


# Población SSH: líneas de fallo según la regla final registrada en vivo en archives
# (fallos individuales y sus correlaciones), igual en ambos modos e independiente
# de la versión de reglas que se re-pase.
SSH_FAILURE_RULES = {"5503", "5710", "5712", "5716", "5720", "5760", "5763", "100005", "100015"}
SSH_FAMILY = "100005/100015 líneas de fallo de autenticación SSH/PAM (regla final registrada en vivo)"


# ---------------------------------------------------------------------- resumen
class Summary:
    def __init__(self, mode, args, files, missing):
        self.mode = mode
        self.window = [args.start, args.end]
        self.agents = sorted(args.agents)
        self.files = [os.path.basename(f) for f in files]
        self.missing = missing
        self.events = 0
        self.by_agent = collections.Counter()
        self.rules = {}
        self.top = collections.Counter()
        self.levels = {}
        self.populations = collections.defaultdict(collections.Counter)
        self.extra = {}
        self.pop_top = args.population_top
        self.examples = args.examples
        self.group_info = {}

    def add_rule(self, rule_id, level, alert, key, event=None):
        entry = self.rules.setdefault(rule_id, {"level": level, "alerts": 0, "silent": 0, "suppressed": 0,
                                               "groups": collections.Counter()})
        if alert:
            entry["alerts"] += 1
        elif str(level) == "0":
            entry["silent"] += 1
        else:
            # Coincidencia de nivel > 0 sin alerta: periodo "ignore" de la regla. En vivo,
            # analysisd la descarta y el evento alerta con la regla padre.
            entry["suppressed"] += 1
        entry["groups"][key] += 1
        if event is not None:
            info = self.group_info.setdefault((rule_id, key), {"first": None, "last": None, "examples": []})
            stamp = event.get("timestamp") or ""
            if info["first"] is None or stamp < info["first"]:
                info["first"] = stamp
            if info["last"] is None or stamp > info["last"]:
                info["last"] = stamp
            if len(info["examples"]) < self.examples:
                info["examples"].append(event_ref(event))

    def as_dict(self):
        return {
            "mode": self.mode, "window": self.window, "agents": self.agents, "files": self.files,
            "missing_files": self.missing, "events": self.events,
            "events_by_agent": dict(sorted(self.by_agent.items())),
            "rules": {rid: {"level": v["level"], "alerts": v["alerts"], "silent": v["silent"],
                            "suppressed": v["suppressed"], "groups": dict(v["groups"].most_common()),
                            "group_info": {key: info for (r, key), info in self.group_info.items() if r == rid}}
                      for rid, v in sorted(self.rules.items())},
            "top_alerting_rules": [[rid, self.levels.get(rid), n] for rid, n in self.top.most_common(15)],
            "all_alerts": {rid: n for rid, n in sorted(self.top.items(), key=lambda kv: str(kv[0]))},
            "populations": {fam: {"total": sum(c.values()), "top": dict(c.most_common(self.pop_top or None))}
                            for fam, c in sorted(self.populations.items())},
            "extra": self.extra,
        }

    def print(self):
        d = self.as_dict()
        print(f"Modo: {d['mode']} | Ventana UTC: {d['window'][0]} -> {d['window'][1]} | Agentes: {','.join(d['agents'])}")
        print(f"Archivos leídos: {', '.join(d['files']) or '(ninguno)'}" +
              (f" | Sin archivo: {', '.join(d['missing_files'])}" if d["missing_files"] else ""))
        per_agent = ", ".join(f"{a}: {n}" for a, n in d["events_by_agent"].items())
        print(f"Eventos en la ventana: {d['events']} ({per_agent})")
        for key, value in d["extra"].items():
            print(f"{key}: {value}")
        print("\n== Reglas observadas (alertas | finales de nivel 0 | coincidencias suprimidas por ignore)")
        if not d["rules"]:
            print("   (ninguna)")
        for rid, v in d["rules"].items():
            print(f"-- {rid} (nivel {v['level']}): {v['alerts']} alertas, {v['silent']} de nivel 0, "
                  f"{v['suppressed']} suprimidas por ignore")
            for key, n in v["groups"].items():
                print(f"     {n:5d} x {key}")
                info = v["group_info"].get(key)
                if self.examples and info:
                    print(f"           primera {info['first'][5:19]}Z, última {info['last'][5:19]}Z; "
                          f"ej.: {', '.join(info['examples'])}")
        print("\n== Reglas con más alertas en la ventana (contexto)")
        for rid, level, n in d["top_alerting_rules"]:
            print(f"     {n:5d} x {rid} (nivel {level})")
        print("\n== Poblaciones por familia de detección (base de los verdaderos negativos)")
        if not d["populations"]:
            print("   (ninguna)")
        for fam, v in d["populations"].items():
            print(f"-- {fam}: {v['total']} eventos")
            for key, n in v["top"].items():
                print(f"     {n:5d} x {key}")


# ------------------------------------------------------------------ cliente logtest
class Logtest:
    def __init__(self, path=LOGTEST_SOCKET):
        self.path = path

    def _send(self, payload):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(self.path)
        raw = json.dumps(payload).encode("utf-8")
        conn.sendall(struct.pack("<I", len(raw)) + raw)
        size = struct.unpack("<I", conn.recv(4, socket.MSG_WAITALL))[0]
        data = conn.recv(size, socket.MSG_WAITALL)
        conn.close()
        reply = json.loads(data)
        if reply.get("error"):
            raise RuntimeError(f"logtest: {reply.get('message')}")
        return reply.get("data", reply)

    def process(self, event_text, location, token=None):
        params = {"event": event_text, "log_format": "syslog", "location": location}
        if token:
            params["token"] = token
        return self._send({"version": 1, "origin": {"name": "measure_window", "module": "wazuh-logtest"},
                           "command": "log_processing", "parameters": params})

    def close(self, token):
        if not token:
            return
        # Cerrar la sesión es una limpieza: si el motor ya la expiró, no hay nada que hacer.
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            self._send({"version": 1, "origin": {"name": "measure_window", "module": "wazuh-logtest"},
                        "command": "remove_session", "parameters": {"token": token}})


# ------------------------------------------------------------------------- modos
def learn_all(anon, paths, start, end, agents):
    for event in read_events(paths, start, end, agents):
        anon.learn(event)


def mode_alerts(args):
    start, end = parse_utc(args.start), parse_utc(args.end)
    alert_files, missing = day_files(args.logs_dir, "alerts", start, end)
    archive_files, missing_arch = day_files(args.logs_dir, "archives", start, end)
    summary = Summary("alerts", args, alert_files, missing)
    anon = Anonymizer()
    learn_all(anon, alert_files, start, end, args.agents)
    learn_all(anon, archive_files, start, end, args.agents)
    for event in read_events(alert_files, start, end, args.agents):
        summary.events += 1
        summary.by_agent[(event.get("agent") or {}).get("id", "?")] += 1
        rule = event.get("rule") or {}
        rid = rule.get("id")
        summary.top[rid] += 1
        summary.levels[rid] = rule.get("level")
        if watched(rid, args.extra_rules):
            summary.add_rule(rid, rule.get("level"), True, anon.clean(group_key(event)), event)
    for event in read_events(archive_files, start, end, args.agents):
        for fam in families(event):
            summary.populations[fam][anon.clean(group_key(event))] += 1
        if (event.get("rule") or {}).get("id") in SSH_FAILURE_RULES:
            summary.populations[SSH_FAMILY][anon.clean(group_key(event))] += 1
    summary.extra["Archivos de archives para poblaciones"] = ", ".join(os.path.basename(f) for f in archive_files) + \
        (f" (sin archivo: {', '.join(missing_arch)})" if missing_arch else "")
    summary.extra["Alertas de las reglas observadas"] = sum(v["alerts"] for v in summary.rules.values())
    return summary


def mode_replay(args):
    start, end = parse_utc(args.start), parse_utc(args.end)
    archive_files, missing = day_files(args.logs_dir, "archives", start, end)
    summary = Summary("replay", args, archive_files, missing)
    anon = Anonymizer()
    learn_all(anon, archive_files, start, end, args.agents)
    logtest = Logtest()
    token_main, token_ssh = None, None
    prev_ssh = None
    slept = 0.0
    ssh_sessions = 0
    began = time.time()
    for event in read_events(archive_files, start, end, args.agents):
        summary.events += 1
        summary.by_agent[(event.get("agent") or {}).get("id", "?")] += 1
        for fam in families(event):
            summary.populations[fam][anon.clean(group_key(event))] += 1
        if (event.get("rule") or {}).get("id") in SSH_FAILURE_RULES:
            summary.populations[SSH_FAMILY][anon.clean(group_key(event))] += 1
        text = event.get("full_log")
        if not text:
            continue
        location = event.get("location") or "stdin"
        is_ssh = (event.get("predecoder") or {}).get("program_name") == "sshd"
        if is_ssh:
            # Las correlaciones (frequency/timeframe/ignore) dependen del reloj del motor:
            # se reproduce el intervalo real entre eventos SSH y se abre una sesión nueva
            # cuando el hueco supera el mayor timeframe relevante.
            stamp = event_time(event)
            if prev_ssh is not None:
                gap = (stamp - prev_ssh).total_seconds()
                if gap > args.pace_max_gap:
                    logtest.close(token_ssh)
                    token_ssh = None
                elif gap > 0 and not args.no_pace:
                    time.sleep(gap)
                    slept += gap
            if token_ssh is None:
                ssh_sessions += 1
            prev_ssh = stamp
            reply = logtest.process(text, location, token_ssh)
            token_ssh = reply.get("token")
        else:
            reply = logtest.process(text, location, token_main)
            token_main = reply.get("token")
        rule = (reply.get("output") or {}).get("rule") or {}
        rid = rule.get("id")
        alert = bool(reply.get("alert"))
        if alert:
            summary.top[rid] += 1
            summary.levels[rid] = rule.get("level")
        if watched(rid, args.extra_rules):
            summary.add_rule(rid, rule.get("level"), alert, anon.clean(group_key(event)), event)
    logtest.close(token_main)
    logtest.close(token_ssh)
    summary.extra["Sesiones SSH de logtest (corte a partir de un hueco de)"] = f"{ssh_sessions} ({args.pace_max_gap:.0f} s)"
    summary.extra["Espera para reproducir el ritmo SSH"] = "desactivada" if args.no_pace else f"{slept:.1f} s"
    summary.extra["Duración del re-paso"] = f"{time.time() - began:.1f} s"
    summary.extra["Alertas de las reglas observadas"] = sum(v["alerts"] for v in summary.rules.values())
    return summary


def mode_compare(args):
    with open(args.before, encoding="utf-8") as fh:
        before = json.load(fh)
    with open(args.after, encoding="utf-8") as fh:
        after = json.load(fh)
    print(f"Antes:   {before['mode']} {before['window'][0]} -> {before['window'][1]} ({before['events']} eventos)")
    print(f"Después: {after['mode']} {after['window'][0]} -> {after['window'][1]} ({after['events']} eventos)")
    if before["window"] != after["window"]:
        print("AVISO: las ventanas no coinciden")
    empty = {"alerts": 0, "silent": 0, "suppressed": 0, "groups": {}}
    print(f"\n== Reglas observadas\n{'regla':>8} {'antes':>7} {'después':>8} {'dif.':>6}"
          "   (alertas; entre paréntesis: nivel 0 / suprimidas por ignore)")
    for rid in sorted(set(before["rules"]) | set(after["rules"]), key=int):
        b = {**empty, **before["rules"].get(rid, {})}
        a = {**empty, **after["rules"].get(rid, {})}
        print(f"{rid:>8} {b['alerts']:>7} {a['alerts']:>8} {a['alerts'] - b['alerts']:>+6}   "
              f"({b['silent']}/{b['suppressed']} -> {a['silent']}/{a['suppressed']})")
        for key in sorted(set(b["groups"]) | set(a["groups"])):
            nb, na = b["groups"].get(key, 0), a["groups"].get(key, 0)
            if nb != na:
                print(f"           {nb:>5} -> {na:<5} {key}")
    if "all_alerts" in before and "all_alerts" in after:
        diff = [(rid, before["all_alerts"].get(rid, 0), after["all_alerts"].get(rid, 0))
                for rid in sorted(set(before["all_alerts"]) | set(after["all_alerts"]), key=lambda r: str(r))]
        diff = [d for d in diff if d[1] != d[2]]
        same = len(set(before["all_alerts"]) | set(after["all_alerts"])) - len(diff)
        print(f"\n== Todas las reglas con alertas: {same} con el mismo conteo, {len(diff)} distintas")
        for rid, nb, na in diff:
            print(f"{rid!s:>8} {nb:>7} {na:>8} {na - nb:>+6}")


def main():
    parser = argparse.ArgumentParser(description="Medición de alertas por ventana UTC (Fase 5)")
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("alerts", "replay"):
        p = sub.add_parser(name)
        p.add_argument("--start", required=True, help="inicio UTC, p. ej. 2026-12-02T10:00:00Z")
        p.add_argument("--end", required=True, help="fin UTC (excluido)")
        p.add_argument("--agents", default="002,003", help="IDs de agente separados por comas")
        p.add_argument("--logs-dir", default="/var/ossec/logs", help="directorio logs/ de Wazuh")
        p.add_argument("--extra-rules", default="", help="IDs adicionales a observar, separados por comas")
        p.add_argument("--examples", type=int, default=0,
                       help="N ejemplos (hora UTC y eventRecordID) por grupo, para citar la procedencia")
        p.add_argument("--population-top", type=int, default=8,
                       help="grupos mostrados por población (0 = todos)")
        p.add_argument("--json", help="ruta del resumen JSON (anonimizado)")
        if name == "replay":
            p.add_argument("--pace-max-gap", type=float, default=240.0,
                           help="hueco (s) a partir del cual se abre una nueva sesión SSH")
            p.add_argument("--no-pace", action="store_true",
                           help="no esperar entre eventos SSH (las correlaciones pueden sobrecontar)")
    p = sub.add_parser("compare")
    p.add_argument("before")
    p.add_argument("after")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    if args.mode == "compare":
        mode_compare(args)
        return
    args.agents = {a.strip() for a in args.agents.split(",") if a.strip()}
    args.extra_rules = {r.strip() for r in args.extra_rules.split(",") if r.strip()}
    summary = mode_alerts(args) if args.mode == "alerts" else mode_replay(args)
    summary.print()
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(summary.as_dict(), fh, ensure_ascii=False, indent=1)
            fh.write("\n")


if __name__ == "__main__":
    main()
