"""Reglas locales sobre observaciones TCP; no reputación ni inspección de contenido."""
import ntpath
import os
import ipaddress
from time import monotonic
from core.threat_detector import SYSTEM_PROCESSES

RULES = {
    "temporary": "El ejecutable está en una carpeta temporal.",
    "system_name": "El ejecutable tiene un nombre habitual de procesos de Windows, pero está fuera de System32 o SysWOW64.",
}

def executable_signal(connection):
    path = connection.get("path", "")
    pid = connection.get("pid")
    if not pid or not path or path == "No disponible" or not ntpath.isabs(path):
        return None
    path = ntpath.normcase(ntpath.normpath(path))
    system = ntpath.normcase(ntpath.normpath(os.getenv("SystemRoot", r"C:\Windows")))
    if ntpath.basename(path) in SYSTEM_PROCESSES and ntpath.dirname(path) not in {
        ntpath.join(system, "system32"), ntpath.join(system, "syswow64")
    }:
        return "system_name"
    if any(part in ("temp", "tmp") for part in path.split("\\")):
        return "temporary"
    return None

def network_signal(c):
    if c.get("protocol") != "TCP":
        return None
    if c.get("status") == "ESTABLISHED" and c.get("scope") == "Externa":
        return "external"
    if c.get("status") == "LISTEN":
        try:
            if ipaddress.ip_address(c.get("local_ip", "").split("%")[0]).is_unspecified:
                return "listener"
        except ValueError:
            pass
    return None

def describe(rule, activity):
    observation = ("Se observó una conexión TCP establecida con una dirección pública."
                   if activity == "external" else
                   "Tiene un puerto TCP en escucha en todas las interfaces; no demuestra que sea accesible desde internet.")
    reason = RULES[rule] + " " + observation
    action = ("Si no reconoces el programa, comprueba su ruta y firma en Procesos y ejecuta un análisis rápido. "
              "No elimines archivos del sistema ni desactives el firewall. Una instalación legítima también puede producir este aviso.")
    return reason, action

class NetworkRules:
    """Exige dos muestras separadas; un aviso por ruta/regla/actividad por sesión."""
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.active = {}
        self.reported = set()

    def reset_samples(self):
        self.active.clear()

    def observe(self, connections):
        now = self.clock()
        current = {}
        findings = []
        for c in connections:
            c["assessment"] = "Sin avisos"
            c["reason"] = "No coincide con las reglas actuales. No confirma que sea seguro."
            c["recommendation"] = "Si tienes dudas, comprueba el programa de origen."
            if not c.get("pid") or not ntpath.isabs(c.get("path") or ""):
                c["assessment"] = "Sin datos"
                c["reason"] = "No se pudo identificar el ejecutable."
            rule, activity = executable_signal(c), network_signal(c)
            if c["assessment"] != "Sin datos" and not activity:
                c["assessment"] = "No evaluado"
                c["reason"] = "Las reglas actuales analizan conexiones TCP públicas establecidas y puertos TCP en escucha en todas las interfaces."
            if not rule or not activity:
                continue
            path = ntpath.normcase(ntpath.normpath(c["path"]))
            key = (c["pid"], c.get("process_started"), path, rule, activity)
            current.setdefault(key, []).append(c)
        following = {}
        for key, rows in current.items():
            first, last = self.active.get(key, (now, now))
            if now - last > 15:
                first = now
            following[key] = (first, now)
            pid, started, path, rule, activity = key
            confirmed = now - first >= 3
            reason, action = describe(rule, activity)
            for c in rows:
                c["assessment"] = "Revisar" if confirmed else "Observando"
                c["reason"] = reason + ("" if confirmed else " Pendiente de una segunda observación.")
                c["recommendation"] = action
            identity = (path, rule, activity)
            if not confirmed or identity in self.reported:
                continue
            # Registrar una muestra de evidencia, no todas las conexiones.
            example = rows[0]
            title = ("Conexión externa para revisar" if activity == "external" else
                     "Puerto en escucha para revisar") + ": " + example["name"]
            endpoint = example["remote"] if activity == "external" else example["local"]
            findings.append({
                "title": title, "pid": pid, "process_started": started,
                "details": f"{reason}\nPrograma: {example['name']}\nRuta: {example['path']}\n"
                           f"Dirección observada: {endpoint}\n"
                           f"Señal repetida en consultas separadas.\n{action}"
            })
            self.reported.add(identity)
        self.active = following
        return findings
