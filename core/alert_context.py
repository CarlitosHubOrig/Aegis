"""Contexto mínimo para explicaciones opcionales, sin datos técnicos privados."""
from core.alert_rules import GUIDANCE, explain

PRIORITIES = ("Crítico", "Alto", "Precaución")
MODULES = frozenset(GUIDANCE) | {"Privacidad", "Cámara", "Micrófono", "Tráfico", "Archivos"}

def build_alert_context(alert):
    # EventStore.alert_groups() entrega sqlite3.Row, que no tiene .get().
    alert = dict(alert)
    module = alert.get("module")
    priority = alert.get("severity")
    title = alert.get("title")
    module = module if isinstance(module, str) and module in MODULES else "Otro"
    priority = priority if isinstance(priority, str) and priority in PRIORITIES else "Sin clasificar"
    # explain() devuelve exclusivamente textos constantes. No transmitir título,
    # detalles, rutas, PID, direcciones, identificadores ni historial.
    reason, action = explain({
        "module": module, "severity": priority,
        "title": title if isinstance(title, str) else "",
    })
    return (
        f"Módulo: {module}\nPrioridad asignada por Aegis: {priority}\n"
        f"Qué significa: {reason}\nQué hacer: {action}"
    )
