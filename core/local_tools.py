"""Herramientas locales, sin consultas externas ni cambios del sistema."""
from datetime import datetime
from core.reputation import normalize
from core.version import VERSION_LABEL

def compare_sha256(actual, expected):
    """Compara dos huellas completas, sin distinguir mayúsculas."""
    return normalize("hash", actual) == normalize("hash", expected)

def diagnostic_report(rows, pending, consumption, now=None):
    """Solo estados y horas; se omiten detalles libres potencialmente privados."""
    now = now or datetime.now()
    lines = [
        "AEGIS — Informe de diagnóstico", "Versión: " + VERSION_LABEL,
        f"Fecha local: {now:%Y-%m-%d %H:%M:%S}",
        f"Grupos de avisos pendientes: {pending}",
        f"Consumo del proceso principal: {consumption}", "",
        "Monitor | Estado | Último intento | Última lectura útil",
    ]
    lines.extend(f"{row.spec.name} | {row.state} | {row.last_attempt} | {row.last_usable}" for row in rows)
    lines += ["", "Operativo indica que se reciben datos; no garantiza ausencia de amenazas.",
              "No incluye rutas, direcciones IP, claves ni detalles de alertas.", ""]
    return "\n".join(lines)
