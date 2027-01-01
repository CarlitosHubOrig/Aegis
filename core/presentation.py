"""Política de presentación independiente de los monitores de seguridad."""
# El primer valor es el índice estable de la página, no su posición visual.
NAV_TABS = (
    (0, "Inicio"), (11, "Protección"), (14, "Auditoría"), (16, "Acceso remoto"),
    (1, "Procesos"), (13, "Arranque"), (2, "Terminal"), (3, "Registro"),
    (4, "Privacidad"), (15, "USB"), (5, "Conexiones"), (6, "Tráfico"),
    (7, "Enlaces"), (12, "Archivos"), (8, "Historial"), (10, "Ayuda"),
    (17, "Diagnóstico"), (9, "Ajustes"),
)
from core.inventory import SOURCES
NAV_TABS = NAV_TABS[:-3] + tuple((page,title) for page,title,_,_ in SOURCES.values()) + ((28,"Confianza"),) + NAV_TABS[-3:]
PAGE_TAB = {page: position for position, (page, _) in enumerate(NAV_TABS)}

def should_render(current, target, minimized=False):
    """Solo limita la presentación; no debe controlar la recogida de datos."""
    return current == target and not minimized
