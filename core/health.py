"""Estado de las consultas existentes, sin crear nuevos sondeos de seguridad."""
from dataclasses import dataclass
from core.inventory import SOURCES
from datetime import datetime
from functools import wraps
from time import monotonic
import logging

OK = "Operativo"
LIMITED = "Limitado"
NO_DATA = "Sin datos"
ERROR = "Error"
STALE = "Sin actualizar"
PENDING = "Esperando"
OFF = "Manual / detenido"

@dataclass(frozen=True)
class Spec:
    key: str
    name: str
    page: int
    timeout: float
    advice: str
    optional: bool = False
    initial_timeout: float | None = None

SPECS = (
    Spec("process", "Procesos", 1, 15, "Actualiza Procesos. Si vuelve a fallar, reinicia Aegis."),
    Spec("terminal", "Terminales", 2, 10, "Si aparece sondeo de respaldo, WMI no está disponible. Las terminales muy breves pueden no detectarse."),
    Spec("registry", "Registro", 3, 15, "Consulta Registro. Algunas ubicaciones están protegidas por Windows."),
    Spec("camera", "Cámara", 4, 15, "Comprueba la privacidad de cámara en Windows. Las señales de energía no confirman una grabación."),
    Spec("microphone", "Micrófono", 4, 15, "Comprueba que exista un dispositivo de entrada habilitado en Configuración de sonido."),
    Spec("network", "Conexiones", 5, 20, "Actualiza Conexiones. Algunos datos pueden requerir permisos."),
    Spec("traffic", "Tráfico por interfaz", 6, 10, "Comprueba que Windows reconozca un adaptador de red."),
    Spec("etw", "Tráfico por aplicación (ETW)", 6, 15, "En Tráfico puedes iniciar la medición manual; requiere los permisos de Windows correspondientes.", True),
    Spec("startup", "Arranque", 13, 75, "Actualiza Arranque. Espera si se está verificando un archivo o restaurando una copia."),
    Spec("usb", "USB", 15, 45, "Actualiza USB. La información de discos puede requerir permisos. No es necesario conectar una unidad."),
    Spec("remote", "Acceso remoto", 16, 20, "Abre Acceso remoto y comprueba también Procesos, Conexiones y Arranque. Cierra el selector de ejecutables si está desplegado."),
    Spec("protection", "Consulta de protección de Windows", 11, 420, "Pulsa Comprobar protección. Si faltan datos, abre Seguridad de Windows.", initial_timeout=75),
    Spec("alerts", "Lectura de avisos", 0, 12, "Abre Inicio y Ver avisos. Si no responde, reinicia Aegis y comprueba el espacio disponible."),
)
SPECS += tuple(Spec("inv_"+key, title, page, max(300, period*3),
                    "Abre la pestaña y solicita una nueva lectura. Permisos o edición de Windows pueden limitarla.", initial_timeout=300)
               for key,(page,title,period,_) in SOURCES.items())
BY_KEY = {s.key: s for s in SPECS}
ATTENTION = frozenset((NO_DATA, ERROR, STALE))
# Las limitaciones normales y controles manuales no generan notificaciones.
NOTIFY = frozenset((ERROR, STALE, NO_DATA))

@dataclass(frozen=True)
class Reading:
    state: str
    detail: str
    at: float
    wall: str
    usable_wall: str

@dataclass(frozen=True)
class Status:
    spec: Spec
    state: str
    detail: str
    last_attempt: str
    last_usable: str

class HealthTracker:
    def __init__(self, clock=monotonic, wall=lambda: datetime.now().strftime("%H:%M:%S")):
        self.clock = clock
        self.wall = wall
        self.started = clock()
        self.readings = {}
        self.guard_errors = {}
        self.timeout_scale = {}

    def record(self, key, state, detail):
        if key not in BY_KEY or state not in (OK, LIMITED, NO_DATA, ERROR, PENDING, OFF):
            raise ValueError("Estado de diagnóstico no válido")
        if state == OFF and not BY_KEY[key].optional:
            raise ValueError("El monitor no es manual")
        old = self.readings.get(key)
        stamp = self.wall()
        usable = stamp if state in (OK, LIMITED) else old.usable_wall if old else "—"
        self.readings[key] = Reading(state, str(detail)[:650], self.clock(), stamp, usable)

    def snapshot(self):
        now = self.clock()
        rows = []
        for spec in SPECS:
            r = self.readings.get(spec.key)
            if r is None:
                if spec.optional:
                    state, detail = OFF, "Medición bajo demanda; no está iniciada."
                elif now - self.started > (spec.initial_timeout or spec.timeout)*self.timeout_scale.get(spec.key,1):
                    state, detail = STALE, "No se recibió la primera comprobación dentro del plazo esperado."
                else:
                    state, detail = PENDING, "Esperando la primera comprobación."
                rows.append(Status(spec, state, detail, "—", "—"))
                continue
            state, detail = r.state, r.detail
            if state not in (OFF, ERROR, NO_DATA) and now - r.at > spec.timeout*self.timeout_scale.get(spec.key,1):
                state = STALE
                detail = "No se recibió una comprobación reciente. Último resultado: " + detail
            rows.append(Status(spec, state, detail, r.wall, r.usable_wall))
        return rows

def coverage(read, total):
    if read <= 0 or total <= 0:
        return NO_DATA
    return OK if read >= total else LIMITED

class FaultNotifier:
    """Dos observaciones consecutivas y un aviso por episodio; sin histórico de malware."""
    def __init__(self, threshold=2, cooldown=60):
        self.threshold = threshold
        self.cooldown = cooldown
        self.counts = {}
        self.sent = set()
        self.last = float("-inf")

    def update(self, rows, now):
        failing = {r.spec.key for r in rows if r.state in NOTIFY}
        self.sent.intersection_update(failing)
        self.counts = {k: self.counts.get(k, 0)+1 for k in failing}
        ready = [r for r in rows if self.counts.get(r.spec.key, 0) >= self.threshold
                 and r.spec.key not in self.sent]
        if not ready or now - self.last < self.cooldown:
            return []
        self.last = now
        self.sent.update(r.spec.key for r in ready)
        return ready

def guarded(*keys, child=False):
    """Aísla errores inesperados de una actualización, sin indicar éxito falso."""
    def decorator(method):
        @wraps(method)
        def wrapped(self, *_signal_args):
            # Los monitores no reciben argumentos; clicked(bool) puede añadir uno.
            owner = self.owner if child else self
            try:
                result = method(self)
                tracker = getattr(owner, "health", None)
                if tracker is not None:
                    tracker.guard_errors.pop(keys, None)
                return result
            except Exception as exc:
                tracker = getattr(owner, "health", None)
                if tracker is None:
                    raise
                detail = f"Falló la actualización ({type(exc).__name__})."
                changed = tracker.guard_errors.get(keys) != detail
                tracker.guard_errors[keys] = detail
                for key in keys:
                    tracker.record(key, ERROR, detail)
                # No dejar que Acceso remoto atribuya conexiones con una muestra fallida.
                if "process" in keys:
                    owner.process_snapshot_at = None
                if "network" in keys:
                    owner.network_valid = False
                    owner.network_snapshot_at = None
                if changed:
                    logging.exception("Error en monitor %s", ", ".join(keys))
                return None
        return wrapped
    return decorator
