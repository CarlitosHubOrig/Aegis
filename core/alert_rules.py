"""Explicaciones locales para alertas ya registradas por Aegis."""
from time import monotonic

GUIDANCE = {
    "Acceso remoto": (
        "El nombre de un proceso coincide con una herramienta de asistencia remota conocida. Puede ser legítima; no confirma una conexión de control remoto.",
        "Si no reconoces la herramienta, no compartas códigos ni aceptes solicitudes de acceso. Revisa Acceso remoto y usa seguridad de Windows si sospechas una estafa."
    ),
    "USB": (
        "Se observó un dispositivo USB desconocido o un resultado de análisis que necesita revisión. No confirma malware.",
        "Si no lo reconoces, no abras sus archivos. Revisa el dispositivo en USB y analiza su unidad con Defender si está disponible."
    ),
    "Arranque": (
        "Cambió una entrada registrada para iniciarse al iniciar sesión. Una instalación o actualización legítima también puede hacerlo.",
        "Revisa la entrada en Arranque; comprueba su firma o analízala con Defender. Administra aplicaciones compatibles desde Inicio de Windows y no desactives protecciones."
    ),
    "Procesos": (
        "Un programa coincide con una regla de vigilancia. No significa que sea malware.",
        "Si no lo reconoces, revisa su ruta y firma en Procesos. Analiza el equipo con Defender."
    ),
    "Terminal": (
        "Aegis detectó una ejecución de terminal con un indicador que merece revisión.",
        "Si no estabas instalando o configurando algo, revisa su origen en Terminal."
    ),
    "Registro": (
        "Cambió una configuración de Windows vigilada por Aegis. Una instalación legítima también puede hacerlo.",
        "Comprueba si instalaste o actualizaste una aplicación. No borres claves del registro manualmente."
    ),
    "Enlaces": (
        "El enlace presenta señales de riesgo según las reglas locales. No se ha confirmado su reputación.",
        "No lo abras ni introduzcas contraseñas. Confirma el dominio con el remitente por otro medio."
    ),
    "Reputación": (
        "Un informe externo contiene indicios de riesgo. Puede ser antiguo o contener falsos positivos; no confirma que tu equipo esté infectado.",
        "No abras un enlace o archivo sospechoso. Comprueba el origen, consulta los detalles del aviso y ejecuta un análisis de Defender si procede."
    ),
    "Conexiones": (
        "Aegis registró una conexión que merece revisión. Una dirección desconocida no prueba una amenaza.",
        "Comprueba la aplicación en Conexiones. Si no la reconoces, revisa su firma y ejecuta Defender."
    ),
    "Correlación": (
        "Aegis relacionó eventos cercanos de módulos distintos con el mismo PID y hora de creación conocida. No demuestra que tengan una causa maliciosa.",
        "Revisa los eventos relacionados en Historial y el programa de origen. Ejecuta Defender si tienes dudas."
    ),
    "Protección": (
        "Una comprobación de seguridad requiere atención.",
        "Abre Seguridad de Windows y sigue sus recomendaciones. No desactives la protección."
    ),
}

GUIDANCE.update({
    "Servicios": ("Cambió un servicio registrado de Windows; también puede ser una actualización legítima.", "Revisa el nombre e inicio del servicio en Servicios. Comprueba si corresponde a una instalación; no detengas servicios del sistema sin identificarlos."),
    "Tareas": ("Cambió una tarea programada visible; no demuestra que se haya ejecutado.", "Revisa la tarea y su origen en el Programador de tareas de Windows."),
    "DNS y proxy": ("Cambió la configuración DNS o proxy observada; cambios de red, VPN o administración pueden ser legítimos.", "Comprueba si coincide con un cambio de red esperado. No restablezcas configuraciones administradas sin consultar."),
    "Hosts": ("Cambió la huella del archivo Hosts; no confirma una redirección maliciosa.", "Comprueba cambios de software o administración de red. No edites el archivo sin conocer su contenido."),
    "Compartidas": ("Cambió un recurso SMB visible; no prueba que alguien haya accedido.", "Revisa qué carpetas compartes y sus permisos en Windows."),
    "Certificados": ("Cambió el inventario de certificados raíz; las actualizaciones legítimas pueden añadir o retirar certificados.", "Comprueba el emisor y el ámbito. No elimines certificados del sistema sin verificar su origen."),
    "Discos": ("Windows informó poco espacio o un estado de almacenamiento para revisar.", "Revisa el almacenamiento y conserva una copia de seguridad de los archivos importantes."),
})

def explain(alert):
    if alert["severity"] == "Crítico":
        return (
            "Microsoft Defender ha informado de amenazas activas. Esta prioridad indica urgencia de revisión, no una clasificación técnica de su gravedad.",
            "Abre Seguridad de Windows ahora y sigue las acciones recomendadas por Defender."
        )
    if alert["module"] == "Conexiones" and alert["title"].startswith(
        ("Conexión externa para revisar:", "Puerto en escucha para revisar:")
    ):
        return (
            "Aegis observó actividad TCP en consultas separadas de un ejecutable situado en una carpeta temporal o con un nombre habitual de Windows fuera de su ubicación esperada. No confirma malware.",
            "Si no reconoces el programa, comprueba su ruta y firma en Procesos y ejecuta un análisis rápido. No desactives el firewall ni elimines archivos del sistema."
        )
    return GUIDANCE.get(alert["module"], (
        "Aegis registró una actividad que necesita revisión.",
        "Consulta los detalles en Historial y comprueba la protección de Windows."
    ))


def group_key(alert):
    return tuple(alert[k] for k in ("module", "title", "details", "severity"))


class NotificationQueue:
    """Agrupa avisos y limita notificaciones. No modifica el historial."""
    def __init__(self, interval=30, repeat=180, clock=monotonic):
        self.interval = interval
        self.repeat = repeat
        self.clock = clock
        self.pending = {}
        self.recent = {}
        self.last_popup = float("-inf")
        self.process_recent = {}

    def ingest(self, rows):
        now = self.clock()
        self.recent = {k: t for k, t in self.recent.items() if now - t < self.repeat}
        for row in rows:
            key = group_key(row)
            if key not in self.recent:
                self.pending[key] = dict(row)

    def take(self, current_keys):
        now = self.clock()
        # Nunca notificar avisos que ya se marcaron revisados.
        self.pending = {k: v for k, v in self.pending.items() if k in current_keys}
        if not self.pending or now - self.last_popup < self.interval:
            return []
        priority = {"Crítico": 0, "Alto": 1, "Precaución": 2}
        rows = sorted(self.pending.values(), key=lambda row: priority.get(row["severity"], 3))
        self.recent.update({key: now for key in self.pending})
        self.pending.clear()
        self.process_recent={key:value for key,value in self.process_recent.items() if now-value[0]<60}
        output=[]
        for row in rows:
            # Correlación únicamente para PID + hora de creación conocida.
            # Nunca filtrar alertas críticas y permitir escaladas de prioridad.
            pid, started=row.get("pid"),row.get("process_started")
            if row["module"] in ("Procesos","Terminal","Conexiones","Correlación") and pid and started and row["severity"]!="Crítico":
                key=(pid,started)
                rank=priority.get(row["severity"],3)
                old=self.process_recent.get(key)
                if old is not None and old[1]<=rank:
                    continue
                self.process_recent[key]=(now,rank)
            output.append(row)
        if output: self.last_popup=now
        return output
