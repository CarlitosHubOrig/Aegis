"""Glosario local, sin red ni generación de respuestas."""
import re
import unicodedata

# título, aliases, definición, acción segura
ENTRIES = [
    ("Malware", "malware|software malicioso|virus|troyano", "Software diseñado para causar daño, robar información o acceder sin permiso. Un aviso heurístico no demuestra que un programa sea malware.", "Revisa el aviso y ejecuta un análisis con Seguridad de Windows si no reconoces el archivo."),
    ("Proceso", "proceso|procesos|ejecutable|exe", "Un programa que está ejecutándose. Un mismo programa puede tener varios procesos.", "Abre Procesos para consultar nombre, ruta y motivo del aviso. No cierres procesos de Windows solo por desconocerlos."),
    ("PID", "pid|identificador de proceso", "Número que Windows asigna a un proceso activo. Puede reutilizarse cuando el proceso termina.", "Corrobora nombre y ruta además del PID."),
    ("Firma digital", "firma digital|firmante|firma", "Permite comprobar quién firmó un archivo y si su firma es válida. Un archivo firmado no es necesariamente seguro y uno sin firma no es necesariamente malicioso.", "En Procesos selecciona el ejecutable y usa Verificar seleccionado."),
    ("SHA-256", "sha-256|sha256|hash|huella", "Huella matemática del contenido de un archivo. Si el archivo cambia, normalmente cambia su huella.", "Compara la huella con la publicada por una fuente de confianza."),
    ("Firewall", "firewall|cortafuegos", "Filtra conexiones de red según reglas configuradas. No reemplaza al antivirus.", "Verifica su estado en Inicio o en Seguridad de Windows; no lo desactives para resolver avisos."),
    ("Microsoft Defender", "defender|antivirus|analisis rapido", "Protección de Windows contra amenazas. El análisis rápido examina ubicaciones habituales, pero no comprueba todos los archivos.", "Usa el análisis rápido de Inicio y revisa el resultado en Seguridad de Windows."),
    ("CMD y PowerShell", "cmd|powershell|terminal|consola", "Herramientas legítimas para ejecutar instrucciones. Muchas aplicaciones y tareas de mantenimiento las abren automáticamente.", "En Terminal consulta su origen, duración y aviso. No ejecutes instrucciones que no entiendas."),
    ("Registro de Windows", "registro|regedit|clave de registro", "Base de configuraciones del sistema y las aplicaciones. Los cambios pueden ser normales durante una actualización.", "Revisa qué clave cambió. No elimines claves sin saber qué función tienen."),
    ("Dirección IP", "ip|direccion ip|ipv4|ipv6", "Identificador de red. Una IP desconocida puede pertenecer a un servicio legítimo o a una infraestructura compartida.", "Consulta la aplicación que se comunica en Conexiones; no bloquees una IP solo por desconocerla."),
    ("Puerto de red", "puerto|puertos", "Número que identifica un servicio o extremo de comunicación en una red. No demuestra por sí solo que exista una amenaza.", "Revisa el proceso asociado y si esperabas esa conexión."),
    ("TCP y UDP", "tcp|udp|protocolo", "Protocolos para transportar datos entre sistemas. TCP ofrece entrega ordenada y confiable; UDP envía datagramas sin esas garantías de forma nativa.", "Ambos son normales en navegación, llamadas, juegos y otros servicios."),
    ("Tráfico de red", "trafico|mbps|descarga|subida|ancho de banda", "Datos enviados y recibidos. Mbps mide millones de bits por segundo; un byte equivale a ocho bits.", "En Tráfico compara actividad con lo que estás haciendo. El volumen elevado no prueba una infección."),
    ("ETW", "etw|event tracing for windows", "Sistema de eventos de Windows. Aegis lo usa para observar metadatos de transferencia por aplicación, sin capturar el contenido.", "En Tráfico por aplicación comprueba si la sesión está activa y si hay pérdidas; los totales pueden ser parciales."),
    ("Phishing", "phishing|suplantacion|enlace sospechoso", "Engaño que imita a una persona o servicio para obtener datos, credenciales o dinero.", "No abras enlaces inesperados ni introduzcas contraseñas. Verifica el remitente por otra vía y usa Enlaces para una revisión inicial."),
    ("HTTPS", "https|ssl|tls|candado", "Protege la conexión con el sitio mediante cifrado y autenticación del servidor. Un sitio fraudulento también puede usar HTTPS.", "Comprueba el dominio completo y no confíes únicamente en el candado."),
    ("DNS", "dns|dominio|resolucion de nombres", "Sistema que traduce nombres de sitios en direcciones de red.", "Una resolución DNS aislada no demuestra que una página sea segura o peligrosa."),
    ("Cámara y micrófono", "camara|webcam|microfono|privacidad", "Los sensores permiten capturar imagen o voz. Aegis consulta señales disponibles en Windows; no todos los equipos permiten atribuir el uso a una aplicación.", "Si un acceso te sorprende, revisa Privacidad y los permisos de Windows; el indicador no confirma que se esté grabando."),
    ("Alerta y falso positivo", "alerta|aviso|falso positivo|amenaza|sospechoso|por revisar", "Una alerta es una señal para investigar. Un falso positivo ocurre cuando una actividad legítima genera un aviso.", "Lee el motivo y verifica el contexto. Marcar revisado no elimina una amenaza."),
    ("Sin datos", "sin datos|desconocido|no disponible|no identificado", "Aegis no pudo obtener información suficiente en ese momento. No equivale a un diagnóstico seguro ni peligroso.", "Reintenta la comprobación y consulta si hay limitaciones de permisos."),
    ("Ransomware", "ransomware|secuestro de archivos", "Malware que impide acceder a archivos o equipos y suele exigir un rescate.", "Mantén copias de seguridad separadas; si sospechas actividad real, desconecta la red y busca ayuda especializada."),
    ("Autenticación multifactor", "mfa|2fa|doble factor|autenticacion multifactor", "Pide un factor adicional a la contraseña para proteger una cuenta.", "Actívala en cuentas importantes y no compartas códigos de verificación."),
    ("Administrador", "administrador|permisos|uac|elevacion", "Permisos elevados de Windows para operaciones que requieren más acceso. No son necesarios para todas las funciones de Aegis.", "Concede elevación solo cuando confíes en la aplicación y la función la necesite."),
    ("Copias de seguridad", "backup|copia de seguridad|copias de seguridad", "Copias de tus datos para recuperar archivos ante pérdidas, fallos o ataques.", "Guarda una copia separada del equipo y verifica periódicamente que pueda restaurarse."),
]

def normalize(value):
    value = unicodedata.normalize("NFKD", value.lower())
    value = "".join(c for c in value if not unicodedata.combining(c))
    return " ".join(re.findall(r"[a-z0-9]+", value))

def lookup(question):
    query = normalize(question)
    results = []
    for entry in ENTRIES:
        terms = [normalize(s) for s in (entry[0], *entry[1].split("|"))]
        score = max((len(term) + (100 if term == query else 0)
                     for term in terms if term and f" {term} " in f" {query} "), default=0)
        if score:
            results.append((score, entry))
    return [entry for _, entry in sorted(results, key=lambda x: -x[0])]

def format_entry(entry):
    return f"{entry[0]}\n\n{entry[2]}\n\nQué puedes hacer: {entry[3]}"

def answer(question):
    if not normalize(question):
        return "Escribe un término o una pregunta de seguridad."
    results = lookup(question)
    if not results:
        return ("No encontré esta consulta en el diccionario local. Prueba con un término "
                "como PID, firewall, phishing o ETW. Para preguntas abiertas puedes "
                "usar un modelo de IA compatible instalado por ti.")
    return "\n\n────────────\n\n".join(format_entry(entry) for entry in results[:3])
