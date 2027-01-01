"""Consultas manuales de informes existentes. Nunca sube archivos ni reporta IPs."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from time import monotonic
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

VT = "VirusTotal"
ABUSE = "AbuseIPDB"
KINDS = {"ip": ABUSE, "domain": VT, "url": VT, "hash": VT}

class ReputationError(Exception):
    pass

def public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ReputationError("Introduce una dirección IPv4 o IPv6 válida.") from None
    if not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in value:
        raise ReputationError("Solo se consultan direcciones IP públicas.")
    return str(ip)

def domain_name(value):
    value = value.rstrip(".").lower()
    try:
        name = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ReputationError("Dominio no válido.") from None
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or not re.fullmatch(r"[a-z][a-z0-9-]*", labels[-1])
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in labels)
            or labels[-1] in {"local", "localhost", "internal", "lan", "home", "test", "invalid", "example", "onion"}):
        raise ReputationError("Introduce un dominio público, sin ruta ni parámetros.")
    return name

def normalize(kind, value):
    value = value.strip()
    if not value or len(value) > 2048 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ReputationError("El indicador está vacío o no es válido.")
    if kind == "ip":
        return public_ip(value)
    if kind == "hash":
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ReputationError("Introduce una huella SHA-256 de 64 caracteres.")
        return value.lower()
    if kind == "domain":
        return domain_name(value)
    if kind != "url":
        raise ReputationError("Tipo de consulta no disponible.")
    try:
        parts = urlsplit(value)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise ReputationError("Enlace no válido.") from None
    if parts.scheme not in ("http", "https") or not host or parts.username is not None or parts.password is not None:
        raise ReputationError("Usa un enlace HTTP o HTTPS sin credenciales.")
    if "?" in value or "#" in value or "\\" in value or any(c.isspace() for c in value):
        raise ReputationError("Por privacidad no se consultan enlaces con parámetros, fragmentos o espacios. Consulta el dominio.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        domain_name(host)
    else:
        public_ip(host)
    if port is not None and not 1 <= port <= 65535:
        raise ReputationError("Puerto no válido.")
    return value

def link_indicator(text, domain_only=False):
    text = text.strip()
    if not text:
        raise ReputationError("Introduce un enlace o dominio.")
    if domain_only:
        try:
            parts = urlsplit(text if "://" in text else "//" + text)
            if parts.username is not None or parts.password is not None:
                raise ValueError()
            host = parts.hostname or ""
        except ValueError:
            raise ReputationError("El enlace no contiene un dominio válido.") from None
        return "domain", normalize("domain", host)
    if "://" not in text:
        # No inventar un protocolo: un dominio escrito sin URL es una consulta de dominio.
        return "domain", normalize("domain", text)
    return "url", normalize("url", text)

def make_request(kind, value, key):
    value = normalize(kind, value)
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,512}", key):
        raise ReputationError("Introduce tu clave API válida, sin espacios.")
    headers = {"Accept": "application/json", "User-Agent": "Aegis/0.23"}
    if kind == "ip":
        url = "https://api.abuseipdb.com/api/v2/check?" + urlencode({"ipAddress": value, "maxAgeInDays": 90})
        headers["Key"] = key
    else:
        endpoint = {"domain": "domains", "url": "urls", "hash": "files"}[kind]
        identifier = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=") if kind == "url" else value
        url = "https://www.virustotal.com/api/v3/" + endpoint + "/" + quote(identifier, safe="")
        headers["x-apikey"] = key
    return Request(url, headers=headers, method="GET")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch_json(request):
    try:
        # No redirecciones (la clave no puede viajar a otro servidor).
        with build_opener(NoRedirect()).open(request, timeout=12) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ReputationError("Respuesta demasiado grande.")
            return json.loads(raw)
    except HTTPError as error:
        code = error.code
        error.close()
        messages = {400: "El proveedor rechazó el indicador.", 401: "Clave API incorrecta o no autorizada.",
                    403: "La clave no tiene acceso a esta consulta.", 404: "No hay informe disponible para este indicador.",
                    429: "Límite de consultas alcanzado. Espera antes de intentarlo de nuevo."}
        if code == 404:
            return None
        raise ReputationError(messages.get(code, f"El proveedor no completó la consulta (HTTP {code}).")) from None
    except (URLError, OSError, ValueError):
        raise ReputationError("No se pudo completar la consulta. Revisa tu conexión o inténtalo más tarde.") from None

@dataclass(frozen=True)
class Result:
    provider: str
    status: str
    details: str
    review: bool = False

def integer(value):
    if type(value) is not int or not 0 <= value <= 10**9:
        raise ReputationError("El proveedor devolvió datos incompletos o no válidos.")
    return value

def interpret(kind, value, data):
    provider = KINDS[kind]
    if data is None:
        return Result(provider, "Sin informe", "No hay un informe disponible. Esto no indica que sea seguro.")
    try:
        entry = data["data"]
        if kind == "ip":
            if public_ip(entry["ipAddress"]) != value:
                raise ReputationError("El informe no corresponde a la IP solicitada.")
            score = integer(entry["abuseConfidenceScore"])
            reports = integer(entry["totalReports"])
            if score > 100:
                raise ValueError()
            review = score >= 50 and reports > 0
            status = "Revisar" if review else "Reportes disponibles" if reports or score else "Sin reportes recientes"
            return Result(provider, status,
                f"Puntuación de confianza de abuso: {score}/100.\nReportes en los últimos 90 días: {reports}.\n"
                "Aegis genera un aviso a partir de 50/100 con reportes. Una IP puede ser compartida; el resultado no demuestra que tu equipo esté infectado. "
                "Si no reconoces la conexión, comprueba su aplicación de origen y ejecuta Defender.", review)
        attrs = entry["attributes"]
        stats = attrs["last_analysis_stats"]
        malicious = integer(stats["malicious"])
        suspicious = integer(stats["suspicious"])
        harmless = integer(stats.get("harmless", 0))
        undetected = integer(stats.get("undetected", 0))
        timestamp = attrs.get("last_analysis_date")
        date = "No indicada"
        if type(timestamp) is int and timestamp > 0:
            try:
                date = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            except (ValueError, OSError, OverflowError):
                pass
        review = malicious + suspicious > 0
        status = "Revisar" if review else "Sin detecciones en el informe" if harmless + undetected else "No concluyente"
        return Result(provider, status, f"Detecciones maliciosas: {malicious}\nSospechosas: {suspicious}\n"
            f"Marcadas inocuas: {harmless}\nSin detección: {undetected}\nFecha del informe: {date}.\n"
            "Es un informe existente; puede estar desactualizado y contener falsos positivos. "
            "Si hay indicios, no abras el enlace ni ejecutes el archivo y comprueba con Defender.", review)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ReputationError("El proveedor devolvió datos incompletos o no válidos.") from None

class ReputationClient:
    def __init__(self, transport=fetch_json, clock=monotonic):
        self.transport = transport
        self.clock = clock
        self.last = {}
        self.lock = Lock()
    def lookup(self, kind, value, key):
        value = normalize(kind, value)
        request = make_request(kind, value, key)
        provider = KINDS[kind]
        now = self.clock()
        with self.lock:
            wait = (16 if provider == VT else 2) - (now - self.last.get(provider, float("-inf")))
            if wait > 0:
                raise ReputationError(f"Espera {int(wait)+1} segundos antes de otra consulta a {provider}.")
            self.last[provider] = now
        return interpret(kind, value, self.transport(request))

def local_hash(path):
    if str(path).startswith(("\\\\", "//")):
        raise ReputationError("Selecciona un archivo local, no una ruta de red.")
    try:
        with open(path, "rb") as file:
            before = os.fstat(file.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > 512 * 1024 * 1024:
                raise ReputationError("Selecciona un archivo normal de hasta 512 MB.")
            digest = hashlib.sha256()
            total = 0
            while True:
                block = file.read(1024 * 1024)
                if not block:
                    break
                total += len(block)
                if total > 512 * 1024 * 1024:
                    raise ReputationError("El archivo supera 512 MB.")
                digest.update(block)
            after = os.fstat(file.fileno())
            if total != before.st_size or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
                raise ReputationError("El archivo cambió durante el cálculo. Repite la comprobación.")
            return digest.hexdigest()
    except OSError:
        raise ReputationError("No se pudo leer el archivo seleccionado.") from None
