"""Análisis de un archivo con Microsoft Defender, sin aplicar remediación desde el análisis."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import locale

class FileScanError(Exception):
    pass

@dataclass(frozen=True)
class ScanResult:
    status: str
    message: str
    output: str
    review: bool = False
    code: int | None = None
    confirmed_no_threats: bool = False

def platform_version(name):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)(?:-(\d+))?", name)
    return tuple(int(value or 0) for value in match.groups()) if match else None

def find_defender(program_data=None, program_files=None):
    """Usa exclusivamente directorios de instalación documentados por Microsoft."""
    if program_data is None:
        if os.name != "nt":
            raise FileScanError("El análisis con Defender solo está disponible en Windows.")
        try:
            from win32com.shell import shell, shellcon
            program_data = shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, 0, 0)
            program_files = shell.SHGetFolderPath(0, shellcon.CSIDL_PROGRAM_FILES, 0, 0)
        except Exception:
            raise FileScanError("No se pudieron localizar las carpetas de Windows.") from None
    platform = Path(program_data) / "Microsoft" / "Windows Defender" / "Platform"
    fallback = Path(program_files) / "Windows Defender" / "MpCmdRun.exe"
    candidates = []
    try:
        for folder in platform.iterdir():
            version = platform_version(folder.name)
            if version is not None:
                candidates.append((version, folder / "MpCmdRun.exe"))
    except OSError:
        pass
    for _, path in sorted(candidates, reverse=True):
        try:
            if path.is_file() and path.resolve().is_relative_to(platform.resolve()):
                return path.resolve()
        except OSError:
            pass
    try:
        if fallback.is_file() and fallback.resolve().is_relative_to(fallback.parent.resolve()):
            return fallback.resolve()
    except OSError:
        pass
    raise FileScanError("No se encontró Microsoft Defender (MpCmdRun.exe).")

def selected_file(path):
    if not path or str(path).startswith(("\\\\", "//")):
        raise FileScanError("Selecciona un archivo local.")
    try:
        selected = Path(path).resolve(strict=True)
        if not selected.is_file() or str(selected).startswith(("\\\\", "//")):
            raise FileScanError("Selecciona un archivo local, no una carpeta o ruta de red.")
        if os.name == "nt":
            import ctypes
            drive = ctypes.windll.kernel32.GetDriveTypeW(str(selected.anchor))
            if drive not in (2, 3, 5, 6):
                raise FileScanError("No se admiten archivos en unidades de red.")
        return selected
    except OSError:
        raise FileScanError("El archivo ya no está disponible o no se puede consultar.") from None

def command(executable, path):
    return [str(executable), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"]

def decode_output(raw):
    if not raw:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        value = raw.decode("utf-16", errors="replace")
    else:
        try:
            value = raw.decode("utf-8-sig")
        except UnicodeError:
            encoding = locale.getpreferredencoding(False)
            if os.name == "nt":
                import ctypes
                encoding = "cp" + str(ctypes.windll.kernel32.GetOEMCP())
            value = raw.decode(encoding, errors="replace")
    return value[:16000] + ("\n[Salida recortada]" if len(value) > 16000 else "")

def explicitly_no_threats(output, path):
    """Reconoce únicamente el formato observado, para el archivo solicitado.

    Un código 0 por sí solo no es prueba de ausencia de detecciones.
    Si la salida cambia de idioma, contiene información adicional o no
    identifica el archivo, dejamos el resultado como no concluyente.
    """
    if not path or "\n" in str(path) or "\r" in str(path):
        return False
    lines = [line.strip().casefold() for line in output.splitlines() if line.strip()]
    expected = f"scanning {path} found no threats.".casefold()
    expected_quoted = f'scanning "{path}" found no threats.'.casefold()
    return len(lines) == 3 and lines[:2] == ["scan starting...", "scan finished."] and lines[2] in (expected, expected_quoted)

def interpret_scan(code, output, path=None, stderr_present=False):
    if code == 0:
        if not stderr_present and explicitly_no_threats(output, path):
            return ScanResult("No se detectaron amenazas",
                              "Microsoft Defender no encontró amenazas en este archivo durante el análisis. Esto no garantiza su seguridad absoluta.",
                              output, False, code, True)
        return ScanResult("Análisis completado",
                          "Defender terminó el análisis, pero no confirmó explícitamente que no hubiera amenazas. Consulta los detalles técnicos.",
                          output, False, code)
    if code == 2:
        return ScanResult("Revisar resultado",
                          "El análisis requiere atención. Defender pudo encontrar una amenaza o un error. No confirma malware. Consulta los detalles antes de abrir el archivo.",
                          output, True, code)
    return ScanResult("No confirmado",
                      "No se pudo confirmar el resultado del análisis. Consulta los detalles o abre Seguridad de Windows.",
                      output, False, code)

def scan_file(path, runner=subprocess.run, locator=find_defender):
    selected = selected_file(path)
    executable = locator()
    try:
        result = runner(command(executable, selected), shell=False, capture_output=True, timeout=180,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return ScanResult("No confirmado",
                          "Se agotaron los tres minutos de espera. Defender podría continuar el análisis; consulta Seguridad de Windows.", "", False)
    except PermissionError:
        return ScanResult("Sin permisos",
                          "Windows denegó el acceso a Defender. Revisa los permisos o usa Seguridad de Windows.", "", False)
    except OSError:
        return ScanResult("No confirmado",
                          "No se pudo iniciar Defender. Abre Seguridad de Windows.", "", False)
    output = decode_output(result.stdout) + ("\n" + decode_output(result.stderr) if result.stderr else "")
    return interpret_scan(result.returncode, output, selected, bool(result.stderr))
