
import os
import ntpath


SYSTEM_PROCESSES = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe"
}


def analyze_process(process):

    name = process["name"].lower()
    path = process["path"]

    reasons = []

    if not path or path == "No disponible":

        return {
            "status": "Sin datos",
            "reason": "No se pudo consultar el ejecutable."
        }

    path = ntpath.normpath(path).lower()

    windows = ntpath.normpath(
        os.getenv("SystemRoot", "C:\\Windows")
    ).lower()

    trusted_locations = [
        ntpath.join(windows, "system32"),
        ntpath.join(windows, "syswow64")
    ]

    if name in SYSTEM_PROCESSES:

        directory = ntpath.dirname(path)

        if directory not in trusted_locations:

            reasons.append(
                "Proceso con nombre del sistema "
                "fuera de su ubicación habitual."
            )

    folders = path.split("\\")

    if "temp" in folders or "tmp" in folders:

        reasons.append(
            "Ejecutable ubicado en una carpeta temporal."
        )

    if "downloads" in folders or "descargas" in folders:

        reasons.append(
            "Ejecutable ubicado en Descargas."
        )

    filename = ntpath.basename(path)

    if filename != name:

        reasons.append(
            "El nombre del proceso no coincide "
            "con el nombre del ejecutable."
        )

    if reasons:

        return {
            "status": "Revisar",
            "reason": " | ".join(reasons)
        }

    return {
        "status": "Sin avisos",
        "reason": "No se detectaron coincidencias con las reglas actuales."
    }
