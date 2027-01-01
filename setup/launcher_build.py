"""Valida y copia el lanzador nativo ya compilado; no requiere compiladores."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess

def launcher_command(root):
    return subprocess.list2cmdline([str((root / "Aegis.exe").resolve())])

def verify_launcher(path):
    data = Path(path).read_bytes()
    if len(data) < 256 or data[:2] != b"MZ":
        raise ValueError("No se encontró un ejecutable Windows válido.")
    offset = struct.unpack_from("<I", data, 60)[0]
    if offset + 24 + 112 > len(data) or data[offset:offset+4] != b"PE\0\0":
        raise ValueError("El lanzador tiene una cabecera PE inválida.")
    machine = struct.unpack_from("<H", data, offset+4)[0]
    magic = struct.unpack_from("<H", data, offset+24)[0]
    subsystem = struct.unpack_from("<H", data, offset+24+68)[0]
    if (machine, magic, subsystem) != (0x8664, 0x20b, 2):
        raise ValueError("Se requiere el lanzador Windows x64 de subsistema gráfico.")
    return hashlib.sha256(data).hexdigest()

def copy_launcher(source, output):
    digest = verify_launcher(source)
    shutil.copy2(source, output)
    if verify_launcher(output) != digest:
        raise OSError("El lanzador no se copió correctamente.")
