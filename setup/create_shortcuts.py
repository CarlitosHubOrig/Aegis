"""Se ejecuta con el Python del entorno instalado, que contiene pywin32."""
import sys
import os
from pathlib import Path
import win32com.client

root = Path(sys.argv[1])
shell = win32com.client.Dispatch("WScript.Shell")
folder = Path(shell.SpecialFolders("Programs")) / "Aegis (CarlitosOrig)"
# No se sobrescribe una carpeta ni accesos existentes.
folder.mkdir(exist_ok=False)
try:
    for name, target, args in (
        ("Aegis.lnk", root / "Aegis.exe", ""),
        ("Desinstalar Aegis.lnk", Path(sys.argv[2]),
         '-NoProfile -ExecutionPolicy Bypass -File "' + str(root / "Desinstalar_Aegis.ps1") + '"'),
    ):
        link = shell.CreateShortcut(str(folder / name))
        link.TargetPath = str(target)
        link.Arguments = args
        link.WorkingDirectory = str(root / "app") if name == "Aegis.lnk" else os.environ["TEMP"]
        link.IconLocation = str(root / "app" / "assets" / "aegis.ico") + ",0"
        link.Description = "Aegis — CarlitosOrig"
        link.Save()
except Exception:
    for name in ("Aegis.lnk", "Desinstalar Aegis.lnk"):
        (folder / name).unlink(missing_ok=True)
    folder.rmdir()
    raise
