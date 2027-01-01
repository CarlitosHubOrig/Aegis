"""Instalador por usuario para Windows; no modifica las protecciones del sistema."""
import datetime
import json
import os
from pathlib import Path
import queue
import shutil
import struct
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
from core.version import APP_ID, PUBLISHER, VERSION_LABEL
from core.single_instance import InstanceLock
from setup.launcher_build import copy_launcher, launcher_command, verify_launcher

UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall" + "\\" + APP_ID
PAYLOAD_DIRS = ("core", "ui", "assets", "docs")
PAYLOAD_FILES = ("main.py", "requirements.txt", "LEEME.md", "CHANGELOG.md", "ROADMAP.md", "diagnostico_trafico.py")
MARKER = ".aegis-install.json"

def quote_command(args):
    return subprocess.list2cmdline([str(x) for x in args])

def marker_data(root, installed_at=None):
    return {
        "app_id": APP_ID, "version": VERSION_LABEL, "install_path": str(root),
        "installed_at_utc": installed_at or datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "startup_commands": [quote_command([(root / ".venv" / "Scripts" / exe).resolve(),
                                             (root / "app" / "main.py").resolve()])
                             for exe in ("python.exe", "pythonw.exe")] + [launcher_command(root)],
    }

def copy_payload(source, destination):
    destination.mkdir()
    for name in PAYLOAD_DIRS:
        shutil.copytree(source / name, destination / name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
    for name in PAYLOAD_FILES:
        shutil.copy2(source / name, destination / name)

def run(args, **kwargs):
    # No se utiliza shell; las rutas con espacios se pasan como argumentos.
    subprocess.run([str(a) for a in args], check=True, **kwargs)

def install(status):
    import winreg
    if os.name != "nt" or struct.calcsize("P") != 8 or not (3, 11) <= sys.version_info[:2] <= (3, 13):
        raise RuntimeError("Se necesita Python 3.11–3.13 de 64 bits en Windows.")
    lock = InstanceLock()
    if not lock.acquired:
        raise RuntimeError("Cierra Aegis por completo desde la bandeja y vuelve a intentarlo.")
    root = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Aegis"
    ps = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    owned_root = False
    owned_key = False
    shortcuts_created = False
    shortcut_folder = None
    try:
        if root.exists() or root.is_symlink():
            raise RuntimeError("La carpeta de instalación ya existe. Desinstala la beta anterior antes de volver a instalarla: " + str(root))
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY):
                raise RuntimeError("Ya existe una entrada de desinstalación Aegis. Desinstala primero la versión anterior.")
        except FileNotFoundError:
            pass
        if not ps.is_file():
            raise RuntimeError("No se encuentra Windows PowerShell.")
        # Se utiliza la carpeta Programs real, también si Windows la redirige.
        programs = subprocess.check_output([str(ps), "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; [Environment]::GetFolderPath('Programs')"],
            text=True, encoding="utf-8").strip()
        if not programs:
            raise RuntimeError("No se encuentra la carpeta del menú Inicio.")
        shortcut_folder = Path(programs) / "Aegis (CarlitosOrig)"
        if shortcut_folder.exists() or shortcut_folder.is_symlink():
            raise RuntimeError("Ya existe la carpeta de accesos de Aegis; no se sobrescribirá.")
        verify_launcher(SOURCE / "Aegis.exe")
        root.parent.mkdir(parents=True, exist_ok=True)
        root.mkdir()
        owned_root = True
        status("Copiando archivos de Aegis…")
        copy_payload(SOURCE, root / "app")
        shutil.copy2(SOURCE / "setup" / "uninstall.ps1", root / "Desinstalar_Aegis.ps1")
        status("Preparando entorno Python aislado…")
        run([sys._base_executable, "-m", "venv", root / ".venv"])
        python = root / ".venv" / "Scripts" / "python.exe"
        status("Descargando dependencias. Esto puede tardar varios minutos…")
        run([python, "-m", "pip", "--disable-pip-version-check", "install", "--timeout", "20", "--retries", "2", "-r",
             root / "app" / "requirements.txt"])
        status("Comprobando dependencias…")
        run([python, "-c", "import PySide6.QtWidgets, PySide6.QtNetwork, psutil, win32com.client, pycaw.pycaw, comtypes"])
        run([python, "-m", "compileall", "-q", root / "app" / "core", root / "app" / "ui", root / "app" / "main.py"])
        run([python, "-c", "import ui.aegis_window"], cwd=root / "app")
        status("Configurando el lanzador gráfico…")
        copy_launcher(SOURCE / "Aegis.exe", root / "Aegis.exe")
        status("Registrando Aegis en Windows…")
        (root / MARKER).write_text(json.dumps(marker_data(root), indent=2), encoding="utf-8")
        run([python, SOURCE / "setup" / "create_shortcuts.py", root, ps])
        shortcuts_created = True
        # Se crea únicamente la entrada de Aegis en HKCU.
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE) as key:
            owned_key = True
            for name, value in {
                "DisplayName": "Aegis BETA 1",
                "DisplayVersion": VERSION_LABEL,
                "Publisher": PUBLISHER,
                "InstallLocation": str(root),
                "DisplayIcon": str(root / "app" / "assets" / "aegis.ico"),
                "UninstallString": quote_command([ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                                                   "-File", root / "Desinstalar_Aegis.ps1"]),
            }.items():
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
            for name in ("NoModify", "NoRepair"):
                winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 1)
        return root
    except Exception as error:
        cleanup_errors = []
        if owned_key:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
            except OSError as exc:
                cleanup_errors.append(str(exc))
        if shortcuts_created and shortcut_folder:
            try:
                for name in ("Aegis.lnk", "Desinstalar Aegis.lnk"):
                    (shortcut_folder / name).unlink(missing_ok=True)
                shortcut_folder.rmdir()
            except OSError as exc:
                cleanup_errors.append(str(exc))
        if owned_root:
            try:
                shutil.rmtree(root)
            except OSError as exc:
                cleanup_errors.append(str(exc))
        detail = "\nLa instalación incompleta no pudo retirarse por completo: " + "; ".join(cleanup_errors) if cleanup_errors else ""
        raise RuntimeError(str(error) + detail) from error
    finally:
        lock.close()

class Wizard:
    """Asistente gráfico monocromático. Los términos se aceptan dentro de Aegis."""
    BG = "#282828"
    PANEL = "#202020"
    FG = "#ffffff"
    LINE = "#555555"

    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Instalación de Aegis — BETA 1")
        self.root.minsize(590, 430)
        self.root.geometry("650x470")
        self.root.configure(background=self.BG)
        self.root.iconbitmap(str(SOURCE / "assets" / "aegis.ico"))
        self.root.option_add("*Font", ("Segoe UI", 10))
        self.busy = False
        self.result = None
        self.events = queue.Queue()
        self.configure_styles()

        header = tk.Frame(self.root, bg=self.PANEL, highlightthickness=0)
        header.pack(fill="x")
        inside = tk.Frame(header, bg=self.PANEL)
        inside.pack(fill="x", padx=22, pady=16)
        self.logo = tk.PhotoImage(file=str(SOURCE / "assets" / "logo.png")).subsample(7, 7)
        tk.Label(inside, image=self.logo, bg=self.PANEL, bd=0).pack(side="left", padx=(0,16))
        names = tk.Frame(inside, bg=self.PANEL)
        names.pack(side="left", fill="x", expand=True)
        tk.Label(names, text="Aegis", font=("Segoe UI", 24, "normal"),
                 fg=self.FG, bg=self.PANEL, anchor="w").pack(fill="x")
        tk.Label(names, text=f"{VERSION_LABEL}  ·  {PUBLISHER}", font=("Segoe UI", 10),
                 fg=self.FG, bg=self.PANEL, anchor="w").pack(fill="x")
        tk.Frame(self.root, bg=self.LINE, height=1).pack(fill="x")

        frame = ttk.Frame(self.root, padding=(22, 17, 22, 16))
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Instalar Aegis", style="Section.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Aegis se instalará para tu cuenta de Windows.", wraplength=535).pack(anchor="w", pady=(4,15))

        ttk.Label(frame, text="Carpeta de instalación", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0,4))
        dest = str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Aegis")
        self.destination = tk.StringVar(value=dest)
        field = ttk.Entry(frame, textvariable=self.destination, state="readonly", style="Path.TEntry")
        field.pack(fill="x", ipady=4)
        ttk.Label(frame, text="Se conservarán tus registros, preferencias y claves anteriores. "
                    "Se requiere Internet para descargar las dependencias.",
                    wraplength=535, justify="left").pack(anchor="w", pady=(9,16))

        separator = tk.Frame(frame, bg=self.LINE, height=1)
        separator.pack(fill="x", pady=(0,12))
        self.status = tk.StringVar(value="Listo para instalar.")
        ttk.Label(frame, textvariable=self.status, wraplength=535, justify="left").pack(anchor="w")
        self.progress = ttk.Progressbar(frame, mode="determinate", maximum=100,
                                       style="Aegis.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(8,0))
        # Los controles inferiores permanecen anclados al borde inferior.
        footer = tk.Frame(self.root, bg=self.PANEL)
        footer.pack(side="bottom", fill="x")
        tk.Frame(footer, bg=self.LINE, height=1).pack(fill="x")
        bar = tk.Frame(footer, bg=self.PANEL)
        bar.pack(fill="x", padx=22, pady=12)
        self.cancel = ttk.Button(bar, text="Cancelar", command=self.close, width=13)
        self.cancel.pack(side="right")
        self.install_btn = ttk.Button(bar, text="Instalar", command=self.start,
                                      style="Primary.TButton", width=16)
        self.install_btn.pack(side="right", padx=(0,8))
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(100, self.poll)
        self.root.update_idletasks()
        width, height = self.root.winfo_width(), self.root.winfo_height()
        x = max(0, (self.root.winfo_screenwidth() - width)//2)
        y = max(0, (self.root.winfo_screenheight() - height)//2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")

    def configure_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), foreground=self.FG, background=self.BG)
        style.configure("TFrame", background=self.BG)
        style.configure("TLabel", background=self.BG, foreground=self.FG)
        style.configure("Section.TLabel", font=("Segoe UI", 15, "bold"))
        style.configure("TButton", background="#343434", foreground=self.FG, bordercolor="#696969",
                        lightcolor="#343434", darkcolor="#343434", focusthickness=1, padding=(12,7))
        style.map("TButton", background=[("disabled","#2d2d2d"),("pressed","#252525"),("active","#474747")],
                  foreground=[("disabled","#8d8d8d")])
        style.configure("Primary.TButton", background="#535353", foreground=self.FG, bordercolor="#a0a0a0")
        style.map("Primary.TButton", background=[("disabled","#2d2d2d"),("pressed","#353535"),("active","#656565")])
        style.configure("Path.TEntry", fieldbackground=self.PANEL, foreground=self.FG,
                        bordercolor=self.LINE, lightcolor=self.PANEL, darkcolor=self.PANEL,
                        padding=(7,4))
        style.map("Path.TEntry", fieldbackground=[("readonly",self.PANEL)], foreground=[("readonly",self.FG)])
        style.configure("Aegis.Horizontal.TProgressbar", troughcolor=self.PANEL, background="#8e8e8e",
                        bordercolor=self.LINE, lightcolor="#8e8e8e", darkcolor="#8e8e8e", thickness=9)

    def start(self):
        if self.busy or self.result is not None:
            return
        self.busy = True
        self.install_btn.configure(state="disabled")
        self.cancel.configure(state="disabled")
        self.progress.configure(mode="indeterminate")
        self.progress.start(15)
        self.status.set("Preparando la instalación…")
        def worker():
            try:
                result = install(lambda s: self.events.put(("status", s)))
                self.events.put(("done", result))
            except Exception as exc:
                self.events.put(("error", str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        while True:
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "status":
                self.status.set(value)
                continue
            self.progress.stop()
            self.progress.configure(mode="determinate", value=100 if kind=="done" else 0)
            self.busy = False
            self.cancel.configure(state="normal", text="Cerrar")
            if kind == "done":
                self.result = value
                self.status.set("Instalación completada. Aegis está disponible en el menú Inicio.")
                self.install_btn.configure(text="Abrir Aegis", command=self.launch, state="normal")
            else:
                self.status.set("No se completó la instalación.")
                self.install_btn.configure(state="normal")
                messagebox.showerror("Instalación de Aegis", value, parent=self.root)
        self.root.after(100, self.poll)

    def launch(self):
        if not self.result:
            return
        try:
            subprocess.Popen([str(self.result / "Aegis.exe")], cwd=self.result / "app")
        except OSError as exc:
            messagebox.showerror("Aegis", str(exc), parent=self.root)
            return
        self.root.destroy()

    def close(self):
        if self.busy:
            messagebox.showinfo("Aegis", "Espera a que termine la instalación.", parent=self.root)
        else:
            self.root.destroy()

if __name__ == "__main__":
    if os.name != "nt":
        raise SystemExit("El instalador funciona únicamente en Windows.")
    Wizard().root.mainloop()
