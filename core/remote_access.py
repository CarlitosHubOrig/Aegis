"""Correlación defensiva de herramientas remotas conocidas. No inspecciona sesiones."""
from dataclasses import dataclass,field
import ntpath
import re

# Lista conservadora de nombres habituales. Una coincidencia no autentica el producto.
ALIASES = {
    "AnyDesk": {"anydesk.exe","anydesk_service.exe"},
    "TeamViewer": {"teamviewer.exe","teamviewer_service.exe","teamviewerqs.exe","teamviewer_host.exe","teamviewerhost.exe"},
    "RustDesk": {"rustdesk.exe","rustdesk_service.exe"},
    "Supremo": {"supremo.exe","supremoservice.exe","supremosystem.exe"},
    "UltraViewer": {"ultraviewer.exe","ultraviewer_desktop.exe","ultraviewer_service.exe"},
    "Splashtop": {"splashtop.exe","splashtopstreamer.exe"},
    "ScreenConnect / ConnectWise": {"screenconnect.clientservice.exe","screenconnect.windowsclient.exe","screenconnect.client.exe"},
    "AeroAdmin": {"aeroadmin.exe"},
    "Quick Assist": {"quickassist.exe"},
    "Asistencia remota de Windows": {"msra.exe"},
    "Cliente RDP de Windows": {"mstsc.exe","msrdc.exe"},
}
INSTALL_LABELS = {
    "AnyDesk": ("anydesk",),
    "TeamViewer": ("teamviewer",),
    "RustDesk": ("rustdesk",),
    "Supremo": ("supremo",),
    "UltraViewer": ("ultraviewer",),
    "Splashtop": ("splashtop",),
    "ScreenConnect / ConnectWise": ("screenconnect","connectwise control","connectwise screenconnect"),
    "AeroAdmin": ("aeroadmin",),
    "Quick Assist": ("quick assist","asistencia rápida"),
    "Chrome Remote Desktop": ("chrome remote desktop","escritorio remoto de chrome"),
}
WINDOWS_TOOLS = {"Quick Assist","Asistencia remota de Windows","Cliente RDP de Windows"}

def match_exe(name,path=""):
    actual=ntpath.basename(path).casefold() if isinstance(path,str) and path not in ("","No disponible") else ""
    name=ntpath.basename(name).casefold() if isinstance(name,str) else ""
    wanted=actual or name
    for product,names in ALIASES.items():
        if wanted in names:
            return product
    folded=path.casefold() if isinstance(path,str) else ""
    if wanted == "remoting_host.exe" and "chrome remote desktop" in folded:
        return "Chrome Remote Desktop"
    if wanted in ("srserver.exe","srmanager.exe","srfeature.exe") and "splashtop" in folded:
        return "Splashtop"
    return None

def match_label(name):
    if not isinstance(name,str):
        return None
    name=name.strip().casefold()
    for product,labels in INSTALL_LABELS.items():
        for label in labels:
            if name==label or name.startswith(label+" ") or name.startswith(label+"("):
                return product
    return None

def path_key(path):
    return ntpath.normcase(ntpath.normpath(path)) if isinstance(path,str) and path not in ("","No disponible") else ""

def executable_candidate(path):
    return bool(isinstance(path,str) and re.fullmatch(r"[a-zA-Z]:\\[^\x00\r\n:*?<>|\"%/]+\.exe",path,re.I)
                and ntpath.normpath(path)==path)

@dataclass(frozen=True)
class Installation:
    product:str
    name:str
    publisher:str
    version:str
    source:str

@dataclass(frozen=True)
class Inventory:
    entries:tuple[Installation,...]
    read:int
    total:int

UNINSTALL=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

def read_install_scope(reg,root,view,label):
    items=[]
    try:
        handle=reg.OpenKey(root,UNINSTALL,0,reg.KEY_READ|view)
    except FileNotFoundError:
        return items,True
    except OSError:
        return items,False
    complete=True
    with handle:
        try:
            count=reg.QueryInfoKey(handle)[0]
            for i in range(count):
                try:
                    child=reg.EnumKey(handle,i)
                    with reg.OpenKey(handle,child,0,reg.KEY_QUERY_VALUE|view) as key:
                        def value(n):
                            try:
                                v,_=reg.QueryValueEx(key,n)
                                return v[:200] if isinstance(v,str) else ""
                            except FileNotFoundError:
                                return ""
                        name=value("DisplayName")
                        product=match_label(name)
                        if product:
                            items.append(Installation(product,name,value("Publisher"),value("DisplayVersion"),label))
                except OSError:
                    complete=False
            if reg.QueryInfoKey(handle)[0]!=count:
                complete=False
        except OSError:
            complete=False
    return items,complete

def collect_installations():
    import winreg
    import win32api
    arch=win32api.GetNativeSystemInfo()[0]
    views=[(winreg.KEY_WOW64_64KEY,"64 bits"),(winreg.KEY_WOW64_32KEY,"32 bits")] if arch in (6,9,12) else [(0,"32 bits")]
    # La vista de HKCU puede estar compartida. Duplicados visuales se consolidan.
    entries=[]
    read=0
    specs=[(root,view,scope+" / "+bits) for root,scope in ((winreg.HKEY_CURRENT_USER,"Usuario"),(winreg.HKEY_LOCAL_MACHINE,"Equipo")) for view,bits in views]
    for root,view,label in specs:
        result,valid=read_install_scope(winreg,root,view,label)
        entries.extend(result)
        read+=int(valid)
    dedup={}
    for item in entries:
        dedup.setdefault((item.product,item.name.casefold(),item.publisher.casefold(),item.version),item)
    return Inventory(tuple(dedup.values()),read,len(specs))

@dataclass
class Finding:
    product:str
    processes:list=field(default_factory=list)
    installed:list=field(default_factory=list)
    startup:list=field(default_factory=list)
    connections:list=field(default_factory=list)
    network_known:bool=False
    network_partial:bool=False

    def paths(self):
        candidates={}
        for row in self.processes:
            p=row.get("path","")
            if executable_candidate(p):
                candidates[path_key(p)]=p
        for entry in self.startup:
            if executable_candidate(entry.path) and match_exe("",entry.path)==self.product:
                candidates.setdefault(path_key(entry.path),entry.path)
        return sorted(candidates.values(),key=str.casefold)

def correlate(processes,network,startup,installations):
    findings={}
    def get(product):
        return findings.setdefault(product,Finding(product))
    for item in installations:
        get(item.product).installed.append(item)
    for entry in startup:
        # Las copias de Aegis no son entradas activas.
        if entry.source=="Aegis / Copia de inicio":
            continue
        product=match_exe("",entry.path) if entry.path else match_label(entry.name)
        if product:
            get(product).startup.append(entry)
    for p in processes or []:
        product=match_exe(p.get("name",""),p.get("path",""))
        if product:
            get(product).processes.append(p)

    indexed={}
    for c in network or []:
        if c.get("protocol")=="TCP" and c.get("status")=="ESTABLISHED" and c.get("remote") not in ("","—",None):
            pid=c.get("pid")
            started=c.get("process_started")
            if type(pid) is int and isinstance(started,(int,float)) and not isinstance(started,bool):
                indexed.setdefault((pid,started),[]).append(c)
    for finding in findings.values():
        finding.network_known=network is not None and processes is not None and bool(finding.processes)
        seen=set()
        for p in finding.processes:
            pid,started=p.get("pid"),p.get("started")
            if not path_key(p.get("path")) or not isinstance(started,(int,float)) or isinstance(started,bool):
                finding.network_partial=True
                continue
            for c in indexed.get((pid,started),[]):
                if path_key(c.get("path"))!=path_key(p.get("path")):
                    finding.network_partial=True
                    continue
                k=(pid,c.get("local"),c.get("remote"),c.get("protocol"))
                if k not in seen:
                    seen.add(k)
                    finding.connections.append(c)
    return sorted(findings.values(),key=lambda f:(not bool(f.processes),f.product.casefold()))

class RemoteAlertTracker:
    """Un aviso por producto durante la sesión; no alerta por instalación aislada."""
    def __init__(self):
        self.seen=set()
    def new(self,findings):
        events=[]
        for f in findings:
            if not f.processes or f.product in self.seen:
                continue
            self.seen.add(f.product)
            events.append((f,"Info" if f.product=="Cliente RDP de Windows" else "Revisar"))
        return events
