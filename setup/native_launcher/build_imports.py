"""Generate a COFF AMD64 import table for documented Win32 APIs.
GNU ld's PE linker groups the standard .idata sections and writes the PE headers.
"""
from pathlib import Path
import struct
import sys

DLLS = [
    ("KERNEL32.dll", ("GetEnvironmentVariableW","GetModuleFileNameW","GetFileAttributesW","CreateProcessW","CloseHandle","WaitForSingleObject","GetExitCodeProcess","GetLastError","ExitProcess")),
    ("USER32.dll", ("MessageBoxW",)),
    ("SHELL32.dll", ("SHGetFolderPathW",)),
    ("COMDLG32.dll", ("GetOpenFileNameW","CommDlgExtendedError")),
]
sections = {n: [bytearray(), []] for n in (".idata$2",".idata$4",".idata$5",".idata$6")}
symbols = []
indices = {}

def sym(name, section, value, storage=2):
    indices[name] = len(symbols)
    symbols.append((name,section,value,storage))

def push(section, blob):
    data=sections[section][0]
    at=len(data)
    data.extend(blob)
    return at

def rva(section, offset, symbol):
    sections[section][1].append((offset,symbol,3)) # IMAGE_REL_AMD64_ADDR32NB

for i,(dll,funcs) in enumerate(DLLS):
    token=str(i)
    desc=push(".idata$2",b"\0"*20)
    rva(".idata$2",desc,"lookup"+token)
    rva(".idata$2",desc+12,"dll"+token)
    rva(".idata$2",desc+16,"iat"+token)
    sym("lookup"+token,".idata$4",len(sections[".idata$4"][0]))
    sym("iat"+token,".idata$5",len(sections[".idata$5"][0]))
    for func in funcs:
        hint=push(".idata$6",b"\0\0"+func.encode("ascii")+b"\0")
        if len(sections[".idata$6"][0])%2: push(".idata$6",b"\0")
        sym("hint_"+func,".idata$6",hint)
        lookup=push(".idata$4",b"\0"*8)
        iat=push(".idata$5",b"\0"*8)
        sym("__imp_"+func,".idata$5",iat)
        rva(".idata$4",lookup,"hint_"+func)
        rva(".idata$5",iat,"hint_"+func)
    push(".idata$4",b"\0"*8)
    push(".idata$5",b"\0"*8)
    sym("dll"+token,".idata$6",push(".idata$6",dll.encode("ascii")+b"\0"))
    if len(sections[".idata$6"][0])%2: push(".idata$6",b"\0")
# COFF object header, section headers, raw data+relocs, symbol table, string table.
head_size=20+40*len(sections)
body=bytearray()
headers=[]
for name,(data,relocs) in sections.items():
    rawptr=head_size+len(body)
    body.extend(data)
    relocptr=head_size+len(body) if relocs else 0
    for offset,target,typ in relocs:
        body.extend(struct.pack("<IIH",offset,indices[target],typ))
    flags=0xC0400040
    headers.append(struct.pack("<8sIIIIIIHHI",name.encode(),0,0,len(data),rawptr,relocptr,0,len(relocs),0,flags))
symptr=head_size+len(body)
strings=bytearray(b"\0"*4)
for name,sec,value,storage in symbols:
    if len(name)<=8:
        field=name.encode().ljust(8,b"\0")
    else:
        field=struct.pack("<II",0,len(strings))
        strings.extend(name.encode()+b"\0")
    body.extend(struct.pack("<8sIhHBB",field,value,list(sections).index(sec)+1,0,storage,0))
struct.pack_into("<I",strings,0,len(strings))
body.extend(strings)
header=struct.pack("<HHIIIHH",0x8664,len(sections),0,symptr,len(symbols),0,0)
Path(sys.argv[1]).write_bytes(header+b"".join(headers)+body)
