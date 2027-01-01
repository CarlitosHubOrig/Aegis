"""Build a Windows .rsrc COFF section containing the user-supplied ICO."""
from pathlib import Path
import struct
import sys

ico=Path(sys.argv[1]).read_bytes()
zero,typ,count=struct.unpack_from("<HHH",ico)
assert zero==0 and typ==1 and 0<count<100
images=[]
group=bytearray(struct.pack("<HHH",0,1,count))
for i in range(count):
    w,h,col,r,planes,bpp,size,offset=struct.unpack_from("<BBBBHHII",ico,6+i*16)
    img=ico[offset:offset+size]
    assert len(img)==size
    images.append(img)
    group.extend(struct.pack("<BBBBHHIH",w,h,col,r,planes,bpp,size,i+1))
# Directory tree: icon type -> image IDs -> neutral language; group -> ID 1 -> neutral language.
tree={3:{i+1:{0:img} for i,img in enumerate(images)},14:{1:{0:bytes(group)}}}
data=bytearray()
relocs=[]
symbols=[]
leaves=[]

def alloc(n,alignment=4):
    while len(data)%alignment: data.append(0)
    p=len(data);data.extend(b"\0"*n);return p
def directory(children):
    p=alloc(16+8*len(children))
    struct.pack_into("<IIHHHH",data,p,0,0,0,0,0,len(children))
    for i,(key,value) in enumerate(sorted(children.items())):
        entry=p+16+i*8
        if isinstance(value,dict): target=0x80000000|directory(value)
        else:
            target=alloc(16);leaves.append((target,value))
        struct.pack_into("<II",data,entry,key,target)
    return p
assert directory(tree)==0
for i,(entry,blob) in enumerate(leaves):
    pos=alloc(len(blob));data[pos:pos+len(blob)]=blob
    struct.pack_into("<IIII",data,entry,0,len(blob),0,0)
    relocs.append((entry,i,3))
    symbols.append((f"icon{i}",pos))
rawptr=60
relocptr=rawptr+len(data)
symptr=relocptr+10*len(relocs)
fileheader=struct.pack("<HHIIIHH",0x8664,1,0,symptr,len(symbols),0,0)
sechdr=struct.pack("<8sIIIIIIHHI",b".rsrc",0,0,len(data),rawptr,relocptr,0,len(relocs),0,0x40300040)
out=bytearray(fileheader+sechdr+data)
for entry,i,typ in relocs:out.extend(struct.pack("<IIH",entry,i,typ))
for name,pos in symbols:out.extend(struct.pack("<8sIhHBB",name.encode().ljust(8,b"\0"),pos,1,0,2,0))
out.extend(struct.pack("<I",4))
Path(sys.argv[2]).write_bytes(out)
