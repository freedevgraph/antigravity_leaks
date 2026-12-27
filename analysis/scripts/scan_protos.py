import struct, re
data=open("language_server.exe","rb").read(237374976)
sections=[
 ('.rdata',0x4dd3000,81600000,129940480,129940212),
 ('.data',0xc9bf000,211540480,18897408,19571056),
]
IMAGE=0x140000000
def va_to_off(va):
    rva=va-IMAGE
    for name,vaddr,rawptr,rawsize,vsize in sections:
        if vaddr<=rva<vaddr+max(rawsize,vsize):
            o=rawptr+(rva-vaddr)
            return o if 0<=o<len(data) else None
    return None

def parse_varint(buf,pos):
    result=0; shift=0
    while pos<len(buf):
        b=buf[pos]; pos+=1
        result|=(b&0x7f)<<shift
        if not (b&0x80): break
        shift+=7
        if shift>63: break
    return result,pos

found={}
for sname,vaddr,rawptr,rawsize,vsize in sections:
    for off in range(rawptr, rawptr+rawsize-16, 8):
        p,l=struct.unpack_from('<QQ',data,off)
        if not (20<=l<=2000000): continue
        o=va_to_off(p)
        if o is None or o+l>len(data): continue
        if data[o]!=0x0a: continue
        flen,p2=parse_varint(data,o+1)
        if not (5<=flen<=300): continue
        fname=data[p2:p2+flen]
        if not fname.endswith(b'.proto'): continue
        if any(b<32 or b>126 for b in fname): continue
        # next tag should be 0x12 (package field 2)
        if p2+flen>=o+l or data[p2+flen]!=0x12: continue
        name=fname.decode()
        found.setdefault(o, (name,l,off))
        #print(hex(o),name,l)

print(f"distinct descriptor blobs {len(found)}")
for o,(name,l,hoff) in sorted(found.items(), key=lambda kv: kv[1][0]):
    print(f"{o:#x} len={l} {name}")
import json
with open("extracted/analysis/proto_descriptors_index.json","w") as f:
    json.dump([{"fileoff":o,"name":name,"len":l,"headeroff":hoff} for o,(name,l,hoff) in found.items()],f,indent=1)
