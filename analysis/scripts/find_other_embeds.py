import struct, hashlib, re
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

known_ranges=[(0x5a1ce98,27),(0x598c118,6),(0x59acb38,11),(0x5b74ef8,59),(0x5aa6638,48)]
def in_known(off):
    for s,n in known_ranges:
        if s<=off<s+n*48: return True
    return False

exts=('.tmpl','.md','.json','.html','.js','.mjs','.css','.svg','.txt','.yaml','.yml','.proto','.zip','.gz','.wasm','.png','.ico')
found=[]
for sname,vaddr,rawptr,rawsize,vsize in sections:
    for off in range(rawptr, rawptr+rawsize-48, 8):
        if in_known(off): continue
        p1,l1,p2,l2=struct.unpack_from('<QQQQ',data,off)
        if not (5<=l1<=300 and 1<=l2<=20000000): continue
        o1=va_to_off(p1); o2=va_to_off(p2)
        if o1 is None or o2 is None: continue
        s1=data[o1:o1+l1]
        if any(b<32 or b>126 for b in s1): continue
        name=s1.decode()
        if '/' not in name: continue
        if any(c in name for c in ' \t"\'{}[]()<>|'): continue
        if not name.lower().endswith(exts): continue
        # validate hash for <=1024
        h=data[off+32:off+48]
        cont=data[o2:o2+l2]
        sha=hashlib.sha256(cont).digest()
        hashmatch = (l2<=1024 and h[1:]==sha[1:16] and h[0]==(~sha[0]&0xff))
        if hashmatch:
            found.append((off,name,l2,True,cont[:60]))
        else:
            # for large, require stronger path-like: at least 2 slashes or known roots
            if name.count('/')>=2 and l2>1024:
                # check content printable ratio (text embeds) or known magic
                printable=sum(1 for b in cont[:2000] if 9<=b<=126 or b in (10,13))/max(1,min(len(cont),2000))
                if printable>0.95:
                    found.append((off,name,l2,False,cont[:60]))

print(f"found {len(found)}")
for off,name,l2,hm,snip in found:
    print(f"{off:#x} hashmatch={hm} len={l2} {name} snip={snip!r}")
