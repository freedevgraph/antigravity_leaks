import struct, os, re, json, hashlib

data=open("language_server.exe","rb").read(237374976)
sections=[
 ('.text',0x1000,1536,81598464,81598246),
 ('.rdata',0x4dd3000,81600000,129940480,129940212),
 ('.data',0xc9bf000,211540480,18897408,19571056),
 ('.pdata',0xdc6a000,230437888,4443136,4442760),
 ('.ctors',0xe0a7000,234881024,512,8),
]
IMAGE=0x140000000
def va_to_off(va):
    rva=va-IMAGE
    for name,vaddr,rawptr,rawsize,vsize in sections:
        if vaddr<=rva<vaddr+max(rawsize,vsize):
            o=rawptr+(rva-vaddr)
            return o if 0<=o<len(data) else None
    return None

def is_entry(off):
    if off+48>len(data): return None
    p1,l1,p2,l2 = struct.unpack_from('<QQQQ', data, off)
    h=data[off+32:off+48]
    if not (1<=l1<=400): return None
    if not (0<=l2<=60000000): return None
    o1=va_to_off(p1)
    if o1 is None: return None
    s1=data[o1:o1+l1]
    # printable ASCII path, no control, allow unicode? restrict ascii
    if any(b<32 or b>126 for b in s1): return None
    try: name=s1.decode()
    except: return None
    # path-like: must contain '/' or '.' or be known file/dir style, and no spaces / quotes / braces etc
    if any(c in name for c in ' \t\n\r"\'{}[]()<>|*?'): return None
    if '/' not in name and '.' not in name and not name.isupper(): 
        # allow bare filenames like LICENSE?
        pass
    # first char alnum . _ /
    if not (name[0].isalnum() or name[0] in '._'):
        return None
    if l2==0:
        if p2!=0: return None
        o2=None
    else:
        o2=va_to_off(p2)
        if o2 is None: return None
        if o2+l2>len(data): return None
    return {"off":off,"name":name,"namelen":l1,"datalen":l2,"dataoff":o2,"hash":h.hex()}

candidates={}
# scan .rdata and .data aligned 8
for sname,vaddr,rawptr,rawsize,vsize in sections:
    if sname not in ('.rdata','.data'): continue
    for off in range(rawptr, rawptr+rawsize-48, 8):
        e=is_entry(off)
        if e:
            candidates[off]=e

print(f"total candidate entries {len(candidates)}")
# group consecutive (stride 48)
runs=[]
sorted_offs=sorted(candidates)
i=0
while i<len(sorted_offs):
    start=sorted_offs[i]
    run=[candidates[start]]
    j=i+1
    expected=start+48
    while j<len(sorted_offs) and sorted_offs[j]==expected:
        run.append(candidates[sorted_offs[j]])
        expected+=48
        j+=1
    if len(run)>=2:
        runs.append(run)
    i=j if j>i else i+1

print(f"runs >=2: {len(runs)}")
for run in runs:
    print(f"\nRUN at {run[0]['off']:#x} len={len(run)}")
    for e in run:
        print(f"  {e['name']}  datalen={e['datalen']} hash={e['hash'][:8]}... dataoff={e['dataoff']}")

with open("extracted/analysis/embed_runs.json","w") as f:
    json.dump(runs,f,indent=1)
