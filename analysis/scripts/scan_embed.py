import struct, re

data=open("language_server.exe","rb").read(237374976)
# sections: name, vaddr, rawptr, rawsize, vsize
sections=[
 ('.text',0x1000,1536,81598464,81598246),
 ('.rdata',0x4dd3000,81600000,129940480,129940212),
 ('.data',0xc9bf000,211540480,18897408,19571056),
 ('.pdata',0xdc6a000,230437888,4443136,4442760),
]
IMAGE=0x140000000
def off_to_va(off):
    for name,vaddr,rawptr,rawsize,vsize in sections:
        if rawptr<=off<rawptr+rawsize:
            return IMAGE+vaddr+(off-rawptr)
    return None
def va_to_off(va):
    rva=va-IMAGE
    for name,vaddr,rawptr,rawsize,vsize in sections:
        if vaddr<=rva<vaddr+max(rawsize,vsize):
            o=rawptr+(rva-vaddr)
            return o if 0<=o<len(data) else None
    return None

def find_ptr_len(needle_bytes):
    """find occurrences of needle in data, then search for (ptr,len) pairs pointing to it"""
    results=[]
    start=0
    while True:
        i=data.find(needle_bytes,start)
        if i<0: break
        va=off_to_va(i)
        if va:
            results.append((i,va))
        start=i+1
    return results

needles=[
 b'identity.tmpl',
 b'system_prompts/identity.tmpl',
 b'templates/system_prompts/identity.tmpl',
 b'google3/third_party/jetski/prompt/template_provider/templates/system_prompts/identity.tmpl',
 b'async_termination_rule.tmpl',
 b'SKILL.md',
 b'voice_system_instruction.tmpl',
]
for nd in needles:
    hits=find_ptr_len(nd)
    print(nd, [(hex(o),hex(v)) for o,v in hits])

# scan for string headers pointing to any .tmpl path
# Build map va->string for tmpl occurrences exact starts try all suffixes?
tmpl_offsets=[]
for m in re.finditer(rb'[ -~]{4,200}\.tmpl', data):
    tmpl_offsets.append(m.start())
print("tmpl regex hits",len(tmpl_offsets))

# Instead brute scan .data/.rdata for triple headers where s1 len 10..250 ptr valid to printable path containing .tmpl or templates/
# iterate 8-byte aligned uint64 pairs in .data section (where embed.FS vars live)
sec_rdata=sections[1]; sec_data=sections[2]
regions=[sec_rdata, sec_data]
candidates=[]
for sname,vaddr,rawptr,rawsize,vsize in regions:
    print(f"scanning {sname}")
    # step 8
    for off in range(rawptr, rawptr+rawsize-48, 8):
        p1,l1,p2,l2,p3,l3 = struct.unpack_from('<QQQQQQ', data, off)
        if not (8<=l1<=300 and 0<=l2<=500000 and 0<=l3<=200):
            continue
        o1=va_to_off(p1)
        if o1 is None: continue
        s1=data[o1:o1+l1]
        if b'.tmpl' not in s1 and b'templates/' not in s1 and b'SKILL' not in s1 and b'prompts/' not in s1:
            continue
        # printable?
        try:
            t1=s1.decode()
        except: continue
        if not all(32<=ord(c)<127 for c in t1): continue
        o2=va_to_off(p2)
        if o2 is None and l2>0: continue
        candidates.append((off,t1,l1,l2,l3,o2,p2))
        #print(hex(off),t1,l2)
print(f"candidates {len(candidates)}")
for c in candidates[:200]:
    off,t1,l1,l2,l3,o2,p2=c
    snippet=data[o2:o2+120] if o2 is not None else b''
    print(f"{off:#x} name={t1!r} datalen={l2} hashlen={l3} dataoff={o2} snippet={snippet[:100]!r}")

import pickle, json
with open("extracted/analysis/embed_candidates.json","w") as f:
    json.dump([{"off":c[0],"name":c[1],"datalen":c[3],"hashlen":c[4],"dataoff":c[5]} for c in candidates],f,indent=1)
