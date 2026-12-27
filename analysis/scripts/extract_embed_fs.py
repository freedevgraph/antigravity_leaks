import struct, os, hashlib, json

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

# embed FS arrays: (label, start_fileoff)
arrays=[
 ("template_provider_templates", 0x5a1ce98),
 ("composite_prompts", 0x598c118),
 ("mixed_tape_prompts", 0x59acb38),
 ("assets", 0x5b74ef8),
 ("metaschemas", 0x5aa6638),
]

def parse_entry(off):
    if off+48>len(data): return None
    p1,l1,p2,l2=struct.unpack_from('<QQQQ',data,off)
    h=data[off+32:off+48]
    if not (1<=l1<=400 and 0<=l2<=20000000): return None
    o1=va_to_off(p1)
    if o1 is None: return None
    s1=data[o1:o1+l1]
    if any(b<32 or b>126 for b in s1): return None
    name=s1.decode()
    if any(c in name for c in ' \t"\'{}[]()<>|'): return None
    if l2==0:
        o2=va_to_off(p2) if p2 else None
        # keep.txt files have l2=0 but non-zero hash/ptr; treat as empty file if hash nonzero or name not ending /
        cont=b''
    else:
        o2=va_to_off(p2)
        if o2 is None or o2+l2>len(data): return None
        cont=data[o2:o2+l2]
    is_dir = name.endswith('/')
    # directory entries must have zero hash (observed); file entries hash nonzero (except?)
    if is_dir and h!=b'\x00'*16:
        # could be end-of-array false entry; treat as invalid if also ...?
        pass
    return {"off":off,"name":name,"datalen":l2,"dataoff":o2,"hash":h.hex(),"is_dir":is_dir,"content":cont}

out_root="extracted/embed_fs"
os.makedirs(out_root,exist_ok=True)
manifest=[]
for label,start in arrays:
    print(f"\n== {label} at {start:#x} mt ==")
    entries=[]
    off=start
    for i in range(500):
        e=parse_entry(off)
        if e is None:
            print(f" stop at index {i} off {off:#x} (invalid entry)")
            break
        # stop conditions: name does not share expected root prefix after first?
        entries.append(e)
        off+=48
    print(f" entries={len(entries)}")
    # Determine fs root name for output subdir: use label subfolder, preserve full embed path inside it to avoid collisions
    # For template_provider, full name starts google3/... -> strip leading google3/third_party/jetski/prompt/template_provider/ for readability but keep full in manifest
    for e in entries:
        name=e["name"]
        # hash verification for small files
        cont=e["content"]
        sha=hashlib.sha256(cont).digest()
        hbytes=bytes.fromhex(e["hash"]) if e["hash"] else b''
        hash_ok = (len(cont)<=1024 and len(hbytes)==16 and hbytes[1:]==sha[1:16] and hbytes[0]==(~sha[0]&0xff))
        rec={"fs":label,"name":name,"is_dir":e["is_dir"],"size":len(cont),"sha256":hashlib.sha256(cont).hexdigest() if not e["is_dir"] else None,"embed_hash16":e["hash"],"hash_verified_small":bool(hash_ok)}
        manifest.append(rec)
        if e["is_dir"]:
            continue
        # output path: label/name  (name may be long; keep intact)
        outpath=os.path.join(out_root,label,name)
        # keep.txt empty files: ensure parent exists, write empty
        os.makedirs(os.path.dirname(outpath),exist_ok=True)
        with open(outpath,"wb") as f:
            f.write(cont)
        print(f"  {name}  {len(cont)} bytes  sha256={rec['sha256'][:12]}.. {'HASHOK' if hash_ok else ''}")

with open("extracted/embed_fs/MANIFEST.json","w") as f:
    json.dump(manifest,f,indent=1)
print(f"\ntotal manifest entries {len(manifest)}")
