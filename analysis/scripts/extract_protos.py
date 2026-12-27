import re, os, hashlib, json, struct
from google.protobuf import descriptor_pb2

data=open("language_server.exe","rb").read(237374976)

def read_varint(buf,pos):
    result=0; shift=0
    while pos<len(buf):
        b=buf[pos]; pos+=1
        result|=(b&0x7f)<<shift
        if not (b&0x80): return result,pos
        shift+=7
        if shift>63: raise ValueError("long varint")
    raise ValueError("eof")

def boundaries(blob_start, maxlen=5000000):
    pos=blob_start; bounds=[pos]; fields=[]
    limit=min(len(data), blob_start+maxlen)
    while pos<limit:
        try: tag,pos2=read_varint(data,pos)
        except: break
        field=tag>>3; wire=tag&7
        if field==0 or field>20 or wire in (3,4,6,7): break
        # Go protobuf marshals FileDescriptorProto fields in non-decreasing field-number order.
        # A decreasing field number indicates we have overrun into the next blob/string.
        if fields and field < fields[-1]:
            break
        pos=pos2
        ok=True
        try:
            if wire==0: v,pos=read_varint(data,pos)
            elif wire==2:
                ln,pos=read_varint(data,pos)
                if ln>2000000 or pos+ln>len(data): ok=False; break
                pos+=ln
            elif wire==5: pos+=4
            elif wire==1: pos+=8
        except: break
        if pos>limit: break
        fields.append(field); bounds.append(pos)
    return bounds,fields

def try_parse(blob, expected_name):
    fd=descriptor_pb2.FileDescriptorProto()
    try: fd.ParseFromString(blob)
    except Exception: return None
    if fd.name!=expected_name: return None
    try:
        if len(list(fd.UnknownFields()))>0: return None
    except Exception: pass
    if fd.syntax not in ('','proto2','proto3','editions'):
        # editions may store in edition field; syntax could be empty?
        # accept if edition set?
        pass
    return fd

# find filename starts by scanning path chars backwards from .proto\x12
starts={}
for m in re.finditer(rb'\.proto\x12', data):
    end=m.start()+6  # index of '.'? actually .proto length 6, filename end at m.start()+6
    # scan backwards over path chars
    i=m.start()-1
    while i>=0 and (data[i:i+1].isalnum() or data[i:i+1] in b'_/.-'):
        i-=1
    fname_start=i+1
    fname=data[fname_start:end].decode()
    flen=len(fname)
    # parse varint before fname_start
    # tag 0x0a should be 1-2 bytes before varint
    # try varint ending at fname_start
    for vstart in (fname_start-1, fname_start-2, fname_start-3):
        if vstart<0: continue
        if data[vstart]!=0x0a: continue
        try:
            v,p=read_varint(data,vstart+1)
        except: continue
        if p==fname_start and v==flen:
            starts[vstart]=fname  # blob start = vstart (0x0a tag)
            break

print(f"candidate starts {len(starts)}")
sorted_starts=sorted(starts.items())
outdir="extracted/protos"
os.makedirs(outdir,exist_ok=True)
binout=os.path.join(outdir,"raw")
os.makedirs(binout,exist_ok=True)

results=[]
seen={}
for s,name in sorted_starts:
    bounds,fields=boundaries(s)
    found=None
    # try longest to shortest, but limit attempts to maybe last 50 boundaries? Actually longest is likely correct or next-blob-included; backtrack could be many hundred fields for large. Try in reverse, but break early when found.
    # To speed, first try boundary corresponding to ... we don't know. Reverse iter is okay; ParseFromString on large (500KB) repeated many times could be heavy for big protos. Limit backtrack attempts to 200?
    attempts=0
    for end in reversed(bounds[1:]):
        attempts+=1
        if attempts>300: break
        if end-s<20: continue
        fd=try_parse(data[s:end],name)
        if fd is not None:
            found=(end,fd); break
    if not found:
        results.append({"name":name,"start":s,"ok":False})
        continue
    end,fd=found
    blob=data[s:end]
    h=hashlib.sha256(blob).hexdigest()
    key=(name,h)
    if key in seen:
        results.append({"name":name,"start":s,"ok":True,"len":len(blob),"duplicate_of":seen[key],"sha256":h})
        continue
    seen[key]=s
    # write raw bin preserving path; keep largest blob per name (alias stubs are short)
    prev_best = seen.get(("__best__",name), 0)
    outpath=os.path.join(binout,name+".bin")
    txtpath=os.path.join(outdir,"text",name+".txt")
    if len(blob) >= prev_best:
        seen[("__best__",name)] = len(blob)
        os.makedirs(os.path.dirname(outpath),exist_ok=True)
        open(outpath,"wb").write(blob)
        os.makedirs(os.path.dirname(txtpath),exist_ok=True)
        try:
            with open(txtpath,"w",encoding="utf-8",errors="replace") as f:
                f.write(str(fd))
        except Exception:
            pass
    else:
        # preserve shorter duplicate alongside
        altpath=os.path.join(binout,name+f".{h[:8]}.bin")
        os.makedirs(os.path.dirname(altpath),exist_ok=True)
        open(altpath,"wb").write(blob)
    msgnames=[m.name for m in fd.message_type]
    servicenames=[svc.name for svc in fd.service]
    enumnames=[e.name for e in fd.enum_type]
    results.append({"name":name,"start":s,"ok":True,"len":len(blob),"sha256":h,"package":fd.package,"syntax":fd.syntax,"messages":msgnames,"enums":enumnames,"services":servicenames,"dependencies":list(fd.dependency)})
    print(f"OK {len(blob):7d} {name} pkg={fd.package} msgs={len(msgnames)} svc={len(servicenames)} enum={len(enumnames)}")

ok=[r for r in results if r.get("ok")]
print(f"\nvalidated {len(ok)} / candidate {len(results)} attempts, unique {len(seen)}")
with open("extracted/protos/INDEX.json","w") as f:
    json.dump(results,f,indent=1)
# summary jetski protos
print("\n--- jetski / language_server related ---")
for r in ok:
    if 'jetski' in r['name'] or 'language_server' in r['name'] or 'cortex' in r['name'] or 'codeium' in r['name']:
        print(r['len'],r['name'], "msgs",len(r.get('messages',[])),"svc",r.get('services'))
