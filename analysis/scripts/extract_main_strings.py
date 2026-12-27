import re, os, hashlib, json, struct

SRC="language_server.exe"
MAIN_END=237374976  # end of last section, overlay starts after (rg at +3)
# Actually strings beyond that are overlay rg/python, exclude
os.makedirs("extracted/analysis", exist_ok=True)

with open(SRC,"rb") as f:
    f.seek(0,2); total=f.tell()
    f.seek(0)
    data=f.read(MAIN_END)
print("main bytes",len(data))

# Trim python segment to manifest size and verify hashes
with open(SRC,"rb") as f:
    full=f.read()
overlay_base=MAIN_END+3
manifest_text=b'{"entries":[{"name":"rg","offset":0,"size":4272280,"sha256":"dc0f9d394709e800bd809974fb8b7a42ed8ec810e87abf94bd815b2dc2652aac"},{"name":"python","offset":4272280,"size":14401677,"sha256":"1c982373f02e02cecd670657c50ceb778716d645c1f0f63ef55958aad4f27e6e"}]}'
idx=full.find(manifest_text)
print("manifest at",idx, "hex rel to overlay_base", idx-overlay_base if idx>=0 else None)
trailer=full[idx+len(manifest_text): idx+len(manifest_text)+64] if idx>=0 else b''
print("trailer bytes",trailer, trailer.hex())
# trailer structure guess: after json: 8 byte LE? + 8 byte? + magic AGY_PE_OVLY_0002 (16)
# save manifest
if idx>=0:
    open("extracted/overlay/manifest.json","wb").write(manifest_text)
    open("extracted/overlay/trailer.bin","wb").write(full[idx:256049224])  # until outer cert
    print("trailer region len",256049224-idx)
    # python entry trimmed
    py_start=overlay_base+4272280
    py=full[py_start:py_start+14401677]
    print("python sha256 check",hashlib.sha256(py).hexdigest())
    open("extracted/overlay/python.tar.gz","wb").write(py)
    rg=full[overlay_base:overlay_base+4272280]
    print("rg sha256 check",hashlib.sha256(rg).hexdigest(), len(rg))

# ASCII strings >=4, printable 0x20-0x7e plus tab? standard strings
pattern=re.compile(rb'[\x20-\x7e]{4,}')
out_path="extracted/analysis/strings_ascii.txt"
count=0
with open(out_path,"w",encoding="utf-8",errors="surrogateescape") as out:
    for m in pattern.finditer(data):
        s=m.group().decode('ascii')
        out.write(f"{m.start():08x}\t{s}\n")
        count+=1
print(f"ascii strings {count} -> {out_path} size={os.path.getsize(out_path)}")

# UTF-16LE strings >=4 chars
pattern16=re.compile(rb'(?:[\x20-\x7e]\x00){4,}')
out16="extracted/analysis/strings_utf16le.txt"
count16=0
with open(out16,"w",encoding="utf-8",errors="surrogateescape") as out:
    for m in pattern16.finditer(data):
        try:
            s=m.group().decode('utf-16le')
        except: continue
        out.write(f"{m.start():08x}\t{s}\n")
        count16+=1
print(f"utf16 strings {count16} -> {out16}")

# imports via simple? save pe info already?
