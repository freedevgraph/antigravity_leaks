import struct, os, hashlib, gzip, tarfile, io

SRC = "language_server.exe"
OUT = "extracted"
os.makedirs(OUT, exist_ok=True)

with open(SRC, "rb") as f:
    data = f.read()

print(f"total {len(data)}")

# Outer PE sections end
with open(SRC, "rb") as f:
    head = f.read(4096)
    e = struct.unpack_from('<I', head, 0x3c)[0]
    coff = e + 4
    machine, nsec, ts, sym, nsym, optsize, chars = struct.unpack_from('<HHIIIHH', head, coff)
    opt = coff + 20
    # PE32+ data directories start at opt+112
    dd_base = opt + 112
    for idx in range(16):
        va, sz = struct.unpack_from('<II', head, dd_base + idx*8)
        if va or sz:
            print(f"outer DD[{idx}] va={va:#x} sz={sz}")
    sec = opt + optsize
    last_end = 0
    for i in range(nsec):
        name = head[sec+i*40:sec+i*40+8].rstrip(b'\x00').decode()
        vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', head, sec+i*40+8)
        print(f"outer section {name} rawptr={rawptr} rawsize={rawsize} end={rawptr+rawsize}")
        last_end = max(last_end, rawptr+rawsize)
print("outer sections end", last_end)

outer_cert_start = len(data) - 10392  # verified via DD[4] below if matches
# read DD4 properly
va4, sz4 = struct.unpack_from('<II', head, dd_base + 4*8)
print(f"outer cert DD va={va4} sz={sz4} file_len-va={len(data)-va4}")
outer_cert_start = va4

overlay_start = last_end
print(f"overlay_start={overlay_start} bytes={data[overlay_start:overlay_start+16].hex()}")

# Inner PE2 starts at +3 ?
inner_base = overlay_start + 3
print("inner MZ check", data[inner_base:inner_base+2])
# parse inner
h = data[inner_base:inner_base+4096]
e2 = struct.unpack_from('<I', h, 0x3c)[0]
coff2 = e2+4
machine2, nsec2, ts2, *_x, optsize2, chars2 = struct.unpack_from('<HHIIIHH', h, coff2)
print(f"inner machine={machine2:#x} nsec={nsec2} optsize={optsize2} ts={ts2}")
opt2 = coff2+20
dd2 = opt2+112
for idx in range(16):
    va, sz = struct.unpack_from('<II', h, dd2+idx*8)
    if va or sz:
        print(f" inner DD[{idx}] va={va:#x} sz={sz}")
sec2 = opt2+optsize2
inner_end = 0
for i in range(nsec2):
    name = h[sec2+i*40:sec2+i*40+8].rstrip(b'\x00').decode(errors='replace')
    vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', h, sec2+i*40+8)
    print(f" inner section {name} rawptr={rawptr} rawsize={rawsize} end={rawptr+rawsize}")
    inner_end = max(inner_end, rawptr+rawsize)
va4i, sz4i = struct.unpack_from('<II', h, dd2+4*8)
print(f"inner cert va={va4i} sz={sz4i} (relative to inner_base: {inner_base+va4i}) inner_end={inner_end}")
inner_file_len = inner_end + sz4i
inner_path = os.path.join(OUT, "inner_0.exe")
with open(inner_path, "wb") as out:
    out.write(data[inner_base:inner_base+inner_file_len])
print(f"wrote {inner_path} len={inner_file_len} sha256={hashlib.sha256(data[inner_base:inner_base+inner_file_len]).hexdigest()}")

# after inner
after = inner_base + inner_file_len
print(f"after inner abs={after} bytes={data[after:after+32]}")
# scan remaining before outer cert for gzip streams
rem = data[after:outer_cert_start]
print(f"remaining len {len(rem)} first16 {rem[:16]}")
# gzip python.tar
gzip_path = os.path.join(OUT, "embedded_python.tar.gz")
with open(gzip_path, "wb") as out:
    out.write(rem)
print(f"wrote {gzip_path}")

# try decompress
try:
    dec = gzip.decompress(rem)
    print(f"gzip decompressed len {len(dec)}")
    tar_path = os.path.join(OUT, "embedded_python.tar")
    with open(tar_path, "wb") as out:
        out.write(dec)
    # list
    tf = tarfile.open(fileobj=io.BytesIO(dec))
    members = tf.getmembers()
    print(f"tar members {len(members)}")
    for m in members:
        print(f"  {m.name} size={m.size} type={m.type} isfile={m.isfile()}")
    tf.extractall(os.path.join(OUT, "python_tar"), filter="data")
    print("extracted tar to", os.path.join(OUT, "python_tar"))
except Exception as ex:
    print("gzip/tar failed", ex)

# also check bytes before inner MZ - maybe a 3-byte prefix is part of something? dump context around overlay_start in outer .reloc tail?
print("overlay prefix bytes", data[overlay_start-16:overlay_start+16].hex())
