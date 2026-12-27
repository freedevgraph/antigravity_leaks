import re
data=open("language_server.exe","rb").read(237374976)
# find all .tmpl path occurrences: extract printable path ending .tmpl
pat=re.compile(rb'[A-Za-z0-9_/.\-]{3,200}\.tmpl')
seen={}
for m in pat.finditer(data):
    s=m.group().decode()
    # clean leading junk chars that are not path-ish? keep full
    seen.setdefault(s, []).append(m.start())
for s,offs in sorted(seen.items()):
    print(f"{len(offs)} {offs[0]:#x} {s}")
print("total distinct tmpl strings",len(seen))

# probe neighbourhood of a specific one
probe=b'system_prompts/identity.tmpl'
idx=data.find(probe)
print("\nprobe identity idx",hex(idx) if idx>=0 else idx)
if idx>=0:
    print(data[idx-200:idx+2000].decode('utf-8',errors='replace'))
