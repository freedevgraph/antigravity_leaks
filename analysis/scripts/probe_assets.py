import struct, json
data=open("language_server.exe","rb").read(237374976)
sections=[
 ('.rdata',0x4dd3000,81600000,129940480),
 ('.data',0xc9bf000,211540480,18897408),
]
IMAGE=0x140000000
def va_to_off(va):
    rva=va-IMAGE
    for name,vaddr,rawptr,rawsize in sections:
        if vaddr<=rva<vaddr+rawsize:
            return rawptr+(rva-vaddr)
    return None

def dump(start, count):
    for i in range(count):
        off=start+i*48
        p1,l1,p2,l2=struct.unpack_from('<QQQQ',data,off)
        h=data[off+32:off+48].hex()
        o1=va_to_off(p1); o2=va_to_off(p2)
        s1=data[o1:o1+l1] if o1 is not None and l1<1000 else b'<??>'
        print(f"{i} {off:#x} name={s1!r} len={l1} datalen={l2} dataoff={o2} hash={h}")

print("assets root 0x5b74ef8")
dump(0x5b74ef8, 40)
print("\n assets external run area 0x5b74fb8")
dump(0x5b74fb8, 40)
print("\n shared run 0x5b75468")
dump(0x5b75468, 80)
