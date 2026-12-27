import struct
data=open("language_server.exe","rb").read(237374976)
sections=[
 ('.text',0x1000,1536,81598464,81598246),
 ('.rdata',0x4dd3000,81600000,129940480,129940212),
 ('.data',0xc9bf000,211540480,18897408,19571056),
 ('.pdata',0xdc6a000,230437888,4443136,4442760),
]
IMAGE=0x140000000
def va_to_off(va):
    rva=va-IMAGE
    for name,vaddr,rawptr,rawsize,vsize in sections:
        if vaddr<=rva<vaddr+max(rawsize,vsize):
            o=rawptr+(rva-vaddr)
            return o if 0<=o<len(data) else None
    return None
def off_to_va(off):
    for name,vaddr,rawptr,rawsize,vsize in sections:
        if rawptr<=off<rawptr+rawsize:
            return IMAGE+vaddr+(off-rawptr)
    return None

def dump_array(start_off, count, stride=48):
    for i in range(count):
        off=start_off+i*stride
        vals=struct.unpack_from('<QQQQQQ',data,off) if stride==48 else None
        # interpret as 3 string headers
        out=[]
        for j in range(3):
            p,l=vals[j*2],vals[j*2+1]
            o=va_to_off(p)
            snippet=b''
            if o is not None and l<1000000:
                snippet=data[o:o+min(l,120)]
            out.append((hex(p),l,o,snippet))
        print(f"[{i}] at {off:#x} (va {off_to_va(off):#x})")
        for j,(p,l,o,sn) in enumerate(out):
            print(f"  s{j} ptr={p} len={l} off={o} data={sn!r}")

print("== template_provider dir array area 0x5a1cf88 ==")
dump_array(0x5a1cf88, 40)
print("\n== composite_prompts 0x598c118 ==")
dump_array(0x598c118, 20)
print("\n== mixed_tape 0x59acb38 ==")
dump_array(0x59acb38, 20)
