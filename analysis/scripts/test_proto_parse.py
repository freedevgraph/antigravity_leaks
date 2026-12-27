import re
from google.protobuf import descriptor_pb2

data=open("language_server.exe","rb").read(237374976)

def read_varint(buf,pos):
    result=0; shift=0; start=pos
    while pos<len(buf):
        b=buf[pos]; pos+=1
        result|=(b&0x7f)<<shift
        if not (b&0x80): return result,pos
        shift+=7
        if shift>63: raise ValueError("varint too long")
    raise ValueError("eof varint")

def boundaries(blob_start, maxlen=300000):
    pos=blob_start
    bounds=[pos]
    fields=[]
    while pos<len(data) and pos-blob_start<maxlen:
        start=pos
        try:
            tag,pos2=read_varint(data,pos)
        except:
            break
        field=tag>>3; wire=tag&7
        if field==0 or field>20 or wire in (3,4,6,7):
            break
        pos=pos2
        try:
            if wire==0:
                v,pos=read_varint(data,pos)
            elif wire==2:
                ln,pos=read_varint(data,pos)
                if ln>1000000 or pos+ln>len(data): break
                pos+=ln
            elif wire==5: pos+=4
            elif wire==1: pos+=8
            else: break
        except:
            break
        fields.append(field)
        bounds.append(pos)
    return bounds,fields

def try_parse(blob):
    fd=descriptor_pb2.FileDescriptorProto()
    try:
        fd.ParseFromString(blob)
    except Exception as e:
        return None,str(e)
    # unknown fields check
    try:
        unk=list(fd.UnknownFields())
    except Exception:
        unk=[]
    return fd, f"unknown={len(unk)} name={fd.name} package={fd.package} syntax={fd.syntax!r} msgs={len(fd.message_type)} enums={len(fd.enum_type)} services={len(fd.service)}"

# find descriptor starts: pattern .proto followed by 0x12, filename start backtrack to tag+len
pat=re.compile(rb'[ -~]{3,200}\.proto\x12')
starts=[]
for m in pat.finditer(data):
    # m.start is filename start; preceding bytes: len varint (1 or 2 bytes) + 0x0a
    # filename length =? we need extract filename fully: regex matched up to .proto, next byte is 0x12 package tag - but filename may be longer? .proto is end.
    fname=m.group()[:-1]  # strip 0x12
    flen=len(fname)
    # varint encoding of flen
    if flen<128:
        exp=0x0a
        if data[m.start()-2]==0x0a and data[m.start()-1]==flen:
            starts.append((m.start()-2,fname.decode()))
    else:
        # 2 byte varint: low7 + 0x80, etc
        if data[m.start()-3]==0x0a:
            v,p=read_varint(data,m.start()-2)
            if v==flen:
                starts.append((m.start()-3,fname.decode()))

print("starts",len(starts))
starts=sorted(set(starts))
for s,name in starts[:25]:
    bounds,fields=boundaries(s)
    print(f"\n{name} start={s:#x} fields_parsed={len(fields)} firstfields={fields[:20]} lastfields={fields[-10:]}")
    # try longest prefix first, backtrack
    found=False
    for end in reversed(bounds[1:]):
        if end-s<10: continue
        fdmsg,info=try_parse(data[s:end])
        if fdmsg is not None and fdmsg.name==name:
            # check unknown?
            print(f"  OK len={end-s} {info}")
            found=True
            break
    if not found:
        print("  NO clean parse; longest bound len", bounds[-1]-s if bounds else None)
        fdmsg,info=try_parse(data[s:bounds[-1]])
        print("   longest",info)
