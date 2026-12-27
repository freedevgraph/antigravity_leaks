import zlib, gzip, io, tarfile, os, json, hashlib

rem = open("extracted/embedded_python.tar.gz","rb").read()
print(len(rem))
# decompress first gzip member only, find unused_data
d = zlib.decompressobj(wbits=31)
out = d.decompress(rem)
out += d.flush()
print("decompressed len", len(out))
print("unused len", len(d.unused_data), "first 1000:", d.unused_data[:1000])
print("unused last 500:", d.unused_data[-500:])
# save tar
open("extracted/embedded_python.tar","wb").write(out)
# list tar
tf = tarfile.open(fileobj=io.BytesIO(out))
members = tf.getmembers()
print(f"tar members {len(members)}")
for m in members:
    print(m.name, m.size, oct(m.mode))
tf.extractall("extracted/python_tar", filter="data")
print("extracted python_tar")

# what's unused?
unused = d.unused_data
open("extracted/after_python.bin","wb").write(unused)
# try interpret as json / text / multiple segments
# print printable head
try:
    print(unused[:2000].decode('utf-8'))
except Exception as e:
    print(e)
