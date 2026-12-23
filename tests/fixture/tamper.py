"""Applies the two UPX header tricks seen in IoT malware to a UPX-packed fixture:
replaces every "UPX!" magic with a fake one and zeroes p_filesize/p_blocksize.

usage: tamper.py packed.in tampered.out
"""
import struct
import sys

data = bytearray(open(sys.argv[1], "rb").read())
e = "<" if data[5] == 1 else ">"
if data[4] == 1:
    phoff, = struct.unpack_from(e + "I", data, 28)
    phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
else:
    phoff, = struct.unpack_from(e + "Q", data, 32)
    phentsize, phnum = struct.unpack_from(e + "HH", data, 54)
l_info = phoff + phnum * phentsize

offsets, i = [], bytes(data).find(b"UPX!")
while i >= 0:
    offsets.append(i)
    i = bytes(data).find(b"UPX!", i + 1)
print(f"{sys.argv[1]}: size={len(data)} l_info={l_info} UPX! at {offsets} "
      f"(last is size-{len(data) - offsets[-1]})", file=sys.stderr)
assert offsets and offsets[0] == l_info + 4, "l_info magic is not where expected"

data = bytearray(bytes(data).replace(b"UPX!", b"YTS\x99"))
struct.pack_into(e + "II", data, l_info + 16, 0, 0)
open(sys.argv[2], "wb").write(data)
