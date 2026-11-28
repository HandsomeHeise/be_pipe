#!/usr/bin/env python3
"""Test the reference crypt_read_irp against the captured 475-byte BE report."""
import struct

data = bytes.fromhex(
    "071552B1A071E05D"
    "AE68A940A77C2F18"
    "4E7808A0B964900C"
    "10EC7D7CCBD49310"
    "CB44E73FEB3624FD"
    "0294C5D7006045C4"
)
key = 0xB1521507

def crypt_read_irp(data, size, key):
    data = bytearray(data)
    end = False
    index = 0
    pre_key = key
    while index + 3 < size:
        v = struct.unpack_from("<I", data, index)[0]
        struct.pack_into("<I", data, index, (v ^ (pre_key ^ ~index)) & 0xFFFFFFFF)
        if end:
            break
        post_key = pre_key
        for i in range(index & 0x8000001F):
            post_key //= 2
        if (post_key & 1) == 1:
            pre_key = (~(key + 1)) & 0xFFFFFFFF
        else:
            pre_key = key
        pb = struct.pack("<I", pre_key)
        index += (pb[index & 0x80000003] & 3) + 1
        while index < size and index + 3 >= size:
            index -= 1
            end = True
    return bytes(data)

out = crypt_read_irp(data, len(data), key)
print("input :", data.hex())
print("output:", out.hex())
print("ascii :", "".join(chr(c) if 32 <= c < 127 else "." for c in out))
