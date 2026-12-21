#!/usr/bin/env python3
"""Edge_echo solver: extract, decrypt, RC4-unwrap the injected Edge shellcode."""
import struct
import pefile

pe = pefile.PE('edge_echo.exe')


def rva_to_off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    raise ValueError(hex(rva))


raw = open('edge_echo.exe', 'rb').read()
key16 = raw[rva_to_off(0x2000):rva_to_off(0x2000) + 16]          # all 0x72
enc = raw[rva_to_off(0x2030):rva_to_off(0x2030) + 0x51e0]
sc = bytes(c ^ key16[i % 16] for i, c in enumerate(enc))        # shellcode

seed = struct.unpack('<I', sc[0x51a8:0x51ac])[0]
blob_enc = sc[0x51ac:0x51ac + 46]


def ror8(v, n):
    return ((v >> n) | (v << (8 - n))) & 0xff


state = seed
blob = bytearray()
for i, c in enumerate(blob_enc):
    state ^= (state << 13) & 0xffffffff
    state &= 0xffffffff
    state ^= state >> 17
    state ^= (state << 5) & 0xffffffff
    state &= 0xffffffff
    blob.append(((ror8(c, 3) - i) ^ state) & 0xff)

key, ct = bytes(blob[:13]), bytes(blob[13:])


def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for c in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) % 256])
    return bytes(out)


print('RC4 key:', key.decode())
print('FLAG:', rc4(key, ct).decode())
