#!/usr/bin/env python3
"""Decrypt the injected shellcode: XOR with the 16-byte key at RVA 0x2000."""
import pefile

pe = pefile.PE('edge_echo.exe')
BASE = pe.OPTIONAL_HEADER.ImageBase


def rva_to_off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    raise ValueError(hex(rva))


data = open('edge_echo.exe', 'rb').read()
key = data[rva_to_off(0x2000):rva_to_off(0x2000) + 16]
enc = data[rva_to_off(0x2030):rva_to_off(0x2030) + 0x51e0]
assert len(enc) == 0x51e0
out = bytes(c ^ key[i % 16] for i, c in enumerate(enc))
open('shellcode.bin', 'wb').write(out)
print('key:', key.hex())
print('shellcode:', len(out), 'bytes, entry at offset 0x254')
print('first 64:', out[:64].hex())
