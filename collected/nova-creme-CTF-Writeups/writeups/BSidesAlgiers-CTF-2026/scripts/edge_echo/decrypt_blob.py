#!/usr/bin/env python3
"""Decrypt the 46-byte xorshift blob at shellcode offset 0x51ac (seed at 0x51a8)."""
import struct

d = open('shellcode.bin', 'rb').read()
state = struct.unpack('<I', d[0x51a8:0x51ac])[0]
enc = d[0x51ac:0x51ac + 46]


def ror8(v, n):
    return ((v >> n) | (v << (8 - n))) & 0xff


def rol8(v, n):
    return ((v << n) | (v >> (8 - n))) & 0xff


def dec(enc, state):
    out = bytearray()
    for i, c in enumerate(enc):
        state ^= (state << 13) & 0xffffffff
        state &= 0xffffffff
        state ^= state >> 17
        state ^= (state << 5) & 0xffffffff
        state &= 0xffffffff
        out.append(((ror8(c, 3) - i) ^ state) & 0xff)
    return bytes(out), state


def reinv(out, state):
    return bytes((rol8((out[i] ^ s) & 0xff, 3) + i) & 0xff
                 for i, (s, _) in enumerate([]))  # placeholder


blob, final_state = dec(enc, state)
print('seed  ', hex(state))
print('blob  ', blob.hex())
print('ascii ', repr(blob))
print('first13', repr(blob[:13]))
print('next  ', repr(blob[13:]))
