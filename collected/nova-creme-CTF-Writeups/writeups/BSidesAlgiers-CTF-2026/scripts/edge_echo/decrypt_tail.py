#!/usr/bin/env python3
"""Apply the shellcode's byte transform to the embedded tail data.

Decrypt routine at shellcode offset 0x5:
  k = key[i & 0x1f]
  k = rol8((k - 0x13) & 0xff, 3) ^ 0x42
  out = (ror8((data[i] - k) & 0xff, 3) - 1) & 0xff
"""
d = open('shellcode.bin', 'rb').read()
key = d[0x5180:0x51a0]


def rol(v, n):
    return ((v << n) | (v >> (8 - n))) & 0xff


def ror(v, n):
    return ((v >> n) | (v << (8 - n))) & 0xff


def dec(data):
    return bytes((ror((c - (rol((key[i & 0x1f] - 0x13) & 0xff, 3) ^ 0x42)) & 0xff, 3) - 1) & 0xff
                 for i, c in enumerate(data))


def enc(data):
    return bytes((rol(((c + 1) & 0xff), 3) + (rol((key[i & 0x1f] - 0x13) & 0xff, 3) ^ 0x42)) & 0xff
                 for i, c in enumerate(data))


for off, ln in [(0x51a0, 0x40), (0x51a0, 0x3c), (0x51b0, 0x30), (0x51c0, 0x20)]:
    chunk = d[off:off + ln]
    print(hex(off), 'dec:', dec(chunk))
