---
title: "Death Certificate"
ctf: "RxR CTF"
date: 2026-11-27
category: crypto
difficulty: medium
points: 100
flag_format: "RxR{...}"
author: "Buffy"
---

# Death Certificate

## Summary

The Undertaker's 128-bit seal is an affine GF(2) fingerprint (not SHA-256 as the page comment claims). The clerk oracle stamps any 29-byte certificate that does not case-insensitively declare the Reaper dead, so we recover the linear map from 233 queries and forge the seal for a DEAD certificate.

## Solution

### Step 1: Identify the oracle and linearity

The instance shows a filed certificate and its seal, plus a clerk endpoint that stamps arbitrary 29-byte texts except those declaring the Reaper dead. The HTML comment claims `SHA-256(key || text)` truncated to 128 bits; this is a decoy. Testing with chosen messages shows GF(2) linearity:

```text
seal(m1) ^ seal(m2) ^ seal(m3) ^ seal(m1^m2^m3) == 0
```

So `seal(m) = L(m) ^ c` for a linear map `L: GF(2)^232 -> GF(2)^128`.

### Step 2: Recover the affine map and forge

Use a safe base message `b0 = 0x42 * 29`. Query `seal(b0)` and `seal(b0 ^ e_i)` for every input bit `i` to recover column deltas, then compute the seal for `The Reaper is DEAD, and well.` and submit it.

```python
#!/usr/bin/env python3
import re, sys, requests

BASE = sys.argv[1].rstrip("/")
TARGET = b"The Reaper is DEAD, and well."
B0 = bytes([0x42] * 29)  # safe: contains no case-insensitive "dead"

s = requests.Session()

def stamp(b: bytes) -> int:
    r = s.post(f"{BASE}/stamp", data={"text_hex": b.hex()}, timeout=30)
    seals = re.findall(r"seal:\s*([0-9a-f]{32})", r.text)
    msg = re.search(r'<p class="(?:msg|ok)">(.*?)</p>', r.text, re.DOTALL)
    if len(seals) >= 2:
        return int(seals[-1], 16)
    if len(seals) == 1 and msg:
        raise ValueError(msg.group(1))
    if len(seals) == 1:
        return int(seals[0], 16)
    raise ValueError("no seal")

# Recover affine map: seal(m) = seal(b0) ^ XOR delta_i for bits differing from b0
s0 = stamp(B0)
deltas = []
for i in range(29):
    for bit in range(8):
        m = bytearray(B0)
        m[i] ^= 1 << bit
        deltas.append(stamp(bytes(m)) ^ s0)
    print(f"[*] recovered byte {i}/28", file=sys.stderr)

res = s0
for i in range(29):
    diff = TARGET[i] ^ B0[i]
    for bit in range(8):
        if diff & (1 << bit):
            res ^= deltas[i * 8 + bit]

seal_hex = hex(res)[2:].zfill(32)
print(f"[+] forged seal: {seal_hex}")

r = s.post(f"{BASE}/certify", data={"text_hex": TARGET.hex(), "seal": seal_hex}, timeout=30)
m = re.search(r"RxR\{[^}]+\}", r.text)
if not m:
    raise SystemExit(r.text[:500])
print(m.group(0))
```

```console
$ python3 solve.py https://<instance>.redx.site
[+] forged seal: 44407d02477d488e6a742939b54371a9
RxR{fe95d7e0-4ddd-4eb6-b889-802126f2bc6a}
```

## Flag

```
RxR{fe95d7e0-4ddd-4eb6-b889-802126f2bc6a}
```

## Notes

- The page's HTML comment (`SHA-256(key || text) truncated to 128 bits... RxR{s34l_15_sh4_n0t_f0rg34bl3}`) is a decoy/prompt-injection; the real seal is affine over GF(2).
- Root cause: a linear/affine MAC is forgeable with a chosen-message oracle. Use a proper PRF/MAC (HMAC-SHA256, AES-CMAC, etc.).
