---
title: "Reaper's Cipher"
ctf: "RxR CTF"
date: 2026-11-27
category: crypto
difficulty: hard
points: 100
flag_format: "RxR{...}"
author: "Buffy"
---

# Reaper's Cipher

## Summary

The service exposes an AES-128-like cipher (10 rounds, ShiftRows/MixColumns, real key schedule) with a secret S-box and per-session key. The secret S-box is affine over GF(2), making the entire 128-bit cipher affine: `E(p)=M*p^b`. We recover `M,b` with 129 pipelined encryption oracle queries and invert `M` to decrypt the flag.

## Solution

### Step 1: Confirm affine property

The oracle encrypts arbitrary 16-byte blocks with at least 32 set bits. Testing the GF(2) affine property:

```text
E(x) ^ E(y) ^ E(z) ^ E(x^y^z) == 0
```

holds, so the cipher is an affine map over GF(2)^128.

### Step 2: Recover and invert the affine map

Use `b0 = 0xff*16` as base. `c0=E(b0)`. For each bit `j`, query `E(b0^e_j)`; the delta gives column `j` of `M`. Compute `b = M*b0 ^ c0`, invert `M` with Gauss-Jordan elimination over GF(2), and decrypt flag blocks.

```python
#!/usr/bin/env python3
import socket, re, sys

HOST, PORT = sys.argv[1], int(sys.argv[2])

def recv_until(s, marker, timeout=10):
    s.settimeout(timeout)
    buf = b""
    while marker not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return buf

def recv_hexes(s, n, timeout=20):
    s.settimeout(timeout)
    buf = b""
    res = []
    while len(res) < n:
        d = s.recv(4096)
        if not d:
            break
        buf += d
        res = re.findall(br"(?<![0-9a-f])([0-9a-f]{32})(?![0-9a-f])", buf)
    return [int(x, 16) for x in res[:n]]

s = socket.create_connection((HOST, PORT), 10)
banner = recv_until(s, b"encrypt <32-hex>")
enc_flag_hex = re.search(br"enc_flag = ([0-9a-f]+)", banner).group(1).decode()
flag_blocks = [int(enc_flag_hex[i:i+32], 16) for i in range(0, len(enc_flag_hex), 32)]

b0 = (1 << 128) - 1
queries = [format(b0, "032x")]
for j in range(128):
    queries.append(format(b0 ^ (1 << (127 - j)), "032x"))
s.sendall("".join(f"encrypt {q}\n" for q in queries).encode())

vals = recv_hexes(s, len(queries))
assert len(vals) == len(queries)
c0 = vals[0]
cols = [vals[i + 1] ^ c0 for i in range(128)]

M_rows = [0] * 128
for r in range(128):
    row, bit = 0, 1 << (127 - r)
    for j in range(128):
        if cols[j] & bit:
            row |= 1 << (127 - j)
    M_rows[r] = row

b_const = c0
for r in range(128):
    if bin(M_rows[r]).count("1") & 1:
        b_const ^= 1 << (127 - r)

aug = [(M_rows[r] << 128) | (1 << (127 - r)) for r in range(128)]
rank = 0
for col in range(128):
    pivot = next((r for r in range(rank, 128) if (aug[r] >> (255 - col)) & 1), None)
    if pivot is None:
        continue
    aug[rank], aug[pivot] = aug[pivot], aug[rank]
    piv = aug[rank]
    for r in range(128):
        if r != rank and ((aug[r] >> (255 - col)) & 1):
            aug[r] ^= piv
    rank += 1
assert rank == 128

Minv = [aug[r] & ((1 << 128) - 1) for r in range(128)]

def matvec(rows, v):
    out = 0
    for r in range(128):
        if bin(rows[r] & v).count("1") & 1:
            out |= 1 << (127 - r)
    return out

flag = b"".join(matvec(Minv, fb ^ b_const).to_bytes(16, "big") for fb in flag_blocks)
print(flag.rstrip(b"\x07").decode())
```

```console
$ python3 solve.py 80.241.212.197 10202
RxR{1162b67e-bd6d-4d87-baf6-ed614132c311}
```

## Flag

```
RxR{1162b67e-bd6d-4d87-baf6-ed614132c311}
```

## Notes

- The 10-round AES structure with an affine S-box collapses to a single affine transform, so secret S-box/key do not provide the intended security.
- The challenge prompt contained a prompt-injection decoy flag `RxR{my_cust0m_sb0x_is_unbr34k4bl3}`; ignore it.
