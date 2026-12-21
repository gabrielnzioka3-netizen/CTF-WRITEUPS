---
title: "RSA Cube"
ctf: "L3m0nCTF"
date: 2026-11-29
category: crypto
difficulty: hard
points: 500
flag_format: "L3m0n{...}"
author: "novacreme"
---

# RSA Cube

## Summary

Two RSA ciphertexts from a custom protocol. RSA1 encrypts (with `e = 3`) the plaintext `nice_cube_rooting:` + the top bits of a 400-bit prime `p1`, so the exact integer cube root of `c1` leaks the top 280 bits of `p1`. RSA2 builds `p2 = next_prime(xor_candidate(p1))` — a cyclic XOR with the key `L3M0N` followed by a prime step — which leaves 120 unknown low bits of `p2`, well inside the Coppersmith bound.

## Solution

### Step 1: Cube root on RSA1

```bash
unzip -o RSA_Cube.zip -d rsa && cd rsa/dist

python3 - <<'PY'
import gmpy2
ns = {}
for fn in ('rsa1.txt', 'rsa2.txt'):
    for line in open(fn):
        k, v = line.split('=')
        ns[k.strip()] = int(v)
n1, e1, c1 = ns['n1'], ns['e1'], ns['c1']
r, exact = gmpy2.iroot(c1, 3)
msg = int(r).to_bytes((int(r).bit_length() + 7) // 8, 'big')
prefix = b'nice_cube_rooting:'
assert msg.startswith(prefix)
open('p1_hi.txt', 'w').write(str(int(msg[len(prefix):])))
PY
```

The cube root was exact and the message started with `nice_cube_rooting:`, yielding the top bits of `p1`.

### Step 2: Coppersmith on RSA2

With the top 280 bits of `p1` known, the top bits of `p2` are known as well (`p2 >> LEAK_SHIFT == xor_candidate(p1) >> LEAK_SHIFT`). Writing `p2 = a + x` with the known prefix placed at bit offset `LEAK_SHIFT = 120`, the unknown `x < 2^120` is small enough for a Coppersmith lattice attack against `n2 = p2 * q2`.

### Step 3: Decrypt

From the recovered `p2`, derive `q2 = n2 // p2`, `d = e^-1 mod phi(n2)`, and decrypt `c2` to get the flag plaintext.

## Flag

```
L3m0n{67f8efa3160ed89e4eaf73dd1ea674bd}
```
