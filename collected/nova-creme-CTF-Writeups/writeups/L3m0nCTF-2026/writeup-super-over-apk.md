---
title: "Super Over APK"
ctf: "L3m0n CTF"
date: 2026-11-28
category: reverse
difficulty: hard
points: 500
flag_format: "L3m0n{...}"
author: "novacreme"
---

# Super Over APK

## Summary

The Android app's Java layer is a decoy; the real score check lives in `libscorecheck.so`. `nativeVerify` parses 32 hex chars into 16 bytes and runs six rounds of a custom add/rotate/xor mixing function keyed by an xorshift32 stream. Inverting the transform recovers the accepted code.

## Solution

### Step 1: Identify the real check

`SuperOver.smali` exposes two native methods and an obvious decoy:

- `verifyScore("CRICKET_WIN_2026")` always returns `false` ("Decoy code entered - wrong path").
- On success the activity prints `L3m0n{<input>}`, so the accepted 32-hex-char code is the flag body.
- `nativeVerify` is in `lib/arm64-v8a/libscorecheck.so` and `lib/x86_64/libscorecheck.so`.

The `.rodata` string `selftest=PASS ref=L3m0n{51deba...}` is a planted reference; feeding that code to the real `nativeVerify` returns 0.

### Step 2: Reverse `nativeVerify`

The input must be exactly 32 lowercase hex chars (16 bytes). The function:

1. Generates 112 keystream bytes with xorshift32 (seed `0x4b1d7c3a`, shifts 13/17/5), taking `state >> 19` as each byte.
2. Runs **six** 16-byte rounds. Each round:
   - adds the round's 16 keystream bytes to the state;
   - applies `t = rol8(t,3) ^ state[i]` over all 16 bytes;
   - applies `u = rol8(u,5) + t[...]` in a fixed order.
3. Compares the final 16 bytes against keystream bytes 96..111 XORed with the 16-byte constant `7fb9f5f11a8efd69546b66fba5918c1d`.

All three phases are invertible, so the accepted code is recovered by running the six rounds backwards.

### Step 3: Invert and recover the code

```python
#!/usr/bin/env python3
M = 0xFFFFFFFF

def rol8(x, n):
    x &= 0xFF
    return ((x << n) | (x >> (8 - n))) & 0xFF

def xs(s):
    s = (s ^ ((s << 13) & M)) & M
    s = (s ^ (s >> 17)) & M
    return (s ^ ((s << 5) & M)) & M

def keystream(n=112):
    s, K = 0x4b1d7c3a, []
    while len(K) < n:
        s = xs(s); K.append((s >> 19) & 0xFF)
        if len(K) < n:
            s = xs(s); K.append((s >> 19) & 0xFF)
    return K

def inv_c(U):
    T = [0]*16
    T[7] = (U[15] - rol8(U[14], 5)) & 0xFF
    T[6] = (U[0] - rol8(T[7], 5)) & 0xFF
    order = [(5,1),(4,2),(3,3),(2,4),(1,5),(0,6),(15,7),(14,8),(13,9),(12,10),(11,11),(10,12),(9,13),(8,14)]
    for tgt, u in order:
        T[tgt] = (U[u] - rol8(U[u-1], 5)) & 0xFF
    return T

def inv_b(T):
    S = [0]*16
    S[15] = T[15] ^ rol8(T[14], 3)
    S[0] = T[0] ^ rol8(S[15], 3)
    for i in range(1, 15):
        S[i] = T[i] ^ rol8(T[i-1], 3)
    return S

K = keystream()
C = bytes.fromhex('7fb9f5f11a8efd69546b66fba5918c1d')
V = [K[96+i] ^ C[i] for i in range(16)]     # target vector
U = V[::-1]                                  # comparison order is U15..U0
for r in range(5, -1, -1):
    S = inv_b(inv_c(U))
    X = [(S[i] - K[16*r+i]) & 0xFF for i in range(16)]
    U = X[::-1] if r else X                  # each later round reverses the state
print('L3m0n{' + ''.join(f'{b:02x}' for b in X) + '}')
```

The script prints:

```text
L3m0n{be2620774c296df4d9e77647edbca07d}
```

## Flag

```text
L3m0n{be2620774c296df4d9e77647edbca07d}
```
