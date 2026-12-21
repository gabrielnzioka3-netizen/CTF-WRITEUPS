#!/usr/bin/env python3
"""Enumerate near solutions in the lattice coset and test each as AES key."""
import json, itertools
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from Crypto.Util.number import long_to_bytes
from fpylll import IntegerMatrix, LLL

D = [43, 52, 61, 70]
MIN, MAX = 31, 37
inst = json.load(open("instance.json"))
p = inst["mod"]; M = inst["M"]; ct = bytes.fromhex(inst["ciphertext"]); hints = inst["hints"]
c = [[sum(hints[i]["a"][r]*M[r][j] for r in range(4)) % p for j in range(4)] for i in range(5)]
h = [x["hint"] * (1 << MIN) for x in hints]

bounds = ([1 << d for d in D] + [1 << MIN] * 4 + [1 << (MAX+1)] * 4)
K = 80
scales = [1 << (K - b.bit_length() + 1) for b in bounds]
nvar = 12
A = []
for i in range(1,5):
    A.append([(c[i][j]-c[0][j]) % p for j in range(4)] + [0]*8)
for i in range(1,5):
    A[i-1][4+i-1] = -1
    A[i-1][8+i-1] = -(1 << (MIN+MAX))
dh = [h[i]-h[0] for i in range(1,5)]
WEIGHT, MARK, dim = 1 << 150, 1 << K, 17
B = IntegerMatrix(dim, dim)
for j in range(nvar):
    B[j,j] = scales[j]
    for i in range(4): B[j, nvar+i] = A[i][j]*WEIGHT
for i in range(4): B[nvar+i, nvar+i] = p*WEIGHT
for i in range(4): B[nvar+4, nvar+i] = -dh[i]*WEIGHT
B[nvar+4, nvar+4] = MARK
LLL.reduction(B)
rows = [[B[r,col] for col in range(dim)] for r in range(dim)]

coset = [r for r in rows if r[-1] == MARK]
kernel = [r for r in rows if r[-1] == 0]
for r in coset[1:]:
    kernel.append([coset[0][k] - r[k] for k in range(dim)])
print("kernel vectors:", len(kernel))

def check(v):
    xs = [v[j] // scales[j] for j in range(nvar)]
    W = xs[:4]
    if not all(0 <= W[j] < (1 << D[j]) for j in range(4)):
        return None
    # absolute e0 / k0 feasibility
    de, dk = xs[4:8], xs[8:12]
    lo_e = max(0, *[-x for x in de]); hi_e = min((1<<MIN)-1, *[(1<<MIN)-1-x for x in de])
    lo_k = max(0, *[-x for x in dk]); hi_k = min((1<<(MAX+1))-1, *[(1<<(MAX+1))-1-x for x in dk])
    if lo_e > hi_e or lo_k > hi_k:
        return None
    return W

def try_flag(W):
    secret = sum(W[i] << sum(D[:i]) for i in range(4))
    key = sha256(long_to_bytes(secret)).digest()
    try:
        return unpad(AES.new(key, AES.MODE_ECB).decrypt(ct), 16)
    except Exception:
        return None

# try coset reps directly first
for rep in coset:
    W = check(rep)
    if W:
        f = try_flag(W)
        if f:
            print("FLAG:", f.decode()); raise SystemExit

# enumerate small combinations of kernel vectors
for coeffs in itertools.product((-1,0,1), repeat=len(kernel)):
    if not any(coeffs):
        continue
    v = coset[0][:]
    for a, kv in zip(coeffs, kernel):
        if a:
            for k in range(dim): v[k] += a*kv[k]
    W = check(v)
    if not W:
        continue
    f = try_flag(W)
    if f:
        print("coeffs:", coeffs)
        print("W:", W)
        print("FLAG:", f.decode())
        raise SystemExit
print("no flag found")
