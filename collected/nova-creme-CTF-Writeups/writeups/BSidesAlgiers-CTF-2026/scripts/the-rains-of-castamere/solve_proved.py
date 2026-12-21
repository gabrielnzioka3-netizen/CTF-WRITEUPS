#!/usr/bin/env python3
"""Exact CVP (proved) + BKZ attempt."""
import json
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from Crypto.Util.number import long_to_bytes
from fpylll import IntegerMatrix, LLL, BKZ, CVP

D = [43, 52, 61, 70]; MIN, MAX = 31, 37
inst = json.load(open("instance.json"))
p = inst["mod"]; M = inst["M"]; ct = bytes.fromhex(inst["ciphertext"]); hints = inst["hints"]
c = [[sum(hints[i]["a"][r]*M[r][j] for r in range(4)) % p for j in range(4)] for i in range(5)]
h = [x["hint"] * (1 << MIN) for x in hints]

bounds = ([1 << d for d in D] + [1 << (MIN+1)]*4 + [1 << (MAX+1)]*4)
K = 80
scales = [1 << (K - b.bit_length() + 1) for b in bounds]
centers = ([1 << (d-1) for d in D] + [0]*8)
nvar = 12
A = []
for i in range(1,5):
    A.append([(c[i][j]-c[0][j]) % p for j in range(4)] + [0]*8)
for i in range(1,5):
    A[i-1][4+i-1] = -1
    A[i-1][8+i-1] = -(1 << (MIN+MAX))
dh = [h[i]-h[0] for i in range(1,5)]
WEIGHT, MARK, dim = 1 << 160, 1 << K, 17
B = IntegerMatrix(dim, dim)
for j in range(nvar):
    B[j,j] = scales[j]
    for i in range(4): B[j, nvar+i] = A[i][j]*WEIGHT
for i in range(4): B[nvar+i, nvar+i] = p*WEIGHT
for i in range(4): B[nvar+4, nvar+i] = -dh[i]*WEIGHT
B[nvar+4, nvar+4] = MARK
LLL.reduction(B)
BKZ.reduction(B, BKZ.Param(block_size=20))
t = [0]*dim
for j in range(nvar): t[j] = scales[j]*centers[j]
t[-1] = MARK
v = CVP.closest_vector(B, t, method="proved")
print("marker", v[-1])
xs = [v[j]//scales[j] for j in range(nvar)]
print("W:", xs[:4], "de:", xs[4:8], "dk:", xs[8:12])
W = xs[:4]
if all(0 <= W[j] < (1 << D[j]) for j in range(4)):
    secret = sum(W[i] << sum(D[:i]) for i in range(4))
    key = sha256(long_to_bytes(secret)).digest()
    try:
        print("FLAG:", unpad(AES.new(key, AES.MODE_ECB).decrypt(ct), 16).decode())
    except Exception as e:
        print("bad padding:", e)
else:
    print("out of range")
