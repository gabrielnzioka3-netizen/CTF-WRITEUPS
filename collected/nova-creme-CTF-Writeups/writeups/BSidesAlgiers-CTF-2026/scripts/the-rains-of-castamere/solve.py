#!/usr/bin/env python3
"""Recover the FLAG from the continued-fraction quadratic irrational output.

chall.py recurrence builds convergents p/q, P/Q from the FLAG bytes.
The printed value is:

    k*x = (k*(p-Q) + sqrt(k^2*((p-Q)^2 + 4*P*q))) / (2*q)

with k in [2**19, 2**20).  x is the quadratic irrational whose continued
fraction is the FLAG bytes repeated periodically, so once k is found we
just expand x as a continued fraction.
"""
import re
from math import isqrt
from decimal import Decimal, getcontext

txt = open("dist_extracted/output.txt").read()
m = re.search(r"\((\d+) \+ sqrt\((\d+)\)\) / (\d+)", txt)
A, B, C = map(int, m.groups())
print("A =", A)
print("B =", B)
print("C =", C)
assert C % 2 == 0
q = C // 2
print("q =", q)

cands = []
for k in range(2**19, 2**20):
    if A % k:
        continue
    kk = k * k
    if B % kk:
        continue
    t = A // k          # t = p - Q
    D = B // kk         # D = t^2 + 4*P*q
    # need P = (D - t^2)/(4q) integer
    num = D - t * t
    if num <= 0 or num % (4 * q):
        continue
    P = num // (4 * q)
    cands.append((k, t, D, P))

print("candidates:", [(k, t, P) for k, t, D, P in cands])

getcontext().prec = 400

for k, t, D, P in cands:
    # x = (t + sqrt(D)) / (2q)
    sqrtD = Decimal(D).sqrt()
    x = (Decimal(t) + sqrtD) / Decimal(2 * q)
    print("\nk =", k, "t =", t, "P =", P)
    print("x ~", str(x)[:80])
    # continued fraction expansion
    y = x
    digs = []
    for _ in range(200):
        a = int(y)
        digs.append(a)
        y = y - a
        if y == 0:
            break
        y = 1 / y
    print("CF digits:", digs[:60])
    # Stop at the first closing brace: the CF repeats the flag forever, and
    # after enough precision is lost later digits blow past 255.
    out = bytearray()
    for d in digs:
        out.append(d)
        if d == ord('}'):
            break
    try:
        flag = out.decode("ascii")
        print("FLAG:", flag)
    except Exception as e:
        print("decode failed:", e, out)
