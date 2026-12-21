#!/usr/bin/env python3
"""Univariate Coppersmith (Howgrave-Graham) using fpylll LLL."""
from sympy import symbols, Poly, expand, ZZ
from fpylll import IntegerMatrix, LLL

x = symbols('x')


def _poly_mul(a, b, N):
    """multiply coefficient lists (low->high), NO mod reduction (exact)."""
    out = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            out[i + j] += ai * bj
    return out


def coppersmith(f_coeffs, N, X, m=8, t=0):
    """f_coeffs: coefficients of monic f(x) mod N (low to high).
    Find integer roots |x0| < X with f(x0) == 0 mod N.
    """
    d = len(f_coeffs) - 1
    fc = [int(c) % N for c in f_coeffs]

    powers = [[1]]
    for _ in range(m):
        powers.append(_poly_mul(powers[-1], fc, N))

    polys = []
    for i in range(m):
        for j in range(d):
            coeffs = [c * pow(N, m - i) for c in powers[i]]
            coeffs = [0] * j + coeffs
            polys.append(coeffs)
    for i in range(t):
        polys.append([0] * i + powers[m])

    dim = d * m + t
    B = IntegerMatrix(dim, dim)
    for row, coeffs in enumerate(polys):
        for k in range(min(len(coeffs), dim)):
            B[row, k] = int(coeffs[k]) * (X ** k)

    LLL.reduction(B)

    roots = set()
    for row in range(dim):
        coeffs = []
        ok = True
        for k in range(dim):
            c = B[row, k]
            if c % (X ** k):
                ok = False
                break
            coeffs.append(c // (X ** k))
        if not ok or not any(coeffs):
            continue
        p = Poly(sum(c * x**k for k, c in enumerate(coeffs)), x, domain=ZZ)
        try:
            rr = p.ground_roots()
        except Exception:
            continue
        for r in rr:
            r = int(r)
            if abs(r) < X:
                val = sum(fc[i] * r**i for i in range(d + 1)) % N
                if val == 0:
                    roots.add(r)
    return roots
