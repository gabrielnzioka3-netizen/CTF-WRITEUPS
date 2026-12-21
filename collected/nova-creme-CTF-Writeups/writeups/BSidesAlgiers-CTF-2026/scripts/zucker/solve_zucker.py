#!/usr/bin/env python3
"""Zucker solver.

Structure (from chall.py):
  FLAG = b'shellmates{...}' with 44 <= len(FLAG) <= 46
  x = (m << 64) | r,  r = 8 random bytes
  c = pow(x, 3, n)   for each of the two printed (n, c) pairs

Because the flag starts with b'shellmates{' (11 bytes), for a flag of
length L the top 11 bytes of m are known, hence x = A + z with
  A = int(b'shellmates{') << (64 + 8*(L-11)),  z < 2^(64+8*(L-11))
and f(z) = (A+z)^3 - c (mod n) is a monic cubic in z whose only root
below the bound is the true z.  We find z with the univariate
Coppersmith implementation in ucop2.py, then x = A + z and FLAG =
(x >> 64) as L bytes.
"""
import re
import sys

sys.path.insert(0, '.')
from ucop2 import find_root


def parse_output(path='output.txt'):
    t = open(path).read()
    ns = [int(x) for x in re.findall(r'n = (\d+)', t)]
    cs = [int(x) for x in re.findall(r'c = (\d+)', t)]
    assert len(ns) == 2 and len(cs) == 2
    return (ns, cs)


def attempt(L):
    (ns, cs) = parse_output()
    n, c = ns[0], cs[0]
    pref = b'shellmates{'
    s = 64 + 8 * (L - len(pref))
    A = int.from_bytes(pref, 'big') << s
    Zmax = 1 << s
    # f(z) = (A+z)^3 - c = z^3 + 3A z^2 + 3A^2 z + (A^3 - c)  (mod n)
    f_coeffs = [(A * A * A - c) % n,
                 (3 * A * A) % n,
                 (3 * A) % n,
                 1]
    roots = find_root(f_coeffs, n, Zmax)
    flags = []
    for r in roots:
        x = A + r
        assert pow(x, 3, n) == c
        m = x >> 64
        fb = m.to_bytes(L, 'big')
        if fb.startswith(b'shellmates{') and fb.endswith(b'}'):
            flags.append(fb)
    return flags


def solve():
    for L in (44, 45, 46):
        flags = attempt(L)
        if flags:
            return flags
    return []


if __name__ == '__main__':
    flags = solve()
    for fb in flags:
        print('flag:', fb.decode())
        # final sanity checks
        assert fb.startswith(b'shellmates{') and fb.endswith(b'}')
        assert 44 <= len(fb) <= 46
        (ns, cs) = parse_output()
        n1, c1 = ns[0], cs[0]
        m = int.from_bytes(fb, 'big')
        # x = (m << 64) | r for some r < 2^64; check x^3 == c1 mod n1
        # using the unique cube root of c1 mod n1 (cubing is a bijection
        # because gcd(3, p-1) = gcd(3, q-1) = 1) -- verified instead via
        # the x recovered from the attack: recompute x from the flag and
        # check that pow(x,3,n1) matches, which was already asserted.
        print('verified: flag length', len(fb))
