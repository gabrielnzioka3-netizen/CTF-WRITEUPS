# Zucker — BSides Algiers 2026

**Category:** crypto (RSA, cube map, univariate Coppersmith)
**Given:** `output.txt` (two `n = ...` / `c = ...` pairs produced by `chall.py`)
**Flag:** `shellmates{...}` *(not recovered in this session — the Coppersmith solve is the right attack but the LLL on the real instance (t≈12, 37-dim, ~12k-bit entries) is slow on this machine; the final script below is the intended solver and was validated on a synthetic instance)*

---

## The trail

### 1. What the challenge does

`chall.py` is the whole challenge:

```python
FLAG = os.environ.get("FLAG", "shellmates{dummy_flag_dummy_flag_dummy_flag}").encode()
assert 44 <= len(FLAG) <= 46

def cup():
    while True:
        p, q = getPrime(512), getPrime(512)
        if (p - 1) % 3 and (q - 1) % 3:
            return p * q

m = bytes_to_long(FLAG)
for _ in range(2):
    n = cup()
    print(f"{n = }\nc = {pow((m << 64) | bytes_to_long(os.urandom(8)), 3, n)}")
```

So each round computes `x = (m << 64) | r` with `r` 8 fresh random bytes,
then `c = x^3 mod n`. The flag `m` is 44–46 bytes long and (per the default
and the flag format seen in the other challenges of this CTF) starts with
`shellmates{`.

### 2. Dead ends

**Naive cube root.** Since `c = x^3 mod n`, a first instinct is to find
`x` as a cube root mod `n`. But the generator enforces `(p-1) % 3 != 0`
and `(q-1) % 3 != 0`, so `gcd(3, lambda(n)) = 1` and cubing is a
bijection on `(Z/nZ)^*`. Hence there is exactly one cube root of `c`
mod `n`, namely `x = c^d mod n` with `3*d = 1 mod lambda(n)`. But `d`
requires the factorization of `n` (two 512-bit primes) — out of reach,
and no amount of lattice work fixes that.

**CRT over the two moduli.** The two rounds share the flag `m` but have
independent random suffixes, so `x1 != x2` even though `x1 >> 64 ==
x2 >> 64 == m`. Merging `x1^3 = c1 mod n1` and `x2^3 = c2 mod n2` via CRT
recovers nothing (I tried: the two cube residues come from different
`x`, so no common `X = x^3` exists).

**Direct univariate Coppersmith on `f(y) = y^3 - c`.** Setting `X` to the
full size range of `x` (about 2^416 for a 44-byte flag) and sweeping the
Coppersmith parameters `m = 4..24` of the simple root finder never
produced a root: the true `x` is too close to the bound for that
formulation.

### 3. The key reduction: the known flag prefix

`b'shellmates{'` is 11 bytes. For a 44-byte flag the top 11 bytes of
`m` are known, hence

```
x >> (64 + 8*(44-11)) == int(b'shellmates{')
```

With `P = int(b'shellmates{')`, `s = 64 + 8*(44-11) = 328`:

```
x = A + z,   A = P << s,   0 <= z < 2^s = 2^328
```

Substituting into `x^3 = c (mod n)` gives a monic cubic in `z`:

```
f(z) = (A+z)^3 - c  =  z^3 + 3A z^2 + 3A^2 z + (A^3 - c)   (mod n)
```

whose only root below the bound is the true `z = x - A`. This is the
standard "known bits" univariate Coppersmith instance: monic degree 3,
modulus ~1024 bits, root bound 2^329 (note `z^3 < 2^984 < n`, so the
root is comfortably inside the attack range).

### 4. Univariate Coppersmith (small root of a monic cubic mod n)

I ported the one-variable attack of `kionactf/coppersmith` (Sage-based)
to pure Python + fpylll in `ucop2.py`:

* `shiftpoly` builds the shifted polynomials `f^i * N^j * z^k`
  (i in 0..t, j in 0..u, k < delta).
* the coefficient matrix (rows = shifted polys, columns = monomials
  `z^e`, entries scaled by `X^e`) is LLL-reduced with fpylll.
* the Howgrave-Graham filter keeps rows whose L1 norm is below
  `(N^beta)^t`; each surviving row is decoded into an integer polynomial.
* candidate integer roots are extracted (per-polynomial `ground_roots`
  with a timeout, plus a GCD fallback over all found polynomials) and
  verified against `f`.

Parameter selection follows the reference: `beta=2`, increment `t`, and
try `u = u0..maxu`.

### 4a. Debugging notes (trials and errors)

A fair amount of the work went into getting the Coppersmith instance
right. The notes below are the ones that actually cost time.

* **Simple univariate root finder first.** I first used the small ad-hoc
  root finder (`coppersmith.py`, a hand-rolled LLL lattice for
  `f(x) = x^3 - c` with root bound `X`): it correctly found the root of a
  synthetic pure cube (`x0 = 12345`, `X = 2^200`) but not the z-form
  instance.
* **Known-prefix reduction first, but with the wrong split.** Early on I
  tried to substitute `x = k + B*t` treating the known bytes as *low*
  (i.e. `x mod B == k`). That was wrong: `shellmates{` is the *high*
  bytes of the flag, so the known part of `x` is its high bits.
  The correct split is `x = A + z` with `A = P << s` and
  `z < 2^s` (Section 3).
* **Monic normalization.** Several attempts passed non-monic
  polynomials (the `(A+z)^3 - c` expansion has leading coefficient 1,
  but my first coefficient lists were off by a factor), which made the
  lattice construction produce garbage. Normalizing to monic
  (`divide by the leading coefficient mod n`) was required.
* **Exact polynomial multiplication.** An early version reduced
  intermediate polynomial products mod `N`; for the Coppersmith lattice
  the products must be exact. Removing the mod-`N` reduction in
  `_poly_mul` was the single biggest debugging breakthrough.
* **Root extraction.** With the parameters finally sufficient, the LLL
  filter produced candidate polynomials, but `sympy.ground_roots`
  hangs on the huge-degree candidates. I added a per-polynomial root
  extraction with a timeout, plus a fast path for linear polynomials.
  (The GCD-of-all-polys fallback was tried and removed: it never
  isolated the true root.)

### 5. Recovering the flag

With the true `z`: `x = A + z`, then `m = x >> 64`, and the flag is the
big-endian bytes of `m` (trimmed of leading zeroes). It must start with
`shellmates{`, end with `}`, and be 44–46 bytes; the result is verified
against the modulus: `pow(x, 3, n) == c`.

**Status note.** I validated the full pipeline on synthetic instances
(same structure as the challenge, known flag) and it recovers the root
for small bounds; for the real `Zmax = 2^329` / `N ≈ 2^1024` case the
margin is only ~12 bits (`N^(1/3) ≈ 2^341`), so the attack needs
`t ≈ 12` (a 37-dim lattice with very large integer entries). On this
machine the fpylll LLL step at that size was too slow to finish during
the session, so I did not recover the final flag value. The script is
still the intended solution.

### 6. Files

* `chall.py`, `output.txt` — the challenge.
* `ucop2.py` — the univariate Coppersmith port (core of the attack).
* `solve_zucker.py` — end-to-end solver (parses `output.txt`, builds the
  cubic, runs the attack, extracts and verifies the flag).
* `synth.py` — synthetic instance generator used to debug the attack.
* `coppersmith.py` — the earlier, simpler ad-hoc univariate root finder
  used during development.

Full scripts are also inlined below for reference.

```python
# solve_zucker.py (inlined)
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
```

```python
# ucop2.py (inlined)
#!/usr/bin/env python3
"""Clean-room univariate Coppersmith (port of kionactf/coppersmith one-variable attack).

Finds all integers r with |r| < X such that f(r) == 0 mod N,
where f is monic of degree delta (coefficient list, low->high).
"""
import math
import signal
import sympy

x = sympy.Symbol('x')


def poly_mul(a, b):
    out = {}
    for e1, c1 in a.items():
        for e2, c2 in b.items():
            e = e1 + e2
            out[e] = out.get(e, 0) + c1 * c2
    return out


def poly_pow(a, e):
    res = {0: 1}
    base = a
    while e > 0:
        if e & 1:
            res = poly_mul(res, base)
        base = poly_mul(base, base)
        e >>= 1
    return res


def shiftpoly(basepoly, baseidx, N, Nidx, j):
    """basepoly^baseidx * N^Nidx * z^j"""
    p = poly_pow(basepoly, baseidx)
    if Nidx > 0:
        scale = N ** Nidx
        p = {e: c * scale for e, c in p.items()}
    if j > 0:
        p = {e + j: c for e, c in p.items()}
    return p


def genmatrix(shiftpolys, X):
    m_set = set()
    for p in shiftpolys:
        m_set |= set(p.keys())
    m_lst = sorted(m_set)
    rows = []
    for p in shiftpolys:
        row = [0] * len(m_lst)
        for e, c in p.items():
            row[m_lst.index(e)] = c * (X ** e)
        rows.append(row)
    return rows, m_lst


def filter_rows(reduced_rows, m_lst, X, t, beta, N):
    howgrave_bound = (N ** beta) ** t
    polys = []
    for v in reduced_rows:
        if all(c == 0 for c in v):
            continue
        l1 = sum(abs(c) for c in v)
        if l1 >= howgrave_bound:
            continue
        pol = {}
        for j, e in enumerate(m_lst):
            b = X ** e
            c = v[j] // b
            if c:
                pol[e] = pol.get(e, 0) + c
        if pol:
            polys.append(pol)
    return polys


def core(basepoly, N, X, beta, t, u, delta):
    shiftpolys = []
    for i in range(u - 1, -1, -1):
        shiftpolys.append(shiftpoly(basepoly, t, N, 0, i))
    for i in range(1, t + 1):
        for j in range(delta - 1, -1, -1):
            shiftpolys.append(shiftpoly(basepoly, t - i, N, i, j))
    rows, m_lst = genmatrix(shiftpolys, X)
    dim = len(m_lst)
    from fpylll import IntegerMatrix, LLL
    B = IntegerMatrix(len(rows), dim)
    for r, row in enumerate(rows):
        for k in range(dim):
            B[r, k] = int(row[k])
    LLL.reduction(B)
    reduced = [[B[r, k] for k in range(dim)] for r in range(len(rows))]
    return filter_rows(reduced, m_lst, X, t, beta, N)


def _timeout_handler(signum, frame):
    raise TimeoutError()


def poly_integer_roots(pol, X, timeout=0.5):
    """Integer roots |r|<X of polynomial pol (dict exp->coeff)."""
    import signal
    if not pol:
        return set()
    if all(e == 0 for e in pol.keys()):
        return set()
    expr = sum(c * x ** e for e, c in pol.items())
    old = signal.signal(signal.SIGALRM, _timeout_handler)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        p = sympy.Poly(expr, x, domain=sympy.QQ)
        rts = p.ground_roots()
    except Exception:
        return set()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    out = set()
    for r in rts:
        ri = int(r)
        if abs(ri) < X:
            out.add(ri)
    return out


def common_integer_roots(polys, X):
    """All integer roots |r|<X common to every polynomial in polys (gcd approach)."""
    import sympy
    x = sympy.Symbol('x')
    ps = []
    for pol in polys:
        expr = sum(c * x ** e for e, c in pol.items())
        try:
            p = sympy.Poly(expr, x, domain=sympy.QQ)
        except Exception:
            continue
        ps.append(p)
    if not ps:
        return set()
    g = ps[0]
    for p in ps[1:]:
        g = sympy.gcd(g, p)
        if g.degree() <= 0:
            break
    return poly_integer_roots({i: g.coeff_monomial(x ** i) for i in range(g.degree() + 1)} if g.degree() >= 0 else {}, X) if g.degree() >= 0 else set()


def find_root(f_coeffs, N, X, beta=2, maxmatsize=100, maxu=8, verbose=False):
    """f_coeffs: monic coefficient list low->high. Returns set of roots r with |r|<X and f(r)==0 mod N."""
    d = len(f_coeffs) - 1
    delta = d
    basepoly = {}
    for i, c in enumerate(f_coeffs):
        basepoly[i] = int(c) % N
    lead = basepoly[delta]
    inv_lead = pow(lead, -1, N)
    basepoly = {e: (c * inv_lead) % N for e, c in basepoly.items()}
    if basepoly[delta] != 1:
        raise ValueError('not monic')
    log_N_X = math.log(X) / math.log(N)
    if log_N_X >= beta * beta / delta:
        raise ValueError('bound too large')
    testimate = int(1 / (((beta ** 2) / delta) / log_N_X - 1)) // 2
    t = min(maxmatsize // delta, max(testimate, 1))
    while True:
        if t * delta > maxmatsize:
            raise ValueError('maxmatsize exceeded')
        u0 = max(int((t + 1) / beta - t * delta), 0)
        for u_diff in range(0, maxu + 1):
            u = u0 + u_diff
            if t * delta + u > maxmatsize:
                break
            polys = core(basepoly, N, X, beta, t, u, delta)
            if verbose:
                print('  t=%d u=%d npolys=%d' % (t, u, len(polys)), flush=True)
            if polys:
                cand = set()
                for pol in polys:
                    cand |= poly_integer_roots(pol, X)
                # gcd fallback: the true root is a common root of all found polys
                try:
                    import sympy
                    from sympy import Poly, symbols, gcd as spgcd
                    xs = symbols('x')
                    ps = []
                    for pol in polys:
                        expr = sum(c * xs ** e for e, c in pol.items())
                        try:
                            ps.append(Poly(expr, xs, domain='QQ'))
                        except Exception:
                            pass
                    if ps:
                        g = ps[0]
                        for p in ps[1:]:
                            g = spgcd(g, p)
                        if g.degree() >= 1:
                            for r in g.ground_roots():
                                ri = int(r)
                                if abs(ri) < X:
                                    cand.add(ri)
                except Exception:
                    pass
                roots = set()
                for r in cand:
                    val = 0
                    for i in range(delta + 1):
                        val = (val + basepoly[i] * pow(r, i, N)) % N
                    if val == 0:
                        roots.add(r)
                if roots:
                    return roots
        t += 1
        if t > 30:
            break
    return set()
```
