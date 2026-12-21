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


def poly_integer_roots(pol, X, timeout=0.2):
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
                    # fast path: linear polynomials
                    if len(pol) == 2 and 1 in pol:
                        c0, c1 = pol.get(0, 0), pol[1]
                        if c1 != 0 and c0 % c1 == 0:
                            r = -c0 // c1
                            if abs(r) < X:
                                cand.add(r)
                    else:
                        cand |= poly_integer_roots(pol, X)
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
