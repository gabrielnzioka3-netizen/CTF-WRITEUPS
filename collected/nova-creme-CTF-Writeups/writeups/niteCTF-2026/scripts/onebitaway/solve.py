#!/usr/bin/env python3
"""Solver for niteCTF 2026 'One Bit Away'.

The Legendre symbol of hs[i] = 2^s_i mod p leaks the parity of s_i
(p-1 = 2 mod 4 and 2 is a quadratic non-residue, so (2^s|p) = (-1)^s).

Writing s_i = 2*y_i + c_i with known c_i in {0,1} and 0 <= y_i < n/2:
    y_{i+1} = a*y_i + e_i (mod n),  e_i = (a*c_i + b - c_{i+1}) * inv2 mod n
Hence y_i = A_i*x + D_i (mod n) with A_i = a^i, D_i known, and the unknown
x = y_0 satisfies 0 <= x < n/2.  This is a hidden number problem with a
one-bit leak; an LLL-reduced HNP lattice recovers x.
"""
import re
import sys
from fractions import Fraction

P = 22071430248910391178659812508340558852339047114677874606453681167209573010187196818515828535897347990435497986100303152527293054745203541433125047119175254496409703255972819029897926356853129044601431050680411056976187826113773865407170394595654466626596134045091116954493673139961813993928553219533811125312083402424394672637459878727232599264343483124203409133231675265097286997380359662691313641704860417858752539257282261343395498452451784981938621829800591911905018378271150374504271109311748629225843618127693293531699440092986851652543732677706759882482183276942850015277149895683441879325597338963281140299099


def lll(B, delta=0.99):
    """LLL with integer basis and floating-point Gram-Schmidt (incremental)."""
    B = [list(map(int, row)) for row in B]
    d = len(B)
    mu = [[0.0] * d for _ in range(d)]
    nrm = [0.0] * d
    BF = [[float(x) for x in row] for row in B]
    Bs = []
    for i in range(d):
        v = BF[i][:]
        for j in range(i):
            dot = sum(BF[i][k] * Bs[j][k] for k in range(len(BF[i])))
            m = dot / nrm[j]
            mu[i][j] = m
            v = [v[k] - m * Bs[j][k] for k in range(len(v))]
        Bs.append(v)
        nrm[i] = sum(x * x for x in v)
    k = 1
    steps = 0
    while k < d:
        steps += 1
        if steps > 200000:
            break
        for j in range(k - 1, -1, -1):
            q = round(mu[k][j])
            if q:
                B[k] = [B[k][i] - q * B[j][i] for i in range(len(B[k]))]
                BF[k] = [BF[k][i] - q * BF[j][i] for i in range(len(BF[k]))]
                for i in range(j):
                    mu[k][i] -= q * mu[j][i]
                mu[k][j] -= q
        if nrm[k] >= (delta - mu[k][k - 1] ** 2) * nrm[k - 1]:
            k += 1
        else:
            eta = mu[k][k - 1]
            D = nrm[k] + eta * eta * nrm[k - 1]
            new_norm_km1 = D
            new_norm_k = nrm[k - 1] * nrm[k] / D
            new_mu = eta * nrm[k - 1] / D
            for j in range(k - 1):
                mu[k - 1][j], mu[k][j] = mu[k][j], mu[k - 1][j]
            for i in range(k + 1, d):
                old_a, old_b = mu[i][k - 1], mu[i][k]
                mu[i][k - 1] = (nrm[k] * old_b + eta * nrm[k - 1] * old_a) / D
                mu[i][k] = old_a - eta * old_b
            mu[k][k - 1] = new_mu
            nrm[k - 1], nrm[k] = new_norm_km1, new_norm_k
            B[k], B[k - 1] = B[k - 1], B[k]
            BF[k], BF[k - 1] = BF[k - 1], BF[k]
            k = max(k - 1, 1)
    return B


def cvp_enumerate(B, target, R2, max_nodes=2000000):
    """Enumerate lattice vectors within squared distance R2 of target."""
    B = [list(map(float, r)) for r in B]
    d = len(B)
    mu = [[0.0] * d for _ in range(d)]
    nrm = [0.0] * d
    Bs = []
    for i in range(d):
        v = B[i][:]
        for j in range(i):
            m = sum(B[i][k] * Bs[j][k] for k in range(len(v))) / nrm[j]
            mu[i][j] = m
            v = [v[k] - m * Bs[j][k] for k in range(len(v))]
        Bs.append(v)
        nrm[i] = sum(x * x for x in v)
    c = [sum(target[k] * Bs[i][k] for k in range(len(target))) / nrm[i]
         for i in range(d)]
    coeffs = [0] * d
    found = []
    nodes = [0]

    def rec(j, partial):
        nodes[0] += 1
        if nodes[0] > max_nodes:
            return
        if j < 0:
            found.append(coeffs[:])
            return
        S = 0.0
        for i in range(j + 1, d):
            S += coeffs[i] * mu[i][j]
        center = c[j] - S
        lim2 = (R2 - partial) / nrm[j]
        if lim2 < 0:
            return
        lim = lim2 ** 0.5
        lo = int(center - lim) - 1
        hi = int(center + lim) + 1
        for x in range(lo, hi + 1):
            y = center - x
            np_ = partial + nrm[j] * y * y
            if np_ <= R2:
                coeffs[j] = x
                rec(j - 1, np_)
    rec(d - 1, 0.0)
    return found, nodes[0]


def solve(n, a, b, hs, debug=False):
    assert pow(2, (P - 1) // 2, P) == P - 1
    m = len(hs)
    c = [0] * (m + 1)
    for i, h in enumerate(hs):
        leg = pow(h, (P - 1) // 2, P)
        c[i + 1] = 0 if leg == 1 else 1  # parity of s_{i+1}
    inv2 = (n + 1) // 2
    e = [None] + [((a * c[i] + b - c[i + 1]) % n) * inv2 % n for i in range(1, m)]
    A = [1] * (m + 1)
    D = [0] * (m + 1)
    for i in range(2, m + 1):
        A[i] = A[i - 1] * a % n
        D[i] = (D[i - 1] * a + e[i - 1]) % n
    # y_i = A[i]*x + D[i] mod n, 0 <= y_i < n/2, i = 1..m
    C = n // 4
    Dp = [(D[i] - C) % n for i in range(1, m + 1)]
    Ad = A[1:m + 1]
    K = n // 4
    dim = m + 1
    base = []
    for i in range(m):
        row = [0] * dim
        row[i] = n
        base.append(row)
    base.append(Ad[:] + [0])
    base.append(Dp[:] + [K])
    red = lll(base)
    try:  # fpylll/BKZ is much stronger when available
        from fpylll import IntegerMatrix, LLL, BKZ
        M = IntegerMatrix.from_matrix(red)
        LLL.reduction(M)
        BKZ.reduction(M, BKZ.Param(block_size=30))
        red = [list(map(int, row)) for row in M]
        short = []
        for r in red:
            if abs(r[-1]) == K:
                x = (r[0] + C) % n
                ys = [(A[i] * x + D[i]) % n for i in range(1, m + 1)]
                if all(y < n // 2 + 1 for y in ys):
                    short.append(x)
        if short:
            for x in short:
                s1 = 2 * x + c[1]
                return ((s1 - b) % n) * pow(a, -1, n) % n
    except ImportError:
        pass
    target = [0.0] * m + [float(K)]
    # radius chosen just above the expected norm of the hidden lattice vector
    R = 1.45 * n
    sols, nodes = cvp_enumerate(red, target, R * R)
    if debug:
        print('enumeration nodes', nodes, 'solutions', len(sols), file=sys.stderr)
    good = []
    for coeff in sols:
        v = [sum(coeff[i] * red[i][j] for i in range(dim)) for j in range(dim)]
        if abs(v[-1]) != K:
            continue
        bs = v[:m]
        if all(abs(z) <= C + 1 for z in bs):
            x = (bs[0] + C) % n
            ys = [(A[i] * x + D[i]) % n for i in range(1, m + 1)]
            if all(y < n // 2 + 1 for y in ys):
                good.append(x)
    good = list(dict.fromkeys(good))
    if debug:
        print('good', good, file=sys.stderr)
    for x in good:
        s1 = 2 * x + c[1]
        s0 = ((s1 - b) % n) * pow(a, -1, n) % n
        return s0
    return None


def parse(text):
    vals = {}
    for name in ('n', 'a', 'b', 'p'):
        mt = re.search(r'\b' + name + r'\s*=\s*(\d+)', text)
        if mt:
            vals[name] = int(mt.group(1))
    mt = re.search(r'\bhs\s*=\s*\[([^\]]*)\]', text, re.S)
    if mt:
        vals['hs'] = [int(x) for x in re.findall(r'\d+', mt.group(1))]
    return vals


if __name__ == '__main__':
    data = sys.stdin.read() if len(sys.argv) < 2 else open(sys.argv[1]).read()
    v = parse(data)
    P = v.get('p', P)
    s0 = solve(v['n'], v['a'], v['b'], v['hs'], debug=True)
    if s0 is None:
        print('FAILED')
        sys.exit(1)
    print(s0)
