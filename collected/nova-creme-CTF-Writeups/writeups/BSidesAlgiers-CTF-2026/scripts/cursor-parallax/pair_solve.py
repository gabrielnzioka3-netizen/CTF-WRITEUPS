#!/usr/bin/env python3
"""Robust pair-count MILP: parallel random objectives + Euler validation."""
import multiprocessing as mp
import numpy as np
from scipy.optimize import milp, LinearConstraint, Bounds


def build_system(counts, pair_measurements):
    ALPHA = list(counts)
    present = [c for c in ALPHA if counts[c] > 0 or c in '{}']
    pairs = [(a, b) for a in present for b in present]
    var = {pr: i for i, pr in enumerate(pairs)}
    ct = dict(counts)
    ct['{'] = ct.get('{', 0) + 1
    ct['}'] = ct.get('}', 0) + 1
    rows, rhs = [], []
    for a in present:
        row = np.zeros(len(pairs))
        for b in present:
            row[var[(a, b)]] = 1
        rows.append(row)
        rhs.append(ct[a] - (1 if a == '}' else 0))
    for b in present:
        row = np.zeros(len(pairs))
        for a in present:
            row[var[(a, b)]] = 1
        rows.append(row)
        rhs.append(ct[b] - (1 if b == '{' else 0))
    ge_rows, ge_rhs = [], []
    for a in present:
        if a in '{}':
            continue
        row = np.zeros(len(pairs))
        for b in present:
            row[var[(a, b)]] += 1
            row[var[(b, a)]] += 1
        ge_rows.append(row)
        ge_rhs.append(2)
    for u, v, y in pair_measurements:
        rows.append(np.array([u[a] * v[b] for (a, b) in pairs]))
        rhs.append(float(y))
    return (pairs, var, np.vstack(rows), np.array(rhs, float),
            np.vstack(ge_rows) if ge_rows else None, np.array(ge_rhs, float))


def euler(n, start='{', end='}', limit=4):
    edges = dict(n)
    total = sum(edges.values())
    out = []

    def dfs(cur, path):
        if len(out) >= limit:
            return
        if len(path) == total + 1:
            if cur == end:
                out.append(path)
            return
        for (a, b), cnt in list(edges.items()):
            if a == cur and cnt > 0:
                edges[(a, b)] -= 1
                dfs(b, path + [b])
                edges[(a, b)] += 1

    dfs(start, [start])
    return out


def _worker(args):
    A, b, Ag, bg, var, pairs, seed, time_limit = args
    rng = np.random.default_rng(seed)
    cons = [LinearConstraint(A, b, b)]
    if Ag is not None:
        cons.append(LinearConstraint(Ag, bg, np.full(len(bg), np.inf)))
    res = milp(c=rng.random(len(pairs)), constraints=cons,
               integrality=np.ones(len(pairs)), bounds=Bounds(0, np.inf),
               options={'time_limit': time_limit, 'disp': False})
    if not res.success or res.x is None:
        return None
    n = {}
    for pr, j in var.items():
        val = int(round(res.x[j]))
        if val:
            n[pr] = val
    return n


def solve_pairs_parallel(counts, pair_measurements, time_limit=60, n_workers=8):
    pairs, var, A, b, Ag, bg = build_system(counts, pair_measurements)
    tasks = [(A, b, Ag, bg, var, pairs, seed, time_limit) for seed in range(n_workers)]
    results = []
    with mp.Pool(n_workers) as pool:
        for n in pool.imap_unordered(_worker, tasks):
            if n is None:
                continue
            paths = euler(n)
            if paths and n not in results:
                results.append(n)
                pool.terminate()
                break
    return results
