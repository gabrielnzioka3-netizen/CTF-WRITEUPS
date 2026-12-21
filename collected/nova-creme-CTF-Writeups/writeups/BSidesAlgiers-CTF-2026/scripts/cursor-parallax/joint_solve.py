#!/usr/bin/env python3
"""Joint CP-SAT over pair counts: margins + pair measurements + Euler flow."""
import json, time
from ortools.sat.python import cp_model
from pipeline import ALPHA, euler_paths

LEET = str.maketrans('0134578', 'oieastb')


def score(body):
    words = body.translate(LEET).split('_')
    vowels = set('aeiou')
    s = 0
    for w in words:
        s += len(w) if any(c in vowels for c in w) else -2 * len(w)
    return s + 2 * body.count('_')


def main():
    st = json.load(open('measurements.json'))
    m = cp_model.CpModel()
    nv = {(a, b): m.NewIntVar(0, 25, f'{a}{b}') for a in ALPHA for b in ALPHA}

    for a in ALPHA:
        m.Add(sum(nv[(a, b)] for b in ALPHA) - sum(nv[(b, a)] for b in ALPHA)
              == (1 if a == '{' else 0) - (1 if a == '}' else 0))
    m.Add(sum(nv.values()) == 25)

    for x in st['margin']:
        f, y = x['f'], x['y']
        m.Add(sum(cnt * f.get(a, 0) for (a, b), cnt in nv.items()) == y + f.get('{', 0))
    for x in st['pair']:
        u, v, y = x['u'], x['v'], x['y']
        m.Add(sum(cnt * u.get(a, 0) * v.get(b, 0) for (a, b), cnt in nv.items()) == y)

    # degree is 0 (absent) or >= 2 (Euler trail internal node)
    for a in ALPHA:
        if a in '{}':
            continue
        d = m.NewIntVar(0, 50, '')
        m.Add(d == sum(nv[(a, b)] for b in ALPHA) + sum(nv[(b, a)] for b in ALPHA))
        present = m.NewBoolVar('')
        m.Add(d >= 2).OnlyEnforceIf(present)
        m.Add(d == 0).OnlyEnforceIf(present.Not())

    solver = cp_model.CpSolver()
    solver.parameters.num_search_workers = 8
    solver.parameters.max_time_in_seconds = 240
    status = solver.Solve(m)
    print('status:', solver.StatusName(status), flush=True)
    if status not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return
    n = {(a, b): solver.Value(v) for (a, b), v in nv.items() if solver.Value(v) > 0}
    print('pair matrix:', n, flush=True)
    bodies = set()
    for p in euler_paths(n, limit=100000):
        bodies.add(''.join(p[1:-1]))
    print('distinct bodies:', len(bodies), flush=True)
    ranked = sorted(bodies, key=score, reverse=True)
    for b in ranked[:40]:
        print(f'{score(b):5d} shellmates{{{b}}}', flush=True)
    json.dump(ranked, open('candidate_bodies.json', 'w'))


if __name__ == '__main__':
    main()
