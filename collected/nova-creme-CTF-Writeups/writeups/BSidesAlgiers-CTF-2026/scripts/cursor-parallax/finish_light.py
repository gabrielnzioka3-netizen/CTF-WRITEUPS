#!/usr/bin/env python3
"""Lightweight finish: unique counts -> pair matrix -> Euler trails -> flag."""
import json, time
from pipeline import ALPHA, solve_counts, euler_paths
from pair_solve import solve_pairs_parallel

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
    print('margins', len(st['margin']), 'pairs', len(st['pair']), flush=True)
    margins = [(m['f'], m['y']) for m in st['margin']]
    pairs = [(m['u'], m['v'], m['y']) for m in st['pair']]

    t = time.time()
    counts = solve_counts(margins, limit=2)
    print('count solutions:', len(counts), '(%.1fs)' % (time.time() - t), flush=True)
    if not counts:
        return
    B = counts[0]
    print('counts:', {c: v for c, v in B.items() if v}, flush=True)

    t = time.time()
    ns = solve_pairs_parallel(B, pairs, time_limit=60, n_workers=4)
    print('pair matrices:', len(ns), '(%.1fs)' % (time.time() - t), flush=True)
    bodies = set()
    for n in ns:
        for p in euler_paths(n, limit=100000):
            bodies.add(''.join(p[1:-1]))
    print('distinct bodies:', len(bodies), flush=True)
    ranked = sorted(bodies, key=score, reverse=True)
    for b in ranked[:40]:
        print(f'{score(b):5d} shellmates{{{b}}}', flush=True)
    json.dump(ranked, open('candidate_bodies.json', 'w'))


if __name__ == '__main__':
    main()
