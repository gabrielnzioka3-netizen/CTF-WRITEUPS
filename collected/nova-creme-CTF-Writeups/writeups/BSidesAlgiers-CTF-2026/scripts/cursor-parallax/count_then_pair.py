import json, time, numpy as np
from ortools.sat.python import cp_model
from pipeline import ALPHA, solve_counts, euler_paths
from pair_solve import solve_pairs_parallel
st=json.load(open('measurements.json'))
ms=[(m['f'],m['y']) for m in st['margin']]
pairs=[(m['u'],m['v'],m['y']) for m in st['pair']]
# count vectors with CP-SAT, no time limit, limit 2
counts=solve_counts(ms, limit=2)
print('count solutions:',len(counts),flush=True)
LEET=str.maketrans('0134578','oieastb')
def score(b):
    ws=b.translate(LEET).split('_'); v=set('aeiou'); s=0
    for w in ws: s+= len(w) if any(c in v for c in w) else -2*len(w)
    return s+2*b.count('_')
allb=set()
for B in counts:
    print('B:',{c:v for c,v in B.items() if v},flush=True)
    ns=solve_pairs_parallel(B,pairs,time_limit=90,n_workers=8)
    print('matrices:',len(ns),flush=True)
    for n in ns:
        for p in euler_paths(n,limit=20000): allb.add(''.join(p[1:-1]))
print('bodies:',len(allb),flush=True)
for b in sorted(allb,key=score,reverse=True)[:50]: print('%5d shellmates{%s}'%(score(b),b),flush=True)
