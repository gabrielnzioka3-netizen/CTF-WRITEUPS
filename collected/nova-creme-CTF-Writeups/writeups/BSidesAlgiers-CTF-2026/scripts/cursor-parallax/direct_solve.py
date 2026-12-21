import json, time
from pipeline import ALPHA, euler_paths
from pair_solve import solve_pairs_parallel
LEET=str.maketrans('0134578','oieastb')
def score(b):
    words=b.translate(LEET).split('_'); v=set('aeiou'); s=0
    for w in words: s+= len(w) if any(c in v for c in w) else -2*len(w)
    return s+2*b.count('_')
st=json.load(open('measurements.json'))
pairs=[(m['u'],m['v'],m['y']) for m in st['pair']]
B={'0':2,'3':2,'4':1,'c':1,'h':2,'k':1,'n':1,'r':2,'s':2,'t':2,'u':1,'w':2,'y':1,'_':4}
print('B sum',sum(B.values()),flush=True)
t=time.time(); ns=solve_pairs_parallel(B,pairs,time_limit=60,n_workers=8)
print('mats',len(ns),'%.1fs'%(time.time()-t),flush=True)
bodies=set()
for n in ns:
    print('n edges',sum(n.values()),flush=True)
    for p in euler_paths(n,limit=2000): bodies.add(''.join(p[1:-1]))
print('bodies',len(bodies),flush=True)
for b in sorted(bodies,key=score,reverse=True)[:30]:
    print('%5d shellmates{%s}'%(score(b),b),flush=True)
