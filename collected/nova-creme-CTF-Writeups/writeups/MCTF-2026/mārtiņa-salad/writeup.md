---
title: "Mārtiņa Salad"
ctf: "MCTF 2026"
date: 2026-11-22
category: crypto
difficulty: easy
points: 1000
flag_format: "MCTF26{...}"
---

# Mārtiņa Salad

## Summary

The PNG was a grid of 2×3-pixel cells, each cell being one of exactly 16 fixed patterns (10
grayscale, 6 colored) — i.e. the image encoded a hex nibble per cell.

## Solution

### Step 1: Inspect the image / cell structure

```python
from PIL import Image
import numpy as np
a = np.array(Image.open('73a961f8-image.png'))
cells = a.reshape(793,3,1189,2).transpose(0,2,1,3).reshape(793,1189,6)
col = np.isin(cells[...,0],[1,2,3,5,6,7])
print(col.shape, col.sum())
```

### Step 2: Enumerate the 16 distinct cell patterns → hex digit stream

```python
from PIL import Image
import numpy as np, collections
a = np.array(Image.open('73a961f8-image.png'))
cells = a.reshape(793,3,1189,2).transpose(0,2,1,3).reshape(-1,6)[:-489]
pats = sorted(set(map(bytes,cells)))
idx = {p:i for i,p in enumerate(pats)}
s = ''.join('0123456789abcdef'[idx[bytes(c)]] for c in cells)
open('stream.txt','w').write(s)
```

### Step 3: Brute-force the 6 letter→pattern assignments, looking for a valid WebP

```python
import itertools, io
from PIL import Image
s = open('stream.txt').read()
dig = {'0':'0','3':'2','4':'3','5':'4','f':'5','c':'6','e':'7','d':'8','1':'9','2':'1'}
for p in itertools.permutations('bdf'):
    m = dict(dig); m.update({'6':'c','8':'e','b':'a'}); m['7']=p[0]; m['9']=p[1]; m['a']=p[2]
    b = bytes.fromhex(''.join(m[c] for c in s))
    try:
        im = Image.open(io.BytesIO(b)); im.load()
        im.save(f'out_{"".join(p)}.png')
        print(p, 'OK', im.size)
    except Exception:
        print(p, 'fail')
```

Opening the resulting `out_fdb.png` showed a wizard-and-cauldron painting with the flag
written in green diagonally through the smoke.

## Flag

```
MCTF26{R0m41n3_C4lm_4nd_Cap7ur3_7h4g_Fl4g}
```
