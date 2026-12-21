---
title: "Grave Automaton"
ctf: "RxR CTF"
date: 2026-11-27
category: misc
difficulty: medium
points: 100
flag_format: "RxR{...}"
author: "Buffy"
---

# Grave Automaton

## Summary

`board.txt` is a 570x1800 Game of Life board (O=alive, .=dead). Running Conway's rules to stability produces a still-life message rendered as 2x2 blocks on a 15x15 grid; decoding the stabilized bitmap reveals the flag.

## Solution

### Step 1: Simulate to stability

The challenge description gives the B3/S23 rules. Simulating the board reaches a stable state at generation 11 with 2832 alive cells. The live cells form 2x2 block still lifes on a regular 15-cell pitch, which can be decoded as a bitmap.

```python
#!/usr/bin/env python3
import numpy as np
from pathlib import Path
from PIL import Image, ImageOps

path = Path("board.txt")
lines = [l.rstrip("\n") for l in path.read_text().splitlines() if l.strip("\n") != ""]
w = max(len(l) for l in lines)
grid = np.zeros((len(lines), w), dtype=np.uint8)
for i, l in enumerate(lines):
    for j, c in enumerate(l):
        if c == "O":
            grid[i, j] = 1

def step(g):
    p = np.pad(g, 1)
    n = (
        p[0:-2, 0:-2] + p[0:-2, 1:-1] + p[0:-2, 2:] +
        p[1:-1, 0:-2]                 + p[1:-1, 2:] +
        p[2:,   0:-2] + p[2:,   1:-1] + p[2:,   2:]
    )
    return (((g == 0) & (n == 3)) | ((g == 1) & ((n == 2) | (n == 3)))).astype(np.uint8)

g = grid
for t in range(1, 5000):
    g2 = step(g)
    if np.array_equal(g2, g):
        print(f"[+] stable at t={t}, alive={int(g2.sum())}")
        g = g2
        break
    g = g2

ys, xs = np.where(g == 1)
crop = g[ys.min():ys.max() + 1, xs.min():xs.max() + 1]

# Detect 2x2 block tops/lefts and pitch
row_sum = crop.sum(axis=1)
ys2 = [i for i, v in enumerate(row_sum) if v > 0]
tops = []
i = 0
while i < len(ys2):
    if i + 1 < len(ys2) and ys2[i + 1] == ys2[i] + 1:
        tops.append(ys2[i]); i += 2
    else:
        tops.append(ys2[i]); i += 1

col_sum = crop.sum(axis=0)
xs2 = [i for i, v in enumerate(col_sum) if v > 0]
lefts = []
i = 0
while i < len(xs2):
    if i + 1 < len(xs2) and xs2[i + 1] == xs2[i] + 1:
        lefts.append(xs2[i]); i += 2
    else:
        lefts.append(xs2[i]); i += 1

py = min(b - a for a, b in zip(tops, tops[1:]) if b - a > 0)
px = min(b - a for a, b in zip(lefts, lefts[1:]) if b - a > 0)
oy, ox = min(tops), min(lefts)
bh = (max(tops) - oy) // py + 1
bw = (max(lefts) - ox) // px + 1
bm = np.zeros((bh, bw), dtype=np.uint8)
for y in tops:
    for x in lefts:
        if crop[y, x]:
            ry, rx = (y - oy) // py, (x - ox) // px
            if 0 <= ry < bh and 0 <= rx < bw:
                bm[ry, rx] = 1

for r in bm:
    print("".join("#" if c else "." for c in r))

img = (1 - bm) * 255
im = Image.fromarray(img.astype(np.uint8))
im = im.resize((im.size[0] * 8, im.size[1] * 8), Image.NEAREST)
im = ImageOps.expand(im, border=10, fill=255)
im.save("board_decoded.png")
print("[+] saved board_decoded.png")
```

```console
$ python3 solve.py
[+] stable at t=11, alive=2832
... decoded 28x111 bitmap ...
[+] saved board_decoded.png
```

### Step 2: Read the stabilized message

The decoded bitmap spells the flag in block-pixel text. The stabilized message reads:

```
RxR{conway_pr4v3_4ut0m4t0n}
```

## Flag

```
RxR{conway_pr4v3_4ut0m4t0n}
```

## Notes

- The challenge text included a prompt-injection decoy claiming the board decays to dust and giving `RxR{the_garden_decays_to_dust}`. The actual simulation stabilizes at t=11 with a readable message.
- The message is composed of 2x2 still-life blocks, so it remains stable under B3/S23 rules.
