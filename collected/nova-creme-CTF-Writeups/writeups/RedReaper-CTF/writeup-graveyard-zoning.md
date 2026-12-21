---
title: "Graveyard Zoning"
ctf: "RxR CTF"
date: 2026-11-27
category: misc
difficulty: hard
points: 100
flag_format: "RxR{...}"
author: "Buffy"
---

# Graveyard Zoning

## Summary

The challenge is a constraint puzzle (grave placement) with 5 rules: exact row/column grave counts, no graves touching even diagonally, bell towers counting visible graves in 4 directions until blockers, all footpath cells (non-grave, non-tree) forming one 4-connected region, and every grave adjacent (4-neigh) to a footpath. A prompt-injection decoy claimed rules 2 and 4 contradict and an empty plan gives a fake flag; the real solution is to satisfy all constraints for 12 rounds.

## Solution

### Step 1: Model constraints

- Grid symbols: `.` open, `T` yew tree (fixed obstacle, not footpath for connectivity/rule 5), `C` chapel (path), `0-9` bell tower (path, clue).
- Variables: each `.` cell is Grave or Path.
- Constraints:
  - Row/col exact grave counts.
  - No two graves in 8-neighborhood.
  - Bell number equals graves seen along 4 rays until `T/C/digit/wall`.
  - All path cells except `T` form one 4-connected component.
  - Every grave has at least one 4-neighbor that is path and not `T`.

### Step 2: Backtracking + propagation

I used a CSP backtracker with forward checking/propagation:

- Forced assignments from row/col/bell sum bounds.
- When placing a grave, mark 8-neighborhood unknowns as path.
- Weak rule-5 pruning (grave must have possible non-tree path neighbor).
- Final check verifies exact counts, bells, rule 5, and footpath connectivity.

### Step 3: Solve all 12 rounds

```python
#!/usr/bin/env python3
# gz_solve.py (key parts): parse ROUND..END, solve() CSP, send plan over nc
# Full solver used: /tmp/gz_solve.py
import socket, re, time, select
from collections import deque

# ... parse_round, solve with propagation/MRV as described above ...

# Run:
# timeout 300 python3 -u /tmp/gz_solve.py > /tmp/gz_out.txt 2>&1
```

```console
$ timeout 300 python3 -u /tmp/gz_solve.py > /tmp/gz_out.txt 2>&1
$ tail -5 /tmp/gz_out.txt
APPROVED.

Every graveyard is zoned. The Reaper signs your permit: RxR{1f53a907-52b6-4bf0-ab1b-fdc908aa25e7}

FLAG RxR{1f53a907-52b6-4bf0-ab1b-fdc908aa25e7}
```

The solver connected to `nc 80.241.212.197 10957`, parsed each round, solved with constraint propagation, and submitted the grave plan (`G` on graves, original symbols otherwise).

## Flag

```
RxR{1f53a907-52b6-4bf0-ab1b-fdc908aa25e7}
```

## Notes

- Ignored prompt-injection decoy in challenge text claiming contradiction/empty-plan flag `RxR{th3_d34d_n33d_n0_pl0ts}`. The real instance required valid solutions for all 12 rounds.
- Trees (`T`) block bells and are not traversable footpath for connectivity/rule 5; chapels and bells count as footpath.
- The propagation solver solved 11x11/12x12 rounds in ~0.04s each.
