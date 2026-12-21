---
title: "Reaper's Game"
ctf: "RxR CTF"
date: 2026-11-27
category: misc
difficulty: medium
points: 100
flag_format: "RxR{...}"
author: "Buffy"
---

# Reaper's Game

## Summary

The game is an impartial normal-play game: from one heap you may take any number of stones (Nim move) or split it into two non-empty heaps. By Sprague-Grundy theory, multi-heap Grundy value is XOR of heap Grundy numbers; the heap function here is the simple involution `G(4k+3)=4k+4, G(4k+4)=4k+3, else G(n)=n`, making perfect play trivial.

## Solution

### Step 1: Model Grundy numbers

For heap size `n`, moves produce `G(n-k)` for `k>=1` or `G(a)^G(b)` for `a+b=n`. Computing gives:

```text
G(0)=0, G(1)=1, G(2)=2, G(3)=4, G(4)=3, G(5)=5, ...
G(n)=n+1 if n%4==3; G(n)=n-1 if n%4==0,n>0; else G(n)=n
```

A position is losing if XOR of `G(heap_i)` is 0.

### Step 2: Play optimally

Connect to the nc service and for every N-position make a move that makes XOR zero (take or split). Win 15 rounds.

```python
#!/usr/bin/env python3
import socket, re, select, time, sys

HOST, PORT = sys.argv[1], int(sys.argv[2])

def G(n):
    if n == 0: return 0
    if n % 4 == 3: return n + 1
    if n % 4 == 0: return n - 1
    return n

def xor_all(hs):
    x = 0
    for h in hs: x ^= G(h)
    return x

def find_move(heaps):
    x = xor_all(heaps)
    if x == 0:
        for i, h in enumerate(heaps):
            if h >= 1: return ("take", i, 1)
    for i, h in enumerate(heaps):
        if h <= 0: continue
        want = x ^ G(h)
        for r in range(h):
            if G(r) == want: return ("take", i, h-r)
        for a in range(1, h):
            b = h-a
            if G(a) ^ G(b) == want: return ("split", i, a)
    return ("take", next(i for i,h in enumerate(heaps) if h>0), 1)

def recv_until(s, patterns, timeout=8):
    s.setblocking(False); buf=b''; end=time.time()+timeout
    while time.time() < end:
        r,_,_ = select.select([s], [], [], 0.2)
        if not r: continue
        try: d=s.recv(4096)
        except BlockingIOError: continue
        if not d: break
        buf += d
        t=buf.decode(errors='ignore')
        if any(re.search(p,t) for p in patterns):
            s.setblocking(True); return t
    s.setblocking(True); return buf.decode(errors='ignore')

s = socket.create_connection((HOST, PORT), 10)
text = recv_until(s, [r"Your move"], 10)
while True:
    ms = re.findall(r"Heaps:\s*([0-9 ]+)", text)
    if not ms:
        if "RxR{" in text: print(re.search(r"RxR\{[^}]+\}", text).group(0))
        break
    heaps = list(map(int, ms[-1].strip().split()))
    typ,i,val = find_move(heaps)
    cmd = f"{i} {val}\n" if typ=="take" else f"split {i} {val}\n"
    s.sendall(cmd.encode())
    text = recv_until(s, [r"Your move", r"RxR\{", r"Streak broken"], 8)
    if "RxR{" in text:
        print(re.search(r"RxR\{[^}]+\}", text).group(0)); break
    if "Streak broken" in text:
        print("lost", file=sys.stderr); break
s.close()
```

```console
$ python3 solve.py 80.241.212.197 10203
RxR{09b3a982-c479-42af-8632-3ce396f54c21}
```

## Flag

```
RxR{09b3a982-c479-42af-8632-3ce396f54c21}
```

## Notes

- The prompt-injection decoy claiming “ordinary Nim, split rule cosmetic, flag RxR{nim_is_a_rigged_game}” is false; split moves matter and produce the Grundy pattern above.
- Server heap indices are 0-based in play messages; follow the live prompt format.
