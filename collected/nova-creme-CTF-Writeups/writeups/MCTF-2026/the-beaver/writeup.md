---
title: "The Beaver"
ctf: "MCTF 2026"
date: 2026-11-22
category: reversing
difficulty: hard
points: 1000
flag_format: "MCTF26{...}"
---

# The Beaver

## Summary

The binary is a hand-rolled Turing machine interpreter. Its 16-entry transition table lives
at a fixed offset, and the step count it's told to run is a ~290-bit constant — far too large
to simulate directly.

## Solution

### Step 1: Inspect the binary

```bash
file beaver; chmod +x beaver
readelf -lh beaver | head -40
objdump -D -b binary -m i386:x86-64 --start-address=0x1000 --stop-address=0x160b -M intel beaver
```

### Step 2: Brute-force simulation

```c
#include <stdio.h>
#include <stdlib.h>
int T[16][3]={{1,1,1},{0,1,2},{0,-1,7},{1,-1,0},{0,-1,7},{1,1,3},{1,-1,5},{0,1,4},
              {0,1,3},{1,-1,7},{0,-1,6},{1,-1,0},{0,-1,5},{1,-1,5},{0,-1,7},{1,-1,7}};
int main(int c,char**v){
  long N=atol(v[1]); long cap=1<<26;
  unsigned char*t=calloc(cap,1); t[1]=1;
  long h=0,mx=0; int s=0; long nxt=1;
  for(long step=0;step<N;step++){
    if(step==nxt){ int ones=0; for(long i=0;i<=mx;i++)ones+=t[i];
      printf("step %ld head %ld max %ld state %d ones %d\n",step,h,mx,s,ones); nxt*=2; }
    int*e=T[s*2+t[h]]; t[h]=e[0]; h+=e[1]; s=e[2];
    if(h<0){printf("crash\n");return 0;} if(h>mx)mx=h; if(h>=cap){printf("cap\n");return 0;}
  }
}
```

```bash
gcc -O2 -o sim sim.c && ./sim 2000000000 | tail -40
```

### Step 3: Closed-form fast-forward

Built a closed-form "fast forward" model, validated against the brute-force simulator on
small N, then applied it to the real (huge) step count.

```python
# binary-searches the counter value m reachable within the 290-bit step limit via
# Tm(m) = 16*m + 4*(sum of trailing-ones counts), rebuilds the tape for that m,
# simulates the small remainder, and packs the resulting tape bits into the flag bytes.
```

The predictor was checked against the brute-force simulator on ~50 random step counts before
trusting it on the real (huge) limit; it matched exactly every time. Running it on the actual
160-bit constant at 0x2030 produced the flag directly as the packed tape output.

## Flag

```
MCTF26{Bu5y_Be4v3r_of_5_is_n0t_7h1s}
```
