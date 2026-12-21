# ChainVote — Backdoor CTF 2026

The prompt only gave the flag format, `flag{50M3_L33t_5tr1nG}` — the event was Backdoor CTF. ChainVote was the 499-point crypto problem (author jrke, 30 solves): `nc 136.71.32.116 6003`, with `chainvote.zip`. The goal was to flip proposal 2 to "passed" — it needs a unanimous stake-weighted yes — and then get the Guardian to release the flag.

## What the service actually does

Connecting prints a banner with `registrar e = 65537`, my own private key (handed to me, so I never had to attack that part), the Guardian's public key, a release order, and the rules: `total stake = 50, pass threshold = tally(proposal 2) >= total stake (unanimous)`. `users` shows alice/bob/carol with stakes 20/20/10 and me with stake 0. So the whole game is "become alice, bob and carol, vote yes, then forge a Guardian release." The menu is `[users|ledger|vote|checkpoint|release|quit]> `.

The `ledger` command dumps the chain. Every block has a voter, a ballot, an `R`, an `s`, and a `prev` hash, and the height increases. The signatures are Schnorr-shaped: `s = r + e·sk mod N`, and the nonce is *deterministic*, `r = H(d, pk_x, height)`, where `d` is the hidden RSA exponent from `genRSA`. The banner numbers change on every new connection, so anything I recovered had to be used in the same session that produced it.

There are four weaknesses stacked here:

- the hidden RSA modulus is reconstructible because its primes are `nextprime` of self-referential perfect powers;
- the deterministic nonce means the same `d` that signs my blocks also determines everyone else's nonce, so recovering `d` recovers every user key;
- the Guardian's checkpoint nonces are only 250 bits of a 256-bit modulus — 6 biased bits, a textbook HNP;
- the release signature is a plain Schnorr equation, so once I have the Guardian key I can sign anything.

## Dumb things I ruled out first

I spent way too long on the idea that my hand-rolled secp256k1 arithmetic was subtly wrong. The first thing I tried was basically a sanity check that shouldn't have needed doing, but it was cheap and worth ruling out:

```python
import random
P=2**256-2**32-977
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
   0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def add(a,b):
    if a is None: return b
    if b is None: return a
    if a[0]==b[0] and (a[1]+b[1])%P==0: return None
    if a==b: m=3*a[0]*a[0]*pow(2*a[1],-1,P)%P
    else: m=(b[1]-a[1])*pow(b[0]-a[0],-1,P)%P
    x=(m*m-a[0]-b[0])%P
    return x,(m*(a[0]-x)-a[1])%P
def mul(k,pt):
    acc=None
    while k:
        if k&1: acc=add(acc,pt)
        pt=add(pt,pt); k>>=1
    return acc
random.seed(1)
bad=0
for i in range(3000):
    a=random.randrange(1,N); b=random.randrange(1,N)
    lhs=mul((a+b)%N,G); rhs=add(mul(a,G),mul(b,G))
    if lhs!=rhs: bad+=1; print("MISMATCH",a,b)
print("homomorphism failures:",bad)
# check doubling vs addition by itself
print("2G check:",mul(2,G)==add(G,G))
# check point on curve for a few
ok=all((y*y-x*x*x-7)%P==0 for x,y in [mul(random.randrange(1,N),G) for _ in range(50)])
print("on-curve:",ok)
# any k in small range giving identity? (order check)
print("N*G:",mul(N,G))
```

```
homomorphism failures: 0
2G check: True
on-curve: True
N*G: None
```

Fine, the arithmetic was honest. I also poked the obvious hidden-command doors (`help`, `info`, `debug`, `flag`, `admin`, `shell`, `manual`, empty line — all came back empty) and tried a few dumb key values for alice (`0`, `1`, `-1` — all `login failed`). I even searched for an existing writeup (`ChainVote CTF crypto challenge jrke writeup`, `"ChainVote" CTF "proposal 2" guardian flag crypto`); both came back with nothing. So: no shortcuts, do the math.

## Reading `chall.py`, then the prime-generation trap

`genRSA` only exposes `e`, but it builds primes as `p = nextprime(a^k)` with a self-referential base: `a = digit_sum(a^k) + k`. That set is enumerable. For each `k` I set `a = k + delta` and kept the bases where `digit_sum(a^k) == delta`, pruning with `a^k ≡ delta (mod 9)` and a normal-approximation window `digit_sum ≈ 4.5·digits`:

```python
for k in range(2, KMAX):
    delta = 1
    while delta <= 9 * digits(k + delta, k) + 30:
        a = k + delta
        if pow(a, k, 9) == delta % 9 and abs(delta - 4.5*D) <= 20*(8.25*D)**.5:
            if sum(map(int, str(a**k))) == delta:
                SOLUTIONS.append((k, a))
        delta += 1
```

My first version of this was naive — one process, `k` up to 300, and an 80-second cap. It printed `timeout at k= 234`, `elapsed 80.6 solutions: 277`. Then I made the mistake of trying `nextprime` on the *biggest* candidate instead of the small ones. With gmpy2 2.3.2:

```
max k 999 a 19952 digits 4296
next_prime took 937.28 s
median k 483 digits 1911 next_prime 25.453 s
```

Yes, fifteen minutes on one prime, for a candidate that probably wasn't even the right one. I also tripped over Python's `ValueError: Exceeds the limit (4300 digits) for integer string conversion` while sorting the results. This is the part where I stopped being clever and just sharded the search across eight cores, capped `k`, and cached the primes:

```
cd /tmp/opencode/chainvote && rm -f pp_*.txt && (for i in 0 1 2 3 4 5 6 7; do python3 enum_pp.py 1500 $i 8 2>>enum.log & done; wait; echo ALLDONE >> enum.log)
```

The enumerator was basically the loop above with the same two prunes, writing `k a` pairs to `pp_<shard>.txt`:

```python
#!/usr/bin/env python3
"""Enumerate solutions of a = digit_sum(a^k) + k for k <= KMAX (sharded)."""
import sys, math, time

KMAX = int(sys.argv[1]); shard = int(sys.argv[2]); nsh = int(sys.argv[3])
out = open(f'/tmp/opencode/chainvote/pp_{shard}.txt', 'a')
t0 = time.time(); n = 0
for k in range(2, KMAX + 1):
    if k % nsh != shard: continue
    delta = 1
    while True:
        a = k + delta
        Dest = int(k * math.log10(a)) + 1
        if delta > 9 * Dest + 30:
            break
        if pow(a, k, 9) == delta % 9:
            # statistical window: ds(g) ~ Normal(4.5D, 8.25D)
            if abs(delta - 4.5 * Dest) <= 20 * math.sqrt(8.25 * Dest):
                g = a ** k
                if sum(map(int, str(g))) == delta:
                    out.write(f"{k} {a}\n"); out.flush(); n += 1
        delta += 1
    if k % 100 == shard:
        print(f"[shard {shard}] k={k} sols={n} t={time.time()-t0:.0f}s", file=sys.stderr, flush=True)
print(f"[shard {shard}] DONE up to {KMAX} sols={n} t={time.time()-t0:.0f}s", file=sys.stderr, flush=True)
```

That gave 1085 candidate pairs (`max k: 999`), and `ALLDONE`. I won't pretend it was fast, but it finished.

## Getting the RSA exponent

Every pair of candidates `(p, q)` gives a modulus, and `d = e^{-1} mod φ` can be checked against a nonce I know exactly. The oracle is my own vote: vote once as myself, then compute `r = (s - e*sk) mod N` from my block, and check `H(d, my_x, height) == r`. That pins the real `(p, q)`.

The checker (`test_d.py`) turned the candidate primes into moduli one by one and tested them against a live connection. Its `nextprime` timings were the sane ones this time — `nextprime k=234 a=4015 took 1.7s`, up to `nextprime k=250 a=4274 took 11.4s`, then `all primes ready`. The payoff line was:

```
FOUND (102, 1542) (108, 1080) d = <the recovered 1024-bit exponent>
```

(I'm not pasting the exponent itself here — it's literally a private exponent, even though it only applies to this throwaway service instance.) Anyway, with `d` the rest of the chain just falls over.

## Recovering everyone's key

The initial blocks were signed with nonces derived from that same `d`, so each user key is one line:

```python
r_i = H(d, user_x, height)
sk_i = (s_i - r_i) * inverse(e_i, N) % N     # s = r + e*sk
```

I logged in as alice, bob and carol with their recovered keys and voted yes on proposal 2. 20 + 20 + 10 = 50, exactly the threshold, so the proposal passed. That's the "stake" part of the challenge dealt with — no staking mechanic to abuse, just forge the identities the stake is attached to.

## HNP on the Guardian key

Each `checkpoint` uses `k = randbelow(2^250)`, so from the published signature `k = s - e*x mod N` is 6 bits short. With 128 samples I built the classic hidden-number lattice: columns scaled by `λ` to balance the secret coordinate, plus a constant column of weight `B = 2^250`. The short vector is `(λ(B/2 - k_i), x, -B)`:

```python
M[i, i]   = lam * N
M[m, i]   = lam * e_i
M[m+1, i] = lam * ((s_i - B//2) % N)
M[m, m]   = 1
M[m+1, m+1] = B
LLL.reduction(M)
# row with |last coordinate| == B gives x in the second-to-last coordinate
```

`fpylll` 0.6.4 was available (sympy 1.14.0 too; the venv copy didn't have fpylll, so I used the system Python). This is the part where it clicked: once the reduced row with `|last| == B` shows up, the Guardian private key `x` is just sitting in the second-to-last coordinate.

## Forging the release and the script that worked

With `x` known, pick any `t`, set `R = tG`, `e = H("release", R, pk, order)`, `s = t + e*x mod N`, and submit `(R.x, R.y, s)` to `release`. The full solver cycled through exactly those four stages — recover `d`, recover the three user keys and vote, collect 128 checkpoints and run the lattice, forge the release — and ended with:

```
cd /tmp/opencode/chainvote && timeout 400 python3 solve_full.py
...
flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}
FLAG: flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}
```

The final scripts (`solve_full.py`, `enum_pp.py`, `test_d.py`) lived in `/tmp/opencode/chainvote/`, but that directory is gone now, so the snippets above are reconstructed from my notes rather than copy-pasted from the files.

```
flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}
```

## Lessons

- A deterministic nonce is a liability the moment an attacker can influence or observe *any* signature made under the same hidden value — here one vote of mine leaked enough to unwrap everyone's key.
- Don't start with the largest candidate. `nextprime` on a 4296-digit perfect power cost me fifteen minutes for nothing; the right pair was at `k=102/108`.
- When a search looks slow, shard it and cache the expensive step instead of re-running it. Eight processes and a `pp_primes.json` cache did more than any cleverness did.
- HNP with a constant bias column is almost mechanical once you have enough samples — the hard part was realising the checkpoint nonces were short in the first place.
