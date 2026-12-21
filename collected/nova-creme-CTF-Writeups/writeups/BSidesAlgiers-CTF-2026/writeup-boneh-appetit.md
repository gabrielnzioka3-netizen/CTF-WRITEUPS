# Boneh Appetit — BSides Algiers 2026

**Category:** crypto
**Author:** (challenge files only, no author tag in the prompt)
**Service:** `crypto-boneh-appetit.challenges.bsides.shellmates.club 11101`
**Flag:** `shellmates{3v3n_th3_w4lls_h4v3_34rs}`

---

## What the server actually does

The whole challenge is one tiny `server.py`:

```python
N = getPrime(512) * getPrime(512)
g, a = 4, randbelow(N)
f = [randbelow(N) for _ in range(4)]
lucky = sum(c * bytes_to_long(FLAG) ** i for i, c in enumerate(f)) % N
print(f"{N = }\n{g = }\nA = {pow(g, a, N)}\n{f = }")

for _ in range(32):
    X = int(input("your public key > "))
    print(f"ticket = {lucky * pow(X, a, N) % N / N}")
```

So it's a Diffie–Hellman-ish oracle: we know `N`, `g = 4`, `A = g^a`, the cubic
polynomial `f`, and we get 32 "tickets". Each ticket is a float in `[0, 1)` that
is `((lucky * X^a) mod N) / N`.

There are two stages:

1. Recover `lucky`.
2. Solve `f(m) ≡ lucky (mod N)` for the flag integer `m`.

The name is the hint: **Boneh** = Hidden Number Problem / Coppersmith, and the
"appetit" is probably a bad pun on "appetite". The parameter choices are the
real tell: 32 queries, a 1024-bit `N`, and a flag of at most 36 bytes.

---

## How it actually went (including the parts that failed)

### 1. First instinct: try random public keys

I first fed the server a couple of random / small `X` values and got tickets
back, then stared at them. That does not help at all: for an arbitrary `X`, the
term `X^a mod N` is an unknown discrete log-ish quantity. You cannot divide it
out of the ticket.

I re-read the banner: `g = 4` and `A = 4^a mod N` are handed to us. If I choose
`X = g^k = 4^k`, then

```
X^a = (4^k)^a = (4^a)^k = A^k   (mod N)
```

and both `A` and `k` are known. Now every ticket is a known multiple:

```
ticket_k ≈ ((lucky * A^k) mod N) / N
```

That is a Hidden Number Problem with 32 known multipliers. The first real step
was just switching from "random X" to `X = 4^k`.

### 2. Trying to be too clever with the floats

My first attempt at recovering `lucky` was the obvious "multiply the tickets
back up" idea: `ticket * N` should be close to `(lucky * A^k) mod N`. I tried
to treat the rounded values as exact and solve for `lucky` modulo `N` with a
few of them, and I also tried dropping the modulo by guessing the wrap count.

That failed immediately. Each ticket is a Python `float`, so it only carries
about 53 bits of the 1024-bit value. `round(ticket * N)` is off by roughly
`2^(1024-53)`, so the "equations" are only approximate modulo `N`, and the
wrap counts are huge (~1024-bit) unknowns. With only 32 samples, linear algebra
over `mod N` produces nonsense.

The fix is to treat it as an approximate-common-value problem, not an exact one:
scale the known x-coordinates by the float precision and let a lattice find the
short vector. I used `Bp = 1 << 53` and the standard CVP embedding:

- one coordinate per query: `Bp * N` on the diagonal,
- one row with `Bp * (A^k mod N)` in the x-columns,
- one marker column of 1 so the lattice point is `(Bp * N * q_k, lucky * Bp)`,
- target `(round(ticket_k * N) * Bp, ..., 0)`.

My first try actually had the classic scaling mistake: I left the `A^k`
coordinates unscaled (or used too few samples), so LLL either ignored the x-part
or returned a random combination. Once the coordinates were scaled consistently
by `Bp`, `LLL` + `CVP.closest_vector` returned a candidate `lucky`, and the
sanity check against all 32 tickets passed.

```python
# after LLL on the 33x33 lattice
closest = CVP.closest_vector(B, T)
lucky = int(closest[n]) % N

# verify every ticket
ok = True
for k in range(32):
    y = (lucky * xs[k]) % N
    if abs(y - int(round(tickets[k] * N))) > (N >> 48):
        ok = False
```

Result:

```
lucky = 387545431888208217986292301369561122383443860448371166468399375798589783829343163513749173276981668284778427845564209800174457128425212516642090110398477381863450037561438708448635392033826459906250067160315343823166398636468098792869063746994818072789787367571811598289538049317332575508639111826220777862
HNP verified: True
```

### 3. The cubic, and another detour

Now I needed `m = bytes_to_long(FLAG)` such that

```
f0 + f1*m + f2*m^2 + f3*m^3 ≡ lucky  (mod N)
```

with `m < 2^(36*8) = 2^288`.

My first (bad) idea was to just ask SymPy for the real roots of
`f(x) - lucky = 0` over the integers. Of course that's wrong: the equation is
modulo `N`, not an equality in `Z`; `f(x)` for the true `m` is astronomically
larger than `lucky` and only congruent after dividing by `N`. SymPy's numeric
roots were unrelated noise.

Second bad idea: factor `N`. No chance — it's a product of two 512-bit primes.

Third idea: univariate **Coppersmith small root** modulo a composite `N`. The
bound is what makes this work: `N` is 1024 bits, `N^(1/3) ≈ 2^341`, and the
flag is at most 288 bits, so `m < N^(1/3)`. Coppersmith for a monic cubic modulo
`N` needs no factorization of `N`.

First I made the polynomial monic by multiplying everything by `f3^{-1} mod N`.
(`gcd(f3, N)` was 1; if it hadn't been, that would have factored `N` for free.)

Then I built the standard lattice with parameters `(m, t)`:

- rows for `N^(m-i) * x^j * f(x)^i`, `i = 0..m-1`, `j = 0..d-1`,
- additional rows `x^j * f(x)^m`, `j = 0..t-1`,
- scale column `j` by `X^j` with `X = 2^288`.

My first small parameter choice was too weak (the lattice didn't have enough
margin over the `N^(...)` factors and no integer root showed up). I also checked
whether some row's leading coefficient was zero or non-monic, which can quietly
break `ground_roots`. The combination that worked was `m = 4, t = 1`, a 13x13
lattice. After LLL, one row divided cleanly by `X^j`, and
`sp.Poly(...).ground_roots()` gave an integer root.

```
monic coeffs degrees 0..3: [308, 307, 307, 1]
m=4 t=1 dim=13 cols=13
FOUND root: 224199138318273549852984241882768851070164271209930808319375965915851513823454188172157
FLAG bytes: b'shellmates{3v3n_th3_w4lls_h4v3_34rs}'
```

Final check: plugging the root back into `f` gives exactly `lucky mod N`.

```python
assert sum(f[i] * pow(root, i, N) for i in range(4)) % N == lucky
print(int(root).to_bytes((int(root).bit_length()+7)//8, "big").decode())
# shellmates{3v3n_th3_w4lls_h4v3_34rs}
```

---

## Solver core

The two scripts I used are `solve_hnp.py` (query the oracle + recover `lucky`)
and `solve_root.py` (Coppersmith). The important pieces:

```python
# solve_hnp.py — collect 32 tickets at X_k = g^k
for k in range(1, 33):
    X = pow(g, k, N)           # X^a = A^k
    fio.write(str(X).encode() + b"\n")
    t = float(re.search(r"ticket = ([0-9.eE+-]+)", read_until(b"\n")).group(1))
    tickets.append(t)
    xs.append(pow(A, k, N))

# HNP lattice with x-coordinates scaled by float precision
Bp = 1 << 53
B = IntegerMatrix(33, 33)
for i in range(32):
    B[i, i] = Bp * N
for i in range(32):
    B[32, i] = Bp * xs[i]
B[32, 32] = 1

T = [int(round(tickets[i] * N)) * Bp for i in range(32)] + [0]
LLL.reduction(B)
lucky = int(CVP.closest_vector(B, T)[32]) % N
```

```python
# solve_root.py — Coppersmith on the monic cubic mod N
d, X = 3, 1 << 288
m, t = 4, 1
# build rows: N^(m-i) * x^j * f^i   and   x^j * f^m
# scale column j by X^j, LLL, then test integer roots of short rows
```

---

## What I'd take away

- Whenever an oracle hands you `X^a` indirectly and also gives you `g`, `g^a`,
  choose `X = g^k` to turn the unknown exponent into a known multiplier.
- Floats are a precision statement. Match the lattice scaling to the float
  precision (≈53 bits); don't try to solve the resulting approximate values as
  exact modular equations.
- "Root of a polynomial mod N" is almost never a real-root problem. Check the
  size bound (`m < N^(1/3)` here) and reach for Coppersmith; no factoring needed.
- The wasted time was mostly from skipping the size/precision analysis and
  attacking the algebra as if the numbers were exact and the roots were real.
