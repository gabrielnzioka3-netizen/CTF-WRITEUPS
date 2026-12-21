# The Rains of Castamere — BSides Algiers 2026

**Category:** crypto
**Flag format:** `shellmates{printable_string_here}`
**Flag:** `shellmates{n0th1ng_n3w_und3r_th3_sun}`

---

## How it actually went (including the dumb parts)

### 1. The confusing start

The prompt gave me an `nc` target *and* a `dist.zip`. I assumed they belonged together,
so the very first thing I did was connect to the service. It printed this:

```
1. Get parameters
2. Get hint
3. Exit
```

and option 1 gave me a Mersenne prime `mod = 2^127 - 1`, a 4x4 upper-triangular
matrix `M`, and a hex `ciphertext`; option 2 gave a vector `a` and a `hint`.
That is clearly a *different* challenge (some lattice / hidden-number thing),
with nothing to do with continued fractions. I reconnected three times to check
whether the values were stable, and they changed every time. Dead end — the
`nc` host and the zip are two different problems. I parked the service and
focused on `dist.zip`, which is self-contained.

(Note to self: come back to that service later, it may be another challenge
entirely. Not needed for this flag.)

### 2. Reading the source

`dist.zip` contained `chall.py` and `output.txt`. The source is tiny:

```python
p, P, q, Q = 1, 0, 0, 1
for b in FLAG:
    p, P, q, Q = b * p + P, p, b * q + Q, q

k = 2**19 + randbelow(2**19)
print(f"k*x = ({k * (p - Q)} + sqrt({k * k * ((p - Q) ** 2 + 4 * P * q)})) / {2 * q}")
```

That loop is the standard continued-fraction convergent recurrence. After
eating the flag bytes, `p/q` and `P/Q` are consecutive convergents, so
`p*Q - P*q = +/-1`.

The printed expression initially looked scarier than it is. Because
`sqrt(k^2 * Z) = k*sqrt(Z)`, the whole thing is just:

```
k*x = k * [ (p-Q) + sqrt((p-Q)^2 + 4*P*q) ] / (2q)
```

so `x = [ (p-Q) + sqrt((p-Q)^2 + 4*P*q) ] / (2q)`. Squaring gives
`q*x^2 - (p-Q)*x - P = 0`, which is exactly the equation you get if `x` is the
quadratic irrational whose continued fraction is the flag bytes **repeated
forever** (`[b0; b1, ..., bn-1, b0, b1, ...]`). That was the key observation:
expand `x` as a continued fraction and the digits *are* the flag bytes.

### 3. The one real problem: k is unknown

`k` is a random 20-bit number in `[2^19, 2^20)`, and it is multiplied into every
number in the output. So from the three parsed integers

```
A = k*(p-Q)
B = k^2*((p-Q)^2 + 4*P*q)
C = 2q
```

I had to recover `k`. Only 524288 possibilities, so brute force is fine. The
filters I used:

- `A % k == 0`
- `B % k^2 == 0`
- `q = C/2`, and `P = (B/k^2 - (A/k)^2) / (4q)` must be a positive integer

Exactly one `k` survived: `566390`. From there

```
t = A/k = p-Q
D = B/k^2
x = (t + sqrt(D)) / (2q)
```

### 4. Trial, error, and the final decode

I expanded `x` with `Decimal` at 400 digits of precision. The continued
fraction came out as:

```
[115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, 110, 48, 116, 104, 49, ...]
```

i.e. `s h e l l m a t e s { n 0 t h 1 n g ...` — obviously the flag, and it
starts repeating right after `}`.

My first attempt at decoding did `bytes(digs)` over all 200 digits and blew up
with `ValueError: bytes must be in range(0, 256)`. That's not a crypto failure —
it's just that after enough terms the finite precision degrades and the later
CF digits become garbage (and exceed 255). Fix: stop collecting digits at the
first `}`. The final flag:

```
shellmates{n0th1ng_n3w_und3r_th3_sun}
```

---

## Full solver script

Saved as `solve.py` next to this writeup. Run from this challenge folder:

```bash
python3 solve.py
```

```python
#!/usr/bin/env python3
"""Recover the FLAG from the continued-fraction quadratic irrational output.

chall.py recurrence builds convergents p/q, P/Q from the FLAG bytes.
The printed value is:

    k*x = (k*(p-Q) + sqrt(k^2*((p-Q)^2 + 4*P*q))) / (2*q)

with k in [2**19, 2**20).  x is the quadratic irrational whose continued
fraction is the FLAG bytes repeated periodically, so once k is found we
just expand x as a continued fraction.
"""
import re
from decimal import Decimal, getcontext

txt = open("dist_extracted/output.txt").read()
m = re.search(r"\((\d+) \+ sqrt\((\d+)\)\) / (\d+)", txt)
A, B, C = map(int, m.groups())
print("A =", A)
print("B =", B)
print("C =", C)
assert C % 2 == 0
q = C // 2
print("q =", q)

cands = []
for k in range(2**19, 2**20):
    if A % k:
        continue
    kk = k * k
    if B % kk:
        continue
    t = A // k          # t = p - Q
    D = B // kk         # D = t^2 + 4*P*q
    # need P = (D - t^2)/(4q) integer
    num = D - t * t
    if num <= 0 or num % (4 * q):
        continue
    P = num // (4 * q)
    cands.append((k, t, D, P))

print("candidates:", [(k, t, P) for k, t, D, P in cands])

getcontext().prec = 400

for k, t, D, P in cands:
    # x = (t + sqrt(D)) / (2q)
    sqrtD = Decimal(D).sqrt()
    x = (Decimal(t) + sqrtD) / Decimal(2 * q)
    print("\nk =", k, "t =", t, "P =", P)
    print("x ~", str(x)[:80])
    # continued fraction expansion
    y = x
    digs = []
    for _ in range(200):
        a = int(y)
        digs.append(a)
        y = y - a
        if y == 0:
            break
        y = 1 / y
    print("CF digits:", digs[:60])
    # Stop at the first closing brace: the CF repeats the flag forever, and
    # after enough precision is lost later digits blow past 255.
    out = bytearray()
    for d in digs:
        out.append(d)
        if d == ord('}'):
            break
    try:
        flag = out.decode("ascii")
        print("FLAG:", flag)
    except Exception as e:
        print("decode failed:", e, out)
```

### Output (real run)

```
candidates: [(566390, 40596241177450541498904025938971257374896581797018921161616771259359298351, 324768902428648600951309948932530286414294700163299371456410587191867411)]
k = 566390
x ~ 115.0096144693842225763280912855564820879010978760996354515226836391902068130032
CF digits: [115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, 110, 48, 116, 104, 49, 110, 103, ...]
FLAG: shellmates{n0th1ng_n3w_und3r_th3_sun}
```

---

## What I learned

- The convergent recurrence `p,q = b*p+P, b*q+Q` is the fingerprint of a
  continued fraction; seeing it should immediately make me think of quadratic
  irrationals.
- `sqrt(k^2*Z)` is trivially `k*sqrt(Z)` — I initially overcomplicated this.
- When a random multiplier is only ~20 bits, just brute-force it with
  divisibility filters instead of trying to be clever.
- Decimal precision is finite: a periodic CF eventually turns into garbage
  digits, so stop at the closing brace.
