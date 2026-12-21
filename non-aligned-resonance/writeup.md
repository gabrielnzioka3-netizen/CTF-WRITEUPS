---
title: "Non-Aligned Resonance"
ctf: "BSides Algiers 2026"
date: 2026-12-19
category: crypto
difficulty: hard
points: 500
flag_format: "unknown for this challenge (other BSides Algiers challenges use shellmates{...})"
---

# Non-Aligned Resonance

## Summary

`chall.py` (746 lines) is a library of primitives and `telemetry.json` (2.3 MB) is
one captured instance.  The intended chain is roughly:

1. an LWE instance `b = A*s + e (mod q)` with `q = 4194319`, `n = 22`,
   `m = 12650`, `d = 4`, `A` expanded from a 16-byte seed and `b` DNA-encoded;
2. an approximate-common-divisor (ACD) puzzle hidden in `pe_coeffs`, a monic
   degree-4 polynomial over `F_q` whose roots turn out to be `small * prime`;
3. a stage-1B blob sealed under keys derived from the LWE secret and the ACD
   factors (`lwe_stage1b_key`, `acd_stage1b_key`, `stream_xor_crypt`);
4. a custom SKINNY-like 64-bit block cipher ("uKNIT-BC") used in a 6-round
   non-aligned middle window `W(5,6)` with dynamic GF(2) input/output whitening
   matrices derived from the stage-1 context;
5. P-256 sparse ElGamal-style encryption of `(pt_wire, ct64)` pairs, with the
   mask/tag derived by a 4096-round SHA-256 KDF indexed by a searched `delta`;
6. a final 7,400,000-round uKNIT KDF and CTR-mode encryption of the flag.

I verified the DNA decoding, the polynomial factorisation, the uKNIT/whitening
inverses and the ECC decryption formulas, and I implemented the full LWE
closest-vector attack.  The shipped LWE instance, however, does **not** have a
small-error solution for `A = derive_lwe_row(seed, i)`: the closest-vector
distance matches the Gaussian heuristic of the q-ary lattice at every dimension
tested (10 to 38 extra coordinates).  No alternative interpretation of the
seed/index/ordering or dot product that I tested repaired this, and no ACD
lattice probe recovered `p1, p2`.  Without either stage-1 secret the sealed
payloads cannot be opened, so the flag was not recovered.

## Solution

### Step 1: Reading the telemetry

`telemetry.json` contains

```json
{
  "stage1": {"q": 4194319, "n": 22, "d": 4, "m": 12650,
             "seed_hex": "7f281a472a390d6594554777470a7b4b",
             "pe_coeffs": [3183844, 2724022, 1891216, 2488703, 1],
             "dna_b_stream": "<151800 bases>",
             "sealed_stage1b_hex": "<442308 hex chars = 221154 bytes>"},
  "curve": "P-256",
  "public_key": ["0x2fec...", "0x5cb9..."],
  "ecc_stream": [{"c1": ["0x...", "0x..."], "c2": ["0x...", "0x..."]}, ... 4566 entries],
  "sealed_flag": {"iv": "0x6df89d9185861556", "ciphertext_hex": "1f94...ab"}
}
```

Facts checked directly: `q = 2^22 + 15 = 0x40000F` is prime, the P-256 public
key is on the curve, every `ecc_stream` `c1`/`c2` is on the curve and all 4566
`c1` values are distinct (no ephemeral-key reuse), and `sealed_stage1b_hex`
decodes to 221154 bytes = 2 + 6911*32, with all 256 byte values present and
only incidental short printable runs (no structured ASCII text), i.e. it
behaves like ciphertext, not like packed DNA text.

### Step 2: DNA-decoding the LWE target vector

`encode_lwe_b_dna` encodes each of the `m = 12650` targets as 12 DNA bases
(rule 7), XORs it base-wise with a per-index SHA-256 mask (rule 8), and rotates
the block left by `idx % 12`.  The exact inverse is

```python
for idx in range(m):
    chunk  = dna_b_stream[12*idx:12*(idx+1)]
    chunk  = chunk[-idx%12:] + chunk[:-idx%12] if idx % 12 else chunk   # undo rotation
    mask24 = int.from_bytes(sha256(b"LWE-B:" + seed + idx.to_bytes(4,"big")).digest()[:3], "big")
    dna_val = dna_combine(chunk, dna_encode_bits(mask24, 12, 8), "xor")
    b[idx]  = dna_decode_bits(dna_val, 7)
```

This yields 12650 values in `[0, q)` and re-encoding the first blocks with
`chall.encode_lwe_b_dna` reproduces the telemetry stream exactly, so the
decoding is verified.  The matrix rows are `A[i] = derive_lwe_row(seed, i)`
(SHA-256 expansion, 22 entries mod q).

### Step 3: The ACD polynomial `pe_coeffs`

`f(x) = x^4 + 2488703 x^3 + 1891216 x^2 + 2724022 x + 3183844`.

* Over `Z`, `sympy.factor_list` says `f` is irreducible (a full search of
  quadratic/integer factorisations finds nothing).
* Over `F_q` (q = 4194319, the LWE modulus!) it splits completely:

  ```
  f(x) = (x + 1228749)(x - 1714150)(x - 762441)(x - 457774)  (mod q)
  roots: 457774, 762441, 1714150, 2965570
  ```
* Each root factors as `small * prime`:

  | root | factorisation | small cofactor | prime |
  |---|---|---|---|
  | 457774 | 2 * 228887 | 2 | 228887 |
  | 762441 | 3 * 254147 | 3 | 254147 |
  | 1714150 | 2 * 5^2 * 34283 | 50 | 34283 |
  | 2965570 | 2 * 5 * 296557 | 10 | 296557 |

  (`sympy.isprime` is True for all four large factors.)

So the polynomial hides four primes, and `p1, p2` must be two of them
(`acd_stage1b_key` sorts and formats them as `ACD-STAGE1B:{lo}:{hi}`).  The
telemetry does not say which two.  I tried the natural ACD readings:

* treating the roots, the coefficients, or the DNA stream as ACD samples
  `x_i = N*q_i + r_i` and searching for a common approximate divisor `N`
  (divisor enumeration from `x_0 - r`, `|r|` up to 100000, ranked by
  `max residue / N`; and a full scan of every modulus `N <= 200000` against the
  stream) - nothing: the residue spread is always that of a uniform value, so
  the ACD samples are not among the published numbers;
* assuming the four primes themselves are `p1, p2` plus two decoys and trying
  all pairs (and mixed root/factor pairs) in the ACD key against
  `sealed_stage1b` - every decryption looks random, but the stage-1B blob is
  sealed with more than the ACD key, so this is not conclusive.

The roots being `small * prime` is a real, reproducible structure of
`pe_coeffs`, but it does not determine `(p1, p2)`.

### Step 4: The LWE instance under the standard lattice model

For `b = A*s + e (mod q)` the natural attack is CVP in the q-ary lattice
`L = A*Z^n + q*Z^m`: with `A0` the first `n` rows and `A1` the next `K` rows,

```
L_K = { (x, y) in Z^{n+K} : x == A1*A0^{-1}*y (mod q) }
basis: (q e_i, 0)  for i < K   and   ((A1*A0^{-1})_i, e_i) for i < n
```

and the distance from `b` to `L_K` is a lower bound for `||e||` on those
coordinates.  I ran LLL+BKZ(20)+exact CVP (`fpylll` 0.6.4 in a scratch venv):

| K (extra coords) | CVP distance | Gaussian heuristic |
|---|---|---|
| 10 | 144 | 160.7 |
| 14 | 576 | 546.3 |
| 18 | 1588 | 1462.1 |
| 22 | 3578 | 3287.2 |
| 26 | 6837 | 6481 |
| 30 | 12152 | 11549 |
| 34 | 19893 | 19000 |
| 38 | 30491 | 29322 |

The distance tracks the Gaussian heuristic instead of staying constant at
`||e||`: `b` is a generic target of the lattice, i.e. there is **no** `s` for
which `b - A*s` is small.  Calibration on a synthetic instance built from the
same `A` with `|e| <= 2` returned distance 8, so the attack machinery itself
works; the shipped instance simply has no small error.

A dual-lattice estimate agrees: short vectors `lambda` of
`{lambda : A^T lambda == 0 (mod q)}` give `lambda·b = lambda·e`; the observed
values `|lambda·b|/||lambda||` are spread over thousands and are consistent
with a *uniform* error, not with a small one.  I also ran a primal
small-secret attack (`[[qI,0],[A^T,K I]]` with embedding, K from 2^0 to 2^18,
BKZ up to block size 30, dimensions up to 273) on the hypothesis `d = 4` means
a 4-bit secret: no basis vector produced a short error together with a small
secret.

### Step 5: Alternative LWE interpretations tested (all negative)

Each variant was substituted for `A` or `b` and checked with the same CVP
distance test (a true small-error instance would drop to a small constant):

* seed variants: ASCII hex, reversed seed, `sha256(seed)`, seeds derived from
  `pe_coeffs`/roots/factors;
* index variants: `idx ± 1`, little-endian index, reversed SHA blocks,
  little-endian words, rolling/re-hashed seeds, Python `random.Random(seed)`
  matrix;
* ordering variants: row shifts, full reversal, reshape/column-major
  permutations for every factorisation of `m`, stride permutations,
  even/odd and mod-4 interleavings, contiguous quarters, PRNG shuffles;
* modulus variants: 2^22, 2^23, 2^24, q ± 1, 2^23 ± 1;
* value variants: 2-bit permutations of `b`, `b ± mask`, `b XOR mask`, scalings
  `c*b` for c = 1..120, q/2 and q/4 offsets, bit reversal;
* algebraic variants: GF(2^22) inner product with x^22+x^3+x^2+x+1, x^22+1,
  x^22+x+1; carry-less multiplication; exact GF(2) linear systems; quadratic
  model in `A_i` (inconsistent).

### Step 6: uKNIT-BC window and whitening inverses

All inverses were implemented and verified against the handout:

* the nibble S-box layer: `D_PERM^{-1}`, `S_MANTIS_INV`, `B_PERM^{-1}`;
* each 64x64 GF(2) linear layer (Gaussian elimination);
* the 12-round `uknit_encrypt` and the 6-round window
  `uknit_encrypt_w56` (rounds 5..10 plus `rk[11]`);
* the dynamic whitening matrices `build_dynamic_l_in/out(ctx)`.

`uknit_decrypt`, `uknit_w56_decrypt` and the whitening inverses all round-trip
on random inputs.  Therefore, once `master_key128` and the stage-1 context are
known, `open_uknit_block(pt_wire, ct64, master_key128, ctx)` recovers each
`pt_wire` (and asserts the consistency `uknit_w56_decrypt(l_out^{-1}(ct64)) ==
l_in(pt_wire)`).

### Step 7: ECC sparse ElGamal and the final flag layer

For a block `(c1, c2)`, `c1 = rG`, `shared = r*pub = priv_d*c1`, and
`c2 = P_on + shared` with `P_on.x = rand64 || enc128 || tag32` chosen on the
curve by scanning `delta`.  Hence

```python
shared = point_mul(priv_d, c1)
x_try  = point_sub(c2, shared)[0]
tag32  = x_try & 0xffffffff
enc128 = (x_try >> 32) & (2**128 - 1)
for delta in range(65536):
    mask128, tag = ecc_kdf_delta(stage1_ctx, shared[0], delta)
    if tag == tag32:
        plain128 = enc128 ^ mask128
        pt_wire, ct64 = plain128 >> 64, plain128 & (2**64 - 1)
```

This is implemented in `solve.py` (`ecc_sparse_decrypt`).  It needs `priv_d`
and `stage1_ctx`.  I checked that `priv_d` is not a small scalar: a BSGS with
`B = 2^20` (covering `priv_d < 2^40`) found nothing, and it is not one of the
pe-derived values (roots, primes, coefficients, products, sums, hashes) when
tested as `priv_d*G == public_key`.  `stage1_ctx` is
`sha256(f"{s_str}:{lo}:{hi}:{priv_d}:{rule_0}:{rule_step}:{rot_step}:{dna_op}")`,
so it needs the same two stage-1 secrets plus the DNA options that are sealed
inside stage-1B.

The final layer is implemented too: `derive_final_key(master_key128,
stage1_ctx)` (7.4M uKNIT encryptions) followed by
`uknit_ctr_crypt(sealed_flag, key, iv)`.

### Step 8: Where the chain stops

Every primitive after stage 1 is understood and invertible, but the two
stage-1 secrets (`s` and `(p1, p2)`) could not be recovered from the published
telemetry:

* the LWE target is not close to the lattice of `derive_lwe_row` rows under any
  seed/order/modulus/dot-product interpretation tested, so `s` is not
  recoverable by the standard (or a lightly modified) primal attack;
* `pe_coeffs` reveals four primes but not which two are `p1, p2`, and no ACD
  structure is present in the published numbers;
* `sealed_stage1b` (221154 bytes of ciphertext) is the only place the missing
  parameters can live, and it needs exactly those parameters to be opened.

`solve.py` in this directory runs the verified parts (DNA decode, polynomial
analysis, synthetic LWE calibration, real LWE distance measurement, uKNIT and
whitening round-trip checks) and prints the status.

## Flag

```
Not recovered.

The flag is the 46-byte uknit-CTR ciphertext
1f9496dba09a2a60b42a5fa0957e93b39cd6f55a4007946f550e9baa9862f3b9f8ad60107c61b7226ee5c6cabdab
(iv 0x6df89d9185861556) under derive_final_key(master_key128, stage1_ctx).
Neither master_key128 nor stage1_ctx could be recovered: the LWE instance
does not have a small-error solution for the published matrix expansion, and
the ACD polynomial only reveals four candidate primes without identifying
(p1, p2).  No flag is claimed.
```
