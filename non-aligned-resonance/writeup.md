---
title: "Non-Aligned Resonance"
ctf: "BSides Algiers 2026"
date: 2026-12-19
category: crypto
difficulty: hard
points: 500
flag_format: "..."
status: "work in progress - full primitive stack decomposed, flag not recovered"
---

# Non-Aligned Resonance

## Summary

A layered crypto challenge built from a hand-rolled cipher suite. The handout
is a 746-line `chall.py` plus a 2.3 MB `telemetry.json`. Several independent
primitives are chained: an LWE instance, an approximate-common-divisor (ACD)
puzzle, a custom SKINNY-like block cipher ("uKNIT-BC"), P-256 ElGamal-style
encryption, and DNA-alphabet encodings used as a second layer over the binary
data. Each stage derives the key for the next from the previous stage's
context.

## Solution

### Step 1: the telemetry layout

```json
{
  "stage1": { "q": 4194319, "n": 22, "d": 4, "m": 12650, "seed_hex": "...",
              "pe_coeffs": [3183844, 2724022, 1891216, 2488703, 1],
              "dna_b_stream": "...", "sealed_stage1b_hex": "..." },
  "curve": "P-256",
  "public_key": ["...", "..."],
  "ecc_stream": [ { "c1": ["...", "..."], "c2": ["...", "..."] }, ... 4566 entries ],
  "sealed_flag": { "iv": "...", "ciphertext_hex": "..." }
}
```

### Step 2: recover the LWE right-hand side

The LWE targets are not stored as integers: each of the 12650 `b` values is
encoded as 12 DNA bases under rule 7, XORed base-wise with a per-index SHA-256
mask (rule 8), and rotated. The inverse is implemented directly with the
handout's own helpers:

```python
for idx in range(m):
    chunk  = dna_b_stream[12*idx:12*(idx+1)]
    derot  = dna_rotate(chunk, -(idx % 12))
    mask24 = int.from_bytes(sha256(b"LWE-B:" + seed + idx.to_bytes(4,"big")).digest()[:3], "big")
    b = dna_decode_bits(dna_combine(derot, dna_encode_bits(mask24, 12, 8), "xor"), 7)
```

This recovers 12650 values in `[0, q)`, verified. The matrix rows come from
`derive_lwe_row(seed, idx)` (SHA-256 expansion, 22 entries mod q).

### Step 3: solve LWE

We know `b = A*s + e (mod q)` with `n=22`, `m=12650`, `q=2^22-129`, and `d=4`.
The meaning of `d` is not documented, so I tested the two natural readings:

- **`d` = number of non-zero error entries.** RANSAC over random 22-row
  subsystems (200 trials) never produced a solution with fewer than 8 non-zero
  residuals, although with 4 sparse errors a clean subsystem has probability
  ~0.993 per trial. Rule out.
- **`d` = error bound, `|e| <= 4`.** I built the CVP lattice
  `L = A*Z^n + q*Z^m` and ran LLL + Babai (and a Kannan embedding) on
  `m = 26..40` rows with sympy. Synthetic instances with a known `|e| <= 4`
  were not recovered either, so the current reduction is too weak (LLL only,
  no BKZ) rather than the hypothesis being disproven - the lattice is dense
  because the secret `s` is not small.

A stronger reduction (BKZ via fpylll) is the next step; the secret `s` is the
first piece of the stage-1 context.

### Step 4: the ACD puzzle

`pe_coeffs` is a monic degree-4 polynomial. It hides two primes `p1, p2`
(`acd_stage1b_key(p1, p2) = sha256("ACD-STAGE1B:{lo}:{hi}")`). The ACD samples
are the coefficients themselves, i.e. values close to multiples of the hidden
prime(s), so the primes should fall out of a continued-fraction / lattice
reduction over pairs of coefficients, followed by factorization.

### Step 5: Stage-1B

`sealed_stage1b_hex` (221154 bytes) is a stream of authenticated frames:

- Payloads are encrypted with `stream_xor_crypt` (SHA-256 CTR), keyed either by
  `lwe_stage1b_key(s)` or by `acd_stage1b_key(p1, p2)`.
- Frame authenticity uses DNA-encoded ECDSA signatures, with per-frame rules
  (`rule_0 + rule_step*frame`), rotations (`rot_step*frame`) and a DNA operator,
  and the message hash is `frame_digest(frame_id, s0, s1) mod N`.

Once both stage-1 keys are available the frames can be decrypted and the
signatures verified; the payload carries the remaining parameters
(`priv_d`, DNA options, `master_key128`).

### Step 6: uKNIT-BC and the ECC stream

`derive_stage1_context(...)` hashes the LWE secret, sorted primes, `priv_d` and
the DNA options into a 32-byte context. From that context two invertible 64x64
GF(2) whitening matrices are derived (`build_dynamic_l_in/out`) around a
6-round non-aligned middle window of the 12-round uKNIT-BC cipher.

Each `ecc_stream` entry is a P-256 ElGamal-style pair: `c1 = r*G`,
`shared = r*pub_q`, and `c2 = P_on + shared`, where
`P_on.x = rand64 || enc128 || tag32` is chosen on the curve by searching a
`delta` offset in `[0, 512)`. The mask and tag are
`ecc_kdf_delta(stage1_ctx, shared_x, delta)` (4096 SHA-256 rounds). The receiver
recomputes `shared = priv_d * c1`, walks `delta`, checks the 32-bit tag and the
curve equation, and thereby recovers `pt64`/`ct64` pairs of the uKNIT window.

### Step 7: final key and flag

`derive_final_key` stretches `master_key128` and the stage-1 context through
7,400,000 full 12-round uKNIT encryptions, then `sealed_flag` is decrypted
with `uknit_ctr_crypt` using the resulting 128-bit key and the stored IV.

## Flag

Not recovered. Steps 2 (LWE RHS decoding) is verified; LWE solving, the ACD
factors, Stage-1B decryption and the ECC stream recovery remain open.
