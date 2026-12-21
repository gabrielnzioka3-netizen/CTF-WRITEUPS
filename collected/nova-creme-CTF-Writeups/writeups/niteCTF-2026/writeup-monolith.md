# Monolith — niteCTF 2026

Cryptography / Reverse Engineering, 59 points, flag format `nite{123456789abcdef0123456789abcdef0}` — the flag is the 128-bit seed used to generate `chal.wrld`, wrapped in `nite{...}`. No flag recovered; this is a reconnaissance and partial-reverse handoff, not a solve.

The description, from cached challenge JSON in `/tmp/opencode/ff/ch16.json`:

> I unboxed a weird yellow sphere with a smiley face in my world and it transported me here. Now it won't let me leave until I give it the world seed.
> The flag is the world seed hex enclosed in `nite{...}`. Example flag: `nite{123456789abcdef0123456789abcdef0}`

The handout only has `chal.wrld`, `worldgen`, and `viewer`. (`z.wrld`, `*.raw` in the attachment dir were produced by my own earlier exploration.)

## What I thought at first

I assumed there'd be a seed string sitting in the save file somewhere, so my first move was to just look at the bytes. `*.wrld` is a uint32 LE uncompressed length followed by a zlib stream of that many bytes. `z.wrld` turned out to be byte-identical to a fresh `./worldgen 00000000000000000000000000000000 z.wrld`. Uncompressed `*.raw`: the first `0x40000` bytes are a 512x512 ASCII heightmap (`/ . - , + ( * ) 0` etc.), followed by more serialized maps/entities. No seed string, no `nite{`, no extra trailing data in the zlib stream. So the seed isn't stored — it has to be recovered from the world itself.

## Reversing worldgen

`worldgen` is a stripped, non-PIE ELF. The relevant pieces:

- `0x400a50`: field generator `(struct*, seed_lo, seed_hi, salt, width)`.
  - `0x400aa1`: calls `0x402530(seed_lo, seed_hi, salt, 2)` -> 128-bit RNG state stored on stack.
  - For each cell calls `0x402720(state*, salt, index)`, then stores `out >> 48` as a 16-bit height.
- Salt is hardcoded: `0x8e3a71c50b4d92f1`.
- `0x4025a0`: invertible 128-bit LCG state advance (`state = state * M + C mod 2^128`, increment halves `0x5851f42d4c957f2d`, `0x14057b7ef767814f`).
- `0x402720`: advances state, then computes output = SipHash-like function `0x402280(state_lo, state_hi, salt, index, rounds=4)`. Constants are SipHash-2-4 (`somep...`, `dora...`, `leyga...`, `tedbytes...`), rotations 13/16/21/17; this variant uses `rounds=4` for both compression and finalization. Output top 16 bits are the field cell.
- `0x402530` derives initial state from the 128-bit seed via the same hash with `rounds=8`, key = seed halves, message word = salt. Observed initial states:

  - seed 0  -> `4c0bb5da8dfde81b694a61ee5be5be79`
  - seed 1  -> `9f287f09ae77b5a0dfccf3d48a824418`
  - seed 2  -> `648f4e4fae99e0d213ffc001e861319c`
  - seed 3  -> `de953154e018e6c87a1d2240e0ab824e`
  - seed `0x1000000000000000` -> `ec2565fb83e318f635bc3ed775a1f6fc`
  - seed `0x0123456789fedcba9876543210...` -> `ffb9d32a49cc519a8e74cde4bff84766`

The mapping looks cryptographic — no simple linear/XOR relation — so direct inversion of the seed from the state looked infeasible to me. I verified the generator logic though: for seed 1 the first four RNG outputs `ec7f5faeedb1a8a2`, `4234e5ec567bfcf1`, `9105395cb36f06de`, `d6d69b37062bd94b` match little-endian uint16 words in `/tmp/opencode/ff/f0.bin` (`7fec 3442 0591 d6d6 ...`) when taking the top 16 bits.

## The bit that didn't pay off

I was fairly sure a low-entropy seed would be enough, so I brute-forced roughly 1200 candidates: small integers 0..999, words like `nite`, `monolith`, `goosbo`, `deadbeef`, ASCII-hex encodings, and all pairs of 64-bit constants embedded in `worldgen`. I regenerated worlds and compared bytes with `chal.wrld` — no match. That was a few slow runs: a full `worldgen` run is about 0.38s, so brute-forcing anything substantial this way is a non-starter.

Other dead ends:

- Rendering/viewer screenshots (`/tmp/opencode/ff/view0.png`), ASCII rendering, and diffing against the zero-seed world: no visible text or flag.
- Searched all files for `nite{`, hex seed strings, seed bytes: none.
- Looked for public writeups (ctfpal, web search): none indexed for Monolith.

## Where I'd go next

1. Recover the RNG state from the world: invert the heightmap char mapping (`0x402b60`) to get 16-bit heights, then attack the SipHash-4 output -> state (only top 16 bits leak per cell, but there are many cells).
2. Once a state is known, invert LCG `0x4025a0` back to the initial state, then attack the seed-derivation hash `0x402530` (this is the hard part).
3. Alternatively build a fast in-process harness calling `0x400a50` directly (via gdb `call` or a patched binary) and brute-force a much larger seed space against the first field; ~0.38s per full `worldgen` run is too slow.

## What I took from it

- Check for a stored secret before reversing the PRNG; here it genuinely wasn't in the file.
- A cryptographic seed-derivation hash is a wall — getting the RNG state would only be half the problem.
- Don't brute-force through a full binary invocation when an in-process harness would be orders of magnitude faster.

The scripts from this attempt (`brute_words.py` for the ~1200 seeds, `st.gdb` to dump state at `0x40272c`, `rng.gdb` for state/output pairs and `g5.gdb` for fields) lived in `/tmp/opencode/ff/` and are gone now — the commands and results above are from the notes I kept at the time.
