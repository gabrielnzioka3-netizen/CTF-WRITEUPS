---
title: "Silicon Wrapped"
ctf: "BSides Algiers 2026"
date: 2026-12-19
category: crypto
difficulty: hard
points: 500
flag_format: "..."
status: "work in progress - interface and trace semantics mapped, PUF key not recovered"
---

# Silicon Wrapped

## Summary

An FPGA-flavoured crypto challenge. A ring-oscillator PUF ("Listening Aura")
produces a 128-bit key `K`, stabilized with a Hamming(7,4) fuzzy extractor
(`HELPER_DATA`, 224 bits = 32 x 7). The session secret is sealed with
Ascon-AEAD128 under `K` with associated data `FLAG`, and the challenge asks you
to decrypt it and submit the secret. A live service exposes a `PROBE` command
that returns a 1 GHz sigrok trace, plus an `EQ` preset and a `PLAY` MAC oracle.

## Solution

### Step 1: read the handout

`README_PLAYER.txt` documents the service:

```
WRAPPED              Show session metadata, wrapped flag, and budgets
EQ <hex>             Set 16-bit audio/RO equalizer preset (default 0000)
PLAY <nonce_hex>     Run a single authentication check under active EQ
SHUFFLE <count>      Run up to 1000 fresh nonces under active EQ
PROBE                Capture a 1 GHz sigrok (.sr) trace
QUIT                 Disconnect
```

`ro_puf_demo.v` shows the intended extractor: 32 Hamming(7,4) codewords are
XORed with helper data and decoded to 128 key bits. In the demo the helper data
cancels out (`masked = (cw ^ HELPER) ^ HELPER ^ 1`), i.e. the demo is intentionally
meaningless ("It is all virtual, make no sense"). `top_soc.v` confirms the real
Ascon/DMR core is inside a locked partition only observable through `PROBE`.

### Step 2: validate the cipher

`test_vector.json` provides a known Ascon-AEAD128 vector. I ported the NIST
SP 800-232 reference implementation (from the `ascon-c` repository) to Python
and confirmed:

```
tag = f523e27ab4b751e63f2a0e84b72c9a6e   # matches expected_tag_hex
```

Decrypting the demo wrapped payload with the test-vector key yields:

```
flag{this_is_all_virtual_lol_stop_boys_dont_cry}
```

So the real task reduces to recovering `K`, after which the live
`WRAPPED_CT`/`WRAPPED_TAG` decrypts to the session secret.

### Step 3: inspect the probe trace

`sigrok-cli -i probe.sr -O csv` gives 31 channels at 1 GHz:

```
clk, fin_active, rnd_0..3, ro_acc_0..7, ro_droop, sbox_t1_clk_0..15
```

Observations from a 4800-sample capture:

- The 16 S-box clocks are the same clock with fixed per-S-box delays that form a
  permutation of `{10, 14, ..., 70}` samples. These delays do not change with
  `EQ`, and they are identical across sessions.
- `rnd_0..3` is a 4-bit counter (periods 800/1600/3200/6400 samples).
- With `EQ=0000`, `ro_acc` is constant (`0,1,0,0,1,0,1,0`) and `ro_droop=0`.
- `EQ` does not alter the S-box clocks, but it does alter the RO channels: with
  `EQ=ffff`, `ro_acc_0` toggles every 400 samples, `ro_acc_1` every 800, and so
  on - a ripple counter gated by specific EQ bits (`0x0400` and `0x1000` enable
  two 4-bit counter banks). `ro_droop` shows 2-sample glitch pulses whenever a
  counter increments.

So `PROBE` exposes the equalizer/RO delay network but not an obvious serial
dump of the 224-bit PUF response.

### Step 4: probe the MAC oracle

`PLAY <nonce_hex>` returns `VALID <nonce> <tag>` for a chosen 16-byte nonce.
Sweeping single-bit and random EQ presets produced no tag change for a fixed
nonce, so no fault oracle was found this way. The server validates inputs
(`nonce_hex must be 32 hex chars`, `invalid preset (0000..FFFF)`) and `SUBMIT`
allows 10 attempts.

### Step 5: what remains

The key must come from the RO-PUF measurement. The helper data is public, so
`K = HammingDecode(raw_response ^ HELPER_DATA)`; the missing piece is the raw
224-bit response. Candidate simple raws (all-zero, all-one, repeated
`ro_acc` pattern, both bit orders) were tried and all failed the Ascon tag
check. Recovering the raw response likely needs a longer or differently
triggered capture (the RO measurement may only run during `PLAY`, while
`PROBE` captures the finalization stage).

## Flag

Not recovered.
