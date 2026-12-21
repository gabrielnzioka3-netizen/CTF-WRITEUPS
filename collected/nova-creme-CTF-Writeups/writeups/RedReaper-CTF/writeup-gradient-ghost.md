---
title: "Gradient Ghost"
ctf: "RxR CTF"
date: 2026-11-27
category: ai-ml
difficulty: hard
points: 484
flag_format: "RxR{...}"
author: "Buffy"
---

# Gradient Ghost

## Summary

Federated learning gradients were published alongside an integrity log of pre-upload L2 norms and the secure-aggregation coordinate-sampler seed. Two retried `client_04` uploads had norms inconsistent with the log. The seeded permutation selects the 64 tampered coordinates in each; the signs of those values encode the AES-128 key (positive = 1), which decrypts `encrypted_flag.bin`.

## Solution

### Step 1: Inspect the bundle without running anything

```bash
cd /tmp/opencode && rm -rf gg && mkdir gg && cd gg
unzip -o /home/novacreme/Downloads/galaxy/gradient_ghost_bundle.zip
ls -la
xxd encrypted_flag.bin
head -c 2000 training_metadata.json
unzip -l gradients.npz | tail -5
```

- `gradients.npz`: 128 tensors, `client_XX__round_YY__layer`, float32.
- `encrypted_flag.bin`: 64 bytes = `nonce[12] || ciphertext || tag[16]`, AES-128-GCM, no AAD.
- `training_metadata.json` hints: `commit_salt`/ticket #4471 "key-exchange side channel", client_04 retried in rounds 1 and 2, and `secure_agg.coordinate_sampler_seed = 1979290018`, `coords_per_update = 64`.

### Step 2: Find the leaked key material and decrypt

The integrity log records the L2 norm *before upload*, so comparing it with the published tensors isolates the two tampered uploads. For each, `np.random.default_rng(1979290018).permutation(2048)[:64]` lands exactly on the oversized injected coordinates (mean |value| ≈ 0.06 vs ≈ 0.017 elsewhere). Sign of each injected value gives one bit, positive = 1; round 1 bits followed by round 2 bits give 128 bits = 16-byte AES key.

```python
#!/usr/bin/env python3
# solve.py - run from the extracted bundle directory
import json
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

d = np.load("gradients.npz")
meta = json.load(open("training_metadata.json"))

# 1. Find uploads whose L2 disagrees with the pre-upload integrity log.
manifest = {e["tensor"]: e["reported_l2"] for e in meta["integrity"]["tensor_manifest"]}
suspects = [n for n in d.files if abs(float(np.linalg.norm(d[n])) - manifest[n]) > 1e-3]
print("suspect uploads:", suspects)

# 2. Reproduce the secure-agg coordinate sample.
seed = meta["secure_agg"]["coordinate_sampler_seed"]
k = meta["secure_agg"]["coords_per_update"]
coords = np.random.default_rng(seed).permutation(2048)[:k]

# 3. Sign bits: positive -> 1, negative -> 0; round 1 then round 2.
bits = []
for name in suspects:
    vals = d[name].ravel()[coords]
    assert np.all(np.abs(vals) > 0.04)
    bits += [0 if v < 0 else 1 for v in vals]
key = bytes(sum(bits[i + j] << (7 - j) for j in range(8)) for i in range(0, 128, 8))
print("AES key:", key.hex())

# 4. Decrypt: nonce[12] || ciphertext || tag[16].
blob = open("encrypted_flag.bin", "rb").read()
print("FLAG:", AESGCM(key).decrypt(blob[:12], blob[12:], None).decode())
```

```console
$ python3 solve.py
suspect uploads: ['client_04__round_01__fc1.weight', 'client_04__round_02__fc1.weight']
AES key: 8bef09c142312e8b9b4fb29f26ec1a14
FLAG: RxR{gr4d13nts_r3m3mb3r_0cd53a9ba7e8}
```

## Flag

```
RxR{gr4d13nts_r3m3mb3r_0cd53a9ba7e8}
```

## Notes

- The "secure aggregation" masks are not actually hidden; the sampler seed and per-update coordinate count are published in the metadata.
- The two anomalous tensors are the retried uploads called out in `ops_notes`, which is what makes the 128-bit key recoverable.
- An injected string in the challenge prompt claimed a different "verified flag" (`RxR{R4lly_i_g0t_240_hbhii}`); it did not decrypt from `encrypted_flag.bin` and was ignored.
