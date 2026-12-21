---
title: "SnipSnip"
ctf: "L3m0nCTF"
date: 2026-11-29
category: forensics
difficulty: medium
points: 500
flag_format: "L3m0n{...}"
author: "novacreme"
---

# SnipSnip

## Summary

A PNG screenshot (`snip_original.png`) that was cropped twice with an editor overwriting data in place instead of truncating the file (aCropalypse-style). After the valid image end (first `IEND` at offset `135789`) there are leftover deflate remnants of the pre-crop images. The remnants are decoded and the surviving shards are stitched into the final flag.

## Solution

### Step 1: Locate the valid image end and leftovers

```bash
python3 -c "import re; d=open('snip_original.png','rb').read(); print([m.start() for m in re.finditer(b'IEND', d)])"
# [135789, 861870, 2074572]
```

The first `IEND` at `135789` closes the valid PNG; the two later occurrences are leftover bytes from earlier revisions of the screenshot.

### Step 2: Extract the leftover deflate streams

The chunks after the first `IEND` belong to superseded revisions of the image. The chunk boundaries of the two leftovers are recovered, and each leftover is reinterpreted as a deflate stream whose bit offset is aligned to the stream start.

### Step 3: Rebuild the PNG rows and read the shards

Decoding the two leftover streams yields the pre-crop images; the active shard in each revision is read off and combined:

- Revision / active shard A: `L3m0n{31342dd6b4e3ebab`
- Revision / active shard B: `5e4ef4f436884823}`

Joining the two shards gives the full flag body.

### Step 4: Assemble and verify

The two shard fragments are concatenated (flag prefix + flag body + closing brace) and the assembled key-code is confirmed against the ticket-booth binary.

## Flag

```
L3m0n{31342dd6b4e3ebab5e4ef4f436884823}
```
