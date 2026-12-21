---
title: "WORD.EXE"
ctf: "L3m0nCTF"
date: 2026-11-29
category: forensics
difficulty: medium
points: 500
flag_format: "L3m0n{...}"
author: "novacreme"
---

# WORD.EXE

## Summary

Two packet captures from a Counter-Strike LAN match: `forsaken_pc.pcapng` (player PC) and `server_recording.pcapng` (clean server-side reference). The covert channel is the USB HID keyboard: the PC's `pc_keycode = reference_keycode + ord(char) (mod 256)`.

## Solution

### Step 1: Triage

```bash
file word.exe word
strings -n 6 word | grep -i -E "L3m0n|pass|flag|secret|ticket"
xxd transmission.wav | head -12
```

### Step 2: Diff the keyboard reports

No tshark available, so the pcapng blocks and USBPcap header are parsed by hand. Compare the 8-byte HID keyboard reports between the PC capture and the server reference; 40 of 1216 reports differ, 25 with a changed keycode (the rest are shift/reserved noise).

```python
# the diff prints the flag
print(''.join(chr((x[2] - y[2]) % 256) for x, y in zip(pc, sv) if x != y and x[2] != y[2]))
```

The decoy: the PC capture has an HTTP POST with `cmd=flag&data=TDNtMG57bjB0X3RoM19mbDRnX2gzcjN9`, which base64-decodes to `L3m0n{n0t_th3_fl4g_h3r3}` — bait.

## Flag

```
L3m0n{jus7_g4mesens3_br0}
```
