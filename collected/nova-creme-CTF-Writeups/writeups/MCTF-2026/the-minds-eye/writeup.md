---
title: "The Mind's Eye"
ctf: "MCTF 2026"
date: 2026-11-22
category: forensics
difficulty: medium
points: 1000
flag_format: "MCTF26{...}"
---

# The Mind's Eye

## Summary

USB HID **mouse** capture (`data_1_.pcapng`) — a Linux usbmon USB capture. Decoded
15-byte interrupt-IN mouse reports into cursor strokes and rendered the handwriting
to recover the flag: `MCTF26{m4rt1nn1A_s33r_4g3NCy}`.

## Solution

### Step 1: Identify the capture type

```python
import struct
d = open('data_1_.pcapng', 'rb').read()
off = 0
while off < len(d):
    t, l = struct.unpack('<II', d[off:off+8])
    if t == 1:  # IDB
        lt, _, snap = struct.unpack('<HHI', d[off+8:off+16])
        print('IDB linktype', lt, 'snap', snap)
    off += l
```

Result: linktype 220 = `LINKTYPE_USB_LINUX_MMAPPED` — a Linux usbmon USB capture,
not network traffic.

### Step 2: Pull out the USB transfer payloads

```bash
pip install scapy --break-system-packages -q
```

```python
from scapy.all import rdpcap
import struct

pk = rdpcap('data_1_.pcapng')
rows = []
for p in pk:
    b = bytes(p)
    ev, xt, ep, dev, bus = b[8], b[9], b[10], b[11], b[12]
    datalen = struct.unpack('<I', b[36:40])[0]
    data = b[64:64+datalen]
    rows.append((chr(ev), xt, ep, dev, bus, datalen, data))
```

Filtering showed 5,494 Completion ('C') packets, transfer type 1 (interrupt),
endpoint 0x83, device 2 — a USB mouse, each report 15 bytes.

### Step 3: Decode the HID mouse reports

```python
def s12(v):
    return v - 4096 if v & 0x800 else v

x = y = 0
strokes, cur = [], []
for d in payloads:          # payloads = the 15-byte reports from step 2
    x += s12(d[5] | ((d[6] & 0xF) << 8))
    y += s12((d[6] >> 4) | (d[7] << 4))
    if d[3] == 1:
        cur.append((x, y))
    elif cur:
        strokes.append(cur)
        cur = []
```

Accumulating the deltas reconstructs the absolute cursor path; keeping only the
runs where the left button was held isolates each click-and-drag "pen stroke".

### Step 4: Render it

```python
import matplotlib.pyplot as plt
for s in strokes:
    plt.plot([p[0] for p in s], [p[1] for p in s], 'k-', lw=1.5)
plt.gca().invert_yaxis()
plt.gca().set_aspect('equal')
plt.savefig('draw.png')
```

The strokes were handwriting, five rows tall:

```
MCTF26{
m4rt1nn1A
_s33r_4g3
NCy}
```

(plus a smiley doodle underneath, as a signature). Concatenating: `MCTF26{m4rt1nn1A_s33r_4g3NCy}`.

### Step 5: Submit / verify

Flag: `MCTF26{m4rt1nn1A_s33r_4g3NCy}` — confirmed correct.

## Flag

```
MCTF26{m4rt1nn1A_s33r_4g3NCy}
```
