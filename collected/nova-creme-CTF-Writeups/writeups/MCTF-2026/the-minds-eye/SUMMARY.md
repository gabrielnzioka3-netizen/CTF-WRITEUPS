# The Mind's Eye
* **Platform/Event:** Mārtiņa-CTF 2026
* **Category:** Forensics (USB HID mouse)
* **Difficulty:** Medium
* **Flag:** `MCTF26{m4rt1nn1A_s33r_4g3NCy}`

## Objective
A USB mouse capture (`data_1_.pcapng`) of the Seer's hand — decode the mouse
reports to find out what he was doing.

## Reconnaissance & Methodology
1. Identified the capture type:
   `file data_1_.pcapng` → pcapng capture file; scapy read every packet as raw
   bytes (no recognised link layer), so the link type was pulled from the pcapng
   Interface Description Block directly:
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
   Result: linktype 220 = `LINKTYPE_USB_LINUX_MMAPPED` — a Linux usbmon USB
   capture, not network traffic.
2. Pulled out the USB transfer payloads:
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
3. Decoded the HID mouse reports — Byte 3 = button state (1 = left button held).
   Bytes 5–7 pack two 12-bit signed deltas (X then Y).
4. Reconstructed the absolute cursor path; keeping only the runs where the left
   button was held isolates each click-and-drag "pen stroke".
5. Rendered it (`matplotlib`) → strokes were handwriting, five rows tall.

## Solution & Exploitation
* Accumulating the deltas reconstructs the absolute cursor path; keeping only the
  runs where the left button was held isolates each click-and-drag stroke.
* Rendering the strokes with matplotlib gave the handwriting:
  ```
  MCTF26{
  m4rt1nn1A
  _s33r_4g3
  NCy}
  ```
  (plus a smiley doodle underneath, as a signature). Concatenating the rows:
  `MCTF26{m4rt1nn1A_s33r_4g3NCy}`.
* Two characters needed a zoomed-in second pass to disambiguate (closing `}` vs `3`,
  and capital `A` vs `1`/`l`) — both guesses were right.
* Final flag: `MCTF26{m4rt1nn1A_s33r_4g3NCy}` (confirmed correct).
