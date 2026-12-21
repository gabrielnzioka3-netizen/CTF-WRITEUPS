# Grand Theft Auto VIIX: Writeup

**Category:** Forensics / V2X · **Author:** Rxxxf  
**Flag:** `shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}`

> Our V2X misbehaviour detection system flagged unusual lamp behaviour from one of the vehicles on the network. We suspect that vehicle is compromised and is leaking data off the fleet. We dumped the memory of its V2X client process, together with the process log, for investigation. Find what is being leaked. 64-bit Linux x86-64, no executable, no symbols. The vehicle was not alone on the network and other stations were transmitting.

Two files: `v2x-client.core` (4 MB) and `v2x-client.log` (1226 lines). The description hides three hints I only appreciated later: **"lamp"**, **"not alone on the network"**, and a log that keeps mentioning **pseudonyms**.

## 1. The log

Nearly every line is `received packet from 02:1a:9c:40:11:2x (NNN bytes)`. Filtering those out:

```bash
grep -v '^received packet' v2x-client.log
```

```
[main ] v2x-client 4.2.1 (vanetza 12eb84d) starting
[asn1 ] codec uper, modules EN302637-2v141-CAM, TS102894-2v131-CDD
[sec  ] authorisation ticket pool loaded: 7 tickets
[vndr ] aux-telemetry 0.4.1 attached (profile 1, channel aux0)
[vndr ] aux-telemetry: parameter source /opt/mta/etc/aux.d/profile.bin opened, source removed
[cam  ] CA basic service started: station ID 2040966425, station type 5, T_GenCam 100 ms
[sec  ] authorisation ticket rotated (pool index 1), station ID reassigned by pseudonym manager   (x6)
```

What I took from it:

1. **vanetza + CAM + UPER.** The real ETSI ASN.1 spec exists, so I can decode properly instead of hand-parsing bits.
2. **`aux-telemetry` "channel aux0"** with a deleted parameter file. That's a covert channel wearing a vendor-plugin costume.
3. **7 tickets, 6 rotations.** The vehicle changes station ID, so whatever it leaks is spread across several IDs and no single station looks guilty.

Only 5 MACs (`:20`-`:24`) appear in the received-packet lines. Those are the "other stations".

## 2. The core, and my first mistakes

I started with `readelf -nW` on the core. Mistake: it dumped the whole XSAVE/GDB register blob as a wall of hex. `readelf -lW` is all you need. It showed that nearly all code segments are missing, but there is a 0x52000-byte RW heap at `0x55f3b5716000`. That's where the data is.

A tiny helper to read the core by virtual address:

```python
import struct
f = open('v2x-client.core','rb').read()
phoff = struct.unpack_from('<Q', f, 32)[0]; phnum = struct.unpack_from('<H', f, 56)[0]
segs = []
for i in range(phnum):
    t, fl, off, va, pa, fs, ms, al = struct.unpack_from('<IIQQQQQQ', f, phoff + i*56)
    if t == 1: segs.append((va, off, fs, fl))
```

### Dead end 1: grep for the flag

```python
re.findall(rb'[A-Za-z0-9_]{2,10}\{[ -~]{4,80}\}', f)
re.findall(rb'(?i)flag|secret|leak', f)
```

Nothing flag-shaped. The word hits were libc/OpenSSL noise. `strings` on the heap did show the option table though (`--tx-ring`, `--decoded-retain`, `--rx-cache`, `--aux-profile`, `--aux-keep-source`, `--pseudonym-interval`), so the vehicle's own transmitted messages are retained in memory.

## 3. Carving and decoding the CAMs

A UPER CAM starts with ItsPduHeader: protocolVersion=2, messageID=2 (CAM), then a 32-bit stationID. I confirmed it against the log's first ID (2040966425 = `0x79a6ad19`): 81 hits in the heap, e.g. `02 02 79 a6 ad 19 ...`.

Scanning for `02 02 <4 bytes>` gave ~800 candidates over 15 station IDs. To decode them properly:

```bash
pip install asn1tools
git clone --depth 1 https://github.com/riebl/vanetza.git
```
```python
spec = asn1tools.compile_files(['vanetza/asn1/EN302637-2v141-CAM.asn',
                                'vanetza/asn1/TS102894-2v131-CDD.asn'], 'uper')
cam = spec.decode('CAM', heap[pos:pos+400])
```

797 of ~804 decoded (the rest were freed-chunk fragments). Now I had real fields, including `exteriorLights` in the low-frequency container: the lamp from the challenge text.

### Dead end 2: "anomalies" in pathHistory

I flattened every message and compared value distributions. `pathHistory.deltaAltitude` is normally `12800` (unavailable) but a handful of messages had values like `-12680` or `19812`, plus a stray `vehicleRole: reserved1`. A covert channel! Except it wasn't: every one of those messages sat at the very end of the heap, next to allocator metadata. My decoder was reading past the real message end into freed-chunk garbage and inventing an 11-point path history. If an anomaly only appears in messages whose neighbours are freelist pointers, it's your decoder.

### Dead end 3: staring at the lamps

`exteriorLights` is 8 bits (lowBeam, highBeam, left, right, daytime, reverse, fog, parking). Some stations were constant `0x80`; others had the top bit set and a flickering low nibble (0..f). I assumed the flicker was noise and that I had to find the *odd one out*, then tried to line stations up by timestamp. That went nowhere because each station has its own clock offset.

The breakthrough was embarrassingly simple: sort one flickering station by `generationDeltaTime` and print its nibbles.

```
4 5 3 b 7 4 6 4 5 f 7 4 6 8 3 3 6 6 7 4 5 f ...
```

Pair them as hex bytes: `45 3b 74 64 5f 74 68 33 ...`. `0x5f` is `_`, `0x74 0x68` is `th`. It's ASCII. Four bits per CAM, high nibble first, one CAM per 100 ms.

## 4. Whose messages are these?

- 5 stations are always `0x80` and live in big (0x111) heap chunks, the size of a full received packet. Those are the **other vehicles**: 5 MACs in the log, 5 stations here.
- The other **7** stations flicker, use smaller 0x91/0x51 chunks and chain together in time: one ends at gdt 35939 and the next begins at 35954; another ends at 44457 and the next begins at 44557. Seven pseudonyms is exactly the log's 7 tickets.

So the compromised vehicle is one entity wearing seven IDs, each carrying ~11 s of a single stream. That's why the misbehaviour detector saw nothing damning on any single ID.

### Dead end 4: merging everything

My first global timeline (656 slots = 65 536 ms of generationDeltaTime / 100 ms) included the idle stations. They kept contributing nibble `0` in slots where the carriers said something else, giving 43 conflicts and garbage like `R3S\x00P3CT`. Restricting to the 7 carriers dropped conflicts to 3, all at chunk boundaries where memory was half-overwritten.

## 5. Reading the frame

```
...6c31676874735f523353503343542b7d 9cbeaa55 01 41 7368656c6c6d61746573 7b6772346e64...
```

| bytes | meaning |
|---|---|
| `9c be aa 55` | magic |
| `01` | version/type |
| `41` | length = 65 |
| 65 bytes | payload |

The payload is exactly 65 characters, which confirms the framing. No CRC; the next magic follows immediately. The window holds about 4.6 repeats of the frame. The ring lost a few messages, but each hole is filled by another repetition, so a column-wise majority vote over the clean copies gives the answer.

## 6. Solve script

Saved as [`scripts/grand-theft-auto-viix/solve.py`](scripts/grand-theft-auto-viix/solve.py). Needs `pip install asn1tools` and the vanetza repo cloned next to it.

```python
#!/usr/bin/env python3
# Grand Theft Auto VIIX - solve. Needs: pip install asn1tools ; vanetza repo cloned next to this file
import re, struct, collections, asn1tools

CORE = "v2x-client.core"
ASN  = ["vanetza/asn1/EN302637-2v141-CAM.asn", "vanetza/asn1/TS102894-2v131-CDD.asn"]
spec = asn1tools.compile_files(ASN, "uper")

# 1. walk ELF program headers, keep the RW LOAD segments (heap lives there)
raw = open(CORE, "rb").read()
phoff, phnum = struct.unpack_from("<Q", raw, 32)[0], struct.unpack_from("<H", raw, 56)[0]
segs = []
for i in range(phnum):
    t, fl, off, va, _, fs, ms, _ = struct.unpack_from("<IIQQQQQQ", raw, phoff + i * 56)
    if t == 1 and fl & 2:                      # PT_LOAD + writable
        segs.append(raw[off:off + fs])

# 2. carve every "02 02 <stationID>" (UPER ItsPduHeader: version 2, messageID 2 = CAM) and try to decode
cams = []
for seg in segs:
    for m in re.finditer(rb"\x02\x02....", seg, re.S):
        try:
            cams.append(spec.decode("CAM", seg[m.start():m.start() + 400]))
        except Exception:
            pass                               # fragments of freed chunks, just skip

# 3. keep only (station, time, lights nibble); dedupe is free because we index by time slot
rows = collections.defaultdict(list)
for c in cams:
    lf = c["cam"]["camParameters"].get("lowFrequencyContainer")
    if not lf: continue
    lights = lf[1]["exteriorLights"][0][0]
    rows[c["header"]["stationID"]].append((c["cam"]["generationDeltaTime"], lights))

# 4. carriers = stations whose lights are NOT a constant 0x80, with enough samples to be real
carriers = {s for s, v in rows.items() if len(v) > 15 and any(l != 0x80 for _, l in v)}
print("carrier pseudonyms:", sorted(carriers))

# 5. one global timeline, gdt wraps at 65536 ms, 100 ms per CAM -> 656 slots
slot = collections.defaultdict(collections.Counter)
for s in carriers:
    for g, l in rows[s]:
        slot[round(g / 100) % 656][l & 0xF] += 1
nib = [slot[i].most_common(1)[0][0] if i in slot else None for i in range(656)]
stream = "".join("?" if n is None else "%x" % n for n in nib)

# 6. frame = 9c be aa 55 | 01 | len | payload ; stream repeats, so holes/glitches in one copy lose the vote
copies = []
for m in re.finditer(r"9cbeaa5501(..)", stream):
    n = int(m.group(1), 16)
    body = (stream * 2)[m.end():m.end() + 2 * n]
    if "?" not in body:
        copies.append(bytes.fromhex(body))
flag = bytes(collections.Counter(col).most_common(1)[0][0] for col in zip(*copies))
print(len(copies), "clean copies ->", flag.decode())
```

Output:

```
carrier pseudonyms: [1017119308, 1044179758, 1070671262, 1208028493, 1347842283, 1635274576, 2040966425]
3 clean copies -> shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

## 7. On the "decoys and honeypots" warning

- The frame is self-consistent: correct length byte, magic at exact period, all clean repeats agree.
- I only trusted the **UPER wire buffers**. The core also holds decoded in-memory copies (`--decoded-retain`), and a decoded copy can say anything.
- Ruled out as decoys: the five idle stations (constant `0x80`), the pathHistory oddities (decoder artifacts) and `accelerationControl`, which is ~6.8 bits/7 of entropy with no periodicity at the frame length, i.e. noise.
- Not checked: the deleted `profile.bin`; I never found it in the heap.

## Takeaways

- Link identifiers before concluding anything about a station. One pseudonym looks innocent.
- Check where an anomaly lives in the heap. Freed-chunk garbage mimics a covert channel very convincingly.
- Repeating frames in a lossy buffer let you vote the holes away.
- 4 bits per message at 10 Hz is slow, which is probably why this stayed under the radar.
