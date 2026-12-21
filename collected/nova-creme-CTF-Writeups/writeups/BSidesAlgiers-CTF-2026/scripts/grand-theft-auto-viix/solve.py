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
