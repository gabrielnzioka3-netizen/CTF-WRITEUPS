---
title: "ZombieBoy DLL (DFIR Ticket)"
ctf: "RxR CTF"
date: 2026-11-27
category: malware
difficulty: medium
points: 100
flag_format: "RxR{...}"
author: "Buffy"
---

# ZombieBoy DLL (DFIR Ticket)

## Summary

A Windows DLL identified by SHA256 is the ZombieBoy downloader. Public threat intel (Hybrid Analysis, MalwareBazaar, ditekshen YARA) provides the family name origin, PE compile timestamp, the downloader User-Agent product name, and the SMB bulletin used by later stages.

## Solution

### Step 1: Identify family and artifacts

Pivot on the provided hash across public intel sources:

```bash
# Hybrid Analysis sample page / metadata
curl -sL -A "Mozilla/5.0" "https://www.hybrid-analysis.com/sample/815eccf206bc39d67ad9c903c823cc76c59ebb5e0e24ff1028b5242c53686a3a" -o /tmp/ha.html
python3 - <<'PY'
import re
d=open('/tmp/ha.html','rb').read()
print(re.search(br'"compile_timestamp":"([^"]+)"',d).group(1).decode())
PY
# 2017-05-09T05:59:05
```

- Hybrid Analysis labels the sample with YARA `MALWARE_Win_ZombieBoy` ("Detects ZombieBoy Downloader", author ditekSHen) and shows `InternetOpenA with parameter RookIE/1.0`.
- ditekshen `malware.yar` rule `MALWARE_Win_ZombieBoy` matches two strings: `C:\Users\ZombieBoy\` and `RookIE/1.0`.
- MalwareBazaar/community reporting identifies the family as ZombieBoy, named after the ZombieBoyTools toolkit. Later stages spread via EternalBlue/DoublePulsar, patched by MS17-010.

### Step 2: Extract PE timestamp and assemble flag

Hybrid Analysis metadata for the sample reports `compile_timestamp":"2017-05-09T05:59:05"` (UTC). Combine with the required format:

- toolkit: `ZombieBoyTools`
- compile date (UTC): `2017-05-09`
- User-Agent product before `/`: `RookIE`
- SMB bulletin: `MS17-010`

```python
#!/usr/bin/env python3
# Evidence-based assembly for SHA256:
# 815eccf206bc39d67ad9c903c823cc76c59ebb5e0e24ff1028b5242c53686a3a

toolkit = "ZombieBoyTools"      # family named after ZombieBoyTools toolkit
compile_date = "2017-05-09"     # PE header TimeDateStamp, UTC (Hybrid Analysis)
product = "RookIE"              # User-Agent RookIE/1.0 in ditekshen MALWARE_Win_ZombieBoy
bulletin = "MS17-010"           # EternalBlue/DoublePulsar (same as WannaCry)

print(f"RxR{{{toolkit}_{compile_date}_{product}_{bulletin}}}")
```

```console
$ python3 solve.py
RxR{ZombieBoyTools_2017-05-09_RookIE_MS17-010}
```

## Flag

```
RxR{ZombieBoyTools_2017-05-09_RookIE_MS17-010}
```

## Notes

- Sources: Hybrid Analysis sample `815eccf206bc39d67ad9c903c823cc76c59ebb5e0e24ff1028b5242c53686a3a`, ditekshen detection `yara/malware.yar` (`MALWARE_Win_ZombieBoy`), MalwareBazaar/community reporting for ZombieBoy/ZombieBoyTools.
- The flag field is the toolkit name (`ZombieBoyTools`), not just the family (`ZombieBoy`).
