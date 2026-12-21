---
title: "The Langlyphs"
ctf: "MCTF 2026"
date: 2026-11-22
category: crypto
difficulty: medium
points: 1000
flag_format: "MCTF26{...}"
---

# The Langlyphs

## Summary

The "lost language" is a custom font. The text layer is a decoy, and the real message is glyph
IDs whose glyph names spell the flag.

## Solution

### Step 1: Inspect the PDF

```bash
file langlyphs.pdf
pdfinfo langlyphs.pdf
pdffonts langlyphs.pdf
pdftotext -layout langlyphs.pdf -
qpdf --qdf --object-streams=disable langlyphs.pdf q.pdf
```

### Step 2: Extract the content stream / embedded font

```python
import pikepdf
p = pikepdf.open('langlyphs.pdf')
pg = p.pages[0]
c = pg.Contents.read_bytes() if not isinstance(pg.Contents, pikepdf.Array) \
    else b''.join(x.read_bytes() for x in pg.Contents)
print(c.decode('latin1'))
```

### Step 3: Map glyph IDs to glyph names

```python
from fontTools.ttLib import TTFont
f = TTFont('LangLyph.ttf'); go = f.getGlyphOrder()
cids = [1,2,3,4,5,6,7,8,9,0xA,0xB,0xC,0xD,0xE,0xF,0xD,0x10,0x11,0x12,0x10,0x13,0x10,0x14,0x15,0x16,0x17,0x18,0x19]
m = {'two':'2','six':'6','braceleft':'{','braceright':'}','zero':'0','three':'3','one':'1','five':'5','underscore':'_'}
print(''.join(m.get(go[c], go[c]) for c in cids))
```

Result: `MCTF26{Kn0wl3dg3_1s_a_cur5e}`.

### Step 4: Visual sanity check

```bash
pdftoppm -r 200 -png langlyphs.pdf page
```

The decoy is invisible text (3 Tr, render mode 3) in Helvetica; the visible old-script line is
28 glyph IDs in `/F1` (`1 2 3 ... D 10 11 12 10 ...`). The font's ToUnicode map sends everything
to spaces, so copy-paste is useless.

## Flag

```
MCTF26{Kn0wl3dg3_1s_a_cur5e}
```
