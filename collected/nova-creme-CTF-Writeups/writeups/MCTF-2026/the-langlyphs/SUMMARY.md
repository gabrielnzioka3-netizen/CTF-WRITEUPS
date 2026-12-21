# The Langlyphs
* **Platform/Event:** Mārtiņa-CTF 2026
* **Category:** Crypto (PDF font / glyph IDs)
* **Difficulty:** Medium
* **Flag:** `MCTF26{Kn0wl3dg3_1s_a_cur5e}`

## Objective
The "lost language" is a custom font. The text layer is a decoy, and the real message is
glyph IDs whose glyph names spell the flag.

## Reconnaissance & Methodology
1. Look at the PDF. Text extraction shows `CTF{red_herring}`, but the fonts include a custom
   embedded font, LangLyph (Identity-H encoded).
2. Dump the page content stream and the structure.
   ```bash
   file langlyphs.pdf
   pdfinfo langlyphs.pdf
   pdffonts langlyphs.pdf
   pdftotext -layout langlyphs.pdf -
   qpdf --qdf --object-streams=disable langlyphs.pdf q.pdf
   ```
3. Extract the embedded font and read its glyph names.
   ```python
   import pikepdf
   p = pikepdf.open('langlyphs.pdf')
   pg = p.pages[0]
   c = pg.Contents.read_bytes() if not isinstance(pg.Contents, pikepdf.Array) \
       else b''.join(x.read_bytes() for x in pg.Contents)
   print(c.decode('latin1'))
   ```
4. The decoy is invisible text (3 Tr, render mode 3) in Helvetica. The visible old-script line
   is 28 glyph IDs in `/F1`: `1 2 3 4 5 6 7 8 9 A B C D E F D 10 11 12 10 13 10 14 15 16 17 18 19`.
   The font's ToUnicode map sends everything to spaces, so copy-paste is useless.

## Solution & Exploitation
1. Extract the embedded font and map each glyph ID to its glyph name:
   ```python
   from fontTools.ttLib import TTFont
   f = TTFont('LangLyph.ttf'); go = f.getGlyphOrder()
   cids = [1,2,3,4,5,6,7,8,9,0xA,0xB,0xC,0xD,0xE,0xF,0xD,0x10,0x11,0x12,0x10,0x13,0x10,0x14,0x15,0x16,0x17,0x18,0x19]
   m = {'two':'2','six':'6','braceleft':'{','braceright':'}','zero':'0','three':'3','one':'1','five':'5','underscore':'_'}
   print(''.join(m.get(go[c], go[c]) for c in cids))
   ```
2. Result: `MCTF26{Kn0wl3dg3_1s_a_cur5e}`.
3. Visual sanity check: render the page and confirm the symbols are an invented alphabet whose
   repeats match the decoded repeats (3 twice, `_` three times).

## Flag

```
MCTF26{Kn0wl3dg3_1s_a_cur5e}
```
