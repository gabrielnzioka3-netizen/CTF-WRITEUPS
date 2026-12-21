#!/usr/bin/env python3
"""Build a TTF with ligatures mapping chosen substrings to custom-width glyphs.

Every normal glyph is 10px wide (500 units at UPM 1000).
Each configured substring becomes one ligature glyph whose width is chosen by
the caller, so the rendered width reveals which substrings occur in the text.
"""
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.feaLib.builder import addOpenTypeFeaturesFromString

UPM = 1000
ADV = 500  # 10px at font-size 20px
CHARS = "0123456789abcdefghijklmnopqrstuvwxyz{}_"


def build(ligatures, path="ligprobe.ttf"):
    """ligatures: list of (substring, width_units)."""
    order = [".notdef"] + [f"g_{ord(c):x}" for c in CHARS]
    lig_names = [f"lig{i}" for i in range(len(ligatures))]
    order += lig_names
    fb = FontBuilder(UPM, isTTF=True)
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap({ord(c): f"g_{ord(c):x}" for c in CHARS})

    glyphs = {}
    pen = TTGlyphPen(None)
    glyphs[".notdef"] = pen.glyph()
    for c in CHARS:
        pen = TTGlyphPen(None)
        pen.moveTo((50, 0)); pen.lineTo((50, 700)); pen.lineTo((450, 700)); pen.lineTo((450, 0)); pen.closePath()
        glyphs[f"g_{ord(c):x}"] = pen.glyph()
    for i in range(len(ligatures)):
        pen = TTGlyphPen(None)
        pen.moveTo((50, 0)); pen.lineTo((50, 700)); pen.lineTo((450, 700)); pen.lineTo((450, 0)); pen.closePath()
        glyphs[lig_names[i]] = pen.glyph()
    fb.setupGlyf(glyphs)

    metrics = {".notdef": (ADV, 0)}
    for c in CHARS:
        metrics[f"g_{ord(c):x}"] = (ADV, 0)
    for i, (sub, w) in enumerate(ligatures):
        metrics[lig_names[i]] = (w, 0)
    fb.setupHorizontalMetrics(metrics)
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable({"familyName": "LigProbe", "styleName": "Regular"})
    fb.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    fb.setupPost()

    rules = []
    for i, (sub, w) in enumerate(ligatures):
        comps = " ".join(f"g_{ord(c):x}" for c in sub)
        rules.append(f"sub {comps} by {lig_names[i]};")
    addOpenTypeFeaturesFromString(fb.font, "feature liga { " + " ".join(rules) + " } liga;")
    fb.save(path)
    return path


if __name__ == "__main__":
    build([("curs0r_kn0ws", 0), ("kn0ws_curs0r", 0)], "ligtest.ttf")
    print("wrote ligtest.ttf")
