#!/usr/bin/env python3
"""Build a TTF from char advances and optional pair kerning (font units, UPM=1000).

1px at 16px font-size = 62.5 font units.
"""
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.feaLib.builder import addOpenTypeFeaturesFromString

UPM = 1000
CHARS = "0123456789abcdefghijklmnopqrstuvwxyz{}_"


def build(advances, path="probe.ttf", kern=None):
    """advances: fn(char)->units; kern: dict[(c1,c2)] -> units (can be negative)."""
    order = [".notdef"] + [f"g_{ord(c):x}" for c in CHARS]
    fb = FontBuilder(UPM, isTTF=True)
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap({ord(c): f"g_{ord(c):x}" for c in CHARS})

    glyphs = {}
    pen = TTGlyphPen(None)
    glyphs[".notdef"] = pen.glyph()
    for c in CHARS:
        pen = TTGlyphPen(None)
        pen.moveTo((50, 0))
        pen.lineTo((50, 700))
        pen.lineTo((550, 700))
        pen.lineTo((550, 0))
        pen.closePath()
        glyphs[f"g_{ord(c):x}"] = pen.glyph()
    fb.setupGlyf(glyphs)

    metrics = {".notdef": (600, 0)}
    for c in CHARS:
        metrics[f"g_{ord(c):x}"] = (advances(c), 0)
    fb.setupHorizontalMetrics(metrics)
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable({"familyName": "Probe", "styleName": "Regular"})
    fb.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    fb.setupPost()

    if kern:
        rules = []
        for (c1, c2), units in kern.items():
            if units:
                rules.append(f"pos g_{ord(c1):x} g_{ord(c2):x} {int(units)};")
        if rules:
            addOpenTypeFeaturesFromString(fb.font, "feature kern { " + " ".join(rules) + " } kern;")
    fb.save(path)
    return path


if __name__ == "__main__":
    build(lambda c: 640, "probe_uniform.ttf")
    print("wrote probe_uniform.ttf")
