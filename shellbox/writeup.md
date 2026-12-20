---
title: "Shellbox"
ctf: "BSides Algiers 2026"
date: 2026-12-18
category: misc
difficulty: medium
points: 500
flag_format: "shellmates{...}"
---

# Shellbox

## Summary

A video streaming demo serves a catalogue of short clips, but the interesting
content is a hidden, "premium" video. Its `/video/seek-preview/<id>` endpoint
honours arbitrary `X-Seek-Start` / `X-Seek-End` headers, so the whole hidden
video can be downloaded in slices even though it never appears in
`/api/videos`. Each slice is a WebM file carrying a subtitle stream and an
embedded font attachment. The visible subtitle is just `X` rendered with the
"Shellbox Blank" font, but each slice also embeds a `ShellboxSignal*` font whose
glyph for `X` is a multi-character fragment of the flag. Concatenating the
fragments in timeline order spells the flag.

## Solution

### Step 1: map the site

Fetch `/static/app.js` and `/api/videos`. The JS shows the preview player
requests `/video/seek-preview/<id>` with `X-Seek-Start` / `X-Seek-End` headers,
and clamps a preview to 15 seconds client-side only. The hidden video id
`6b3d9f7a-1e5c-4a2d-b7f8-4c9e1a3d6b99` is not listed in the catalogue but is
accepted by the endpoint.

### Step 2: pull the hidden video in slices

```bash
BASE="https://misc-shellbox.challenges.bsides.shellmates.club"
ID="6b3d9f7a-1e5c-4a2d-b7f8-4c9e1a3d6b99"

curl -sS -D preview.headers "$BASE/video/seek-preview/$ID" \
  -H "X-Seek-Start: 0" -H "X-Seek-End: 15" -o secret-signal.webm

for range in "15 30" "30 45" "45 51"; do
  set -- $range
  curl -sS "$BASE/video/seek-preview/$ID" \
    -H "X-Seek-Start: $1" -H "X-Seek-End: $2" \
    -o "signal-$1-$2.webm"
done
```

The server ignores the 15-second preview limit when the headers are set, and
`ffprobe` confirms each response is a valid WebM with duration matching the
requested range.

### Step 3: dump the embedded fonts

```bash
mkdir -p extracted
ffmpeg -y -dump_attachment:t:0 extracted/ShellboxBlank.ttf  -i secret-signal.webm
ffmpeg -y -dump_attachment:t:1 extracted/ShellboxSignal1.ttf -i secret-signal.webm
ffmpeg -y -dump_attachment:t:1 extracted/ShellboxSignal2.ttf -i signal-15-30.webm -f null -
ffmpeg -y -dump_attachment:t:1 extracted/ShellboxSignal3.ttf -i signal-30-45.webm -f null -
ffmpeg -y -dump_attachment:t:1 extracted/ShellboxSignal4.ttf -i signal-45-51.webm -f null -
```

The subtitle stream uses `Shellbox Blank` (which draws nothing useful) and the
attached signal fonts are referenced by the ASS style indirectly. Each signal
font contains exactly one glyph, mapped from `X`.

### Step 4: render the glyphs

```python
from PIL import Image, ImageDraw, ImageFont
from pathlib import Path

for path in sorted(Path("extracted").glob("ShellboxSignal*.ttf")):
    font = ImageFont.truetype(str(path), 300)
    bbox = font.getbbox("X")
    img = Image.new("L", (bbox[2] - bbox[0] + 100, bbox[3] - bbox[1] + 100), 255)
    ImageDraw.Draw(img).text((50 - bbox[0], 50 - bbox[1]), "X", font=font, fill=0)
    img.save(f"{path.stem}-full.png")
```

Reading the four renders in order gives the fragments:

| Signal | Fragment |
| --- | --- |
| ShellboxSignal1 | `shellm` |
| ShellboxSignal2 | `ates{g` |
| ShellboxSignal3 | `uessy_` |
| ShellboxSignal4 | `nah?}` |

## Flag

```
shellmates{guessy_nah?}
```
