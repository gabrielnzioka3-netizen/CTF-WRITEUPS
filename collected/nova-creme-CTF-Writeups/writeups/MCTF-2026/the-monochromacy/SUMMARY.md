# The Monochromacy
* **Platform/Event:** Mārtiņa-CTF 2026
* **Category:** Crypto (image → QR via Maya Long Count)
* **Difficulty:** Medium
* **Flag:** `MCTF26{4nc13nt_5ymb0ls_4nc13nt_m3th0d5}`

## Objective
1,681 one-pixel PNGs (41 × 41) whose Creation Time metadata is a Maya Long Count date.
Sorting by date reassembles a QR code.

## Reconnaissance & Methodology
1. `unzip -l granular.zip`, `unzip -o -q granular.zip`, `ls *.png | wc -l` → 1681 (= 41×41).
2. Collect each tile's pixel value and date.
   ```python
   import glob
   from PIL import Image
   rows = []
   for f in glob.glob('*.png'):
       im = Image.open(f)
       rows.append((f, im.info['Creation Time'], im.getpixel((0, 0))))
   ```
3. Convert the Long Count to a day number and sort. The result is exactly 1,681 consecutive
   days, so the order is unambiguous.

## Solution & Exploitation
1. Lay the pixels out row-major on a 41×41 grid, then add a white border and upscale (the grid
   already has finder patterns, timing patterns and a 4-module quiet zone).
   ```python
   N = 41
   img = Image.new('L', (N, N))
   for i, r in enumerate(rows):
       img.putpixel((i % N, i // N), r[2])
   img = img.resize((N*12, N*12), Image.NEAREST)
   big = Image.new('L', (img.width + 200, img.height + 200), 255)
   big.paste(img, (100, 100)); big.save('qr_big.png')
   ```
2. Decode it:
   ```python
   import cv2
   val, _, _ = cv2.QRCodeDetector().detectAndDecode(cv2.imread('qr_big.png'))
   print(val)   # MCTF26{4nc13nt_5ymb0ls_4nc13nt_m3th0d5}
   ```

## Flag

```
MCTF26{4nc13nt_5ymb0ls_4nc13nt_m3th0d5}
```
