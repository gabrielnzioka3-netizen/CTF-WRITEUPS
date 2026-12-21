# Cursor Parallax — BSides Algiers 2026

**Category:** web / whitebox (CSS side-channel + format-string-style telemetry oracle)
**Given:** two origins (studio + player), source via `dist(7).zip` / `dist(10).zip`
**Flag:** `shellmates{th3_curs0r_kn0ws_th3_w4y}`

---

## The trail

### 1. Reading the source

The source gives the whole game away:

- `moderation.html` renders the flag in `<span class="audit-mark">{{flag}}</span>`
  and links our custom theme: `<link rel="stylesheet" href="/assets/theme/{{video.id}}.css">`.
- The bot (`bot.py`) opens `/moderation/{job}`, waits for the player iframe,
  then clicks a **fixed** screen position `(900,466)`.
- `player.js` sends `pointermove` samples via `navigator.sendBeacon('/telemetry', ...)`,
  and the studio's analytics API exposes them through `/api/studio/videos/{id}/events.csv`.

CSP on the moderation page is strict: `script-src 'none'`, `connect-src 'none'`,
and the bot aborts every non-studio/non-player request. So no JS, no exfil to the
internet. What's left is CSS + layout, observed through the click coordinates.

### 2. The channel (calibrated)

The click lands inside the iframe, so the recorded sample is
`(900 - iframe_x, 466 - iframe_y)`. The iframe sits in a flex row right after
`.review-audit`, whose width is driven by the flag text. So:

```
iframe_x = 94 + width(.audit-mark)
x_recorded = 446 - width_delta
```

We can control the flag text's width with a custom `@font-face`:
- set every glyph advance to exactly 10px (font-size 20px, 500/1000 units)
- set per-pair kerning to `k` px (any integer)
- hide `.audit-label` and `.audit-note`, pin `overflow:hidden` and make the
  iframe 1200px wide so the click always lands inside it

Then one review yields:

```
x = 446 - sum_of_kerning_over_all_adjacent_pairs
```

A single calibration review with no kerning gave `x=446` exactly.

### 3. Two kinds of measurement

**Count equations (38 reviews).** With kerning `k(a,b)=f(a)` for all `b`, the
sum depends only on how often each character appears as a *left* character in
the flag string, which (after subtracting the known `shellmates{` prefix) is
exactly the body's character counts. 12 equations were nowhere near enough to
pin a 24-character multiset (the ILP had thousands of solutions); 38 random
`f` vectors made it unique, and CP-SAT solved it in under a second:

```
{0:2, 3:2, 4:1, c:1, h:2, k:1, n:1, r:2, s:2, t:2, u:1, w:2, y:1, _:4}
```

**Pair equations (25 reviews).** With rank-1 kerning `k(a,b)=u(a)·v(b)`, each
measurement is a linear equation on the counts of adjacent pairs. A MILP over
the pair-count matrix (with Euler-flow constraints and degree ≥ 2 for present
chars), seeded randomly and run 4× in parallel, recovered one consistent
pair matrix in 9 seconds.

Enumerating Euler trails in that multigraph from `{` to `}` gave 72 candidate
bodies (all sharing the same pair-count matrix, so pair data cannot separate them).
I disambiguated with **ligature probes**: a font mapping chosen substrings to
custom-width glyphs, measured through the same cursor channel.

- Probe 1 (`curs0r_kn0ws` → 0 units, `kn0ws_curs0r` → 15px) gave x=566,
  proving `curs0r_kn0ws` is present (rules out `kn0ws_curs0r`).
- Probe 2 (`th3_th3` → 0, `kn0ws_th3` → 0) gave x=536, proving `kn0ws_th3`
  is present, which selects `th3_curs0r_kn0ws_th3_w4y` over
  `th3_th3_curs0r_kn0ws_w4y`.

### 4. Detours and fixes

- Early attempts using plain advances and no iframe pinning gave inconsistent
  samples — the click sometimes missed the iframe (y changed from 142 to 78).
  Fixed by `overflow:hidden` + a 1200px iframe.
- A bad review loop uploaded a new font asset per measurement and hit the
  32-file project limit (413). Fixed by always reusing one filename
  (`probe.ttf`); uploads replace it, and every review uses a fresh browser context.
- The per-account review limit (120/hour, 429) hit near the end. Fixed by
  creating a second account + video and continuing the same RNG stream.
- I burned a lot of CPU on a 1521-variable joint ILP and a 6-hour Euler
  enumeration before realizing the multiset needed ~38 equations, not 12.
  The final light solver takes seconds.

---

## Flag

```
shellmates{th3_curs0r_kn0ws_th3_w4y}
```

## Files

All scripts, the source, the collected `measurements.json` and this writeup
are in `Bsides Algiers 2026/cursor-parallax/`. Key ones:

- `gen_font.py` — build TTF with chosen advances and pair kerning
- `measure_kern.py` / `review_measure.py` — one measurement per review
- `collect_resume.py` / `run_remote.py` — collection (resumable)
- `finish_light.py` — CP-SAT counts → parallel MILP pairs → Euler trails
- `gen_lig_font.py` / `verify_order.py` / `verify_order2.py` — ligature probes that pinned the exact word order
- `writeup-cursor-parallax.md` — this file
