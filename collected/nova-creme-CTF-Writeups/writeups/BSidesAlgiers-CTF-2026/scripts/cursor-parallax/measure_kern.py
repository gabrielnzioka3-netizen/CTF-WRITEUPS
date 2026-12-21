#!/usr/bin/env python3
"""Run one kerning measurement against the live challenge.

Builds a font (all chars 10px advance, per-pair kerning k px), uploads it to
video 57, sets it as the theme, submits a review, and returns the recorded
cursor sample x.

With iframe_x = 94 + W_text and W_text = 36*10 + sum(k over all adjacent
pairs), the recorded x is:

    x = 900 - iframe_x = 446 - sum(k)
"""
import requests
from gen_font import build
from review_measure import measure

WEB = 'https://web-cursor-parallax.challenges.bsides.shellmates.club'


def measure_kern(kern_px, name=None, video_id=57, account='account.txt'):
    """kern_px: dict[(c1,c2)] -> integer px (even values keep units integral)."""
    name = name or 'probe.ttf'  # one reusable asset: uploads replace it
    kern_units = {(a, b): int(round(v * 50)) for (a, b), v in kern_px.items() if v}
    build(lambda c: 500, name, kern=kern_units)

    user, pw = open(account).read().split()
    s = requests.Session()
    s.post(WEB + '/login', data={'username': user, 'password': pw})
    with open(name, 'rb') as fh:
        r = s.post(f'{WEB}/studio/videos/{video_id}/assets',
                   files={'files': (name, fh.read(), 'font/ttf')})
    assert r.status_code == 200, r.status_code

    css = (f'@font-face{{font-family:probe;src:url(/assets/{video_id}/{name})}}'
           ' .audit-mark{font-family:probe !important;font-size:20px !important}'
           ' .audit-label,.audit-note{display:none !important}'
           ' html,body{overflow:hidden !important}'
           ' .review-attachment{flex-basis:1200px !important;width:1200px !important}'
           ' .review-attachment iframe{width:1200px !important}')
    res = measure(css, video_id=video_id, account=account)
    if res is None:
        return None
    x, y, status = res
    return x, y


if __name__ == '__main__':
    print(measure_kern({}))
