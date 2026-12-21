#!/usr/bin/env python3
"""Resume margin collection on a fresh account/video after a 429."""
import json, random
from pipeline import ALPHA, prefix_k_sum, load_state, save_state, measure_remote

N_MARGIN = 38
st = load_state()
vid = json.load(open('video2.json'))['video']
rng = random.Random(7)
for _ in range(len(st['margin'])):
    {c: rng.choice([-4, -2, 0, 2, 4]) for c in ALPHA}

base = st['calib']
while len(st['margin']) < N_MARGIN:
    f = {c: rng.choice([-4, -2, 0, 2, 4]) for c in ALPHA}
    kern = {(a, b): f[a] for a in ALPHA for b in ALPHA if f[a]}
    x, y = measure_remote(kern, video_id=vid, account='account2.txt')
    y_body = (base - x) - prefix_k_sum(kern) - f['{']
    st['margin'].append({'f': f, 'y': y_body, 'x': x})
    save_state(st)
    print('margin', len(st['margin']) - 1, 'x', x, 'body', y_body, flush=True)
print('DONE', len(st['margin']), flush=True)
