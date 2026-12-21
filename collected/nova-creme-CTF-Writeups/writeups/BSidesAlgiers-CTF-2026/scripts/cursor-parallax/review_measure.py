#!/usr/bin/env python3
"""Submit a review with a given theme CSS and read back the recorded cursor sample.

The bot clicks at a fixed (900,466); the click lands inside the player iframe,
so the recorded pointer sample is (900 - iframe_x, 466 - iframe_y).
"""
import sys, time, requests

WEB = 'https://web-cursor-parallax.challenges.bsides.shellmates.club'


def session(account='account.txt'):
    user, pw = open(account).read().split()
    s = requests.Session()
    s.post(WEB + '/login', data={'username': user, 'password': pw})
    return s


def measure(css, video_id=57, wait=60, account='account.txt'):
    s = session(account)
    before = {j['id'] for j in s.get(f'{WEB}/api/studio/videos/{video_id}/reviews').json()['jobs']}
    r = s.post(f'{WEB}/studio/videos/{video_id}/theme', data={'theme': css})
    assert r.status_code == 200, r.status_code
    r = s.post(f'{WEB}/studio/videos/{video_id}/submit')
    assert r.status_code == 200, r.status_code
    deadline = time.time() + wait
    time.sleep(3)
    while time.time() < deadline:
        jobs = s.get(f'{WEB}/api/studio/videos/{video_id}/reviews').json()['jobs']
        new = [j for j in jobs if j['id'] not in before]
        if new:
            job = new[0]
            csv = s.get(f'{WEB}/api/studio/videos/{video_id}/events.csv').text
            rows = [ln for ln in csv.splitlines()[1:] if ln]
            for row in rows:
                f = row.split(',')
                if len(f) >= 9 and f[8].startswith(job['id'][:12]):
                    if f[3] == 'move':
                        return int(f[5]), int(f[6]), job['status']
                    if f[3] == 'load' and job['status'] == 'done':
                        return None  # no move recorded (click missed iframe)
        time.sleep(2)
    return None


if __name__ == '__main__':
    css = sys.stdin.read()
    print(measure(css))
