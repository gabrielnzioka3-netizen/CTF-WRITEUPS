#!/usr/bin/env python3
"""Space Miner: the mission server trusts a client-supplied score.

1. GET /token with User-Agent: SpaceMiner
2. POST /score with Authorization: Bearer <token> and score=<u16>
3. Any score >= 1000 returns the flag.
"""
import json
import requests

BASE = 'http://reverse-spaceminer.challenges.bsides.shellmates.club:11500'
H = {'User-Agent': 'SpaceMiner'}

token = requests.get(BASE + '/token', headers=H, timeout=10).json()['token']
print('token:', token)
r = requests.post(BASE + '/score', headers={**H, 'Authorization': 'Bearer ' + token},
                  data={'score': 1000}, timeout=10)
print('status:', r.status_code)
print('response:', r.text)
print('FLAG:', r.json()['flag'])
