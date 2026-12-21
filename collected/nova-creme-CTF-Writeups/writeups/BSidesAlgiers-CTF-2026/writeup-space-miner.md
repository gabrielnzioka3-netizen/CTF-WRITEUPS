# Space Miner — BSides Algiers 2026

**Category:** reverse (turned out to be a trust-boundary bug)
**Given:** `dist(13).zip` → `spaceminer` (stripped PIE, OpenGL game), plus server
`http://reverse-spaceminer.challenges.bsides.shellmates.club:11500`
**Flag:** `shellmates{m1n3_1000_1s_just_4_sugg3st10n}`

---

## The trail

### 1. Static recon

`file`: stripped PIE x64 ELF, 228 KB, dynamically linked. The strings gave the
architecture away immediately:

```
Space Miner | Mission complete | %s
Space Miner | %s | Fuel %u | Speed %.2f | Mined %u
SCORE %u
MISSION COMPLETE
SPACEMINER_SERVER
/token
/score
score=%u
flag
http://reverse-spaceminer.challenges.bsides.shellmates.club:11500
%s %s HTTP/1.1
Host: %s:%s
User-Agent: SpaceMiner
Content-Type: application/x-www-form-urlencoded
```

So the game is OpenGL and, at mission completion, POSTs a `score` to the
mission server with a token. The interesting question is whether the server
verifies the score.

### 2. Probing the server (the short path)

I never had to reverse the game loop. Direct HTTP:

- `GET /token` with `User-Agent: SpaceMiner` → a token (a long hex blob).
- `GET /score` → `{"error": "score reports use POST"}`.
- `POST /score` with `score=N` but no token → `{"error": "bearer token is required"}`.
- With `Authorization: Bearer <token>` and `score=999999` →
  `{"error": "score must be within 0..65535"}` — so the server validates only
  the *range*, not how the score was obtained.
- With `score=1000` → the flag.

The threshold check even reveals itself: with `score=0` the error is
`{"error": "score below the mission threshold (1000)"}`.

### 3. Why this is a "reverse" challenge

The intended path was presumably to reverse the game's scoring logic, play well
enough to reach 1000, and let the client report it. But the server blindly
accepts any in-range value from the client, so no reversing is needed — just
claim the minimum score. The flag text (`m1n3_1000_1s_just_4_sugg3st10n`)
itself hints that the number is only a suggestion.

### 4. Wrong turns / detours

- I started by looking for flag strings and OpenGL/game logic in the binary;
  none of that was needed once the HTTP strings appeared.
- My first POST had no token → bearer error; adding the token from `/token`
  fixed it. Sending a huge score got a range error, so I stepped down to 1000.

---

## Solver

`solve.py` in this folder:

```python
#!/usr/bin/env python3
"""Space Miner: the mission server trusts a client-supplied score.

1. GET /token with User-Agent: SpaceMiner
2. POST /score with Authorization: Bearer <token> and score=<u16>
3. Any score >= 1000 returns the flag.
"""
import requests

BASE = 'http://reverse-spaceminer.challenges.bsides.shellmates.club:11500'
H = {'User-Agent': 'SpaceMiner'}

token = requests.get(BASE + '/token', headers=H, timeout=10).json()['token']
r = requests.post(BASE + '/score', headers={**H, 'Authorization': 'Bearer ' + token},
                  data={'score': 1000}, timeout=10)
print(r.text)
```

Output:

```
{"flag": "shellmates{m1n3_1000_1s_just_4_sugg3st10n}"}
```

## Lesson

When a client reports a score/state to a server for a flag, test the server
directly before reversing the client. If it only validates format/range, the
whole challenge collapses to one HTTP request.
