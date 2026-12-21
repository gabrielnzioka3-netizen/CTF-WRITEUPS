#!/usr/bin/env python3
"""Solve PoW, submit, launch instance, print credentials."""
import json, subprocess, requests

BASE = "https://blockchain-bsides-secret.challenges.bsides.shellmates.club"
s = requests.Session()

r = s.get(BASE + "/challenge")
print("challenge:", r.status_code, r.text[:200])
chal = r.json()["challenge"]
sol = subprocess.check_output(["./redpwnpow", chal], text=True).strip()
print("solution len:", len(sol))

r = s.post(BASE + "/solution", json={"solution": sol})
print("solution:", r.status_code, r.text[:300])

r = s.post(BASE + "/launch")
print("launch:", r.status_code, r.text[:2000])
try:
    data = r.json()
    json.dump(data, open("instance_credentials.json", "w"), indent=2)
    print("saved instance_credentials.json")
except Exception as e:
    print("json error", e)

r = s.get(BASE + "/status")
print("status:", r.status_code, r.text[:300])

# save cookies for later
json.dump(s.cookies.get_dict(), open("session_cookies.json", "w"), indent=2)
