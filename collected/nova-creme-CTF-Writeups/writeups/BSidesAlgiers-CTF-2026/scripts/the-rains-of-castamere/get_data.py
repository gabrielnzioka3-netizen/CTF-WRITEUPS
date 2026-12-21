#!/usr/bin/env python3
"""Connect to the service, grab one instance's parameters and all 5 hints."""
import socket, re, json

HOST = "crypto-the-rains-of-castamere.challenges.bsides.shellmates.club"
PORT = 11102

s = socket.create_connection((HOST, PORT), timeout=10)
f = s.makefile("rwb", buffering=0)

def read_until(prompt=b"> "):
    data = b""
    while not data.endswith(prompt):
        c = f.read(1)
        if not c:
            break
        data += c
    return data.decode(errors="replace")

read_until()  # initial banner/prompt
out = {}
for choice in ["1"] + ["2"] * 5:
    f.write((choice + "\n").encode())
    resp = read_until()
    print(f"--- choice {choice} ---")
    print(resp)
    if choice == "1":
        out["mod"] = int(re.search(r"mod = (\d+)", resp).group(1))
        rows = re.findall(r"\[([0-9, ]+)\]", resp)
        out["M"] = [[int(x) for x in r.split(",")] for r in rows[:4]]
        out["ciphertext"] = re.search(r"ciphertext = ([0-9a-f]+)", resp).group(1)
    else:
        a = [int(x) for x in re.search(r"a = \[([0-9, ]+)\]", resp).group(1).split(",")]
        hint = int(re.search(r"hint = (\d+)", resp).group(1))
        out.setdefault("hints", []).append({"a": a, "hint": hint})

json.dump(out, open("instance.json", "w"), indent=2)
print("saved instance.json")
