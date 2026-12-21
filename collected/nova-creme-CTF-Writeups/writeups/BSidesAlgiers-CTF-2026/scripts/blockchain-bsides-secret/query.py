#!/usr/bin/env python3
"""Query the deployed instance: addresses, storage, code."""
import json, requests
from web3 import Web3

cred = json.load(open("instance_credentials.json"))
d = {}
for v in cred.values():
    if isinstance(v, dict):
        d.update(v)
origin = "https://blockchain-bsides-secret.challenges.bsides.shellmates.club"
rpc = d["RPC_URL"].replace("{ORIGIN}", origin)
w3 = Web3(Web3.HTTPProvider(rpc))
print("connected:", w3.is_connected())

setup = Web3.to_checksum_address(d["SETUP_CONTRACT_ADDR"])
player = Web3.to_checksum_address(d["WALLET_ADDR"])

sel = lambda sig: w3.keccak(text=sig)[:4].hex()
for name in ["TARGET()", "PLAYER()", "isSolved()"]:
    try:
        res = w3.eth.call({"to": setup, "data": "0x" + sel(name)})
        print(name, "->", res.hex())
    except Exception as e:
        print(name, "ERR", e)

target_raw = w3.eth.call({"to": setup, "data": "0x" + sel("TARGET()")})
target = Web3.to_checksum_address("0x" + target_raw[-20:].hex())
print("TARGET:", target)

for slot in range(5):
    try:
        v = w3.eth.get_storage_at(target, slot)
        print("slot", slot, v.hex())
    except Exception as e:
        print("slot", slot, "ERR", e)

code = w3.eth.get_code(target)
print("code len:", len(code))
open("target_code.hex", "w").write(code.hex())
json.dump({"rpc": rpc, "setup": setup, "player": player, "target": target},
          open("addresses.json", "w"), indent=2)
