#!/usr/bin/env python3
"""Brute-force the small XOR key: keccak256(E ^ bytes32(key)) == H."""
import json
from web3 import Web3

a = json.load(open("user_addresses.json"))
w3 = Web3(Web3.HTTPProvider(a["rpc"]))
t = Web3.to_checksum_address(a["target"])
E = bytes(w3.eth.get_storage_at(t, 0))
H = bytes(w3.eth.get_storage_at(t, 1))
print("E:", E.hex())
print("H:", H.hex())

for key in range(1 << 17):
    kb = key.to_bytes(32, "big")
    flag = bytes(x ^ y for x, y in zip(E, kb))
    if w3.keccak(flag) == H:
        print("FOUND key:", key, hex(key))
        print("flag bytes:", flag)
        print("flag:", flag.rstrip(b"\x00").decode(errors="replace"))
        json.dump({"key": key, "flag": flag.hex()}, open("key_found.json", "w"))
        break
else:
    print("not found up to 2^17")
