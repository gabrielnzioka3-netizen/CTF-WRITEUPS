#!/usr/bin/env python3
"""Full solve: PoW -> launch -> brute small XOR key -> talk(key) -> /flag.

The target stores encryptedFlag = flag ^ bytes32(small_key) and
hashedFlag = keccak256(flag).  encryptedFlag differs between instances only
in its low bytes, so the key is a small integer; brute force it, then call
talk(key) and the platform hands out the flag.
"""
import json, subprocess, requests
from web3 import Web3
from eth_account import Account

BASE = "https://blockchain-bsides-secret.challenges.bsides.shellmates.club"
s = requests.Session()
s.get(BASE + "/")

# 1. proof of work
chal = s.get(BASE + "/challenge").json()["challenge"]
sol = subprocess.check_output(["./redpwnpow", chal], text=True).strip()
print("solution:", s.post(BASE + "/solution", json={"solution": sol}).text)

# 2. launch instance
r = s.post(BASE + "/launch")
cred = {}
for v in r.json().values():
    if isinstance(v, dict):
        cred.update(v)
json.dump(cred, open("last_instance.json", "w"), indent=2)
print("instance launched")

# 3. connect and read the target's storage
w3 = Web3(Web3.HTTPProvider(cred["RPC_URL"].replace("{ORIGIN}", BASE)))
setup = Web3.to_checksum_address(cred["SETUP_CONTRACT_ADDR"])
sel = lambda sig: "0x" + w3.keccak(text=sig)[:4].hex()
target = Web3.to_checksum_address("0x" + w3.eth.call({"to": setup, "data": sel("TARGET()")})[-20:].hex())
E = bytes(w3.eth.get_storage_at(target, 0))
H = bytes(w3.eth.get_storage_at(target, 1))
print("target:", target)

# 4. brute-force the small key
key = None
for k in range(1 << 17):
    if w3.keccak(bytes(x ^ y for x, y in zip(E, k.to_bytes(32, "big")))) == H:
        key = k
        break
print("key:", key, hex(key) if key is not None else "")
assert key is not None

# 5. talk(key)
acct = Account.from_key(cred["PRIVKEY"])
tx = {
    "to": target, "from": acct.address,
    "data": sel("talk(bytes32)") + key.to_bytes(32, "big").hex(),
    "gas": 200000, "gasPrice": w3.eth.gas_price,
    "nonce": w3.eth.get_transaction_count(acct.address),
    "chainId": w3.eth.chain_id,
}
signed = w3.eth.account.sign_transaction(tx, cred["PRIVKEY"])
rc = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(signed.raw_transaction))
print("tx status:", rc.status)

# 6. flag
print("isSolved:", int.from_bytes(w3.eth.call({"to": setup, "data": sel("isSolved()")}), "big"))
r = s.get(BASE + "/flag")
print("FLAG:", r.status_code, r.text)
