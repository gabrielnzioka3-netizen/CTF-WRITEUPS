#!/usr/bin/env python3
"""Send talk(key) and check isSolved()."""
import json
from web3 import Web3
from eth_account import Account

cred = json.load(open("user_instance.json"))
a = json.load(open("user_addresses.json"))
w3 = Web3(Web3.HTTPProvider(a["rpc"]))
key = json.load(open("key_found.json"))["key"]
acct = Account.from_key(cred["PRIVKEY"])
target = Web3.to_checksum_address(a["target"])

sel = "0x" + w3.keccak(text="talk(bytes32)")[:4].hex()
data = sel + key.to_bytes(32, "big").hex()
tx = {
    "to": target,
    "from": acct.address,
    "data": data,
    "gas": 200000,
    "gasPrice": w3.eth.gas_price,
    "nonce": w3.eth.get_transaction_count(acct.address),
    "chainId": w3.eth.chain_id,
}
signed = w3.eth.account.sign_transaction(tx, cred["PRIVKEY"])
h = w3.eth.send_raw_transaction(signed.raw_transaction)
r = w3.eth.wait_for_transaction_receipt(h)
print("tx:", h.hex(), "status:", r.status, "logs:", len(r.logs))
for lg in r.logs:
    print("  log:", lg["data"].hex())

setup = Web3.to_checksum_address(a["setup"])
res = w3.eth.call({"to": setup, "data": "0x" + w3.keccak(text="isSolved()")[:4].hex()})
print("isSolved:", int.from_bytes(res, "big"))
solver = w3.eth.call({"to": target, "data": "0x" + w3.keccak(text="solver()")[:4].hex()})
print("solver:", "0x" + solver[-20:].hex())
