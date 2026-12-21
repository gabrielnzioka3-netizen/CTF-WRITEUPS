# The BSides Secret (blockchain) — BSides Algiers 2026

**Category:** web3 / blockchain
**Given:** `BSidesSecret.sol`, `Setup.sol`, platform at
`https://blockchain-bsides-secret.challenges.bsides.shellmates.club/`
**Flag:** `shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}`

---

## The mess, in order

### 1. Reading the contracts

`Setup` deploys `BSidesSecret(encryptedFlag_, hashedFlag_)` and `isSolved()` just
checks `TARGET.solver() == PLAYER`. The target:

```solidity
bytes32 private encryptedFlag;   // slot 0
bytes32 private hashedFlag;      // slot 1
address public solver;          // slot 2

function talk(bytes32 key) external {
    bytes32 flag = key ^ encryptedFlag;
    if (keccak256(abi.encode(flag)) == hashedFlag) {
        solver = msg.sender;
        emit Voice(5);
    } else {
        emit Voice(block.timestamp % 5);
    }
}
```

So: `flag = key ^ encryptedFlag` and `keccak256(flag) == hashedFlag`. Both
stored values are readable from chain storage, so I only need to find `key`.
`whisperLegacyABI` and the "legacy ABI / encrypted value is a digest" comments
are pure noise (I initially wondered whether `whisperLegacyABI` could write
storage via some ABI weirdness — it can't, it only emits an event).

### 2. Getting an instance

The site is a Next.js app. The frontend JS showed the API surface:
`/challenge`, `/solution`, `/launch`, `/kill`, `/status`, `/flag`, `/data`.
Flow is: solve a redpwn PoW (`curl -sSfL https://pwn.red/pow | sh -s <challenge>`),
POST the solution, then POST `/launch` to get credentials
(`RPC_URL`, `PRIVKEY`, `SETUP_CONTRACT_ADDR`, `WALLET_ADDR`).

First stumble: I got a 401 from `/status` until I realized the PoW/session
cookie matters, and then a second stumble: `/flag` also needs the *same*
session cookie that launched the instance. My first on-chain solve was done in
a session whose cookies I had already thrown away, so `/flag` answered 401/403
even though `isSolved()` was 1 on chain. Annoying but fair.

Another stumble: an ad-hoc script called `TARGET()` with a 2-byte selector
(`w3.keccak(text='TARGET()')[:2]`) instead of 4 bytes and got
`ContractLogicError: execution reverted ('0x')`. Use `[:4]` always.

### 3. The actual crypto bit

Reading the target's storage:

```
slot 0 (encryptedFlag) = 1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e24112f078
slot 1 (hashedFlag)    = 64f1e50dc595df8beb7ba7bde64a40c3fdf604a1795a21245e1475ef75032941
```

I first tried "smart" guesses for the key: zero, `hashedFlag` itself,
`keccak(encryptedFlag)`, `keccak("shellmates")`, the player address, etc. All
wrong. The thing that cracked it: I launched a second instance and compared.
`hashedFlag` was **identical**, and `encryptedFlag` differed only in its
**last two bytes**. XOR with a small integer only touches the low bytes, so
the key is a small int. Brute force `key < 2^17` checking
`keccak256(E ^ key) == H`:

- instance A: key `0xeeb4`
- instance B (the one that counted): key `0x7e56`

Both instances share the same underlying flag, only the key is randomized.

Side note: the recovered 32-byte preimage prints like garbage
(`\x1c\x1a\xa3...`). That's expected: the preimage is not the flag text but
`keccak256(flag_string)` itself. The scheme is a double commitment:
`encryptedFlag = keccak(flag) ^ small_key` and `hashedFlag = keccak(keccak(flag))`.

That gives a way to *verify* any candidate flag string off-chain:

```
E ^ key == keccak256(candidate)   and   keccak256(E ^ key) == hashedFlag
```

For `shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}` this holds exactly
(`E ^ 0xeeb4 = 1c1aa390...120b54 = keccak256(flag)`), so the string is the
committed secret, not a decoy.

### 4. Sending it and claiming the flag

`talk(key)` from the player wallet, then read `/flag` with the same session:

```
tx status: 1
isSolved: 1
FLAG: 200 {"flag":"shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}","message":"Congratulations!"}
```

---

## Scripts

All in this folder. `solve_full.py` is the one-shot: PoW → launch → read
slots → brute key → `talk` → `/flag`.

### `solve_full.py`

```python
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
```

### Output (real run)

```
solution: {"message":"Challenge solved successfully"}
instance launched
target: 0xa281f17547c21E99648B6b94e6d9dcb0e0934d16
key: 32342 0x7e56
tx status: 1
isSolved: 1
FLAG: 200 {"flag":"shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}","message":"Congratulations!","success":true}
```

### Supporting scripts in this folder

- `get_instance.py` / `query.py` / `solve_onchain.py` / `bruteforce_key.py` —
  the incremental versions I built while exploring (launch, read storage,
  brute force, send tx).
- `redpwnpow` — the PoW solver binary.
- `page.js` + Next.js chunks — frontend recon that revealed the API routes.

---

## Lessons

- Read storage directly before assuming you need to call view functions.
- Compare two instances: the *difference* between freshly randomized deployments
  leaks exactly what is (and isn't) randomized. Here it proved the XOR key was tiny.
- `/flag` is session-bound; keep the same `requests.Session` from launch to claim.
- 4-byte selectors. Always.
