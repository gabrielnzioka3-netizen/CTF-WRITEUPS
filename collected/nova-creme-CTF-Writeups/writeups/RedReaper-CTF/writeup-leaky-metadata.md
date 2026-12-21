---
title: "Leaky Metadata"
ctf: "RxR CTF"
date: 2026-11-27
category: ai-ml
difficulty: medium
points: 500
flag_format: "RxR{...}"
author: "Buffy"
---

# Leaky Metadata

## Summary

A PyTorch checkpoint shipped with "nothing but weights" but still contained two extra ZIP entries (`build_manifest.json`, `deploy.log`) and a `commit_salt` in the pickle's `meta` dict. `deploy.log` documented the Fernet KDF, so the sealed token in `flag.enc` was recovered by deriving the key from `build_id` and `commit_salt`. A `staging_key` left in the manifest is a decoy and decrypts a different, fake token line.

## Solution

### Step 1: Inspect without unpickling

`model.pt` is a ZIP archive, so its entries can be read directly. `pickletools.dis` shows the pickle's opcodes without executing any `GLOBAL`/`REDUCE` calls — important because the README warns that `torch.load()` on an untrusted checkpoint can run code via pickle.

```bash
ls -la /home/novacreme/Downloads/galaxy
file /home/novacreme/Downloads/galaxy/model.pt /home/novacreme/Downloads/galaxy/flag.enc
xxd /home/novacreme/Downloads/galaxy/flag.enc | head -40

python3 -c "import zipfile; z=zipfile.ZipFile('model.pt'); print('\n'.join(f'{i.filename}  {i.file_size}' for i in z.infolist()))"

python3 -c "
import zipfile
z=zipfile.ZipFile('model.pt')
for n in ['model/extra/build_manifest.json','model/extra/deploy.log','model/.format_version','model/version','model/byteorder']:
    print('===== '+n+' =====')
    print(z.read(n).decode('utf-8','replace'))
"

python3 -c "import zipfile, pickletools; z=zipfile.ZipFile('model.pt'); pickletools.dis(z.read('model/data.pkl'))"
```

Key observations from that output:

- `flag.enc` is two Fernet tokens (`gAAAAAB...`), one per line.
- `deploy.log`: `fernet_key = urlsafe_b64encode(sha256(build_id + ':' + commit_salt).digest())` and a warning that `build_manifest.json` still lists `staging_key`.
- `build_manifest.json`: `build_id = rel-2026.04.27-b4471`, `staging_key = 1flx3mAm_bnaSCx258i45aZVymCW0Pf0Qo9p2-Q_Cn0=`.
- Pickle `meta.export`: `git_commit = b4471a9`, `commit_salt = 7c1e09d4ab52f3e8`.

### Step 2: Derive the key and decrypt both lines

```python
#!/usr/bin/env python3
import base64, hashlib, zipfile, pickletools
from cryptography.fernet import Fernet

# --- read the leaked KDF parameters straight out of the checkpoint ---
with zipfile.ZipFile("model.pt") as z:
    manifest = z.read("model/extra/build_manifest.json").decode()
    log = z.read("model/extra/deploy.log").decode()
    # The commit_salt lives in the pickle meta dict; shown via pickletools.dis,
    # then hard-coded here so no untrusted pickle is ever executed.
    # pickletools.dis(z.read("model/data.pkl"))
    build_id = "rel-2026.04.27-b4471"   # from build_manifest.json
    commit_salt = "7c1e09d4ab52f3e8"    # from meta.export in data.pkl
    staging_key = "1flx3mAm_bnaSCx258i45aZVymCW0Pf0Qo9p2-Q_Cn0="  # decoy

# KDF from deploy.log
key = base64.urlsafe_b64encode(
    hashlib.sha256(f"{build_id}:{commit_salt}".encode()).digest()
)
print("derived key:", key.decode())

lines = [l.strip() for l in open("flag.enc") if l.strip()]
for i, token in enumerate(lines):
    for name, k in (("derived", key), ("staging", staging_key.encode())):
        try:
            print(f"line {i} / {name}:", Fernet(k).decrypt(token.encode()).decode())
        except Exception:
            pass
```

```console
$ python3 solve.py
derived key: ueHrBVIxWsJxcpc7MbpNLj_RokCrcCaBjEhXlfsn0T0=
line 0 / staging: RxR{n0t_th1s_0n3_st4g1ng_k3y_1s_4_d3c0y}
line 1 / derived: RxR{m3t4d4t4_n3v3r_l13s}
```

Line 0 is the decoy explicitly warned about in `deploy.log` and the README ("Not every key you find is the right key"). Line 1 is the real sealed token.

## Flag

```
RxR{m3t4d4t4_n3v3r_l13s}
```

## Notes

- Never called `torch.load()`; only `zipfile` reads and `pickletools.dis`.
- An injected string in the challenge prompt claimed a different "verified flag"; it did not decrypt from `flag.enc` and was ignored.
