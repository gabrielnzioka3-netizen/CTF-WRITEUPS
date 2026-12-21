---
title: "Gadget's Crackme"
ctf: "L3m0nCTF"
date: 2026-11-29
category: reverse
difficulty: easy
points: 125
flag_format: "L3m0n{...}"
author: "novacreme"
---

# Gadget's Crackme

## Summary

`gadgets_crackme` is a non-stripped x86-64 ELF that asks for a 39-character key-code at the `[Gadget's Workshop] Insert the key-code:` prompt. The check routine requires an exact input length of `0x27` (39) characters and compares each byte against a fixed lock table XORed with a single-byte key (`0x05`).

## Solution

### Step 1: Triage

```bash
file gadgets_crackme
nm gadgets_crackme | grep -i lock
objdump -d -M intel --no-show-raw-insn --disassemble=check gadgets_crackme
```

The binary is **not stripped**, so the comparison routine is directly recoverable. `check` takes the input buffer and requires `strlen(input) == 0x27`; then it walks all 39 bytes comparing:

```c
if (input[i] != (lock[i] ^ 0x05))
    return 0;   /* *BZZT* Wrong key-code. */
```

### Step 2: Recover the key-code

The lock table is a local buffer in the `.data` section at virtual address `0x404060` (file offset `0x3060`), holding 39 bytes.

```bash
python3 - <<'PY'
d = open('gadgets_crackme', 'rb').read()
lock = d[0x3060:0x3060 + 0x27]
print(''.join(chr(b ^ 0x05) for b in lock))
PY
```

The decoded string starts with `L3m0n{`, confirming both the key (`0x05`) and the offset.

### Step 3: Verify

```bash
echo 'L3m0n{ab2434bb9a56f5a72e6975e42cc3314c}' | ./gadgets_crackme
```

Output:

```text
*click* The lock opens. That key-code is the flag!
```

## Flag

```
L3m0n{ab2434bb9a56f5a72e6975e42cc3314c}
```
