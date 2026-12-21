---
title: "The Illegal Flag"
ctf: "MCTF 2026"
date: 2026-11-22
category: crypto
difficulty: hard
points: 1000
flag_format: "MCTF26{...}"
---

# The Illegal Flag

## Summary

The "ciphertext" is a single huge integer that is actually an ELF binary. The binary
XOR-decodes the flag from its own data section.

## Solution

### Step 1: Recognize the blob

```python
s = open('illegal_flag').read().strip()
n = int(s)
print(len(s), n.bit_length())              # 3788 12583
b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
print(b[:16].hex())                        # 7f454c46...  = ELF magic
open('flag.elf', 'wb').write(b)
```

### Step 2: Inspect the ELF

```bash
file flag.elf
readelf -h flag.elf
readelf -lS flag.elf
```

### Step 3: Disassemble and XOR statically

```bash
objdump -D -b binary -m i386:x86-64 --start-address=0x120 --stop-address=0x16c flag.elf
xxd -s 0x180 -l 0x25 flag.elf
```

```python
python3 -c "d=open('flag.elf','rb').read()[0x180:0x180+0x25]; print(bytes(b^0x5a for b in d).decode())"
```

## Flag

```
MCTF26{Y0u_w0uld_n07_d0wnl04d_a_fl4g}
```
