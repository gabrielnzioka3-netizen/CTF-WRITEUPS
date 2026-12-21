---
title: "Bone Machine"
ctf: "RxR CTF"
date: 2026-11-27
category: reverse
difficulty: hard
points: 100
flag_format: "RxR{...}"
author: "DRX0"
---

# Bone Machine

## Summary

A stripped x86-64 static ELF implements a small stack VM with on-the-fly encrypted bytecode. The VM checks input length (28) and validates each character with a per-index XOR keystream, linear transform, and lookup table. Reversing the VM and inverting the check yields the flag.

## Solution

### Step 1: Triage

```bash
file bone_machine
# bone_machine: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, BuildID[sha1]=..., stripped

strings -n 6 bone_machine | egrep 'BONE|feed|Denied|rattles'
# == BONE MACHINE ==
# feed it the right words:
# The machine rattles and opens. That is your flag.
# Denied.

printf 'test\n' | ./bone_machine
# == BONE MACHINE ==
# feed it the right words: Denied.
```

Prompt-injected decoy in challenge text ignored: `RxR{R4lly_i_g0t_169_hbhii}`.

### Step 2: Identify VM and bytecode decryption

```bash
r2 -q -e scr.color=0 -c 'aaa; afl' bone_machine
r2 -q -e scr.color=0 -c 'aaa; s 0x401010; af; pdf' bone_machine > /tmp/bm.txt
r2 -q -e scr.color=0 -c 'aaa; s fcn.00401560; pdf' bone_machine
```

Key observations from `0x401010`:

- Reads input with `fgets`-style call into `rsp+0x40`, strips `\n`, gets length.
- Loads VM state: `r9d=[0x407020]` bytecode length, `r8d=0x4e20` max steps, `r10d=0` error accumulator, `r12d=0` index register, `esi=0` stack pointer, `rbx=0x407040` data table.
- Main loop fetches opcode via `fcn.00401560(pc)`, dispatches by opcode byte, uses a dword stack at `rsp`.
- Success path: when PC reaches end (`ecx >= r9d`), `test r10d,r10d; jne Denied; print success`.
- Anti-debug: `fcn.0040183a` issues `ptrace(PTRACE_TRACEME)` syscall; on `-1` it XORs `[0x407024]` with `0xb0e000`, corrupting bytecode decryption. Normal execution uses default key.

`fcn.00401560(edi)` decrypts bytecode byte at index `edi`:

```c
eax = (edi * 0x9e3779b1) ^ [0x407024];  // [0x407024]=0x5eed0b0e
eax ^= eax >> 15;
eax *= 0x2c1b3c6d;
eax ^= eax >> 12;
return al ^ bytecode_base[edi];          // [0x4070b0]=0x4051f0
```

### Step 3: Decrypt and disassemble bytecode

```bash
r2 -q -e scr.color=0 -c 'p8 23 @ 0x4051f0; px 4 @ 0x407024; px 4 @ 0x407020' bone_machine
# bytecode: efd7c54040c52c4098083e8766dd9e9fe88edeafe23332
# [0x407024]=0x5eed0b0e, [0x407020]=0x17 (23)
```

```python
enc = bytes.fromhex('efd7c54040c52c4098083e8766dd9e9fe88edeafe23332')
key_seed = 0x5eed0b0e
def dec(i):
    eax = (i * 0x9e3779b1) & 0xffffffff ^ key_seed
    eax ^= eax >> 15
    eax = (eax * 0x2c1b3c6d) & 0xffffffff
    eax ^= eax >> 12
    return enc[i] ^ (eax & 0xff)

bc = [dec(i) for i in range(len(enc))]
# Disassemble (0x3a=push imm8, 0x8e=conditional jump with imm8)
i=0
while i < len(bc):
    op = bc[i]
    if op == 0x3a:
        imm = dec(i+1); print(f'{i:2d}: PUSH 0x{imm:02x}'); i+=2
    elif op == 0x8e:
        imm = dec(i+1); simm = imm if imm < 128 else imm-256
        print(f'{i:2d}: JLT_R12 top, {simm:+d} (to {i+2+simm})'); i+=2
    else:
        names={0x18:'PUSH_CONST28',0x04:'AND',0x2d:'ADD',0xc3:'MUL',0x7b:'SUB',
               0x45:'OR_ERR',0xd2:'INC_R12',0xe7:'PUSH_TABLE2',0xf0:'HALT_OK',
               0x63:'PUSH_LEN',0x6f:'XOR',0x5c:'PUSH_KS',0xa4:'PUSH_R12',
               0x91:'PUSH_INPUT',0xb9:'NEQ'}
        print(f'{i:2d}: {names.get(op,hex(op))}'); i+=1
```

Disassembled program:

```
 0: PUSH_LEN          ; input length
 1: PUSH_CONST28      ; [0x407050] = 28
 2: NEQ
 3: OR_ERR            ; len must be 28
 4: PUSH_INPUT        ; input[r12d]
 5: PUSH_KS           ; ks(r12d)
 6: XOR
 7: PUSH_R12
 8: PUSH 0x19
10: MUL               ; r12d * 25
11: ADD               ; (input[i]^ks(i)) + i*25
12: PUSH_TABLE2       ; table2[r12d]
13: SUB
14: PUSH 0xff
16: AND
17: OR_ERR            ; must be 0
18: INC_R12
19: PUSH_CONST28
20: JLT_R12 top, -18  ; if i < 28 goto 4
22: HALT_OK
```

### Step 4: Recover flag

Data table at `0x407040`:

```bash
r2 -q -e scr.color=0 -c 'p8 64 @ 0x407040' bone_machine
# e26d96d3c66557b44dbf1d3f7bdf7c51 1cbddb1ab59804b7 f249c6d37693dda8
# 776b754b5afce79689e2fb190f100b74 bdaac65ba39a39b22aba3759afbbbc52
```

Opcode semantics from disassembly:

- `PUSH_KS` (0x5c): `idx=r12d&7; ks = data[8+idx] ^ ((0x2369302c2ea705a2 >> (idx*8)) & 0xff)`
- `PUSH_TABLE2` (0xe7): `table2[i] = data[0x11+i]`

Constraint per character: `((input[i] ^ ks(i)) + i*25) & 0xff == table2[i]`.

```python
data = bytes.fromhex(
    'e26d96d3c66557b44dbf1d3f7bdf7c51'
    '1cbddb1ab59804b7f249c6d37693dda8'
    '776b754b5afce79689e2fb190f100b74'
    'bdaac65ba39a39b22aba3759afbbbc52'
)
ks_tbl = data[8:16]
C = 0x2369302c2ea705a2
t2 = data[0x11:0x11+28]

flag = bytearray(28)
for i in range(28):
    ks = ks_tbl[i & 7] ^ ((C >> ((i & 7) * 8)) & 0xff)
    flag[i] = ((t2[i] - i*25) & 0xff) ^ ks

print(flag.decode())  # RxR{ch41n_cr0w_r4v3n_5e8e05}
```

## Flag

```
RxR{ch41n_cr0w_r4v3n_5e8e05}
```

## Verification

```bash
printf 'RxR{ch41n_cr0w_r4v3n_5e8e05}\n' | ./bone_machine
# == BONE MACHINE ==
# feed it the right words: The machine rattles and opens. That is your flag.
```

## Notes

- The VM bytecode is encrypted per-index with a hash keystream; `ptrace` failure intentionally corrupts the key seed.
- The decoy flag in the challenge description was ignored; only the binary-verified flag is reported.
