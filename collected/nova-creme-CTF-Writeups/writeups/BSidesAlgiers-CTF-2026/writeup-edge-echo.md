# Edge Echo — BSides Algiers 2026

**Category:** reverse (PE injector + shellcode + RC4)
**Given:** `edge_echo(1).exe` (PE32+ x64, 30 KB)
**Flag:** `shellmates{3dg3_3ch03s_p0st_1337}`

---

## The trail

### 1. What the binary does

`file`: PE32+ console x64, stripped to external PDB. Imports are the tell:

```
KERNEL32.dll: CloseHandle, CreateRemoteThread, CreateToolhelp32Snapshot,
              ExitProcess, GetProcessHeap, HeapAlloc, HeapFree, OpenProcess,
              Process32First, Process32Next, VirtualAllocEx, VirtualProtectEx,
              WaitForSingleObject, WriteProcessMemory
```

No network APIs, no output APIs — this is a **process injector**. No plaintext
flag strings (`strings -el`, raw and ASCII, found only `msedge.exe`), so the
secret is inside the injected payload.

`.text` is tiny (0x3a0); `.rdata` is 0x5230 — the payload lives in `.rdata`.

### 2. Unwrapping the payload

`main` at RVA 0x1020:

1. `GetProcessHeap()` → `HeapAlloc(heap, 0, 0x51e0)` → buffer.
2. Decrypt loop: 16-byte XOR key at RVA 0x2000 (16 × `0x72` = `"rrrr…"`),
   ciphertext at RVA 0x2030, length 0x51e0, written into the heap buffer.
3. `CreateToolhelp32Snapshot` + `Process32First/Next`, comparing every
   `szExeFile` against `"msedge.exe"` at RVA 0x7220.
4. `OpenProcess(PROCESS_ALL_ACCESS)`, `VirtualAllocEx(..., 0x51e0, PAGE_READWRITE)`,
   `WriteProcessMemory`, `VirtualProtectEx(..., PAGE_EXECUTE_READ)`,
   `CreateRemoteThread(..., entry = payload+0x254, ...)`.

So I extracted and XOR-decrypted the 0x51e0-byte shellcode (`extract_shellcode.py`)
and started at offset 0x254.

### 3. Reading the shellcode

The shellcode is handsomely obfuscated but mechanical:

- API resolution by CRC32-style hash (poly `0x82f63b78`) walking the PEB —
  `GetProcAddress`/`LoadLibraryA`, then `ws2_32.dll`, `WSAStartup`, `socket`,
  `connect`, `send`, `WSASend`, `sendto`, plus VirtualAlloc/Protect,
  Thread32First/Next, Suspend/ResumeThread, Get/SetThreadContext — a reflective
  PE loader that loads two more modules (functions at 0xb42).
- Plaintext API names are at offsets 0x5000–0x5170.
- The narrative strings at 0x5108/0x5118 gave it away:

```
POST rc4_flag:
POST rc4_key:
```

So it assembles an HTTP-ish POST body and sends it to a local socket —
"speaking through Microsoft Edge" — with the flag RC4-encrypted.

### 4. The two-layer crypto

At shellcode offset 0x7ee the payload:

- reads a 4-byte xorshift seed at 0x51a8 (`c3 44 74 3a`),
- decrypts 46 bytes from 0x51ac with a xorshift32 PRNG:

  ```
  state ^= state << 13; state ^= state >> 17; state ^= state << 5
  out[i] = ((ror8(enc[i], 3) - i) ^ state) & 0xff
  ```

- the first 13 bytes of the result are the **RC4 key**: `3dg3_3ch0_k3y`;
- the remaining 33 bytes (hex-encoded into the `POST rc4_flag:` body) are the
  **RC4 ciphertext**.

Standard RC4 with that key decrypts the 33 bytes to the flag.

### 5. Wrong turns worth noting

- I first dumped `.rsrc` hoping for a flag — it's just the MinHook license.
- I first tried the byte-transform routine at shellcode offset 0x5 (key table
  at 0x5180) on the tail data — that's a different transform and produced
  garbage; the relevant routine is the xorshift at 0x7ee.
- The embedded sockaddr constants (ports 0x3905 and 0x697a) disagree with the
  flag's `1337`; the port constants are flavor, not part of the crypto.

---

## Solver

`solve.py` in this folder — full pipeline from the PE to the flag:

```python
#!/usr/bin/env python3
"""Edge_echo solver: extract, decrypt, RC4-unwrap the injected Edge shellcode."""
import struct
import pefile

pe = pefile.PE('edge_echo.exe')


def rva_to_off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    raise ValueError(hex(rva))


raw = open('edge_echo.exe', 'rb').read()
key16 = raw[rva_to_off(0x2000):rva_to_off(0x2000) + 16]          # all 0x72
enc = raw[rva_to_off(0x2030):rva_to_off(0x2030) + 0x51e0]
sc = bytes(c ^ key16[i % 16] for i, c in enumerate(enc))        # shellcode

seed = struct.unpack('<I', sc[0x51a8:0x51ac])[0]
blob_enc = sc[0x51ac:0x51ac + 46]


def ror8(v, n):
    return ((v >> n) | (v << (8 - n))) & 0xff


state = seed
blob = bytearray()
for i, c in enumerate(blob_enc):
    state ^= (state << 13) & 0xffffffff
    state &= 0xffffffff
    state ^= state >> 17
    state ^= (state << 5) & 0xffffffff
    state &= 0xffffffff
    blob.append(((ror8(c, 3) - i) ^ state) & 0xff)

key, ct = bytes(blob[:13]), bytes(blob[13:])


def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for c in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) % 256])
    return bytes(out)


print('RC4 key:', key.decode())
print('FLAG:', rc4(key, ct).decode())
```

Output:

```
RC4 key: 3dg3_3ch0_k3y
FLAG: shellmates{3dg3_3ch03s_p0st_1337}
```

## Lessons

- Process-injector stubs hide everything in the payload; extract and decrypt
  before looking for flags.
- Narrative strings ("POST rc4_flag:") are worth more than disassembly of a
  reflective loader — they tell you which cipher and where.
- When a blob decrypts to printable ASCII, check whether it splits into a key
  and a ciphertext.
