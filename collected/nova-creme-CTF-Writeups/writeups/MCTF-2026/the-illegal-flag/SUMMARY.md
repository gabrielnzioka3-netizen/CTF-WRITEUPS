# The Illegal Flag
* **Platform/Event:** Mārtiņa-CTF 2026
* **Category:** Crypto
* **Difficulty:** Hard
* **Flag:** `MCTF26{Y0u_w0uld_n07_d0wnl04d_a_fl4g}`

## Objective
The "ciphertext" is a single huge integer that is actually an ELF binary. The binary
XOR-decodes the flag from its own data section.

## Reconnaissance & Methodology
1. The file is one decimal number (3,788 digits, 12,583 bits). Convert it to bytes and look
   at the header:
   ```python
   s = open('illegal_flag').read().strip()
   n = int(s)
   print(len(s), n.bit_length())              # 3788 12583
   b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
   print(b[:16].hex())                        # 7f454c46...  = ELF magic
   open('flag.elf', 'wb').write(b)
   ```
2. Identify and inspect it. It's a 1,573-byte static x86-64 binary with 76 bytes of code and
   37 bytes of `.rodata`.
3. Disassemble the code without running it. It XORs each of the 37 bytes at `.rodata` (file
   offset 0x180) with 0x5a, writes them to stdout, prints a newline and exits.
   ```bash
   objdump -D -b binary -m i386:x86-64 --start-address=0x120 --stop-address=0x16c flag.elf
   xxd -s 0x180 -l 0x25 flag.elf
   ```

## Solution & Exploitation

Apply the same XOR statically:

```python
python3 -c "d=open('flag.elf','rb').read()[0x180:0x180+0x25]; print(bytes(b^0x5a for b in d).decode())"
```

## Takeaway

If a big integer or blob has no key or parameters, check whether it's a file in disguise
(to_bytes, then file) before assuming RSA.

## Flag

```
MCTF26{Y0u_w0uld_n07_d0wnl04d_a_fl4g}
```
