# Gas Mirage — niteCTF 2026

Web3, 71 points on the scoreboard (my notes at the time said 50), flag format `nite{...}`. Flag: `nite{b0ul3vard_0f_br0k3n_0pc0de5}`. The handout was just runtime bytecode — no source, no ABI — so this was a "read the EVM by hand" puzzle with a gas twist.

## What I thought at first

I opened `attachments/gasmirage/bytecode.txt` (283-byte runtime, hex) expecting some normal storage or call-data check. Nope. Disassembling it shows the contract calls itself and picks one of two entry paths based on `CALLER == ADDRESS`:

```
0000: CALLER
0001: ADDRESS
0002: EQ
0003: PUSH2 0x00cb
0006: JUMPI          ; caller == self  -> inner path at 0xcb
...                  ; external call   -> outer path
```

- **Outer path (0x07–0xca)**
  - requires `CALLDATASIZE == 8`
  - computes a jump destination from the calldata and the gas delta of an `MSTORE`,
    then `JUMP`s there. This is the "gas puzzle".
  - at `0x48` it copies the 8 calldata bytes to memory and `CALL`s itself
    (so the inner path runs). It then checks that the gas left after the CALL
    falls in a 16-gas window derived from the calldata, and finally logs 33 bytes
    and `STOP`s.
- **Inner path (0xcb)**
  - requires `CALLER == ADDRESS`
  - validates a 24-bit relationship between the high/low halves of the 8-byte
    calldata, runs a short gas-burning loop, and returns.
  - The `CALL` must succeed (`CALL` returns 1) or the outer path reverts.

So I had three separate gates to satisfy before I'd see anything useful: the jump target, the inner check, and the gas window.

## The jump / gas puzzle

Let `x = CALLDATALOAD(0)` (8 calldata bytes, so `x = s << 192`).
Write `hi32 = s >> 32`, `lo32 = s & 0xffffffff`, `w = hi32 & 0x3ff`.

The code measures the gas cost of `SWAP2; MSTORE; GAS` using two `GAS`
instructions around an `MSTORE` at offset `32*w`. That delta is

```
g1 - g2 = 8 + (3 + memexp(w+1))
        = 11 + 3*w + floor((w+1)^2 / 512)
```

and the jump target is

```
dest = ((g1 - g2) ^ hi32 ^ 0x1ce0) & 0xffff
```

Here's the wrong turn: I initially assumed any `JUMPDEST` would do and tried to reason about the general case. That was wasted effort — only `0x48` is useful (all the other `JUMPDEST`s immediately revert). So I need `dest == 0x48`.

## The inner check

With `A = hi32 & 0xffff`, `b0 = lo32 & 0xff`, the inner path requires

```
(hi32 ^ (hi32 >> 8) ^ (b0 * 0x010101)) & 0xffffff  ==  lo32 >> 8
```

This one's actually underdetermined in my favour. Given any `hi32` and `b0`, set

```
left = (hi32 ^ (hi32 >> 8) ^ (b0 * 0x010101)) & 0xffffff
lo32 = (left << 8) | b0
```

so the check is always satisfiable; `b0` just controls how long the inner gas loop runs.

## The 16-gas window

After the self-`CALL` the outer path requires

```
(hi32 >> 16)  <  g3  <  (hi32 >> 16) + 16
```

where `g3` is the gas remaining right after the `CALL`. I.e. the top 16 bits of the
calldata encode the expected post-call gas, and the transaction gas limit must be
tuned so the leftover lands inside that 16-gas window. This was the fiddly part — getting a value that satisfies the jump and the inner check is one thing, getting the post-call gas to land in a 16-wide band is another.

## Recovering the flag

The logged 33 bytes are

```
keccak( A_as_32_bytes ) ^ 0xf6670fd53daa83754e9d500ce3cba103c5214a8f6721486f38f9ea31ef445e63
|| (keccak(keccak(A)) >> 248) ^ 0xcd
```

Brute-forcing the 16-bit `A` and keeping values whose 32-byte prefix starts with
`nite{` yields exactly one hit:

```
A     = 0x0fe4
w     = A & 0x3ff = 996
gdiff = 11 + 3*996 + 997^2//512 = 4940
dest  = (4940 ^ 0x0fe4 ^ 0x1ce0) & 0xffff = 0x0048   ✓
```

and

```
keccak(0x0fe4) ^ const = b"nite{b0ul3vard_0f_br0k3n_0pc0de5"
last byte              = 0x7d = '}'
```

so the flag is **`nite{b0ul3vard_0f_br0k3n_0pc0de5}`**.

The fact that the sole `A` producing a `nite{...}` string is also the one that lands the jump on `0x48` is what convinced me this was the intended path and not a coincidence.

## Verified execution

I reproduced the Osaka-compatible gas semantics with `py-evm` (Prague VM; the
opcodes/gas used here are unchanged from Osaka). Deploying the runtime code and
calling it with 8-byte calldata

```
0xcb640fe4ae6aea01        (hi32 = 0xcb640fe4, i.e. G = 0xcb64, A = 0x0fe4, b0 = 0x01)
```

and message gas `60000`:

- no error, execution reaches `STOP`
- one log is emitted with data exactly
  `nite{b0ul3vard_0f_br0k3n_0pc0de5}`

(`G = 0xcb64 = 52068` was chosen from the measured post-call gas `g3 = 52069`, so
`G < g3 < G + 16`. A real transaction gas limit would be `60000 + 21000 + 8*16 = 81128`.)

That the sole `A` producing a `nite{...}` string also lands the jump on `0x48`
confirms the intended offering.

## What I took from it

- When the only source is bytecode, the control flow diagram matters more than any single instruction.
- Treat `GAS` as a data source, not just an accounting detail — here the gas delta *was* the jump target.
- py-evm is handy for verifying gas-sensitive code without standing up a full chain.
