---
title: "sstvDecoder"
ctf: "BSides Algiers 2026"
date: 2026-12-18
category: pwn
difficulty: medium
points: 500
flag_format: "shellmates{...}"
status: "work in progress - vulnerability identified, full exploit not finished"
---

# sstvDecoder

## Summary

A menu-driven SSTV ("slow-scan TV") audio ingester. It lets you upload WAV
files into three slots, convert/decode them into a 320x240 RGB image, and
unload slots. The binary is PIE, NX, canary-protected, partial RELRO, and runs
under a seccomp filter that only allows file/IO syscalls (no `execve`).

The bug is a heap overflow in `do_upload`: the filename and the notes are read
with unbounded `scanf("%s", ...)` into a 0x48-byte slot structure. Exploiting it
requires a heap grooming chain under glibc 2.39 with the strict seccomp policy,
so the intended payload is an open/read/write ROP chain rather than a shell.

## Solution

### Step 1: map the service

```
=== sstv ingest ===
1) upload audio file
2) convert / decode
3) unload
4) quit
```

`install_seccomp()` is called before the menu runs. Decoding the BPF program
from `.rodata` shows a whitelist: `read(0)`, `write(1)`, `open(2)`, `close(3)`,
`fstat(5)`, `lseek(8)`, `mmap(9)`, `mprotect(10)`, `munmap(11)`, `brk(12)`,
`rt_sigaction(13)`, `rt_sigprocmask(14)`, `rt_sigreturn(15)`, `pread64(17)`,
`writev(20)`, `madvise(158)`, `futex(202)`, `openat(257)`,
`newfstatat(262)`, `exit(60)`, `exit_group(231)`.
`execve(59)` and `execveat(322)` are explicitly killed, and anything else hits
the default kill rule. So the goal is code execution that performs
`open("/flag")` + `read` + `write`, not a shell.

### Step 2: locate the overflow

`do_upload` allocates a 0x48-byte slot chunk, then reads the filename directly
into it:

```c
scanf("%s", slot);          // no width limit
...
scanf("%s", slot + 0x28);    // "notes", also unbounded
```

`is_safe_filename()` only rejects `/`, `\` and control bytes, so the filename
payload can be any printable string. The second read into `slot+0x28` has no
validation at all. Both writes run past the 0x48-byte chunk into the adjacent
chunk header and the next allocation, giving a classic heap overflow.

The rest of the parser is carefully bounded, which is a strong hint the slot
overflow is the intended bug:

- `parse_wav` validates the RIFF/WAVE magic, requires 16-bit PCM with a
  non-zero channel count, and clamps the `data` chunk to the actual uploaded
  file size.
- `sample_pixel` checks `pos` against the sample count and clamps the analysis
  window to the remaining samples.
- `decode_robot36` loops exactly 240 lines of 320 pixels, matching the
  230400-byte `calloc(0x12c00, 3)` image, and the 320-byte U/V line buffers are
  indexed within bounds.

### Step 3: mitigations

| Mitigation | State |
| --- | --- |
| RELRO | Partial (GOT writable) |
| Stack canary | Yes |
| NX | Yes |
| PIE | Yes |
| libc | Ubuntu GLIBC 2.39 |

glibc 2.39 has safe-linking and no `__free_hook`, so the plan is:

1. Groom three slot chunks plus small WAV chunks so a slot overflow reaches the
   next slot's `+0x20` data pointer.
2. Use `do_convert` on the corrupted slot to get controlled parsing.
3. Use tcache poisoning (double free after clearing the tcache key through the
   overflow) to obtain overlapping allocations.
4. Turn the overlap into a libc/PIE leak, overwrite a GOT entry, and pivot to an
   ORW ROP chain.

The remaining blocker is the missing leak: the service never prints heap,
libc or binary memory, so the leak step has to come from the overlapping-chunk
primitive itself.

## Flag

Not recovered. The remote service is no longer reachable and the exploit chain
is unfinished; this writeup documents the verified vulnerability and the plan.
