---
title: "sstvDecoder"
ctf: "BSides Algiers 2026"
date: 2026-12-18
category: pwn
difficulty: medium
points: 500
flag_format: "shellmates{...}"
status: "exploit works locally under ASLR; remote blocked on oracle resolution"
---

# sstvDecoder

## Summary

A menu-driven SSTV ("slow-scan TV") audio ingester. It lets you upload WAV
files into three slots, convert/decode them into a 320x240 RGB image, and
unload slots. The binary is PIE, NX, canary-protected, partial RELRO, and runs
under a seccomp filter that only allows file/IO syscalls (no `execve`).

There are two bugs:

1. **Heap overflow in `do_upload`** - the filename and notes are read with
   unbounded `scanf("%s", ...)` into a 0x48-byte slot structure.
2. **Out-of-bounds read in the decoder** - `decode_robot36` advances the sample
   pointer before calling `sample_pixel`, but `sample_pixel` checks its
   *relative* index against the full sample count. The VIS detector can
   therefore be used as an oracle over heap/libc memory.

The exploit in [`solve.py`](solve.py) uses the OOB oracle to leak the libc and
heap bases, poisons a tcache entry, overwrites `_IO_list_all` with a fake FILE
plus a ROP chain, and reads the flag with `open`/`read`/`write` (allowed by
seccomp). It succeeds locally under ASLR.

## Solution

### Step 1: map the service

```
=== sstv ingest ===
1) upload audio file
2) convert / decode
3) unload
4) quit
```

`install_seccomp()` runs before the menu. Decoding the BPF program from
`.rodata` shows a whitelist: `read(0)`, `write(1)`, `open(2)`, `close(3)`,
`fstat(5)`, `lseek(8)`, `mmap(9)`, `mprotect(10)`, `munmap(11)`, `brk(12)`,
`rt_sigaction(13)`, `rt_sigprocmask(14)`, `rt_sigreturn(15)`, `pread64(17)`,
`writev(20)`, `madvise(158)`, `futex(202)`, `openat(257)`,
`newfstatat(262)`, `exit(60)`, `exit_group(231)`.
`execve(59)` and `execveat(322)` are explicitly killed, so the payload must be
an open/read/write ROP chain, not a shell.

### Step 2: the heap overflow

`do_upload` allocates a 0x48-byte slot chunk and reads directly into it:

```c
scanf("%s", slot);          // filename, no width limit
...
scanf("%s", slot + 0x28);    // notes, no width limit and no validation
```

`is_safe_filename()` only rejects `/`, `\` and control bytes, and the notes
field is not validated at all. Both writes run past the chunk into the next
heap allocation.

### Step 3: the VIS oracle

`parse_wav` and `sample_pixel` look bounded, but the bound is checked on the
wrong index. In `decode_robot36`:

```c
sample_pixel(data + 2*pos,   /* pointer already advanced */
             n_samples,     /* full count, not n_samples - pos */
             rel_index, window, sample_rate);
```

and `sample_pixel` only rejects `rel_index >= n_samples`. For `pos > 0` it can
read up to `pos` samples past the end of the uploaded buffer. The SSTV VIS
header detector consumes those samples, and `vis=%d` (or the decoded/failed
messages) becomes a bit oracle on adjacent heap memory.

### Step 4: exploit chain (solve.py)

1. Groom slots so a fake-size overlapping chunk lets `write_ptr` write a
   pointer into a neighbor.
2. Upload a crafted WAV and use VIS queries to bisect the 16-bit words of an
   unsorted-bin `fd` pointer -> libc base.
3. Repeat to leak a heap pointer -> heap base.
4. Forge a fake `FILE` + ROP chain, tcache-poison an entry to `_IO_list_all`,
   and trigger the FILE vtable on exit.
5. ROP: `openat`/`read`/`write` over a list of candidate flag paths.

Verified locally:

```
[*] q=6 libc=0x7ff008600000 heap=0x555595186000
[+] FLAG: shellmates{merged_solve_test}   # local test flag, not the challenge flag
```

### Step 5: remote status

The remote service is still up at `136.71.32.116:6023`. The leak works there,
but the 16-bit heap word search stalls on an ambiguity of ~600 in sample-value
space (the oracle resolution limit), and retries are deterministic, so the
remote flag was not captured.

## Flag

Not recovered remotely. The exploit is verified against a local test flag
only; the real challenge flag requires a more robust remote oracle.
