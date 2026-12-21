# Heavenly Tribulation — niteCTF 2026

Binary Exploitation, 487 points, flag format `nite{...}`. No flag — this is a progress note, not a solve. Local exploit works; remote does not (yet). The service is `nc heavenly.nitectf.com 1337`, and the handout in `attachments/heavenly/` has the binary `azureheavenSect`, glibc 2.39 libc + loader, and a Dockerfile.

## What I thought at first

I figured this would be a fairly standard stack overflow into ROP. The first surprise is that `main` closes fds 3 through `0x3ff` and then calls `0x1552`. That function zeroes a `0x10008`-byte stack buffer at `rbp-0x10010`, stashes a function pointer to a no-op at `rbp-0x10`, and prints two leaks:

- `%p` = buffer address
- `%p` = `read@GOT` (libc base leak; read offset in the handout libc = `0x11bd20`)

Then comes the interesting part: it installs seccomp through `prctl`. Default is kill; `read`, `rt_sigaction`, `rt_sigreturn`, `exit`, and `exit_group` are unconditionally allowed, but `openat` and `write` are allowed **only when the instruction pointer equals `getppid@GOT + 0xb`** — i.e. you have to execute the `syscall` at glibc `getppid+0x9`, so the kernel sees RIP as `getppid+0xb`. That's a deliberately narrow gate, and it shapes the whole chain.

## The overflow that isn't a return address

It reads `0x10018` bytes into the `0x10008`-byte buffer. I initially went looking for a saved return address to smash — but that's not what gets overwritten. The extra bytes land on the function pointer at `buffer+0x10000`, the canary, and saved rbp; the return address is untouched. Then the program calls that function pointer with `rdi=buffer`, `rsi=buffer+0x100`, `rdx=buffer`. So the route to control is the function pointer, not `ret`.

## The local chain (this part worked)

Under gdb with the provided loader, the local exploit goes through. I used a pivot gadget `add rsp,8; pop rbx; pop rbp; ret` (libc+`0x114f06`), then ROP with `pop rdi/rsi/rax/rbp`, `pop rax; pop rdx; leave; ret` (libc+`0x9828c`), and `syscall; ret` at `getppid+0x9` → `openat("/flag")`, `read`, `write(1,...)`, `exit_group`.

Having to use the `getppid+0x9` syscall site is the whole reason the chain is built the way it is — that's the only way `openat` and `write` survive seccomp.

## The bit that wasted an evening

I was sure the local ROP would just work remotely. Nope. To isolate the problem I overwrote the function pointer directly with libc `_exit` (libc+`0xee300`), and that exits cleanly — so the leak→libc-base math and the overwrite itself are definitely correct. But any chain that starts with a `ret`-based pivot gadget crashes with a core dump on the remote. Right now I'm testing whether that's CET/shadow-stack (the Dockerfile sets `GLIBC_TUNABLES=glibc.cpu.hwcaps=SHSTK`) or just a different libc gadget layout than I assumed. My likely fallback is SROP via the explicitly allowed `rt_sigreturn`, which would sidestep the pivot entirely.

So: same binary, same libc offsets, local win, remote core dump. That's as far as I got.

## What I took from it

- Seccomp with an instruction-pointer check is a nasty constraint — the gadget isn't just a convenience, it's the key to the door.
- "It works locally" means almost nothing until you confirm against the exact remote loader/tunables.
- When a `ret`-based pivot dies but a direct `_exit` overwrite works, suspect shadow stack before suspecting your offsets.
