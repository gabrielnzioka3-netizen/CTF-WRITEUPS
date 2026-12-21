# The Beaver
* **Platform/Event:** Mārtiņa-CTF 2026
* **Category:** Reversing (Turing machine)
* **Difficulty:** Hard
* **Flag:** `MCTF26{Bu5y_Be4v3r_of_5_is_n0t_7h1s}`

## Objective
The binary is a hand-rolled Turing machine interpreter. Its 16-entry transition table
lives at a fixed offset, and the step count it's told to run is a ~290-bit constant — far
too large to simulate directly.

## Reconnaissance & Methodology
1. `file beaver; chmod +x beaver`
2. `readelf -lh beaver | head -40`
3. `objdump -D -b binary -m i386:x86-64 --start-address=0x1000 --stop-address=0x160b -M intel beaver`

## Solution & Exploitation
1. Brute-force simulation showed the tape only grows by ~2 cells every time the step count
   doubles, and the machine returns to state 0 / head 0 periodically with the tape holding a
   binary counter in alternating cells.
2. That gave a closed-form cost per counter increment, which let the solver jump straight to
   the counter value corresponding to the actual (astronomical) step limit instead of
   simulating it.

## Flag

```
MCTF26{Bu5y_Be4v3r_of_5_is_n0t_7h1s}
```
