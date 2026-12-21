#!/usr/bin/env python3
"""
Solver / analysis script for the BSides Algiers 2026 challenge
"Non-Aligned Resonance".

The challenge ships chall.py (all primitives) and telemetry.json (public
parameters + ciphertexts).  This script re-uses chall.py and documents, in
executable form, everything that could be verified about the challenge:

  * Stage 1A : DNA-decoding of the LWE target vector b (verified round-trip).
  * Stage 1B : analysis of the ACD polynomial pe_coeffs.
  * Stage 1C : the LWE closest-vector attack (works on synthetic instances,
               but the shipped instance has no small-error solution for
               A = derive_lwe_row(seed, .), as proven by the CVP distance
               matching the Gaussian heuristic for every dimension tried).
  * Stage 2  : inverse of the uKNIT-BC middle window W(5,6) and of the
               dynamic GF(2) whitening matrices (all verified by round-trip).
  * Stage 3  : P-256 sparse ElGamal decryption, stage-1 context derivation,
               final KDF and flag decryption (ready to run once the two
               stage-1 secrets are known).

Nothing in this file fabricates a flag: if the stage-1 secrets cannot be
recovered, the script says so.
"""

from __future__ import annotations

import json
import math
import os
import sys
from hashlib import sha256

CHALL_DIR = os.environ.get(
    "CHALL_DIR", "/home/gabriel/CTF/non-aligned-resonance"
)
sys.path.insert(0, CHALL_DIR)
import chall  # noqa: E402  (challenge handout)

TELEMETRY_PATH = os.path.join(CHALL_DIR, "telemetry.json")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def load_telemetry(path: str = TELEMETRY_PATH) -> dict:
    with open(path) as fh:
        return json.load(fh)


def centered(x: int, q: int) -> int:
    x %= q
    return x - q if x > q // 2 else x


def hx(x) -> int:
    return int(x, 16) if isinstance(x, str) else int(x)


# --------------------------------------------------------------------------
# Stage 1A : DNA decoding of the LWE right-hand side
# --------------------------------------------------------------------------
def decode_b_stream(stage1: dict) -> list[int]:
    """Invert chall.encode_lwe_b_dna().  Verified by re-encoding."""
    seed = bytes.fromhex(stage1["seed_hex"])
    dna_stream = stage1["dna_b_stream"]
    m = stage1["m"]
    assert len(dna_stream) == 12 * m
    b_vals = []
    for idx in range(m):
        chunk = dna_stream[12 * idx : 12 * (idx + 1)]
        k = idx % 12
        if k:  # undo dna_rotate(., k) = left rotation by k
            chunk = chunk[-k:] + chunk[:-k]
        mask24 = int.from_bytes(
            sha256(b"LWE-B:" + seed + idx.to_bytes(4, "big")).digest()[:3], "big"
        )
        dna_msk = chall.dna_encode_bits(mask24, 12, 8)
        dna_val = chall.dna_combine(chunk, dna_msk, "xor")
        b_vals.append(chall.dna_decode_bits(dna_val, 7))
    # self-check
    assert chall.encode_lwe_b_dna(b_vals[:64], seed) == dna_stream[: 64 * 12]
    return b_vals


def lwe_rows(seed: bytes, m: int) -> list[list[int]]:
    return [chall.derive_lwe_row(seed, i) for i in range(m)]


# --------------------------------------------------------------------------
# Stage 1B : the ACD polynomial
# --------------------------------------------------------------------------
def analyse_pe_coeffs(stage1: dict) -> dict:
    """Factor pe_coeffs over Z and over F_q; factor the roots over Z."""
    from sympy import Poly, Symbol, factorint, factor_list, isprime

    q = stage1["q"]
    coeffs = stage1["pe_coeffs"]
    x = Symbol("x")
    # coefficients are given low-to-high: c0 + c1 x + ... + c4 x^4
    f = sum(int(c) * x**i for i, c in enumerate(coeffs))
    int_factor = factor_list(f)
    mod_factor = factor_list(f, modulus=q)
    roots = []
    for fac, _mult in mod_factor[1]:
        pf = Poly(fac, x, modulus=q)
        if pf.degree() == 1:
            # fac = x + c  -> root = -c mod q
            roots.append((-int(pf.coeff_monomial(1))) % q)
    root_info = []
    for r in roots:
        fac = factorint(r)
        primes = [int(p) for p in fac if isprime(p)]
        if primes:
            bigp = max(primes)
            small = r // bigp
        else:
            bigp, small = r, 1
        root_info.append(
            {"root": r, "factorization": {int(p): int(e) for p, e in fac.items()},
             "small_cofactor": small, "prime_part": bigp}
        )
    irreducible_over_Z = (
        len(int_factor[1]) == 1
        and int_factor[1][0][1] == 1
        and Poly(int_factor[1][0][0], x).degree() == len(coeffs) - 1
    )
    return {
        "poly_over_Z": str(int_factor),
        "irreducible_over_Z": irreducible_over_Z,
        "poly_mod_q": str(mod_factor),
        "roots_mod_q": roots,
        "root_info": root_info,
    }


# --------------------------------------------------------------------------
# Stage 1C : LWE closest-vector attack
# --------------------------------------------------------------------------
def _cvp_distance(A, b, K=10, offset=7, use_fpylll=True):
    """
    Build the q-ary lattice L = { A s + q z } restricted to n+K coordinates
    and return the Euclidean distance from b to L.

    Construction: with A0 the first n rows and A1 the next K rows,
        L = { (x, y) : x == A1 A0^-1 y  (mod q) }
    is generated by the rows
        (q e_i, 0)                      for i < K
        ((A1 A0^-1)_i, e_i)              for i < n
    """
    q = 4194319
    n = len(A[0])
    mp = n + K
    idx = list(range(offset, offset + mp))
    A0 = [[A[idx[i]][j] for j in range(n)] for i in range(n)]
    A1 = [[A[idx[n + i]][j] for j in range(n)] for i in range(K)]
    A0inv = _mat_inv_mod(A0, q)
    if A0inv is None:
        return None
    C = [[sum(A1[i][t] * A0inv[t][j] for t in range(n)) % q for j in range(n)] for i in range(K)]
    rows = []
    for i in range(K):
        row = [0] * mp
        row[i] = q
        rows.append(row)
    for j in range(n):
        rows.append([C[i][j] for i in range(K)] + [1 if i == j else 0 for i in range(n)])
    target = [b[idx[n + i]] for i in range(K)] + [b[idx[i]] for i in range(n)]

    if use_fpylll:
        try:
            from fpylll import BKZ, CVP, IntegerMatrix, LLL
        except ImportError:
            return _sympy_cvp_distance(rows, target)
        M = IntegerMatrix.from_matrix(rows)
        LLL.reduction(M)
        BKZ.reduction(M, BKZ.Param(block_size=15))
        closest = CVP.closest_vector(M, tuple(target))
        res = [target[i] - closest[i] for i in range(mp)]
        return math.isqrt(sum(x * x for x in res))
    return _sympy_cvp_distance(rows, target)


def _sympy_cvp_distance(rows, target):
    from sympy import Matrix
    B = Matrix(rows)
    R = B.lll()
    # Babai nearest plane
    n = len(target)
    # Gram-Schmidt
    gs = []
    mu = [[0] * len(rows) for _ in range(len(rows))]
    for i in range(len(rows)):
        v = [R[i, j] for j in range(n)]
        for j in range(i):
            mu[i][j] = sum(R[i, k] * gs[j][k] for k in range(n)) / sum(gs[j][k] ** 2 for k in range(n))
            v = [v[k] - mu[i][j] * gs[j][k] for k in range(n)]
        gs.append(v)
    t = list(target)
    coeffs = [0] * len(rows)
    for i in range(len(rows) - 1, -1, -1):
        c = sum(t[k] * gs[i][k] for k in range(n)) / sum(gs[i][k] ** 2 for k in range(n))
        coeffs[i] = round(c)
        t = [t[k] - coeffs[i] * R[i, k] for k in range(n)]
    closest = [sum(coeffs[i] * R[i, k] for i in range(len(rows))) for k in range(n)]
    res = [target[k] - closest[k] for k in range(n)]
    return math.isqrt(sum(x * x for x in res))


def _mat_inv_mod(M, mod):
    n = len(M)
    aug = [[M[i][j] % mod for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if aug[r][col] % mod:
                piv = r
                break
        if piv is None:
            return None
        aug[col], aug[piv] = aug[piv], aug[col]
        inv = pow(aug[col][col], -1, mod)
        aug[col] = [(x * inv) % mod for x in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] % mod:
                f = aug[r][col]
                aug[r] = [(aug[r][k] - f * aug[col][k]) % mod for k in range(2 * n)]
    return [row[n:] for row in aug]


def lwe_synthetic_check(seed: bytes, m: int, n: int, q: int) -> tuple[int, int]:
    """Run the CVP attack on a synthetic instance with |e| <= 2 (calibration)."""
    import secrets
    A = lwe_rows(seed, m)
    s = [secrets.randbelow(q) for _ in range(n)]
    e = [secrets.randbelow(5) - 2 for _ in range(m)]
    b = [(sum(A[i][j] * s[j] for j in range(n)) + e[i]) % q for i in range(m)]
    return _cvp_distance(A, b, K=10), max(abs(x) for x in e)


def gaussian_heuristic(k: int, n: int = 22, q: int = 4194319) -> float:
    mp = n + k
    return math.sqrt(mp / (2 * math.pi * math.e)) * q ** (k / mp)


# --------------------------------------------------------------------------
# Stage 2 : uKNIT-BC inverses (verified)
# --------------------------------------------------------------------------
def _invert_perm(perm):
    inv = [0] * len(perm)
    for i, p in enumerate(perm):
        inv[p] = i
    return inv


def sbox_layer_inv(state: int, rnd: int) -> int:
    out = 0
    for i in range(16):
        nib = (state >> (4 * i)) & 0xF
        nib = chall.apply_perm4(nib, _invert_perm(chall.D_PERM[i][rnd]))
        nib = chall.S_MANTIS_INV[nib]
        nib = chall.apply_perm4(nib, _invert_perm(chall.B_PERM[i][rnd]))
        out |= (nib & 0xF) << (4 * i)
    return out


def linear_layer_inv(state: int, layer_idx: int) -> int:
    masks = []
    for row in chall.LINEAR_LAYERS[layer_idx]:
        mm = 0
        for col in row:
            mm |= 1 << col
        masks.append(mm)
    piv = {}
    for i in range(64):
        r = masks[i] | (((state >> i) & 1) << 64)
        while r & ((1 << 64) - 1):
            p = (r & ((1 << 64) - 1)).bit_length() - 1
            if p in piv:
                r ^= piv[p]
            else:
                piv[p] = r
                break
    x = 0
    for p in sorted(piv):
        r = piv[p]
        val = (r >> 64) & 1
        rest = r & ((1 << 64) - 1) & ~(1 << p)
        val ^= (rest & x).bit_count() & 1
        if val:
            x |= 1 << p
    return x


def uknit_decrypt(ct: int, key128: int) -> int:
    rk = chall.key_schedule(key128)
    state = ct ^ rk[12]
    state = sbox_layer_inv(state, 11)
    state ^= rk[11]
    for r in range(10, -1, -1):
        state = linear_layer_inv(state, r)
        state = sbox_layer_inv(state, r)
        state ^= rk[r]
    return state


def uknit_w56_decrypt(ct: int, key128: int) -> int:
    """Inverse of chall.uknit_encrypt_w56 (rounds 5..10 + final key xor)."""
    rk = chall.key_schedule(key128)
    state = ct ^ rk[11]
    for r in range(10, 4, -1):
        state = linear_layer_inv(state, r)
        state = sbox_layer_inv(state, r)
        state ^= rk[r]
    return state


def invert_bit_matrix(rows: list[list[int]]) -> list[list[int]]:
    n = len(rows)
    masks = []
    for row in rows:
        mm = 0
        for col in row:
            mm |= 1 << col
        masks.append(mm)
    inv_cols = []
    for target in range(n):
        eq = [masks[i] | ((1 if i == target else 0) << n) for i in range(n)]
        piv = {}
        for r in eq:
            while r & ((1 << n) - 1):
                p = (r & ((1 << n) - 1)).bit_length() - 1
                if p in piv:
                    r ^= piv[p]
                else:
                    piv[p] = r
                    break
        x = 0
        for p in sorted(piv):
            r = piv[p]
            val = (r >> n) & 1
            rest = r & ((1 << n) - 1) & ~(1 << p)
            val ^= (rest & x).bit_count() & 1
            if val:
                x |= 1 << p
        inv_cols.append(x)
    invT = [0] * n
    for tt in range(n):
        for rr in range(n):
            if (inv_cols[tt] >> rr) & 1:
                invT[rr] |= 1 << tt
    return [[c for c in range(n) if (x >> c) & 1] for x in invT]


def open_uknit_block(pt_wire: int, ct64: int, master_key128: int, ctx: bytes) -> int:
    """Invert seal_payload_block's uKNIT window (without the ECC layer)."""
    l_in = chall.build_dynamic_l_in(ctx)
    l_out = chall.build_dynamic_l_out(ctx)
    inner_pt = chall.apply_bit_matrix(pt_wire, l_in)
    inner_ct = chall.apply_bit_matrix(ct64, invert_bit_matrix(l_out))
    state = uknit_w56_decrypt(inner_ct, master_key128)
    assert state == inner_pt, "wrong master key or stage-1 context"
    return state


# --------------------------------------------------------------------------
# Stage 3 : P-256 sparse ElGamal decryption
# --------------------------------------------------------------------------
def ecc_sparse_decrypt(block: dict, priv_d: int, stage1_ctx: bytes) -> tuple[int, int] | None:
    c1 = (hx(block["c1"][0]), hx(block["c1"][1]))
    c2 = (hx(block["c2"][0]), hx(block["c2"][1]))
    shared = chall.point_mul(priv_d, c1)
    if shared is None:
        return None
    p_on = chall.point_sub(c2, shared)
    if p_on is None:
        return None
    x_try, _y_try = p_on
    tag32 = x_try & 0xFFFFFFFF
    enc128 = (x_try >> 32) & ((1 << 128) - 1)
    for delta in range(65536):
        mask128, tag = chall.ecc_kdf_delta(stage1_ctx, shared[0], delta)
        if tag == tag32:
            plain128 = enc128 ^ mask128
            return plain128 >> 64, plain128 & ((1 << 64) - 1)
    return None


# --------------------------------------------------------------------------
# final flag layer
# --------------------------------------------------------------------------
def decrypt_flag(master_key128: int, stage1_ctx: bytes, telemetry: dict,
                 rounds: int = chall.FINAL_KDF_ROUNDS) -> bytes:
    """Run derive_final_key (optionally with fewer rounds) and open sealed_flag."""
    iv = hx(telemetry["sealed_flag"]["iv"])
    ct = bytes.fromhex(telemetry["sealed_flag"]["ciphertext_hex"])
    if rounds == chall.FINAL_KDF_ROUNDS:
        final_key = chall.derive_final_key(master_key128, stage1_ctx)
    else:
        seed = sha256(b"UKNIT-FINAL:" + master_key128.to_bytes(16, "big") + stage1_ctx).digest()
        k_step = int.from_bytes(seed[:16], "big")
        acc0 = int.from_bytes(seed[16:24], "big")
        acc1 = int.from_bytes(seed[24:32], "big")
        for step in range(rounds):
            acc0 = chall.uknit_encrypt(acc0 ^ acc1 ^ step, k_step)
            acc1 = (acc1 + acc0 + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        out = sha256(seed + acc0.to_bytes(8, "big") + acc1.to_bytes(8, "big")).digest()
        final_key = int.from_bytes(out[:16], "big")
    return chall.uknit_ctr_crypt(ct, final_key, iv)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main() -> int:
    tel = load_telemetry()
    st = tel["stage1"]
    q, n, d, m = st["q"], st["n"], st["d"], st["m"]
    seed = bytes.fromhex(st["seed_hex"])

    print("[*] Stage 1A: decoding the DNA-encoded LWE target vector b ...")
    b = decode_b_stream(st)
    print(f"    decoded {len(b)} values in [0, q); round-trip with encode_lwe_b_dna verified")

    print("[*] Stage 1B: analysing the ACD polynomial pe_coeffs ...")
    info = analyse_pe_coeffs(st)
    print(f"    irreducible over Z: {info['irreducible_over_Z']}")
    print(f"    factorisation mod q: {info['poly_mod_q']}")
    for ri in info["root_info"]:
        print(f"      root {ri['root']} = {ri['small_cofactor']} * {ri['prime_part']}  {ri['factorization']}")

    print("[*] Stage 1C: calibrating the LWE closest-vector attack on a synthetic instance ...")
    synth_dist, synth_e = lwe_synthetic_check(seed, m, n, q)
    print(f"    synthetic |e|max = {synth_e}, CVP distance = {synth_dist} (small => attack machinery works)")

    print("[*] Stage 1C: attacking the real instance ...")
    A = lwe_rows(seed, m)
    ok = True
    for k in (10, 14, 18, 22):
        dist = _cvp_distance(A, b, K=k)
        gh = gaussian_heuristic(k, n, q)
        print(f"    K={k:2d}: CVP distance = {dist:6d}   Gaussian heuristic = {gh:9.1f}")
        if dist is not None and dist < 0.2 * gh:
            ok = False
            print("    !! shorter than Gaussian heuristic: candidate small error found")
    if ok:
        print("    => the distance tracks the Gaussian heuristic for every K:")
        print("       the shipped b is NOT A*s + small error for A = derive_lwe_row rows.")
        print("       (many alternative interpretations were tested without success;")
        print("        see writeup.md for the full list.)")

    print("[*] Stage 2: verifying uKNIT-BC inverses ...")
    import secrets
    pt = secrets.randbits(64)
    key = secrets.randbits(128)
    assert uknit_decrypt(chall.uknit_encrypt(pt, key), key) == pt
    assert uknit_w56_decrypt(chall.uknit_encrypt_w56(pt, key), key) == pt
    ctx = bytes(range(32))
    lin = chall.build_dynamic_l_in(ctx)
    linv = invert_bit_matrix(lin)
    lout = chall.build_dynamic_l_out(ctx)
    loutv = invert_bit_matrix(lout)
    v = secrets.randbits(64)
    assert chall.apply_bit_matrix(chall.apply_bit_matrix(v, lin), linv) == v
    assert chall.apply_bit_matrix(chall.apply_bit_matrix(v, lout), loutv) == v
    print("    uknit_decrypt, uknit_w56_decrypt and whitening inverses verified")

    print("[*] Stage 3: ECC sparse-ElGamal decryptor implemented (needs priv_d + stage-1 context).")
    print("[*] Flag layer: derive_final_key (7,400,000 uKNIT rounds) + uknit_ctr_crypt implemented.")

    print()
    print("[!] The two stage-1 secrets (LWE s and ACD p1,p2) could not be recovered")
    print("    from the shipped telemetry, so the payload stages cannot be decrypted")
    print("    and the flag is not recovered by this script.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
