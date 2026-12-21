# BSides Algiers 2026 (`shellmates{...}`)

Played 17–20 Dec 2026. Most of these were written while the challenges were
still fresh, so they keep the wrong turns in on purpose — the dead ends are
usually the useful part. `WRITEUP.md` is the single-file version covering the
seven challenges I solved first; the individual files below cover the rest
(including two I never got a flag for, kept because the notes are worth keeping).

| # | Challenge | Category | Flag | Writeup | Scripts |
|---|-----------|----------|------|---------|---------|
| 1 | CodeCracker | Warmup / Electron asar | `shellmates{w3lc0m3_t0_th3_cr3w_r00k13}` | [`WRITEUP.md`](WRITEUP.md) §1 | — |
| 2 | "0 0" | Pwn / `/proc/self/mem` | `shellmates{pr0c_s3lf_m3m_d03snt_c4r3_4b0ut_p3rm1ss10ns}` | [`WRITEUP.md`](WRITEUP.md) §2 | — |
| 3 | TiDB grant-drift | Forensics / PCAP | `shellmates{C-739904_2099970_st-ac73d0_69691}` | [`WRITEUP.md`](WRITEUP.md) §3 | — |
| 4 | Cursor Parallax | Web / CSS side-channel | `shellmates{th3_curs0r_kn0ws_th3_w4y}` | [`writeup-cursor-parallax.md`](writeup-cursor-parallax.md) · §4 of `WRITEUP.md` | [`scripts/cursor-parallax/`](scripts/cursor-parallax/) |
| 5 | Four Of A Kind | Crypto / Wagner 4-XOR | `shellmates{th3_4byss_g4z3s_b4ck}` | [`WRITEUP.md`](WRITEUP.md) §5 | — |
| 6 | Elden Lord: The Protectors of the Erdtree | Web / prototype pollution + Handlebars | `shellmates{y0u_4r3_th3_3ld3n_l0rd_54c21bdf2075}` | [`WRITEUP.md`](WRITEUP.md) §6 | — |
| 7 | Muscleman | Pwn / musl FILE struct | `flag{evenintheeraofdoomfsopisjustsoso..}` | [`WRITEUP.md`](WRITEUP.md) §7 | — |
| 8 | The BSides Secret | Blockchain | `shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}` | [`writeup-blockchain-bsides-secret.md`](writeup-blockchain-bsides-secret.md) | [`scripts/blockchain-bsides-secret/`](scripts/blockchain-bsides-secret/) |
| 9 | Boneh Appetit | Crypto / HNP + Coppersmith | `shellmates{3v3n_th3_w4lls_h4v3_34rs}` | [`writeup-boneh-appetit.md`](writeup-boneh-appetit.md) | — |
| 10 | Edge Echo | Reverse / injector + RC4 | `shellmates{3dg3_3ch03s_p0st_1337}` | [`writeup-edge-echo.md`](writeup-edge-echo.md) | [`scripts/edge_echo/`](scripts/edge_echo/) |
| 11 | NDayResearcher | Pwn / gettext charset injection | `shellmates{0utput_ch4rs3t_turn5_k4t4k4n4_1nt0_f0rm4t_str1ng5}` | [`writeup-ndayresearcher.md`](writeup-ndayresearcher.md) | [`scripts/ndayresearcher/`](scripts/ndayresearcher/) |
| 12 | Space Miner | Reverse / trust boundary | `shellmates{m1n3_1000_1s_just_4_sugg3st10n}` | [`writeup-space-miner.md`](writeup-space-miner.md) | [`scripts/space-miner/`](scripts/space-miner/) |
| 13 | The Rains of Castamere | Crypto / continued fractions | `shellmates{n0th1ng_n3w_und3r_th3_sun}` | [`writeup-the-rains-of-castamere.md`](writeup-the-rains-of-castamere.md) | [`scripts/the-rains-of-castamere/`](scripts/the-rains-of-castamere/) |
| 14 | FormForge | Web / mutation-XSS (unsolved) | — | [`writeup-formforge.md`](writeup-formforge.md) | [`scripts/formforge/`](scripts/formforge/) |
| 15 | Zucker | Crypto / Coppersmith (unsolved in session) | — | [`writeup-zucker.md`](writeup-zucker.md) | [`scripts/zucker/`](scripts/zucker/) |
| 16 | Grand Theft Auto VIIX | Forensics / V2X (by Rxxxf) | `shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}` | [`writeup-grand-theft-auto-viix.md`](writeup-grand-theft-auto-viix.md) | [`scripts/grand-theft-auto-viix/`](scripts/grand-theft-auto-viix/) |

Near misses that got real time but no accepted flag are at the end of
[`WRITEUP.md`](WRITEUP.md) (Elden Lord: The Forge, Old and Not Reliable,
Patchwork, Three Broken Schemes, shellbox).
