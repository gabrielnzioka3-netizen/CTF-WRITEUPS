#!/usr/bin/env python3
"""Solve from collected measurements: counts -> pair matrix -> Euler trails."""
import json
import sys

from pipeline import ALPHA, solve_counts, euler_paths
from pair_solve import solve_pairs_parallel

LEET = str.maketrans("0134578", "oieastb")


def score(body):
    """Crude leetspeak/word-likeness score."""
    words = body.translate(LEET).split("_")
    vowels = set("aeiou")
    total = 0
    for word in words:
        has_vowel = any(ch in vowels for ch in word)
        total += len(word) if has_vowel else -2 * len(word)
    return total + 2 * body.count("_")


def main():
    st = json.load(open("measurements.json"))
    margins = [(m["f"], m["y"]) for m in st["margin"]]
    pairs = [(m["u"], m["v"], m["y"]) for m in st["pair"]]

    counts = solve_counts(margins, limit=2)
    print("count solutions:", len(counts), flush=True)
    if not counts:
        sys.exit("no counts")

    all_bodies = set()
    for ci, B in enumerate(counts):
        print(f"counts[{ci}]:", {c: v for c, v in B.items() if v}, flush=True)
        ns = solve_pairs_parallel(B, pairs, time_limit=120, n_workers=8)
        print(f"pair matrices for counts[{ci}]:", len(ns), flush=True)
        for n in ns:
            for pth in euler_paths(n, limit=3000):
                all_bodies.add("".join(pth[1:-1]))
    print("distinct bodies:", len(all_bodies), flush=True)
    ranked = sorted(all_bodies, key=score, reverse=True)
    for body in ranked[:40]:
        print(f"{score(body):5d}  shellmates{{{body}}}", flush=True)
    json.dump(ranked, open("candidate_bodies.json", "w"), indent=0)


if __name__ == "__main__":
    main()
