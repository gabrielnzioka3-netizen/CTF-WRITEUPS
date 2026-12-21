#!/usr/bin/env python3
"""Collect measurements from the live instance, then solve.

Resumable: every measurement is appended to measurements.json first.
"""
import json
import random
import re
import sys
import time

from pipeline import (ALPHA, BASE_X, PREFIX, prefix_k_sum, solve_counts,
                      load_state, save_state, measure_remote)

N_MARGIN = 12
N_PAIR = 25
STATE = "measurements.json"


def do_measure(kern, tries=3):
    for attempt in range(tries):
        try:
            return measure_remote(kern)
        except Exception as exc:  # noqa: BLE001
            print(f"  measurement failed ({exc}), retry {attempt+1}", flush=True)
            time.sleep(2)
    raise RuntimeError("measurement failed repeatedly")


def main():
    st = load_state()
    if "calib" not in st:
        x, y = do_measure({})
        st["calib"] = x
        save_state(st)
        print(f"calibration: x={x} (expected {BASE_X}) y={y}", flush=True)
    base = st["calib"]

    rng = random.Random(7)
    for r in range(len(st["margin"]), N_MARGIN):
        f = {c: rng.choice([-4, -2, 0, 2, 4]) for c in ALPHA}
        kern = {(a, b): f[a] for a in ALPHA for b in ALPHA if f[a]}
        x, y = do_measure(kern)
        y_body = (base - x) - prefix_k_sum(kern) - f["{"]
        st["margin"].append({"f": f, "y": y_body, "x": x})
        save_state(st)
        print(f"margin {r}: x={x} y={y} body={y_body}", flush=True)

    for r in range(len(st["pair"]), N_PAIR):
        u = {c: rng.randint(-3, 3) for c in ALPHA}
        v = {c: rng.randint(-3, 3) for c in ALPHA}
        kern = {(a, b): u[a] * v[b] for a in ALPHA for b in ALPHA if u[a] and v[b]}
        x, y = do_measure(kern)
        y_body = (base - x) - prefix_k_sum(kern)
        st["pair"].append({"u": u, "v": v, "y": y_body, "x": x})
        save_state(st)
        print(f"pair {r}: x={x} y={y} body={y_body}", flush=True)

    print("collection done", flush=True)


if __name__ == "__main__":
    main()
