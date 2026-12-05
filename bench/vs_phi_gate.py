#!/usr/bin/env python3
"""Run obutuz/phi-gate's scanner on OUR bake-off blocks and speed corpora, next to phi-hook. Synthetic data only.

    <venv with faker>/python -I bench/vs_phi_gate.py /path/to/phi-gate/src

phi-gate is imported from the given src dir (download it into its own directory; it is stdlib-only). Its default
config is used (an empty project dir, no .phi-gate.toml). "block" = what its hooks deny on; "warn" also counts its
non-blocking findings.
"""
from __future__ import annotations

import os
import random
import statistics
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
sys.path.insert(0, os.path.join(ROOT, "bakeoff"))
sys.path.insert(0, os.path.join(ROOT, "bench"))
sys.path.append(os.path.abspath(sys.argv[1]))  # phi-gate src, appended so it cannot shadow anything of ours

import phi_bakeoff as BK  # noqa: E402  (seeds its RNGs at import, like the bake-off run)
from phi_ref.scanner import Scanner  # noqa: E402
from phi_gate import config as pg_config, scanner as pg_scanner  # noqa: E402
from speed_bench import CORPORA  # noqa: E402

SC = Scanner({})
CFG = pg_config.load(tempfile.mkdtemp())


def ours(t):
    return bool(SC.scan_text(t, "medium"))


def pg_block(t):
    return pg_scanner.scan_text(t, CFG).decision == "block"


def pg_warn(t):
    return pg_scanner.scan_text(t, CFG).decision in ("block", "warn")


def main():
    N = BK.N
    data = [(k, 1, g()) for k, g in BK.POS.items() for _ in range(N)] + \
           [(k, 0, g()) for k, g in BK.NEG.items() for _ in range(N)]
    systems = {"phi-hook ref medium": ours, "phi-gate block": pg_block, "phi-gate warn+block": pg_warn}
    res = {}
    for name, fn in systems.items():
        flags, lat = [], []
        for _, _, t in data:
            t0 = time.perf_counter()
            flags.append(fn(t))
            lat.append((time.perf_counter() - t0) * 1000)
        res[name] = (flags, lat)
    w = max(map(len, systems))
    print(f"blocks: {len(data)}\n\nRECALL by PHI shape")
    print(" " * w + "  " + "  ".join(f"{k[:12]:>12}" for k in BK.POS) + "     ALL")
    for n in systems:
        fl = res[n][0]
        row = [sum(f for (k, _, _), f in zip(data, fl) if k == kp) / N for kp in BK.POS]
        allr = sum(f for (_, y, _), f in zip(data, fl) if y) / (N * len(BK.POS))
        print(f"{n:<{w}}  " + "  ".join(f"{v:12.2f}" for v in row) + f"  {allr:6.2f}")
    print("\nFALSE-POSITIVE RATE by decoy shape")
    print(" " * w + "  " + "  ".join(f"{k[:12]:>12}" for k in BK.NEG) + "     ALL  ms_med  ms_p95")
    for n in systems:
        fl, lat = res[n]
        row = [sum(f for (k, _, _), f in zip(data, fl) if k == kn) / N for kn in BK.NEG]
        allf = sum(f for (_, y, _), f in zip(data, fl) if not y) / (N * len(BK.NEG))
        p95 = sorted(lat)[int(0.95 * len(lat))]
        print(f"{n:<{w}}  " + "  ".join(f"{v:12.2f}" for v in row) +
              f"  {allf:6.2f}  {statistics.median(lat):6.2f}  {p95:6.2f}")

    print("\nTHROUGHPUT, 10 MB synthetic corpora (best of 2)")
    for cname, gen in CORPORA.items():
        text = gen(random.Random(7), 10_000_000)
        row = []
        for n, fn in [("phi-hook ref", lambda t: SC.scan_text(t, "medium")),
                      ("phi-gate", lambda t: pg_scanner.scan_text(t, CFG))]:
            best, out = 9e9, None
            for _ in range(2):
                t0 = time.perf_counter(); out = fn(text); best = min(best, time.perf_counter() - t0)
            verdict = (("hit" if out else "clean") if n == "phi-hook ref" else out.decision)
            row.append(f"{n} {best:6.2f} s ({10 / best:5.1f} MB/s, {verdict})")
        print(f"  {cname:11} " + "   ".join(row), flush=True)


if __name__ == "__main__":
    main()
