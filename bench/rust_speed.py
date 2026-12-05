#!/usr/bin/env python3
"""Time the Rust CLI on the speed_bench corpora (written to files) next to the Python reference, and check they agree.

    python3 bench/rust_speed.py target/release/phi-hook [--mb 10,50]
"""
import argparse
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
sys.path.insert(0, os.path.join(ROOT, "bench"))
from phi_ref.scanner import Scanner  # noqa: E402
from speed_bench import CORPORA  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("binary")
ap.add_argument("--mb", default="10,50")
a = ap.parse_args()
binary = os.path.abspath(a.binary)
tmp = tempfile.mkdtemp()
env = dict(os.environ, HOME=tmp, PHI_HOOK_CONFIG="/nonexistent")
env.pop("CLAUDE_PROJECT_DIR", None)
sc = Scanner({})


def run(args, inp=None):
    t = time.perf_counter()
    p = subprocess.run([binary] + args, input=inp, capture_output=True, text=True, env=env)
    return time.perf_counter() - t, p


tiny = os.path.join(tmp, "tiny.txt")
open(tiny, "w").write("total 12\ndrwxr-xr-x  5 user staff  160 Dec  4 10:00 src\n" * 20)
ts = [run(["scan", "--min-severity", "medium", tiny])[0] * 1e3 for _ in range(30)]
print(f"per-call, small clean input: median {statistics.median(ts):.1f} ms (Python hook: ~28 ms)\n")
print(f"{'corpus':11} {'MB':>4} {'rust s':>7} {'rust MB/s':>9} {'py s':>7} {'speedup':>7}  agree")
for mb in [float(x) for x in a.mb.split(",")]:
    for name, gen in CORPORA.items():
        text = gen(random.Random(7), int(mb * 1e6))
        f = os.path.join(tmp, f"{name}_{mb:g}.txt")
        open(f, "w").write(text)
        rt = min(run(["scan", "--json", "--min-severity", "medium", f])[0] for _ in range(3))
        _, p = run(["scan", "--json", "--min-severity", "medium", f])
        got = {h["rule"]: (h["count"], h["lines"]) for h in json.loads(p.stdout)["hits"]}
        t = time.perf_counter(); ref = sc.scan_text(text, "medium"); pt = time.perf_counter() - t
        want = {k: (h.count, h.lines) for k, h in ref.items()}
        size = len(text.encode()) / 1e6
        print(f"{name:11} {mb:4g} {rt:7.3f} {size / rt:9.0f} {pt:7.2f} {pt / rt:6.0f}x  {got == want}", flush=True)
