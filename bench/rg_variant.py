#!/usr/bin/env python3
"""Time ripgrep (PCRE2 JIT) running the same medium gate. Scratch experiment."""
import os
import random
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
sys.path.insert(0, os.path.join(ROOT, "bench"))
from phi_ref import scanner as S  # noqa: E402
from speed_bench import clean_csv, prose, dense_phi  # noqa: E402

src = S.Scanner({})._gate_src["medium"]
pcre = re.sub(r"\\u([0-9a-fA-F]{4})", r"\\x{\1}", src)
tmp = tempfile.mkdtemp()
pat = os.path.join(tmp, "gate.pcre")
open(pat, "w").write(pcre)
for name, gen in [("clean_csv", clean_csv), ("prose", prose), ("dense_phi", dense_phi)]:
    text = gen(random.Random(7), 50_000_000)
    f = os.path.join(tmp, name + ".txt")
    open(f, "w").write(text)
    py = re.compile(src)
    s = time.perf_counter(); n_py = sum(1 for ln in text.splitlines() if py.search(ln)) if name != "clean_csv" else int(bool(py.search(text))); tpy = time.perf_counter() - s
    for mode, args in [("file", [f]), ("stdin", ["-"])]:
        best = 9e9
        for _ in range(3):
            s = time.perf_counter()
            r = subprocess.run(["rg", "-P", "-c", "-f", pat] + args, input=text if mode == "stdin" else None,
                               capture_output=True, text=True)
            best = min(best, time.perf_counter() - s)
        print(f"{name:10} rg -P {mode:5} {best:6.3f} s {50 / best:7.1f} MB/s  matching lines={r.stdout.strip() or 0}  "
              f"(python gate {tpy:.2f} s, lines={n_py})", flush=True)
