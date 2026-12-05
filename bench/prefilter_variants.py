#!/usr/bin/env python3
"""Time literal prefilters on casefolded text. Scratch experiment."""
import os
import random
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bench"))
from speed_bench import clean_csv, prose, dense_phi  # noqa: E402

KW = ["mrn", "med", "pat", "pt", "dob", "d.o.b", "birth", "ssn", "social", "case", "encounter", "visit", "fin",
      "admit", "admission", "discharge", "service", "dos", "diagnosis", "dx", "icd", "insurance", "policy",
      "subscriber", "hicn", "age", "yo", "y/o", "year"]


def find_lines(low, kws):
    nl = []
    for kw in kws:
        f = low.find
        p = f(kw)
        while p != -1:
            e = low.find("\n", p)
            nl.append(p)
            if e == -1:
                break
            p = f(kw, e + 1)
    return nl


def tm(label, fn, mb):
    best = 9e9
    for _ in range(3):
        s = time.perf_counter(); r = fn(); best = min(best, time.perf_counter() - s)
    print(f"{label:40} {best:6.3f} s {mb / best:8.1f} MB/s  hits={r}", flush=True)


for name, gen in [("clean_csv", clean_csv), ("prose", prose), ("dense_phi", dense_phi)]:
    text = gen(random.Random(7), 10_000_000)
    print("--", name)
    tm("casefold", lambda: len(text.casefold()), 10)
    low = text.casefold()
    tm("str.find per keyword, 1/line", lambda: len(find_lines(low, KW)), 10)
    alt = re.compile("|".join(re.escape(k) for k in sorted(KW, key=len, reverse=True)))
    tm("re literal alternation on folded", lambda: sum(1 for _ in alt.finditer(low)), 10)
    tm("re alternation .search only", lambda: bool(alt.search(low)), 10)
    ssn = re.compile(r"\d\d\d-\d\d-\d\d\d\d")
    tm("SSN core \\d\\d\\d-\\d\\d-\\d\\d\\d\\d", lambda: sum(1 for _ in ssn.finditer(text)), 10)
    ssn2 = re.compile(r"-\d\d-\d\d\d\d")
    tm("SSN core from dash -\\d\\d-\\d\\d\\d\\d", lambda: sum(1 for _ in ssn2.finditer(text)), 10)
    for kw in ("pt", "fin", "dos", "age", "yo", "med", "case", "service", "year"):
        print(f"   kw {kw!r:10} lines {len(find_lines(low, [kw])):>8,d}")
