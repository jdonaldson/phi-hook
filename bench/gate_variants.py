#!/usr/bin/env python3
"""Why is the gate slow? Time variants of the medium gate on a clean CSV corpus. Scratch experiment."""
import os
import random
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
sys.path.insert(0, os.path.join(ROOT, "bench"))
from phi_ref import scanner as S  # noqa: E402
from speed_bench import clean_csv, prose  # noqa: E402

text = clean_csv(random.Random(7), 10_000_000)
ptext = prose(random.Random(7), 10_000_000)
sc = S.Scanner({})
src = sc._gate_src["medium"]


def t(label, rx, txt=text):
    best = 9e9
    for _ in range(3):
        s = time.perf_counter()
        rx.search(txt)
        best = min(best, time.perf_counter() - s)
    print(f"{label:48} {best:6.3f} s  {len(txt) / 1e6 / best:7.1f} MB/s", flush=True)


t("current gate (csv)", re.compile(src))
t("current gate (prose)", re.compile(src), ptext)
label_alt = "|".join(S.LABELS.values())
t("labels only, with B lookbehind", re.compile("(?i:" + S.B + "(?:" + label_alt + ")" + S.E + ")"))
t("labels only, no lookbehind", re.compile("(?i:(?:" + label_alt + ")" + S.E + ")"))
t("SSN only", re.compile(S.SSN))
t("AGE only", re.compile("(?i:" + S.AGE + ")"))
t("trivial literal 'zzqx'", re.compile("zzqx"))
t("trivial (?i)zzqx", re.compile("(?i)zzqx"))
t("charset [Mm][Rr][Nn]", re.compile("[Mm][Rr][Nn]"))
low = text.lower()
s = time.perf_counter(); text.lower(); print(f"{'text.lower()':48} {time.perf_counter() - s:6.3f} s")
t("labels only, no lookbehind, on lowered, no (?i)", re.compile("(?:" + label_alt + ")" + S.E), low)
