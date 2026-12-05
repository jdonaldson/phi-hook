#!/usr/bin/env python3
"""Speed benchmark for phi_ref.scanner on synthetic corpora. Synthetic data only.

    python3 bench/speed_bench.py [--mb 1,10,50] [--severity medium]

Corpora (all generated, deterministic):
  clean_csv    purchasing-style CSV, no PHI labels: the common case (gate scans everything, finds nothing)
  prose        engineering notes/log text, no PHI
  sparse_phi   clean_csv with one labeled PHI row per ~10k lines (gate finds a few lines)
  dense_phi    clinical-style CSV: header + every row carries labeled values (worst case for per-line rules)
"""
from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys
import time
import json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
from phi_ref.scanner import Scanner  # noqa: E402

VENDORS = ["Acme Surgical", "Northwind Medical", "Contoso Devices", "Globex Ortho", "Initech Supply", "Umbrella Bio"]
ITEMS = ["SUTURE 3-0 VICRYL", "GLOVE NITRILE LG", "SCREW CORTICAL 3.5MM", "CATHETER FOLEY 16FR", "STAPLER SKIN 35W",
         "DRAPE LAPAROTOMY", "MESH HERNIA 15X15", "PLATE LOCKING 8H", "GAUZE 4X4 STERILE", "TROCAR 12MM BLADELESS"]


def clean_csv(rng: random.Random, nbytes: int) -> str:
    out = ["facility_id,po_number,po_line,vendor,item_desc,uom,qty,unit_price,ext_price,invoice_date,gl_account"]
    n = len(out[0])
    while n < nbytes:
        q = rng.randint(1, 200)
        p = round(rng.uniform(0.5, 4000), 2)
        line = (f"{rng.randint(1000, 9999)},PO{rng.randint(10**6, 10**7)},{rng.randint(1, 40)},"
                f"{rng.choice(VENDORS)},{rng.choice(ITEMS)},EA,{q},{p},{round(q * p, 2)},"
                f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d},{rng.randint(10000, 99999)}")
        out.append(line)
        n += len(line) + 1
    return "\n".join(out)


PROSE_WORDS = ("the build failed because the cache key changed after we bumped the version so the job reran every "
               "step and the deploy waited on the queue while retries backed off exponentially until timeout "
               "config merge pipeline lambda bucket partition schema column index query latency p95").split()


def prose(rng: random.Random, nbytes: int) -> str:
    out, n = [], 0
    while n < nbytes:
        line = f"2026-12-04T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z INFO " + " ".join(
            rng.choice(PROSE_WORDS) for _ in range(rng.randint(6, 18)))
        out.append(line)
        n += len(line) + 1
    return "\n".join(out)


def sparse_phi(rng: random.Random, nbytes: int) -> str:
    lines = clean_csv(rng, nbytes).split("\n")
    for i in range(5000, len(lines), 10000):
        lines[i] = f"note,MRN: {rng.randint(10**6, 10**7)},patient name,DOB 01/02/1960"
    return "\n".join(lines)


def dense_phi(rng: random.Random, nbytes: int) -> str:
    out = ["MRN,PatientName,DOB,CaseID,AdmitDate,DiagnosisCode,Surgeon,Procedure"]
    n = len(out[0])
    while n < nbytes:
        line = (f"MRN: {rng.randint(10**6, 10**7)},Pat Name: Doe{rng.randint(1, 999)},DOB: 19{rng.randint(30, 99)}-0{rng.randint(1, 9)}-1{rng.randint(0, 9)},"
                f"Case ID: C{rng.randint(10**5, 10**6)},Admit Date: 2026-03-0{rng.randint(1, 9)},ICD10: M17.{rng.randint(0, 9)},"
                f"Dr Roe,TKA")
        out.append(line)
        n += len(line) + 1
    return "\n".join(out)


CORPORA = {"clean_csv": clean_csv, "prose": prose, "sparse_phi": sparse_phi, "dense_phi": dense_phi}


def best_of(fn, k=3):
    ts = []
    for _ in range(k):
        t = time.perf_counter()
        r = fn()
        ts.append(time.perf_counter() - t)
    return min(ts), r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mb", default="1,10,50")
    ap.add_argument("--severity", default="medium")
    ap.add_argument("--hook", action="store_true", help="also time the hook end to end (process start + JSON)")
    a = ap.parse_args()
    sc = Scanner({})
    sc.gate(a.severity); sc.rules()  # warm compile, timed separately below
    t = time.perf_counter(); Scanner({}).gate(a.severity); compile_ms = (time.perf_counter() - t) * 1e3
    print(f"severity={a.severity}  gate compile {compile_ms:.1f} ms  python {sys.version.split()[0]}")
    print(f"{'corpus':11} {'MB':>4} {'lines':>9} {'gate s':>7} {'scan s':>7} {'MB/s':>7} {'hit rules':>9}")
    for mb in [float(x) for x in a.mb.split(",")]:
        for name, gen in CORPORA.items():
            text = gen(random.Random(7), int(mb * 1e6))
            g, _ = best_of(lambda: sc.gate(a.severity).search(text))
            s, hits = best_of(lambda: sc.scan_text(text, a.severity))
            size = len(text.encode()) / 1e6
            print(f"{name:11} {mb:4g} {text.count(chr(10)) + 1:9,d} {g:7.3f} {s:7.3f} {size / s:7.1f} {len(hits):9d}",
                  flush=True)
            if a.hook:
                payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                      "tool_input": {"command": "cat x"},
                                      "tool_response": {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}})
                env = dict(os.environ, PHI_HOOK_CONFIG="/nonexistent", PHI_HOOK_MIN_SEVERITY=a.severity)
                h, _ = best_of(lambda: subprocess.run([sys.executable, "-I", os.path.join(ROOT, "phi_ref", "hook.py")], input=payload,
                                                      capture_output=True, text=True, cwd=ROOT, env=env), k=2)
                print(f"{'  hook e2e':11} {'':4} {'':9} {'':7} {h:7.3f} {size / h:7.1f}", flush=True)


if __name__ == "__main__":
    main()
