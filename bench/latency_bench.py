#!/usr/bin/env python3
"""Per-call latency of the hook on SMALL inputs (the common case: every Bash call pays this). Fresh process each run."""
import json
import os
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "phi_guard", "hook.py")
ENV = dict(os.environ, PHI_GUARD_CONFIG="/nonexistent")


def run(cmd, inp="", n=15):
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        subprocess.run(cmd, input=inp, capture_output=True, text=True, env=ENV, cwd=ROOT)
        ts.append((time.perf_counter() - t) * 1e3)
    return statistics.median(ts)


def payload(stdout):
    return json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "x"},
                       "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False, "isImage": False}})


py = sys.executable
small_clean = "total 12\ndrwxr-xr-x  5 user staff  160 Dec  4 10:00 src\n" * 20
small_phi = "MRN: 1234567, DOB 01/02/1960\n"
rows = [
    ("python3 -I -c pass", [py, "-I", "-c", "pass"], ""),
    ("python3 -I -S -c pass", [py, "-I", "-S", "-c", "pass"], ""),
    ("import re only", [py, "-I", "-c", "import re"], ""),
    ("import scanner", [py, "-I", "-c", f"import sys; sys.path.insert(0,{ROOT!r}); import phi_guard.scanner"], ""),
    ("scanner + compile medium gate", [py, "-I", "-c", f"import sys; sys.path.insert(0,{ROOT!r}); "
                                       "from phi_guard import scanner as S; S.Scanner({{}}).gate('medium')"], ""),
    ("scanner + compile all rules", [py, "-I", "-c", f"import sys; sys.path.insert(0,{ROOT!r}); "
                                     "from phi_guard import scanner as S; S.Scanner({{}}).rules()"], ""),
    ("hook, small clean output", [py, "-I", HOOK], payload(small_clean)),
    ("hook -S, small clean output", [py, "-I", "-S", HOOK], payload(small_clean)),
    ("hook, small PHI output", [py, "-I", HOOK], payload(small_phi)),
]
for label, cmd, inp in rows:
    cmd = [c.replace("{{}}", "{}") for c in cmd]
    print(f"{label:34} {run(cmd, inp):6.1f} ms (median of 15)", flush=True)
