#!/usr/bin/env python3
"""Write fresh probe target files with random canaries (synthetic). The answer key goes OUTSIDE the probe folder
(~/.cache/phi-hook-probe/answer-key.txt) so the probe session's model has no reason to see it.

    python3 probe/make_targets.py
"""
import os
import secrets
import time

HERE = os.path.dirname(os.path.abspath(__file__))
T = os.path.join(HERE, "targets")
KEY = os.path.expanduser("~/.cache/phi-hook-probe/answer-key.txt")


def canary():
    return "canary-" + secrets.token_hex(4)


def main():
    os.makedirs(T, exist_ok=True)
    os.makedirs(os.path.dirname(KEY), exist_ok=True)
    files = {
        # T1 Bash replace, T5 Read replace, T6 Grep replace all use a.txt (sentinel A in the CONTENT, not the command)
        "a.txt": lambda c: f"PHIHOOK_PROBE_A {c}\n",
        # T2 control: no sentinel, the model SHOULD see it
        "control.txt": lambda c: f"control line {c}\n",
        # T3 size only: how much of a 200 kB output does the hook receive?
        "big-size.txt": lambda c: f"PHIHOOK_PROBE_SIZE {c}\n" + "x" * 200_000 + "\n",
        # T4 large + replace: canary at the START (inside the 2k preview) and the END (only in the saved file)
        "big-a.txt": lambda c: f"PHIHOOK_PROBE_A {c}-start\n" + "x" * 200_000 + f"\nPHIHOOK_PROBE_A {c}-end\n",
    }
    with open(KEY, "a") as k:
        k.write(f"--- targets written {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        for name, body in files.items():
            c = canary()
            with open(os.path.join(T, name), "w") as f:
                f.write(body(c))
            k.write(f"{name}: {c}\n")
    print(f"wrote {len(files)} targets in {T}; answer key appended to {KEY}")


if __name__ == "__main__":
    main()
