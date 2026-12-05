#!/usr/bin/env python3
"""Claude Code hook: keep obvious PHI out of the model's context. Value-free.

Chosen from the hook input's `hook_event_name`:
  PostToolUse + Bash  scan stdout+stderr; on a hit, REPLACE the output (`updatedToolOutput`) with a value-free report.
                      The command has already run; only what the model sees changes. (Per the Claude Code hooks docs,
                      `decision: "block"` and exit 2 do NOT hide the output, and `suppressOutput` has no effect.)
  PreToolUse  + Read  scan the target file on disk BEFORE it is read; on a hit, DENY the read with a value-free reason.
                      (Read's PostToolUse output shape isn't documented, and a shape mismatch falls back to the
                      original output, so Read is gated before, not after.)
Fails CLOSED: if the scan errors, Bash output is withheld and the Read is denied.
Threshold: PHI_GUARD_MIN_SEVERITY (default "medium"). Org markers: see phi_guard.scanner.load_config.
Files inside this package are exempt for Read (they contain the rules).

settings.json:
  "hooks": {
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 -I -m phi_guard.hook"}]}],
    "PreToolUse":  [{"matcher": "Read", "hooks": [{"type": "command", "command": "python3 -I -m phi_guard.hook"}]}]
  }
(`-m` needs phi_guard importable: pip install it, or use the absolute path to hook.py instead.)
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.dirname(HERE) not in sys.path:
    sys.path.insert(0, os.path.dirname(HERE))

MIN_SEV = os.environ.get("PHI_GUARD_MIN_SEVERITY", "medium")
MAX_BYTES = 50_000_000  # a Read target larger than this is denied unscanned (fail closed)
STOP_AFTER = 20  # enough matching lines to explain a withhold; the rest of a PHI-dense output isn't scanned


def _summary(hits) -> str:
    s = "; ".join(f"{h.rule} x{h.count} (lines {','.join(map(str, h.lines[:10]))})"
                  for h in sorted(hits.values(), key=lambda h: h.rule))
    return s + (f" [first {STOP_AFTER} matching lines only]" if getattr(hits, "truncated", False) else "")


def _emit(obj) -> None:
    sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()


def post_bash(inp: dict) -> int:
    resp = inp.get("tool_response")
    if isinstance(resp, dict):
        text, shape = (resp.get("stdout") or "") + "\n" + (resp.get("stderr") or ""), resp
    else:  # failed call: error text as a string
        text, shape = (resp if isinstance(resp, str) else ""), None
    try:
        from phi_guard import scanner
        hits = scanner.scan_text(text, MIN_SEV, stop_after=STOP_AFTER)
        reason = _summary(hits) if hits else ""
    except Exception as e:  # noqa: BLE001  fail closed
        hits, reason = True, f"phi_guard error ({type(e).__name__}); output withheld (fail closed)"
    if not hits:
        return 0
    msg = (f"[phi_guard withheld this command's output: possible PHI. {reason}. Matched text is not shown. "
           f"Re-run with aggregates only (counts, column names), or ask the user.]")
    if shape is None:
        _emit({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": msg, "additionalContext": msg}})
        return 0
    _emit({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "additionalContext": "phi_guard replaced the Bash output (possible PHI). Do not try to recover the values.",
        "updatedToolOutput": {"stdout": msg, "stderr": "", "interrupted": bool(shape.get("interrupted", False)), "isImage": False},
    }})
    return 0


def pre_read(inp: dict) -> int:
    path = (inp.get("tool_input") or {}).get("file_path") or ""
    real = os.path.realpath(path)
    if not path or real.startswith(HERE + os.sep):
        return 0
    try:
        if not os.path.isfile(real):
            return 0  # let Read report the missing file itself
        if os.path.getsize(real) > MAX_BYTES:
            hits, reason = True, f"file over {MAX_BYTES // 1_000_000} MB, not scanned (fail closed)"
        else:
            with open(real, "rb") as f:
                raw = f.read()
            if b"\x00" in raw[:8192]:
                return 0  # binary (image, PDF, parquet): label text rules don't apply
            from phi_guard import scanner
            hits = scanner.scan_text(raw.decode("utf-8", errors="replace"), MIN_SEV, stop_after=STOP_AFTER)
            reason = _summary(hits) if hits else ""
    except Exception as e:  # noqa: BLE001  fail closed
        hits, reason = True, f"phi_guard error ({type(e).__name__}); read denied (fail closed)"
    if not hits:
        return 0
    _emit({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": f"phi_guard: possible PHI in this file, read blocked. {reason}. "
                                    f"Use counts / column names only, or ask the user.",
    }})
    return 0


def main() -> int:
    try:
        inp = json.load(sys.stdin)
    except Exception:  # noqa: BLE001  nothing to judge; don't break the session
        return 0
    ev, tool = inp.get("hook_event_name"), inp.get("tool_name")
    if ev == "PostToolUse" and tool == "Bash":
        return post_bash(inp)
    if ev == "PreToolUse" and tool == "Read":
        return pre_read(inp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
