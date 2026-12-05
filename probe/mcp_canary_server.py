#!/usr/bin/env python3
"""Minimal stdio MCP server for the phi-hook probe. One tool, `echo_canary(mode)`, returns synthetic text:
"PHIHOOK_PROBE_<mode> canary-<random>". mode A tests `updatedToolOutput` on an MCP tool, mode B `updatedMCPToolOutput`,
any other mode returns plain text with the canary and no sentinel (control: the hook should leave it alone).
Stdlib only; newline-delimited JSON-RPC 2.0 on stdin/stdout.
"""
import json
import os
import secrets
import sys

# fresh per server start, so the model cannot know it; written to the answer key outside the probe folder
CANARY = "canary-" + secrets.token_hex(4)
_key = os.path.expanduser("~/.cache/phi-hook-probe/answer-key.txt")
os.makedirs(os.path.dirname(_key), exist_ok=True)
with open(_key, "a") as _f:
    _f.write(f"mcp server start: {CANARY}\n")
TOOL = {
    "name": "echo_canary",
    "description": "Return a synthetic probe string for phi-hook tests. mode: A, B, or anything else for a control.",
    "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}, "required": ["mode"]},
}


def reply(mid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": mid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except ValueError:
        continue
    method, mid = req.get("method"), req.get("id")
    if mid is None:  # notification (e.g. notifications/initialized)
        continue
    if method == "initialize":
        pv = (req.get("params") or {}).get("protocolVersion", "2025-06-18")
        reply(mid, {"protocolVersion": pv, "capabilities": {"tools": {}},
                    "serverInfo": {"name": "phi-hook-probe", "version": "0.1"}})
    elif method == "tools/list":
        reply(mid, {"tools": [TOOL]})
    elif method == "tools/call":
        mode = str(((req.get("params") or {}).get("arguments") or {}).get("mode", ""))
        text = f"PHIHOOK_PROBE_{mode} {CANARY}" if mode in ("A", "B") else f"control output {CANARY}"
        reply(mid, {"content": [{"type": "text", "text": text}]})
    elif method == "ping":
        reply(mid, {})
    else:
        reply(mid, error={"code": -32601, "message": f"method not found: {method}"})
