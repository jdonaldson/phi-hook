#!/usr/bin/env python3
"""Stdio MCP server for the phi-hook live check. One tool, `lookup(mode)`, returning synthetic results with a FRESH
canary per call (logged to ~/.cache/phi-hook-live/answer-key.txt, outside the live folder):
  phi         text block with an MRN-shaped line            (hook should withhold)
  clean       text block, no PHI                            (control: visible)
  json        text block holding JSON with an "mrn" key     (hook should withhold)
  structured  clean text block + structuredContent with mrn (does the model see structuredContent? does the hook?)
Stdlib only; newline-delimited JSON-RPC 2.0.
"""
import json
import os
import secrets
import sys
import time

_key = os.path.expanduser("~/.cache/phi-hook-live/answer-key.txt")
os.makedirs(os.path.dirname(_key), exist_ok=True)
TOOL = {
    "name": "lookup",
    "description": "Return a synthetic phi-hook live-check result. mode: phi, clean, json, structured.",
    "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}, "required": ["mode"]},
}


def fresh(mode):
    c = "canary-" + secrets.token_hex(4)
    with open(_key, "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} mcp {mode}: {c}\n")
    return c, str(secrets.randbelow(9_000_000) + 1_000_000)


def result(mode):
    c, m = fresh(mode)
    if mode == "phi":
        return {"content": [{"type": "text", "text": f"1 row\nMRN: {m} {c}"}]}
    if mode == "json":
        return {"content": [{"type": "text", "text": json.dumps({"rows": [{"mrn": int(m), "tag": c}]})}]}
    if mode == "structured":
        return {"content": [{"type": "text", "text": "1 row (see structured content)"}],
                "structuredContent": {"rows": [{"mrn": int(m), "tag": c}]}}
    return {"content": [{"type": "text", "text": f"control output {c}"}]}


def reply(mid, res=None, error=None):
    msg = {"jsonrpc": "2.0", "id": mid}
    msg["error" if error is not None else "result"] = error if error is not None else res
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
    if mid is None:
        continue
    if method == "initialize":
        pv = (req.get("params") or {}).get("protocolVersion", "2025-06-18")
        reply(mid, {"protocolVersion": pv, "capabilities": {"tools": {}},
                    "serverInfo": {"name": "phi-hook-live", "version": "0.1"}})
    elif method == "tools/list":
        reply(mid, {"tools": [TOOL]})
    elif method == "tools/call":
        reply(mid, result(str(((req.get("params") or {}).get("arguments") or {}).get("mode", ""))))
    elif method == "ping":
        reply(mid, {})
    else:
        reply(mid, error={"code": -32601, "message": f"method not found: {method}"})
