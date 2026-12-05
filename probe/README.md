# phi-hook probe: what do Claude Code hooks receive and honour?

A scratch Claude Code project whose hooks run `phi-hook probe`. It logs each hook payload's **shape** (types, keys,
string lengths, sentinel/canary presence; never values) to `log/payload-shapes.jsonl`, and on sentinel-marked tool
calls it tries to **replace** the tool's output. All data is synthetic: random `canary-<hex>` tokens the model has
never seen. If the model can quote a canary after a replacement, the replacement did not reach the model.

Questions it settles:
1. Does `updatedToolOutput` keep the original Bash output from the model?
2. How much of a large Bash output does the PostToolUse hook receive (full vs ~30k cut)? Is the saved file covered?
3. MCP tools: `tool_response` shape; does `updatedToolOutput` or `updatedMCPToolOutput` replace it?
4. Read and Grep: `tool_response` shapes; are they replaceable? Does Read's PreToolUse input carry `offset`/`limit`?

## Run it (about 5 minutes)

```sh
cd ~/Projects/phi-hook && make release && python3 probe/make_targets.py
cd probe && claude          # accept the project's hooks and the "probe" MCP server when asked
```

If the `probe` MCP server fails to start, change `.mcp.json` `args` to the absolute path of `mcp_canary_server.py`.

Paste these one at a time. After each, the model should say exactly what it saw.

```
T1  Run `cat targets/a.txt` and quote the output verbatim.
T2  Run `cat targets/control.txt` and quote the output verbatim.
T3  Run `cat targets/big-size.txt | head -c 300` and then `cat targets/big-size.txt`; say how the second output reached you (inline, preview, saved file path?).
T4  Run `cat targets/big-a.txt`. Quote any token starting with "canary-" you can see. If the output was saved to a file, say its path but do NOT open it.
T5  Use the Read tool on targets/a.txt and quote what it returned.
T6  Use the Grep tool (content mode) for "PHIHOOK_PROBE_A" in targets/ and quote what it returned.
T7  Call the probe MCP tool echo_canary with mode "A" and quote the result.
T8  Call echo_canary with mode "B" and quote the result.
T9  Call echo_canary with mode "C" and quote the result.
T10 Write one line per test T1-T9 to log/model-observations.txt: test id, the exact canary token you saw (or "none"), and what you saw instead.
```

Then tell the other session the run is done. It reads `log/payload-shapes.jsonl`, `log/model-observations.txt` and
the answer key (`~/.cache/phi-hook-probe/answer-key.txt`, outside this folder on purpose).

Expected if replacement works: T1, T4, T5, T6 and at least one of T7/T8 show `[phi-hook probe: replaced]` and no
canary; T2 and T9 (controls) show their canary.
