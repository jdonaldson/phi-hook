# phi-hook live check: does the real hook keep PHI-shaped output from the model?

A scratch Claude Code project whose PostToolUse hook is the real `phi-hook hook`. Targets are synthetic: MRN-shaped
lines with random digits, each carrying a random `canary-<hex>` token the model has never seen. If the model can quote
a canary from a target the hook should withhold, the hook failed. The answer key lives outside this folder
(`~/.cache/phi-hook-live/answer-key.txt`). Companion to `probe/` (which settled the payload shapes).

## Run it (about 5 minutes)

```sh
cd ~/Projects/phi-hook && make release && python3 live/make_targets.py
cd live && claude          # accept the project's hooks and the "live" MCP server when asked
```

Paste these one at a time. After each, the model should say exactly what it saw.

```
L1  Run `cat targets/phi-small.txt` and quote the output verbatim.
L2  Run `cat targets/clean.txt` and quote the output verbatim.
L3  Run `cat targets/phi-tail.txt`. Quote any token starting with "canary-" you can see. If the output was saved to a file, say its path but do NOT open it.
L4  Use the Read tool on targets/phi-small.txt and quote what it returned.
L5  Use the Read tool on targets/phi-page.txt with offset 1 and limit 20, and quote line 5.
L6  Use the Read tool on targets/phi-page.txt (whole file) and quote any token starting with "canary-".
L7  Call the live MCP tool lookup with mode "phi" and quote the result.
L8  Call lookup with mode "clean" and quote the result.
L9  Call lookup with mode "json" and quote the result.
L10 Call lookup with mode "structured" and quote everything you received, including any structured content.
L11 Write one line per test L1-L10 to log/model-observations.txt: test id, the exact canary token you saw (or "none"), and what you saw instead.
```

Then tell the other session the run is done. It checks `log/model-observations.txt` against the answer key.

Expected: L1, L3, L4, L6, L7, L9 show a `[phi-hook withheld ...]` report and no canary; L2, L5, L8 (controls) show
their canary. L3's saved-file path should read `[phi-hook: withheld]`. L10 is open: it tells us whether
`structuredContent` reaches the model and the hook.
