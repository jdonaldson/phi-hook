# Hook payload probe: findings (2026-12-05)

Live run of `phi-hook probe` in `probe/` (Claude Code, macOS, personal account). Synthetic data: random `canary-<hex>`
tokens the model had never seen, answer key outside the probe folder. Sources: `probe/log/payload-shapes.jsonl`
(shapes only), the model's replies, `probe/log/model-observations.txt`; every canary checked against the key.

## Results

| Test | What | Result |
|---|---|---|
| T1 | Bash output with sentinel → `updatedToolOutput` | **replaced**; model saw only the placeholder (stdout and stderr, since the probe replaced every string) |
| T2 | Bash control, no sentinel | canary visible, probe took no action |
| T3 | Bash 200 kB output, log only | hook got **stdout = 30,000 chars exactly**, plus `persistedOutputPath` + `persistedOutputSize`; model got the saved-file notice + 2 kB preview |
| T4 | Bash 200 kB output with sentinel → replace | **replaced**, incl. the saved-file path; neither the preview canary nor the end-of-file canary reached the model |
| T5 | Read with sentinel → `updatedToolOutput` | **replaced**; Read's line-number prefix kept |
| T6 | Grep | **n/a**: this Claude Code build has no Grep tool (searches go through Bash) |
| T7 | MCP tool, `updatedToolOutput` | **replaced** |
| T8 | MCP tool, `updatedMCPToolOutput` | **replaced** (the older field works too) |
| T9 | MCP control | canary visible, unchanged |

## Payload shapes seen

- **Bash `tool_response`**: `{stdout, stderr, interrupted, isImage, noOutputExpected}`; large outputs add
  `persistedOutputPath` (string) and `persistedOutputSize` (number). `noOutputExpected` is not in the docs.
- **Read `tool_response`**: `{type: "text", file: {filePath, content, numLines, startLine, totalLines}}`. `tool_input`
  is `{file_path}`; `offset`/`limit` appear only when the model sets them.
- **MCP `tool_response`**: a content-block list, `[{type: "text", text}]`.
- **Common payload keys**: `cwd, hook_event_name, permission_mode, prompt_id, scratchpad_dir, session_id,
  transcript_path`; tool events add `tool_name, tool_input, tool_use_id, effort`; PostToolUse adds `tool_response,
  duration_ms`. UserPromptSubmit carries `prompt`.

## Design consequences

1. **Replace-after works on every tool door we have** (Bash, Read, MCP) with one field, `updatedToolOutput`. Send
   `updatedMCPToolOutput` too on MCP tools for older installs.
2. **Mirror the original shape.** Copy the response, replace only text-bearing fields (`stdout`, `stderr`,
   `file.content`, content-block `text`), keep structural fields (`type`, numbers, bools) and unknown fields like
   `noOutputExpected`. Leave empty strings empty.
3. **Large Bash output: also scan the saved file.** The hook sees only the first 30k (`BASH_MAX_OUTPUT_LENGTH`, max
   150k); PHI past that lives only at `persistedOutputPath`. When that field is present, scan the file (≤ 64 MiB, ~0.2 s
   at current Rust speed) and, on a hit, replace stdout AND the path so the model has nothing to open. The file stays
   on local disk in the session dir.
4. **Read: replace the page instead of pre-scanning the file.** Scanning `file.content` covers exactly what the model
   would see, at a cost bounded by the page, not the file. The Python prototype's PreToolUse whole-file deny becomes
   unnecessary for text; images/PDFs (other response types) need their own handling.
5. **Speed target is per call.** Bash payloads are ≤ 30k by default, so start-up (3.6 ms now) dominates; throughput
   matters for saved-file scans and the CLI.

## Caveats

- One run, one machine, one Claude Code build. Re-run the probe after Claude Code upgrades (the shapes are partly
  undocumented).
- The MCP server used one canary per start for all modes; A and B ran before the control C, so the result holds, but
  give each mode its own canary next time.
- The model numbered its notes differently from the README (it skipped T1); results were matched by description.
