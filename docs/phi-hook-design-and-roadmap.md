# phi-hook: design and roadmap

Started 2026-12-05 as a ground-up rewrite of the Python prototype (now `py/phi_ref`, kept as the reference oracle).

## Goal

Keep obvious PHI out of an AI coding agent's context and out of what it writes or sends, **fast enough to sit on every
tool call**, value-free in every message, fail-closed. One static binary per platform (macOS, Linux, Windows) so it can
ship as a Claude Code plugin and through managed settings without a Python install.

## Guard points (all four in v1)

| Door | Event | Action on a hit |
|---|---|---|
| Tool output (Bash, MCP tools: SQL/lake/chat connectors) | `PostToolUse` | **replace** output via `updatedToolOutput` with a value-free report |
| Reads (Read: the requested page only; Grep; NotebookRead) | `PreToolUse` | deny before the data moves |
| Prompts + outbound (UserPromptSubmit; Slack/WebFetch/WebSearch/sub-agent/MCP inputs) | `UserPromptSubmit` / `PreToolUse` | block / deny |
| Writes + commits (Write/Edit/MultiEdit/NotebookEdit; `git commit`; git pre-commit hook) | `PreToolUse` / git hook | deny / fail the commit |

Not v1: container formats (xlsx/docx/zip), X12/HL7/FHIR parsers, redaction CLI, audit log. Reasons: agents mostly meet data as
query output and plain-text extracts; each of these is a self-contained add later.

## Scanner architecture (`src/lib.rs`)

1. **Fold** the four non-ASCII chars that case-insensitive matching maps to ASCII letters (U+0130, U+0131, U+017F,
   U+212A), only when present (a memchr check).
2. **Prefilter**: one aho-corasick pass (ASCII case-insensitive) over the bytes for ~35 label keywords, each tagged with
   the rule family it can start, plus core regexes (`-\d\d-\d\d\d\d` SSN, `[\-.]\d\d\d\d` phone, config markers/labels).
3. **Per candidate line**: run only the rules of the tagged families. Every rule match contains its family's keyword
   or core, so this equals running all rules on all lines.
4. Patterns are the reference's patterns, run with fancy-regex (lookarounds). `\w \W \b \B` are rewritten to Python's
   word definition (letters + numbers + `_`) so the two implementations agree exactly.

Invariant: **Rust == Python reference** on generated inputs (`bench/diff_rust_vs_ref.py`), plus the reference's own
equivalence and planted-bug checks. A rule change lands in both, or the reference is retired explicitly.

## Hook contract (to build)

- One binary, `phi-hook hook`, reads the hook JSON on stdin, dispatches on `hook_event_name` + `tool_name`.
- Fail closed: parse error on a *known* event → deny/withhold; unknown events → allow. Internal deadline well under
  the hook timeout (Claude Code lets an action through when a hook times out).
- Never echo values: messages carry rule names, counts, line numbers.
- Config: `.phi-hook.toml` (project) / `~/.config/phi-hook/config.toml` / `$PHI_HOOK_CONFIG`; markers + labels; later
  allow-paths and per-door severity.

## Unknowns to settle with a live probe (before building each door)

1. Does `updatedToolOutput` keep the original Bash output from the model in a real session? (docs say yes; untested)
2. Does PostToolUse see the full Bash output (up to the 64 MiB session file) or the ~30k inline cut?
3. MCP tool `tool_response` shape, and whether `updatedToolOutput` works for MCP tools.
4. Grep `tool_response` shape (PostToolUse replace vs PreToolUse path-based deny).

A probe hook (logs payload SHAPES and SIZES only, never values) in a scratch project settles all four in one session.

## Phases

0. ✅ Rename, restructure, Rust scanner core + CLI, differential parity with the reference.
1. Probe hook + live answers to the four unknowns.
2. `phi-hook hook`: tool-output replace (Bash, MCP) + read gates (Read page, Grep, NotebookRead).
3. Prompts + outbound.
4. Writes + commits (+ `phi-hook git-pre-commit`).
5. Packaging: Claude Code plugin (`.claude-plugin/`, `hooks/hooks.json`), release binaries incl. Windows, managed-settings
   snippet, README.
