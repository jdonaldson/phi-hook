# phi-hook

Keep obvious PHI (protected health information) out of an AI coding agent's context. One Rust binary: a rule-based
scanner, and a Claude Code hook that **replaces** a tool's output before the model sees it whenever the text looks like
patient data. It never echoes what it matched.

> **A late Christmas gift, 2026.** This came out of observations I've made about hardening AI systems and protecting
> the people whose data they touch. Good guardrails should be easy to get, so this one is free to use, change and share.
>
> Status: early (0.1.0), Apache-2.0. Design and roadmap: `docs/phi-hook-design-and-roadmap.md`.

## Why

An agent working on data files tends to "peek": print the header and a few rows. On a clinical extract, that peek
*is* the disclosure. Prompt rules don't reliably stop it; a hook runs on every tool call, whatever the model decides.

## What it catches

| Severity | Examples |
|---|---|
| **high** | a PHI label with a value next to it (`MRN: 0041…`, `CaseID=…`, `DOB: …`, `Encounter ID: …`, `Medicare MBI: …`), SSN shapes, org-configured file/table markers |
| **medium** | a PHI label alone: headers/columns like `patient_name`, `dob`, `case_id`, `admit_date`, `icd10_code`; age phrasing ("67 year old") |
| **low** | emails, US phone numbers (common in ordinary text) |

`account number` and `member id` are deliberately not labels (finance/purchasing data uses them for non-PHI); add them
through config if your data needs them.

**Peeks that skip the header:** `tail`, `sed -n`, `grep`, `cut` on a labelled file print rows without their labels.
The hook reads line 1 of the files those rows come from (and of a Read page past line 1) and withholds on a PHI header.
Counts (`| wc -l`, `grep -c`) pass.

**Path taint:** once an output is withheld, the files it came from stay withheld for the rest of the session, and so
do files made from them (`tail -n +2 cases.csv > rows.csv`, `tee`, `cp`, `mv`). This catches derived files with no
header and files whose labels sit below line 1. State is one file per session under `~/.cache/phi-hook/sessions/`
holding path hashes only (no names, no contents); files older than 7 days are pruned.

## What it can't do

**It narrows risk; it does not make data safe**, and it is not a compliance control. It can't see:

- unlabelled data: a bare MRN is just a number, and headerless or positional columns defeat label rules
- names without a label
- prompts, file writes, commits, or what the agent sends to other tools (on the roadmap, not built)
- images, PDFs and notebooks opened with Read

In our own benchmark, written around its own labels, it caught 54% of the PHI blocks with no false positives. Use it
alongside access controls and de-identified data, not instead of them.

## Install

Needs a recent stable Rust (1.88 or later). There are no prebuilt binaries yet.

```
git clone https://github.com/jdonaldson/phi-hook
cargo build --release --manifest-path phi-hook/Cargo.toml     # binary: phi-hook/target/release/phi-hook
```

**Windows**: the same build gives `phi-hook.exe`. CI runs the Rust tests on Windows, but it has had little use in a
real Windows Claude Code session yet; please report what breaks. There, path taint and the detection log live in
`%LOCALAPPDATA%\phi-hook`, and the user-level config is `%USERPROFILE%\.config\phi-hook\config.toml`. Give the hook
command with forward slashes: `"C:/Users/you/phi-hook/target/release/phi-hook.exe hook"`.

### Claude Code hook

Add to `~/.claude/settings.json`, or to a project's `.claude/settings.json`:

```json
{
  "hooks": {
    "PostToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "/path/to/phi-hook/target/release/phi-hook hook"}]}
    ]
  }
}
```

- **Covers** Bash output (including long output saved to a file), text pages from Read, and MCP tool results.
- **Replaces, not flags.** On a hit it returns `updatedToolOutput` with rule names, counts and line numbers. For a tool
  that has already run, `decision: "block"` and exit code 2 only add a note: the model still sees the original.
- **The tool has already run.** The hook controls what the model sees, not what the command did.
- **Fails closed** on the outputs it covers: a config error, scan error or missed deadline withholds the output.

| Variable | Meaning |
|---|---|
| `PHI_HOOK_MIN_SEVERITY` | lowest severity that withholds: `low`, `medium` (default) or `high` |
| `PHI_HOOK_DEADLINE_MS` | withhold if a scan takes longer than this (default 20000) |
| `PHI_HOOK_STATE_DIR` | where path taint and the detection log keep state (default `$XDG_CACHE_HOME/phi-hook`, else `%LOCALAPPDATA%\phi-hook` on Windows, else `~/.cache/phi-hook`; empty turns both off) |
| `PHI_HOOK_LOG_ARGS` | `1` = the detection log also keeps the tool's input arguments (off by default) |
| `PHI_HOOK_CONFIG` | config file to use |

### Detection log

Each withheld output adds one JSON line to `<state dir>/detections.jsonl`, so you can see which rules fire, on which
tools and how often. **A line never holds matched text, or text near it**: only what the replacement report already
shows.

| Field | Meaning |
|---|---|
| `ts` | UTC time, RFC 3339 |
| `session`, `event`, `tool` | Claude Code session id, hook event, tool name |
| `reason` | `hit` (a rule matched), `taint` (path taint), `timeout`, `error` (config error, unreadable saved output, internal error) or `oversize` (saved output over 64 MiB) |
| `source` | for a hit, which part matched: `output`, `saved output`, `file`, `result`, or the header row of a file the output came from |
| `hits`, `truncated` | for a hit: `[{rule, severity, count, lines}]`, and whether the scan stopped early |
| `response_bytes` | size of the tool response |
| `arg_keys` | names of the tool's input arguments (`command`, `file_path`, `query`...) |
| `args` | the arguments themselves, only with `PHI_HOOK_LOG_ARGS=1` |

Argument values are off by default, because a search query or a command line can itself be sensitive. The log shares the state dir and its off switch with path taint. At 10 MB the file is
renamed to `detections.jsonl.1` and a new one started (one old file kept). Writes are best effort and never change a
verdict. The log is written by the Rust hook only; the Python reference matches the scanner, not the hook.

Rule names in the log trip the hook (a label's own keyword is enough), so an agent that reads the file gets it
withheld. Summarise it instead:

```
phi-hook detections                      # counts by reason, tool, source, day and rule
phi-hook detections --since 2026-12-01 --json
phi-hook detections --names              # raw rule names, for a person at a terminal
```

By default a rule name that would trip the hook is shown as `#n` (its position in `phi-hook specs`, under the same
config), keeping its family when that passes (`label:#6`), and the finished summary is scanned once more before it is
printed, so an agent can run it. The rotated `detections.jsonl.1` is included.

### Command line

```
phi-hook scan FILE ...                      # exit 0 clean, 1 hit, 2 error
cmd | phi-hook scan --json -
phi-hook scan --min-severity high FILE
```

Output is rule, severity, count and line numbers. Never the matched text: a masked excerpt still leaks.

### Your own markers

`$PHI_HOOK_CONFIG`, `$CLAUDE_PROJECT_DIR/.phi-hook.toml`, or `~/.config/phi-hook/config.toml`. Keep it out of public
repos: the names of your tables and files can be sensitive too.

```toml
markers = ["AcmeClinicalExtract_\\w+", "tmp_case_history"]   # regexes, case-insensitive, severity high
[labels]
account = "account[_ ]?(?:number|no)"                       # extra label families
```

### Exempt directories (synthetic test data)

A tool's own test fixtures look like PHI on purpose, so an agent working on them gets them withheld. List those
directories (or single files) in your **user-level** config (`$PHI_HOOK_CONFIG` or `~/.config/phi-hook/config.toml`):

```toml
exempt = ["~/src/my-tool/tests/fixtures"]   # absolute paths; ~/ is expanded
```

For working on phi-hook itself: its PHI-looking test strings all live in `tests/fixtures/synthetic-phi.toml`, and
`src/lib.rs` (the rule tables) is the only source file that hits. A test keeps it that way. So
`exempt = ["~/src/phi-hook/tests/fixtures", "~/src/phi-hook/src/lib.rs"]` is enough.

- **Read only.** A Read page of a file under a listed directory is let through even on a hit. Bash output is still
  scanned: which files a command's output came from is a best guess, and an exempt file printed next to anything else
  must not pass.
- **Still logged.** The hit goes into the detection log with `reason: "exempt"`, and the file is not tainted. A scan
  that errors or runs past the deadline still withholds.
- **Never from a project's `.phi-hook.toml`.** That file sits in the agent's working tree, and an agent whose output
  was withheld must not be able to exempt it. An `exempt` key there is ignored.
- Use it only for directories that hold synthetic data and nothing else. A malformed list fails closed, like any
  config error.

## Speed

About 4 ms per call when the output passes and 12–15 ms when a scan withholds it, start-up included (one Apple silicon
Mac). The scanner runs at roughly 300–400 MB/s on clean text. Reproduce with `make bench`.

## How it compares

- **Microsoft Presidio**, on 840 synthetic blocks including purchasing-data decoys: rules 54% recall / 0% false
  positives; Presidio with all entities 100% / 76–92%. Details:
  `bakeoff/phi-detector-bakeoff-rules-vs-presidio-2026-12-04.md`.
- **Seven other Claude Code hooks**, on corpora that each flatter a different tool:
  `bench/claude-code-phi-pii-hooks-compared-2026-12-08.md`. PHI and secrets are different jobs: phi-hook catches no keys
  or cards, so pair it with a secret redactor.
- **[obutuz/phi-gate](https://github.com/obutuz/phi-gate)** (MIT) is prior art and covers more doors: it also blocks
  prompts, writes, commits and outbound tools, and is much stronger on formats like HL7 and X12. For tool output it
  *flags* the result after the data is in context, where phi-hook *replaces* it. No code is shared. Details:
  `bench/phi-gate-vs-phi-guard-comparison-2026-12-05.md`.

## Development

`make test` runs the Rust tests, the Python reference's tests, and a parity check between the two. `make lint` runs
rustfmt, clippy and a check for invisible characters. `py/phi_ref` is the original Python prototype, kept as the
reference the Rust scanner must match.

All test data is synthetic. Please keep it that way: never put real records, or real table or file names, in an issue
or pull request.

## AI assistance

Written with Claude (Anthropic) via Claude Code, reviewed by the maintainer.
