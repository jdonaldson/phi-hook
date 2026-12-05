# phi-guard (working name)

Keep obvious PHI out of an AI coding agent's context. A small, stdlib-only, rule-based scanner plus a Claude Code hook
that **replaces** a command's output before the model sees it, and **blocks** a file read before it happens, whenever
the text looks like patient data. It never echoes what it matched.

> Status: pre-release, not published. Licence: Apache-2.0 (see LICENSE). Name is temporary (`phi-guard` is taken on PyPI).

## Why

An agent working on data files tends to "peek": print the header and a few rows. On a clinical extract, that peek
*is* the disclosure. Prompt rules don't reliably stop it; a hook does, because it runs on every tool call.

## What it catches

| Severity | Examples |
|---|---|
| **high** | a PHI label with a value next to it (`MRN: 0041…`, `CaseID=…`, `DOB: …`, `Encounter ID: …`, `Medicare MBI: …`), SSN shapes, org-configured file/table markers |
| **medium** | a PHI label alone: headers/columns like `patient_name`, `dob`, `case_id`, `admit_date`, `icd10_code`; age phrasing ("67 year old") |
| **low** | emails, US phone numbers (common in ordinary text) |

`account number` and `member id` are deliberately not labels (finance/purchasing data uses them for non-PHI); add them
through config if your data needs them.

**What it can't see:** an unlabeled MRN is just a number; headerless/positional columns defeat label rules; names
without a label. It narrows risk; it does not make data safe. See the bake-off for measured numbers.

## Use

```
python3 -m phi_guard.scanner FILE ...                 # human-readable; exit 1 on a hit
cmd | python3 -m phi_guard.scanner --json -
python3 -m phi_guard.scanner --min-severity high FILE
```

Output is rule, severity, count and line numbers. Never the matched text: a masked excerpt still leaks.

### Claude Code hook

```json
"hooks": {
  "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 -I /path/to/phi-guard/phi_guard/hook.py"}]}],
  "PreToolUse":  [{"matcher": "Read", "hooks": [{"type": "command", "command": "python3 -I /path/to/phi-guard/phi_guard/hook.py"}]}]
}
```

- **Bash (PostToolUse):** on a hit, returns `updatedToolOutput` with a value-free report. Per the Claude Code hooks
  docs, this is the only way to change what the model sees: `decision: "block"` and exit code 2 add a note but the
  model *still sees the original output*, and `suppressOutput` has no effect. The command has already run.
- **Read (PreToolUse):** scans the file on disk first and denies the read on a hit (Read's post-tool output shape
  isn't documented, and a mismatched replacement falls back to the original).
- **Fails closed:** a scanner error withholds the output / denies the read.
- `PHI_GUARD_MIN_SEVERITY` (default `medium`).

### Org-specific config (kept out of this repo)

`$PHI_GUARD_CONFIG`, `$CLAUDE_PROJECT_DIR/.phi-guard.toml`, or `~/.config/phi-guard/config.toml`:

```toml
markers = ["AcmeClinicalExtract_\\w+", "tmp_case_history"]   # regexes, case-insensitive, severity high
[labels]
account = "account[_ ]?(?:number|no)"                       # extra label families
```

## Speed

A literal keyword prefilter (case-folded `str.find`) picks candidate lines; the combined gate regex runs only on those,
and per-rule matching only on lines the gate confirms. Results equal a naive per-line scan (`tests/test_equivalence.py`).
About 40 MB/s on clean text in pure Python. The hook costs ~28 ms per call (~19 ms of it Python startup) and stops after
20 matching lines, so a 50 MB PHI-dense output takes ~0.5 s. Numbers: `bench/scanner-speed-prefilter-results-2026-12-04.md`.

## Bake-off

`bakeoff/` compares these rules with Microsoft Presidio on 840 synthetic blocks, including purchasing-data decoys.
Short version: rules 54% recall / 0% false positives; Presidio with all entities 100% / 76–92%; Presidio's PERSON adds
21–23 pts recall at 43–63% false positives. Details: `bakeoff/phi-detector-bakeoff-rules-vs-presidio-2026-12-04.md`.

## Tests

```
python3 tests/test_scanner.py && python3 tests/test_hook.py && python3 tests/test_equivalence.py
```

All test data is synthetic.

## AI assistance

Written with Claude (Anthropic) via Claude Code, reviewed by the maintainer.
