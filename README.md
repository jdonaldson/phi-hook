# phi-hook

Keep obvious PHI out of an AI coding agent's context. A rule-based scanner (one Rust binary) plus Claude Code hooks
that **replaces** a command's output before the model sees it, and **blocks** a file read before it happens, whenever
the text looks like patient data. It never echoes what it matched.

> Status: pre-release, not published. Licence: Apache-2.0 (see LICENSE). Mid-rewrite from a Python prototype (`py/phi_ref`, kept as the
> reference implementation) to Rust; the install and usage sections below still describe the prototype until the Rust hook lands.
> Design and roadmap: `docs/phi-hook-design-and-roadmap.md`.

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

**Peeks that skip the header:** `tail`, `sed -n`, `grep`, `cut` on a labelled file print rows without their labels.
The hook reads line 1 of the files those rows come from (and of a Read page past line 1) and withholds on a PHI header.
Counts (`| wc -l`, `grep -c`) pass.

**Path taint:** once an output is withheld, the files it came from stay withheld for the rest of the session, and so
do files made from them (`tail -n +2 cases.csv > rows.csv`, `tee`, `cp`, `mv`). This catches derived files with no
header and files whose labels sit below line 1. State is one file per session under `~/.cache/phi-hook/sessions/`
holding path hashes only (no names, no contents); files older than 7 days are pruned.

**What it can't see:** an unlabeled MRN is just a number; headerless/positional columns defeat label rules; names
without a label. It narrows risk; it does not make data safe. See the bake-off for measured numbers.

## Use

```
PYTHONPATH=py python3 -m phi_ref.scanner FILE ...                 # human-readable; exit 1 on a hit
cmd | PYTHONPATH=py python3 -m phi_ref.scanner --json -
PYTHONPATH=py python3 -m phi_ref.scanner --min-severity high FILE
```

Output is rule, severity, count and line numbers. Never the matched text: a masked excerpt still leaks.

### Claude Code hook

```json
"hooks": {
  "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 -I /path/to/phi-hook/py/phi_ref/hook.py"}]}],
  "PreToolUse":  [{"matcher": "Read", "hooks": [{"type": "command", "command": "python3 -I /path/to/phi-hook/py/phi_ref/hook.py"}]}]
}
```

- **Bash (PostToolUse):** on a hit, returns `updatedToolOutput` with a value-free report. Per the Claude Code hooks
  docs, this is the only way to change what the model sees: `decision: "block"` and exit code 2 add a note but the
  model *still sees the original output*, and `suppressOutput` has no effect. The command has already run.
- **Read (PreToolUse):** scans the file on disk first and denies the read on a hit (Read's post-tool output shape
  isn't documented, and a mismatched replacement falls back to the original).
- **Fails closed:** a scanner error withholds the output / denies the read.
- `PHI_HOOK_MIN_SEVERITY` (default `medium`).
- `PHI_HOOK_STATE_DIR`: where path taint keeps session state (default `$XDG_CACHE_HOME/phi-hook`, else
  `~/.cache/phi-hook`; set it empty to turn taint off).

### Org-specific config (kept out of this repo)

`$PHI_HOOK_CONFIG`, `$CLAUDE_PROJECT_DIR/.phi-hook.toml`, or `~/.config/phi-hook/config.toml`:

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

## Prior art

[obutuz/phi-gate](https://github.com/obutuz/phi-gate) (MIT) covers more doors: it also blocks prompts, writes, commits
and outbound tools. For tool output it *flags* the result after the data is already in context. phi-hook *replaces* that
output, so the model only ever gets a value-free report. No code is shared. Measured comparison:
`bench/phi-gate-vs-phi-guard-comparison-2026-12-05.md`.

Seven other Claude Code hooks (phi-gate and six secret/PII guards) measured side by side as black boxes, on three
corpora that each flatter a different tool: `bench/claude-code-phi-pii-hooks-compared-2026-12-08.md`. Short version:
PHI and secrets are different jobs. Pair phi-hook with a secret redactor rather than choosing between them.

## AI assistance

Written with Claude (Anthropic) via Claude Code, reviewed by the maintainer.
