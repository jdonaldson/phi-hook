# phi-guard

Standalone, intended open source (not published). Value-free PHI scanner + Claude Code hook. Started 2026-12-04, split
out of a private internal version.

## Rules for this repo

- **Synthetic data only.** Never add real records, real customer/org names, real file or table names, or anything
  from an employer's systems. Org-specific markers belong in a user's `.phi-guard.toml`, never in the repo.
- **Never echo matched text** in any output path (CLI, hook, errors, tests). Tests assert this; keep them.
- **No incident narrative.** The README explains the general risk (agents peeking at data), not any specific event.
- Stdlib only for `phi_guard/`. Presidio/Faker are bake-off extras.
- Keep scan results identical to a per-line scan: patterns use HS (whitespace minus line breaks), never `\s`.
  Don't type U+2028/U+2029 literally into source: they split lines; write `\u2028`.

## Layout

- `phi_guard/scanner.py`: rules, keyword prefilter, gate, `Scanner(config)`, CLI.
- `phi_guard/hook.py`: PostToolUse Bash (`updatedToolOutput`) + PreToolUse Read (deny). Fails closed. Stops after 20
  matching lines (`STOP_AFTER`).
- `tests/`: synthetic; run `python3 tests/test_scanner.py && python3 tests/test_hook.py && python3 tests/test_equivalence.py`.
- `bakeoff/`: rules vs Presidio harness + results (needs a venv with presidio-analyzer, spaCy en_core_web_sm/lg, faker).
- `bench/`: speed (`speed_bench.py`, `latency_bench.py`), prefilter experiments, `mutation_check.py`, results md.

## Prefilter invariant

Every gate match must contain a `LABEL_KEYWORDS`/`AGE_KEYWORDS` literal (after `_fold`) or a core regex match. When you
change `LABELS`, `AGE`, `SSN`, `EMAIL`, `PHONE` or the keywords: run `tests/test_equivalence.py` (fast scan == per-line
scan) AND `bench/mutation_check.py` (planted prefilter bugs must all be CAUGHT). `_fold` exists because `re.I` matches
U+0130/U+0131/U+017F/U+212A to ASCII letters and `casefold()` gets two of them wrong.

## Current frontier

See `.resume/phi-guard.md`.
