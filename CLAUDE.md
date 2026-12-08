# phi-hook

Standalone, intended open source on Justin's personal GitHub (Apache-2.0, not published yet). Keeps obvious PHI out of an
AI coding agent's context: value-free scanner + Claude Code hooks, one Rust binary. Started 2026-12-04 as a Python
prototype (phi-guard); rewritten ground-up in Rust from 2026-12-05. Design + roadmap:
`docs/phi-hook-design-and-roadmap.md`.

## Rules for this repo

- **Synthetic data only.** Never add real records, real customer/org names, real file/table/column names, real counts,
  or anything from an employer's systems. Org-specific markers belong in a user's `.phi-hook.toml`, never in the repo.
  Sweep before every commit (gitleaks + a grep for work-derived terms).
- **Never echo matched text** in any output path (CLI, hook, errors, tests).
- **No incident narrative.** Explain the general risk (agents peeking at data), not any specific event.
- **Rust == Python reference.** `py/phi_ref` is the oracle. Any rule change lands in both; `make diff` must report 0
  mismatches. `\w \W \b \B` are rewritten to Python's word definition (`py_word_compat`); keep it.
- **Prefilter invariant**: every rule match contains its family's keyword (aho-corasick) or a core regex. When changing
  rules or keywords run `make test` (incl. `py/tests/test_equivalence.py`), `bench/mutation_check.py`, and `make diff`.
- Patterns: HS (whitespace minus line breaks), never `\s`. Don't type U+2028/U+2029 or other invisible chars literally
  into source; write escapes (`\x{2028}` in Rust patterns, `\u2028` in Python). Watch `format!` braces: `\x{{b0}}`.
- Rule regexes compile lazily (`OnceLock`); start-up must stay a few ms. Config patterns compile eagerly (as cores) so a
  bad user regex fails at start-up.
- Commits here carry NO Claude trailer.

## Layout

- `src/lib.rs`: rules, fold, aho-corasick prefilter, per-line rule matching, config. `src/main.rs`: CLI (`scan`, `specs`).
- `py/phi_ref/`: Python reference (scanner + prototype hook). `py/tests/`: its tests.
- `bench/`: `diff_rust_vs_ref.py` (parity), `rust_speed.py`, Python speed/latency/prefilter experiments,
  `mutation_check.py`, phi-gate comparison, result write-ups.
- `bakeoff/`: rules vs Presidio (needs a venv: presidio-analyzer, faker, spaCy en_core_web_sm/lg).
- `docs/`: design + roadmap.

## Build / test

`make test` (Rust unit + Python reference + diff), `make diff`, `make bench`. The Makefile sets
`CARGO_HOME=~/.cache/cargo` because sandboxed sessions can't write `~/.cargo`.

## Current frontier

See `.resume/phi-hook.md`.
