# Scanner speed: literal prefilter (2026-12-04)

Apple Silicon Mac, Python 3.15.2, severity `medium`, synthetic corpora from `bench/speed_bench.py` (seed 7).
Best of 3 in-process; hook e2e = fresh `python3 -I hook.py` process with a PostToolUse JSON payload.

## Throughput (50 MB)

| corpus | before: gate over whole text | after: prefilter | hook e2e after (stop after 20 lines) |
|---|---|---|---|
| clean purchasing CSV | 5.56 s (9.0 MB/s) | 1.25 s (40 MB/s) | 1.59 s |
| prose / logs | 5.45 s (9.2 MB/s) | 1.32 s (38 MB/s) | 1.69 s |
| sparse PHI (1 row per 10k) | 6.13 s (8.2 MB/s) | 1.26 s (40 MB/s) | 0.93 s |
| dense PHI (every row) | 23.2 s (2.2 MB/s) | 24.0 s (full counts, CLI) | 0.52 s |

## Per-call latency (small output, median of 15 fresh processes)

| step | ms |
|---|---|
| `python3 -I -c pass` | 18.6 |
| + `import re` | 23.0 |
| + compile medium gate | 27.0 |
| hook, small clean output | 28–30 (27 with `-S`) |
| hook, small PHI output (compiles all rules) | 42 |

## What changed

- **Literal prefilter.** Every gate match contains one of ~30 keywords (after a case fold) or a small core regex
  (`-\d\d-\d\d\d\d` for SSN, `@` / `[\-.]\d\d\d\d` for low). Only lines holding one run the gate. `re` scans a literal at
  ~1.2 GB/s per keyword but the case-insensitive alternation at ~9 MB/s, since it retries every alternative at every position.
- **Fold table.** `re.I` matches four non-ASCII chars to ASCII letters (U+0130, U+0131 → i; U+017F → s; U+212A → k),
  found by brute force over all code points. `casefold()` alone would miss two of them ("ıcd code" passes the gate).
- **`med` → `rec` / `medicaid` / `medicare`.** `med` is inside every "Medical"/"Medline" vendor name: 1 line in 6
  became a candidate on the CSV corpus (15 → 40 MB/s once replaced).
- **Line numbers from `str.count`/`find`** instead of Python-built line-start tables (sparse 22 → 40 MB/s).
- **`stop_after`** (hook uses 20): a PHI-dense output stops scanning once there's enough to explain the withhold.

## Soundness

`tests/test_equivalence.py`: generated-from-the-rules strings, case flips, the fold chars, all 11 line-break kinds,
chunk sizes 1/17/64/1 MiB, both configs; fast scan == naive per-line scan, 72,000 comparisons, 0 mismatches.
`bench/mutation_check.py`: 8 deliberate prefilter breaks (drop a keyword, stricter cores, missing fold entries), all
caught.

## Where the remaining time goes

- Clean data: ~30 `str.find` passes ≈ 0.8 ms/MB each. Pure Python has no multi-pattern search, so ~40 MB/s is near
  the stdlib ceiling. ripgrep with PCRE2 JIT on the same gate: ~72 MB/s, so not worth a dependency.
- Per call: ~19 ms is interpreter start-up; our code adds ~9 ms.
- Dense PHI with full counts (CLI): 24 rules × every line. The hook never pays this (stop_after).
