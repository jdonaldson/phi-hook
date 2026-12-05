# PHI detector bake-off: phi-guard rules vs Presidio (2026-12-04)

`bakeoff/phi_bakeoff.py`, seed 20261204. 840 synthetic blocks (one block ≈ one tool output): 8 PHI shapes × 60 and
6 decoy shapes × 60 (purchasing extracts, a supply extract with a surgeon column, count tables, SQL, vendor-rep contact
lines, work-chat engineering prose with colleague first names). A block is flagged if the system finds anything
(Presidio: score ≥ 0.5 over PHI-type entities). Presidio analyzer with spaCy 3.8 `en_core_web_sm` / `_lg`.

## Recall (share of PHI blocks flagged)

| system | csv labeled | csv headerless | positional cols | key:value | name in prose | json | ids+dates labeled | unlabeled ids | ALL |
|---|---|---|---|---|---|---|---|---|---|
| rules, high | 0.00 | 0.00 | 0.00 | 0.67 | 0.00 | 0.00 | 0.00 | 0.00 | 0.08 |
| **rules, medium** | 1.00 | 0.00 | 0.00 | 1.00 | 0.32 | 1.00 | 1.00 | 0.00 | **0.54** |
| Presidio sm, all entities | 1.00 | 1.00 | 1.00 | 0.97 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| Presidio sm, PERSON ≥ .85 | 0.67 | 0.27 | 0.97 | 0.28 | 0.78 | 0.67 | 1.00 | 0.12 | 0.59 |
| rules medium + sm PERSON ≥ .85 | 1.00 | 0.27 | 0.97 | 1.00 | 0.80 | 1.00 | 1.00 | 0.12 | 0.77 |
| Presidio lg, all entities | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| rules medium + lg PERSON ≥ .85 | 1.00 | 0.10 | 0.93 | 1.00 | 0.97 | 1.00 | 1.00 | 0.02 | 0.75 |

## False positives (share of clean blocks flagged), latency per block

| system | purchasing | supply + surgeon | counts | sql | vendor rep | eng. prose | ALL | ms median | ms p95 |
|---|---|---|---|---|---|---|---|---|---|
| **rules, medium** | 0 | 0 | 0 | 0 | 0 | 0 | **0.00** | 0.0 | 0.1 |
| Presidio sm, all entities | 1.00 | 1.00 | 0.92 | 0.62 | 1.00 | 1.00 | 0.92 | 6.1 | 13.1 |
| Presidio lg, all entities | 1.00 | 1.00 | 0.28 | 0.28 | 1.00 | 1.00 | 0.76 | 6.4 | 13.9 |
| rules medium + sm PERSON ≥ .85 | 1.00 | 0.53 | 0 | 0.33 | 0.95 | 0.98 | 0.63 | 2.7 | 12.7 |
| rules medium + lg PERSON ≥ .85 | 0 | 0.62 | 0 | 0 | 0.98 | 0.98 | 0.43 | 3.2 | 13.0 |

Presidio cold start (model load + warm-up): sm 0.3 s, lg 0.6 s (warm disk cache).

## What it says

- **Presidio with every entity on catches everything and flags everything**: DATE_TIME and LOCATION fire on any
  purchasing or supply extract. As a gate on operational data, that's a 76–92% false-alarm rate.
- **Its one useful add is PERSON** (+21–23 pts recall), at a 43–63% false-alarm rate, almost all from ordinary work
  text that names colleagues, vendor reps and surgeons. A name alone usually isn't PHI in operational data.
- **The small model is fragile.** Renaming the purchasing CSV's column headers (2026-12-05, to generic names) moved
  sm PERSON's false alarms on purchasing blocks from 15% to 100%; lg stayed at 0%. Same rows, different header words.
- **Headerless rows and unlabeled IDs stay ~undetected by every precise system.** An MRN and a date with no label
  look exactly like a PO number and a date. Only DATE_TIME catches them, and it fires on everything.
- **Rules (medium)**: 0% false positives, 54% recall, sub-millisecond. A good always-on gate whose misses are exactly
  the no-label shapes; those need data-handling rules (counts only for clinical extracts), not a better regex.

## Caveats

- Synthetic positives partly mirror the rules' own label vocabulary, which flatters the rules on labeled shapes. The
  no-label shapes are the honest part of the test.
- The engineering-prose decoy is template text with Faker first names; a real chat log will vary more.
- Only spaCy sm/lg were tested; transformer or GLiNER models were not.
- In a sandbox without network, a Presidio dependency (tldextract) can't fetch the public-suffix list; it ran anyway.
