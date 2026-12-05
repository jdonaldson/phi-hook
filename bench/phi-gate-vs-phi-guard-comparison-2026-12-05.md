# phi-gate vs phi-guard (to be published as phi-hook): measured comparison (2026-12-05)

phi-gate = github.com/obutuz/phi-gate, `main` tarball fetched 2026-12-05, default config, run from its own directory.
Scripts: `bench/vs_phi_gate.py` (our bake-off blocks + speed corpora), `bench/phi_gate_formats_probe.py` (its formats).
All data synthetic.

## Scope

| | phi-gate | phi-guard |
|---|---|---|
| Prompts (`UserPromptSubmit`) | blocks | — |
| File reads (Read, NotebookRead, Grep, Bash shell analysis, git history) | denies **before** the read | Read only (deny) |
| Writes / commits / outbound tools / its own config | blocks | — |
| Output of a query or program (`PostToolUse`) | **flags**: the data is already in context; the agent is told not to repeat it | **replaces** the output (`updatedToolOutput`): the model gets a value-free report instead |
| Containers (xlsx, docx, zip, sqlite), X12, HL7, FHIR | parsed | — |
| Redact / restore CLI, hash-chained audit log, managed policy | yes | — |
| Windows | no (bash wrapper) | no (needs Python) |
| Licence, deps | MIT, stdlib | Apache-2.0, stdlib |

## Detection on our bake-off (840 blocks: operational/purchasing data)

| | recall | false positives | missed shapes |
|---|---|---|---|
| phi-guard medium | 0.54 | 0.00 | headerless, positional, unlabeled IDs |
| phi-gate, block | 0.38 | 0.00 | + **surgical case tables** (case_id, case_date, procedure, surgeon), names in prose |
| phi-gate, warn+block | 0.38 | 0.17 | vendor-rep contact lines all warn |

Caveat: these positives were written around phi-guard's label vocabulary, which flatters it.

## Detection on phi-gate's formats (8 samples written from its README)

phi-gate blocks 8/8. phi-guard catches 3/8 (FHIR birthDate, XML DOB/SSN, `patientName`) and misses X12 NM1/DMG,
HL7 PID, address + diagnosis, Luhn card, labelled member ID (member ID is excluded on purpose: in purchasing data it
means a GPO member). This test was written in phi-gate's vocabulary, which flatters it.

## Speed (10 MB, in-process, best of 2)

| corpus | phi-guard | phi-gate |
|---|---|---|
| clean purchasing CSV | 0.26 s (38.6 MB/s) | 3.76 s (2.7 MB/s) |
| prose / logs | 0.27 s (37.7 MB/s) | 1.89 s (5.3 MB/s) |
| sparse PHI | 0.26 s | 4.17 s |
| dense PHI (full scan) | 4.49 s | 3.98 s |

## Reading

- **They guard different doors.** phi-gate is strong *before* data moves (files, git, writes, prompts, outbound).
  phi-guard's one distinctive mechanism is *after* a query or program has run: replacing the output. phi-gate's own
  README says that path "is only checked after it runs" and is flagged, not withheld.
- **Domain.** phi-gate targets claims/billing/interop (X12, HL7, FHIR, member IDs). phi-guard targets
  surgical/case data seen through purchasing-style pipelines (case IDs, encounters, admit dates).
- **Speed.** phi-guard's prefilter is ~7–14× faster on clean text; equal on PHI-dense text.
- **Not yet verified live:** that `updatedToolOutput` keeps the original Bash output from the model in a real
  Claude Code session. The docs say so; no end-to-end test has been run. This is the claimed differentiator, so test
  it before pitching it upstream.
