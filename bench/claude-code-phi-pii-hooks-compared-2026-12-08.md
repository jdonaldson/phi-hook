# Claude Code PHI / PII / secret hooks compared (2026-12-08)

Eight open-source hooks, run as black boxes the way Claude Code runs them: one subprocess per event, hook JSON on stdin,
decision read from exit code and stdout. Default configuration for every tool, fresh empty project dir, `HOME` pointed
at a temp dir. Script: `bench/vs_all_hooks.py`. All data synthetic; nothing third-party is vendored here.

| tool | commit tested | lang | licence |
|---|---|---|---|
| phi-hook (this repo) | `rust-core` | Rust | Apache-2.0 |
| [obutuz/phi-gate](https://github.com/obutuz/phi-gate) | `71d8efefebc5` | Python | MIT |
| [SilentAutomaton/redact-hook](https://github.com/SilentAutomaton/redact-hook) | `64d73d228032` | Python | MIT |
| [l-mb/claude-code-redaction-hooks](https://github.com/l-mb/claude-code-redaction-hooks) | `a3b8b6574f44` | Python | Apache-2.0 |
| [koalabs-ai/ai-hooks](https://github.com/koalabs-ai/ai-hooks) | `79f513ee8bb3` | Go | Apache-2.0 |
| [Adi-2494/agentsentinel](https://github.com/Adi-2494/agentsentinel) | `bf8a6f2e0c85` | Python | custom |
| [sdursun1979/pii-gate](https://github.com/sdursun1979/pii-gate) | `05f593145fa8` | Python | MIT |
| [coo-quack/sensitive-canary](https://github.com/coo-quack/sensitive-canary) | `db65ef430caa` | TypeScript | MIT |

Not run: [crp4222/PrivAiTe](https://github.com/crp4222/PrivAiTe) and [JeremieSamson/pii-hole](https://github.com/JeremieSamson/pii-hole)
are API proxies (Presidio / GLiNER), a different layer: they scrub what leaves the machine, not what the agent holds.

## How it is scored

Two doors. **output** = `PostToolUse` on Bash with the text as stdout (an agent peeking at a data file). **prompt** =
`UserPromptSubmit` with the text as the prompt. Each tool is scored at the doors it implements.

- **caught**: the model never sees the text. At the prompt door: block. At the output door: only a replacement
  (`updatedToolOutput`) that changes the text counts. Exit 2 or `decision: "block"` on `PostToolUse` does *not*
  withhold anything (the tool already ran); it is scored as **flag**.
- **residual**: among caught positives, a planted value still visible in what the hook emitted. 0.00 for every tool.

Three corpora, each flattering someone:

- **A, bake-off** (840 blocks, 60 per generator): operational/purchasing data, PHI positives + decoy negatives.
  Written around phi-hook's label vocabulary. Flatters phi-hook.
- **B, formats** (8 samples): X12, HL7, FHIR, XML, cards, member IDs. Written from phi-gate's README. Flatters phi-gate.
- **C, neutral** (1,080 blocks): cards, IBAN, key shapes, emails, phones, SSN in prose, plus code/log/hash decoys.
  Generated at run time (no secret-shaped literal in this repo). Flatters the secret/PII tools.

## Results

| tool / door | A recall | A FP | B recall | C recall | C FP | flag only | p50 ms/call |
|---|---|---|---|---|---|---|---|
| **phi-hook / output** | **0.54** | 0.00 | 0.38 | 0.08 | 0.00 | 0.00 | **4** |
| phi-gate / prompt | 0.38 | 0.00 | **1.00** | 0.17 | 0.00 | 0.00 | 94 |
| phi-gate / output | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.28 | 94 |
| sensitive-canary / prompt | 0.30 | 0.17 | 0.50 | **0.75** | 0.00 | 0.00 | 193 |
| pii-gate / prompt | 0.00 | 0.00 | 0.12 | 0.50 | 0.00 | 0.00 | 47 |
| redact-hook / output | 0.00 | 0.03 | 0.25 | 0.42 | 0.00 | 0.00 | 33 |
| agentsentinel / output | 0.00 | 0.00 | 0.12 | 0.42 | 0.17 | 0.00 | 53 |
| ai-hooks / output | 0.00 | 0.00 | 0.00 | 0.33 | 0.00 | 0.00 | 4 |
| l-mb (example rules) / prompt | 0.00 | 0.00 | 0.00 | 0.33 | 0.00 | 0.42 | 61 |
| l-mb (example rules) / output | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.33 | 61 |

Latency is wall time per hook call, including interpreter start-up (Apple silicon, macOS). Zero errors in 25,000+ calls.

### Who catches what (caught fraction, selected kinds)

| kind | phi-hook | phi-gate (prompt) | canary | pii-gate | redact-hook | agentsentinel | ai-hooks |
|---|---|---|---|---|---|---|---|
| A: labelled CSV / JSON / key-value | 1.00 | 1.00 | 0.38–1.00 | 0 | 0 | 0 | 0 |
| A: labelled IDs + dates | 1.00 | 0 | 0 | 0 | 0 | 0 | 0 |
| A: headerless / positional / unlabeled | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| B: HL7 PID, X12, address + Dx | 0 | 1.00 | 0 | 0 | HL7 only | 0 | 0 |
| C: SSN in prose | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| C: card (Luhn) | 0 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0 |
| C: key shapes, PEM, DB URL password | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| C: IBAN | 0 | 0 | 1.00 | 1.00 | 0.02 | 0.02 | 0 |
| C: email / US phone (realistic) | 0 | 0 | 1.00 | 0 | 0 | 0 | 0 |
| C: email / phone in reserved ranges | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

False positives: sensitive-canary blocks every vendor-rep contact line (business email + phone; 1.00);
agentsentinel redacts npm lockfile `sha512-` integrity hashes as secrets (1.00); redact-hook redacts some
vendor-rep phones (0.15). Everything else: 0.

## What it says

1. **Two different jobs.** Only phi-hook and phi-gate look for PHI. The rest guard secrets and general PII, and on
   labelled patient data they catch nothing; phi-hook catches no keys, cards or IBANs. Running phi-hook next to a secret
   redactor (ai-hooks is also ~4 ms) covers both; neither replaces the other.
2. **On tool output, phi-hook is the only PHI tool that withholds.** phi-gate's output-door hits (0.28) are flags: the
   data is already in context with a warning attached, as its README says. phi-gate is far stronger on prompts and on
   clinical interchange formats (B: 1.00 vs 0.38).
3. **Nobody catches unlabelled data.** Headerless CSV, positional fields and bare IDs are 0 for every tool.
   Label-anchored rules cannot see them; this is the shared ceiling, not a phi-hook gap.
4. **Defaults decide most of these numbers.** redact-hook ships email, SSN and IBAN off; l-mb ships no rules at all
   (its example file was used, marked *); agentsentinel's phone rule is for Indian numbers. Every tool here would score
   higher with configuration.
5. **Speed:** phi-hook and ai-hooks (compiled) run at ~4 ms per call; the Python tools 33–94 ms; the TypeScript one
   ~190 ms (Node type-stripping on every call).

## Update: header lookup (corpus D)

The commonest real miss is a peek that skips line 1: `tail`, `sed -n 5000,5010p`, `grep CABG cases.csv`,
`tail -n +2 | cut | sort` print rows of a labelled CSV without its labels. phi-hook now reads line 1 of each file a
Bash command's rows come from (and of a Read page that starts past line 1) and withholds on a PHI header
(`src/peek.rs`). Pipelines that end in an aggregate (`| wc -l`, `grep -c`, `grep -l`) are left alone: counts are what
the withhold message asks the agent to use.

**D, header-skipping peeks** (420 blocks): real temp files, each command really run to produce the stdout. Positives
read a PHI-labelled CSV but print no header row; negatives tail a purchasing CSV or reduce the labelled one to a count.

| | D recall | D FP | A / B / C (unchanged?) | p50 ms, passed / withheld |
|---|---|---|---|---|
| phi-hook before (`1ffd697`) | 0.00 | 0.00 | 0.54 / 0.38 / 0.08 | 3.8 / n.a. |
| phi-hook with header lookup | **1.00** | **0.00** | 0.54 / 0.38 / 0.08 (identical) | 3.7 / 14.9 |
| every other tool | 0.00 | 0.00 | | |

Withheld calls cost ~12–15 ms in every corpus (rule regexes compile lazily on a hit), not because of the lookup:
passed calls stay at ~3.7 ms. Not covered: globs and `$VAR` paths (not expanded), files without a header row, a
`cd` into an unknown directory, and `awk` scripts that aggregate (withheld even though they print a sum).

## Update: path taint (corpus E)

What a header lookup cannot see: a derived file with no header (`tail -n +2 cases.csv > rows.csv`, then
`head rows.csv`), a copy or move of one, and a file whose labels sit below line 1 (a report with a labelled table
under a preamble). phi-hook now keeps per-session path taint (`src/taint.rs`): once an output is withheld, the files
its rows came from stay withheld if their own header or content has a hit, and files written from a tainted or
PHI-headed source (`>`, `>>`, `tee`, `cp`, `mv`) are tainted too. State is path hashes only, one file per session.

**E, two-step sessions** (420 scored calls): `setup` commands run for real and go to the hook first, then the scored
command. Positives: derived rows, derived cut/sort, a copy of derived rows, a slice of a report after a full view of
it. Negatives: the same moves on purchasing data, a count derived from the PHI file (`grep -c > n.txt`), and a clean
file printed in the same withheld output as a PHI one.

| | E recall | E FP | A / B / C / D | p50 ms, passed / withheld by taint |
|---|---|---|---|---|
| phi-hook with header lookup only (`f1aefec`) | 0.00 | 0.00 | 0.54 / 0.38 / 0.08 / 1.00 | 3.8 / n.a. |
| phi-hook with path taint | **1.00** | **0.00** | identical | 3.8 / 3.9 |
| every other tool | 0.00–0.01 | 0.00 | | |

A taint hit skips the scan, so it costs no more than a pass. Marking can cost a full read of a withheld source file
(capped at 64 MiB) to check that it really holds PHI; that happens only on calls that are already withheld. Not
covered: paths through `$VAR` / `$(...)`, writes by programs the reader does not model (`python x.py > out` is
modelled only as a redirect of a non-row-passing command, so `out` is not tainted), and anything across sessions.

## Caveats

- Corpus A was written by phi-hook's author around phi-hook's labels; B was written from phi-gate's README. Read
  per-corpus, not as one leaderboard.
- Email and phone are `low` severity in phi-hook, below its default `medium` floor, so they score 0 by design.
- One machine, one run per tool, default configs, Bash output and prompts only (no Read/MCP payloads).
- C's first draft used `example.org` and `555` numbers; detectors that skip reserved ranges scored 0 on them. Those
  are kept as separate kinds; the realistic kinds are the ones in the table.

Reproduce: unpack each tool's tarball into its own folder under one directory, build ai-hooks
(`go build ./cmd/ai-hooks`), then `python -I bench/vs_all_hooks.py --rivals DIR --ai-hooks BIN --n 60` with a Python
that has `faker` and `pyyaml`.
