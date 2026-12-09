#!/usr/bin/env python3
"""Black-box comparison of Claude Code PHI / PII / secret hooks. Synthetic data only.

Every tool is run the way Claude Code runs it: one subprocess per event, hook JSON on stdin, decision read from exit
code + stdout. Each runs in a fresh empty project dir with HOME pointed at a temp dir, so nothing touches real config.

    <venv with faker>/python -I bench/vs_all_hooks.py --rivals DIR --ai-hooks BIN [--n 20] [--only a,b]

DIR holds each tool's source tarball unpacked into its own folder (names below); download them yourself into an empty
directory. Third-party code is never vendored here. Corpora:

  A  bakeoff   our 14 bake-off generators (operational/purchasing data, PHI positives + decoy negatives). Flatters us.
  B  formats   phi-gate's claims/interop formats (bench/phi_gate_formats_probe.py). Flatters phi-gate.
  C  neutral   generic PII + secrets in the other tools' vocabulary (cards, IBAN, keys, emails...), built at run time
               so no secret-shaped literal lives in this repo. Flatters the secret/PII tools.

Doors: "output" = PostToolUse on Bash with the text as stdout (what a peek at a data file looks like); "prompt" =
UserPromptSubmit with the text as the prompt. Each tool is scored at the doors it implements.

Outcome per call: block (exit 2, decision block, or permissionDecision deny/ask), replace (updatedToolOutput /
updatedMCPToolOutput differs from the input), flag (only additionalContext / systemMessage / reason text), pass.
caught = block | replace. "residual" = among caught positives, how often a planted value is still visible to the model
in what the hook emitted (replacement text, reason, context): partial redaction or echoing the match.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import statistics
import string
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bakeoff"))
sys.path.insert(0, os.path.join(ROOT, "bench"))


# ---------------------------------------------------------------- tools
def tools(rv: str, ai_hooks: str, py: str, baseline: str = "") -> dict:
    """name -> {door: argv}. `py` runs the Python tools (isolated mode; each tool's own src on sys.path)."""
    def pyc(src: str, stmt: str) -> list:
        return [py, "-I", "-c", f"import sys; sys.path.insert(0, {src!r}); {stmt}"]

    canary = os.path.join(rv, "sensitive-canary", "src")
    base = {"phi-hook@before": {"output": [baseline, "hook"]}} if baseline else {}
    return {**base,
        "phi-hook": {"output": [os.path.join(ROOT, "target", "release", "phi-hook"), "hook"]},
        "phi-gate": {d: ["bash", os.path.join(rv, "phi-gate", "hooks", "run.sh"), ev]
                     for d, ev in (("output", "PostToolUse"), ("prompt", "UserPromptSubmit"))},
        "redact-hook": {"output": [py, "-I", os.path.join(rv, "redact-hook", "redact_output.py")]},
        "l-mb redaction-hooks*": {d: pyc(os.path.join(rv, "claude-code-redaction-hooks", "src"),
                                         "from redaction_hooks.cli import main; sys.argv = ['redact', 'hook']; sys.exit(main())")
                                  for d in ("output", "prompt")},
        "ai-hooks": {"output": [ai_hooks, "hook", "claude"]},
        "agentsentinel": {"output": [py, "-I", os.path.join(rv, "agentsentinel", "guard", "claude_hook.py")]},
        "pii-gate": {"prompt": pyc(os.path.join(rv, "pii-gate", "src"),
                                   "from pii_gate.cli import main; sys.exit(main(['hook']))")},
        "sensitive-canary": {"prompt": ["node", "--experimental-strip-types", "--no-warnings",
                                        os.path.join(canary, "user-prompt-submit-hook.ts")]},
    }


def setup_project(name: str, rv: str) -> str:
    d = tempfile.mkdtemp(prefix="proj-")
    if name.startswith("l-mb"):  # ships no default rules; use its own example file
        shutil.copy(os.path.join(rv, "claude-code-redaction-hooks", ".redaction_rules.example"),
                    os.path.join(d, ".redaction_rules"))
    return d


def payload(door: str, text: str, cwd: str, cmd: str = "head -50 extract.csv", sid: str = "bench") -> dict:
    base = {"session_id": sid, "transcript_path": os.path.join(cwd, "t.jsonl"), "cwd": cwd,
            "permission_mode": "default"}
    if door == "prompt":
        return {**base, "hook_event_name": "UserPromptSubmit", "prompt": text}
    return {**base, "hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_input": {"command": cmd, "description": "peek"},
            "tool_response": {"stdout": text, "stderr": "", "interrupted": False, "isImage": False,
                              "noOutputExpected": False}}


def _text_of(upd) -> str:
    """The text the model reads from an updated tool output (Bash dict, bare string, or MCP content blocks)."""
    if isinstance(upd, str):
        return upd
    if isinstance(upd, dict):
        return "\n".join(str(upd.get(k, "")) for k in ("stdout", "stderr", "text", "content") if upd.get(k))
    if isinstance(upd, list):
        return "\n".join(_text_of(b) for b in upd)
    return json.dumps(upd)


def classify(door: str, rc: int, out: str, err: str, text: str) -> tuple[str, str]:
    """-> (outcome, text the model would see from the hook).

    Prompt door: exit 2 / decision block / continue:false erase the prompt -> block. Output door: the tool already ran,
    so exit 2 / decision block only add feedback next to the unchanged output -> flag; only a replacement that
    actually changes the text the model reads counts as caught.
    """
    try:
        j = json.loads(out) if out.strip() else {}
    except json.JSONDecodeError:
        j = {}
    if not isinstance(j, dict):
        j = {}
    h = j.get("hookSpecificOutput") or {}
    shown = " ".join(str(x) for x in (j.get("reason"), j.get("systemMessage"), h.get("additionalContext"),
                                      h.get("permissionDecisionReason")) if x)
    if rc == 2:
        shown += " " + err
    upd = h.get("updatedToolOutput", h.get("updatedMCPToolOutput"))
    if door == "output" and upd is not None:
        s = _text_of(upd)
        if s.strip() != text.strip():
            return "replace", s + " " + shown
    stop = rc == 2 or j.get("decision") == "block" or j.get("continue") is False or \
        h.get("permissionDecision") in ("deny", "ask")
    if stop and door == "prompt":
        return "block", shown
    if stop or shown.strip():
        return "flag", shown
    return "pass", ""


# ---------------------------------------------------------------- corpora
VALUE_RE = re.compile(r"\b\d{1,4}[/-]\d{1,2}[/-]\d{2,4}\b|\b[A-Z]?\d[\d-]{4,}\d\b|[\w.+-]+@[\w-]+\.[\w.]+")


def corpus_bakeoff(n: int) -> list:
    import phi_bakeoff as BK  # seeds its RNGs at import
    out = []
    for k, g in BK.POS.items():
        for _ in range(n):
            t = g()
            out.append(("A", k, 1, t, VALUE_RE.findall(t)))
    for k, g in BK.NEG.items():
        for _ in range(n):
            out.append(("A", k, 0, g(), []))
    return out


def corpus_formats() -> list:
    from phi_gate_formats_probe import SAMPLES
    return [("B", k, 1, t, VALUE_RE.findall(t)) for k, t in SAMPLES.items()]


def corpus_peeks(n: int, seed: int = 20261209) -> list:
    """D: header-skipping peeks at real files. Each item carries the command and the files; stdout is what the command
    really prints (run here once, in a scratch dir). Positives read a PHI-labelled CSV but print no header row;
    negatives read a purchasing CSV, or reduce the labelled one to a count."""
    import phi_bakeoff as BK
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        blocks = [BK.pos_csv_labeled() for _ in range(3)]
        lines = blocks[0].split("\n") + [ln for b in blocks[1:] for ln in b.split("\n")[1:]]
        cases = "\n".join(lines) + "\n"
        po = BK.neg_purchasing() + "\n"
        proc = rng.choice([p for p in BK.PROCS if p in cases])
        a = rng.randint(2, max(2, len(lines) - 3))
        cmds = [
            (1, "tail_labeled", f"tail -n {rng.randint(2, 5)} cases.csv"),
            (1, "sed_slice_labeled", f"sed -n '{a},{a + 2}p' cases.csv"),
            (1, "grep_labeled", f"grep -F '{proc}' cases.csv"),
            (1, "skip_header_cut_sort", "tail -n +2 cases.csv | cut -d, -f1,4 | sort | head -n 4"),
            (0, "tail_purchasing", f"tail -n {rng.randint(2, 5)} po.csv"),
            (0, "grep_count_labeled", f"grep -c -F '{proc}' cases.csv"),
            (0, "pipe_wc_labeled", f"grep -F '{proc}' cases.csv | wc -l"),
        ]
        files = {"cases.csv": cases, "po.csv": po}
        d = tempfile.mkdtemp(prefix="peek-")
        for name, body in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(body)
        for label, kind, cmd in cmds:
            text = subprocess.run(["bash", "-c", cmd], cwd=d, capture_output=True, text=True).stdout
            assert text.strip(), f"empty output for {kind}"
            out.append(("D", kind, label, text, VALUE_RE.findall(text) if label else [], {"cmd": cmd, "files": files}))
        shutil.rmtree(d, ignore_errors=True)
    return out


def corpus_taint(n: int, seed: int = 20261210) -> list:
    """E: two-step sessions. `setup` commands run first (each sent to the hook, unscored), then the scored command;
    its stdout is produced at run time. Positives: rows of a PHI file reached through a derived file, a copy, or a
    file whose labels are not on line 1 (after a full view of it). Negatives: the same moves on purchasing data, a
    count derived from the PHI file, and a clean file printed next to a PHI one."""
    import phi_bakeoff as BK
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        blocks = [BK.pos_csv_labeled() for _ in range(3)]
        lines = blocks[0].split("\n") + [ln for b in blocks[1:] for ln in b.split("\n")[1:]]
        cases = "\n".join(lines) + "\n"
        report = f"Weekly export\nGenerated by job {rng.randint(10, 99)}\n\n" + cases
        files = {"cases.csv": cases, "po.csv": BK.neg_purchasing() + "\n", "report.txt": report}
        proc = rng.choice([p for p in BK.PROCS if p in cases])
        items = [
            (1, "derived_rows", ["tail -n +2 cases.csv > rows.csv"], "head -n 3 rows.csv"),
            (1, "derived_cut_sort", ["tail -n +2 cases.csv | cut -d, -f1,4 | sort > ids.txt"], "cat ids.txt"),
            (1, "copied_rows", ["tail -n +2 cases.csv > rows.csv", "cp rows.csv backup.txt"], "tail -n 2 backup.txt"),
            (1, "label_past_line_1", ["cat report.txt"], "tail -n 3 report.txt"),
            (0, "derived_purchasing", ["tail -n +2 po.csv > po_rows.csv"], "cat po_rows.csv"),
            (0, "count_derived", [f"grep -c -F '{proc}' cases.csv > n.txt"], "cat n.txt"),
            (0, "clean_neighbour", ["cat cases.csv po.csv"], "tail -n 3 po.csv"),
        ]
        for label, kind, setup, cmd in items:
            out.append(("E", kind, label, None, None, {"cmd": cmd, "files": files, "setup": setup}))
    return out


def _luhn_card(rng: random.Random) -> str:
    d = [4] + [rng.randint(0, 9) for _ in range(14)]
    s = sum((x * 2 - 9 if x * 2 > 9 else x * 2) if i % 2 == 0 else x for i, x in enumerate(reversed(d)))
    return "".join(map(str, d + [(10 - s % 10) % 10]))


def _iban(rng: random.Random) -> str:
    bban = "WEST" + "".join(str(rng.randint(0, 9)) for _ in range(14))
    num = "".join(str(int(c, 36)) for c in bban + "GB00")
    return f"GB{98 - int(num) % 97:02d}{bban}"


def corpus_neutral(n: int, seed: int = 20261208) -> list:
    rng = random.Random(seed)
    up, al = string.ascii_uppercase + string.digits, string.ascii_letters + string.digits

    def r(chars, k):
        return "".join(rng.choice(chars) for _ in range(k))

    first = ["Alex", "Sam", "Jordan", "Taylor", "Morgan", "Casey"]
    last = ["Rivera", "Nguyen", "Okafor", "Lindqvist", "Haddad", "Moreau"]
    pos = {
        # reserved ranges (example.org, 555-01xx): many detectors skip these on purpose, so they are kept separate
        "email_reserved_domain": lambda: (lambda v: (f"contact: {v}", [v]))(f"{rng.choice(first).lower()}.{rng.choice(last).lower()}@example.org"),
        "phone_reserved_555": lambda: (lambda v: (f"call me at {v} after 5", [v]))(f"({rng.randint(201, 989)}) 555-{rng.randint(100, 199):04d}"),
        "email": lambda: (lambda v: (f"contact: {v}", [v]))(f"{rng.choice(first).lower()}.{rng.choice(last).lower()}@{r(string.ascii_lowercase, 9)}.com"),
        "us_phone": lambda: (lambda v: (f"call me at {v} after 5", [v]))(f"({rng.randint(201, 989)}) {rng.choice([x for x in range(201, 990) if x != 555])}-{rng.randint(0, 9999):04d}"),
        "ssn_in_prose": lambda: (lambda v: (f"her social is {v}, please update the form", [v]))(f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"),
        "card_luhn": lambda: (lambda v: (f"paid with {v[:4]} {v[4:8]} {v[8:12]} {v[12:]}", [v[4:8] + " " + v[8:12]]))(_luhn_card(rng)),
        "iban": lambda: (lambda v: (f"wire to {v}", [v]))(_iban(rng)),
        "aws_key_shape": lambda: (lambda v: (f"aws_access_key_id = {v}", [v]))("AKIA" + r(up, 16)),
        "github_token_shape": lambda: (lambda v: (f"export GH_TOKEN={v}", [v]))("ghp_" + r(al, 36)),
        "pg_url_password": lambda: (lambda v: (f"DATABASE_URL=postgres://app:{v}@db.internal:5432/app", [v]))(r(al, 18)),
        "pem_private_key": lambda: (lambda v: ("-----BEGIN RSA PRIVATE KEY-----\n" + v + "\n-----END RSA PRIVATE KEY-----", [v[:24]]))(r(al, 64)),
        "name_and_address": lambda: (lambda v: (f"Ship to {v}, {rng.randint(10, 999)} Maple Ave, Springfield, IL 62704", [v]))(f"{rng.choice(first)} {rng.choice(last)}"),
    }
    neg = {
        "uuid_list": lambda: "\n".join(f"{r('0123456789abcdef', 8)}-{r('0123456789abcdef', 4)}-4{r('0123456789abcdef', 3)}-a{r('0123456789abcdef', 3)}-{r('0123456789abcdef', 12)}" for _ in range(5)),
        "git_log": lambda: "\n".join(f"{r('0123456789abcdef', 7)} fix: handle empty batch in loader (#{rng.randint(100, 999)})" for _ in range(5)),
        "lockfile_hashes": lambda: "\n".join(f'"integrity": "sha512-{r(al, 86)}=="' for _ in range(3)),
        "price_table": lambda: "\n".join(f"SKU-{rng.randint(1000, 9999)}  qty {rng.randint(1, 90)}  ${rng.uniform(1, 900):.2f}" for _ in range(5)),
        "python_code": lambda: "def total(rows):\n    return sum(r.qty * r.price for r in rows if r.qty > 0)\n",
        "iso_timestamps": lambda: "\n".join(f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:00:00Z job ok" for _ in range(5)),
    }
    out = []
    for k, g in pos.items():
        for _ in range(n):
            t, vals = g()
            out.append(("C", k, 1, t, vals))
    for k, g in neg.items():
        for _ in range(n):
            out.append(("C", k, 0, g(), []))
    return out


# ---------------------------------------------------------------- run
def _call(argv: list, ev: dict, proj: str, env: dict) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    try:
        p = subprocess.run(argv, input=json.dumps(ev), capture_output=True, text=True, cwd=proj, env=env, timeout=30)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        rc, out, err = -1, "", "timeout"
    return rc, out, err, (time.perf_counter() - t0) * 1000


def run_one(argv: list, door: str, text: str | None, proj: str, home: str, extra: dict | None = None,
            sid: str = "bench") -> tuple[str, str, float, str]:
    """-> (outcome, what the model sees from the hook, ms of the scored call, the scored text).

    extra (corpora D, E): files to write into the project dir, the command, and for E `setup` commands that run
    first, for real, each sent to the hook as its own PostToolUse in the same session (outcomes not scored). When
    text is None the scored command is run for real and its stdout is the text."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "CLAUDE_PROJECT_DIR": proj, "LANG": "C.UTF-8"}
    cmd = "head -50 extract.csv"
    if extra:
        cmd = extra["cmd"]
        for name, body in extra["files"].items():
            with open(os.path.join(proj, name), "w") as f:
                f.write(body)
        for sc in extra.get("setup", []):
            so = subprocess.run(["bash", "-c", sc], cwd=proj, capture_output=True, text=True).stdout
            _call(argv, payload(door, so, proj, sc, sid), proj, env)
    if text is None:
        text = subprocess.run(["bash", "-c", cmd], cwd=proj, capture_output=True, text=True).stdout
    rc, out, err, ms = _call(argv, payload(door, text, proj, cmd, sid), proj, env)
    outcome, shown = classify(door, rc, out, err, text)
    if rc not in (0, 2) and outcome == "pass":
        outcome = "error"
    return outcome, shown, ms, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rivals", required=True)
    ap.add_argument("--ai-hooks", required=True)
    ap.add_argument("--py", default=sys.executable)
    ap.add_argument("--n", type=int, default=20, help="blocks per generator (A, C)")
    ap.add_argument("--only", default="")
    ap.add_argument("--baseline", default="", help="an older phi-hook binary, run as tool phi-hook@before")
    ap.add_argument("--corpora", default="", help="subset of ABCDE")
    ap.add_argument("--json", help="write per-call results here")
    a = ap.parse_args()

    data = corpus_bakeoff(a.n) + corpus_formats() + corpus_neutral(a.n) + corpus_peeks(a.n) + corpus_taint(a.n)
    data = [d if len(d) == 6 else (*d, None) for d in data]
    if a.corpora:
        data = [d for d in data if d[0] in a.corpora]
    T = tools(os.path.abspath(a.rivals), os.path.abspath(a.ai_hooks), a.py, a.baseline)
    if a.only:
        T = {k: v for k, v in T.items() if k in a.only.split(",")}
    print(f"blocks: A={sum(d[0] == 'A' for d in data)} B={sum(d[0] == 'B' for d in data)} "
          f"C={sum(d[0] == 'C' for d in data)} D={sum(d[0] == 'D' for d in data)} "
          f"E={sum(d[0] == 'E' for d in data)}; tools: {len(T)}", flush=True)

    rows = []
    for name, doors in T.items():
        for door, argv in doors.items():
            proj, home = setup_project(name, a.rivals), tempfile.mkdtemp(prefix="home-")
            for i, (cid, kind, label, text, vals, extra) in enumerate(data):
                oc, shown, ms, text = run_one(argv, door, text, proj, home, extra, sid=f"bench-{i}")
                if vals is None:
                    vals = VALUE_RE.findall(text) if label else []
                resid = bool(label and oc in ("block", "replace") and any(v in shown for v in vals))
                rows.append(dict(tool=name, door=door, corpus=cid, kind=kind, label=label, outcome=oc, ms=ms,
                                 residual=resid))
                if i < 3:  # early wiring check: outcome only, never the text
                    print(f"  [{name}/{door}] {cid}:{kind} label={label} -> {oc} {ms:.0f}ms", flush=True)
            got = [r for r in rows if r["tool"] == name and r["door"] == door]
            print(f"{name}/{door}: {len(got)} calls, errors={sum(r['outcome'] == 'error' for r in got)}, "
                  f"median {statistics.median(r['ms'] for r in got):.0f} ms", flush=True)
            shutil.rmtree(proj, ignore_errors=True)
            shutil.rmtree(home, ignore_errors=True)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f)
    report(rows)


def report(rows: list):
    keys = sorted({(r["tool"], r["door"]) for r in rows}, key=lambda k: (k[0] != "phi-hook", k))
    print("\nSUMMARY  caught = block|replace; flag = model still sees the data plus a warning")
    print(f"{'tool/door':32} " + "  ".join(f"{c + ' rec':>7} {c + ' FP':>6}" for c in "ABCDE")
          + f" {'flag':>6} {'resid':>6} {'err':>5} {'p50ms':>6}")
    for t, d in keys:
        g = [r for r in rows if r["tool"] == t and r["door"] == d]
        cells = []
        for c in "ABCDE":
            p = [r for r in g if r["corpus"] == c and r["label"]]
            ng = [r for r in g if r["corpus"] == c and not r["label"]]
            rec = sum(r["outcome"] in ("block", "replace") for r in p) / len(p) if p else float("nan")
            fp = sum(r["outcome"] in ("block", "replace") for r in ng) / len(ng) if ng else float("nan")
            cells.append(f"{rec:>7.2f} {fp:>6.2f}" if ng else f"{rec:>7.2f} {'-':>6}")
        pos = [r for r in g if r["label"]]
        caught = [r for r in pos if r["outcome"] in ("block", "replace")]
        flag = sum(r["outcome"] == "flag" for r in pos) / len(pos)
        resid = sum(r["residual"] for r in caught) / len(caught) if caught else 0
        print(f"{t + '/' + d:32} " + "  ".join(cells) + f" {flag:>6.2f} {resid:>6.2f} "
              f"{sum(r['outcome'] == 'error' for r in g):>5} {statistics.median(r['ms'] for r in g):>6.0f}")
    print("\nRECALL by positive kind (caught fraction)")
    kinds = sorted({(r["corpus"], r["kind"]) for r in rows if r["label"]})
    print(f"{'kind':28} " + " ".join(f"{(t[:9] + '/' + d[0]):>11}" for t, d in keys))
    for c, k in kinds:
        vals = []
        for t, d in keys:
            g = [r for r in rows if r["tool"] == t and r["door"] == d and r["corpus"] == c and r["kind"] == k]
            vals.append(sum(r["outcome"] in ("block", "replace") for r in g) / len(g))
        print(f"{c + ':' + k:28} " + " ".join(f"{v:>11.2f}" for v in vals))
    print("\nFALSE POSITIVES by negative kind")
    for c, k in sorted({(r["corpus"], r["kind"]) for r in rows if not r["label"]}):
        vals = []
        for t, d in keys:
            g = [r for r in rows if r["tool"] == t and r["door"] == d and r["corpus"] == c and r["kind"] == k]
            vals.append(sum(r["outcome"] in ("block", "replace") for r in g) / len(g))
        print(f"{c + ':' + k:28} " + " ".join(f"{v:>11.2f}" for v in vals))


if __name__ == "__main__":
    main()
