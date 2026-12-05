#!/usr/bin/env python3
"""Differential test: Rust `phi-hook scan --json` vs the Python reference (py/phi_ref) on generated inputs.

    python3 bench/diff_rust_vs_ref.py target/release/phi-hook [N_DOCS]

Inputs: documents generated FROM the rule regexes (py/tests/test_equivalence.make_doc: case flips, the fold chars, all
line-break kinds) plus a few exotic characters for \\w / \\b / \\d differences, under the default config and a config
with markers and extra labels, at all three severities. Prints the first mismatches (rule names, counts, line numbers
only; inputs are synthetic) and a total. Exit 1 on any mismatch.
"""
import json
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
sys.path.insert(0, os.path.join(ROOT, "py", "tests"))
from phi_ref import scanner as S  # noqa: E402
import test_equivalence as T  # noqa: E402

T.FILL += "²½ⅫΩ٣ ̈"  # superscript/fraction/roman numeral/greek/arabic-indic digit/combining mark
CFG = {"markers": [r"zz_extract_\w+"], "labels": {"acct": r"acct" + S.SEP + r"(?:num|no)"}}
CFG_TOML = 'markers = ["zz_extract_\\\\w+"]\n[labels]\nacct = ' + json.dumps(CFG["labels"]["acct"]) + "\n"


def ref(doc, sc, sev):
    return {k: (h.severity, h.count, h.lines) for k, h in sc.scan_text(doc, sev).items()}


def rust(binary, paths, sev, cfg_path, home):
    env = dict(os.environ, HOME=home, PHI_HOOK_CONFIG="/nonexistent")
    env.pop("CLAUDE_PROJECT_DIR", None)
    args = [binary, "scan", "--json", "--min-severity", sev] + (["--config", cfg_path] if cfg_path else []) + paths
    p = subprocess.run(args, capture_output=True, text=True, env=env)
    if p.returncode not in (0, 1):
        raise SystemExit(f"rust failed ({p.returncode}): {p.stderr[:300]}")
    out = {q: {} for q in paths}
    for h in json.loads(p.stdout)["hits"]:
        out[h["path"]][h["rule"]] = (h["severity"], h["count"], h["lines"])
    return out


def main():
    binary = os.path.abspath(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    rng = random.Random(20261205)
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "cfg.toml")
    open(cfg_path, "w").write(CFG_TOML)
    total = fails = 0
    for cfg, cpath in [({}, None), (CFG, cfg_path)]:
        sc = S.Scanner(cfg)
        parsed = [T.sre_parse.parse(p) for _, _, p, _ in sc.specs]
        docs = [T.make_doc(rng, parsed) for _ in range(n)]
        paths = []
        for i, d in enumerate(docs):
            p = os.path.join(tmp, f"doc{i:05d}_{bool(cfg)}.txt")
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(d)
            paths.append(p)
        for sev in ("low", "medium", "high"):
            got_all = {}
            for k in range(0, len(paths), 500):
                got_all.update(rust(binary, paths[k:k + 500], sev, cpath, tmp))
            for d, p in zip(docs, paths):
                want, got = ref(d, sc, sev), got_all[p]
                total += 1
                if want != got:
                    fails += 1
                    if fails <= 8:
                        print(f"MISMATCH cfg={bool(cfg)} sev={sev} {os.path.basename(p)}")
                        for r in sorted(set(want) | set(got)):
                            if want.get(r) != got.get(r):
                                print(f"   {r:28} ref={want.get(r)}  rust={got.get(r)}")
                        print("   doc:", ascii(d)[:300])
    print(f"rust vs reference: {total} comparisons, {fails} mismatches")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
