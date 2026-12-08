#!/usr/bin/env python3
"""The fast scan (prefilter + gate + chunking) must equal a naive per-line scan. Synthetic, generated inputs only.

Strings are generated FROM the rule regexes (a small random walker over the parsed pattern), so every label/value form
the rules accept gets exercised, then case-flipped, sprinkled with the non-ASCII chars re.I folds to ASCII, joined with
every line-break kind, and scanned with tiny chunk sizes so lines straddle chunk edges.
    python3 tests/test_equivalence.py [N_DOCS]
"""
import os
import random
import re
import sys

try:
    from re import _parser as sre_parse, _constants as C
except ImportError:  # older Pythons
    import sre_parse  # type: ignore
    import sre_constants as C  # type: ignore

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phi_ref import scanner as S  # noqa: E402

BREAKS = ["\n", "\r\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
SPECIAL = {"i": ["İ", "ı"], "s": ["ſ"], "k": ["K"]}
FILL = "abcdefghijklmnopqrstuvwxyz ABCXYZ0123456789 _-.#:,|=\t'\"/@()éßİ"


def reference(text, sc, sev, max_lines=20):
    floor = S.SEV_RANK[sev]
    hits = {}
    for ln, line in enumerate(text.splitlines(), 1):
        for name, s, rx in sc.rules():
            if S.SEV_RANK[s] < floor:
                continue
            k = len(rx.findall(line))
            if k:
                h = hits.setdefault(name, [s, 0, []])
                h[1] += k
                if len(h[2]) < max_lines:
                    h[2].append(ln)
    return {k: tuple(v[:2]) + (v[2],) for k, v in hits.items()}


def as_tuple(hits):
    return {k: (h.severity, h.count, h.lines) for k, h in hits.items()}


def gen(node, rng, depth=0):
    out = []
    for op, av in node:
        if op is C.LITERAL:
            out.append(chr(av))
        elif op is C.NOT_LITERAL:
            out.append(rng.choice([c for c in "ax1 " if ord(c) != av]))
        elif op is C.ANY:
            out.append(rng.choice("ab1 "))
        elif op is C.IN:
            out.append(pick_in(av, rng))
        elif op is C.BRANCH:
            out.append(gen(rng.choice(av[1]), rng, depth + 1))
        elif op is C.SUBPATTERN:
            out.append(gen(av[-1], rng, depth + 1))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)):
            lo, hi, sub = av
            hi = min(hi, lo + 3) if hi != C.MAXREPEAT else lo + 3
            out.append("".join(gen(sub, rng, depth + 1) for _ in range(rng.randint(lo, hi))))
        elif op in (C.AT, C.ASSERT, C.ASSERT_NOT):
            pass
        else:
            raise NotImplementedError(op)
    return "".join(out)


def pick_in(items, rng):
    neg = any(op is C.NEGATE for op, _ in items)
    pool = []
    for op, av in items:
        if op is C.LITERAL:
            pool.append(chr(av))
        elif op is C.RANGE:
            lo, hi = av
            pool += [chr(lo), chr(hi), chr(rng.randint(lo, hi))]
        elif op is C.CATEGORY:
            pool += {C.CATEGORY_DIGIT: list("0794"), C.CATEGORY_WORD: list("aZ_5"),
                     C.CATEGORY_SPACE: [" ", "\t"]}.get(av, ["x"])
    if neg:
        return rng.choice([c for c in "aZ5 _-" if c not in pool] or ["~"])
    return rng.choice(pool)


def mutate(s, rng):
    out = []
    for ch in s:
        r = rng.random()
        if ch.lower() in SPECIAL and r < 0.08:
            out.append(rng.choice(SPECIAL[ch.lower()]))
        elif r < 0.5:
            out.append(ch.swapcase())
        else:
            out.append(ch)
    return "".join(out)


def make_doc(rng, parsed):
    lines = []
    for _ in range(rng.randint(1, 12)):
        parts = []
        for _ in range(rng.randint(0, 3)):
            parts.append("".join(rng.choice(FILL) for _ in range(rng.randint(0, 12))))
            if rng.random() < 0.7:
                parts.append(mutate(gen(rng.choice(parsed), rng), rng))
        lines.append("".join(parts))
    breaks = ["\n"] if rng.random() < 0.5 else BREAKS  # half the docs take the \n-only fast path
    text = ""
    for ln in lines:
        text += ln + rng.choice(breaks)
    return text if rng.random() < 0.5 else text[:-1]


def main(n=4000):
    rng = random.Random(20261204)
    configs = [{}, {"markers": [r"zz_extract_\w+"], "labels": {"acct": r"acct" + S.SEP + r"(?:num|no)"}}]
    fails = 0
    for cfg in configs:
        sc = S.Scanner(cfg)
        parsed = [sre_parse.parse(p) for _, _, p, _ in sc.specs]
        for i in range(n):
            doc = make_doc(rng, parsed)
            for sev in ("low", "medium", "high"):
                want = reference(doc, sc, sev)
                for chunk in (S.CHUNK, 1, 17, 64):
                    got = as_tuple(sc.scan_text(doc, sev, chunk=chunk))
                    if got != want:
                        fails += 1
                        if fails <= 5:
                            print(f"MISMATCH cfg={bool(cfg)} sev={sev} chunk={chunk} doc#{i}\n want={want}\n got ={got}")
                            print("  doc repr:", ascii(doc)[:400])
    print(f"equivalence: {n * len(configs) * 3 * 4} comparisons, {fails} mismatches")
    return 1 if fails else 0


def test_fold_table_complete():
    """Every non-ASCII char that re.I matches to an ASCII letter must fold to that letter."""
    rx = re.compile("(?i)[a-z]")
    for cp in range(0x80, 0x110000):
        c = chr(cp)
        if rx.fullmatch(c):
            letter = next(L for L in "abcdefghijklmnopqrstuvwxyz" if re.fullmatch("(?i)" + L, c))
            assert S._fold(c) == letter, hex(cp)


def test_fold_keeps_length():
    """_candidate_lines relies on positions in _fold(text) equalling positions in text."""
    for cp in range(0x110000):
        if not 0xD800 <= cp <= 0xDFFF:
            assert len(S._fold(chr(cp))) == 1, hex(cp)


def test_fold_keeps_line_breaks():
    text = "".join(chr(cp) for cp in range(0x110000) if not 0xD800 <= cp <= 0xDFFF)
    assert len(text.splitlines()) == len(S._fold(text).splitlines())


if __name__ == "__main__":
    test_fold_table_complete(); print("ok   test_fold_table_complete")
    test_fold_keeps_line_breaks(); print("ok   test_fold_keeps_line_breaks")
    test_fold_keeps_length(); print("ok   test_fold_keeps_length")
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 4000))
