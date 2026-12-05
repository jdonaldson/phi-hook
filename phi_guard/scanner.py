#!/usr/bin/env python3
"""phi_guard.scanner: flag obvious PHI text patterns. Rule-based, stdlib only.

Reports WHICH rules hit, HOW MANY times and on WHICH line numbers. It never prints the matched text or the line:
a masked excerpt still leaks. Exit 0 = clean, 1 = hit, 2 = error.

    python3 -m phi_guard.scanner FILE [FILE ...]
    some_command | python3 -m phi_guard.scanner -
    python3 -m phi_guard.scanner --json --min-severity high FILE

Severity:
  high    a PHI label WITH a value next to it (MRN: 12345), an SSN shape, an org-configured file/table marker
  medium  a PHI label alone (a header "Patient Name", a column "dob"), age phrasing
  low     contact data (email, US phone): common in non-PHI text
Limits: an unlabeled MRN is just a number; label rules can't see it, and positional/headerless columns defeat them.
This narrows risk; it doesn't make data safe.

Speed: one combined gate regex per severity floor runs over the whole text; clean text stops there. Rules run only on
lines where the gate fired and compile only after a hit. Patterns use HS (whitespace minus line breaks) instead of
\\s, so a whole-text match can never span lines: results equal a per-line scan.
"""
from __future__ import annotations

import os
import re
import sys
from bisect import bisect_right

# whitespace that is NOT a line break for str.splitlines() (\s minus \n \v \f \r \x1c-\x1e \x85 \u2028 \u2029)
HS = "\\t\\x1f \\xa0\\u1680\\u2000-\\u200a\\u202f\\u205f\\u3000"
SEP = "[" + HS + r"_\-.#:]*"   # between words in a label: "Patient Name", "patient_name", "PatientName", "MRN#"
VAL = "[" + HS + r"]*(?:[:=#]|\bis\b|,|\t|\|)[" + HS + r"]*['\"]?"  # label-to-value glue: "MRN: ", CSV/TSV/pipe cells
WS = "[" + HS + "]"

# Label families, matched case-insensitively with word-ish boundaries.
LABELS = {
    "mrn": r"(?:mrn|med(?:ical)?" + SEP + r"rec(?:ord)?" + SEP + r"(?:num(?:ber)?|no|n[o°]|#|id)?)",
    "patient": r"(?:pat(?:ient)?" + SEP + r"(?:name|first|last|id|num(?:ber)?|no|#|encounter(?:" + SEP + r"id)?|acct|account)"
               r"|patencounterid|pt" + SEP + r"(?:name|id))",
    "dob": r"(?:dob|d\.o\.b\.?|date" + SEP + r"of" + SEP + r"birth|birth" + SEP + r"date|birthdate)",
    "ssn": r"(?:ssn|social" + SEP + r"security(?:" + SEP + r"(?:num(?:ber)?|no|#))?)",
    "case": r"(?:case" + SEP + r"(?:id|num(?:ber)?|no|#)|surg(?:ical)?" + SEP + r"case" + SEP + r"(?:id|num(?:ber)?|no|#))",
    "encounter": r"(?:encounter" + SEP + r"(?:id|num(?:ber)?|no|#)|visit" + SEP + r"(?:id|num(?:ber)?)|fin" + SEP + r"(?:num(?:ber)?|#))",
    "admit": r"(?:admit(?:ted)?" + SEP + r"date|admission" + SEP + r"date|discharge" + SEP + r"date|date" + SEP + r"of" + SEP + r"service|dos)",
    # bare "diagnosis" is common prose ("diagnosis of the bug"); only coded forms count
    "diagnosis": r"(?:diagnosis" + SEP + r"(?:code|cd|desc(?:ription)?)|dx" + SEP + r"(?:code|cd)|icd" + SEP + r"(?:10|9)"
                 r"(?:" + SEP + r"(?:code|cm|pcs))?|primary" + SEP + r"(?:dx|diagnosis))",
    "insurance": r"(?:insurance" + SEP + r"(?:id|num(?:ber)?)|policy" + SEP + r"(?:num(?:ber)?|#)|subscriber" + SEP + r"id|medicaid" + SEP + r"id|medicare" + SEP + r"(?:id|num(?:ber)?|mbi)|hicn)",
}
# "account number" / "member id" are deliberately NOT labels: in purchasing/finance data they are GL accounts and group
# members. Add them via config if your data needs them.

B = r"(?<![A-Za-z0-9])"   # left boundary that also works before "_" / "#"
E = r"(?![A-Za-z])"       # right boundary: allow digits/punctuation after (MRN123 is still a label+value)
SSN = r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"
AGE = B + r"(?:age[d]?" + WS + r"*[:=]?" + WS + r"*\d{1,3}\b|\d{1,3}" + WS + r"*(?:yo|y/o|year[s]?(?:" + WS + r"|-)old)\b)"
EMAIL = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
PHONE = r"(?<!\d)(?:\(\d{3}\)" + WS + r"?|\d{3}[\-.])\d{3}[\-.]\d{4}(?!\d)"

SEV_RANK = {"low": 0, "medium": 1, "high": 2}
CHUNK = 1 << 20  # scan unit: bounds the folded copy and lets stop_after exit early

# Prefilter: every built-in gate match contains one of these literals (after _fold) or a core regex below. A line with
# none of them cannot match, so the slow gate runs only on candidate lines. Keep in sync with LABELS / AGE: the test
# suite fuzzes the gate and fails if a match lacks a keyword.
LABEL_KEYWORDS = ("mrn", "rec", "medicaid", "medicare", "pat", "pt", "dob", "d.o.b", "birth", "ssn", "social", "case", "encounter", "visit",
                  "fin", "admi", "discharge", "service", "dos", "diagnosis", "dx", "icd", "insurance", "policy",
                  "subscriber", "hicn")
AGE_KEYWORDS = ("age", "yo", "y/o", "year")
SSN_CORE = r"-\d\d-\d\d\d\d"           # inside every SSN match
LOW_CORES = (r"@", r"[\-.]\d\d\d\d")   # inside every EMAIL / PHONE match
# Non-ASCII chars that re.I matches to an ASCII letter (brute-forced over all code points; tested). str.lower() and
# str.casefold() both miss some of them (casefold turns U+0130 into two chars; U+0131 has no ASCII fold).
_FOLD_SPECIAL = {"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"}


def _fold(text: str) -> str:
    """Lowercase so a case-insensitive ASCII-letter match in `text` is a plain substring match in the result.
    Line breaks are preserved one for one (tested), so line numbers agree with `text`."""
    if not text.isascii():
        for c, r in _FOLD_SPECIAL.items():
            if c in text:
                text = text.replace(c, r)
    return text.lower()


def load_config(path: str | None = None) -> dict:
    """Org-specific settings, kept OUT of this repo: extra file/table markers, extra labels.

    Looked up in order: explicit path, $PHI_GUARD_CONFIG, $CLAUDE_PROJECT_DIR/.phi-guard.toml, ~/.config/phi-guard/config.toml.
      markers = ["SomeClinicalExtract_\\\\w+", "tmp_case_history"]   # regexes, case-insensitive, severity high
      labels  = { account = "account[_ ]?(?:number|no)" }         # extra label families (regex fragments)
    """
    cands = [path, os.environ.get("PHI_GUARD_CONFIG"),
             os.path.join(os.environ["CLAUDE_PROJECT_DIR"], ".phi-guard.toml") if os.environ.get("CLAUDE_PROJECT_DIR") else None,
             os.path.expanduser("~/.config/phi-guard/config.toml")]
    for c in cands:
        if c and os.path.isfile(c):
            import tomllib
            with open(c, "rb") as f:
                return tomllib.load(f)
    return {}


class Scanner:
    def __init__(self, config: dict | None = None):
        cfg = load_config() if config is None else config
        labels = dict(LABELS)
        labels.update(cfg.get("labels", {}))
        markers = [m for m in cfg.get("markers", []) if m]
        label_alt = "|".join(labels.values())
        specs = []
        for fam, frag in labels.items():
            specs.append((f"label+value:{fam}", "high", B + frag + E + VAL + r"[A-Za-z]{0,3}\d[\w\-/]{2,}", True))
            specs.append((f"label:{fam}", "medium", B + frag + E, True))
        specs.append(("ssn", "high", SSN, False))
        marker = "|".join(f"(?:{m})" for m in markers)
        if marker:
            specs.append(("configured-marker", "high", marker, True))
        specs += [("age-in-context", "medium", AGE, True), ("email", "low", EMAIL, False), ("us-phone", "low", PHONE, False)]
        self.specs = specs
        mk = "|(?i:" + marker + ")" if marker else ""
        lab = "(?i:" + B + "(?:" + label_alt + ")" + E
        self._gate_src = {
            "high": lab + VAL + r"[A-Za-z]{0,3}\d[\w\-/]{2,})|" + SSN + mk,
            "medium": lab + ")|" + SSN + mk + "|(?i:" + AGE + ")",
        }
        self._gate_src["low"] = self._gate_src["medium"] + "|" + EMAIL + "|" + PHONE
        self._gates: dict = {}
        self._rules = None
        # prefilter: literals searched in folded text, regexes in the original text
        extra = [frag for fam, frag in labels.items() if LABELS.get(fam) != frag]
        cores = [SSN_CORE] + ([f"(?i:{marker})"] if marker else []) + \
                ([f"(?i:{B}(?:{'|'.join(extra)}){E})"] if extra else [])
        self._pre_src = {
            "high": (LABEL_KEYWORDS, cores),
            "medium": (LABEL_KEYWORDS + AGE_KEYWORDS, cores),
            "low": (LABEL_KEYWORDS + AGE_KEYWORDS, cores + list(LOW_CORES)),
        }
        self._pre: dict = {}

    def gate(self, floor: str):
        g = self._gates.get(floor)
        if g is None:
            g = self._gates[floor] = re.compile(self._gate_src[floor])
        return g

    def rules(self):
        if self._rules is None:
            self._rules = [(n, s, re.compile(p, re.I if ci else 0)) for n, s, p, ci in self.specs]
        return self._rules

    def prefilter(self, floor: str):
        p = self._pre.get(floor)
        if p is None:
            kws, cores = self._pre_src[floor]
            p = self._pre[floor] = (kws, [re.compile(c) for c in cores])
        return p

    def scan_text(self, text: str, min_severity: str = "low", max_lines: int = 20, stop_after: int | None = None,
                  chunk: int = CHUNK) -> dict:
        """Rule hits by rule name. stop_after=N: stop once N lines are confirmed (counts then cover only the lines
        scanned so far; the result's `truncated` attribute says so). Equal to a per-line scan otherwise."""
        hits = Hits()
        gate = self.gate(min_severity)
        kws, cores = self.prefilter(min_severity)
        floor = SEV_RANK[min_severity]
        active = None
        only_nl = not _OTHER_BREAK.search(text)  # then "\n" is the only line break: cheap counting and skipping
        n, base, line0, confirmed = len(text), 0, 0, 0
        while base < n:
            end = n
            if n - base > chunk:
                m = _LINEBREAK.search(text, base + chunk)
                if m:
                    end = m.end()
            part = text[base:end]
            cand, nlines = _candidate_lines(part, kws, cores, only_nl)
            for k_c, (i, a, b) in enumerate(cand):  # (1-based line within part, segment start, end), ascending
                seg = part[a:b]
                if not gate.search(seg):
                    continue
                if active is None:
                    active = [(nm, s, rx) for nm, s, rx in self.rules() if SEV_RANK[s] >= floor]
                ln = line0 + i
                for name, sev, rx in active:
                    k = len(rx.findall(seg))
                    if k:
                        h = hits.get(name)
                        if h is None:
                            h = hits[name] = Hit(name, sev)
                        h.count += k
                        if len(h.lines) < max_lines:
                            h.lines.append(ln)
                confirmed += 1
                if stop_after is not None and confirmed >= stop_after:
                    hits.truncated = end < n or k_c < len(cand) - 1
                    return hits
            # a part ends right after a line break (except the last), so the next part starts a new line
            line0 += nlines
            base = end
        return hits


class Hit:
    __slots__ = ("rule", "severity", "count", "lines")

    def __init__(self, rule, severity):
        self.rule, self.severity, self.count, self.lines = rule, severity, 0, []

    def __repr__(self):
        return f"Hit({self.rule}, {self.severity}, {self.count}, {self.lines})"


class Hits(dict):
    truncated = False



_LINEBREAK = re.compile("\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")
_OTHER_BREAK = re.compile("[\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")
_DEFAULT: Scanner | None = None


def _candidate_lines(part: str, kws, cores, only_nl: bool):
    """([(line, start, end), ...], number of line breaks in part). Lines are 1-based within part, ascending; a
    candidate contains a keyword (case-insensitively) or a core match. Over-includes freely; must never miss a line
    the gate would match. Positions in _fold(part) equal positions in part (tested: no lower() changes length once
    U+0130 is replaced), so keyword and core positions share one coordinate system."""
    pos = []
    low = _fold(part)
    nfind = low.find
    for kw in kws:
        p = nfind(kw)
        while p != -1:
            pos.append(p)
            if only_nl:  # skip the rest of this line: one hit per line is enough
                e = nfind("\n", p)
                if e == -1:
                    break
                p = nfind(kw, e + 1)
            else:
                p = nfind(kw, p + 1)
    for rx in cores:
        pos.extend(m.start() for m in rx.finditer(part))
    if only_nl:
        nlines = part.count("\n")
        if not pos:
            return [], nlines
        out, line, cur_start, cur_end, n = [], 1, 0, -1, len(part)
        for p in sorted(pos):
            if p < cur_end:
                continue  # same line as the previous candidate
            ls = part.rfind("\n", 0, p) + 1
            line += part.count("\n", cur_start, ls)
            cur_start = ls
            e = part.find("\n", p)
            cur_end = n if e == -1 else e + 1
            out.append((line, ls, cur_end))
        return out, nlines
    starts = [0] + [m.end() for m in _LINEBREAK.finditer(part)]
    nl = len(starts)
    lines = sorted({bisect_right(starts, p) for p in pos})
    return [(i, starts[i - 1], starts[i] if i < nl else len(part)) for i in lines], nl - 1


def default() -> Scanner:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Scanner()
    return _DEFAULT


def scan_text(text: str, min_severity: str = "low", max_lines: int = 20, stop_after: int | None = None) -> dict:
    return default().scan_text(text, min_severity, max_lines, stop_after)


def scan_lines(lines, min_severity: str = "low", max_lines: int = 20, stop_after: int | None = None) -> dict:
    return scan_text("\n".join(lines), min_severity, max_lines, stop_after)


def main(argv=None) -> int:
    import argparse
    import json
    ap = argparse.ArgumentParser(description="Flag obvious PHI text patterns; value-free output.")
    ap.add_argument("paths", nargs="+", help="files, or - for stdin")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-severity", choices=list(SEV_RANK), default="low")
    ap.add_argument("--config", help="TOML with org-specific markers/labels")
    a = ap.parse_args(argv)
    sc = Scanner(load_config(a.config)) if a.config else default()
    report = []
    for p in a.paths:
        try:
            text = sys.stdin.read() if p == "-" else open(p, encoding="utf-8", errors="replace").read()
        except OSError as e:
            print(f"phi_guard: cannot read {p}: {e.strerror}", file=sys.stderr)
            return 2
        for h in sorted(sc.scan_text(text, a.min_severity).values(), key=lambda h: (-SEV_RANK[h.severity], h.rule)):
            report.append({"path": p, "rule": h.rule, "severity": h.severity, "count": h.count, "lines": h.lines})
    if a.json:
        print(json.dumps({"clean": not report, "hits": report}, indent=1))
    elif not report:
        print("phi_guard: clean")
    else:
        for r in report:
            print(f"{r['severity']:6} {r['rule']:28} x{r['count']:<5} {r['path']} lines {','.join(map(str, r['lines']))}")
    return 1 if report else 0


if __name__ == "__main__":
    sys.exit(main())
