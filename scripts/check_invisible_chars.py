#!/usr/bin/env python3
"""Fail if any tracked source file contains an invisible or line-breaking Unicode character typed literally.

Patterns here must write such characters as escapes (\\x{2028} in Rust, \\u2028 in Python): a literal one is invisible in
review, and an editor or tool can silently change or drop it. Prints file:line:codepoint only, never the line.

    python3 scripts/check_invisible_chars.py            # all tracked files
"""
import subprocess
import sys
import unicodedata

EXTS = (".rs", ".py", ".toml", ".md", ".json", ".yml", ".yaml", ".sh")
# explicit list + every format (Cf) / line/para separator (Zl, Zp) / non-ASCII space (Zs) character
EXTRA = {0x85, 0x0B, 0x0C, 0x1C, 0x1D, 0x1E}


def bad(ch: str) -> bool:
    cp = ord(ch)
    if cp < 0x80:
        return cp in EXTRA
    return cp in EXTRA or unicodedata.category(ch) in ("Cf", "Zl", "Zp", "Zs")


def main() -> int:
    files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True, check=True).stdout.split("\0")
    found = 0
    for f in files:
        if not f.endswith(EXTS):
            continue
        try:
            text = open(f, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError) as e:
            print(f"{f}: unreadable as UTF-8 ({type(e).__name__})")
            found += 1
            continue
        for n, line in enumerate(text.split("\n"), 1):
            for ch in line:
                if bad(ch):
                    print(f"{f}:{n}: U+{ord(ch):04X} {unicodedata.name(ch, '?')}")
                    found += 1
    if found:
        print(f"{found} invisible/line-breaking character(s) typed literally; write them as escapes")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
