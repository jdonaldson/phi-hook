#!/usr/bin/env python3
"""Does test_equivalence have teeth? Break the prefilter on purpose; each break must produce mismatches."""
import io
import os
import sys
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
sys.path.insert(0, os.path.join(ROOT, "py", "tests"))
from phi_ref import scanner as S  # noqa: E402
import test_equivalence as T  # noqa: E402

orig = (S.LABEL_KEYWORDS, S.AGE_KEYWORDS, S.SSN_CORE, dict(S._FOLD_SPECIAL), S.LOW_CORES)
breaks = {
    "drop keyword 'icd'": lambda: setattr(S, "LABEL_KEYWORDS", tuple(k for k in orig[0] if k != "icd")),
    "drop keyword 'pt'": lambda: setattr(S, "LABEL_KEYWORDS", tuple(k for k in orig[0] if k != "pt")),
    "drop keyword 'rec'": lambda: setattr(S, "LABEL_KEYWORDS", tuple(k for k in orig[0] if k != "rec")),
    "drop keyword 'year'": lambda: setattr(S, "AGE_KEYWORDS", tuple(k for k in orig[1] if k != "year")),
    "SSN core too strict": lambda: setattr(S, "SSN_CORE", r"-\d\d-\d\d\d\d\d"),
    "fold table missing U+0131": lambda: S._FOLD_SPECIAL.pop("\u0131"),
    "fold table missing U+017F": lambda: S._FOLD_SPECIAL.pop("\u017f"),
    "phone core too strict": lambda: setattr(S, "LOW_CORES", ("@", r"-\d\d\d\d")),
}
for name, brk in breaks.items():
    brk()
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = T.main(1500)
    print(f"{name:30} -> {'CAUGHT' if rc else 'MISSED'}  ({buf.getvalue().strip().splitlines()[-1]})", flush=True)
    S.LABEL_KEYWORDS, S.AGE_KEYWORDS, S.SSN_CORE, fold, S.LOW_CORES = orig
    S._FOLD_SPECIAL.clear(); S._FOLD_SPECIAL.update(fold)
