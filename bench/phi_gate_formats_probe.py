#!/usr/bin/env python3
"""Fairness check the other way: phi-gate's formats (claims/billing/interop) through phi-hook. Synthetic samples,
written here in the shapes phi-gate's README lists. Also runs phi-gate on them if its src dir is given.

    python3 -I bench/phi_gate_formats_probe.py [/path/to/phi-gate/src]
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "py"))
from phi_ref.scanner import Scanner  # noqa: E402

SAMPLES = {
    "X12 835/837 NM1*QC + DMG": "ISA*00*~NM1*QC*1*DOE*JANE****MI*W123456789~DMG*D8*19600102*F~CLP*CLM1*1*100*80~",
    "HL7 v2 PID": "MSH|^~\\&|LAB|HOSP|||202612041200||ADT^A01|1|P|2.5\rPID|1||4455667^^^HOSP^MR||DOE^JANE||19600102|F",
    "FHIR Patient JSON": '{"resourceType": "Patient", "name": [{"family": "Doe", "given": ["Jane"]}], "birthDate": "1960-01-02"}',
    "street address + diagnosis": "Jane Doe, 42 Elm Street, Springfield, IL 62704. Dx: E11.9",
    "Luhn-valid card (labelled)": "card number 4539 1488 0343 6467",
    "member ID (labelled)": "Member ID: XQP123456789",
    "XML <DateOfBirth>": "<Patient><DateOfBirth>1960-01-02</DateOfBirth><SSN>219-09-9999</SSN></Patient>",
    "patientName camelCase": '{"patientName": "Jane Doe", "visitReason": "chest pain"}',
}


def main():
    sc = Scanner({})
    pg = None
    if len(sys.argv) > 1:
        sys.path.append(os.path.abspath(sys.argv[1]))
        from phi_gate import config, scanner as pgs
        cfg = config.load(tempfile.mkdtemp())
        pg = lambda t: pgs.scan_text(t, cfg).decision  # noqa: E731
    print(f"{'sample':30} {'phi-hook ref medium':18} {'phi-gate':10}")
    for name, text in SAMPLES.items():
        hits = sc.scan_text(text, "medium")
        ours = ",".join(sorted(hits)) if hits else "MISS"
        print(f"{name:30} {ours[:40]:42} {pg(text) if pg else '-'}")


if __name__ == "__main__":
    main()
