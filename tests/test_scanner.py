"""Scanner tests on SYNTHETIC data only (every value is invented). Run: python3 -m pytest -q  (or python3 tests/test_scanner.py)"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phi_guard.scanner import Scanner  # noqa: E402

SC = Scanner({})  # no org config
SC_ORG = Scanner({"markers": [r"AcmeClinicalExtract_\w+"]})

SHOULD_HIT_HIGH = {
    "MRN: 00412377": "label+value:mrn",
    "Medical Record Number = A1234567": "label+value:mrn",
    "PatEncounterID\t99887766": "label+value:patient",
    "Case #: 2024-000123": "label+value:case",
    "CaseID=88812": "label+value:case",
    "DOB: 03/14/1961": "label+value:dob",
    "date_of_birth|1961-03-14": "label+value:dob",
    "SSN 123-45-6789": "ssn",
    "Encounter ID: E55512": "label+value:encounter",
    "Medicare MBI: 1EG4TE5MK73": "label+value:insurance",
}
SHOULD_HIT_MEDIUM = {
    "mrn,patient_name,case_id": {"label:mrn", "label:patient", "label:case"},
    "columns: DOB, Admit Date, Primary Dx, ICD10_Code": {"label:dob", "label:admit", "label:diagnosis"},
    "a 67 year old patient": {"age-in-context"},
}
SHOULD_STAY_CLEAN_HIGH = [
    "po_number,item_id,vendor_item,qty,unit_price",
    "PO line number: 12",
    "account number 6100-200 (GL)",
    "member id 445 for the group",
    "col_17 equals col_48 on 70%",
    "file 1234 row 12",
    "case cost rows: input_id, no key",
    "the casework is done",
    "dosage form: tablet",
    "macOS build 27.2.0",
    "phone 555-0100",
    "the sync-diagnosis kit: 3 steps",
    "diagnosing the 2,024 contracts",
]


def test_high_hits():
    for text, rule in SHOULD_HIT_HIGH.items():
        assert rule in SC.scan_text(text, "high"), (text, rule)


def test_medium_hits():
    for text, rules in SHOULD_HIT_MEDIUM.items():
        assert rules <= set(SC.scan_text(text, "medium")), text


def test_clean_text():
    for text in SHOULD_STAY_CLEAN_HIGH:
        assert not SC.scan_text(text, "high"), text
    for text in ["po_number,item_id,vendor_item", "col_17 equals col_48", "file 1234 row 12", "case cost rows"]:
        assert not SC.scan_text(text, "medium"), text


def test_org_marker_only_with_config():
    t = "select * from AcmeClinicalExtract_2026"
    assert not SC.scan_text(t, "high")
    assert "configured-marker" in SC_ORG.scan_text(t, "high")


def test_line_numbers_and_counts():
    h = SC.scan_text("ok\nMRN: 1234567 and MRN: 7654321\nfine\nDOB: 1961-03-14", "high")
    assert h["label+value:mrn"].count == 2 and h["label+value:mrn"].lines == [2]
    assert h["label+value:dob"].lines == [4]


def test_cli_never_prints_values():
    vals = ["00412377", "A1234567", "99887766", "03/14/1961", "123-45-6789", "E55512", "1EG4TE5MK73"]
    body = "\n".join(SHOULD_HIT_HIGH)
    env = dict(os.environ, PHI_GUARD_CONFIG="/nonexistent")
    for args in ([], ["--json"]):
        p = subprocess.run([sys.executable, "-I", "-m", "phi_guard.scanner", *args, "-"], input=body, capture_output=True,
                           text=True, cwd=ROOT, env=env)
        assert p.returncode == 1, p.stderr
        for v in vals:
            assert v not in p.stdout + p.stderr, v


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except AssertionError as e:
                fails += 1
                print("FAIL", name, "-", e)
    sys.exit(1 if fails else 0)
