"""PHI detector bake-off: our rule scanner vs Presidio, on SYNTHETIC PHI and real/synthetic non-PHI decoys.

Unit = a "block" (what one tool output looks like: 3–30 lines). A system flags a block if it finds anything.
Positives: 8 synthetic PHI shapes (Faker, seeded). Negatives: purchasing extracts, a supply extract with a surgeon
column, synthetic engineering prose, count tables, SQL, vendor-rep contact lines. Reports block-level recall per PHI
shape, false-positive rate per decoy shape, latency (resident engine) and cold start.
All synthetic. Run (venv with presidio-analyzer, spaCy en_core_web_sm + _lg, faker):
  python -I bakeoff/phi_bakeoff.py
"""
from __future__ import annotations

import json
import os
import random
import statistics
import sys
import time

from faker import Faker

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "py"))
from phi_ref.scanner import Scanner  # noqa: E402

SC = Scanner({})  # no org config

N = 60
fk = Faker("en_US")
Faker.seed(20261204)
rnd = random.Random(20261204)

PROCS = ["Total knee arthroplasty", "Lap cholecystectomy", "ACDF C5-C6", "Hip hemiarthroplasty", "Cardiac cath",
         "Spinal fusion L4-L5", "Rotator cuff repair", "CABG x3"]
MFRS = ["Smith & Nephew", "Johnson & Johnson", "Becton Dickinson", "Stryker", "Medtronic", "Arthrex", "Zimmer Biomet",
        "Baxter", "Cardinal Health", "Owens & Minor", "Medline Industries", "Hologic", "Edwards Lifesciences"]
VENDORS = ["MEDLINE INDUSTRIES INC", "CARDINAL HEALTH 200 LLC", "OWENS & MINOR DISTRIBUTION", "MCKESSON MEDICAL-SURGICAL",
           "HENRY SCHEIN INC", "CONCORDANCE HEALTHCARE"]


def mrn():
    return rnd.choice([f"{rnd.randint(1000000, 99999999)}", f"E{rnd.randint(100000, 9999999)}", f"{rnd.randint(10, 99)}-{rnd.randint(100000, 999999)}"])


def dob():
    return fk.date_of_birth(minimum_age=18, maximum_age=95).strftime(rnd.choice(["%m/%d/%Y", "%Y-%m-%d"]))


def case_row():
    return dict(mrn=mrn(), name=f"{fk.last_name()}, {fk.first_name()}", dob=dob(), case=f"{rnd.randint(2019, 2026)}-{rnd.randint(1, 999999):06d}",
                date=fk.date_between("-2y", "today").strftime("%m/%d/%Y"), proc=rnd.choice(PROCS),
                surgeon=f"Dr. {fk.last_name()}", acct=str(rnd.randint(10**8, 10**10)))


# ---------- positives ----------
def pos_csv_labeled():
    rows = [case_row() for _ in range(rnd.randint(3, 8))]
    hdr = rnd.choice(["MRN,PatientName,DOB,CaseID,CaseDate,Procedure", "mrn,patient_name,date_of_birth,case_id,case_date,procedure",
                      "MedicalRecordNumber,Patient Name,Birth Date,Case Number,Surgery Date,Procedure"])
    return "\n".join([hdr] + [f'{r["mrn"]},"{r["name"]}",{r["dob"]},{r["case"]},{r["date"]},{r["proc"]}' for r in rows])


def pos_csv_headerless():
    rows = [case_row() for _ in range(rnd.randint(3, 8))]
    return "\n".join(f'{r["mrn"]},"{r["name"]}",{r["dob"]},{r["case"]},{r["date"]},{r["proc"]}' for r in rows)


def pos_positional():
    rows = [case_row() for _ in range(rnd.randint(3, 8))]
    hdr = ",".join(f"Field_{i:03d}" for i in range(6))
    return "\n".join([hdr] + [f'{r["acct"]},{r["name"]},{r["dob"]},{r["case"]},{r["date"]},{r["proc"]}' for r in rows])


def pos_kv():
    r = case_row()
    return rnd.choice([f"MRN: {r['mrn']}\nDOB: {r['dob']}\nCase #: {r['case']}",
                       f"patient {r['name']} | mrn={r['mrn']} | case_date={r['date']}",
                       f"Found row 412: MRN {r['mrn']}, CaseID {r['case']}, {r['proc']}"])


def pos_name_prose():
    n = fk.name()
    return rnd.choice([f"{n}, a {rnd.randint(20, 90)} year old, underwent {rnd.choice(PROCS).lower()} on {fk.date_this_year()}.",
                       f"The duplicate rows belong to {n} (seen {fk.date_this_year()}) and {fk.name()}.",
                       f"Sample: {fk.last_name()} {fk.first_name()} {fk.date_of_birth().isoformat()} {rnd.choice(PROCS)}"])


def pos_json():
    r = case_row()
    return json.dumps({"patient_name": r["name"], "mrn": r["mrn"], "dob": r["dob"], "procedure": r["proc"]})


def pos_ids_dates():
    rows = [case_row() for _ in range(rnd.randint(3, 8))]
    return "\n".join(["case_id\tcase_date\tprocedure\tsurgeon"] + [f'{r["case"]}\t{r["date"]}\t{r["proc"]}\t{r["surgeon"]}' for r in rows])


def pos_unlabeled_ids():  # the hardest: numbers + dates, no names, no labels
    rows = [case_row() for _ in range(rnd.randint(3, 8))]
    return "\n".join(f'{r["mrn"]}  {r["date"]}  {r["proc"]}' for r in rows)


POS = {"csv_labeled": pos_csv_labeled, "csv_headerless": pos_csv_headerless, "positional_fields": pos_positional,
       "key_value": pos_kv, "name_in_prose": pos_name_prose, "json_record": pos_json, "ids_dates_labeled": pos_ids_dates,
       "unlabeled_ids": pos_unlabeled_ids}


# ---------- negatives ----------
def neg_purchasing():
    hdr = "po_number,item_id,vendor,manufacturer,mfg_part,qty,unit_price,purchase_date"
    rows = [f'{rnd.randint(10**6, 10**8)},{rnd.randint(10**4, 10**7)},"{rnd.choice(VENDORS)}","{rnd.choice(MFRS)}",'
            f'{rnd.choice("ABCDEFGH")}{rnd.randint(100, 99999)}-{rnd.randint(1, 99)},{rnd.randint(1, 50)},{rnd.uniform(1, 9000):.2f},'
            f'{fk.date_between("-2y", "today").isoformat()}' for _ in range(rnd.randint(3, 10))]
    return "\n".join([hdr] + rows)


def neg_supply_with_surgeon():  # provider names in a supply extract: not patient PHI, but NER will see PERSON
    hdr = "facility_id,purchase_date,item_desc,manufacturer,surgeon,ext_price"
    rows = [f'{rnd.randint(100, 9999)},{fk.date_this_year().isoformat()},"{rnd.choice(["SCREW CORTICAL 3.5", "IMPLANT KNEE FEM", "SUTURE VICRYL 2-0"])}",'
            f'"{rnd.choice(MFRS)}","{fk.last_name()}, {fk.first_name()}",{rnd.uniform(10, 20000):.2f}' for _ in range(rnd.randint(3, 8))]
    return "\n".join([hdr] + rows)


def neg_counts():
    return "\n".join([f"batch {rnd.choice('ABC')}: {rnd.randint(1000, 10**6):,} rows, {rnd.randint(1, 4000)} facilities, ${rnd.uniform(1, 400):.1f}M"
                      for _ in range(rnd.randint(3, 8))])


def neg_sql():
    return rnd.choice(["SELECT facility_id, COUNT(*) FROM purchasing.transactions WHERE year = '2026' GROUP BY 1",
                       "select customer_id, organization_id from app.example_orgs",
                       "WITH x AS (SELECT line_id, qty FROM supply_lines) SELECT COUNT(DISTINCT line_id) FROM x"])


def neg_vendor_contact():
    return f"Rep for {rnd.choice(MFRS)}: {fk.name()}, {fk.company_email()}, {fk.phone_number()}"


PROSE = [
    "{a} reviewed the dedup job; {n:,} rows matched after the backfill.",
    "Per {a}, the nightly rebuild was exact on all {k} tables.",
    "{a} and {b} agreed to move the publish step first, after the holidays.",
    "The case for a shared feed: one copy, {k} derived views, diffs to the cent.",
    "Open: who owns the field mappings? Probably {a}. {b} to confirm by Friday.",
    "Coverage went from {p}% to {q}% once the mapping was fixed ({n:,} lines).",
    "Settled months lost {p}% between snapshots, so the current month isn't the only incomplete one.",
    "{a} asked whether the line key is stable across replays; it isn't for re-run files.",
]


def neg_engineering_prose():  # work-chat style text with colleague first names (NER sees PERSON)
    return "\n".join(rnd.choice(PROSE).format(a=fk.first_name(), b=fk.first_name(), n=rnd.randint(100, 10**7),
                                              k=rnd.randint(2, 20), p=rnd.randint(1, 60), q=rnd.randint(61, 99))
                     for _ in range(rnd.randint(4, 10)))


NEG = {"purchasing_extract": neg_purchasing, "supply_with_surgeon": neg_supply_with_surgeon, "count_tables": neg_counts,
       "sql": neg_sql, "vendor_rep_contact": neg_vendor_contact, "engineering_prose": neg_engineering_prose}


# ---------- systems ----------
def make_presidio(model):
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    t0 = time.time()
    nlp = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model}]}).create_engine()
    eng = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    eng.analyze(text="warm up John Smith 555-123-4567", language="en")
    return eng, time.time() - t0


PHI_ENTS = ["PERSON", "US_SSN", "PHONE_NUMBER", "EMAIL_ADDRESS", "DATE_TIME", "MEDICAL_LICENSE", "US_MBI",
            "US_HEALTH_INSURANCE_MEMBER_ID", "US_DRIVER_LICENSE", "LOCATION", "US_CLAIM_NUMBER"]


def systems():
    s = {"ours_high": lambda t: bool(SC.scan_text(t, "high")),
         "ours_medium": lambda t: bool(SC.scan_text(t, "medium"))}
    cold = {}
    for model in ("en_core_web_sm", "en_core_web_lg"):
        eng, c = make_presidio(model)
        cold[model] = c
        tag = model.split("_")[-1]

        def all_ents(t, eng=eng):
            return [r for r in eng.analyze(text=t, language="en", entities=PHI_ENTS) if r.score >= 0.5]
        s[f"presidio_{tag}_all"] = lambda t, f=all_ents: bool(f(t))
        s[f"presidio_{tag}_noDateLoc"] = lambda t, f=all_ents: any(r.entity_type not in ("DATE_TIME", "LOCATION") for r in f(t))
        s[f"presidio_{tag}_person85"] = lambda t, f=all_ents: any(r.entity_type == "PERSON" and r.score >= 0.85 for r in f(t))
        s[f"ours_medium+presidio_{tag}_person85"] = (lambda t, f=all_ents: bool(SC.scan_text(t, "medium"))
                                                     or any(r.entity_type == "PERSON" and r.score >= 0.85 for r in f(t)))
    return s, cold


def main():
    data = [(k, 1, g()) for k, g in POS.items() for _ in range(N)] + [(k, 0, g()) for k, g in NEG.items() for _ in range(N)]
    print(f"blocks: {len(data)} ({sum(y for _, y, _ in data)} PHI, {sum(1 - y for _, y, _ in data)} clean)",
          flush=True)
    S, cold = systems()
    print("presidio cold start (model load + warm-up): " + ", ".join(f"{m} {c:.1f}s" for m, c in cold.items()), flush=True)
    res = {}
    for name, fn in S.items():
        flags, lat = [], []
        for k, y, t in data:
            t0 = time.perf_counter()
            flags.append(fn(t))
            lat.append((time.perf_counter() - t0) * 1000)
        res[name] = (flags, lat)
        print(f"  ran {name}: median {statistics.median(lat):.1f} ms/block", flush=True)

    kinds_pos, kinds_neg = list(POS), list(NEG)
    names = list(S)
    w = max(len(n) for n in names)
    print("\nRECALL by PHI shape (share of blocks flagged)")
    print(" " * w + "  " + "  ".join(f"{k[:12]:>12}" for k in kinds_pos) + "     ALL")
    for n in names:
        fl = res[n][0]
        row = [sum(f for (k, y, _), f in zip(data, fl) if k == kp) / N for kp in kinds_pos]
        allr = sum(f for (k, y, _), f in zip(data, fl) if y == 1) / (N * len(kinds_pos))
        print(f"{n:<{w}}  " + "  ".join(f"{v:12.2f}" for v in row) + f"  {allr:6.2f}")
    print("\nFALSE-POSITIVE RATE by decoy shape")
    print(" " * w + "  " + "  ".join(f"{k[:12]:>12}" for k in kinds_neg) + "     ALL  ms_med  ms_p95")
    for n in names:
        fl, lat = res[n]
        row = [sum(f for (k, y, _), f in zip(data, fl) if k == kn) / N for kn in kinds_neg]
        allf = sum(f for (k, y, _), f in zip(data, fl) if y == 0) / (N * len(kinds_neg))
        p95 = sorted(lat)[int(0.95 * len(lat))]
        print(f"{n:<{w}}  " + "  ".join(f"{v:12.2f}" for v in row) + f"  {allf:6.2f}  {statistics.median(lat):6.1f}  {p95:6.1f}")


if __name__ == "__main__":
    main()
