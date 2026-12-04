"""Compare a required control list against implementation records.

The required list is a CSV with columns control_id,title (for example, the
controls selected for a system). Implementation records are the YAML files
in the controls directory.

Usage:
    python -m grctools.compare_controls REQUIRED_CSV CONTROLS_DIR
"""
import argparse
import csv
import json
import sys

from grctools.evidence_gaps import load_controls

VALID_STATUS = {"implemented", "partially-implemented", "planned",
                "alternative", "not-applicable"}


def compare(required, records):
    """Return a list of problems, one per control that needs attention."""
    problems = []
    for row in required:
        cid = row["control_id"]
        rec = records.get(cid)
        if rec is None:
            problems.append({"control_id": cid, "problem": "no record"})
            continue
        status = rec.get("status")
        if status not in VALID_STATUS:
            problems.append({"control_id": cid,
                             "problem": f"invalid status {status!r}"})
        if not (rec.get("implementation_statement") or "").strip():
            problems.append({"control_id": cid,
                             "problem": "missing implementation statement"})
        if not rec.get("responsible_roles"):
            problems.append({"control_id": cid,
                             "problem": "no responsible role"})
        if status in ("planned", "partially-implemented"):
            problems.append({"control_id": cid,
                             "problem": f"status is {status}"})
    extra = sorted(set(records) - {r["control_id"] for r in required})
    for cid in extra:
        problems.append({"control_id": cid,
                         "problem": "record exists but control not required"})
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description="Compare required vs recorded")
    ap.add_argument("required_csv")
    ap.add_argument("controls_dir")
    args = ap.parse_args(argv)
    with open(args.required_csv, newline="", encoding="utf-8") as fh:
        required = list(csv.DictReader(fh))
    problems = compare(required, load_controls(args.controls_dir))
    print(json.dumps(problems, indent=2))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
