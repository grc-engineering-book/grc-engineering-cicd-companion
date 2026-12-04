"""Run one reconciliation cycle.

  python -m remediate.cli --items items.json --policy sla.yaml \
      --trivy trivy.json --sarif codeql.sarif --securityhub sh.json \
      [--kev kev.json] [--exceptions DIR] [--as-of DATE] [--csv out.csv]
"""
import argparse
import csv
import datetime as dt
import json
import pathlib
import sys

from grctools.parse_scan import parse_trivy

from . import items as itemlib
from . import normalize, sla

CSV_FIELDS = ["item_id", "status", "severity", "finding_id", "target",
              "detected", "due", "due_basis", "exception_id"]


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--items", required=True)
    ap.add_argument("--policy", required=True)
    ap.add_argument("--trivy", action="append", default=[])
    ap.add_argument("--sarif", action="append", default=[])
    ap.add_argument("--securityhub", action="append", default=[])
    ap.add_argument("--kev")
    ap.add_argument("--exceptions")
    ap.add_argument("--as-of")
    ap.add_argument("--csv")
    args = ap.parse_args(argv)

    as_of = (dt.date.fromisoformat(args.as_of) if args.as_of
             else dt.date.today())
    findings = []
    for p in args.trivy:
        findings += normalize.from_trivy(parse_trivy(read_json(p)))
    for p in args.sarif:
        findings += normalize.parse_sarif(read_json(p))
    for p in args.securityhub:
        findings += normalize.parse_security_hub(read_json(p))

    items_path = pathlib.Path(args.items)
    existing = read_json(items_path) if items_path.exists() else []
    kev = sla.load_kev(read_json(args.kev)) if args.kev else {}
    excs = ([read_json(p) for p in
             sorted(pathlib.Path(args.exceptions).glob("*.json"))]
            if args.exceptions else [])
    result = itemlib.reconcile(findings, existing, as_of,
                               sla.load_policy(args.policy), kev, excs)
    items_path.write_text(json.dumps(result, indent=2) + "\n",
                          encoding="utf-8")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, CSV_FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(result)
    counts = {}
    for i in result:
        counts[i["status"]] = counts.get(i["status"], 0) + 1
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    late = itemlib.overdue(result, as_of)
    print(f"overdue={len(late)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
