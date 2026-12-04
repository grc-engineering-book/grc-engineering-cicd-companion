"""  python -m poam.cli --items items.json [--assessment ar.json] \
         --rules rules.yaml --state state.yaml --previous poam.csv \
         --out DIR --system-id ID [--as-of DATE]
"""
import argparse
import csv
import datetime as dt
import json
import pathlib
import sys

import yaml

from . import build, oscal


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--items", required=True)
    ap.add_argument("--assessment")
    ap.add_argument("--rules", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--previous")
    ap.add_argument("--out", required=True)
    ap.add_argument("--system-id", required=True)
    ap.add_argument("--as-of", type=dt.date.fromisoformat,
                    default=dt.date.today())
    args = ap.parse_args(argv)

    items = json.loads(pathlib.Path(args.items).read_text())
    rules = yaml.safe_load(pathlib.Path(args.rules).read_text())
    if args.assessment:
        items += build.from_assessment(
            json.loads(pathlib.Path(args.assessment).read_text()),
            rules.get("assessment_due_days"))
    state_path = pathlib.Path(args.state)
    state = (yaml.safe_load(state_path.read_text()) or {}) \
        if state_path.exists() else {}
    previous = []
    if args.previous and pathlib.Path(args.previous).exists():
        with open(args.previous, newline="", encoding="utf-8") as fh:
            previous = list(csv.DictReader(fh))

    selected, why = build.select_items(items, rules, args.as_of)
    build.assign_ids(selected, state)
    build.track_due_changes(selected, state, args.as_of)
    table = build.rows(selected, why, state, previous, args.as_of)

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "poam.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, build.CSV_FIELDS)
        w.writeheader()
        w.writerows(table)
    version = args.as_of.isoformat()
    doc = oscal.poam_document(table, args.system_id, args.as_of, version)
    (out / "poam.oscal.json").write_text(json.dumps(doc, indent=2) + "\n")
    state_path.write_text(yaml.safe_dump(state, sort_keys=True))

    counts = {}
    for r in table:
        counts[r["Status"]] = counts.get(r["Status"], 0) + 1
    unassigned = sum(1 for r in table if r["Status"] != "Closed"
                     and r["Point of Contact"] == "UNASSIGNED")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())),
          f"unassigned={unassigned}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
