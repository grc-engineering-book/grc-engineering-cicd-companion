"""Find missing and stale evidence for each control.

Control records (YAML) list the evidence types each control needs and how
fresh each must be. The evidence index (JSON) lists what has been collected.

Usage:
    python -m grctools.evidence_gaps CONTROLS_DIR EVIDENCE_INDEX [--as-of DATE]
"""
import argparse
import datetime as dt
import json
import logging
import pathlib
import sys

import yaml

log = logging.getLogger(__name__)


def load_controls(directory):
    controls = {}
    for path in sorted(pathlib.Path(directory).glob("*.yaml")):
        with open(path, encoding="utf-8") as fh:
            record = yaml.safe_load(fh)
        cid = record.get("control_id")
        if not cid:
            log.warning("skipping %s: no control_id", path.name)
            continue
        controls[cid] = record
    return controls


def parse_time(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def find_gaps(controls, evidence, as_of):
    """Return one row per required evidence item that is missing or stale."""
    latest = {}
    for item in evidence:
        key = (item["control_id"], item["evidence_type"])
        when = parse_time(item["collected_at"])
        if key not in latest or when > latest[key]:
            latest[key] = when
    gaps = []
    for cid, record in sorted(controls.items()):
        for need in record.get("evidence", []):
            key = (cid, need["type"])
            max_age = dt.timedelta(days=need["max_age_days"])
            seen = latest.get(key)
            if seen is None:
                gaps.append({"control_id": cid, "evidence_type": need["type"],
                             "status": "missing", "last_collected": None,
                             "age_days": None})
            elif as_of - seen > max_age:
                gaps.append({"control_id": cid, "evidence_type": need["type"],
                             "status": "stale",
                             "last_collected": seen.strftime("%Y-%m-%d"),
                             "age_days": (as_of - seen).days})
    return gaps


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description="Find missing and stale evidence")
    ap.add_argument("controls_dir")
    ap.add_argument("evidence_index")
    ap.add_argument("--as-of", help="evaluation date, YYYY-MM-DD (default: now)")
    args = ap.parse_args(argv)
    as_of = (dt.datetime.fromisoformat(args.as_of).replace(tzinfo=dt.timezone.utc)
             if args.as_of else dt.datetime.now(dt.timezone.utc))
    controls = load_controls(args.controls_dir)
    with open(args.evidence_index, encoding="utf-8") as fh:
        evidence = json.load(fh)
    gaps = find_gaps(controls, evidence, as_of)
    print(json.dumps(gaps, indent=2))
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
