"""Missing and stale evidence, using the same rules as Chapter 9."""
import datetime as dt
import pathlib

import yaml


def load_controls(directory):
    controls = {}
    for path in sorted(pathlib.Path(directory).glob("*.yaml")):
        record = yaml.safe_load(path.read_text(encoding="utf-8"))
        controls[record["control_id"]] = record
    return controls


def find_gaps(controls, rows, as_of):
    latest = {}
    for row in rows:
        key = (row["control_id"], row["evidence_type"])
        when = dt.datetime.fromisoformat(
            row["collected_at"].replace("Z", "+00:00"))
        latest[key] = max(when, latest.get(key, when))
    gaps = []
    for cid, rec in sorted(controls.items()):
        for need in rec.get("evidence", []):
            seen = latest.get((cid, need["type"]))
            limit = dt.timedelta(days=need["max_age_days"])
            if seen is None:
                gaps.append((cid, need["type"], "missing", None))
            elif as_of - seen > limit:
                gaps.append((cid, need["type"], "stale",
                             (as_of - seen).days))
    return gaps
