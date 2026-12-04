"""  python -m monitor.cli freshness collectors.yaml
     python -m monitor.cli drift OLD.json NEW.json CHANGES.yaml --date D

Exit code 1 when any collector is unhealthy or unapproved drift exists.
"""
import argparse
import datetime as dt
import json
import os
import sys

import yaml

from . import drift, freshness


def main(argv=None, gh=None, now=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("freshness")
    f.add_argument("config")
    d = sub.add_parser("drift")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("changes")
    d.add_argument("--date", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "freshness":
        if gh is None:
            from grctools.api_client import GitHubClient
            gh = GitHubClient(token=os.environ.get("GITHUB_TOKEN"))
        now = now or dt.datetime.now(dt.timezone.utc)
        with open(args.config, encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh)
        rows = freshness.check_all(gh, cfg["collectors"], now)
        for r in rows:
            age = f"{r['age_hours']}h" if r["age_hours"] is not None \
                else "-"
            print(f"{r['status']:9} {r['name']:24} {age:>7}  "
                  f"{r['detail']}".rstrip())
        return 0 if all(r["status"] == "ok" for r in rows) else 1

    def load(p):
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    with open(args.changes, encoding="utf-8") as fh:
        records = yaml.safe_load(fh)["changes"]
    events = drift.classify(drift.diff(load(args.old), load(args.new)),
                            records, dt.date.fromisoformat(args.date))
    for e in events:
        tag = "DRIFT" if e["drift"] else e["change_id"]
        print(f"{tag:14} {e['path']}")
        print(f"{'':14} {e['old']} -> {e['new']}")
    return 1 if any(e["drift"] for e in events) else 0


if __name__ == "__main__":
    sys.exit(main())
