"""Identify remediation items past their due date.

Reads a CSV with columns: item_id, title, severity, detected, status, owner.
Due dates come from a severity-to-days table (an organization's choice; the
defaults below follow the FedRAMP Rev5 continuous monitoring timeframes for
high, moderate and low, plus a 15-day target for critical).

Usage:
    python -m grctools.overdue items.csv [--as-of YYYY-MM-DD]
"""
import argparse
import csv
import datetime as dt
import json
import sys

DEFAULT_SLA_DAYS = {"critical": 15, "high": 30, "moderate": 90, "low": 180}
OPEN = {"open", "in-progress"}


def due_date(detected, severity, sla=DEFAULT_SLA_DAYS):
    try:
        days = sla[severity.lower()]
    except KeyError:
        raise ValueError(f"unknown severity {severity!r}") from None
    return detected + dt.timedelta(days=days)


def find_overdue(rows, as_of, sla=DEFAULT_SLA_DAYS):
    overdue = []
    for row in rows:
        if row["status"].strip().lower() not in OPEN:
            continue
        detected = dt.date.fromisoformat(row["detected"])
        due = due_date(detected, row["severity"], sla)
        if as_of > due:
            overdue.append({**row, "due": due.isoformat(),
                            "days_overdue": (as_of - due).days})
    overdue.sort(key=lambda r: -r["days_overdue"])
    return overdue


def main(argv=None):
    ap = argparse.ArgumentParser(description="List overdue remediation items")
    ap.add_argument("items_csv")
    ap.add_argument("--as-of", type=dt.date.fromisoformat,
                    default=dt.date.today())
    args = ap.parse_args(argv)
    with open(args.items_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    try:
        result = find_overdue(rows, args.as_of)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 1 if result else 0


if __name__ == "__main__":
    sys.exit(main())
