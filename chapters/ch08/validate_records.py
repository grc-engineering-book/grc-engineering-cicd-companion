#!/usr/bin/env python3
"""Validate control records against the JSON Schema.

Usage:
    python3 validate_records.py control-record.schema.json records/*.json

Prints every error with the file and the path inside the record, and exits 1
if any record is invalid.
"""
import json
import sys

from jsonschema import Draft202012Validator, FormatChecker


def errors_for(schema, record):
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    for err in sorted(validator.iter_errors(record), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in err.path) or "(record)"
        yield f"{where}: {err.message}"


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        schema = json.load(fh)
    Draft202012Validator.check_schema(schema)
    bad = 0
    for path in argv[2:]:
        try:
            with open(path, encoding="utf-8") as fh:
                record = json.load(fh)
        except json.JSONDecodeError as exc:
            print(f"{path}: not valid JSON: {exc}")
            bad += 1
            continue
        problems = list(errors_for(schema, record))
        for p in problems:
            print(f"{path}: {p}")
        bad += bool(problems)
    print(f"{len(argv) - 2 - bad} valid, {bad} invalid")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
