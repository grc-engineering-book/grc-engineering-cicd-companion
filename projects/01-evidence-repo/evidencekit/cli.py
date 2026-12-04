"""Command line entry point for the evidence repository.

  python -m evidencekit.cli collect --kind iam --out evidence
  python -m evidencekit.cli manifest evidence
  python -m evidencekit.cli verify evidence
  python -m evidencekit.cli gaps controls evidence [--as-of DATE]
  python -m evidencekit.cli export evidence AC-2 START END OUT.zip
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import sys

import jsonschema

from . import collectors, envelope, export, gaps, store

HERE = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = json.loads(
    (HERE / "schemas" / "evidence.schema.json").read_text())

KINDS = {
    "iam": ("iam-user-snapshot", ["AC-2"], "identity-team"),
    "s3": ("storage-encryption-scan", ["SC-28"], "platform-engineering"),
}


def source_info(system, endpoint):
    return {"system": system, "endpoint": endpoint,
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "commit": os.environ.get("GITHUB_SHA")}


def collect(kind, out, session=None):
    import boto3
    session = session or boto3.Session()
    etype, controls, owner = KINDS[kind]
    if kind == "iam":
        payload = collectors.iam_users(session.client("iam"))
        src = source_info("aws", "iam:ListUsers")
    else:
        payload = collectors.s3_encryption(session.client("s3"))
        src = source_info("aws", "s3:GetBucketEncryption")
    record = envelope.make_record(
        payload, controls, etype,
        collector=f"evidencekit.collectors/{kind}", source=src,
        owner=owner)
    validator = jsonschema.Draft202012Validator(
        SCHEMA, format_checker=jsonschema.FormatChecker())
    validator.validate(record)
    return store.write_record(out, record)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="evidencekit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--kind", choices=sorted(KINDS), required=True)
    c.add_argument("--out", default="evidence")
    m = sub.add_parser("manifest")
    m.add_argument("root")
    v = sub.add_parser("verify")
    v.add_argument("root")
    g = sub.add_parser("gaps")
    g.add_argument("controls")
    g.add_argument("root")
    g.add_argument("--as-of")
    x = sub.add_parser("export")
    x.add_argument("root")
    x.add_argument("control")
    x.add_argument("start", help="YYYY-MM-DD, inclusive")
    x.add_argument("end", help="YYYY-MM-DD, inclusive")
    x.add_argument("out")
    args = ap.parse_args(argv)

    if args.cmd == "export":
        n = export.export(args.root, args.control, args.start, args.end,
                          args.out)
        print(f"{n} records exported to {args.out}")
        return 0

    if args.cmd == "collect":
        for path in collect(args.kind, args.out):
            print(f"wrote {path}")
        return 0
    if args.cmd == "manifest":
        print(f"{store.build_manifest(args.root)} files hashed")
        return 0
    if args.cmd == "verify":
        problems = store.verify_manifest(args.root)
        for p in problems:
            print(p)
        print("manifest OK" if not problems else
              f"{len(problems)} problem(s)")
        return 1 if problems else 0
    as_of = (dt.datetime.fromisoformat(args.as_of + "T00:00:00+00:00")
             if args.as_of else envelope.utc_now())
    found = gaps.find_gaps(gaps.load_controls(args.controls),
                           store.index(args.root), as_of)
    for cid, etype, status, age in found:
        extra = f" ({age} days old)" if age is not None else ""
        print(f"{cid:6} {etype:26} {status}{extra}")
    if not found:
        print("no gaps")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
