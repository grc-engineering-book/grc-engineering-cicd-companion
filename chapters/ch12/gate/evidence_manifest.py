#!/usr/bin/env python3
"""Write a manifest of evidence files with SHA-256 hashes and run context.

Usage:
    python evidence_manifest.py DIR > manifest.json

Run context comes from GitHub Actions environment variables when present.
"""
import datetime as dt
import hashlib
import json
import os
import pathlib
import sys

CONTEXT_VARS = ["GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF",
                "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW",
                "GITHUB_ACTOR", "GITHUB_EVENT_NAME"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build(directory, env=os.environ):
    root = pathlib.Path(directory)
    files = sorted(p for p in root.rglob("*") if p.is_file()
                   and p.name != "manifest.json")
    return {
        "created_at": dt.datetime.now(dt.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "context": {k.lower(): env.get(k) for k in CONTEXT_VARS},
        "files": [{"path": str(p.relative_to(root)), "bytes": p.stat().st_size,
                   "sha256": sha256(p)} for p in files],
    }


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(build(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
