"""Sync items.json to GitHub Issues.

  python -m remediate.sync_issues ITEMS OWNER REPO [--apply]

Without --apply, prints the plan and changes nothing. The token comes
from the GITHUB_TOKEN environment variable.
"""
import argparse
import json
import os
import sys

from grctools.api_client import GitHubClient

from . import issues
from .github_write import WriteClient


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("items")
    ap.add_argument("owner")
    ap.add_argument("repo")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args(argv)
    token = os.environ["GITHUB_TOKEN"]
    with open(args.items, encoding="utf-8") as fh:
        items = json.load(fh)
    reader = GitHubClient(token=token)
    path = (f"/repos/{args.owner}/{args.repo}/issues"
            "?state=all&labels=remediation")
    existing = [i for i in reader.paginate(path)
                if "pull_request" not in i]
    actions = issues.plan(items, existing)
    for action, number, payload in actions:
        print(f"{action:6} #{number or '-':<5} {payload['title']}")
    print(f"{len(actions)} change(s)")
    if args.apply:
        issues.apply(WriteClient(token), args.owner, args.repo, actions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
