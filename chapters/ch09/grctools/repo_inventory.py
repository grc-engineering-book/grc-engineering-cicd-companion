"""Write an inventory of every repository in a GitHub organization.

Usage:
    GITHUB_TOKEN=... python -m grctools.repo_inventory ORG inventory.csv
"""
import argparse
import csv
import logging
import os
import re
import sys

from grctools.api_client import APIError, GitHubClient

log = logging.getLogger(__name__)
ORG = re.compile(r"^[A-Za-z0-9-]{1,39}$")
COLUMNS = ["name", "visibility", "archived", "default_branch", "pushed_at"]


def inventory(client, org):
    if not ORG.match(org):
        raise ValueError(f"not a valid organization name: {org!r}")
    rows = []
    for repo in client.paginate(f"/orgs/{org}/repos?type=all"):
        rows.append({c: repo.get(c) for c in COLUMNS})
    rows.sort(key=lambda r: r["name"].lower())
    return rows


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description="Inventory an organization's repos")
    ap.add_argument("org")
    ap.add_argument("output_csv")
    args = ap.parse_args(argv)
    client = GitHubClient(token=os.environ.get("GITHUB_TOKEN"),
                          api_url=os.environ.get("GITHUB_API_URL",
                                                 "https://api.github.com"))
    try:
        rows = inventory(client, args.org)
    except (ValueError, APIError) as exc:
        log.error("%s", exc)
        return 1
    with open(args.output_csv, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    log.info("wrote %d repositories to %s", len(rows), args.output_csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
