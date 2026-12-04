#!/usr/bin/env python3
"""Print security-relevant metadata for one GitHub repository.

Usage:
    python3 repo_info.py OWNER/REPO

Optional environment variables:
    GITHUB_TOKEN    A token with read access. Never hardcode it.
    GITHUB_API_URL  API base URL (default https://api.github.com).

Uses only the Python standard library.
"""
import json
import logging
import os
import re
import sys
import urllib.error
import urllib.request

log = logging.getLogger("repo_info")
REPO_PATTERN = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")


def fetch_repo(full_name, api_url=None, token=None, timeout=15):
    """Return the repository JSON from the GitHub REST API as a dict."""
    if not REPO_PATTERN.match(full_name):
        raise ValueError(f"not a valid OWNER/REPO name: {full_name!r}")
    api_url = (api_url or "https://api.github.com").rstrip("/")
    request = urllib.request.Request(
        f"{api_url}/repos/{full_name}",
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "grc-engineering-ch03",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def summarize(repo):
    """Reduce the full API response to the fields a reviewer needs."""
    security = repo.get("security_and_analysis") or {}

    def status(key):
        return (security.get(key) or {}).get("status", "unknown")

    return {
        "repository": repo.get("full_name"),
        "visibility": repo.get("visibility"),
        "default_branch": repo.get("default_branch"),
        "archived": repo.get("archived"),
        "last_push": repo.get("pushed_at"),
        "secret_scanning": status("secret_scanning"),
        "push_protection": status("secret_scanning_push_protection"),
    }


def main(argv):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if len(argv) != 2:
        print("usage: repo_info.py OWNER/REPO", file=sys.stderr)
        return 2
    try:
        repo = fetch_repo(
            argv[1],
            api_url=os.environ.get("GITHUB_API_URL"),
            token=os.environ.get("GITHUB_TOKEN"),
        )
    except ValueError as exc:
        log.error("%s", exc)
        return 2
    except urllib.error.HTTPError as exc:
        # 404 also covers private repositories the token cannot see.
        log.error("GitHub returned HTTP %s for %s", exc.code, argv[1])
        return 1
    except urllib.error.URLError as exc:
        log.error("could not reach the API: %s", exc.reason)
        return 1
    print(json.dumps(summarize(repo), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
