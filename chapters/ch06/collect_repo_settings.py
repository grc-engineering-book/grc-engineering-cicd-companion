#!/usr/bin/env python3
"""Collect the security settings of one repository from the GitHub REST API.

Usage:
    python3 collect_repo_settings.py OWNER/REPO > settings.json

Environment:
    GITHUB_TOKEN    Token able to read the repository's administration
                    settings (needed for the security_and_analysis block).
    GITHUB_API_URL  Optional API base URL, for GitHub Enterprise or tests.

Output is a JSON document that evaluate_repo.py compares to baseline.yaml.
"""
import datetime
import json
import logging
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("collect")
NAME = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")


class GitHub:
    def __init__(self, api_url=None, token=None, timeout=20):
        self.api = (api_url or "https://api.github.com").rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, path):
        """Return (status, parsed JSON or None). Raises on network errors."""
        req = urllib.request.Request(self.api + path, headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "grc-engineering-ch06",
        })
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                return resp.status, (json.loads(body) if body else None)
        except urllib.error.HTTPError as exc:
            return exc.code, None


def collect(full_name, gh):
    if not NAME.match(full_name):
        raise ValueError(f"not a valid OWNER/REPO name: {full_name!r}")
    status, repo = gh.request(f"/repos/{full_name}")
    if status != 200:
        raise RuntimeError(f"cannot read {full_name}: HTTP {status}")
    branch = repo["default_branch"]
    quoted = urllib.parse.quote(branch, safe="")

    status, rules = gh.request(f"/repos/{full_name}/rules/branches/{quoted}")
    if status != 200:
        log.warning("could not read active rules (HTTP %s)", status)
        rules = None

    # 204 means alerts are enabled, 404 means disabled or not visible.
    status, _ = gh.request(f"/repos/{full_name}/vulnerability-alerts")
    dependabot = {204: "enabled", 404: "disabled"}.get(status, "unknown")

    security = repo.get("security_and_analysis")
    return {
        "repository": full_name,
        "default_branch": branch,
        "collected_at": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "collector": "chapters/ch06/collect_repo_settings.py",
        "security_and_analysis": security,
        "branch_rules": rules,
        "dependabot_alerts": dependabot,
    }


def main(argv):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if len(argv) != 2:
        print("usage: collect_repo_settings.py OWNER/REPO", file=sys.stderr)
        return 2
    gh = GitHub(os.environ.get("GITHUB_API_URL"), os.environ.get("GITHUB_TOKEN"))
    try:
        data = collect(argv[1], gh)
    except (ValueError, RuntimeError) as exc:
        log.error("%s", exc)
        return 1
    except urllib.error.URLError as exc:
        log.error("could not reach the API: %s", exc.reason)
        return 1
    print(json.dumps(data, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
