"""Minimal POST and PATCH for the Issues API.

Writes are not retried automatically. A retried POST after a timeout
can create a duplicate issue; the next run's plan() finds duplicates
by marker, so a person can close the extra one.
"""
import json
import urllib.error
import urllib.request

from grctools.api_client import APIError


class WriteClient:
    def __init__(self, token, api_url="https://api.github.com",
                 api_version="2022-11-28", timeout=20):
        self.token = token
        self.api_url = api_url.rstrip("/")
        self.api_version = api_version
        self.timeout = timeout

    def _send(self, method, path, data):
        url = self.api_url + path
        req = urllib.request.Request(
            url, method=method, data=json.dumps(data).encode("utf-8"),
            headers={"Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": self.api_version,
                     "Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json",
                     "User-Agent": "grctools"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as exc:
            raise APIError(exc.code, url) from None

    def post_json(self, path, data):
        return self._send("POST", path, data)

    def patch_json(self, path, data):
        return self._send("PATCH", path, data)
