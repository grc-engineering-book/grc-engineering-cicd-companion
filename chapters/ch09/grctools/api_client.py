"""A small GitHub REST client with timeouts, retries and pagination.

Standard library only. Tokens come from the caller, never from code.
"""
import json
import logging
import re
import time
import urllib.error
import urllib.request

log = logging.getLogger(__name__)
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')
RETRYABLE = {429, 500, 502, 503, 504}


class APIError(Exception):
    """Raised when a request fails and will not be retried."""

    def __init__(self, status, url):
        super().__init__(f"HTTP {status} for {url}")
        self.status = status
        self.url = url


class GitHubClient:
    def __init__(self, token=None, api_url="https://api.github.com",
                 api_version="2022-11-28", timeout=20, max_retries=4,
                 backoff=1.0, sleep=time.sleep):
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.api_version = api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff = backoff
        self._sleep = sleep  # injectable so tests do not wait

    def _open(self, url):
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": self.api_version,
            "User-Agent": "grctools",
        })
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        return urllib.request.urlopen(req, timeout=self.timeout)

    def get(self, path_or_url):
        """GET one URL. Returns (parsed JSON, response headers)."""
        url = path_or_url if path_or_url.startswith("http") \
            else self.api_url + path_or_url
        for attempt in range(self.max_retries + 1):
            try:
                with self._open(url) as resp:
                    body = resp.read()
                    return (json.loads(body) if body else None), resp.headers
            except urllib.error.HTTPError as exc:
                if exc.code not in RETRYABLE or attempt == self.max_retries:
                    raise APIError(exc.code, url) from None
                wait = self._retry_after(exc.headers, attempt)
                log.warning("HTTP %s from %s; retry %d in %.1fs",
                            exc.code, url, attempt + 1, wait)
                self._sleep(wait)
            except urllib.error.URLError as exc:
                if attempt == self.max_retries:
                    raise
                wait = self.backoff * (2 ** attempt)
                log.warning("network error %s; retry %d in %.1fs",
                            exc.reason, attempt + 1, wait)
                self._sleep(wait)
        raise AssertionError("unreachable")

    def _retry_after(self, headers, attempt):
        value = headers.get("Retry-After") if headers else None
        if value and value.isdigit():
            return float(value)
        return self.backoff * (2 ** attempt)

    def paginate(self, path):
        """Yield every item from a list endpoint, following Link headers."""
        sep = "&" if "?" in path else "?"
        url = f"{self.api_url}{path}{sep}per_page=100"
        while url:
            data, headers = self.get(url)
            if not isinstance(data, list):
                raise ValueError(f"expected a list from {url}")
            yield from data
            match = _NEXT.search(headers.get("Link", "") or "")
            url = match.group(1) if match else None
