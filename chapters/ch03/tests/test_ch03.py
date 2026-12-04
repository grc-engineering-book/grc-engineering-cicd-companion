"""Tests for the Chapter 3 scripts. Run with: python -m pytest chapters/ch03"""
import base64
import http.server
import json
import pathlib
import subprocess
import sys
import threading

import pytest

HERE = pathlib.Path(__file__).resolve().parent
CH03 = HERE.parent
sys.path.insert(0, str(CH03))

import decode_jwt  # noqa: E402
import repo_info  # noqa: E402

FIXTURE = json.loads((CH03 / "fixtures" / "repo.json").read_text())


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/repos/northgate-demo/claims-ingest":
            body = json.dumps(FIXTURE).encode()
            self.send_response(200)
        else:
            body = b'{"message": "Not Found"}'
            self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def api_url():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_summarize_fixture():
    summary = repo_info.summarize(FIXTURE)
    assert summary["repository"] == "northgate-demo/claims-ingest"
    assert summary["secret_scanning"] == "enabled"
    assert summary["push_protection"] == "enabled"


def test_summarize_missing_security_block():
    summary = repo_info.summarize({"full_name": "a/b"})
    assert summary["secret_scanning"] == "unknown"


def test_fetch_against_local_api(api_url):
    repo = repo_info.fetch_repo("northgate-demo/claims-ingest", api_url=api_url)
    assert repo["default_branch"] == "main"


def test_rejects_bad_name():
    with pytest.raises(ValueError):
        repo_info.fetch_repo("not a repo")


def test_cli_404_exit_code(api_url, monkeypatch):
    monkeypatch.setenv("GITHUB_API_URL", api_url)
    assert repo_info.main(["repo_info.py", "northgate-demo/missing"]) == 1


def test_shell_script_matches_python(api_url):
    result = subprocess.run(
        ["bash", str(CH03 / "repo_info.sh"), "northgate-demo/claims-ingest"],
        capture_output=True, text=True, check=True,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin", "GITHUB_API_URL": api_url},
    )
    assert json.loads(result.stdout) == repo_info.summarize(FIXTURE)


def _b64(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_decode_jwt_round_trip():
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {"sub": "repo:northgate-demo/claims-ingest:ref:refs/heads/main",
              "aud": "sts.amazonaws.com"}
    token = f"{_b64(header)}.{_b64(claims)}.signature"
    assert decode_jwt.decode(token) == (header, claims)


def test_decode_jwt_rejects_two_parts():
    with pytest.raises(ValueError):
        decode_jwt.decode("abc.def")


def test_access_review_query():
    import sqlite3
    statements = [s for s in (CH03 / "access_review.sql").read_text().split(";") if s.strip()]
    conn = sqlite3.connect(":memory:")
    for stmt in statements[:-1]:
        conn.execute(stmt)
    rows = conn.execute(statements[-1]).fetchall()
    assert rows == [("bfrost", "admin", "2026-01-15"), ("svc-etl", "admin", "never")]
