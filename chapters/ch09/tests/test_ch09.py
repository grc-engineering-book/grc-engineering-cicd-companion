import csv
import datetime as dt
import http.server
import json
import pathlib
import sys
import threading
import urllib.error

import pytest

CH09 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CH09))
from grctools import (api_client, compare_controls, evidence_gaps,  # noqa: E402
                      overdue, parse_scan, report, repo_inventory)

FIX = CH09 / "fixtures"
AS_OF = dt.datetime(2026, 6, 9, 12, 0, tzinfo=dt.timezone.utc)


# ---------- parse_scan ----------
def test_parse_trivy_sorts_by_severity():
    findings = parse_scan.parse_trivy(json.loads((FIX / "trivy_report.json").read_text()))
    assert [f["severity"] for f in findings] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert findings[0]["package"] == "pyyaml"
    assert parse_scan.summarize(findings)["HIGH"] == 1


def test_parse_rejects_non_trivy():
    with pytest.raises(ValueError):
        parse_scan.parse_trivy({"foo": 1})


def test_parse_cli_writes_csv(tmp_path, capsys):
    out = tmp_path / "f.csv"
    assert parse_scan.main([str(FIX / "trivy_report.json"), "--csv", str(out)]) == 0
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == 4 and rows[0]["finding_id"] == "DEMO-CVE-0004"


# ---------- evidence_gaps ----------
def test_evidence_gaps():
    controls = evidence_gaps.load_controls(FIX / "controls")
    evidence = json.loads((FIX / "evidence_index.json").read_text())
    gaps = evidence_gaps.find_gaps(controls, evidence, AS_OF)
    assert {(g["control_id"], g["evidence_type"], g["status"]) for g in gaps} == {
        ("CM-2", "baseline-commit", "stale"),
        ("SC-28", "storage-encryption-scan", "missing"),
    }


# ---------- compare_controls ----------
def test_compare_controls():
    with open(FIX / "required.csv", newline="") as fh:
        required = list(csv.DictReader(fh))
    problems = compare_controls.compare(required, evidence_gaps.load_controls(FIX / "controls"))
    got = {(p["control_id"], p["problem"]) for p in problems}
    assert ("AU-2", "no record") in got
    assert ("SC-28", "missing implementation statement") in got
    assert ("SC-28", "no responsible role") in got
    assert ("SC-28", "status is partially-implemented") in got
    assert not any(c == "AC-2" for c, _ in got)


# ---------- overdue ----------
def test_overdue():
    with open(FIX / "remediation.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    result = overdue.find_overdue(rows, dt.date(2026, 6, 9))
    assert [r["item_id"] for r in result] == ["POAM-102", "POAM-101"]
    assert result[0]["days_overdue"] == 38


def test_overdue_unknown_severity():
    with pytest.raises(ValueError):
        overdue.due_date(dt.date(2026, 1, 1), "urgent")


# ---------- report ----------
def test_report_renders():
    results = [{"check_id": "GH-01", "control_ids": ["CM-3"], "target": "a/b",
                "result": "fail", "observed": "x", "collected_at": "t"}]
    gaps = [{"control_id": "SC-28", "evidence_type": "scan", "status": "missing",
             "last_collected": None, "age_days": None}]
    text = report.build(results, gaps, "2026-06-09 12:00 UTC")
    assert "| GH-01 | CM-3 | a/b | FAIL |" in text
    assert "| SC-28 | scan | missing | never | n/a |" in text


# ---------- api client and inventory ----------
class _API(http.server.BaseHTTPRequestHandler):
    calls = {"flaky": 0}

    def do_GET(self):  # noqa: N802
        base = f"http://127.0.0.1:{self.server.server_port}"
        if self.path.startswith("/orgs/northgate-demo/repos"):
            page2 = "page=2" in self.path
            items = [{"name": "zeta", "visibility": "private", "archived": False,
                      "default_branch": "main", "pushed_at": "2026-06-01T00:00:00Z"}] if page2 else \
                    [{"name": "Alpha", "visibility": "public", "archived": True,
                      "default_branch": "main", "pushed_at": "2026-01-01T00:00:00Z"}]
            self.send_response(200)
            if not page2:
                self.send_header("Link", f'<{base}/orgs/northgate-demo/repos?type=all&per_page=100&page=2>; rel="next"')
            self.end_headers()
            self.wfile.write(json.dumps(items).encode())
        elif self.path == "/flaky":
            _API.calls["flaky"] += 1
            if _API.calls["flaky"] < 3:
                self.send_response(503)
                self.send_header("Retry-After", "0")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok": true}')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def api():
    server = http.server.HTTPServer(("127.0.0.1", 0), _API)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_retry_then_success(api):
    client = api_client.GitHubClient(api_url=api, sleep=lambda s: None)
    data, _ = client.get("/flaky")
    assert data == {"ok": True} and _API.calls["flaky"] == 3


def test_404_not_retried(api):
    client = api_client.GitHubClient(api_url=api, sleep=lambda s: None)
    with pytest.raises(api_client.APIError) as exc:
        client.get("/nothing")
    assert exc.value.status == 404


def test_inventory_follows_pagination(api):
    client = api_client.GitHubClient(api_url=api, sleep=lambda s: None)
    rows = repo_inventory.inventory(client, "northgate-demo")
    assert [r["name"] for r in rows] == ["Alpha", "zeta"]


def test_inventory_rejects_bad_org():
    with pytest.raises(ValueError):
        repo_inventory.inventory(api_client.GitHubClient(), "bad org!")
