import http.server
import json
import pathlib
import sys
import threading

import pytest
import yaml

CH06 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CH06))
import collect_repo_settings as collect  # noqa: E402
import evaluate_repo as ev  # noqa: E402

FIX = CH06 / "fixtures"
BASELINE = yaml.safe_load((CH06 / "baseline.yaml").read_text())


def load(name):
    return json.loads((FIX / name).read_text())


def by_id(results):
    return {r["check_id"]: r["result"] for r in results}


def test_good_settings_all_pass():
    results = ev.evaluate(BASELINE, load("settings_good.json"))
    assert set(by_id(results).values()) == {"pass"}


def test_bad_settings_fail_expected_checks():
    got = by_id(ev.evaluate(BASELINE, load("settings_bad.json")))
    for cid in ["GH-01", "GH-02", "GH-03", "GH-04", "GH-05", "GH-06",
                "GH-09", "GH-10"]:
        assert got[cid] == "fail", cid
    assert got["GH-07"] == "pass" and got["GH-08"] == "pass"


def test_hidden_security_block_is_unknown_not_fail():
    s = load("settings_good.json")
    s["security_and_analysis"] = None
    got = by_id(ev.evaluate(BASELINE, s))
    assert got["GH-08"] == "unknown" and got["GH-09"] == "unknown"


def test_unreadable_rules_are_unknown():
    s = load("settings_good.json")
    s["branch_rules"] = None
    assert by_id(ev.evaluate(BASELINE, s))["GH-01"] == "unknown"


def test_ruleset_file_matches_good_rules():
    ruleset = json.loads((CH06 / "ruleset-main.json").read_text())
    s = load("settings_good.json")
    s["branch_rules"] = ruleset["rules"]
    assert set(by_id(ev.evaluate(BASELINE, s)).values()) == {"pass"}


class _API(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        routes = {
            "/repos/northgate-demo/claims-ingest": (200, {
                "default_branch": "main",
                "security_and_analysis": {
                    "secret_scanning": {"status": "enabled"},
                    "secret_scanning_push_protection": {"status": "enabled"}}}),
            "/repos/northgate-demo/claims-ingest/rules/branches/main":
                (200, load("rules_good.json")),
            "/repos/northgate-demo/claims-ingest/vulnerability-alerts":
                (204, None),
        }
        status, body = routes.get(self.path, (404, {"message": "Not Found"}))
        self.send_response(status)
        self.end_headers()
        if body is not None:
            self.wfile.write(json.dumps(body).encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def api():
    server = http.server.HTTPServer(("127.0.0.1", 0), _API)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_collect_then_evaluate(api):
    data = collect.collect("northgate-demo/claims-ingest", collect.GitHub(api))
    assert data["dependabot_alerts"] == "enabled"
    assert set(by_id(ev.evaluate(BASELINE, data)).values()) == {"pass"}


def test_collect_missing_repo(api):
    with pytest.raises(RuntimeError):
        collect.collect("northgate-demo/missing", collect.GitHub(api))
