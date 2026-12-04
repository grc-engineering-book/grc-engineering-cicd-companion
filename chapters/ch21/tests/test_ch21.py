import datetime as dt
import json
import pathlib

import yaml

from grctools.api_client import APIError
from monitor import cli, drift, freshness, report

HERE = pathlib.Path(__file__).resolve().parent.parent
FX = HERE / "fixtures"
NOW = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)


class FakeGitHub:
    def __init__(self):
        self.data = json.loads((FX / "github_actions.json").read_text())

    def get(self, path):
        if path not in self.data:
            raise APIError(404, path)
        return self.data[path], {}


def statuses():
    cfg = yaml.safe_load((HERE / "collectors.yaml").read_text())
    rows = freshness.check_all(FakeGitHub(), cfg["collectors"], NOW)
    return {r["name"]: r for r in rows}


def test_freshness_statuses():
    s = statuses()
    assert s["evidence-daily"]["status"] == "ok"
    assert s["evidence-daily"]["age_hours"] == 5.7
    assert s["repo-settings"]["status"] == "disabled"
    assert s["repo-settings"]["detail"] == "disabled_inactivity"
    assert s["remediation-sync"]["status"] == "failing"
    assert s["quarterly-access-review"]["status"] == "missing"


def test_freshness_stale_later():
    cfg = yaml.safe_load((HERE / "collectors.yaml").read_text())
    later = NOW + dt.timedelta(days=2)
    row = freshness.check_one(FakeGitHub(), cfg["collectors"][0], later)
    assert row["status"] == "stale"


def test_drift_classification():
    old = json.loads((FX / "settings_2026-11-29.json").read_text())
    new = json.loads((FX / "settings_2026-11-30.json").read_text())
    recs = yaml.safe_load((FX / "changes.yaml").read_text())["changes"]
    events = drift.classify(drift.diff(old, new), recs,
                            dt.date(2026, 11, 30))
    by = {e["path"]: e for e in events}
    assert len(events) == 3
    assert by["ruleset_main.required_approving_review_count"][
        "change_id"] == "CHG-2026-0412"
    assert by["ruleset_main.bypass_actors"]["drift"]
    assert by["security_and_analysis.secret_scanning_push_protection"
              ".status"]["drift"]
    # Same change a day later is not covered by the window
    late = drift.classify(drift.diff(old, new), recs,
                          dt.date(2026, 12, 1))
    assert all(e["drift"] for e in late)


def test_cli(capsys):
    rc = cli.main(["freshness", str(HERE / "collectors.yaml")],
                  gh=FakeGitHub(), now=NOW)
    assert rc == 1
    assert "disabled" in capsys.readouterr().out
    rc = cli.main(["drift", str(FX / "settings_2026-11-29.json"),
                   str(FX / "settings_2026-11-30.json"),
                   str(FX / "changes.yaml"), "--date", "2026-11-30"])
    out = capsys.readouterr().out
    assert rc == 1 and "CHG-2026-0412" in out and "DRIFT" in out


def test_report():
    s = list(statuses().values())
    checks = [{"result": "pass"}] * 9 + [{"result": "fail"},
                                         {"result": "unknown"}]
    items = [{"status": "open"}, {"status": "closed"}]
    md = report.render("November 2026", s, [
        {"path": "a", "old": 1, "new": 2, "drift": True,
         "change_id": None}], items, checks)
    assert "- Passed: 9" in md and "- Unapproved: 1" in md
    assert "repo-settings (CM-3, CM-6): disabled." in md
