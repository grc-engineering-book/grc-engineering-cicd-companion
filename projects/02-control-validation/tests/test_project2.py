import datetime as dt
import json
import pathlib

import boto3
import pytest
import yaml
from moto import mock_aws

from tests.make_env import NOW, build
from validator import checks, collect_aws, oscal, run, schema_check

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQ = yaml.safe_load((ROOT / "requirements" / "controls.yaml").read_text())


@pytest.fixture
def snap(monkeypatch):
    for k in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]:
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        build(session)
        yield collect_aws.snapshot(session, ["us-east-1"],
                                   account_id="123456789012", now=NOW)


def by_id(results):
    return {r["check_id"]: r for r in results}


def test_collector_shapes(snap):
    names = {u["user_name"] for u in snap["iam_users"]}
    assert names == {"alice", "bob", "svc-etl"}
    assert {b["name"]: b["sse_algorithm"] for b in snap["s3_buckets"]}["ng-evidence"] == "aws:kms"
    assert snap["regions"]["us-east-1"]["cloudtrail"][0]["logging"] is True


def test_checks_against_mixed_environment(snap):
    snap["remediation_items"] = [
        {"item_id": "POAM-101", "severity": "high", "detected": "2026-04-20", "status": "open"},
        {"item_id": "POAM-104", "severity": "critical", "detected": "2026-05-20", "status": "closed"},
    ]
    res = by_id(checks.evaluate(REQ, snap, now=NOW))
    assert res["AWS-IA2-01"]["result"] == "fail"
    assert res["AWS-IA2-01"]["findings"] == ["bob"]
    assert res["AWS-CM6-01"]["result"] == "fail"
    assert "5432" in res["AWS-CM6-01"]["findings"][0]
    assert res["AWS-SC28-01"]["result"] == "fail"
    assert any("ng-exports-tmp" in f for f in res["AWS-SC28-01"]["findings"])
    assert res["AWS-AU2-01"]["result"] == "pass"
    assert res["TRK-SI2-01"]["findings"] == ["POAM-101 (high, due 2026-05-20)"]


def test_unknown_when_tracker_missing(snap):
    res = by_id(checks.evaluate(REQ, snap, now=NOW))
    assert res["TRK-SI2-01"]["result"] == "unknown"


def test_key_age_and_inactivity():
    snap = {"collected_at": "2026-06-09T00:00:00Z", "collector": "t",
            "iam_users": [{"user_name": "old", "created": "2025-01-01T00:00:00Z",
                           "password_last_used": "2026-01-01T00:00:00Z",
                           "console_access": True, "mfa_devices": 1,
                           "access_keys": [{"id_suffix": "WXYZ", "status": "Active",
                                            "created": "2025-12-01T00:00:00Z"}]}],
            "s3_buckets": [], "regions": {}}
    now = dt.datetime(2026, 6, 9, tzinfo=dt.timezone.utc)
    assert checks.ac2_inactive_console(snap, {"max_inactive_days": 90}, now)
    assert checks.ac2_key_age(snap, {"max_key_age_days": 90}, now) == [
        "old key ...WXYZ (190 days)"]


def test_oscal_output_is_schema_valid(snap):
    results = checks.evaluate(REQ, snap, now=NOW)
    doc = oscal.assessment_results(results, REQ, "0" * 64, now=NOW)
    errors = schema_check.errors(
        ROOT / "schemas" / "oscal_assessment-results_schema.json", doc)
    assert errors == [], [e.message for e in errors[:5]]
    findings = doc["assessment-results"]["results"][0]["findings"]
    assert any(f["target"]["target-id"] == "ia-2.1_obj" for f in findings)


def test_oscal_control_id_format():
    assert oscal._control_id("AC-2(3)") == "ac-2.3"
    assert oscal._control_id("SC-28") == "sc-28"


def test_cli_on_fixture(tmp_path):
    rc = run.main(["--snapshot", str(ROOT / "fixtures" / "snapshot.json"),
                   "--out", str(tmp_path)])
    assert rc == 1
    assert (tmp_path / "assessment-results.json").exists()
    assert "AWS-CM6-01" in (tmp_path / "report.md").read_text()


def test_tracker_items_from_chapter20(tmp_path):
    import json
    import pathlib
    from validator import run
    here = pathlib.Path(__file__).resolve().parent.parent
    items = [
        {"item_id": "VULN-a", "severity": "HIGH", "detected": "2026-04-01",
         "status": "open", "due": "2026-05-01"},
        {"item_id": "VULN-b", "severity": "MEDIUM",
         "detected": "2026-06-01", "status": "pending-verification",
         "due": "2026-08-30"},
        {"item_id": "VULN-c", "severity": "HIGH", "detected": "2026-04-01",
         "status": "risk-accepted", "due": "2026-05-01"},
        {"item_id": "VULN-d", "severity": "UNKNOWN",
         "detected": "2026-04-01", "status": "open", "due": None},
    ]
    tracker = tmp_path / "items.json"
    tracker.write_text(json.dumps(items))
    out = tmp_path / "out"
    ev = tmp_path / "evidence"
    run.main(["--snapshot", str(here / "fixtures" / "snapshot.json"),
              "--tracker", str(tracker), "--out", str(out),
              "--evidence-dir", str(ev)])
    results = json.loads((out / "results.json").read_text())
    si2 = next(r for r in results if r["check_id"] == "TRK-SI2-01")
    assert si2["result"] == "fail"
    assert si2["findings"] == ["VULN-a (HIGH, due 2026-05-01)"]
    recs = list(ev.rglob("*.json"))
    assert any("/SI-2/control-validation/" in p.as_posix() for p in recs)
    one = json.loads(recs[0].read_text())
    assert one["evidence_type"] == "control-validation"
