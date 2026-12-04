import datetime as dt
import json

from grctools.parse_scan import parse_trivy

from remediate import cli, issues, items, normalize, sla
HERE = __import__("pathlib").Path(__file__).resolve().parent.parent

FX = HERE / "fixtures"
D = dt.date


def load(name):
    return json.loads((FX / name).read_text())


def all_findings():
    return (normalize.from_trivy(parse_trivy(load("trivy.json")))
            + normalize.parse_sarif(load("codeql.sarif"))
            + normalize.parse_security_hub(load("securityhub.json")))


def test_sarif_severity_mapping():
    f = {x["finding_id"]: x["severity"]
         for x in normalize.parse_sarif(load("codeql.sarif"))}
    assert f["py/sql-injection"] == "HIGH"
    assert f["py/clear-text-logging-sensitive-data"] == "HIGH"
    assert f["py/unused-import"] == "LOW"


def test_security_hub_skips_suppressed_and_archived():
    f = normalize.parse_security_hub(load("securityhub.json"))
    assert [x["finding_id"] for x in f] == ["S3.8"]


def test_fingerprint_stable():
    a = all_findings()
    b = all_findings()
    assert [x["fingerprint"] for x in a] == [x["fingerprint"] for x in b]
    assert len({x["fingerprint"] for x in a}) == len(a)


def test_severity_policy_and_kev():
    policy = sla.load_policy(HERE / "sla.yaml")
    kev = sla.load_kev(load("kev.json"))
    out = items.reconcile(all_findings(), [], D(2026, 11, 2), policy, kev)
    by = {i["finding_id"]: i for i in out}
    assert by["DEMO-CVE-0001"]["due"] == "2026-12-02"
    # KEV due date is earlier than the 15-day critical timeframe
    assert by["DEMO-CVE-0004"]["due"] == "2026-11-04"
    assert by["DEMO-CVE-0004"]["due_basis"].startswith("KEV")


def test_vdr_policy_needs_evaluation():
    policy = sla.load_policy(HERE / "sla-fedramp-vdr.yaml")
    out = items.reconcile(all_findings(), [], D(2026, 11, 2), policy)
    item = next(i for i in out if i["finding_id"] == "S3.8")
    assert item["due"] is None
    item = items.apply_evaluation(item, {
        "evaluated": "2026-11-03", "pain": 4,
        "likely_exploitable": True, "internet_reachable": True,
        "evaluator": "Leah Brandt"}, policy)
    assert item["due"] == "2026-11-11"      # class B, 8 days
    low = items.apply_evaluation(item, {"pain": 1}, policy)
    assert low["due"] is None and "routine" in low["due_basis"]


def test_lifecycle_and_exception():
    policy = sla.load_policy(HERE / "sla.yaml")
    exc = [load("../exceptions/EXC-0011.json")]
    day1 = items.reconcile(all_findings(), [], D(2026, 11, 2),
                           policy, exceptions=exc)
    zlib = next(i for i in day1 if i["package"] == "zlib1g")
    assert zlib["status"] == "risk-accepted"
    # Day 2: SQL injection fixed
    fixed = [f for f in all_findings()
             if f["finding_id"] != "py/sql-injection"]
    day2 = items.reconcile(fixed, day1, D(2026, 11, 3), policy,
                           exceptions=exc)
    sqli = next(i for i in day2 if i["finding_id"] == "py/sql-injection")
    assert sqli["status"] == "pending-verification"
    day4 = items.reconcile(fixed, day2, D(2026, 11, 5), policy,
                           exceptions=exc)
    sqli = next(i for i in day4 if i["finding_id"] == "py/sql-injection")
    assert sqli["status"] == "closed"
    # Day 5: it comes back as a new, linked item
    day5 = items.reconcile(all_findings(), day4, D(2026, 11, 6), policy,
                           exceptions=exc)
    again = [i for i in day5 if i["finding_id"] == "py/sql-injection"
             and i["status"] == "open"]
    assert len(again) == 1 and again[0]["reopened_from"]
    # Exception expired
    late = items.reconcile(all_findings(), day1, D(2027, 2, 1), policy,
                           exceptions=exc)
    zlib = next(i for i in late if i["package"] == "zlib1g")
    assert zlib["status"] == "open" and zlib["exception_id"] is None


def test_overdue():
    policy = sla.load_policy(HERE / "sla.yaml")
    out = items.reconcile(all_findings(), [], D(2026, 11, 2), policy)
    late = items.overdue(out, D(2026, 12, 10))
    assert {i["severity"] for i in late} == {"CRITICAL", "HIGH"}


def test_issue_plan_is_idempotent():
    policy = sla.load_policy(HERE / "sla.yaml")
    out = items.reconcile(all_findings(), [], D(2026, 11, 2), policy)
    acts = issues.plan(out, [])
    assert all(a[0] == "create" for a in acts) and len(acts) == len(out)
    existing = []
    for n, (_, _, p) in enumerate(acts, 1):
        existing.append({"number": n, "title": p["title"],
                         "body": p["body"], "state": p["state"],
                         "labels": [{"name": l} for l in p["labels"]]})
    assert issues.plan(out, existing) == []
    out[0]["status"] = "closed"
    acts = issues.plan(out, existing)
    assert acts == [("update", 1, issues.render(out[0]))]
    assert acts[0][2]["state"] == "closed"


def test_apply_calls_api():
    calls = []

    class Fake:
        def post_json(self, path, data):
            calls.append(("POST", path, data))

        def patch_json(self, path, data):
            calls.append(("PATCH", path, data))
    issues.apply(Fake(), "northgate-demo", "claims-ingest",
                 [("create", None, {"title": "t", "body": "b",
                                    "labels": [], "state": "open"}),
                  ("update", 7, {"state": "closed"})])
    assert calls[0][:2] == ("POST",
                            "/repos/northgate-demo/claims-ingest/issues")
    assert "state" not in calls[0][2]
    assert calls[1][1].endswith("/issues/7")


def test_cli(tmp_path, capsys):
    rc = cli.main(["--items", str(tmp_path / "items.json"),
                   "--policy", str(HERE / "sla.yaml"),
                   "--trivy", str(FX / "trivy.json"),
                   "--sarif", str(FX / "codeql.sarif"),
                   "--securityhub", str(FX / "securityhub.json"),
                   "--kev", str(FX / "kev.json"),
                   "--exceptions", str(HERE / "exceptions"),
                   "--as-of", "2026-11-02",
                   "--csv", str(tmp_path / "items.csv")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "open=7 risk-accepted=1" in out
    assert (tmp_path / "items.csv").read_text().startswith("item_id,")
