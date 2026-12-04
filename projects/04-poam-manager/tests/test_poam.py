import csv
import json
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from poam import cli, schema_check  # noqa: E402

FX = HERE / "fixtures"


def run(tmp, as_of, items=None, previous=True):
    items = items or FX / "items.json"
    args = ["--items", str(items),
            "--assessment", str(FX / "assessment-results.json"),
            "--rules", str(HERE / "rules.yaml"),
            "--state", str(tmp / "state.yaml"),
            "--out", str(tmp / "out"),
            "--system-id", "northgate-claims", "--as-of", as_of]
    if previous and (tmp / "out" / "poam.csv").exists():
        shutil.copy(tmp / "out" / "poam.csv", tmp / "prev.csv")
        args += ["--previous", str(tmp / "prev.csv")]
    assert cli.main(args) == 0
    with open(tmp / "out" / "poam.csv", newline="") as fh:
        return {r["Weakness Source Identifier"]: r
                for r in csv.DictReader(fh)}


def setup(tmp_path):
    shutil.copy(FX / "state.yaml", tmp_path / "state.yaml")


def test_first_run(tmp_path):
    setup(tmp_path)
    rows = run(tmp_path, "2026-12-10")
    assert len(rows) == 12
    assert rows["py/sql-injection"]["Point of Contact"] == "tomas.rivera"
    assert rows["DEMO-CVE-0002"]["Status"] == "Risk Accepted"
    assert rows["AWS-AC2-01"]["Controls"] == "AC-2, AC-2(3)"
    assert "py/unused-import" not in rows      # low, not overdue


def test_oscal_valid_and_mapped(tmp_path):
    setup(tmp_path)
    run(tmp_path, "2026-12-10")
    doc = json.loads((tmp_path / "out" / "poam.oscal.json").read_text())
    errs = schema_check.errors(HERE / "schemas" / "oscal_poam_schema.json",
                               doc)
    assert errs == []
    p = doc["plan-of-action-and-milestones"]
    statuses = {r["status"] for r in p["risks"]}
    assert statuses == {"open", "deviation-approved"}
    sqli = next(r for r in p["risks"] if "SQL" in r["title"])
    tasks = sqli["remediations"][0]["tasks"]
    assert [t["type"] for t in tasks] == ["milestone", "milestone"]


def test_ids_stable_closed_kept_and_due_history(tmp_path):
    setup(tmp_path)
    first = run(tmp_path, "2026-12-10")
    items = json.loads((FX / "items.json").read_text())
    for it in items:
        if it["finding_id"] == "py/sql-injection":
            it["status"] = "closed"
        if it["finding_id"] == "DEMO-CVE-0001":
            it["due"] = "2027-01-15"
    changed = tmp_path / "items2.json"
    changed.write_text(json.dumps(items))
    second = run(tmp_path, "2027-01-20", items=changed)
    assert second["py/sql-injection"]["Status"] == "Closed"
    assert second["py/sql-injection"]["POAM ID"] == \
        first["py/sql-injection"]["POAM ID"]
    assert second["DEMO-CVE-0001"]["Scheduled Completion Date"] == \
        "2027-01-15"
    assert "2026-12-02 (set 2026-12-10)" in \
        second["DEMO-CVE-0001"]["Milestone Changes"]
    ids = [r["POAM ID"] for r in second.values()]
    assert len(ids) == len(set(ids))
