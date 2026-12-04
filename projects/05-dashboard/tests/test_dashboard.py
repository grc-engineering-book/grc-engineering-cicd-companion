import datetime as dt
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from dashboard import data as d  # noqa: E402

DATA = d.load(HERE / "data")
AS_OF = dt.date(2026, 12, 10)


def test_control_status_counts_each_family_once():
    rows = {r["family"]: r for r in d.control_status(DATA["results"])}
    assert rows["SC"] == {"family": "SC", "pass": 0, "fail": 3,
                          "unknown": 0}
    assert rows["AU"]["pass"] == 1
    assert rows["SI"]["unknown"] == 1


def test_overdue_and_aging():
    late = d.overdue(DATA["items"], AS_OF)
    assert late[0]["finding_id"] == "DEMO-CVE-0004"
    sev = {r["severity"]: r["overdue"]
           for r in d.overdue_by_severity(DATA["items"], AS_OF)}
    assert sev["CRITICAL"] == 1 and sev["HIGH"] == 4
    ages = {r["age_days"]: r["items"]
            for r in d.aging(DATA["items"], AS_OF)}
    assert sum(ages.values()) == 7 and ages["31-60"] == 7


def test_headline():
    h = d.headline(DATA, AS_OF)
    assert h["checks_total"] == 8 and h["checks_unknown"] == 1
    assert h["collectors_unhealthy"] == 3
    assert h["gate"] == "block"


def test_app_renders():
    import pytest
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(HERE / "dashboard" / "app.py"),
                           default_timeout=30)
    at.run()
    assert not at.exception
    assert at.title[0].value.startswith("Northgate")
    assert len(at.metric) == 5
