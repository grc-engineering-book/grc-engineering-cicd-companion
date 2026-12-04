import datetime as dt
import pathlib
import sys

import yaml

CH17 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CH17))
import build_component  # noqa: E402
import schema_check  # noqa: E402


def test_component_definition_valid():
    baseline = yaml.safe_load((CH17.parent / "ch06" / "baseline.yaml").read_text())
    doc = build_component.build(baseline, "2026-06-09T00:00:00Z")
    assert schema_check.errors(CH17 / "schemas" / "oscal_component_schema.json", doc) == []
    reqs = doc["component-definition"]["components"][0]["control-implementations"][0]["implemented-requirements"]
    assert "cm-3" in {r["control-id"] for r in reqs}


def test_uuids_are_stable():
    baseline = yaml.safe_load((CH17.parent / "ch06" / "baseline.yaml").read_text())
    a = build_component.build(baseline, "x")
    b = build_component.build(baseline, "y")
    assert a["component-definition"]["uuid"] == b["component-definition"]["uuid"]
