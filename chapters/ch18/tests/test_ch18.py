import pathlib
import sys

import yaml

CH18 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CH18))
import build_mapping  # noqa: E402
import schema_check  # noqa: E402

XW = yaml.safe_load((CH18 / "crosswalk.yaml").read_text())
ALLOWED = {"equal-to", "subset-of", "superset-of", "intersects-with", "no-relationship"}


def test_every_mapping_is_qualified():
    for chk in XW["checks"]:
        for m in chk["maps"]:
            assert m["relationship"] in ALLOWED
            assert 0 < m["coverage"] <= 1
            assert len(m["note"]) > 20, (chk["check"], m["id"])
            assert m["framework"] in XW["frameworks"]


def test_no_check_claims_full_equivalence():
    assert all(m["relationship"] != "equal-to" for c in XW["checks"] for m in c["maps"])


def test_oscal_mapping_valid_for_each_framework():
    for fw in XW["frameworks"]:
        doc = build_mapping.build(XW, fw, "2026-06-09T00:00:00Z")
        if not doc["mapping-collection"]["mappings"][0]["maps"]:
            continue
        assert schema_check.errors(CH18 / "schemas" / "oscal_mapping_schema.json", doc) == [], fw
