import datetime as dt
import json
import pathlib

import yaml
from jsonschema import Draft202012Validator, FormatChecker

CH14 = pathlib.Path(__file__).resolve().parents[1]


def test_exceptions_valid_and_dated_sanely():
    schema = json.loads((CH14 / "exception.schema.json").read_text())
    v = Draft202012Validator(schema, format_checker=FormatChecker())
    for path in (CH14 / "exceptions").glob("*.json"):
        rec = json.loads(path.read_text())
        assert list(v.iter_errors(rec)) == [], path.name
        approved = dt.date.fromisoformat(rec["approved_on"])
        expires = dt.date.fromisoformat(rec["expires"])
        assert expires > approved
        assert (expires - approved).days <= 365, "exceptions last at most a year"


def test_every_rule_is_automated_or_has_a_procedure():
    doc = yaml.safe_load((CH14 / "encryption-at-rest.yaml").read_text())
    for rule in doc["rules"]:
        assert rule.get("check") or rule.get("manual_procedure"), rule["id"]
