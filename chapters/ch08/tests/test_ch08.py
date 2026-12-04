import json
import pathlib
import subprocess
import sys

CH08 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CH08))
import validate_records as vr  # noqa: E402

SCHEMA = json.loads((CH08 / "control-record.schema.json").read_text())


def test_all_sample_records_valid():
    for path in sorted((CH08 / "records").glob("*.json")):
        assert list(vr.errors_for(SCHEMA, json.loads(path.read_text()))) == [], path.name


def test_bad_record_errors():
    rec = json.loads((CH08 / "bad" / "bad-ac-2.json").read_text())
    msgs = " ".join(vr.errors_for(SCHEMA, rec))
    for fragment in ["control_id", "status", "responsible_roles", "last_reviewed",
                     "implementation_statement"]:
        assert fragment in msgs


def test_not_applicable_needs_justification():
    rec = json.loads((CH08 / "bad" / "pe-3-no-justification.json").read_text())
    assert any("justification" in m for m in vr.errors_for(SCHEMA, rec))
    rec["justification"] = "The system runs entirely in a FedRAMP authorized cloud region."
    assert list(vr.errors_for(SCHEMA, rec)) == []


def test_cli_exit_codes():
    good = subprocess.run([sys.executable, str(CH08 / "validate_records.py"),
                           str(CH08 / "control-record.schema.json"),
                           *map(str, sorted((CH08 / "records").glob("*.json")))],
                          capture_output=True, text=True)
    assert good.returncode == 0 and "20 valid, 0 invalid" in good.stdout
