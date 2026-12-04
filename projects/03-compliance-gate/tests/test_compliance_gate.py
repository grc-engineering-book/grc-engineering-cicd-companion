import datetime as dt
import json
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from gatekit import decide as g  # noqa: E402

POLICY = yaml.safe_load((HERE / "tiers.yaml").read_text())
PHI = yaml.safe_load((HERE / "examples/.grc/system.yaml").read_text())
INTERNAL = yaml.safe_load(
    (HERE / "examples/system-internal.yaml").read_text())
EXC = HERE / "exceptions"
D = dt.date(2026, 11, 25)


def run(system, results, as_of=D, exc=EXC):
    return g.decide(POLICY, system, HERE / "fixtures" / results, exc,
                    as_of)


def test_clean_allows():
    d = run(PHI, "clean")
    assert d["decision"] == "allow" and d["reasons"] == []


def test_dirty_blocks_with_reasons():
    d = run(PHI, "dirty")
    assert d["decision"] == "block"
    assert "secrets: 1 > 0" in d["reasons"]
    assert d["counts"]["dependency_vulns"] == 2


def test_exception_waives_one_dependency():
    d = run(PHI, "dirty")
    assert [w["exception_id"] for w in d["waived"]] == ["EXC-0021"]


def test_secrets_never_waivable():
    d = run(PHI, "dirty")
    assert d["refused_exceptions"][0]["exception_id"] == "EXC-0022"
    assert any(f["category"] == "secrets" for f in d["findings"])


def test_invalid_and_expired_exceptions_rejected():
    d = run(PHI, "dirty")
    assert any(r["file"] == "EXC-0023.json"
               for r in d["rejected_exceptions"])
    later = run(PHI, "dirty", as_of=dt.date(2027, 1, 1))
    assert later["waived"] == []
    assert later["counts"]["dependency_vulns"] == 3


def test_tiers_differ(tmp_path):
    # Remove the secret and failing SAST so only thresholds differ.
    res = tmp_path / "r"
    res.mkdir()
    for f in ("junit.xml", "bandit.json", "pip-audit.json"):
        (res / f).write_bytes((HERE / "fixtures/clean" / f).read_bytes())
    (res / "gitleaks.json").write_text("[]")
    bandit = json.loads((res / "bandit.json").read_text())
    bandit["results"] = [{"test_id": "B108", "filename": "app/x.py",
                          "line_number": 3, "issue_severity": "MEDIUM",
                          "issue_text": "tmp file"}]
    (res / "bandit.json").write_text(json.dumps(bandit))
    phi = g.decide(POLICY, PHI, res, None, D)
    internal = g.decide(POLICY, INTERNAL, res, None, D)
    assert phi["decision"] == "block"
    assert internal["decision"] == "allow"


def test_missing_required_file(tmp_path):
    (tmp_path / "junit.xml").write_bytes(
        (HERE / "fixtures/clean/junit.xml").read_bytes())
    d = g.decide(POLICY, PHI, tmp_path, None, D)
    assert "missing result file gitleaks.json" in d["reasons"]


def test_decision_record_hashes_inputs(tmp_path):
    out = tmp_path / "d.json"
    rc = g.main(["--policy", str(HERE / "tiers.yaml"),
                 "--system", str(HERE / "examples/.grc/system.yaml"),
                 "--results", str(HERE / "fixtures/clean"),
                 "--out", str(out), "--as-of", "2026-11-25"])
    d = json.loads(out.read_text())
    assert rc == 0 and len(d["inputs"]) == 4
    assert all(len(v) == 64 for v in d["inputs"].values())


def test_unknown_data_class_is_config_error(tmp_path):
    sysfile = tmp_path / "s.yaml"
    sysfile.write_text("name: x\ndata_class: secret-sauce\n")
    rc = g.main(["--policy", str(HERE / "tiers.yaml"),
                 "--system", str(sysfile),
                 "--results", str(HERE / "fixtures/clean"),
                 "--out", str(tmp_path / "d.json")])
    assert rc == 2
