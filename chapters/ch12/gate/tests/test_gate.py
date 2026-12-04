import datetime as dt
import json
import pathlib
import shutil
import sys

import yaml

GATE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GATE))
import evidence_manifest  # noqa: E402
import gate  # noqa: E402
import summarize  # noqa: E402

CONFIG = yaml.safe_load((GATE / "thresholds.yaml").read_text())
FIX = GATE / "fixtures"
TODAY = dt.date(2026, 6, 9)


def checks(result):
    return {c["category"]: c["result"] for c in result["checks"]}


def test_clean_results_pass_without_codeql():
    result = gate.evaluate(CONFIG, FIX / "clean", TODAY, skip={"codeql"})
    assert result["gate"] == "pass", result


def test_missing_codeql_fails_gate():
    result = gate.evaluate(CONFIG, FIX / "clean", TODAY)
    assert result["gate"] == "fail"
    assert result["missing_results"] == ["codeql.sarif"]


def test_dirty_results_fail_expected_categories():
    result = gate.evaluate(CONFIG, FIX / "dirty", TODAY, skip={"codeql"})
    got = checks(result)
    assert got["secrets"] == "fail"
    assert got["sast_high"] == "fail"
    assert got["dependency_vulns"] == "fail"
    assert got["tests_failed"] == "pass"
    assert result["gate"] == "fail"


def test_accepted_exception_is_honored(tmp_path):
    shutil.copytree(FIX / "dirty", tmp_path / "r")
    data = json.loads((tmp_path / "r" / "pip-audit.json").read_text())
    vuln_ids = [v["id"] for d in data["dependencies"] for v in d["vulns"]]
    cfg = {**CONFIG, "exceptions": [{"id": i, "expires": "2026-12-31"}
                                    for i in vuln_ids]}
    result = gate.evaluate(cfg, tmp_path / "r", TODAY, skip={"codeql"})
    assert checks(result)["dependency_vulns"] == "pass"


def test_expired_exception_is_ignored():
    cfg = {**CONFIG, "exceptions": [{"id": "X", "expires": "2026-01-01"}]}
    assert gate.active_exceptions(cfg, TODAY) == set()


def test_codeql_error_count(tmp_path):
    sarif = {"runs": [{"results": [{"level": "error"}, {"level": "warning"}]}]}
    (tmp_path / "codeql.sarif").write_text(json.dumps(sarif))
    assert gate.count_codeql_errors(tmp_path / "codeql.sarif") == 1


def test_manifest_hashes(tmp_path):
    (tmp_path / "a.json").write_text("{}")
    m = evidence_manifest.build(tmp_path, env={"GITHUB_SHA": "abc"})
    assert m["context"]["github_sha"] == "abc"
    assert m["files"][0]["sha256"] == (
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")


def test_summary_text():
    result = gate.evaluate(CONFIG, FIX / "dirty", TODAY, skip={"codeql"})
    text = summarize.summarize(result)
    assert "Result: **FAIL**" in text and "secrets: fail (1 found, max 0)" in text
