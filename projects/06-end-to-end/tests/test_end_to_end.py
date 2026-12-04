import json
import pathlib
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import run_demo  # noqa: E402


def test_demo_produces_every_output(tmp_path, capsys):
    out = tmp_path / "e2e"
    assert run_demo.main([str(out)]) == 0
    log = capsys.readouterr().out
    for n in range(1, 10):
        assert f"[{n}]" in log
    assert "POA&M OSCAL schema errors: 0" in log
    assert "manifest problems: 0" in log
    gate = json.loads((out / "gate-decision.json").read_text())
    assert gate["decision"] == "block"
    results = json.loads((out / "validation/results.json").read_text())
    si2 = next(r for r in results if r["check_id"] == "TRK-SI2-01")
    assert si2["result"] == "fail"          # overdue items from Ch20
    with zipfile.ZipFile(out / "AC-2-package.zip") as z:
        assert "MANIFEST.sha256" in z.namelist()
    assert any(p.parts[-3] == "control-validation"
               for p in (out / "evidence").rglob("*.json"))
