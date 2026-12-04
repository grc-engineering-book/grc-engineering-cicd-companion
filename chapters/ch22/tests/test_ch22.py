import json
import pathlib
import shutil
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import plan_summary as ps  # noqa: E402


def load(p):
    return json.loads(pathlib.Path(p).read_text())


def test_local_plan_summary():
    counts, destructive = ps.summarize(load(HERE / "fixtures" /
                                            "plan_local.json"))
    assert counts == {"create": 0, "update": 1, "replace": 1,
                      "delete": 1}
    assert {d["address"] for d in destructive} == {
        "terraform_data.service", "terraform_data.legacy_queue[0]"}


def test_exit_codes(tmp_path, capsys):
    plan = str(HERE / "fixtures" / "plan_local.json")
    assert ps.main([plan]) == 3
    assert ps.main([plan, "--allow-destroy",
                    "--markdown", str(tmp_path / "s.md")]) == 0
    assert "| 0 | 1 | 1 | 1 |" in (tmp_path / "s.md").read_text()
    good = str(HERE.parent / "ch15" / "fixtures" / "plan_good.json")
    assert ps.main([good]) == 0
    bad = tmp_path / "x.json"
    bad.write_text("{}")
    assert ps.main([str(bad)]) == 1


@pytest.mark.skipif(shutil.which("tofu") is None and
                    shutil.which("terraform") is None,
                    reason="tofu or terraform not installed")
def test_fmt_check():
    tool = shutil.which("tofu") or shutil.which("terraform")
    r = subprocess.run([tool, "fmt", "-check", "-recursive", str(HERE)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
