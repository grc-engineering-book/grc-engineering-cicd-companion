"""Run the Chapter 15 policy tests when opa and conftest are installed."""
import json
import pathlib
import shutil
import subprocess

import pytest
import yaml

CH15 = pathlib.Path(__file__).resolve().parents[1]
need_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")
need_conftest = pytest.mark.skipif(shutil.which("conftest") is None,
                                   reason="conftest not installed")


@need_opa
def test_opa_unit_tests_pass():
    r = subprocess.run(["opa", "test", str(CH15 / "policy")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@need_conftest
def test_conftest_good_and_bad_plans():
    def run(name):
        return subprocess.run(["conftest", "test", "--no-color", "--all-namespaces",
                               "--policy", str(CH15 / "policy" / "terraform"),
                               "--output", "json", str(CH15 / "fixtures" / name)],
                              capture_output=True, text=True)
    assert run("plan_good.json").returncode == 0
    bad = run("plan_bad.json")
    assert bad.returncode == 1
    failures = [f["msg"] for r in json.loads(bad.stdout) for f in r.get("failures") or []]
    assert len(failures) == 5


def test_gatekeeper_template_embeds_tested_rego():
    tmpl = yaml.safe_load((CH15 / "gatekeeper" / "template.yaml").read_text())
    embedded = tmpl["spec"]["targets"][0]["rego"].strip()
    source = (CH15 / "policy" / "kubernetes" / "disallow_privileged.rego").read_text().strip()
    assert embedded == source
