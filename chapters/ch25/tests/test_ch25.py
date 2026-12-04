import json
import pathlib
import shutil
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import sbom_check as sc  # noqa: E402


def load(name):
    return json.loads((HERE / "fixtures" / name).read_text())


def rows(doc):
    d, c = sc.check(doc)
    return dict(d), {n: (h, t) for n, h, t in c}


def test_installed_sbom_gaps():
    d, c = rows(load("sbom-installed.json"))
    assert d["SBOM Data Format Version"] == "present"
    assert d["SBOM Author"] == "missing"
    assert c["Component License"] == (3, 3)
    assert c["Component Hash"] == (0, 3)


def test_manifest_sbom_is_thinner():
    _, c = rows(load("sbom-v1.json"))
    assert c["Component License"] == (0, 3)


def test_enrich_fills_document_gaps():
    doc = sc.enrich(load("sbom-installed.json"), "Northgate")
    d, _ = rows(doc)
    assert d["SBOM Author"] == "present"
    assert d["SBOM Generation Context"] == "present"


def test_diff():
    added, removed, changed = sc.diff(load("sbom-v1.json"),
                                      load("sbom-v2.json"))
    assert added == [("markupsafe", "3.0.2")]
    assert removed == [("requests", "2.32.5")]
    assert changed == [("jinja2", "3.1.5", "3.1.6")]


@pytest.mark.skipif(shutil.which("cosign") is None,
                    reason="cosign not installed")
def test_offline_sign_and_verify(tmp_path):
    env = {"COSIGN_PASSWORD": "lab-only", "PATH": "/usr/bin:/bin:" +
           str(pathlib.Path(shutil.which("cosign")).parent)}
    run = lambda *a: subprocess.run(a, cwd=tmp_path, env=env,  # noqa
                                    capture_output=True, text=True)
    run("cosign", "generate-key-pair")
    blob = tmp_path / "sbom.json"
    blob.write_text((HERE / "fixtures" / "sbom-installed.json")
                    .read_text())
    r = run("cosign", "sign-blob", "--key", "cosign.key",
            "--use-signing-config=false", "--tlog-upload=false",
            "--new-bundle-format=false", "--output-signature",
            "sbom.sig", "--yes", "sbom.json")
    assert r.returncode == 0, r.stderr
    verify = ("cosign", "verify-blob", "--key", "cosign.pub",
              "--signature", "sbom.sig", "--insecure-ignore-tlog=true",
              "sbom.json")
    assert run(*verify).returncode == 0
    blob.write_text(blob.read_text() + " ")
    assert run(*verify).returncode != 0
