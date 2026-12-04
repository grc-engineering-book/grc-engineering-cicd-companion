import json
import pathlib
import shutil
import subprocess
import sys

import pytest
import yaml

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from cloudstate import normalize as n  # noqa: E402

MAP = yaml.safe_load((HERE / "mapping.yaml").read_text())


def fx(name):
    return json.loads((HERE / "fixtures" / name).read_text())


def test_aws_config():
    r = n.aws_config(fx("aws_config.json"), MAP["aws_config"])
    assert [x["result"] for x in r] == ["pass", "fail", "unknown"]
    assert r[0]["control_ids"] == ["SC-28"]


def test_azure_exempt_is_visible():
    r = n.azure_policy(fx("azure_policy.json"), MAP["azure_policy"])
    ex = [x for x in r if x["exempted"]]
    assert len(ex) == 1 and ex[0]["result"] == "fail"


def test_gcp_findings():
    r = n.gcp_scc(fx("gcp_scc.json"), MAP["gcp_scc"])
    by = {x["check_id"]: x for x in r}
    assert by["gcp-scc:PUBLIC_BUCKET_ACL"]["result"] == "fail"
    assert by["gcp-scc:BUCKET_POLICY_ONLY_DISABLED"]["result"] == "pass"
    assert by["gcp-scc:MFA_NOT_ENFORCED"]["exempted"]


def test_summary_by_control():
    results = (n.aws_config(fx("aws_config.json"), MAP["aws_config"])
               + n.azure_policy(fx("azure_policy.json"),
                                MAP["azure_policy"])
               + n.gcp_scc(fx("gcp_scc.json"), MAP["gcp_scc"]))
    s = n.summarize(results)
    assert s["SC-28"] == {"pass": 1, "fail": 1, "unknown": 1,
                          "exempted": 0}
    assert s["AC-3"]["fail"] == 3 and s["AC-3"]["exempted"] == 1
    assert s["AC-3"]["pass"] == 1


def test_policy_files_parse():
    json.loads((HERE / "azure" /
                "storage-disallow-public-blob-access.json").read_text())
    json.loads((HERE / "aws" / "scp-guardrails.json").read_text())


@pytest.mark.skipif(shutil.which("tofu") is None and
                    shutil.which("terraform") is None,
                    reason="tofu or terraform not installed")
def test_fmt():
    tool = shutil.which("tofu") or shutil.which("terraform")
    r = subprocess.run([tool, "fmt", "-check", "-recursive", str(HERE)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
