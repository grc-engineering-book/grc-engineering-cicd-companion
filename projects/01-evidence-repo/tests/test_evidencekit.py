import datetime as dt
import json

import boto3
import jsonschema
import pytest
from moto import mock_aws

from evidencekit import cli, collectors, envelope, gaps, store

WHEN = dt.datetime(2026, 11, 2, 6, 0, tzinfo=dt.timezone.utc)


def sample(payload=None, controls=("AC-2",)):
    return envelope.make_record(
        payload or {"users": []}, list(controls), "iam-user-snapshot",
        collector="test", source={"system": "aws"}, owner="identity-team",
        collected_at=WHEN)


def test_record_validates_and_verifies():
    rec = sample()
    jsonschema.Draft202012Validator(
        cli.SCHEMA, format_checker=jsonschema.FormatChecker()
    ).validate(rec)
    assert envelope.verify_record(rec)
    rec["payload"]["users"].append({"user_name": "intruder"})
    assert not envelope.verify_record(rec)


def test_id_is_deterministic():
    assert sample()["evidence_id"] == sample()["evidence_id"]


def test_write_once(tmp_path):
    rec = sample(controls=("AC-2", "IA-2"))
    paths = store.write_record(tmp_path, rec)
    assert len(paths) == 2
    assert store.write_record(tmp_path, rec) == []
    paths[0].write_text("{}")
    with pytest.raises(FileExistsError):
        store.write_record(tmp_path, rec)


def test_manifest_detects_change_and_extra(tmp_path):
    store.write_record(tmp_path, sample())
    assert store.build_manifest(tmp_path) == 1
    assert store.verify_manifest(tmp_path) == []
    f = next(tmp_path.rglob("*.json"))
    f.write_text(f.read_text().replace("identity", "nobody"))
    (tmp_path / "extra.json").write_text("{}")
    problems = store.verify_manifest(tmp_path)
    assert any(p.startswith("changed:") for p in problems)
    assert "unlisted: extra.json" in problems


def test_gaps(tmp_path):
    store.write_record(tmp_path, sample())
    controls = gaps.load_controls(
        cli.HERE / "controls")
    found = gaps.find_gaps(controls, store.index(tmp_path),
                           WHEN + dt.timedelta(days=5))
    kinds = {(c, t): s for c, t, s, _ in found}
    assert kinds[("AC-2", "iam-user-snapshot")] == "stale"
    assert kinds[("AC-2", "access-review")] == "missing"
    assert kinds[("SC-28", "storage-encryption-scan")] == "missing"


@mock_aws
def test_collect_iam_and_s3(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    session = boto3.Session(region_name="us-east-1")
    iam = session.client("iam")
    iam.create_user(UserName="dana")
    iam.create_access_key(UserName="dana")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="plain")
    s3.create_bucket(Bucket="locked")
    s3.put_bucket_encryption(
        Bucket="locked",
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": "aws:kms"}}]})
    written = cli.collect("iam", tmp_path, session)
    rec = json.loads(written[0].read_text())
    assert rec["payload"]["users"][0]["active_access_keys"] == 1
    assert rec["source"]["run_id"] == "42"
    s3rows = collectors.s3_encryption(s3)["buckets"]
    algos = {r["bucket"]: r["sse_algorithm"] for r in s3rows}
    assert algos["locked"] == "aws:kms"
    # Recent S3 applies SSE-S3 by default; moto may report it or None.
    assert algos["plain"] in (None, "AES256")


def test_repo_rulesets():
    class Fake:
        def get_json(self, path):
            assert path.endswith("/rules/branches/main")
            return [{"type": "pull_request"}, {"type": "deletion"}]
    out = collectors.repo_rulesets(Fake(), "northgate-demo",
                                   "claims-ingest")
    assert [r["type"] for r in out["rules"]] == ["deletion",
                                                 "pull_request"]


def test_cli_verify_and_gaps(tmp_path, capsys):
    store.write_record(tmp_path, sample())
    assert cli.main(["manifest", str(tmp_path)]) == 0
    assert cli.main(["verify", str(tmp_path)]) == 0
    rc = cli.main(["gaps", str(cli.HERE / "controls"), str(tmp_path),
                   "--as-of", "2026-11-03"])
    out = capsys.readouterr().out
    assert rc == 1 and "access-review" in out


def test_org_members():
    data = {"role=admin": [{"login": "ravi"}],
            "role=all": [{"login": "tomas"}, {"login": "ravi"}]}

    class Fake:
        def get_json(self, path):
            return data[path.split("?")[1]]
    out = collectors.org_members(Fake(), "northgate-demo")
    assert out["members"] == [{"login": "ravi", "role": "admin"},
                              {"login": "tomas", "role": "member"}]


def test_paged_adapter():
    from evidencekit.github import Paged

    class Client:
        def get(self, path):
            return ([1], {}) if "list" in path else ({"a": 1}, {})

        def paginate(self, path):
            yield from [1, 2, 3]
    assert Paged(Client()).get_json("/list") == [1, 2, 3]
    assert Paged(Client()).get_json("/one") == {"a": 1}


def test_export_package(tmp_path):
    import subprocess
    import zipfile
    root = tmp_path / "ev"
    for day in (1, 2, 3):
        rec = envelope.make_record(
            {"users": [day]}, ["AC-2"], "iam-user-snapshot",
            collector="test", source={"system": "aws", "run_id": "7"},
            owner="identity-team",
            collected_at=WHEN.replace(day=day))
        store.write_record(root, rec)
    out = tmp_path / "pkg.zip"
    assert cli.main(["export", str(root), "AC-2", "2026-11-02",
                     "2026-11-03", str(out)]) == 0
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
        z.extractall(tmp_path / "x")
    assert sum(n.endswith(".json") for n in names) == 2
    r = subprocess.run(["sha256sum", "--check", "MANIFEST.sha256"],
                       cwd=tmp_path / "x", capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
    assert "index.csv: OK" in r.stdout
