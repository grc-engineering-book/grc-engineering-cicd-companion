"""Run every project end to end, offline, against a moto AWS account
and the book's fixtures.

  python run_demo.py OUT_DIR [--as-of YYYY-MM-DD]

Order (the same order the scheduled workflows run in production):
  1. Gate decision for a change           Project 3
  2. Remediation items from scan outputs  Chapter 20
  3. Evidence collection                  Project 1
  4. Control validation + evidence        Project 2
  5. Collector freshness                  Chapter 21
  6. POA&M                                Project 4
  7. Manifest, verification, gap report   Project 1
  8. Assessor package for AC-2            Project 1
  9. Dashboard data and headline          Project 5
"""
import argparse
import datetime as dt
import json
import pathlib
import shutil
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
for rel in ("projects/01-evidence-repo", "projects/02-control-validation",
            "projects/03-compliance-gate", "projects/04-poam-manager",
            "projects/05-dashboard", "chapters/ch20", "chapters/ch09",
            "chapters/ch21"):
    sys.path.insert(0, str(REPO / rel))


def step(n, text):
    print(f"[{n}] {text}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--as-of", type=dt.date.fromisoformat,
                    default=dt.date(2026, 12, 4))
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    evidence = out / "evidence"
    as_of = args.as_of

    import yaml
    import boto3
    from moto import mock_aws

    # 1. Gate
    from gatekit import decide
    p3 = REPO / "projects/03-compliance-gate"
    d = decide.decide(yaml.safe_load((p3 / "tiers.yaml").read_text()),
                      yaml.safe_load((p3 / "examples/.grc/system.yaml")
                                     .read_text()),
                      p3 / "fixtures/dirty", p3 / "exceptions", as_of)
    (out / "gate-decision.json").write_text(json.dumps(d, indent=2))
    step(1, f"gate: {d['decision']} ({'; '.join(d['reasons'])})")

    # 2. Remediation items
    from remediate import cli as rcli
    ch20 = REPO / "chapters/ch20"
    rcli.main(["--items", str(out / "items.json"),
               "--policy", str(ch20 / "sla.yaml"),
               "--trivy", str(ch20 / "fixtures/trivy.json"),
               "--sarif", str(ch20 / "fixtures/codeql.sarif"),
               "--securityhub", str(ch20 / "fixtures/securityhub.json"),
               "--kev", str(ch20 / "fixtures/kev.json"),
               "--exceptions", str(ch20 / "exceptions"),
               "--as-of", "2026-11-02"])
    step(2, "remediation items written")

    with mock_aws():
        session = boto3.Session(region_name="us-east-1",
                                aws_access_key_id="testing",
                                aws_secret_access_key="testing")
        sys.path.insert(0, str(REPO / "projects/02-control-validation"
                               / "tests"))
        import make_env
        make_env.build(session)

        # 3. Evidence collection
        from evidencekit import cli as ecli
        n = len(ecli.collect("iam", evidence, session)) + \
            len(ecli.collect("s3", evidence, session))
        step(3, f"evidence records written: {n}")

        # 4. Control validation
        from validator import checks, collect_aws, oscal, run
        req = yaml.safe_load((REPO / "projects/02-control-validation"
                              "/requirements/controls.yaml").read_text())
        snap = collect_aws.snapshot(session, req["regions"],
                                    account_id="123456789012")
        snap["remediation_items"] = json.loads(
            (out / "items.json").read_text())
    results = checks.evaluate(req, snap)
    vdir = out / "validation"
    vdir.mkdir()
    (vdir / "snapshot.json").write_text(json.dumps(snap, indent=2))
    (vdir / "results.json").write_text(json.dumps(results, indent=2))
    import hashlib
    digest = hashlib.sha256((vdir / "snapshot.json").read_bytes()) \
        .hexdigest()
    ar = oscal.assessment_results(results, req, snapshot_sha256=digest)
    (vdir / "assessment-results.json").write_text(json.dumps(ar, indent=2))
    run.write_evidence(results, evidence, digest)
    tally = {}
    for r in results:
        tally[r["result"]] = tally.get(r["result"], 0) + 1
    step(4, "validation: " + ", ".join(f"{v} {k}" for k, v in
                                        sorted(tally.items())))

    # 5. Freshness (fixture API responses)
    sys.path.insert(0, str(REPO / "chapters/ch21/tests"))
    from test_ch21 import FakeGitHub, NOW
    from monitor import freshness
    cfg = yaml.safe_load((REPO / "chapters/ch21/collectors.yaml")
                         .read_text())
    rows = freshness.check_all(FakeGitHub(), cfg["collectors"], NOW)
    (out / "freshness.json").write_text(json.dumps(
        {"checked_at": NOW.isoformat(), "collectors": rows}, indent=2))
    step(5, "collectors: " + ", ".join(f"{r['name']}={r['status']}"
                                        for r in rows))

    # 6. POA&M
    from poam import cli as pcli, schema_check as pschema
    p4 = REPO / "projects/04-poam-manager"
    shutil.copy(p4 / "fixtures/state.yaml", out / "state.yaml")
    pcli.main(["--items", str(out / "items.json"),
               "--assessment", str(vdir / "assessment-results.json"),
               "--rules", str(p4 / "rules.yaml"),
               "--state", str(out / "state.yaml"),
               "--out", str(out / "poam"),
               "--system-id", "northgate-claims",
               "--as-of", as_of.isoformat()])
    errs = pschema.errors(p4 / "schemas/oscal_poam_schema.json",
                          json.loads((out / "poam/poam.oscal.json")
                                     .read_text()))
    step(6, f"POA&M OSCAL schema errors: {len(errs)}")

    # 7. Manifest, verification, gaps
    from evidencekit import gaps, store
    store.build_manifest(evidence)
    problems = store.verify_manifest(evidence)
    controls = gaps.load_controls(REPO / "projects/01-evidence-repo"
                                  "/controls")
    found = gaps.find_gaps(controls, store.index(evidence),
                           dt.datetime.now(dt.timezone.utc))
    step(7, f"manifest problems: {len(problems)}; gaps: "
            + ", ".join(f"{c} {t} {s}" for c, t, s, _ in found))

    # 8. Assessor package
    from evidencekit import export
    today = dt.date.today().isoformat()
    n = export.export(evidence, "AC-2", "2026-01-01", today,
                      out / "AC-2-package.zip")
    step(8, f"AC-2 package: {n} records")

    # 9. Dashboard data
    from dashboard import data as dash
    ddir = out / "dashboard-data"
    ddir.mkdir()
    shutil.copy(vdir / "results.json", ddir)
    shutil.copy(out / "items.json", ddir)
    shutil.copy(out / "poam/poam.csv", ddir)
    shutil.copy(out / "freshness.json", ddir)
    shutil.copy(out / "gate-decision.json", ddir)
    h = dash.headline(dash.load(ddir), as_of)
    step(9, "headline: " + ", ".join(f"{k}={v}" for k, v in h.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
