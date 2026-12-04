"""Run control validation and write JSON evidence and a Markdown report.

Usage:
    # Collect live (read-only AWS credentials in the environment):
    python -m validator.run --collect --out out/
    # Or evaluate a saved snapshot:
    python -m validator.run --snapshot fixtures/snapshot.json --out out/

Writes out/snapshot.json, out/results.json, out/report.md and
out/assessment-results.json (OSCAL). Exit code 1 if any check is not "pass".
"""
import argparse
import hashlib
import json
import logging
import pathlib
import sys

import yaml

from validator import checks, oscal

HERE = pathlib.Path(__file__).resolve().parent.parent
log = logging.getLogger("validator")


def render_markdown(results, requirements):
    lines = [f"# Control Validation Report: {requirements['system']}", "",
             "Each result shows whether a technical condition held when the "
             "snapshot was collected. Results support, and do not replace, "
             "assessment of the controls listed.", "",
             "| Check | Controls | Result | Observed |", "| --- | --- | --- | --- |"]
    for r in results:
        lines.append(f"| {r['check_id']} | {', '.join(r['control_ids'])} | "
                     f"{r['result'].upper()} | {r['observed']} |")
    for r in results:
        lines += ["", f"## {r['check_id']}: {r['title']}", "",
                  f"- Result: **{r['result'].upper()}**",
                  f"- Collected: {r['collected_at']}",
                  f"- Not proven by this check: {r['not_proven']}"]
        for f in r["findings"]:
            lines.append(f"- Finding: {f}")
    return "\n".join(lines) + "\n"


def write_evidence(results, root, snapshot_sha256):
    """Store each result through Project 1's envelope and store."""
    p1 = HERE.parent / "01-evidence-repo"
    if str(p1) not in sys.path:
        sys.path.insert(0, str(p1))
    import datetime as dt
    import os
    from evidencekit import envelope, store
    count = 0
    for r in results:
        when = dt.datetime.fromisoformat(
            r["collected_at"].replace("Z", "+00:00"))
        rec = envelope.make_record(
            {**r, "snapshot_sha256": snapshot_sha256},
            r["control_ids"], "control-validation",
            collector=f"validator.checks/{r['check_id']}",
            source={"system": "aws", "endpoint": "snapshot",
                    "run_id": os.environ.get("GITHUB_RUN_ID"),
                    "commit": os.environ.get("GITHUB_SHA")},
            owner="grc-engineering", collected_at=when)
        count += len(store.write_record(root, rec))
    return count


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--collect", action="store_true")
    src.add_argument("--snapshot")
    ap.add_argument("--requirements", default=str(HERE / "requirements" / "controls.yaml"))
    ap.add_argument("--tracker", help="JSON list of remediation items for SI-2")
    ap.add_argument("--out", required=True)
    ap.add_argument("--evidence-dir",
                    help="also write each result as a Project 1 evidence "
                         "record under this folder")
    args = ap.parse_args(argv)

    requirements = yaml.safe_load(pathlib.Path(args.requirements).read_text())
    if args.collect:
        import boto3  # imported here so tests and offline runs need no AWS
        from validator.collect_aws import snapshot
        session = boto3.Session()
        account = session.client("sts").get_caller_identity()["Account"]
        snap = snapshot(session, requirements["regions"], account_id=account)
    else:
        snap = json.loads(pathlib.Path(args.snapshot).read_text())
    if args.tracker:
        snap["remediation_items"] = json.loads(pathlib.Path(args.tracker).read_text())

    results = checks.evaluate(requirements, snap)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "snapshot.json").write_text(json.dumps(snap, indent=2))
    (out / "results.json").write_text(json.dumps(results, indent=2))
    (out / "report.md").write_text(render_markdown(results, requirements))
    digest = hashlib.sha256((out / "snapshot.json").read_bytes()).hexdigest()
    ar = oscal.assessment_results(results, requirements, snapshot_sha256=digest)
    (out / "assessment-results.json").write_text(json.dumps(ar, indent=2))
    if args.evidence_dir:
        n = write_evidence(results, args.evidence_dir, digest)
        log.info("wrote %d evidence record(s) to %s", n, args.evidence_dir)
    for r in results:
        log.info("%-12s %-7s %s", r["check_id"], r["result"], r["observed"])
    return 0 if all(r["result"] == "pass" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
