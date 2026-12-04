#!/usr/bin/env python3
"""Audit GitHub Actions workflow files for common security problems.

Usage:
    python audit_workflows.py .github/workflows/*.yml > findings.json

Checks (author's pattern, not a replacement for actionlint or zizmor):
  WF-01  third-party action not pinned to a full 40-character commit SHA
  WF-02  no top-level `permissions:` block (inherits repository default)
  WF-03  untrusted event data expanded directly inside a `run:` script
  WF-04  pull_request_target or workflow_run combined with a checkout of
         untrusted code
  WF-05  checkout without `persist-credentials: false`
Exit code 1 if any finding is reported.
"""
import json
import re
import sys

import yaml

SHA = re.compile(r"^[0-9a-f]{40}$")
UNTRUSTED = re.compile(
    r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|"
    r"review_comment|head_commit|commits|discussion|pages)\b[^}]*|"
    r"head_ref)\s*\}\}")
RISKY_TRIGGERS = {"pull_request_target", "workflow_run"}


def load(path):
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    # YAML 1.1 turns the key `on` into True; accept both spellings.
    if True in doc and "on" not in doc:
        doc["on"] = doc.pop(True)
    return doc


def triggers(doc):
    on = doc.get("on") or {}
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(on)
    return set(on)


def audit(path):
    doc = load(path)
    findings = []

    def add(rule, job, detail):
        findings.append({"file": str(path), "rule": rule, "job": job,
                         "detail": detail})

    if "permissions" not in doc:
        add("WF-02", None, "no top-level permissions block")
    risky = triggers(doc) & RISKY_TRIGGERS
    for job_id, job in (doc.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            uses = step.get("uses")
            if uses and not uses.startswith("./") and not uses.startswith("docker://"):
                ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
                if not SHA.match(ref):
                    add("WF-01", job_id, f"{uses} is not pinned to a commit SHA")
            if uses and uses.startswith("actions/checkout@"):
                w = step.get("with") or {}
                if w.get("persist-credentials") is not False:
                    add("WF-05", job_id, "checkout keeps the token in .git/config")
                if risky and "ref" in w:
                    add("WF-04", job_id, f"{sorted(risky)} checks out {w['ref']}")
            run = step.get("run") or ""
            for m in UNTRUSTED.finditer(run):
                add("WF-03", job_id, f"untrusted expression in run: {m.group(0)}")
    return findings


def main(paths):
    findings = [f for p in paths for f in audit(p)]
    print(json.dumps(findings, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
