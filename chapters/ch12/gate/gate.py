#!/usr/bin/env python3
"""Evaluate security tool results against deployment gate thresholds.

Usage:
    python gate.py --thresholds thresholds.yaml --results DIR \
        [--as-of YYYY-MM-DD] > gate-result.json

DIR may contain any of these files (a missing file is a gate failure,
because an absent result is not a passing result):
    junit.xml        pytest JUnit report
    bandit.json      bandit -f json
    pip-audit.json   pip-audit -f json
    gitleaks.json    gitleaks --report-format json
    codeql.sarif     CodeQL SARIF output (optional; see --skip)

Exit code 0 when the gate passes, 1 when it fails, 2 on usage errors.
"""
import argparse
import datetime as dt
import json
import pathlib
import sys
import xml.etree.ElementTree as ET

import yaml


def count_tests_failed(path):
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    return sum(int(s.get("failures", 0)) + int(s.get("errors", 0))
               for s in suites)


def count_bandit(path):
    data = json.loads(path.read_text())
    sev = [r.get("issue_severity", "").upper() for r in data.get("results", [])]
    return {"sast_high": sev.count("HIGH"), "sast_medium": sev.count("MEDIUM")}


def dependency_vulns(path, accepted):
    data = json.loads(path.read_text())
    found = []
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            ids = {v.get("id"), *v.get("aliases", [])}
            if v.get("fix_versions") and not ids & accepted:
                found.append(f"{dep['name']}=={dep['version']} {v.get('id')}")
    return found


def count_secrets(path):
    data = json.loads(path.read_text() or "[]")
    return len(data)


def count_codeql_errors(path):
    data = json.loads(path.read_text())
    return sum(1 for run in data.get("runs", [])
               for r in run.get("results", []) if r.get("level") == "error")


def active_exceptions(config, as_of):
    accepted = set()
    for exc in config.get("exceptions", []) or []:
        expires = exc["expires"]
        if isinstance(expires, str):
            expires = dt.date.fromisoformat(expires)
        if expires >= as_of:
            accepted.add(exc["id"])
    return accepted


def evaluate(config, results_dir, as_of, skip=()):
    results_dir = pathlib.Path(results_dir)
    accepted = active_exceptions(config, as_of)
    counts, details, missing = {}, {}, []

    def need(name):
        p = results_dir / name
        if not p.exists():
            missing.append(name)
            return None
        return p

    if (p := need("junit.xml")):
        counts["tests_failed"] = count_tests_failed(p)
    if (p := need("bandit.json")):
        counts.update(count_bandit(p))
    if (p := need("pip-audit.json")):
        vulns = dependency_vulns(p, accepted)
        counts["dependency_vulns"] = len(vulns)
        details["dependency_vulns"] = vulns
    if (p := need("gitleaks.json")):
        counts["secrets"] = count_secrets(p)
    if "codeql" not in skip and (p := need("codeql.sarif")):
        counts["codeql_errors"] = count_codeql_errors(p)

    checks = []
    for name, rule in config["thresholds"].items():
        if name == "codeql_errors" and "codeql" in skip:
            continue
        if name not in counts:
            checks.append({"category": name, "result": "fail",
                           "reason": "no result file"})
            continue
        ok = counts[name] <= rule["max"]
        checks.append({"category": name, "count": counts[name],
                       "max": rule["max"], "result": "pass" if ok else "fail"})
    passed = not missing and all(c["result"] == "pass" for c in checks)
    return {
        "gate": "pass" if passed else "fail",
        "evaluated_at": dt.datetime.now(dt.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "as_of": as_of.isoformat(),
        "missing_results": missing,
        "accepted_exceptions": sorted(accepted),
        "checks": checks,
        "details": details,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Deployment gate")
    ap.add_argument("--thresholds", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--as-of", type=dt.date.fromisoformat,
                    default=dt.date.today())
    ap.add_argument("--skip", action="append", default=[],
                    choices=["codeql"], help="omit an optional tool")
    args = ap.parse_args(argv)
    with open(args.thresholds, encoding="utf-8") as fh:
        config = yaml.safe_load(fh)
    result = evaluate(config, args.results, args.as_of, set(args.skip))
    print(json.dumps(result, indent=2))
    return 0 if result["gate"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
