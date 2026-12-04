"""Normalize vulnerability scan results into one finding format.

Reads Trivy JSON output (`trivy ... --format json`). Each finding becomes a
flat dict that later scripts can sort, filter and export.

Usage:
    python -m grctools.parse_scan report.json [--csv findings.csv]
"""
import argparse
import csv
import json
import logging
import sys

log = logging.getLogger(__name__)
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
FIELDS = ["finding_id", "target", "package", "installed", "fixed",
          "severity", "title"]


def parse_trivy(report):
    """Return a sorted list of normalized findings from a Trivy report dict."""
    if not isinstance(report, dict) or "Results" not in report:
        raise ValueError("not a Trivy JSON report: missing 'Results'")
    findings = []
    for result in report.get("Results") or []:
        target = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            severity = str(vuln.get("Severity", "UNKNOWN")).upper()
            if severity not in SEVERITY_ORDER:
                log.warning("unexpected severity %r; using UNKNOWN", severity)
                severity = "UNKNOWN"
            findings.append({
                "finding_id": vuln.get("VulnerabilityID", "unknown"),
                "target": target,
                "package": vuln.get("PkgName", ""),
                "installed": vuln.get("InstalledVersion", ""),
                "fixed": vuln.get("FixedVersion", ""),
                "severity": severity,
                "title": (vuln.get("Title") or "").strip(),
            })
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 f["finding_id"], f["package"]))
    return findings


def summarize(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def write_csv(findings, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(findings)


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("report")
    ap.add_argument("--csv", help="also write findings to this CSV file")
    args = ap.parse_args(argv)
    try:
        with open(args.report, encoding="utf-8") as fh:
            findings = parse_trivy(json.load(fh))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        log.error("cannot read %s: %s", args.report, exc)
        return 1
    if args.csv:
        write_csv(findings, args.csv)
    for sev, n in summarize(findings).items():
        print(f"{sev:<9}{n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
