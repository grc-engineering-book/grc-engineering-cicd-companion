"""Normalize SARIF and AWS Security Hub findings to one shape.

Every finding gets the Chapter 9 fields plus `source` and a stable
`fingerprint`, so the same problem seen on two days is one item.
"""
import hashlib

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def fingerprint(source, finding_id, target, package=""):
    raw = "|".join([source, finding_id, target, package])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def finish(f, source):
    f["source"] = source
    f["fingerprint"] = fingerprint(source, f["finding_id"],
                                   f["target"], f["package"])
    return f


def sarif_severity(rule, result):
    """Map CodeQL-style security-severity scores, else SARIF level."""
    props = (rule or {}).get("properties", {})
    score = props.get("security-severity")
    if score is not None:
        score = float(score)
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW" if score > 0 else "UNKNOWN"
    level = result.get("level", "warning")
    return {"error": "HIGH", "warning": "MEDIUM",
            "note": "LOW"}.get(level, "UNKNOWN")


def parse_sarif(doc, source="codeql"):
    findings = []
    for run in doc.get("runs", []):
        rules = {r["id"]: r for r in
                 run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            loc = res["locations"][0]["physicalLocation"]
            uri = loc["artifactLocation"]["uri"]
            line = loc.get("region", {}).get("startLine", 0)
            rule = rules.get(res["ruleId"])
            findings.append(finish({
                "finding_id": res["ruleId"],
                "target": f"{uri}:{line}",
                "package": "",
                "installed": "",
                "fixed": "",
                "severity": sarif_severity(rule, res),
                "title": res["message"]["text"].strip(),
            }, source))
    return findings


def parse_security_hub(doc):
    """Accepts the response of securityhub get-findings."""
    findings = []
    for f in doc.get("Findings", []):
        if f.get("RecordState") != "ACTIVE":
            continue
        if f.get("Workflow", {}).get("Status") == "SUPPRESSED":
            continue
        label = f.get("Severity", {}).get("Label", "UNKNOWN")
        sev = "UNKNOWN" if label == "INFORMATIONAL" else label
        control = (f.get("Compliance", {}).get("SecurityControlId")
                   or f.get("GeneratorId", "unknown"))
        findings.append(finish({
            "finding_id": control,
            "target": f["Resources"][0]["Id"],
            "package": "",
            "installed": "",
            "fixed": "",
            "severity": sev if sev in SEVERITIES else "UNKNOWN",
            "title": f.get("Title", "").strip(),
        }, "securityhub"))
    return findings


def from_trivy(findings):
    """Add source and fingerprint to Chapter 9 parse_trivy output."""
    return [finish(dict(f), "trivy") for f in findings]
