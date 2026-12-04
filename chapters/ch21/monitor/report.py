"""Monthly continuous monitoring summary in Markdown."""
import collections


def render(period, freshness, drift_events, items, checks):
    lines = [f"# Continuous Monitoring Summary: {period}", ""]
    total = len(checks)
    passed = sum(1 for c in checks if c["result"] == "pass")
    unknown = sum(1 for c in checks if c["result"] == "unknown")
    lines += ["## Automated checks", "",
              f"- Checks run: {total}",
              f"- Passed: {passed}",
              f"- Failed: {total - passed - unknown}",
              f"- Unknown: {unknown}", ""]
    bad = [f for f in freshness if f["status"] != "ok"]
    lines += ["## Collector health", ""]
    if not bad:
        lines.append("All collectors ran on schedule.")
    for f in bad:
        lines.append(f"- {f['name']} ({', '.join(f['controls'])}): "
                     f"{f['status']}. {f['detail']}".rstrip())
    lines += ["", "## Configuration drift", ""]
    unapproved = [d for d in drift_events if d["drift"]]
    lines.append(f"- Changes detected: {len(drift_events)}")
    lines.append(f"- Matched to approved changes: "
                 f"{len(drift_events) - len(unapproved)}")
    lines.append(f"- Unapproved: {len(unapproved)}")
    for d in unapproved:
        lines.append(f"  - `{d['path']}`: {d['old']} -> {d['new']}")
    status = collections.Counter(i["status"] for i in items)
    lines += ["", "## Remediation items", ""]
    for key in ("open", "pending-verification", "risk-accepted",
                "closed"):
        lines.append(f"- {key}: {status.get(key, 0)}")
    lines.append("")
    return "\n".join(lines)
