"""Mirror remediation items into GitHub Issues.

Each issue body carries a hidden marker with the item fingerprint, so
reruns update the same issue instead of opening duplicates. The plan
is computed first and can be printed without making any change.
"""
import re

MARKER = "<!-- grc-item: {} -->"
MARKER_RE = re.compile(r"<!-- grc-item: ([0-9a-f]{16}) -->")
LABELS = {"CRITICAL": "sev:critical", "HIGH": "sev:high",
          "MEDIUM": "sev:medium", "LOW": "sev:low",
          "UNKNOWN": "sev:unknown"}


def render(item):
    title = f"[{item['severity']}] {item['finding_id']} in {item['target']}"
    lines = [
        MARKER.format(item["fingerprint"]),
        f"**Item:** {item['item_id']}",
        f"**Source:** {item['source']}",
        f"**Finding:** {item['finding_id']}",
        f"**Target:** `{item['target']}`",
        f"**Detected:** {item['detected']}",
        f"**Due:** {item['due'] or 'not set'} ({item['due_basis']})",
        f"**Status:** {item['status']}",
        "",
        item["title"],
    ]
    if item.get("exception_id"):
        lines.append(f"\nRisk accepted under {item['exception_id']}.")
    labels = ["remediation", LABELS[item["severity"]]]
    if item["status"] == "risk-accepted":
        labels.append("risk-accepted")
    state = "closed" if item["status"] == "closed" else "open"
    return {"title": title[:240], "body": "\n".join(lines),
            "labels": sorted(labels), "state": state}


def plan(items, existing_issues):
    """Return a list of (action, issue_number, payload)."""
    by_fp = {}
    for issue in existing_issues:
        m = MARKER_RE.search(issue.get("body") or "")
        if m:
            by_fp[m.group(1)] = issue
    actions = []
    for item in items:
        want = render(item)
        have = by_fp.get(item["fingerprint"])
        if have is None:
            if want["state"] == "closed":
                continue
            actions.append(("create", None, want))
            continue
        current = {"title": have["title"], "body": have["body"],
                   "labels": sorted(l["name"] for l in have["labels"]),
                   "state": have["state"]}
        if current != want:
            actions.append(("update", have["number"], want))
    return actions


def apply(gh, owner, repo, actions):
    """gh needs post_json(path, data) and patch_json(path, data)."""
    base = f"/repos/{owner}/{repo}/issues"
    for action, number, payload in actions:
        if action == "create":
            data = {k: payload[k] for k in ("title", "body", "labels")}
            gh.post_json(base, data)
        else:
            gh.patch_json(f"{base}/{number}", payload)
