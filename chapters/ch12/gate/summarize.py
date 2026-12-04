#!/usr/bin/env python3
"""Print a Markdown summary of gate-result.json for the job summary page."""
import json
import sys


def summarize(result):
    lines = ["### Deployment gate", f"Result: **{result['gate'].upper()}**", ""]
    for c in result["checks"]:
        if "count" in c:
            lines.append(f"- {c['category']}: {c['result']} "
                         f"({c['count']} found, max {c['max']})")
        else:
            lines.append(f"- {c['category']}: {c['result']} ({c['reason']})")
    if result["missing_results"]:
        lines.append(f"- missing results: {', '.join(result['missing_results'])}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        sys.stdout.write(summarize(json.load(fh)))
