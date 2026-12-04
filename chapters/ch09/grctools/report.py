"""Render an audit-ready Markdown report from check results and gaps.

Usage:
    python -m grctools.report RESULTS_JSON GAPS_JSON report.md
"""
import argparse
import datetime as dt
import json
import pathlib
import sys

from jinja2 import Environment, FileSystemLoader, StrictUndefined

TEMPLATES = pathlib.Path(__file__).resolve().parent.parent / "templates"


def build(results, gaps, generated_at):
    env = Environment(loader=FileSystemLoader(TEMPLATES),
                      undefined=StrictUndefined, autoescape=False,
                      trim_blocks=True, lstrip_blocks=True)
    counts = {"pass": 0, "fail": 0, "unknown": 0}
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    return env.get_template("report.md.j2").render(
        results=sorted(results, key=lambda r: (r["result"] == "pass",
                                               r["check_id"])),
        gaps=gaps, counts=counts, generated_at=generated_at)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Render a compliance report")
    ap.add_argument("results_json")
    ap.add_argument("gaps_json")
    ap.add_argument("output_md")
    args = ap.parse_args(argv)
    results = json.loads(pathlib.Path(args.results_json).read_text())
    gaps = json.loads(pathlib.Path(args.gaps_json).read_text())
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pathlib.Path(args.output_md).write_text(build(results, gaps, now))
    return 0


if __name__ == "__main__":
    sys.exit(main())
