#!/usr/bin/env python3
"""Build an OSCAL component definition from the Chapter 6 repository baseline.

Usage:
    python build_component.py ../ch06/baseline.yaml > component-definition.json

Each control named in the baseline becomes an implemented requirement whose
description lists the automated checks that verify it.
"""
import datetime as dt
import json
import sys
import uuid
from collections import defaultdict

import yaml

NS = uuid.UUID("6f1d3c3e-6b39-4a0e-9a1e-6a2f0d8c9b10")
CATALOG = ("https://raw.githubusercontent.com/usnistgov/oscal-content/main/"
           "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json")


def uid(*parts):
    return str(uuid.uuid5(NS, "/".join(parts)))


def control_id(cid):
    base, _, enh = cid.partition("(")
    return f"{base.lower()}.{enh.rstrip(')')}" if enh else base.lower()


def build(baseline, now):
    by_control = defaultdict(list)
    for req in baseline["requirements"]:
        for c in req["controls"]:
            by_control[c].append(req)
    implemented = []
    for c in sorted(by_control, key=lambda x: (x.split("-")[0], int(x.split("-")[1].split("(")[0]))):
        reqs = by_control[c]
        lines = "; ".join(f"{r['id']} {r['title'].rstrip('.')}" for r in reqs)
        implemented.append({
            "uuid": uid("ir", c),
            "control-id": control_id(c),
            "description": ("Repository ruleset and security settings enforce: "
                            f"{lines}. Verified daily by the settings check."),
            "props": [{"name": "implementation-status", "value": "implemented"}],
        })
    return {"component-definition": {
        "uuid": uid("compdef", "github-repo-baseline"),
        "metadata": {"title": "GitHub Repository Security Baseline",
                     "last-modified": now, "version": "1.0", "oscal-version": "1.2.3"},
        "components": [{
            "uuid": uid("component", "github"),
            "type": "service",
            "title": "GitHub organization and repositories",
            "description": "Source control, review and CI/CD platform for Northgate systems.",
            "control-implementations": [{
                "uuid": uid("ci", "github-baseline"),
                "source": CATALOG,
                "description": "Controls supported by the repository security baseline.",
                "implemented-requirements": implemented,
            }],
        }],
    }}


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        baseline = yaml.safe_load(fh)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(json.dumps(build(baseline, stamp), indent=2))
