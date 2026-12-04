#!/usr/bin/env python3
"""Build an OSCAL 1.2 mapping collection from crosswalk.yaml.

Usage:
    python build_mapping.py crosswalk.yaml nist-800-53r5 iso27001-2022 > mapping.json

The source is the organization's automated check catalog; the target is one
framework. Each map entry records the relationship, a coverage estimate and
the reasoning, so nobody mistakes a mapping for full equivalence.
"""
import datetime as dt
import json
import sys
import uuid

import yaml

NS = uuid.UUID("6f1d3c3e-6b39-4a0e-9a1e-6a2f0d8c9b10")


def uid(*parts):
    return str(uuid.uuid5(NS, "/".join(parts)))


def build(xwalk, framework, now):
    maps = []
    for chk in xwalk["checks"]:
        for m in chk["maps"]:
            if m["framework"] != framework:
                continue
            maps.append({
                "uuid": uid("map", chk["check"], framework, m["id"]),
                "relationship": m["relationship"],
                "sources": [{"type": "control", "id-ref": chk["check"]}],
                "targets": [{"type": "control", "id-ref": m["id"]}],
                "coverage": {"generation-method": "arbitrary",
                             "target-coverage": m["coverage"]},
                "remarks": m["note"],
            })
    return {"mapping-collection": {
        "uuid": uid("collection", framework),
        "metadata": {"title": f"Northgate automated checks to {xwalk['frameworks'][framework]}",
                     "last-modified": now, "version": "0.1", "oscal-version": "1.2.3"},
        "provenance": {"method": "human", "matching-rationale": "semantic",
                       "status": "draft",
                       "mapping-description": "Analyst judgment of how much of each target "
                                              "requirement an automated check verifies."},
        "mappings": [{
            "uuid": uid("mapping", framework),
            "source-resource": {"type": "catalog", "href": "#northgate-check-catalog"},
            "target-resource": {"type": "catalog", "href": f"#{framework}"},
            "maps": maps,
        }],
    }}


if __name__ == "__main__":
    xw = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(json.dumps(build(xw, sys.argv[3], stamp), indent=2))
