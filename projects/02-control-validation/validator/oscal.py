"""Convert validation results into an OSCAL assessment-results document.

Targets OSCAL 1.2.3. Each check becomes an observation; each failing check
also becomes a finding against its controls. Validate the output with the
JSON schema from the OSCAL release (see tests/test_oscal.py).
"""
import datetime as dt
import uuid

OSCAL_VERSION = "1.2.3"
NS = uuid.UUID("6f1d3c3e-6b39-4a0e-9a1e-6a2f0d8c9b10")  # book namespace


def _uid(*parts):
    """Deterministic UUIDs so the same results produce the same document."""
    return str(uuid.uuid5(NS, "/".join(parts)))


def _control_id(cid):
    """'AC-2(3)' -> 'ac-2.3', the form used in the NIST OSCAL catalog."""
    base, _, enh = cid.partition("(")
    out = base.lower()
    return f"{out}.{enh.rstrip(')')}" if enh else out


def assessment_results(results, requirements, snapshot_sha256,
                       plan_href="#assessment-plan-placeholder", now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    collected = results[0]["collected_at"] if results else stamp
    observations, findings, controls = [], [], set()
    for r in results:
        obs_id = _uid("obs", r["check_id"], r["collected_at"])
        controls.update(_control_id(c) for c in r["control_ids"])
        observations.append({
            "uuid": obs_id,
            "title": f"{r['check_id']}: {r['title']}",
            "description": f"Automated check result: {r['result']}. "
                           f"{r['observed']}. Not proven by this check: "
                           f"{r['not_proven']}",
            "methods": ["TEST"],
            "types": ["finding"] if r["result"] == "fail" else ["control-objective"],
            "props": [{"name": "result", "ns": "https://example.com/ns/grc-book",
                       "value": r["result"]}],
            "subjects": [{"subject-uuid": _uid("subject", r["target"]),
                          "type": "component", "title": r["target"]}],
            "collected": r["collected_at"],
            "relevant-evidence": [{
                "href": "snapshot.json",
                "description": f"Configuration snapshot, SHA-256 {snapshot_sha256}"}],
        })
        if r["result"] == "fail":
            for c in r["control_ids"]:
                findings.append({
                    "uuid": _uid("finding", r["check_id"], c, r["collected_at"]),
                    "title": f"{r['check_id']} failed for {c}",
                    "description": "; ".join(r["findings"]) or r["observed"],
                    "target": {
                        "type": "objective-id",
                        "target-id": f"{_control_id(c)}_obj",
                        "status": {"state": "not-satisfied"},
                    },
                    "related-observations": [{"observation-uuid": obs_id}],
                })
    result = {
        "uuid": _uid("result", collected),
        "title": "Automated control validation",
        "description": f"Automated checks for {requirements['system']}.",
        "start": collected,
        "end": stamp,
        "reviewed-controls": {
            "control-selections": [{
                "include-controls": [{"control-id": c} for c in sorted(controls)]
            }]
        },
        "observations": observations,
    }
    if findings:
        result["findings"] = findings
    return {
        "assessment-results": {
            "uuid": _uid("ar", collected),
            "metadata": {
                "title": f"Automated Assessment Results: {requirements['system']}",
                "last-modified": stamp,
                "version": "1.0",
                "oscal-version": OSCAL_VERSION,
            },
            "import-ap": {"href": plan_href},
            "results": [result],
        }
    }
