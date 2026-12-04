"""Load pipeline outputs and compute dashboard figures.

Pure functions, no Streamlit imports, so everything shown on the
dashboard can be tested and recomputed from the same files.
"""
import csv
import datetime as dt
import json
import pathlib

OPEN = {"open", "pending-verification"}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def load(folder):
    folder = pathlib.Path(folder)
    with open(folder / "poam.csv", newline="", encoding="utf-8") as fh:
        poam = list(csv.DictReader(fh))
    return {
        "results": json.loads((folder / "results.json").read_text()),
        "items": json.loads((folder / "items.json").read_text()),
        "freshness": json.loads((folder / "freshness.json").read_text()),
        "gate": json.loads((folder / "gate-decision.json").read_text()),
        "poam": poam,
    }


def family(control_id):
    return control_id.split("-")[0]


def control_status(results):
    """One row per control family: pass, fail, unknown counts.

    A check mapped to two controls in the same family counts once for
    that family."""
    rows = {}
    for r in results:
        for fam in sorted({family(c) for c in r["control_ids"]}):
            row = rows.setdefault(fam, {"family": fam, "pass": 0,
                                        "fail": 0, "unknown": 0})
            row[r["result"]] += 1
    return [rows[k] for k in sorted(rows)]


def overdue(items, as_of):
    out = []
    for i in items:
        if i["status"] in OPEN and i.get("due") and \
                dt.date.fromisoformat(i["due"]) < as_of:
            days = (as_of - dt.date.fromisoformat(i["due"])).days
            out.append({**i, "days_overdue": days})
    return sorted(out, key=lambda i: -i["days_overdue"])


def overdue_by_severity(items, as_of):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for i in overdue(items, as_of):
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    return [{"severity": s, "overdue": counts[s]} for s in SEVERITY_ORDER]


def aging(items, as_of, buckets=(30, 60, 90)):
    """Open items by age since detection."""
    labels = [f"0-{buckets[0]}"] + [
        f"{a + 1}-{b}" for a, b in zip(buckets, buckets[1:])] + [
        f">{buckets[-1]}"]
    counts = dict.fromkeys(labels, 0)
    for i in items:
        if i["status"] not in OPEN:
            continue
        age = (as_of - dt.date.fromisoformat(i["detected"])).days
        for n, limit in enumerate(buckets):
            if age <= limit:
                counts[labels[n]] += 1
                break
        else:
            counts[labels[-1]] += 1
    return [{"age_days": k, "items": v} for k, v in counts.items()]


def headline(data, as_of):
    results = data["results"]
    poam_open = [r for r in data["poam"] if r["Status"] != "Closed"]
    return {
        "checks_passing": sum(r["result"] == "pass" for r in results),
        "checks_total": len(results),
        "checks_unknown": sum(r["result"] == "unknown" for r in results),
        "overdue_items": len(overdue(data["items"], as_of)),
        "poam_open": len(poam_open),
        "poam_unassigned": sum(r["Point of Contact"] == "UNASSIGNED"
                               for r in poam_open),
        "collectors_unhealthy": sum(
            c["status"] != "ok" for c in data["freshness"]["collectors"]),
        "gate": data["gate"]["decision"],
    }


def data_dates(data):
    """When each input was produced, so the page can show staleness."""
    return {
        "Control checks": data["results"][0]["collected_at"]
        if data["results"] else None,
        "Collector health": data["freshness"]["checked_at"],
        "POA&M": max((r["Status Date"] for r in data["poam"]),
                     default=None),
        "Latest gate decision": data["gate"].get("decided_at"),
    }
