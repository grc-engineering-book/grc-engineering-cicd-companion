"""Due dates from a policy file, not from code.

Two models are supported:

* severity: days per severity, counted from detection.
* fedramp_vdr: days by potential agency impact (PAIN), likely
  exploitability and internet reachability, counted from evaluation.

Known exploited vulnerabilities (KEV) take the earlier of the computed
date and the KEV catalog due date.
"""
import datetime as dt

import yaml


def load_policy(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def vdr_column(item):
    if not item.get("likely_exploitable"):
        return "nlev"
    if item.get("internet_reachable"):
        return "lev_irv"
    return "lev_nirv"


def due_date(item, policy, kev=None):
    """Return (due date or None, basis string)."""
    model = policy["model"]
    if model == "severity":
        start = dt.date.fromisoformat(item["detected"])
        days = policy["severity_days"].get(item["severity"].lower())
        if days is None:
            return None, "no timeframe for severity"
        due, basis = start + dt.timedelta(days=days), \
            f"severity {item['severity'].lower()}: {days} days"
    elif model == "fedramp_vdr":
        if not item.get("evaluated"):
            return None, "awaiting evaluation"
        start = dt.date.fromisoformat(item["evaluated"])
        table = policy["classes"][policy["class"]]
        row = table.get(f"pain-{item.get('pain', 0)}")
        if row is None:
            return None, "routine operations (no fixed timeframe)"
        col = vdr_column(item)
        hours = row[col]
        due = start + dt.timedelta(hours=hours)
        basis = (f"class {policy['class']} PAIN-{item['pain']} "
                 f"{col}: {hours} hours")
    else:
        raise ValueError(f"unknown model {model!r}")
    kev_due = (kev or {}).get(item["finding_id"])
    if kev_due and kev_due < due:
        return kev_due, f"KEV catalog due date ({basis})"
    return due, basis


def load_kev(doc):
    """Map CVE ID to due date from the CISA KEV catalog JSON feed."""
    return {v["cveID"]: dt.date.fromisoformat(v["dueDate"])
            for v in doc.get("vulnerabilities", [])}
