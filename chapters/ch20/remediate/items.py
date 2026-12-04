"""Reconcile today's findings with the remediation item list.

Rules:
* A new fingerprint opens an item.
* A known open item seen again updates last_seen.
* An open item not seen today moves to pending-verification. It closes
  only after a later scan confirms it is gone, or a person verifies it.
* An item covered by an approved, unexpired exception is risk-accepted.
"""
import datetime as dt

from . import sla

OPEN = {"open", "pending-verification"}


def active_exceptions(exceptions, as_of):
    out = {}
    for exc in exceptions:
        if exc.get("status") != "approved":
            continue
        if dt.date.fromisoformat(exc["expires"]) < as_of:
            continue
        for fp in exc.get("fingerprints", []):
            out[fp] = exc["exception_id"]
    return out


def new_item(f, as_of, policy, kev):
    item = {
        "item_id": f"VULN-{f['fingerprint']}",
        "fingerprint": f["fingerprint"],
        "source": f["source"],
        "finding_id": f["finding_id"],
        "target": f["target"],
        "package": f["package"],
        "severity": f["severity"],
        "title": f["title"],
        "detected": as_of.isoformat(),
        "last_seen": as_of.isoformat(),
        "status": "open",
        "exception_id": None,
    }
    due, basis = sla.due_date(item, policy, kev)
    item["due"] = due.isoformat() if due else None
    item["due_basis"] = basis
    return item


def reconcile(findings, items, as_of, policy, kev=None,
              exceptions=(), verify_after_days=1):
    by_fp = {i["fingerprint"]: dict(i) for i in items}
    seen = set()
    accepted = active_exceptions(exceptions, as_of)
    for f in findings:
        fp = f["fingerprint"]
        seen.add(fp)
        item = by_fp.get(fp)
        if item is None or item["status"] == "closed":
            item = new_item(f, as_of, policy, kev)
            if fp in by_fp:  # reopened: keep the original history
                item["reopened_from"] = by_fp[fp]["item_id"]
                item["item_id"] += f"-R{as_of:%Y%m%d}"
            by_fp[fp] = item
        else:
            item["last_seen"] = as_of.isoformat()
            if item["status"] == "pending-verification":
                item["status"] = "open"
    for fp, item in by_fp.items():
        if fp in accepted:
            item["status"] = "risk-accepted"
            item["exception_id"] = accepted[fp]
            continue
        if item["status"] == "risk-accepted":
            # exception expired or was withdrawn
            item["status"] = "open"
            item["exception_id"] = None
        if fp in seen or item["status"] not in OPEN:
            continue
        last = dt.date.fromisoformat(item["last_seen"])
        if item["status"] == "open":
            item["status"] = "pending-verification"
        elif (as_of - last).days > verify_after_days:
            item["status"] = "closed"
            item["closed"] = as_of.isoformat()
    return sorted(by_fp.values(), key=lambda i: i["item_id"])


def overdue(items, as_of):
    return [i for i in items
            if i["status"] in OPEN and i["due"]
            and dt.date.fromisoformat(i["due"]) < as_of]


def apply_evaluation(item, evaluation, policy, kev=None):
    """Record a person's evaluation and recompute the due date.

    evaluation: {"evaluated": DATE, "pain": 0-5,
                 "likely_exploitable": bool, "internet_reachable": bool,
                 "evaluator": NAME}
    """
    item = {**item, **evaluation}
    due, basis = sla.due_date(item, policy, kev)
    item["due"] = due.isoformat() if due else None
    item["due_basis"] = basis
    return item
