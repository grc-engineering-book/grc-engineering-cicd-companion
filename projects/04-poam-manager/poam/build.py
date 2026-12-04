"""Build and maintain a POA&M from remediation items and assessment
findings.

Inputs
  items.json         Chapter 20 remediation items
  assessment.json    OSCAL assessment results (Project 2), optional
  state.yaml         people-maintained fields and the ID registry
  rules.yaml         which items belong on the POA&M

Outputs
  poam.csv           one row per POA&M item, open and closed
  poam.oscal.json    OSCAL 1.2.3 plan of action and milestones
  state.yaml         updated ID registry and milestone history
"""
import datetime as dt
import uuid

NS = uuid.UUID("2f8e9b1c-4a6d-4e0b-9c3a-7d5e1f2a3b4c")
OPEN = {"open", "pending-verification", "risk-accepted"}


def uid(*parts):
    return str(uuid.uuid5(NS, "|".join(parts)))


# ---------------------------------------------------------------- select

def is_late(item, as_of):
    return bool(item.get("due")) and \
        dt.date.fromisoformat(item["due"]) < as_of


def select_items(items, rules, as_of):
    """Apply the inclusion rules. Returns (selected, reasons by id)."""
    chosen, why = [], {}
    for it in items:
        reasons = []
        if rules.get("include_overdue") and it["status"] in OPEN \
                and is_late(it, as_of):
            reasons.append("not remediated within timeframe")
        if rules.get("include_risk_accepted") and \
                it["status"] == "risk-accepted":
            reasons.append("risk accepted")
        if it.get("source") == "assessment" and \
                rules.get("include_assessment_findings"):
            reasons.append("assessment finding")
        sev = it["severity"].lower()
        if it["status"] in OPEN and sev in rules.get(
                "include_severities", []):
            reasons.append(f"{sev} severity")
        if reasons:
            chosen.append(it)
            why[it["item_id"]] = reasons
    return chosen, why


def control_label(target_id):
    """'ac-2.3_obj' -> 'AC-2(3)'"""
    base = target_id.replace("_obj", "").upper()
    if "." in base:
        family, enh = base.split(".", 1)
        return f"{family}({enh})"
    return base


def from_assessment(ar, due_days=None):
    """Turn not-satisfied OSCAL findings into item-like records.

    Findings from the same observation (one check, several controls)
    become one record listing every control. due_days, if given, sets
    a scheduled completion date counted from the observation date."""
    out = {}
    doc = ar["assessment-results"]
    for result in doc["results"]:
        obs = {o["uuid"]: o for o in result.get("observations", [])}
        for f in result.get("findings", []):
            if f["target"]["status"]["state"] != "not-satisfied":
                continue
            ob_uuid = f["related-observations"][0]["observation-uuid"]
            control = control_label(f["target"]["target-id"])
            if ob_uuid in out:
                out[ob_uuid]["controls"].append(control)
                continue
            ob = obs.get(ob_uuid, {})
            detected = ob.get("collected", result["start"])[:10]
            due = None
            if due_days:
                due = (dt.date.fromisoformat(detected)
                       + dt.timedelta(days=due_days)).isoformat()
            check = f["title"].split()[0]
            out[ob_uuid] = {
                "item_id": f"ASMT-{check}",
                "source": "assessment",
                "finding_id": check,
                "target": (ob.get("subjects") or [{}])[0].get(
                    "title", "unknown"),
                "severity": "MODERATE",
                "title": ob.get("title", f["title"]),
                "description": f"{f.get('description', '')}. "
                               f"{ob.get('description', '')}".strip(". "),
                "detected": detected,
                "status": "open",
                "due": due,
                "controls": [control],
            }
    return list(out.values())


# ------------------------------------------------------------ registry

def assign_ids(selected, state):
    """POA&M IDs are assigned once and never reused."""
    registry = state.setdefault("registry", {})
    next_n = state.setdefault("next_id", 1)
    for it in selected:
        if it["item_id"] not in registry:
            registry[it["item_id"]] = f"POAM-{next_n:04d}"
            next_n += 1
    state["next_id"] = next_n
    return registry


def track_due_changes(selected, state, as_of):
    """Record every change to a scheduled completion date."""
    history = state.setdefault("due_history", {})
    for it in selected:
        h = history.setdefault(it["item_id"], [])
        if it.get("due") and (not h or h[-1]["due"] != it["due"]):
            h.append({"due": it["due"], "recorded": as_of.isoformat()})
    return history


# --------------------------------------------------------------- rows

CSV_FIELDS = [
    "POAM ID", "Controls", "Weakness Name", "Weakness Description",
    "Weakness Detector Source", "Weakness Source Identifier",
    "Asset Identifier", "Point of Contact", "Resources Required",
    "Overall Remediation Plan", "Original Detection Date",
    "Scheduled Completion Date", "Planned Milestones",
    "Milestone Changes", "Status", "Status Date", "Original Risk Rating",
    "Deviation Rationale", "Inclusion Reason", "Comments",
]


def status_of(it, closed):
    if closed:
        return "Closed"
    if it["status"] == "risk-accepted":
        return "Risk Accepted"
    return "Open"


def rows(selected, why, state, previous, as_of):
    registry = state["registry"]
    history = state["due_history"]
    people = state.get("items", {})
    current = {it["item_id"] for it in selected}
    out = []
    for it in selected:
        p = people.get(it["item_id"], {})
        changes = history.get(it["item_id"], [])[:-1]
        out.append({
            "POAM ID": registry[it["item_id"]],
            "Controls": ", ".join(it.get("controls") or p.get(
                "controls", ["RA-5", "SI-2"])),
            "Weakness Name": it["title"][:120],
            "Weakness Description": it.get("description") or it["title"],
            "Weakness Detector Source": it["source"],
            "Weakness Source Identifier": it["finding_id"],
            "Asset Identifier": it["target"],
            "Point of Contact": p.get("poc", "UNASSIGNED"),
            "Resources Required": p.get("resources", ""),
            "Overall Remediation Plan": p.get("plan", ""),
            "Original Detection Date": it["detected"],
            "Scheduled Completion Date": it.get("due") or "",
            "Planned Milestones": "; ".join(
                f"{m['date']}: {m['description']}"
                for m in p.get("milestones", [])),
            "Milestone Changes": "; ".join(
                f"{c['due']} (set {c['recorded']})" for c in changes),
            "Status": status_of(it, False),
            "Status Date": as_of.isoformat(),
            "Original Risk Rating": it["severity"].title(),
            "Deviation Rationale": it.get("exception_id") or "",
            "Inclusion Reason": "; ".join(why.get(it["item_id"], [])),
            "Comments": p.get("comments", ""),
        })
    # Items on the previous POA&M that no longer qualify stay, closed.
    for row in previous:
        if row["Status"] == "Closed":
            out.append(row)
            continue
        item_id = next((k for k, v in registry.items()
                        if v == row["POAM ID"]), None)
        if item_id not in current:
            out.append({**row, "Status": "Closed",
                        "Status Date": as_of.isoformat()})
    return sorted(out, key=lambda r: r["POAM ID"])
