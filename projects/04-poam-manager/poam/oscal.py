"""Write the POA&M as an OSCAL 1.2.3 plan-of-action-and-milestones."""
import datetime as dt

from .build import uid

RISK_STATUS = {"Open": "open", "Risk Accepted": "deviation-approved",
               "Closed": "closed"}


def stamp(date_str):
    return f"{date_str}T00:00:00Z"


def poam_document(rows, system_id, as_of, version):
    observations, risks, items = [], [], []
    for r in rows:
        pid = r["POAM ID"]
        ob = {
            "uuid": uid(pid, "observation"),
            "title": r["Weakness Source Identifier"],
            "description": r["Weakness Description"],
            "methods": ["TEST"],
            "collected": stamp(r["Original Detection Date"]),
            "props": [{"name": "asset-id",
                       "value": r["Asset Identifier"][:200]}],
        }
        risk = {
            "uuid": uid(pid, "risk"),
            "title": r["Weakness Name"],
            "description": r["Weakness Description"],
            "statement": (f"Detected by {r['Weakness Detector Source']}; "
                          f"original rating {r['Original Risk Rating']}."),
            "status": RISK_STATUS[r["Status"]],
            "props": [{"name": "poam-id", "value": pid}],
            "related-observations": [{"observation-uuid": ob["uuid"]}],
        }
        if r["Scheduled Completion Date"]:
            risk["deadline"] = stamp(r["Scheduled Completion Date"])
        milestones = [m for m in r["Planned Milestones"].split("; ") if m]
        if milestones:
            risk["remediations"] = [{
                "uuid": uid(pid, "remediation"),
                "lifecycle": "planned",
                "title": "Remediation plan",
                "description": r["Overall Remediation Plan"] or
                "See milestones.",
                "tasks": [{
                    "uuid": uid(pid, "milestone", str(n)),
                    "type": "milestone",
                    "title": m.split(": ", 1)[1],
                    "timing": {"on-date": {
                        "date": stamp(m.split(": ", 1)[0])}},
                } for n, m in enumerate(milestones)],
            }]
        observations.append(ob)
        risks.append(risk)
        items.append({
            "uuid": uid(pid, "item"),
            "title": f"{pid}: {r['Weakness Name']}",
            "description": r["Weakness Description"],
            "props": [{"name": "POAM-ID", "value": pid,
                       "ns": "https://fedramp.gov/ns/oscal"}],
            "related-observations": [{"observation-uuid": ob["uuid"]}],
            "related-risks": [{"risk-uuid": risk["uuid"]}],
        })
    now = dt.datetime.combine(as_of, dt.time(), dt.timezone.utc)
    return {"plan-of-action-and-milestones": {
        "uuid": uid(system_id, "poam", version),
        "metadata": {
            "title": f"Plan of Action and Milestones: {system_id}",
            "last-modified": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "version": version,
            "oscal-version": "1.2.3",
        },
        "system-id": {"identifier-type": "https://northgate.example/ids",
                      "id": system_id},
        "observations": observations,
        "risks": risks,
        "poam-items": items,
    }}
