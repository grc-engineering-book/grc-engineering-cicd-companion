"""Evaluate a configuration snapshot against controls.yaml.

Every check returns a result record. A check never returns "pass" when
it could not see the data it needs; it returns "unknown" instead.
"""
import datetime as dt

OPEN = {"open", "in-progress", "pending-verification"}
SEVERITY_ALIASES = {"medium": "moderate"}


def _t(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def _days(now, then):
    return (now - then).days


def ac2_inactive_console(snap, p, now):
    bad = []
    for u in snap["iam_users"]:
        if not u["console_access"]:
            continue
        last = _t(u["password_last_used"]) or _t(u["created"])
        if _days(now, last) > p["max_inactive_days"]:
            bad.append(f"{u['user_name']} (last sign-in "
                       f"{u['password_last_used'] or 'never'})")
    return bad


def ac2_key_age(snap, p, now):
    bad = []
    for u in snap["iam_users"]:
        for k in u["access_keys"]:
            age = _days(now, _t(k["created"]))
            if k["status"] == "Active" and age > p["max_key_age_days"]:
                bad.append(f"{u['user_name']} key ...{k['id_suffix']} ({age} days)")
    return bad


def ia2_console_mfa(snap, p, now):
    return [u["user_name"] for u in snap["iam_users"]
            if u["console_access"] and u["mfa_devices"] == 0]


def au2_cloudtrail(snap, p, now):
    ok = any(t["multi_region"] and t["logging"]
             for r in snap["regions"].values() for t in r["cloudtrail"])
    return [] if ok else ["no multi-region trail is logging"]


def cm6_open_admin_ports(snap, p, now):
    bad = []
    for region, r in snap["regions"].items():
        for g in r["security_groups"]:
            for rule in g["inbound"]:
                open_world = {"0.0.0.0/0", "::/0"} & set(rule["cidrs"])
                if not open_world:
                    continue
                if rule["protocol"] == "-1":
                    hit = p["ports"]
                else:
                    lo, hi = rule["from_port"], rule["to_port"]
                    hit = [port for port in p["ports"] if lo <= port <= hi]
                if hit:
                    bad.append(f"{region} {g['group_id']} ports {hit} open to "
                               f"{sorted(open_world)}")
    return bad


def sc28_s3(snap, p, now):
    return [f"{b['name']} ({b['sse_algorithm'] or 'none'})"
            for b in snap["s3_buckets"]
            if b["sse_algorithm"] != p["required_algorithm"]]


def sc28_ebs(snap, p, now):
    return [region for region, r in snap["regions"].items()
            if not r["ebs_encryption_by_default"]]


def si2_overdue(snap, p, now):
    """Items from the Chapter 20 tracker carry their own due date, which
    is authoritative. Older trackers without one fall back to the SLA
    table in the parameters."""
    items = snap.get("remediation_items")
    if items is None:
        return None  # tracker not collected
    bad = []
    for it in items:
        if it["status"].lower() not in OPEN:
            continue
        if "due" in it:
            if not it["due"]:
                continue  # awaiting evaluation; reported by Chapter 20
            due = dt.date.fromisoformat(it["due"])
        else:
            sev = it["severity"].lower()
            sev = SEVERITY_ALIASES.get(sev, sev)
            due = dt.date.fromisoformat(it["detected"]) + dt.timedelta(
                days=p["sla_days"][sev])
        if now.date() > due:
            bad.append(f"{it['item_id']} ({it['severity']}, due {due})")
    return bad


CHECKS = {
    "AWS-AC2-01": ac2_inactive_console,
    "AWS-AC2-02": ac2_key_age,
    "AWS-IA2-01": ia2_console_mfa,
    "AWS-AU2-01": au2_cloudtrail,
    "AWS-CM6-01": cm6_open_admin_ports,
    "AWS-SC28-01": sc28_s3,
    "AWS-SC28-02": sc28_ebs,
    "TRK-SI2-01": si2_overdue,
}


def evaluate(requirements, snap, now=None):
    now = now or _t(snap["collected_at"])
    results = []
    for check in requirements["checks"]:
        fn = CHECKS[check["id"]]
        try:
            findings = fn(snap, check.get("params", {}), now)
        except KeyError as exc:
            findings, note = None, f"snapshot missing field {exc}"
        else:
            note = None
        if findings is None:
            result, observed = "unknown", note or "data not collected"
        elif findings:
            result, observed = "fail", f"{len(findings)} finding(s)"
        else:
            result, observed = "pass", "no findings"
        results.append({
            "check_id": check["id"],
            "title": check["title"],
            "control_ids": check["controls"],
            "target": snap.get("account_id") or "unknown-account",
            "result": result,
            "observed": observed,
            "findings": findings or [],
            "not_proven": check["not_proven"],
            "collected_at": snap["collected_at"],
            "collector": snap["collector"],
        })
    return results
