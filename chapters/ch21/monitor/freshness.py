"""Is every evidence collector still running and succeeding?

For each collector, checks the workflow's state and its most recent
runs on the default branch. Statuses:

  ok        last successful run is within max_age_hours
  stale     last success is older than allowed
  failing   newer runs exist but the latest ones failed
  disabled  the workflow is disabled (by a person or for inactivity)
  missing   the workflow file does not exist or never succeeded
"""
import datetime as dt

from grctools.api_client import APIError


def parse(ts):
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


def check_one(gh, c, now):
    base = f"/repos/{c['repo']}/actions/workflows/{c['workflow']}"
    row = {"name": c["name"], "workflow": c["workflow"],
           "controls": c["controls"], "last_success": None,
           "age_hours": None}
    try:
        wf, _ = gh.get(base)
    except APIError as exc:
        if exc.status == 404:
            return {**row, "status": "missing",
                    "detail": "workflow not found"}
        raise
    if wf["state"] != "active":
        return {**row, "status": "disabled", "detail": wf["state"]}
    runs, _ = gh.get(f"{base}/runs?branch=main&per_page=20")
    runs = runs["workflow_runs"]
    done = [r for r in runs if r["status"] == "completed"]
    ok = [r for r in done if r["conclusion"] == "success"]
    if not ok:
        return {**row, "status": "missing",
                "detail": "no successful run in the last 20"}
    last = max(parse(r["created_at"]) for r in ok)
    age = (now - last).total_seconds() / 3600
    row.update(last_success=last.isoformat(), age_hours=round(age, 1))
    newer_failed = [r for r in done if parse(r["created_at"]) > last]
    if age <= c["max_age_hours"]:
        status, detail = "ok", ""
        if newer_failed:
            detail = f"{len(newer_failed)} failed run(s) since"
    elif newer_failed:
        status = "failing"
        detail = f"{len(newer_failed)} failed since last success"
    else:
        status, detail = "stale", "no recent runs"
    return {**row, "status": status, "detail": detail}


def check_all(gh, collectors, now):
    return [check_one(gh, c, now) for c in collectors]
