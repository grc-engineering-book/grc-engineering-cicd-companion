"""Find configuration changes between two snapshots and match them to
approved change records. Anything unmatched is drift."""
import datetime as dt
import fnmatch


def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}.{k}" if prefix else k))
    elif isinstance(obj, list) and all(not isinstance(i, (dict, list))
                                       for i in obj):
        out[prefix] = sorted(obj, key=str)
    elif isinstance(obj, list):
        for n, v in enumerate(obj):
            out.update(flatten(v, f"{prefix}[{n}]"))
    else:
        out[prefix] = obj
    return out


def diff(old, new):
    a, b = flatten(old), flatten(new)
    changes = []
    for path in sorted(set(a) | set(b)):
        if a.get(path, "<absent>") != b.get(path, "<absent>"):
            changes.append({"path": path,
                            "old": a.get(path, "<absent>"),
                            "new": b.get(path, "<absent>")})
    return changes


def classify(changes, change_records, when):
    """Attach an approved change ID where one covers the change."""
    day = when.date() if isinstance(when, dt.datetime) else when
    out = []
    for ch in changes:
        match = None
        for rec in change_records:
            start = dt.date.fromisoformat(rec["window_start"])
            end = dt.date.fromisoformat(rec["window_end"])
            if not start <= day <= end:
                continue
            if any(fnmatch.fnmatch(ch["path"], p) for p in rec["paths"]):
                match = rec["change_id"]
                break
        out.append({**ch, "change_id": match,
                    "drift": match is None})
    return out
