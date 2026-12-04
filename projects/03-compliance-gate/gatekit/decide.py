"""Gate decision with risk tiers, exception records and a decision log.

  python -m gatekit.decide --policy tiers.yaml --system .grc/system.yaml \
      --results DIR --exceptions DIR --out decision.json [--as-of DATE]

Exit codes: 0 allow, 1 block, 2 configuration error.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import sys

import jsonschema
import yaml

from . import findings as findinglib

HERE = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = json.loads((HERE / "schemas" / "exception.schema.json")
                    .read_text())


def sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def load_exceptions(directory, as_of):
    """Return (active, rejected). Invalid or expired records are
    rejected with a reason; they never count as approval."""
    active, rejected = {}, []
    if not directory:
        return active, rejected
    validator = jsonschema.Draft202012Validator(
        SCHEMA, format_checker=jsonschema.FormatChecker())
    for path in sorted(pathlib.Path(directory).glob("*.json")):
        rec = json.loads(path.read_text())
        errors = sorted(e.message for e in validator.iter_errors(rec))
        if errors:
            rejected.append({"file": path.name,
                             "reason": f"{len(errors)} schema error(s), "
                                       f"e.g. {errors[0]}"})
            continue
        if dt.date.fromisoformat(rec["expires"]) < as_of:
            rejected.append({"file": path.name,
                             "reason": f"expired {rec['expires']}"})
            continue
        active[rec["check_id"]] = rec
    return active, rejected


def decide(policy, system, results_dir, exceptions_dir, as_of):
    tier_name = policy["data_class_tiers"][system["data_class"]]
    tier = policy["tiers"][tier_name]
    found, missing, inputs = findinglib.collect(pathlib.Path(results_dir))
    active, rejected = load_exceptions(exceptions_dir, as_of)

    counted, waived, refused = [], [], []
    for f in found:
        exc = active.get(f["key"])
        if exc and f["category"] in tier["exceptions_allowed_for"]:
            waived.append({**f, "exception_id": exc["id"],
                           "expires": exc["expires"]})
            continue
        if exc:
            refused.append({"exception_id": exc["id"],
                            "reason": f"{f['category']} cannot be waived "
                                      f"in {tier_name}"})
        counted.append(f)

    reasons = []
    for name in missing:
        if name in tier["required_results"]:
            reasons.append(f"missing result file {name}")
    counts = {}
    for f in counted:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    for category, limit in tier["max"].items():
        n = counts.get(category, 0)
        if n > limit:
            reasons.append(f"{category}: {n} > {limit}")
    return {
        "decision": "block" if reasons else "allow",
        "reasons": reasons,
        "system": system["name"],
        "data_class": system["data_class"],
        "tier": tier_name,
        "as_of": as_of.isoformat(),
        "decided_at": dt.datetime.now(dt.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "commit": os.environ.get("GITHUB_SHA"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "policy_version": policy["version"],
        "inputs": {p.name: sha256(p) for p in inputs},
        "counts": dict(sorted(counts.items())),
        "findings": counted,
        "waived": waived,
        "rejected_exceptions": rejected,
        "refused_exceptions": refused,
    }


def summary(d):
    icon = "ALLOW" if d["decision"] == "allow" else "BLOCK"
    lines = [f"## Compliance gate: {icon}", "",
             f"System `{d['system']}` ({d['data_class']}, "
             f"{d['tier']}). Policy version {d['policy_version']}.", ""]
    for r in d["reasons"]:
        lines.append(f"- {r}")
    if d["findings"]:
        lines += ["", "Findings (key for exception requests):", ""]
        lines += [f"- `{f['key']}`" for f in d["findings"]]
        lines.append("")
    for w in d["waived"]:
        lines.append(f"- waived by {w['exception_id']} until "
                     f"{w['expires']}: {w['detail']}")
    for r in d["refused_exceptions"]:
        lines.append(f"- {r['exception_id']} not applied: {r['reason']}")
    for r in d["rejected_exceptions"]:
        lines.append(f"- exception file {r['file']} not applied: "
                     f"{r['reason']}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--system", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--exceptions")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary")
    ap.add_argument("--as-of", type=dt.date.fromisoformat,
                    default=dt.date.today())
    args = ap.parse_args(argv)
    try:
        policy = yaml.safe_load(pathlib.Path(args.policy).read_text())
        system = yaml.safe_load(pathlib.Path(args.system).read_text())
        d = decide(policy, system, args.results, args.exceptions,
                   args.as_of)
    except (KeyError, OSError, ValueError) as exc:
        print(f"gate configuration error: {exc!r}", file=sys.stderr)
        return 2
    pathlib.Path(args.out).write_text(json.dumps(d, indent=2) + "\n")
    text = summary(d)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text, end="")
    return 0 if d["decision"] == "allow" else 1


if __name__ == "__main__":
    sys.exit(main())
