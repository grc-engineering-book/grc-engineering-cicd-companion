#!/usr/bin/env python3
"""Compare collected repository settings against baseline.yaml.

Usage:
    python3 evaluate_repo.py baseline.yaml settings.json > results.json

Writes one result record per requirement and exits 1 if any requirement
fails or cannot be evaluated, so a workflow step fails visibly.
"""
import json
import sys

import yaml


def _rule(rules, rule_type):
    """Return the parameters of the first active rule of a type, or None."""
    for rule in rules or []:
        if rule.get("type") == rule_type:
            return rule.get("parameters") or {}
    return None


def _feature(settings, key):
    block = settings.get("security_and_analysis")
    if block is None:
        return None  # caller lacks permission to see it
    return (block.get(key) or {}).get("status")


def evaluate_requirement(req, s):
    """Return (result, observed) where result is pass, fail or unknown."""
    rules = s.get("branch_rules")
    pr = _rule(rules, "pull_request")
    kind = req["rule"]
    if rules is None and kind in {
            "pull_request_required", "min_approvals", "dismiss_stale_reviews",
            "code_owner_review", "block_force_push", "block_deletion",
            "required_status_checks"}:
        return "unknown", "branch rules not readable"
    if kind == "pull_request_required":
        return ("pass", "pull_request rule active") if pr is not None \
            else ("fail", "no pull_request rule on default branch")
    if kind == "min_approvals":
        count = (pr or {}).get("required_approving_review_count", 0)
        return ("pass" if count >= req["value"] else "fail",
                f"{count} approving review(s) required")
    if kind == "dismiss_stale_reviews":
        on = bool((pr or {}).get("dismiss_stale_reviews_on_push"))
        return ("pass" if on else "fail", f"dismiss_stale_reviews_on_push={on}")
    if kind == "code_owner_review":
        on = bool((pr or {}).get("require_code_owner_review"))
        return ("pass" if on else "fail", f"require_code_owner_review={on}")
    if kind == "block_force_push":
        on = _rule(rules, "non_fast_forward") is not None
        return ("pass" if on else "fail", f"non_fast_forward rule={on}")
    if kind == "block_deletion":
        on = _rule(rules, "deletion") is not None
        return ("pass" if on else "fail", f"deletion rule={on}")
    if kind == "required_status_checks":
        params = _rule(rules, "required_status_checks") or {}
        have = {c.get("context") for c in params.get("required_status_checks", [])}
        missing = sorted(set(req["value"]) - have)
        return ("pass" if not missing else "fail",
                f"required checks={sorted(have)}; missing={missing}")
    if kind in ("secret_scanning", "push_protection"):
        key = "secret_scanning" if kind == "secret_scanning" \
            else "secret_scanning_push_protection"
        status = _feature(s, key)
        if status is None:
            return "unknown", "security_and_analysis not visible to token"
        return ("pass" if status == "enabled" else "fail", f"{key}={status}")
    if kind == "dependabot_alerts":
        status = s.get("dependabot_alerts", "unknown")
        if status == "unknown":
            return "unknown", "vulnerability alerts status not readable"
        return ("pass" if status == "enabled" else "fail",
                f"dependabot_alerts={status}")
    raise ValueError(f"unknown rule type: {kind}")


def evaluate(baseline, settings):
    results = []
    for req in baseline["requirements"]:
        result, observed = evaluate_requirement(req, settings)
        results.append({
            "check_id": req["id"],
            "title": req["title"],
            "control_ids": req["controls"],
            "target": settings["repository"],
            "result": result,
            "observed": observed,
            "collected_at": settings["collected_at"],
            "collector": settings["collector"],
        })
    return results


def main(argv):
    if len(argv) != 3:
        print("usage: evaluate_repo.py baseline.yaml settings.json",
              file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        baseline = yaml.safe_load(fh)
    with open(argv[2], encoding="utf-8") as fh:
        settings = json.load(fh)
    results = evaluate(baseline, settings)
    print(json.dumps(results, indent=2))
    return 0 if all(r["result"] == "pass" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
