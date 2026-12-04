"""Turn AWS Config, Azure Policy and Google Cloud Security Command
Center output into the result records used since Chapter 16.

Results: pass, fail or unknown. Not-applicable evaluations are dropped.
Exempt resources are reported as fail with exempted=True, so every
exemption must be matched to an exception record.
"""

AWS = {"COMPLIANT": "pass", "NON_COMPLIANT": "fail",
       "INSUFFICIENT_DATA": "unknown"}
AZURE = {"Compliant": "pass", "NonCompliant": "fail",
         "Unknown": "unknown", "Exempt": "fail"}


def record(check_id, controls, target, result, when, collector,
           observed, exempted=False):
    return {"check_id": check_id, "control_ids": controls,
            "target": target, "expected": "compliant",
            "observed": observed, "result": result,
            "exempted": exempted, "collected_at": when,
            "collector": collector}


def aws_config(doc, mapping):
    """Input: aws configservice get-compliance-details-by-config-rule"""
    out = []
    for ev in doc.get("EvaluationResults", []):
        q = ev["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
        state = ev["ComplianceType"]
        if state == "NOT_APPLICABLE":
            continue
        rule = q["ConfigRuleName"]
        out.append(record(
            f"aws-config:{rule}", mapping.get(rule, []),
            f"{q['ResourceType']}/{q['ResourceId']}",
            AWS.get(state, "unknown"), ev["ResultRecordedTime"],
            "aws-config", state))
    return out


def azure_policy(rows, mapping):
    """Input: az policy state list --output json"""
    out = []
    for row in rows:
        state = row["complianceState"]
        name = row["policyDefinitionName"]
        out.append(record(
            f"azure-policy:{name}", mapping.get(name, []),
            row["resourceId"], AZURE.get(state, "unknown"),
            row["timestamp"], "azure-policy", state,
            exempted=(state == "Exempt")))
    return out


def gcp_scc(rows, mapping):
    """Input: gcloud scc findings list --format=json

    Findings only exist for problems. An inactive finding means the
    problem was resolved for that resource, so it passes. A resource
    with no finding at all is not proven compliant here.
    """
    out = []
    for row in rows:
        f = row["finding"]
        cat = f["category"]
        state = f["state"]
        muted = f.get("mute") == "MUTED"
        result = "fail" if state == "ACTIVE" else "pass"
        out.append(record(
            f"gcp-scc:{cat}", mapping.get(cat, []), f["resourceName"],
            result, f["eventTime"], "gcp-scc", state,
            exempted=muted and state == "ACTIVE"))
    return out


def summarize(results):
    out = {}
    for r in results:
        for cid in r["control_ids"] or ["UNMAPPED"]:
            row = out.setdefault(cid, {"pass": 0, "fail": 0,
                                       "unknown": 0, "exempted": 0})
            row[r["result"]] += 1
            row["exempted"] += int(r["exempted"])
    return dict(sorted(out.items()))
