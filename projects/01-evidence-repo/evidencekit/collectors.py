"""Collectors return plain payloads. They never write files themselves.

Each collector takes an injected client so tests can supply fixtures or
moto-backed boto3 clients instead of live services.
"""


def iam_users(iam):
    """AC-2: IAM users, password last used, MFA, active keys."""
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            mfa = iam.list_mfa_devices(UserName=name)["MFADevices"]
            keys = iam.list_access_keys(UserName=name)
            users.append({
                "user_name": name,
                "created": user["CreateDate"].isoformat(),
                "password_last_used": (
                    user["PasswordLastUsed"].isoformat()
                    if user.get("PasswordLastUsed") else None),
                "mfa_devices": len(mfa),
                "active_access_keys": sum(
                    1 for k in keys["AccessKeyMetadata"]
                    if k["Status"] == "Active"),
            })
    return {"users": sorted(users, key=lambda u: u["user_name"])}


def s3_encryption(s3):
    """SC-28: default encryption setting for every bucket."""
    from botocore.exceptions import ClientError
    rows = []
    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        try:
            conf = s3.get_bucket_encryption(Bucket=name)
            rule = conf["ServerSideEncryptionConfiguration"]["Rules"][0]
            algo = rule["ApplyServerSideEncryptionByDefault"][
                "SSEAlgorithm"]
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            algo = None
        rows.append({"bucket": name, "sse_algorithm": algo})
    return {"buckets": sorted(rows, key=lambda r: r["bucket"])}


def repo_rulesets(gh, owner, repo, branch="main"):
    """CM-3: the effective rules on the default branch, as GitHub sees them.

    gh is any object with a get_json(path) method, such as the ch09
    GitHubClient or a test double.
    """
    path = f"/repos/{owner}/{repo}/rules/branches/{branch}"
    rules = gh.get_json(path)
    return {"repository": f"{owner}/{repo}", "branch": branch,
            "rules": sorted(rules, key=lambda r: r["type"])}


def org_members(gh, org):
    """AC-2: organization members and their role, for access review.

    Admins come from the role=admin filter, so one extra call avoids
    a per-member membership lookup.
    """
    admins = {m["login"] for m in
              gh.get_json(f"/orgs/{org}/members?role=admin")}
    members = gh.get_json(f"/orgs/{org}/members?role=all")
    rows = [{"login": m["login"],
             "role": "admin" if m["login"] in admins else "member"}
            for m in members]
    return {"organization": org,
            "members": sorted(rows, key=lambda r: r["login"])}
