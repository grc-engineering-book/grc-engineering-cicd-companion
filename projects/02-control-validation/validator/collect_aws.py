"""Collect a read-only configuration snapshot from one AWS account.

The snapshot is plain JSON so it can be stored as evidence, re-evaluated
later, and tested without AWS. Required IAM permissions are read-only:
iam:ListUsers, iam:ListAccessKeys, iam:ListMFADevices, iam:GetLoginProfile,
cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus,
ec2:DescribeSecurityGroups, ec2:GetEbsEncryptionByDefault,
s3:ListAllMyBuckets, s3:GetEncryptionConfiguration (s3:GetBucketEncryption).
"""
import datetime as dt
import logging

from botocore.exceptions import ClientError

log = logging.getLogger(__name__)


def _iso(value):
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)


def collect_iam(iam):
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            try:
                iam.get_login_profile(UserName=name)
                console = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise
                console = False
            keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
            mfa = iam.list_mfa_devices(UserName=name)["MFADevices"]
            users.append({
                "user_name": name,
                "created": _iso(u.get("CreateDate")),
                "password_last_used": _iso(u.get("PasswordLastUsed")),
                "console_access": console,
                "mfa_devices": len(mfa),
                "access_keys": [{"id_suffix": k["AccessKeyId"][-4:],
                                 "status": k["Status"],
                                 "created": _iso(k["CreateDate"])}
                                for k in keys],
            })
    return users


def collect_cloudtrail(ct):
    trails = []
    for t in ct.describe_trails(includeShadowTrails=False)["trailList"]:
        status = ct.get_trail_status(Name=t["TrailARN"])
        trails.append({"name": t["Name"],
                       "multi_region": bool(t.get("IsMultiRegionTrail")),
                       "logging": bool(status.get("IsLogging"))})
    return trails


def collect_ec2(ec2):
    groups = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for g in page["SecurityGroups"]:
            rules = []
            for p in g.get("IpPermissions", []):
                rules.append({
                    "protocol": p.get("IpProtocol"),
                    "from_port": p.get("FromPort"),
                    "to_port": p.get("ToPort"),
                    "cidrs": [r["CidrIp"] for r in p.get("IpRanges", [])]
                    + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])],
                })
            groups.append({"group_id": g["GroupId"], "name": g.get("GroupName"),
                           "inbound": rules})
    ebs = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    return groups, bool(ebs)


def collect_s3(s3):
    buckets = []
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        try:
            cfg = s3.get_bucket_encryption(Bucket=name)
            rules = cfg["ServerSideEncryptionConfiguration"]["Rules"]
            algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            algo = None
        buckets.append({"name": name, "sse_algorithm": algo})
    return buckets


def snapshot(session, regions, account_id=None, now=None):
    """Return the full snapshot dict for the given boto3 session."""
    now = now or dt.datetime.now(dt.timezone.utc)
    snap = {
        "account_id": account_id,
        "collected_at": _iso(now),
        "collector": "projects/02-control-validation/validator/collect_aws.py",
        "iam_users": collect_iam(session.client("iam")),
        "s3_buckets": collect_s3(session.client("s3")),
        "regions": {},
    }
    for region in regions:
        groups, ebs = collect_ec2(session.client("ec2", region_name=region))
        snap["regions"][region] = {
            "cloudtrail": collect_cloudtrail(
                session.client("cloudtrail", region_name=region)),
            "security_groups": groups,
            "ebs_encryption_by_default": ebs,
        }
    return snap
