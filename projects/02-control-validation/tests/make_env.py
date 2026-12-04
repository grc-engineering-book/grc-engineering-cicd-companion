"""Build a deliberately mixed AWS environment in moto for tests and fixtures."""
import datetime as dt

NOW = dt.datetime(2026, 6, 9, 12, 0, tzinfo=dt.timezone.utc)


def build(session, region="us-east-1"):
    iam = session.client("iam")
    # A console user with MFA, a console user without MFA, a key-only service user.
    for name in ["alice", "bob", "svc-etl"]:
        iam.create_user(UserName=name)
    for name in ["alice", "bob"]:
        iam.create_login_profile(UserName=name, Password="Example-Passw0rd!x")
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice")
    iam.enable_mfa_device(UserName="alice",
                          SerialNumber=mfa["VirtualMFADevice"]["SerialNumber"],
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    iam.create_access_key(UserName="svc-etl")

    s3 = session.client("s3", region_name=region)
    s3.create_bucket(Bucket="ng-evidence")
    s3.put_bucket_encryption(Bucket="ng-evidence", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {
            "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/evidence"}}]})
    s3.create_bucket(Bucket="ng-exports-tmp")  # S3 default (SSE-S3) only

    ec2 = session.client("ec2", region_name=region)
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="db-legacy", Description="legacy",
                                   VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    web = ec2.create_security_group(GroupName="web", Description="web",
                                    VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=web, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    s3.create_bucket(Bucket="ng-cloudtrail-logs")
    ct = session.client("cloudtrail", region_name=region)
    ct.create_trail(Name="org-trail", S3BucketName="ng-cloudtrail-logs",
                    IsMultiRegionTrail=True)
    ct.start_logging(Name="org-trail")
    return {"vpc": vpc}
