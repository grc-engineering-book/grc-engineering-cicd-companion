# AWS managed Config rules. Requires an enabled configuration recorder.

locals {
  managed_rules = {
    "s3-bucket-server-side-encryption-enabled" = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
    "s3-bucket-level-public-access-prohibited" = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED"
    "iam-user-mfa-enabled"                     = "IAM_USER_MFA_ENABLED"
    "cloudtrail-enabled"                       = "CLOUD_TRAIL_ENABLED"
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.managed_rules
  name     = each.key

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  tags = {
    owner = "grc-engineering"
  }
}
