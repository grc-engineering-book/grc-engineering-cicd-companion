# METADATA
# title: S3 buckets must be encrypted with KMS and block public access
# custom:
#   controls: [SC-28, SC-28(1), AC-3, SC-7]
package terraform.s3

import rego.v1

buckets := {rc.address |
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.actions[_] in {"create", "update"}
}

# Encryption and public access settings live in separate resources that
# reference their bucket through expressions, because the bucket ID is
# unknown until apply.
kms_configs := {ref |
	some r in input.configuration.root_module.resources
	r.type == "aws_s3_bucket_server_side_encryption_configuration"
	some rule in r.expressions.rule
	some d in rule.apply_server_side_encryption_by_default
	d.sse_algorithm.constant_value == "aws:kms"
	some ref in r.expressions.bucket.references
}

blocked := {ref |
	some r in input.configuration.root_module.resources
	r.type == "aws_s3_bucket_public_access_block"
	every flag in [
		"block_public_acls", "block_public_policy",
		"ignore_public_acls", "restrict_public_buckets",
	] {
		r.expressions[flag].constant_value == true
	}
	some ref in r.expressions.bucket.references
}

deny contains msg if {
	some b in buckets
	not b in kms_configs
	msg := sprintf("%s: no server-side encryption configuration using aws:kms", [b])
}

deny contains msg if {
	some b in buckets
	not b in blocked
	msg := sprintf("%s: no public access block with all four settings true", [b])
}
