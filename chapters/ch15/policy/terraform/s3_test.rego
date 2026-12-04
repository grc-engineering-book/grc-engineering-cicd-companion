package terraform.s3_test

import rego.v1

import data.terraform.s3

plan(sse_algo, block) := {
	"resource_changes": [{
		"address": "aws_s3_bucket.b",
		"type": "aws_s3_bucket",
		"change": {"actions": ["create"], "after": {}},
	}],
	"configuration": {"root_module": {"resources": [
		{
			"type": "aws_s3_bucket_server_side_encryption_configuration",
			"expressions": {
				"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]},
				"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": {"constant_value": sse_algo}}]}],
			},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"expressions": {
				"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]},
				"block_public_acls": {"constant_value": block},
				"block_public_policy": {"constant_value": true},
				"ignore_public_acls": {"constant_value": true},
				"restrict_public_buckets": {"constant_value": true},
			},
		},
	]}},
}

test_compliant_bucket_passes if {
	count(s3.deny) == 0 with input as plan("aws:kms", true)
}

test_aes256_is_denied if {
	some msg in s3.deny with input as plan("AES256", true)
	contains(msg, "aws:kms")
}

test_partial_public_access_block_is_denied if {
	some msg in s3.deny with input as plan("aws:kms", false)
	contains(msg, "public access block")
}
