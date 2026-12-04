package terraform.tags_test

import rego.v1

import data.terraform.tags

test_missing_tags_denied if {
	some msg in tags.deny with input as {"resource_changes": [{
		"address": "aws_s3_bucket.x", "type": "aws_s3_bucket",
		"change": {"actions": ["create"], "after": {"tags": {"owner": "a"}}},
	}]}
	contains(msg, "data_classification")
}

test_complete_tags_pass if {
	count(tags.deny) == 0 with input as {"resource_changes": [{
		"address": "aws_s3_bucket.x", "type": "aws_s3_bucket",
		"change": {"actions": ["create"], "after": {"tags": {
			"owner": "a", "data_classification": "low", "system": "s",
		}}},
	}]}
}
