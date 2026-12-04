# METADATA
# title: Taggable resources must carry ownership and data classification tags
# custom:
#   controls: [CM-8, RA-2]
package terraform.tags

import rego.v1

required := {"owner", "data_classification", "system"}

taggable := {"aws_s3_bucket", "aws_instance", "aws_db_instance", "aws_security_group"}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in taggable
	rc.change.actions[_] in {"create", "update"}
	tags := object.get(rc.change.after, "tags_all", object.get(rc.change.after, "tags", {}))
	missing := required - {k | some k, _ in tags}
	count(missing) > 0
	msg := sprintf("%s: missing required tags %v", [rc.address, sort(missing)])
}
