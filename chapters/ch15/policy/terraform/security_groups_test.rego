package terraform.security_groups_test

import rego.v1

import data.terraform.security_groups as sg

plan(cidr, port) := {"resource_changes": [{
	"address": "aws_security_group.x",
	"type": "aws_security_group",
	"change": {"actions": ["create"], "after": {"ingress": [{
		"from_port": port, "to_port": port,
		"cidr_blocks": [cidr], "ipv6_cidr_blocks": [],
	}]}},
}]}

test_internal_db_allowed if {
	count(sg.deny) == 0 with input as plan("10.20.0.0/16", 5432)
}

test_public_https_allowed if {
	count(sg.deny) == 0 with input as plan("0.0.0.0/0", 443)
}

test_public_ssh_denied if {
	count(sg.deny) == 1 with input as plan("0.0.0.0/0", 22)
}

test_port_range_covering_rdp_denied if {
	some msg in sg.deny with input as {"resource_changes": [{
		"address": "aws_security_group.r", "type": "aws_security_group",
		"change": {"actions": ["create"], "after": {"ingress": [{
			"from_port": 3000, "to_port": 4000,
			"cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [],
		}]}},
	}]}
	contains(msg, "3389")
}
