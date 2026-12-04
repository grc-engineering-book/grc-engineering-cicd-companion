# METADATA
# title: Security groups must not expose admin or database ports to the internet
# custom:
#   controls: [CM-7, SC-7]
package terraform.security_groups

import rego.v1

restricted_ports := {22, 3389, 3306, 5432}

world := {"0.0.0.0/0", "::/0"}

rules contains [rc.address, rule] if {
	some rc in input.resource_changes
	rc.type == "aws_security_group"
	some rule in rc.change.after.ingress
}

rules contains [rc.address, rc.change.after] if {
	some rc in input.resource_changes
	rc.type == "aws_vpc_security_group_ingress_rule"
}

open_cidrs(rule) := cidrs if {
	v4 := {c | some c in object.get(rule, "cidr_blocks", []); c in world}
	v6 := {c | some c in object.get(rule, "ipv6_cidr_blocks", []); c in world}
	one := {c | some k in ["cidr_ipv4", "cidr_ipv6"]; c := rule[k]; c in world}
	cidrs := (v4 | v6) | one
}

deny contains msg if {
	some [addr, rule] in rules
	count(open_cidrs(rule)) > 0
	some port in restricted_ports
	rule.from_port <= port
	port <= rule.to_port
	msg := sprintf("%s: port %d open to %v", [addr, port, open_cidrs(rule)])
}
