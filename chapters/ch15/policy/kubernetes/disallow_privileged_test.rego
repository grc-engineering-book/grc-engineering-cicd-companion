package k8sdisallowprivileged_test

import future.keywords.if

import data.k8sdisallowprivileged as p

pod(sc) := {"review": {"object": {"spec": {"containers": [{"name": "app", "securityContext": sc}]}}}}

test_privileged_denied if {
	count(p.violation) == 2 with input as pod({"privileged": true})
}

test_non_root_unprivileged_allowed if {
	count(p.violation) == 0 with input as pod({"runAsNonRoot": true, "privileged": false})
}

test_pod_level_run_as_non_root_allowed if {
	count(p.violation) == 0 with input as {"review": {"object": {"spec": {
		"securityContext": {"runAsNonRoot": true},
		"containers": [{"name": "app", "securityContext": {}}],
	}}}}
}
