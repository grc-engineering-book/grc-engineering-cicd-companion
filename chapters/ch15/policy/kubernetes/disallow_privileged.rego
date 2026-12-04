# Rego used inside the Gatekeeper ConstraintTemplate in gatekeeper/.
# Kept as a separate file so `opa test` can exercise it directly.
package k8sdisallowprivileged

import future.keywords.contains
import future.keywords.if
import future.keywords.in

violation contains {"msg": msg} if {
	some c in input_containers
	c.securityContext.privileged == true
	msg := sprintf("container %v must not run privileged", [c.name])
}

violation contains {"msg": msg} if {
	some c in input_containers
	not c.securityContext.runAsNonRoot == true
	not input.review.object.spec.securityContext.runAsNonRoot == true
	msg := sprintf("container %v must set runAsNonRoot: true", [c.name])
}

input_containers contains c if {
	some c in input.review.object.spec.containers
}

input_containers contains c if {
	some c in input.review.object.spec.initContainers
}
