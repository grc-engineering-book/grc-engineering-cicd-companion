"""Check Kubernetes manifests against Chapter 24's workload rules.

  python kube_check.py k8s/*.yaml

Workload rules apply to each container in Deployments, StatefulSets,
DaemonSets, Jobs and Pods. Namespace rules apply to the set of files.
"""
import re
import sys

import yaml

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "Pod"}
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def pod_spec(doc):
    if doc["kind"] == "Pod":
        return doc["spec"]
    return doc["spec"]["template"]["spec"]


def check_workload(doc):
    name = f"{doc['kind']}/{doc['metadata']['name']}"
    spec = pod_spec(doc)
    psc = spec.get("securityContext", {})
    out = []
    if spec.get("automountServiceAccountToken") is not False:
        out.append((name, "K8S-06", "service account token mounted"))
    for c in spec.get("containers", []) + spec.get("initContainers", []):
        sc = c.get("securityContext", {})
        cname = f"{name}:{c['name']}"
        non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        if non_root is not True:
            out.append((cname, "K8S-01", "runAsNonRoot not true"))
        if sc.get("allowPrivilegeEscalation") is not False:
            out.append((cname, "K8S-02",
                        "allowPrivilegeEscalation not false"))
        if sc.get("readOnlyRootFilesystem") is not True:
            out.append((cname, "K8S-03", "root filesystem writable"))
        if "ALL" not in sc.get("capabilities", {}).get("drop", []):
            out.append((cname, "K8S-04", "capabilities not dropped"))
        if not DIGEST.search(c["image"]):
            out.append((cname, "K8S-05", "image not pinned by digest"))
        if "memory" not in c.get("resources", {}).get("limits", {}):
            out.append((cname, "K8S-07", "no memory limit"))
        if sc.get("privileged"):
            out.append((cname, "K8S-08", "privileged container"))
    return out


def check_namespaces(docs):
    out = []
    namespaces = {d["metadata"]["name"]: d for d in docs
                  if d["kind"] == "Namespace"}
    used = {d["metadata"].get("namespace") for d in docs
            if d["kind"] in WORKLOADS}
    deny = {d["metadata"]["namespace"] for d in docs
            if d["kind"] == "NetworkPolicy"
            and d["spec"].get("podSelector") == {}
            and set(d["spec"].get("policyTypes", [])) >=
            {"Ingress", "Egress"}
            and not d["spec"].get("ingress")
            and not d["spec"].get("egress")}
    for ns in sorted(n for n in used if n):
        labels = namespaces.get(ns, {}).get("metadata", {}) \
            .get("labels", {})
        if labels.get("pod-security.kubernetes.io/enforce") != \
                "restricted":
            out.append((f"Namespace/{ns}", "K8S-09",
                        "Pod Security Admission not enforcing restricted"))
        if ns not in deny:
            out.append((f"Namespace/{ns}", "K8S-10",
                        "no default-deny NetworkPolicy"))
    return out


def load(paths):
    docs = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            docs += [d for d in yaml.safe_load_all(fh) if d]
    return docs


def check(docs):
    out = []
    for d in docs:
        if d["kind"] in WORKLOADS:
            out += check_workload(d)
    return out + check_namespaces(docs)


def main(paths):
    findings = check(load(paths))
    for obj, rule, msg in findings:
        print(f"{rule} {obj}: {msg}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
