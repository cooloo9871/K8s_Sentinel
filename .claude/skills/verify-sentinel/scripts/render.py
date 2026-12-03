#!/usr/bin/env python3
"""Prints the manifest of the verify instance, made from deploy/sentinel.yaml.

Usage: render.py IMAGE NODEPORT

The verify instance is a second Sentinel beside the installed one. It gets its
own ServiceAccount and roles, copied from the working tree, so that a change to
the RBAC in deploy/sentinel.yaml is what the instance runs with, and the
installed Sentinel's permissions are not touched. Everything carries the label
sentinel.io/verify=true, which is what cleanup deletes by.
"""
import os
import pathlib
import sys

import yaml

image, nodeport = sys.argv[1], int(sys.argv[2])
repo = pathlib.Path(__file__).resolve().parents[4]
SUFFIX = "-verify"
RBAC = {"ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"}
out = []

for doc in yaml.safe_load_all((repo / "deploy/sentinel.yaml").read_text()):
    if not doc:
        continue
    kind = doc["kind"]
    meta = doc["metadata"]
    if kind in RBAC:
        meta["name"] += SUFFIX
        for s in doc.get("subjects", []):
            s["name"] += SUFFIX
        if "roleRef" in doc:
            doc["roleRef"]["name"] += SUFFIX
    elif kind == "Deployment":
        meta["name"] += SUFFIX
        spec = doc["spec"]
        spec["selector"]["matchLabels"] = {"app": "sentinel" + SUFFIX}
        tpl = spec["template"]
        tpl["metadata"]["labels"] = {"app": "sentinel" + SUFFIX, "sentinel.io/verify": "true"}
        tpl["spec"]["serviceAccountName"] += SUFFIX
        c = tpl["spec"]["containers"][0]
        c["image"] = image
        c["imagePullPolicy"] = "IfNotPresent"
    elif kind == "Service":
        meta["name"] += SUFFIX
        doc["spec"]["type"] = "NodePort"
        doc["spec"]["selector"] = {"app": "sentinel" + SUFFIX}
        for p in doc["spec"]["ports"]:
            p["nodePort"] = nodeport
    else:
        # The Namespace and the CRD are the installed Sentinel's and are left alone.
        continue
    meta.setdefault("labels", {})["sentinel.io/verify"] = "true"
    out.append(doc)

# Sentinel's leave to exec in the Tetragon pods is in a file of its own, with
# no namespace: it goes where Tetragon is.
TETRAGON_NS = os.environ.get("VERIFY_TETRAGON_NS", "kube-system")
for doc in yaml.safe_load_all((repo / "deploy/tetragon-grpc-policy.yaml").read_text()):
    if not doc or doc["kind"] not in RBAC:
        continue
    meta = doc["metadata"]
    meta["name"] += SUFFIX
    meta["namespace"] = TETRAGON_NS
    for s in doc.get("subjects", []):
        s["name"] += SUFFIX
    if "roleRef" in doc:
        doc["roleRef"]["name"] += SUFFIX
    meta.setdefault("labels", {})["sentinel.io/verify"] = "true"
    out.append(doc)

# Tetragon's gRPC API admits only the installed Sentinel's pods. NetworkPolicies
# add up, so a second one lets the verify instance in without loosening the first.
out.append({
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {
        "name": "tetragon-grpc" + SUFFIX,
        "namespace": TETRAGON_NS,
        "labels": {"sentinel.io/verify": "true"},
    },
    "spec": {
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "tetragon"}},
        "policyTypes": ["Ingress"],
        "ingress": [{
            "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "sentinel-system"}},
                "podSelector": {"matchLabels": {"app": "sentinel" + SUFFIX}},
            }],
            "ports": [{"port": 54321, "protocol": "TCP"}],
        }],
    },
})
print(yaml.safe_dump_all(out, sort_keys=False))
