#!/bin/sh
# Applies the cases and the recording agents to the cluster kubectl reaches: a
# kind cluster of one control-plane node and one worker.
# usage: setup.sh <cluster name> <recorder host> <recorder port>
set -e
D=$(dirname "$0")
C=$1-control-plane; W=$1-worker
sed "s/__C__/$C/g; s/__W__/$W/g" $D/scenario.tmpl.yaml | kubectl apply -f - >/dev/null
kubectl get crd adminnetworkpolicies.policy.networking.k8s.io >/dev/null 2>&1 && kubectl apply -f $D/anp.yaml >/dev/null
sed "s/__HOST__/$2/; s/__PORT__/$3/" $D/agent-recorder.tmpl.yaml | kubectl apply -f - >/dev/null
kubectl -n ft wait --for=condition=Ready pod --all --timeout=240s >/dev/null
kubectl -n sentinel-system rollout status ds/sentinel-flow-agent --timeout=240s >/dev/null
echo ready
