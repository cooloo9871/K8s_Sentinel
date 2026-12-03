#!/bin/sh
# The scene every feature recipe starts from: the namespace verify-ws holding
# three pods. web serves HTTP on 80; client and other are shells to connect
# from. Safe to run again: it puts back whatever a recipe removed.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/target.sh"
t_apply >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata:
  name: $VERIFY_WS
  labels:
    sentinel.io/verify: "true"
---
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: $VERIFY_WS
  labels:
    app: web
spec:
  containers:
    - name: web
      image: nginx:alpine
      ports:
        - containerPort: 80
---
apiVersion: v1
kind: Pod
metadata:
  name: client
  namespace: $VERIFY_WS
  labels:
    app: client
spec:
  containers:
    - name: client
      image: busybox:1.36
      command: ["sleep", "864000"]
---
apiVersion: v1
kind: Pod
metadata:
  name: other
  namespace: $VERIFY_WS
  labels:
    app: other
spec:
  containers:
    - name: other
      image: busybox:1.36
      command: ["sleep", "864000"]
YAML
t_kubectl "-n $VERIFY_WS wait --for=condition=Ready pod --all --timeout=180s" >/dev/null
echo "seed: web, client and other are ready in $VERIFY_WS"
