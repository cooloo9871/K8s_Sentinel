#!/usr/bin/env bash
# Installs K8s Sentinel, Tetragon and Trivy Operator on a cluster with no
# internet access, from a private registry that mirror-images.sh has filled.
# Needs kubectl and nothing else.
#
#   bash install.sh --registry harbor.example.com/sentinel
#   bash install.sh --registry harbor.example.com/sentinel --insecure-registry
#   bash install.sh --registry harbor.example.com/sentinel --render-only out/
#
# --registry is where the images are: a registry host, with a project or path
# under it if you use one. An image keeps its path there, so
# quay.io/cilium/tetragon:v1.8.0 is looked for at
# harbor.example.com/sentinel/cilium/tetragon:v1.8.0.
#
# --render-only writes the manifests it would apply into a directory and
# applies nothing: to read them first, or to apply them your own way.
#
# --insecure-registry is for a registry whose certificate is signed by a CA
# of your own, or that serves plain HTTP. Trivy, which downloads its
# vulnerability databases from the registry, then verifies no certificate, of
# this registry or of any it scans. It does nothing for the nodes: their
# container runtime has to trust the registry by its own configuration.
#
# The nodes have to be able to pull from the registry without credentials.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REGISTRY=""
RENDER_ONLY=""
INSECURE=false
while [ $# -gt 0 ]; do
  case "$1" in
    --registry) REGISTRY="${2:-}"; shift 2 ;;
    --registry=*) REGISTRY="${1#*=}"; shift ;;
    --render-only) RENDER_ONLY="${2:-}"; shift 2 ;;
    --render-only=*) RENDER_ONLY="${1#*=}"; shift ;;
    --insecure-registry) INSECURE=true; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
REGISTRY="${REGISTRY%/}"
case "$REGISTRY" in
  "") echo "--registry is required: where mirror-images.sh pushed the images" >&2; exit 2 ;;
  *://*) echo "--registry is a host and path, without http:// or https://" >&2; exit 2 ;;
  *[!A-Za-z0-9._:/-]*) echo "--registry has a character an image reference cannot hold" >&2; exit 2 ;;
esac

# The manifests, with every image moved to the registry. An image is known by
# its repository, the reference without its tag, which is also how the Trivy
# Operator's configuration names the ones it starts itself.
if [ -n "$RENDER_ONLY" ]; then
  WORK="$RENDER_ONLY"
  mkdir -p "$WORK"
else
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
fi
script="$WORK/.rewrite.sed"
: > "$script"
grep -v '^#' "$HERE/images.txt" | grep -v '^ *$' | while read -r ref; do
  repo="${ref%@*}"
  # A colon after the last slash is a tag; before it, a registry port.
  case "${repo##*/}" in *:*) repo="${repo%:*}" ;; esac
  echo "s#${repo}\\([\":@ ]\\|\$\\)#${REGISTRY}/${repo#*/}\\1#g" >> "$script"
done
for f in "$HERE"/manifests/*.yaml; do
  sed -f "$script" "$f" > "$WORK/$(basename "$f")"
done
rm -f "$script"

if $INSECURE; then
  # The operator's own download of the databases, the Trivy server's, and the
  # scan pods reading images from this registry: three settings, one each.
  host="${REGISTRY%%/*}"
  sed -i \
    -e 's#^\(  trivy\.dbRepositoryInsecure:\) .*#\1 "true"\n  trivy.insecureRegistry.mirror: "'"$host"'"#' \
    -e 's#^\(  TRIVY_INSECURE:\) .*#\1 "true"#' \
    "$WORK/trivy-operator.yaml"
  # Sentinel's registry scans.
  sed -i 's#^\( *\)- name: TRIVY_IMAGE$#\1- name: TRIVY_INSECURE\n\1  value: "true"\n&#' "$WORK/sentinel.yaml"
  for want in 'trivy.dbRepositoryInsecure: "true"' 'trivy.insecureRegistry.mirror:' 'TRIVY_INSECURE: "true"'; do
    grep -q "^  $want" "$WORK/trivy-operator.yaml" || { echo "--insecure-registry: could not set $want" >&2; exit 1; }
  done
  grep -q 'name: TRIVY_INSECURE' "$WORK/sentinel.yaml" || { echo "--insecure-registry: could not set TRIVY_INSECURE for Sentinel" >&2; exit 1; }
fi

if [ -n "$RENDER_ONLY" ]; then
  echo "Manifests written to $WORK; nothing was applied."
  exit 0
fi

# ── Audit webhook token ───────────────────────────────────────────────────────
# As deploy/install.sh does it: a random token in a Secret the manifest
# mounts, made before the manifest and only when there is none.
namespace="$(kubectl get namespace sentinel-system --ignore-not-found -o name)"
if [ -z "$namespace" ]; then
  kubectl create namespace sentinel-system --save-config
fi
audit_secret="$(kubectl get secret sentinel-audit-webhook -n sentinel-system --ignore-not-found -o name)"
if [ -n "$audit_secret" ]; then
  echo "[audit-webhook] the token Secret is already there, kept as it is"
  # Kept, but said: a Secret without a token under the key token leaves
  # Sentinel without one. Counted, never read into a variable or printed.
  if [ "$(kubectl get secret sentinel-audit-webhook -n sentinel-system -o jsonpath='{.data.token}' | base64 -d | tr -d ' \t\r\n' | wc -c)" -eq 0 ]; then
    echo "[audit-webhook] WARNING: the Secret sentinel-audit-webhook has no token under the key token, so the audit webhook refuses every post: docs/audit-webhook.md" >&2
  fi
else
  # A Sentinel that runs with AUDIT_WEBHOOK_TOKEN on its Deployment, as a value
  # or from a Secret of another name, loses the variable when the manifest is
  # applied below. Its token is put into the Secret instead of a new one, so
  # the API server that sends it is not refused. Read into a variable and
  # written from standard input: never in an argument list or the output.
  audit_env='{.spec.template.spec.containers[*].env[?(@.name=="AUDIT_WEBHOOK_TOKEN")]'
  audit_token="$(kubectl get deployment sentinel -n sentinel-system --ignore-not-found -o jsonpath="$audit_env.value}")"
  if [ -z "$audit_token" ]; then
    audit_from="$(kubectl get deployment sentinel -n sentinel-system --ignore-not-found -o jsonpath="$audit_env.valueFrom.secretKeyRef.name}")"
    audit_key="$(kubectl get deployment sentinel -n sentinel-system --ignore-not-found -o jsonpath="$audit_env.valueFrom.secretKeyRef.key}")"
    if [ -n "$audit_from" ] && [ -n "$audit_key" ]; then
      audit_token="$(kubectl get secret "$audit_from" -n sentinel-system --ignore-not-found -o go-template="{{with index .data \"$audit_key\"}}{{.}}{{end}}" | base64 -d)"
    fi
  fi
  if [ -n "$audit_token" ]; then
    echo "[audit-webhook] the token this Sentinel runs with is kept: put into the Secret sentinel-audit-webhook"
  else
    echo "[audit-webhook] making a token in the Secret sentinel-audit-webhook"
    echo "  an API server that sends its audit log needs it at the end of its webhook URL: docs/audit-webhook.md"
    audit_token="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    if [ "${#audit_token}" -ne 48 ]; then
      echo "[audit-webhook] could not make a random token" >&2
      exit 1
    fi
  fi
  printf '%s' "$audit_token" | kubectl create secret generic sentinel-audit-webhook -n sentinel-system --from-file=token=/dev/stdin
  unset audit_token
fi

# ── Key for temporary policies ───────────────────────────────────────────────
# Sentinel marks the temporary policy of a change with a proof that it made
# it, and checks it with this key: random, in a Secret of its own that only
# Sentinel mounts, so that a restarted Sentinel still knows its own. A Secret
# that is already there is kept as it is, and the key is never printed.
bridge_secret="$(kubectl get secret sentinel-bridge-key -n sentinel-system --ignore-not-found -o name)"
if [ -n "$bridge_secret" ]; then
  echo "[bridge-key] the key Secret is already there, kept as it is"
else
  echo "[bridge-key] making a key in the Secret sentinel-bridge-key"
  bridge_key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  if [ "${#bridge_key}" -ne 64 ]; then
    echo "[bridge-key] could not make a random key" >&2
    exit 1
  fi
  printf '%s' "$bridge_key" | kubectl create secret generic sentinel-bridge-key -n sentinel-system --from-file=key=/dev/stdin
  unset bridge_key
fi

# ── Sentinel ──────────────────────────────────────────────────────────────────
# First: Tetragon is installed into the namespace this makes.
echo "[sentinel] installing"
kubectl apply -f "$WORK/sentinel.yaml"
# What Sentinel needs of Tetragon, in Tetragon's namespace, and before the
# agents start: Sentinel reads the processes already running from each agent
# the moment it appears.
tetragon_ns="$(kubectl get daemonset -A -l app.kubernetes.io/name=tetragon -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | head -1)"
tetragon_installed="$tetragon_ns"
tetragon_ns="${tetragon_ns:-sentinel-system}"
kubectl apply -n "$tetragon_ns" -f "$WORK/tetragon-grpc-policy.yaml"
kubectl rollout status deployment/sentinel -n sentinel-system --timeout=300s

# ── Tetragon ──────────────────────────────────────────────────────────────────
# Asked on its own line: a kubectl that failed must not read as "not installed".
# Tetragon goes in sentinel-system with everything else; one that is already
# installed stays where it is.
if [ -n "$tetragon_installed" ]; then
  echo "[tetragon] already installed in $tetragon_ns, skipping"
else
  # On OpenShift the agent runs privileged: SELinux keeps a container that is
  # not from the directories Tetragon keeps on the node, and it does not start.
  tetragon_manifest="$WORK/tetragon.yaml"
  api_versions="$(kubectl api-versions)"
  if grep -q '^security\.openshift\.io/' <<<"$api_versions"; then
    echo "[tetragon] OpenShift detected, the agent is installed privileged"
    tetragon_manifest="$WORK/tetragon-openshift.yaml"
  fi
  echo "[tetragon] installing"
  kubectl apply -f "$tetragon_manifest"
  kubectl rollout status daemonset/tetragon -n sentinel-system --timeout=300s
fi

# ── Flow agents ───────────────────────────────────────────────────────────────
# Flows are read from Hubble where the cluster runs Cilium. Anywhere else
# Sentinel brings flow agents of its own.
cilium="$(kubectl get daemonset -A --field-selector metadata.name=cilium -o name)"
if [ -n "$cilium" ]; then
  echo "[flow-agent] Cilium found, flows come from Hubble"
else
  echo "[flow-agent] installing"
  kubectl apply -f "$WORK/flow-agent.yaml"
  kubectl rollout status daemonset/sentinel-flow-agent -n sentinel-system --timeout=300s
fi

# ── Audit forwarders ──────────────────────────────────────────────────────────
# On OpenShift the API server cannot be pointed at Sentinel, so Sentinel reads
# its audit log on the control-plane nodes. Anywhere else the API server's own
# audit webhook does this.
openshift_apis="$(kubectl api-versions)"
if grep -q '^security\.openshift\.io/' <<<"$openshift_apis"; then
  echo "[audit-forwarder] OpenShift detected, installing"
  kubectl apply -f "$WORK/audit-forwarder.yaml"
  kubectl rollout status daemonset/sentinel-audit-forwarder -n sentinel-system --timeout=300s
fi

# ── Trivy Operator ────────────────────────────────────────────────────────────
existing_operator="$(kubectl get deployment -A -l app.kubernetes.io/name=trivy-operator -o name)"
if [ -n "$existing_operator" ]; then
  echo "[trivy-operator] already installed, skipping"
  # An operator installed before the values file switched them off still has
  # every scan ask check.trivy.dev for Trivy's latest version and send usage
  # data. The two settings are put on the one key of its configuration that
  # holds them, which it reads at every scan, and nothing else of the release
  # changes. An operator outside sentinel-system is not this installer's and is
  # left alone, and so is a Trivy config file somebody wrote for it.
  operator_config="$(kubectl get configmap trivy-operator-trivy-config -n sentinel-system --ignore-not-found -o name)"
  if [ -z "$operator_config" ]; then
    echo "[trivy-operator] not in sentinel-system, its settings are left as they are"
  else
    config_file="$(kubectl get configmap trivy-operator-trivy-config -n sentinel-system -o jsonpath='{.data.trivy\.configFile}')"
    if [ -z "$config_file" ]; then
      echo "[trivy-operator] switching off Trivy's version check and usage data"
      kubectl patch configmap trivy-operator-trivy-config -n sentinel-system --type merge \
        -p '{"data":{"trivy.configFile":"scan:\n  skip-version-check: true\n  disable-telemetry: true\n"}}'
    elif ! grep -q 'skip-version-check: true' <<<"$config_file" || ! grep -q 'disable-telemetry: true' <<<"$config_file"; then
      echo "[trivy-operator] has a Trivy config file of its own (trivy.configFile): add skip-version-check: true and disable-telemetry: true under scan: there"
    fi
  fi
else
  echo "[trivy-operator] installing"
  # Server side: its CRDs are too large for the annotation a plain apply keeps.
  # And first, by themselves, until the API server serves them: the rest holds
  # objects of those kinds.
  kubectl apply --server-side --force-conflicts -f "$WORK/trivy-operator-crds.yaml"
  kubectl wait --for=condition=Established --timeout=120s -f "$WORK/trivy-operator-crds.yaml"
  kubectl apply --server-side --force-conflicts -f "$WORK/trivy-operator.yaml"
  kubectl rollout status deployment/trivy-operator -n sentinel-system --timeout=300s
fi

echo ""
echo "Done. Access via:"
echo "  kubectl port-forward -n sentinel-system svc/sentinel 8080:80"
