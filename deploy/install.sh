#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Helm (for Tetragon and Trivy Operator, auto-downloaded if absent) ──────────────────

HELM=""

# Sets HELM. Called directly rather than through $(...): the download's cleanup
# trap would otherwise fire when the subshell exits, deleting the binary before
# it is used.
ensure_helm() {
  if [[ -n "${HELM}" ]]; then
    return
  fi
  if command -v helm &>/dev/null; then
    HELM="helm"
    return
  fi

  echo "[helm] not found, downloading to temp dir..."

  local os arch helm_version
  HELM_TMP="$(mktemp -d)"
  trap 'rm -rf "${HELM_TMP}"' EXIT

  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "${arch}" in
    x86_64)         arch="amd64" ;;
    aarch64|arm64)  arch="arm64" ;;
  esac

  helm_version="$(curl -fsSL https://api.github.com/repos/helm/helm/releases/latest \
    | grep '"tag_name"' | head -1 | cut -d'"' -f4)"

  curl -fsSL "https://get.helm.sh/helm-${helm_version}-${os}-${arch}.tar.gz" \
    | tar xz -C "${HELM_TMP}"

  HELM="${HELM_TMP}/${os}-${arch}/helm"
}

# ── Audit webhook token ───────────────────────────────────────────────────────

# The audit webhook takes nothing without a token (docs/audit-webhook.md), so
# an installation gets one: random, in a Secret the manifest mounts. Before the
# manifest, so that Sentinel starts with it, which needs the namespace first.
# A Secret that is already there is kept as it is, and no token is printed.
# Each is asked on its own line, so a kubectl that failed does not read as
# "not there".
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

# First, because the namespace is the first document in the manifest and
# Tetragon is installed into it. Sentinel looks for Tetragon until it is there.
echo "[sentinel] applying manifests..."
kubectl apply -f "${SCRIPT_DIR}/sentinel.yaml"

# What Sentinel needs of Tetragon, in Tetragon's namespace, and before the
# agents start: Sentinel reads the processes already running from each agent
# the moment it appears, and needs its leave to by then.
tetragon_ns="$(kubectl get daemonset -A -l app.kubernetes.io/name=tetragon -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | head -1)"
tetragon_installed="${tetragon_ns}"
tetragon_ns="${tetragon_ns:-sentinel-system}"
kubectl apply -n "${tetragon_ns}" -f "${SCRIPT_DIR}/tetragon-grpc-policy.yaml"

echo "[sentinel] waiting for deployment to be ready..."
kubectl rollout status deployment/sentinel -n sentinel-system --timeout=120s

# ── Tetragon ──────────────────────────────────────────────────────────────────

# Looked for in every namespace, and asked on its own line: a Tetragon that
# lives elsewhere has cluster-wide objects a second install collides with, and
# a kubectl that failed must not read as "not installed".
#
# Tetragon goes in sentinel-system with everything else Sentinel installs. One
# that is already there stays where it is.
if [ -n "$tetragon_installed" ]; then
  echo "[tetragon] already installed in ${tetragon_ns}, skipping"
else
  echo "[tetragon] not found, installing latest version..."

  ensure_helm

  "${HELM}" repo add cilium https://helm.cilium.io --force-update
  "${HELM}" repo update cilium
  # Sentinel collects events over the Tetragon gRPC API, which by default the
  # agent does not serve to other pods. That API has no authentication, so it is put on
  # the pod network rather than the node's (hostNetwork=false), where the
  # NetworkPolicy applied below can limit it to Sentinel.
  #
  # Installed as a Helm release, the way install-job.yaml does: applied as
  # rendered templates there was no release for a later `helm upgrade`.
  #
  # On OpenShift the agent runs privileged: SELinux keeps a container that is
  # not from the directories Tetragon keeps on the node, and it does not start.
  #
  # The agent's own log of events is switched off. Sentinel reads events over
  # gRPC and not from that file, and a policy that watches writes to the
  # directory the file is in records each write of an event as an event, which
  # is written in turn: the agent then makes tens of thousands of events a
  # second out of nothing and drops the real ones.
  tetragon_args=(--set hostNetwork=false --set tetragon.grpc.address=0.0.0.0:54321
    --set tetragon.exportFilename= --set export.mode=)
  api_versions="$(kubectl api-versions)"
  if grep -q '^security\.openshift\.io/' <<<"${api_versions}"; then
    echo "[tetragon] OpenShift detected, the agent is installed privileged"
    tetragon_args+=(--set tetragon.securityContext.privileged=true)
  fi
  "${HELM}" install tetragon cilium/tetragon -n "${tetragon_ns}" "${tetragon_args[@]}"

  echo "[tetragon] waiting for DaemonSet to be ready..."
  kubectl rollout status daemonset/tetragon -n "${tetragon_ns}" --timeout=120s
  echo "[tetragon] ready"
fi

# ── Flow agents ───────────────────────────────────────────────────────────────

# Network Topology and network denials are read from Hubble where the cluster
# runs Cilium. Anywhere else Sentinel brings flow agents of its own. Asked on
# its own line, so a kubectl that failed does not read as "no Cilium".
cilium="$(kubectl get daemonset -A --field-selector metadata.name=cilium -o name)"
if [ -n "$cilium" ]; then
  echo "[flow-agent] Cilium found, flows come from Hubble"
else
  echo "[flow-agent] no Cilium, installing the flow agents..."
  kubectl apply -f "${SCRIPT_DIR}/flow-agent.yaml"
  kubectl rollout status daemonset/sentinel-flow-agent -n sentinel-system --timeout=300s
fi

# ── Audit forwarders ──────────────────────────────────────────────────────────

# Admission Events are complete only with the API server's audit log. On
# OpenShift the API server cannot be pointed at Sentinel, so Sentinel reads
# the log where it is written, on the control-plane nodes. Anywhere else the
# API server's own audit webhook does this; see docs/audit-webhook.md.
openshift_apis="$(kubectl api-versions)"
if grep -q '^security\.openshift\.io/' <<<"${openshift_apis}"; then
  echo "[audit-forwarder] OpenShift detected, installing the audit forwarders..."
  kubectl apply -f "${SCRIPT_DIR}/audit-forwarder.yaml"
  kubectl rollout status daemonset/sentinel-audit-forwarder -n sentinel-system --timeout=300s
fi

# ── Trivy Operator ────────────────────────────────────────────────────────────

# Scans the images of running workloads; the Vulnerabilities page reads its
# reports. It lives in sentinel-system, which the step above created, and comes
# last so a failure here leaves Sentinel itself installed. The values switch off
# the scanners Sentinel does not read and keep the pods to the restricted Pod
# Security level.
# Asked on its own line: inside the condition, a kubectl that failed (no
# permission to list across namespaces, say) read as "not installed" and a
# second operator was installed beside the first.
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
  echo "[trivy-operator] not found, installing latest version..."

  ensure_helm

  "${HELM}" repo add aqua https://aquasecurity.github.io/helm-charts/ --force-update
  "${HELM}" repo update aqua
  "${HELM}" install trivy-operator aqua/trivy-operator -n sentinel-system \
    -f "${SCRIPT_DIR}/trivy-operator-values.yaml"

  echo "[trivy-operator] waiting for Deployment to be ready..."
  kubectl rollout status deployment/trivy-operator -n sentinel-system --timeout=180s
  echo "[trivy-operator] ready"
fi

echo ""
echo "Done. Access via:"
echo "  kubectl port-forward -n sentinel-system svc/sentinel 8080:80"
