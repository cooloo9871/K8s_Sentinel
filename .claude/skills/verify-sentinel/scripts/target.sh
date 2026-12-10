#!/bin/sh
# Sourced by the other helpers. Loads where the verification cluster is and
# gives them three verbs: t_ssh, t_kubectl, t_apply.
#
# Nothing about a particular cluster lives in this repository. It is read from
# $VERIFY_TARGET (default ~/.config/sentinel-verify/target.env):
#
#   VERIFY_CONTROL=user@host          ssh target that has kubectl for the cluster
#   VERIFY_NODES="user@n1 user@n2"    ssh targets of every node that can run the pod
#   VERIFY_URL_HOST=host              address a NodePort is reached on
#   VERIFY_SSH_PASSWORD=...           only when the hosts take a password, not a key
#   VERIFY_NODEPORT=31815             optional, the port the verify instance is served on
#   VERIFY_IMPORT_CMD=...             optional, how a node loads an image tar from stdin
#   VERIFY_IMAGE_RM_CMD=...           optional, how a node removes an image by name
#   VERIFY_BUILD=...                  optional, the image builder on this machine

VERIFY_TARGET="${VERIFY_TARGET:-$HOME/.config/sentinel-verify/target.env}"
if [ ! -f "$VERIFY_TARGET" ]; then
  echo "verify-sentinel: no target file at $VERIFY_TARGET. See SKILL.md, Launch." >&2
  exit 2
fi
# shellcheck disable=SC1090
. "$VERIFY_TARGET"
: "${VERIFY_CONTROL:?VERIFY_CONTROL is not set in $VERIFY_TARGET}"
: "${VERIFY_NODES:?VERIFY_NODES is not set in $VERIFY_TARGET}"
: "${VERIFY_URL_HOST:?VERIFY_URL_HOST is not set in $VERIFY_TARGET}"
VERIFY_NODEPORT="${VERIFY_NODEPORT:-31815}"
VERIFY_IMPORT_CMD="${VERIFY_IMPORT_CMD:-sudo ctr -n k8s.io images import -}"
VERIFY_IMAGE_RM_CMD="${VERIFY_IMAGE_RM_CMD:-sudo ctr -n k8s.io images rm}"
VERIFY_BUILD="${VERIFY_BUILD:-sudo -n podman}"
# The namespace a run puts its test pods and namespaced policies in.
VERIFY_WS="verify-ws"
VERIFY_URL="http://$VERIFY_URL_HOST:$VERIFY_NODEPORT"
VERIFY_STATE="${VERIFY_STATE:-$HOME/.cache/sentinel-verify}"
VERIFY_NS="sentinel-system"
VERIFY_LABEL="sentinel.io/verify=true"
export VERIFY_URL VERIFY_STATE
mkdir -p "$VERIFY_STATE/evidence"

# The image and run id of the instance this machine launched, if any.
[ -f "$VERIFY_STATE/run.env" ] && . "$VERIFY_STATE/run.env"

_askpass="$VERIFY_STATE/askpass.sh"
if [ -n "${VERIFY_SSH_PASSWORD:-}" ]; then
  printf '#!/bin/sh\nprintf "%%s\\n" "$VERIFY_SSH_PASSWORD"\n' > "$_askpass"
  chmod 700 "$_askpass"
  export VERIFY_SSH_PASSWORD
fi

# t_ssh HOST COMMAND: runs COMMAND on HOST. Stdin is passed through.
t_ssh() {
  _host="$1"; shift
  if [ -n "${VERIFY_SSH_PASSWORD:-}" ]; then
    SSH_ASKPASS="$_askpass" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-x}" \
      ssh -o StrictHostKeyChecking=accept-new -o PubkeyAuthentication=no -o ConnectTimeout=10 "$_host" "$@"
  else
    ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=10 "$_host" "$@"
  fi
}

# t_kubectl 'ARGS': kubectl on the control host. ARGS is one shell string.
t_kubectl() { t_ssh "$VERIFY_CONTROL" "kubectl $*" </dev/null; }

# t_apply: kubectl apply of the manifest on stdin.
t_apply() { t_ssh "$VERIFY_CONTROL" "kubectl apply -f -"; }

# t_tetragon_ns: the namespace Tetragon runs in, wherever it was installed.
t_tetragon_ns() {
  [ -n "${VERIFY_TETRAGON_NS:-}" ] && { echo "$VERIFY_TETRAGON_NS"; return; }
  t_kubectl "get daemonset -A -l app.kubernetes.io/name=tetragon -o jsonpath='{.items[0].metadata.namespace}'"
}
