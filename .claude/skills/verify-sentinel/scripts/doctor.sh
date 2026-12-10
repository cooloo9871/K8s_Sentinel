#!/bin/sh
# Read-only. Says whether the verify instance is the one this machine launched
# and whether it is worth driving. Exit 0 only when every line is ok.
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/target.sh"
bad=0
ok()   { echo "ok    $*"; }
fail() { echo "FAIL  $*"; bad=1; }

if t_kubectl "version -o json" >/dev/null 2>&1; then ok "kubectl on $VERIFY_CONTROL"; else fail "kubectl on $VERIFY_CONTROL does not answer"; fi

if [ -z "${VERIFY_IMAGE:-}" ]; then
  fail "no run recorded in $VERIFY_STATE/run.env: nothing was launched from here"
else
  running="$(t_kubectl "-n $VERIFY_NS get deploy sentinel-verify -o jsonpath='{.spec.template.spec.containers[0].image} {.status.readyReplicas}'" 2>/dev/null)"
  case "$running" in
    "$VERIFY_IMAGE 1") ok "sentinel-verify runs $VERIFY_IMAGE and is ready" ;;
    "")                fail "there is no sentinel-verify deployment" ;;
    *)                 fail "sentinel-verify is '$running', expected '$VERIFY_IMAGE 1'" ;;
  esac
fi

code="$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$VERIFY_URL/healthz")"
if [ "$code" = 200 ] || [ "$code" = 204 ]; then ok "$VERIFY_URL/healthz"; else fail "$VERIFY_URL/healthz answered $code"; fi

if me="$(python3 "$here/api.py" GET /api/auth/me 2>/dev/null)" && echo "$me" | grep -q '"username"'; then
  ok "signed in as admin"
else
  fail "cannot sign in to $VERIFY_URL"
fi

if t_kubectl "-n $(t_tetragon_ns) get networkpolicy tetragon-grpc-verify -o name" >/dev/null 2>&1; then
  ok "tetragon-grpc-verify admits the instance to Tetragon"
else
  fail "tetragon-grpc-verify is missing: the instance gets no Tetragon events"
fi

installed="$(t_kubectl "-n $VERIFY_NS get deploy sentinel -o jsonpath='{.spec.template.spec.containers[0].image}'" 2>/dev/null)"
echo "info  the installed Sentinel runs ${installed:-nothing}; it is not the one to drive"
echo "info  evidence: $VERIFY_STATE/evidence/${VERIFY_RUN_ID:-none}"
exit $bad
