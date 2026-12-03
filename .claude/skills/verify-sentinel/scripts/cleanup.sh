#!/bin/sh
# Removes what launch.sh and a verification run created: every object labelled
# sentinel.io/verify=true, and the image. Evidence is kept.
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/target.sh"

# One kind per call: a kind the cluster does not have fails the whole call.
t_kubectl "delete ns -l $VERIFY_LABEL --ignore-not-found --timeout=120s"
for kind in deploy svc sa role rolebinding networkpolicy; do
  t_kubectl "delete $kind -A -l $VERIFY_LABEL --ignore-not-found" 2>/dev/null
done
for kind in clusterrole clusterrolebinding; do
  t_kubectl "delete $kind -l $VERIFY_LABEL --ignore-not-found" 2>/dev/null
done
# Cluster-wide policies made through the UI carry no label. A run names them
# verify-*, and that is what is removed here.
for kind in tracingpolicies ciliumclusterwidenetworkpolicies validatingadmissionpolicybindings validatingadmissionpolicies; do
  names="$(t_kubectl "get $kind -o name" 2>/dev/null | grep '/verify-' | tr '\n' ' ')"
  [ -n "$names" ] && t_kubectl "delete $names --ignore-not-found"
done

if [ -n "${VERIFY_IMAGE:-}" ]; then
  for node in $VERIFY_NODES; do
    t_ssh "$node" "$VERIFY_IMAGE_RM_CMD $VERIFY_IMAGE" </dev/null >/dev/null 2>&1 || true
  done
  $VERIFY_BUILD rmi "$VERIFY_IMAGE" >/dev/null 2>&1 || true
  $VERIFY_BUILD image prune -f >/dev/null 2>&1 || true
fi
# A deleted Deployment's pod takes a moment to go.
t_kubectl "wait --for=delete pod -A -l $VERIFY_LABEL --timeout=90s" >/dev/null 2>&1
if ! left="$(t_kubectl "get all,sa,networkpolicy,ns -A -l $VERIFY_LABEL -o name" 2>/dev/null)"; then
  echo "cleanup: could not ask the cluster what is left" >&2; exit 1
fi
if [ -n "$left" ]; then
  echo "cleanup: still there:"; echo "$left"; exit 1
fi
# Last, since the check above still needs the connection these hold.
rm -f "$VERIFY_STATE/run.env" "$VERIFY_STATE/cookies.txt" "$VERIFY_STATE/askpass.sh"
echo "cleanup: done. Evidence kept in $VERIFY_STATE/evidence"
