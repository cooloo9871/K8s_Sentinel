#!/bin/sh
# reach.sh FROM PORT: whether pod FROM in verify-ws can open http://web:PORT.
# Prints "FROM -> web:PORT OK" or "... BLOCKED". The side-effect check for a
# network policy: what the cluster does, not what the page says.
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/target.sh"
from="$1"; port="${2:-80}"
ip="$(t_kubectl "-n $VERIFY_WS get pod web -o jsonpath='{.status.podIP}'")"
if t_kubectl "-n $VERIFY_WS exec $from -- wget -q -T 3 -O /dev/null http://$ip:$port" >/dev/null 2>&1; then
  echo "$from -> web:$port OK"
else
  echo "$from -> web:$port BLOCKED"
fi
