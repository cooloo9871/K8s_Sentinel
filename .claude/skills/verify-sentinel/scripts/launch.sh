#!/bin/sh
# Builds the working tree into an image, loads it on every node, and starts a
# second Sentinel (sentinel-verify) beside the installed one. The installed
# Sentinel is not restarted, patched or reconfigured.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../../.." && pwd)"
. "$here/target.sh"

free_gb=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
if [ "$free_gb" -lt 5 ]; then
  echo "launch: only ${free_gb}G free on /. A build needs about 3G. Run: $VERIFY_BUILD image prune -f" >&2
  exit 1
fi

run_id="$(date +%Y%m%d-%H%M%S)"
image="localhost/sentinel:verify-$run_id"
echo "launch: building $image"
if ! $VERIFY_BUILD build -q --build-arg "VERSION=verify-$run_id" -t "$image" "$repo" >"$VERIFY_STATE/build.log" 2>&1; then
  echo "launch: the build failed. Last lines of $VERIFY_STATE/build.log:" >&2
  tail -20 "$VERIFY_STATE/build.log" >&2
  exit 1
fi
# Every build leaves an untagged stage of over 1G behind.
$VERIFY_BUILD image prune -f >/dev/null

for node in $VERIFY_NODES; do
  echo "launch: loading the image on $node"
  $VERIFY_BUILD save "$image" | t_ssh "$node" "$VERIFY_IMPORT_CMD" >/dev/null
done

printf 'VERIFY_RUN_ID=%s\nVERIFY_IMAGE=%s\n' "$run_id" "$image" > "$VERIFY_STATE/run.env"
rm -f "$VERIFY_STATE/cookies.txt"

echo "launch: starting sentinel-verify"
VERIFY_TETRAGON_NS="$(t_tetragon_ns)" python3 "$here/render.py" "$image" "$VERIFY_NODEPORT" | t_apply >/dev/null
t_kubectl "-n $VERIFY_NS rollout status deploy/sentinel-verify --timeout=120s" >/dev/null

# Ready means it answers and takes a sign-in, not that the pod is Running.
i=0
until python3 "$here/api.py" login >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 20 ]; then
    echo "launch: $VERIFY_URL did not take a sign-in. Run doctor.sh." >&2
    exit 1
  fi
  sleep 3
done
sh "$here/seed.sh"
mkdir -p "$VERIFY_STATE/evidence/$run_id"
echo "launch: ready at $VERIFY_URL (admin, password from api.py), run $run_id"
echo "launch: evidence goes in $VERIFY_STATE/evidence/$run_id"
