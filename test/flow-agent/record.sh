#!/bin/sh
# One recorded run: starts the recorder, waits for both agents to send, runs
# the cases, and writes down the cluster's addresses. setup.sh comes first.
# usage: record.sh <cluster name> <recorder address the nodes reach> <recorder port> <out dir> [connections per case]
D=$(cd "$(dirname "$0")" && pwd)
OUT=$4; mkdir -p $OUT/raw
(cd $D/../.. && go build -o $OUT/recorder ./test/flow-agent/recorder) || exit 1
$OUT/recorder $2:$3 $OUT/raw & REC=$!
trap "kill $REC" EXIT
kubectl -n sentinel-system rollout restart ds/sentinel-flow-agent >/dev/null
kubectl -n sentinel-system rollout status ds/sentinel-flow-agent --timeout=180s >/dev/null
n=0; until [ $(ls $OUT/raw | wc -l) -ge 2 ] || [ $n -gt 60 ]; do sleep 2; n=$((n+1)); done
sleep 10
kubectl get pods,services,nodes -A -o json > $OUT/cluster.json
$D/traffic.sh $1 ${5:-5} > $OUT/truth.tsv
sleep 20
wc -l $OUT/raw/* $OUT/truth.tsv
