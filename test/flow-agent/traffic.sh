#!/bin/sh
# Every case, N connections each. One line per connection on stdout:
# case, from, target, local ip, local port, remote ip, remote port, http code, curl exit.
# usage: traffic.sh <cluster name> [N]
N=${2:-5}
C=$1-control-plane; W=$1-worker
ip() { kubectl -n ft get pod $1 -o jsonpath='{.status.podIP}'; }
nip() { kubectl get node $1 -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}'; }
WEBW=$(ip web-w); WEBC=$(ip web-c); LW=$(ip locked-w); LC=$(ip locked-c); NC=$(nip $C); NW=$(nip $W)
FMT='%{local_ip}\t%{local_port}\t%{remote_ip}\t%{remote_port}\t%{http_code}'
go() { # case, from pod, url, [timeout]
  i=0
  while [ $i -lt $N ]; do
    out=$(kubectl -n ft exec $2 -- curl -sk -m ${4:-3} -o /dev/null -w "$FMT" "$3" 2>/dev/null); rc=$?
    printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$out" "$rc"
    i=$((i+1))
  done
}
for from in client-w client-c; do
  go svc-web-w $from http://web-w.ft/hostname
  go svc-web-c $from http://web-c.ft/hostname
  go pod-web-w $from http://$WEBW:8080/hostname
  go pod-web-c $from http://$WEBC:8080/hostname
  go headless-web-w $from http://web-w-hl.ft:8080/hostname
  go headless-web-c $from http://web-c-hl.ft:8080/hostname
  go nodeport-via-c $from http://$NC:30180/hostname
  go nodeport-via-w $from http://$NW:30180/hostname
  go svc-hostnet $from http://host-c.ft/hostname
  go node-hostnet $from http://$NC:18080/hostname
  go apiserver $from https://kubernetes.default.svc/version
  go denied-svc-w $from http://locked-w.ft/hostname 3
  go denied-svc-c $from http://locked-c.ft/hostname 3
  go denied-pod-w $from http://$LW:8080/hostname 3
  go denied-pod-c $from http://$LC:8080/hostname 3
  go refused-web-w $from http://$WEBW:9/ 3
  go refused-web-c $from http://$WEBC:9/ 3
  go nobody-there $from http://10.244.250.250:80/ 2
  go empty-svc $from http://empty.ft/ 3
  go external $from https://1.1.1.1/ 4
  i=0; while [ $i -lt $N ]; do
    for t in web-w web-c; do
      r=$(kubectl -n ft exec $from -- curl -s -m 5 "http://127.0.0.1:8080/dial?host=$t.ft&port=81&protocol=udp&request=hostname&tries=1" 2>/dev/null | tr -d '\n')
      printf 'udp-svc-%s\t%s\t%s\t\t\t\t\t%s\t0\n' "$t" "$from" "udp://$t.ft:81" "$r"
    done
    for t in locked-w:$LW locked-c:$LC; do
      r=$(kubectl -n ft exec $from -- curl -s -m 5 "http://127.0.0.1:8080/dial?host=${t#*:}&port=8081&protocol=udp&request=hostname&tries=1" 2>/dev/null | tr -d '\n')
      printf 'udp-denied-%s\t%s\t%s\t\t\t\t\t%s\t0\n' "${t%%:*}" "$from" "udp://${t#*:}:8081" "$r"
    done
    i=$((i+1)); done
done
go egress-denied-svc-w boxed-w http://web-w.ft/hostname 3
go egress-denied-svc-c boxed-w http://web-c.ft/hostname 3
go egress-denied-pod-w boxed-w http://$WEBW:8080/hostname 3
go egress-denied-pod-c boxed-w http://$WEBC:8080/hostname 3
if kubectl get adminnetworkpolicy fenced-no-web >/dev/null 2>&1; then
  go anp-denied-svc-w fenced-w http://web-w.ft/hostname 3
  go anp-denied-svc-c fenced-w http://web-c.ft/hostname 3
  go anp-denied-pod-c fenced-w http://$WEBC:8080/hostname 3
  i=0; while [ $i -lt $N ]; do
    for t in web-w web-c; do
      r=$(kubectl -n ft exec fenced-w -- curl -s -m 5 "http://127.0.0.1:8080/dial?host=$t.ft&port=81&protocol=udp&request=hostname&tries=1" 2>/dev/null | tr -d '\n')
      printf 'udp-anp-denied-%s\t%s\t%s\t\t\t\t\t%s\t0\n' "$t" fenced-w "udp://$t.ft:81" "$r"
    done; i=$((i+1)); done
fi
for from in host-w host-c; do
  go hostnet-to-svc-web-w $from http://web-w.ft/hostname
  go hostnet-to-svc-web-c $from http://web-c.ft/hostname
  go hostnet-to-pod-web-w $from http://$WEBW:8080/hostname
  go hostnet-to-pod-web-c $from http://$WEBC:8080/hostname
  go hostnet-denied-svc-w $from http://locked-w.ft/hostname 3
  go hostnet-denied-svc-c $from http://locked-c.ft/hostname 3
done
# From outside the cluster.
for n in c:$NC w:$NW; do
  i=0; while [ $i -lt $N ]; do
    out=$(curl -s -m 3 -o /dev/null -w "$FMT" http://${n#*:}:30180/hostname); rc=$?
    printf '%s\t%s\t%s\t%s\t%s\n' "outside-nodeport-via-${n%%:*}" outside "http://${n#*:}:30180/hostname" "$out" "$rc"
    i=$((i+1)); done
done
