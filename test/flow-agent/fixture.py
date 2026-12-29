#!/usr/bin/env python3
"""Makes a replayable fixture of a recorded run: the addresses of the cluster,
the agents' records that touch the scenario, in the order they arrived, and
what was really connected.
usage: fixture.py <run dir> <out dir>"""
import json, sys, glob, os, gzip, ipaddress
run, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
items = json.load(open(os.path.join(run, "cluster.json")))["items"]
keep, interesting = [], set()
for o in items:
    k, m, s, st = o["kind"], o["metadata"], o.get("spec", {}), o.get("status", {})
    if k == "Pod":
        keep.append({"kind": k, "metadata": {"name": m["name"], "namespace": m["namespace"], "labels": m.get("labels", {})},
                     "spec": {"nodeName": s.get("nodeName", ""), "hostNetwork": s.get("hostNetwork", False),
                              "containers": [{"name": c["name"], "ports": c.get("ports", [])} for c in s["containers"]]},
                     "status": {"phase": st.get("phase"), "podIP": st.get("podIP", ""), "hostIP": st.get("hostIP", "")}})
        if not s.get("hostNetwork") and (m["namespace"] == "ft" or m.get("labels", {}).get("k8s-app") == "kube-dns"):
            interesting.add(st.get("podIP"))
    elif k == "Service":
        keep.append({"kind": k, "metadata": {"name": m["name"], "namespace": m["namespace"]},
                     "spec": {"clusterIP": s.get("clusterIP", ""), "type": s.get("type", "")}})
        if m["namespace"] == "ft" or m["name"] in ("kubernetes", "kube-dns"):
            interesting.add(s.get("clusterIP"))
    elif k == "Node":
        ann = {a: v for a, v in m.get("annotations", {}).items() if a.startswith(("k8s.ovn.org/", "projectcalico.org/", "flannel."))}
        keep.append({"kind": k, "metadata": {"name": m["name"], "annotations": ann},
                     "spec": {"podCIDR": s.get("podCIDR", ""), "podCIDRs": s.get("podCIDRs", [])},
                     "status": {"addresses": st.get("addresses", [])}})
json.dump({"items": keep}, open(os.path.join(out, "cluster.json"), "w"), separators=(",", ":"))
truth = [l.rstrip("\n").split("\t") for l in open(os.path.join(run, "truth.tsv"))]
ports = {int(t[4]) for t in truth if len(t) > 4 and t[4].isdigit() and t[4] != "0"}
fixed = {30180, 18080, 6443, 9}
def ip(a):
    return str(ipaddress.IPv4Address(a["ipv4"])) if a and "ipv4" in a else ""
recs = []
for path in glob.glob(os.path.join(run, "raw", "*.jsonl")):
    for line in open(path):
        j = json.loads(line)
        r = j["record"]
        n, t, x = r.get("network", {}), r.get("transport", {}), r.get("xlat", {})
        ends = {ip(n.get("srcAddr")), ip(n.get("dstAddr")), ip(x.get("srcAddr")), ip(x.get("dstAddr"))}
        pp = {t.get("srcPort", 0), t.get("dstPort", 0)}
        if ends & interesting or pp & ports or pp & fixed:
            recs.append((j["received"], line))
recs.sort(key=lambda p: p[0])
with gzip.GzipFile(os.path.join(out, "records.jsonl.gz"), "w", mtime=0) as f:
    for _, line in recs:
        f.write(line.encode())
open(os.path.join(out, "truth.tsv"), "w").write("".join(open(os.path.join(run, "truth.tsv"))))
print(len(recs), "records", os.path.getsize(os.path.join(out, "records.jsonl.gz")), "bytes")
