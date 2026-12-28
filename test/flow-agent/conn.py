#!/usr/bin/env python3
"""Raw agent records of a run that have the given port (or address) at either end, per node.
usage: conn.py <run dir> <port or ip> [more ports/ips: all must match]"""
import json, sys, glob, os, ipaddress
def ip(a):
    if not a: return "-"
    if "ipv4" in a: return str(ipaddress.IPv4Address(a["ipv4"]))
    return "v6"
def flags(f):
    names = [(1,"FIN"),(2,"SYN"),(4,"RST"),(8,"PSH"),(16,"ACK"),(32,"URG"),(64,"ECE"),(128,"CWR"),(256,"SYN_ACK"),(512,"FIN_ACK"),(1024,"RST_ACK")]
    return "|".join(n for b, n in names if f & b) or "-"
want = sys.argv[2:]
for path in sorted(glob.glob(os.path.join(sys.argv[1], "raw", "*.jsonl"))):
    print("== agent", os.path.basename(path)[:-6])
    for line in open(path):
        r = json.loads(line)["record"]
        n, t = r.get("network", {}), r.get("transport", {})
        s, d = ip(n.get("srcAddr")), ip(n.get("dstAddr"))
        ends = {s, d, str(t.get("srcPort", 0)), str(t.get("dstPort", 0))}
        if not all(w in ends for w in want): continue
        x = r.get("xlat")
        print("  %s %-21s > %-21s p%s pk=%s fl=%s if=%s%s%s%s" % (
            r.get("timeFlowEnd", "")[11:23], "%s:%s" % (s, t.get("srcPort", 0)), "%s:%s" % (d, t.get("dstPort", 0)),
            t.get("protocol"), r.get("packets", 0), flags(r.get("flags", 0)),
            ",".join("%s/%s" % (e.get("interface"), "E" if e.get("direction") == "EGRESS" else "I") for e in r.get("dupList", [])),
            " DROP pk=%s cause=%s fl=%s" % (r["pktDropPackets"], r.get("pktDropLatestDropCause"), flags(r.get("pktDropLatestFlags", 0))) if r.get("pktDropPackets") else "",
            " xlat=%s:%s>%s:%s" % (ip(x.get("srcAddr")), x.get("srcPort"), ip(x.get("dstAddr")), x.get("dstPort")) if x else "",
            " dns=%s" % r.get("dnsName") if r.get("dnsId") or r.get("dnsFlags") else ""))
