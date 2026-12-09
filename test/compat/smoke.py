#!/usr/bin/env python3
"""Checks that a freshly installed Sentinel still reads what the tools beside it produce.

Run by .github/workflows/compat.yml against a throwaway cluster holding the
newest release of each tool. It makes one of each thing Sentinel reads happen
(a process a tracing policy watches, a connection, a connection a network
policy refuses, an image scan) and waits for Sentinel to show it.

  SENTINEL_URL       where the console answers, e.g. http://localhost:8080
  SENTINEL_PASSWORD  admin's password; a fresh install is given this one

kubectl must reach the cluster. Everything made is in the namespace
sentinel-compat or named compat-*, and is removed at the end.
"""
import http.cookiejar
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

URL = os.environ["SENTINEL_URL"].rstrip("/")
PASSWORD = os.environ.get("SENTINEL_PASSWORD", "Compat-Sentinel-1!")
NS = "sentinel-compat"
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.53"

SCENE = f"""
apiVersion: v1
kind: Namespace
metadata:
  name: {NS}
---
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: {NS}
  labels:
    app: web
spec:
  containers:
    - name: web
      image: {IMAGE}
      args:
        - netexec
        - --http-port=8080
---
apiVersion: v1
kind: Pod
metadata:
  name: client
  namespace: {NS}
  labels:
    app: client
spec:
  containers:
    - name: client
      image: {IMAGE}
      args:
        - pause
---
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: compat-exec
spec:
  kprobes:
    - call: security_bprm_check
      syscall: false
      args:
        - index: 0
          type: string
          resolve: filename
      selectors:
        - matchNamespaces:
            - namespace: Pid
              operator: NotIn
              values:
                - host_ns
"""

DENY = f"""
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: compat-deny
  namespace: {NS}
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: nobody
"""

opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data=data, method=method,
                                 headers={"Origin": URL, "Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=60) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def get(path):
    code, text = call("GET", path)
    if code != 200:
        raise RuntimeError(f"GET {path}: {code} {text[:200]}")
    return json.loads(text)


def kubectl(*args, stdin=None, check=True):
    r = subprocess.run(("kubectl",) + args, input=stdin, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


def login():
    code, _ = call("POST", "/api/auth/login", {"username": "admin", "password": PASSWORD})
    if code != 200:
        # A fresh install: admin/admin, and nothing else answers until it is changed.
        code, text = call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
        if code != 200:
            sys.exit(f"sign-in failed: {code} {text[:200]}")
        call("PUT", "/api/users/admin/password", {"currentPassword": "admin", "password": PASSWORD})
        code, text = call("POST", "/api/auth/login", {"username": "admin", "password": PASSWORD})
        if code != 200:
            sys.exit(f"sign-in after the password change failed: {code} {text[:200]}")


def connect(port=8080):
    ip = kubectl("-n", NS, "get", "pod", "web", "-o", "jsonpath={.status.podIP}")
    r = subprocess.run(["kubectl", "-n", NS, "exec", "client", "--", "/agnhost", "connect", f"{ip}:{port}", "--timeout=3s"],
                       capture_output=True, text=True)
    return r.returncode == 0


failed = []


def check(name, seen, timeout, act=None):
    """Waits for seen() to return something, doing act() again before each look."""
    deadline = time.time() + timeout
    last = None
    while True:
        try:
            if act:
                act()
            got = seen()
            if got:
                print(f"ok    {name}: {got}", flush=True)
                return True
        except Exception as e:  # the console or the cluster not answering yet
            last = e
        if time.time() > deadline:
            print(f"FAIL  {name}" + (f": {last}" if last else ""), flush=True)
            failed.append(name)
            return False
        time.sleep(5)


def sources_connected():
    sources = get("/api/ingestion/health")["sources"]
    nodes = kubectl("get", "nodes", "-o", "jsonpath={.items[*].metadata.name}").split()
    tetragon = {s["name"] for s in sources if s["kind"] == "tetragon" and s["connected"]}
    flows = [s["kind"] for s in sources if s["kind"] != "tetragon" and s["connected"]]
    if set(nodes) <= tetragon and flows:
        return f"Tetragon on {len(tetragon)} nodes, {', '.join(flows)}"


def process_event():
    for e in get("/api/security-events?limit=200"):
        if e.get("namespace") == NS and e.get("pod") == "client" and e.get("policyName") == "compat-exec" \
                and e.get("binary", "").endswith("agnhost"):
            return f"{e['binary']} in {e['pod']}/{e.get('container')}"


def edge(blocked):
    def seen():
        for e in get("/api/network-topology")["edges"]:
            if e["source"] == f"{NS}/client" and e["target"] == f"{NS}/web" and bool(e.get("blocked")) == blocked:
                ports = [f"{p['port']}/{p.get('protocol')}" for p in e.get("ports") or []]
                if "8080/TCP" in ports:
                    return f"client -> web {ports}"
    return seen


def denial_event():
    for e in get("/api/security-events?limit=200"):
        if e.get("namespace") == NS and e.get("action") == "deny" and e.get("policyName") == "compat-deny":
            return f"{e.get('function')} by {e['policyName']}, {e.get('netDest')}"


def image_scanned():
    for w in get("/api/vulnerabilities").get("workloads") or []:
        for i in w.get("images") or []:
            if i.get("scanned"):
                return f"{w['namespace']}/{w['name']} {i['image'].split('@')[0]}"


def main():
    login()
    try:
        kubectl("apply", "-f", "-", stdin=SCENE)
        kubectl("-n", NS, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=300s")
        check("Tetragon and the flow source are connected", sources_connected, 180)
        check("a process a tracing policy watches is a Security Event", process_event, 120, act=connect)
        check("a connection is drawn on the Network Topology", edge(False), 120, act=connect)
        kubectl("apply", "-f", "-", stdin=DENY)
        check("a refused connection is drawn as blocked", edge(True), 120, act=connect)
        check("the refusal is a Security Event that names its policy", denial_event, 60)
        check("an image scan is read", image_scanned, 900)
    finally:
        kubectl("delete", "namespace", NS, "--wait=false", check=False)
        kubectl("delete", "tracingpolicy", "compat-exec", check=False)
    if failed:
        sys.exit(f"{len(failed)} failed: " + "; ".join(failed))
    print("all passed")


if __name__ == "__main__":
    main()
