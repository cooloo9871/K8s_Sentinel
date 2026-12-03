#!/usr/bin/env python3
"""Calls the verify instance's HTTP API as admin.

Usage:
  api.py login                     sign in (sets the password on a fresh instance)
  api.py METHOD PATH [BODY]        BODY is JSON, or @file holding JSON

Prints the HTTP status on stderr and the response body on stdout, and exits 0
for a status below 400. The session is kept in $VERIFY_STATE/cookies.txt.

The UI is the user path. Use this to set a scene, to read state back, and for
what the UI cannot show (a refusal's status code, another account's view), not
in place of driving the page.
"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

URL = os.environ.get("VERIFY_URL")
STATE = os.environ.get("VERIFY_STATE", os.path.expanduser("~/.cache/sentinel-verify"))
# A fresh instance has admin/admin and refuses everything until it is changed.
PASSWORD = os.environ.get("VERIFY_ADMIN_PASSWORD", "Verify-Sentinel-1!")
if not URL:
    sys.exit("api.py: VERIFY_URL is not set. Run it as: . scripts/target.sh && python3 scripts/api.py ...")

jar = http.cookiejar.MozillaCookieJar(os.path.join(STATE, "cookies.txt"))
try:
    jar.load(ignore_discard=True)
except OSError:
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data=data, method=method,
                                 headers={"Origin": URL, "Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=60) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def login(username="admin", password=PASSWORD):
    code, text = call("POST", "/api/auth/login", {"username": username, "password": password})
    if code != 200 and username == "admin":
        code, text = call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
        if code == 200:
            call("PUT", "/api/users/admin/password", {"currentPassword": "admin", "password": password})
            code, text = call("POST", "/api/auth/login", {"username": "admin", "password": password})
    jar.save(ignore_discard=True)
    return code, text


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "login":
        code, text = login(*sys.argv[2:4])
    else:
        if len(sys.argv) < 3:
            sys.exit(__doc__)
        method, path = sys.argv[1].upper(), sys.argv[2]
        body = None
        if len(sys.argv) > 3:
            raw = sys.argv[3]
            body = json.load(open(raw[1:])) if raw.startswith("@") else json.loads(raw)
        code, text = call(method, path, body)
        if code == 401:
            login()
            code, text = call(method, path, body)
        jar.save(ignore_discard=True)
    print(code, file=sys.stderr)
    print(text)
    sys.exit(0 if code < 400 else 1)


if __name__ == "__main__":
    main()
