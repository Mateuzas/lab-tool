"""Local test target for tests/bounty-guard-test.sh (never a real host).

Runs inside the throwaway target container: HTTP on :80 and HTTPS on :443 (certificate from the
test CA, SANs for the fake .test names). Every request is answered with JSON describing what
arrived (method, path, Host, headers), so the test can see exactly what the guard forwarded.
/ip answers with a fixed documentation address (the stubbed egress-IP lookup). Each answer also
says which connection carried it (`conn`: the guard's source port, `local`: the address it reached);
/conns answers how many connections are open right now (BE-33 reuse checks).
Usage: python3 bounty-guard-target.py <certfile> <keyfile> <logfile>
"""

import base64
import http.server
import json
import ssl
import sys
import threading
import time
import urllib.parse

CERT, KEY, LOG = sys.argv[1], sys.argv[2], sys.argv[3]
lock = threading.Lock()
open_conns = [0]


EXPOSED = {"/.git/config": b"[core]\n\trepositoryformatversion = 0\n",
           "/.env": b"APP_ENV=prod\nDB_PASSWORD=FAKE_GUARD_TEST_VALUE\n"}

# A webpack app for recon js (BE-38, CONTRACTS §10.7): a runtime with an 8e3 chunk key whose source
# map lives on other.test outside its /allowed path (the guard refuses it), an entry bundle with a
# source map holding sourcesContent (one path tries to climb out of the tree), and two chunks.
RJS = {
    "/rjs/static/js/runtime.js": b'(()=>{var r={};r.p="/rjs/";r.u=e=>"static/js/"+e+"."+{12:"a1",8e3:"b2"}[e]'
                                 b'+".chunk.js"})();\n//# sourceMappingURL=https://other.test/maps/runtime.js.map\n',
    "/rjs/static/js/main.js": b'fetch("/api/v1/secret-admin");var v="/rjs/visited";\n//# sourceMappingURL=main.js.map\n',
    "/rjs/static/js/main.js.map": json.dumps({"version": 3, "sources": ["webpack://app/./src/App.jsx", "../../../escape.js"],
                                             "sourcesContent": ["el.innerHTML = location.hash; fetch('/api/v1/hidden');\n"
                                                                "fetch('/api/v1/secret-admin'); go('/rjs/visited')",
                                                                "var x = 1"]}).encode(),
    "/rjs/static/js/12.a1.chunk.js": b'var a="/rjs/chunk-route";',
    "/rjs/static/js/8000.b2.chunk.js": b'var b="/rjs/big-chunk";',
    # A Vite + Module Federation app (BE-40) on js4.acme.test: its start page (VITE_HTML) has the module
    # entry and a modulepreload link; the entry imports statically, dynamically, through Vite's preload
    # deps and new URL(), and names two federation remotes (one in scope on app.acme.test, one not).
    "/vite/assets/boot.js": b'console.log("boot")',
    "/vite/assets/index-D1.js": b'const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Dash-D1.js",'
                                b'"assets/Chart-C1.js","assets/Dash-x.css"])))=>i.map(i=>d[i]);'
                                b'import{a as e}from"./shared-S1.js";import*as R from"react";'
                                b'const l=()=>import("./Lazy-L1.js"),d=()=>Y(()=>import("./Dash-D1.js"),__vite__mapDeps([0,1]));'
                                b'new Worker(new URL("./worker-W1.js",import.meta.url),{type:"module"});'
                                b'const remotesMap={"pay":{url:"https://app.acme.test/vite/remote/remoteEntry.js",format:"esm"},'
                                b'"c":{url:"https://community.acme.test/remoteEntry.js",format:"esm"}};',
    "/vite/remote/remoteEntry.js": b'const exposes={"./Button":()=>__federation_import("./__federation_expose_Button-k9.js")'
                                   b'.then(m=>()=>m)};',
}
for _n in ("vendor-B1", "shared-S1", "Lazy-L1", "Dash-D1", "Chart-C1", "worker-W1"):
    RJS["/vite/assets/%s.js" % _n] = b'var r="/vite/%s-route";' % _n.encode()
RJS["/vite/remote/__federation_expose_Button-k9.js"] = b'var r="/vite/button-route";'
VITE_HTML = (b'<!doctype html><html><head><script type="module" crossorigin src="/vite/assets/index-D1.js"></script>'
             b'<link rel="modulepreload" crossorigin href="/vite/assets/vendor-B1.js"></head><body></body></html>')

# Access-control endpoints for the BE-19 check (CONTRACTS §13): sid A = alice, sid B = bob.
AC_A, AC_B = "a" * 20, "b" * 20
ALICE = {"owner": "alice@acme.test", "account": "1000001", "doc": "alice's travel plans for spring"}
BOB = {"owner": "bob@acme.test", "account": "2000002", "doc": "bob keeps different notes here"}


def rest_answer(method, path, cookie, prefer):
    """A PostgREST-like table (BE-29): writes answer 204 with no body unless Prefer asks for
    return=representation; then the changed rows: alice's row 1 for its owner (notes) or for any
    logged-in caller (open_notes, the broken RLS), [] otherwise. /rest/v1/rpc/accept_invites
    answers 1 to anyone logged in, like a function acting on the caller's own invites."""
    sid = "a" if "sid=" + AC_A in cookie else ("b" if "sid=" + AC_B in cookie else None)
    route = path.split("?")[0]
    if route == "/rest/v1/rpc/accept_invites":
        return (200, b"1", {}) if sid else (401, b'{"message":"JWT expired"}', {})
    if route not in ("/rest/v1/notes", "/rest/v1/open_notes") or method not in ("PATCH", "DELETE", "POST"):
        return 404, b"{}", {}
    owns = sid == "a" or (route == "/rest/v1/open_notes" and sid is not None)
    rows = [dict(ALICE, id=1)] if owns else []
    if "return=representation" not in prefer:
        return 204, b"", {}
    hdrs = {"Content-Range": "*/%d" % len(rows)} if "count=exact" in prefer else {}
    return 200, json.dumps(rows).encode(), hdrs


def ac_answer(method, path, cookie):
    sid = "a" if "sid=" + AC_A in cookie else ("b" if "sid=" + AC_B in cookie else None)
    route = path.split("?")[0]
    if route == "/ac/public":
        return 200, json.dumps({"news": "a public post", "id": "7777777"}).encode()
    if sid is None:
        return 401, b'{"error":"log in"}'
    if route == "/ac/idor":                      # any logged-in user gets alice's document
        return 200, json.dumps(ALICE).encode()
    if route == "/ac/protected":
        return (200, json.dumps(ALICE).encode()) if sid == "a" else (403, b'{"error":"not yours"}')
    if route == "/ac/own":
        return 200, json.dumps(ALICE if sid == "a" else BOB).encode()
    if route in ("/ac/write", "/ac/app.js"):
        return 200, json.dumps(ALICE).encode()
    return 404, b"{}"


EMAILS = {"user_alice": "alice@acme.test", "user_bob": "bob@acme.test"}


def jwt(sub, ttl):
    """A fake unsigned JWT made at runtime (no token-shaped literal in the repo: gitleaks)."""
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    t = time.time()
    return ".".join([enc({"alg": "none"}), enc({"sub": sub, "sid": "sess_" + sub[5:], "iat": t, "exp": t + ttl}),
                     "sig%d" % (t * 1000)])


def as_answer(path, auth, cookie=""):
    """BE-43 (bounty-run --as): /as/me and /as/ping need `Authorization: Bearer <JWT>` whose sub is a
    known user (and, when it has one, an exp not passed); the answer echoes the token (and sets it as
    a cookie) so the test sees redaction. BE-44: /as/client (like Clerk's /v1/client) knows the user
    from a `__session` cookie JWT instead. BE-45: /as/v1/client lists both accounts of one browser
    (Clerk multi-session, their last tokens expired); POST /as/sessions/sess_<name>/tokens?ttl=N
    renews: {"object": "token", "jwt": a token for user_<name> living N s}."""
    if path.startswith("/as/v1/client"):
        body = {"response": {"sessions": [{"object": "session", "id": "sess_" + u[5:], "last_active_token": {"jwt": jwt(u, -100)},
                                           "user": {"id": u, "email_addresses": [{"id": "idn_" + u[5:], "email_address": e}]}}
                                          for u, e in sorted(EMAILS.items())]}}
        return 200, json.dumps(body).encode(), {}
    if path.startswith("/as/sessions/"):
        sub = "user_" + path.split("/")[3][5:]
        ttl = float(path.split("ttl=", 1)[1]) if "ttl=" in path else 60
        return (200, json.dumps({"object": "token", "jwt": jwt(sub, ttl)}).encode(), {}) if sub in EMAILS else (404, b"{}", {})
    tok = auth[7:] if auth.startswith("Bearer ") else ""
    if path.startswith("/as/client"):
        tok = dict(p.strip().split("=", 1) for p in cookie.split(";") if "=" in p).get("__session", "")
    try:
        part = tok.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        sub = claims.get("sub") if claims.get("exp", time.time() + 1) > time.time() else None
    except (IndexError, ValueError, AttributeError):
        sub = None
    email = EMAILS.get(sub)
    if not email:
        return 401, b'{"error":"log in"}', {}
    body = {"email": email, "token": tok, "note": "you sent " + tok} if path.startswith(("/as/me", "/as/client")) else {"ok": True, "seen": tok}
    return 200, json.dumps(body).encode(), {"Set-Cookie": "echo=%s; HttpOnly" % tok}


def key_answer(path, key, auth):
    """BE-57 (`ac key`): needs an X-API-Key (BE-67: or Authorization) and echoes it, and a Basic secret decoded, plain,
    URL-encoded and with JSON's \\/, as JSON or an event stream; /as/key/away redirects to another in-scope host."""
    if path == "/as/key/away":
        return 302, b"", {"Location": "https://js2.acme.test/as/key"}
    key = key or auth.partition(" ")[2]
    if not key:
        return 401, b'{"error":"api key"}', {}
    own = base64.b64decode(key).decode().partition(":")[2] if auth.startswith("Basic ") else key
    body = json.dumps({"ok": 1, "sent": key, "own": own, "url": urllib.parse.quote(own, safe="")}).replace("k/", "k\\/") + " " + own
    return 200, ("data: %s\n\n" % body if path.endswith("/stream") else body).encode(), {"X-Echo": key}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        with lock:
            open_conns[0] += 1

    def finish(self):
        with lock:
            open_conns[0] -= 1
        super().finish()

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        status, extra = 200, {}
        if self.path == "/ip":
            body = b"198.51.100.20\n"
            ctype = "text/plain"
        elif self.path == "/go/out":             # BE-75: an in-scope page that sends you to an excluded host
            status, body, ctype = 302, b"", "text/plain"
            extra = {"Location": "https://community.acme.test/landing?sig=s1gned-value"}
        elif self.path == "/conns":
            body = b"%d\n" % open_conns[0]
            ctype = "text/plain"
        elif self.path == "/" and (self.headers.get("Host") or "").split(":")[0] in ("js3.acme.test", "js4.acme.test"):
            body, ctype = VITE_HTML, "text/html"
        elif self.path == "/rjs/bot/app.js":     # BE-42: a bot wall that lets only a browser-ish client in
            ok = "curl/" in (self.headers.get("User-Agent") or "")   # the guard wraps it in the program's UA
            status, extra = (200, {}) if ok else (403, {"cf-mitigated": "challenge"})
            body, ctype = (b'var r="/rjs/bot-route";', "application/javascript") if ok else (b"<html>challenge</html>", "text/html")
        elif self.path in RJS:
            body = RJS[self.path]
            ctype = "application/javascript"
        elif self.path in EXPOSED:              # planted for the BE-20 exposure checks (CONTRACTS §10.6)
            body = EXPOSED[self.path]
            ctype = "text/plain"
        elif self.path.startswith(("/ac/", "/rest/v1/", "/as/")):
            if self.path.startswith("/as/key"):
                status, body, extra = key_answer(self.path, self.headers.get("X-API-Key"), self.headers.get("Authorization") or "")
            elif self.path.startswith("/as/"):
                status, body, extra = as_answer(self.path, self.headers.get("Authorization") or "", self.headers.get("Cookie") or "")
            elif self.path.startswith("/ac/"):
                status, body = ac_answer(self.command, self.path, self.headers.get("Cookie") or "")
            else:
                status, body, extra = rest_answer(self.command, self.path, self.headers.get("Cookie") or "",
                                                  self.headers.get("Prefer") or "")
            ctype = "text/event-stream" if self.path.endswith("/stream") else "application/json"
            with lock, open(LOG, "a") as f:     # so the test can see which session each replay carried
                f.write(json.dumps({"method": self.command, "path": self.path, "auth": self.headers.get_all("Authorization"),
                                    "headers": {k: v for k, v in self.headers.items()}}) + "\n")
        else:
            info = {"method": self.command, "path": self.path, "host": self.headers.get("Host"),
                    "tls": isinstance(self.connection, ssl.SSLSocket),
                    "conn": self.client_address[1], "local": self.connection.getsockname()[0],
                    "headers": {k: v for k, v in self.headers.items()}}
            with lock, open(LOG, "a") as f:
                f.write(json.dumps(info) + "\n")
            body = (json.dumps(info) + "\n").encode()
            ctype = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = _answer

    def log_message(self, *a):
        pass


# BE-41: the human-queue test opens ~20 connections at once; the default listen backlog (5) drops some.
http.server.ThreadingHTTPServer.request_queue_size = 128


def serve(port, tls):
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


threading.Thread(target=serve, args=(80, False), daemon=True).start()
serve(443, True)
