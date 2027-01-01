"""BE-35: the redacting MCP proxy in front of Burp (host/burp_redact_mcp.py). Local only."""
import html
import json
import os
import queue
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "host"))
import burp_redact_mcp as br  # noqa: E402
import ac_core  # noqa: E402  (both on the path via burp_redact_mcp)
import redact_core as rc  # noqa: E402

FAKE_JWT = ".".join(['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJ0ZXN0In0', 'c2lnbmF0dXJl'])  # assembled at runtime so secret scanners don't flag the fixture
REQUEST = ("GET /api/me?id=42&access_token=SECRET1&lang=en HTTP/1.1\r\nHost: app.example.test\r\n"
           "Cookie: sid=SECRET2; theme=dark\r\nX-Csrf-Token: SECRET3\r\nAccept: */*\r\n\r\n")
RESPONSE = ("HTTP/1.1 200 OK\r\nSet-Cookie: sid=SECRET4; HttpOnly\r\nContent-Type: application/json\r\n"
            "\r\n{\"email\":\"a@example.test\",\"token\":\"SECRET5\",\"id\":42}")


class Scrub(unittest.TestCase):
    """BE-43: the guard's redaction of bounty-run --as answers."""
    def test_injected_values_and_tokens(self):
        val = "s3ss10n-" + "v" * 12
        out = rc.scrub('{"note":"you are %s","access_token":"t0k","jwt":"%s"}\nset-cookie: sid=%s' % (val, FAKE_JWT, val),
                       ["sid=" + val, val, "short"])
        for leak in (val, "t0k", FAKE_JWT):
            self.assertNotIn(leak, out)
        self.assertIn('"note": "you are [redacted]"', out)

    def test_encoded_forms(self):
        val = "k/" + "v" * 12
        self.assertNotIn("v" * 12, rc.scrub("%s k%%2F%s k\\/%s" % (val, val[2:], val[2:]), [val]))
        val = "k+/" + "v" * 12 + "\"\\&=="
        for text in (val, "k%2b%2f" + "v" * 12 + "%22%5C%26%3D%3d", json.dumps(val), json.dumps(val).replace("/", "\\/"),
                     "k\\u002B/" + "v" * 12 + "\\u0022\\u005c\\u0026==", html.escape(val), "k&#43;&#x2F;" + "v" * 12 + "&#34;\\&#38;=="):
            self.assertNotIn("v" * 12, rc.scrub(text, [val]), text)
        self.assertEqual(rc.scrub("k-/" + val[3:], [val]), "k-/" + val[3:])

    def test_a_hostile_answer_is_quick(self):
        val, t = "a\\\\%%//&&\"\"" * 20, time.monotonic()
        rc.scrub("a" + "\\" * 200000 + "a%25" * 50000, [val])
        self.assertLess(time.monotonic() - t, 5)

    def test_api_key_header_names_are_hidden(self):
        """Every header name `ac key` accepts (BE-57) is one the redaction knows."""
        for name in ("X-API-Key", "x-api-key", "X-Auth-Token", "X-Token", "X-My-Session", "Authorization: Basic", "Authorization: Bearer"):
            self.assertTrue(ac_core.KEY_HEADER.fullmatch(name), name)
            self.assertNotIn("v3ry", rc.scrub("%s: v3ry-secret" % name))

    def test_short_values_left(self):
        self.assertEqual(rc.scrub("dark mode", ["dark"]), "dark mode")


class Links(unittest.TestCase):
    """BE-74: signed and one-time values in addresses, and a hook address's key in the path."""
    KEY = "xB3" * 8

    def test_hidden(self):
        for text in ("Location: https://app.acme.test/in?user=7&sig=%s&expires=9", "/in?signature=%s", "/in?authKey=%s", "/in?ticket=ST-1-%s",
                     "/a.png?X-Amz-Credential=A&X-Amz-Signature=%s", '{"url": "/in?a=1\\u0026sig=%s"}', 'x = "/in?a=1\\u0026reset_token=%s"',
                     '<a href="/in?a=1&amp;sig=%s">', "/go?next=%%2Fin%%3Fsig%%3D%s", '{"lines_url": "https://api.acme.test/integrations/%s/rooms/1/lines"}',
                     'x "https:\\/\\/api.acme.test\\/integrations\\/%s\\/rooms"', "https://hooks.acme.test/services/T0AAAA1/B0AAAA2/%s",
                     "/api/webhooks/123456789012345678/%s", "See https://acme.test/hooks/%s.", "/go?to=%%2Fintegrations%%2F%s%%2Frooms"):
            for out in (rc.redact(text % self.KEY), rc.scrub(text % self.KEY)):
                self.assertNotIn(self.KEY, out, text)
                self.assertEqual(rc.redact(out), out)
        self.assertEqual(ac_core.redact_url("https://acme.test/hooks/%s/x?id=7" % self.KEY), "https://acme.test/hooks/***/x?id=7")

    def test_what_a_hunter_needs_stays(self):
        for text in ("/x?page_token=abc123&nextPageToken=k9&ticket=4812&design=big", "/integrations/9f1c2d3e-0000-4000-8000-00000000000a/rooms",
                     "/integrations/64b7f0c2a1d3e4f5a6b7c8d9/rooms", "/webhooks/123456789012345678/edit", "/integrations/google-calendar-settings-v2",
                     "/integrations/getCustomerDataV2", "/integrations/assets/main.4f3a9b2c1d0e8f7a6b5c.js", "/users/" + self.KEY):
            self.assertEqual(rc.redact(text), text)

    def test_a_hostile_answer_is_quick(self):
        t = time.monotonic()
        for text in ("/hooks/" * 40000, "/hooks/" + "a1" * 100000, "/hooks" + "/a-1" * 50000, "&" + "a-" * 100000, "/hooks/" + "1" * 200000):
            rc.redact(text)
        self.assertLess(time.monotonic() - t, 5)


class OneTimeLinks(unittest.TestCase):
    """BE-78: an invitation or reset link's key in the path. Hidden in the log, evidence and reports, not in an answer to Claude."""
    KEYS = ("0a1b2c3d4e5f60718293a4b5c6d7e8f9", "c5nabc-0a1b2c3d4e5f60718293a4b5c6d7e8f9", "V1StGXR8_Z5jdHi6B-myT", "ImZvbyI.YxY2Zw.k3JhQz9_dLmN0pQr",
            "0A1B2C3D4E5F60718293A4B5C6D7E8F9", "BAhJIgZ7Im9%3D%3D--0a1b2c3d4e5f60718293", "xB3" * 8)

    def test_hidden(self):
        for key in self.KEYS:
            for text in ("https://app.acme.test/42/invitations/%s/accept", "/reset/MQ/%s/", "/password-reset/%s", "/join/%s?from=mail", "/Account/ConfirmEmail/%s",
                         "/verify/9f1c2d3e-0000-4000-8000-00000000000a/%s", "/email/unsubscribe/%s", '{"u": "https:\\/\\/a.test\\/invite\\/%s"}',
                         "/go?to=%%2Fjoin%%2F%s%%2Fx", "/users/activate/%s", "/magic-link/%s", "see https://a.test/invite/%s."):
                out = rc.once(text % key)
                self.assertEqual(out, text % rc.R, text)
                self.assertEqual(rc.once(out), out)
                self.assertIn(key, rc.scrub(text % key))
        self.assertEqual(ac_core.redact_url("https://a.test/join/%s?id=7" % self.KEYS[0]), "https://a.test/join/***?id=7")

    def test_what_a_hunter_needs_stays(self):
        for text in ("/invitations/9f1c2d3e-0000-4000-8000-00000000000a/accept", "/invitations/64b7f0c2a1d3e4f5a6b7c8d9", "/invitations/123456789012345678901234/edit",
                     "/join/our-community-of-hunters-2026", "/join/Product-Meetup-Vilnius-2026", "/verify/two-factor-authentication", "/users/" + self.KEYS[0],
                     "/presets/" + self.KEYS[0], "/verify/static/main.4f3a9b2c1d0e8f7a6b5c.js", "/verify/%s/static/js/main.js" % self.KEYS[0], "/reset/getCustomerDataV2"):
            self.assertEqual(rc.once(text), text)
            self.assertEqual(ac_core.redact_url(text), text)

    def test_a_hostile_answer_is_quick(self):
        t = time.monotonic()
        for text in ("/join/" * 40000, "/join/" + "a1" * 100000, "/join" + "/a-1" * 50000, "/" + "join" * 50000, ("/join/" + self.KEYS[0]) * 5000,
                     "/join/" + "a" * 200000, "/join/" + "1." * 100000, "/join/" + "1" * 200000):
            rc.once(text)
        self.assertLess(time.monotonic() - t, 5)


class Redactor(unittest.TestCase):
    def test_headers(self):
        out = br.redact_plain("GET / HTTP/1.1\r\ncookie: a=b\r\nAuthorization: Bearer x\r\n"
                              "Proxy-Authorization: Basic y\r\nX-XSRF-TOKEN: z\r\nX-Auth-Token: t\r\n"
                              "X-Amz-Session: s\r\nX-Api-Key: k\r\nX-Session-Expires-In: 3600\r\n")
        for name in ("cookie", "Authorization", "Proxy-Authorization", "X-XSRF-TOKEN",
                     "X-Auth-Token", "X-Amz-Session", "X-Api-Key"):
            self.assertIn(name + ": [redacted]\r\n", out)
        for secret in ("a=b", "Bearer", "Basic", ": z", ": t", ": s", ": k"):
            self.assertNotIn(secret, out)
        self.assertIn("X-Session-Expires-In: 3600", out)

    def test_escaped_headers(self):
        out = br.redact_plain(r'"GET / HTTP/1.1\r\nCookie: a=\"b\"; c=d\r\nHost: h\r\n"')
        self.assertEqual(out, r'"GET / HTTP/1.1\r\nCookie: [redacted]\r\nHost: h\r\n"')

    def test_broken_burp_json_falls_back(self):
        # Burp can emit an item json can't decode (bad \\u escape): still redacted as escaped text.
        text = r'{"request":"GET /?token=T1 HTTP/1.1\r\nCookie: c=T2\r\n\r\n{\"jwt\":\"T3\"}\u12","notes":""}'
        out = br.redact(text)
        for secret in ("T1", "T2", "T3"):
            self.assertNotIn(secret, out)
        self.assertIn(r"\r\nCookie: [redacted]\r\n", out)

    def test_query_and_form(self):
        out = br.redact_plain("/x?Access_Token=a&refresh_token=b&id_token=c&page=2\n"
                              "username=me&password=hunter2&_csrf=q&sessionid=s&apikey=k&jwt=j")
        self.assertEqual(out, "/x?Access_Token=[redacted]&refresh_token=[redacted]&id_token=[redacted]"
                              "&page=2\nusername=me&password=[redacted]&_csrf=[redacted]"
                              "&sessionid=[redacted]&apikey=[redacted]&jwt=[redacted]")

    def test_oauth_code_only_in_callbacks(self):
        self.assertEqual(br.redact_plain("/oauth/callback?code=abc&state=xyz"),
                         "/oauth/callback?code=[redacted]&state=xyz")
        self.assertEqual(br.redact_plain("/promo?code=SUMMER"), "/promo?code=SUMMER")

    def test_json_body(self):
        out = br.redact_plain('{"user":"a","Password": "p\\"w", "api_key":123, "token":null, "n":1}')
        self.assertEqual(out, '{"user":"a","Password": "[redacted]", "api_key":"[redacted]", '
                              '"token":"[redacted]", "n":1}')

    def test_jwt(self):
        self.assertEqual(br.redact_plain("seen " + FAKE_JWT + " here"), "seen [redacted-jwt] here")

    def test_nothing_else_altered(self):
        text = ("POST /api/v1/files?id=42&sort=name HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n"
                "\r\nhello world, token is not a key here; tokens=3 {\"name\":\"x\"}")
        self.assertEqual(br.redact_plain(text), text)
        self.assertEqual(br.redact("Reached end of items"), "Reached end of items")

    def test_burp_json_items(self):
        items = [{"request": REQUEST, "response": RESPONSE, "notes": ""}] * 2
        out = br.redact("\n\n".join(json.dumps(i) for i in items))
        for n in range(1, 6):
            self.assertNotIn("SECRET%d" % n, out)
        decoded = [json.loads(chunk) for chunk in out.split("\n\n")]
        self.assertIn("\r\nCookie: [redacted]\r\n", decoded[0]["request"])
        self.assertIn("\r\nSet-Cookie: [redacted]\r\n", decoded[1]["response"])
        self.assertIn("lang=en", decoded[0]["request"])
        self.assertIn('"email":"a@example.test"', decoded[0]["response"])

    def test_fail_closed(self):
        pending = {1: "tools/call", 2: "tools/call", 3: "resources/read"}
        img = br.filter_message({"jsonrpc": "2.0", "id": 1, "result": {"content": [
            {"type": "image", "data": "x"}]}}, pending)
        bad = br.filter_message({"jsonrpc": "2.0", "id": 2, "result": "Cookie: a"}, pending)
        res = br.filter_message({"jsonrpc": "2.0", "id": 3, "result": {"contents": [
            {"text": "Cookie: a"}]}}, pending)
        for out in (img, bad, res):
            self.assertIn("error", out)
            self.assertNotIn("Cookie", json.dumps(out))
        self.assertIsNone(br.filter_message({"jsonrpc": "2.0", "method": "notifications/message",
                                             "params": {"data": "Cookie: a"}}, {}))


class FakeBurp(BaseHTTPRequestHandler):
    """Legacy MCP-over-SSE like Burp's extension: GET / streams, POST /message?sessionId=…"""
    events = queue.Queue()

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(b"event: endpoint\ndata: /message?sessionId=t1\n\n")
        self.wfile.flush()
        while True:
            msg = self.events.get()
            self.wfile.write(b"event: message\ndata: " + json.dumps(msg).encode() + b"\n\n")
            self.wfile.flush()

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(202)
        self.send_header("Content-Length", "8")
        self.end_headers()
        self.wfile.write(b"Accepted")
        if "id" not in msg:
            return
        method = msg["method"]
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "burp-suite", "version": "fake"}}
        elif method == "tools/list":
            result = {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in
                                ("get_proxy_http_history_regex", "send_http1_request", "url_decode")]}
        else:
            item = json.dumps({"request": REQUEST, "response": RESPONSE, "notes": ""})
            result = {"content": [{"type": "text", "text": item}], "isError": False}
        self.events.put({"jsonrpc": "2.0", "id": msg["id"], "result": result})


class EndToEnd(unittest.TestCase):
    def test_history_search_redacted(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeBurp)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = dict(os.environ, BURP_MCP_URL="http://127.0.0.1:%d" % server.server_port)
        proc = subprocess.Popen([sys.executable, "-B", os.path.join(ROOT, "host", "burp_redact_mcp.py")],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        self.addCleanup(server.shutdown)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdin.close(), proc.stdout.close()))

        def rpc(msg):
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline()) if "id" in msg else None

        init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "burp-suite")
        rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = [t["name"] for t in rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]]
        self.assertEqual(tools, ["get_proxy_http_history_regex", "url_decode"])
        blocked = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": "send_http1_request", "arguments": {}}})
        self.assertIn("error", blocked)
        found = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "get_proxy_http_history_regex", "arguments": {"regex": "a@example", "count": 5}}})
        text = found["result"]["content"][0]["text"]
        self.assertIn("Cookie: [redacted]", json.loads(text)["request"])
        self.assertIn("a@example.test", text)
        for n in range(1, 6):
            self.assertNotIn("SECRET%d" % n, json.dumps(found))


if __name__ == "__main__":
    unittest.main()
