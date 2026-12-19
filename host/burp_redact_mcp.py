#!/usr/bin/env python3
"""Redacting stdio MCP proxy in front of Burp's MCP server (BE-35, stdlib only).

hunter/.mcp.json starts this instead of talking to Burp directly, so session cookies, CSRF tokens
and other credentials in proxy history never reach the copilot's context. Burp's extension speaks
legacy MCP-over-SSE: GET <base> streams events, the first one (`endpoint`) names the POST URL.
Every tools/call result is redacted; anything that can't be redacted becomes an error (fail closed).
"""
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("BURP_MCP_URL", "http://127.0.0.1:9876")

# Request-sending and config tools: also denied in hunter/.claude/settings.json (defence in depth).
BLOCKED_TOOLS = {
    "send_http1_request", "send_http2_request", "create_repeater_tab", "create_repeater_tab_http2",
    "send_to_intruder", "set_project_options", "set_user_options", "set_task_execution_engine_state",
    "set_proxy_intercept_state", "set_active_editor_contents",
}
# Server notifications worth relaying; anything else (e.g. logging) could carry raw data.
RELAY_NOTIFICATIONS = {"notifications/tools/list_changed", "notifications/progress",
                       "notifications/cancelled"}

R = "[redacted]"
_HEADER = re.compile(
    r"((?:^|[\r\n]|\\[rn])[ \t]*)"  # line start; also an escaped \r or \n inside JSON-ish text
    r"(cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-[\w-]*?(?:token|session))"
    r"[ \t]*:(?:\\[^rn]|[^\r\n\\])*",  # value up to the line end, escaped or real
    re.I | re.M)
_KEYS = (r"access_token|refresh_token|id_token|token|session|sessionid|session_id|csrf|_csrf|"
         r"csrf_token|xsrf_token|csrfmiddlewaretoken|authenticity_token|jwt|api_key|apikey|"
         r"client_secret|password|passwd")
_PARAM = re.compile(r"(?<![\w.-])(" + _KEYS + r")=[^&\s\"'#<>\\;,]*", re.I)
_CODE = re.compile(r"(?<![\w.-])(code)=[^&\s\"'#<>\\;,]*", re.I)
_OAUTH = re.compile(r"state=|oauth|callback|authorize|redirect_uri", re.I)
_JSONKEY = re.compile(
    r"(\\?[\"'])(" + _KEYS + r")\1(\s*:\s*)"
    r"(?:(\\?\")(?:\\.|[^\"\\])*\"?|[^,{}\[\]\s\"]+)", re.I)  # quoted string or bare number/literal
_JWT = re.compile(r"eyJ[\w-]*\.[\w-]+\.[\w-]*")
_LINE_END = re.compile(r"[\r\n]|\\[rn]")


def _code(m):
    s = m.string
    start = max(s.rfind("\n", 0, m.start()), s.rfind("\\n", 0, m.start()))
    end = _LINE_END.search(s, m.end())
    line = s[start + 1:end.start() if end else len(s)]
    return m.group(1) + "=" + R if _OAUTH.search(line) else m.group(0)


def _jsonkey(m):
    q = m.group(4)
    value = q + R + q if q else '"' + R + '"'
    return m.group(1) + m.group(2) + m.group(1) + m.group(3) + value


def redact_plain(text):
    text = _HEADER.sub(lambda m: m.group(1) + m.group(2) + ": " + R, text)
    text = _JSONKEY.sub(_jsonkey, text)
    text = _PARAM.sub(lambda m: m.group(1) + "=" + R, text)
    text = _CODE.sub(_code, text)
    return _JWT.sub("[redacted-jwt]", text)


def _walk(obj):
    if isinstance(obj, str):
        return redact_plain(obj)
    if isinstance(obj, list):
        return [_walk(v) for v in obj]
    if isinstance(obj, dict):
        return {k: (R if re.fullmatch(_KEYS, str(k), re.I) and not isinstance(v, (dict, list))
                    else _walk(v)) for k, v in obj.items()}
    return obj


_JSON_START = re.compile(r"(?:^|(?<=\n))[{\[]")


def redact(text):
    """Burp returns history items as JSON objects (raw requests escaped inside), one per line
    block: decode those so headers are matched on real lines, redact the rest as plain text."""
    out, pos, dec = [], 0, json.JSONDecoder()
    for m in _JSON_START.finditer(text):
        if m.start() < pos:
            continue
        try:
            obj, end = dec.raw_decode(text, m.start())
        except ValueError:
            continue
        out.append(redact_plain(text[pos:m.start()]))
        out.append(json.dumps(_walk(obj), ensure_ascii=False))
        pos = end
    out.append(redact_plain(text[pos:]))
    return "".join(out)


def redact_result(result):
    """Only text content survives; anything else would pass unredacted, so it's refused."""
    if not isinstance(result, dict) or not isinstance(result.get("content"), list):
        raise ValueError("unexpected result shape")
    content = []
    for item in result["content"]:
        if not isinstance(item, dict) or item.get("type") != "text" or not isinstance(item.get("text"), str):
            raise ValueError("non-text content")
        content.append({"type": "text", "text": redact(item["text"])})
    return {"content": content, "isError": bool(result.get("isError", False))}


def filter_message(msg, pending):
    """Server→client message → what Claude may see (None = drop)."""
    if "id" not in msg or "method" in msg:  # notification or server-initiated request
        return msg if msg.get("method") in RELAY_NOTIFICATIONS and "id" not in msg else None
    method = pending.pop(msg["id"], None)
    if "error" in msg:
        err = msg["error"] if isinstance(msg["error"], dict) else {}
        return {"jsonrpc": "2.0", "id": msg["id"],
                "error": {"code": err.get("code", -32603),
                          "message": redact_plain(str(err.get("message", "error")))}}
    try:
        if method == "tools/call":
            return {"jsonrpc": "2.0", "id": msg["id"], "result": redact_result(msg.get("result"))}
        if method == "tools/list":
            result = dict(msg["result"])
            result["tools"] = [t for t in result["tools"] if t.get("name") not in BLOCKED_TOOLS]
            return {"jsonrpc": "2.0", "id": msg["id"], "result": result}
        if method in ("initialize", "ping"):
            return msg
        raise ValueError("unexpected response to %s" % method)  # e.g. resources/read: not redacted
    except Exception as e:  # fail closed: never pass the raw result on
        return error(msg["id"], "burp-redact: result withheld (%s)" % type(e).__name__)


def error(msg_id, text):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32603, "message": text}}


class Proxy:
    def __init__(self, base, out=sys.stdout):
        self.base, self.out = base, out
        self.pending, self.lock = {}, threading.Lock()
        self.endpoint = None
        self.ready = threading.Event()

    def send(self, msg):
        with self.lock:
            self.out.write(json.dumps(msg) + "\n")
            self.out.flush()

    def read_sse(self):
        try:
            resp = urllib.request.urlopen(self.base, timeout=None)
            event, data = None, []
            for raw in resp:
                line = raw.decode("utf-8").rstrip("\r\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].lstrip())
                elif line == "" and data:
                    self.handle_event(event, "\n".join(data))
                    event, data = None, []
        except Exception as e:
            sys.stderr.write("burp-redact: Burp MCP connection failed: %s\n" % e)
        os._exit(1)  # Burp gone: Claude Code shows the server as failed

    def handle_event(self, event, data):
        if event == "endpoint":
            self.endpoint = urllib.parse.urljoin(self.base, data)
            self.ready.set()
            return
        try:
            msg = json.loads(data)
        except ValueError:
            return
        with self.lock:
            out = filter_message(msg, self.pending)
        if out is not None:
            self.send(out)

    def handle_client(self, line):
        try:
            msg = json.loads(line)
        except ValueError:
            return self.send({"jsonrpc": "2.0", "id": None,
                              "error": {"code": -32700, "message": "parse error"}})
        msg_id, method = msg.get("id"), msg.get("method")
        if method is None:
            return  # a client response; Burp sends no requests we relay
        if method == "tools/call" and (msg.get("params") or {}).get("name") in BLOCKED_TOOLS:
            return self.send(error(msg_id, "burp-redact: tool not available to the copilot"))
        if msg_id is not None:
            with self.lock:
                self.pending[msg_id] = method
        req = urllib.request.Request(self.endpoint, json.dumps(msg).encode(),
                                     {"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=60).read()
        except (urllib.error.URLError, OSError) as e:
            if msg_id is not None:
                with self.lock:
                    self.pending.pop(msg_id, None)
                self.send(error(msg_id, "burp-redact: Burp MCP unreachable (%s)" % e))

    def run(self, stdin=sys.stdin):
        threading.Thread(target=self.read_sse, daemon=True).start()
        if not self.ready.wait(15):
            sys.stderr.write("burp-redact: no endpoint from Burp MCP at %s\n" % self.base)
            sys.exit(1)
        for line in stdin:
            if line.strip():
                self.handle_client(line)


if __name__ == "__main__":
    Proxy(BASE).run()
