#!/usr/bin/env python3
"""Redacting stdio MCP proxy in front of Burp's MCP server (BE-35, stdlib only).

hunter/.mcp.json starts this instead of talking to Burp directly, so session cookies, CSRF tokens
and other credentials in proxy history never reach the copilot's context. Burp's extension speaks
legacy MCP-over-SSE: GET <base> streams events, the first one (`endpoint`) names the POST URL.
Every tools/call result is redacted; anything that can't be redacted becomes an error (fail closed).
"""
import json
import os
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

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "container", "share", "bounty"))
from redact_core import redact, redact_plain  # noqa: E402,F401  (moved to a shared module, BE-42)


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
