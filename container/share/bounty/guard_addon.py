"""bounty-guard: mitmproxy addon that enforces the active program profile (ADR 005, CONTRACTS §3, §5).

Runs inside mitmdump as uid `guard` (the only uid iptables lets open outbound connections).
Policy comes only from the snapshot bounty-ctl writes to tmpfs (root-owned) at reload time. Flows
go to the guard's own Docker volume /var/lib/bounty-guard/flows/<handle>/, which hunter can neither
read nor write (the /bounty bind mount is read-only; Docker Desktop's file sharing would not
enforce permissions there).

Every request is decided in `request` (CONTRACTS §3.1). `server_connect` is a second, independent
gate: mitmproxy only opens an upstream connection to a host the current policy allows, to the exact
address that was checked (no DNS rebinding between check and connect). Raw TCP/UDP is killed.
Upstream connections keep the hostname as their address, so mitmproxy reuses one only for the same
host, port and TLS (never across hosts sharing an IP); the socket itself is pinned to the checked IP
by answering asyncio's name lookup from `pins` (`_pinned_getaddrinfo`).
"""

import asyncio
import collections
import datetime
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ac_core as ac  # noqa: E402
import guard_policy as gp  # noqa: E402
import redact_core as rc  # noqa: E402

from mitmproxy import http  # noqa: E402
from mitmproxy import io as mio  # noqa: E402
from mitmproxy.net.http import http1  # noqa: E402
from mitmproxy.proxy.layers.http import _http1  # noqa: E402

SNAPSHOT = os.environ.get("BOUNTY_SNAPSHOT", "/dev/shm/bounty-guard/policy.json")
RUN_DIR = os.environ.get("BOUNTY_RUN_DIR", "/dev/shm/bounty-guard-run")
FLOWS = os.environ.get("BOUNTY_FLOWS", "/var/lib/bounty-guard/flows")
NO_PROFILE = "_none"   # flows refused while no program was active
AS_DIR = os.path.join(os.path.dirname(SNAPSHOT), "as")   # bounty-run --as grants (BE-43), root 0640
CLAUDE_PORT = int(os.environ.get("BOUNTY_CLAUDE_PORT", "8082"))
DNS_TTL = 30.0
SENT_ON_TTL = 30.0  # how long a refusal names the site whose redirect led there
ASSET_TTL = 60.0   # how long server_connect accepts a host `request` just allowed as asset/third-party


def now_iso(ms=True):
    d = datetime.datetime.now(datetime.timezone.utc)
    if ms:
        return d.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (d.microsecond // 1000)
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json_atomic(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def _error_response(status, reason, detail=""):
    return http.Response.make(status, gp.error_body(reason, detail).encode(),
                              {"X-Bounty-Guard": "error; reason=%s" % reason,
                               "Content-Type": "text/plain; charset=utf-8", "Connection": "close"})


def _mitm_error_response(status_code, message=""):
    """mitmproxy's own error answers (upstream connect/TLS failure, server_connect refusal) carry the
    guard's marker, so no tool reads them as the target's 502 (CONTRACTS §3.2).
    shortcut: replaces a private mitmproxy helper (12.x); re-check on a mitmproxy upgrade (guard suite)."""
    reason = "request" if status_code < 500 else (gp.guard_error_reason(message) or "upstream")
    return http1.assemble_response(_error_response(status_code, reason, message))


_http1.make_error_response = _mitm_error_response


def _hdr_bytes(headers):
    return sum(len(k) + len(v) + 4 for k, v in headers.items(multi=True))


class Tunnel(object):
    __slots__ = ("host", "port", "actor_header")

    def __init__(self, host, port, actor_header):
        self.host, self.port, self.actor_header = host, port, actor_header


class BountyGuard(object):
    def __init__(self):
        self.policy = None
        self.policy_error = None   # not self.error: that would hide the `error` hook from mitmproxy (BE-28)
        self.handle = None
        self.generation = None
        self.snap_sig = None
        self.target_bucket = None
        self.human_bucket = None
        self.recon_bucket = None
        self.browse_bucket = None
        self.tunnels = {}
        self.dns = {}
        self.asset_hosts = {}   # host -> monotonic expiry (§3.6 assets, §3.7 third parties)
        self.sent_on = {}       # host -> (the host whose redirect named it to your browser, monotonic expiry)
        self.pins = {}          # srv.address host -> the IP server_connect checked for it
        self.live = {}          # upstream connection id -> (host, pinned IP), while it may be reused
        self.renewed = []       # BE-45: unexpired tokens from your browser's answers (memory only), for --as
        self._getaddrinfo = None
        self.egress_ip = None
        self.egress_error = None
        self.log_error = None
        self.egress_started = False
        self.counts = {"allowed": 0, "refused": 0}
        self.drops = {}         # BE-41: your (human) requests refused rate-limited or failed by the guard, per reason
        self.last_refusals = collections.deque(maxlen=5)
        self.started_at = now_iso(False)
        self._status_due = 0.0
        self._lock = threading.Lock()
        self._load_snapshot(force=True)

    # ------------------------------------------------------------------ policy snapshot
    def _sig(self):
        try:
            st = os.stat(SNAPSHOT)
            return (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _load_snapshot(self, force=False):
        sig = self._sig()
        if not force and sig == self.snap_sig:
            return
        self.snap_sig = sig
        policy, error, handle, gen = None, None, None, None
        if sig is not None:
            try:
                with open(SNAPSHOT) as f:
                    snap = json.load(f)
                handle = snap.get("handle")
                gen = snap.get("generation")
                if snap.get("error"):
                    error = snap["error"]
                elif handle:
                    policy = gp.Policy(snap.get("profile"), snap.get("username"), snap.get("recon"), handle)
            except gp.PolicyError as e:
                error = e.message
            except Exception as e:  # unreadable snapshot: refuse everything, say why
                error = "cannot read policy snapshot: %s: %s" % (type(e).__name__, e)
        self.policy, self.policy_error, self.handle, self.generation = policy, error, handle, gen
        if policy is not None:
            self.target_bucket = gp.RateLimiter(policy.rps)
            self.human_bucket = gp.RateLimiter(policy.rps, burst=gp.HUMAN_BURST)
            self.recon_bucket = gp.RateLimiter(policy.recon["rate_limit_rps"])
            self.browse_bucket = gp.RateLimiter(gp.BROWSE_RPS)
            self.dns.clear()
            self.asset_hosts.clear()
            self.pins.clear()   # a connect that was approved under the old policy fails instead
            if not self.egress_started and policy.recon.get("egress_ip_url"):
                self.egress_started = True
                threading.Thread(target=self._lookup_egress, args=(policy.recon["egress_ip_url"],),
                                 daemon=True).start()
        self._write_status()

    def _lookup_egress(self, url):
        """Public egress IP, once per guard start, from a recon source (CONTRACTS §5). Direct
        request from the guard itself, upstream TLS verified."""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kali-lab bounty-guard"})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPSHandler(context=ssl.create_default_context()))
            with opener.open(req, timeout=8) as r:
                text = r.read(200).decode("ascii", "replace").strip()
            ip = gp.parse_ip(text.split()[0] if text else "")
            if ip is None:
                raise ValueError("answer is not an IP address")
            self.egress_ip, self.egress_error = str(ip), None
        except Exception as e:
            self.egress_error = "%s: %s" % (type(e).__name__, e)
        self._write_status()

    def _write_status(self):
        st = {
            "pid": os.getpid(), "started_at": self.started_at, "updated_at": now_iso(False),
            "generation": self.generation, "program": self.handle,
            "status": "active" if self.policy else ("error" if self.policy_error else "no-profile"),
            "error": self.policy_error, "log_error": self.log_error, "egress_ip": self.egress_ip, "egress_error": self.egress_error,
            "counts": dict(self.counts), "drops": dict(self.drops), "last_refusals": list(self.last_refusals),
            "policy": self.policy.describe() if self.policy else None,
        }
        try:
            with self._lock:
                write_json_atomic(os.path.join(RUN_DIR, "status.json"), st)
        except OSError:
            pass

    async def _poll(self):
        while True:
            try:
                self._load_snapshot()
                if time.monotonic() >= self._status_due:
                    self._status_due = time.monotonic() + 2.0
                    self._write_status()
            except Exception:
                pass
            await asyncio.sleep(0.5)

    # ------------------------------------------------------------------ mitmproxy hooks
    def running(self):
        loop = asyncio.get_running_loop()
        self._getaddrinfo = loop.getaddrinfo
        loop.getaddrinfo = self._pinned_getaddrinfo   # asyncio.open_connection resolves upstream hosts here
        loop.create_task(self._poll())

    async def _pinned_getaddrinfo(self, host, port, *, family=0, type=0, proto=0, flags=0):
        """Upstream connects get only the address server_connect checked for that host; listening
        sockets (AI_PASSIVE) resolve normally. No pin -> no connection."""
        if flags & socket.AI_PASSIVE:
            return await self._getaddrinfo(host, port, family=family, type=type, proto=proto, flags=flags)
        ip = self.pins.get(host)
        if ip is None:
            raise socket.gaierror(socket.EAI_NONAME, "bounty-guard: no checked address for %s" % host)
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

    def client_disconnected(self, client):
        self.tunnels.pop(client.id, None)

    def http_connect(self, flow):
        """Remember the CONNECT target (the first of the three hosts that must agree). Decisions
        happen per request inside the tunnel so the client sees the 403 with its reason."""
        req = flow.request
        self.tunnels[flow.client_conn.id] = Tunnel(req.host, req.port, req.headers.get(gp.ACTOR_HEADER))

    def tcp_start(self, flow):
        flow.kill()   # v1 is HTTP(S) only (ADR 005)

    def udp_start(self, flow):
        flow.kill()

    def dns_request(self, flow):
        flow.kill()

    def _actor(self, flow, tunnel):
        """(actor, bounty-run --as marker or None); only the claude port honours a marker."""
        hdr = flow.request.headers.get(gp.ACTOR_HEADER)
        if hdr is None and tunnel is not None:
            hdr = tunnel.actor_header
        sock = flow.client_conn.sockname
        port_actor = "claude" if sock and sock[1] == CLAUDE_PORT else "human"
        return gp.actor_for(port_actor, hdr), (gp.as_marker(hdr) if port_actor == "claude" else None)

    def _grant(self, who, gid, handle):
        """The grant `bounty-ac as-grant` wrote for a running bounty-run --as (root-owned, its pid
        alive, same account and program), else None."""
        try:
            fd = os.open(os.path.join(AS_DIR, gid + ".json"), os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as f:
                if os.fstat(f.fileno()).st_uid != 0:
                    return None
                g = json.load(f)
            os.kill(int(g["pid"]), 0)
        except PermissionError:
            pass   # alive: bounty-run runs as root
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return g if isinstance(g, dict) and g.get("who") == who and g.get("handle") == handle else None

    def _refuse(self, flow, meta, reason, detail="", text=None, sent_by=""):
        meta["decision"], meta["reason"] = "refused", reason
        flow.response = http.Response.make(
            403, gp.refusal_body(reason, detail, text, sent_by).encode(),
            {"X-Bounty-Guard": "refused; reason=%s" % reason, "Content-Type": "text/plain; charset=utf-8",
             "Connection": "close"})

    async def _resolve(self, host, port):
        if gp.is_ip_literal(host):
            return [gp.norm_host(host)]
        hit = self.dns.get(host)
        if hit and hit[1] > time.monotonic():
            return hit[0]
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.run_in_executor(None, socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
        except OSError:
            return None
        ips = []
        for fam, _, _, _, sa in infos:
            ip = gp.norm_host(sa[0])
            if ip not in ips:
                ips.append(ip)
        ips.sort(key=lambda a: 0 if ":" not in a else 1)   # IPv4 first
        self.dns[host] = (ips, time.monotonic() + DNS_TTL)
        return ips

    async def request(self, flow):
        t0 = time.time()
        tunnel = self.tunnels.get(flow.client_conn.id)
        actor, mark = self._actor(flow, tunnel)
        while gp.ACTOR_HEADER in flow.request.headers:
            del flow.request.headers[gp.ACTOR_HEADER]   # never forwarded (CONTRACTS §5)
        meta = flow.metadata.setdefault("bounty", {})
        policy = self.policy
        grant = self._grant(mark[0], mark[1], policy.handle) if mark and policy else None
        meta.update({"t0": t0, "actor": gp.as_label(mark[0], (grant or {}).get("write")) if mark else actor, "program": policy.handle if policy else self.handle,
                     "category": "target", "decision": "allowed", "reason": None, "ip": None})
        req = flow.request
        authority = tunnel.host if tunnel is not None else req.host
        tls = bool(flow.client_conn.tls_established)
        asset_hdrs = {"fetch_dest": req.headers.get("Sec-Fetch-Dest"),
                      "referer": req.headers.get("Referer") or req.headers.get("Origin")}
        d = gp.decide(policy, authority, flow.client_conn.sni, req.host_header, tls, req.scheme, req.port,
                      req.path, actor, method=req.method, **asset_hdrs)
        meta["category"], meta["host"] = d.category, d.host
        # mitmproxy connects to request.host:port; it must be the agreed host (and the CONNECT port).
        if d.allowed and (gp.norm_host(req.host) != d.host or (tunnel is not None and tunnel.port != req.port)):
            d = gp.Decision(False, "host-mismatch", d.category, d.host)
        if not d.allowed:
            detail = (self.policy_error or "") if d.reason == "no-profile" else d.host or ""
            by, until = self.sent_on.get(d.host, ("", 0))
            return self._refuse(flow, meta, d.reason, detail, sent_by=by if actor == "human" and until > time.monotonic() else "")
        key = ac.grant_key(grant, d.host, req.scheme)   # BE-57: on its hosts the API key is the whole session
        if mark:
            reason = gp.as_decision(dict(grant, headers=key) if key else grant, req.method, "upgrade" in req.headers)
            if reason:
                who = mark[0].upper()
                return self._refuse(flow, meta, reason, text="no session for account %s: browse as %s in Burp first"
                                    % (who, who) if reason == "as-no-session" else None)
        ips = await self._resolve(d.host, req.port)
        if ips is None:
            meta["error"] = meta["guard_error"] = "dns"
            flow.response = _error_response(502, "dns", "cannot resolve %s" % d.host)
            return
        # A reused connection may be pinned to an address checked under an earlier policy: check those too.
        live = [ip for h, ip in self.live.values() if h == d.host and ip not in ips]
        reason = policy.address_decision(ips + live)
        meta["ip"] = ips[0] if ips else None
        if reason:
            return self._refuse(flow, meta, reason)
        bucket = {"recon-source": self.recon_bucket, "browse": self.browse_bucket, "asset": self.browse_bucket,
                  "third-party": self.browse_bucket}.get(d.category, self.target_bucket)
        if d.category == "target" and actor == "human":
            bucket = self.human_bucket
        # The human's browser queues for up to HUMAN_MAX_WAIT_S in every bucket; tools and Claude keep MAX_WAIT_S.
        wait = bucket.reserve(time.monotonic(), gp.HUMAN_MAX_WAIT_S if actor == "human" else None)
        if wait is None:
            return self._refuse(flow, meta, "rate-limited")
        if wait > 0:
            await asyncio.sleep(wait)
        if self.policy is not policy:   # reloaded while waiting: decide again with the new profile
            policy = self.policy
            d = gp.decide(policy, authority, flow.client_conn.sni, req.host_header, tls, req.scheme, req.port,
                          req.path, actor, ips + live, method=req.method, **asset_hdrs)
            if not d.allowed:
                return self._refuse(flow, meta, d.reason)
            if grant and grant.get("handle") != policy.handle:
                return self._refuse(flow, meta, "as-no-grant")
            meta["program"] = policy.handle
        if d.category in ("asset", "third-party"):
            # host_decision in server_connect has neither the request headers nor the actor.
            mono = time.monotonic()
            self.asset_hosts = {h: t for h, t in self.asset_hosts.items() if t > mono}
            self.asset_hosts[d.host] = mono + ASSET_TTL
        if grant and d.category == "target":
            sess = key or grant["headers"]
            # BE-45: re-picked per request, so a run longer than a token's life follows the browser's renewals.
            tok = None if key else ac.pick_token(grant.get("tokens", []) + [t for t in self.renewed if t["handle"] == policy.handle],
                                                 set(grant.get("subs") or ()), d.host, grant.get("bearer_hosts"), time.time(), gp.registrable_domain)
            if tok:
                sess = [p for p in sess if p[0].lower() != "authorization"] + [["Authorization", "Bearer " + tok["jwt"]]]
            for name, value in sess:
                req.headers[name] = value   # replaces the command's own header of that name, never merged
            meta["as_values"], meta["as_source"] = ac.session_values(sess), "key" if key else "renewed" if tok else grant.get("source")
        if d.category == "target":
            for name, value in policy.ident.headers(req.headers.get("User-Agent")).items():
                req.headers[name] = value   # replaces any existing header of that name

    async def server_connect(self, data):
        """Last gate before any upstream connection: host allowed by the current profile, every
        resolved address allowed, and the connection pinned to the checked address (via `pins`:
        srv.address stays the hostname so mitmproxy reuses the connection only for that host)."""
        srv = data.server
        host, port = srv.address
        policy = self.policy
        reason = "no-profile" if policy is None else policy.host_decision(host)[0]
        if reason == "not-in-scope" and self.asset_hosts.get(gp.norm_host(host), 0) > time.monotonic():
            reason = None
        if not reason:
            ips = await self._resolve(gp.norm_host(host), port)
            if not ips:
                reason = "dns"
            else:
                reason = policy.address_decision(ips)
                if not reason:
                    if srv.sni is None and not gp.is_ip_literal(host):
                        srv.sni = host
                    self.pins[host] = ips[0]
                    self.live[srv.id] = (gp.norm_host(host), ips[0])
        if reason:
            srv.error = "bounty-guard refused upstream connection: %s" % reason

    def server_connected(self, data):
        if data.server.id in self.live:   # the address actually reached, for the check in `request`
            self.live[data.server.id] = (self.live[data.server.id][0], gp.norm_host(data.server.peername[0]))

    def server_disconnected(self, data):
        self.live.pop(data.server.id, None)

    def server_connect_error(self, data):
        self.live.pop(data.server.id, None)

    def response(self, flow):
        meta = flow.metadata.get("bounty") or {}
        if meta.get("actor") == "human" and meta.get("decision") == "allowed" and 300 <= flow.response.status_code < 400:
            self._sent_on(flow, meta)
        if meta.get("as_values"):
            self._redact(flow, meta)
        elif meta.get("actor") == "human" and meta.get("category") == "target" and meta.get("decision") == "allowed":
            self._harvest(flow, meta)
        self._log(flow)

    def _sent_on(self, flow, meta):
        """BE-75: remember for a moment which host a redirect sent your browser to, for the refusal's text."""
        try:
            to = gp.norm_host(urllib.parse.urlsplit(urllib.parse.urljoin(
                flow.request.pretty_url, flow.response.headers.get("location") or "")).hostname)
        except ValueError:
            return
        mono = time.monotonic()
        self.sent_on = {h: v for h, v in self.sent_on.items() if v[1] > mono}
        if to and to != meta.get("host"):
            self.sent_on[to] = (meta.get("host"), mono + SENT_ON_TTL)

    def _harvest(self, flow, meta):
        """BE-45: tokens your browser's 2xx JSON answers carry (a session-token renewal), kept in memory
        only while unexpired: bounty-run --as uses one when it was the account's (CONTRACTS §3.8)."""
        resp, t = flow.response, time.time()
        if not 200 <= resp.status_code < 300 or len(resp.raw_content or b"") > ac.MAX_BODY:
            return
        try:
            got = ac.harvest(resp.get_content(strict=False))
        except ValueError:
            return
        keep = [x for x in self.renewed if (x["exp"] or 0) > t]
        keep += [dict(x, host=meta.get("host"), ts=now_iso(), handle=meta.get("program")) for x in got if (x["exp"] or 0) > t]
        self.renewed = keep[-256:]

    def _redact(self, flow, meta):
        """An answer to bounty-run --as reaches the client (and the flow store) only redacted (BE-43)."""
        values, resp = meta.pop("as_values"), flow.response
        try:
            body = resp.get_content(strict=True) or b""
        except ValueError:   # an encoding we can't undo could hide a token: the client gets the guard's answer
            meta["guard_error"] = "as-redact"
            flow.response = _error_response(502, "as-redact", "the answer could not be decoded to redact it")
            return
        for name in {k.lower() for k in resp.headers.keys()}:
            old = resp.headers.get_all(name)
            new = [rc.scrub("%s: %s" % (name, v), values).split(": ", 1)[-1] for v in old]
            if new != old:
                resp.headers.set_all(name, new)
        text = body.decode("utf-8", "surrogateescape")
        red = rc.scrub(text, values)
        if red != text:
            resp.content = red.encode("utf-8", "surrogateescape")

    def error(self, flow):
        meta = flow.metadata.get("bounty")
        if meta is not None and flow.response is None and flow.error:
            # mitmproxy answers the client itself (_mitm_error_response); log it as the guard's.
            meta["guard_error"] = gp.guard_error_reason(flow.error.msg)
        self._log(flow)

    # ------------------------------------------------------------------ flow log (CONTRACTS §5)
    def _log(self, flow):
        meta = flow.metadata.get("bounty")
        if not meta or meta.get("logged"):
            return
        meta["logged"] = True
        meta.pop("as_values", None)   # values stay in memory only
        req, resp = flow.request, flow.response
        end = (resp.timestamp_end if resp and resp.timestamp_end else time.time())
        peer = flow.server_conn.peername if flow.server_conn else None
        rec = collections.OrderedDict([
            ("ts", now_iso()), ("program", meta.get("program")), ("actor", meta.get("actor")),
            ("category", meta.get("category")), ("decision", meta.get("decision")),
            ("reason", meta.get("reason")), ("method", req.method), ("url", req.pretty_url),
            ("host", meta.get("host")),
            ("ip", (peer[0] if peer else meta.get("ip"))),
            ("status", resp.status_code if resp else None),
            ("req_bytes", _hdr_bytes(req.headers) + len(req.raw_content or b"")),
            ("resp_bytes", (_hdr_bytes(resp.headers) + len(resp.raw_content or b"")) if resp else 0),
            ("ms", int(round((end - meta.get("t0", end)) * 1000))),
            ("egress_ip", self.egress_ip), ("flow_id", flow.id),
        ])
        # BE-39: what a scope suggestion needs (a redirect's target, the page an XHR came from);
        # both without their query, so no tokens (OAuth codes) from them land in the log.
        if resp and 300 <= resp.status_code < 400 and resp.headers.get("location"):
            rec["location"] = resp.headers["location"].split("?", 1)[0][:500]
        ref = req.headers.get("Referer") or req.headers.get("Origin")
        if ref:
            rec["referer"] = ref.split("?", 1)[0].split("#", 1)[0][:300]
        if req.headers.get("Sec-Fetch-Dest"):
            rec["dest"] = req.headers["Sec-Fetch-Dest"][:20]
        if flow.error:
            rec["error"] = str(flow.error.msg)[:200]
        elif meta.get("error"):
            rec["error"] = meta["error"]
        if meta.get("guard_error"):
            rec["guard_error"] = meta["guard_error"]
        if meta.get("as_source"):
            rec["as_source"] = meta["as_source"]   # BE-43: browser | stored | renewed | key, never a value
        drop = rec["reason"] if rec["reason"] == "rate-limited" else meta.get("guard_error")
        if drop and rec["actor"] == "human":
            self.drops[drop] = self.drops.get(drop, 0) + 1
        if rec["decision"] == "refused":
            self.counts["refused"] += 1
            self.last_refusals.append({"ts": rec["ts"], "reason": rec["reason"], "actor": rec["actor"],
                                       "method": rec["method"], "url": rc.redact_plain(rec["url"])[:300]})
        else:
            self.counts["allowed"] += 1
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
        prog = rec["program"]
        base = os.path.join(FLOWS, prog if prog and gp.HANDLE_RE.match(prog) else NO_PROFILE)
        try:
            os.makedirs(base, mode=0o750, exist_ok=True)
            with open(os.path.join(base, day + ".jsonl"), "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            with open(os.path.join(base, day + ".mitm"), "ab") as f:
                mio.FlowWriter(f).add(flow)
        except OSError as e:
            self.log_error = "cannot write flow log: %s" % e
        if rec["decision"] == "refused":
            self._write_status()


addons = [BountyGuard()]
